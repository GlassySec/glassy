//! The team server's control plane (V1 B2): local accounts, organizations,
//! roles, projects, browser login sessions and the access log, in the
//! `glassbox_control` Postgres schema (`migrations-pg/control_0001.sql`).
//!
//! Each organization's data lives in its own schema (see [`crate::pg`]).
//! [`Control::viewer`] turns a user's role and projects into the
//! [`pg::Viewer`] whose visibility Postgres enforces on every read.

use std::sync::{Arc, Mutex, OnceLock};

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use glassbox_core::ids::sha256_hex;
use postgres::{Client, NoTls};
use serde::Serialize;

use crate::crypto::{MasterKey, OrgCipher};
use crate::{Error, pg};

const SCHEMA: &str = "glassbox_control";
/// Control-schema migrations, applied in order, each once.
const MIGRATIONS: &[&str] = &[
    include_str!("../migrations-pg/control_0001.sql"),
    include_str!("../migrations-pg/control_0002.sql"),
    include_str!("../migrations-pg/control_0003.sql"),
];
/// Version of the control schema (`meta.control_schema_version`).
pub const CONTROL_SCHEMA_VERSION: usize = MIGRATIONS.len();

/// Shortest accepted password.
pub const MIN_PASSWORD_LEN: usize = 12;
/// Longest accepted password (hashing cost is bounded).
pub const MAX_PASSWORD_LEN: usize = 1024;

/// A member's role in an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Admin,
    Member,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::Member => "member",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Role::Owner),
            "admin" => Some(Role::Admin),
            "member" => Some(Role::Member),
            _ => None,
        }
    }
    /// Owners and admins see the whole organization.
    pub fn sees_all(self) -> bool {
        matches!(self, Role::Owner | Role::Admin)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct User {
    pub id: String,
    pub email: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Membership {
    pub org_id: String,
    pub org_name: String,
    pub role: Role,
}

/// A valid browser login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub user: User,
    /// The organization the user is looking at, if chosen.
    pub org_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessEntry {
    pub ts: i64,
    pub user_id: String,
    pub action: String,
    pub target: String,
}

/// How users prove who they are. Local accounts (passwords) implement it
/// today; SSO would be another implementation (not in V1).
pub trait Auth: Send + Sync {
    fn authenticate(&self, email: &str, password: &str) -> Result<Option<User>, Error>;
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> Result<String, Error> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| Error::Db(format!("random: {e}")))?;
    Ok(hex::encode(buf))
}

fn normalize_email(email: &str) -> Result<String, Error> {
    let e = email.trim().to_lowercase();
    let ok = e.len() <= 254
        && e.split_once('@')
            .is_some_and(|(a, d)| !a.is_empty() && d.contains('.') && !d.starts_with('.'))
        && !e.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(e)
    } else {
        Err(Error::Db("invalid email address".into()))
    }
}

/// argon2id with the crate's defaults (RFC 9106's second recommended
/// option), as a PHC string.
pub fn hash_password(password: &str) -> Result<String, Error> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(Error::Db(format!(
            "passwords need at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(Error::Db("password too long".into()));
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| Error::Db(format!("password hashing failed: {e}")))
}

fn password_matches(password: &str, phc: &str) -> bool {
    password.len() <= MAX_PASSWORD_LEN
        && PasswordHash::new(phc).is_ok_and(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
}

/// A real hash to verify against when the email is unknown, so a login's
/// timing doesn't reveal whether an account exists.
fn dummy_hash() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| hash_password("not-a-real-password-0000").unwrap_or_default())
}

/// The control plane, over one Postgres database.
pub struct Control {
    url: String,
    client: Mutex<Option<Client>>,
    /// Wraps the organization keys; required to create orgs or read content.
    master: Option<MasterKey>,
}

impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URL may carry a password.
        f.debug_struct("Control").finish_non_exhaustive()
    }
}

impl Control {
    /// Connect and create the control schema if it doesn't exist.
    pub fn open(url: &str) -> Result<Self, Error> {
        let c = Self {
            url: url.to_owned(),
            client: Mutex::new(None),
            master: None,
        };
        c.with(|cl| {
            let mut tx = cl.transaction()?;
            // One process migrates at a time.
            tx.batch_execute("SELECT pg_advisory_xact_lock(7316541)")?;
            tx.batch_execute(&format!(
                "CREATE SCHEMA IF NOT EXISTS {SCHEMA}; SET LOCAL search_path TO {SCHEMA};
                 CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            ))?;
            let current: usize = tx
                .query_opt(
                    "SELECT value FROM meta WHERE key = 'control_schema_version'",
                    &[],
                )?
                .and_then(|r| r.get::<_, String>(0).parse().ok())
                .unwrap_or(0);
            for (i, sql) in MIGRATIONS.iter().enumerate().skip(current) {
                tx.batch_execute(sql)?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('control_schema_version', $1)
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                    &[&(i + 1).to_string()],
                )?;
            }
            tx.commit()
        })?;
        Ok(c)
    }

    /// Use `master` to wrap and unwrap organization keys (required for
    /// creating organizations and for reading encrypted content).
    pub fn with_master_key(mut self, master: MasterKey) -> Self {
        self.master = Some(master);
        self
    }

    fn master(&self) -> Result<&MasterKey, Error> {
        self.master.as_ref().ok_or_else(|| {
            Error::Db("the team server needs its master key (GLASSBOX_MASTER_KEY_FILE)".into())
        })
    }

    /// An organization's data key, if it has one.
    pub fn org_cipher(&self, org: &str) -> Result<Option<Arc<OrgCipher>>, Error> {
        let wrapped: Option<Vec<u8>> = self.with(|c| {
            Ok(c.query_opt(
                "SELECT wrapped_key FROM org_keys WHERE org_id = $1",
                &[&org],
            )?
            .map(|r| r.get(0)))
        })?;
        match wrapped {
            None => Ok(None),
            Some(w) => Ok(Some(Arc::new(self.master()?.unwrap_org_key(org, &w)?))),
        }
    }

    /// Run `f` on the shared connection, reconnecting if it was lost.
    fn with<T>(
        &self,
        f: impl FnOnce(&mut Client) -> Result<T, postgres::Error>,
    ) -> Result<T, Error> {
        let mut guard = self.client.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_none_or(Client::is_closed) {
            let mut c = Client::connect(&self.url, NoTls)?;
            c.batch_execute(&format!("SET search_path TO {SCHEMA}"))?;
            *guard = Some(c);
        }
        let client = guard
            .as_mut()
            .ok_or_else(|| Error::Db("no control connection".into()))?;
        Ok(f(client)?)
    }

    // ---- accounts --------------------------------------------------------

    pub fn create_user(
        &self,
        email: &str,
        display_name: &str,
        password: &str,
    ) -> Result<User, Error> {
        let email = normalize_email(email)?;
        let name = display_name.trim();
        if name.is_empty() || name.len() > 200 {
            return Err(Error::Db("display name must be 1–200 characters".into()));
        }
        let hash = hash_password(password)?;
        let id = format!("u_{}", random_hex(12)?);
        let inserted = self.with(|c| {
            c.execute(
                "INSERT INTO users (id, email, display_name, password_hash, created_at)
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (email) DO NOTHING",
                &[&id, &email, &name, &hash, &now_ms()],
            )
        })?;
        if inserted == 0 {
            return Err(Error::Db("a user with that email already exists".into()));
        }
        Ok(User {
            id,
            email,
            display_name: name.to_owned(),
        })
    }

    pub fn user_by_email(&self, email: &str) -> Result<Option<User>, Error> {
        let email = normalize_email(email)?;
        self.with(|c| {
            Ok(c.query_opt(
                "SELECT id, email, display_name FROM users WHERE email = $1",
                &[&email],
            )?
            .map(|r| User {
                id: r.get(0),
                email: r.get(1),
                display_name: r.get(2),
            }))
        })
    }

    pub fn set_disabled(&self, user_id: &str, disabled: bool) -> Result<(), Error> {
        self.with(|c| {
            c.execute(
                "UPDATE users SET disabled = $2 WHERE id = $1",
                &[&user_id, &disabled],
            )?;
            if disabled {
                c.execute("DELETE FROM auth_sessions WHERE user_id = $1", &[&user_id])?;
            }
            Ok(())
        })
    }

    // ---- organizations ---------------------------------------------------

    /// Create an organization: its control row and its data schema.
    pub fn create_org(&self, id: &str, name: &str) -> Result<(), Error> {
        pg::org_schema(id)?;
        let master = self.master()?;
        let name = name.trim();
        if name.is_empty() || name.len() > 200 {
            return Err(Error::Db(
                "organization name must be 1–200 characters".into(),
            ));
        }
        let inserted = self.with(|c| {
            c.execute(
                "INSERT INTO orgs (id, name, created_at) VALUES ($1, $2, $3)
                 ON CONFLICT (id) DO NOTHING",
                &[&id, &name, &now_ms()],
            )
        })?;
        if inserted == 0 {
            return Err(Error::Db(format!("organization {id:?} already exists")));
        }
        let (_, wrapped) = master.new_org_key(id)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO org_keys (org_id, wrapped_key, created_at) VALUES ($1, $2, $3)",
                &[&id, &wrapped, &now_ms()],
            )
        })?;
        pg::create_org(&self.url, id)
    }

    /// Delete an organization: first its data key (crypto-shredding: any
    /// copy of its encrypted content becomes unreadable), then its data and
    /// memberships. The access log keeps its entries (they are evidence).
    pub fn delete_org(&self, id: &str) -> Result<(), Error> {
        pg::org_schema(id)?;
        self.with(|c| c.execute("DELETE FROM org_keys WHERE org_id = $1", &[&id]))?;
        pg::drop_org(&self.url, id)?;
        self.with(|c| c.execute("DELETE FROM orgs WHERE id = $1", &[&id]))?;
        Ok(())
    }

    pub fn add_member(&self, org: &str, user_id: &str, role: Role) -> Result<(), Error> {
        self.with(|c| {
            c.execute(
                "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3)
                 ON CONFLICT (org_id, user_id) DO UPDATE SET role = EXCLUDED.role",
                &[&org, &user_id, &role.as_str()],
            )
        })?;
        Ok(())
    }

    pub fn remove_member(&self, org: &str, user_id: &str) -> Result<(), Error> {
        self.with(|c| {
            c.execute(
                "DELETE FROM memberships WHERE org_id = $1 AND user_id = $2",
                &[&org, &user_id],
            )?;
            c.execute(
                "DELETE FROM project_members WHERE org_id = $1 AND user_id = $2",
                &[&org, &user_id],
            )?;
            c.execute(
                "UPDATE auth_sessions SET org_id = NULL WHERE org_id = $1 AND user_id = $2",
                &[&org, &user_id],
            )
        })?;
        Ok(())
    }

    pub fn add_project(
        &self,
        org: &str,
        id: &str,
        name: &str,
        git_repo: &str,
    ) -> Result<(), Error> {
        self.with(|c| {
            c.execute(
                "INSERT INTO projects (org_id, id, name, git_repo) VALUES ($1, $2, $3, $4)",
                &[&org, &id, &name, &git_repo],
            )
        })?;
        Ok(())
    }

    pub fn add_project_member(&self, org: &str, project: &str, user_id: &str) -> Result<(), Error> {
        self.with(|c| {
            c.execute(
                "INSERT INTO project_members (org_id, project_id, user_id) VALUES ($1, $2, $3)
                 ON CONFLICT DO NOTHING",
                &[&org, &project, &user_id],
            )
        })?;
        Ok(())
    }

    /// The organizations a user belongs to.
    pub fn memberships(&self, user_id: &str) -> Result<Vec<Membership>, Error> {
        self.with(|c| {
            c.query(
                "SELECT m.org_id, o.name, m.role FROM memberships m JOIN orgs o ON o.id = m.org_id
                 WHERE m.user_id = $1 ORDER BY o.name, m.org_id",
                &[&user_id],
            )
        })?
        .into_iter()
        .map(|r| {
            let role: String = r.get(2);
            Ok(Membership {
                org_id: r.get(0),
                org_name: r.get(1),
                role: Role::parse(&role).ok_or_else(|| Error::Db(format!("bad role {role:?}")))?,
            })
        })
        .collect()
    }

    pub fn role(&self, org: &str, user_id: &str) -> Result<Option<Role>, Error> {
        let role: Option<String> = self.with(|c| {
            Ok(c.query_opt(
                "SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2",
                &[&org, &user_id],
            )?
            .map(|r| r.get(0)))
        })?;
        Ok(role.as_deref().and_then(Role::parse))
    }

    /// What `user_id` may see in `org`, or `None` if they aren't a member.
    pub fn viewer(&self, org: &str, user_id: &str) -> Result<Option<pg::Viewer>, Error> {
        let Some(role) = self.role(org, user_id)? else {
            return Ok(None);
        };
        let repos = self
            .with(|c| {
                c.query(
                    "SELECT p.git_repo FROM project_members pm
                 JOIN projects p ON p.org_id = pm.org_id AND p.id = pm.project_id
                 WHERE pm.org_id = $1 AND pm.user_id = $2 ORDER BY 1",
                    &[&org, &user_id],
                )
            })?
            .into_iter()
            .map(|r| r.get::<_, String>(0))
            .collect();
        Ok(Some(pg::Viewer {
            user_id: user_id.to_owned(),
            see_all: role.sees_all(),
            repos,
        }))
    }

    // ---- browser logins --------------------------------------------------

    /// Start a login; returns the token for the cookie (only its hash is
    /// stored).
    pub fn start_login(&self, user_id: &str, ttl_ms: i64) -> Result<String, Error> {
        let token = random_hex(32)?;
        let now = now_ms();
        self.with(|c| {
            c.execute("DELETE FROM auth_sessions WHERE expires_at < $1", &[&now])?;
            c.execute(
                "INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at)
                 VALUES ($1, $2, $3, $4)",
                &[
                    &sha256_hex(token.as_bytes()),
                    &user_id,
                    &now,
                    &now.saturating_add(ttl_ms),
                ],
            )
        })?;
        Ok(token)
    }

    /// The login a token belongs to, if valid, unexpired and not disabled.
    pub fn login(&self, token: &str) -> Result<Option<Login>, Error> {
        if token.len() != 64 {
            return Ok(None);
        }
        let hash = sha256_hex(token.as_bytes());
        self.with(|c| {
            Ok(c.query_opt(
                "SELECT u.id, u.email, u.display_name, s.org_id FROM auth_sessions s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = $1 AND s.expires_at > $2 AND NOT u.disabled",
                &[&hash, &now_ms()],
            )?
            .map(|r| Login {
                user: User {
                    id: r.get(0),
                    email: r.get(1),
                    display_name: r.get(2),
                },
                org_id: r.get(3),
            }))
        })
    }

    /// Choose the organization a login looks at. Returns false (and changes
    /// nothing) unless the user is a member.
    pub fn select_org(&self, token: &str, org: &str) -> Result<bool, Error> {
        let hash = sha256_hex(token.as_bytes());
        let n = self.with(|c| {
            c.execute(
                "UPDATE auth_sessions s SET org_id = $2
                 WHERE s.token_hash = $1 AND EXISTS (
                   SELECT 1 FROM memberships m WHERE m.org_id = $2 AND m.user_id = s.user_id)",
                &[&hash, &org],
            )
        })?;
        Ok(n == 1)
    }

    pub fn end_login(&self, token: &str) -> Result<(), Error> {
        let hash = sha256_hex(token.as_bytes());
        self.with(|c| c.execute("DELETE FROM auth_sessions WHERE token_hash = $1", &[&hash]))?;
        Ok(())
    }

    // ---- retention -------------------------------------------------------

    /// Keep an organization's sessions for `days` (1–36500), or forever
    /// (`None`).
    pub fn set_retention(&self, org: &str, days: Option<i32>) -> Result<(), Error> {
        if days.is_some_and(|d| !(1..=36_500).contains(&d)) {
            return Err(Error::Db("retention must be 1 to 36500 days".into()));
        }
        let n = self.with(|c| {
            c.execute(
                "UPDATE orgs SET retention_days = $2 WHERE id = $1",
                &[&org, &days],
            )
        })?;
        if n == 0 {
            return Err(Error::Db(format!("no organization {org:?}")));
        }
        Ok(())
    }

    pub fn retention(&self, org: &str) -> Result<Option<i32>, Error> {
        self.with(|c| {
            Ok(
                c.query_opt("SELECT retention_days FROM orgs WHERE id = $1", &[&org])?
                    .and_then(|r| r.get(0)),
            )
        })
    }

    /// Apply an organization's retention policy now (no-op without one).
    pub fn apply_retention(&self, org: &str) -> Result<pg::RetentionReport, Error> {
        let Some(days) = self.retention(org)? else {
            return Ok(pg::RetentionReport::default());
        };
        let cutoff = now_ms().saturating_sub(i64::from(days) * 86_400_000);
        pg::apply_retention(&pg::PgDb::connect(&self.url, org)?, cutoff)
    }

    /// Apply every organization's policy (the server runs this hourly).
    pub fn apply_all_retention(&self) -> Result<Vec<(String, pg::RetentionReport)>, Error> {
        let orgs: Vec<String> = self.with(|c| {
            Ok(c.query(
                "SELECT id FROM orgs WHERE retention_days IS NOT NULL ORDER BY id",
                &[],
            )?
            .into_iter()
            .map(|r| r.get(0))
            .collect())
        })?;
        orgs.into_iter()
            .map(|o| self.apply_retention(&o).map(|r| (o, r)))
            .collect()
    }

    // ---- access log ------------------------------------------------------

    pub fn log_access(
        &self,
        org: &str,
        user_id: &str,
        action: &str,
        target: &str,
    ) -> Result<(), Error> {
        let target: String = target.chars().take(1000).collect();
        self.with(|c| {
            c.execute(
                "INSERT INTO access_log (org_id, ts, user_id, action, target) VALUES ($1, $2, $3, $4, $5)",
                &[&org, &now_ms(), &user_id, &action, &target],
            )
        })?;
        Ok(())
    }

    /// Newest first.
    pub fn access_log(&self, org: &str, limit: i64) -> Result<Vec<AccessEntry>, Error> {
        Ok(self
            .with(|c| {
                c.query(
                    "SELECT ts, user_id, action, target FROM access_log WHERE org_id = $1
                     ORDER BY id DESC LIMIT $2",
                    &[&org, &limit.clamp(1, 10_000)],
                )
            })?
            .into_iter()
            .map(|r| AccessEntry {
                ts: r.get(0),
                user_id: r.get(1),
                action: r.get(2),
                target: r.get(3),
            })
            .collect())
    }
}

impl Auth for Control {
    fn authenticate(&self, email: &str, password: &str) -> Result<Option<User>, Error> {
        let Ok(email) = normalize_email(email) else {
            password_matches(password, dummy_hash());
            return Ok(None);
        };
        let row: Option<(User, String, bool)> = self.with(|c| {
            Ok(c.query_opt(
                "SELECT id, email, display_name, password_hash, disabled FROM users WHERE email = $1",
                &[&email],
            )?
            .map(|r| {
                (
                    User {
                        id: r.get(0),
                        email: r.get(1),
                        display_name: r.get(2),
                    },
                    r.get(3),
                    r.get(4),
                )
            }))
        })?;
        Ok(match row {
            Some((user, hash, disabled)) => {
                (password_matches(password, &hash) && !disabled).then_some(user)
            }
            None => {
                password_matches(password, dummy_hash());
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_hash_with_argon2id_and_verify() -> Result<(), Error> {
        let h = hash_password("correct horse battery")?;
        assert!(h.starts_with("$argon2id$"), "{h}");
        assert!(password_matches("correct horse battery", &h));
        assert!(!password_matches("correct horse batterY", &h));
        assert!(!password_matches("x", "not a phc string"));
        assert!(hash_password("short").is_err());
        assert!(hash_password(&"x".repeat(MAX_PASSWORD_LEN + 1)).is_err());
        Ok(())
    }

    #[test]
    fn emails_are_normalized_and_checked() {
        assert_eq!(
            normalize_email(" Dev@Example.TEST ").ok().as_deref(),
            Some("dev@example.test")
        );
        for bad in [
            "",
            "no-at",
            "@example.test",
            "a@nodot",
            "a b@example.test",
            "a@.x",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn roles() {
        for r in [Role::Owner, Role::Admin, Role::Member] {
            assert_eq!(Role::parse(r.as_str()), Some(r));
        }
        assert!(Role::Admin.sees_all() && !Role::Member.sees_all());
        assert_eq!(Role::parse("root"), None);
    }
}
