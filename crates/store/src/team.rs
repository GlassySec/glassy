//! The team server's control plane (V1 B2): local accounts, organizations,
//! roles, projects, browser login sessions and the access log, in the
//! `glassbox_control` Postgres schema (`migrations-pg/control_0001.sql`). The
//! schema keeps its name from before the rename (docs/RENAMING.md).
//!
//! Each organization's data lives in its own schema (see [`crate::pg`]).
//! [`Control::viewer`] turns a user's role and projects into the
//! [`pg::Viewer`] whose visibility Postgres enforces on every read.

use std::sync::{Arc, Mutex, OnceLock};

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use helmlock_core::ids::sha256_hex;
use postgres::{Client, NoTls};
use serde::Serialize;

use crate::crypto::{MasterKey, OrgCipher};
use crate::{Error, pg};

// Storage identifier from before the rename to helmlock: existing data depends on it. Never rename (docs/RENAMING.md).
const SCHEMA: &str = "glassbox_control";
pub mod approvals;
/// Control-schema migrations, applied in order, each once.
pub mod policy;

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations-pg/control_0001.sql"),
    include_str!("../migrations-pg/control_0002.sql"),
    include_str!("../migrations-pg/control_0003.sql"),
    include_str!("../migrations-pg/control_0004.sql"),
    include_str!("../migrations-pg/control_0005.sql"),
    include_str!("../migrations-pg/control_0006.sql"),
    include_str!("../migrations-pg/control_0007.sql"),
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

/// A member of an organization, for display and filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Member {
    pub user_id: String,
    pub display_name: String,
    pub email: String,
    pub role: String,
}

/// A project: the sessions of one git repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub git_repo: String,
}

/// Where findings go (V1 B6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationKind {
    /// A Slack incoming webhook: alerts.
    Slack,
    /// Any HTTPS endpoint, HMAC-signed JSON: alerts.
    Webhook,
    /// An OpenTelemetry collector (OTLP/HTTP JSON logs): every finding.
    Otlp,
}

impl DestinationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DestinationKind::Slack => "slack",
            DestinationKind::Webhook => "webhook",
            DestinationKind::Otlp => "otlp",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "slack" => Some(DestinationKind::Slack),
            "webhook" => Some(DestinationKind::Webhook),
            "otlp" => Some(DestinationKind::Otlp),
            _ => None,
        }
    }
}

/// A destination, decrypted. Never logged: the URL may hold a token.
#[derive(Clone)]
pub struct Destination {
    pub id: String,
    pub kind: DestinationKind,
    pub url: String,
    pub secret: Option<String>,
    pub min_severity: i64,
}

impl std::fmt::Debug for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Destination")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// How long a device code can be approved (RFC 8628 `expires_in`).
pub const DEVICE_CODE_TTL_MS: i64 = 10 * 60 * 1000;
/// How often a laptop should poll (RFC 8628 `interval`).
pub const DEVICE_POLL_INTERVAL_SECS: i64 = 5;
/// Prefix of device tokens, so secret scanners can recognize them.
pub const DEVICE_TOKEN_PREFIX: &str = "gbxd_";
/// Unambiguous letters for user codes (no vowels, no 0/O or 1/I).
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

/// A started device login.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceStart {
    /// Secret; only the laptop knows it.
    pub device_code: String,
    /// What the user types or confirms in the browser, e.g. `BCDF-GHJK`.
    pub user_code: String,
    pub expires_in_secs: i64,
    pub interval_secs: i64,
}

/// The answer to a laptop's poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePoll {
    Pending,
    Denied,
    /// Expired, unknown or already used.
    Expired,
    Approved {
        token: String,
        device_id: String,
        org_id: String,
    },
}

/// A valid device token's owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLogin {
    pub device_id: String,
    pub user_id: String,
    pub org_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Device {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

/// A device code row: expiry, approving user and org, denied, device name.
type PendingRow = (i64, Option<String>, Option<String>, bool, String);

/// `XXXX-XXXX` from [`USER_CODE_ALPHABET`] (20^8 ≈ 2.6e10 codes).
fn user_code() -> Result<String, Error> {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).map_err(|e| Error::Db(format!("random: {e}")))?;
    let n = USER_CODE_ALPHABET.len();
    let chars: String = buf
        .iter()
        // 256 % 20 = 16: reject-free mapping has a tiny bias; acceptable for a
        // short-lived code that also needs a signed-in user to approve.
        .map(|b| USER_CODE_ALPHABET[usize::from(*b) % n] as char)
        .collect();
    Ok(format!("{}-{}", &chars[..4], &chars[4..]))
}

/// Accept `bcdf ghjk`, `BCDFGHJK`, `BCDF-GHJK`.
fn normalize_user_code(s: &str) -> String {
    let c: String = s
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if c.len() == 8 {
        format!("{}-{}", &c[..4], &c[4..])
    } else {
        c
    }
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
            Error::Db("the team server needs its master key (HELMLOCK_MASTER_KEY_FILE)".into())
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

    /// An organization's members, by name (for the team UI's filters).
    pub fn org_members(&self, org: &str) -> Result<Vec<Member>, Error> {
        self.with(|c| {
            c.query(
                "SELECT u.id, u.display_name, u.email, m.role FROM memberships m
                 JOIN users u ON u.id = m.user_id WHERE m.org_id = $1
                 ORDER BY u.display_name, u.email",
                &[&org],
            )
        })?
        .into_iter()
        .map(|r| {
            Ok(Member {
                user_id: r.get(0),
                display_name: r.get(1),
                email: r.get(2),
                role: r.get(3),
            })
        })
        .collect()
    }

    /// An organization's projects.
    pub fn org_projects(&self, org: &str) -> Result<Vec<Project>, Error> {
        self.with(|c| {
            c.query(
                "SELECT id, name, git_repo FROM projects WHERE org_id = $1 ORDER BY name, id",
                &[&org],
            )
        })?
        .into_iter()
        .map(|r| {
            Ok(Project {
                id: r.get(0),
                name: r.get(1),
                git_repo: r.get(2),
            })
        })
        .collect()
    }

    // ---- device login (RFC 8628) ------------------------------------------

    /// Start a device login for a laptop named `device_name`.
    pub fn start_device(&self, device_name: &str) -> Result<DeviceStart, Error> {
        let name: String = device_name
            .chars()
            .filter(|c| !c.is_control())
            .take(100)
            .collect();
        let name = if name.trim().is_empty() {
            "device".to_owned()
        } else {
            name.trim().to_owned()
        };
        let device_code = random_hex(32)?;
        let user_code = user_code()?;
        let now = now_ms();
        self.with(|c| {
            c.execute("DELETE FROM device_codes WHERE expires_at < $1", &[&now])?;
            c.execute(
                "INSERT INTO device_codes (device_code_hash, user_code, device_name, created_at, expires_at)
                 VALUES ($1, $2, $3, $4, $5)",
                &[
                    &sha256_hex(device_code.as_bytes()),
                    &user_code,
                    &name,
                    &now,
                    &now.saturating_add(DEVICE_CODE_TTL_MS),
                ],
            )
        })?;
        Ok(DeviceStart {
            device_code,
            user_code,
            expires_in_secs: DEVICE_CODE_TTL_MS / 1000,
            interval_secs: DEVICE_POLL_INTERVAL_SECS,
        })
    }

    /// The device name waiting under `user_code`, if any (for the approval
    /// page to show what is being approved).
    pub fn pending_device(&self, user_code: &str) -> Result<Option<String>, Error> {
        let code = normalize_user_code(user_code);
        self.with(|c| {
            Ok(c.query_opt(
                "SELECT device_name FROM device_codes
                 WHERE user_code = $1 AND expires_at > $2 AND user_id IS NULL AND NOT denied",
                &[&code, &now_ms()],
            )?
            .map(|r| r.get(0)))
        })
    }

    /// Approve (or deny) a pending device code as `user_id`, for `org`.
    /// Returns false if the code is unknown, expired or already used, or the
    /// user isn't a member of `org`.
    pub fn decide_device(
        &self,
        user_code: &str,
        user_id: &str,
        org: &str,
        approve: bool,
    ) -> Result<bool, Error> {
        let code = normalize_user_code(user_code);
        let n = self.with(|c| {
            c.execute(
                "UPDATE device_codes d SET user_id = $2, org_id = $3, denied = NOT $4
                 WHERE d.user_code = $1 AND d.expires_at > $5 AND d.user_id IS NULL AND NOT d.denied
                   AND EXISTS (SELECT 1 FROM memberships m WHERE m.org_id = $3 AND m.user_id = $2)",
                &[&code, &user_id, &org, &approve, &now_ms()],
            )
        })?;
        Ok(n == 1)
    }

    /// The laptop polls with its device code. On approval this issues the
    /// device token once and forgets the code.
    pub fn poll_device(&self, device_code: &str) -> Result<DevicePoll, Error> {
        let hash = sha256_hex(device_code.as_bytes());
        let row: Option<PendingRow> = self.with(|c| {
            Ok(c.query_opt(
                "SELECT expires_at, user_id, org_id, denied, device_name FROM device_codes
                 WHERE device_code_hash = $1",
                &[&hash],
            )?
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4))))
        })?;
        let Some((expires_at, user, org, denied, name)) = row else {
            return Ok(DevicePoll::Expired);
        };
        if denied {
            self.with(|c| {
                c.execute(
                    "DELETE FROM device_codes WHERE device_code_hash = $1",
                    &[&hash],
                )
            })?;
            return Ok(DevicePoll::Denied);
        }
        let (Some(user_id), Some(org_id)) = (user, org) else {
            return Ok(if expires_at <= now_ms() {
                DevicePoll::Expired
            } else {
                DevicePoll::Pending
            });
        };
        let token = format!("{DEVICE_TOKEN_PREFIX}{}", random_hex(32)?);
        let device_id = format!("d_{}", random_hex(12)?);
        let issued = self.with(|c| {
            let mut tx = c.transaction()?;
            // One-time: only the poll that deletes the code issues a token.
            let gone = tx.execute(
                "DELETE FROM device_codes WHERE device_code_hash = $1",
                &[&hash],
            )?;
            if gone == 1 {
                tx.execute(
                    "INSERT INTO devices (id, token_hash, user_id, org_id, name, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    &[
                        &device_id,
                        &sha256_hex(token.as_bytes()),
                        &user_id,
                        &org_id,
                        &name,
                        &now_ms(),
                    ],
                )?;
            }
            tx.commit()?;
            Ok(gone == 1)
        })?;
        Ok(if issued {
            DevicePoll::Approved {
                token,
                device_id,
                org_id,
            }
        } else {
            DevicePoll::Expired
        })
    }

    /// Who a device token belongs to, if it is valid: not revoked, the user
    /// not disabled and still a member of the organization.
    pub fn device_login(&self, token: &str) -> Result<Option<DeviceLogin>, Error> {
        if !token.starts_with(DEVICE_TOKEN_PREFIX) || token.len() != DEVICE_TOKEN_PREFIX.len() + 64
        {
            return Ok(None);
        }
        let hash = sha256_hex(token.as_bytes());
        self.with(|c| {
            let row = c.query_opt(
                "UPDATE devices d SET last_seen_at = $2
                 FROM users u, memberships m
                 WHERE d.token_hash = $1 AND d.revoked_at IS NULL
                   AND u.id = d.user_id AND NOT u.disabled
                   AND m.org_id = d.org_id AND m.user_id = d.user_id
                 RETURNING d.id, d.user_id, d.org_id",
                &[&hash, &now_ms()],
            )?;
            Ok(row.map(|r| DeviceLogin {
                device_id: r.get(0),
                user_id: r.get(1),
                org_id: r.get(2),
            }))
        })
    }

    /// A user's devices, newest first.
    pub fn devices(&self, user_id: &str) -> Result<Vec<Device>, Error> {
        Ok(self
            .with(|c| {
                c.query(
                    "SELECT id, org_id, name, created_at, last_seen_at, revoked_at FROM devices
                     WHERE user_id = $1 ORDER BY created_at DESC, id",
                    &[&user_id],
                )
            })?
            .into_iter()
            .map(|r| Device {
                id: r.get(0),
                org_id: r.get(1),
                name: r.get(2),
                created_at: r.get(3),
                last_seen_at: r.get(4),
                revoked_at: r.get(5),
            })
            .collect())
    }

    /// Revoke one of `user_id`'s devices. Returns false if it isn't theirs.
    pub fn revoke_device(&self, user_id: &str, device_id: &str) -> Result<bool, Error> {
        let n = self.with(|c| {
            c.execute(
                "UPDATE devices SET revoked_at = $3
                 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
                &[&device_id, &user_id, &now_ms()],
            )
        })?;
        Ok(n == 1)
    }

    /// Revoke the device holding `token` (logout from the laptop).
    pub fn revoke_device_token(&self, token: &str) -> Result<bool, Error> {
        let hash = sha256_hex(token.as_bytes());
        let n = self.with(|c| {
            c.execute(
                "UPDATE devices SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL",
                &[&hash, &now_ms()],
            )
        })?;
        Ok(n == 1)
    }

    // ---- alert and export destinations (V1 B6) ------------------------------

    /// Add where an organization's findings go. Returns the destination id
    /// and, for `webhook`, the signing secret (shown once). The URL and
    /// secret are stored encrypted with the organization's key.
    pub fn add_destination(
        &self,
        org: &str,
        kind: DestinationKind,
        url: &str,
        min_severity: i64,
    ) -> Result<(String, Option<String>), Error> {
        let cipher = self
            .org_cipher(org)?
            .ok_or_else(|| Error::Db(format!("no organization {org:?}")))?;
        let id = format!("dst_{}", random_hex(8)?);
        let secret = match kind {
            DestinationKind::Webhook => Some(random_hex(32)?),
            _ => None,
        };
        let sealed_url = cipher.seal("destination-url", &id, url.as_bytes())?;
        let sealed_secret = secret
            .as_ref()
            .map(|s| cipher.seal("destination-secret", &id, s.as_bytes()))
            .transpose()?;
        self.with(|c| {
            c.execute(
                "INSERT INTO org_destinations (id, org_id, kind, sealed_url, sealed_secret, min_severity, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    &id,
                    &org,
                    &kind.as_str(),
                    &sealed_url,
                    &sealed_secret,
                    &(min_severity.clamp(0, 5) as i32),
                    &now_ms(),
                ],
            )
        })?;
        Ok((id, secret))
    }

    /// An organization's destinations, decrypted (server use only).
    pub fn destinations(&self, org: &str) -> Result<Vec<Destination>, Error> {
        let rows = self.with(|c| {
            c.query(
                "SELECT id, kind, sealed_url, sealed_secret, min_severity FROM org_destinations
                 WHERE org_id = $1 ORDER BY created_at, id",
                &[&org],
            )
        })?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let cipher = self
            .org_cipher(org)?
            .ok_or_else(|| Error::Db(format!("organization {org} has no data key")))?;
        rows.into_iter()
            .map(|r| {
                let id: String = r.get(0);
                let kind: String = r.get(1);
                let url: Vec<u8> = r.get(2);
                let secret: Option<Vec<u8>> = r.get(3);
                let min: i32 = r.get(4);
                Ok(Destination {
                    url: String::from_utf8(cipher.open("destination-url", &id, &url)?)
                        .map_err(|_| Error::Db("bad destination url".into()))?,
                    secret: secret
                        .map(|s| cipher.open("destination-secret", &id, &s))
                        .transpose()?
                        .map(|s| String::from_utf8_lossy(&s).into_owned()),
                    kind: DestinationKind::parse(&kind)
                        .ok_or_else(|| Error::Db(format!("bad destination kind {kind:?}")))?,
                    min_severity: i64::from(min),
                    id,
                })
            })
            .collect()
    }

    pub fn remove_destination(&self, org: &str, id: &str) -> Result<bool, Error> {
        let n = self.with(|c| {
            c.execute(
                "DELETE FROM org_destinations WHERE org_id = $1 AND id = $2",
                &[&org, &id],
            )
        })?;
        Ok(n == 1)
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
