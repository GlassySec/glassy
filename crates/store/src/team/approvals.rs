//! Team approvals on the team server (Phase C, C8b).
//!
//! A laptop's `helmlock up` forwards an approval request a rule sent to the
//! team (`ask_via = "team"`). Owners and admins see it on the server's
//! Approvals page; someone **other than the requester** answers. The answer
//! is signed with the organization's policy key (pinned on every laptop at
//! login), and the laptop's hook accepts nothing else for a team request.

use helmlock_core::approval::{Request, Scope, TeamAnswer, Verdict};
use serde::Serialize;

use super::{Control, Role, now_ms};
use crate::Error;

/// The longest a team request stays open on the server.
pub const MAX_TEAM_TTL_MS: i64 = 60 * 60 * 1000;
/// The longest `window` grant a team answer gives.
pub const MAX_TEAM_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
/// Open team requests per device (approval fatigue is an attack).
pub const MAX_OPEN_PER_DEVICE: i64 = 20;

/// A team request, as approvers see it. Text fields came from a laptop's
/// hook (redacted there) and are agent-influenced: show them as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamApproval {
    pub id: String,
    pub requester_id: String,
    pub requester: String,
    pub device_id: String,
    pub agent: String,
    pub session: String,
    pub project: Option<String>,
    pub kind: String,
    pub tool: Option<String>,
    pub summary: String,
    pub why: String,
    pub rules: Vec<String>,
    pub created: i64,
    pub expires: i64,
    pub status: String,
}

fn bad(m: &str) -> Error {
    Error::Db(format!("approval: {m}"))
}

impl Control {
    /// Store a request forwarded by `device_id` (idempotent per id).
    pub fn create_team_approval(
        &self,
        org: &str,
        device_id: &str,
        user_id: &str,
        r: &Request,
    ) -> Result<(), Error> {
        let now = now_ms();
        let ok_id = r.id.len() <= 40
            && r.id.starts_with("apr_")
            && r.id[4..].bytes().all(|b| b.is_ascii_hexdigit());
        if !ok_id || r.action_key.len() > 128 || r.session.len() > 200 {
            return Err(bad("invalid request"));
        }
        if r.summary.len() > 4096 || r.why.len() > 2048 || r.rules.len() > 50 {
            return Err(bad("request too large"));
        }
        let open: i64 = self.with(|c| {
            Ok(c.query_one(
                "SELECT count(*) FROM team_approvals
                 WHERE org_id = $1 AND device_id = $2 AND status = 'pending' AND expires_at > $3",
                &[&org, &device_id, &now],
            )?
            .get(0))
        })?;
        if open >= MAX_OPEN_PER_DEVICE {
            return Err(bad("too many open requests from this device"));
        }
        let expires = r.expires.min(now + MAX_TEAM_TTL_MS);
        let rules = serde_json::to_string(&r.rules)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO team_approvals (org_id, id, device_id, user_id, agent, session, project,
                    kind, tool, summary, why, rules, action_key, created_at, expires_at, status)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, 'pending')
                 ON CONFLICT (org_id, id) DO NOTHING",
                &[
                    &org,
                    &r.id,
                    &device_id,
                    &user_id,
                    &r.agent,
                    &r.session,
                    &r.project,
                    &r.kind,
                    &r.tool,
                    &r.summary,
                    &r.why,
                    &rules,
                    &r.action_key,
                    &now,
                    &expires,
                ],
            )
        })?;
        Ok(())
    }

    /// The signed answer to one of `device_id`'s requests, once there is one.
    pub fn team_approval_answer(
        &self,
        org: &str,
        device_id: &str,
        id: &str,
    ) -> Result<Option<TeamAnswer>, Error> {
        let answer: Option<Option<String>> = self.with(|c| {
            Ok(c.query_opt(
                "SELECT answer FROM team_approvals WHERE org_id = $1 AND device_id = $2 AND id = $3",
                &[&org, &device_id, &id],
            )?
            .map(|r| r.get(0)))
        })?;
        answer
            .flatten()
            .map(|a| serde_json::from_str(&a).map_err(Error::from))
            .transpose()
    }

    /// Requests waiting for an answer (and recently answered ones),
    /// newest first.
    pub fn team_approvals(&self, org: &str) -> Result<Vec<TeamApproval>, Error> {
        let now = now_ms();
        self.with(|c| {
            Ok(c.query(
                "SELECT a.id, a.user_id, COALESCE(NULLIF(u.display_name, ''), u.email, a.user_id),
                        a.device_id, a.agent, a.session, a.project, a.kind, a.tool, a.summary,
                        a.why, a.rules, a.created_at, a.expires_at,
                        CASE WHEN a.status = 'pending' AND a.expires_at <= $2 THEN 'expired'
                             ELSE a.status END
                 FROM team_approvals a LEFT JOIN users u ON u.id = a.user_id
                 WHERE a.org_id = $1 AND a.created_at > $3
                 ORDER BY a.created_at DESC LIMIT 200",
                &[&org, &now, &(now - 24 * 60 * 60 * 1000)],
            )?
            .into_iter()
            .map(|r| TeamApproval {
                id: r.get(0),
                requester_id: r.get(1),
                requester: r.get(2),
                device_id: r.get(3),
                agent: r.get(4),
                session: r.get(5),
                project: r.get(6),
                kind: r.get(7),
                tool: r.get(8),
                summary: r.get(9),
                why: r.get(10),
                rules: serde_json::from_str(&r.get::<_, String>(11)).unwrap_or_default(),
                created: r.get(12),
                expires: r.get(13),
                status: r.get(14),
            })
            .collect())
        })
    }

    /// An owner or admin answers. Refuses the requester themselves, members,
    /// expired or already answered requests. Returns the signed answer.
    #[allow(clippy::too_many_arguments)]
    pub fn answer_team_approval(
        &self,
        org: &str,
        id: &str,
        approver_id: &str,
        verdict: Verdict,
        scope: Scope,
        window_ms: Option<i64>,
    ) -> Result<TeamAnswer, Error> {
        let now = now_ms();
        match self.role(org, approver_id)? {
            Some(Role::Owner | Role::Admin) => {}
            _ => return Err(bad("only owners and admins answer team approvals")),
        }
        let row = self.with(|c| {
            Ok(c.query_opt(
                "SELECT user_id, device_id, action_key, session, expires_at, status
                 FROM team_approvals WHERE org_id = $1 AND id = $2",
                &[&org, &id],
            )?
            .map(|r| {
                (
                    r.get::<_, String>(0),
                    r.get::<_, String>(1),
                    r.get::<_, String>(2),
                    r.get::<_, String>(3),
                    r.get::<_, i64>(4),
                    r.get::<_, String>(5),
                )
            }))
        })?;
        let Some((requester, device_id, action_key, session, expires, status)) = row else {
            return Err(bad("no such request"));
        };
        if requester == approver_id {
            return Err(bad("someone other than the requester must answer"));
        }
        if status != "pending" {
            return Err(bad("the request was already answered"));
        }
        if now >= expires {
            return Err(bad("the request expired"));
        }
        let until = match scope {
            Scope::Window => {
                let w = window_ms.unwrap_or(60 * 60 * 1000);
                if w <= 0 || w > MAX_TEAM_WINDOW_MS {
                    return Err(bad("a window lasts up to 24 hours"));
                }
                Some(now + w)
            }
            _ => None,
        };
        let approver: String = self.with(|c| {
            Ok(c.query_opt(
                "SELECT COALESCE(NULLIF(display_name, ''), email) FROM users WHERE id = $1",
                &[&approver_id],
            )?
            .map(|r| r.get(0))
            .unwrap_or_else(|| approver_id.to_owned()))
        })?;
        let mut answer = TeamAnswer {
            org: org.to_owned(),
            device_id,
            id: id.to_owned(),
            action_key,
            session,
            verdict,
            scope,
            until,
            approver,
            answered_at: now,
            sig: String::new(),
        };
        answer.sign(&self.policy_signing_key(org)?);
        let body = serde_json::to_string(&answer)?;
        let changed = self.with(|c| {
            c.execute(
                "UPDATE team_approvals SET status = $1, answer = $2, approver_id = $3, answered_at = $4
                 WHERE org_id = $5 AND id = $6 AND status = 'pending'",
                &[&verdict.as_str(), &body, &approver_id, &now, &org, &id],
            )
        })?;
        if changed != 1 {
            return Err(bad("the request was already answered"));
        }
        Ok(answer)
    }
}
