//! Informed approvals (Phase C, C3): the request a hook makes when a rule
//! asks and the agent can't (or won't) prompt, the answer a person gives
//! through glassbox, and the grants an approval leaves behind.
//!
//! Requests and answers are files in the protected data directory
//! (`approvals/`), each under a MAC with the approval key
//! (`keys/approval.key`). The hook accepts only answers whose MAC verifies,
//! so only a process that can read the key (`glassbox up`, `glassbox
//! approve`; self-protection keeps agents away from both) can answer.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::EventKind;

/// How far an approval reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// This call only (consumed when used).
    #[default]
    Once,
    /// The same action in this session.
    Session,
    /// The same action in any session, until a time.
    Window,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Once => "once",
            Scope::Session => "session",
            Scope::Window => "window",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "once" => Some(Self::Once),
            "session" => Some(Self::Session),
            "window" => Some(Self::Window),
            _ => None,
        }
    }
}

/// What the person answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Approved,
    Denied,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Approved => "approved",
            Verdict::Denied => "denied",
        }
    }
}

/// A pending question to a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// `apr_<hex>`.
    pub id: String,
    pub created: i64,
    /// Unanswered after this, the request counts as denied.
    pub expires: i64,
    pub agent: String,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// See [`action_key`].
    pub action_key: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// The action, redacted and truncated, shown as inert text.
    pub summary: String,
    /// One sentence of why, built only from glassbox's own facts.
    pub why: String,
    /// Matched rule ids.
    pub rules: Vec<String>,
    /// The decision receipt this request belongs to.
    pub decision_id: String,
    /// Short code the person types into `glassbox approve`, shown only
    /// where a person sees it (`glassbox up`'s terminal, the UI, the
    /// notification); never in anything the agent receives.
    pub code: String,
    #[serde(default)]
    pub mac: String,
}

/// A person's answer to a [`Request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub id: String,
    pub verdict: Verdict,
    pub scope: Scope,
    /// For `window`: until when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// `terminal`, `ui`, `team`.
    pub channel: String,
    /// The OS (or team) user who answered.
    pub answerer: String,
    pub answered_at: i64,
    /// Answered within 2 s of being shown: possibly not a person.
    #[serde(default)]
    pub suspicious: bool,
    #[serde(default)]
    pub mac: String,
}

fn mac_of<T: Serialize>(key: &[u8], label: &str, value: &T) -> String {
    let body = serde_json::to_vec(value).unwrap_or_default();
    let mut msg = format!("glassbox-approval-{label}\0").into_bytes();
    msg.extend_from_slice(&body);
    hex::encode(crate::ids::hmac_sha256(key, &msg))
}

impl Request {
    pub fn sign(&mut self, key: &[u8]) {
        self.mac.clear();
        self.mac = mac_of(key, "request", &*self);
    }

    pub fn verify(&self, key: &[u8]) -> bool {
        let mut unsigned = self.clone();
        unsigned.mac.clear();
        !self.mac.is_empty() && mac_of(key, "request", &unsigned) == self.mac
    }
}

impl Answer {
    pub fn sign(&mut self, key: &[u8]) {
        self.mac.clear();
        self.mac = mac_of(key, "answer", &*self);
    }

    pub fn verify(&self, key: &[u8]) -> bool {
        let mut unsigned = self.clone();
        unsigned.mac.clear();
        !self.mac.is_empty() && mac_of(key, "answer", &unsigned) == self.mac
    }

    /// Whether this answer approves a retry of `request`'s action in
    /// `session` at `now` (a `once` answer also needs to be unused).
    pub fn covers(&self, request: &Request, session: &str, action_key: &str, now: i64) -> bool {
        if self.verdict != Verdict::Approved || request.action_key != action_key {
            return false;
        }
        match self.scope {
            Scope::Once | Scope::Session => request.session == session,
            Scope::Window => self.until.is_some_and(|u| now < u),
        }
    }
}

/// Approval timings and limits (`[approvals]` in `rules.toml`; D8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// How long the hook waits for an answer before denying (the request
    /// stays open; a later approval lets a retry through).
    pub inline_wait_secs: u64,
    /// How long a request stays open.
    pub request_ttl_secs: u64,
    /// The longest `window` grant.
    pub max_window_hours: u64,
    /// Pending requests per session (approval fatigue is an attack).
    pub max_pending_per_session: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            inline_wait_secs: 60,
            request_ttl_secs: 15 * 60,
            max_window_hours: 24,
            max_pending_per_session: 3,
        }
    }
}

impl Settings {
    /// The agent's hook timeout `install` sets for pre-tool hooks when a
    /// rule asks: the inline wait plus room for the decision itself.
    pub fn hook_timeout_secs(&self) -> u64 {
        self.inline_wait_secs.saturating_add(30)
    }
}

/// The normalized action an approval is about: kind, tool and target (the
/// command with whitespace collapsed, the path, the URL, or the input).
/// Hashed, so the key itself never carries a secret.
pub fn action_key(kind: EventKind, tool: Option<&str>, input: Option<&Value>) -> String {
    let s = |k: &str| input.and_then(|v| v.get(k)).and_then(Value::as_str);
    let target = match kind {
        EventKind::ShellCommand => s("command")
            .map(|c| c.split_whitespace().collect::<Vec<_>>().join(" "))
            .or_else(|| input.map(Value::to_string)),
        EventKind::FileRead | EventKind::FileEdit => s("file_path")
            .or_else(|| s("path"))
            .or_else(|| s("absolute_path"))
            .map(str::to_owned),
        EventKind::WebFetch => s("url").map(str::to_owned),
        _ => None,
    }
    .or_else(|| input.and_then(|v| crate::jcs::canonicalize(v).ok()))
    .unwrap_or_default();
    crate::ids::sha256_hex(
        format!("{}\0{}\0{target}", kind.as_str(), tool.unwrap_or("")).as_bytes(),
    )
}

/// Constant-time comparison of a typed code with the request's.
pub fn code_matches(expected: &str, typed: &str) -> bool {
    let (a, b) = (expected.as_bytes(), typed.trim().as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request() -> Request {
        Request {
            id: "apr_1".into(),
            created: 1,
            expires: 100,
            agent: "codex".into(),
            session: "s".into(),
            project: None,
            action_key: action_key(
                EventKind::ShellCommand,
                Some("Bash"),
                Some(&json!({"command": "npm  publish"})),
            ),
            kind: "shell_command".into(),
            tool: Some("Bash".into()),
            summary: "npm publish".into(),
            why: "Publishes a package.".into(),
            rules: vec!["supply-chain.publish".into()],
            decision_id: "dec_1".into(),
            code: "123456".into(),
            mac: String::new(),
        }
    }

    #[test]
    fn macs_verify_and_detect_changes() {
        let mut r = request();
        r.sign(b"k");
        assert!(r.verify(b"k"));
        assert!(!r.verify(b"other"));
        let mut forged = r.clone();
        forged.action_key = "x".into();
        assert!(!forged.verify(b"k"));

        let mut a = Answer {
            id: "apr_1".into(),
            verdict: Verdict::Approved,
            scope: Scope::Once,
            until: None,
            channel: "terminal".into(),
            answerer: "dev".into(),
            answered_at: 5,
            suspicious: false,
            mac: String::new(),
        };
        a.sign(b"k");
        assert!(a.verify(b"k"));
        let mut forged = a.clone();
        forged.scope = Scope::Window;
        assert!(!forged.verify(b"k"));
    }

    #[test]
    fn action_keys_normalize_whitespace_and_differ_by_target() {
        let k = |c: &str| {
            action_key(
                EventKind::ShellCommand,
                Some("Bash"),
                Some(&json!({"command": c})),
            )
        };
        assert_eq!(k("npm  publish"), k("npm publish"));
        assert_ne!(k("npm publish"), k("npm publish --tag next"));
    }

    #[test]
    fn scopes_cover_the_right_retries() {
        let r = request();
        let key = r.action_key.clone();
        let mut a = Answer {
            id: r.id.clone(),
            verdict: Verdict::Approved,
            scope: Scope::Once,
            until: None,
            channel: "terminal".into(),
            answerer: "dev".into(),
            answered_at: 5,
            suspicious: false,
            mac: String::new(),
        };
        assert!(a.covers(&r, "s", &key, 10));
        assert!(!a.covers(&r, "other", &key, 10));
        assert!(!a.covers(&r, "s", "different", 10));
        a.scope = Scope::Window;
        a.until = Some(50);
        assert!(a.covers(&r, "other", &key, 10));
        assert!(!a.covers(&r, "other", &key, 60));
        a.verdict = Verdict::Denied;
        assert!(!a.covers(&r, "s", &key, 10));
        assert!(code_matches("123456", " 123456\n"));
        assert!(!code_matches("123456", "123457"));
    }
}
