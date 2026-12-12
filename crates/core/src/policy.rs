//! Decisions before an action (Phase C, C1): what helmlock does when a rule
//! matches, how several matches combine, and the receipt every decision
//! leaves behind (`docs/plan-phase-c.md`).
//!
//! Pure logic. The hook runtime (`helmlock-hooks`) evaluates rules with
//! [`crate::risk::RuleSet`] and turns the matches into a [`Verdict`] here,
//! so the hook, the importer and (later) the simulator can never disagree.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What happens when a rule matches, from least to most strict.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Runs; recorded and flagged (the default for every rule).
    #[default]
    Observe,
    /// Runs; the user is warned where the agent can show it.
    Warn,
    /// Runs; the rule's guidance is returned to the model.
    Guide,
    /// Waits for a human.
    Ask,
    /// Doesn't run.
    Block,
}

impl Decision {
    pub const ALL: [Decision; 5] = [
        Decision::Observe,
        Decision::Warn,
        Decision::Guide,
        Decision::Ask,
        Decision::Block,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Observe => "observe",
            Decision::Warn => "warn",
            Decision::Guide => "guide",
            Decision::Ask => "ask",
            Decision::Block => "block",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == s)
    }

    /// Whether this decision can stop the action (and so needs a
    /// pre-execution hook to mean anything).
    pub fn prevents(self) -> bool {
        matches!(self, Decision::Ask | Decision::Block)
    }
}

/// When a rule is evaluated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Before a tool runs: can prevent.
    #[default]
    Pre,
    /// After a tool ran (needs its output): can only observe, warn or guide.
    Post,
    /// When the user submits a prompt.
    Prompt,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Pre => "pre",
            Phase::Post => "post",
            Phase::Prompt => "prompt",
        }
    }
}

/// What happens when the hook can't decide normally (a crash, no usable
/// policy, the internal time budget running out).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    /// Allow, and record the error.
    Open,
    /// Deny with a message saying how to approve or pause.
    Closed,
}

/// Fail mode per decision type (`[fail]` in `rules.toml`). Defaults (D2):
/// observe, warn and guide fail open; ask and block fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailPolicy {
    #[serde(default = "open")]
    pub observe: FailMode,
    #[serde(default = "open")]
    pub warn: FailMode,
    #[serde(default = "open")]
    pub guide: FailMode,
    #[serde(default = "closed")]
    pub ask: FailMode,
    #[serde(default = "closed")]
    pub block: FailMode,
}

fn open() -> FailMode {
    FailMode::Open
}
fn closed() -> FailMode {
    FailMode::Closed
}

impl Default for FailPolicy {
    fn default() -> Self {
        Self {
            observe: FailMode::Open,
            warn: FailMode::Open,
            guide: FailMode::Open,
            ask: FailMode::Closed,
            block: FailMode::Closed,
        }
    }
}

impl FailPolicy {
    pub fn for_decision(&self, d: Decision) -> FailMode {
        match d {
            Decision::Observe => self.observe,
            Decision::Warn => self.warn,
            Decision::Guide => self.guide,
            Decision::Ask => self.ask,
            Decision::Block => self.block,
        }
    }
}

/// A rule's enforcement settings, after merging the rule and `[decisions]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RulePolicy {
    pub decision: Decision,
    pub phase: Phase,
    /// Shown to the user (and the agent, on `block` or a denied `ask`).
    pub message: String,
    /// Returned to the agent: what to do instead.
    pub guidance: String,
    /// Who asks for an `ask` (Phase C, C3).
    pub ask_via: AskVia,
}

/// Who asks the user when a rule asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskVia {
    /// The agent's own prompt where it has one, helmlock otherwise.
    #[default]
    Native,
    /// Always helmlock (`helmlock up`, the Approvals page,
    /// `helmlock approve`), even where the agent could prompt: answers are
    /// then signed and attributed.
    Helmlock,
    /// The team server (C8); until then, the same as `helmlock`.
    Team,
}

impl FailPolicy {
    /// Per decision, the stricter of the two (closed beats open): an org
    /// floor can't be loosened locally (C8a).
    pub fn stricter(self, other: FailPolicy) -> FailPolicy {
        let s = |a: FailMode, b: FailMode| {
            if a == FailMode::Closed || b == FailMode::Closed {
                FailMode::Closed
            } else {
                FailMode::Open
            }
        };
        FailPolicy {
            observe: s(self.observe, other.observe),
            warn: s(self.warn, other.warn),
            guide: s(self.guide, other.guide),
            ask: s(self.ask, other.ask),
            block: s(self.block, other.block),
        }
    }
}

/// One matched rule, as listed in a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedRule {
    pub id: String,
    pub decision: Decision,
    /// Where the decision came from: `builtin` or `user` (project, org and
    /// managed layers arrive in C8).
    pub layer: String,
}

/// The combined outcome for one action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub decision: Decision,
    /// Every matched rule, strictest first.
    pub rules: Vec<MatchedRule>,
    pub message: String,
    pub guidance: String,
}

/// Longest combined message or guidance returned to an agent.
pub const MAX_TEXT: usize = 2000;

fn cap(s: String) -> String {
    if s.chars().count() <= MAX_TEXT {
        return s;
    }
    let mut out: String = s.chars().take(MAX_TEXT).collect();
    out.push('…');
    out
}

/// Combine matched rules: the strictest decision wins
/// (`block > ask > guide > warn > observe`). Messages and guidance of the rules at the winning
/// level come first, then the rest, capped. `phase` drops decisions a phase
/// can't honor: after the fact, nothing can be prevented.
pub fn combine(matches: &[(String, RulePolicy, String)], phase: Phase) -> Verdict {
    let mut rules: Vec<(MatchedRule, &RulePolicy)> = matches
        .iter()
        .map(|(id, p, layer)| {
            let decision = if phase == Phase::Post && p.decision.prevents() {
                Decision::Guide
            } else {
                p.decision
            };
            (
                MatchedRule {
                    id: id.clone(),
                    decision,
                    layer: layer.clone(),
                },
                p,
            )
        })
        .collect();
    rules.sort_by(|a, b| {
        b.0.decision
            .cmp(&a.0.decision)
            .then_with(|| a.0.id.cmp(&b.0.id))
    });
    let decision = rules.first().map(|r| r.0.decision).unwrap_or_default();
    let join = |f: fn(&RulePolicy) -> &str| {
        let mut parts: Vec<&str> = Vec::new();
        for (_, p) in rules.iter().filter(|r| r.0.decision > Decision::Observe) {
            let t = f(p).trim();
            if !t.is_empty() && !parts.contains(&t) {
                parts.push(t);
            }
        }
        cap(parts.join(" "))
    };
    Verdict {
        decision,
        message: join(|p| &p.message),
        guidance: join(|p| &p.guidance),
        rules: rules.into_iter().map(|r| r.0).collect(),
    }
}

/// Spool format version of receipts (v1 lines are bare hook payloads).
pub const RECEIPT_VERSION: u64 = 2;

/// What the action was, in a receipt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_use_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub kind: String,
    /// A short, redacted description (the command, the path, the URL).
    pub summary: String,
}

/// The policy a decision was made under.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRef {
    pub fingerprint: String,
    /// `user`, `last_known_good` (the user's file was broken) or `builtin`.
    pub source: String,
    pub paused: bool,
    /// The organization's policy version in force (team mode, C8a).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_version: Option<u64>,
}

/// An Ed25519 signature over the receipt's canonical JSON without `sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptSig {
    pub key_id: String,
    pub ed25519: String,
}

/// The record a decision leaves in the spool (then the ledger and the
/// `decisions` table). `enforced: false` with phase `post` is "detected,
/// not prevented"; with `policy.paused` it's "would have … (paused)".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceipt {
    pub id: String,
    pub time: i64,
    pub agent: String,
    pub session: String,
    pub call: CallSummary,
    pub phase: Phase,
    /// The policy's decision (what would happen if enforced).
    pub decision: Decision,
    /// Whether the agent was actually told to stop or wait.
    pub enforced: bool,
    pub rules: Vec<MatchedRule>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub guidance: String,
    pub policy: PolicyRef,
    /// Set when the decision came from a fail mode, with the reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail: Option<FailInfo>,
    pub latency_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<ReceiptSig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailInfo {
    pub mode: FailMode,
    pub reason: String,
}

/// Something that matters for the integrity of enforcement: pause and
/// resume, a broken policy file, and (later) hooks removed or
/// self-protection triggered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReceipt {
    pub id: String,
    pub time: i64,
    /// `pause`, `resume`, `policy_fallback`, …
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    pub detail: String,
}

/// A typed spool line (`v: 2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Receipt {
    Decision(Box<DecisionReceipt>),
    Integrity(IntegrityReceipt),
    Approval(Box<ApprovalReceipt>),
}

/// One step in an approval's life (Phase C, C3): `requested` (the hook
/// asked), `answered` (a person answered), `used` (an approval let an
/// action through), `timed_out` (the hook stopped waiting and denied),
/// `refused` (no way to ask: helmlock isn't running, or too many pending).
/// Signed like `ask` and `block` decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    pub id: String,
    /// The approval request (`apr_…`); empty for `refused`.
    pub approval: String,
    pub time: i64,
    pub step: String,
    pub agent: String,
    pub session: String,
    /// The decision receipt that asked.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decision: String,
    /// The action, redacted and truncated.
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
    /// `approved` or `denied` (answered and used).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<crate::approval::Verdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<crate::approval::Scope>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub channel: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub answerer: String,
    /// From request to answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_ms: Option<i64>,
    #[serde(default)]
    pub suspicious: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<ReceiptSig>,
}

impl ApprovalReceipt {
    /// The canonical bytes the signature covers (the receipt without `sig`).
    pub fn signed_bytes(&self) -> Option<String> {
        let mut unsigned = self.clone();
        unsigned.sig = None;
        let v = serde_json::to_value(Receipt::Approval(Box::new(unsigned))).ok()?;
        crate::jcs::canonicalize(&v).ok()
    }
}

impl Receipt {
    /// The spool line: `{"v":2,"type":…,…}` and a newline.
    pub fn to_line(&self) -> Vec<u8> {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Value::Object(m) = &mut v {
            m.insert("v".into(), Value::from(RECEIPT_VERSION));
        }
        let mut line = serde_json::to_vec(&v).unwrap_or_default();
        line.push(b'\n');
        line
    }

    /// Parse a spool line, if it is a typed v2 receipt.
    pub fn from_line(bytes: &[u8]) -> Option<Self> {
        let v: Value = serde_json::from_slice(bytes).ok()?;
        if v.get("v")?.as_u64()? != RECEIPT_VERSION {
            return None;
        }
        serde_json::from_value(v).ok()
    }
}

impl DecisionReceipt {
    /// The canonical bytes a signature covers: the receipt without `sig`.
    pub fn signed_bytes(&self) -> Option<String> {
        let mut unsigned = self.clone();
        unsigned.sig = None;
        let v = serde_json::to_value(Receipt::Decision(Box::new(unsigned))).ok()?;
        crate::jcs::canonicalize(&v).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(d: Decision, msg: &str, guide: &str) -> RulePolicy {
        RulePolicy {
            decision: d,
            phase: Phase::Pre,
            message: msg.into(),
            guidance: guide.into(),
            ask_via: AskVia::Native,
        }
    }

    #[test]
    fn strictest_wins_and_texts_follow_it() {
        let m = vec![
            (
                "a.warn".to_owned(),
                p(Decision::Warn, "Careful.", "Check first."),
                "builtin".to_owned(),
            ),
            (
                "b.block".to_owned(),
                p(Decision::Block, "Blocked.", "Do X instead."),
                "user".to_owned(),
            ),
            (
                "c.observe".to_owned(),
                p(Decision::Observe, "Seen.", "Nothing."),
                "builtin".to_owned(),
            ),
        ];
        let v = combine(&m, Phase::Pre);
        assert_eq!(v.decision, Decision::Block);
        assert_eq!(
            v.rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["b.block", "a.warn", "c.observe"]
        );
        assert_eq!(v.message, "Blocked. Careful.");
        assert_eq!(v.guidance, "Do X instead. Check first.");
        assert_eq!(combine(&[], Phase::Pre).decision, Decision::Observe);
    }

    #[test]
    fn nothing_is_prevented_after_the_fact() {
        let m = vec![(
            "x".to_owned(),
            p(Decision::Block, "m", "g"),
            "user".to_owned(),
        )];
        assert_eq!(combine(&m, Phase::Post).decision, Decision::Guide);
    }

    #[test]
    fn order_parse_and_fail_defaults() {
        assert!(Decision::Block > Decision::Ask && Decision::Ask > Decision::Guide);
        assert!(Decision::Guide > Decision::Warn && Decision::Warn > Decision::Observe);
        for d in Decision::ALL {
            assert_eq!(Decision::parse(d.as_str()), Some(d));
        }
        let f = FailPolicy::default();
        assert_eq!(f.for_decision(Decision::Observe), FailMode::Open);
        assert_eq!(f.for_decision(Decision::Ask), FailMode::Closed);
        assert_eq!(f.for_decision(Decision::Block), FailMode::Closed);
    }

    #[test]
    fn receipts_round_trip_as_typed_lines() {
        let r = Receipt::Integrity(IntegrityReceipt {
            id: "int_1".into(),
            time: 5,
            kind: "pause".into(),
            agent: None,
            session: None,
            detail: "for 1h".into(),
        });
        let line = r.to_line();
        assert!(line.ends_with(b"\n"));
        let v: Value = serde_json::from_slice(&line).unwrap_or_default();
        assert_eq!(
            (v["v"].as_u64(), v["type"].as_str()),
            (Some(2), Some("integrity"))
        );
        assert_eq!(Receipt::from_line(&line), Some(r));
        assert_eq!(Receipt::from_line(br#"{"v":1,"payload":{}}"#), None);
    }
}
