//! The hook runtime (Phase C, C1a): `helmlock hook` reads an agent's hook
//! payload, spools it (as before), evaluates policy *before* the action,
//! replies in the agent's protocol, and writes a receipt.
//!
//! - **No daemon:** everything happens in the short-lived hook process.
//! - **Fast path:** when no rule above `observe` could apply to the event
//!   and nothing is paused, nothing is evaluated and nothing is written
//!   beyond the payload. With the default policy (everything observes),
//!   behavior is exactly as before Phase C.
//! - **Fail modes:** a crash, or the 2 s internal budget running out, ends
//!   in the configured fail mode for the strictest rule that could apply
//!   (by default: open for observe/warn/guide, closed for ask/block).
//! - **Receipts:** every decision above `observe` (and every fail-mode
//!   decision) is a typed line in the session spool, signed with the
//!   checkpoint key for `ask` and `block`, then chained by the importer.
//!
//! Only Claude Code's protocol is implemented so far (C1b adds Codex,
//! Cursor and Gemini CLI). See `docs/enforcement.md`.

pub mod agents;
pub mod approval;
pub mod claude;
pub mod context;
pub mod coverage;
pub mod pause;
pub mod protect;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use helmlock_core::policy::{
    CallSummary, Decision, DecisionReceipt, FailInfo, FailMode, IntegrityReceipt, Phase, PolicyRef,
    Receipt, ReceiptSig, Verdict,
};
use helmlock_core::risk::{RiskInput, RuleSet, Seen};
use helmlock_core::{Event, EventKind};

/// Spool file for integrity receipts that belong to no session.
pub const INTEGRITY_SPOOL: &str = "helmlock-integrity.jsonl";
/// Internal budget for a decision, far below every agent's hook timeout, so
/// a slow decision never turns into the agent's own fail-open timeout.
pub const BUDGET: Duration = Duration::from_secs(2);
/// Longest action summary kept in a receipt.
const SUMMARY_CHARS: usize = 300;

#[derive(Debug)]
pub enum HookError {
    Io(std::io::Error),
    Json(serde_json::Error),
    BadState(&'static str),
    Rules(String),
}

impl std::fmt::Display for HookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HookError::Io(e) => write!(f, "{e}"),
            HookError::Json(e) => write!(f, "{e}"),
            HookError::BadState(what) => write!(f, "the {what} file is unreadable or corrupt"),
            HookError::Rules(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HookError {}

impl From<std::io::Error> for HookError {
    fn from(e: std::io::Error) -> Self {
        HookError::Io(e)
    }
}
impl From<serde_json::Error> for HookError {
    fn from(e: serde_json::Error) -> Self {
        HookError::Json(e)
    }
}

/// `n` random bytes from the OS (canaries, C9).
pub fn random_bytes(n: usize) -> Result<Vec<u8>, HookError> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| HookError::Io(std::io::Error::other(e.to_string())))?;
    Ok(buf)
}

pub(crate) fn random_hex(bytes: usize) -> Result<String, HookError> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| HookError::Io(std::io::Error::other(e.to_string())))?;
    Ok(hex::encode(buf))
}

/// Append a receipt line to a spool file in `<root>/spool`.
pub(crate) fn append_receipt(root: &Path, file: &str, r: &Receipt) -> Result<(), HookError> {
    let spool = root.join("spool");
    if !spool.is_dir() {
        std::fs::create_dir_all(&spool)?;
        helmlock_store::paths::restrict_dir(&spool)?;
    }
    helmlock_ingest::hook::append_line(&spool, file, &r.to_line(), Instant::now() + BUDGET)?;
    Ok(())
}

/// Record an integrity event (`hook_installed`, `hook_removed`, …) in the
/// spool; the next import chains it in the ledger.
pub fn record_integrity(
    root: &Path,
    kind: &str,
    agent: Option<&str>,
    detail: String,
    now: i64,
) -> Result<(), HookError> {
    append_receipt(
        root,
        INTEGRITY_SPOOL,
        &Receipt::Integrity(IntegrityReceipt {
            id: format!("int_{}", random_hex(12)?),
            time: now,
            kind: kind.to_owned(),
            agent: agent.map(str::to_owned),
            session: None,
            detail,
        }),
    )
}

// ---- policy ------------------------------------------------------------------

/// The policy a decision is made under.
pub struct LoadedPolicy {
    pub rules: RuleSet,
    /// `user`, `last_known_good` or `builtin`.
    pub source: &'static str,
    /// Why the user's `rules.toml` wasn't used, if it wasn't.
    pub error: Option<String>,
    /// The organization's policy version in force (team mode, C8a).
    pub org_version: Option<u64>,
    /// Whether `helmlock pause` may suspend enforcement (the org can forbid it).
    pub allow_pause: bool,
}

/// The organization's signed policy (`org-policy.json`), cached by sync,
/// if its signature verifies with the key pinned at login (`team.json`).
/// A copy that doesn't verify is ignored and reported.
pub fn org_policy(root: &Path, now: i64) -> Option<helmlock_core::org_policy::OrgPolicy> {
    match helmlock_store::org::load(root) {
        Ok(doc) => doc,
        Err(why) => {
            let _ = record_integrity(
                root,
                "org_policy_invalid",
                None,
                format!("the cached organization policy was ignored: {why}"),
                now,
            );
            None
        }
    }
}

/// Load the policy from the data directory: the organization's (a floor,
/// C8a), the user's `rules.toml`, and canaries (C9). A broken `rules.toml`
/// never silently weakens enforcement: it falls back to the last policy
/// that compiled (`policy.lkg.toml`), then to the built-in rules, and the
/// fallback is reported once as an integrity receipt.
pub fn load_policy(root: &Path, now: i64) -> LoadedPolicy {
    load_policy_with(root, now, false)
}

/// [`load_policy`]; `quiet` (`policy test`) changes nothing on disk and
/// reports nothing, but layers the policy exactly as the hook does.
fn load_policy_with(root: &Path, now: i64, quiet: bool) -> LoadedPolicy {
    let org = if quiet {
        helmlock_store::org::load(root).ok().flatten()
    } else {
        org_policy(root, now)
    };
    let canaries = helmlock_store::canary::with_canaries(root, None).unwrap_or_default();
    let build = |user: Option<&str>| {
        let user = match user {
            Some(u) => Some(format!("{u}{canaries}")),
            None if canaries.is_empty() => None,
            None => Some(canaries.clone()),
        };
        RuleSet::load_layers(org.as_ref().map(|o| o.policy.as_str()), user.as_deref()).map(|r| {
            r.with_exemptions(
                org.as_ref()
                    .map(|o| o.exemptions.clone())
                    .unwrap_or_default(),
            )
        })
    };
    let done = |rules: RuleSet, source: &'static str, error: Option<String>| LoadedPolicy {
        rules,
        source,
        error,
        org_version: org.as_ref().map(|o| o.version),
        allow_pause: org.as_ref().is_none_or(|o| o.allow_pause)
            && helmlock_store::managed::current().allow_pause,
    };
    let user_path = root.join("rules.toml");
    let lkg_path = root.join("policy.lkg.toml");
    let error = match std::fs::read_to_string(&user_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match build(None) {
            Ok(rules) => return done(rules, "builtin", None),
            Err(e) => format!("the organization's policy: {e}"),
        },
        Err(e) => format!("rules.toml is unreadable: {e}"),
        Ok(text) => match build(Some(&text)) {
            Ok(rules) if quiet => return done(rules, "user", None),
            Ok(rules) => {
                // Keep a last-known-good copy (only rewritten when it changed).
                if std::fs::read_to_string(&lkg_path).ok().as_deref() != Some(text.as_str()) {
                    let tmp = root.join("policy.lkg.toml.tmp");
                    if std::fs::write(&tmp, &text).is_ok() {
                        let _ = std::fs::rename(&tmp, &lkg_path);
                    }
                }
                let _ = std::fs::remove_file(root.join("policy.error"));
                return done(rules, "user", None);
            }
            Err(e) => format!("rules.toml: {e}"),
        },
    };
    if !quiet {
        report_fallback(root, &error, now);
    }
    if let Some(rules) = std::fs::read_to_string(&lkg_path)
        .ok()
        .and_then(|t| build(Some(&t)).ok())
    {
        return done(rules, "last_known_good", Some(error));
    }
    let rules = build(None).unwrap_or_else(|_| builtin());
    done(rules, "builtin", Some(error))
}

fn builtin() -> RuleSet {
    // The built-in rules are compiled into the binary and tested to load.
    RuleSet::builtin().unwrap_or_else(|_| {
        RuleSet::load(Some("disable = []")).unwrap_or_else(|e| panic!("built-in rules: {e}"))
    })
}

/// Report each distinct policy error once, not on every hook call.
fn report_fallback(root: &Path, error: &str, now: i64) {
    let marker = root.join("policy.error");
    let digest = helmlock_core::ids::sha256_hex(error.as_bytes());
    if std::fs::read_to_string(&marker).ok().as_deref() != Some(digest.as_str()) {
        let _ = std::fs::write(&marker, &digest);
        if let Ok(id) = random_hex(12) {
            let _ = append_receipt(
                root,
                INTEGRITY_SPOOL,
                &Receipt::Integrity(IntegrityReceipt {
                    id: format!("int_{id}"),
                    time: now,
                    kind: "policy_fallback".into(),
                    agent: None,
                    session: None,
                    detail: error.to_owned(),
                }),
            );
        }
    }
}

// ---- deciding ----------------------------------------------------------------

/// The action a hook call is about, in agent-neutral terms.
#[derive(Debug, Clone)]
pub struct Action {
    pub agent: &'static str,
    pub session: String,
    pub phase: Phase,
    pub event: Event,
    pub project: Option<String>,
}

/// A hook that can't learn whether something is new answers "no": first-seen
/// conditions need session context, which arrives with C2.
struct NeverFirst;
impl Seen for NeverFirst {
    fn first_sighting(&mut self, _: &str, _: &str) -> bool {
        false
    }
}

/// Evaluate `action` under `rules` as the hook does: only rules above
/// `observe` (pure; no I/O).
pub fn evaluate(rules: &RuleSet, action: &Action) -> Verdict {
    evaluate_with(rules, action, false)
}

/// Evaluate with every matching rule (`all`), as `policy test` shows them,
/// or only the rules that decide something.
pub fn evaluate_with(rules: &RuleSet, action: &Action, all: bool) -> Verdict {
    evaluate_in(rules, action, all, None)
}

/// [`evaluate_with`] with the session's provenance (Phase C, C2), which
/// rules with `[rule.context]` need to match.
pub fn evaluate_in(
    rules: &RuleSet,
    action: &Action,
    all: bool,
    provenance: Option<&context::Provenance>,
) -> Verdict {
    evaluate_explained(rules, action, all, provenance).0
}

/// [`evaluate_in`], plus one sentence of why (Phase C, C3): the strictest
/// matched rule's title and explanation, built only from helmlock's own
/// facts (rule text and the session context), never from agent text.
pub fn evaluate_explained(
    rules: &RuleSet,
    action: &Action,
    all: bool,
    provenance: Option<&context::Provenance>,
) -> (Verdict, String) {
    let e = &action.event;
    let input = RiskInput {
        kind: e.kind,
        tool_name: e.tool_name.as_deref(),
        input: e.input.as_ref(),
        file_path: e.file.as_ref().map(|f| f.path.as_str()),
        output: e.output.as_ref().map(|o| o.preview.as_str()),
        project_path: action.project.as_deref(),
        secret_flow: provenance.and_then(|p| p.flow.as_ref()),
        inventory_changes: &[],
        context: provenance.map(|p| &p.view),
    };
    let tags = if all {
        rules.evaluate_phase(action.phase, &input, &mut NeverFirst)
    } else {
        rules.evaluate_enforcing(action.phase, &input, &mut NeverFirst)
    };
    let why = tags
        .iter()
        .max_by_key(|(_, p, _)| p.decision)
        .map(|(t, _, _)| {
            // Drop the evidence (the agent's own text is shown separately).
            let text = t
                .explanation
                .rfind(" Matched: `")
                .map_or(t.explanation.as_str(), |i| &t.explanation[..i]);
            let s = format!("{}: {text}", t.title);
            s.chars().take(600).collect::<String>()
        })
        .unwrap_or_default();
    // An org exemption (C8a) lifts its rule for this project until it expires;
    // the receipt names it.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let matches: Vec<(String, helmlock_core::policy::RulePolicy, String)> = tags
        .into_iter()
        .map(|(tag, mut p, layer)| {
            match rules.exemption(&tag.rule_id, action.project.as_deref(), now) {
                Some(e) => {
                    p.decision = Decision::Observe;
                    (tag.rule_id, p, format!("exemption {}", e.id))
                }
                None => (tag.rule_id, p, layer.to_owned()),
            }
        })
        .collect();
    (helmlock_core::policy::combine(&matches, action.phase), why)
}

/// What the hook decided, before it is rendered for an agent.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub verdict: Verdict,
    /// Whether the agent is told to stop or wait (false when paused, or for
    /// decisions that never stop anything).
    pub enforced: bool,
    pub paused: bool,
    pub fail: Option<FailInfo>,
}

impl Outcome {
    /// Nothing matched above observe.
    pub fn allowed(paused: bool) -> Self {
        Outcome {
            verdict: Verdict {
                decision: Decision::Observe,
                rules: Vec::new(),
                message: String::new(),
                guidance: String::new(),
            },
            enforced: false,
            paused,
            fail: None,
        }
    }
}

/// Decide, with fail modes: run `eval` within [`BUDGET`]; if it panics or
/// runs out of time, apply the configured fail mode for the strictest rule
/// that could apply to this action.
pub fn decide_with(
    rules: &RuleSet,
    action: &Action,
    paused: bool,
    eval: impl FnOnce() -> Verdict + Send + 'static,
) -> Outcome {
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("helmlock-decide".into())
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(eval));
            let _ = tx.send(r);
        });
    let result = match spawned {
        Ok(_) => rx
            .recv_timeout(BUDGET)
            .map_err(|_| "the decision ran out of time".to_owned()),
        Err(e) => Err(format!("couldn't start the decision: {e}")),
    }
    .and_then(|r| r.map_err(|_| "the decision crashed".to_owned()));
    match result {
        Ok(verdict) => {
            let enforced = verdict.decision.prevents() && !paused;
            Outcome {
                verdict,
                enforced,
                paused,
                fail: None,
            }
        }
        Err(reason) => fail_outcome(rules, action, paused, reason),
    }
}

fn fail_outcome(rules: &RuleSet, action: &Action, paused: bool, reason: String) -> Outcome {
    let e = &action.event;
    let strictest = rules.strictest_for(action.phase, e.kind, e.tool_name.as_deref());
    let mode = rules.fail_policy().for_decision(strictest);
    let closed = mode == FailMode::Closed && strictest.prevents() && !paused;
    let message = if closed {
        format!(
            "helmlock couldn't check this action ({reason}), and your policy fails closed for {} rules. Run `helmlock doctor`, or ask the user to run `helmlock pause` to suspend enforcement.",
            strictest.as_str()
        )
    } else {
        String::new()
    };
    Outcome {
        verdict: Verdict {
            decision: if closed {
                Decision::Block
            } else {
                Decision::Observe
            },
            rules: Vec::new(),
            message,
            guidance: String::new(),
        },
        enforced: closed,
        paused,
        fail: Some(FailInfo { mode, reason }),
    }
}

/// A short, redacted description of the action for receipts.
pub fn summarize(e: &Event) -> String {
    let s = |k: &str| {
        e.input
            .as_ref()
            .and_then(|i| i.get(k))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let raw = match e.kind {
        EventKind::ShellCommand => s("command"),
        _ => None,
    }
    .or_else(|| e.file.as_ref().map(|f| f.path.clone()))
    .or_else(|| s("url"))
    .or_else(|| e.text.clone())
    .or_else(|| e.tool_name.clone())
    .unwrap_or_default();
    let red = helmlock_core::redact::redact(&raw).into_owned();
    let mut out: String = red
        .chars()
        .filter(|c| !c.is_control())
        .take(SUMMARY_CHARS)
        .collect();
    if red.chars().count() > SUMMARY_CHARS {
        out.push('…');
    }
    out
}

/// Build the receipt for an outcome, signed for `ask` and `block`. `policy`
/// names the policy in force; its `paused` is taken from the outcome.
pub fn receipt(
    root: Option<&Path>,
    action: &Action,
    outcome: &Outcome,
    policy: PolicyRef,
    now: i64,
    started: Instant,
) -> Result<DecisionReceipt, HookError> {
    let e = &action.event;
    let mut r = DecisionReceipt {
        id: format!("dec_{}", random_hex(12)?),
        time: now,
        agent: action.agent.to_owned(),
        session: action.session.clone(),
        call: CallSummary {
            tool_use_id: e.tool_use_id.clone(),
            tool: e.tool_name.clone(),
            kind: e.kind.as_str().to_owned(),
            summary: summarize(e),
        },
        phase: action.phase,
        decision: outcome.verdict.decision,
        enforced: outcome.enforced,
        rules: outcome.verdict.rules.clone(),
        message: outcome.verdict.message.clone(),
        guidance: outcome.verdict.guidance.clone(),
        policy: PolicyRef {
            paused: outcome.paused,
            ..policy
        },
        fail: outcome.fail.clone(),
        latency_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        sig: None,
    };
    if r.decision.prevents()
        && let Some(key) = root.and_then(|d| {
            helmlock_store::ledger::read_signing_key(
                &helmlock_store::DataDir::at(d).signing_key_path(),
            )
        })
        && let Some(bytes) = r.signed_bytes()
    {
        use ed25519_dalek::Signer;
        r.sig = Some(ReceiptSig {
            key_id: helmlock_core::ledger::key_id(&key.verifying_key()),
            ed25519: hex::encode(key.sign(bytes.as_bytes()).to_bytes()),
        });
    }
    Ok(r)
}

/// What the `helmlock hook` process should print and exit with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    pub stdout: Vec<u8>,
    /// Read by agents that take a deny reason from stderr (exit code 2).
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Run one hook call end to end: spool the payload (as before Phase C),
/// decide, write the receipt, and return the agent's reply. `root` is the
/// data directory; without one, the payload is still answered (built-in
/// rules, which only observe) but nothing is recorded.
pub fn run(root: Option<&Path>, payload: &[u8], now: i64, started: Instant) -> Reply {
    run_for(
        agents::AgentKind::ClaudeCode,
        &|k| std::env::var(k).ok(),
        root,
        payload,
        now,
        started,
    )
}

/// `<agent>-<session>.jsonl` for agents other than Claude Code (whose spool
/// files keep their pre-Phase C name), with unsafe characters replaced.
/// The spool file of an agent's session, by the agent's name (for receipts
/// written outside the hook, such as an approval's answer).
pub fn agent_spool_name(agent: &str, session: &str) -> String {
    match agents::AgentKind::parse(agent) {
        Some(agents::AgentKind::ClaudeCode) | None => helmlock_ingest::hook::spool_file_name(
            serde_json::json!({ "session_id": session })
                .to_string()
                .as_bytes(),
        ),
        Some(other) => agent_spool_file(other, session),
    }
}

fn agent_spool_file(agent: agents::AgentKind, session: &str) -> String {
    let safe: String = session
        .chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "{}-{}.jsonl",
        agent.as_str(),
        if safe.is_empty() { "unknown" } else { &safe }
    )
}

/// [`run`] for a hook installed for `installed`. The real caller is
/// identified first (several agents run Claude Code's hooks); a caller
/// without a protocol is recorded under its own name and never enforced.
#[allow(clippy::too_many_arguments)]
pub fn run_for(
    installed: agents::AgentKind,
    env: &dyn Fn(&str) -> Option<String>,
    root: Option<&Path>,
    payload: &[u8],
    now: i64,
    started: Instant,
) -> Reply {
    run_limited(installed, env, root, payload, now, started, None)
}

/// Time kept back from the agent's limit on the pre-tool hook: process
/// start, the reply, and the agent's own overhead.
pub const TIME_LIMIT_MARGIN: std::time::Duration = std::time::Duration::from_secs(2);

/// [`run_for`] for a hook the agent gives `time_limit` to finish (the
/// pre-tool timeout `helmlock install` wrote). An approval never waits past
/// it: most agents kill a hook at its timeout and then let the action run.
#[allow(clippy::too_many_arguments)]
pub fn run_limited(
    installed: agents::AgentKind,
    env: &dyn Fn(&str) -> Option<String>,
    root: Option<&Path>,
    payload: &[u8],
    now: i64,
    started: Instant,
    time_limit: Option<std::time::Duration>,
) -> Reply {
    use agents::AgentKind;
    let wait_until = time_limit.map(|t| started + t.saturating_sub(TIME_LIMIT_MARGIN));
    let deadline = started + helmlock_ingest::hook::DEADLINE;
    let value: serde_json::Value =
        serde_json::from_slice(payload).unwrap_or(serde_json::Value::Null);
    let agent = agents::identify(installed, &value, env);
    let mut spool_line = helmlock_ingest::hook::spool_line(payload, now);
    let spool_file = if agent == AgentKind::ClaudeCode {
        helmlock_ingest::hook::spool_file_name(payload)
    } else {
        // Tag the line, so the importer never reads it as Claude Code's.
        if let Ok(serde_json::Value::Object(mut m)) =
            serde_json::from_slice::<serde_json::Value>(&spool_line)
        {
            m.insert("agent".into(), serde_json::json!(agent.as_str()));
            spool_line = serde_json::to_vec(&m).unwrap_or_default();
            spool_line.push(b'\n');
        }
        let session = ["session_id", "conversation_id"]
            .iter()
            .find_map(|k| value.get(*k).and_then(serde_json::Value::as_str))
            .unwrap_or("");
        agent_spool_file(agent, session)
    };
    // The spool's length before this call's own line: session context
    // (C2) covers what happened before the action.
    let upto = root
        .and_then(|r| std::fs::metadata(r.join("spool").join(&spool_file)).ok())
        .map_or(0, |m| m.len());
    // Spool first: a crash below still leaves the record.
    if let Some(root) = root {
        let spool = root.join("spool");
        let ready = spool.is_dir()
            || (std::fs::create_dir_all(&spool).is_ok()
                // Only when created: on Windows this spawns `icacls`, far too
                // slow to run on every tool call.
                && helmlock_store::paths::restrict_dir(&spool).is_ok());
        if ready {
            let _ = helmlock_ingest::hook::append_line(&spool, &spool_file, &spool_line, deadline);
        }
    }
    if !agent.enforces() {
        return Reply::default();
    }
    let action = match agent {
        AgentKind::ClaudeCode | AgentKind::Copilot => claude::action(&spool_line),
        other => agents::action(other, &value, now),
    };
    let Some(action) = action else {
        return agents::nothing_to_decide(agent, &value);
    };
    let policy = match root {
        Some(r) => load_policy(r, now),
        None => LoadedPolicy {
            rules: builtin(),
            source: "builtin",
            error: None,
            org_version: None,
            allow_pause: true,
        },
    };
    // The organization can forbid pausing (C8a).
    let paused = policy.allow_pause && root.and_then(|r| pause::active(r, now)).is_some();
    // Self-protection first: compiled in, no policy layer or pause lifts it.
    if let Some(root) = root
        && let Some(outcome) = protect::check(&action, root, env, paused)
    {
        let fingerprint = policy.rules.fingerprint().to_owned();
        if let Ok(r) = receipt(
            Some(root),
            &action,
            &outcome,
            PolicyRef {
                fingerprint,
                source: policy.source.to_owned(),
                paused,
                org_version: policy.org_version,
            },
            now,
            started,
        ) {
            let _ = append_receipt(root, &spool_file, &Receipt::Decision(Box::new(r)));
        }
        return render(agent, &action, &outcome, payload, &value);
    }
    // A call the agent asked the user about finished: record the answer.
    if action.phase == Phase::Post
        && let Some(root) = root
    {
        let failed = value
            .get("hook_event_name")
            .and_then(serde_json::Value::as_str)
            == Some("PostToolUseFailure");
        approval::native_outcome(root, &action, &spool_file, failed, now);
    }
    let e = &action.event;
    // Fast path: nothing above observe could apply, and nothing to report.
    if policy
        .rules
        .strictest_for(action.phase, e.kind, e.tool_name.as_deref())
        == Decision::Observe
    {
        return render(agent, &action, &Outcome::allowed(paused), payload, &value);
    }
    let fingerprint = policy.rules.fingerprint().to_owned();
    let source = policy.source;
    let org_version = policy.org_version;
    let rules = std::sync::Arc::new(policy.rules);
    let (r2, a2) = (rules.clone(), action.clone());
    // Provenance rules (C2) need the session's context, folded inside the
    // decision budget; variables are resolved first (the environment
    // lookup isn't `Send`).
    let job = root.filter(|_| rules.needs_context(action.phase)).map(|r| {
        (
            r.to_path_buf(),
            spool_file.clone(),
            agent,
            context::resolve_vars(&action, env),
        )
    });
    let why_slot = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let why_out = why_slot.clone();
    let outcome = decide_with(&rules, &action, paused, move || {
        let provenance = job.map(|(root, file, agent, vars)| {
            context::provenance(&root, &file, agent, upto, &a2, &vars, now)
        });
        let (verdict, why) = evaluate_explained(&r2, &a2, false, provenance.as_ref());
        if let Ok(mut w) = why_out.lock() {
            *w = why;
        }
        verdict
    });
    let mut decision = None;
    if (outcome.verdict.decision > Decision::Observe || outcome.fail.is_some())
        && let Some(root) = root
        && let Ok(r) = receipt(
            Some(root),
            &action,
            &outcome,
            PolicyRef {
                fingerprint,
                source: source.to_owned(),
                paused,
                org_version,
            },
            now,
            started,
        )
    {
        decision = Some((r.id.clone(), r.call.summary.clone()));
        let _ = append_receipt(root, &spool_file, &Receipt::Decision(Box::new(r)));
    }
    // An enforced ask (Phase C, C3): ask a person through helmlock unless
    // the agent prompts itself.
    if outcome.enforced
        && outcome.verdict.decision == Decision::Ask
        && action.phase == Phase::Pre
        && let Some(root) = root
    {
        let why = why_slot.lock().map(|w| w.clone()).unwrap_or_default();
        let (decision_id, summary) = decision.unwrap_or_default();
        let ask = approval::Ask {
            action: &action,
            spool_file: &spool_file,
            decision_id: &decision_id,
            rules: outcome.verdict.rules.iter().map(|r| r.id.clone()).collect(),
            summary,
            why,
            native: rules.ask_via(
                &outcome
                    .verdict
                    .rules
                    .iter()
                    .map(|r| r.id.clone())
                    .collect::<Vec<_>>(),
            ) == helmlock_core::policy::AskVia::Native
                && agents::native_ask(agent, &value, payload),
            team: rules.ask_via(
                &outcome
                    .verdict
                    .rules
                    .iter()
                    .map(|r| r.id.clone())
                    .collect::<Vec<_>>(),
            ) == helmlock_core::policy::AskVia::Team
                && helmlock_store::org::pinned_key(root).is_some(),
            settings: rules.approvals(),
            wait_until,
        };
        let resolved = match approval::decide(root, &ask, now) {
            approval::Flow::Native => {
                approval::native_asked(root, &ask, now);
                outcome
            }
            approval::Flow::Allow(note) => Outcome {
                verdict: Verdict {
                    decision: Decision::Warn,
                    rules: outcome.verdict.rules.clone(),
                    message: note,
                    guidance: String::new(),
                },
                enforced: false,
                paused,
                fail: None,
            },
            approval::Flow::Deny(reason) => Outcome {
                verdict: Verdict {
                    decision: Decision::Block,
                    rules: outcome.verdict.rules.clone(),
                    message: outcome.verdict.message.clone(),
                    guidance: reason,
                },
                enforced: true,
                paused,
                fail: None,
            },
        };
        return render(agent, &action, &resolved, payload, &value);
    }
    render(agent, &action, &outcome, payload, &value)
}

fn render(
    agent: agents::AgentKind,
    action: &Action,
    outcome: &Outcome,
    payload: &[u8],
    value: &serde_json::Value,
) -> Reply {
    match agent {
        agents::AgentKind::ClaudeCode | agents::AgentKind::Copilot => {
            claude::render(action, outcome, payload)
        }
        other => agents::render(other, action, outcome, value),
    }
}

/// For `helmlock policy test`: decide `payload` without spooling or
/// recording anything. Returns the action, the outcome and the reply.
pub fn simulate(
    root: Option<&Path>,
    payload: &[u8],
    now: i64,
) -> Option<(Action, Outcome, Reply, &'static str)> {
    let line = helmlock_ingest::hook::spool_line(payload, now);
    let action = claude::action(&line)?;
    let policy = match root {
        Some(r) => load_policy_with(r, now, true),
        None => LoadedPolicy {
            rules: builtin(),
            source: "builtin",
            error: None,
            org_version: None,
            allow_pause: true,
        },
    };
    let paused = root.and_then(|r| pause::active(r, now)).is_some();
    let verdict = evaluate_with(&policy.rules, &action, true);
    let outcome = Outcome {
        enforced: verdict.decision.prevents() && !paused,
        verdict,
        paused,
        fail: None,
    };
    let reply = claude::render(&action, &outcome, payload);
    Some((action, outcome, reply, policy.source))
}

/// The spool directory of a data dir (for tests and tools).
pub fn spool_dir(root: &Path) -> PathBuf {
    root.join("spool")
}
