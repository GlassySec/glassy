//! Approvals in the hook (Phase C, C3): when a rule asks and the agent
//! can't (or won't) prompt, ask a person through helmlock and wait.
//!
//! Files, all in the protected data directory:
//! - `approvals/<id>.request.json`: what is asked, MAC'd;
//! - `approvals/<id>.answer.json`: the answer, MAC'd by whoever collected
//!   it (`helmlock approve`, later the UI);
//! - `approvals/<id>.used`: a `once` approval was used;
//! - `state/up.json`: `helmlock up`'s heartbeat (somebody can be asked).
//!
//! The flow for one action:
//! 1. An earlier approval that covers it (a `session` or `window` grant, or
//!    an unused `once` approval of the same action, given after the hook
//!    stopped waiting) lets it through. A recent denial of the same action
//!    stops it.
//! 2. If the agent prompts natively, it asks the user itself.
//! 3. If nobody can be asked (`helmlock up` isn't running), deny and say
//!    how to approve next time.
//! 4. Otherwise create (or reuse) a request and wait up to the inline wait.
//!    No answer by then: deny, and tell the agent to explain and stop; the
//!    request stays open, so an approval that comes later lets a retry of
//!    the same action through.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use helmlock_core::approval::{Answer, Request, Scope, Settings, Verdict, action_key};
use helmlock_core::policy::{ApprovalReceipt, Receipt, ReceiptSig};

use crate::{Action, HookError, random_hex};

const DIR: &str = "approvals";
const HEARTBEAT: &str = "up.json";
/// A heartbeat older than this means `helmlock up` isn't running.
pub const HEARTBEAT_FRESH_MS: i64 = 30_000;
/// How often the hook looks for an answer.
const POLL: Duration = Duration::from_millis(100);

fn dir(root: &Path) -> PathBuf {
    root.join(DIR)
}

fn request_path(root: &Path, id: &str) -> PathBuf {
    dir(root).join(format!("{id}.request.json"))
}

fn answer_path(root: &Path, id: &str) -> PathBuf {
    dir(root).join(format!("{id}.answer.json"))
}

fn used_path(root: &Path, id: &str) -> PathBuf {
    dir(root).join(format!("{id}.used"))
}

/// The approval MAC key (`keys/approval.key`).
pub fn key(root: &Path, create: bool) -> Result<Option<[u8; 32]>, HookError> {
    crate::pause::private_key(root, "approval.key", create)
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix("apr_")
        .is_some_and(|h| !h.is_empty() && h.len() <= 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
}

// ---- `helmlock up`'s heartbeat -------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
struct Heartbeat {
    pid: u32,
    at: i64,
}

/// Written by `helmlock up` every few seconds while it runs.
pub fn write_heartbeat(root: &Path, now: i64) -> std::io::Result<()> {
    let state = root.join("state");
    std::fs::create_dir_all(&state)?;
    let tmp = state.join(format!("{HEARTBEAT}.tmp"));
    std::fs::write(
        &tmp,
        serde_json::to_vec(&Heartbeat {
            pid: std::process::id(),
            at: now,
        })?,
    )?;
    std::fs::rename(&tmp, state.join(HEARTBEAT))
}

/// Removed by `helmlock up` when it stops.
pub fn clear_heartbeat(root: &Path) {
    let _ = std::fs::remove_file(root.join("state").join(HEARTBEAT));
}

/// Whether `helmlock up` is running (so a person can be asked).
pub fn up_running(root: &Path, now: i64) -> bool {
    std::fs::read(root.join("state").join(HEARTBEAT))
        .ok()
        .and_then(|b| serde_json::from_slice::<Heartbeat>(&b).ok())
        .is_some_and(|h| now.saturating_sub(h.at) < HEARTBEAT_FRESH_MS)
}

// ---- requests and answers ------------------------------------------------------

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or(std::io::ErrorKind::NotFound)?;
    if !parent.is_dir() {
        std::fs::create_dir_all(parent)?;
        let _ = helmlock_store::paths::restrict_dir(parent);
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// A request, if its MAC verifies.
pub fn load_request(root: &Path, id: &str, key: &[u8]) -> Option<Request> {
    if !valid_id(id) {
        return None;
    }
    std::fs::read(request_path(root, id))
        .ok()
        .and_then(|b| serde_json::from_slice::<Request>(&b).ok())
        .filter(|r| r.id == id && r.verify(key))
}

/// The answer to a request, if there is one and its MAC verifies.
pub fn load_answer(root: &Path, id: &str, key: &[u8]) -> Option<Answer> {
    if !valid_id(id) {
        return None;
    }
    std::fs::read(answer_path(root, id))
        .ok()
        .and_then(|b| serde_json::from_slice::<Answer>(&b).ok())
        .filter(|a| a.id == id && a.verify(key))
        .filter(|a| team_answer_ok(root, id, key, a))
}

/// A `team` request's answer counts only with the team server's signature,
/// checked against the key pinned at login and the request it answers
/// (C8b). Local answers (`helmlock approve`, the local page) can't answer one.
fn team_answer_ok(root: &Path, id: &str, key: &[u8], a: &Answer) -> bool {
    let Some(r) = load_request(root, id, key) else {
        return false;
    };
    if r.via != "team" {
        return true;
    }
    let Some(t) = a.team.as_ref() else {
        return false;
    };
    helmlock_store::org::pinned_key(root).is_some_and(|k| t.verify_for(&k, &r))
        && t.verdict == a.verdict
        && t.scope == a.scope
        && t.until == a.until
}

fn used(root: &Path, id: &str) -> bool {
    used_path(root, id).exists()
}

/// Every request with a valid MAC, newest first, with its answer and
/// whether a `once` approval was used.
pub fn list(root: &Path, key: &[u8]) -> Vec<(Request, Option<Answer>, bool)> {
    let mut out: Vec<(Request, Option<Answer>, bool)> = std::fs::read_dir(dir(root))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(".request.json")?.to_owned();
            let r = load_request(root, &id, key)?;
            let a = load_answer(root, &id, key);
            Some((r, a, used(root, &id)))
        })
        .collect();
    out.sort_by_key(|(r, _, _)| std::cmp::Reverse(r.created));
    out
}

/// Requests still waiting for a local answer (team requests wait for the
/// team: see [`pending_team`]).
pub fn pending(root: &Path, key: &[u8], now: i64) -> Vec<Request> {
    list(root, key)
        .into_iter()
        .filter(|(r, a, _)| a.is_none() && now < r.expires && r.via != "team")
        .map(|(r, _, _)| r)
        .collect()
}

/// Team requests still waiting, for `helmlock up` to forward (C8b).
pub fn pending_team(root: &Path, key: &[u8], now: i64) -> Vec<Request> {
    list(root, key)
        .into_iter()
        .filter(|(r, a, _)| a.is_none() && now < r.expires && r.via == "team")
        .map(|(r, _, _)| r)
        .collect()
}

/// Record the team server's signed answer to a team request (C8b), after
/// checking it against the pinned key and the request. Written by
/// `helmlock up`; the hook re-checks the signature when it reads it.
pub fn record_team_answer(
    root: &Path,
    team: helmlock_core::approval::TeamAnswer,
    now: i64,
) -> Result<Answer, HookError> {
    let key = key(root, false)?.ok_or(HookError::BadState("approval key"))?;
    let request =
        load_request(root, &team.id, &key).ok_or(HookError::BadState("unknown request"))?;
    let pinned = helmlock_store::org::pinned_key(root)
        .ok_or(HookError::BadState("no team policy key is pinned"))?;
    if request.via != "team" || !team.verify_for(&pinned, &request) {
        return Err(HookError::BadState(
            "the team answer isn't signed by the pinned key for this request",
        ));
    }
    if load_answer(root, &team.id, &key).is_some() {
        return Err(HookError::BadState("the request was already answered"));
    }
    let mut a = Answer {
        id: team.id.clone(),
        verdict: team.verdict,
        scope: team.scope,
        until: team.until,
        channel: "team".into(),
        answerer: team.approver.clone(),
        answered_at: team.answered_at,
        suspicious: false,
        team: Some(team),
        mac: String::new(),
    };
    a.sign(&key);
    write_atomic(&answer_path(root, &a.id), &serde_json::to_vec(&a)?)?;
    let receipt = ApprovalReceipt {
        verdict: Some(a.verdict),
        scope: Some(a.scope),
        channel: "team".into(),
        answerer: a.answerer.clone(),
        answer_ms: Some(now.saturating_sub(request.created)),
        ..receipt_for(&request, "answered", now)?
    };
    record(
        root,
        &crate::agent_spool_name(&request.agent, &request.session),
        receipt,
    );
    Ok(a)
}

/// Record a person's answer (from `helmlock approve`, later the UI), and
/// its receipt. Refuses a request that is unknown, expired or answered.
#[allow(clippy::too_many_arguments)]
pub fn answer(
    root: &Path,
    id: &str,
    verdict: Verdict,
    scope: Scope,
    until: Option<i64>,
    channel: &str,
    answerer: &str,
    shown_at: i64,
    now: i64,
) -> Result<Answer, HookError> {
    let key = key(root, false)?.ok_or(HookError::BadState("approval key"))?;
    let request = load_request(root, id, &key).ok_or(HookError::BadState("unknown request"))?;
    if request.via == "team" {
        return Err(HookError::BadState(
            "your team answers this request on the team server",
        ));
    }
    if now >= request.expires {
        return Err(HookError::BadState("the request expired"));
    }
    if load_answer(root, id, &key).is_some() {
        return Err(HookError::BadState("the request was already answered"));
    }
    let mut a = Answer {
        id: id.to_owned(),
        verdict,
        scope,
        until: (scope == Scope::Window).then_some(until).flatten(),
        channel: channel.to_owned(),
        answerer: answerer.to_owned(),
        answered_at: now,
        // A person needs time to read what they approve.
        suspicious: now.saturating_sub(shown_at) < 2_000,
        team: None,
        mac: String::new(),
    };
    if a.scope == Scope::Window && a.until.is_none() {
        return Err(HookError::BadState("a window grant needs an end time"));
    }
    a.sign(&key);
    write_atomic(&answer_path(root, id), &serde_json::to_vec(&a)?)?;
    let receipt = ApprovalReceipt {
        verdict: Some(verdict),
        scope: Some(scope),
        channel: channel.to_owned(),
        answerer: answerer.to_owned(),
        answer_ms: Some(now.saturating_sub(request.created)),
        suspicious: a.suspicious,
        ..receipt_for(&request, "answered", now)?
    };
    record(
        root,
        &crate::agent_spool_name(&request.agent, &request.session),
        receipt,
    );
    Ok(a)
}

fn receipt_for(r: &Request, step: &str, now: i64) -> Result<ApprovalReceipt, HookError> {
    Ok(ApprovalReceipt {
        id: format!("rcp_{}", random_hex(12)?),
        approval: r.id.clone(),
        time: now,
        step: step.to_owned(),
        agent: r.agent.clone(),
        session: r.session.clone(),
        decision: r.decision_id.clone(),
        summary: r.summary.clone(),
        why: r.why.clone(),
        verdict: None,
        scope: None,
        channel: String::new(),
        answerer: String::new(),
        answer_ms: None,
        suspicious: false,
        sig: None,
    })
}

/// Sign (with the ledger's checkpoint key, once it exists) and append.
fn record(root: &Path, spool_file: &str, mut r: ApprovalReceipt) {
    if let Some(key) = helmlock_store::ledger::read_signing_key(
        &helmlock_store::DataDir::at(root.to_path_buf()).signing_key_path(),
    ) && let Some(bytes) = r.signed_bytes()
    {
        use ed25519_dalek::Signer;
        r.sig = Some(ReceiptSig {
            key_id: helmlock_core::ledger::key_id(&key.verifying_key()),
            ed25519: hex::encode(key.sign(bytes.as_bytes()).to_bytes()),
        });
    }
    let _ = crate::append_receipt(root, spool_file, &Receipt::Approval(Box::new(r)));
}

// ---- the hook's side -----------------------------------------------------------

/// What the approval flow decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flow {
    /// Let the action through, with a note for the user.
    Allow(String),
    /// Stop it, with this reason for the agent.
    Deny(String),
    /// The agent asks the user itself (native prompt).
    Native,
}

/// The parts of a decision the flow needs.
pub struct Ask<'a> {
    pub action: &'a Action,
    pub spool_file: &'a str,
    pub decision_id: &'a str,
    pub rules: Vec<String>,
    pub summary: String,
    pub why: String,
    /// The agent will show its own prompt.
    pub native: bool,
    /// Only the team server can answer (`ask_via = "team"`, logged in).
    pub team: bool,
    pub settings: Settings,
    /// The latest moment the hook may still be waiting: inside the time
    /// limit the agent gives the hook, so the agent never kills it mid-wait
    /// (which most agents treat as "allow"). `None`: no limit known.
    pub wait_until: Option<Instant>,
}

fn allow_note(a: &Answer) -> String {
    format!(
        "Approved by {} through helmlock ({}, {}).",
        if a.answerer.is_empty() {
            "the user"
        } else {
            &a.answerer
        },
        a.channel,
        a.scope.as_str()
    )
}

/// Run the approval flow for an action a rule asks about.
pub fn decide(root: &Path, ask: &Ask<'_>, now: i64) -> Flow {
    let e = &ask.action.event;
    let akey = action_key(e.kind, e.tool_name.as_deref(), e.input.as_ref());
    let session = ask.action.session.as_str();
    let Ok(Some(key)) = key(root, true) else {
        return Flow::Deny(
            "This needs the user's approval, and helmlock couldn't read its approval key. Ask the user to run `helmlock doctor`."
                .into(),
        );
    };
    // 1. Earlier answers about the same action.
    let all = list(root, &key);
    for (r, a, was_used) in &all {
        let Some(a) = a else { continue };
        if a.covers(r, session, &akey, now) && !(a.scope == Scope::Once && *was_used) {
            if a.scope == Scope::Once {
                let _ = write_atomic(&used_path(root, &r.id), b"");
            }
            if let Ok(rc) = receipt_for(r, "used", now) {
                record(
                    root,
                    ask.spool_file,
                    ApprovalReceipt {
                        verdict: Some(Verdict::Approved),
                        scope: Some(a.scope),
                        channel: a.channel.clone(),
                        answerer: a.answerer.clone(),
                        session: session.to_owned(),
                        ..rc
                    },
                );
            }
            return Flow::Allow(allow_note(a));
        }
        if a.verdict == Verdict::Denied
            && r.session == session
            && r.action_key == akey
            && now < r.expires
        {
            return Flow::Deny(format!(
                "The user denied this action (approval {}). Don't retry it; ask the user what to do instead.",
                r.id
            ));
        }
    }
    // 2. The agent's own prompt.
    if ask.native {
        return Flow::Native;
    }
    let refuse = |why: &str| -> Flow {
        if let Ok(id) = random_hex(12) {
            record(
                root,
                ask.spool_file,
                ApprovalReceipt {
                    id: format!("rcp_{id}"),
                    approval: String::new(),
                    time: now,
                    step: "refused".into(),
                    agent: ask.action.agent.to_owned(),
                    session: session.to_owned(),
                    decision: ask.decision_id.to_owned(),
                    summary: ask.summary.clone(),
                    why: ask.why.clone(),
                    verdict: None,
                    scope: None,
                    channel: String::new(),
                    answerer: String::new(),
                    answer_ms: None,
                    suspicious: false,
                    sig: None,
                },
            );
        }
        Flow::Deny(why.to_owned())
    };
    // 3. Nobody to ask.
    if !up_running(root, now) {
        return refuse(
            "This needs the user's approval, and helmlock isn't running to ask for it. Tell the user what you need and why, and ask them to start `helmlock up`; then retry the same action.",
        );
    }
    // 4. Ask: reuse an open request for the same action, within limits.
    let open: Vec<&Request> = all
        .iter()
        .filter(|(r, a, _)| a.is_none() && now < r.expires && r.session == session)
        .map(|(r, _, _)| r)
        .collect();
    let request = match open.iter().find(|r| r.action_key == akey) {
        Some(r) => (*r).clone(),
        None if open.len() >= ask.settings.max_pending_per_session => {
            return refuse(
                "Too many approval requests are waiting in this session. Tell the user what you need, then wait for them.",
            );
        }
        None => match create(root, ask, &akey, &key, now) {
            Ok(r) => r,
            Err(_) => {
                return refuse(
                    "This needs the user's approval, and helmlock couldn't record the request. Ask the user to run `helmlock doctor`.",
                );
            }
        },
    };
    // Wait inline for an answer, but never past the hook's own time limit:
    // an agent that kills the hook mid-wait usually lets the action run.
    let wanted = Instant::now() + Duration::from_secs(ask.settings.inline_wait_secs);
    let until = ask.wait_until.map_or(wanted, |w| w.min(wanted));
    let cut_short = until < wanted;
    loop {
        if let Some(a) = load_answer(root, &request.id, &key) {
            let mut rc = match receipt_for(&request, "used", now_ms()) {
                Ok(rc) => rc,
                Err(_) => break,
            };
            rc.verdict = Some(a.verdict);
            rc.scope = Some(a.scope);
            rc.channel = a.channel.clone();
            rc.answerer = a.answerer.clone();
            return match a.verdict {
                Verdict::Approved => {
                    if a.scope == Scope::Once {
                        let _ = write_atomic(&used_path(root, &request.id), b"");
                    }
                    record(root, ask.spool_file, rc);
                    Flow::Allow(allow_note(&a))
                }
                Verdict::Denied => {
                    record(root, ask.spool_file, rc);
                    Flow::Deny(format!(
                        "The user denied this action (approval {}). Don't retry it; ask the user what to do instead.",
                        request.id
                    ))
                }
            };
        }
        if Instant::now() >= until {
            break;
        }
        std::thread::sleep(POLL);
    }
    if let Ok(rc) = receipt_for(&request, "timed_out", now_ms()) {
        record(root, ask.spool_file, rc);
    }
    if ask.team {
        return Flow::Deny(format!(
            "Approval requested from the user's team (id {}). Tell the user what you need and why, then stop. If a teammate approves, retry the same action.",
            request.id
        ));
    }
    let short = if cut_short {
        " helmlock's hook was installed with too little time to wait for an answer: the user can run `helmlock install` so it waits."
    } else {
        ""
    };
    Flow::Deny(format!(
        "Approval requested (id {}). Tell the user what you need and why, then stop. If they approve, retry the same action.{short}",
        request.id
    ))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn create(
    root: &Path,
    ask: &Ask<'_>,
    akey: &str,
    key: &[u8],
    now: i64,
) -> Result<Request, HookError> {
    let code_bytes = u32::from_str_radix(&random_hex(4)?, 16).unwrap_or(0);
    let mut r = Request {
        id: format!("apr_{}", random_hex(8)?),
        created: now,
        expires: now
            .saturating_add(i64::try_from(ask.settings.request_ttl_secs).unwrap_or(900) * 1000),
        agent: ask.action.agent.to_owned(),
        session: ask.action.session.clone(),
        project: ask.action.project.clone(),
        action_key: akey.to_owned(),
        kind: ask.action.event.kind.as_str().to_owned(),
        tool: ask.action.event.tool_name.clone(),
        summary: ask.summary.clone(),
        why: ask.why.clone(),
        rules: ask.rules.clone(),
        decision_id: ask.decision_id.to_owned(),
        code: format!("{:06}", code_bytes % 1_000_000),
        via: if ask.team {
            "team".into()
        } else {
            String::new()
        },
        mac: String::new(),
    };
    r.sign(key);
    write_atomic(&request_path(root, &r.id), &serde_json::to_vec(&r)?)?;
    record(root, ask.spool_file, receipt_for(&r, "requested", now)?);
    Ok(r)
}

// ---- the agent's own prompt (inferred outcomes) ----------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
struct NativeAsk {
    approval: String,
    decision: String,
    summary: String,
    why: String,
    created: i64,
}

fn native_path(root: &Path, session: &str, tool_use_id: &str) -> PathBuf {
    let h = helmlock_core::ids::sha256_hex(format!("{session}\0{tool_use_id}").as_bytes());
    dir(root).join("native").join(format!("{}.json", &h[..32]))
}

/// The agent shows its own prompt: record the request, and remember it so
/// the call's next event tells how the user answered.
pub fn native_asked(root: &Path, ask: &Ask<'_>, now: i64) {
    let Some(call) = ask.action.event.tool_use_id.as_deref() else {
        return;
    };
    let Ok(hex) = random_hex(8) else { return };
    let n = NativeAsk {
        approval: format!("apr_{hex}"),
        decision: ask.decision_id.to_owned(),
        summary: ask.summary.clone(),
        why: ask.why.clone(),
        created: now,
    };
    if let Ok(bytes) = serde_json::to_vec(&n)
        && write_atomic(&native_path(root, &ask.action.session, call), &bytes).is_ok()
        && let Ok(id) = random_hex(12)
    {
        record(
            root,
            ask.spool_file,
            ApprovalReceipt {
                id: format!("rcp_{id}"),
                approval: n.approval,
                time: now,
                step: "requested".into(),
                agent: ask.action.agent.to_owned(),
                session: ask.action.session.clone(),
                decision: n.decision,
                summary: n.summary,
                why: n.why,
                verdict: None,
                scope: None,
                channel: "native".into(),
                answerer: String::new(),
                answer_ms: None,
                suspicious: false,
                sig: None,
            },
        );
    }
}

/// A tool call finished (`failed`: it errored or was refused): if the agent
/// had asked the user about it, record the inferred answer.
pub fn native_outcome(root: &Path, action: &Action, spool_file: &str, failed: bool, now: i64) {
    let Some(call) = action.event.tool_use_id.as_deref() else {
        return;
    };
    let path = native_path(root, &action.session, call);
    let Some(n) = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<NativeAsk>(&b).ok())
    else {
        return;
    };
    let _ = std::fs::remove_file(&path);
    let Ok(id) = random_hex(12) else { return };
    record(
        root,
        spool_file,
        ApprovalReceipt {
            id: format!("rcp_{id}"),
            approval: n.approval,
            time: now,
            step: "answered".into(),
            agent: action.agent.to_owned(),
            session: action.session.clone(),
            decision: n.decision,
            summary: n.summary,
            why: n.why,
            verdict: Some(if failed {
                Verdict::Denied
            } else {
                Verdict::Approved
            }),
            scope: Some(Scope::Once),
            channel: "native".into(),
            answerer: "the user at the agent's prompt (inferred)".into(),
            answer_ms: Some(now.saturating_sub(n.created)),
            suspicious: false,
            sig: None,
        },
    );
}
