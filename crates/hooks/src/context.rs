//! Session context in the hook (Phase C, C2): what the agent saw earlier in
//! the session, for provenance rules, in a few milliseconds.
//!
//! - **Source of truth: the session's spool,** which only the hook writes,
//!   in the protected data directory. It already holds every payload,
//!   including tool outputs from post-tool hooks.
//! - **Derived state:** `state/<spool name>.context.json`, the fold of the
//!   spool up to a length, with the hashes of the spool's first and last
//!   4 KiB at that length, under a MAC with the private state key. Each
//!   call that needs context folds only the lines added since.
//! - **Tampering:** a missing state, or one whose MAC is wrong, is rebuilt
//!   from the spool (deleting it gains nothing). A spool that shrank or
//!   whose covered bytes changed is an integrity event
//!   (`session_context_reset`), and the session's context is **unknown**
//!   from then on: rules that ask or block treat their provenance
//!   conditions as matched, other rules as not matched.
//! - **Cross-session facts** (a secret seen in an earlier session, a domain
//!   contacted before) come from the store, opened read-only.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use helmlock_core::context::{ContactKind, ContextEvent, ContextView, Reference, SessionContext};
use helmlock_core::ids::{hmac_sha256, sha256_hex};
use helmlock_core::model::EventKind;
use helmlock_core::policy::{Phase, Receipt};
use helmlock_core::secrets::{SecretFlow, SecretSource};
use helmlock_store::facts::HookFacts;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Action;
use crate::agents::AgentKind;

/// Bytes hashed at each end of the covered spool.
const EDGE: u64 = 4096;
/// A spool larger than this isn't rebuilt from scratch (context unknown).
const MAX_REBUILD: u64 = 64 << 20;
/// A referenced file larger than this is read only this far.
const MAX_REFERENCE: u64 = 1 << 20;
const VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    v: u32,
    spool_len: u64,
    head: String,
    tail: String,
    #[serde(default)]
    reset: bool,
    ctx: SessionContext,
    #[serde(default)]
    mac: String,
}

fn mac_of(key: &[u8; 32], s: &State) -> String {
    let mut unsigned = s.clone();
    unsigned.mac.clear();
    let body = serde_json::to_vec(&unsigned).unwrap_or_default();
    // Storage identifier from before the rename to helmlock: existing data depends on it. Never rename (docs/RENAMING.md).
    let mut msg = b"glassbox-context\0".to_vec();
    msg.extend_from_slice(&body);
    hex::encode(hmac_sha256(key, &msg))
}

fn state_path(root: &Path, spool_file: &str) -> PathBuf {
    root.join("state").join(format!(
        "{}.context.json",
        spool_file.trim_end_matches(".jsonl")
    ))
}

fn read_range(f: &mut File, from: u64, to: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; usize::try_from(to.saturating_sub(from)).unwrap_or(0)];
    f.seek(SeekFrom::Start(from))?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Hashes of the first and last [`EDGE`] bytes of `[0, len)`.
fn edges(f: &mut File, len: u64) -> std::io::Result<(String, String)> {
    let head = read_range(f, 0, len.min(EDGE))?;
    let tail = read_range(f, len.saturating_sub(EDGE), len)?;
    Ok((sha256_hex(&head), sha256_hex(&tail)))
}

/// The kind of the call a payload is about (a result's call kind).
fn call_kind(agent: AgentKind, e: &helmlock_core::model::Event) -> EventKind {
    match (e.kind, agent) {
        (EventKind::ToolResult, _) => e
            .tool_name
            .as_deref()
            .map(helmlock_ingest::tool_kind)
            .unwrap_or(EventKind::ToolCall),
        (k, _) => k,
    }
}

/// Fold one spool line (a hook payload) into `ctx`. Receipts and lines
/// the agent's parser doesn't understand are skipped.
pub fn fold_line(ctx: &mut SessionContext, line: &[u8], agent: AgentKind, key: Option<&[u8]>) {
    if Receipt::from_line(line).is_some() {
        return;
    }
    let Ok(rec) = serde_json::from_slice::<Value>(line) else {
        return;
    };
    let Some(payload) = rec.get("payload") else {
        return;
    };
    let (phase, event, project) = if matches!(agent, AgentKind::ClaudeCode | AgentKind::Copilot) {
        let Some(a) = crate::claude::action(line) else {
            return;
        };
        // The call carries the right kind; the result only `tool_result`.
        let call = helmlock_ingest::adapters::claude_hook::parse_line("hook", 0, line)
            .and_then(|o| o.events.into_iter().next());
        let mut e = a.event;
        if let Some(call) = call
            && a.phase != Phase::Prompt
        {
            e.kind = call.kind;
        }
        (a.phase, e, a.project)
    } else {
        let Some(a) = crate::agents::action(agent, payload, 0) else {
            return;
        };
        let mut e = a.event;
        e.kind = call_kind(agent, &e);
        (a.phase, e, a.project)
    };
    let output: Option<String> = (phase == Phase::Post).then(|| {
        ["tool_response", "tool_output", "output", "result"]
            .iter()
            .find_map(|k| payload.get(*k))
            .map(|v| helmlock_ingest::adapters::claude_hook::response_text(Some(v)))
            .or_else(|| event.output.as_ref().map(|o| o.preview.clone()))
            .unwrap_or_default()
    });
    let failed =
        payload.get("hook_event_name").and_then(Value::as_str) == Some("PostToolUseFailure");
    ctx.fold(
        &ContextEvent {
            kind: Some(if phase == Phase::Prompt {
                EventKind::UserPrompt
            } else {
                event.kind
            }),
            tool_name: event.tool_name.as_deref(),
            input: event.input.as_ref(),
            output: if failed { None } else { output.as_deref() },
            prompt: event.text.as_deref(),
            file_path: event.file.as_ref().map(|f| f.path.as_str()),
            project: project.as_deref(),
        },
        key,
    );
}

/// Fold the complete lines of `[from, to)`; returns where folding stopped
/// (after the last complete line).
fn fold_range(
    ctx: &mut SessionContext,
    f: &mut File,
    from: u64,
    to: u64,
    agent: AgentKind,
    key: Option<&[u8]>,
) -> std::io::Result<u64> {
    if to <= from {
        return Ok(from);
    }
    let buf = read_range(f, from, to)?;
    let Some(last) = buf.iter().rposition(|b| *b == b'\n') else {
        return Ok(from);
    };
    for line in buf[..last].split(|b| *b == b'\n') {
        if !line.is_empty() {
            fold_line(ctx, line, agent, key);
        }
    }
    Ok(from + last as u64 + 1)
}

/// A session's context, folded up to `upto` bytes of its spool.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    pub ctx: SessionContext,
    /// The history can't be trusted (see the module docs).
    pub unknown: bool,
}

fn save(root: &Path, path: &Path, key: &[u8; 32], mut st: State) {
    st.v = VERSION;
    st.mac = mac_of(key, &st);
    let dir = root.join("state");
    if !dir.is_dir() && std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    // A unique temporary name: concurrent hooks each write a whole state.
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    if let Ok(bytes) = serde_json::to_vec(&st)
        && std::fs::write(&tmp, bytes).is_ok()
        && std::fs::rename(&tmp, path).is_err()
    {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Bring the session's context up to date with its spool (up to `upto`,
/// the spool's length before this call's own line).
pub fn load(
    root: &Path,
    spool_file: &str,
    agent: AgentKind,
    upto: u64,
    key: Option<&[u8]>,
    now: i64,
) -> Loaded {
    let Ok(Some(state_key)) = crate::pause::state_key(root, true) else {
        return Loaded {
            unknown: true,
            ..Loaded::default()
        };
    };
    let spool = root.join("spool").join(spool_file);
    let Ok(mut f) = File::open(&spool) else {
        // No history yet.
        return Loaded::default();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0).min(upto);
    let path = state_path(root, spool_file);
    let previous = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<State>(&b).ok())
        .filter(|s| s.v == VERSION && s.mac == mac_of(&state_key, s));
    let result = (|| -> std::io::Result<Loaded> {
        if let Some(mut st) = previous {
            if st.reset {
                return Ok(Loaded {
                    ctx: st.ctx,
                    unknown: true,
                });
            }
            let intact = len >= st.spool_len && {
                let (head, tail) = edges(&mut f, st.spool_len)?;
                head == st.head && tail == st.tail
            };
            if !intact {
                st.reset = true;
                let _ = crate::record_integrity(
                    root,
                    "session_context_reset",
                    Some(agent.as_str()),
                    format!(
                        "the hook spool {spool_file} shrank or changed (covered {} bytes, now {len}); provenance conditions are unknown for the rest of this session",
                        st.spool_len
                    ),
                    now,
                );
                let ctx = st.ctx.clone();
                save(root, &path, &state_key, st);
                return Ok(Loaded { ctx, unknown: true });
            }
            let end = fold_range(&mut st.ctx, &mut f, st.spool_len, len, agent, key)?;
            if end != st.spool_len {
                (st.head, st.tail) = edges(&mut f, end)?;
                st.spool_len = end;
                let ctx = st.ctx.clone();
                save(root, &path, &state_key, st);
                return Ok(Loaded {
                    ctx,
                    unknown: false,
                });
            }
            return Ok(Loaded {
                ctx: st.ctx,
                unknown: false,
            });
        }
        // Missing or not ours: rebuild from the spool.
        if len > MAX_REBUILD {
            return Ok(Loaded {
                unknown: true,
                ..Loaded::default()
            });
        }
        let mut st = State::default();
        let end = fold_range(&mut st.ctx, &mut f, 0, len, agent, key)?;
        (st.head, st.tail) = edges(&mut f, end)?;
        st.spool_len = end;
        let ctx = st.ctx.clone();
        save(root, &path, &state_key, st);
        Ok(Loaded {
            ctx,
            unknown: false,
        })
    })();
    result.unwrap_or(Loaded {
        unknown: true,
        ..Loaded::default()
    })
}

/// Variables an action sends by reference, resolved from the hook's
/// environment (the agent's), as `NAME=value` texts. Done before the
/// decision thread starts (the environment lookup isn't `Send`).
pub fn resolve_vars(action: &Action, env: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let e = &action.event;
    helmlock_core::context::references(e.kind, e.input.as_ref())
        .into_iter()
        .filter_map(|r| match r {
            Reference::Var(name) => env(&name).map(|v| helmlock_core::context::var_text(&name, &v)),
            Reference::File(_) => None,
        })
        .collect()
}

fn read_reference(path: &str, project: Option<&str>) -> Option<String> {
    let p = Path::new(path);
    let full = match (p.is_absolute(), project) {
        (false, Some(dir)) => Path::new(dir).join(p),
        _ => p.to_path_buf(),
    };
    let mut buf = Vec::new();
    File::open(full)
        .ok()?
        .take(MAX_REFERENCE)
        .read_to_end(&mut buf)
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// The key for secret fingerprints within a session's context.
fn session_key(root: &Path) -> Option<Vec<u8>> {
    let state = crate::pause::state_key(root, true).ok().flatten()?;
    Some(hmac_sha256(&state, b"glassbox-context-secrets" /* storage identifier from before the rename: never rename */).to_vec())
}

/// Everything a provenance rule needs about one action.
pub struct Provenance {
    pub view: ContextView,
    pub flow: Option<SecretFlow>,
}

/// Build the context view (and the secret flow) for `action`, given the
/// session's spool up to `upto`. `vars` from [`resolve_vars`].
pub fn provenance(
    root: &Path,
    spool_file: &str,
    agent: AgentKind,
    upto: u64,
    action: &Action,
    vars: &[String],
    now: i64,
) -> Provenance {
    let facts = HookFacts::open(&helmlock_store::DataDir::at(root.to_path_buf()).db_path());
    // Fingerprints within the session use a key derived from the hook's
    // private state key (available from the first call); earlier sessions
    // are looked up under the store's key.
    let key = session_key(root);
    let store_key = facts.as_ref().and_then(HookFacts::secret_key);
    let loaded = load(root, spool_file, agent, upto, key.as_deref(), now);
    let e = &action.event;
    let mut extra: Vec<String> = vars.to_vec();
    for r in helmlock_core::context::references(e.kind, e.input.as_ref()) {
        if let Reference::File(p) = r
            && let Some(text) = read_reference(&p, action.project.as_deref())
        {
            extra.push(text);
        }
    }
    let ev = ContextEvent {
        kind: Some(e.kind),
        tool_name: e.tool_name.as_deref(),
        input: e.input.as_ref(),
        output: None,
        prompt: None,
        file_path: e.file.as_ref().map(|f| f.path.as_str()),
        project: action.project.as_deref(),
    };
    let mut view = ContextView::build(
        &loaded.ctx,
        &ev,
        key.as_deref(),
        &extra,
        &|value| {
            let (f, k) = (facts.as_ref()?, store_key.as_deref()?);
            f.secret_seen(&helmlock_core::secrets::fingerprint(k, value))
        },
        &|kind, value| {
            facts.as_ref().is_some_and(|f| {
                f.contacted(
                    match kind {
                        ContactKind::Domain => "domain",
                        ContactKind::McpServer => "mcp_server",
                    },
                    value,
                )
            })
        },
    );
    view.unknown |= loaded.unknown;
    // Secrets this action sends that the agent saw earlier. With an
    // unknown history every secret it sends counts as seen.
    let flow = helmlock_core::secrets::outbound(e.kind, e.tool_name.as_deref(), e.input.as_ref())
        .map(|(channel, _)| SecretFlow {
            channel,
            sources: view
                .sent
                .iter()
                .filter(|s| s.seen.is_some() || view.unknown)
                .map(|s| SecretSource {
                    kind: s.kind.clone(),
                    event_id: String::new(),
                    event_kind: "tool_result".into(),
                })
                .collect(),
        });
    Provenance { view, flow }
}
