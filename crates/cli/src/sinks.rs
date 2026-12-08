//! SIEM sinks (Phase C, C7): deliver security events from the store to
//! your SIEM, off the hook path.
//!
//! - **Configuration:** `<data dir>/sinks.toml`, one `[[sink]]` per
//!   destination. Secrets are given only as environment variable names.
//! - **Delivery:** at least once. Each sink keeps a cursor per event type
//!   (`<data dir>/sinks/<id>.state.json`) and advances it only after the
//!   destination accepted the batch; the event id is the idempotency key.
//! - **Failures:** network errors, 429 and 5xx back off (exponential with
//!   jitter, honoring `Retry-After`). 401, 403 and 404 mean the sink is
//!   misconfigured: it pauses until its configuration changes, and `doctor`
//!   says so. 400, 413 and 422 split the batch to find the bad event, which
//!   is quarantined.
//! - **Bounded backlog:** past `max_backlog` events or `max_age_days`, the
//!   oldest are dropped and an `integrity.sink_backlog_dropped` event says
//!   how many.
//! - **Never on the hook path:** the hook doesn't read `sinks.toml`. `glassbox
//!   up` runs the dispatcher in its own thread; `glassbox sinks flush`
//!   runs it once.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Subcommand;
use glassbox_core::siem::{self, EventType, OcsfVersion, SecurityEvent};
use glassbox_store::{DataDir, Store};
use serde::{Deserialize, Serialize};

/// Events fetched per round, per type.
const PAGE: usize = 500;
/// Bytes per request (Sentinel's and Splunk's default limit).
const BATCH_BYTES: usize = 1 << 20;
/// An OCSF file is rotated past this size.
const ROTATE_BYTES: u64 = 50 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    OcsfFile,
    OcsfHttp,
    S3,
    Otlp,
    Webhook,
}

fn default_events() -> Vec<EventType> {
    vec![
        EventType::Finding,
        EventType::Decision,
        EventType::Approval,
        EventType::Integrity,
    ]
}

fn low() -> String {
    "low".into()
}

/// One `[[sink]]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkConfig {
    pub id: String,
    pub kind: SinkKind,
    #[serde(default)]
    pub url: Option<String>,
    /// For `ocsf_file`.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Environment variable holding a bearer token (`ocsf_http`, `otlp`).
    #[serde(default)]
    pub token_env: Option<String>,
    /// Environment variable holding the webhook signing secret.
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default = "default_events")]
    pub events: Vec<EventType>,
    #[serde(default = "low")]
    pub min_severity: String,
    #[serde(default)]
    pub ocsf_version: OcsfVersion,
    /// For `s3`: `ocsf` (default) or `canonical`.
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub access_key_env: Option<String>,
    #[serde(default)]
    pub secret_key_env: Option<String>,
    /// Allow `http://` and private addresses (an on-premises collector, tests).
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub max_backlog: Option<i64>,
    #[serde(default)]
    pub max_age_days: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SinksFile {
    #[serde(default)]
    sink: Vec<SinkConfig>,
}

/// A sink's delivery state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SinkState {
    #[serde(default)]
    pub cursors: BTreeMap<EventType, i64>,
    /// Paused because of its configuration (cleared when it changes).
    #[serde(default)]
    pub paused: Option<String>,
    #[serde(default)]
    pub config_hash: String,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub next_try: i64,
    #[serde(default)]
    pub sent: u64,
    #[serde(default)]
    pub quarantined: u64,
    #[serde(default)]
    pub dropped: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub last_success: Option<i64>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub fn config_path(root: &Path) -> PathBuf {
    root.join("sinks.toml")
}

fn state_path(root: &Path, id: &str) -> PathBuf {
    let safe: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    root.join("sinks").join(format!("{safe}.state.json"))
}

/// The configured sinks (none when there's no `sinks.toml`).
pub fn load_config(root: &Path) -> Result<Vec<SinkConfig>, String> {
    let text = match std::fs::read_to_string(config_path(root)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("can't read sinks.toml: {e}")),
    };
    let f: SinksFile = toml::from_str(&text).map_err(|e| format!("sinks.toml: {e}"))?;
    let mut ids = std::collections::HashSet::new();
    for s in &f.sink {
        if !ids.insert(s.id.clone()) {
            return Err(format!("sinks.toml: duplicate sink id {:?}", s.id));
        }
        validate(s)?;
    }
    Ok(f.sink)
}

fn validate(s: &SinkConfig) -> Result<(), String> {
    let need = |v: &Option<String>, what: &str| -> Result<(), String> {
        if v.as_deref().is_none_or(str::is_empty) {
            Err(format!(
                "sink {}: `{what}` is required for {:?}",
                s.id, s.kind
            ))
        } else {
            Ok(())
        }
    };
    if siem::severity_rank(&s.min_severity) == 0 && s.min_severity != "info" {
        return Err(format!(
            "sink {}: unknown min_severity {:?}",
            s.id, s.min_severity
        ));
    }
    match s.kind {
        SinkKind::OcsfFile => {
            if s.path.is_none() {
                return Err(format!("sink {}: `path` is required for ocsf_file", s.id));
            }
        }
        SinkKind::OcsfHttp | SinkKind::Otlp | SinkKind::Webhook => {
            need(&s.url, "url")?;
            glassbox_server::alerts::check_url(s.url.as_deref().unwrap_or(""), s.allow_private)
                .map_err(|e| format!("sink {}: {e}", s.id))?;
        }
        SinkKind::S3 => {
            need(&s.endpoint, "endpoint")?;
            need(&s.bucket, "bucket")?;
            need(&s.access_key_env, "access_key_env")?;
            need(&s.secret_key_env, "secret_key_env")?;
        }
    }
    Ok(())
}

fn load_state(root: &Path, id: &str) -> SinkState {
    std::fs::read(state_path(root, id))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_state(root: &Path, id: &str, s: &SinkState) {
    let path = state_path(root, id);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("tmp");
    if let Ok(b) = serde_json::to_vec_pretty(s)
        && std::fs::write(&tmp, b).is_ok()
    {
        let _ = std::fs::rename(&tmp, &path);
    }
}

fn config_hash(s: &SinkConfig) -> String {
    glassbox_core::ids::sha256_hex(serde_json::to_string(s).unwrap_or_default().as_bytes())
}

// ---- delivery ------------------------------------------------------------------

/// What a destination answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    /// Try again later (after at least this many seconds, if it said).
    Retry(String, Option<u64>),
    /// The sink is misconfigured: pause it.
    Config(String),
    /// The payload was refused: split the batch to find the bad event.
    Payload(String),
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .build()
        .into()
}

fn classify(status: u16, retry_after: Option<u64>, body: &str) -> Outcome {
    let short: String = body.chars().take(300).collect();
    match status {
        200..=299 => Outcome::Ok,
        401 | 403 | 404 => Outcome::Config(format!("HTTP {status}: {short}")),
        400 | 413 | 422 => Outcome::Payload(format!("HTTP {status}: {short}")),
        _ => Outcome::Retry(format!("HTTP {status}: {short}"), retry_after),
    }
}

fn post(url: &str, content_type: &str, headers: &[(&str, String)], body: &[u8]) -> Outcome {
    let mut req = http_agent().post(url).header("content-type", content_type);
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    match req.send(body) {
        Ok(mut resp) => {
            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            let mut text = String::new();
            let _ = resp
                .body_mut()
                .as_reader()
                .take(4096)
                .read_to_string(&mut text);
            classify(status, retry_after, &text)
        }
        Err(e) => Outcome::Retry(format!("network: {e}"), None),
    }
}

/// Looks up an environment variable (the real environment, or a test's).
pub type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

fn env_secret(env: Env<'_>, var: &Option<String>) -> Option<String> {
    var.as_deref().and_then(env).filter(|v| !v.is_empty())
}

fn bearer(s: &SinkConfig, env: Env<'_>) -> Vec<(&'static str, String)> {
    env_secret(env, &s.token_env)
        .map(|t| vec![("authorization", format!("Bearer {t}"))])
        .unwrap_or_default()
}

fn ocsf_ndjson(s: &SinkConfig, events: &[SecurityEvent]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in events {
        out.extend_from_slice(siem::ocsf(e, s.ocsf_version).to_string().as_bytes());
        out.push(b'\n');
    }
    out
}

/// Deliver one batch. Returns how many events were accepted (a webhook
/// sends one by one and can stop part way) and the outcome.
pub fn deliver(s: &SinkConfig, events: &[SecurityEvent], env: Env<'_>) -> (usize, Outcome) {
    if events.is_empty() {
        return (0, Outcome::Ok);
    }
    let all = |o: Outcome| (if o == Outcome::Ok { events.len() } else { 0 }, o);
    match s.kind {
        SinkKind::OcsfFile => all(write_file(s, &ocsf_ndjson(s, events))),
        SinkKind::OcsfHttp => all(post(
            s.url.as_deref().unwrap_or(""),
            "application/x-ndjson",
            &bearer(s, env),
            &ocsf_ndjson(s, events),
        )),
        SinkKind::Otlp => all(post(
            s.url.as_deref().unwrap_or(""),
            "application/json",
            &bearer(s, env),
            siem::otlp_logs(events).as_bytes(),
        )),
        SinkKind::Webhook => {
            let secret = env_secret(env, &s.secret_env);
            for (i, e) in events.iter().enumerate() {
                let body = siem::webhook_body(e);
                let ts = now_ms() / 1000;
                let mut headers = vec![
                    ("webhook-id", e.id.clone()),
                    ("webhook-timestamp", ts.to_string()),
                ];
                if let Some(sec) = &secret {
                    headers.push((
                        "webhook-signature",
                        siem::standard_webhook_signature(sec, &e.id, ts, &body),
                    ));
                }
                let o = post(
                    s.url.as_deref().unwrap_or(""),
                    "application/json",
                    &headers,
                    body.as_bytes(),
                );
                if o != Outcome::Ok {
                    return (i, o);
                }
            }
            (events.len(), Outcome::Ok)
        }
        SinkKind::S3 => all(write_s3(s, events, env)),
    }
}

fn write_file(s: &SinkConfig, bytes: &[u8]) -> Outcome {
    let Some(path) = &s.path else {
        return Outcome::Config("no path".into());
    };
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        return Outcome::Config(format!("can't create {}: {e}", dir.display()));
    }
    if std::fs::metadata(path).is_ok_and(|m| m.len() > ROTATE_BYTES) {
        let _ = std::fs::rename(path, path.with_extension("1.ndjson"));
    }
    let r = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(bytes));
    match r {
        Ok(()) => Outcome::Ok,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Outcome::Config(format!("can't write {}: {e}", path.display()))
        }
        Err(e) => Outcome::Retry(format!("can't write {}: {e}", path.display()), None),
    }
}

fn write_s3(s: &SinkConfig, events: &[SecurityEvent], env: Env<'_>) -> Outcome {
    let (Some(access), Some(secret)) = (
        env_secret(env, &s.access_key_env),
        env_secret(env, &s.secret_key_env),
    ) else {
        return Outcome::Config("the S3 credentials' environment variables aren't set".into());
    };
    let cfg = glassbox_store::blobs::S3Config {
        endpoint: s.endpoint.clone().unwrap_or_default(),
        bucket: s.bucket.clone().unwrap_or_default(),
        region: s.region.clone().unwrap_or_else(|| "us-east-1".into()),
        access_key_id: access,
        secret_access_key: secret,
        prefix: s.prefix.clone().unwrap_or_default(),
        allow_insecure_http: s.allow_private,
    };
    let client = match glassbox_store::blobs::S3Blobs::new(cfg) {
        Ok(c) => c,
        Err(e) => return Outcome::Config(e.to_string()),
    };
    let canonical = s.format.as_deref() == Some("canonical");
    let mut lines = Vec::new();
    for e in events {
        let line = if canonical {
            serde_json::to_string(e).unwrap_or_default()
        } else {
            siem::ocsf(e, s.ocsf_version).to_string()
        };
        lines.extend_from_slice(line.as_bytes());
        lines.push(b'\n');
    }
    let Ok(data) = zstd::bulk::compress(&lines, 3) else {
        return Outcome::Retry("compression failed".into(), None);
    };
    let first = &events[0];
    let ts = glassbox_core::time::format_rfc3339_utc(first.time);
    let key = format!(
        "glassbox/{}/dt={}/hour={}/{}-{}.ndjson.zst",
        first.kind,
        ts.get(..10).unwrap_or("unknown"),
        ts.get(11..13).unwrap_or("00"),
        first.id,
        events.len()
    );
    match client.put_object(&key, &data) {
        Ok(()) => Outcome::Ok,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("403")
                || msg.contains("404")
                || msg.contains("AccessDenied")
                || msg.contains("NoSuchBucket")
            {
                Outcome::Config(msg)
            } else {
                Outcome::Retry(msg, None)
            }
        }
    }
}

// ---- the dispatcher ------------------------------------------------------------

/// Split into batches of at most [`BATCH_BYTES`] (by canonical size).
fn batches(events: Vec<(i64, SecurityEvent)>) -> Vec<Vec<(i64, SecurityEvent)>> {
    let mut out: Vec<Vec<(i64, SecurityEvent)>> = Vec::new();
    let mut size = 0;
    for (rowid, e) in events {
        let n = serde_json::to_string(&e).map(|s| s.len()).unwrap_or(0);
        if out.is_empty() || size + n > BATCH_BYTES {
            out.push(Vec::new());
            size = 0;
        }
        size += n;
        if let Some(b) = out.last_mut() {
            b.push((rowid, e));
        }
    }
    out
}

fn quarantine(root: &Path, id: &str, e: &SecurityEvent, why: &str) {
    let path = state_path(root, id).with_extension("quarantine.ndjson");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let line = serde_json::json!({ "reason": why, "event": e });
        let _ = writeln!(f, "{line}");
    }
}

/// Deliver a batch, isolating refused events. Returns the rowid up to which
/// everything was handled (sent or quarantined), and the outcome that
/// stopped it, if any.
fn send_batch(
    root: &Path,
    s: &SinkConfig,
    st: &mut SinkState,
    batch: &[(i64, SecurityEvent)],
    env: Env<'_>,
) -> (Option<i64>, Option<Outcome>) {
    let events: Vec<SecurityEvent> = batch.iter().map(|(_, e)| e.clone()).collect();
    let (accepted, outcome) = deliver(s, &events, env);
    st.sent += accepted as u64;
    let done = accepted.checked_sub(1).map(|i| batch[i].0);
    match outcome {
        Outcome::Ok => (batch.last().map(|(r, _)| *r), None),
        Outcome::Payload(why) => {
            let rest = &batch[accepted..];
            if rest.len() == 1 {
                quarantine(root, &s.id, &rest[0].1, &why);
                st.quarantined += 1;
                return (Some(rest[0].0), None);
            }
            let (a, b) = rest.split_at(rest.len() / 2);
            let (ra, oa) = send_batch(root, s, st, a, env);
            if oa.is_some() {
                return (ra.or(done), oa);
            }
            let (rb, ob) = send_batch(root, s, st, b, env);
            (rb.or(ra).or(done), ob)
        }
        other => (done, Some(other)),
    }
}

/// Drop what exceeds the backlog bounds; returns how many were dropped.
fn bound_backlog(store: &Store, s: &SinkConfig, ty: EventType, cursor: &mut i64, now: i64) -> i64 {
    let conn = store.conn();
    let max = s.max_backlog.unwrap_or(100_000);
    let max_age = s.max_age_days.unwrap_or(7);
    let Ok((count, oldest)) = glassbox_store::siem::backlog(conn, ty, *cursor) else {
        return 0;
    };
    let mut dropped = 0;
    if let Some(oldest) = oldest
        && now.saturating_sub(oldest) > max_age.saturating_mul(86_400_000)
        && let Ok(to) = glassbox_store::siem::rowid_before(conn, ty, now - max_age * 86_400_000)
        && to > *cursor
    {
        let left = glassbox_store::siem::backlog(conn, ty, to)
            .map(|(c, _)| c)
            .unwrap_or(count);
        dropped += count - left;
        *cursor = to;
    }
    let left = count - dropped;
    if left > max
        && let Ok(to) = glassbox_store::siem::skip(conn, ty, *cursor, left - max)
    {
        dropped += left - max;
        *cursor = to;
    }
    dropped
}

/// One dispatcher pass over every sink. Returns a line per notable change.
pub fn run_once(root: &Path, now: i64) -> Vec<String> {
    run_once_with(root, now, &|k| std::env::var(k).ok())
}

/// [`run_once`] with an environment lookup (tests).
pub fn run_once_with(root: &Path, now: i64, env: Env<'_>) -> Vec<String> {
    let mut report = Vec::new();
    let sinks = match load_config(root) {
        Ok(s) => s,
        Err(e) => return vec![e],
    };
    if sinks.is_empty() {
        return report;
    }
    let db = DataDir::at(root.to_path_buf()).db_path();
    let Ok(store) = Store::open_read_only(&db) else {
        return report;
    };
    let conn = store.conn();
    for s in &sinks {
        let mut st = load_state(root, &s.id);
        let hash = config_hash(s);
        if st.config_hash != hash {
            st.config_hash = hash;
            st.paused = None;
            st.failures = 0;
            st.next_try = 0;
        }
        if st.paused.is_some() || st.next_try > now {
            save_state(root, &s.id, &st);
            continue;
        }
        let min = siem::severity_rank(&s.min_severity);
        let mut stopped: Option<Outcome> = None;
        'types: for ty in &s.events {
            let mut cursor = st.cursors.get(ty).copied().unwrap_or(0);
            let dropped = bound_backlog(&store, s, *ty, &mut cursor, now);
            if dropped > 0 {
                st.dropped += dropped as u64;
                let _ = glassbox_hooks::record_integrity(
                    root,
                    "sink_backlog_dropped",
                    None,
                    format!(
                        "sink {}: dropped the oldest {dropped} {} events (backlog bound)",
                        s.id,
                        ty.as_str()
                    ),
                    now,
                );
                report.push(format!(
                    "sink {}: dropped {dropped} old {} events",
                    s.id,
                    ty.as_str()
                ));
            }
            loop {
                let Ok(page) = glassbox_store::siem::fetch(conn, *ty, cursor, PAGE) else {
                    break;
                };
                if page.is_empty() {
                    break;
                }
                let last = page.last().map(|(r, _)| *r).unwrap_or(cursor);
                let wanted: Vec<(i64, SecurityEvent)> = page
                    .into_iter()
                    .filter(|(_, e)| siem::severity_rank(&e.severity) >= min)
                    .collect();
                for batch in batches(wanted) {
                    let (upto, outcome) = send_batch(root, s, &mut st, &batch, env);
                    if let Some(u) = upto {
                        cursor = cursor.max(u);
                    }
                    if let Some(o) = outcome {
                        stopped = Some(o);
                        st.cursors.insert(*ty, cursor);
                        break 'types;
                    }
                }
                cursor = cursor.max(last);
                st.cursors.insert(*ty, cursor);
            }
            st.cursors.insert(*ty, cursor);
        }
        match stopped {
            None => {
                st.failures = 0;
                st.last_error = None;
                st.last_success = Some(now);
            }
            Some(Outcome::Config(why)) => {
                report.push(format!("sink {} paused: {why}. Fix sinks.toml (it resumes when the sink's settings change).", s.id));
                st.paused = Some(why.clone());
                st.last_error = Some(why);
            }
            Some(Outcome::Retry(why, after)) => {
                st.failures = st.failures.saturating_add(1);
                let backoff = 5_000i64
                    .saturating_mul(1 << st.failures.min(7))
                    .min(600_000);
                let jitter = i64::from(
                    u8::from_str_radix(
                        &glassbox_core::ids::sha256_hex(format!("{now}{}", s.id).as_bytes())[..2],
                        16,
                    )
                    .unwrap_or(0),
                ) * 20;
                let wait = after
                    .map_or(backoff, |a| i64::try_from(a).unwrap_or(0) * 1000)
                    .max(backoff / 2)
                    + jitter;
                st.next_try = now + wait;
                st.last_error = Some(why);
            }
            Some(_) => {}
        }
        save_state(root, &s.id, &st);
    }
    report
}

// ---- `glassbox sinks` ------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub enum SinksCmd {
    /// The configured sinks and how delivery is going.
    List,
    /// Send one synthetic event to a sink and show what it answered.
    Test { id: String },
    /// Deliver everything pending now (for machines that don't keep
    /// `glassbox up` running).
    Flush,
}

fn synthetic() -> SecurityEvent {
    SecurityEvent {
        id: format!("gbt_{}", now_ms()),
        kind: "integrity".into(),
        time: now_ms(),
        severity: "info".into(),
        agent: "glassbox".into(),
        session_id: "sinks-test".into(),
        why: "A test event from `glassbox sinks test`.".into(),
        integrity_kind: Some("sink_test".into()),
        product_version: glassbox_core::product::VERSION.into(),
        ..SecurityEvent::default()
    }
}

pub fn run(cmd: SinksCmd) -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    let root = dir.root();
    let sinks = load_config(root).map_err(|e| anyhow::anyhow!(e))?;
    match cmd {
        SinksCmd::List => {
            if sinks.is_empty() {
                println!(
                    "No sinks configured. Add them to {} (see docs/siem.md).",
                    config_path(root).display()
                );
            }
            for s in &sinks {
                let st = load_state(root, &s.id);
                let state = match (&st.paused, &st.last_error) {
                    (Some(p), _) => format!("PAUSED: {p}"),
                    (None, Some(e)) => format!("retrying: {e}"),
                    _ => "ok".into(),
                };
                println!(
                    "{}  {:?}  events: {}  sent {}, quarantined {}, dropped {}  [{state}]",
                    s.id,
                    s.kind,
                    s.events
                        .iter()
                        .map(|e| e.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                    st.sent,
                    st.quarantined,
                    st.dropped
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        SinksCmd::Test { id } => {
            let Some(s) = sinks.iter().find(|s| s.id == id) else {
                anyhow::bail!("no sink {id:?} in sinks.toml");
            };
            let (_, outcome) = deliver(s, &[synthetic()], &|k| std::env::var(k).ok());
            match &outcome {
                Outcome::Ok => println!("{id}: accepted."),
                Outcome::Retry(w, _) => {
                    println!("{id}: temporary failure ({w}); delivery would retry.")
                }
                Outcome::Config(w) => {
                    println!("{id}: configuration problem ({w}); delivery would pause.")
                }
                Outcome::Payload(w) => println!("{id}: the destination refused the event ({w})."),
            }
            Ok(if outcome == Outcome::Ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        SinksCmd::Flush => {
            for line in run_once(root, now_ms()) {
                println!("{line}");
            }
            for s in &sinks {
                let st = load_state(root, &s.id);
                println!(
                    "{}: sent {} in total{}",
                    s.id,
                    st.sent,
                    st.last_error
                        .map(|e| format!("; last error: {e}"))
                        .unwrap_or_default()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Paused sinks, for `doctor`.
pub fn paused(root: &Path) -> Vec<(String, String)> {
    load_config(root)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| load_state(root, &s.id).paused.map(|p| (s.id, p)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// A request the mock receiver got.
    #[derive(Debug, Clone)]
    struct Got {
        headers: BTreeMap<String, String>,
        body: String,
    }

    /// A mock HTTP receiver: answers with `status(body)`, records requests.
    fn receiver(
        status: impl Fn(&str) -> (u16, Option<u64>) + Send + 'static,
    ) -> (String, Arc<Mutex<Vec<Got>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}/ingest", listener.local_addr().expect("addr"));
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = std::io::BufReader::new(stream.try_clone().expect("clone"));
                let mut headers = BTreeMap::new();
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.trim().split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                let n: usize = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; n];
                let _ = reader.read_exact(&mut body);
                let body = String::from_utf8_lossy(&body).into_owned();
                let (code, retry) = status(&body);
                g.lock().expect("lock").push(Got { headers, body });
                let extra = retry
                    .map(|r| format!("Retry-After: {r}\r\n"))
                    .unwrap_or_default();
                let mut s = stream;
                let _ = write!(
                    s,
                    "HTTP/1.1 {code} X\r\n{extra}Content-Length: 2\r\nConnection: close\r\n\r\nok"
                );
            }
        });
        (url, got)
    }

    /// A data dir with a few decisions, an approval step and integrity
    /// events in the store.
    fn data() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().to_path_buf();
        std::fs::write(
            root.join("rules.toml"),
            "[decisions]\n\"secret-read.ssh\" = \"block\"\n\"destructive.rm-outside-project\" = \"block\"\n",
        )
        .expect("rules");
        let pre = |id: &str, cmd: &str| {
            serde_json::json!({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo", "tool_name": "Bash",
                "tool_use_id": id, "tool_input": {"command": cmd}, "permission_mode": "default"})
        };
        for (id, cmd) in [
            ("t1", "cat ~/.ssh/id_rsa"),
            ("t2", "rm -rf /opt/old"),
            ("t3", "cat ~/.ssh/id_ed25519"),
        ] {
            glassbox_hooks::run_for(
                glassbox_hooks::agents::AgentKind::ClaudeCode,
                &|_| None,
                Some(&root),
                pre(id, cmd).to_string().as_bytes(),
                1_790_000_000_000,
                std::time::Instant::now(),
            );
        }
        glassbox_hooks::record_integrity(
            &root,
            "hook_removed",
            Some("codex"),
            "test".into(),
            1_790_000_000_000,
        )
        .expect("integrity");
        let mut store = Store::open_data_dir(&DataDir::at(root.clone())).expect("store");
        let mut w = glassbox_store::IngestWriter::new(&mut store);
        glassbox_ingest::HookSpoolAdapter::new(root.join("spool"))
            .poll(&mut w)
            .expect("import");
        drop(w);
        tmp
    }

    fn write_sinks(root: &Path, toml: &str) {
        std::fs::write(config_path(root), toml).expect("sinks.toml");
    }

    const NOW: i64 = 1_790_000_100_000;

    #[test]
    fn webhook_delivers_signed_events_once() {
        let d = data();
        let (url, got) = receiver(|_| (200, None));
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"wh\"\nkind = \"webhook\"\nurl = \"{url}\"\nsecret_env = \"GLASSBOX_TEST_WH_SECRET\"\nallow_private = true\nevents = [\"decision\", \"integrity\"]\nmin_severity = \"info\"\n"
            ),
        );
        let env = |k: &str| {
            (k == "GLASSBOX_TEST_WH_SECRET")
                .then(|| "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw".to_owned())
        };
        run_once_with(d.path(), NOW, &env);
        let first = got.lock().expect("lock").clone();
        assert!(first.len() >= 4, "{}", first.len());
        for g in &first {
            let id = &g.headers["webhook-id"];
            let ts: i64 = g.headers["webhook-timestamp"].parse().expect("ts");
            assert_eq!(
                g.headers["webhook-signature"],
                siem::standard_webhook_signature(
                    "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
                    id,
                    ts,
                    &g.body
                )
            );
            assert!(!g.body.contains("id_rsa\\n-----"), "no key material");
        }
        assert!(
            first
                .iter()
                .any(|g| g.body.contains("\"decision\":\"block\""))
        );
        // Nothing new: nothing sent again.
        run_once(d.path(), NOW + 1000);
        assert_eq!(got.lock().expect("lock").len(), first.len());
    }

    #[test]
    fn retry_pause_split_and_files() {
        let d = data();
        // 503 with Retry-After, then accepted.
        let calls = Arc::new(Mutex::new(0));
        let c = calls.clone();
        let (url, got) = receiver(move |_| {
            let mut n = c.lock().expect("lock");
            *n += 1;
            if *n == 1 {
                (503, Some(120))
            } else {
                (200, None)
            }
        });
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"h\"\nkind = \"ocsf_http\"\nurl = \"{url}\"\nallow_private = true\n"
            ),
        );
        run_once(d.path(), NOW);
        let st = load_state(d.path(), "h");
        assert!(st.next_try >= NOW + 120_000, "{st:?}");
        assert!(st.last_error.is_some());
        run_once(d.path(), NOW + 1000);
        assert_eq!(
            got.lock().expect("lock").len(),
            1,
            "waits for the retry time"
        );
        run_once(d.path(), NOW + 200_000);
        let st = load_state(d.path(), "h");
        assert!(st.sent > 0 && st.last_error.is_none(), "{st:?}");
        let lines = got
            .lock()
            .expect("lock")
            .last()
            .map(|g| g.body.clone())
            .unwrap_or_default();
        let first: serde_json::Value =
            serde_json::from_str(lines.lines().next().unwrap_or("{}")).expect("ocsf");
        assert!(first["class_uid"].is_number() && first["metadata"]["version"] == "1.10.0");

        // 401: paused until the configuration changes.
        let (url, _) = receiver(|_| (401, None));
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"p\"\nkind = \"otlp\"\nurl = \"{url}\"\nallow_private = true\n"
            ),
        );
        run_once(d.path(), NOW);
        assert!(load_state(d.path(), "p").paused.is_some());
        assert_eq!(paused(d.path()).len(), 1);
        let (url, _) = receiver(|_| (200, None));
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"p\"\nkind = \"otlp\"\nurl = \"{url}\"\nallow_private = true\n"
            ),
        );
        run_once(d.path(), NOW);
        assert!(load_state(d.path(), "p").paused.is_none());

        // 400 for the batch holding the rm event: that one is quarantined.
        let (url, got) = receiver(|body| {
            if body.contains("rm -rf") {
                (400, None)
            } else {
                (200, None)
            }
        });
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"q\"\nkind = \"ocsf_http\"\nurl = \"{url}\"\nallow_private = true\nevents = [\"decision\"]\n"
            ),
        );
        run_once(d.path(), NOW);
        let st = load_state(d.path(), "q");
        assert_eq!((st.quarantined, st.sent), (1, 2), "{st:?}");
        assert!(
            got.lock()
                .expect("lock")
                .iter()
                .filter(|g| !g.body.contains("rm -rf"))
                .count()
                >= 1
        );

        // A local OCSF file.
        let file = d.path().join("out").join("events.ndjson");
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"f\"\nkind = \"ocsf_file\"\npath = \"{}\"\n",
                file.display().to_string().replace('\\', "/")
            ),
        );
        run_once(d.path(), NOW);
        let text = std::fs::read_to_string(&file).expect("file");
        assert!(text.lines().count() >= 4 && text.contains("\"class_uid\""));
    }

    #[test]
    fn the_backlog_is_bounded_and_says_so() {
        let d = data();
        let (url, got) = receiver(|_| (200, None));
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"b\"\nkind = \"ocsf_http\"\nurl = \"{url}\"\nallow_private = true\nevents = [\"decision\"]\nmax_backlog = 1\n"
            ),
        );
        run_once(d.path(), NOW);
        let st = load_state(d.path(), "b");
        assert_eq!((st.dropped, st.sent), (2, 1), "{st:?}");
        assert_eq!(got.lock().expect("lock").len(), 1);
        let integrity =
            std::fs::read_to_string(d.path().join("spool").join(glassbox_hooks::INTEGRITY_SPOOL))
                .expect("spool");
        assert!(integrity.contains("sink_backlog_dropped"));
    }

    #[test]
    fn a_dead_sink_adds_no_hook_latency() {
        let d = data();
        // Nothing listens there, and the address doesn't route.
        write_sinks(
            d.path(),
            "[[sink]]\nid = \"dead\"\nkind = \"webhook\"\nurl = \"http://10.255.255.1:9/x\"\nallow_private = true\n",
        );
        let started = std::time::Instant::now();
        let r = glassbox_hooks::run_for(
            glassbox_hooks::agents::AgentKind::ClaudeCode,
            &|_| None,
            Some(d.path()),
            br#"{"session_id":"s2","hook_event_name":"PreToolUse","cwd":"/tmp/demo","tool_name":"Bash","tool_use_id":"x","tool_input":{"command":"cat ~/.ssh/id_rsa"}}"#,
            NOW,
            started,
        );
        assert!(String::from_utf8_lossy(&r.stdout).contains("deny"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert!(
            !state_path(d.path(), "dead").exists(),
            "the hook never touches sinks"
        );
    }
}
