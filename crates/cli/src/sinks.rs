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
//! - **Never on the hook path:** the hook doesn't read `sinks.toml`. `helmlock
//!   up` runs the dispatcher in its own thread; `helmlock sinks flush`
//!   runs it once.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Subcommand;
use helmlock_core::siem::{self, EventType, OcsfVersion, SecurityEvent};
use helmlock_store::{DataDir, Store};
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
    SplunkHec,
    Elastic,
    Datadog,
    Sentinel,
    Syslog,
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
    /// Splunk: the index (default: the token's).
    #[serde(default)]
    pub index: Option<String>,
    /// Elastic: the data stream namespace (default `default`).
    #[serde(default)]
    pub namespace: Option<String>,
    /// Datadog: the service (default `helmlock`).
    #[serde(default)]
    pub service: Option<String>,
    /// Sentinel: the DCR's immutable id, the stream, and the Entra app.
    #[serde(default)]
    pub dcr_id: Option<String>,
    #[serde(default)]
    pub stream: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// Sentinel: the token endpoint (default: Entra ID's, for the tenant).
    #[serde(default)]
    pub token_url: Option<String>,
    /// syslog: `json` (default) or `cef`.
    #[serde(default)]
    pub syslog_format: Option<String>,
    /// syslog: the facility (default 16, local0).
    #[serde(default)]
    pub facility: Option<u8>,
    /// syslog: the HOSTNAME field (default `-`).
    #[serde(default)]
    pub hostname: Option<String>,
    /// syslog over TLS: trust only these CAs (PEM), for a private CA.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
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
        SinkKind::OcsfHttp
        | SinkKind::Otlp
        | SinkKind::Webhook
        | SinkKind::SplunkHec
        | SinkKind::Elastic
        | SinkKind::Datadog => {
            need(&s.url, "url")?;
            helmlock_server::alerts::check_url(s.url.as_deref().unwrap_or(""), s.allow_private)
                .map_err(|e| format!("sink {}: {e}", s.id))?;
        }
        SinkKind::S3 => {
            need(&s.endpoint, "endpoint")?;
            need(&s.bucket, "bucket")?;
            need(&s.access_key_env, "access_key_env")?;
            need(&s.secret_key_env, "secret_key_env")?;
        }
        SinkKind::Sentinel => {
            need(&s.url, "url")?;
            need(&s.dcr_id, "dcr_id")?;
            need(&s.client_id, "client_id")?;
            need(&s.client_secret_env, "client_secret_env")?;
            if s.token_url.is_none() {
                need(&s.tenant_id, "tenant_id")?;
            }
            helmlock_server::alerts::check_url(s.url.as_deref().unwrap_or(""), s.allow_private)
                .map_err(|e| format!("sink {}: {e}", s.id))?;
        }
        SinkKind::Syslog => {
            need(&s.url, "url")?;
            crate::syslog::parse_target(s.url.as_deref().unwrap_or(""))
                .map_err(|e| format!("sink {}: {e}", s.id))?;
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
    helmlock_core::ids::sha256_hex(serde_json::to_string(s).unwrap_or_default().as_bytes())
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
        SinkKind::SplunkHec => {
            let mut h = Vec::new();
            if let Some(t) = env_secret(env, &s.token_env) {
                h.push(("authorization", format!("Splunk {t}")));
            }
            all(post(
                s.url.as_deref().unwrap_or(""),
                "application/json",
                &h,
                siem::splunk_hec(events, s.index.as_deref()).as_bytes(),
            ))
        }
        SinkKind::Elastic => elastic(s, events, env),
        SinkKind::Datadog => {
            let mut h = Vec::new();
            if let Some(t) = env_secret(env, &s.token_env) {
                h.push(("dd-api-key", t));
            }
            all(post(
                s.url.as_deref().unwrap_or(""),
                "application/json",
                &h,
                siem::datadog(events, s.service.as_deref().unwrap_or("helmlock"), now_ms())
                    .as_bytes(),
            ))
        }
        SinkKind::Sentinel => all(sentinel(s, events, env)),
        SinkKind::Syslog => all(crate::syslog::send(s, events)),
    }
}

/// POST and return the status, `Retry-After` and body (up to 16 MB).
fn post_read(
    url: &str,
    content_type: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<(u16, Option<u64>, String), String> {
    let mut req = http_agent().post(url).header("content-type", content_type);
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let mut resp = req.send(body).map_err(|e| format!("network: {e}"))?;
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
        .take(16 << 20)
        .read_to_string(&mut text);
    Ok((status, retry_after, text))
}

/// Elastic `_bulk` with `create`: per-item results. A 409 means the event
/// is already there (a re-send), which counts as delivered.
fn elastic(s: &SinkConfig, events: &[SecurityEvent], env: Env<'_>) -> (usize, Outcome) {
    let mut h = Vec::new();
    if let Some(k) = env_secret(env, &s.token_env) {
        h.push(("authorization", format!("ApiKey {k}")));
    }
    let base = s.url.as_deref().unwrap_or("").trim_end_matches('/');
    let body = siem::elastic_bulk(events, s.namespace.as_deref().unwrap_or("default"));
    let (status, retry, text) = match post_read(
        &format!("{base}/_bulk"),
        "application/x-ndjson",
        &h,
        body.as_bytes(),
    ) {
        Ok(r) => r,
        Err(e) => return (0, Outcome::Retry(e, None)),
    };
    let top = classify(status, retry, &text);
    if top != Outcome::Ok {
        return (0, top);
    }
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    if v["errors"] != serde_json::Value::Bool(true) {
        return (events.len(), Outcome::Ok);
    }
    for (i, item) in v["items"].as_array().into_iter().flatten().enumerate() {
        let st = item["create"]["status"].as_u64().unwrap_or(500) as u16;
        if (200..300).contains(&st) || st == 409 {
            continue;
        }
        let why = item["create"]["error"]["type"]
            .as_str()
            .unwrap_or("error")
            .to_owned();
        return (i, classify(st, None, &why));
    }
    (events.len(), Outcome::Ok)
}

/// Entra tokens per sink, reused until a minute before they expire.
static SENTINEL_TOKENS: std::sync::Mutex<BTreeMap<String, (String, i64)>> =
    std::sync::Mutex::new(BTreeMap::new());

fn form(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect::<String>()
    };
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn sentinel_token(s: &SinkConfig, env: Env<'_>, fresh: bool) -> Result<String, Outcome> {
    let now = now_ms();
    if !fresh
        && let Some((t, exp)) = SENTINEL_TOKENS
            .lock()
            .ok()
            .and_then(|m| m.get(&s.id).cloned())
        && exp > now
    {
        return Ok(t);
    }
    let secret = env_secret(env, &s.client_secret_env).ok_or_else(|| {
        Outcome::Config("the client secret's environment variable isn't set".into())
    })?;
    let url = s.token_url.clone().unwrap_or_else(|| {
        format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            s.tenant_id.as_deref().unwrap_or("")
        )
    });
    let body = form(&[
        ("client_id", s.client_id.as_deref().unwrap_or("")),
        ("client_secret", &secret),
        ("scope", "https://monitor.azure.com//.default"),
        ("grant_type", "client_credentials"),
    ]);
    let (status, retry, text) = post_read(
        &url,
        "application/x-www-form-urlencoded",
        &[],
        body.as_bytes(),
    )
    .map_err(|e| Outcome::Retry(e, None))?;
    match classify(status, retry, "") {
        Outcome::Ok => {}
        Outcome::Payload(_) => {
            // Entra answers 400 for a wrong client id or secret.
            return Err(Outcome::Config(format!(
                "the token request was refused (HTTP {status})"
            )));
        }
        other => return Err(other),
    }
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let token = v["access_token"]
        .as_str()
        .ok_or_else(|| Outcome::Retry("no access_token in the token response".into(), None))?
        .to_owned();
    let ttl = v["expires_in"].as_i64().unwrap_or(3600);
    if let Ok(mut m) = SENTINEL_TOKENS.lock() {
        m.insert(
            s.id.clone(),
            (token.clone(), now + (ttl - 60).max(0) * 1000),
        );
    }
    Ok(token)
}

/// Microsoft Sentinel through the Logs Ingestion API (a DCR stream).
fn sentinel(s: &SinkConfig, events: &[SecurityEvent], env: Env<'_>) -> Outcome {
    let base = s.url.as_deref().unwrap_or("").trim_end_matches('/');
    let url = format!(
        "{base}/dataCollectionRules/{}/streams/{}?api-version=2023-01-01",
        s.dcr_id.as_deref().unwrap_or(""),
        s.stream.as_deref().unwrap_or("Custom-HelmlockEvents")
    );
    let body = serde_json::Value::Array(events.iter().map(siem::asim).collect()).to_string();
    for fresh in [false, true] {
        let token = match sentinel_token(s, env, fresh) {
            Ok(t) => t,
            Err(o) => return o,
        };
        let o = post(
            &url,
            "application/json",
            &[("authorization", format!("Bearer {token}"))],
            body.as_bytes(),
        );
        // An expired token: get a fresh one and try once more.
        if matches!(&o, Outcome::Config(w) if w.starts_with("HTTP 401")) && !fresh {
            continue;
        }
        return o;
    }
    Outcome::Retry("token refresh failed".into(), None)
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
    let cfg = helmlock_store::blobs::S3Config {
        endpoint: s.endpoint.clone().unwrap_or_default(),
        bucket: s.bucket.clone().unwrap_or_default(),
        region: s.region.clone().unwrap_or_else(|| "us-east-1".into()),
        access_key_id: access,
        secret_access_key: secret,
        prefix: s.prefix.clone().unwrap_or_default(),
        allow_insecure_http: s.allow_private,
    };
    let client = match helmlock_store::blobs::S3Blobs::new(cfg) {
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
    let ts = helmlock_core::time::format_rfc3339_utc(first.time);
    let key = format!(
        "helmlock/{}/dt={}/hour={}/{}-{}.ndjson.zst",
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
    let Ok((count, oldest)) = helmlock_store::siem::backlog(conn, ty, *cursor) else {
        return 0;
    };
    let mut dropped = 0;
    if let Some(oldest) = oldest
        && now.saturating_sub(oldest) > max_age.saturating_mul(86_400_000)
        && let Ok(to) = helmlock_store::siem::rowid_before(conn, ty, now - max_age * 86_400_000)
        && to > *cursor
    {
        let left = helmlock_store::siem::backlog(conn, ty, to)
            .map(|(c, _)| c)
            .unwrap_or(count);
        dropped += count - left;
        *cursor = to;
    }
    let left = count - dropped;
    if left > max
        && let Ok(to) = helmlock_store::siem::skip(conn, ty, *cursor, left - max)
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
                let _ = helmlock_hooks::record_integrity(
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
                let Ok(page) = helmlock_store::siem::fetch(conn, *ty, cursor, PAGE) else {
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
                        &helmlock_core::ids::sha256_hex(format!("{now}{}", s.id).as_bytes())[..2],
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

// ---- `helmlock sinks` ------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub enum SinksCmd {
    /// The configured sinks and how delivery is going.
    List,
    /// Send one synthetic event to a sink and show what it answered.
    Test { id: String },
    /// Deliver everything pending now (for machines that don't keep
    /// `helmlock up` running).
    Flush,
}

fn synthetic() -> SecurityEvent {
    SecurityEvent {
        id: format!("gbt_{}", now_ms()),
        kind: "integrity".into(),
        time: now_ms(),
        severity: "info".into(),
        agent: "helmlock".into(),
        session_id: "sinks-test".into(),
        why: "A test event from `helmlock sinks test`.".into(),
        integrity_kind: Some("sink_test".into()),
        product_version: helmlock_core::product::VERSION.into(),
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
            helmlock_hooks::run_for(
                helmlock_hooks::agents::AgentKind::ClaudeCode,
                &|_| None,
                Some(&root),
                pre(id, cmd).to_string().as_bytes(),
                1_790_000_000_000,
                std::time::Instant::now(),
            );
        }
        helmlock_hooks::record_integrity(
            &root,
            "hook_removed",
            Some("codex"),
            "test".into(),
            1_790_000_000_000,
        )
        .expect("integrity");
        let mut store = Store::open_data_dir(&DataDir::at(root.clone())).expect("store");
        let mut w = helmlock_store::IngestWriter::new(&mut store);
        helmlock_ingest::HookSpoolAdapter::new(root.join("spool"))
            .poll(&mut w)
            .expect("import");
        drop(w);
        tmp
    }

    fn write_sinks(root: &Path, toml: &str) {
        std::fs::write(config_path(root), toml).expect("sinks.toml");
    }

    const NOW: i64 = 1_790_000_100_000;

    /// The S3 archive (C7a) against a mock S3: signed PUTs of zstd NDJSON
    /// objects under the documented key layout, OCSF by default, blocked
    /// actions included.
    #[test]
    fn s3_archive_puts_signed_compressed_ocsf_objects() {
        let d = data();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        type Put = (String, BTreeMap<String, String>, Vec<u8>);
        let got: Arc<Mutex<Vec<Put>>> = Arc::default();
        let g = got.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = std::io::BufReader::new(stream.try_clone().expect("clone"));
                let mut request = String::new();
                let _ = reader.read_line(&mut request);
                let mut headers = BTreeMap::new();
                let mut line = String::new();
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
                g.lock()
                    .expect("lock")
                    .push((request.trim().to_owned(), headers, body));
                let mut s = stream;
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"arch\"\nkind = \"s3\"\nendpoint = \"{endpoint}\"\nbucket = \"audit\"\naccess_key_env = \"HELMLOCK_TEST_S3_ID\"\nsecret_key_env = \"HELMLOCK_TEST_S3_SECRET\"\nallow_private = true\nevents = [\"decision\", \"integrity\"]\nmin_severity = \"info\"\n"
            ),
        );
        let env = |k: &str| match k {
            "HELMLOCK_TEST_S3_ID" => Some("AKIDEXAMPLE".to_owned()),
            "HELMLOCK_TEST_S3_SECRET" => {
                Some(concat!("wJalrXUtnFEMI", "/K7MDENG+bPxRfiCYEXAMPLEKEY").to_owned())
            }
            _ => None,
        };
        run_once_with(d.path(), NOW, &env);
        let puts = got.lock().expect("lock").clone();
        assert!(!puts.is_empty(), "objects were written");
        let mut text = String::new();
        for (request, headers, body) in &puts {
            assert!(request.starts_with("PUT /audit/helmlock/"), "{request}");
            assert!(
                (request.contains("/dt%3D") || request.contains("/dt="))
                    && request.contains(".ndjson.zst"),
                "{request}"
            );
            assert!(
                headers["authorization"].starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"),
                "SigV4"
            );
            let plain = zstd::decode_all(body.as_slice()).expect("zstd");
            text.push_str(&String::from_utf8(plain).expect("utf-8"));
        }
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).expect("NDJSON");
            assert!(v["class_uid"].as_i64().is_some(), "OCSF: {line}");
        }
        assert!(
            text.to_lowercase().contains("block"),
            "blocked actions are archived"
        );
        // Nothing new: nothing written again.
        run_once_with(d.path(), NOW + 1000, &env);
        assert_eq!(got.lock().expect("lock").len(), puts.len());
    }

    #[test]
    fn webhook_delivers_signed_events_once() {
        let d = data();
        let (url, got) = receiver(|_| (200, None));
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"wh\"\nkind = \"webhook\"\nurl = \"{url}\"\nsecret_env = \"HELMLOCK_TEST_WH_SECRET\"\nallow_private = true\nevents = [\"decision\", \"integrity\"]\nmin_severity = \"info\"\n"
            ),
        );
        let env = |k: &str| {
            (k == "HELMLOCK_TEST_WH_SECRET")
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
        let (url, otlp) = receiver(|_| (200, None));
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"p\"\nkind = \"otlp\"\nurl = \"{url}\"\nallow_private = true\n"
            ),
        );
        run_once(d.path(), NOW);
        assert!(load_state(d.path(), "p").paused.is_none());
        let otlp = otlp
            .lock()
            .expect("lock")
            .iter()
            .map(|g| g.body.clone())
            .collect::<String>();
        assert!(otlp.contains("resourceLogs"), "OTLP logs: {otlp}");
        assert!(
            otlp.to_lowercase().contains("block"),
            "blocked actions arrive"
        );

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
        assert!(
            text.to_lowercase().contains("block"),
            "blocked actions arrive"
        );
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
            std::fs::read_to_string(d.path().join("spool").join(helmlock_hooks::INTEGRITY_SPOOL))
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
        let r = helmlock_hooks::run_for(
            helmlock_hooks::agents::AgentKind::ClaudeCode,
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
    type Requests = Arc<Mutex<Vec<(String, Got)>>>;

    /// A receiver that sees the path and answers with a body.
    fn receiver2(
        answer: impl Fn(&str, &str) -> (u16, String) + Send + 'static,
    ) -> (String, Requests) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = std::io::BufReader::new(stream.try_clone().expect("clone"));
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                let mut headers = BTreeMap::new();
                let mut line = String::new();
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
                let (code, reply) = answer(&path, &body);
                g.lock().expect("lock").push((path, Got { headers, body }));
                let mut s = stream;
                let _ = write!(
                    s,
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        (url, got)
    }

    fn secrets(k: &str) -> Option<String> {
        match k {
            "T_TOKEN" => Some("tok-123".into()),
            "T_SECRET" => Some("client-secret".into()),
            _ => None,
        }
    }

    #[test]
    fn splunk_datadog_and_elastic() {
        let d = data();
        // Splunk HEC.
        let (url, got) = receiver2(|_, _| (200, "{\"text\":\"Success\",\"code\":0}".into()));
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"s\"\nkind = \"splunk_hec\"\nurl = \"{url}/services/collector/event\"\ntoken_env = \"T_TOKEN\"\nindex = \"sec\"\nallow_private = true\nevents = [\"decision\"]\n"
            ),
        );
        run_once_with(d.path(), NOW, &secrets);
        let g = got.lock().expect("lock").clone();
        assert_eq!(g[0].0, "/services/collector/event");
        assert_eq!(g[0].1.headers["authorization"], "Splunk tok-123");
        assert_eq!(g[0].1.body.lines().count(), 3);
        assert!(
            g[0].1.body.to_lowercase().contains("block"),
            "blocked actions arrive"
        );
        assert!(
            g[0].1
                .body
                .contains("\"sourcetype\":\"helmlock:agent:audit\"")
        );

        // Datadog.
        let (url, got) = receiver2(|_, _| (202, "{}".into()));
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"dd\"\nkind = \"datadog\"\nurl = \"{url}/api/v2/logs\"\ntoken_env = \"T_TOKEN\"\nallow_private = true\n"
            ),
        );
        run_once_with(d.path(), NOW, &secrets);
        let g = got.lock().expect("lock").clone();
        assert_eq!(g[0].1.headers["dd-api-key"], "tok-123");
        let v: serde_json::Value = serde_json::from_str(&g[0].1.body).expect("json");
        assert_eq!(v[0]["ddsource"], "helmlock");
        assert!(
            g.iter().any(|r| r.1.body.to_lowercase().contains("block")),
            "blocked actions arrive"
        );

        // Elastic: one item already there (409, a re-send), one refused.
        let (url, got) = receiver2(|_, body| {
            let n = body.lines().count() / 2;
            let items: Vec<String> = (0..n)
                .map(|i| match (n, i) {
                    (3, 1) => "{\"create\":{\"status\":409}}".to_owned(),
                    (3, 2) | (1, _) if body.contains("rm -rf") => {
                        "{\"create\":{\"status\":400,\"error\":{\"type\":\"mapper_parsing_exception\"}}}".to_owned()
                    }
                    _ => "{\"create\":{\"status\":201}}".to_owned(),
                })
                .collect();
            (
                200,
                format!("{{\"errors\":true,\"items\":[{}]}}", items.join(",")),
            )
        });
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"es\"\nkind = \"elastic\"\nurl = \"{url}\"\ntoken_env = \"T_TOKEN\"\nallow_private = true\nevents = [\"decision\"]\n"
            ),
        );
        run_once_with(d.path(), NOW, &secrets);
        let st = load_state(d.path(), "es");
        assert_eq!(st.quarantined, 1, "{st:?}");
        assert!(st.last_error.is_none(), "{st:?}");
        let g = got.lock().expect("lock").clone();
        assert_eq!(g[0].0, "/_bulk");
        assert_eq!(g[0].1.headers["authorization"], "ApiKey tok-123");
        assert!(
            g[0].1.body.to_lowercase().contains("block"),
            "blocked actions arrive"
        );
        assert!(
            g[0].1
                .body
                .contains("\"_index\":\"logs-helmlock.audit-default\"")
        );
    }

    #[test]
    fn sentinel_gets_a_token_then_ingests() {
        let d = data();
        let (url, got) = receiver2(|path, body| {
            if path.starts_with("/tenant/token") {
                assert!(
                    body.contains("grant_type=client_credentials")
                        && body.contains(concat!("client_", "secret=", "client-secret"))
                );
                (
                    200,
                    "{\"access_token\":\"aad-token\",\"expires_in\":3600}".into(),
                )
            } else {
                (204, String::new())
            }
        });
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"az\"\nkind = \"sentinel\"\nurl = \"{url}\"\ndcr_id = \"dcr-0123\"\nstream = \"Custom-HelmlockEvents\"\nclient_id = \"app\"\nclient_secret_env = \"T_SECRET\"\ntoken_url = \"{url}/tenant/token\"\nallow_private = true\nevents = [\"decision\"]\n"
            ),
        );
        run_once_with(d.path(), NOW, &secrets);
        let g = got.lock().expect("lock").clone();
        let ingest = g
            .iter()
            .find(|(p, _)| {
                p.starts_with("/dataCollectionRules/dcr-0123/streams/Custom-HelmlockEvents")
            })
            .expect("ingest");
        assert_eq!(ingest.1.headers["authorization"], "Bearer aad-token");
        let v: serde_json::Value = serde_json::from_str(&ingest.1.body).expect("json");
        assert_eq!(v[0]["EventSchema"], "AuditEvent");
        assert!(
            ingest.1.body.to_lowercase().contains("block"),
            "blocked actions arrive"
        );
        assert_eq!(load_state(d.path(), "az").sent, 3);
    }

    #[test]
    fn syslog_over_tcp_with_octet_counting_and_cef() {
        let d = data();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let got = Arc::new(Mutex::new(String::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            if let Some(Ok(mut s)) = listener.incoming().next() {
                let mut all = String::new();
                let _ = s.read_to_string(&mut all);
                *g.lock().expect("lock") = all;
            }
        });
        write_sinks(
            d.path(),
            &format!(
                "[[sink]]\nid = \"sl\"\nkind = \"syslog\"\nurl = \"tcp://{addr}\"\nsyslog_format = \"cef\"\nevents = [\"decision\"]\n"
            ),
        );
        run_once_with(d.path(), NOW, &secrets);
        std::thread::sleep(Duration::from_millis(200));
        let text = got.lock().expect("lock").clone();
        // Three octet-counted frames.
        let mut rest = text.as_str();
        let mut frames = 0;
        while let Some((len, tail)) = rest.split_once(' ') {
            let n: usize = len.parse().expect("length");
            assert!(
                tail[..n].contains("CEF:0|helmlock|helmlock|"),
                "{}",
                &tail[..n]
            );
            rest = &tail[n..];
            frames += 1;
        }
        assert_eq!(frames, 3, "{text}");
        assert!(
            text.to_lowercase().contains("block"),
            "blocked actions arrive: {text}"
        );
    }
    /// The Sentinel template declares exactly the columns `asim` writes.
    #[test]
    fn the_sentinel_template_matches_the_records() {
        let t: serde_json::Value =
            serde_json::from_str(include_str!("../../../content/sentinel/helmlock-dcr.json"))
                .expect("template");
        let mut declared: Vec<String> = t["variables"]["columns"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["name"].as_str().map(str::to_owned))
            .collect();
        let mut written: Vec<String> = siem::asim(&synthetic())
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        declared.sort();
        written.sort();
        assert_eq!(declared, written);
    }
}
