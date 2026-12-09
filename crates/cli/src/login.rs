//! `glassbox login` / `logout` (V1 B3): connect this laptop to a team server
//! with the device authorization flow (RFC 8628).
//!
//! The device token is stored in `<data dir>/team.json`, readable only by
//! the user (like the database and signing key in the same directory).
//! Nothing is uploaded yet; sync arrives in B4.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use glassbox_store::DataDir;
use serde_json::{Value, json};

/// Saved login. Kept out of logs and `Debug`.
pub struct Saved {
    pub server: String,
    pub token: String,
    pub device_id: String,
    pub org: String,
    /// The org policy key pinned at login (hex Ed25519; C8a).
    pub policy_key: String,
}

fn file() -> anyhow::Result<PathBuf> {
    Ok(DataDir::resolve()?.root().join("team.json"))
}

pub fn load() -> anyhow::Result<Option<Saved>> {
    let path = file()?;
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let v: Value = serde_json::from_str(&text).context("team.json is not valid JSON")?;
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    Ok(Some(Saved {
        server: s("server"),
        token: s("token"),
        device_id: s("device_id"),
        org: s("org"),
        policy_key: s("policy_key"),
    }))
}

fn save(saved: &Saved) -> anyhow::Result<()> {
    let dir = DataDir::resolve()?;
    dir.ensure()?;
    let path = file()?;
    let body = json!({
        "server": saved.server,
        "token": saved.token,
        "device_id": saved.device_id,
        "org": saved.org,
        "policy_key": saved.policy_key,
    });
    // Create private first, then write, so the token is never world-readable.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path)?;
    glassbox_store::paths::restrict_file(&path)?;
    std::io::Write::write_all(&mut f, format!("{body:#}\n").as_bytes())?;
    Ok(())
}

/// `https://host[:port]`, or `http://` on loopback only.
fn server_url(raw: &str) -> anyhow::Result<String> {
    let url = raw.trim().trim_end_matches('/').to_owned();
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        let host = r.split(['/', ':']).next().unwrap_or_default();
        if !matches!(host, "127.0.0.1" | "localhost" | "[") {
            bail!("the team server must use https:// (http:// is allowed only on localhost)");
        }
        r
    } else {
        bail!("the server URL must start with https://");
    };
    if rest.is_empty() || rest.contains(['@', '?', '#']) {
        bail!("invalid server URL {raw:?}");
    }
    Ok(url)
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .max_redirects(0)
        .build()
        .into()
}

/// POST JSON; returns (status, body as JSON or Null).
fn post(
    agent: &ureq::Agent,
    url: &str,
    body: &Value,
    bearer: Option<&str>,
) -> anyhow::Result<(u16, Value)> {
    let mut req = agent.post(url).header("content-type", "application/json");
    if let Some(t) = bearer {
        req = req.header("authorization", &format!("Bearer {t}"));
    }
    let mut resp = req
        .send(body.to_string())
        .with_context(|| format!("contacting {url}"))?;
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_string()
        .unwrap_or_default();
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

/// GET; returns (status, body as JSON or Null).
fn get(agent: &ureq::Agent, url: &str, bearer: &str) -> anyhow::Result<(u16, Value)> {
    let mut resp = agent
        .get(url)
        .header("authorization", &format!("Bearer {bearer}"))
        .call()
        .with_context(|| format!("contacting {url}"))?;
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .with_config()
        .limit(8 * 1024 * 1024)
        .read_to_string()
        .unwrap_or_default();
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

/// The organization's policy key, to pin (empty if the server predates
/// signed team policy).
fn fetch_policy_key(agent: &ureq::Agent, saved: &Saved) -> anyhow::Result<String> {
    let (status, v) = get(
        agent,
        &format!("{}/api/v1/policy/key", saved.server),
        &saved.token,
    )?;
    match status {
        200 => {
            let key = v["public_key"].as_str().unwrap_or_default();
            if glassbox_core::ledger::verifying_key_from_hex(key).is_none() {
                bail!("the server sent an invalid policy key");
            }
            Ok(key.to_owned())
        }
        404 => Ok(String::new()),
        s => bail!("couldn't fetch the organization's policy key (HTTP {s})"),
    }
}

/// Fetch the organization's signed policy and cache it if it verifies
/// against the pinned key. A bad one keeps the cached version and is
/// recorded as an integrity event. Returns the version in force.
fn fetch_policy(agent: &ureq::Agent, saved: &Saved) -> anyhow::Result<Option<u64>> {
    if saved.policy_key.is_empty() {
        return Ok(None);
    }
    let root = DataDir::resolve()?.root().to_path_buf();
    let (status, v) = get(
        agent,
        &format!("{}/api/v1/policy", saved.server),
        &saved.token,
    )?;
    match status {
        200 => {}
        204 | 404 => return Ok(None),
        s => bail!("couldn't fetch the organization's policy (HTTP {s})"),
    }
    let now = crate::now_ms();
    let doc: Option<glassbox_core::org_policy::OrgPolicy> = serde_json::from_value(v).ok();
    match doc {
        Some(doc) if doc.org == saved.org && doc.verify(&saved.policy_key) => {
            glassbox_store::org::save(&root, &doc)?;
            Ok(Some(doc.version))
        }
        _ => {
            let _ = glassbox_hooks::record_integrity(
                &root,
                "org_policy_invalid",
                None,
                "the team server sent a policy that doesn't verify with the pinned key; the cached one stays in force".into(),
                now,
            );
            bail!("the organization's policy didn't verify with the key pinned at login")
        }
    }
}

pub fn login(server: &str, name: Option<String>) -> anyhow::Result<ExitCode> {
    if let Some(s) = load()? {
        bail!(
            "already logged in to {} (organization {}); run `glassbox logout` first",
            s.server,
            s.org
        );
    }
    let server = server_url(server)?;
    let agent = agent();
    crate::managed::check_login(&server, "")?;
    // The name is shown to the approver; don't reveal the hostname by default.
    let name = name.unwrap_or_else(|| format!("glassbox on {}", std::env::consts::OS));
    let (status, start) = post(
        &agent,
        &format!("{server}/api/v1/device/code"),
        &json!({ "name": name }),
        None,
    )?;
    if status != 200 {
        bail!("the server refused to start a login (HTTP {status})");
    }
    let (Some(device_code), Some(user_code), Some(uri)) = (
        start["device_code"].as_str(),
        start["user_code"].as_str(),
        start["verification_uri_complete"].as_str(),
    ) else {
        bail!("unexpected answer from the server");
    };
    let mut interval = start["interval"].as_u64().unwrap_or(5).clamp(1, 60);
    let expires =
        Instant::now() + Duration::from_secs(start["expires_in"].as_u64().unwrap_or(600).min(3600));
    println!(
        "To connect this computer, open:\n\n    {uri}\n\nand confirm the code {user_code}. Waiting..."
    );
    loop {
        if Instant::now() >= expires {
            bail!("the code expired; run `glassbox login` again");
        }
        std::thread::sleep(Duration::from_secs(interval));
        let (status, v) = post(
            &agent,
            &format!("{server}/api/v1/device/token"),
            &json!({ "device_code": device_code }),
            None,
        )?;
        match (status, v["error"].as_str()) {
            (200, _) => {
                let mut saved = Saved {
                    server: server.clone(),
                    token: v["access_token"].as_str().unwrap_or_default().to_owned(),
                    device_id: v["device_id"].as_str().unwrap_or_default().to_owned(),
                    org: v["org"].as_str().unwrap_or_default().to_owned(),
                    policy_key: String::new(),
                };
                if saved.token.is_empty() {
                    bail!("unexpected answer from the server");
                }
                saved.policy_key = fetch_policy_key(&agent, &saved)?;
                crate::managed::check_login(&server, &saved.policy_key)?;
                save(&saved)?;
                println!("Logged in to {server} (organization {}).", saved.org);
                if let Some(fp) = glassbox_core::org_policy::key_fingerprint(&saved.policy_key) {
                    println!(
                        "Pinned the organization's policy key {fp}. Compare it with your admin's (`glassbox server policy key`)."
                    );
                }
                return Ok(ExitCode::SUCCESS);
            }
            (_, Some("authorization_pending")) => {}
            (_, Some("slow_down")) | (429, _) => interval = (interval + 5).min(60),
            (_, Some("access_denied")) => bail!("the login was denied"),
            (_, Some("expired_token")) => bail!("the code expired; run `glassbox login` again"),
            (s, _) => bail!("unexpected answer from the server (HTTP {s})"),
        }
    }
}

pub fn logout() -> anyhow::Result<ExitCode> {
    let Some(saved) = load()? else {
        println!("Not logged in.");
        return Ok(ExitCode::SUCCESS);
    };
    // Revoke on the server first; remove the local token either way.
    match post(
        &agent(),
        &format!("{}/api/v1/device/logout", saved.server),
        &json!({}),
        Some(&saved.token),
    ) {
        Ok((204, _)) => println!("Revoked this computer's access to {}.", saved.server),
        Ok((s, _)) => {
            eprintln!("warning: the server answered HTTP {s}; the token may already be revoked")
        }
        Err(e) => eprintln!(
            "warning: couldn't reach the server ({e:#}); revoke this device in the web UI"
        ),
    }
    std::fs::remove_file(file()?)?;
    // The policy came from that organization.
    let _ = std::fs::remove_file(DataDir::resolve()?.root().join(glassbox_store::org::FILE));
    // A later login (maybe as someone else) starts its sync from scratch.
    let _ = std::fs::remove_file(cursor_file()?);
    println!("Logged out.");
    Ok(ExitCode::SUCCESS)
}

// ---- sync (V1 B4) ------------------------------------------------------------

use glassbox_store::sync::{self, Cursor};

/// Where this laptop's sync stopped, per server and organization.
fn cursor_file() -> anyhow::Result<PathBuf> {
    Ok(DataDir::resolve()?.root().join("sync.json"))
}

fn load_cursor(saved: &Saved) -> Cursor {
    let Ok(text) = std::fs::read_to_string(cursor_file().unwrap_or_default()) else {
        return Cursor::default();
    };
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    // A cursor for another server or org doesn't apply.
    if v["server"] != saved.server.as_str() || v["org"] != saved.org.as_str() {
        return Cursor::default();
    }
    serde_json::from_value(v["cursor"].clone()).unwrap_or_default()
}

fn save_cursor(saved: &Saved, cursor: &Cursor) -> anyhow::Result<()> {
    let path = cursor_file()?;
    let body = json!({ "server": saved.server, "org": saved.org, "cursor": cursor });
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, format!("{body:#}\n"))?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Totals of one sync run.
#[derive(Debug, Default)]
pub struct SyncTotals {
    pub batches: u64,
    pub rows: u64,
    pub blobs: u64,
    /// The organization's policy version in force after this run.
    pub policy_version: Option<u64>,
}

/// Upload everything new since the last sync. Each accepted batch moves
/// the saved cursor, so an interrupted run resumes where it stopped.
pub fn sync_once(db_path: &std::path::Path) -> anyhow::Result<Option<SyncTotals>> {
    let Some(saved) = load()? else {
        return Ok(None);
    };
    let agent = agent();
    if !db_path.exists() {
        // Nothing to upload yet, but the organization's policy still applies.
        return Ok(Some(SyncTotals {
            policy_version: fetch_policy(&agent, &saved)?,
            ..SyncTotals::default()
        }));
    }
    let store = glassbox_store::Store::open_read_only(db_path)?;
    let mut cursor = load_cursor(&saved);
    let mut totals = SyncTotals::default();
    loop {
        let (batch, next) = sync::collect(store.conn(), &cursor)?;
        if batch.is_empty() {
            if next != cursor {
                save_cursor(&saved, &next)?;
            }
            totals.policy_version = fetch_policy(&agent, &saved)?;
            return Ok(Some(totals));
        }
        let (status, v) = post(
            &agent,
            &format!("{}/api/v1/sync", saved.server),
            &serde_json::to_value(&batch)?,
            Some(&saved.token),
        )?;
        match status {
            200 => {}
            401 => bail!(
                "this computer's access was revoked; run `glassbox logout`, then `glassbox login`"
            ),
            400 => bail!(
                "the server refused a batch: {}",
                v["error"].as_str().unwrap_or("invalid")
            ),
            s => bail!("sync failed (HTTP {s}); it will resume from the same point next time"),
        }
        totals.batches += 1;
        totals.rows += v["stats"]["rows"].as_u64().unwrap_or(0);
        totals.blobs += v["stats"]["blobs"].as_u64().unwrap_or(0);
        cursor = next;
        save_cursor(&saved, &cursor)?;
    }
}

pub fn sync_cmd() -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    match sync_once(&dir.db_path())? {
        None => bail!("not logged in to a team server; run `glassbox login <server>` first"),
        Some(t) => {
            println!(
                "Synced {} rows and {} full outputs in {} batches (redacted; raw records stay on this computer).",
                t.rows, t.blobs, t.batches
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// While `glassbox up` runs: sync every 30 s, backing off after failures.
pub fn spawn_background_sync(db_path: PathBuf) -> Option<String> {
    let saved = load().ok().flatten()?;
    let server = saved.server.clone();
    let _ = std::thread::Builder::new()
        .name("glassbox-sync".into())
        .spawn(move || {
            let mut wait = Duration::from_secs(30);
            loop {
                match sync_once(&db_path) {
                    Ok(_) => wait = Duration::from_secs(30),
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "team sync failed; will retry");
                        wait = (wait * 2).min(Duration::from_secs(15 * 60));
                    }
                }
                std::thread::sleep(wait);
            }
        });
    Some(server)
}

// ---- exemptions (Phase C, C8a) ---------------------------------------------

#[derive(Debug, clap::Subcommand)]
pub enum ExemptCmd {
    /// Request an exemption from a rule of the organization's policy.
    Request {
        /// The rule, e.g. secret-read.env-file.
        #[arg(long)]
        rule: String,
        /// `project`: this directory and everything under it (default);
        /// `all`: every project.
        #[arg(long, default_value = "project")]
        scope: String,
        /// How long, e.g. 8h or 7d (up to 90 days).
        #[arg(long = "for", default_value = "7d")]
        for_: String,
        /// Why (the admin sees it).
        #[arg(long)]
        reason: String,
    },
    /// Show the exemptions in force on this computer.
    List,
}

pub fn exempt(cmd: ExemptCmd) -> anyhow::Result<ExitCode> {
    match cmd {
        ExemptCmd::Request {
            rule,
            scope,
            for_,
            reason,
        } => {
            let Some(saved) = load()? else {
                bail!("not logged in to a team server; run `glassbox login <server>` first");
            };
            let project = match scope.as_str() {
                "project" => Some(std::env::current_dir()?.display().to_string()),
                "all" => None,
                _ => bail!("--scope is project or all"),
            };
            // Days are allowed here (not for `pause`): exemptions run up to 90.
            let d = match for_.trim().strip_suffix('d') {
                Some(n) => Duration::from_secs(
                    n.parse::<u64>()
                        .map_err(|_| anyhow::anyhow!("bad duration {for_:?} (e.g. 8h, 7d)"))?
                        * 86_400,
                ),
                None => crate::policy::parse_duration(&for_).map_err(anyhow::Error::msg)?,
            };
            let until = crate::now_ms() + i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
            let (status, v) = post(
                &agent(),
                &format!("{}/api/v1/exemptions", saved.server),
                &json!({ "rule": rule, "project": project, "until": until, "reason": reason }),
                Some(&saved.token),
            )?;
            match status {
                201 => {
                    println!(
                        "Requested exemption {} from {rule}. Once an admin grants it, the next sync brings it here.",
                        v["id"].as_str().unwrap_or("?")
                    );
                    Ok(ExitCode::SUCCESS)
                }
                400 => bail!(
                    "the server refused the request: {}",
                    v["error"].as_str().unwrap_or("invalid")
                ),
                401 => bail!("this computer's access was revoked; log in again"),
                404 => bail!("this team server doesn't support exemptions yet"),
                s => bail!("the request failed (HTTP {s})"),
            }
        }
        ExemptCmd::List => {
            let root = DataDir::resolve()?.root().to_path_buf();
            match glassbox_store::org::load(&root) {
                Err(why) => bail!("the cached organization policy is invalid: {why}"),
                Ok(None) => println!("No organization policy on this computer."),
                Ok(Some(doc)) => {
                    let now = crate::now_ms();
                    println!("Organization {} policy version {}.", doc.org, doc.version);
                    let live: Vec<_> = doc.exemptions.iter().filter(|e| e.until > now).collect();
                    if live.is_empty() {
                        println!("No exemptions in force.");
                    }
                    for e in live {
                        println!(
                            "{}: {} in {} until {}",
                            e.id,
                            e.rule,
                            e.project.as_deref().unwrap_or("all projects"),
                            glassbox_core::time::format_rfc3339_utc(e.until)
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

// ---- team approvals (Phase C, C8b) ------------------------------------------

/// Forward team approval requests to the team server and bring back its
/// signed answers, once. Returns how many answers were recorded.
pub fn team_approvals_once(
    root: &std::path::Path,
    agent: &ureq::Agent,
    saved: &Saved,
    forwarded: &mut std::collections::HashSet<String>,
) -> anyhow::Result<usize> {
    use glassbox_hooks::approval;
    let Some(key) = approval::key(root, false)? else {
        return Ok(0);
    };
    let now = crate::now_ms();
    let mut answered = 0;
    for r in approval::pending_team(root, &key, now) {
        if !forwarded.contains(&r.id) {
            // The code and MAC are local secrets; the server needs neither.
            let mut sent = r.clone();
            sent.code.clear();
            sent.mac.clear();
            let (status, v) = post(
                agent,
                &format!("{}/api/v1/device/approvals", saved.server),
                &serde_json::to_value(&sent)?,
                Some(&saved.token),
            )?;
            match status {
                201 => {
                    eprintln!(
                        "Sent approval request {} to your team: {}",
                        r.id,
                        printable(&r.why)
                    );
                    forwarded.insert(r.id.clone());
                }
                400 => {
                    tracing::warn!(id = %r.id, error = %v["error"].as_str().unwrap_or("invalid"), "the team server refused an approval request");
                    forwarded.insert(r.id.clone());
                    continue;
                }
                s => bail!("forwarding an approval request failed (HTTP {s})"),
            }
        }
        let (status, v) = get(
            agent,
            &format!("{}/api/v1/device/approvals/{}", saved.server, r.id),
            &saved.token,
        )?;
        if status != 200 {
            continue;
        }
        match serde_json::from_value::<glassbox_core::approval::TeamAnswer>(v) {
            Ok(t) => match approval::record_team_answer(root, t, crate::now_ms()) {
                Ok(a) => {
                    eprintln!(
                        "Your team {} request {} ({}).",
                        a.verdict.as_str(),
                        a.id,
                        printable(&a.answerer)
                    );
                    answered += 1;
                }
                Err(e) => {
                    tracing::warn!(id = %r.id, error = %e, "a team answer was rejected");
                    let _ = glassbox_hooks::record_integrity(
                        root,
                        "team_answer_invalid",
                        None,
                        format!("a team approval answer for {} didn't verify: {e}", r.id),
                        crate::now_ms(),
                    );
                }
            },
            Err(_) => tracing::warn!(id = %r.id, "unreadable team answer"),
        }
    }
    Ok(answered)
}

/// Text from elsewhere, without control characters (terminal escapes).
fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// While `glassbox up` runs and this computer is logged in: forward team
/// approval requests every 2 s.
pub fn spawn_team_approvals(root: PathBuf) {
    let _ = std::thread::Builder::new()
        .name("glassbox-team-approvals".into())
        .spawn(move || {
            let agent = agent();
            let mut forwarded = std::collections::HashSet::new();
            loop {
                if let Ok(Some(saved)) = load()
                    && !saved.policy_key.is_empty()
                    && let Err(e) = team_approvals_once(&root, &agent, &saved, &mut forwarded)
                {
                    tracing::warn!(error = %format!("{e:#}"), "team approvals: will retry");
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        });
}
