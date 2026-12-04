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
                let saved = Saved {
                    server: server.clone(),
                    token: v["access_token"].as_str().unwrap_or_default().to_owned(),
                    device_id: v["device_id"].as_str().unwrap_or_default().to_owned(),
                    org: v["org"].as_str().unwrap_or_default().to_owned(),
                };
                if saved.token.is_empty() {
                    bail!("unexpected answer from the server");
                }
                save(&saved)?;
                println!("Logged in to {server} (organization {}).", saved.org);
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
    println!("Logged out.");
    Ok(ExitCode::SUCCESS)
}
