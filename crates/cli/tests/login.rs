//! `glassbox login` / `logout` end to end (V1 B3): the real binary against a
//! real team server on a throwaway Postgres. The approval a person would
//! give in the browser is made through the same control-plane call the
//! approval endpoint uses.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use glassbox_server::team::{self, TeamConfig, TeamState};
use glassbox_store::crypto::MasterKey;
use glassbox_store::team::{Control, Role};

#[path = "../../store/tests/support/pg.rs"]
mod support;
use support::{R, start_pg};

fn glassbox(data: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_glassbox"));
    // Never the real Claude Code settings (`policy` commands can update
    // installed hooks).
    c.env("GLASSBOX_DATA_DIR", data)
        .env("GLASSBOX_LOG", "error")
        .env("CLAUDE_CONFIG_DIR", data.join("absent-claude-config"));
    c
}

#[test]
fn login_approve_and_logout() -> R {
    let Some(pg) = start_pg()? else {
        return Ok(());
    };
    let tag = std::process::id();
    let org = format!("cli_{tag}");
    let ctl = Arc::new(
        Control::open(&pg.url)?.with_master_key(MasterKey::from_hex(&MasterKey::generate_hex()?)?),
    );
    ctl.create_org(&org, "Cli")?;
    let user = ctl.create_user(
        &format!("cli{tag}@example.test"),
        "Cli",
        "a long enough password",
    )?;
    ctl.add_member(&org, &user.id, Role::Member)?;

    // A real server on a free loopback port.
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let origin = format!("http://127.0.0.1:{port}");
    let state = TeamState::new(
        TeamConfig {
            database_url: pg.url.clone(),
            public_origin: origin.clone(),
            blobs: None,
            allow_private_destinations: false,
        },
        ctl.clone(),
    );
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::thread::spawn(move || team::serve(state, addr));
    for _ in 0..50 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("data");
    assert!(
        !glassbox(&data)
            .args(["login", "http://example.test"])
            .output()?
            .status
            .success(),
        "plain http is refused off loopback"
    );

    let mut child = glassbox(&data)
        .args(["login", &origin, "--name", "test laptop"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("stdout")?;
    let mut lines = BufReader::new(stdout).lines();
    let mut code = None;
    for line in lines.by_ref() {
        let line = line?;
        if let Some(rest) = line.split("confirm the code ").nth(1) {
            code = rest.split('.').next().map(str::to_owned);
            break;
        }
    }
    // Keep reading, so the CLI can still print after approval.
    let rest =
        std::thread::spawn(move || lines.map_while(Result::ok).collect::<Vec<_>>().join("\n"));
    let code = code.ok_or("the CLI printed a code")?;
    assert_eq!(ctl.pending_device(&code)?.as_deref(), Some("test laptop"));
    assert!(ctl.decide_device(&code, &user.id, &org, true)?);
    let out = child.wait_with_output()?;
    let printed = rest.join().unwrap_or_default();
    let printed_login = printed.clone();
    assert!(
        out.status.success(),
        "login exits 0 after approval: {printed} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(printed.contains("Logged in"), "{printed}");

    // The token is saved privately and works.
    let saved = data.join("team.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&saved)?)?;
    let token = v["token"].as_str().ok_or("token")?.to_owned();
    assert_eq!(v["org"], org.as_str());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&saved)?.permissions().mode() & 0o077, 0);
    }
    assert!(ctl.device_login(&token)?.is_some());
    // Logging in twice is refused.
    assert!(
        !glassbox(&data)
            .args(["login", &origin])
            .output()?
            .status
            .success()
    );

    // Import synthetic sessions, then sync them (V1 B4).
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects");
    let none = tmp.path().join("absent");
    let out = glassbox(&data)
        .arg("import")
        .arg("--path")
        .arg(&fixtures)
        .env("GLASSBOX_CLAUDE_DIR", none.join("claude"))
        .env("CODEX_HOME", none.join("codex"))
        .env("GEMINI_CLI_HOME", none.join("gemini"))
        .env("CURSOR_CONFIG_DIR", none.join("cursor"))
        .env("COPILOT_HOME", none.join("copilot"))
        .env("GLASSBOX_CURSOR_USER_DIR", none.join("cursor-user"))
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Offline first: the server is unreachable, the sync fails and nothing
    // is lost; the next sync (back online) delivers everything.
    let team_json = data.join("team.json");
    let online = std::fs::read_to_string(&team_json)?;
    let dead = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    std::fs::write(
        &team_json,
        online.replace(&origin, &format!("http://127.0.0.1:{dead}")),
    )?;
    let out = glassbox(&data).arg("sync").output()?;
    assert!(!out.status.success(), "sync fails while offline");
    std::fs::write(&team_json, &online)?;
    let out = glassbox(&data).arg("sync").output()?;
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{printed} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        printed.contains("Synced") && !printed.contains("Synced 0 rows"),
        "{printed}"
    );
    let db = glassbox_store::pg::PgDb::connect(&pg.url, &org)?;
    let owners = glassbox_store::db::Db::query(&db, "SELECT DISTINCT user_id FROM sessions", &[])?;
    assert_eq!(owners.len(), 1);
    assert_eq!(
        owners[0].text(0)?,
        user.id,
        "the server decides who owns the data"
    );
    let n = glassbox_store::db::Db::query(&db, "SELECT count(*) FROM events", &[])?[0].int(0)?;
    assert!(n > 0);
    // Nothing new: the next sync sends nothing.
    let out = glassbox(&data).arg("sync").output()?;
    assert!(String::from_utf8_lossy(&out.stdout).contains("Synced 0 rows"));

    // Signed team policy (C8a). Login pinned the org's policy key.
    assert_eq!(v["policy_key"], ctl.policy_public_key(&org)?.as_str());
    let fp = glassbox_core::org_policy::key_fingerprint(&ctl.policy_public_key(&org)?)
        .ok_or("fingerprint")?;
    assert!(printed_login.contains(&fp), "{printed_login}");
    // The developer loosens the rule locally; the org floor wins.
    std::fs::write(
        data.join("rules.toml"),
        "[decisions]\n\"secret-read.ssh\" = \"observe\"\n",
    )?;
    let test = || {
        glassbox(&data)
            .args(["policy", "test", "cat ~/.ssh/id_rsa"])
            .output()
    };
    assert_eq!(test()?.status.code(), Some(0), "no org policy yet");
    ctl.push_policy(
        &org,
        "[decisions]\n\"secret-read.ssh\" = \"block\"\n",
        false,
        None,
    )?;
    let out = glassbox(&data).arg("sync").output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(data.join("org-policy.json").exists());
    let out = test()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(2), "the org floor blocks: {text}");
    assert!(text.contains("(org)"), "{text}");
    let out = glassbox(&data).args(["pause", "--for", "10m"]).output()?;
    assert!(!out.status.success(), "the org forbids pausing");
    assert!(String::from_utf8_lossy(&out.stderr).contains("doesn't allow pausing"));

    // An exemption: requested from the laptop, granted by an admin, in
    // force after the next sync.
    let out = glassbox(&data)
        .args([
            "exempt",
            "request",
            "--rule",
            "secret-read.ssh",
            "--scope",
            "all",
            "--for",
            "1d",
            "--reason",
            "synthetic test",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let requests = ctl.exemption_requests(&org)?;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].user_id, user.id, "the server decides who asked");
    ctl.decide_exemption(&org, &requests[0].id, true)?;
    assert!(glassbox(&data).arg("sync").output()?.status.success());
    let out = test()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(0), "exempted: {text}");
    assert!(text.contains(&requests[0].id), "{text}");
    let out = glassbox(&data).args(["exempt", "list"]).output()?;
    assert!(String::from_utf8_lossy(&out.stdout).contains(&requests[0].id));

    // A cached policy edited on disk no longer verifies: it's ignored and
    // reported, and sync replaces it with the server's copy.
    let cached = data.join("org-policy.json");
    let good = std::fs::read_to_string(&cached)?;
    std::fs::write(&cached, good.replace("block", "warn"))?;
    assert!(
        !glassbox(&data)
            .args(["exempt", "list"])
            .output()?
            .status
            .success()
    );

    // Logout revokes the token and removes the file.
    let out = glassbox(&data).arg("logout").output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(ctl.device_login(&token)?.is_none());
    assert!(!saved.exists());
    assert!(!cached.exists(), "logout drops the organization's policy");
    assert!(
        !data.join("sync.json").exists(),
        "logout forgets the sync position"
    );
    let out = glassbox(&data).arg("sync").output()?;
    assert!(!out.status.success(), "sync needs a login");
    ctl.delete_org(&org)?;
    Ok(())
}
