//! API and security tests: auth, Host/Origin guards, headers, JSON shapes.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use helmlock_ingest::ClaudeCodeAdapter;
use helmlock_server::{AppState, CSP, router};
use helmlock_store::{DataDir, IngestWriter, Store};
use serde_json::Value;
use tower::ServiceExt;

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PORT: u16 = 45_123;
const TOKEN: &str = "test-token-0123456789";

struct Env {
    _tmp: tempfile::TempDir,
    db: PathBuf,
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

/// A database imported from the synthetic fixtures, plus one hostile session.
fn setup() -> R<Env> {
    let tmp = tempfile::tempdir()?;
    let dd = DataDir::at(tmp.path().join("data"));
    let mut store = Store::open_data_dir(&dd)?;
    let hostile = tmp.path().join("hostile");
    std::fs::create_dir_all(hostile.join("-x"))?;
    std::fs::write(
        hostile.join("-x/xss.jsonl"),
        r#"{"type":"user","uuid":"h1","sessionId":"xss","promptId":"p","timestamp":"2026-02-01T00:00:00Z","cwd":"/tmp/<img src=x onerror=alert(1)>","message":{"content":"<script>alert(1)</script>"}}
"#,
    )?;
    {
        let mut w = IngestWriter::new(&mut store);
        ClaudeCodeAdapter::new(fixtures()).poll(&mut w)?;
        ClaudeCodeAdapter::new(&hostile).poll(&mut w)?;
    }
    Ok(Env {
        db: dd.db_path(),
        _tmp: tmp,
    })
}

fn app(env: &Env) -> R<axum::Router> {
    Ok(router(AppState::new(&env.db, TOKEN.to_owned(), PORT)?))
}

fn get(path: &str) -> axum::http::request::Builder {
    Request::get(path).header(header::HOST, format!("127.0.0.1:{PORT}"))
}

async fn send(app: &axum::Router, req: Request<Body>) -> R<Response> {
    Ok(app.clone().oneshot(req).await?)
}

async fn body_json(resp: Response) -> R<Value> {
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

async fn body_text(resp: Response) -> R<String> {
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024).await?;
    Ok(String::from_utf8(bytes.to_vec())?)
}

/// Log in and return the `name=value` cookie pair.
async fn login(app: &axum::Router) -> R<String> {
    let resp = send(app, get(&format!("/auth?t={TOKEN}")).body(Body::empty())?).await?;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/");
    let set = resp.headers()[header::SET_COOKIE].to_str()?.to_owned();
    assert!(set.contains("HttpOnly"), "{set}");
    assert!(set.contains("SameSite=Strict"), "{set}");
    assert!(set.contains("Path=/"), "{set}");
    assert!(!set.contains(TOKEN), "the cookie must not be the URL token");
    Ok(set.split(';').next().unwrap_or_default().to_owned())
}

fn rt() -> R<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

#[test]
fn unauthenticated_requests_are_refused() -> R {
    let env = setup()?;
    let app = app(&env)?;
    rt()?.block_on(async {
        let api = send(&app, get("/api/v1/sessions").body(Body::empty())?).await?;
        assert_eq!(api.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(api.headers()[header::CONTENT_SECURITY_POLICY], CSP);
        assert_eq!(body_json(api).await?["error"], "unauthorized");

        let page = send(&app, get("/").body(Body::empty())?).await?;
        assert_eq!(page.status(), StatusCode::UNAUTHORIZED);
        assert!(body_text(page).await?.contains("sign-in link"));

        for bad in [
            "/auth",
            "/auth?t=",
            "/auth?t=wrong",
            "/auth?t=test-token-012345678",
        ] {
            let r = send(&app, get(bad).body(Body::empty())?).await?;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{bad}");
            assert!(r.headers().get(header::SET_COOKIE).is_none(), "{bad}");
        }
        // A forged cookie with the right name doesn't work either.
        let forged = send(
            &app,
            get("/api/v1/sessions")
                .header(header::COOKIE, format!("helmlock_{PORT}={TOKEN}"))
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    })
}

#[test]
fn host_origin_and_fetch_site_guards() -> R {
    let env = setup()?;
    let app = app(&env)?;
    rt()?.block_on(async {
        let cookie = login(&app).await?;
        let with = |b: axum::http::request::Builder| b.header(header::COOKIE, cookie.clone());

        // DNS rebinding: any other Host is refused, even with a valid cookie.
        for host in [
            "evil.example:45123".to_owned(),
            format!("127.0.0.1:{}", PORT + 1),
            "127.0.0.1".to_owned(),
            format!("127.0.0.1.evil.example:{PORT}"),
        ] {
            let r = send(
                &app,
                with(Request::get("/api/v1/sessions").header(header::HOST, &host))
                    .body(Body::empty())?,
            )
            .await?;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{host}");
            assert_eq!(r.headers()[header::CONTENT_SECURITY_POLICY], CSP);
        }
        let no_host = send(
            &app,
            with(Request::get("/api/v1/sessions")).body(Body::empty())?,
        )
        .await?;
        assert_eq!(no_host.status(), StatusCode::FORBIDDEN);

        let localhost = send(
            &app,
            with(Request::get("/api/v1/meta").header(header::HOST, format!("localhost:{PORT}")))
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(localhost.status(), StatusCode::OK);

        // Cross-site requests.
        let evil_origin = send(
            &app,
            with(get("/api/v1/sessions").header(header::ORIGIN, "https://evil.example"))
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(evil_origin.status(), StatusCode::FORBIDDEN);
        let same_origin = send(
            &app,
            with(
                get("/api/v1/sessions").header(header::ORIGIN, format!("http://127.0.0.1:{PORT}")),
            )
            .body(Body::empty())?,
        )
        .await?;
        assert_eq!(same_origin.status(), StatusCode::OK);
        let cross_site = send(
            &app,
            with(get("/api/v1/sessions").header("sec-fetch-site", "cross-site"))
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

        // Nothing mutates in this API.
        let post = send(
            &app,
            with(
                Request::post("/api/v1/sessions").header(header::HOST, format!("127.0.0.1:{PORT}")),
            )
            .body(Body::empty())?,
        )
        .await?;
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
        Ok(())
    })
}

#[test]
fn sessions_and_events_api() -> R {
    let env = setup()?;
    let app = app(&env)?;
    rt()?.block_on(async {
        let cookie = login(&app).await?;
        let call = |path: String| {
            get(&path)
                .header(header::COOKIE, cookie.clone())
                .body(Body::empty())
        };

        let resp = send(&app, call("/api/v1/sessions".into())?).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let v = body_json(resp).await?;
        let ids: Vec<&str> = v["sessions"]
            .as_array()
            .ok_or("array")?
            .iter()
            .filter_map(|s| s["id"].as_str())
            .collect();
        assert_eq!(
            ids,
            ["xss", "sess-messy", "sess-sub", "sess-edits", "sess-normal"]
        );

        let normal =
            body_json(send(&app, call("/api/v1/sessions/sess-normal".into())?).await?).await?;
        assert_eq!(normal["title"], "Fix the failing build");
        assert_eq!(normal["event_count"], 15);
        assert_eq!(normal["action_count"], 4);
        assert_eq!(normal["tokens"]["input"], 316);
        assert_eq!(normal["models"][1], "claude-opus-4-1");
        // First MCP server (low) and first web domain (info) in this DB.
        assert_eq!(normal["risk_max"], "low");
        assert_eq!(normal["risk_counts"]["low"], 1);
        assert_eq!(normal["risk_counts"]["info"], 1);
        let evs = body_json(send(&app, call("/api/v1/sessions/sess-normal/events".into())?).await?)
            .await?;
        let mcp = evs["events"]
            .as_array()
            .ok_or("array")?
            .iter()
            .find(|e| e["kind"] == "mcp_call")
            .ok_or("mcp call")?;
        assert_eq!(mcp["risk_max"], "low");
        assert_eq!(mcp["risks"][0]["rule_id"], "supply-chain.new-mcp-server");
        assert!(
            mcp["risks"][0]["explanation"]
                .as_str()
                .unwrap_or("")
                .contains("`tracker`")
        );
        assert_eq!(mcp["risks"][0]["heuristic"], false);

        let missing = send(&app, call("/api/v1/sessions/nope".into())?).await?;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let missing = send(&app, call("/api/v1/sessions/nope/events".into())?).await?;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let unknown = send(&app, call("/api/v1/whatever".into())?).await?;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        // Paging, in display order.
        let page = body_json(
            send(
                &app,
                call("/api/v1/sessions/sess-normal/events?limit=5".into())?,
            )
            .await?,
        )
        .await?;
        assert_eq!(page["total"], 15);
        assert_eq!(page["next_offset"], 5);
        let evs = page["events"].as_array().ok_or("array")?;
        assert_eq!(evs.len(), 5);
        assert_eq!(evs[0]["kind"], "user_prompt");
        let ts: Vec<i64> = evs.iter().filter_map(|e| e["ts"].as_i64()).collect();
        assert!(ts.windows(2).all(|w| w[0] <= w[1]));
        let last = body_json(
            send(
                &app,
                call("/api/v1/sessions/sess-normal/events?offset=10&limit=100".into())?,
            )
            .await?,
        )
        .await?;
        assert_eq!(last["events"].as_array().map(Vec::len), Some(5));
        assert!(last["next_offset"].is_null());

        // Event shape: a shell result joined to its call.
        let all = body_json(send(&app, call("/api/v1/sessions/sess-normal/events".into())?).await?)
            .await?;
        let evs = all["events"].as_array().ok_or("array")?;
        let call_ev = evs
            .iter()
            .find(|e| e["tool_use_id"] == "toolu_bash1" && e["kind"] == "shell_command")
            .ok_or("call")?;
        let result = evs
            .iter()
            .find(|e| e["tool_use_id"] == "toolu_bash1" && e["kind"] == "tool_result")
            .ok_or("result")?;
        assert_eq!(result["parent_id"], call_ev["id"]);
        assert_eq!(result["tool_name"], "Bash");
        assert_eq!(result["exit_code"], 101);
        assert_eq!(result["exit_code_origin"], "parsed_from_text");
        assert_eq!(call_ev["input"]["command"], "cargo build");
        assert_eq!(result["output"]["truncated"], false);
        assert_eq!(call_ev["raw"]["origin"], "-tmp-demo/sess-normal.jsonl");

        // Edits carry their hunks; long outputs say a full copy exists.
        let edits =
            body_json(send(&app, call("/api/v1/sessions/sess-edits/events".into())?).await?)
                .await?;
        let evs = edits["events"].as_array().ok_or("array")?;
        let edit = evs
            .iter()
            .find(|e| e["tool_use_id"] == "toolu_edit1" && e["kind"] == "tool_result")
            .ok_or("edit")?;
        assert_eq!(edit["file"]["op"], "edit");
        assert_eq!(
            edit["file"]["hunks"][0]["lines"][1],
            "+pub fn x() -> u8 { 1 }"
        );
        let long = evs
            .iter()
            .find(|e| e["tool_use_id"] == "toolu_long" && e["kind"] == "tool_result")
            .ok_or("long")?;
        assert_eq!(long["output"]["truncated"], true);
        assert_eq!(long["output"]["has_full"], true);
        Ok(())
    })
}

#[test]
fn hostile_content_is_only_ever_json_data() -> R {
    let env = setup()?;
    let app = app(&env)?;
    rt()?.block_on(async {
        let cookie = login(&app).await?;
        let resp = send(
            &app,
            get("/api/v1/sessions/xss/events")
                .header(header::COOKIE, cookie.clone())
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let v = body_json(resp).await?;
        // Stored and returned verbatim as data; the UI renders it as text.
        assert_eq!(v["events"][0]["text"], "<script>alert(1)</script>");
        let s = body_json(
            send(
                &app,
                get("/api/v1/sessions/xss")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())?,
            )
            .await?,
        )
        .await?;
        assert_eq!(s["project_path"], "/tmp/<img src=x onerror=alert(1)>");
        Ok(())
    })
}

#[test]
fn ui_routes_serve_html_after_login() -> R {
    let env = setup()?;
    let app = app(&env)?;
    rt()?.block_on(async {
        let cookie = login(&app).await?;
        for path in ["/", "/sessions/sess-normal"] {
            let r = send(
                &app,
                get(path)
                    .header(header::COOKIE, cookie.clone())
                    .body(Body::empty())?,
            )
            .await?;
            assert_eq!(r.status(), StatusCode::OK, "{path}");
            assert_eq!(
                r.headers()[header::CONTENT_TYPE],
                "text/html; charset=utf-8"
            );
            assert_eq!(r.headers()[header::CONTENT_SECURITY_POLICY], CSP);
        }
        Ok(())
    })
}

/// Raw HTTP/1.1 over a real socket, so `start()` and the bind are covered.
fn raw_get(port: u16, host: &str, path: &str) -> R<String> {
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    Ok(out)
}

#[test]
fn real_server_binds_loopback_and_guards() -> R {
    let env = setup()?;
    let running = helmlock_server::start(&env.db, 0)?;
    assert!(running.addr.ip().is_loopback());
    let port = running.addr.port();
    let url = running.login_url();
    assert!(url.starts_with(&format!("http://127.0.0.1:{port}/auth?t=")));
    assert_eq!(url.rsplit('=').next().map(str::len), Some(64));

    let unauth = raw_get(port, &format!("127.0.0.1:{port}"), "/api/v1/sessions")?;
    assert!(unauth.starts_with("HTTP/1.1 401"), "{unauth}");
    let rebinding = raw_get(port, "attacker.example", "/api/v1/sessions")?;
    assert!(rebinding.starts_with("HTTP/1.1 403"), "{rebinding}");
    let path = url
        .split_once(&format!(":{port}"))
        .map(|(_, p)| p)
        .unwrap_or_default();
    let login = raw_get(port, &format!("localhost:{port}"), path)?;
    assert!(login.starts_with("HTTP/1.1 303"), "{login}");
    assert!(
        login.to_ascii_lowercase().contains("set-cookie: helmlock_"),
        "{login}"
    );

    // The live stream works on the real runtime (timers enabled), not just
    // in-process: an SSE frame must arrive over the socket.
    let cookie = login
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':').map(|(_, v)| v.trim()))
        .and_then(|v| v.split(';').next())
        .ok_or("no cookie")?
        .to_owned();
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    write!(
        s,
        "GET /api/v1/stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n"
    )?;
    let mut got = String::new();
    let mut buf = [0u8; 4096];
    while !got.contains("event: ready") {
        let n = s
            .read(&mut buf)
            .map_err(|e| format!("no SSE frame over the socket: {e}; got {got:?}"))?;
        if n == 0 {
            return Err(format!("stream closed early: {got:?}").into());
        }
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    drop(s);
    running.stop();
    Ok(())
}

#[test]
fn search_risks_and_files_endpoints() -> R {
    let env = setup()?;
    let app = app(&env)?;
    rt()?.block_on(async {
        let cookie = login(&app).await?;
        let get_json = |path: String| {
            let req = get(&path)
                .header(header::COOKIE, cookie.clone())
                .body(Body::empty());
            let app = app.clone();
            async move {
                let resp = send(&app, req?).await?;
                let status = resp.status();
                Ok::<_, Box<dyn std::error::Error>>((status, body_json(resp).await?))
            }
        };

        // Substring search with highlighted segments (trigram: "cannot find").
        let (st, v) = get_json("/api/v1/search?q=%22cannot%20find%22".into()).await?;
        assert_eq!(st, StatusCode::OK);
        let hits = v["hits"].as_array().ok_or("hits")?;
        assert_eq!(hits.len(), 1, "{v}");
        assert_eq!(hits[0]["session_id"], "sess-normal");
        assert_eq!(hits[0]["kind"], "tool_result");
        let seg = hits[0]["snippet"].as_array().ok_or("snippet")?;
        assert!(
            seg.iter().any(|s| s["hit"] == true
                && s["text"]
                    .as_str()
                    .is_some_and(|t| t.eq_ignore_ascii_case("cannot find"))),
            "{v}"
        );

        // Filters: tool + path, risk level, kind.
        let (_, v) = get_json("/api/v1/search?q=tool%3AEdit%20path%3Alib.rs".into()).await?;
        assert_eq!(
            v["hits"].as_array().map(Vec::len),
            Some(2),
            "the Edit call and its result: {v}"
        );
        let (_, v) = get_json("/api/v1/search?q=risk%3Alow".into()).await?;
        assert!(
            v["hits"].as_array().is_some_and(|h| h
                .iter()
                .all(|x| x["risk_max"] != "none" && x["risk_max"] != "info")),
            "{v}"
        );
        let (_, v) = get_json("/api/v1/search?q=kind%3Aprompt%20session%3Asess-sub".into()).await?;
        assert_eq!(
            v["hits"].as_array().map(Vec::len),
            Some(2),
            "main and subagent prompts: {v}"
        );

        // Bad queries explain themselves.
        let (st, v) = get_json("/api/v1/search?q=ab".into()).await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(
            v["error"].as_str().unwrap_or("").contains("at least 3"),
            "{v}"
        );

        // Risk feed and summary.
        let (_, v) = get_json("/api/v1/risks/summary".into()).await?;
        let rules: Vec<&str> = v["rules"]
            .as_array()
            .ok_or("rules")?
            .iter()
            .filter_map(|r| r["rule_id"].as_str())
            .collect();
        assert!(rules.contains(&"supply-chain.new-mcp-server"), "{v}");
        let (_, v) = get_json("/api/v1/risks?rule=supply-chain".into()).await?;
        let items = v["items"].as_array().ok_or("items")?;
        assert!(!items.is_empty());
        assert!(items.iter().all(|i| {
            i["risk"]["rule_id"]
                .as_str()
                .is_some_and(|r| r.starts_with("supply-chain"))
        }));
        let (_, v) = get_json("/api/v1/risks?min=critical".into()).await?;
        assert_eq!(
            v["items"].as_array().map(Vec::len),
            Some(0),
            "fixtures have nothing critical"
        );

        // Security overview (everything, since fixtures are old) and verify.
        let (st, v) = get_json("/api/v1/overview?days=0".into()).await?;
        assert_eq!(st, StatusCode::OK);
        assert!(v["sessions"].as_i64().is_some_and(|n| n > 0), "{v}");
        assert!(
            v["ledger"]["records"].as_i64().is_some_and(|n| n > 0),
            "{v}"
        );
        assert!(
            v["new_mcp_servers"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "{v}"
        );
        assert!(v["new_domains"].as_array().is_some(), "{v}");
        assert!(v["injection"]["count"].as_i64().is_some(), "{v}");
        let (_, v) = get_json("/api/v1/overview?days=1".into()).await?;
        assert_eq!(
            v["risky"]["count"], 0,
            "old fixtures are outside the window: {v}"
        );
        let (st, v) = get_json("/api/v1/verify".into()).await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["ok"], true, "{v}");

        // Control tags: catalog with counts, the disclaimer, and filtering.
        let (st, v) = get_json("/api/v1/controls".into()).await?;
        assert_eq!(st, StatusCode::OK);
        assert!(
            v["disclaimer"]
                .as_str()
                .is_some_and(|d| d.contains("auditor")),
            "{v}"
        );
        let asi04 = v["frameworks"]
            .as_array()
            .ok_or("frameworks")?
            .iter()
            .flat_map(|f| f["controls"].as_array().into_iter().flatten())
            .find(|c| c["control"] == "OWASP-ASI:ASI04")
            .ok_or("ASI04")?;
        assert_eq!(asi04["title"], "Agentic Supply Chain Vulnerabilities");
        assert!(asi04["findings"].as_i64().is_some_and(|n| n > 0), "{asi04}");
        let (_, v) = get_json("/api/v1/risks?control=OWASP-ASI%3AASI04".into()).await?;
        let items = v["items"].as_array().ok_or("items")?;
        assert!(!items.is_empty());
        assert!(items.iter().all(|i| {
            i["risk"]["controls"]
                .as_array()
                .is_some_and(|c| c.iter().any(|x| x == "OWASP-ASI:ASI04"))
        }));

        // Files and their history.
        let (_, v) = get_json("/api/v1/files".into()).await?;
        let files = v["files"].as_array().ok_or("files")?;
        assert_eq!(
            files[0]["path"], "/tmp/demo/src/lib.rs",
            "most touched first: {v}"
        );
        assert_eq!(files[0]["touches"], 3);
        assert_eq!(files[0]["risk_max"], "none", "{v}");
        let (_, v) =
            get_json("/api/v1/files/touches?path=%2Ftmp%2Fdemo%2Fsrc%2Flib.rs".into()).await?;
        assert_eq!(v["touches"].as_array().map(Vec::len), Some(3), "{v}");
        let (st, _) = get_json("/api/v1/files/touches".into()).await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Everything new is behind the cookie too.
        for path in [
            "/api/v1/search?q=abc",
            "/api/v1/risks",
            "/api/v1/files",
            "/api/v1/stream",
        ] {
            let r = send(&app, get(path).body(Body::empty())?).await?;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
        Ok(())
    })
}

#[test]
fn live_stream_announces_changes() -> R {
    let env = setup()?;
    let app = app(&env)?;
    rt()?.block_on(async {
        let cookie = login(&app).await?;
        let resp = send(&app, get("/api/v1/stream").header(header::COOKIE, cookie).body(Body::empty())?).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/event-stream");
        let mut body = resp.into_body().into_data_stream();
        let first = next_text(&mut body).await?;
        assert!(first.contains("event: ready"), "{first}");

        // New activity arrives (as if from the importer).
        let tmp = tempfile::tempdir()?;
        std::fs::create_dir_all(tmp.path().join("p"))?;
        std::fs::write(
            tmp.path().join("p/live.jsonl"),
            "{\"type\":\"user\",\"uuid\":\"l1\",\"sessionId\":\"live\",\"timestamp\":\"2026-03-01T00:00:00Z\",\"message\":{\"content\":\"hello live\"}}\n",
        )?;
        {
            let mut store = Store::open(&env.db)?;
            let mut w = IngestWriter::new(&mut store);
            ClaudeCodeAdapter::new(tmp.path()).poll(&mut w)?;
        }
        let second = loop {
            let t = next_text(&mut body).await?;
            if t.contains("event:") {
                break t;
            }
        };
        assert!(second.contains("event: change"), "{second}");
        Ok(())
    })
}

/// The next SSE frame as text (10 s timeout).
async fn next_text(body: &mut axum::body::BodyDataStream) -> Result<String, String> {
    use futures_util::StreamExt;
    match tokio::time::timeout(std::time::Duration::from_secs(10), body.next()).await {
        Ok(Some(Ok(b))) => Ok(String::from_utf8_lossy(&b).into_owned()),
        Ok(Some(Err(e))) => Err(format!("stream error: {e}")),
        Ok(None) => Err("stream ended".into()),
        Err(_) => Err("no SSE frame within 10 s".into()),
    }
}

#[test]
fn exports_are_redacted_self_contained_and_inert() -> R {
    let env = setup()?;
    let app = app(&env)?;
    rt()?.block_on(async {
        let cookie = login(&app).await?;
        let fetch = |path: &str| {
            let req = get(path)
                .header(header::COOKIE, cookie.clone())
                .body(Body::empty());
            let app = app.clone();
            async move { send(&app, req?).await }
        };

        // JSON: the API's shapes, marked redacted, hostile text intact as data.
        let resp = fetch("/api/v1/sessions/xss/export?format=json").await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()[header::CONTENT_DISPOSITION]
                .to_str()?
                .starts_with("attachment; filename=\"helmlock-xss.json\"")
        );
        let v = body_json(resp).await?;
        assert_eq!(v["redacted"], true);
        assert_eq!(v["events"][0]["text"], "<script>alert(1)</script>");
        assert!(
            v["events"][0].get("raw_record").is_none(),
            "the API never exports raw records"
        );

        // Markdown: hostile text only ever inside code.
        let md = body_text(fetch("/api/v1/sessions/xss/export?format=md").await?).await?;
        assert!(
            md.contains("```text\n<script>alert(1)</script>\n```"),
            "{md}"
        );
        assert_eq!(
            md.matches("<script").count(),
            1,
            "only inside that fence: {md}"
        );

        let resp = fetch("/api/v1/sessions/xss/export?format=html").await?;
        if !helmlock_server::export::html_available() {
            // Rust-only builds (no web/dist): a clear error, not a broken file.
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(body_text(resp).await?.contains("pnpm -C web build"));
            return Ok(());
        }
        assert_eq!(resp.status(), StatusCode::OK);
        let html = body_text(resp).await?;
        // Exactly one data block, one script, one style; nothing loaded from anywhere.
        assert_eq!(
            html.matches("<script type=\"application/json\" id=\"helmlock-data\">")
                .count(),
            1
        );
        assert_eq!(
            html.matches("\n<script>").count(),
            1,
            "exactly one inline bundle"
        );
        assert!(!html.contains("<script src"), "no external scripts");
        // With the inert data and the inlined code/CSS removed, no element
        // may load anything (no src= or href= attributes at all).
        let mut skeleton = html.clone();
        for (open, close) in [
            ("id=\"helmlock-data\">", "</script>"),
            ("\n<script>", "</script>"),
            ("<style>", "</style>"),
        ] {
            let i = skeleton.find(open).ok_or("section")? + open.len();
            let j = i + skeleton[i..].find(close).ok_or("section end")?;
            skeleton.replace_range(i..j, "");
        }
        assert!(
            !skeleton.contains("src="),
            "no external scripts or images: {skeleton}"
        );
        assert!(
            !skeleton.contains("href="),
            "no external stylesheets or links: {skeleton}"
        );
        // The data block can't be closed by content.
        let start =
            html.find("id=\"helmlock-data\">").ok_or("data block")? + "id=\"helmlock-data\">".len();
        let end = start + html[start..].find("</script>").ok_or("end of data")?;
        let data = &html[start..end];
        assert!(!data.contains('<') && !data.contains('>'), "escaped data");
        let parsed: serde_json::Value = serde_json::from_str(data)?;
        assert_eq!(parsed["events"][0]["text"], "<script>alert(1)</script>");
        // The CSP allows exactly the inlined script and style, by hash.
        let csp_start = html
            .find("Content-Security-Policy\" content=\"")
            .ok_or("csp")?
            + 34;
        let csp = &html[csp_start..csp_start + html[csp_start..].find('"').ok_or("csp end")?];
        assert!(
            csp.starts_with("default-src 'none'; script-src 'sha256-"),
            "{csp}"
        );
        assert!(
            !csp.contains("unsafe-inline") && !csp.contains("http"),
            "{csp}"
        );
        let inline = |open: &str, close: &str| -> Result<String, Box<dyn std::error::Error>> {
            let i = html.find(open).ok_or("open")? + open.len();
            let j = i + html[i..].rfind(close).ok_or("close")?;
            Ok(html[i..j].to_owned())
        };
        let script = inline("\n<script>", "</script>\n</body>")?;
        let style = inline("<style>", "</style>")?;
        let hash = |s: &str| {
            use sha2::Digest;
            sha2::Sha256::digest(s.as_bytes())
        };
        for (name, body) in [("script", script), ("style", style)] {
            let digest = hash(&body);
            let b64 = std_b64(&digest);
            assert!(
                csp.contains(&format!("'sha256-{b64}'")),
                "{name} hash not in CSP"
            );
        }

        let bad = fetch("/api/v1/sessions/xss/export?format=pdf").await?;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let missing = fetch("/api/v1/sessions/nope/export?format=json").await?;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        Ok(())
    })
}

/// Standard base64 (test-side, independent of the server's implementation).
fn std_b64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=c.len() {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
        for _ in c.len()..3 {
            out.push('=');
        }
    }
    out
}

// ---- Storage backends (V1 B1) ---------------------------------------------

/// A backend that only lets readers see some sessions: the shape the team
/// server's organization scoping takes. The server code doesn't know.
struct OnlySessions {
    inner: helmlock_store::SqliteBackend,
    allowed: Vec<String>,
}

struct ScopedReader {
    inner: Box<dyn helmlock_store::ReadStore>,
    allowed: Vec<String>,
}

impl helmlock_store::Backend for OnlySessions {
    fn kind(&self) -> &'static str {
        "test-scoped"
    }
    fn reader(&self) -> Result<Box<dyn helmlock_store::ReadStore>, helmlock_store::Error> {
        Ok(Box::new(ScopedReader {
            inner: self.inner.reader()?,
            allowed: self.allowed.clone(),
        }))
    }
}

impl helmlock_store::ReadStore for ScopedReader {
    fn list_sessions(
        &self,
        l: i64,
        o: i64,
    ) -> Result<Vec<helmlock_store::read::SessionSummary>, helmlock_store::Error> {
        Ok(self
            .inner
            .list_sessions(l, o)?
            .into_iter()
            .filter(|s| self.allowed.contains(&s.id))
            .collect())
    }
    fn get_session(
        &self,
        id: &str,
    ) -> Result<Option<helmlock_store::read::SessionSummary>, helmlock_store::Error> {
        if !self.allowed.iter().any(|a| a == id) {
            return Ok(None);
        }
        self.inner.get_session(id)
    }
    fn session_events(
        &self,
        id: &str,
        l: i64,
        o: i64,
    ) -> Result<Option<helmlock_store::read::EventPage>, helmlock_store::Error> {
        if !self.allowed.iter().any(|a| a == id) {
            return Ok(None);
        }
        self.inner.session_events(id, l, o)
    }
    fn search(
        &self,
        q: &helmlock_store::search::Query,
        l: i64,
        o: i64,
    ) -> Result<helmlock_store::search::Results, helmlock_store::Error> {
        self.inner.search(q, l, o)
    }
    fn risk_summary(
        &self,
    ) -> Result<Vec<helmlock_store::read::RuleSummary>, helmlock_store::Error> {
        self.inner.risk_summary()
    }
    fn control_summary(
        &self,
    ) -> Result<Vec<helmlock_store::read::ControlSummary>, helmlock_store::Error> {
        self.inner.control_summary()
    }
    fn risk_feed(
        &self,
        r: Option<&str>,
        m: Option<helmlock_core::Severity>,
        c: Option<&str>,
        l: i64,
        o: i64,
    ) -> Result<Vec<helmlock_store::read::RiskItem>, helmlock_store::Error> {
        self.inner.risk_feed(r, m, c, l, o)
    }
    fn files(
        &self,
        f: Option<&str>,
        r: bool,
        l: i64,
        o: i64,
    ) -> Result<Vec<helmlock_store::read::FileSummary>, helmlock_store::Error> {
        self.inner.files(f, r, l, o)
    }
    fn file_touches(
        &self,
        p: &str,
        l: i64,
    ) -> Result<Vec<helmlock_store::read::FileTouch>, helmlock_store::Error> {
        self.inner.file_touches(p, l)
    }
    fn overview(
        &self,
        since: i64,
    ) -> Result<helmlock_store::read::Overview, helmlock_store::Error> {
        self.inner.overview(since)
    }
    fn event_chain(
        &self,
        id: &str,
    ) -> Result<Option<helmlock_store::read::Chain>, helmlock_store::Error> {
        self.inner.event_chain(id)
    }
    fn inventory(&self) -> Result<helmlock_store::read::Inventory, helmlock_store::Error> {
        self.inner.inventory()
    }
    fn change_token(&self) -> Result<String, helmlock_store::Error> {
        self.inner.change_token()
    }
    fn verify(&self) -> Result<helmlock_store::ledger::VerifyReport, helmlock_store::Error> {
        self.inner.verify()
    }
    fn read_blob(&self, h: &str) -> Result<Option<Vec<u8>>, helmlock_store::Error> {
        self.inner.read_blob(h)
    }
    fn raw_record_blobs(&self, s: &str) -> Result<Vec<(String, String)>, helmlock_store::Error> {
        self.inner.raw_record_blobs(s)
    }
}

#[test]
fn the_api_serves_any_backend_and_its_scoping() -> R {
    let env = setup()?;
    let backend = std::sync::Arc::new(OnlySessions {
        inner: helmlock_store::SqliteBackend::new(&env.db),
        allowed: vec!["sess-normal".into()],
    });
    let app = router(AppState::with_backend(backend, TOKEN.to_owned(), PORT)?);
    rt()?.block_on(async {
        let cookie = login(&app).await?;
        let req = |p: &str| {
            get(p)
                .header(header::COOKIE, cookie.clone())
                .body(Body::empty())
        };
        let v = body_json(send(&app, req("/api/v1/sessions")?).await?).await?;
        let ids: Vec<&str> = v["sessions"]
            .as_array()
            .ok_or("sessions")?
            .iter()
            .filter_map(|s| s["id"].as_str())
            .collect();
        assert_eq!(ids, ["sess-normal"]);
        assert_eq!(
            send(&app, req("/api/v1/sessions/sess-normal/events")?)
                .await?
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(&app, req("/api/v1/sessions/xss")?).await?.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(&app, req("/api/v1/sessions/xss/export?format=json")?)
                .await?
                .status(),
            StatusCode::NOT_FOUND
        );
        Ok(())
    })
}
