//! API and security tests: auth, Host/Origin guards, headers, JSON shapes.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use blackbox_ingest::ClaudeCodeAdapter;
use blackbox_server::{AppState, CSP, router};
use blackbox_store::{DataDir, IngestWriter, Store};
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
                .header(header::COOKIE, format!("blackbox_{PORT}={TOKEN}"))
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
    let running = blackbox_server::start(&env.db, 0)?;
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
        login.to_ascii_lowercase().contains("set-cookie: blackbox_"),
        "{login}"
    );
    running.stop();
    Ok(())
}
