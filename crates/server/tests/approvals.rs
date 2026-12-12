//! The Approvals API (Phase C, C3b): listing, and the local server's only
//! state-changing endpoint, which needs the cookie, a same-origin Origin
//! and the CSRF token, and refuses automated browsers.

use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use helmlock_core::approval::{Request as Ask, Verdict};
use helmlock_hooks::approval;
use helmlock_server::{AppState, router};
use helmlock_store::{DataDir, Store};
use serde_json::{Value, json};
use tower::ServiceExt;

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PORT: u16 = 45_124;
const TOKEN: &str = "test-token-approvals-01";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A pending request, as the hook would write it.
fn ask(root: &Path) -> R<Ask> {
    let key = approval::key(root, true)?.ok_or("key")?;
    let mut r = Ask {
        id: "apr_0123abcd".into(),
        created: now() - 10_000,
        expires: now() + 600_000,
        agent: "codex".into(),
        session: "s".into(),
        project: Some("/tmp/demo".into()),
        action_key: "k".into(),
        kind: "shell_command".into(),
        tool: Some("Bash".into()),
        summary: "npm publish".into(),
        why: "Publishes a package to a registry.".into(),
        rules: vec!["supply-chain.publish".into()],
        decision_id: "dec_1".into(),
        code: "424242".into(),
        via: String::new(),
        mac: String::new(),
    };
    r.sign(&key);
    std::fs::create_dir_all(root.join("approvals"))?;
    std::fs::write(
        root.join("approvals")
            .join(format!("{}.request.json", r.id)),
        serde_json::to_vec(&r)?,
    )?;
    Ok(r)
}

async fn send(app: &axum::Router, req: Request<Body>) -> R<Response> {
    Ok(app.clone().oneshot(req).await?)
}

async fn json_of(resp: Response) -> R<Value> {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn host() -> String {
    format!("127.0.0.1:{PORT}")
}

#[test]
fn list_and_answer_with_every_check() -> R {
    let tmp = tempfile::tempdir()?;
    let dd = DataDir::at(tmp.path().join("data"));
    drop(Store::open_data_dir(&dd)?);
    let r = ask(dd.root())?;
    let app = router(AppState::new(dd.db_path(), TOKEN.to_owned(), PORT)?);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let resp = send(
                &app,
                Request::get(format!("/auth?t={TOKEN}"))
                    .header(header::HOST, host())
                    .body(Body::empty())?,
            )
            .await?;
            let cookie = resp.headers()[header::SET_COOKIE]
                .to_str()?
                .split(';')
                .next()
                .unwrap_or_default()
                .to_owned();

            // Listing needs the cookie.
            let get = |c: Option<&str>| -> R<Request<Body>> {
                let mut b = Request::get("/api/v1/approvals").header(header::HOST, host());
                if let Some(c) = c {
                    b = b.header(header::COOKIE, c);
                }
                Ok(b.body(Body::empty())?)
            };
            assert_eq!(
                send(&app, get(None)?).await?.status(),
                StatusCode::UNAUTHORIZED
            );
            let list = json_of(send(&app, get(Some(&cookie))?).await?).await?;
            assert_eq!(list["approvals"][0]["id"], r.id);
            assert_eq!(list["approvals"][0]["code"], "424242");
            let csrf = list["csrf"].as_str().ok_or("csrf")?.to_owned();

            let post =
                |origin: Option<&str>, token: Option<&str>, body: Value| -> R<Request<Body>> {
                    let mut b = Request::post(format!("/api/v1/approvals/{}", r.id))
                        .header(header::HOST, host())
                        .header(header::COOKIE, &cookie)
                        .header(header::CONTENT_TYPE, "application/json");
                    if let Some(o) = origin {
                        b = b.header(header::ORIGIN, o);
                    }
                    if let Some(t) = token {
                        b = b.header("x-helmlock-csrf", t);
                    }
                    Ok(b.body(Body::from(body.to_string()))?)
                };
            let origin = format!("http://{}", host());
            let approve = json!({"verdict": "approved", "scope": "once"});
            // No CSRF token, no Origin, a wrong token, another origin: refused.
            for (o, t) in [
                (Some(origin.as_str()), None),
                (None, Some(csrf.as_str())),
                (Some(origin.as_str()), Some("wrong")),
            ] {
                let s = send(&app, post(o, t, approve.clone())?).await?.status();
                assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED, "{o:?} {t:?}");
            }
            let s = send(
                &app,
                post(Some("http://evil.example"), Some(&csrf), approve.clone())?,
            )
            .await?
            .status();
            assert_eq!(s, StatusCode::FORBIDDEN);
            // An automated browser is refused.
            let s = send(
                &app,
                post(
                    Some(&origin),
                    Some(&csrf),
                    json!({"verdict": "approved", "automated": true}),
                )?,
            )
            .await?
            .status();
            assert_eq!(s, StatusCode::FORBIDDEN);
            // A real answer, once.
            let resp = send(&app, post(Some(&origin), Some(&csrf), approve.clone())?).await?;
            assert_eq!(resp.status(), StatusCode::OK);
            let again = send(&app, post(Some(&origin), Some(&csrf), approve.clone())?).await?;
            assert_eq!(again.status(), StatusCode::CONFLICT);
            Ok::<_, Box<dyn std::error::Error>>(())
        })?;
    let key = approval::key(dd.root(), false)?.ok_or("key")?;
    let a = approval::load_answer(dd.root(), &r.id, &key).ok_or("answer")?;
    assert_eq!(a.verdict, Verdict::Approved);
    assert_eq!(a.channel, "ui");
    assert!(approval::pending(dd.root(), &key, now()).is_empty());
    Ok(())
}
