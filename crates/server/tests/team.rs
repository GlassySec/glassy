//! Team mode (V1 B2) end to end over Postgres: sign-in, CSRF and cross-site
//! checks, per-user visibility through the shared API, the access log,
//! organization selection, logout and sign-in throttling.

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use glassbox_ingest::ClaudeCodeAdapter;
use glassbox_server::team::{self, TeamConfig, TeamState};
use glassbox_store::db::Db;
use glassbox_store::pg::{self, PgDb};
use glassbox_store::team::{Control, Role};
use glassbox_store::{DataDir, IngestWriter, Store};
use serde_json::{Value, json};
use tower::ServiceExt;

#[path = "../../store/tests/support/pg.rs"]
mod support;
use support::{R, start_pg};

const ORIGIN: &str = "https://glassbox.example.test";
const PW: &str = "a long enough password";

async fn send(app: &axum::Router, req: Request<Body>) -> R<Response> {
    Ok(app.clone().oneshot(req).await?)
}

async fn body_json(resp: Response) -> R<Value> {
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn get(path: &str, cookie: &str) -> R<Request<Body>> {
    Ok(Request::get(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())?)
}

fn post(path: &str, cookie: &str, body: &Value) -> R<Request<Body>> {
    Ok(Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_string()))?)
}

/// Sign in; returns the `name=value` cookie pair.
async fn sign_in(app: &axum::Router, email: &str) -> R<String> {
    let resp = send(
        app,
        post(
            "/api/v1/login",
            "",
            &json!({"email": email, "password": PW}),
        )?,
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK, "sign-in for {email}");
    let set = resp.headers()[header::SET_COOKIE].to_str()?.to_owned();
    for attr in ["HttpOnly", "SameSite=Strict", "Secure", "Path=/"] {
        assert!(set.contains(attr), "{set}");
    }
    Ok(set.split(';').next().unwrap_or_default().to_owned())
}

async fn session_ids(app: &axum::Router, cookie: &str) -> R<Vec<String>> {
    let resp = send(app, get("/api/v1/sessions", cookie)?).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut ids: Vec<String> = body_json(resp).await?["sessions"]
        .as_array()
        .ok_or("sessions array")?
        .iter()
        .filter_map(|s| s["id"].as_str().map(str::to_owned))
        .collect();
    ids.sort();
    Ok(ids)
}

#[test]
fn team_mode_signs_in_scopes_and_logs() -> R {
    let Some(pg) = start_pg()? else {
        return Ok(());
    };
    let tag = std::process::id();
    let (org, org2) = (format!("team_{tag}"), format!("team_{tag}_b"));
    let ctl = Arc::new(Control::open(&pg.url)?.with_master_key(
        glassbox_store::crypto::MasterKey::from_hex(
            &glassbox_store::crypto::MasterKey::generate_hex()?,
        )?,
    ));
    let admin = ctl.create_user(&format!("admin{tag}@example.test"), "Admin", PW)?;
    let member = ctl.create_user(&format!("member{tag}@example.test"), "Member", PW)?;
    let multi = ctl.create_user(&format!("multi{tag}@example.test"), "Multi", PW)?;
    for o in [&org, &org2] {
        ctl.create_org(o, "Acme")?;
        ctl.add_member(o, &multi.id, Role::Member)?;
    }
    ctl.add_member(&org, &admin.id, Role::Admin)?;
    ctl.add_member(&org, &member.id, Role::Member)?;

    // Synthetic fixture sessions; the member owns sess-normal.
    let tmp = tempfile::tempdir()?;
    let mut store = Store::open_data_dir(&DataDir::at(tmp.path().join("data")))?;
    {
        let mut w = IngestWriter::new(&mut store);
        ClaudeCodeAdapter::new(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects"),
        )
        .poll(&mut w)?;
    }
    let db = PgDb::connect(&pg.url, &org)?.with_cipher(ctl.org_cipher(&org)?.ok_or("org key")?);
    pg::copy_from(store.conn(), &db)?;
    db.query(
        "UPDATE sessions SET user_id = CASE id WHEN 'sess-normal' THEN ?1 ELSE 'u_other' END RETURNING 1",
        &[member.id.clone().into()],
    )?;
    let all: Vec<String> = {
        let mut v: Vec<String> = db
            .query("SELECT id FROM sessions", &[])?
            .iter()
            .map(|r| r.text(0))
            .collect::<Result<_, _>>()?;
        v.sort();
        v
    };
    assert!(all.len() > 2);
    let sealed = db.query("SELECT count(*) FROM blobs WHERE codec LIKE 'enc-%'", &[])?;
    let total = db.query("SELECT count(*) FROM blobs", &[])?;
    assert!(total[0].int(0)? > 0);
    assert_eq!(
        sealed[0].int(0)?,
        total[0].int(0)?,
        "all blobs encrypted at rest"
    );

    let app = team::router(TeamState::new(
        TeamConfig {
            database_url: pg.url.clone(),
            public_origin: ORIGIN.into(),
            blobs: None,
            allow_private_destinations: false,
        },
        ctl.clone(),
    ))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        // Nothing without a login.
        let r = send(&app, get("/api/v1/sessions", "")?).await?;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let r = send(
            &app,
            get(
                "/api/v1/sessions",
                &format!("{}={}", team::COOKIE, "0".repeat(64)),
            )?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // CSRF: sign-in must be same-origin JSON.
        let body = json!({"email": member.email, "password": PW}).to_string();
        let no_origin = Request::post("/api/v1/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.clone()))?;
        assert_eq!(send(&app, no_origin).await?.status(), StatusCode::FORBIDDEN);
        let form = Request::post("/api/v1/login")
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.clone()))?;
        assert_eq!(send(&app, form).await?.status(), StatusCode::FORBIDDEN);
        let evil = Request::post("/api/v1/login")
            .header(header::ORIGIN, "https://evil.example.test")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))?;
        assert_eq!(send(&app, evil).await?.status(), StatusCode::FORBIDDEN);
        let wrong = post(
            "/api/v1/login",
            "",
            &json!({"email": member.email, "password": "nope nope nope"}),
        )?;
        assert_eq!(send(&app, wrong).await?.status(), StatusCode::UNAUTHORIZED);

        // The member sees only their own session, through every route.
        let m = sign_in(&app, &member.email).await?;
        assert_eq!(session_ids(&app, &m).await?, vec!["sess-normal".to_owned()]);
        let other = all
            .iter()
            .find(|id| *id != "sess-normal")
            .ok_or("another session")?;
        for path in [
            format!("/api/v1/sessions/{other}"),
            format!("/api/v1/sessions/{other}/events"),
            format!("/api/v1/sessions/{other}/export?format=json"),
        ] {
            let r = send(&app, get(&path, &m)?).await?;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
        }
        let r = send(&app, get("/api/v1/sessions/sess-normal/events", &m)?).await?;
        assert_eq!(r.status(), StatusCode::OK);
        // Content is encrypted at rest, and served decrypted to who may see it.
        let r = send(
            &app,
            get("/api/v1/sessions/sess-normal/export?format=json", &m)?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::OK);
        let r = send(&app, get("/api/v1/verify", &m)?).await?;
        assert_eq!(r.status(), StatusCode::OK);
        let r = send(&app, get("/api/v1/access-log", &m)?).await?;
        assert_eq!(
            r.status(),
            StatusCode::FORBIDDEN,
            "members can't read the access log"
        );
        let cross = Request::get("/api/v1/sessions")
            .header(header::COOKIE, &m)
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())?;
        assert_eq!(send(&app, cross).await?.status(), StatusCode::FORBIDDEN);

        // The admin sees everything, and the access log shows who looked.
        let a = sign_in(&app, &admin.email).await?;
        assert_eq!(session_ids(&app, &a).await?, all);
        // The directory names the organization's members, and sessions carry their owner.
        let dir = body_json(send(&app, get("/api/v1/team/directory", &a)?).await?).await?;
        assert_eq!(dir["members"].as_array().map(Vec::len), Some(3));
        let listed = body_json(send(&app, get("/api/v1/sessions", &a)?).await?).await?;
        assert!(
            listed["sessions"]
                .as_array()
                .is_some_and(|s| s.iter().any(|x| x["user_id"] == member.id.as_str()))
        );
        let r = send(&app, get("/api/v1/access-log", &a)?).await?;
        assert_eq!(r.status(), StatusCode::OK);
        let log = body_json(r).await?;
        let entries = log["entries"].as_array().ok_or("entries")?;
        let by_member: Vec<(&str, &str)> = entries
            .iter()
            .filter(|e| e["user_id"] == member.id.as_str())
            .filter_map(|e| Some((e["action"].as_str()?, e["target"].as_str()?)))
            .collect();
        assert!(
            by_member.contains(&("view", "/api/v1/sessions")),
            "{by_member:?}"
        );
        assert!(
            by_member
                .iter()
                .any(|(a, t)| *a == "export" && t.ends_with("/export"))
        );

        // Several organizations: choose one first; non-members get 404.
        let mu = sign_in(&app, &multi.email).await?;
        let r = send(&app, get("/api/v1/sessions", &mu)?).await?;
        assert_eq!(r.status(), StatusCode::CONFLICT);
        let r = send(
            &app,
            post(
                &format!("/api/v1/orgs/team_{tag}_nope/select"),
                &mu,
                &json!({}),
            )?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = send(
            &app,
            post(&format!("/api/v1/orgs/{org2}/select"), &mu, &json!({}))?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert!(session_ids(&app, &mu).await?.is_empty(), "org2 has no data");
        let me = body_json(send(&app, get("/api/v1/me", &mu)?).await?).await?;
        assert_eq!(me["org"], org2.as_str());
        assert_eq!(me["orgs"].as_array().map(Vec::len), Some(2));

        // Device login over HTTP: the laptop calls without a cookie or
        // Origin; the member approves in the browser; the device can be
        // listed and revoked; foreign origins are still refused.
        let laptop = |path: &str, body: &Value| -> R<Request<Body>> {
            Ok(Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))?)
        };
        let r = send(
            &app,
            laptop("/api/v1/device/code", &json!({"name": "ci laptop"}))?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::OK);
        let start = body_json(r).await?;
        let (dc, uc) = (
            start["device_code"]
                .as_str()
                .ok_or("device_code")?
                .to_owned(),
            start["user_code"].as_str().ok_or("user_code")?.to_owned(),
        );
        assert!(
            start["verification_uri_complete"]
                .as_str()
                .is_some_and(|u| u.starts_with(ORIGIN))
        );
        let poll = |dc: &str| laptop("/api/v1/device/token", &json!({"device_code": dc}));
        let r = send(&app, poll(&dc)?).await?;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(r).await?["error"], "authorization_pending");
        let evil = Request::post("/api/v1/device/code")
            .header(header::ORIGIN, "https://evil.example.test")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))?;
        assert_eq!(send(&app, evil).await?.status(), StatusCode::FORBIDDEN);
        let r = send(&app, get(&format!("/api/v1/device/pending?code={uc}"), "")?).await?;
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "approval needs a sign-in"
        );
        let r = send(
            &app,
            get(&format!("/api/v1/device/pending?code={uc}"), &mu)?,
        )
        .await?;
        assert_eq!(body_json(r).await?["device_name"], "ci laptop");
        let approve = json!({"user_code": uc, "approve": true});
        let no_origin = Request::post("/api/v1/device/approve")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &mu)
            .body(Body::from(approve.to_string()))?;
        assert_eq!(
            send(&app, no_origin).await?.status(),
            StatusCode::FORBIDDEN,
            "browser endpoints need Origin"
        );
        let r = send(&app, post("/api/v1/device/approve", &mu, &approve)?).await?;
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        let r = send(&app, poll(&dc)?).await?;
        assert_eq!(r.status(), StatusCode::OK);
        let tok = body_json(r).await?;
        assert_eq!(tok["org"], org2.as_str());
        let token = tok["access_token"].as_str().ok_or("token")?.to_owned();
        let r = send(&app, poll(&dc)?).await?;
        assert_eq!(body_json(r).await?["error"], "expired_token", "issued once");
        let list = body_json(send(&app, get("/api/v1/devices", &mu)?).await?).await?;
        let id = list["devices"][0]["id"]
            .as_str()
            .ok_or("device id")?
            .to_owned();
        let r = send(
            &app,
            post(&format!("/api/v1/devices/{id}/revoke"), &m, &json!({}))?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "only the owner revokes");
        let r = send(
            &app,
            post(&format!("/api/v1/devices/{id}/revoke"), &mu, &json!({}))?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        let r = send(
            &app,
            Request::post("/api/v1/device/logout")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from("{}"))?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "already revoked");

        // Logout ends the login.
        let r = send(&app, post("/api/v1/logout", &m, &json!({}))?).await?;
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert!(
            r.headers()[header::SET_COOKIE]
                .to_str()?
                .contains("Max-Age=0")
        );
        let r = send(&app, get("/api/v1/sessions", &m)?).await?;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // Repeated failures are throttled, even with the right password.
        for _ in 0..5 {
            let r = send(
                &app,
                post(
                    "/api/v1/login",
                    "",
                    &json!({"email": admin.email, "password": "wrong wrong wrong"}),
                )?,
            )
            .await?;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let r = send(
            &app,
            post(
                "/api/v1/login",
                "",
                &json!({"email": admin.email, "password": PW}),
            )?,
        )
        .await?;
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;

    ctl.delete_org(&org)?;
    ctl.delete_org(&org2)?;
    Ok(())
}
