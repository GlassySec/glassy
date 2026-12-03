//! Local OTLP/HTTP receiver (V1 A9): `POST /v1/traces` and `/v1/logs`, as
//! protobuf or JSON, on 127.0.0.1 only.
//!
//! The receiver only decodes and appends to the OTLP spool
//! (`<data>/spool/otlp/`); the normal import turns spool lines into events
//! (`glassbox_ingest::otlp`). Requests that a web page could send are
//! refused: any request with an `Origin` header (browsers always send one
//! on cross-origin POSTs), any content type other than OTLP's, and bodies
//! over [`MAX_BODY_BYTES`](glassbox_ingest::otlp::MAX_BODY_BYTES).

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use glassbox_ingest::otlp::{self, MAX_BODY_BYTES, Signal};

#[derive(Clone)]
struct Spool(Arc<PathBuf>);

/// The running receiver; stops when dropped.
pub struct Receiver {
    pub addr: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Receiver {
    pub fn stop(mut self) {
        self.stop_inner();
    }
    fn stop_inner(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn reply(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg,
    )
        .into_response()
}

async fn ingest(signal: Signal, spool: Spool, headers: HeaderMap, body: Bytes) -> Response {
    if headers.contains_key(header::ORIGIN) {
        return reply(
            StatusCode::FORBIDDEN,
            "Browser requests are not accepted.\n",
        );
    }
    if headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v.as_bytes() != b"identity")
    {
        return reply(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Compressed OTLP is not supported; set the exporter's compression to none.\n",
        );
    }
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let (json, decoded) = match ct.as_str() {
        "application/x-protobuf" | "application/protobuf" => {
            (false, otlp::decode_protobuf(signal, &body))
        }
        "application/json" => (true, serde_json::from_slice(&body).ok()),
        _ => {
            return reply(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Use OTLP/HTTP with application/x-protobuf or application/json.\n",
            );
        }
    };
    let Some(req) = decoded else {
        return reply(StatusCode::BAD_REQUEST, "Malformed OTLP request.\n");
    };
    let lines = otlp::spool_lines(signal, &req, now_ms());
    let dir = spool.0.as_ref().clone();
    let written = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        std::fs::create_dir_all(&dir)?;
        let day = now_ms() / 86_400_000;
        let name = format!("otlp-{day}.jsonl");
        let deadline = Instant::now() + Duration::from_secs(2);
        for line in lines {
            glassbox_ingest::hook::append_line(&dir, &name, &line, deadline)?;
        }
        Ok(())
    })
    .await;
    match written {
        Ok(Ok(())) if json => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            "{}",
        )
            .into_response(),
        Ok(Ok(())) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/x-protobuf")],
            Vec::<u8>::new(),
        )
            .into_response(),
        _ => {
            tracing::warn!("could not write the OTLP spool");
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not store the data; retry later.\n",
            )
        }
    }
}

/// The receiver's routes (for serving and tests).
pub fn router(spool_dir: PathBuf) -> Router {
    let spool = Spool(Arc::new(spool_dir));
    Router::new()
        .route(
            "/v1/traces",
            post(|State(s): State<Spool>, h: HeaderMap, b: Bytes| ingest(Signal::Traces, s, h, b)),
        )
        .route(
            "/v1/logs",
            post(|State(s): State<Spool>, h: HeaderMap, b: Bytes| ingest(Signal::Logs, s, h, b)),
        )
        // Metrics are accepted and ignored, so exporters don't log errors.
        .route(
            "/v1/metrics",
            post(|h: HeaderMap| async move {
                if h.contains_key(header::ORIGIN) {
                    return reply(
                        StatusCode::FORBIDDEN,
                        "Browser requests are not accepted.\n",
                    );
                }
                reply(StatusCode::OK, "")
            }),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(spool)
}

/// Start the receiver on 127.0.0.1:`port` (0 picks a free port), writing to
/// `spool_dir` (normally `<data>/spool/otlp`).
pub fn start(spool_dir: PathBuf, port: u16) -> std::io::Result<Receiver> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let app = router(spool_dir);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let thread = std::thread::Builder::new()
        .name("glassbox-otlp".into())
        .spawn(move || {
            rt.block_on(async move {
                let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                    tracing::error!("OTLP listener failed");
                    return;
                };
                let serve = axum::serve(listener, app).with_graceful_shutdown(async {
                    let _ = rx.await;
                });
                if let Err(e) = serve.await {
                    tracing::error!(error = %e, "OTLP receiver stopped");
                }
            });
        })?;
    Ok(Receiver {
        addr,
        shutdown: Some(tx),
        thread: Some(thread),
    })
}
