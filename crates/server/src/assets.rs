//! The embedded web UI (see `build.rs`) and the server's own small pages.
//! Those pages contain no inline script or style, so they work under the CSP.

use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

include!(concat!(env!("OUT_DIR"), "/ui_assets.rs"));

fn find(path: &str) -> Option<&'static [u8]> {
    ASSETS.iter().find(|(p, _)| *p == path).map(|(_, b)| *b)
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("json" | "map") => "application/json",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn html(status: StatusCode, body: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

const NOT_BUILT: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>helmlock</title></head><body><h1>helmlock</h1>\
<p>The API is running, but this build doesn't include the web UI.</p>\
<p>Build it with <code>pnpm -C web build</code>, then rebuild helmlock.</p></body></html>";

const UNAUTHORIZED: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>helmlock: sign-in link needed</title></head><body><h1>helmlock</h1>\
<p>This page needs the sign-in link that <code>helmlock</code> printed in your terminal \
when it started. Each launch prints a new one.</p></body></html>";

pub fn unauthorized_page() -> Response {
    html(StatusCode::UNAUTHORIZED, UNAUTHORIZED)
}

/// Serve an embedded file; unknown extension-less paths get `index.html`
/// (client-side routing).
pub async fn serve(uri: Uri) -> Response {
    let path = match uri.path() {
        "/" => "/index.html",
        p => p,
    };
    if ASSETS.is_empty() {
        return html(StatusCode::OK, NOT_BUILT);
    }
    let (path, body) = match find(path) {
        Some(b) => (path, b),
        None => {
            let last = path.rsplit('/').next().unwrap_or("");
            match (last.contains('.'), find("/index.html")) {
                (false, Some(index)) => ("/index.html", index),
                _ => return (StatusCode::NOT_FOUND, "Not found.\n").into_response(),
            }
        }
    };
    // Vite puts content-hashed files under /assets/; they never change.
    let cache = if path.starts_with("/assets/") {
        "private, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    (
        [
            (header::CONTENT_TYPE, content_type(path)),
            (header::CACHE_CONTROL, cache),
        ],
        body,
    )
        .into_response()
}

/// The HTML export page bundle (`web/dist/export`), if this build has it.
pub fn export_bundle() -> Option<(&'static [u8], &'static [u8])> {
    Some((find("/export/export.js")?, find("/export/export.css")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_types() {
        assert_eq!(content_type("/a/b.js"), "text/javascript; charset=utf-8");
        assert_eq!(content_type("/index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("/x"), "application/octet-stream");
    }

    #[test]
    fn server_pages_have_no_inline_code() {
        for page in [NOT_BUILT, UNAUTHORIZED] {
            assert!(!page.contains("<script"));
            assert!(!page.contains("style"));
        }
    }
}
