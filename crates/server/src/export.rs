//! Session exports: JSON, Markdown, and a self-contained HTML file.
//!
//! Everything is built from the same redacted views the API serves. Only
//! JSON can carry raw records (`--no-redact`, CLI only).
//!
//! The HTML export inlines the prebuilt export bundle (`web/dist/export`)
//! under a Content-Security-Policy that allows exactly that script and that
//! stylesheet, by SHA-256 hash (`default-src 'none'`, no `unsafe-inline`).
//! The session data sits in an inert `<script type="application/json">`,
//! escaped so it can't close its element. The file makes no network requests.

use std::collections::HashMap;

use glassbox_core::Severity;
use glassbox_store::read::{self, EventView, SessionSummary};
use glassbox_store::{Error, Store};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Export format version (the `version` field).
pub const EXPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Html,
    Markdown,
    Json,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Format::Html => "html",
            Format::Markdown => "md",
            Format::Json => "json",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Format::Html => "text/html; charset=utf-8",
            Format::Markdown => "text/markdown; charset=utf-8",
            Format::Json => "application/json",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "html" => Format::Html,
            "md" | "markdown" => Format::Markdown,
            "json" => Format::Json,
            _ => return None,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("{0}")]
    Store(#[from] Error),
    #[error("session {0} not found")]
    NotFound(String),
    #[error(
        "this build doesn't include the HTML export bundle; run `pnpm -C web build`, then rebuild glassbox"
    )]
    NoBundle,
    #[error("--no-redact is only available for --format json")]
    RawNotSupported,
}

/// A session and its events, as exported.
#[derive(Debug, Clone, Serialize)]
pub struct ExportData {
    pub version: u32,
    pub generator: String,
    pub exported_at: i64,
    pub redacted: bool,
    pub session: SessionSummary,
    pub events: Vec<Value>,
}

/// Load a session for export. With `raw`, each event also carries
/// `raw_record`: its unredacted source line, from the blob store.
pub fn load(
    store: &Store,
    session_id: &str,
    raw: bool,
    now: i64,
) -> Result<ExportData, ExportError> {
    let session = read::get_session(store.conn(), session_id)?
        .ok_or_else(|| ExportError::NotFound(session_id.to_owned()))?;
    let mut events: Vec<EventView> = Vec::new();
    let mut offset = 0;
    loop {
        let page = read::session_events(store.conn(), session_id, 50_000, offset)?
            .ok_or_else(|| ExportError::NotFound(session_id.to_owned()))?;
        events.extend(page.events);
        match page.next_offset {
            Some(n) => offset = n,
            None => break,
        }
    }
    let raw_blobs: HashMap<String, String> = if raw {
        store
            .conn()
            .prepare(
                "SELECT id, raw_blob FROM events WHERE session_id = ?1 AND raw_blob IS NOT NULL",
            )
            .map_err(Error::from)?
            .query_map([session_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(Error::from)?
            .collect::<Result<_, _>>()
            .map_err(Error::from)?
    } else {
        HashMap::new()
    };
    let mut out = Vec::with_capacity(events.len());
    for e in events {
        let id = e.id.clone();
        let mut v = serde_json::to_value(e).map_err(Error::from)?;
        if let Some(hash) = raw_blobs.get(&id)
            && let Some(bytes) = store.read_blob(hash)?
        {
            v["raw_record"] = Value::String(String::from_utf8_lossy(&bytes).into_owned());
        }
        out.push(v);
    }
    Ok(ExportData {
        version: EXPORT_VERSION,
        generator: format!(
            "{} {}",
            glassbox_core::product::NAME,
            glassbox_core::product::VERSION
        ),
        exported_at: now,
        redacted: !raw,
        session,
        events: out,
    })
}

/// Render an export.
pub fn render(data: &ExportData, format: Format) -> Result<String, ExportError> {
    if !data.redacted && format != Format::Json {
        return Err(ExportError::RawNotSupported);
    }
    match format {
        Format::Json => Ok(serde_json::to_string_pretty(data).map_err(Error::from)?),
        Format::Markdown => Ok(markdown(data)),
        Format::Html => html(data),
    }
}

// ---------------------------------------------------------------------------
// HTML

/// JSON safe inside `<script>`: no `<`, `>`, `&` or line separators that
/// could end the element or confuse a parser.
fn script_safe_json(v: &impl Serialize) -> Result<String, ExportError> {
    let s = serde_json::to_string(v).map_err(Error::from)?;
    Ok(s.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn csp_hash(content: &str) -> String {
    format!("'sha256-{}'", base64(&Sha256::digest(content.as_bytes())))
}

/// Standard base64 with padding (for CSP hashes).
fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn html(data: &ExportData) -> Result<String, ExportError> {
    let (js, css) = crate::assets::export_bundle().ok_or(ExportError::NoBundle)?;
    // A `</script` inside the bundle would end the element early. The build
    // has none (checked by tests), but escape defensively: inside JS strings
    // and regexes `<\/` means the same thing.
    let js = String::from_utf8_lossy(js)
        .replace("</script", "<\\/script")
        .replace("</SCRIPT", "<\\/SCRIPT");
    let css = String::from_utf8_lossy(css).replace("</style", "<\\/style");
    let csp = format!(
        "default-src 'none'; script-src {}; style-src {}; img-src data:; base-uri 'none'; form-action 'none'",
        csp_hash(&js),
        csp_hash(&css)
    );
    let title = html_escape(data.session.title.as_deref().unwrap_or("Untitled session"));
    let json = script_safe_json(data)?;
    Ok(format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title} · glassbox export</title>\n<style>{css}</style>\n</head>\n<body>\n\
         <div id=\"root\"></div>\n\
         <noscript>This glassbox export needs JavaScript to display. The session data is in the JSON block in this file's source.</noscript>\n\
         <script type=\"application/json\" id=\"glassbox-data\">{json}</script>\n\
         <script>{js}</script>\n</body>\n</html>\n"
    ))
}

// ---------------------------------------------------------------------------
// Markdown

/// Inline code that can't be broken out of: a backtick fence longer than
/// any run inside, padded when the text touches a backtick. Newlines become
/// spaces.
fn code_span(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let longest = longest_backtick_run(&s);
    let fence = "`".repeat(longest + 1);
    let pad = if s.starts_with('`') || s.ends_with('`') || s.is_empty() {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{s}{pad}{fence}")
}

/// A fenced block that can't be closed early by its content.
fn code_block(s: &str) -> String {
    let fence = "`".repeat((longest_backtick_run(s) + 1).max(3));
    format!("{fence}text\n{}\n{fence}\n", s.trim_end_matches('\n'))
}

fn longest_backtick_run(s: &str) -> usize {
    s.split(|c| c != '`').map(str::len).max().unwrap_or(0)
}

fn str_field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn markdown(data: &ExportData) -> String {
    use std::fmt::Write as _;
    let s = &data.session;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# {}\n",
        code_span(s.title.as_deref().unwrap_or("Untitled session"))
    );
    let _ = writeln!(out, "| | |\n|---|---|");
    let row = |out: &mut String, k: &str, v: String| {
        let _ = writeln!(out, "| {k} | {v} |");
    };
    row(&mut out, "Session", code_span(&s.id));
    row(
        &mut out,
        "Project",
        code_span(s.project_path.as_deref().unwrap_or("unknown")),
    );
    if let Some(b) = &s.git_branch {
        row(&mut out, "Branch", code_span(b));
    }
    if let Some(t) = s.started_at {
        row(
            &mut out,
            "Started",
            glassbox_core::time::format_rfc3339_utc(t),
        );
    }
    if let (Some(a), Some(b)) = (s.started_at, s.ended_at) {
        row(&mut out, "Duration", format!("{} s", (b - a) / 1000));
    }
    row(
        &mut out,
        "Models",
        s.models
            .iter()
            .map(|m| code_span(m))
            .collect::<Vec<_>>()
            .join(", "),
    );
    row(
        &mut out,
        "Actions",
        format!("{} ({} files changed)", s.action_count, s.files_changed),
    );
    row(&mut out, "Highest risk", s.risk_max.as_str().to_owned());
    let _ = writeln!(
        out,
        "\n_Exported by {} on {}. {} Exit codes are best-effort._\n",
        data.generator,
        glassbox_core::time::format_rfc3339_utc(data.exported_at),
        if data.redacted {
            "Secrets are redacted and long outputs are shortened previews."
        } else {
            "NOT REDACTED."
        }
    );
    let _ = writeln!(out, "## Timeline\n");

    // Results are printed under their call.
    let mut results: HashMap<&str, &Value> = HashMap::new();
    for e in &data.events {
        if str_field(e, "kind") == Some("tool_result")
            && let Some(p) = str_field(e, "parent_id")
        {
            results.insert(p, e);
        }
    }
    let ids: std::collections::HashSet<&str> = data
        .events
        .iter()
        .filter_map(|e| str_field(e, "id"))
        .collect();
    for e in &data.events {
        let kind = str_field(e, "kind").unwrap_or("event");
        let is_linked_result =
            kind == "tool_result" && str_field(e, "parent_id").is_some_and(|p| ids.contains(p));
        if is_linked_result {
            continue;
        }
        let time = e
            .get("ts")
            .and_then(Value::as_i64)
            .map(glassbox_core::time::format_rfc3339_utc)
            .unwrap_or_default();
        let who = match str_field(e, "agent_id") {
            Some(a) => format!("subagent {} · ", code_span(a)),
            None => String::new(),
        };
        let label = match kind {
            "user_prompt" => "Prompt".to_owned(),
            "assistant_message" => "Assistant".to_owned(),
            "thinking" => "Thinking".to_owned(),
            "system" => "System".to_owned(),
            "error" => "Error".to_owned(),
            _ => code_span(str_field(e, "tool_name").unwrap_or(kind)),
        };
        let _ = writeln!(out, "### {time} · {who}{label}\n");
        if let Some(t) = str_field(e, "text") {
            out.push_str(&code_block(t));
        }
        if let Some(input) = e.get("input").filter(|v| !v.is_null()) {
            let text = match input {
                Value::Object(o) if o.get("command").and_then(Value::as_str).is_some() => o
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                Value::String(s) => s.clone(),
                other => serde_json::to_string_pretty(other).unwrap_or_default(),
            };
            out.push_str(&code_block(&text));
        }
        let result = e
            .get("id")
            .and_then(Value::as_str)
            .and_then(|id| results.get(id).copied());
        for r in [Some(e), result].into_iter().flatten() {
            if let Some(code) = r.get("exit_code").and_then(Value::as_i64) {
                let _ = writeln!(out, "Exit code {code} (best-effort)\n");
            } else if r.get("is_error").and_then(Value::as_bool) == Some(true) && r != e {
                let _ = writeln!(out, "Failed\n");
            }
            if let Some(o) = r
                .get("output")
                .and_then(|o| o.get("preview"))
                .and_then(Value::as_str)
            {
                out.push_str(&code_block(o));
                if r.get("output")
                    .and_then(|o| o.get("truncated"))
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    let _ = writeln!(out, "_Output shortened in this export._\n");
                }
            }
            if let Some(hunks) = r
                .get("file")
                .and_then(|f| f.get("hunks"))
                .and_then(Value::as_array)
            {
                let lines: Vec<&str> = hunks
                    .iter()
                    .flat_map(|h| {
                        h.get("lines")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                    })
                    .filter_map(Value::as_str)
                    .collect();
                if !lines.is_empty() {
                    out.push_str(&code_block(&lines.join("\n")));
                }
            }
            if let Some(raw) = r.get("raw_record").and_then(Value::as_str) {
                out.push_str(&code_block(raw));
            }
            for risk in r
                .get("risks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let sev = risk
                    .get("severity")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<Severity>(v).ok())
                    .unwrap_or_default();
                // Control references, e.g. "relevant to `SOC2:CC8.1`, `OWASP-ASI:ASI02`".
                let controls: Vec<String> = risk
                    .get("controls")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(code_span)
                    .collect();
                let owasp = if controls.is_empty() {
                    String::new()
                } else {
                    format!("; relevant to {}", controls.join(", "))
                };
                let _ = writeln!(
                    out,
                    "- **Risk: {}**: {} ({}{}): {}\n",
                    sev.as_str(),
                    code_span(str_field(risk, "title").unwrap_or("")),
                    code_span(str_field(risk, "rule_id").unwrap_or("")),
                    owasp,
                    code_span(str_field(risk, "explanation").unwrap_or(""))
                );
            }
        }
    }
    out
}

/// Whether this build can produce HTML exports.
pub fn html_available() -> bool {
    crate::assets::export_bundle().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        for (input, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), want);
        }
    }

    #[test]
    fn script_json_cannot_close_its_element() -> Result<(), ExportError> {
        let s = script_safe_json(
            &serde_json::json!({"t": "</script><img src=x onerror=alert(1)>&\u{2028}"}),
        )?;
        assert!(
            !s.contains('<') && !s.contains('>') && !s.contains('&') && !s.contains('\u{2028}')
        );
        let back: Value = serde_json::from_str(&s).map_err(Error::from)?;
        assert_eq!(back["t"], "</script><img src=x onerror=alert(1)>&\u{2028}");
        Ok(())
    }

    #[test]
    fn markdown_code_cannot_be_escaped() {
        assert_eq!(code_span("a`b"), "``a`b``");
        assert_eq!(code_span("`x`"), "`` `x` ``");
        assert_eq!(code_span("<img onerror=x>\nnext"), "`<img onerror=x> next`");
        let block = code_block("```\nrm -rf /\n```");
        assert!(block.starts_with("````text\n"), "{block}");
        assert!(block.ends_with("\n````\n"));
    }
}
