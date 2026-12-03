//! Secret redaction for previews (and, from M7, search rows).
//!
//! Raw content stays only in blobs. Everything shown or indexed goes through
//! [`redact`] first (via `preview::make_preview`). Matches become
//! `[REDACTED:<kind>]`. Where a pattern has a harmless prefix (a header name,
//! a URL's user), the prefix is kept for context.
//!
//! Detection is pattern-based, so it can miss secrets in unknown formats and
//! can occasionally redact something harmless. Unknown formats are why raw
//! content never leaves the blob store.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Captures, Regex};

/// Bump when the patterns change, so stored previews get re-redacted.
pub const REDACTION_VERSION: u32 = 1;

struct Pattern {
    kind: &'static str,
    re: Regex,
    /// Capture group holding the secret; 0 means the whole match.
    group: usize,
}

fn p(kind: &'static str, re: &str, group: usize) -> Option<Pattern> {
    match Regex::new(re) {
        Ok(re) => Some(Pattern { kind, re, group }),
        Err(e) => {
            // Patterns are constants covered by tests; never panic at runtime.
            debug_assert!(false, "bad redaction pattern {kind}: {e}");
            None
        }
    }
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    [
        // Whole PEM private key blocks, including ones cut off by truncation.
        p(
            "private-key",
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
            0,
        ),
        p("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0),
        p(
            "aws-secret-key",
            r#"(?i)aws_secret_access_key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40,})"#,
            1,
        ),
        p("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", 0),
        p("github-token", r"\bgithub_pat_[A-Za-z0-9_]{22,}\b", 0),
        p("anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", 0),
        p("openai-key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}", 0),
        p("slack-token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", 0),
        p("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b", 0),
        p("stripe-key", r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b", 0),
        p(
            "jwt",
            r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
            0,
        ),
        // Authorization: Bearer|Basic|Token <credential>
        p(
            "authorization",
            r#"(?i)\bauthorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|bot)\s+([A-Za-z0-9._~+/=\-]{8,})"#,
            1,
        ),
        p("bearer-token", r"(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{20,}=*)", 1),
        // scheme://user:PASSWORD@host
        p(
            "url-password",
            r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s@/]+)@",
            1,
        ),
        // .env style: UPPER_CASE_SECRET=value (any value that isn't a reference).
        p(
            "env-secret",
            r#"(?m)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)[A-Z0-9_]*\s*=\s*["']?([^\s"'$][^\s"']*)"#,
            1,
        ),
        // code style: password = "<value>" (the value needs a digit and 8+ chars,
        // so `token: String` stays readable).
        p(
            "assigned-secret",
            r#"(?i)\b[a-z0-9_]*(?:password|passwd|secret|token|api_?key|access_?key)[a-z0-9_]*["']?\s*[:=]\s*["']([^\s"']*[0-9][^\s"']*)["']"#,
            1,
        ),
    ]
    .into_iter()
    .flatten()
    .filter(|pat| pat.re.captures_len() > pat.group)
    .collect()
});

/// Replace every detected secret in `text` with `[REDACTED:<kind>]`.
pub fn redact(text: &str) -> Cow<'_, str> {
    let mut out: Cow<'_, str> = Cow::Borrowed(text);
    for pat in PATTERNS.iter() {
        if !pat.re.is_match(&out) {
            continue;
        }
        let replaced = pat
            .re
            .replace_all(&out, |c: &Captures<'_>| {
                let whole = c.get(0).map(|m| m.as_str()).unwrap_or("");
                let Some(secret) = c.get(pat.group) else {
                    return whole.to_owned();
                };
                if secret.as_str().starts_with("[REDACTED:") {
                    return whole.to_owned();
                }
                let start = secret.start() - c.get(0).map(|m| m.start()).unwrap_or(0);
                let end = start + secret.as_str().len();
                format!(
                    "{}[REDACTED:{}]{}",
                    &whole[..start],
                    pat.kind,
                    &whole[end..]
                )
            })
            .into_owned();
        out = Cow::Owned(replaced);
    }
    out
}

/// Every detected secret in `text`, as `(kind, value)`, deduplicated. Uses
/// the same patterns as [`redact`]. Values shorter than 8 characters are
/// skipped (too generic to track).
pub fn find(text: &str) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for pat in PATTERNS.iter() {
        for c in pat.re.captures_iter(text) {
            let Some(secret) = c.get(pat.group) else {
                continue;
            };
            let v = secret.as_str();
            if v.starts_with("[REDACTED:") || v.chars().count() < 8 {
                continue;
            }
            if !out.iter().any(|(_, x)| x == v) {
                out.push((pat.kind, v.to_owned()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fake secrets are assembled with concat! so no secret-shaped literal
    // appears in the source (the public-repo scanner would rightly flag it).

    fn red(s: &str) -> String {
        redact(s).into_owned()
    }

    #[test]
    fn redacts_known_token_formats() {
        let cases = [
            (concat!("key=AKIA", "ABCDEFGHIJKLMNOP"), "aws-access-key"),
            (
                concat!("ghp_", "abcdefghijklmnopqrstuvwxyz0123456789AB"),
                "github-token",
            ),
            (
                concat!("github_pat_", "11ABCDEFG0123456789_abcdefghijkl"),
                "github-token",
            ),
            (
                concat!("sk-ant-", "api03-abcdefghijklmnopqrstuvwxyz"),
                "anthropic-key",
            ),
            (
                concat!("sk-proj-", "abcdefghijklmnopqrstuvwxyz012345"),
                "openai-key",
            ),
            (concat!("xoxb-", "123456789012-abcdefghij"), "slack-token"),
            (
                concat!("AIza", "SyA1234567890abcdefghijklmnopqrstuv"),
                "google-api-key",
            ),
            (concat!("sk_live_", "abcdefghijklmnop1234"), "stripe-key"),
            (
                concat!(
                    "eyJhbGciOiJIUzI1NiJ9",
                    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0",
                    ".SflKxwRJSMeKKF2QT4fwpM"
                ),
                "jwt",
            ),
        ];
        for (input, kind) in cases {
            let out = red(input);
            assert!(
                out.contains(&format!("[REDACTED:{kind}]")),
                "{input} -> {out}"
            );
        }
    }

    #[test]
    fn keeps_context_around_the_secret() {
        let header = concat!("Authorization: Bearer ", "abc123def456ghi789jkl");
        assert_eq!(
            red(header),
            "Authorization: Bearer [REDACTED:authorization]"
        );
        let url = concat!("postgres://app:", "hunter2pw", "@db.internal:5432/x");
        assert_eq!(
            red(url),
            "postgres://app:[REDACTED:url-password]@db.internal:5432/x"
        );
        let aws = concat!(
            "aws_secret_access_key = ",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        );
        assert_eq!(
            red(aws),
            "aws_secret_access_key = [REDACTED:aws-secret-key]"
        );
    }

    #[test]
    fn env_files_and_code_assignments() {
        let env = concat!(
            "DEBUG=1\nDB_PASS",
            "WORD=correct-horse\nexport API_KEY=",
            "abc\nTOKEN=$FROM_ENV\n"
        );
        let out = red(env);
        assert!(out.contains("DEBUG=1"));
        assert!(out.contains("DB_PASSWORD=[REDACTED:env-secret]"), "{out}");
        assert!(
            out.contains("export API_KEY=[REDACTED:env-secret]"),
            "{out}"
        );
        assert!(
            out.contains("TOKEN=$FROM_ENV"),
            "references are kept: {out}"
        );
        let code = concat!("let password = \"s3cret", "Value9\";");
        assert_eq!(red(code), "let password = \"[REDACTED:assigned-secret]\";");
    }

    #[test]
    fn private_key_blocks_even_when_truncated() {
        let block = concat!(
            "before\n-----BEGIN RSA PRIV",
            "ATE KEY-----\nMIIEow\nabc\n-----END RSA PRIV",
            "ATE KEY-----\nafter"
        );
        assert_eq!(red(block), "before\n[REDACTED:private-key]\nafter");
        let cut = concat!(
            "x -----BEGIN OPENSSH PRIV",
            "ATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA"
        );
        assert_eq!(red(cut), "x [REDACTED:private-key]");
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for s in [
            "token: String, password: &str",
            "let token = random_hex(32)?;",
            "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            concat!("uuid 123e4567-e89b-", "12d3-a456-426614174000"),
            "https://example.com/path?q=1",
            "risk-critical and task-oriented skills",
            "Bearer short",
        ] {
            assert_eq!(red(s), s);
        }
    }

    #[test]
    fn idempotent() {
        let s = concat!(
            "TOKEN=",
            "abcdef123456 and ghp_",
            "abcdefghijklmnopqrstuvwxyz0123456789AB"
        );
        let once = red(s);
        assert_eq!(red(&once), once);
    }
}
