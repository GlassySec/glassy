//! Previews: the only form in which content leaves the blob store.
//!
//! Every preview column and (from M7) every FTS row is produced by
//! [`make_preview`], which **redacts first and truncates second**. That way a
//! secret straddling the truncation boundary is still seen whole by the
//! redaction engine. The full, unredacted bytes live only in blobs.

use std::borrow::Cow;

/// Maximum size of a stored preview, in bytes.
pub const PREVIEW_MAX_BYTES: usize = 4096;

/// Redaction hook. Until the redaction engine lands (milestone 6) this passes
/// text through unchanged; every caller already routes content through it.
pub fn redact(text: &str) -> Cow<'_, str> {
    Cow::Borrowed(text)
}

/// Longest prefix of `s` that is at most `max` bytes and ends on a char
/// boundary. Returns the prefix and whether anything was cut.
pub fn truncate_utf8(s: &str, max: usize) -> (&str, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

/// Redact, then truncate to [`PREVIEW_MAX_BYTES`]. Returns the preview and
/// whether it was truncated.
pub fn make_preview(full: &str) -> (String, bool) {
    let redacted = redact(full);
    let (cut, truncated) = truncate_utf8(&redacted, PREVIEW_MAX_BYTES);
    (cut.to_owned(), truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_text_is_untouched() {
        assert_eq!(make_preview("hello"), ("hello".to_owned(), false));
    }

    #[test]
    fn truncates_on_char_boundary() {
        // "é" is two bytes; a cut at 3 would split the second one.
        assert_eq!(truncate_utf8("éé", 3), ("é", true));
        assert_eq!(truncate_utf8("éé", 4), ("éé", false));
        assert_eq!(truncate_utf8("🦀", 1), ("", true));
    }

    #[test]
    fn preview_is_capped() {
        let big = "x".repeat(PREVIEW_MAX_BYTES + 10);
        let (p, t) = make_preview(&big);
        assert_eq!(p.len(), PREVIEW_MAX_BYTES);
        assert!(t);
    }
}
