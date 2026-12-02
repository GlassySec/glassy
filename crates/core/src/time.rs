//! RFC 3339 timestamp parsing.
//!
//! Hand-rolled rather than pulling in `chrono` or `time` (DECISIONS.md): the
//! only timestamps blackbox parses are RFC 3339 strings such as Claude Code's
//! `2026-01-15T10:00:00.123Z`, and converting them to epoch milliseconds is a
//! few lines of civil-date arithmetic.

use crate::model::TimestampMs;

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff…](Z|±HH:MM)`) into
/// milliseconds since the Unix epoch. Fractions beyond milliseconds are
/// truncated. Leap second `:60` is clamped to `:59`. Returns `None` on any
/// malformed input.
pub fn parse_rfc3339_ms(s: &str) -> Option<TimestampMs> {
    let b = s.as_bytes();
    let num = |from: usize, to: usize| -> Option<i64> {
        let digits = b.get(from..to)?;
        let mut v = 0i64;
        for &c in digits {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + i64::from(c - b'0');
        }
        Some(v)
    };
    let sep = |at: usize, allowed: &[u8]| b.get(at).is_some_and(|c| allowed.contains(c));

    let year = num(0, 4)?;
    let month = num(5, 7)?;
    let day = num(8, 10)?;
    let hour = num(11, 13)?;
    let minute = num(14, 16)?;
    let second = num(17, 19)?;
    if !(sep(4, b"-") && sep(7, b"-") && sep(10, b"Tt ") && sep(13, b":") && sep(16, b":")) {
        return None;
    }
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut i = 19;
    let mut millis = 0i64;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            if i - start < 3 {
                millis = millis * 10 + i64::from(b[i] - b'0');
            }
            i += 1;
        }
        let n = i - start;
        if n == 0 {
            return None;
        }
        for _ in n..3 {
            millis *= 10;
        }
    }

    let offset_secs = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if i + 6 == b.len() && sep(i + 3, b":") => {
            let oh = num(i + 1, i + 3)?;
            let om = num(i + 4, i + 6)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let secs = oh * 3600 + om * 60;
            if *sign == b'+' { secs } else { -secs }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second.min(59) - offset_secs;
    Some(secs * 1000 + millis)
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Format epoch milliseconds as RFC 3339 UTC with second precision, e.g.
/// `2026-01-15T10:00:00Z`.
pub fn format_rfc3339_utc(ms: TimestampMs) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Inverse of [`days_from_civil`] (Howard Hinnant's `civil_from_days`).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_claude_code_style() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(
            parse_rfc3339_ms("2026-01-15T10:00:00.123Z"),
            Some(1_768_471_200_123)
        );
    }

    #[test]
    fn fractions_and_offsets() {
        let base = parse_rfc3339_ms("2026-01-15T10:00:00Z");
        assert_eq!(base, Some(1_768_471_200_000));
        assert_eq!(
            parse_rfc3339_ms("2026-01-15T10:00:00.5Z"),
            base.map(|b| b + 500)
        );
        assert_eq!(
            parse_rfc3339_ms("2026-01-15T10:00:00.123456789Z"),
            base.map(|b| b + 123)
        );
        assert_eq!(parse_rfc3339_ms("2026-01-15T12:30:00+02:30"), base);
        assert_eq!(parse_rfc3339_ms("2026-01-15T05:00:00-05:00"), base);
        assert_eq!(parse_rfc3339_ms("2026-01-15 10:00:00z"), base);
    }

    #[test]
    fn calendar_edges() {
        assert_eq!(
            parse_rfc3339_ms("2024-02-29T00:00:00Z"),
            Some(1_709_164_800_000)
        );
        assert_eq!(parse_rfc3339_ms("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_ms("1969-12-31T23:59:59Z"), Some(-1000));
        // Leap second clamps rather than failing.
        assert_eq!(
            parse_rfc3339_ms("2016-12-31T23:59:60Z"),
            parse_rfc3339_ms("2016-12-31T23:59:59Z")
        );
    }

    #[test]
    fn formats_round_trip() {
        for s in [
            "1970-01-01T00:00:00Z",
            "2024-02-29T23:59:59Z",
            "2026-01-15T10:00:00Z",
            "1969-12-31T23:59:59Z",
            "2400-12-31T12:00:00Z",
        ] {
            let ms = parse_rfc3339_ms(s);
            assert_eq!(ms.map(format_rfc3339_utc).as_deref(), Some(s));
        }
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "",
            "2026-01-15",
            "2026-01-15T10:00:00",
            "2026-13-01T00:00:00Z",
            "2026-01-15T24:00:00Z",
            "2026-01-15T10:00:00.Z",
            "2026-01-15T10:00:00Zjunk",
            "2026-01-15T10:00:00+0200",
            "２026-01-15T10:00:00Z",
            "2026/01/15T10:00:00Z",
        ] {
            assert_eq!(parse_rfc3339_ms(bad), None, "{bad:?}");
        }
    }
}
