//! Line-based edits of `rules.toml` (Phase C, C6): select a preset, set one
//! rule's decision. Comments and everything else in the file are kept.

fn is_header(line: &str) -> bool {
    line.trim_start().starts_with('[')
}

/// `src` with `preset = "name"` (replacing any preset line), placed before
/// the first table so it stays a top-level key.
pub fn with_preset(src: &str, name: &str) -> String {
    let mut out = format!("preset = \"{name}\"\n");
    for line in src.lines() {
        let t = line.trim_start();
        let key = t.split('=').next().unwrap_or("").trim();
        if key == "preset" && !is_header(t) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `src` with `"rule" = "decision"` in `[decisions]` (replacing an entry
/// for the same rule), creating the table if needed.
pub fn with_decision(src: &str, rule: &str, decision: &str) -> String {
    let entry = format!("\"{rule}\" = \"{decision}\"");
    let same_rule = |line: &str| {
        let key = line.split('=').next().unwrap_or("").trim();
        key == rule || key == format!("\"{rule}\"") || key == format!("'{rule}'")
    };
    let mut out = String::new();
    let mut in_decisions = false;
    let mut placed = false;
    for line in src.lines() {
        if is_header(line) {
            in_decisions = line.trim() == "[decisions]";
            out.push_str(line);
            out.push('\n');
            if in_decisions && !placed {
                out.push_str(&entry);
                out.push('\n');
                placed = true;
            }
            continue;
        }
        if in_decisions && same_rule(line) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !placed {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str("[decisions]\n");
        out.push_str(&entry);
        out.push('\n');
    }
    out
}
