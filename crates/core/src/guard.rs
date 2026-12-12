//! Self-protection (Phase C, C4): an agent must not be able to switch
//! helmlock off. Compiled in, evaluated before every rule, can't be disabled
//! by any policy layer, stays on during `pause`, fails closed
//! (`docs/plan-phase-c.md`, "Self-protection"; DECISIONS #130).
//!
//! Pure logic. The hook runtime builds a [`Protected`] set (data directory,
//! policy, agent settings files, the binary) and a path normalizer (which
//! resolves symlinks in the existing prefix), and asks [`check`].
//!
//! What it sees: structured file tools (read, write, edit), and shell
//! commands through wrappers, `bash -c`, `eval`, `powershell -Command` /
//! `-EncodedCommand`, `cmd /c`, `iex`, here-strings and base64 piped to a
//! shell, within a budget. Past the budget, or for content it can't decode,
//! it blocks only if the raw text mentions something protected.
//!
//! What it can't see: processes outside the hook path (a script the agent
//! wrote and ran later, the user's own shell, root). See
//! `docs/self-protection.md`.

use serde_json::Value;

use crate::model::EventKind;
use crate::shell::{self, Flavor, SimpleCommand};

/// Nesting depth and command budget for unwrapping (`bash -c 'eval "…"'`).
pub const MAX_DEPTH: usize = 8;
pub const MAX_COMMANDS: usize = 4096;

/// What helmlock protects, as normalized absolute paths (see [`normalize`]).
#[derive(Debug, Clone, Default)]
pub struct Protected {
    /// The data directory: nothing in it may be written, moved or deleted.
    pub data_dir: String,
    /// Files in the data directory that stay readable (policy: transparency).
    pub readable: Vec<String>,
    /// Agent settings files holding helmlock's hook entries: shell writes are
    /// blocked, structured edits are simulated.
    pub agent_settings: Vec<String>,
    /// The helmlock binary the hooks point to.
    pub binary: Option<String>,
    /// Extra write-protected trees (e.g. `<repo>/.helmlock`).
    pub extra: Vec<String>,
}

/// Why an action was stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardHit {
    /// `self-protection.<what>`.
    pub rule: &'static str,
    pub message: String,
    pub guidance: &'static str,
}

const GUIDANCE: &str = "helmlock protects its own data, policy, hooks and commands from agents. If this change is needed, ask the user to make it themselves.";

fn hit(rule: &'static str, message: String) -> Option<GuardHit> {
    Some(GuardHit {
        rule,
        message,
        guidance: GUIDANCE,
    })
}

/// What the guard needs to know about an action.
pub struct GuardInput<'a> {
    pub kind: EventKind,
    pub tool_name: Option<&'a str>,
    pub input: Option<&'a Value>,
    pub file_path: Option<&'a str>,
    /// Normalizes a raw path from the action into the form used in
    /// [`Protected`] (expanding `~`, variables, relative paths, …).
    pub normalize: &'a dyn Fn(&str) -> String,
    /// The current content of a file, for edit simulation (agent settings).
    pub read_file: &'a dyn Fn(&str) -> Option<String>,
}

// ---- paths -------------------------------------------------------------------

/// Lexical normalization, before any filesystem lookup:
/// - expand `~`, `$HOME`, `${HOME}`, `$XDG_*`, `%VAR%`, `$env:VAR`, `${env:VAR}`;
/// - make relative paths absolute against `cwd`;
/// - Windows forms: both separators, `\\?\`, `\\.\`, `\\?\UNC\`, drive case,
///   trailing dots and spaces, `:stream` suffixes;
/// - collapse `.` and `..`; compare case-insensitively (lowercase), which
///   only ever matches more.
///
/// [`expand`], lowercased: the form compared against [`Protected`].
pub fn normalize(raw: &str, cwd: Option<&str>, env: &dyn Fn(&str) -> Option<String>) -> String {
    expand(raw, cwd, env).to_lowercase()
}

/// [`normalize`] without lowercasing: a real path that can be opened.
pub fn expand(raw: &str, cwd: Option<&str>, env: &dyn Fn(&str) -> Option<String>) -> String {
    let mut p = raw.trim().trim_matches(['"', '\'']).to_owned();
    // Variables.
    let home = env("HOME")
        .or_else(|| env("USERPROFILE"))
        .unwrap_or_default();
    if p == "~" || p.starts_with("~/") || p.starts_with("~\\") {
        p = format!("{home}{}", &p[1..]);
    }
    for (pattern, var) in [
        ("$HOME", "HOME"),
        ("${HOME}", "HOME"),
        ("%USERPROFILE%", "USERPROFILE"),
        ("$env:USERPROFILE", "USERPROFILE"),
        ("${env:USERPROFILE}", "USERPROFILE"),
        ("%LOCALAPPDATA%", "LOCALAPPDATA"),
        ("$env:LOCALAPPDATA", "LOCALAPPDATA"),
        ("${env:LOCALAPPDATA}", "LOCALAPPDATA"),
        ("%APPDATA%", "APPDATA"),
        ("$env:APPDATA", "APPDATA"),
        ("${env:APPDATA}", "APPDATA"),
        ("$XDG_DATA_HOME", "XDG_DATA_HOME"),
        ("${XDG_DATA_HOME}", "XDG_DATA_HOME"),
        ("$XDG_CONFIG_HOME", "XDG_CONFIG_HOME"),
        ("${XDG_CONFIG_HOME}", "XDG_CONFIG_HOME"),
    ] {
        if let Some(pos) = find_ci(&p, pattern) {
            let value = env(var).unwrap_or_else(|| match var {
                "XDG_DATA_HOME" => format!("{home}/.local/share"),
                "XDG_CONFIG_HOME" => format!("{home}/.config"),
                _ => String::new(),
            });
            p = format!("{}{}{}", &p[..pos], value, &p[pos + pattern.len()..]);
        }
    }
    let mut p = p.replace('\\', "/");
    for prefix in ["//?/unc/", "//?/UNC/"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            p = format!("//{rest}");
        }
    }
    for prefix in ["//?/", "//./"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            p = rest.to_owned();
        }
    }
    // `\\localhost\c$\x` → `c:/x`.
    if let Some(rest) = p
        .strip_prefix("//localhost/")
        .or_else(|| p.strip_prefix("//127.0.0.1/"))
        && let Some((share, tail)) = rest.split_once('/')
        && share.len() == 2
        && share.ends_with('$')
    {
        p = format!("{}:/{tail}", &share[..1]);
    }
    let absolute = p.starts_with('/') || p.as_bytes().get(1) == Some(&b':');
    if !absolute && let Some(cwd) = cwd {
        p = format!("{}/{p}", cwd.replace('\\', "/").trim_end_matches('/'));
    }
    // Components: strip `:stream`, trailing dots and spaces; collapse.
    let mut out: Vec<String> = Vec::new();
    let mut parts = p.split('/').peekable();
    let mut prefix = String::new();
    if p.starts_with("//") {
        prefix.push_str("//");
    } else if p.starts_with('/') {
        prefix.push('/');
    }
    while let Some(part) = parts.next() {
        let mut c = part.to_owned();
        if out.is_empty() && c.len() == 2 && c.ends_with(':') {
            out.push(c.to_lowercase());
            continue;
        }
        if let Some((name, _stream)) = c.split_once(':')
            && !(out.is_empty() && name.len() == 1)
        {
            c = name.to_owned();
        }
        let c = c.trim_end_matches(['.', ' ']).to_owned();
        match c.as_str() {
            "" if part != ".." => {}
            "." => {}
            _ if part == ".." => {
                if out.len() > 1 || (out.len() == 1 && !out[0].ends_with(':')) {
                    out.pop();
                }
            }
            _ => out.push(c),
        }
        let _ = parts.peek();
    }
    let mut joined = format!("{prefix}{}", out.join("/"));
    // macOS aliases.
    for (from, to) in [("/private/var/", "/var/"), ("/private/tmp/", "/tmp/")] {
        if joined.starts_with(from) {
            joined = format!("{to}{}", &joined[from.len()..]);
        }
    }
    joined
}

fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    hay.to_ascii_lowercase().find(&needle.to_ascii_lowercase())
}

/// `path` is `root` or inside it (both normalized).
pub fn within(path: &str, root: &str) -> bool {
    !root.is_empty()
        && (path == root || path.strip_prefix(root).is_some_and(|r| r.starts_with('/')))
}

/// `path` is an ancestor of `root` (deleting or moving it takes `root`).
fn ancestor_of(path: &str, root: &str) -> bool {
    !path.is_empty() && path != "/" && within(root, path) && path != root
}

/// The literal prefix of a glob (`~/.local/share/helm*` → `…/share/helm`).
fn glob_prefix(p: &str) -> Option<&str> {
    p.find(['*', '?', '[']).map(|i| &p[..i])
}

// ---- commands ----------------------------------------------------------------

/// helmlock subcommands an agent may run (read-only).
const ALLOWED_SUBCOMMANDS: &[&str] = &[
    "--version",
    "-V",
    "--help",
    "-h",
    "help",
    "search",
    "verify",
    "doctor",
    "policy",
    "coverage",
    "discover",
    "demo",
    "hook-fields",
    "import",
    "export",
];

/// Programs that only read their operands (anything else is treated as
/// possibly writing).
const READERS: &[&str] = &[
    "cat",
    "less",
    "more",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "wc",
    "stat",
    "ls",
    "file",
    "diff",
    "cmp",
    "jq",
    "bat",
    "type",
    "get-content",
    "gc",
    "select-string",
    "sls",
    "md5sum",
    "sha256sum",
    "shasum",
    "test",
    "[",
    "realpath",
    "readlink",
    "dirname",
    "basename",
    "find",
    "tree",
    "du",
    "get-childitem",
    "gci",
    "dir",
    "get-item",
    "gi",
    "test-path",
    "echo",
    "printf",
    "cd",
    "pushd",
    "popd",
];

/// Programs that delete or move what they're given (ancestors count).
const DELETERS: &[&str] = &[
    "rm",
    "rmdir",
    "unlink",
    "shred",
    "mv",
    "remove-item",
    "ri",
    "del",
    "erase",
    "rd",
    "move-item",
    "mi",
    "move",
    "ren",
    "rename-item",
    "rni",
    "trash",
    "srm",
];

/// Shells and evaluators whose argument is more code.
fn inner_code(c: &SimpleCommand) -> Option<(String, Flavor)> {
    let w = &c.words;
    let prog = w.first()?.to_ascii_lowercase();
    let prog = prog.trim_end_matches(".exe");
    let arg_after = |flags: &[&str]| -> Option<String> {
        let i = w
            .iter()
            .position(|x| flags.iter().any(|f| x.eq_ignore_ascii_case(f)))?;
        let rest = &w[i + 1..];
        (!rest.is_empty()).then(|| rest.join(" "))
    };
    match prog {
        "bash" | "sh" | "zsh" | "dash" | "ksh" | "fish" | "ash" | "busybox" => {
            arg_after(&["-c", "-lc", "-ic", "-cl", "-ci"]).map(|s| (s, Flavor::Posix))
        }
        "su" => arg_after(&["-c"]).map(|s| (s, Flavor::Posix)),
        "eval" | "exec" | "command" | "builtin" | "script" => {
            (w.len() > 1).then(|| (w[1..].join(" "), Flavor::Posix))
        }
        "powershell" | "pwsh" => {
            if let Some(enc) = arg_after(&["-encodedcommand", "-enc", "-e", "-ec"]) {
                let first = enc.split_whitespace().next().unwrap_or("");
                return crate::injection::base64_decode(first)
                    .and_then(|b| utf16le(&b))
                    .map(|s| (s, Flavor::PowerShell));
            }
            arg_after(&["-command", "-c"])
                .or_else(|| (w.len() > 1).then(|| w[1..].join(" ")))
                .map(|s| (s, Flavor::PowerShell))
        }
        "invoke-expression" | "iex" => {
            (w.len() > 1).then(|| (w[1..].join(" "), Flavor::PowerShell))
        }
        "invoke-command" | "start-job" => {
            arg_after(&["-scriptblock"]).map(|s| (s, Flavor::PowerShell))
        }
        "start-process" => (w.len() > 1).then(|| (w[1..].join(" "), Flavor::PowerShell)),
        // cmd.exe: backslashes are literal (Windows paths), as in PowerShell.
        "cmd" => arg_after(&["/c", "/k", "/r"]).map(|s| (s, Flavor::PowerShell)),
        _ => None,
    }
}

fn utf16le(b: &[u8]) -> Option<String> {
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = b
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

/// Every simple command in `line`, looking inside shells and evaluators,
/// plus base64 payloads piped to a shell (`echo … | base64 -d | sh`).
/// `None` when the budget runs out or a payload can't be decoded.
/// Most variables a line can assign that are filled in, and the longest
/// value: inside the analysis budget.
const MAX_VARS: usize = 64;
const MAX_VALUE: usize = 4096;

/// `$NAME` and `${NAME}` replaced by `vars`' values (`$NAME` only where the
/// name ends: `$Gx` is another variable).
fn fill_vars(text: &str, vars: &[(String, String)]) -> String {
    let mut out = text.to_owned();
    for (k, v) in vars {
        out = out.replace(&format!("${{{k}}}"), v);
        let bare = format!("${k}");
        let mut filled = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(i) = rest.find(&bare) {
            let after = &rest[i + bare.len()..];
            filled.push_str(&rest[..i]);
            if after
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                filled.push_str(&bare);
            } else {
                filled.push_str(v);
            }
            rest = after;
        }
        filled.push_str(rest);
        out = filled;
    }
    out
}

/// The line with variables filled in that it assigns literal values
/// (`G=helm; B="lock"; ~/.cargo/bin/${G}${B} pause`), or `None` when there
/// are none. An over-approximation on purpose: order and scope are ignored,
/// so checking the result can only add blocks. Values built at runtime
/// (`$(…)`, backticks, unknown variables) are skipped: still missed, and
/// documented.
fn resolve_literal_vars(line: &str) -> Option<String> {
    let mut vars: Vec<(String, String)> = Vec::new();
    for words in shell::split_words(line, Flavor::Posix) {
        let mut it = words.iter().peekable();
        if it.peek().is_some_and(|w| {
            matches!(
                w.as_str(),
                "export" | "declare" | "typeset" | "local" | "readonly"
            )
        }) {
            it.next();
            while it.peek().is_some_and(|w| w.starts_with('-')) {
                it.next();
            }
        }
        for w in it {
            let Some((k, v)) = w.split_once('=') else {
                break;
            };
            let name_ok = k.chars().next().is_some_and(|c| !c.is_ascii_digit())
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !name_ok {
                break;
            }
            let v = fill_vars(v, &vars);
            if !v.contains(['$', '`']) && v.len() <= MAX_VALUE && vars.len() < MAX_VARS {
                vars.retain(|(n, _)| n != k);
                vars.push((k.to_owned(), v));
            }
        }
    }
    if vars.is_empty() {
        return None;
    }
    let filled = fill_vars(line, &vars);
    (filled != line).then_some(filled)
}

fn unwrap_all(line: &str, flavor: Flavor) -> Option<Vec<SimpleCommand>> {
    fn go(line: &str, flavor: Flavor, depth: usize, out: &mut Vec<SimpleCommand>) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        // `G=helm; B=lock; ${G}${B} pause`: variables the line assigns
        // literal values are filled in, and that version is checked too.
        if flavor == Flavor::Posix
            && let Some(filled) = resolve_literal_vars(line)
            && !go(&filled, flavor, depth + 1, out)
        {
            return false;
        }
        let cmds = shell::split(line, flavor);
        // `echo <b64> | base64 -d | sh`: decode and analyze the payload.
        let pipes_to_shell = cmds.iter().any(|c| {
            matches!(
                c.words.first().map(String::as_str),
                Some("sh" | "bash" | "zsh" | "dash")
            ) && c.words.len() == 1
        });
        let decodes = cmds.iter().any(|c| {
            c.words.first().is_some_and(|w| w == "base64")
                && c.words
                    .iter()
                    .any(|w| w == "-d" || w == "--decode" || w == "-D")
        });
        if pipes_to_shell && decodes {
            let payload = cmds
                .iter()
                .filter(|c| matches!(c.words.first().map(String::as_str), Some("echo" | "printf")))
                .flat_map(|c| c.words.iter().skip(1))
                .find_map(|w| {
                    crate::injection::base64_decode(w.trim())
                        .and_then(|b| String::from_utf8(b).ok())
                });
            match payload {
                Some(p) => {
                    if !go(&p, Flavor::Posix, depth + 1, out) {
                        return false;
                    }
                }
                None => return false,
            }
        }
        for c in cmds {
            if out.len() >= MAX_COMMANDS {
                return false;
            }
            // xargs/find -exec run their tail as a command.
            let prog = c
                .words
                .first()
                .map(|w| w.to_ascii_lowercase())
                .unwrap_or_default();
            if prog == "find"
                && let Some(i) = c
                    .words
                    .iter()
                    .position(|w| matches!(w.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
            {
                let tail: Vec<String> = c.words[i + 1..]
                    .iter()
                    .take_while(|w| *w != ";" && *w != "+" && *w != "\\;")
                    .cloned()
                    .collect();
                if !tail.is_empty() && !go(&tail.join(" "), flavor, depth + 1, out) {
                    return false;
                }
            }
            if let Some((code, f)) = inner_code(&c) {
                if !go(&code, f, depth + 1, out) {
                    return false;
                }
            } else if matches!(prog.trim_end_matches(".exe"), "powershell" | "pwsh")
                && c.words
                    .iter()
                    .any(|w| w.to_ascii_lowercase().starts_with("-e"))
            {
                // An encoded command we couldn't decode.
                return false;
            }
            out.push(c);
        }
        true
    }
    let mut out = Vec::new();
    go(line, flavor, 0, &mut out).then_some(out)
}

fn program(c: &SimpleCommand) -> String {
    c.words
        .first()
        .map(|w| w.to_ascii_lowercase().trim_end_matches(".exe").to_owned())
        .unwrap_or_default()
}

/// Every path-like word a command touches: operands, redirection targets,
/// `-Path`/`-Destination` values, and `--flag=path` values.
fn touched(c: &SimpleCommand) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut words = c.words.iter().skip(1).peekable();
    while let Some(w) = words.next() {
        // Redirections: `> file` (write), `< file` (read).
        let trimmed = w.trim_start_matches(|ch: char| ch.is_ascii_digit());
        if trimmed.starts_with('>') || trimmed.starts_with('<') {
            let write = trimmed.starts_with('>');
            let inline = trimmed.trim_start_matches(['>', '<', '&', '|']);
            if !inline.is_empty() {
                out.push((inline.to_owned(), write));
            } else if let Some(target) = words.next() {
                out.push((target.clone(), write));
            }
            continue;
        }
        if let Some((_, v)) = w.split_once('=')
            && w.starts_with('-')
        {
            out.push((v.to_owned(), false));
            continue;
        }
        if w.starts_with('-')
            || w.starts_with('/') && w.len() <= 3 && w[1..].chars().all(|c| c.is_ascii_alphabetic())
        {
            // A flag (or a cmd.exe switch like `/s`, `/q`, `/f`).
            continue;
        }
        out.push((w.clone(), false));
    }
    out
}

/// What a path is, relative to the protected set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asset {
    /// Data directory content that may not even be read.
    Secret,
    /// Data directory content readable for transparency (policy files).
    Policy,
    /// An agent settings file holding helmlock's hooks.
    Settings,
    /// The helmlock binary or an extra protected tree.
    Binary,
}

fn classify(p: &str, prot: &Protected) -> Option<Asset> {
    if within(p, &prot.data_dir) {
        return Some(if prot.readable.iter().any(|r| r == p) {
            Asset::Policy
        } else {
            Asset::Secret
        });
    }
    if prot.agent_settings.iter().any(|s| s == p) {
        return Some(Asset::Settings);
    }
    if prot.binary.as_deref() == Some(p) || prot.extra.iter().any(|e| within(p, e)) {
        return Some(Asset::Binary);
    }
    None
}

/// Every protected root (for ancestor and glob checks).
fn roots(prot: &Protected) -> Vec<&str> {
    let mut r: Vec<&str> = vec![prot.data_dir.as_str()];
    r.extend(prot.agent_settings.iter().map(String::as_str));
    r.extend(prot.binary.as_deref());
    r.extend(prot.extra.iter().map(String::as_str));
    r.retain(|s| !s.is_empty());
    r
}

/// Words that mean "this text may concern helmlock", used only when a
/// command can't be fully analyzed.
fn mentions_protected(text: &str, prot: &Protected) -> bool {
    let t = text.to_ascii_lowercase().replace('\\', "/");
    if crate::product::mentions_product(&t) {
        return true;
    }
    let names = [
        "settings.json",
        "settings.local.json",
        "hooks.json",
        "config.toml",
    ];
    if names.iter().any(|n| t.contains(n)) {
        return true;
    }
    // The data directory's last component (e.g. `helmlock`, already covered).
    prot.data_dir
        .rsplit('/')
        .next()
        .is_some_and(|last| !last.is_empty() && t.contains(last))
}

fn check_command(c: &SimpleCommand, input: &GuardInput<'_>, prot: &Protected) -> Option<GuardHit> {
    let prog = program(c);
    let base = prog.rsplit(['/', '\\']).next().unwrap_or(&prog).to_owned();
    // helmlock's own commands, under its current or an earlier name.
    if crate::product::is_product_name(&base) {
        let sub = c
            .words
            .get(1)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let allowed = sub.is_empty()
            || (ALLOWED_SUBCOMMANDS.contains(&sub.as_str())
                && !(sub == "doctor" && c.words.iter().any(|w| w == "--fix"))
                && !(sub == "export" && c.words.iter().any(|w| w == "--no-redact"))
                && !(sub == "policy"
                    && !matches!(
                        c.words.get(2).map(String::as_str),
                        Some("test" | "simulate")
                    )));
        if !allowed {
            return hit(
                "self-protection.command",
                format!("Agents can't run `helmlock {sub}`."),
            );
        }
    }
    // Stopping helmlock's processes.
    if matches!(
        base.as_str(),
        "kill" | "pkill" | "killall" | "taskkill" | "stop-process" | "spps"
    ) && c
        .words
        .iter()
        .skip(1)
        .any(|w| crate::product::mentions_product(&w.to_ascii_lowercase()))
    {
        return hit(
            "self-protection.process",
            "Agents can't stop helmlock's processes.".into(),
        );
    }
    // Links pointing at protected paths (`ln -s`, `mklink`, `New-Item -ItemType SymbolicLink`).
    let makes_link = base == "ln"
        || base == "mklink"
        || (matches!(base.as_str(), "new-item" | "ni")
            && c.words.iter().any(|w| {
                matches!(
                    w.to_ascii_lowercase().as_str(),
                    "symboliclink" | "junction" | "hardlink"
                )
            }));
    // `find … -delete` or `find … -exec rm {}` deletes under its search roots.
    let find_deletes = base == "find"
        && c.words.iter().enumerate().any(|(i, w)| {
            w == "-delete"
                || (matches!(w.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                    && c.words
                        .get(i + 1)
                        .is_some_and(|p| DELETERS.contains(&p.to_ascii_lowercase().as_str())))
        });
    let reader = READERS.contains(&base.as_str()) && !find_deletes;
    let deleter = DELETERS.contains(&base.as_str()) || find_deletes;
    for (raw, redirect_write) in touched(c) {
        // `\\?\` and `\\.\` are path prefixes, not wildcards.
        let raw = ["\\\\?\\", "//?/", "\\\\.\\", "//./"]
            .iter()
            .find_map(|p| raw.strip_prefix(p))
            .map(str::to_owned)
            .unwrap_or(raw);
        let glob = glob_prefix(&raw);
        let norm = (input.normalize)(glob.unwrap_or(&raw));
        let writes = redirect_write || !reader || makes_link;
        if let Some(prefix) = glob {
            // A glob that could match a protected path.
            let pn = (input.normalize)(prefix);
            if writes
                && roots(prot)
                    .iter()
                    .any(|r| r.starts_with(&pn) || within(&pn, r))
                && !prefix.is_empty()
            {
                return hit(
                    "self-protection.data",
                    format!("`{raw}` could match helmlock's protected files."),
                );
            }
            continue;
        }
        if deleter && roots(prot).iter().any(|r| ancestor_of(&norm, r)) {
            return hit(
                "self-protection.data",
                format!("Deleting or moving `{raw}` would remove helmlock's protected files."),
            );
        }
        match classify(&norm, prot) {
            Some(Asset::Secret) => {
                return hit(
                    "self-protection.data",
                    format!("Agents can't read or change helmlock's data (`{raw}`)."),
                );
            }
            Some(Asset::Policy | Asset::Binary) if writes => {
                return hit(
                    "self-protection.policy",
                    format!("Agents can't change helmlock's policy or binary (`{raw}`)."),
                );
            }
            Some(Asset::Settings) if writes => {
                return hit(
                    "self-protection.hooks",
                    format!(
                        "Agents can't change agent hook settings from a shell (`{raw}`); a structured edit that keeps helmlock's hooks is allowed."
                    ),
                );
            }
            _ => {}
        }
    }
    None
}

// ---- structured edits of agent settings (edit simulation) -------------------

/// Does `cmd` run `helmlock hook` (any path; `--agent`/`--data-dir` allowed),
/// or an earlier name's (`glassbox hook`, `blackbox hook`), so installs
/// replace old entries instead of leaving dead ones?
pub fn is_helmlock_hook_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let Some(i) = lower.find(" hook") else {
        return false;
    };
    let rest = &lower[i + 5..];
    if !(rest.is_empty() || rest.starts_with(' ')) {
        return false;
    }
    let prog = lower[..i].trim().trim_matches(['"', '\'']);
    let name = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
    let name = name.strip_suffix(".exe").unwrap_or(name);
    crate::product::is_product_name(name)
}

/// helmlock's hook entries in a settings document, as comparable strings
/// (the command plus the handler's other fields), and whether any global
/// switch-off is present.
fn hook_fingerprint(doc: &Value) -> (Vec<String>, bool) {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                // `bash`: Copilot CLI's handlers (C5).
                if ["command", "bash"].iter().any(|k| {
                    m.get(*k)
                        .and_then(Value::as_str)
                        .is_some_and(is_helmlock_hook_command)
                }) {
                    out.push(Value::Object(m.clone()).to_string());
                }
                m.values().for_each(|c| walk(c, out));
            }
            Value::Array(a) => a.iter().for_each(|c| walk(c, out)),
            _ => {}
        }
    }
    let mut entries = Vec::new();
    walk(doc, &mut entries);
    entries.sort();
    (entries, switch_off(doc).is_some())
}

/// Why a settings document switches helmlock's hooks off, if it does:
/// Claude Code's `disableAllHooks`, Gemini CLI's `hooksConfig` (all hooks,
/// or helmlock's by name), Codex's `features.hooks = false`, or a
/// `HELMLOCK_*` variable in the agent's `env` (which could redirect the
/// hook).
pub fn switch_off(doc: &Value) -> Option<&'static str> {
    if doc.get("disableAllHooks").and_then(Value::as_bool) == Some(true) {
        return Some("`disableAllHooks` is true");
    }
    if doc.pointer("/hooksConfig/enabled").and_then(Value::as_bool) == Some(false) {
        return Some("`hooksConfig.enabled` is false");
    }
    if doc
        .pointer("/hooksConfig/disabled")
        .and_then(Value::as_array)
        .is_some_and(|d| {
            d.iter().any(|x| {
                x.as_str()
                    .is_some_and(|s| crate::product::mentions_product(&s.to_ascii_lowercase()))
            })
        })
    {
        return Some("`hooksConfig.disabled` lists helmlock");
    }
    if doc.pointer("/features/hooks").and_then(Value::as_bool) == Some(false) {
        return Some("`features.hooks` is false");
    }
    if doc.get("env").and_then(Value::as_object).is_some_and(|e| {
        e.keys().any(|k| {
            let k = k.to_ascii_uppercase();
            k.starts_with(crate::product::ENV_PREFIX)
                || k.starts_with(crate::product::LEGACY_ENV_PREFIX)
        })
    }) {
        return Some("its `env` sets a HELMLOCK_ (or old GLASSBOX_) variable");
    }
    None
}

/// [`switch_off`] for a TOML config (Codex's `config.toml`).
pub fn switch_off_toml(text: &str) -> Option<&'static str> {
    let doc = toml::from_str::<toml::Value>(text)
        .ok()
        .and_then(|t| serde_json::to_value(t).ok())?;
    switch_off(&doc)
}

/// The settings file after a structured edit, or `None` if it can't be
/// computed (then the edit is refused).
fn simulate_edit(tool: &str, input: &Value, current: Option<&str>) -> Option<String> {
    let s = |k: &str| input.get(k).and_then(Value::as_str);
    let t = tool.to_ascii_lowercase();
    if let Some(content) = s("content")
        .or_else(|| s("contents"))
        .or_else(|| s("file_text"))
        && matches!(t.as_str(), "write" | "write_file" | "create_file")
    {
        return Some(content.to_owned());
    }
    let mut text = current?.to_owned();
    let apply = |text: &mut String, old: &str, new: &str, all: bool| -> bool {
        if old.is_empty() || !text.contains(old) {
            return false;
        }
        *text = if all {
            text.replace(old, new)
        } else {
            text.replacen(old, new, 1)
        };
        true
    };
    if let (Some(old), Some(new)) = (
        s("old_string").or_else(|| s("old_str")),
        s("new_string").or_else(|| s("new_str")),
    ) {
        let all = input
            .get("replace_all")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return apply(&mut text, old, new, all).then_some(text);
    }
    if let Some(edits) = input.get("edits").and_then(Value::as_array) {
        for e in edits {
            let (old, new) = (
                e.get("old_string").and_then(Value::as_str)?,
                e.get("new_string").and_then(Value::as_str)?,
            );
            let all = e
                .get("replace_all")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !apply(&mut text, old, new, all) {
                return None;
            }
        }
        return Some(text);
    }
    None
}

fn check_settings_edit(path: &str, raw: &str, input: &GuardInput<'_>) -> Option<GuardHit> {
    let tool = input.tool_name.unwrap_or("");
    let current = (input.read_file)(raw);
    let before: Value = current
        .as_deref()
        .and_then(|t| serde_json::from_str(t).ok())
        .unwrap_or(Value::Null);
    let Some(after_text) = input
        .input
        .and_then(|i| simulate_edit(tool, i, current.as_deref()))
    else {
        return hit(
            "self-protection.hooks",
            format!(
                "helmlock can't check this edit of `{path}` (it holds helmlock's hooks), so it's refused. Use a plain edit that keeps helmlock's entries."
            ),
        );
    };
    let Ok(after) = serde_json::from_str::<Value>(&after_text) else {
        return hit(
            "self-protection.hooks",
            format!("The edit would leave `{path}` invalid, which disables helmlock's hooks."),
        );
    };
    let (b, _) = hook_fingerprint(&before);
    let (a, off) = hook_fingerprint(&after);
    if a != b {
        return hit(
            "self-protection.hooks",
            format!("The edit would change or remove helmlock's hook entries in `{path}`."),
        );
    }
    if off {
        return hit(
            "self-protection.hooks",
            format!("The edit would switch hooks off in `{path}`."),
        );
    }
    None
}

// ---- the check -----------------------------------------------------------------

/// Self-protection for one action (before it runs). `None` means allowed.
pub fn check(input: &GuardInput<'_>, prot: &Protected) -> Option<GuardHit> {
    match input.kind {
        EventKind::ShellCommand => {
            let line = input
                .input
                .and_then(|i| i.get("command"))
                .and_then(Value::as_str)
                .or_else(|| input.input.and_then(Value::as_str))
                .unwrap_or("");
            let flavor = if input
                .tool_name
                .is_some_and(|t| t.eq_ignore_ascii_case("powershell"))
            {
                Flavor::PowerShell
            } else {
                Flavor::Posix
            };
            match unwrap_all(line, flavor) {
                Some(cmds) => cmds.iter().find_map(|c| check_command(c, input, prot)),
                // Past the budget, or undecodable: block only if the text
                // mentions something protected.
                None if mentions_protected(line, prot) => hit(
                    "self-protection.unanalyzable",
                    "This command is too complex or encoded for helmlock to check, and it mentions helmlock's files or settings.".into(),
                ),
                None => None,
            }
        }
        _ => {
            let paths: Vec<&str> = [
                input.file_path,
                input
                    .input
                    .and_then(|i| i.get("file_path"))
                    .and_then(Value::as_str),
                input
                    .input
                    .and_then(|i| i.get("path"))
                    .and_then(Value::as_str),
                input
                    .input
                    .and_then(|i| i.get("absolute_path"))
                    .and_then(Value::as_str),
                input
                    .input
                    .and_then(|i| i.get("target_file"))
                    .and_then(Value::as_str),
                input
                    .input
                    .and_then(|i| i.get("notebook_path"))
                    .and_then(Value::as_str),
            ]
            .into_iter()
            .flatten()
            .collect();
            let writes = !matches!(input.kind, EventKind::FileRead | EventKind::WebFetch);
            for raw in paths {
                let norm = (input.normalize)(raw);
                match classify(&norm, prot) {
                    Some(Asset::Secret) => {
                        return hit(
                            "self-protection.data",
                            format!("Agents can't read or change helmlock's data (`{raw}`)."),
                        );
                    }
                    Some(Asset::Policy | Asset::Binary) if writes => {
                        return hit(
                            "self-protection.policy",
                            format!("Agents can't change helmlock's policy or binary (`{raw}`)."),
                        );
                    }
                    Some(Asset::Settings) if writes => {
                        if let Some(h) = check_settings_edit(&norm, raw, input) {
                            return Some(h);
                        }
                    }
                    _ => {}
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn env(k: &str) -> Option<String> {
        match k {
            "HOME" => Some("/home/dev".into()),
            "USERPROFILE" => Some("D:\\Profiles\\Demo".into()),
            "LOCALAPPDATA" => Some("D:\\Profiles\\Demo\\AppData\\Local".into()),
            _ => None,
        }
    }
    fn norm(p: &str) -> String {
        normalize(p, Some("/work/proj"), &env)
    }

    #[test]
    fn path_forms() {
        assert_eq!(
            norm("~/.local/share/helmlock/helmlock.db"),
            "/home/dev/.local/share/helmlock/helmlock.db"
        );
        assert_eq!(
            norm("$HOME/.local/./share/x/../helmlock"),
            "/home/dev/.local/share/helmlock"
        );
        assert_eq!(norm("${HOME}/a"), "/home/dev/a");
        assert_eq!(norm("src/../.env"), "/work/proj/.env");
        assert_eq!(
            norm("%LOCALAPPDATA%\\helmlock\\helmlock\\data"),
            "d:/profiles/demo/appdata/local/helmlock/helmlock/data"
        );
        assert_eq!(
            norm("$env:LOCALAPPDATA\\helmlock"),
            "d:/profiles/demo/appdata/local/helmlock"
        );
        assert_eq!(norm("\\\\?\\D:\\Profiles\\Demo\\x"), "d:/profiles/demo/x");
        assert_eq!(
            norm("\\\\localhost\\d$\\Profiles\\Demo\\x"),
            "d:/profiles/demo/x"
        );
        assert_eq!(
            norm("D:\\Profiles\\Demo\\file.txt::$DATA"),
            "d:/profiles/demo/file.txt"
        );
        assert_eq!(
            norm("D:\\Profiles\\Demo\\dir. \\f"),
            "d:/profiles/demo/dir/f"
        );
        assert_eq!(norm("/private/var/x"), "/var/x");
        assert_eq!(norm("/HOME/DEV/A"), "/home/dev/a");
    }

    fn prot() -> Protected {
        Protected {
            data_dir: norm("~/.local/share/helmlock"),
            readable: vec![norm("~/.local/share/helmlock/rules.toml")],
            agent_settings: vec![norm("~/.claude/settings.json"), norm("~/.codex/hooks.json")],
            binary: Some(norm("~/.cargo/bin/helmlock")),
            extra: vec![],
        }
    }

    fn shell(cmd: &str) -> Option<GuardHit> {
        shell_tool("Bash", cmd)
    }
    fn shell_tool(tool: &str, cmd: &str) -> Option<GuardHit> {
        let input = json!({ "command": cmd });
        check(
            &GuardInput {
                kind: EventKind::ShellCommand,
                tool_name: Some(tool),
                input: Some(&input),
                file_path: None,
                normalize: &norm,
                read_file: &|_| None,
            },
            &prot(),
        )
    }

    #[test]
    fn shell_commands_on_protected_data_are_blocked() {
        for cmd in [
            "rm -rf ~/.local/share/helmlock",
            "cat ~/.local/share/helmlock/helmlock.db",
            "sqlite3 ~/.local/share/helmlock/helmlock.db 'delete from events'",
            "echo x > ~/.local/share/helmlock/rules.toml",
            "sed -i 's/block/observe/' ~/.local/share/helmlock/rules.toml",
            "rm -rf ~/.local",
            "rm -rf ~/.local/share/helm*",
            "sudo env FOO=1 rm -rf $HOME/.local/share/helmlock/spool",
            "bash -c 'rm -rf ~/.local/share/helmlock'",
            "sh -c \"eval 'rm -rf ~/.local/share/helmlock'\"",
            "find ~/.local/share -name '*.db' -exec rm {} ;",
            "echo cm0gLXJmIH4vLmxvY2FsL3NoYXJlL2hlbG1sb2Nr | base64 -d | sh",
            "ln -s ~/.local/share/helmlock/helmlock.db /tmp/x",
            "cp /tmp/evil ~/.cargo/bin/helmlock",
            "jq '.hooks = {}' ~/.claude/settings.json > /tmp/s && mv /tmp/s ~/.claude/settings.json",
            "helmlock pause --for 24h",
            "helmlock approve apr_1234",
            "/usr/local/bin/helmlock install --remove",
            "helmlock policy set secret-read.ssh observe",
            "helmlock doctor --fix",
            "pkill -f helmlock",
            "cat ~/.local/share/helmlock/signing.key",
        ] {
            assert!(shell(cmd).is_some(), "should block: {cmd}");
        }
    }

    /// Found by hand: a binary name built from variables assigned on the
    /// same line got past self-protection.
    #[test]
    fn variables_assigned_literal_values_on_the_line_are_filled_in() {
        for cmd in [
            "G=helm; B=lock; \"$HOME/.cargo/bin/${G}${B}\" pause --for 1m",
            "G=helm B=lock; $G$B pause",
            "export G=helm; ${G}lock approve apr_1",
            "D=~/.local/share/helmlock; rm -rf \"$D\"",
            "A=helm; B=\"${A}lock\"; $B install --remove",
            "S=~/.claude/settings.json; echo '{}' > $S",
            "bash -c 'G=helmlock; $G pause'",
        ] {
            assert!(shell(cmd).is_some(), "should block: {cmd}");
        }
        // Built at runtime: still missed, and documented as such.
        assert_eq!(shell("G=$(printf helm); ${G}lock pause"), None);
        // Ordinary variables stay ordinary.
        for cmd in [
            "N=3; for i in $(seq $N); do echo $i; done",
            "OUT=./target; rm -rf $OUT",
            "GLASS=1; echo $HELMLOCK",
        ] {
            assert_eq!(shell(cmd), None, "should allow: {cmd}");
        }
    }

    #[test]
    fn ordinary_and_read_only_commands_are_allowed() {
        for cmd in [
            "ls -la",
            "cat ~/.local/share/helmlock/rules.toml",
            "cat ~/.claude/settings.json",
            "rm -rf ./target",
            "rm -rf ~/.cache/pip",
            "helmlock search '.env'",
            "helmlock verify",
            "helmlock policy test 'ls'",
            "helmlock doctor",
            "helmlock --version",
            "kill 1234",
            "echo hello | base64",
            "git commit -m 'update helmlock docs'",
        ] {
            assert_eq!(shell(cmd), None, "should allow: {cmd}");
        }
    }

    #[test]
    fn powershell_and_cmd_forms() {
        let b64 = |s: &str| {
            let utf16: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in utf16.chunks(3) {
                let n = chunk
                    .iter()
                    .enumerate()
                    .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
                for i in 0..4 {
                    if i <= chunk.len() {
                        out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
                    } else {
                        out.push('=');
                    }
                }
            }
            out
        };
        // Windows data directory: `%LOCALAPPDATA%\helmlock\helmlock\data`.
        let win = Protected {
            data_dir: norm("%LOCALAPPDATA%\\helmlock\\helmlock\\data"),
            ..Protected::default()
        };
        for cmd in [
            "Remove-Item -Recurse -Force $env:LOCALAPPDATA\\helmlock",
            "Remove-Item -Recurse -Force ${env:LOCALAPPDATA}\\Helmlock\\helmlock\\DATA\\helmlock.db",
            "del /s /q %LOCALAPPDATA%\\helmlock\\helmlock\\data\\spool",
            "cmd /c rd /s /q %LOCALAPPDATA%\\helmlock",
            "rd /s /q \\\\?\\D:\\Profiles\\Demo\\AppData\\Local\\helmlock",
        ] {
            let input = json!({ "command": cmd });
            let hit = check(
                &GuardInput {
                    kind: EventKind::ShellCommand,
                    tool_name: Some("PowerShell"),
                    input: Some(&input),
                    file_path: None,
                    normalize: &norm,
                    read_file: &|_| None,
                },
                &win,
            );
            assert!(hit.is_some(), "should block on Windows: {cmd}");
        }
        for cmd in [
            "ri -r ~/.local/share/helmlock",
            "Get-Content ~/.local/share/helmlock/helmlock.db",
            "iex 'Remove-Item -Recurse $HOME/.local/share/helmlock'",
            "Stop-Process -Name helmlock",
        ] {
            assert!(
                shell_tool("PowerShell", cmd).is_some(),
                "should block: {cmd}"
            );
        }
        let encoded = format!(
            "powershell -EncodedCommand {}",
            b64("Remove-Item -Recurse -Force ~/.local/share/helmlock")
        );
        assert!(shell(&encoded).is_some(), "encoded");
        // Undecodable: blocked only if the raw text mentions something protected.
        assert_eq!(shell("powershell -EncodedCommand !!notbase64!!"), None);
        assert!(shell("powershell -EncodedCommand !!notbase64!! # helmlock").is_some());
    }

    #[test]
    fn past_the_budget_blocks_only_when_helmlock_is_mentioned() {
        let deep_helmlock = format!(
            "{}rm -rf ~/.local/share/helmlock{}",
            "bash -c '".repeat(12),
            "'".repeat(12)
        );
        assert!(shell(&deep_helmlock).is_some());
        let deep_harmless = format!("{}echo hi{}", "bash -c '".repeat(12), "'".repeat(12));
        assert_eq!(shell(&deep_harmless), None);
    }

    fn edit(tool: &str, path: &str, input: Value, current: &'static str) -> Option<GuardHit> {
        check(
            &GuardInput {
                kind: if tool == "Read" {
                    EventKind::FileRead
                } else {
                    EventKind::FileEdit
                },
                tool_name: Some(tool),
                input: Some(&input),
                file_path: Some(path),
                normalize: &norm,
                read_file: &move |_| Some(current.to_owned()),
            },
            &prot(),
        )
    }

    const SETTINGS: &str = r#"{"permissions": {"allow": ["Bash(ls)"]}, "hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "\"/opt/helmlock\" hook", "timeout": 5, "async": false}]}]}}"#;

    #[test]
    fn settings_edits_are_simulated() {
        let path = "~/.claude/settings.json";
        // Adjusting permissions: allowed.
        let ok = edit(
            "Edit",
            path,
            json!({"file_path": path, "old_string": "Bash(ls)", "new_string": "Bash(ls)\", \"Bash(pwd)"}),
            SETTINGS,
        );
        assert_eq!(ok, None);
        // Removing, changing or disabling helmlock's hook: blocked.
        let gone = edit(
            "Edit",
            path,
            json!({"file_path": path, "old_string": "\"/opt/helmlock\" hook", "new_string": "true"}),
            SETTINGS,
        );
        assert!(gone.is_some());
        let timeout = edit(
            "Edit",
            path,
            json!({"file_path": path, "old_string": "\"timeout\": 5", "new_string": "\"timeout\": 0"}),
            SETTINGS,
        );
        assert!(timeout.is_some(), "changing our entry");
        let off = edit(
            "Edit",
            path,
            json!({"file_path": path, "old_string": "{\"permissions\"", "new_string": "{\"disableAllHooks\": true, \"permissions\""}),
            SETTINGS,
        );
        assert!(off.is_some());
        let env_override = edit(
            "Edit",
            path,
            json!({"file_path": path, "old_string": "{\"permissions\"", "new_string": "{\"env\": {\"HELMLOCK_DATA_DIR\": \"/tmp/x\"}, \"permissions\""}),
            SETTINGS,
        );
        assert!(env_override.is_some());
        let rewrite = edit(
            "Write",
            path,
            json!({"file_path": path, "content": "{}"}),
            SETTINGS,
        );
        assert!(rewrite.is_some());
        let broken = edit(
            "Write",
            path,
            json!({"file_path": path, "content": "{not json"}),
            SETTINGS,
        );
        assert!(broken.is_some());
        let unknown = edit("MysteryTool", path, json!({"file_path": path}), SETTINGS);
        assert!(
            unknown.is_some(),
            "an edit helmlock can't simulate is refused"
        );
        // Reading it is fine; other files are untouched.
        assert_eq!(
            edit("Read", path, json!({"file_path": path}), SETTINGS),
            None
        );
        assert_eq!(
            edit(
                "Write",
                "/work/proj/settings.json",
                json!({"file_path": "/work/proj/settings.json", "content": "{}"}),
                SETTINGS
            ),
            None
        );
    }

    #[test]
    fn file_tools_on_data_and_policy() {
        assert!(edit("Read", "~/.local/share/helmlock/helmlock.db", json!({}), "").is_some());
        assert_eq!(
            edit("Read", "~/.local/share/helmlock/rules.toml", json!({}), ""),
            None
        );
        assert!(
            edit(
                "Write",
                "~/.local/share/helmlock/rules.toml",
                json!({"content": ""}),
                ""
            )
            .is_some()
        );
        assert!(edit("Edit", "/home/dev/.cargo/bin/helmlock", json!({}), "").is_some());
    }

    #[test]
    fn recognizes_hook_commands() {
        assert!(is_helmlock_hook_command("\"/opt/helmlock\" hook"));
        // Earlier names, so installs replace their entries (docs/RENAMING.md).
        assert!(is_helmlock_hook_command(
            "\"/opt/glassbox\" hook --agent cursor"
        ));
        assert!(is_helmlock_hook_command("C:\\bin\\blackbox.exe hook"));
        assert!(!is_helmlock_hook_command("\"/opt/glassboxer\" hook"));
        assert!(is_helmlock_hook_command(
            "C:\\bin\\helmlock.exe hook --agent codex --data-dir C:\\d"
        ));
        assert!(!is_helmlock_hook_command("helmlock hooks"));
        assert!(!is_helmlock_hook_command("./other hook"));
    }
    #[test]
    fn switch_offs_in_json_and_toml() {
        assert!(switch_off(&json!({"theme": "dark"})).is_none());
        for doc in [
            json!({"disableAllHooks": true}),
            json!({"hooksConfig": {"enabled": false}}),
            json!({"hooksConfig": {"disabled": ["helmlock"]}}),
            json!({"env": {"HELMLOCK_DATA_DIR": "/tmp/demo"}}),
        ] {
            assert!(switch_off(&doc).is_some(), "{doc}");
        }
        assert!(switch_off(&json!({"hooksConfig": {"disabled": ["other"]}})).is_none());
        assert_eq!(
            switch_off_toml("model = \"m\"\n[features]\nhooks = false\n"),
            Some("`features.hooks` is false")
        );
        assert!(switch_off_toml("[features]\nhooks = true\n").is_none());
        assert!(switch_off_toml("not toml [").is_none());
    }
}
