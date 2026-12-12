//! `helmlock install --managed` and `helmlock doctor --managed` (Phase C,
//! C8b): a system-wide install an MDM (Jamf, Kandji, Intune, a shell
//! script) runs as root or administrator.
//!
//! It writes, in places users can't change:
//! - each agent's managed or system hook configuration, calling the hook
//!   from a root-owned copy of the binary;
//! - `managed.toml` (team server, organization, pinned policy key,
//!   whether pausing is allowed) and, if given, a signed copy of the
//!   organization's policy (`helmlock_store::managed`).
//!
//! `--system-root DIR` puts every system path under `DIR` instead of `/`
//! (tests and staging an image). See docs/managed-install.md.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use serde_json::Value;

use crate::install::Target;
use crate::setup::HookOptions;

/// `install --managed` arguments.
#[derive(Debug, Default)]
pub struct Args {
    pub agents: Vec<Target>,
    pub dry_run: bool,
    pub remove: bool,
    pub server: Option<String>,
    pub org: Option<String>,
    pub policy_key: Option<String>,
    pub policy_file: Option<PathBuf>,
    pub no_pause: bool,
    pub lock: bool,
    pub system_root: Option<PathBuf>,
}

fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

fn program_files() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

/// Each agent's managed (or system-wide) hook configuration on this OS.
pub fn agent_file(t: Target) -> PathBuf {
    let mac = cfg!(target_os = "macos");
    if cfg!(windows) {
        return match t {
            Target::ClaudeCode => program_files()
                .join("ClaudeCode")
                .join("managed-settings.d")
                .join("helmlock.json"),
            Target::Codex => program_data()
                .join("OpenAI")
                .join("Codex")
                .join("hooks.json"),
            Target::Cursor => program_data().join("Cursor").join("hooks.json"),
            Target::Gemini => program_data()
                .join("gemini-cli")
                .join("system-settings.json"),
            Target::Copilot => program_data()
                .join("GitHub")
                .join("Copilot")
                .join("policy.d")
                .join("helmlock.json"),
        };
    }
    PathBuf::from(match t {
        Target::ClaudeCode if mac => {
            "/Library/Application Support/ClaudeCode/managed-settings.d/helmlock.json"
        }
        Target::ClaudeCode => "/etc/claude-code/managed-settings.d/helmlock.json",
        Target::Codex => "/etc/codex/hooks.json",
        Target::Cursor if mac => "/Library/Application Support/Cursor/hooks.json",
        Target::Cursor => "/etc/cursor/hooks.json",
        Target::Gemini if mac => "/Library/Application Support/GeminiCli/system-settings.json",
        Target::Gemini => "/etc/gemini-cli/system-settings.json",
        Target::Copilot => "/etc/github-copilot/policy.d/helmlock.json",
    })
}

/// Where the root-owned binary goes.
pub fn binary_path() -> PathBuf {
    if cfg!(windows) {
        program_files().join("helmlock").join("helmlock.exe")
    } else {
        PathBuf::from("/usr/local/bin/helmlock")
    }
}

/// `p` under `root` (its root or drive prefix dropped), or `p` itself.
pub fn reroot(root: Option<&Path>, p: &Path) -> PathBuf {
    match root {
        None => p.to_path_buf(),
        Some(r) => {
            let rel: PathBuf = p
                .components()
                .filter(|c| matches!(c, std::path::Component::Normal(_)))
                .collect();
            r.join(rel)
        }
    }
}

fn managed_dir(root: Option<&Path>) -> anyhow::Result<PathBuf> {
    let d = helmlock_store::managed::system_dir().context("no managed directory on this OS")?;
    Ok(reroot(root, &d))
}

/// Hook options for a managed install: from the organization's policy if
/// given; otherwise fail closed with room for team approvals.
fn options(policy: Option<&helmlock_core::org_policy::OrgPolicy>) -> HookOptions {
    let rules = policy.and_then(|p| {
        helmlock_core::risk::RuleSet::load_layers(Some(p.policy.as_str()), None).ok()
    });
    match rules {
        Some(r) => HookOptions {
            fail_closed: r.policies().any(|(_, p, _)| p.decision.prevents()),
            sync_context: r.needs_context(helmlock_core::policy::Phase::Pre),
            pre_timeout: r.asks().then(|| r.approvals().hook_timeout_secs()),
        },
        None => HookOptions {
            fail_closed: true,
            sync_context: false,
            pre_timeout: Some(helmlock_core::approval::Settings::default().hook_timeout_secs()),
        },
    }
}

fn hook_command(bin: &Path, managed: Option<&Path>) -> String {
    let base = crate::setup::hook_command(bin);
    match managed {
        Some(d) => format!("{base} --managed-dir \"{}\"", d.display()),
        None => base,
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn write_admin_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let tmp = path.with_extension("helmlock-tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Readable by every user (the hook runs as them), writable by root.
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// `helmlock install --managed`.
pub fn install(a: Args) -> anyhow::Result<ExitCode> {
    let root = a.system_root.as_deref();
    let dir = managed_dir(root)?;
    let bin = reroot(root, &binary_path());
    // Under --system-root, hooks point at the staged managed directory.
    let pinned_dir = root.map(|_| dir.as_path());

    // The organization's signed policy, checked before anything is written.
    let policy = match &a.policy_file {
        None => None,
        Some(f) => {
            let doc: helmlock_core::org_policy::OrgPolicy = serde_json::from_slice(
                &std::fs::read(f).with_context(|| format!("reading {}", f.display()))?,
            )
            .context("the policy file isn't a signed organization policy")?;
            let Some(key) = &a.policy_key else {
                bail!("--policy-file needs --policy-key to check it against");
            };
            if !doc.verify(key) {
                bail!("the policy file isn't signed by --policy-key");
            }
            if a.org.as_ref().is_some_and(|o| *o != doc.org) {
                bail!("the policy file is for organization {}", doc.org);
            }
            Some(doc)
        }
    };
    if let Some(k) = &a.policy_key
        && helmlock_core::ledger::verifying_key_from_hex(k).is_none()
    {
        bail!("--policy-key isn't a valid key (64 hex digits)");
    }
    if let Some(s) = &a.server
        && !(s.starts_with("https://")
            || s.starts_with("http://127.0.0.1")
            || s.starts_with("http://localhost"))
    {
        bail!("--server must be an https:// URL");
    }

    let targets = if a.agents.is_empty() {
        Target::ALL.to_vec()
    } else {
        a.agents.clone()
    };
    let opts = options(policy.as_ref());
    let command = hook_command(&bin, pinned_dir);
    let stamp = helmlock_core::time::format_rfc3339_utc(now_ms()).replace(['-', ':'], "");
    let say = |what: String| {
        if a.dry_run {
            println!("would {what}");
        } else {
            println!("{what}");
        }
    };

    // 1. The binary.
    if !a.remove {
        let exe = crate::setup::current_exe().context("can't determine this binary's path")?;
        if exe != bin {
            say(format!("copy {} to {}", exe.display(), bin.display()));
            if !a.dry_run {
                if let Some(d) = bin.parent() {
                    std::fs::create_dir_all(d)?;
                }
                let tmp = bin.with_extension("helmlock-tmp");
                std::fs::copy(&exe, &tmp)
                    .with_context(|| format!("copying to {}", bin.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
                }
                std::fs::rename(&tmp, &bin)?;
            }
        }
    }

    // 2. Each agent's managed configuration.
    for t in &targets {
        let path = reroot(root, &agent_file(*t));
        // Claude Code's drop-in and Copilot's policy file are named after the
        // product: retire an earlier name's file next to it (docs/RENAMING.md).
        if matches!(t, Target::ClaudeCode | Target::Copilot) {
            for n in helmlock_core::product::LEGACY_NAMES {
                let old = path.with_file_name(format!("{n}.json"));
                if let Some(done) = crate::install::retire_legacy(*t, &old, a.dry_run, &stamp)? {
                    println!("{}: {done}.", t.label());
                }
            }
        }
        let mut value = if path.exists() {
            crate::setup::read_settings(&path).map_err(anyhow::Error::msg)?
        } else {
            Value::Object(serde_json::Map::new())
        };
        let cmd = crate::install::command_for(&command, *t);
        let want = (!a.remove).then_some(cmd.as_str());
        let plan = match t {
            Target::ClaudeCode => crate::setup::apply_opts(&mut value, want, &opts),
            _ => crate::install::apply_opts(*t, &mut value, want, &opts),
        }
        .map_err(|e| anyhow::anyhow!("{} ({}): {e}", t.label(), path.display()))?;
        if let (Target::ClaudeCode, Some(obj)) = (t, value.as_object_mut()) {
            if a.lock && !a.remove {
                // Only managed hooks run: users and projects can't add or
                // switch off hooks.
                obj.insert("allowManagedHooksOnly".into(), Value::Bool(true));
            } else if a.remove {
                obj.remove("allowManagedHooksOnly");
            }
        }
        if plan.is_empty() && !(a.lock && *t == Target::ClaudeCode) {
            println!("{}: nothing to do ({}).", t.label(), path.display());
            continue;
        }
        say(format!(
            "{} helmlock's managed hooks for {} in {}",
            if a.remove { "remove" } else { "write" },
            t.label(),
            path.display()
        ));
        if !a.dry_run {
            let empty = value.as_object().is_some_and(|o| {
                o.iter().all(|(k, v)| {
                    (k == "hooks" && v.as_object().is_some_and(|h| h.is_empty())) || k == "version"
                })
            });
            if a.remove && empty && path.exists() {
                std::fs::remove_file(&path)?;
            } else {
                crate::setup::write_settings(&path, &value, &stamp)
                    .with_context(|| format!("writing {}", path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
                }
            }
        }
    }

    // 3. managed.toml and the policy copy.
    let toml_path = dir.join(helmlock_store::managed::FILE);
    let policy_path = dir.join(helmlock_store::org::FILE);
    if a.remove {
        for p in [&toml_path, &policy_path] {
            if p.exists() {
                say(format!("remove {}", p.display()));
                if !a.dry_run {
                    std::fs::remove_file(p)?;
                }
            }
        }
    } else {
        let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
        let mut text = String::from(
            "# Written by `helmlock install --managed`. Only an administrator can change it.\n",
        );
        for (k, v) in [
            ("server", &a.server),
            ("org", &a.org),
            ("policy_key", &a.policy_key),
        ] {
            if let Some(v) = v {
                text.push_str(&format!("{k} = {}\n", q(v)));
            }
        }
        text.push_str(&format!("allow_pause = {}\n", !a.no_pause));
        // Check it parses as the hook will read it.
        toml::from_str::<toml::Table>(&text).context("internal: managed.toml")?;
        say(format!("write {}", toml_path.display()));
        if !a.dry_run {
            write_admin_file(&toml_path, text.as_bytes())?;
        }
        if let Some(doc) = &policy {
            say(format!(
                "write {} (organization {} policy version {})",
                policy_path.display(),
                doc.org,
                doc.version
            ));
            if !a.dry_run {
                write_admin_file(&policy_path, &serde_json::to_vec_pretty(doc)?)?;
            }
        }
    }
    if !a.remove && !a.dry_run {
        println!(
            "Managed install done. Check it with `helmlock doctor --managed`{}.",
            if root.is_some() {
                format!(" --managed-dir \"{}\"", dir.display())
            } else {
                String::new()
            }
        );
        if targets.contains(&Target::Codex) {
            println!(
                "  Codex CLI: to stop users from switching hooks off, also set `allow_managed_hooks_only = true` and `[features] hooks = true` in its requirements.toml (docs/managed-install.md)."
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// One `doctor --managed` finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub ok: bool,
    /// Something to check by hand (doesn't fail the check).
    pub note: bool,
    pub what: String,
}

/// A path users can change, if any, from `path` up to the filesystem root
/// (unix: owned by someone other than root, or writable by group or
/// others without the sticky bit).
#[cfg(unix)]
pub fn user_writable(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let mut p = Some(path);
    while let Some(cur) = p {
        if let Ok(m) = std::fs::symlink_metadata(cur) {
            let sticky = m.mode() & 0o1000 != 0;
            if m.uid() != 0 {
                return Some(format!(
                    "{} is owned by uid {}, not root",
                    cur.display(),
                    m.uid()
                ));
            }
            if m.mode() & 0o022 != 0 && !(m.is_dir() && sticky) {
                return Some(format!("{} is writable by group or others", cur.display()));
            }
        }
        p = cur.parent();
    }
    None
}

/// `helmlock doctor --managed`: is the managed install complete, intact,
/// and out of users' reach?
pub fn check() -> Vec<Finding> {
    let mut out = Vec::new();
    let mut push = |ok: bool, what: String| {
        out.push(Finding {
            ok,
            note: false,
            what,
        })
    };
    let Some(dir) = helmlock_store::managed::dir() else {
        push(false, "no managed directory on this OS".into());
        return out;
    };
    let m = match helmlock_store::managed::load_from(&dir) {
        Ok(Some(m)) => m,
        Ok(None) => {
            push(
                false,
                format!(
                    "not a managed install: no {}",
                    dir.join(helmlock_store::managed::FILE).display()
                ),
            );
            return out;
        }
        Err(e) => {
            push(false, e);
            return out;
        }
    };
    push(
        true,
        format!(
            "{} is valid",
            dir.join(helmlock_store::managed::FILE).display()
        ),
    );
    match &m.policy_key {
        Some(k) => push(
            true,
            format!(
                "policy key pinned ({})",
                helmlock_core::org_policy::key_fingerprint(k).unwrap_or_default()
            ),
        ),
        None => push(false, "no policy key pinned in managed.toml".into()),
    }
    let policy_path = dir.join(helmlock_store::org::FILE);
    if policy_path.exists() {
        let doc = std::fs::read(&policy_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<helmlock_core::org_policy::OrgPolicy>(&b).ok());
        match (doc, &m.policy_key) {
            (Some(d), Some(k)) if d.verify(k) && m.org.as_ref().is_none_or(|o| *o == d.org) => {
                push(
                    true,
                    format!("organization policy version {} verifies", d.version),
                )
            }
            _ => push(
                false,
                format!(
                    "{} doesn't verify with the pinned key",
                    policy_path.display()
                ),
            ),
        }
    }
    // The hooks: present and calling helmlock.
    let mut paths = vec![dir.join(helmlock_store::managed::FILE)];
    if policy_path.exists() {
        paths.push(policy_path);
    }
    let staged_root = staged_root(&dir);
    for t in Target::ALL {
        let p = reroot(staged_root.as_deref(), &agent_file(t));
        match std::fs::read_to_string(&p) {
            Ok(text) if text.contains("helmlock") && text.contains(" hook") => {
                push(
                    true,
                    format!("{}: managed hooks in {}", t.label(), p.display()),
                );
                paths.push(p);
            }
            Ok(_) => push(
                false,
                format!("{}: {} has no helmlock hooks", t.label(), p.display()),
            ),
            Err(_) => push(
                false,
                format!(
                    "{}: no managed hooks ({} is missing)",
                    t.label(),
                    p.display()
                ),
            ),
        }
    }
    // Ownership: users must not be able to change any of it.
    #[cfg(unix)]
    for p in &paths {
        match user_writable(p) {
            None => push(
                true,
                format!("{} is root-owned along its path", p.display()),
            ),
            Some(why) => push(false, why),
        }
    }
    #[cfg(not(unix))]
    out.push(Finding {
        ok: true,
        note: true,
        what: "ownership isn't checked on Windows yet: confirm with `icacls` that only Administrators and SYSTEM can write these files (docs/managed-install.md)".into(),
    });
    out
}

/// The `--system-root` a staged managed directory implies, if it isn't
/// the system one.
fn staged_root(dir: &Path) -> Option<PathBuf> {
    let sys = helmlock_store::managed::system_dir()?;
    if dir == sys {
        return None;
    }
    let rel: PathBuf = sys
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .collect();
    let mut root = dir.to_path_buf();
    for _ in rel.components() {
        root = root.parent()?.to_path_buf();
    }
    (root.join(&rel) == dir).then_some(root)
}

pub fn doctor() -> anyhow::Result<ExitCode> {
    let findings = check();
    let mut bad = 0;
    for f in &findings {
        let tag = match (f.ok, f.note) {
            (_, true) => "note",
            (true, _) => "ok  ",
            (false, _) => "FAIL",
        };
        println!("{tag} {}", f.what);
        bad += usize::from(!f.ok);
    }
    if bad > 0 {
        println!("{bad} problem(s). See docs/managed-install.md.");
        Ok(ExitCode::FAILURE)
    } else {
        println!("The managed install is complete and out of users' reach.");
        Ok(ExitCode::SUCCESS)
    }
}

/// `login` on a managed computer: the server and key must be the pinned ones.
pub fn check_login(server: &str, policy_key: &str) -> anyhow::Result<()> {
    let m = helmlock_store::managed::current();
    if let Some(s) = &m.server
        && s.trim_end_matches('/') != server
    {
        bail!("this computer is managed: log in to {s}");
    }
    if let Some(k) = &m.policy_key
        && !policy_key.is_empty()
        && k != policy_key
    {
        bail!(
            "the server's policy key doesn't match the one your administrator pinned; not logging in"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reroot_keeps_the_path_under_the_root() {
        let r = Path::new("/tmp/stage");
        assert_eq!(
            reroot(Some(r), Path::new("/etc/codex/hooks.json")),
            PathBuf::from("/tmp/stage/etc/codex/hooks.json")
        );
        assert_eq!(reroot(None, Path::new("/etc/x")), PathBuf::from("/etc/x"));
        assert_eq!(
            reroot(Some(r), Path::new("/../etc/x")),
            PathBuf::from("/tmp/stage/etc/x"),
            "no escaping the root"
        );
    }
}
