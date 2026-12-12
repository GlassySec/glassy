//! The `helmlock` command-line interface.
#![forbid(unsafe_code)]

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

mod agents;
mod approve;
mod canary;
mod demo;
mod discover;
mod doctor;
mod evidence;
mod install;
mod integrity;
mod login;
mod managed;
mod notify;
mod policy;
mod server;
mod setup;
mod simulate;
mod sinks;
mod syslog;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use helmlock_core::product;
use helmlock_ingest::{ClaudeCodeAdapter, HookSpoolAdapter, PollStats, watch};
use helmlock_store::{DataDir, IngestWriter, Store};

#[derive(Debug, Parser)]
#[command(
    name = product::NAME,
    version = product::VERSION,
    about = "Security and audit for AI coding agents: prove what they did, flag what matters, explain why it happened.",
    long_about = "Security and audit for AI coding agents: prove what they did, flag what matters, explain why it happened.\n\n\
                  Run with no arguments to import your coding agents' sessions and open the local UI."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Read managed configuration from here instead of the system directory
    /// (set by `install --managed --system-root`; tests).
    #[arg(long, global = true, hide = true)]
    managed_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Import sessions, serve the local UI on 127.0.0.1, open the browser, and keep
    /// recording new activity (default).
    Up {
        /// Port for the UI/API (127.0.0.1 only). 0 picks a free port.
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Don't open a browser.
        #[arg(long)]
        no_open: bool,
        /// Port for the local OpenTelemetry (OTLP/HTTP) receiver, 127.0.0.1 only.
        #[arg(long, default_value_t = 4318)]
        otlp_port: u16,
        /// Don't start the OTLP receiver.
        #[arg(long)]
        no_otlp: bool,
    },
    /// Import transcripts without starting the server.
    Import {
        /// What to import: a Claude Code `projects` directory, one project directory,
        /// or one transcript file (default: ~/.claude/projects, or $HELMLOCK_CLAUDE_DIR/projects).
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Check the tamper-evident log and its signed checkpoints.
    Verify,
    /// Full-text search across all sessions, printed to the terminal.
    Search {
        /// Query, e.g. `id_rsa` or `tool:Bash path:.env risk:high`. Filters: tool:, kind:,
        /// path:, risk:, project:, session:, after:, before: (see docs/api.md).
        query: String,
        /// Maximum number of results.
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Export a session as a shareable, redacted report.
    Export {
        session_id: String,
        #[arg(long, value_enum, default_value_t = ExportFormat::Html)]
        format: ExportFormat,
        /// Output file (default: helmlock-<session>.html for html; stdout for md and json).
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// JSON only: also include each event's raw, unredacted source record.
        /// The file may contain secrets; it is created owner-only.
        #[arg(long)]
        no_redact: bool,
    },
    /// Hook entrypoint for Claude Code (reads a hook payload on stdin).
    /// Records the payload, and enforces your policy before tool calls: with
    /// the default policy (everything observes) it never changes what the
    /// agent does. Hard time limit; never hangs the agent.
    Hook {
        /// The agent whose hooks call this: claude-code (default), codex,
        /// cursor or gemini-cli. Set by `helmlock install`.
        #[arg(long, default_value = "claude-code")]
        agent: String,
        /// The data directory (set by `helmlock install`, so an agent's
        /// environment can't point the hook at another policy).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// The agent's time limit for the pre-tool hook, in seconds (set by
        /// `helmlock install` when a rule asks). An approval never waits
        /// past it; without it, the shortest limit `install` writes.
        #[arg(long)]
        pre_timeout: Option<u64>,
    },
    /// Install helmlock's hooks in your agents (Claude Code, Codex CLI, Cursor,
    /// Gemini CLI), so your policy decides before tool calls. Default: every
    /// agent found on this machine.
    Install {
        /// Only these agents (repeat for several).
        #[arg(long, value_enum)]
        agent: Vec<install::Target>,
        /// Show what would change without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Remove helmlock's hooks instead.
        #[arg(long)]
        remove: bool,
        /// A system-wide install for MDM (run as root or administrator): each
        /// agent's managed hooks, a root-owned binary, and managed.toml.
        #[arg(long)]
        managed: bool,
        /// With --managed: the team server.
        #[arg(long, requires = "managed")]
        server: Option<String>,
        /// With --managed: the organization id.
        #[arg(long, requires = "managed")]
        org: Option<String>,
        /// With --managed: the organization's policy key (`helmlock server policy key`).
        #[arg(long, requires = "managed")]
        policy_key: Option<String>,
        /// With --managed: a signed copy of the organization's policy, kept in
        /// the managed directory so the floor holds even before the first sync.
        #[arg(long, requires = "managed")]
        policy_file: Option<PathBuf>,
        /// With --managed: forbid `helmlock pause`.
        #[arg(long, requires = "managed")]
        no_pause: bool,
        /// With --managed: Claude Code runs only managed hooks
        /// (`allowManagedHooksOnly`).
        #[arg(long, requires = "managed")]
        lock: bool,
        /// With --managed: put every system path under this directory.
        #[arg(long, requires = "managed", hide = true)]
        system_root: Option<PathBuf>,
    },
    /// Take helmlock's hooks out of your agents (`--restore-backup`: put back
    /// the file as it was before install, if it hasn't changed since).
    Uninstall {
        #[arg(long, value_enum)]
        agent: Vec<install::Target>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        restore_backup: bool,
    },
    /// Configure an agent to report to helmlock.
    Setup {
        #[arg(value_enum)]
        agent: SetupAgent,
        /// Print the changes without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Remove the helmlock hook instead of installing it.
        #[arg(long)]
        remove: bool,
        /// Settings file to edit (default: $CLAUDE_CONFIG_DIR/settings.json or ~/.claude/settings.json).
        #[arg(long)]
        settings: Option<PathBuf>,
        /// Instead of the hook: send Claude Code's OpenTelemetry events to
        /// helmlock's local receiver. Refuses if OpenTelemetry is already configured.
        #[arg(long)]
        otel: bool,
        /// Receiver port for --otel (as `helmlock up --otlp-port`).
        #[arg(long, default_value_t = 4318)]
        otlp_port: u16,
    },
    /// Diagnose the hook config, data directory permissions and ingest health.
    Doctor {
        /// Claude Code settings file to inspect (default as for `setup`).
        #[arg(long)]
        settings: Option<PathBuf>,
        /// Reinstall helmlock's hooks where they're missing or out of date.
        #[arg(long)]
        fix: bool,
        /// Check a managed install (MDM): complete, valid, and root-owned.
        #[arg(long, conflicts_with_all = ["fix", "settings"])]
        managed: bool,
    },
    /// Permanently delete all helmlock data on this machine.
    Purge {
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Launch with realistic synthetic sessions (no real data) for demos and screenshots.
    Demo {
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        no_open: bool,
    },
    /// Suspend enforcement (not recording) for a while, e.g. during an
    /// incident. Default 1 hour, at most 24.
    Pause {
        /// How long: 30m, 2h, 90s (default 1h).
        #[arg(long = "for")]
        for_: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// End a pause early.
    Resume,
    /// Answer an approval request (needs your terminal and the code that
    /// `helmlock up` shows).
    Approve {
        /// The request (default: the only one waiting).
        id: Option<String>,
        /// Deny instead of approving.
        #[arg(long)]
        deny: bool,
        /// once (default), session, or window.
        #[arg(long)]
        scope: Option<String>,
        /// For --scope window: how long (default 1h).
        #[arg(long = "for")]
        for_: Option<String>,
    },
    /// List the event and field names (never values) helmlock received from
    /// your agents' hooks; safe to share when reporting a format problem.
    HookFields {
        /// Only this agent (claude-code, codex, cursor, gemini-cli).
        #[arg(long)]
        agent: Option<String>,
    },
    /// Check what your policy decides, without running anything.
    Policy {
        #[command(subcommand)]
        cmd: policy::PolicyCmd,
    },
    /// Decoy credential files: reading or sending one is a critical finding.
    Canary {
        #[command(subcommand)]
        cmd: canary::CanaryCmd,
    },
    /// Signed evidence bundles: export one, or verify one offline (docs/evidence-format.md).
    Evidence {
        #[command(subcommand)]
        cmd: evidence::EvidenceCmd,
    },
    /// AI agents on this machine, running ones, their MCP servers and helmlock's
    /// hook status (read-only, no network).
    Discover {
        #[arg(long)]
        json: bool,
    },
    /// What helmlock covers in each agent (hooks, block, ask, failure modes, gaps).
    Coverage {
        #[arg(long)]
        json: bool,
        /// The table as Markdown (docs/enforcement-coverage.md is generated from it).
        #[arg(long)]
        markdown: bool,
    },
    /// SIEM sinks: list them, test one, or deliver what's pending (docs/siem.md).
    Sinks {
        #[command(subcommand)]
        cmd: sinks::SinksCmd,
    },
    /// Connect this computer to a team server (opens a browser approval).
    Login {
        /// The team server, e.g. https://helmlock.example.com
        server: String,
        /// The name the approver sees (default: "helmlock on <os>").
        #[arg(long)]
        name: Option<String>,
    },
    /// Disconnect from the team server and revoke this computer's access.
    Logout,
    /// Upload new activity to the team server now (redacted; raw records never leave).
    Sync,
    /// Ask your organization for a time-limited exemption from one of its
    /// rules (an admin grants or denies it on the team server).
    Exempt {
        #[command(subcommand)]
        cmd: login::ExemptCmd,
    },
    /// Run or administer a team server (Postgres; set HELMLOCK_DATABASE_URL). See docs/team-server.md.
    Server {
        #[command(subcommand)]
        cmd: server::ServerCmd,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Html,
    Md,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SetupAgent {
    ClaudeCode,
}

/// The CLI runs on a thread with a larger stack: Windows gives the main
/// thread 1 MiB, which the parsed command (and debug builds) can exceed.
fn main() -> ExitCode {
    std::thread::Builder::new()
        .name("helmlock".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(real_main)
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or(ExitCode::FAILURE)
}

fn real_main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(d) = cli.managed_dir.clone() {
        helmlock_store::managed::set_dir(d);
    }
    let command = cli.command.unwrap_or(Command::Up {
        port: 0,
        no_open: false,
        otlp_port: 4318,
        no_otlp: false,
    });

    // The hook must never fail or slow the agent, so it bypasses everything
    // else (including logging setup) and always exits 0.
    if let Command::Hook {
        agent,
        data_dir,
        pre_timeout,
    } = &command
    {
        // The hook's stderr can reach the agent: no deprecation warnings.
        product::quiet_deprecations();
        return ExitCode::from(run_hook(agent, data_dir.as_deref(), *pre_timeout));
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            product::env_var("HELMLOCK_LOG")
                .and_then(|f| tracing_subscriber::EnvFilter::try_new(f).ok())
                .unwrap_or_else(|| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    match run(command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::Up {
            port,
            no_open,
            otlp_port,
            no_otlp,
        } => up(port, no_open, (!no_otlp).then_some(otlp_port)),
        Command::Import { path } => import_cmd(path),
        Command::Verify => verify_cmd(),
        Command::Search { query, limit } => search_cmd(&query, limit),
        Command::Export {
            session_id,
            format,
            output,
            no_redact,
        } => export_cmd(&session_id, format, output, no_redact),
        Command::Setup {
            agent: SetupAgent::ClaudeCode,
            dry_run,
            remove,
            settings,
            otel,
            otlp_port,
        } => {
            if otel {
                setup_otel_cmd(dry_run, remove, settings, otlp_port)
            } else {
                setup_cmd(dry_run, remove, settings)
            }
        }
        Command::Doctor { managed: true, .. } => managed::doctor(),
        Command::Doctor { settings, fix, .. } => doctor_cmd(settings, fix),
        Command::Purge { yes } => purge_cmd(yes),
        Command::Demo { port, no_open } => demo_cmd(port, no_open),
        Command::Server { cmd } => server::run(cmd),
        Command::Login { server, name } => login::login(&server, name),
        Command::Logout => login::logout(),
        Command::Install {
            agent,
            dry_run,
            remove,
            managed: true,
            server,
            org,
            policy_key,
            policy_file,
            no_pause,
            lock,
            system_root,
        } => managed::install(managed::Args {
            agents: agent,
            dry_run,
            remove,
            server,
            org,
            policy_key,
            policy_file,
            no_pause,
            lock,
            system_root,
        }),
        Command::Install {
            agent,
            dry_run,
            remove,
            ..
        } => install::run(agent, dry_run, remove),
        Command::Uninstall {
            agent,
            dry_run,
            restore_backup,
        } => install::uninstall(agent, dry_run, restore_backup),
        Command::Pause { for_, reason } => policy::pause(for_, reason),
        Command::Approve {
            id,
            deny,
            scope,
            for_,
        } => approve::run(id, deny, scope, for_),
        Command::Resume => policy::resume(),
        Command::HookFields { agent } => policy::hook_fields(agent),
        Command::Policy { cmd } => policy::run(cmd),
        Command::Sinks { cmd } => sinks::run(cmd),
        Command::Discover { json } => discover::run(json),
        Command::Evidence { cmd } => evidence::run(cmd),
        Command::Canary { cmd } => canary::run(cmd),
        Command::Coverage { json, markdown } => {
            use helmlock_hooks::coverage::{COVERAGE, markdown as table};
            if json {
                println!("{}", serde_json::to_string_pretty(&COVERAGE)?);
            } else if markdown {
                print!("{}", table());
            } else {
                for c in &COVERAGE {
                    println!(
                        "{}\n  pre-tool hook sees: {}\n  block: {}; native ask: {}\n  on failure: {}\n  replay: {}\n  gaps: {}\n",
                        c.label,
                        c.pre_tool_sees,
                        c.block,
                        c.native_ask,
                        c.on_failure,
                        c.replay,
                        c.known_gaps.join("; ")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Sync => login::sync_cmd(),
        Command::Exempt { cmd } => login::exempt(cmd),
        Command::Hook { .. } => Ok(ExitCode::SUCCESS),
    }
}

pub(crate) fn open_store() -> anyhow::Result<Store> {
    let dir = DataDir::resolve()?;
    legacy_data_hint(&dir);
    Store::open_data_dir(&dir)
        .with_context(|| format!("opening the database in {}", dir.root().display()))
}

fn adapter_for(path: Option<PathBuf>) -> anyhow::Result<ClaudeCodeAdapter> {
    match path {
        Some(p) => Ok(ClaudeCodeAdapter::new(p)),
        None => ClaudeCodeAdapter::from_env()
            .context("could not find your home directory; pass --path or set HELMLOCK_CLAUDE_DIR"),
    }
}

/// If data from before the rename is sitting in the old default location,
/// say how to move it (never moved automatically: it holds the signing key).
fn legacy_data_hint(dir: &DataDir) {
    if let Some(old) = dir.legacy_to_migrate() {
        eprintln!(
            "Note: found data from an earlier name of {} at {}.\n\
             To keep using it, stop {} and move that folder to {}\n\
             (or set {}={} to use it where it is).",
            product::NAME,
            old.display(),
            product::NAME,
            dir.root().display(),
            product::DATA_DIR_ENV,
            old.display()
        );
    }
}

fn import_cmd(path: Option<PathBuf>) -> anyhow::Result<ExitCode> {
    let spool_dir = DataDir::resolve()?.spool_dir();
    let mut others = if path.is_some() {
        agents::OtherAgents::none()
    } else {
        agents::OtherAgents::detect()
    }
    .with_otlp(&spool_dir);
    let mut adapter = adapter_for(path)?;
    let has_spool = !HookSpoolAdapter::new(&spool_dir).spool_files().is_empty();
    if !adapter.root().exists() {
        println!(
            "No Claude Code transcripts found at {}.\n\
             Use Claude Code at least once, or point {} at them with --path.",
            adapter.root().display(),
            product::NAME
        );
        // Hook data or other agents may still be waiting.
        if !has_spool && others.names().is_empty() {
            return Ok(ExitCode::SUCCESS);
        }
    }
    let mut store = open_store()?;
    let mut spool = HookSpoolAdapter::new(spool_dir);
    import_all(&mut store, &mut adapter, &mut spool, &mut others)?;
    Ok(ExitCode::SUCCESS)
}

/// `helmlock hook`: spool one Claude Code hook payload. Never fails, never
/// blocks past the deadline, never prints, always exits 0 (see
/// `helmlock_ingest::hook`).
/// `helmlock hook`: spool the payload, decide (Phase C), reply. Prints the
/// agent's reply on stdout and returns the exit code. Any panic outside the
/// decision itself (which has its own fail modes) ends silently with 0, so
/// a helmlock bug never breaks the agent.
fn run_hook(agent: &str, data_dir: Option<&std::path::Path>, pre_timeout: Option<u64>) -> u8 {
    use helmlock_ingest::hook;
    use std::io::Write;
    std::panic::set_hook(Box::new(|_| {}));
    let started = Instant::now();
    // The time the agent gives this hook. Hooks installed while nothing
    // asked carry no `--pre-timeout`: assume the short default `install`
    // wrote then, so an approval denies (and stays pending) instead of
    // being killed mid-wait, which most agents treat as "allow".
    let time_limit = Duration::from_secs(pre_timeout.unwrap_or(match agent {
        "claude-code" => setup::HOOK_TIMEOUT_SECS,
        _ => install::TIMEOUT_SECS,
    }));
    let reply = std::panic::catch_unwind(|| {
        let payload = hook::read_stdin_until(started + hook::DEADLINE)?;
        let dir = match data_dir {
            Some(d) => Some(DataDir::at(d)),
            None => DataDir::resolve().ok(),
        };
        let root = dir.as_ref().and_then(|d| {
            (d.spool_dir().is_dir() || d.ensure().is_ok()).then(|| d.root().to_path_buf())
        });
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        // An unknown --agent value records the payload as Claude Code's
        // would, but never enforces (a typo must not block anything).
        let installed = helmlock_hooks::agents::AgentKind::parse(agent)
            .unwrap_or(helmlock_hooks::agents::AgentKind::Unknown);
        Some(helmlock_hooks::run_limited(
            installed,
            &|k| std::env::var(k).ok(),
            root.as_deref(),
            &payload,
            now,
            started,
            Some(time_limit),
        ))
    });
    match reply {
        Ok(Some(r)) => {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(&r.stdout);
            let _ = out.flush();
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(&r.stderr);
            let _ = err.flush();
            u8::try_from(r.exit_code).unwrap_or(0)
        }
        _ => 0,
    }
}

/// Import everything new under the adapter root and in the hook spool, with
/// progress on a TTY and a summary on stdout.
fn import_all(
    store: &mut Store,
    adapter: &mut ClaudeCodeAdapter,
    spool: &mut HookSpoolAdapter,
    others: &mut agents::OtherAgents,
) -> anyhow::Result<PollStats> {
    let quarantined_before = store.quarantine_count()?;
    let started = Instant::now();
    let files = adapter.transcript_files();
    let tty = std::io::stderr().is_terminal();
    let mut stats = PollStats::default();
    {
        let mut writer = IngestWriter::new(store);
        for (i, file) in files.iter().enumerate() {
            stats.add(adapter.poll_file_logged(file, &mut writer)?);
            if tty {
                eprint!(
                    "\rimporting {}/{} files, {} events",
                    i + 1,
                    files.len(),
                    stats.events_emitted
                );
            }
        }
        stats.add(others.poll(&mut writer)?);
        stats.add(spool.poll(&mut writer)?);
        // Sign the new ledger head so `verify` can detect later truncation.
        writer.checkpoint()?;
    }
    if tty && !files.is_empty() {
        eprintln!();
    }
    println!(
        "Imported {} new events from {} records in {} files ({:.1}s). {} sessions, {} events in total.",
        stats.events_emitted,
        stats.records_read,
        stats.files_scanned,
        started.elapsed().as_secs_f64(),
        store.session_count()?,
        store.event_count()?,
    );
    if stats.malformed + stats.unknown + stats.files_failed > 0 {
        println!(
            "Skipped {} malformed lines, {} records of unknown type, {} unreadable files (HELMLOCK_LOG=warn shows where).",
            stats.malformed, stats.unknown, stats.files_failed
        );
    }
    // Tool calls that ran without a decision while hooks were installed.
    let gaps = store.check_enforcement_gaps(now_ms())?;
    if gaps > 0 {
        println!(
            "{gaps} tool calls ran without a helmlock decision while its hooks were installed (enforcement gaps; `{} doctor` checks the hooks).",
            product::NAME
        );
    }
    let quarantined = store.quarantine_count()? - quarantined_before;
    if quarantined > 0 {
        println!(
            "Quarantined {quarantined} events that failed validation (their raw records are kept; `{} doctor` lists why).",
            product::NAME
        );
    }
    Ok(stats)
}

fn verify_cmd() -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    if !dir.db_path().exists() {
        println!(
            "Nothing recorded yet: there is no database at {}.",
            dir.db_path().display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let store = match Store::open_data_dir(&dir) {
        Ok(s) => s,
        Err(helmlock_store::Error::SigningKeyMismatch) => {
            println!(
                "FAILED: the checkpoint signing key was replaced (it doesn't match the key recorded in the database)."
            );
            return Ok(ExitCode::FAILURE);
        }
        Err(e) => return Err(e).context("opening the database"),
    };
    let report = store.verify()?;
    println!(
        "Checked {} ledger records and {} stored blobs, and {} signed checkpoints.",
        report.records, report.blobs_checked, report.checkpoints
    );
    if let Some(problem) = &report.problem {
        match problem.seq() {
            Some(seq) => println!("FAILED at record {seq}: {problem}."),
            None => println!("FAILED: {problem}."),
        }
        return Ok(ExitCode::FAILURE);
    }
    match &report.last_checkpoint {
        Some(cp) => println!(
            "The latest checkpoint covers records 1–{} (signed {} by key {}).",
            cp.seq,
            helmlock_core::time::format_rfc3339_utc(cp.time),
            cp.key_id
        ),
        None => println!("No checkpoint has been signed yet."),
    }
    if report.uncovered > 0 {
        println!(
            "{} newer records aren't covered by a checkpoint yet; deleting them wouldn't be detected until one is signed.",
            report.uncovered
        );
    }
    println!(
        "OK: the ledger is intact.\n\
         Note: the signing key lives on this machine, so this detects accidental or partial \
         tampering, not someone with full control of the machine."
    );
    Ok(ExitCode::SUCCESS)
}

/// Make transcript text safe to print: hostile content could otherwise
/// carry terminal escape sequences. Control characters become spaces.
fn terminal_safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn search_cmd(query: &str, limit: i64) -> anyhow::Result<ExitCode> {
    let parsed = match helmlock_store::search::parse(query) {
        Ok(q) => q,
        Err(e) => {
            eprintln!("{}: {e}", product::NAME);
            return Ok(ExitCode::from(2));
        }
    };
    let dir = DataDir::resolve()?;
    if !dir.db_path().exists() {
        println!(
            "Nothing recorded yet. Run `{}` or `{} import` first.",
            product::NAME,
            product::NAME
        );
        return Ok(ExitCode::from(1));
    }
    let store = Store::open_read_only(&dir.db_path()).context("opening the database")?;
    let results = store.search(&parsed, limit.clamp(1, 1000), 0)?;
    let color = std::io::stdout().is_terminal();
    let (bold, plain) = if color {
        ("\x1b[1;33m", "\x1b[0m")
    } else {
        ("", "")
    };
    for h in &results.hits {
        let title = h.session_title.as_deref().unwrap_or("Untitled session");
        let project = h
            .project_path
            .as_deref()
            .and_then(|p| p.rsplit(['/', '\\']).find(|s| !s.is_empty()))
            .unwrap_or("?");
        let what = match &h.tool_name {
            Some(t) => format!("{} {t}", h.kind),
            None => h.kind.clone(),
        };
        let risk = if h.risk_max == helmlock_core::Severity::None {
            String::new()
        } else {
            format!("  [risk: {}]", h.risk_max.as_str())
        };
        println!(
            "{}  {}  ({})  {}{}",
            helmlock_core::time::format_rfc3339_utc(h.ts),
            terminal_safe(title),
            terminal_safe(project),
            what,
            risk
        );
        let snippet: String = h
            .snippet
            .iter()
            .map(|s| {
                let t = terminal_safe(&s.text);
                if s.hit {
                    if color {
                        format!("{bold}{t}{plain}")
                    } else {
                        format!("[{t}]")
                    }
                } else {
                    t
                }
            })
            .collect();
        println!(
            "    {}",
            snippet.split_whitespace().collect::<Vec<_>>().join(" ")
        );
        println!("    session {}", h.session_id);
    }
    match results.hits.len() {
        0 => {
            println!("No matches.");
            return Ok(ExitCode::from(1));
        }
        n if results.more => {
            println!("\n{n} results shown; more exist (use --limit or narrow the query).")
        }
        n => println!("\n{n} result{}.", if n == 1 { "" } else { "s" }),
    }
    Ok(ExitCode::SUCCESS)
}

fn export_cmd(
    session_id: &str,
    format: ExportFormat,
    output: Option<PathBuf>,
    no_redact: bool,
) -> anyhow::Result<ExitCode> {
    use helmlock_server::export;
    let fmt = match format {
        ExportFormat::Html => export::Format::Html,
        ExportFormat::Md => export::Format::Markdown,
        ExportFormat::Json => export::Format::Json,
    };
    if no_redact && fmt != export::Format::Json {
        eprintln!(
            "{}: --no-redact is only available with --format json",
            product::NAME
        );
        return Ok(ExitCode::from(2));
    }
    let dir = DataDir::resolve()?;
    if !dir.db_path().exists() {
        println!(
            "Nothing recorded yet. Run `{}` or `{} import` first.",
            product::NAME,
            product::NAME
        );
        return Ok(ExitCode::from(1));
    }
    let store = Store::open_read_only(&dir.db_path()).context("opening the database")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let data = match export::load(&store, session_id, no_redact, now) {
        Ok(d) => d,
        Err(export::ExportError::NotFound(_)) => {
            eprintln!(
                "{}: no session {session_id:?}. Session ids are shown in the UI and by `{} search`.",
                product::NAME,
                product::NAME
            );
            return Ok(ExitCode::from(1));
        }
        Err(e) => return Err(e.into()),
    };
    let body = export::render(&data, fmt)?;
    let output = output.or_else(|| {
        (fmt == export::Format::Html).then(|| {
            let safe: String = session_id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            PathBuf::from(format!("helmlock-{safe}.html"))
        })
    });
    match output {
        None => {
            use std::io::Write as _;
            std::io::stdout().write_all(body.as_bytes())?;
        }
        Some(path) => {
            if no_redact {
                // Unredacted content: create it owner-only before writing.
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts
                    .open(&path)
                    .with_context(|| format!("creating {}", path.display()))?;
                #[cfg(windows)]
                helmlock_store::paths::restrict_file(&path)?;
                use std::io::Write as _;
                f.write_all(body.as_bytes())?;
            } else {
                std::fs::write(&path, body)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            eprintln!(
                "Wrote {} ({}).",
                path.display(),
                if no_redact {
                    "NOT redacted: may contain secrets"
                } else {
                    "redacted"
                }
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn setup_cmd(dry_run: bool, remove: bool, settings: Option<PathBuf>) -> anyhow::Result<ExitCode> {
    // Only the default file is watched (`up`) and tracked for gaps.
    let is_default = settings.is_none() || settings == setup::default_settings_path();
    let path = settings
        .or_else(setup::default_settings_path)
        .context("can't find Claude Code's settings; pass --settings PATH")?;
    let exe = setup::current_exe().context("can't determine this binary's path")?;
    let mut value = match setup::read_settings(&path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}: {e}", product::NAME);
            return Ok(ExitCode::FAILURE);
        }
    };
    // Pinned to the data directory, as `install` does (self-protection).
    let data_root = DataDir::resolve()?.root().to_path_buf();
    let command = install::pinned_command(
        &setup::hook_command(&exe),
        install::Target::ClaudeCode,
        &data_root,
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let opts = if remove {
        setup::HookOptions::default()
    } else {
        install::hook_options()
    };
    let plan = match setup::apply_opts(&mut value, (!remove).then_some(command.as_str()), &opts) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}: {e}; nothing was changed", product::NAME);
            return Ok(ExitCode::FAILURE);
        }
    };
    if plan.is_empty() {
        println!(
            "{}: nothing to do. {}",
            path.display(),
            if remove {
                "The helmlock hook isn't installed."
            } else {
                "The helmlock hook is already installed."
            }
        );
        if !dry_run && is_default {
            integrity::record_install(&data_root, install::Target::ClaudeCode, !remove, &path, now);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let list = |events: &[String]| events.join(", ");
    if !plan.added.is_empty() {
        println!("Add the helmlock hook to: {}", list(&plan.added));
    }
    if !plan.replaced.is_empty() {
        println!(
            "Point the helmlock hook at this binary for: {}",
            list(&plan.replaced)
        );
    }
    if !plan.removed.is_empty() {
        println!("Remove the helmlock hook from: {}", list(&plan.removed));
    }
    if !remove {
        println!(
            "Command: {command}  ({} s timeout; it decides before each tool call and only records the other events)",
            setup::HOOK_TIMEOUT_SECS
        );
    }
    if dry_run {
        println!(
            "\nDry run: {} was not changed. The resulting \"hooks\" section:\n{}",
            path.display(),
            serde_json::to_string_pretty(value.get("hooks").unwrap_or(&serde_json::Value::Null))?
        );
        return Ok(ExitCode::SUCCESS);
    }
    let stamp = helmlock_core::time::format_rfc3339_utc(now).replace(['-', ':'], "");
    let backup = setup::write_settings(&path, &value, &stamp)
        .with_context(|| format!("writing {}", path.display()))?;
    if is_default {
        integrity::record_install(&data_root, install::Target::ClaudeCode, !remove, &path, now);
    }
    match backup {
        Some(b) => println!("Updated {} (backup: {}).", path.display(), b.display()),
        None => println!("Created {}.", path.display()),
    }
    if !remove {
        println!(
            "New Claude Code sessions will report to helmlock right away. Check with `{} doctor`.",
            product::NAME
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn setup_otel_cmd(
    dry_run: bool,
    remove: bool,
    settings: Option<PathBuf>,
    port: u16,
) -> anyhow::Result<ExitCode> {
    let path = settings
        .or_else(setup::default_settings_path)
        .context("can't find Claude Code's settings; pass --settings PATH")?;
    let mut value = match setup::read_settings(&path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}: {e}", product::NAME);
            return Ok(ExitCode::FAILURE);
        }
    };
    let env_var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let plan = match setup::apply_otel(&mut value, !remove, port, &env_var) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}: {e}. Nothing was changed.", product::NAME);
            return Ok(ExitCode::FAILURE);
        }
    };
    if plan.added.is_empty() && plan.removed.is_empty() {
        println!(
            "{}: nothing to do. {}",
            path.display(),
            if remove {
                "helmlock's OpenTelemetry settings aren't there."
            } else {
                "Claude Code already reports to helmlock's receiver."
            }
        );
        return Ok(ExitCode::SUCCESS);
    }
    if !plan.added.is_empty() {
        println!("Set in \"env\": {}", plan.added.join(", "));
    }
    if !plan.removed.is_empty() {
        println!("Remove from \"env\": {}", plan.removed.join(", "));
    }
    if dry_run {
        println!(
            "\nDry run: {} was not changed. The resulting \"env\" section:\n{}",
            path.display(),
            serde_json::to_string_pretty(value.get("env").unwrap_or(&serde_json::Value::Null))?
        );
        return Ok(ExitCode::SUCCESS);
    }
    let stamp = helmlock_core::time::format_rfc3339_utc(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0),
    )
    .replace(['-', ':'], "");
    let backup = setup::write_settings(&path, &value, &stamp)
        .with_context(|| format!("writing {}", path.display()))?;
    match backup {
        Some(b) => println!("Updated {} (backup: {}).", path.display(), b.display()),
        None => println!("Created {}.", path.display()),
    }
    if !remove {
        println!(
            "New Claude Code sessions will send OpenTelemetry events to http://127.0.0.1:{port} while `{}` runs.",
            product::NAME
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn doctor_cmd(settings: Option<PathBuf>, fix: bool) -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    legacy_data_hint(&dir);
    let settings = settings.or_else(setup::default_settings_path);
    let exe = setup::current_exe().unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let cwd = std::env::current_dir().ok();
    let (checks, to_fix) = doctor::run(&dir, settings.as_deref(), &exe, now, cwd.as_deref());
    let mut failed = false;
    for c in &checks {
        let mark = match c.status {
            doctor::Status::Ok => "ok  ",
            doctor::Status::Warn => "warn",
            doctor::Status::Fail => {
                failed = true;
                "FAIL"
            }
        };
        println!("[{mark}] {}", c.what);
        if let Some(fix) = &c.fix {
            println!("       -> {fix}");
        }
    }
    if fix {
        let mut targets = to_fix;
        targets.dedup();
        if targets.is_empty() {
            println!("\n--fix: nothing to reinstall.");
        } else {
            println!(
                "\n--fix: reinstalling helmlock's hooks for {}.",
                targets
                    .iter()
                    .map(|t| t.label())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            return install::run(targets, false, false);
        }
    } else if !to_fix.is_empty() {
        println!(
            "\n`{} doctor --fix` repairs the hooks above.",
            product::NAME
        );
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// Files and folders helmlock creates in its data directory. `purge` deletes
/// exactly these (current and earlier names: docs/RENAMING.md), never anything else.
const DATA_ENTRIES: &[&str] = &[
    "helmlock.db",
    "helmlock.db-wal",
    "helmlock.db-shm",
    "glassbox.db",
    "glassbox.db-wal",
    "glassbox.db-shm",
    "blackbox.db",
    "blackbox.db-wal",
    "blackbox.db-shm",
    "checkpoint-signing.key",
    "spool",
];

fn dir_size(p: &std::path::Path) -> u64 {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| dir_size(&e.path()))
            .sum(),
        Ok(m) => m.len(),
        Err(_) => 0,
    }
}

fn purge_cmd(yes: bool) -> anyhow::Result<ExitCode> {
    use std::io::{BufRead as _, Write as _};
    let dir = DataDir::resolve()?;
    let root = dir.root();
    let present: Vec<PathBuf> = DATA_ENTRIES
        .iter()
        .map(|n| root.join(n))
        .filter(|p| std::fs::symlink_metadata(p).is_ok())
        .collect();
    if present.is_empty() {
        println!(
            "Nothing to delete: {} doesn't contain {} data.",
            root.display(),
            product::NAME
        );
        return Ok(ExitCode::SUCCESS);
    }
    let bytes: u64 = present.iter().map(|p| dir_size(p)).sum();
    println!(
        "This permanently deletes all {} data in {} ({:.1} MB):",
        product::NAME,
        root.display(),
        bytes as f64 / 1_048_576.0
    );
    for p in &present {
        println!("  {}", p.display());
    }
    println!(
        "That includes every imported session, the tamper-evident ledger and its signing key.\n\
         Stop any running `{}` first. Your Claude Code transcripts are not touched.",
        product::NAME
    );
    if !yes {
        if !std::io::stdin().is_terminal() {
            eprintln!(
                "{}: refusing to purge without confirmation; pass --yes",
                product::NAME
            );
            return Ok(ExitCode::from(2));
        }
        print!("Type `purge` to confirm: ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if answer.trim() != "purge" {
            println!("Cancelled; nothing was deleted.");
            return Ok(ExitCode::from(1));
        }
    }
    for p in &present {
        let r = if std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) {
            std::fs::remove_dir_all(p)
        } else {
            std::fs::remove_file(p)
        };
        r.with_context(|| format!("deleting {}", p.display()))?;
    }
    // Remove the directory itself only if nothing else is in it.
    let _ = std::fs::remove_dir(root);
    println!("Deleted.");
    println!(
        "If you installed the Claude Code hook, also run `{} setup claude-code --remove`.",
        product::NAME
    );
    Ok(ExitCode::SUCCESS)
}

fn demo_cmd(port: u16, no_open: bool) -> anyhow::Result<ExitCode> {
    let root = demo::demo_root();
    demo::reset(&root).with_context(|| format!("preparing {}", root.display()))?;
    let projects = root.join("claude").join("projects");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    demo::write_sessions(&projects, now).context("writing the demo sessions")?;
    let data = DataDir::at(root.join("data"));
    let mut store = Store::open_data_dir(&data).context("creating the demo database")?;
    {
        let mut w = IngestWriter::new(&mut store);
        ClaudeCodeAdapter::new(&projects).poll(&mut w)?;
        w.checkpoint()?;
    }
    drop(store);
    let server = start_server(&data, port)?;
    let url = server.login_url();
    println!(
        "{} demo: synthetic sessions only. Your real data and Claude Code folder are not touched.\n\
         (Demo data lives in {} and is replaced on the next run.)\n\n\
         Open this sign-in link:\n\n  {url}\n\nPress Ctrl-C to stop.",
        product::NAME,
        root.display()
    );
    if !no_open && !open_browser(&url) {
        println!("(Couldn't open a browser automatically; copy the link above.)");
    }
    loop {
        std::thread::park();
    }
}

fn start_server(data: &DataDir, port: u16) -> anyhow::Result<helmlock_server::Running> {
    helmlock_server::start(&data.db_path(), port)
        .with_context(|| format!("starting the local server on 127.0.0.1:{port}"))
}

fn up(port: u16, no_open: bool, otlp_port: Option<u16>) -> anyhow::Result<ExitCode> {
    let mut adapter = adapter_for(None)?;
    let dir = DataDir::resolve()?;
    let mut others = agents::OtherAgents::detect().with_otlp(&dir.spool_dir());
    legacy_data_hint(&dir);
    let mut store = Store::open_data_dir(&dir)
        .with_context(|| format!("opening the database in {}", dir.root().display()))?;
    let mut spool = HookSpoolAdapter::new(dir.spool_dir());
    if !adapter.root().exists() {
        println!(
            "No Claude Code transcripts at {} yet; waiting for some to appear.",
            adapter.root().display()
        );
    }
    let found = others.names();
    if !found.is_empty() {
        println!("Also recording: {}.", found.join(", "));
    }
    import_all(&mut store, &mut adapter, &mut spool, &mut others)?;

    // Team sync only after `helmlock login`; local use never contacts anyone.
    if let Some(team) = login::spawn_background_sync(dir.db_path()) {
        println!(
            "Syncing redacted activity to {team} (raw records stay here; `helmlock logout` stops it)."
        );
    }
    // Team approvals (C8b): forwarded only while logged in.
    login::spawn_team_approvals(dir.root().to_path_buf());

    let server = helmlock_server::start(&dir.db_path(), port)
        .with_context(|| format!("starting the local server on 127.0.0.1:{port}"))?;
    // The OTLP receiver is optional: another collector may own the port.
    let otlp_dir = helmlock_ingest::otlp::spool_dir(&dir.spool_dir());
    let receiver = otlp_port.and_then(|p| {
        if let Err(e) = std::fs::create_dir_all(&otlp_dir) {
            eprintln!("Not receiving OpenTelemetry: can't create {}: {e}", otlp_dir.display());
            return None;
        }
        match helmlock_server::otlp::start(otlp_dir.clone(), p) {
            Ok(r) => Some(r),
            Err(e) => {
                eprintln!(
                    "Not receiving OpenTelemetry: 127.0.0.1:{p} is unavailable ({e}). Use --otlp-port to pick another port."
                );
                None
            }
        }
    });
    let url = server.login_url();
    if let Some(r) = &receiver {
        println!(
            "Receiving OpenTelemetry (OTLP/HTTP, protobuf or JSON) at http://127.0.0.1:{}",
            r.addr.port()
        );
    }
    println!(
        "\n{} is running at http://127.0.0.1:{}",
        product::NAME,
        server.addr.port()
    );
    println!(
        "Open this sign-in link (it works until {} stops):\n\n  {url}\n",
        product::NAME
    );
    if !no_open && !open_browser(&url) {
        println!("(Couldn't open a browser automatically; copy the link above.)");
    }
    println!(
        "Watching {} (and the hook spool) for new activity. Press Ctrl-C to stop.",
        adapter.root().display()
    );

    let mut roots = vec![adapter.root().to_path_buf(), dir.spool_dir()];
    // Approval requests (Phase C, C3) arrive here; `up` shows them.
    let approvals_dir = dir.root().join("approvals");
    if std::fs::create_dir_all(&approvals_dir).is_ok() {
        let _ = helmlock_store::paths::restrict_dir(&approvals_dir);
        roots.push(approvals_dir);
    }
    let _ = helmlock_hooks::approval::write_heartbeat(dir.root(), now_ms());
    let approval_key = helmlock_hooks::approval::key(dir.root(), true)
        .ok()
        .flatten();
    let mut announced: std::collections::HashSet<String> = std::collections::HashSet::new();
    let ui_base = format!("http://127.0.0.1:{}", server.addr.port());
    // SIEM sinks (Phase C, C7): their own thread, so a slow destination
    // never holds up importing (and the hook never sees them at all).
    {
        let root = dir.root().to_path_buf();
        std::thread::spawn(move || {
            loop {
                for line in sinks::run_once(&root, now_ms()) {
                    println!("{line}");
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    }
    roots.extend(others.roots());
    let root_refs: Vec<&std::path::Path> = roots.iter().map(PathBuf::as_path).collect();
    let data_root = dir.root().to_path_buf();
    let cwd = std::env::current_dir().ok();
    let mut last_hooks: Option<Instant> = None;
    let mut last_gaps = Instant::now();
    watch::watch(&root_refs, || {
        // The settings watcher (Phase C, C4b): helmlock's hooks still
        // installed and switched on in every agent `install` hooked.
        if last_hooks.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
            last_hooks = Some(Instant::now());
            // The hook asks a person only while this heartbeat is fresh.
            let _ = helmlock_hooks::approval::write_heartbeat(&data_root, now_ms());
            for line in integrity::watch_tick(&data_root, cwd.as_deref(), now_ms()) {
                println!("{line}");
            }
        }
        if let Some(key) = &approval_key {
            for r in helmlock_hooks::approval::pending(&data_root, key, now_ms()) {
                if announced.insert(r.id.clone()) {
                    notify::desktop(
                        "helmlock: approval needed",
                        &format!(
                            "{} Code {}. Answer in the Approvals page or with `helmlock approve`.",
                            r.why, r.code
                        ),
                    );
                    println!(
                        "\nApproval needed ({}, code {}): {}\n  Action: {}\n  Answer in the Approvals page ({}/approvals) or with `helmlock approve {}` in your own terminal.",
                        r.id, r.code, r.why, r.summary, ui_base, r.id
                    );
                }
            }
        }
        if last_gaps.elapsed() >= Duration::from_secs(30) {
            last_gaps = Instant::now();
            match store.check_enforcement_gaps(now_ms()) {
                Ok(n) if n > 0 => println!(
                    "{n} tool calls ran without a helmlock decision (enforcement gaps; see Findings)."
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "enforcement-gap check failed"),
            }
        }
        let mut writer = IngestWriter::new(&mut store);
        // The spool first: hooks arrive before the transcript catches up.
        let result = spool.poll(&mut writer).and_then(|mut s| {
            s.add(adapter.poll(&mut writer)?);
            s.add(others.poll(&mut writer)?);
            Ok(s)
        });
        match result {
            Ok(s) if s.events_emitted > 0 => println!("+{} events", s.events_emitted),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "live import failed; will retry"),
        }
        true
    });
    if let Some(r) = receiver {
        r.stop();
    }
    server.stop();
    Ok(ExitCode::SUCCESS)
}

/// Wall-clock milliseconds since the Unix epoch.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Best-effort: ask the OS to open `url` in the default browser. The URL is
/// generated by us (`http://127.0.0.1:<port>/auth?t=<hex>`), so it contains no
/// characters a shell or `start` could misinterpret, and no shell is used.
fn open_browser(url: &str) -> bool {
    let mut cmd = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else {
        std::process::Command::new("xdg-open")
    };
    cmd.arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn no_args_means_up() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["helmlock"])?;
        assert!(cli.command.is_none());
        Ok(())
    }

    #[test]
    fn parses_structured_search() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["helmlock", "search", "tool:Bash path:.env"])?;
        assert!(
            matches!(cli.command, Some(Command::Search { query, limit: 50 }) if query == "tool:Bash path:.env")
        );
        Ok(())
    }
}
