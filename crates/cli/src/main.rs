//! The `blackbox` command-line interface.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use blackbox_core::product;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = product::NAME,
    version = product::VERSION,
    about = "A flight recorder and session replay for AI coding agents.",
    long_about = "A flight recorder and session replay for AI coding agents.\n\n\
                  Run with no arguments to import your Claude Code sessions and open the local UI."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Import existing sessions, start the local server and open the browser (default).
    Up {
        /// Port for the UI/API (127.0.0.1 only). 0 picks a free port.
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Don't open a browser.
        #[arg(long)]
        no_open: bool,
    },
    /// Import transcripts without starting the server.
    Import {
        /// Transcript root to import (default: ~/.claude/projects).
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Check the tamper-evident log and its signed checkpoints.
    Verify,
    /// Full-text search across all sessions, printed to the terminal.
    Search {
        /// Query, e.g. `id_rsa` or `tool:Bash path:.env risk:high`.
        query: String,
    },
    /// Export a session as a shareable, redacted report.
    Export {
        session_id: String,
        #[arg(long, value_enum, default_value_t = ExportFormat::Html)]
        format: ExportFormat,
        /// Output file (default: stdout for md/json, <session>.html for html).
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Do not redact secrets. Only for exports that never leave this machine.
        #[arg(long)]
        no_redact: bool,
    },
    /// Hook entrypoint for Claude Code (reads a hook payload on stdin).
    /// Never blocks the agent: hard timeout, always exits 0.
    Hook,
    /// Configure an agent to report to blackbox.
    Setup {
        #[arg(value_enum)]
        agent: SetupAgent,
        /// Print the changes without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Diagnose the hook config, data directory permissions and ingest health.
    Doctor,
    /// Permanently delete all blackbox data on this machine.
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Up {
        port: 0,
        no_open: false,
    });

    // The hook must never fail or slow the agent, so it bypasses everything
    // else (including logging setup) and always exits 0.
    if matches!(command, Command::Hook) {
        return ExitCode::SUCCESS;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("BLACKBOX_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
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
    let milestone = match command {
        Command::Up { .. } | Command::Import { .. } => 2,
        Command::Verify => 5,
        Command::Search { .. } | Command::Export { .. } => 7,
        Command::Setup { .. } | Command::Doctor => 8,
        Command::Purge { .. } | Command::Demo { .. } => 9,
        Command::Hook => return Ok(ExitCode::SUCCESS),
    };
    eprintln!(
        "{}: this command is not implemented yet (milestone {milestone}).",
        product::NAME
    );
    Ok(ExitCode::from(2))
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
        let cli = Cli::try_parse_from(["blackbox"])?;
        assert!(cli.command.is_none());
        Ok(())
    }

    #[test]
    fn parses_structured_search() -> Result<(), clap::Error> {
        let cli = Cli::try_parse_from(["blackbox", "search", "tool:Bash path:.env"])?;
        assert!(
            matches!(cli.command, Some(Command::Search { query }) if query == "tool:Bash path:.env")
        );
        Ok(())
    }
}
