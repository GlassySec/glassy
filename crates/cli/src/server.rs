//! `glassbox server …`: run and administer a team server (V1 B2).
//!
//! The database comes from `GLASSBOX_DATABASE_URL` only (never a flag), so a
//! database password doesn't end up in shell history or `ps` output.
//! Passwords for new users are read from standard input, one line.

use std::io::BufRead;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Subcommand, ValueEnum};
use glassbox_server::team::{self, TeamConfig, TeamState};
use glassbox_store::crypto::MasterKey;
use glassbox_store::team::{Control, Role};

#[derive(Debug, Subcommand)]
pub enum ServerCmd {
    /// Create the master key file (encryption at rest). Keep it outside the
    /// database and back it up: without it, stored content is unreadable.
    InitKey {
        /// Where to write it (refuses to overwrite).
        path: PathBuf,
    },
    /// Serve the team UI and API. Put a TLS-terminating proxy in front.
    Run {
        /// Address to listen on.
        #[arg(long, env = "GLASSBOX_LISTEN", default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        /// The URL browsers use, e.g. https://glassbox.example.com (an https URL
        /// marks cookies Secure; requests from any other origin are refused).
        #[arg(long, env = "GLASSBOX_PUBLIC_URL")]
        public_url: String,
    },
    /// Create a user. Reads the password (12+ characters) from standard input.
    AddUser {
        #[arg(long)]
        email: String,
        #[arg(long)]
        name: String,
    },
    /// Create an organization (id: a-z, 0-9 and _, up to 40 characters).
    AddOrg {
        id: String,
        #[arg(long)]
        name: String,
    },
    /// Add a user to an organization, or change their role.
    AddMember {
        #[arg(long)]
        org: String,
        #[arg(long)]
        email: String,
        #[arg(long, value_enum, default_value_t = RoleArg::Member)]
        role: RoleArg,
    },
    /// Create a project: the sessions of one git repository.
    AddProject {
        #[arg(long)]
        org: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        /// The repository as sessions record it, e.g. github.com/acme/web.
        #[arg(long)]
        git_repo: String,
    },
    /// Let a member see all sessions of a project.
    AddProjectMember {
        #[arg(long)]
        org: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        email: String,
    },
    /// Keep an organization's sessions for N days (`--days 0` keeps them
    /// forever). Older sessions and their content are deleted hourly.
    SetRetention {
        #[arg(long)]
        org: String,
        #[arg(long)]
        days: i32,
    },
    /// Apply every organization's retention policy now.
    ApplyRetention,
    /// Print an organization's access log (newest first).
    AccessLog {
        #[arg(long)]
        org: String,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RoleArg {
    Owner,
    Admin,
    Member,
}

impl From<RoleArg> for Role {
    fn from(r: RoleArg) -> Self {
        match r {
            RoleArg::Owner => Role::Owner,
            RoleArg::Admin => Role::Admin,
            RoleArg::Member => Role::Member,
        }
    }
}

fn database_url() -> anyhow::Result<String> {
    match std::env::var("GLASSBOX_DATABASE_URL") {
        Ok(u) if !u.trim().is_empty() => Ok(u),
        _ => bail!(
            "set GLASSBOX_DATABASE_URL to the team server's Postgres, e.g. \
             'host=localhost user=glassbox dbname=glassbox' (see docs/team-server.md)"
        ),
    }
}

fn master_key() -> anyhow::Result<MasterKey> {
    // Containers often have no good place for a private file; accept the
    // key from the environment too (keep it out of shell history and logs).
    if let Ok(hex) = std::env::var("GLASSBOX_MASTER_KEY")
        && !hex.trim().is_empty()
    {
        return MasterKey::from_hex(&hex).context("GLASSBOX_MASTER_KEY must be 64 hex characters");
    }
    let path = match std::env::var_os("GLASSBOX_MASTER_KEY_FILE") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => bail!(
            "set GLASSBOX_MASTER_KEY_FILE to the master key file (create one with `glassbox server init-key <path>`), or GLASSBOX_MASTER_KEY to its 64 hex characters"
        ),
    };
    MasterKey::load_file(&path)
        .with_context(|| format!("reading the master key {}", path.display()))
}

fn init_key(path: &std::path::Path) -> anyhow::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    writeln!(f, "{}", MasterKey::generate_hex()?)?;
    Ok(())
}

fn user_id(ctl: &Control, email: &str) -> anyhow::Result<String> {
    Ok(ctl
        .user_by_email(email)?
        .with_context(|| format!("no user {email}"))?
        .id)
}

pub fn run(cmd: ServerCmd) -> anyhow::Result<ExitCode> {
    if let ServerCmd::InitKey { path } = &cmd {
        init_key(path)?;
        println!(
            "wrote {}; set GLASSBOX_MASTER_KEY_FILE to this path and back the file up",
            path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let url = database_url()?;
    let ctl = Control::open(&url)
        .context("opening the team database")?
        .with_master_key(master_key()?);
    match cmd {
        ServerCmd::InitKey { .. } => {}
        ServerCmd::Run { listen, public_url } => {
            let origin = public_url.trim_end_matches('/').to_owned();
            if !(origin.starts_with("https://") || origin.starts_with("http://")) {
                bail!("--public-url must start with https:// (or http:// for local testing)");
            }
            if origin.starts_with("http://") {
                eprintln!(
                    "warning: {origin} is not HTTPS; cookies won't be marked Secure. Use HTTPS for real teams."
                );
            }
            let ctl = Arc::new(ctl);
            // Retention: once at start, then hourly.
            let retention = ctl.clone();
            std::thread::Builder::new()
                .name("glassbox-retention".into())
                .spawn(move || {
                    loop {
                        match retention.apply_all_retention() {
                            Ok(done) => {
                                for (org, r) in
                                    done.iter().filter(|(_, r)| r.sessions + r.blobs > 0)
                                {
                                    tracing::info!(
                                        org,
                                        sessions = r.sessions,
                                        blobs = r.blobs,
                                        "retention applied"
                                    );
                                }
                            }
                            Err(e) => tracing::warn!(error = %e, "retention failed"),
                        }
                        std::thread::sleep(std::time::Duration::from_secs(3600));
                    }
                })?;
            let state = TeamState::new(
                TeamConfig {
                    database_url: url,
                    public_origin: origin.clone(),
                    blobs: None,
                },
                ctl,
            );
            eprintln!("glassbox team server on http://{listen} (public URL {origin})");
            team::serve(state, listen)?;
        }
        ServerCmd::AddUser { email, name } => {
            eprintln!("Password for {email} (one line, 12+ characters):");
            let mut pw = String::new();
            std::io::stdin().lock().read_line(&mut pw)?;
            let pw = pw.trim_end_matches(['\r', '\n']);
            let user = ctl.create_user(&email, &name, pw)?;
            println!("created user {} ({})", user.email, user.id);
        }
        ServerCmd::AddOrg { id, name } => {
            ctl.create_org(&id, &name)?;
            println!("created organization {id}");
        }
        ServerCmd::AddMember { org, email, role } => {
            let uid = user_id(&ctl, &email)?;
            let role: Role = role.into();
            ctl.add_member(&org, &uid, role)?;
            println!("{email} is now {} of {org}", role.as_str());
        }
        ServerCmd::AddProject {
            org,
            id,
            name,
            git_repo,
        } => {
            ctl.add_project(&org, &id, &name, &git_repo)?;
            println!("created project {id} in {org}");
        }
        ServerCmd::AddProjectMember {
            org,
            project,
            email,
        } => {
            let uid = user_id(&ctl, &email)?;
            if ctl.role(&org, &uid)?.is_none() {
                bail!("{email} is not a member of {org}; add them first");
            }
            ctl.add_project_member(&org, &project, &uid)?;
            println!("{email} can now see project {project}");
        }
        ServerCmd::SetRetention { org, days } => {
            ctl.set_retention(&org, (days > 0).then_some(days))?;
            if days > 0 {
                println!("{org} keeps sessions for {days} days");
            } else {
                println!("{org} keeps sessions forever");
            }
        }
        ServerCmd::ApplyRetention => {
            for (org, r) in ctl.apply_all_retention()? {
                println!(
                    "{org}: deleted {} sessions and {} blobs",
                    r.sessions, r.blobs
                );
            }
        }
        ServerCmd::AccessLog { org, limit } => {
            for e in ctl.access_log(&org, limit)? {
                println!(
                    "{}\t{}\t{}\t{}",
                    glassbox_core::time::format_rfc3339_utc(e.ts),
                    e.user_id,
                    e.action,
                    e.target
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
