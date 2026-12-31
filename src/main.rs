use std::io::IsTerminal;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the VPN server (must be started as root)
    Serve {
        #[arg(long)]
        db: PathBuf,
    },
    /// Configure the server interactively
    Tui {
        #[arg(long)]
        db: PathBuf,
    },
    /// Export configuration and password hashes to a new JSON file
    Export {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Import JSON configuration, choosing how to handle existing users
    Import {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_enum)]
        users: ocserv_tiny::db::UserImport,
    },
    /// Internal: unprivileged network process started by `serve`
    #[command(hide = true)]
    Runner {
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        gid: u32,
    },
}

fn init_logging() {
    let level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(tracing::Level::INFO);
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(false)
        .init();
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Serve { db } => {
            init_logging();
            ocserv_tiny::master::run(&db)
        }
        Command::Tui { db } => ocserv_tiny::tui::run(&db),
        Command::Export { db, output } => {
            std::fs::metadata(&db)?;
            ocserv_tiny::db::Db::open(&db)?.export_json(&output)
        }
        Command::Import { db, input, users } => {
            ocserv_tiny::db::Db::open(&db)?.import_json(&input, users)
        }
        Command::Runner { uid, gid } => {
            init_logging();
            ocserv_tiny::runner::run(uid, gid)
        }
    }
}
