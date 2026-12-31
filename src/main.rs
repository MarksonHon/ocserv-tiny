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
        Command::Runner { uid, gid } => {
            init_logging();
            ocserv_tiny::runner::run(uid, gid)
        }
    }
}
