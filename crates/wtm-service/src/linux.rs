//! The service on Linux: the governor and the rules, run by systemd.
//!
//! It shares the decisions (`wtm-policy`) and what carries them out
//! (`executor`) with Windows, and has a loop and a server of its own: most
//! of the Windows ones is about things Linux does not have or that are not
//! ported yet.

mod engine;
mod ipc_server;
mod logging;

use std::path::PathBuf;
use std::sync::mpsc;

use clap::{Parser, Subcommand};

use engine::{EngineMsg, Paths};

#[derive(Parser)]
#[command(
    name = "wtm-service",
    version,
    about = "RustWTM governor service (Linux preview)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the governor in the foreground, as systemd does; Ctrl+C or
    /// SIGTERM stops it and takes back what it changed (needs root)
    Run {
        /// Written with the defaults, a dry run, if it does not exist
        #[arg(long, default_value = "/etc/rustwtm/config.toml")]
        config: PathBuf,
        #[arg(long, default_value = wtm_ipc::PIPE_NAME)]
        socket: String,
    },
    /// Check a configuration file and exit
    Check {
        #[arg(default_value = "/etc/rustwtm/config.toml")]
        config: PathBuf,
    },
    /// Lift the CPU caps a run that ended abruptly left (needs root)
    Cleanup,
}

pub fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Run { config, socket } => {
            anyhow::ensure!(
                wtm_core::control::reads_all_users(),
                "the service acts on every user's programs: run it as root"
            );
            logging::init();
            let (tx, rx) = mpsc::channel();
            let stop = tx.clone();
            ctrlc::set_handler(move || {
                let _ = stop.send(EngineMsg::Stop);
            })?;
            engine::run(&Paths { config, socket }, tx, &rx)
        }
        Command::Check { config } => {
            let c = wtm_policy::Config::load(&config)?;
            let mode = if c.dry_run { "dry run" } else { "enforcing" };
            println!(
                "{}: valid, {mode}, {} rules",
                config.display(),
                c.rules.len()
            );
            Ok(())
        }
        Command::Cleanup => {
            let (lifted, errors) = wtm_core::control::lift_leftovers();
            if lifted > 0 {
                println!("lifted {lifted} CPU caps left by an earlier run");
            }
            anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
            Ok(())
        }
    }
}
