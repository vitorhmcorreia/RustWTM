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

/// The first that lets the service see which units manage control groups of
/// their own (`wtm_sys::cap`).
const OLDEST_SYSTEMD: u32 = 251;

/// The version in the first line of `systemctl --version`.
fn systemd_version(text: &str) -> Option<u32> {
    let number = text.strip_prefix("systemd ")?.split_whitespace().next()?;
    number.split(['.', '~', '-']).next()?.parse().ok()
}

pub fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Run { config, socket } => {
            anyhow::ensure!(
                wtm_core::control::reads_all_users(),
                "the service acts on every user's programs: run it as root"
            );
            let version = std::process::Command::new("systemctl")
                .arg("--version")
                .output();
            let version = version.map_or(None, |o| {
                systemd_version(&String::from_utf8_lossy(&o.stdout))
            });
            anyhow::ensure!(
                version.is_some_and(|v| v >= OLDEST_SYSTEMD),
                "the service needs systemd {OLDEST_SYSTEMD} or later"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_version_of_systemd() {
        let version = |v: &str| systemd_version(&format!("systemd {v}\n+PAM +AUDIT"));
        assert_eq!(version("259 (259.9-0ubuntu0.1)"), Some(259));
        assert_eq!(version("257~rc1 (257~rc1-1)"), Some(257));
        assert_eq!(version("250.4 (v250.4)"), Some(250));
        assert_eq!(systemd_version(""), None);
        assert_eq!(systemd_version("elogind 252"), None);
    }
}
