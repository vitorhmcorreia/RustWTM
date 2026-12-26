//! The commands that act on processes.

use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

use wtm_core::control::{self, ControlResult, End, Outcomes, PATIENCE, ProcessRef};
use wtm_core::ports::PortUse;
use wtm_core::{ProcessInfo, Sampler};

use super::matching;
use crate::{port_uses, ports};

fn snapshot() -> anyhow::Result<Vec<ProcessInfo>> {
    Ok(Sampler::new().sample()?.processes)
}

fn resolve(specs: &[String], procs: &[ProcessInfo]) -> anyhow::Result<Vec<ProcessRef>> {
    let found = matching(specs, procs)?;
    Ok(found.into_iter().map(ProcessRef::from).collect())
}

/// Prints a line per process, failures to `err`; fails if any did.
pub fn report(
    verb: &str,
    outcomes: &[(ProcessRef, ControlResult<()>)],
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<ExitCode> {
    let mut code = ExitCode::SUCCESS;
    for (t, result) in outcomes {
        match result {
            Ok(()) => writeln!(out, "OK    {verb:<10} {:>7}  {}", t.pid, t.name)?,
            Err(e) => {
                code = ExitCode::FAILURE;
                writeln!(err, "FAIL  {verb:<10} {:>7}  {}: {e}", t.pid, t.name)?;
            }
        }
    }
    Ok(code)
}

fn print(verb: &str, outcomes: &Outcomes) -> anyhow::Result<ExitCode> {
    let (mut out, mut err) = (io::stdout().lock(), io::stderr().lock());
    Ok(report(verb, outcomes, &mut out, &mut err)?)
}

pub fn kill(specs: &[String], tree: bool, force: bool) -> anyhow::Result<ExitCode> {
    let procs = snapshot()?;
    let targets = resolve(specs, &procs)?;
    let how = if force { End::Force } else { End::Ask };
    if tree {
        let outcomes = control::kill_tree(&targets, &procs, how, PATIENCE);
        print("kill-tree", &outcomes)
    } else {
        print("kill", &control::kill(&targets, how, PATIENCE))
    }
}

/// Runs `action` on every process `specs` select.
pub fn for_each(
    specs: &[String],
    verb: &str,
    action: impl Fn(&ProcessRef) -> ControlResult<()>,
) -> anyhow::Result<ExitCode> {
    let targets = resolve(specs, &snapshot()?)?;
    let outcomes = targets
        .into_iter()
        .map(|t| {
            let result = action(&t);
            (t, result)
        })
        .collect();
    print(verb, &outcomes)
}

/// Whether `port` is in use by a program this user may not see.
pub fn hidden_owner(uses: &[PortUse], port: u16) -> bool {
    uses.iter().any(|u| u.port == port && u.pid == 0)
}

/// What still holds `port` after its owners were ended, if anything.
pub fn still_held(uses: &[PortUse], procs: &[ProcessInfo], port: u16) -> Option<String> {
    let used = uses.iter().find(|u| u.port == port)?;
    let by = procs
        .iter()
        .find(|p| p.pid == used.pid)
        .map_or_else(String::new, |p| format!(" by {} (PID {})", p.name, p.pid));
    Some(format!(
        "Port {port} is still in use{by}. If its service started it again, stop the service \
         (`systemctl stop`); if a process it had started holds the port, add --tree."
    ))
}

pub fn free_port(port: u16, yes: bool, tree: bool) -> anyhow::Result<ExitCode> {
    let (uses, procs) = port_uses()?;
    if hidden_owner(&uses, port) {
        // Without this the port would pass for free, or for freed.
        let why = if control::reads_all_users() {
            "no program holds it; the kernel itself may"
        } else {
            "it belongs to another user's program; run with sudo to see and end it"
        };
        if wtm_core::ports::port_owners(&uses, port).is_empty() {
            eprintln!("Port {port} is in use: {why}.");
            return Ok(ExitCode::FAILURE);
        }
        eprintln!("Port {port} is also in use on another address or protocol: {why}.");
    }
    let mut ended = false;
    let mut end = |t: &ProcessRef| {
        let targets = std::slice::from_ref(t);
        let outcomes = if tree {
            control::kill_tree(targets, &procs, End::Ask, PATIENCE)
        } else {
            control::kill(targets, End::Ask, PATIENCE)
        };
        ended = true;
        let failed: Vec<String> = outcomes
            .into_iter()
            .filter_map(|(_, r)| r.err().map(|e| e.to_string()))
            .collect();
        if failed.is_empty() {
            Ok(())
        } else {
            Err(failed.join("; "))
        }
    };
    let code = ports::free_port(port, yes, &uses, &procs, &mut end, &mut io::stdout().lock())?;
    if ended && code == ExitCode::SUCCESS {
        // Long enough for systemd's usual restart (100 ms) to show.
        std::thread::sleep(Duration::from_millis(500));
        let (uses, procs) = port_uses()?;
        if let Some(message) = still_held(&uses, &procs, port) {
            eprintln!("{message}");
            return Ok(ExitCode::FAILURE);
        }
    }
    Ok(code)
}
