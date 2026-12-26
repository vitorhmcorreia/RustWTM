//! The commands that act on processes.

use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

use wtm_core::control::{self, ControlResult, End, Outcomes, PATIENCE, PriorityClass, ProcessRef};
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

/// Prints a line per process with what `detail` adds to it, failures to
/// `err`; fails if any did.
pub fn report<T>(
    verb: &str,
    outcomes: &[(ProcessRef, ControlResult<T>)],
    detail: impl Fn(&T) -> String,
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<ExitCode> {
    let mut code = ExitCode::SUCCESS;
    for (t, result) in outcomes {
        match result {
            Ok(done) => writeln!(
                out,
                "OK    {verb:<10} {:>7}  {}{}",
                t.pid,
                t.name,
                detail(done)
            )?,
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
    Ok(report(
        verb,
        outcomes,
        |()| String::new(),
        &mut out,
        &mut err,
    )?)
}

/// Runs `action` on every process `specs` select.
fn for_each<T>(
    specs: &[String],
    verb: &str,
    action: impl Fn(&ProcessRef) -> ControlResult<T>,
    detail: impl Fn(&T) -> String,
) -> anyhow::Result<ExitCode> {
    let outcomes: Vec<_> = resolve(specs, &snapshot()?)?
        .into_iter()
        .map(|t| {
            let result = action(&t);
            (t, result)
        })
        .collect();
    let (mut out, mut err) = (io::stdout().lock(), io::stderr().lock());
    Ok(report(verb, &outcomes, detail, &mut out, &mut err)?)
}

pub fn suspend(specs: &[String]) -> anyhow::Result<ExitCode> {
    for_each(specs, "suspend", control::suspend, |()| String::new())
}

pub fn resume(specs: &[String]) -> anyhow::Result<ExitCode> {
    for_each(specs, "resume", control::resume, |()| String::new())
}

pub fn priority(target: String, class: PriorityClass) -> anyhow::Result<ExitCode> {
    let set = |t: &ProcessRef| control::set_priority(t, class);
    for_each(&[target], "priority", set, |done| {
        let one_way = if done.one_way {
            "; only root can raise it again"
        } else {
            ""
        };
        format!(": nice {}{one_way}", done.nice)
    })
}

/// Sets the processors `target` may use, or shows them without `cpus`.
pub fn affinity(target: String, cpus: Option<&str>) -> anyhow::Result<ExitCode> {
    let cpus = cpus.map(cpu_list).transpose().map_err(anyhow::Error::msg)?;
    let act = |t: &ProcessRef| match &cpus {
        Some(cpus) => control::set_cpus(t, cpus),
        None => Ok(control::inspect(t)?.cpus.unwrap_or_else(|| "n/a".into())),
    };
    for_each(&[target], "affinity", act, |now| format!(": CPUs {now}"))
}

/// The most processors a kernel is built for in practice.
const MOST_CPUS: usize = 1024;

/// Parses `0-3,6`.
pub fn cpu_list(text: &str) -> Result<Vec<usize>, String> {
    let number = |s: &str| match s.trim().parse::<usize>() {
        Ok(n) if n < MOST_CPUS => Ok(n),
        Ok(n) => Err(format!("no processor has the number {n}")),
        Err(_) => Err(format!("not a CPU list such as 0-3,6: {text}")),
    };
    let mut cpus = Vec::new();
    for part in text.split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last) = (number(first)?, number(last)?);
        if first > last {
            return Err(format!("the range {part} runs backwards"));
        }
        cpus.extend(first..=last);
    }
    Ok(cpus)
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
