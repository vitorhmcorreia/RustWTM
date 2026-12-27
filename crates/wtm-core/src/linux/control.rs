//! Reading and controlling one process on Linux.
//!
//! As on Windows, every action opens the process first, checks that it is
//! still the one meant (a PID may have been reused) and refuses protected
//! ones, judged by what was opened and not only by the name given.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use wtm_sys::control::ProcessHandle;
use wtm_sys::inspect;
pub use wtm_sys::inspect::{counts_open_files, reads_all_users, reads_io};

use crate::ProcessInfo;
use crate::protection::protection_reason;
use crate::tree::descendants;

/// Identifies a specific process instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessRef {
    pub pid: u32,
    /// FILETIME from the snapshot; 0 skips the identity check.
    pub create_time: i64,
    pub name: String,
}

impl From<&ProcessInfo> for ProcessRef {
    fn from(p: &ProcessInfo) -> Self {
        Self {
            pid: p.pid,
            create_time: p.create_time,
            name: p.name.clone(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("process {pid} is protected ({reason})")]
    Protected { pid: u32, reason: &'static str },
    #[error("process {pid} has ended already; its parent has yet to collect it")]
    Ended { pid: u32 },
    #[error(
        "process {pid} still runs {secs} s after it was asked to end; `wtm kill --force {pid}` ends it at once, unsaved work is lost"
    )]
    StillRunning { pid: u32, secs: u64 },
    #[error(
        "process {pid} was ended but is still there after {secs} s; it probably waits for a device or storage"
    )]
    Stuck { pid: u32, secs: u64 },
    #[error("process {pid}: only root may raise a priority, here from nice {from} to {to}")]
    Raise { pid: u32, from: i32, to: i32 },
    #[error("process {pid}: none of the chosen processors is available to it")]
    Processors { pid: u32 },
    #[error("process {pid} is not limited by RustWTM in this session")]
    NotLimited { pid: u32 },
    #[error("process {pid} no longer exists")]
    NotFound { pid: u32 },
    #[error("process {pid} exited and its PID was reused")]
    Stale { pid: u32 },
    #[error("access denied to process {pid} (try with sudo)")]
    AccessDenied { pid: u32 },
    #[error("process {pid}: {source}")]
    Sys { pid: u32, source: wtm_sys::Error },
}

impl ControlError {
    fn from_sys(pid: u32, source: wtm_sys::Error) -> Self {
        if matches!(source, wtm_sys::Error::Reused { .. }) {
            Self::Stale { pid }
        } else if source.is_not_found() {
            Self::NotFound { pid }
        } else if source.is_access_denied() {
            Self::AccessDenied { pid }
        } else {
            Self::Sys { pid, source }
        }
    }
}

pub type ControlResult<T> = Result<T, ControlError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessDetails {
    pub path: Option<String>,
    pub command_line: Option<String>,
    pub user: Option<String>,
    /// -20 (first) to 19 (last).
    pub nice: i32,
    /// The processors it may use, such as `0-7,12`.
    pub cpus: Option<String>,
    /// Its control group, which names the systemd unit or container.
    pub cgroup: Option<String>,
    pub state: String,
    pub protected: Option<String>,
}

pub fn inspect(target: &ProcessRef) -> ControlResult<ProcessDetails> {
    let d = inspect::inspect(target.pid, target.create_time)
        .map_err(|e| ControlError::from_sys(target.pid, e))?;
    let protected = if d.kernel_thread {
        Some("kernel thread")
    } else {
        protection_reason(target.pid, &target.name)
    };
    Ok(ProcessDetails {
        path: d.path,
        command_line: d.command_line,
        user: d.user,
        nice: d.nice,
        cpus: d.cpus,
        cgroup: d.cgroup,
        state: d.state.to_owned(),
        protected: protected.map(str::to_owned),
    })
}

/// The program file of `target`, when it can be told.
pub fn path(target: &ProcessRef) -> ControlResult<Option<String>> {
    inspect::path(target.pid, target.create_time).map_err(|e| ControlError::from_sys(target.pid, e))
}

/// The command line of `target`; empty for a process without one.
pub fn command_line(target: &ProcessRef) -> ControlResult<String> {
    inspect::command_line(target.pid, target.create_time)
        .map(Option::unwrap_or_default)
        .map_err(|e| ControlError::from_sys(target.pid, e))
}

fn open(target: &ProcessRef) -> ControlResult<ProcessHandle> {
    let pid = target.pid;
    let sys = |e| ControlError::from_sys(pid, e);
    let handle = ProcessHandle::open(pid, target.create_time).map_err(sys)?;
    if handle.wait_exit(Duration::ZERO).map_err(sys)? {
        return Err(ControlError::Ended { pid });
    }
    Ok(handle)
}

/// Opens a process for a change, enforcing the protection rules on both the
/// name given and the process actually opened.
fn open_controlled(target: &ProcessRef) -> ControlResult<ProcessHandle> {
    let pid = target.pid;
    let refuse = |reason| Err(ControlError::Protected { pid, reason });
    if let Some(reason) = protection_reason(pid, &target.name) {
        return refuse(reason);
    }
    let handle = open(target)?;
    if handle.is_kernel_thread() {
        return refuse("kernel thread");
    }
    match protection_reason(pid, handle.name()) {
        Some(reason) => refuse(reason),
        None => Ok(handle),
    }
}

/// How to end processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Ask them (SIGTERM), so that they can save and clean up.
    Ask,
    /// End them at once (SIGKILL).
    Force,
}

/// How long the commands wait for a process to end.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// What became of each process a command acted on.
pub type Outcomes = Vec<(ProcessRef, ControlResult<()>)>;

/// Ends `targets` and waits until they are gone, at most `patience` for all
/// of them together. One that then still runs is an error, not forced.
pub fn kill(targets: &[ProcessRef], how: End, patience: Duration) -> Outcomes {
    let signalled = targets
        .iter()
        .map(|t| (t.clone(), signal_end(t, how)))
        .collect();
    wait_for_all(signalled, how, patience)
}

/// Like [`kill`], with everything the `roots` started, as `procs` has it.
/// Each root goes before its descendants, so it cannot start them anew. One
/// that is protected or another user's keeps what it started, wherever in the
/// tree it is: that is not for ending in passing.
pub fn kill_tree(
    roots: &[ProcessRef],
    procs: &[ProcessInfo],
    how: End,
    patience: Duration,
) -> Outcomes {
    let mut seen = HashSet::new();
    let mut refused = HashSet::new();
    let mut signalled = Vec::new();
    for root in roots {
        // One root may be inside another's tree.
        if !seen.insert((root.pid, root.create_time)) {
            continue;
        }
        let first = signal_end(root, how);
        // The refused processes of this tree and all below them.
        let mut kept = HashSet::new();
        if is_refused(&first) {
            refused.insert((root.pid, root.create_time));
            kept.insert(root.pid);
        }
        signalled.push((root.clone(), first));
        // Parents come before their children.
        for p in descendants(root.pid, root.create_time, procs) {
            let id = (p.pid, p.create_time);
            if kept.contains(&p.parent_pid) || refused.contains(&id) {
                kept.insert(p.pid);
                continue;
            }
            if !seen.insert(id) {
                continue;
            }
            let child = ProcessRef::from(p);
            let sent = match signal_end(&child, how) {
                // Gone with its parent: what was wanted.
                Err(
                    ControlError::NotFound { .. }
                    | ControlError::Stale { .. }
                    | ControlError::Ended { .. },
                ) => Ok(None),
                sent => sent,
            };
            if is_refused(&sent) {
                refused.insert(id);
                kept.insert(p.pid);
            }
            signalled.push((child, sent));
        }
    }
    wait_for_all(signalled, how, patience)
}

/// The process to wait for, or `None` when it is known to be gone.
type Signalled = ControlResult<Option<ProcessHandle>>;

fn is_refused(sent: &Signalled) -> bool {
    matches!(
        sent,
        Err(ControlError::Protected { .. } | ControlError::AccessDenied { .. })
    )
}

fn signal_end(target: &ProcessRef, how: End) -> Signalled {
    let handle = open_controlled(target)?;
    let sent = match how {
        // A suspended program acts on the request only once it runs again.
        End::Ask => handle.ask_to_end().and_then(|()| handle.resume()),
        End::Force => handle.terminate(),
    };
    match sent {
        Ok(()) => Ok(Some(handle)),
        // It ended since it was opened.
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(ControlError::from_sys(target.pid, e)),
    }
}

fn wait_for_all(signalled: Vec<(ProcessRef, Signalled)>, how: End, patience: Duration) -> Outcomes {
    let deadline = Instant::now() + patience;
    let secs = patience.as_secs();
    signalled
        .into_iter()
        .map(|(target, sent)| {
            let pid = target.pid;
            let result = sent.and_then(|handle| {
                let Some(handle) = handle else {
                    return Ok(());
                };
                let left = deadline.saturating_duration_since(Instant::now());
                match handle.wait_exit(left) {
                    Ok(true) => Ok(()),
                    Ok(false) if how == End::Ask => Err(ControlError::StillRunning { pid, secs }),
                    Ok(false) => Err(ControlError::Stuck { pid, secs }),
                    Err(e) => Err(ControlError::from_sys(pid, e)),
                }
            });
            (target, result)
        })
        .collect()
}

/// Freezes every thread of `target` until [`resume`].
pub fn suspend(target: &ProcessRef) -> ControlResult<()> {
    let handle = open_controlled(target)?;
    handle
        .suspend()
        .map_err(|e| ControlError::from_sys(target.pid, e))
}

/// Resuming is always allowed, so a mistakenly frozen process can be
/// recovered.
pub fn resume(target: &ProcessRef) -> ControlResult<()> {
    let handle = open(target)?;
    handle
        .resume()
        .map_err(|e| ControlError::from_sys(target.pid, e))
}

/// The priority classes of Windows as nice values. Realtime has none: such a
/// program can keep everything else, this one included, from running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PriorityClass {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
}

impl PriorityClass {
    pub fn nice(self) -> i32 {
        match self {
            Self::Idle => 19,
            Self::BelowNormal => 10,
            Self::Normal => 0,
            Self::AboveNormal => -5,
            Self::High => -10,
        }
    }
}

/// Efficiency mode, which Linux does not have. This and the two priorities
/// below exist because the configuration and the protocol name them; asking
/// for one is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EcoQos {
    SystemManaged,
    On,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IoPriority {
    Background,
    Low,
    Normal,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MemoryPriority {
    VeryLow,
    Low,
    Medium,
    BelowNormal,
    Normal,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    /// Hard cap as a share of total machine CPU, 0 < x <= 100.
    pub cpu_percent: Option<f32>,
    /// Always refused on Linux.
    pub memory_bytes: Option<u64>,
}

/// What [`set_priority`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reniced {
    pub nice: i32,
    /// Only root can give it back the priority it had.
    pub one_way: bool,
}

pub fn set_priority(target: &ProcessRef, class: PriorityClass) -> ControlResult<Reniced> {
    let pid = target.pid;
    let handle = open_controlled(target)?;
    let sys = |e| ControlError::from_sys(pid, e);
    let (lowest, highest) = handle.nice().map_err(sys)?;
    let nice = class.nice();
    match handle.set_nice(nice) {
        Ok(()) => Ok(Reniced {
            nice,
            one_way: nice > lowest
                && lowest < handle.lowest_nice_without_root()
                && !reads_all_users(),
        }),
        Err(e) if e.is_raise_refused() => Err(ControlError::Raise {
            pid,
            from: highest,
            to: nice,
        }),
        Err(e) => Err(sys(e)),
    }
}

/// The nice value of every thread, to give back later.
pub type NiceValues = Vec<(i32, u32)>;

pub fn nice_values(target: &ProcessRef) -> ControlResult<NiceValues> {
    let read = open(target)?.threads();
    read.map_err(|e| ControlError::from_sys(target.pid, e))
}

/// Sets each thread's nice value to what `to` makes of the one it had
/// `before`.
pub fn renice(
    target: &ProcessRef,
    before: &NiceValues,
    to: impl Fn(i32) -> i32,
) -> ControlResult<()> {
    let done = open_controlled(target)?.renice(before, to);
    done.map_err(|e| ControlError::from_sys(target.pid, e))
}

/// Lets `target` run on the processors `cpus` only. Returns those it may use
/// now, such as `0-3`: its control group may allow fewer.
pub fn set_cpus(target: &ProcessRef, cpus: &[usize]) -> ControlResult<String> {
    let pid = target.pid;
    let handle = open_controlled(target)?;
    match handle.set_cpus(cpus) {
        Ok(()) => Ok(inspect(target)?.cpus.unwrap_or_default()),
        Err(e) if e.is_invalid() => Err(ControlError::Processors { pid }),
        Err(e) => Err(ControlError::from_sys(pid, e)),
    }
}

#[path = "limiter.rs"]
mod limiter;
pub use limiter::{Limiter, lift_leftovers};

#[cfg(test)]
#[path = "control_tests.rs"]
mod control_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_a_child_and_notices_its_end() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let find = |pid| {
            let procs = crate::Sampler::new().sample().unwrap().processes;
            procs.iter().find(|p| p.pid == pid).map(ProcessRef::from)
        };
        let target = find(child.id()).unwrap();
        // `spawn` returns once the new program runs.
        assert_eq!(target.name, "sleep");
        assert_eq!(command_line(&target).unwrap(), "sleep 60");
        let d = inspect(&target).unwrap();
        assert!(d.path.unwrap().starts_with('/'));
        assert_eq!(d.protected, None);
        let other = ProcessRef {
            create_time: target.create_time - 1,
            ..target.clone()
        };
        assert!(matches!(inspect(&other), Err(ControlError::Stale { .. })));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(matches!(
            inspect(&target),
            Err(ControlError::NotFound { .. } | ControlError::Stale { .. })
        ));
    }
}
