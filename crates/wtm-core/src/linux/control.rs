//! Reading one process on Linux. Nothing here changes a process yet: the
//! actions of the Windows module come with the control stage.

use serde::{Deserialize, Serialize};

use wtm_sys::inspect;
pub use wtm_sys::inspect::{counts_open_files, reads_all_users, reads_io};

use crate::ProcessInfo;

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
        crate::protection_reason(target.pid, &target.name)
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

/// The command line of `target`; empty for a process without one.
pub fn command_line(target: &ProcessRef) -> ControlResult<String> {
    inspect::command_line(target.pid, target.create_time)
        .map(Option::unwrap_or_default)
        .map_err(|e| ControlError::from_sys(target.pid, e))
}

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
