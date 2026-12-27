//! Which process systemd runs as RustWTM's service.

use super::procfs;

/// Whether a service is there to vouch for what it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// systemd runs no such unit.
    Missing,
    /// The unit is there, but no process runs in it.
    NotRunning,
    Running(u32),
}

/// Looks at the control group systemd keeps for the system unit `name`.
pub fn presence(name: &str) -> Presence {
    match procfs::read(&format!(
        "/sys/fs/cgroup/system.slice/{name}.service/cgroup.procs"
    )) {
        Err(e) if e.is_not_found() => Presence::Missing,
        Err(_) => Presence::NotRunning,
        Ok(pids) => first_pid(&pids).map_or(Presence::NotRunning, Presence::Running),
    }
}

/// The service is one process, so its group holds one PID.
fn first_pid(text: &str) -> Option<u32> {
    text.lines().next()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_process_of_a_unit() {
        assert_eq!(presence("wtm-no-such-unit"), Presence::Missing);
        assert_eq!(first_pid("812\n"), Some(812));
        assert_eq!(first_pid(""), None);
    }
}
