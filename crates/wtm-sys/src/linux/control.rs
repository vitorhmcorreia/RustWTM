//! Acting on one process: signals through a pidfd, which stays with the
//! process it was opened for. A PID alone may pass to another process
//! between a check and the signal.

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

use super::inspect::KTHREADD;
use super::procfs::{self, Stat};
use super::{Error, Result};

/// A process that keeps its identity for as long as this is held.
#[derive(Debug)]
pub struct ProcessHandle {
    fd: OwnedFd,
    name: String,
    kernel_thread: bool,
}

impl ProcessHandle {
    /// Opens `pid`, provided it is still the process created at
    /// `create_time` (0 skips that check).
    pub fn open(pid: u32, create_time: i64) -> Result<Self> {
        let raw = i32::try_from(pid).ok().and_then(Pid::from_raw);
        let fd = raw
            .ok_or(rustix::io::Errno::SRCH)
            .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()))
            .map_err(|e| Error::call("pidfd_open", e))?;
        // Read after opening: a start that still matches belongs to the
        // process the descriptor holds, which had the PID before.
        let stat = Stat::read(pid, &mut Vec::new())?;
        if create_time != 0 && stat.create_time() != create_time {
            return Err(Error::Reused { pid });
        }
        Ok(Self {
            fd,
            name: procfs::printable(&stat.comm),
            kernel_thread: pid == KTHREADD || stat.parent_pid == KTHREADD,
        })
    }

    /// The name the kernel has for it, at most 15 bytes.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Part of the kernel, not a program.
    pub fn is_kernel_thread(&self) -> bool {
        self.kernel_thread
    }

    /// Asks it to end (SIGTERM); the program decides how and when.
    pub fn ask_to_end(&self) -> Result<()> {
        self.signal(Signal::TERM)
    }

    /// Ends it without giving it a say (SIGKILL).
    pub fn terminate(&self) -> Result<()> {
        self.signal(Signal::KILL)
    }

    /// Freezes all its threads (SIGSTOP).
    pub fn suspend(&self) -> Result<()> {
        self.signal(Signal::STOP)
    }

    /// Lets it run again (SIGCONT), however often it was suspended.
    pub fn resume(&self) -> Result<()> {
        self.signal(Signal::CONT)
    }

    fn signal(&self, signal: Signal) -> Result<()> {
        pidfd_send_signal(&self.fd, signal).map_err(|e| Error::call("pidfd_send_signal", e))
    }

    /// Whether it has ended, waiting for that at most `timeout`. True for a
    /// zombie too: it only waits for its parent to collect it.
    pub fn wait_exit(&self, timeout: Duration) -> Result<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let left = Timespec {
                tv_sec: left.as_secs().try_into().unwrap_or(i64::MAX),
                tv_nsec: left.subsec_nanos().into(),
            };
            let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
            match poll(&mut fds, Some(&left)) {
                Ok(ready) => return Ok(ready > 0),
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(Error::call("poll", e)),
            }
        }
    }
}

/// The processes this one runs inside, nearest first: its shell, the
/// terminal or SSH session around that, and so on up to PID 1.
pub fn own_ancestors() -> Vec<u32> {
    let mut buf = Vec::new();
    let mut found = Vec::new();
    let mut pid = std::process::id();
    while let Ok(stat) = Stat::read(pid, &mut buf) {
        pid = stat.parent_pid;
        // A parent that ended meanwhile may leave its PID to a descendant.
        if pid == 0 || found.contains(&pid) {
            break;
        }
        found.push(pid);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};

    struct Guard(Child);

    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn sleeper() -> (Guard, ProcessHandle) {
        let child = Guard(Command::new("sleep").arg("60").spawn().unwrap());
        let handle = ProcessHandle::open(child.0.id(), 0).unwrap();
        (child, handle)
    }

    fn state(pid: u32) -> u8 {
        Stat::read(pid, &mut Vec::new()).unwrap().state
    }

    /// Signals act a moment after they are sent.
    fn becomes(what: impl Fn() -> bool) -> bool {
        (0..200).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            what()
        })
    }

    #[test]
    fn suspends_resumes_and_ends_a_child() {
        let (child, h) = sleeper();
        let pid = child.0.id();
        assert_eq!(h.name(), "sleep");
        assert!(!h.is_kernel_thread());
        h.suspend().unwrap();
        assert!(becomes(|| state(pid) == b'T'));
        h.resume().unwrap();
        assert!(becomes(|| state(pid) != b'T'));
        assert!(!h.wait_exit(Duration::ZERO).unwrap());
        h.ask_to_end().unwrap();
        assert!(h.wait_exit(Duration::from_secs(5)).unwrap());
        assert_eq!(state(pid), b'Z', "ended, though nobody collected it");
    }

    #[test]
    fn a_handle_never_reaches_a_later_process() {
        let (mut child, h) = sleeper();
        h.terminate().unwrap();
        child.0.wait().unwrap();
        // The PID is free for others now; the handle still means the old one.
        assert!(h.suspend().unwrap_err().is_not_found());
    }

    #[test]
    fn refuses_another_start_and_pids_that_cannot_be() {
        let (child, _h) = sleeper();
        let created = Stat::read(child.0.id(), &mut Vec::new())
            .unwrap()
            .create_time();
        assert!(ProcessHandle::open(child.0.id(), created).is_ok());
        assert!(matches!(
            ProcessHandle::open(child.0.id(), created - 1),
            Err(Error::Reused { .. })
        ));
        for pid in [0, i32::MAX as u32, u32::MAX] {
            assert!(ProcessHandle::open(pid, 0).unwrap_err().is_not_found());
        }
    }

    #[test]
    fn ancestors_start_with_the_parent() {
        let found = own_ancestors();
        assert_eq!(found[0], std::os::unix::process::parent_id());
        assert!(!found.contains(&std::process::id()));
    }
}
