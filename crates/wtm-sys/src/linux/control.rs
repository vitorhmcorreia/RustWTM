//! Acting on one process: signals through a pidfd, which stays with the
//! process it was opened for. A PID alone may pass to another process
//! between a check and the signal.

use std::collections::HashSet;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::process::{
    Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal, setpriority_process,
};
use rustix::thread::{CpuSet, sched_setaffinity};

use super::inspect::KTHREADD;
use super::procfs::{self, Stat};
use super::{Error, Result};

/// A process that keeps its identity for as long as this is held.
#[derive(Debug)]
pub struct ProcessHandle {
    pid: u32,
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
            .ok_or(Errno::SRCH)
            .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()))
            .map_err(|e| Error::call("pidfd_open", e))?;
        // Read after opening: a start that still matches belongs to the
        // process the descriptor holds, which had the PID before.
        let stat = Stat::read(pid, &mut Vec::new())?;
        if create_time != 0 && stat.create_time() != create_time {
            return Err(Error::Reused { pid });
        }
        Ok(Self {
            pid,
            fd,
            name: procfs::printable(&stat.comm),
            kernel_thread: pid == KTHREADD || stat.parent_pid == KTHREADD,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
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
                Err(Errno::INTR) => {}
                Err(e) => return Err(Error::call("poll", e)),
            }
        }
    }

    /// Sets the nice value of every thread, -20 (first) to 19 (last). Linux
    /// keeps one per thread; those started later take over their creator's.
    pub fn set_nice(&self, nice: i32) -> Result<()> {
        self.for_each_thread("setpriority", |tid| setpriority_process(Some(tid), nice))
    }

    /// Sets each thread's nice value to what `to` makes of the one it had in
    /// `before`, an earlier result of [`threads`](Self::threads). Threads
    /// started since then count as the main one.
    pub fn renice(&self, before: &[(i32, u32)], to: impl Fn(i32) -> i32) -> Result<()> {
        let main = before.iter().find(|(_, tid)| *tid == self.pid);
        let Some((main, _)) = main.or(before.first()) else {
            return Ok(());
        };
        self.for_each_thread("setpriority", |tid| {
            let raw = tid.as_raw_nonzero().get().unsigned_abs();
            let own = before.iter().find(|(_, t)| *t == raw);
            setpriority_process(Some(tid), to(own.map_or(*main, |(nice, _)| *nice)))
        })
    }

    /// The lowest and the highest nice value among its threads.
    pub fn nice(&self) -> Result<(i32, i32)> {
        let threads = self.threads()?;
        let values = || threads.iter().map(|(nice, _)| *nice);
        values()
            .min()
            .zip(values().max())
            .ok_or(Error::call("nice", Errno::SRCH))
    }

    /// Lets every thread run on the processors `cpus` only.
    pub fn set_cpus(&self, cpus: &[usize]) -> Result<()> {
        let mut set = CpuSet::new();
        for cpu in cpus.iter().filter(|c| **c < CpuSet::MAX_CPU) {
            set.set(*cpu);
        }
        self.for_each_thread("sched_setaffinity", |tid| {
            sched_setaffinity(Some(tid), &set)
        })
    }

    /// The lowest nice value its user may give it without root; 20 for none
    /// below the present one.
    pub fn lowest_nice_without_root(&self) -> i32 {
        procfs::read(&format!("/proc/{}/limits", self.pid))
            .ok()
            .and_then(|text| nice_limit(&text))
            .unwrap_or(20)
    }

    /// Runs `change` on every thread. There is no pidfd for these calls, only
    /// thread IDs: that the process still lives afterwards shows that its PID
    /// was its own all along, and so were the threads listed under it.
    fn for_each_thread(
        &self,
        call: &'static str,
        change: impl Fn(Pid) -> rustix::io::Result<()>,
    ) -> Result<()> {
        let mut done = HashSet::new();
        // Threads started meanwhile by one not changed yet need another pass.
        for _ in 0..MAX_PASSES {
            let mut new = self.threads()?;
            new.retain(|(_, tid)| !done.contains(tid));
            if new.is_empty() {
                break;
            }
            // Where rights are missing it is for the lowest priority first:
            // the refusal then comes before anything has changed.
            new.sort_unstable();
            for (_, tid) in new.into_iter().rev() {
                done.insert(tid);
                let Some(id) = i32::try_from(tid).ok().and_then(Pid::from_raw) else {
                    continue;
                };
                match change(id) {
                    // The thread has ended.
                    Ok(()) | Err(Errno::SRCH) => {}
                    Err(e) => return Err(Error::call(call, e)),
                }
            }
        }
        if self.wait_exit(Duration::ZERO)? {
            return Err(Error::call(call, Errno::SRCH));
        }
        Ok(())
    }

    /// Nice value and ID of each thread.
    pub fn threads(&self) -> Result<Vec<(i32, u32)>> {
        let path = format!("/proc/{}/task", self.pid);
        let entries = std::fs::read_dir(&path).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
        let mut buf = Vec::new();
        Ok(entries
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .filter_map(|tid: u32| {
                procfs::read_into(&format!("{path}/{tid}/stat"), &mut buf).ok()?;
                Some((Stat::parse(&buf)?.nice, tid))
            })
            .collect())
    }
}

/// A process that starts threads faster than this is not caught up with.
const MAX_PASSES: usize = 10;

/// The soft "Max nice priority" of `/proc/<pid>/limits`, given as 20 minus
/// the nice value; 0 allows none below the present one.
fn nice_limit(text: &str) -> Option<i32> {
    let soft = text
        .lines()
        .find_map(|l| l.strip_prefix("Max nice priority"))?
        .split_ascii_whitespace()
        .next()?;
    if soft == "unlimited" {
        return Some(-20);
    }
    Some(20 - soft.parse::<i32>().ok()?.clamp(0, 40))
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

    /// Lowering the priority of one's own child to the last one never needs
    /// rights, whatever it was.
    #[test]
    fn changes_every_thread() {
        let (child, h) = sleeper();
        let read = |file: &str| procfs::read(&format!("/proc/{}/{file}", child.0.id())).unwrap();
        h.set_nice(19).unwrap();
        assert_eq!(h.threads().unwrap(), [(19, child.0.id())]);
        assert_eq!(h.nice().unwrap(), (19, 19));
        let allowed = |text: &str| procfs::value(text, "Cpus_allowed_list").map(str::to_owned);
        let first = allowed(&read("status")).unwrap();
        let first = first.split(['-', ',']).next().unwrap().to_owned();
        h.set_cpus(&[first.parse().unwrap()]).unwrap();
        assert_eq!(allowed(&read("status")).unwrap(), first);
        let none = h.set_cpus(&[]).unwrap_err();
        assert!(none.is_invalid());

        // This test has several threads; nothing is changed on them.
        let (stop, wait) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || wait.recv());
        let me = ProcessHandle::open(std::process::id(), 0).unwrap();
        let seen = std::sync::Mutex::new(Vec::new());
        me.for_each_thread("test", |tid| {
            seen.lock().unwrap().push(tid.as_raw_nonzero().get());
            Ok(())
        })
        .unwrap();
        let mut seen = seen.into_inner().unwrap();
        let count = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert!(count >= 2 && seen.len() == count, "each thread once");
        drop(stop);
        let _ = thread.join();
    }

    #[test]
    fn nice_limits() {
        let line = |soft| format!("Limit  Soft  Hard\nMax nice priority         {soft}   0   \n");
        assert_eq!(nice_limit(&line("0")), Some(20));
        assert_eq!(nice_limit(&line("30")), Some(-10));
        assert_eq!(nice_limit(&line("unlimited")), Some(-20));
        assert_eq!(nice_limit("Max open files 1 1\n"), None);
    }

    #[test]
    fn ancestors_start_with_the_parent() {
        let found = own_ancestors();
        assert_eq!(found[0], std::os::unix::process::parent_id());
        assert!(!found.contains(&std::process::id()));
    }
}
