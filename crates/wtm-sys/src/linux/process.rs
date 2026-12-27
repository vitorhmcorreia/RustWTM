//! System-wide process enumeration from `/proc`.

use super::Result;
use super::procfs::{self, Stat, TICK};

/// One process as reported by the kernel, with the fields of the Windows
/// snapshot. Times are in 100 ns units.
#[derive(Debug, Clone)]
pub struct RawProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    /// FILETIME (100 ns intervals since 1601-01-01 UTC).
    pub create_time: i64,
    pub user_time: u64,
    pub kernel_time: u64,
    /// Not measured on Linux; always 0.
    pub cycle_time: u64,
    pub base_priority: i32,
    pub session_id: u32,
    pub thread_count: u32,
    /// Open file descriptors.
    pub handle_count: u32,
    /// Resident memory, shared pages included (RSS).
    pub working_set: u64,
    /// Resident memory no file backs: heap, stacks (`RssAnon`).
    pub private_working_set: u64,
    /// The same with what is swapped out.
    pub private_bytes: u64,
    pub virtual_size: u64,
    pub page_faults: u32,
    pub peak_working_set: u64,
    /// Windows kernel pools; always 0.
    pub paged_pool: u64,
    pub nonpaged_pool: u64,
    /// What reached storage, not the page cache; 0 (with `io_reads` and
    /// `io_writes`) when the process is another user's.
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub io_other_bytes: u64,
    /// Read and write system calls since the process started.
    pub io_reads: u64,
    pub io_writes: u64,
    pub io_other: u64,
    /// Stopped by a signal (SIGSTOP, Ctrl+Z).
    pub suspended: bool,
}

/// Takes process snapshots, reusing its buffer between calls.
#[derive(Debug, Default)]
pub struct ProcessSnapshotter {
    buf: Vec<u8>,
    /// Processes in the previous snapshot, to size the next one's vector.
    last_count: usize,
}

impl ProcessSnapshotter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&mut self) -> Result<Vec<RawProcess>> {
        let out = Vec::with_capacity(self.last_count + 32);
        self.collect(out, |_, _| true)
    }

    /// Like [`snapshot`](Self::snapshot), but reads further only the
    /// processes `keep` accepts, given each one's PID and creation time.
    pub fn snapshot_where(
        &mut self,
        keep: impl FnMut(u32, i64) -> bool,
    ) -> Result<Vec<RawProcess>> {
        self.collect(Vec::new(), keep)
    }

    fn collect(
        &mut self,
        mut out: Vec<RawProcess>,
        mut keep: impl FnMut(u32, i64) -> bool,
    ) -> Result<Vec<RawProcess>> {
        let pids = procfs::pids()?;
        self.last_count = pids.len();
        for pid in pids {
            // A process that ends meanwhile is no error: it is left out.
            let Ok(stat) = Stat::read(pid, &mut self.buf) else {
                continue;
            };
            if keep(pid, stat.create_time()) {
                out.push(self.raw(pid, stat));
            }
        }
        Ok(out)
    }

    fn raw(&mut self, pid: u32, stat: Stat) -> RawProcess {
        let memory = self.text(pid, "status", Memory::parse);
        let io = self.text(pid, "io", Io::parse);
        RawProcess {
            pid,
            parent_pid: stat.parent_pid,
            name: self.name(pid, &stat.comm),
            create_time: stat.create_time(),
            user_time: stat.user.saturating_mul(TICK),
            kernel_time: stat.system.saturating_mul(TICK),
            cycle_time: 0,
            base_priority: stat.priority,
            session_id: stat.session,
            thread_count: stat.threads,
            handle_count: open_files(pid),
            working_set: memory.resident,
            private_working_set: memory.anonymous,
            private_bytes: memory.anonymous.saturating_add(memory.swapped),
            virtual_size: stat.virtual_size,
            page_faults: stat.page_faults as u32,
            peak_working_set: memory.peak.max(memory.resident),
            paged_pool: 0,
            nonpaged_pool: 0,
            io_read_bytes: io.read_bytes,
            io_write_bytes: io.write_bytes,
            io_other_bytes: 0,
            io_reads: io.reads,
            io_writes: io.writes,
            io_other: 0,
            suspended: stat.state == b'T',
        }
    }

    /// `/proc/<pid>/<file>` parsed, or the default when it is not readable.
    fn text<T: Default>(&mut self, pid: u32, file: &str, parse: impl Fn(&str) -> T) -> T {
        match procfs::read_into(&format!("/proc/{pid}/{file}"), &mut self.buf) {
            Ok(()) => parse(&String::from_utf8_lossy(&self.buf)),
            Err(_) => T::default(),
        }
    }

    /// The program's name. The kernel keeps 15 bytes of it; the rest comes
    /// from the command line or the executable when they continue it.
    fn name(&mut self, pid: u32, comm: &[u8]) -> String {
        const CUT: usize = 15;
        if comm.len() >= CUT {
            if procfs::read_into(&format!("/proc/{pid}/cmdline"), &mut self.buf).is_ok()
                && let Some(full) = longer_name(comm, &self.buf)
            {
                return procfs::printable(full);
            }
            if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe"))
                && let Some(full) = longer_name(comm, exe.as_os_str().as_encoded_bytes())
            {
                return procfs::printable(full);
            }
        }
        procfs::printable(comm)
    }
}

/// The file name in `command` (its first argument) if `comm` is its start.
fn longer_name<'a>(comm: &[u8], command: &'a [u8]) -> Option<&'a [u8]> {
    let first = command.split(|b| *b == 0).next()?;
    let name = first.rsplit(|b| *b == b'/').next()?;
    if !name.starts_with(comm) {
        return None;
    }
    // Programs that rewrite their command line put it all in one string.
    let end = name[comm.len()..]
        .iter()
        .position(|b| *b == b' ' || *b == b':')
        .map_or(name.len(), |i| comm.len() + i);
    Some(&name[..end])
}

/// Open file descriptors of `pid`; 0 when they cannot be counted.
fn open_files(pid: u32) -> u32 {
    let path = format!("/proc/{pid}/fd");
    // Since Linux 6.2 the directory's size is the count, for any user's
    // process. Before that it is 0, and only one's own can be listed.
    match std::fs::metadata(&path).map(|m| m.len()) {
        Ok(0) | Err(_) => std::fs::read_dir(&path).map_or(0, |d| d.count() as u32),
        Ok(n) => u32::try_from(n).unwrap_or(u32::MAX),
    }
}

/// Memory figures of `/proc/<pid>/status`, in bytes; zero for kernel
/// threads, which have none.
#[derive(Debug, Default, PartialEq, Eq)]
struct Memory {
    resident: u64,
    anonymous: u64,
    swapped: u64,
    peak: u64,
}

impl Memory {
    fn parse(text: &str) -> Self {
        let kb = |key| procfs::kilobytes(text, key).unwrap_or(0);
        Self {
            resident: kb("VmRSS"),
            anonymous: kb("RssAnon"),
            swapped: kb("VmSwap"),
            peak: kb("VmHWM"),
        }
    }
}

/// `/proc/<pid>/io`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Io {
    reads: u64,
    writes: u64,
    read_bytes: u64,
    write_bytes: u64,
}

impl Io {
    fn parse(text: &str) -> Self {
        let n = |key| {
            procfs::value(text, key)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        Self {
            reads: n("syscr"),
            writes: n("syscw"),
            read_bytes: n("read_bytes"),
            write_bytes: n("write_bytes"),
        }
    }
}

/// Says whether a process may have started since the last call. Linux has
/// no cheaper list to ask first, so the answer is always yes.
#[derive(Debug, Default)]
pub struct StartProbe;

impl StartProbe {
    pub fn started(&mut self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_names_are_completed_only_by_what_continues_them() {
        let comm = b"gnome-terminal-";
        let full = |command: &[u8]| {
            longer_name(comm, command).map(|n| String::from_utf8_lossy(n).into_owned())
        };
        assert_eq!(
            full(b"/usr/libexec/gnome-terminal-server\0--x\0").as_deref(),
            Some("gnome-terminal-server")
        );
        assert_eq!(
            full(b"gnome-terminal-server --type=a b").as_deref(),
            Some("gnome-terminal-server")
        );
        assert_eq!(full(b"/usr/bin/python3\0gnome-terminal-server\0"), None);
        assert_eq!(full(b""), None);
    }

    #[test]
    fn memory_and_io_files() {
        let m = Memory::parse(
            "VmHWM:\t 40 kB\nVmRSS:\t 30 kB\nRssAnon:\t 20 kB\nRssFile:\t 10 kB\nVmSwap:\t 5 kB\n",
        );
        assert_eq!(
            m,
            Memory {
                resident: 30 << 10,
                anonymous: 20 << 10,
                swapped: 5 << 10,
                peak: 40 << 10
            }
        );
        assert_eq!(Memory::parse("Name:\tkthreadd\n"), Memory::default());
        let io = Io::parse(
            "rchar: 9\nwchar: 8\nsyscr: 7\nsyscw: 6\nread_bytes: 4096\nwrite_bytes: 512\n\
             cancelled_write_bytes: 1\n",
        );
        assert_eq!(
            (io.reads, io.writes, io.read_bytes, io.write_bytes),
            (7, 6, 4096, 512)
        );
    }

    #[test]
    fn finds_this_process_with_its_figures() {
        let me = std::process::id();
        let all = ProcessSnapshotter::new().snapshot().unwrap();
        let p = all.iter().find(|p| p.pid == me).unwrap();
        assert!(p.working_set >= p.private_working_set && p.private_working_set > 0);
        assert!(p.peak_working_set >= p.working_set);
        assert!(p.thread_count >= 1 && p.handle_count >= 3, "{p:?}");
        assert!(p.io_reads > 0 && !p.suspended);
        let exe = std::env::current_exe().unwrap();
        assert_eq!(p.name, exe.file_name().unwrap().to_str().unwrap());
        // Only what is asked for is read.
        let mine = ProcessSnapshotter::new()
            .snapshot_where(|pid, created| pid == me && created == p.create_time)
            .unwrap();
        assert_eq!(mine.len(), 1);
    }

    #[test]
    fn a_stopped_process_is_suspended() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "kill -STOP $$; exit 0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut snapshotter = ProcessSnapshotter::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stopped = false;
        while !stopped && std::time::Instant::now() < deadline {
            stopped = snapshotter
                .snapshot_where(|p, _| p == pid)
                .unwrap()
                .iter()
                .any(|p| p.suspended);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(stopped);
    }
}
