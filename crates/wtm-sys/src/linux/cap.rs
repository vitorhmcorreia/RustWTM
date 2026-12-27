//! A CPU cap on one running process, set where the process already is.
//!
//! The cap is a *threaded* control group inside the group of the process's
//! own systemd unit. Moving the process anywhere else would take it out of
//! its unit: stopping the unit would leave it running, and the unit's own
//! limits and sandbox would no longer hold. A threaded group can sit beside
//! the unit's other processes, which no ordinary group can.
//!
//! systemd does not know about the group. It ends what is in it and removes
//! it with the unit, but whenever it goes over the unit's settings again
//! (`daemon-reload`, `set-property`) it switches the processor controller
//! off, and the cap with it. [`CpuCap::hold`] notices and puts it back.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::io::Errno;

use super::control::ProcessHandle;
use super::{Error, Result, procfs};

const ROOT: &str = "/sys/fs/cgroup";

/// Starts the name of every group made here.
const PREFIX: &str = "wtm-cap-";

/// The span a cap is counted over, in microseconds: the kernel's default.
const PERIOD: u32 = 100_000;

/// The least the kernel accepts, in microseconds per period.
const MIN_QUOTA: u32 = 1_000;

/// Whether [`CpuCap::hold`] had to act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// It was in force.
    Yes,
    /// It had been switched off and is in force again.
    Restored,
    /// The process is no longer in the group.
    Lost,
    /// The process has ended.
    Ended,
}

/// A group that caps one process and what that process starts.
#[derive(Debug)]
pub struct CpuCap {
    /// The group of the unit.
    unit: PathBuf,
    group: PathBuf,
    /// The contents of `cpu.max`.
    max: String,
}

impl CpuCap {
    /// Caps `process` at `percent` of the whole machine's `cpus` processors.
    pub fn new(process: &ProcessHandle, percent: f32, cpus: u32) -> Result<Self> {
        let pid = process.pid();
        let text = procfs::read(&format!("/proc/{pid}/cgroup"))?;
        let place = place(&text)?;
        if namespace(&format!("/proc/{pid}/ns/cgroup"))? != namespace("/proc/self/ns/cgroup")? {
            return Err(Error::Refused(CONTAINER));
        }
        let root = Path::new(ROOT);
        let unit = root.join(place);
        if delegated(&unit) {
            return Err(Error::Refused(DELEGATED));
        }
        check(&unit)?;
        let cap = Self::create(&unit, pid, percent, cpus)?;
        let moved = write(&cap.group.join("cgroup.procs"), &pid.to_string()).and_then(|()| {
            // There is no pidfd for this. That the process still lives
            // afterwards shows that its PID was its own all along.
            if process.wait_exit(Duration::ZERO)? {
                Err(Error::call("cgroup.procs", Errno::SRCH))
            } else {
                Ok(())
            }
        });
        if let Err(e) = moved {
            let _ = cap.lift();
            return Err(e);
        }
        Ok(cap)
    }

    /// Makes the group, still empty.
    fn create(unit: &Path, pid: u32, percent: f32, cpus: u32) -> Result<Self> {
        let cap = Self {
            unit: unit.to_owned(),
            group: unit.join(format!("{PREFIX}{pid}")),
            max: quota(percent, cpus),
        };
        match std::fs::create_dir(&cap.group) {
            // Left by a process that had this PID before.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            r => r.map_err(|e| failed(&cap.group, e))?,
        }
        let made = write(&cap.group.join("cgroup.type"), "threaded").and_then(|()| cap.write_max());
        if let Err(e) = made {
            let _ = cap.lift();
            return Err(e);
        }
        Ok(cap)
    }

    fn write_max(&self) -> Result<()> {
        // systemd takes the controller from the slices above as well, where
        // no other unit needs it.
        enable_cpu(Path::new(ROOT), &self.unit)?;
        write(&self.unit.join("cgroup.subtree_control"), "+cpu")?;
        write(&self.group.join("cpu.max"), &self.max)
    }

    /// Changes the cap to `percent` of `cpus` processors.
    pub fn set(&mut self, percent: f32, cpus: u32) -> Result<()> {
        let before = std::mem::replace(&mut self.max, quota(percent, cpus));
        self.write_max().inspect_err(|_| self.max = before)
    }

    /// Checks that `pid` is still in the group and the cap in force, and
    /// puts the cap back where systemd switched it off.
    pub fn hold(&self, pid: u32) -> Result<Held> {
        let inside = || match procfs::read(&format!("/proc/{pid}/cgroup")) {
            Ok(text) => Ok(place(&text).is_ok_and(|p| Path::new(ROOT).join(p) == self.group)),
            Err(e) => Err(e),
        };
        let gone = |e: Error| {
            if e.is_not_found() {
                Ok(Held::Ended)
            } else {
                Err(e)
            }
        };
        match inside() {
            Ok(true) => {}
            Ok(false) => return Ok(Held::Lost),
            Err(e) => return gone(e),
        }
        // A file missing in the group is no sign that the process ended:
        // that is only so when the process itself is no longer found.
        self.restore().or_else(|e| match inside() {
            Ok(_) => Err(e),
            Err(now) => gone(now),
        })
    }

    fn restore(&self) -> Result<Held> {
        if read(&self.group.join("cpu.max")).is_ok_and(|now| now.trim() == self.max) {
            return Ok(Held::Yes);
        }
        self.write_max().map(|()| Held::Restored)
    }

    /// Takes the cap off everything in the group and removes it.
    pub fn lift(&self) -> Result<()> {
        lift(&self.unit, &self.group)
    }
}

const CONTAINER: &str = "it runs in a container, whose engine manages its CPU \
     (for Docker: `docker update --cpus`)";
const DELEGATED: &str = "its systemd unit manages its own control groups";
const SHARED: &str = "it shares the CPU cap of the program that started it; change that one";

/// The control group in the contents of `/proc/<pid>/cgroup`, relative to
/// the root.
fn place(text: &str) -> Result<&str> {
    let place = text
        .lines()
        .find_map(|l| l.strip_prefix("0::/"))
        .ok_or(Error::Unsupported("a CPU cap without control groups v2"))?;
    // A group of its own is gone when "(deleted)" follows its name; "/.."
    // starts the path of one outside this namespace.
    if place.is_empty() || place.ends_with(" (deleted)") || place.split('/').any(|p| p == "..") {
        return Err(Error::Refused("it is in no systemd unit"));
    }
    Ok(place)
}

fn namespace(path: &str) -> Result<PathBuf> {
    std::fs::read_link(path).map_err(|e| failed(Path::new(path), e))
}

/// systemd marks the groups of units with `Delegate=`, which container
/// engines set too. Before 251 it set only the `trusted` mark, which takes
/// `CAP_SYS_ADMIN` to read: more than the service has.
fn delegated(unit: &Path) -> bool {
    let mut value = [0u8; 8];
    ["user.delegate", "trusted.delegate"].iter().any(|name| {
        rustix::fs::getxattr(unit, *name, &mut value[..]).is_ok_and(|n| value[..n] == *b"1")
    })
}

/// Refuses a group that a threaded one inside would get in the way of.
fn check(unit: &Path) -> Result<()> {
    if is_cap(unit) {
        return Err(Error::Refused(SHARED));
    }
    let kind = read(&unit.join("cgroup.type"))?;
    if !matches!(kind.trim(), "domain" | "domain threaded")
        || !groups(unit)?.iter().all(|g| is_cap(g))
    {
        return Err(Error::Refused(DELEGATED));
    }
    Ok(())
}

/// Whether `group` was made here. The owner tells it from one that a user
/// gave such a name in a group of their own.
fn is_cap(group: &Path) -> bool {
    let named = group
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix(PREFIX))
        .is_some_and(|pid| pid.parse::<u32>().is_ok());
    let own = rustix::process::geteuid().as_raw();
    named && std::fs::metadata(group).is_ok_and(|m| m.uid() == own)
}

/// The groups directly inside `group`.
fn groups(group: &Path) -> Result<Vec<PathBuf>> {
    let entries = std::fs::read_dir(group).map_err(|e| failed(group, e))?;
    Ok(entries
        .filter_map(io::Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect())
}

/// Makes the processor controller available in `unit`. systemd switches it
/// on only where some unit has a setting for it. It then stays on: every
/// unit counts the same, as with systemd's own `CPUWeight=`.
fn enable_cpu(root: &Path, unit: &Path) -> Result<()> {
    let mut above: Vec<&Path> = unit
        .ancestors()
        .skip(1)
        .take_while(|p| p.starts_with(root))
        .collect();
    above.reverse();
    for group in above {
        let control = group.join("cgroup.subtree_control");
        if !read(&control)?.split_whitespace().any(|c| c == "cpu") {
            write(&control, "+cpu")?;
        }
    }
    Ok(())
}

/// `percent` of `cpus` processors, as `cpu.max` has it.
fn quota(percent: f32, cpus: u32) -> String {
    let quota = f64::from(percent) / 100.0 * f64::from(cpus) * f64::from(PERIOD);
    // `as` turns what is no number into 0, and so into the least there is.
    format!("{} {PERIOD}", (quota.round() as u32).max(MIN_QUOTA))
}

/// A program that starts others faster than this is not caught up with.
const MAX_PASSES: usize = 10;

fn lift(unit: &Path, group: &Path) -> Result<()> {
    let home = unit.join("cgroup.procs");
    for _ in 0..MAX_PASSES {
        // A threaded group lists threads; writing one moves its process.
        let threads = match read(&group.join("cgroup.threads")) {
            Err(e) if e.is_not_found() => break,
            r => r?,
        };
        if threads.trim().is_empty() {
            break;
        }
        for thread in threads.lines() {
            match write(&home, thread) {
                Err(e) if !e.is_not_found() => return Err(e),
                _ => {}
            }
        }
    }
    match std::fs::remove_dir(group) {
        // Gone with its unit.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        r => r.map_err(|e| failed(group, e))?,
    }
    // The unit is again as systemd set it up once the last cap is gone.
    if groups(unit).is_ok_and(|g| g.is_empty()) {
        let _ = write(&unit.join("cgroup.subtree_control"), "-cpu");
    }
    Ok(())
}

/// Lifts every cap a run that ended abruptly left; returns how many, and
/// what could not be lifted.
pub fn lift_leftovers() -> (usize, Vec<Error>) {
    lift_leftovers_in(Path::new(ROOT))
}

fn lift_leftovers_in(root: &Path) -> (usize, Vec<Error>) {
    let (mut lifted, mut errors) = (0, Vec::new());
    let mut open = vec![root.to_owned()];
    while let Some(group) = open.pop() {
        // One that has gone meanwhile holds nothing.
        for inner in groups(&group).unwrap_or_default() {
            if !is_cap(&inner) {
                open.push(inner);
                continue;
            }
            match lift(&group, &inner) {
                Ok(()) => lifted += 1,
                Err(e) => errors.push(e),
            }
        }
    }
    (lifted, errors)
}

fn failed(path: &Path, source: io::Error) -> Error {
    Error::Io {
        path: path.display().to_string(),
        source,
    }
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| failed(path, e))
}

/// Writes to a file the kernel made; a missing one is an error, not created.
fn write(path: &Path, text: &str) -> Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut f| io::Write::write_all(&mut f, text.as_bytes()))
        .map_err(|e| failed(path, e))
}

#[cfg(test)]
#[path = "cap_tests.rs"]
mod tests;
