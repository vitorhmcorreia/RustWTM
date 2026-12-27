//! What `/proc` tells about one process beyond the snapshot.

use super::procfs::{self, Stat};
use super::{Error, Result};

/// Details of a process. `None` where this user may not read them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inspected {
    pub path: Option<String>,
    pub command_line: Option<String>,
    /// The account's name, or its number when `/etc/passwd` has none.
    pub user: Option<String>,
    /// -20 (first) to 19 (last).
    pub nice: i32,
    /// The processors it may use, such as `0-7,12`.
    pub cpus: Option<String>,
    /// Its control group, which names the systemd unit or container.
    pub cgroup: Option<String>,
    pub state: &'static str,
    /// Part of the kernel, not a program.
    pub kernel_thread: bool,
}

/// Reads the details of `pid`, provided it is still the process created at
/// `create_time` (0 skips that check).
pub fn inspect(pid: u32, create_time: i64) -> Result<Inspected> {
    let mut buf = Vec::new();
    let stat = verified(pid, create_time, &mut buf)?;
    let status = procfs::read(&format!("/proc/{pid}/status"))?;
    let kernel_thread = pid == KTHREADD || stat.parent_pid == KTHREADD;
    let details = Inspected {
        path: std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| procfs::printable(p.as_os_str().as_encoded_bytes())),
        command_line: read_command_line(pid).ok().flatten(),
        user: procfs::value(&status, "Uid")
            .and_then(|v| v.split_ascii_whitespace().next()?.parse().ok())
            .map(user_name),
        nice: stat.nice,
        cpus: procfs::value(&status, "Cpus_allowed_list").map(str::to_owned),
        cgroup: procfs::read(&format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|t| cgroup(&t)),
        state: state(stat.state),
        kernel_thread,
    };
    // Still the same one: then all of the above was read from it.
    let after = Stat::read(pid, &mut buf)?;
    if after.start != stat.start {
        return Err(Error::Reused { pid });
    }
    Ok(details)
}

/// The command line of `pid` if it is still the process created at
/// `create_time`; `None` for one without (kernel threads, zombies).
pub fn command_line(pid: u32, create_time: i64) -> Result<Option<String>> {
    let text = read_command_line(pid)?;
    verified(pid, create_time, &mut Vec::new())?;
    Ok(text)
}

/// Whether this program may read every user's processes in full (I/O
/// counters, open sockets), as root can.
pub fn reads_all_users() -> bool {
    std::fs::File::open("/proc/1/io").is_ok_and(|mut f| {
        // The rights are checked when reading.
        std::io::Read::read(&mut f, &mut [0; 1]).is_ok()
    })
}

/// Whether this program may read the I/O counters of `pid`.
pub fn reads_io(pid: u32) -> bool {
    procfs::read(&format!("/proc/{pid}/io")).is_ok()
}

/// Whether the open files of `pid` can be counted: Linux tells the number
/// since 6.2; before, only one's own processes can be listed.
pub fn counts_open_files(pid: u32) -> bool {
    std::fs::metadata("/proc/self/fd").is_ok_and(|m| m.len() > 0)
        || std::fs::read_dir(format!("/proc/{pid}/fd")).is_ok()
}

/// The parent of all kernel threads.
pub(super) const KTHREADD: u32 = 2;

/// The program file of `pid`; `None` for a kernel thread, or one that may
/// not be asked.
pub fn path(pid: u32, create_time: i64) -> Result<Option<String>> {
    verified(pid, create_time, &mut Vec::new())?;
    let path = std::fs::read_link(format!("/proc/{pid}/exe"));
    Ok(path.ok().map(|p| p.to_string_lossy().into_owned()))
}

fn verified(pid: u32, create_time: i64, buf: &mut Vec<u8>) -> Result<Stat> {
    let stat = Stat::read(pid, buf)?;
    if create_time != 0 && stat.create_time() != create_time {
        return Err(Error::Reused { pid });
    }
    Ok(stat)
}

fn read_command_line(pid: u32) -> Result<Option<String>> {
    let mut buf = Vec::new();
    procfs::read_into(&format!("/proc/{pid}/cmdline"), &mut buf)?;
    Ok(join(&buf))
}

/// NUL-separated arguments as one line, quoted where they need it to be told
/// apart. A program that rewrote its command line has only one, shown as is.
fn join(raw: &[u8]) -> Option<String> {
    let end = raw.iter().rposition(|b| *b != 0)? + 1;
    let args: Vec<String> = raw[..end]
        .split(|b| *b == 0)
        .map(procfs::printable)
        .collect();
    if let [only] = args.as_slice() {
        return Some(only.trim_end().to_owned());
    }
    let quoted: Vec<String> = args
        .into_iter()
        .map(|a| {
            if a.is_empty() || a.contains([' ', '\'', '"']) {
                format!("'{}'", a.replace('\'', r"'\''"))
            } else {
                a
            }
        })
        .collect();
    Some(quoted.join(" "))
}

/// The unified (v2) group, else the first one named by a v1 hierarchy.
fn cgroup(text: &str) -> Option<String> {
    let path = |l: &str| l.splitn(3, ':').nth(2).map(str::to_owned);
    text.lines()
        .find(|l| l.starts_with("0::"))
        .and_then(path)
        .filter(|p| p != "/")
        .or_else(|| text.lines().filter_map(path).find(|p| p != "/"))
        .map(|p| procfs::printable(p.as_bytes()))
}

fn state(code: u8) -> &'static str {
    match code {
        b'R' => "running",
        b'S' => "sleeping",
        b'D' => "waiting for a device or storage",
        b'T' => "stopped",
        b't' => "stopped by a debugger",
        b'Z' => "ended, not yet collected by its parent",
        b'I' => "idle",
        b'X' => "ended",
        _ => "unknown",
    }
}

fn user_name(uid: u32) -> String {
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|text| name_in(&text, uid))
        .unwrap_or_else(|| uid.to_string())
}

fn name_in(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|l| {
        let mut fields = l.split(':');
        let name = fields.next()?;
        (fields.nth(1)?.parse() == Ok(uid)).then(|| name.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_keep_their_arguments_apart() {
        let j = |raw: &[u8]| join(raw);
        assert_eq!(j(b"sleep\x0060\0").as_deref(), Some("sleep 60"));
        assert_eq!(
            j(b"sh\0-c\0echo it's\nme\0\0").as_deref(),
            Some(r"sh -c 'echo it'\''s me'")
        );
        assert_eq!(j(b"a\0\0b\0").as_deref(), Some("a '' b"));
        assert_eq!(
            j(b"nginx: worker process\0\0\0").as_deref(),
            Some("nginx: worker process")
        );
        assert_eq!(j(b""), None);
        assert_eq!(j(b"\0\0"), None);
    }

    #[test]
    fn groups_and_accounts() {
        assert_eq!(
            cgroup("0::/system.slice/ssh.service\n").as_deref(),
            Some("/system.slice/ssh.service")
        );
        assert_eq!(
            cgroup("12:pids:/docker/ab\n1:name=systemd:/\n0::/\n").as_deref(),
            Some("/docker/ab")
        );
        assert_eq!(cgroup("0::/\n"), None);
        let passwd = "root:x:0:0:root:/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/sh\n";
        assert_eq!(name_in(passwd, 1000).as_deref(), Some("ana"));
        assert_eq!(name_in(passwd, 7), None);
    }

    #[test]
    fn inspects_this_process_and_refuses_another_start() {
        let me = std::process::id();
        let created = Stat::read(me, &mut Vec::new()).unwrap().create_time();
        let d = inspect(me, created).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(d.path.as_deref(), exe.to_str());
        assert!(d.command_line.is_some() && d.user.is_some() && d.cpus.is_some());
        assert!(!d.kernel_thread);
        assert!(command_line(me, created).unwrap().is_some());
        assert!(matches!(
            inspect(me, created + 1),
            Err(Error::Reused { .. })
        ));
        assert!(inspect(u32::MAX, 0).unwrap_err().is_not_found());
    }
}
