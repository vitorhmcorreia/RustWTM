//! Reading and parsing the files under `/proc`.

use std::fs::File;
use std::io::Read;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{Error, Result};

/// 100 ns units per clock tick. The kernel reports times to programs in
/// `USER_HZ`, which is 100 on every architecture Rust's std supports.
pub const TICK: u64 = 100_000;

/// 100 ns intervals between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_OFFSET: i64 = 116_444_736_000_000_000;

/// Reads `path` into `buf`, replacing its contents.
pub fn read_into(path: &str, buf: &mut Vec<u8>) -> Result<()> {
    buf.clear();
    File::open(path)
        .and_then(|mut f| f.read_to_end(buf))
        .map(drop)
        .map_err(|source| Error::Io {
            path: path.to_owned(),
            source,
        })
}

pub fn read(path: &str) -> Result<String> {
    let mut buf = Vec::new();
    read_into(path, &mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn malformed(path: &str) -> Error {
    Error::Malformed {
        path: path.to_owned(),
    }
}

/// `bytes` as text that is safe to print: any program may put escape
/// sequences in its own name and arguments, which a terminal would obey.
pub fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The PIDs in `/proc` now, in the order the kernel lists them.
pub fn pids() -> Result<Vec<u32>> {
    let entries = std::fs::read_dir("/proc").map_err(|source| Error::Io {
        path: "/proc".into(),
        source,
    })?;
    Ok(entries
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect())
}

/// The fields of `/proc/<pid>/stat` used here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    /// At most 15 bytes: the kernel cuts longer names.
    pub comm: Vec<u8>,
    pub state: u8,
    pub parent_pid: u32,
    pub session: u32,
    pub page_faults: u64,
    /// Clock ticks.
    pub user: u64,
    pub system: u64,
    pub priority: i32,
    pub nice: i32,
    pub threads: u32,
    /// Clock ticks after boot.
    pub start: u64,
    pub virtual_size: u64,
}

impl Stat {
    pub fn read(pid: u32, buf: &mut Vec<u8>) -> Result<Self> {
        let path = format!("/proc/{pid}/stat");
        read_into(&path, buf)?;
        Self::parse(buf).ok_or_else(|| malformed(&path))
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        // The name is in parentheses and may itself contain spaces and
        // parentheses: it ends at the last one.
        let open = bytes.iter().position(|b| *b == b'(')?;
        let close = bytes.iter().rposition(|b| *b == b')')?;
        let comm = bytes.get(open + 1..close)?.to_vec();
        let rest = std::str::from_utf8(bytes.get(close + 1..)?).ok()?;
        // proc(5) numbers the fields from 1; the state is field 3.
        let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
        let field = |n: usize| fields.get(n - 3).copied();
        let number = |n: usize| field(n)?.parse::<u64>().ok();
        let signed = |n: usize| field(n)?.parse::<i64>().ok();
        Some(Self {
            comm,
            state: *field(3)?.as_bytes().first()?,
            // Both are 0 for a process without a parent or session here.
            parent_pid: u32::try_from(signed(4)?).unwrap_or(0),
            session: u32::try_from(signed(6)?).unwrap_or(0),
            page_faults: number(10)?.wrapping_add(number(12)?),
            user: number(14)?,
            system: number(15)?,
            priority: signed(18)? as i32,
            nice: signed(19)? as i32,
            threads: number(20)? as u32,
            start: number(22)?,
            virtual_size: number(23)?,
        })
    }

    /// The start as a FILETIME, the unit the callers identify processes by.
    pub fn create_time(&self) -> i64 {
        filetime(boot_time(), self.start)
    }
}

/// When this system booted, in 100 ns units since 1970.
///
/// Read once: the answer moves a little whenever the clock is adjusted, and
/// a process must keep the same creation time as long as it is watched.
fn boot_time() -> i64 {
    static BOOT: OnceLock<i64> = OnceLock::new();
    *BOOT.get_or_init(|| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| (d.as_nanos() / 100) as i64);
        let up = read("/proc/uptime")
            .ok()
            .and_then(|t| parse_uptime(&t))
            .unwrap_or(0);
        // Both the uptime and the start times are cut to whole ticks; one
        // tick earlier, no process seems to start later than it did.
        now - up - TICK as i64
    })
}

/// The first figure of `/proc/uptime` in 100 ns units.
fn parse_uptime(text: &str) -> Option<i64> {
    let secs: f64 = text.split_ascii_whitespace().next()?.parse().ok()?;
    (secs.is_finite() && secs >= 0.0).then_some((secs * 1e7) as i64)
}

fn filetime(boot: i64, start_ticks: u64) -> i64 {
    i64::try_from(start_ticks.saturating_mul(TICK))
        .unwrap_or(i64::MAX)
        .saturating_add(boot)
        .saturating_add(FILETIME_UNIX_OFFSET)
}

/// The value of `key` (without its colon) in a `key: value` file such as
/// `/proc/<pid>/status`.
pub fn value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(str::trim)
}

/// The value of `key`, given in kB, in bytes.
pub fn kilobytes(text: &str, key: &str) -> Option<u64> {
    let n: u64 = value(text, key)?
        .split_ascii_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some(n.saturating_mul(1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_is_parsed_around_an_awkward_name() {
        let line = b"4242 (a) b (c) S 1 4242 4000 0 -1 4194560 700 9 3 0 250 50 0 0 20 -5 7 0 \
            12345 8192000 300 18446744073709551615 1 1 0\n";
        let s = Stat::parse(line).unwrap();
        assert_eq!(s.comm, b"a) b (c");
        assert_eq!((s.state, s.parent_pid, s.session), (b'S', 1, 4000));
        assert_eq!(s.page_faults, 703);
        assert_eq!((s.user, s.system), (250, 50));
        assert_eq!((s.priority, s.nice, s.threads), (20, -5, 7));
        assert_eq!((s.start, s.virtual_size), (12345, 8_192_000));
        assert!(Stat::parse(b"").is_none());
        assert!(Stat::parse(b"1 (x) S 1").is_none(), "cut short");
        assert!(Stat::parse(b")(").is_none(), "brackets the wrong way round");
    }

    #[test]
    fn key_value_files() {
        let text = "Name:\tcat\nUid:\t1000\t1000\t1000\t1000\nVmHWM:\t    2048 kB\nVmH:\t1 kB\n";
        assert_eq!(value(text, "Name"), Some("cat"));
        assert_eq!(kilobytes(text, "VmHWM"), Some(2 << 20));
        assert_eq!(kilobytes(text, "VmSwap"), None);
        assert_eq!(kilobytes(text, "Name"), None);
    }

    #[test]
    fn times_convert_without_overflow() {
        assert_eq!(parse_uptime("12.34 99.00\n"), Some(123_400_000));
        assert_eq!(parse_uptime(""), None);
        assert_eq!(parse_uptime("nan"), None);
        assert_eq!(filetime(0, 0), FILETIME_UNIX_OFFSET);
        assert_eq!(filetime(5, 2), FILETIME_UNIX_OFFSET + 200_005);
        assert_eq!(filetime(0, u64::MAX), i64::MAX);
    }

    #[test]
    fn control_characters_never_reach_the_terminal() {
        assert_eq!(printable(b"a\x1b[2Jb\nc"), "a [2Jb c");
        assert_eq!(printable("çizim".as_bytes()), "çizim");
        assert_eq!(printable(b"\xff"), "\u{fffd}");
    }

    #[test]
    fn this_process_started_before_now() {
        let mut buf = Vec::new();
        let s = Stat::read(std::process::id(), &mut buf).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i64
            / 100;
        let started = s.create_time() - FILETIME_UNIX_OFFSET;
        assert!(started <= now, "{started} {now}");
        assert!(now - started < 600 * 10_000_000, "within ten minutes");
        assert!(pids().unwrap().contains(&std::process::id()));
        let gone = Stat::read(u32::MAX, &mut buf).unwrap_err();
        assert!(gone.is_not_found(), "{gone}");
    }
}
