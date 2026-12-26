//! System-wide CPU, memory and network counters.

use std::path::Path;

use super::Result;
use super::procfs::{self, TICK};

/// Cumulative system CPU times in 100 ns units. `kernel` includes `idle`,
/// as Windows counts it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimes {
    /// Idle, waiting for storage included.
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
    /// Time in soft and hard interrupts.
    pub dpc: u64,
    pub interrupt: u64,
    /// Not reported per processor here; always 0.
    pub interrupts: u64,
}

const STAT: &str = "/proc/stat";

pub fn cpu_times() -> Result<CpuTimes> {
    let text = procfs::read(STAT)?;
    text.lines()
        .find_map(|l| parse_cpu(l.strip_prefix("cpu ")?))
        .ok_or_else(|| procfs::malformed(STAT))
}

/// Cumulative times of each logical processor that is online.
pub fn per_cpu_times() -> Result<Vec<CpuTimes>> {
    Ok(parse_cpus(&procfs::read(STAT)?))
}

fn parse_cpus(stat: &str) -> Vec<CpuTimes> {
    stat.lines()
        .filter_map(|l| {
            let (number, times) = l.strip_prefix("cpu")?.split_once(' ')?;
            number.parse::<u32>().ok()?;
            parse_cpu(times)
        })
        .collect()
}

/// `user nice system idle iowait irq softirq steal guest guest_nice`; the
/// guest times are already part of `user` and `nice`.
fn parse_cpu(times: &str) -> Option<CpuTimes> {
    let t: Vec<u64> = times
        .split_ascii_whitespace()
        .map(|n| n.parse::<u64>().map(|n| n.saturating_mul(TICK)))
        .collect::<std::result::Result<_, _>>()
        .ok()?;
    let at = |i: usize| t.get(i).copied().unwrap_or(0);
    (t.len() >= 4).then(|| {
        let idle = at(3) + at(4);
        CpuTimes {
            idle,
            // Stolen time was not available to this system: busy.
            kernel: at(2) + at(5) + at(6) + at(7) + idle,
            user: at(0) + at(1),
            dpc: at(6),
            interrupt: at(5),
            interrupts: 0,
        }
    })
}

/// Logical processors that are online.
pub fn logical_cpu_count() -> u32 {
    per_cpu_times().map_or(1, |c| c.len().max(1) as u32)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryStatus {
    pub load_percent: u32,
    pub total_phys: u64,
    /// What programs can still get without swapping (`MemAvailable`).
    pub avail_phys: u64,
    /// The kernel's commit accounting. By default Linux promises more than
    /// the limit, in which case nothing is left of it.
    pub commit_limit: u64,
    pub commit_avail: u64,
}

pub fn memory_status() -> Result<MemoryStatus> {
    const PATH: &str = "/proc/meminfo";
    parse_memory(&procfs::read(PATH)?).ok_or_else(|| procfs::malformed(PATH))
}

fn parse_memory(text: &str) -> Option<MemoryStatus> {
    let kb = |key| procfs::kilobytes(text, key);
    let total = kb("MemTotal").filter(|t| *t > 0)?;
    let avail = kb("MemAvailable").or_else(|| kb("MemFree"))?.min(total);
    let limit = kb("CommitLimit").unwrap_or(0);
    Some(MemoryStatus {
        load_percent: ((total - avail) as f64 / total as f64 * 100.0) as u32,
        total_phys: total,
        avail_phys: avail,
        commit_limit: limit,
        commit_avail: limit.saturating_sub(kb("Committed_AS").unwrap_or(0)),
    })
}

/// Bytes received and sent so far by a network adapter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetCounters {
    pub received: u64,
    pub sent: u64,
}

/// A network adapter that is up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetAdapter {
    /// The interface index: stable while the interface exists.
    pub luid: u64,
    /// The interface's name, such as "enp0s31f6".
    pub alias: String,
    /// The driver, such as "e1000e"; empty when unknown.
    pub description: String,
    /// IANA interface type: 6 Ethernet, 71 Wi-Fi, 1 other.
    pub if_type: u32,
    /// Link speed in bits per second; 0 when the driver does not tell.
    pub link_speed: u64,
    pub counters: NetCounters,
}

/// Most adapters reported; more are ignored.
const MAX_ADAPTERS: usize = 32;

/// Every physical adapter that is up, with its counters. Bridges, tunnels
/// and container links would count the same traffic again; they are used only
/// where nothing else exists, as inside a container.
pub fn net_adapters() -> Result<Vec<NetAdapter>> {
    adapters_in(Path::new("/sys/class/net"))
}

fn adapters_in(root: &Path) -> Result<Vec<NetAdapter>> {
    let entries = std::fs::read_dir(root).map_err(|source| super::Error::Io {
        path: root.display().to_string(),
        source,
    })?;
    let mut physical = Vec::new();
    let mut other = Vec::new();
    for dir in entries.flatten().map(|e| e.path()) {
        if text(&dir, "type").as_deref() == Some("772") {
            continue; // loopback
        }
        // Drivers that do not track the state say "unknown".
        if !matches!(text(&dir, "operstate").as_deref(), Some("up" | "unknown")) {
            continue;
        }
        let Some(adapter) = adapter(&dir) else {
            continue;
        };
        if dir.join("device").exists() {
            physical.push(adapter);
        } else {
            other.push(adapter);
        }
    }
    let mut found = if physical.is_empty() { other } else { physical };
    found.sort_by_key(|a| a.luid);
    found.truncate(MAX_ADAPTERS);
    Ok(found)
}

fn adapter(dir: &Path) -> Option<NetAdapter> {
    let number = |file: &str| text(dir, file)?.parse::<u64>().ok();
    Some(NetAdapter {
        luid: number("ifindex")?,
        alias: dir.file_name()?.to_string_lossy().into_owned(),
        description: std::fs::read_link(dir.join("device/driver"))
            .ok()
            .and_then(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
            .unwrap_or_default(),
        if_type: if dir.join("wireless").exists() || dir.join("phy80211").exists() {
            71
        } else if text(dir, "type").as_deref() == Some("1") {
            6
        } else {
            1
        },
        // Mbit/s; -1 or an error without a link speed.
        link_speed: number("speed").unwrap_or(0).saturating_mul(1_000_000),
        counters: NetCounters {
            received: number("statistics/rx_bytes")?,
            sent: number("statistics/tx_bytes")?,
        },
    })
}

fn text(dir: &Path, file: &str) -> Option<String> {
    Some(
        std::fs::read_to_string(dir.join(file))
            .ok()?
            .trim()
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processor_lines() {
        let stat = "cpu  10 2 5 100 20 1 3 4 6 0\ncpu0 10 2 5 100 20 1 3 4 6 0\n\
                    cpu2 1 0 1 8\nintr 5 1\ncpufreq 1 2 3 4\n";
        let cpus = parse_cpus(stat);
        assert_eq!(cpus.len(), 2, "offline cpu1 is not listed");
        assert_eq!(
            cpus[0],
            CpuTimes {
                idle: 120 * TICK,
                kernel: (5 + 1 + 3 + 4 + 120) * TICK,
                user: 12 * TICK,
                dpc: 3 * TICK,
                interrupt: TICK,
                interrupts: 0,
            }
        );
        assert_eq!(cpus[1].idle, 8 * TICK);
        assert!(parse_cpu("1 2 3").is_none());
        assert!(parse_cpu("1 2 3 x").is_none());
    }

    #[test]
    fn memory_lines() {
        let m = parse_memory(
            "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 250 kB\n\
             CommitLimit: 500 kB\nCommitted_AS: 900 kB\n",
        )
        .unwrap();
        assert_eq!((m.total_phys, m.avail_phys), (1000 << 10, 250 << 10));
        assert_eq!(m.load_percent, 75);
        assert_eq!((m.commit_limit, m.commit_avail), (500 << 10, 0));
        assert!(parse_memory("MemFree: 1 kB\n").is_none());
    }

    /// A made-up `/sys/class/net`.
    struct Tree(std::path::PathBuf);

    impl Tree {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("wtm-net-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn add(&self, name: &str, index: u32, kind: &str, state: &str, device: bool) {
            let dir = self.0.join(name);
            std::fs::create_dir_all(dir.join("statistics")).unwrap();
            for (file, value) in [
                ("ifindex", index.to_string()),
                ("type", kind.into()),
                ("operstate", state.into()),
                ("speed", "1000".into()),
                ("statistics/rx_bytes", "700".into()),
                ("statistics/tx_bytes", "30".into()),
            ] {
                std::fs::write(dir.join(file), value + "\n").unwrap();
            }
            if device {
                std::fs::create_dir_all(dir.join("device")).unwrap();
            }
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn virtual_adapters_count_only_without_physical_ones() {
        let t = Tree::new("mixed");
        t.add("lo", 1, "772", "unknown", false);
        t.add("docker0", 4, "1", "up", false);
        t.add("eth1", 3, "1", "down", true);
        t.add("eth0", 2, "1", "up", true);
        let found = adapters_in(&t.0).unwrap();
        assert_eq!(found.len(), 1);
        let eth = &found[0];
        assert_eq!((eth.alias.as_str(), eth.luid, eth.if_type), ("eth0", 2, 6));
        assert_eq!(eth.link_speed, 1_000_000_000);
        assert_eq!((eth.counters.received, eth.counters.sent), (700, 30));

        let t = Tree::new("container");
        t.add("lo", 1, "772", "unknown", false);
        t.add("eth0", 9, "1", "up", false);
        let found = adapters_in(&t.0).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].luid, 9);
    }

    #[test]
    fn counters_are_sane() {
        let t = cpu_times().unwrap();
        assert!(t.kernel >= t.idle && t.idle > 0);
        let m = memory_status().unwrap();
        assert!(m.total_phys > 0 && m.avail_phys <= m.total_phys);
        let cores = per_cpu_times().unwrap();
        assert_eq!(cores.len() as u32, logical_cpu_count());
        assert!(cores.iter().all(|c| c.kernel >= c.idle));
        let adapters = net_adapters().unwrap();
        assert!(adapters.iter().all(|a| a.luid > 0 && !a.alias.is_empty()));
    }
}
