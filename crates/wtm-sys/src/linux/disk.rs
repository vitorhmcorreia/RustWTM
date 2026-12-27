//! Activity of each physical disk from `/proc/diskstats`.

use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use super::{Result, procfs};

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DiskUsage {
    /// The device, e.g. `nvme0n1`.
    pub name: String,
    /// Share of the time the disk was busy, 0..=100.
    pub active_percent: f32,
    pub read_rate: f64,
    pub write_rate: f64,
    /// Average time one transfer took, in milliseconds.
    #[serde(default)]
    pub response_ms: f32,
    /// Average number of requests waiting or in service.
    #[serde(default)]
    pub queue_length: f32,
}

/// Counters of one disk since boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counters {
    transfers: u64,
    read_bytes: u64,
    write_bytes: u64,
    /// Milliseconds all transfers took together.
    transfer_ms: u64,
    busy_ms: u64,
    /// Milliseconds weighted with the requests in progress.
    queue_ms: u64,
}

/// The kernel counts in these, whatever the disk's own sector size.
const SECTOR: u64 = 512;

fn parse(line: &str) -> Option<(&str, Counters)> {
    let mut fields = line.split_ascii_whitespace().skip(2);
    let name = fields.next()?;
    let n: Vec<u64> = fields.map_while(|f| f.parse().ok()).collect();
    (n.len() >= 11).then(|| {
        (
            name,
            Counters {
                transfers: n[0].saturating_add(n[4]),
                read_bytes: n[2].saturating_mul(SECTOR),
                write_bytes: n[6].saturating_mul(SECTOR),
                transfer_ms: n[3].saturating_add(n[7]),
                busy_ms: n[9],
                queue_ms: n[10],
            },
        )
    })
}

/// What `name` did between two readings `ms` milliseconds apart.
fn usage(name: &str, a: Counters, b: Counters, ms: f64) -> DiskUsage {
    // A counter that went down belongs to a disk plugged in again.
    let moved = |a: u64, b: u64| b.saturating_sub(a) as f64;
    let transfers = moved(a.transfers, b.transfers);
    DiskUsage {
        name: name.to_owned(),
        active_percent: (moved(a.busy_ms, b.busy_ms) / ms * 100.0).clamp(0.0, 100.0) as f32,
        read_rate: moved(a.read_bytes, b.read_bytes) / ms * 1000.0,
        write_rate: moved(a.write_bytes, b.write_bytes) / ms * 1000.0,
        response_ms: if transfers > 0.0 {
            (moved(a.transfer_ms, b.transfer_ms) / transfers) as f32
        } else {
            0.0
        },
        queue_length: (moved(a.queue_ms, b.queue_ms) / ms) as f32,
    }
}

#[derive(Debug)]
pub struct DiskSampler {
    at: Instant,
    before: HashMap<String, Counters>,
}

/// The kernel updates the busy time in steps of some milliseconds: over a
/// shorter interval the figures would say nothing.
const SHORTEST_MS: f64 = 20.0;

impl DiskSampler {
    pub fn new() -> Result<Self> {
        Ok(Self {
            at: Instant::now(),
            before: read()?.into_iter().collect(),
        })
    }

    /// One entry per physical disk, by name. Partitions, loop devices, RAM
    /// disks and mapped volumes are left out: their transfers are already in
    /// the disk's own figures, or reach no disk.
    pub fn sample(&mut self) -> Result<Vec<DiskUsage>> {
        let now = read()?;
        let ms = self.at.elapsed().as_secs_f64() * 1000.0;
        let mut disks: Vec<DiskUsage> = now
            .iter()
            .map(|(name, counters)| match self.before.get(name) {
                Some(before) if ms >= SHORTEST_MS => usage(name, *before, *counters, ms),
                _ => DiskUsage {
                    name: name.clone(),
                    ..Default::default()
                },
            })
            .collect();
        disks.sort_by(|a, b| a.name.cmp(&b.name));
        self.at = Instant::now();
        self.before = now.into_iter().collect();
        Ok(disks)
    }
}

fn read() -> Result<Vec<(String, Counters)>> {
    let text = procfs::read("/proc/diskstats")?;
    Ok(text
        .lines()
        .filter_map(parse)
        .filter(|(name, _)| {
            // `/` in a device name is `!` there.
            let dir = Path::new("/sys/block").join(name.replace('/', "!"));
            dir.join("device").exists()
        })
        .map(|(name, counters)| (name.to_owned(), counters))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_between_two_readings() {
        let line = "259 0 nvme0n1 100 5 2000 40 50 5 1000 60 0 300 100 0 0 0 0 0 0";
        let (name, a) = parse(line).unwrap();
        assert_eq!(name, "nvme0n1");
        assert_eq!(a.transfers, 150);
        assert_eq!((a.read_bytes, a.write_bytes), (1_024_000, 512_000));
        assert_eq!((a.transfer_ms, a.busy_ms, a.queue_ms), (100, 300, 100));
        let b = Counters {
            transfers: a.transfers + 10,
            read_bytes: a.read_bytes + 4096,
            write_bytes: a.write_bytes,
            transfer_ms: a.transfer_ms + 25,
            busy_ms: a.busy_ms + 250,
            queue_ms: a.queue_ms + 1000,
        };
        let u = usage(name, a, b, 500.0);
        assert_eq!(u.active_percent, 50.0);
        assert_eq!((u.read_rate, u.write_rate), (8192.0, 0.0));
        assert_eq!((u.response_ms, u.queue_length), (2.5, 2.0));
        // Unplugged and back: counts from zero, no huge rate.
        let again = usage(name, b, Counters::default(), 500.0);
        assert_eq!(again.read_rate, 0.0);
        assert_eq!(again.active_percent, 0.0);
        assert!(parse("8 0 sda 1 2 3").is_none());
        assert!(parse("").is_none());
    }

    #[test]
    fn only_whole_physical_disks_are_sampled() {
        let mut s = DiskSampler::new().unwrap();
        // However long a busy machine takes to get to the next line.
        s.at = Instant::now() + std::time::Duration::from_secs(60);
        let first = s.sample().unwrap();
        assert!(
            first.iter().all(|d| d.read_rate == 0.0),
            "no interval yet: no rates"
        );
        for entry in std::fs::read_dir("/sys/block").into_iter().flatten() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().replace('!', "/");
            assert_eq!(
                first.iter().any(|d| d.name == name),
                entry.path().join("device").exists(),
                "{name}"
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(60));
        for d in s.sample().unwrap() {
            assert!(!d.name.starts_with("loop") && !d.name.starts_with("dm-"));
            assert!((0.0..=100.0).contains(&d.active_percent), "{d:?}");
            assert!(d.read_rate >= 0.0 && d.write_rate >= 0.0);
        }
    }
}
