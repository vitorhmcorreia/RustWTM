//! Sensors are not read on Linux yet: the clock the sampler shares, and the
//! types the configuration and the protocol name.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const STALE_MS: u64 = 10_000;

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    Temperature,
    Fan,
    Control,
    Power,
    Voltage,
    Clock,
    Load,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sensor {
    pub id: String,
    pub device: String,
    pub name: String,
    pub kind: SensorKind,
    pub value: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FanChannel {
    pub id: String,
    pub device: String,
    pub name: String,
    pub min_percent: f32,
    pub max_percent: f32,
    pub writable: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HardwareReport {
    pub provider: String,
    pub sampled_at_ms: u64,
    pub sensors: Vec<Sensor>,
    pub channels: Vec<FanChannel>,
    pub notice: String,
    #[serde(default)]
    pub cooling: Vec<(String, String)>,
}

impl HardwareReport {
    pub fn fresh(&self, now: u64) -> bool {
        self.sampled_at_ms != 0
            && self.sampled_at_ms <= now.saturating_add(1000)
            && now.saturating_sub(self.sampled_at_ms) <= STALE_MS
    }
}
