//! GPU usage is not read on Linux yet: each driver has its own interface.
//! The types are those of the Windows sampler, so that snapshots keep one
//! shape; [`GpuSampler::new`] always fails and nothing is measured.

use std::collections::HashMap;
use std::convert::Infallible;

use super::{Error, Result};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpuUsage {
    pub percent: f32,
    pub dedicated_bytes: u64,
    pub shared_bytes: u64,
    pub engine: Option<(String, String)>,
}

#[derive(Debug, Default, Clone)]
pub struct GpuSample {
    pub per_process: HashMap<u32, GpuUsage>,
    pub total_percent: f32,
    pub engines: Vec<(String, f32)>,
    pub adapters: Vec<GpuAdapterUsage>,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct GpuAdapterUsage {
    pub luid: String,
    pub percent: f32,
    pub engines: Vec<(String, f32)>,
    pub dedicated_used: Option<u64>,
    pub shared_used: Option<u64>,
}

#[derive(Debug)]
pub struct GpuSampler(Infallible);

impl GpuSampler {
    pub fn new() -> Result<Self> {
        Err(Error::Unsupported("GPU usage"))
    }

    pub fn sample(&mut self) -> Result<GpuSample> {
        match self.0 {}
    }
}
