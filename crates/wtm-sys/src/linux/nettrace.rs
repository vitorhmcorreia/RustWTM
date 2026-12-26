//! Network bytes per process are not measured on Linux yet: the kernel does
//! not count them, and tracing them (eBPF) needs root.

use std::collections::HashMap;
use std::convert::Infallible;

use super::{Error, Result};

/// Bytes received and sent by PID.
pub type Traffic = HashMap<u32, (u64, u64)>;

#[derive(Debug)]
pub struct NetTracer(Infallible);

impl NetTracer {
    pub fn start(_name: &str) -> Result<Self> {
        Err(Error::Unsupported("network usage per process"))
    }

    pub fn take(&self) -> Traffic {
        match self.0 {}
    }
}
