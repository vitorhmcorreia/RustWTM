//! The Linux side of this crate: the same module names and types as the
//! Windows modules the callers share, read from `/proc` and `/sys`.
//!
//! Everything here is read-only and plain `std`: no `unsafe`, no libc.
//! What Linux does not offer without more rights (another user's I/O
//! counters, GPU load, network bytes per process) is left at zero and named
//! as unmeasured by the callers, never estimated.

pub mod disk;
mod error;
pub mod gpu;
pub mod inspect;
pub mod net;
pub mod nettrace;
pub mod process;
mod procfs;
pub mod system;

pub use error::{Error, Result};
