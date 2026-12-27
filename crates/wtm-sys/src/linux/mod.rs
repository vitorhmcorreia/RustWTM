//! The Linux side of this crate: the same module names and types as the
//! Windows modules the callers share, read from `/proc` and `/sys`.
//!
//! Only `control` and `cap` change anything. No `unsafe`: `std`, and `rustix` for the
//! system calls it lacks.
//! What Linux does not offer without more rights (another user's I/O
//! counters, GPU load, network bytes per process) is left at zero and named
//! as unmeasured by the callers, never estimated.

pub mod cap;
pub mod control;
pub mod disk;
pub mod disktrace;
mod error;
pub mod gpu;
pub mod inspect;
pub mod net;
pub mod nettrace;
pub mod pipe;
pub mod process;
mod procfs;
pub mod services;
pub mod system;

pub use error::{Error, Result};
