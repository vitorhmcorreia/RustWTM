//! Process model, sampling and control for RustWTM.

#![forbid(unsafe_code)]

#[cfg(windows)]
pub mod cleanup;
#[cfg(windows)]
pub mod control;
#[cfg(target_os = "linux")]
#[path = "linux/control.rs"]
pub mod control;
#[cfg(windows)]
pub mod devices;
#[cfg(windows)]
pub mod diskscan;
#[cfg(windows)]
pub mod docker;
#[cfg(windows)]
pub mod find;
#[cfg(windows)]
pub use wtm_sys::cpu;
#[cfg(windows)]
pub mod gui_startup;
#[cfg(windows)]
pub mod hardware;
#[cfg(target_os = "linux")]
#[path = "linux/hardware.rs"]
pub mod hardware;
#[cfg(windows)]
pub mod incidents;
#[cfg(windows)]
pub mod installed;
#[cfg(windows)]
pub mod launch;
mod model;
#[cfg(windows)]
pub mod packages;
pub mod ports;
#[cfg(windows)]
pub mod power;
#[cfg(windows)]
mod probe;
pub mod project;
#[cfg(windows)]
mod protection;
#[cfg(target_os = "linux")]
#[path = "linux/protection.rs"]
mod protection;
#[cfg(windows)]
pub mod repair;
#[cfg(windows)]
pub mod risk;
mod sampler;
#[cfg(windows)]
pub mod startup;
#[cfg(windows)]
pub mod startup_impact;
#[cfg(windows)]
pub mod task_manager;
#[cfg(windows)]
pub mod tasks;
mod tree;
#[cfg(windows)]
pub mod tweaks;
#[cfg(windows)]
pub mod update;

pub use model::{
    GpuDetail, GpuEngineUse, IoTotals, MemoryCounters, NetAdapterUsage, ProcessInfo, Snapshot,
    SortKey, SystemStats, format_bytes, format_duration, sort_processes,
};
pub use protection::{automatic_end_blocked, protection_reason};
pub use sampler::{Sampler, StartWatcher};
pub use tree::descendants;
pub use wtm_sys::disk::DiskUsage;
#[cfg(windows)]
pub use wtm_sys::disktrace::{DiskTracer, FileIo};
#[cfg(windows)]
pub use wtm_sys::ending::{EndReport, Holder, why_alive};
#[cfg(windows)]
pub use wtm_sys::etw::{owned_name as trace_session_name, stop_orphans as stop_trace_orphans};

/// Prefixes of the trace sessions a window started as administrator runs
/// without the service. The service clears those a closed window left.
pub const GUI_DISK_TRACE: &str = "RustWTM-GUI-Disk";
pub const GUI_NET_TRACE: &str = "RustWTM-GUI-Network";
#[cfg(windows)]
pub use wtm_sys::firewall;
#[cfg(windows)]
pub use wtm_sys::icon::{IconImage, small_icon};
#[cfg(windows)]
pub use wtm_sys::modules::{Module, Signature, process_modules, signature};
#[cfg(windows)]
pub use wtm_sys::net::close_tcp;
pub use wtm_sys::net::{Connection, Protocol, TcpState, connections};
#[cfg(windows)]
pub use wtm_sys::services::{
    ServiceEntry, ServiceState, StartType, list_services, restart_service, set_start_type,
    start_service, stop_service,
};
#[cfg(windows)]
pub use wtm_sys::sessions::{
    Session, SessionState, disconnect as disconnect_session, log_off as log_off_session, sessions,
};
#[cfg(windows)]
pub use wtm_sys::system_ui_language;
#[cfg(windows)]
pub use wtm_sys::volumes::{DriveKind, Volume, volumes};
#[cfg(windows)]
pub use wtm_sys::waits::{
    Chain, HungWindow, Link, LinkStatus, WaitKind, WaitReport, hung_windows, wait_chains,
};
#[cfg(windows)]
pub use wtm_sys::window::{self, foreground_fullscreen, foreground_pid};
pub use wtm_sys::{Error, Result};
