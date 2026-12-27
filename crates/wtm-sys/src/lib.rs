//! Safe wrappers over the Win32 / NT APIs used by RustWTM.
//!
//! This is the only crate in the workspace that contains `unsafe` code.
//!
//! On Linux, `linux` offers the part of these modules that the command line
//! and the service need, under the same names.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{
    Error, Result, cap, control, disk, disktrace, gpu, inspect, net, nettrace, pipe, process,
    services, system,
};

#[cfg(windows)]
pub mod collate;
#[cfg(windows)]
pub mod control;
pub mod cpu;
#[cfg(windows)]
pub mod cpu_info;
#[cfg(windows)]
pub mod disk;
#[cfg(windows)]
pub mod disktrace;
#[cfg(windows)]
pub mod dpapi;
#[cfg(windows)]
pub mod ending;
#[cfg(windows)]
pub mod environment;
#[cfg(windows)]
mod error;
#[cfg(windows)]
pub mod etw;
#[cfg(windows)]
pub mod explorer;
#[cfg(windows)]
mod fasthash;
#[cfg(windows)]
pub mod file_dialog;
#[cfg(windows)]
pub mod file_locks;
#[cfg(windows)]
pub mod firewall;
#[cfg(windows)]
pub mod gpu;
#[cfg(windows)]
pub mod gpu_perf;
#[cfg(windows)]
mod handle;
#[cfg(windows)]
pub mod handles;
#[cfg(windows)]
pub mod hotkey;
#[cfg(windows)]
pub mod http;
#[cfg(windows)]
pub mod icon;
#[cfg(windows)]
pub mod image_metadata;
#[cfg(windows)]
pub mod job;
#[cfg(windows)]
pub mod memory;
#[cfg(windows)]
pub mod memory_map;
#[cfg(windows)]
pub mod mitigation;
#[cfg(windows)]
pub mod modules;
#[cfg(windows)]
pub mod net;
#[cfg(windows)]
pub mod net_info;
#[cfg(windows)]
pub mod nettrace;
#[cfg(windows)]
mod ntapi;
#[cfg(windows)]
pub mod nvme_health;
#[cfg(windows)]
pub mod physical_disk;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod pipe_http;
#[cfg(windows)]
pub mod power;
#[cfg(windows)]
pub mod privilege;
#[cfg(windows)]
pub mod process;
#[cfg(windows)]
pub mod recycle_bin;
#[cfg(windows)]
pub mod registry;
#[cfg(windows)]
pub mod security;
#[cfg(windows)]
pub mod services;
#[cfg(windows)]
pub mod sessions;
#[cfg(windows)]
pub mod shell;
#[cfg(windows)]
pub mod smbios;
#[cfg(windows)]
pub mod spawn;
#[cfg(windows)]
pub mod system;
#[cfg(windows)]
pub mod threads;
#[cfg(windows)]
pub mod token;
#[cfg(windows)]
pub mod volumes;
#[cfg(windows)]
pub mod waits;
#[cfg(windows)]
pub mod window;

#[cfg(windows)]
pub use error::{Error, Result};

/// `String::from_utf16_lossy` with room for the common all-ASCII case
/// reserved up front: that one grows from half the length, so most short
/// strings (process names, paths) were allocated twice.
#[cfg(windows)]
pub(crate) fn utf16_lossy(units: &[u16]) -> String {
    let mut s = String::with_capacity(units.len());
    s.extend(
        char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)),
    );
    s
}

/// The user's Windows UI language, independent of regional number formats.
#[cfg(windows)]
pub fn system_ui_language() -> String {
    // SAFETY: GetUserDefaultUILanguage takes no pointers or owned resources.
    let language = unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() };
    match language & 0x03ff {
        0x1f => "tr",
        0x07 => "de",
        0x0c => "fr",
        0x0a => "es",
        _ => "en",
    }
    .to_owned()
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn utf16_lossy_matches_std_in_one_allocation() {
        let cases: [&[u16]; 4] = [
            &[],
            &[0x61, 0x62, 0x63],
            // Non-ASCII, a surrogate pair and a lone surrogate.
            &[0x00e7, 0xd83d, 0xde00, 0xd800, 0x41],
            &[0xdc00],
        ];
        for units in cases {
            assert_eq!(super::utf16_lossy(units), String::from_utf16_lossy(units));
        }
        let ascii: Vec<u16> = "explorer.exe".encode_utf16().collect();
        assert_eq!(super::utf16_lossy(&ascii).capacity(), ascii.len());
    }
}
