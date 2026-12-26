//! Processes RustWTM must never kill, suspend or throttle. Kernel threads
//! are recognized by their parent instead (see `control`).

/// Without these the system, or the way into it, is gone. Matched against
/// the name alone, which errs on the side of safety: a program that took one
/// of these names, or runs in a container under it, is left alone too.
const PROTECTED_NAMES: &[(&str, &[&str])] = &[
    (
        "core system service",
        &[
            "systemd",
            "systemd-journald",
            "systemd-logind",
            "systemd-udevd",
            "elogind",
            "dbus-daemon",
            "dbus-broker",
            "dbus-broker-launch",
        ],
    ),
    ("the way in over SSH", &["sshd"]),
    (
        "the desktop runs in it",
        &[
            "Xorg",
            "X",
            "Xwayland",
            "gnome-shell",
            "kwin_wayland",
            "kwin_wayland_wrapper",
            "kwin_x11",
            "cinnamon",
            "cosmic-comp",
            "xfwm4",
            "sway",
            "Hyprland",
            "labwc",
            "niri",
            "river",
            "wayfire",
            "weston",
        ],
    ),
    (
        "login screen",
        &[
            "gdm",
            "gdm3",
            "gdm-session-worker",
            "sddm",
            "sddm-helper",
            "lightdm",
            "greetd",
            "lxdm",
            "ly",
        ],
    ),
];

/// Why a policy acting on its own must never end a process called `name`.
pub fn automatic_end_blocked(name: &str) -> Option<&'static str> {
    ["rustwtm", "wtm", "wtm-service"]
        .contains(&name)
        .then_some("it is part of RustWTM")
}

/// Returns why `pid`/`name` is protected, or `None` if it may be controlled.
pub fn protection_reason(pid: u32, name: &str) -> Option<&'static str> {
    match pid {
        0 | 2 => return Some("kernel process"),
        1 => return Some("init, the parent of every process"),
        _ if pid == std::process::id() => return Some("RustWTM itself"),
        _ => {}
    }
    PROTECTED_NAMES
        .iter()
        .find(|(_, names)| names.iter().any(|n| kernel_name(n) == kernel_name(name)))
        .map(|(reason, _)| *reason)
        .or_else(|| {
            wtm_sys::control::own_ancestors()
                .contains(&pid)
                .then_some("RustWTM runs inside it")
        })
}

/// The part of `name` the kernel keeps: 15 bytes.
fn kernel_name(name: &str) -> &[u8] {
    let bytes = name.as_bytes();
    &bytes[..bytes.len().min(15)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_init_the_kernel_and_itself() {
        for pid in [0, 1, 2, std::process::id()] {
            assert!(protection_reason(pid, "x").is_some());
        }
        assert!(protection_reason(u32::MAX, "bash").is_none());
        assert!(automatic_end_blocked("wtm").is_some());
        assert!(automatic_end_blocked("bash").is_none());
    }

    #[test]
    fn protects_the_system_by_full_and_cut_names() {
        for name in [
            "systemd-journald",
            "systemd-journal",
            "dbus-broker-lau",
            "kwin_wayland_wr",
            "sshd",
            "Xorg",
        ] {
            assert!(protection_reason(u32::MAX, name).is_some(), "{name}");
        }
        // A session of someone else can be ended; its listener cannot.
        for name in ["sshd-session", "systemd-resolved", "xorg", "", "sleep"] {
            assert_eq!(protection_reason(u32::MAX, name), None, "{name}");
        }
    }

    #[test]
    fn protects_what_it_runs_inside() {
        let parent = std::os::unix::process::parent_id();
        assert!(protection_reason(parent, "x").is_some());
    }
}
