//! Processes RustWTM must never kill, suspend or throttle. Kernel threads
//! are recognized by their parent instead (see `control::inspect`).

/// Why a policy acting on its own must never end a process called `name`.
pub fn automatic_end_blocked(name: &str) -> Option<&'static str> {
    ["rustwtm", "wtm", "wtm-service"]
        .contains(&name)
        .then_some("it is part of RustWTM")
}

/// Returns why `pid`/`name` is protected, or `None` if it may be controlled.
pub fn protection_reason(pid: u32, _name: &str) -> Option<&'static str> {
    match pid {
        0 | 2 => Some("kernel process"),
        1 => Some("init, the parent of every process"),
        _ if pid == std::process::id() => Some("RustWTM itself"),
        _ => None,
    }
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
}
