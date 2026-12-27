//! `wtm_core::control` as the executor sees it: Linux gives back more than a
//! priority class (`linux/control.rs`).

pub use wtm_core::control::*;

/// What a process had before RustWTM changed its priority.
pub type SavedPriority = PriorityClass;

pub fn change_priority(
    target: &ProcessRef,
    priority: PriorityClass,
    _before: Option<&SavedPriority>,
) -> ControlResult<()> {
    set_priority(target, priority)
}

pub fn restore_priority(target: &ProcessRef, before: &SavedPriority) -> ControlResult<()> {
    set_priority(target, *before)
}
