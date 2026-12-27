//! `wtm_core::control` as the executor sees it, with the calls of Windows.
//!
//! Priorities differ in two ways. Every thread has its own, and each gets
//! its own back. And a program is often started with a low one already: to
//! lower it further must never raise it.

use std::time::Duration;

pub use wtm_core::control::{
    ControlError, ControlResult, EcoQos, IoPriority, Limiter, Limits, MemoryPriority,
    PriorityClass, ProcessRef, resume, suspend,
};
use wtm_core::control::{End, NiceValues, nice_values, renice};

/// What a process had before RustWTM changed its priority.
pub type SavedPriority = NiceValues;

/// What a rollback returns to.
pub struct Before {
    pub priority: Option<SavedPriority>,
    pub eco_qos: Option<EcoQos>,
    pub io_priority: Option<IoPriority>,
    pub memory_priority: Option<MemoryPriority>,
}

pub fn inspect(target: &ProcessRef) -> ControlResult<Before> {
    Ok(Before {
        priority: Some(nice_values(target)?),
        eco_qos: None,
        io_priority: None,
        memory_priority: None,
    })
}

pub fn change_priority(
    target: &ProcessRef,
    priority: PriorityClass,
    before: Option<&SavedPriority>,
) -> ControlResult<()> {
    let read;
    let before = match before {
        Some(b) => b,
        None => {
            read = nice_values(target)?;
            &read
        }
    };
    let nice = priority.nice();
    let lowers = nice > PriorityClass::Normal.nice();
    renice(
        target,
        before,
        |own| if lowers { own.max(nice) } else { nice },
    )
}

pub fn restore_priority(target: &ProcessRef, before: &SavedPriority) -> ControlResult<()> {
    renice(target, before, |own| own)
}

/// Asks `target` to end, as `wtm kill` does, so that it can save and clean
/// up. Does not wait: the executor looks later whether it did.
pub fn kill(target: &ProcessRef) -> ControlResult<()> {
    let asked = wtm_core::control::kill(std::slice::from_ref(target), End::Ask, Duration::ZERO);
    asked.into_iter().try_for_each(|(_, result)| match result {
        Err(ControlError::StillRunning { .. }) => Ok(()),
        done => done,
    })
}

fn unsupported(target: &ProcessRef, what: &'static str) -> ControlResult<()> {
    Err(ControlError::Sys {
        pid: target.pid,
        source: wtm_core::Error::Unsupported(what),
    })
}

pub fn set_eco_qos(target: &ProcessRef, _: EcoQos) -> ControlResult<()> {
    unsupported(target, "efficiency mode")
}

pub fn set_io_priority(target: &ProcessRef, _: IoPriority) -> ControlResult<()> {
    unsupported(target, "an I/O priority")
}

pub fn set_memory_priority(target: &ProcessRef, _: MemoryPriority) -> ControlResult<()> {
    unsupported(target, "a memory priority")
}

pub fn trim_memory(target: &ProcessRef) -> ControlResult<()> {
    unsupported(target, "trimming memory")
}
