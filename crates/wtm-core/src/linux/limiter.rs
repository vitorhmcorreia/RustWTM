//! The processor caps in force, by process.

use std::collections::HashMap;

use wtm_sys::cap::{CpuCap, Held};
use wtm_sys::system::logical_cpu_count;

use super::{ControlError, ControlResult, Limits, ProcessRef, open_controlled};

/// Applies caps and keeps track of them, to change or lift them later. Only
/// lifting ends a cap: dropping the limiter leaves them in place, for
/// [`lift_leftovers`] to find.
#[derive(Debug, Default)]
pub struct Limiter {
    caps: HashMap<(u32, i64), Capped>,
    /// Caps of processes that ended, whose groups could not go yet.
    ended: Vec<CpuCap>,
}

#[derive(Debug)]
struct Capped {
    target: ProcessRef,
    cap: CpuCap,
    percent: f32,
}

fn key(target: &ProcessRef) -> (u32, i64) {
    (target.pid, target.create_time)
}

impl Limiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn limited(&self) -> impl Iterator<Item = &ProcessRef> {
        self.caps.values().map(|c| &c.target)
    }

    pub fn is_limited(&self, target: &ProcessRef) -> bool {
        self.caps.contains_key(&key(target))
    }

    /// Sets exactly `limits` on `target`, replacing earlier ones. What it
    /// starts from then on shares the cap.
    pub fn apply(&mut self, target: &ProcessRef, limits: Limits) -> ControlResult<()> {
        let failed = |source| ControlError::from_sys(target.pid, source);
        if limits.memory_bytes.is_some() {
            return Err(failed(wtm_sys::Error::Unsupported("a memory cap")));
        }
        let Some(percent) = limits.cpu_percent else {
            return if self.is_limited(target) {
                self.lift(target)
            } else {
                Ok(())
            };
        };
        if let Some(c) = self.caps.get_mut(&key(target)) {
            c.cap.set(percent, logical_cpu_count()).map_err(failed)?;
            c.percent = percent;
            return Ok(());
        }
        let handle = open_controlled(target)?;
        let cap = CpuCap::new(&handle, percent, logical_cpu_count()).map_err(failed)?;
        let target = target.clone();
        self.caps.insert(
            key(&target),
            Capped {
                target,
                cap,
                percent,
            },
        );
        Ok(())
    }

    /// Lifts the cap [`apply`](Self::apply) set. One that could not be
    /// lifted stays recorded, so it can be lifted later.
    pub fn lift(&mut self, target: &ProcessRef) -> ControlResult<()> {
        let pid = target.pid;
        let capped = self
            .caps
            .get(&key(target))
            .ok_or(ControlError::NotLimited { pid })?;
        capped
            .cap
            .lift()
            .map_err(|e| ControlError::from_sys(pid, e))?;
        self.caps.remove(&key(target));
        Ok(())
    }

    /// The process has ended: what it started is no longer capped either,
    /// as nothing would keep track of it.
    pub fn forget(&mut self, target: &ProcessRef) {
        if let Some(c) = self.caps.remove(&key(target))
            && c.cap.lift().is_err()
        {
            self.ended.push(c.cap);
        }
    }

    pub fn lift_all(&mut self) -> Vec<(ProcessRef, ControlResult<()>)> {
        self.ended.retain(|cap| cap.lift().is_err());
        let targets: Vec<ProcessRef> = self.limited().cloned().collect();
        targets
            .into_iter()
            .map(|t| {
                let result = self.lift(&t);
                (t, result)
            })
            .collect()
    }

    /// Puts back the caps systemd switched off. Returns the processes that
    /// needed it, and those whose cap could not be put back: they are no
    /// longer limited. A process that has ended is neither.
    pub fn hold(&mut self) -> Vec<(ProcessRef, ControlResult<()>)> {
        self.ended.retain(|cap| cap.lift().is_err());
        let mut acted = Vec::new();
        let mut lost = Vec::new();
        for c in self.caps.values() {
            match c.cap.hold(c.target.pid) {
                Ok(Held::Yes | Held::Ended) => {}
                Ok(Held::Restored) => acted.push((c.target.clone(), Ok(()))),
                Ok(Held::Lost) => lost.push((c.target.clone(), c.percent)),
                Err(e) => {
                    let e = ControlError::from_sys(c.target.pid, e);
                    acted.push((c.target.clone(), Err(e)));
                }
            }
        }
        for (target, result) in &acted {
            if result.is_err() {
                self.forget(target);
            }
        }
        // Moved elsewhere by someone: capped where it is now.
        for (target, percent) in lost {
            self.forget(&target);
            let limits = Limits {
                cpu_percent: Some(percent),
                memory_bytes: None,
            };
            match self.apply(&target, limits) {
                Err(
                    ControlError::NotFound { .. }
                    | ControlError::Stale { .. }
                    | ControlError::Ended { .. },
                ) => {}
                result => acted.push((target, result)),
            }
        }
        acted
    }
}

/// Lifts the caps a run that ended abruptly left in place; returns how many
/// there were, and what went wrong.
pub fn lift_leftovers() -> (usize, Vec<String>) {
    let (lifted, errors) = wtm_sys::cap::lift_leftovers();
    (lifted, errors.iter().map(ToString::to_string).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_it_cannot_do_and_whom_it_must_not_touch() {
        let target = |pid, name: &str| ProcessRef {
            pid,
            create_time: 0,
            name: name.into(),
        };
        let cpu = |percent| Limits {
            cpu_percent: Some(percent),
            memory_bytes: None,
        };
        let mut limiter = Limiter::new();
        let memory = Limits {
            memory_bytes: Some(1 << 30),
            ..cpu(10.0)
        };
        let e = limiter.apply(&target(5_000_000, "x"), memory).unwrap_err();
        assert!(e.to_string().contains("memory cap is not available"), "{e}");
        assert!(matches!(
            limiter.apply(&target(1, "systemd"), cpu(10.0)),
            Err(ControlError::Protected { pid: 1, .. })
        ));
        assert!(matches!(
            limiter.apply(&target(5_000_000, "x"), cpu(10.0)),
            Err(ControlError::NotFound { .. })
        ));
        assert!(matches!(
            limiter.lift(&target(1, "systemd")),
            Err(ControlError::NotLimited { pid: 1 })
        ));
        // Nothing asked for and nothing to lift.
        limiter
            .apply(&target(5_000_000, "x"), Limits::default())
            .unwrap();
        assert_eq!(limiter.limited().count(), 0);
        assert!(limiter.hold().is_empty() && limiter.lift_all().is_empty());
    }
}
