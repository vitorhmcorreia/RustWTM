//! Acts only on processes the tests start themselves; what must be refused
//! is asked of [`open_controlled`], which sends nothing.

use std::process::{Child, Command, Stdio};

use super::*;

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(program: &str, args: &[&str]) -> Guard {
    Guard(
        Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

/// A shell that ignores SIGTERM, once it does.
fn stubborn() -> Guard {
    let child = spawn("sh", &["-c", "trap '' TERM; while :; do sleep 1; done"]);
    let ignores = || {
        std::fs::read_to_string(format!("/proc/{}/status", child.0.id()))
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("SigIgn:"))
            .is_some_and(|mask| u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << 14) != 0)
    };
    assert!(becomes(ignores));
    child
}

fn becomes(what: impl Fn() -> bool) -> bool {
    (0..200).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        what()
    })
}

fn procs() -> Vec<ProcessInfo> {
    crate::Sampler::new().sample().unwrap().processes
}

fn target(child: &Guard) -> ProcessRef {
    let pid = child.0.id();
    procs()
        .iter()
        .find(|p| p.pid == pid)
        .map(ProcessRef::from)
        .unwrap()
}

fn suspended(pid: u32) -> bool {
    procs().iter().any(|p| p.pid == pid && p.suspended)
}

#[test]
fn asks_waits_and_forces_only_when_told() {
    let willing = spawn("sleep", &["60"]);
    let stubborn = stubborn();
    let targets = [target(&willing), target(&stubborn)];
    let started = Instant::now();
    let outcomes = kill(&targets, End::Ask, Duration::from_secs(1));
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(outcomes[0].1.is_ok(), "{outcomes:?}");
    assert!(
        matches!(outcomes[1].1, Err(ControlError::StillRunning { .. })),
        "{outcomes:?}"
    );
    let again = kill(&targets, End::Force, PATIENCE);
    assert!(matches!(again[0].1, Err(ControlError::Ended { .. })));
    assert!(again[1].1.is_ok(), "{again:?}");
}

#[test]
fn a_suspended_process_can_be_resumed_or_ended() {
    let child = spawn("sleep", &["60"]);
    let t = target(&child);
    suspend(&t).unwrap();
    suspend(&t).unwrap();
    assert!(becomes(|| suspended(t.pid)));
    resume(&t).unwrap();
    assert!(becomes(|| !suspended(t.pid)));
    suspend(&t).unwrap();
    assert!(becomes(|| suspended(t.pid)));
    let outcomes = kill(&[t], End::Ask, PATIENCE);
    assert!(outcomes[0].1.is_ok(), "{outcomes:?}");
}

#[test]
fn a_tree_ends_once_with_its_children() {
    let root = spawn("sh", &["-c", "sleep 60 & sleep 60 & wait"]);
    let t = target(&root);
    let mut all = Vec::new();
    assert!(becomes(|| {
        descendants(t.pid, t.create_time, &procs()).len() == 2
    }));
    all.extend(procs());
    let child = ProcessRef::from(descendants(t.pid, t.create_time, &all)[0]);
    // The child is named too: it must not be reported twice.
    let outcomes = kill_tree(&[t.clone(), child], &all, End::Ask, PATIENCE);
    assert_eq!(outcomes.len(), 3, "{outcomes:?}");
    assert!(outcomes.iter().all(|(_, r)| r.is_ok()), "{outcomes:?}");
    assert_eq!(outcomes[0].0, t);
}

#[test]
fn refuses_the_system_and_what_it_runs_inside() {
    let named = |pid, name: &str| ProcessRef {
        pid,
        create_time: 0,
        name: name.into(),
    };
    let parent = std::os::unix::process::parent_id();
    for t in [
        named(1, "x"),
        named(2, "x"),
        named(std::process::id(), "x"),
        named(parent, "x"),
        named(u32::MAX, "systemd-logind"),
    ] {
        assert!(
            matches!(open_controlled(&t), Err(ControlError::Protected { .. })),
            "{t:?}"
        );
    }
    // Kernel threads, where they are visible (not in every container).
    if let Some(p) = procs().iter().find(|p| p.parent_pid == 2) {
        let r = open_controlled(&p.into());
        assert!(matches!(r, Err(ControlError::Protected { .. })), "{r:?}");
    }
}

/// The name given is only a claim: the process opened decides.
#[test]
fn judges_the_process_opened() {
    let dir = std::env::temp_dir().join(format!("wtm-protected-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let disguised = dir.join("sshd");
    std::os::unix::fs::symlink("/bin/sh", &disguised).unwrap();
    // Waits for its input, which stays open as long as `child`.
    let child = spawn(disguised.to_str().unwrap(), &["-c", "read x"]);
    let mut t = target(&child);
    assert_eq!(t.name, "sshd");
    t.name = "harmless".into();
    let refused = kill_tree(&[t], &[], End::Force, Duration::ZERO);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        matches!(refused[0].1, Err(ControlError::Protected { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_reused_pid_is_never_touched() {
    let child = spawn("sleep", &["60"]);
    let mut t = target(&child);
    t.create_time -= 1;
    let stale = |r: &ControlResult<()>| matches!(r, Err(ControlError::Stale { .. }));
    assert!(stale(&kill(&[t.clone()], End::Force, PATIENCE)[0].1));
    assert!(stale(&suspend(&t)) && stale(&resume(&t)));
    assert!(!suspended(t.pid));
}

#[test]
fn priority_goes_down_and_up_as_the_rights_allow() {
    let child = spawn("sleep", &["60"]);
    let t = target(&child);
    let lowered = set_priority(&t, PriorityClass::Idle).unwrap();
    assert_eq!(lowered.nice, 19);
    assert_eq!(inspect(&t).unwrap().nice, 19);
    let back = set_priority(&t, PriorityClass::Normal);
    if lowered.one_way {
        assert!(
            matches!(
                back,
                Err(ControlError::Raise {
                    from: 19,
                    to: 0,
                    ..
                })
            ),
            "{back:?}"
        );
        assert_eq!(inspect(&t).unwrap().nice, 19, "refused: unchanged");
    } else {
        assert!(back.is_ok(), "{back:?}");
    }
}

#[test]
fn processors_are_limited_and_given_back() {
    let child = spawn("sleep", &["60"]);
    let t = target(&child);
    let all = inspect(&t).unwrap().cpus.unwrap();
    let first: usize = all.split(['-', ',']).next().unwrap().parse().unwrap();
    assert_eq!(set_cpus(&t, &[first]).unwrap(), first.to_string());
    assert!(matches!(
        set_cpus(&t, &[]),
        Err(ControlError::Processors { .. })
    ));
    let every: Vec<usize> = (0..1024).collect();
    assert_eq!(set_cpus(&t, &every).unwrap(), all, "only what exists");
}

#[test]
fn priority_and_processors_obey_the_protection() {
    let parent = ProcessRef {
        pid: std::os::unix::process::parent_id(),
        create_time: 0,
        name: "x".into(),
    };
    let nice = inspect(&parent).unwrap().nice;
    assert!(matches!(
        set_priority(&parent, PriorityClass::Idle),
        Err(ControlError::Protected { .. })
    ));
    assert!(matches!(
        set_cpus(&parent, &[0]),
        Err(ControlError::Protected { .. })
    ));
    assert_eq!(inspect(&parent).unwrap().nice, nice);
}
