use super::*;
use std::process::{Child, Command};
use std::time::Duration;

use crate::test_util::wait_for;

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn process(pid: u32) -> Option<wtm_core::ProcessInfo> {
    let all = wtm_core::Sampler::new().sample().unwrap().processes;
    all.into_iter().find(|p| p.pid == pid)
}

/// `sleep`, started with the nice value `nice` more than this test's.
fn sleeper(nice: &str) -> (Guard, ProcessRef) {
    let child = Command::new("nice")
        .args(["-n", nice, "sleep", "60"])
        .spawn()
        .unwrap();
    let child = Guard(child);
    let target = wait_for("sleep", || {
        process(child.0.id()).filter(|p| p.name == "sleep")
    });
    (child, ProcessRef::from(&target))
}

fn nice(t: &ProcessRef) -> i32 {
    control::inspect(t).unwrap().priority.unwrap()[0].0
}

fn apply(e: &mut Executor, source: Source, t: &ProcessRef, action: Action) -> Result<(), String> {
    e.execute(&Decision::Apply {
        source,
        target: t.clone(),
        action,
        reason: "test".into(),
    })
}

fn restore(e: &mut Executor, source: Source, t: &ProcessRef) -> Result<(), String> {
    e.execute(&Decision::Restore {
        source,
        target: t.clone(),
        reason: "test".into(),
    })
}

#[test]
fn lowering_never_raises_a_program_that_is_low_already() {
    let (_child, t) = sleeper("19");
    let mut e = Executor::new(false, EventLog::default());
    let below = Action::Priority(PriorityLevel::BelowNormal);
    apply(&mut e, Source::Governor, &t, below).unwrap();
    assert_eq!(nice(&t), 19, "not raised to 10");
    assert_eq!(e.managed()[0].summary, "BelowNormal");
    restore(&mut e, Source::Governor, &t).unwrap();
    assert_eq!(nice(&t), 19);
    assert!(e.managed().is_empty());
}

#[test]
fn suspends_for_as_long_as_one_source_asks() {
    let (_child, t) = sleeper("0");
    let state = || control_state(&t);
    let mut e = Executor::new(false, EventLog::default());
    for source in [Source::Rule, Source::Governor] {
        apply(&mut e, source, &t, Action::Suspend).unwrap();
    }
    wait_for("the stop", || state().starts_with("stopped").then_some(()));
    restore(&mut e, Source::Rule, &t).unwrap();
    assert!(state().starts_with("stopped"), "the governor still asks");
    restore(&mut e, Source::Governor, &t).unwrap();
    wait_for("it to go on", || {
        (!state().starts_with("stopped")).then_some(())
    });
}

#[test]
fn a_rule_asks_programs_to_end_and_never_forces_them() {
    use std::os::unix::process::ExitStatusExt;
    let warnings = |log: &EventLog| {
        let all = log.after(0).into_iter();
        all.filter(|e| e.message.contains("not forced")).count()
    };
    let events = EventLog::default();
    let mut e = Executor::new(false, events.clone());

    // Suspended, it still gets to hear it.
    let (mut child, t) = sleeper("0");
    apply(&mut e, Source::Governor, &t, Action::Suspend).unwrap();
    apply(&mut e, Source::Rule, &t, Action::Kill).unwrap();
    let ended = child.0.wait().unwrap();
    assert_eq!(ended.signal(), Some(15), "SIGTERM, not SIGKILL");
    e.follow_up_kills(Duration::ZERO);
    assert_eq!(warnings(&events), 0);

    // One that does not listen goes on, and is told about once.
    let script = "trap '' TERM; echo; while :; do sleep 0.1; done";
    let mut deaf = Command::new("sh");
    deaf.args(["-c", script])
        .stdout(std::process::Stdio::piped());
    let mut deaf = Guard(deaf.spawn().unwrap());
    let mut ready = [0];
    std::io::Read::read_exact(deaf.0.stdout.as_mut().unwrap(), &mut ready).unwrap();
    let t = ProcessRef::from(&process(deaf.0.id()).unwrap());
    apply(&mut e, Source::Governor, &t, Action::Suspend).unwrap();
    apply(&mut e, Source::Rule, &t, Action::Kill).unwrap();
    assert!(e.managed().is_empty(), "no longer suspended");
    e.forget_exited(&HashSet::from([key(&t)]));
    assert!(!control_state(&t).starts_with("stopped"));
    e.follow_up_kills(Duration::from_secs(60));
    assert_eq!(warnings(&events), 0, "it still has time");
    for _ in 0..2 {
        e.follow_up_kills(Duration::ZERO);
        assert_eq!(warnings(&events), 1);
    }
    assert!(deaf.0.try_wait().unwrap().is_none(), "still running");
}

fn control_state(t: &ProcessRef) -> String {
    wtm_core::control::inspect(t).unwrap().state
}

#[test]
fn a_dry_run_only_says_what_it_would_do() {
    let (_child, t) = sleeper("0");
    let before = nice(&t);
    let events = EventLog::default();
    let mut e = Executor::new(true, events.clone());
    let idle = Action::Priority(PriorityLevel::Idle);
    apply(&mut e, Source::Rule, &t, idle).unwrap();
    apply(&mut e, Source::Rule, &t, Action::Kill).unwrap();
    assert_eq!(nice(&t), before);
    assert!(e.managed().is_empty());
    let said: Vec<String> = events.after(0).into_iter().map(|e| e.message).collect();
    assert_eq!(said.len(), 2);
    assert!(
        said.iter().all(|m| m.starts_with("dry-run: would")),
        "{said:?}"
    );
}

#[test]
fn what_linux_lacks_and_what_is_protected_fails_and_leaves_no_trace() {
    let (_child, t) = sleeper("0");
    let init = ProcessRef {
        pid: 1,
        create_time: 0,
        name: "systemd".into(),
    };
    let mut e = Executor::new(false, EventLog::default());
    for (target, action, why) in [
        (&t, Action::EcoQos, "not available on Linux"),
        (&t, Action::MemoryCapMb(100), "not available on Linux"),
        (&t, Action::TrimMemory, "not available on Linux"),
        (&init, Action::Suspend, "protected"),
        (&init, Action::CpuCap(10.0), "protected"),
        (&init, Action::Priority(PriorityLevel::Idle), "protected"),
    ] {
        let failed = apply(&mut e, Source::Manual, target, action).unwrap_err();
        assert!(failed.contains(why), "{action:?}: {failed}");
        assert!(e.managed().is_empty(), "{action:?}");
    }
}

/// Only root may give a priority back.
#[test]
#[ignore = "needs root"]
fn as_root_priorities_compose_and_every_thread_gets_its_own_back() {
    // A shell whose child keeps another nice value would be two processes;
    // Python can start a thread and lower that one alone.
    let script = "import os,threading,time
def low():
    os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 7)
    time.sleep(60)
threading.Thread(target=low, daemon=True).start()
time.sleep(60)";
    let child = Guard(
        Command::new("python3")
            .args(["-c", script])
            .spawn()
            .unwrap(),
    );
    let read = |t: &ProcessRef| {
        let mut nice: Vec<i32> = control::inspect(t)
            .unwrap()
            .priority
            .unwrap()
            .iter()
            .map(|(nice, _)| *nice)
            .collect();
        nice.sort_unstable();
        nice
    };
    let t = ProcessRef::from(&process(child.0.id()).unwrap());
    let before = wait_for("the thread", || {
        Some(read(&t)).filter(|n| n.len() == 2 && n[1] == 7)
    });
    let mut e = Executor::new(false, EventLog::default());
    let to = |level| Action::Priority(level);
    apply(&mut e, Source::Governor, &t, to(PriorityLevel::BelowNormal)).unwrap();
    assert_eq!(read(&t), [10, 10]);
    apply(&mut e, Source::Rule, &t, to(PriorityLevel::Idle)).unwrap();
    assert_eq!(read(&t), [19, 19]);
    restore(&mut e, Source::Rule, &t).unwrap();
    assert_eq!(read(&t), [10, 10], "the governor's stays");
    restore(&mut e, Source::Governor, &t).unwrap();
    assert_eq!(read(&t), before);
}
