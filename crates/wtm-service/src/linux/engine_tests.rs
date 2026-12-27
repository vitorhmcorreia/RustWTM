use super::*;
use std::process::{Child, Command as Program};

use crate::test_util::wait_for;

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(test: &str) -> Self {
        let name = format!("wtm-engine-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn paths(&self) -> Paths {
        Paths {
            config: self.0.join("config.toml"),
            socket: self.0.join("s.sock").display().to_string(),
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn said(engine: &Engine) -> Vec<String> {
    let events = engine.shared.events.after(0);
    events.into_iter().map(|e| e.message).collect()
}

fn sample() -> Arc<Snapshot> {
    Arc::new(Sampler::new().sample().unwrap())
}

/// Replaces the file and makes sure the engine notices.
fn configure(engine: &mut Engine, text: &str) {
    std::fs::write(&engine.paths.config, text).unwrap();
    engine.config_seen = None;
    engine.reload_if_changed();
}

#[test]
fn starts_with_a_dry_run_and_survives_a_broken_file() {
    let dir = Dir::new("config");
    let paths = dir.paths();
    let mut engine = Engine::new(&paths, Arc::default()).unwrap();
    let written = std::fs::read_to_string(&paths.config).unwrap();
    assert_eq!(written, DEFAULT_CONFIG_TOML);
    assert!(engine.config.dry_run && engine.config_error.is_none());

    // While it runs, the settings before the mistake stay.
    configure(
        &mut engine,
        "dry_run = false\n[governor]\nenabled = false\n",
    );
    assert!(!engine.config.dry_run);
    configure(&mut engine, "dry_run = false\nblock = [\"x.exe\"]\n");
    assert!(!engine.config.dry_run && !engine.config.governor.enabled);
    engine.publish_status();
    let status = engine.shared.status.read().unwrap().clone();
    assert!(
        status
            .config_error
            .unwrap()
            .contains("not available on Linux")
    );

    // At start there are none: it must not enforce what nobody chose.
    let engine = Engine::new(&paths, Arc::default()).unwrap();
    assert!(engine.config.dry_run && engine.config_error.is_some());
    assert!(said(&engine)[0].contains("running on defaults (dry run)"));
}

#[test]
fn a_rule_acts_once_the_dry_run_ends_and_lets_go_with_its_rule() {
    // An argument of its own, so that the rule finds nothing else.
    let dir = Dir::new("rule");
    let time = format!("60.{}", std::process::id());
    let child = Guard(Program::new("sleep").arg(&time).spawn().unwrap());
    let target = wait_for("the program", || {
        let snap = sample();
        let found = snap.processes.iter().find(|p| p.pid == child.0.id())?;
        (found.name == "sleep").then(|| ProcessRef::from(found))
    });
    let stopped = || {
        let state = control::inspect(&target).unwrap().state;
        state.starts_with("stopped")
    };
    let rule = format!(
        "[governor]\nenabled = false\n[[rule]]\nname = \"r\"\nmatch = {{ name = \"sleep\", cmdline = \"* {time}\" }}\nactions = [\"suspend\"]\n"
    );

    let paths = dir.paths();
    let mut engine = Engine::new(&paths, Arc::default()).unwrap();
    configure(&mut engine, &format!("dry_run = true\n{rule}"));
    assert!(engine.watch_starts.load(Ordering::Relaxed));
    engine.tick(sample());
    assert!(!stopped());
    let would = said(&engine);
    assert!(
        would.iter().any(|m| m.contains("would apply suspend")),
        "{would:?}"
    );

    configure(&mut engine, &format!("dry_run = false\n{rule}"));
    engine.tick(sample());
    wait_for("the stop", || stopped().then_some(()));
    let status = engine.shared.status.read().unwrap().clone();
    assert_eq!(status.managed.len(), 1);
    assert_eq!(status.managed[0].target, target);

    configure(
        &mut engine,
        "dry_run = false\n[governor]\nenabled = false\n",
    );
    wait_for("it to go on", || (!stopped()).then_some(()));
    assert!(engine.executor.managed().is_empty());
    assert!(!engine.watch_starts.load(Ordering::Relaxed));
}

#[test]
fn a_rule_sees_the_program_that_took_a_process_over() {
    let dir = Dir::new("exec");
    let paths = dir.paths();
    let mut engine = Engine::new(&paths, Arc::default()).unwrap();
    let time = format!("61.{}", std::process::id());
    configure(
        &mut engine,
        &format!(
            "[governor]\nenabled = false\n[[rule]]\nname = \"r\"\nmatch = {{ path = \"/usr/*\", cmdline = \"sleep {time}\" }}\nactions = [\"suspend\"]\n"
        ),
    );
    // A shell first, then `sleep` as the same process.
    let mut child = Program::new("sh");
    child
        .args(["-c", "read x; exec sleep $1", "sh", &time])
        .stdin(std::process::Stdio::piped());
    let mut child = Guard(child.spawn().unwrap());
    engine.tick(sample());
    assert!(engine.config_error.is_none(), "{:?}", engine.config_error);
    let would = |e: &Engine| said(e).iter().any(|m| m.contains("would apply suspend"));
    assert!(!would(&engine));
    drop(child.0.stdin.take());
    wait_for("the rule to see it", || {
        engine.tick(sample());
        would(&engine).then_some(())
    });
}

#[test]
fn requests_it_cannot_meet_say_why() {
    let dir = Dir::new("control");
    let paths = dir.paths();
    let mut engine = Engine::new(&paths, Arc::default()).unwrap();
    let init = ProcessRef {
        pid: 1,
        create_time: 0,
        name: "systemd".into(),
    };
    let limit = |cpu_percent, memory_bytes| {
        Command::Limit(control::Limits {
            cpu_percent,
            memory_bytes,
        })
    };
    for (command, why) in [
        (limit(Some(10.0), None), "protected"),
        (limit(Some(0.0), None), "above 0"),
        (limit(Some(f32::NAN), None), "above 0"),
        (limit(None, None), "above 0"),
        (limit(Some(10.0), Some(1 << 30)), "memory cap"),
        (Command::Unlimit, "does not limit it"),
        (Command::Kill, "only sets and lifts"),
    ] {
        let e = engine.control(&init, command).result.unwrap_err();
        assert!(e.contains(why), "{command:?}: {e}");
    }
    assert!(engine.executor.managed().is_empty());
}
