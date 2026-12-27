//! Runs the real program as root against a throwaway systemd unit: a cap
//! set through the socket, a clean stop, and a crash with what it leaves.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use wtm_core::control::{Limits, ProcessRef};
use wtm_ipc::{Client, Request, Response, Status};

const EXE: &str = env!("CARGO_BIN_EXE_wtm-service");

fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..1000 {
        if let Some(found) = f() {
            return found;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for {what}");
}

fn run(program: &str, args: &[&str]) {
    let done = Command::new(program).args(args).status().unwrap();
    assert!(done.success(), "{program} {args:?}");
}

/// Everything the test makes, gone at its end however that comes.
struct Fixture {
    unit: String,
    dir: PathBuf,
    service: Option<Child>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut s) = self.service.take() {
            let _ = s.kill();
            let _ = s.wait();
        }
        let _ = Command::new("systemctl")
            .args(["stop", "--quiet", &self.unit])
            .arg(format!("{}-other", self.unit))
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new() -> Self {
        let name = format!("wtm-test-service-{}", std::process::id());
        let dir = std::env::temp_dir().join(&name);
        std::fs::create_dir(&dir).unwrap();
        run(
            "systemd-run",
            &["--quiet", "--collect", "--unit", &name, "sleep", "300"],
        );
        Self {
            unit: name,
            dir,
            service: None,
        }
    }

    /// The group of a second unit, one that manages its groups itself.
    fn delegated_unit(&self) -> PathBuf {
        let name = format!("{}-other", self.unit);
        run(
            "systemd-run",
            &[
                "--quiet",
                "--collect",
                "--unit",
                &name,
                "-p",
                "Delegate=yes",
                "sleep",
                "300",
            ],
        );
        Path::new("/sys/fs/cgroup/system.slice").join(format!("{name}.service"))
    }

    fn socket(&self) -> String {
        self.dir.join("s.sock").display().to_string()
    }

    fn group(&self) -> PathBuf {
        Path::new("/sys/fs/cgroup/system.slice").join(format!("{}.service", self.unit))
    }

    /// The groups of caps in the unit.
    fn caps(&self) -> Vec<PathBuf> {
        let entries = std::fs::read_dir(self.group()).unwrap();
        let mut dirs: Vec<_> = entries.map(|e| e.unwrap().path()).collect();
        dirs.retain(|p| p.is_dir());
        dirs
    }

    fn start(&mut self) -> Client {
        let config = self.dir.join("config.toml");
        let child = Command::new(EXE)
            .arg("run")
            .arg("--config")
            .arg(&config)
            .args(["--socket", &self.socket()])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        self.service = Some(child);
        wait_for("the socket", || Client::connect_to(&self.socket()).ok())
    }

    /// The unit's process, as the service knows it: another program may
    /// reckon its start a little differently.
    fn target(&self, client: &mut Client) -> ProcessRef {
        wait_for("the unit's process", || {
            let Response::Snapshot(s) = client.call(&Request::Snapshot).unwrap() else {
                return None;
            };
            let procs = std::fs::read_to_string(self.group().join("cgroup.procs")).ok()?;
            let pid: u32 = procs.lines().next()?.parse().ok()?;
            let found = s
                .processes
                .iter()
                .find(|p| p.pid == pid && p.name == "sleep")?;
            Some(ProcessRef::from(found))
        })
    }

    fn end(&mut self, signal: &str) {
        let mut service = self.service.take().unwrap();
        run("kill", &[signal, &service.id().to_string()]);
        let done = service.wait().unwrap();
        assert_eq!(done.success(), signal == "-TERM", "{done}");
    }
}

fn status(client: &mut Client) -> Status {
    match client.call(&Request::Status).unwrap() {
        Response::Status(s) => s,
        other => panic!("{other:?}"),
    }
}

fn control(client: &mut Client, target: &ProcessRef, command: wtm_ipc::Command) {
    let request = Request::Control {
        target: target.clone(),
        command,
    };
    match client.call(&request).unwrap() {
        Response::Control(o) => assert_eq!(o[0].result, Ok(()), "{command:?}"),
        other => panic!("{other:?}"),
    }
}

fn limit(cpu: f32) -> wtm_ipc::Command {
    wtm_ipc::Command::Limit(Limits {
        cpu_percent: Some(cpu),
        memory_bytes: None,
    })
}

#[test]
#[ignore = "needs root and systemd"]
fn as_root_caps_through_the_socket_and_takes_them_back() {
    let mut f = Fixture::new();
    let mut client = f.start();
    assert!(client.is_admin());
    let target = f.target(&mut client);
    let s = status(&mut client);
    assert!(s.dry_run && s.managed.is_empty() && s.config_error.is_none());

    // By hand it acts in a dry run too.
    control(&mut client, &target, limit(10.0));
    let cap = f.caps().pop().expect("a group for the cap");
    let max = || std::fs::read_to_string(cap.join("cpu.max")).unwrap_or_default();
    let ten = max();
    control(&mut client, &target, limit(20.0));
    assert_ne!(max(), ten, "the new cap replaces the first");
    let twenty = max();
    assert_eq!(status(&mut client).managed[0].summary, "CPU ≤ 20.00%");

    // systemd drops the cap here; the next tick puts it back.
    run(
        "systemctl",
        &["set-property", "--runtime", &f.unit, "CPUWeight=90"],
    );
    wait_for("the cap to come back", || (max() == twenty).then_some(()));

    // Where it cannot be capped it is not said to be, and once it is back
    // the cap is too.
    let other = f.delegated_unit();
    let pid = target.pid.to_string();
    std::fs::write(other.join("cgroup.procs"), &pid).unwrap();
    wait_for("the cap to be given up", || {
        (status(&mut client).managed[0].summary == "none").then_some(())
    });
    assert!(f.caps().is_empty());
    std::fs::write(f.group().join("cgroup.procs"), &pid).unwrap();
    wait_for("the cap to be set again", || {
        (status(&mut client).managed[0].summary == "CPU ≤ 20.00%").then_some(())
    });
    assert_eq!(max(), twenty);

    control(&mut client, &target, wtm_ipc::Command::Unlimit);
    assert!(f.caps().is_empty() && status(&mut client).managed.is_empty());

    // A clean stop takes back what is still there.
    control(&mut client, &target, limit(20.0));
    drop(client);
    f.end("-TERM");
    assert!(f.caps().is_empty());
    assert!(!Path::new(&f.socket()).exists());

    // A crash cannot; the next start does.
    let mut client = f.start();
    let target = f.target(&mut client);
    control(&mut client, &target, limit(20.0));
    f.end("-KILL");
    assert_eq!(f.caps().len(), 1);
    run(EXE, &["cleanup"]);
    assert!(f.caps().is_empty());
    let procs = std::fs::read_to_string(f.group().join("cgroup.procs")).unwrap();
    assert_eq!(procs.trim(), target.pid.to_string(), "still in its unit");
}
