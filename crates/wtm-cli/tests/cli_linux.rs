//! Runs the real `wtm` binary on Linux.

#![cfg(target_os = "linux")]

use std::process::{Child, Command, Output, Stdio};

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wtm(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wtm"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn json(args: &[&str]) -> serde_json::Value {
    let o = wtm(args);
    assert!(o.status.success(), "{args:?}: {}", stderr(&o));
    serde_json::from_str(&stdout(&o)).unwrap()
}

#[test]
fn list_prints_summary_header_and_rows() {
    let o = wtm(&["list", "--sample-ms", "100", "-n", "5", "--sort", "mem"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].starts_with("CPU"), "{out}");
    assert!(lines[1].starts_with("GPU n/a"), "{out}");
    assert!(lines[2].contains("PID") && lines[2].contains("NAME"));
    assert_eq!(lines.len(), 8, "{out}");
}

#[test]
fn list_shows_command_lines() {
    let args = ["list", "--sample-ms", "100", "--sort", "pid", "--cmdline"];
    let out = stdout(&wtm(&args));
    assert!(out.lines().nth(2).unwrap().ends_with("COMMAND LINE"));
    assert!(
        out.lines()
            .any(|l| l.contains("  wtm ") && l.contains(&args.join(" "))),
        "{out}"
    );
}

#[test]
fn info_and_ports_find_a_child_and_a_listener() {
    let child = Guard(
        Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id().to_string();
    let out = stdout(&wtm(&["info", &pid]));
    assert!(out.contains(&format!("PID          {pid}\n")), "{out}");
    assert!(out.contains("Command      sleep 60\n"), "{out}");
    let info = json(&["info", &pid, "--json"]);
    assert_eq!(info[0]["process"]["name"], "sleep");
    assert_eq!(info[0]["details"]["command_line"], "sleep 60");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let ports = json(&["ports", "--json"]);
    let row = ports
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["port"] == port)
        .unwrap();
    assert_eq!(row["pid"], std::process::id());
    assert_eq!(row["reach"], "This PC only");
}

#[test]
fn errors_are_told_and_fail() {
    let o = wtm(&["info", "no-such-process-xyz"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no process matches"), "{}", stderr(&o));
    let o = wtm(&["limit", "1"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("not available on Linux"));
    let o = wtm(&["nonsense"]);
    assert!(stderr(&o).contains("unrecognized subcommand"));
}

#[test]
fn a_reader_that_stops_early_is_no_error() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wtm"))
        .args(["list", "--sample-ms", "300", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).is_empty(), "{}", stderr(&o));
}

/// Starts `sh -c script`, which waits for its input to stay alive.
fn shell(script: &str) -> Guard {
    Guard(
        Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

#[test]
fn suspends_resumes_and_ends_a_child() {
    let mut child = shell("read x");
    let pid = child.0.id().to_string();
    let state = || json(&["info", &pid, "--json"])[0]["details"]["state"].clone();
    let o = wtm(&["suspend", &pid]);
    assert!(stdout(&o).starts_with("OK    suspend"), "{}", stderr(&o));
    assert_eq!(state(), "stopped");
    let o = wtm(&["resume", &pid]);
    assert!(stdout(&o).starts_with("OK    resume"), "{}", stderr(&o));
    assert_ne!(state(), "stopped");
    let o = wtm(&["kill", &pid]);
    assert!(stdout(&o).starts_with("OK    kill"), "{}", stderr(&o));
    assert!(child.0.try_wait().unwrap().is_some());
}

/// Its own parent is this test: `wtm` must not end what it runs inside.
#[test]
fn never_ends_what_it_runs_inside() {
    let me = std::process::id().to_string();
    for args in [
        &["kill", &me][..],
        &["kill", "--tree", "--force", &me],
        &["suspend", &me],
    ] {
        let o = wtm(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(stderr(&o).contains("runs inside it"), "{}", stderr(&o));
    }
}

#[test]
fn free_port_previews_and_refuses_what_it_runs_inside() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    for args in [&["free-port", &port][..], &["free-port", &port, "--yes"]] {
        let o = wtm(args);
        assert!(stdout(&o).contains("not ended: protected"), "{args:?}");
        assert_eq!(o.status.success(), args.len() == 2, "{args:?}");
    }
}

/// Not a test: the server that [`free_port_ends_the_owner`] starts.
#[test]
#[ignore = "helper process"]
fn listener_helper() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    println!("port={}", listener.local_addr().unwrap().port());
    // Ends by itself when nobody ends it.
    std::thread::sleep(std::time::Duration::from_secs(30));
}

#[test]
fn free_port_ends_the_owner() {
    use std::io::{BufRead, BufReader};
    let mut server = Guard(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "listener_helper", "--ignored", "--nocapture"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let port = BufReader::new(server.0.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|l| Some(l.split_once("port=")?.1.trim().to_owned()))
        .unwrap();
    let preview = stdout(&wtm(&["free-port", &port]));
    assert!(preview.contains("would be ended"), "{preview}");
    assert!(server.0.try_wait().unwrap().is_none(), "only a preview");
    let o = wtm(&["free-port", &port, "--yes"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("ended"), "{}", stdout(&o));
    assert!(server.0.try_wait().unwrap().is_some());
}

#[test]
fn changes_priority_and_processors_of_a_child() {
    let child = shell("read x");
    let pid = child.0.id().to_string();
    let details = || json(&["info", &pid, "--json"])[0]["details"].clone();
    let o = wtm(&["priority", &pid, "idle"]);
    assert!(stdout(&o).contains(": nice 19"), "{}", stderr(&o));
    assert_eq!(details()["nice"], 19);
    let before = details()["cpus"].as_str().unwrap().to_owned();
    let o = wtm(&["affinity", &pid]);
    assert!(stdout(&o).ends_with(&format!(": CPUs {before}\n")));
    let first = before.split(['-', ',']).next().unwrap();
    let o = wtm(&["affinity", &pid, first]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(details()["cpus"], first);
    let o = wtm(&["affinity", &pid, "3-1"]);
    assert!(stderr(&o).contains("runs backwards"), "{}", stderr(&o));
}
