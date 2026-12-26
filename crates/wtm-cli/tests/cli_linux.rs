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
    let o = wtm(&["kill", "1"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("not available on Linux yet"));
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
