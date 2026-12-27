use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use wtm_core::Sampler;
use wtm_core::control::{self, ControlError};

use crate::linux::{
    Cli, Command, cpu_list, describe, hidden_owner, is_broken_pipe, mark_unmeasured, matching,
    report, still_held,
};
use crate::{list_json, owners_then};

/// Accepts `budget` writes, then fails.
pub(crate) struct FailingWriter {
    pub(crate) budget: usize,
}

impl Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.budget == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.budget -= 1;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn parses_the_commands() {
    let cli = Cli::try_parse_from(["wtm", "list", "--json", "-n", "3"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::List {
            json: true,
            limit: Some(3),
            ..
        }
    ));
    let cli = Cli::try_parse_from(["wtm", "ports", "-uk"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Ports {
            udp: true,
            known: true,
            json: false
        }
    ));
    assert!(Cli::try_parse_from(["wtm", "top", "--sort", "mem"]).is_ok());
    assert!(Cli::try_parse_from(["wtm", "info"]).is_err());
    let cli = Cli::try_parse_from(["wtm", "kill", "-t", "7", "web"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Kill { targets, tree: true, force: false } if targets == ["7", "web"]
    ));
    let cli = Cli::try_parse_from(["wtm", "free-port", ":3000"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::FreePort {
            port: 3000,
            yes: false,
            tree: false
        }
    ));
    for good in [
        &["wtm", "limit", "node", "1", "--cpu", "12.5%"][..],
        &["wtm", "limit", "node", "--off"],
        &["wtm", "limit", "--list"],
    ] {
        assert!(Cli::try_parse_from(good).is_ok(), "{good:?}");
    }
    for bad in [
        &["wtm", "kill"][..],
        &["wtm", "limit", "1"],
        &["wtm", "limit", "--cpu", "20"],
        &["wtm", "limit", "1", "--cpu", "0"],
        &["wtm", "limit", "1", "--cpu", "20", "--off"],
        &["wtm", "limit", "1", "--list"],
        &["wtm", "priority", "1", "realtime"],
    ] {
        assert!(Cli::try_parse_from(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn failures_go_to_stderr_and_set_the_exit_code() {
    let target = |pid| control::ProcessRef {
        pid,
        create_time: 1,
        name: "web".into(),
    };
    let run = |outcomes: &[_]| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = report("kill", outcomes, |()| "!".into(), &mut out, &mut err).unwrap();
        let text = |b| String::from_utf8(b).unwrap();
        (code, text(out), text(err))
    };
    let (code, out, err) = run(&[(target(7), Ok(()))]);
    assert_eq!((code, err.as_str()), (ExitCode::SUCCESS, ""));
    assert_eq!(out, "OK    kill             7  web!\n");
    let failed = ControlError::StillRunning { pid: 8, secs: 5 };
    let (code, out, err) = run(&[(target(8), Err(failed)), (target(7), Ok(()))]);
    assert_eq!(code, ExitCode::FAILURE);
    assert!(out.contains("OK") && !out.contains("FAIL"), "{out}");
    assert!(
        err.contains("FAIL") && err.contains("`wtm kill --force 8`"),
        "{err}"
    );
}

#[test]
fn cpu_lists() {
    assert_eq!(cpu_list("0-2, 6").unwrap(), [0, 1, 2, 6]);
    assert_eq!(cpu_list("100").unwrap(), [100], "more than 64 is fine");
    for bad in ["", "3-1", "0xF", "1,", "-1", "1024", "0-99999999999"] {
        assert!(cpu_list(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_port_held_by_someone_unseen_is_not_free() {
    let procs = Sampler::new().sample().unwrap().processes;
    let me = procs.iter().find(|p| p.pid == std::process::id()).unwrap();
    let held = |pid| {
        [wtm_core::ports::PortUse {
            protocol: wtm_core::Protocol::Tcp,
            port: 80,
            addresses: Vec::new(),
            pid,
            connections: 0,
        }]
    };
    assert!(hidden_owner(&held(0), 80) && !hidden_owner(&held(0), 81));
    assert!(!hidden_owner(&held(me.pid), 80));
    assert_eq!(still_held(&held(me.pid), &procs, 81), None);
    let text = still_held(&held(me.pid), &procs, 80).unwrap();
    assert!(text.contains(&format!("(PID {})", me.pid)), "{text}");
    assert!(
        still_held(&held(0), &procs, 80)
            .unwrap()
            .contains("in use.")
    );
}

#[test]
fn a_process_started_after_the_port_lookup_is_no_owner() {
    let procs = Sampler::new().sample().unwrap().processes;
    let me = std::process::id();
    let started = procs
        .iter()
        .find(|p| p.pid == me)
        .unwrap()
        .start_time()
        .unwrap();
    let before = owners_then(procs.clone(), started - Duration::from_secs(1));
    assert!(before.iter().all(|p| p.pid != me));
    assert!(before.iter().any(|p| p.pid == 1), "init stays");
    assert!(owners_then(procs, started).iter().any(|p| p.pid == me));
}

#[test]
fn what_is_not_measured_is_null() {
    let mut snap = Sampler::new().sample().unwrap();
    snap.processes.retain(|p| p.pid == std::process::id());
    let value = list_json(&snap, true, |_| Some("cmd".into())).unwrap();
    assert!(value["system"]["gpu_percent"].is_null());
    assert!(value["system"]["cpu_percent"].is_number());
    let row = &value["processes"][0];
    for field in ["net_rx_rate", "gpu_percent", "gpu_detail", "cycle_percent"] {
        assert!(row[field].is_null(), "{field}: {row}");
    }
    assert!(row["memory"]["paged_pool"].is_null());
    assert!(row["memory"]["page_faults"].is_u64());
    assert!(row["io"]["reads"].is_u64(), "own process: readable");
    assert!(row["io"]["other"].is_null() && row["io"]["other_bytes"].is_null());
    assert!(row["handle_count"].is_u64());
    assert_eq!(row["command_line"], "cmd");

    let mut other = snap.processes.remove(0);
    other.io = Default::default();
    let line = crate::table::row(&other, usize::MAX, false);
    assert!(line.contains(" 0 B  "), "readable, did nothing: {line}");
    other.pid = u32::MAX;
    let mut row = serde_json::to_value(&other).unwrap();
    mark_unmeasured(&mut row, &other);
    assert!(row["io"].is_null() && row["io_read_rate"].is_null());
    let line = crate::table::row(&other, usize::MAX, false);
    assert!(
        !line.contains(" B  "),
        "no 0 B for unknown disk use: {line}"
    );

    assert!(!snap.system.disks.is_empty() || value["system"]["io_read_rate"].is_null());
    snap.system.disks.clear();
    let value = list_json(&snap, false, |_| None).unwrap();
    assert!(value["system"]["io_read_rate"].is_null());
    assert!(crate::table::io_summary(&snap.system).ends_with("Disk n/a"));
}

#[test]
fn a_link_speed_nobody_tells_is_null() {
    let mut snap = Sampler::new().sample().unwrap();
    snap.system.net_adapters = [0, 1_000_000_000]
        .map(|link_speed| wtm_core::NetAdapterUsage {
            link_speed,
            ..Default::default()
        })
        .into();
    let value = list_json(&snap, false, |_| None).unwrap();
    let adapters = &value["system"]["net_adapters"];
    assert!(adapters[0]["link_speed"].is_null(), "{adapters}");
    assert_eq!(adapters[1]["link_speed"], 1_000_000_000);
    assert_eq!(adapters[0]["rx_rate"], 0.0, "measured: stays");
}

#[test]
fn names_and_pids_select_each_process_once() {
    let base = Sampler::new().sample().unwrap().processes.swap_remove(0);
    let procs: Vec<_> = [(10, "Web"), (11, "bash"), (12, "web")]
        .map(|(pid, name)| wtm_core::ProcessInfo {
            pid,
            name: name.into(),
            ..base.clone()
        })
        .into();
    let pids = |specs: &[&str]| -> anyhow::Result<Vec<u32>> {
        let specs: Vec<String> = specs.iter().map(|s| (*s).to_owned()).collect();
        Ok(matching(&specs, &procs)?.iter().map(|p| p.pid).collect())
    };
    assert_eq!(pids(&["web"]).unwrap(), [10, 12]);
    assert_eq!(pids(&["12", "WEB", "12"]).unwrap(), [12, 10]);
    let e = pids(&["bash", "nope"]).unwrap_err();
    assert_eq!(e.to_string(), "no process matches 'nope'");
}

#[test]
fn details_or_the_reason_they_are_missing() {
    let procs = Sampler::new().sample().unwrap().processes;
    let me = procs.iter().find(|p| p.pid == std::process::id()).unwrap();
    let text = |details| {
        let mut out = Vec::new();
        describe(me, details, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    let full = text(control::inspect(&me.into()));
    assert!(
        full.contains(&format!("PID          {}\n", me.pid)),
        "{full}"
    );
    assert!(full.contains("Protected    RustWTM itself\n"), "{full}");
    let denied = text(Err(ControlError::AccessDenied { pid: me.pid }));
    assert!(denied.contains("Details      access denied"), "{denied}");
}

#[test]
fn a_closed_pipe_is_recognized_through_json_too() {
    let pipe = || io::Error::from(io::ErrorKind::BrokenPipe);
    assert!(is_broken_pipe(&pipe().into()));
    let json = serde_json::to_writer(FailingWriter { budget: 0 }, &[1]).unwrap_err();
    assert!(is_broken_pipe(&json.into()));
    assert!(!is_broken_pipe(&anyhow::anyhow!("other")));
}
