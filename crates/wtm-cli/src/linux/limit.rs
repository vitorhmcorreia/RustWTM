//! `wtm limit`: CPU caps, which the service holds.

use std::io::{self, Write};
use std::process::ExitCode;

use wtm_core::control::{Limits, ProcessRef};
use wtm_ipc::{Client, Command, Request, Response};

use super::matching;

/// What to do with the processes named on the command line.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Change {
    /// Percent of the whole machine.
    Cap(f32),
    Lift,
}

type Ask<'a> = &'a mut dyn FnMut(&Request) -> io::Result<Response>;

pub fn run(specs: &[String], change: Option<Change>) -> anyhow::Result<ExitCode> {
    let mut client = Client::connect()
        .map_err(|e| anyhow::Error::msg(unreachable(&e, wtm_core::control::reads_all_users())))?;
    let ask: Ask = &mut |r| client.call(r);
    let (mut out, mut err) = (io::stdout().lock(), io::stderr().lock());
    match change {
        Some(change) => set(specs, change, ask, &mut out, &mut err),
        None => list(ask, &mut out),
    }
}

/// Why the service could not be asked, and what to do about it.
pub fn unreachable(e: &io::Error, root: bool) -> String {
    match e.kind() {
        io::ErrorKind::PermissionDenied if !root => {
            "only root may ask the RustWTM service: run this with sudo".into()
        }
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            "the RustWTM service is not running, and it is what holds the caps; \
             docs/usage.md tells how to install it"
                .into()
        }
        _ => format!("asking the RustWTM service: {e}"),
    }
}

fn unexpected<T>(response: Response) -> anyhow::Result<T> {
    match response {
        Response::Error(e) => anyhow::bail!("the RustWTM service: {e}"),
        _ => anyhow::bail!("the RustWTM service gave an answer to another question"),
    }
}

/// Caps every process `specs` select or lifts its cap; a line for each.
pub fn set(
    specs: &[String],
    change: Change,
    ask: Ask,
    out: &mut impl Write,
    err: &mut impl Write,
) -> anyhow::Result<ExitCode> {
    // The service's own list: it knows processes by the start times there.
    let procs = match ask(&Request::Snapshot)? {
        Response::Snapshot(s) => s.processes,
        other => return unexpected(other),
    };
    let (verb, command) = match change {
        Change::Cap(percent) => {
            let limits = Limits {
                cpu_percent: Some(percent),
                memory_bytes: None,
            };
            ("limit", Command::Limit(limits))
        }
        Change::Lift => ("unlimit", Command::Unlimit),
    };
    let mut code = ExitCode::SUCCESS;
    for p in matching(specs, &procs)? {
        let target = ProcessRef::from(p);
        let outcomes = match ask(&Request::Control { target, command })? {
            Response::Control(outcomes) => outcomes,
            other => return unexpected(other),
        };
        for o in outcomes {
            let t = o.target;
            match o.result {
                Ok(()) => writeln!(out, "OK    {verb:<10} {:>7}  {}", t.pid, t.name)?,
                Err(e) => {
                    code = ExitCode::FAILURE;
                    writeln!(err, "FAIL  {verb:<10} {:>7}  {}: {e}", t.pid, t.name)?;
                }
            }
        }
    }
    Ok(code)
}

/// Everything the service holds back, by whom and how.
pub fn list(ask: Ask, out: &mut impl Write) -> anyhow::Result<ExitCode> {
    let status = match ask(&Request::Status)? {
        Response::Status(s) => s,
        other => return unexpected(other),
    };
    if status.managed.is_empty() {
        writeln!(out, "The service holds nothing back.")?;
    } else {
        writeln!(out, "{:>7}  {:<24} {:<20} STATE", "PID", "NAME", "BY")?;
    }
    for m in &status.managed {
        let by: Vec<String> = m.sources.iter().map(|s| format!("{s:?}")).collect();
        let (pid, name, by) = (m.target.pid, &m.target.name, by.join(", ").to_lowercase());
        writeln!(out, "{pid:>7}  {name:<24} {by:<20} {}", m.summary)?;
    }
    if let Some(e) = &status.config_error {
        writeln!(out, "\nThe configuration is not in use: {e}")?;
    } else if status.dry_run {
        writeln!(
            out,
            "\nDry run: the governor and the rules only log what they would do."
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wtm_core::ProcessInfo;
    use wtm_ipc::{Managed, Outcome, Status};
    use wtm_policy::Source;

    fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn caps_what_the_service_lists_and_reports_each() {
        let mut snapshot = wtm_core::Sampler::new().sample().unwrap();
        let mut two: Vec<ProcessInfo> = snapshot.processes.drain(..).take(2).collect();
        for (p, (pid, create_time)) in two.iter_mut().zip([(5_000_001, 7), (5_000_002, 8)]) {
            (p.pid, p.create_time, p.name) = (pid, create_time, "busy".into());
        }
        snapshot.processes = two;
        let mut asked = Vec::new();
        let mut ask = |r: &Request| {
            Ok(match r {
                Request::Snapshot => Response::Snapshot(snapshot.clone()),
                Request::Control { target, command } => {
                    asked.push((target.pid, target.create_time, *command));
                    let refused = target.pid == 5_000_002;
                    Response::Control(vec![Outcome {
                        target: target.clone(),
                        result: if refused { Err("no".into()) } else { Ok(()) },
                    }])
                }
                other => panic!("{other:?}"),
            })
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let busy = ["Busy".to_owned()];
        let cap = Change::Cap(20.0);
        let code = set(&busy, cap, &mut ask, &mut out, &mut err).unwrap();
        assert_eq!(code, ExitCode::FAILURE, "one failed");
        assert_eq!(text(out), "OK    limit      5000001  busy\n");
        assert_eq!(text(err), "FAIL  limit      5000002  busy: no\n");
        let limits = Limits {
            cpu_percent: Some(20.0),
            memory_bytes: None,
        };
        let command = Command::Limit(limits);
        assert_eq!(asked, [(5_000_001, 7, command), (5_000_002, 8, command)]);
    }

    #[test]
    fn lists_who_holds_what_and_says_when_it_is_a_dry_run() {
        let mut status = Status {
            dry_run: true,
            ..Status::default()
        };
        let show = |status: &Status| {
            let mut out = Vec::new();
            list(&mut |_| Ok(Response::Status(status.clone())), &mut out).unwrap();
            text(out)
        };
        assert!(show(&status).starts_with("The service holds nothing back.\n\nDry run"));
        status.dry_run = false;
        status.managed.push(Managed {
            target: ProcessRef {
                pid: 42,
                create_time: 0,
                name: "busy".into(),
            },
            sources: vec![Source::Governor, Source::Manual],
            summary: "CPU ≤ 20%".into(),
        });
        let shown = show(&status);
        assert!(shown.contains("42  busy"), "{shown}");
        assert!(shown.contains("governor, manual") && shown.contains("CPU ≤ 20%"));
        assert!(!shown.contains("Dry run"));
        status.config_error = Some("line 3".into());
        assert!(show(&status).contains("not in use: line 3"));
    }

    #[test]
    fn says_what_to_do_when_the_service_cannot_be_asked() {
        let denied = io::ErrorKind::PermissionDenied.into();
        assert!(unreachable(&denied, false).contains("sudo"));
        assert!(!unreachable(&denied, true).contains("sudo"));
        let absent = io::ErrorKind::NotFound.into();
        assert!(unreachable(&absent, true).contains("not running"));
        let answer = |_: &Request| Ok(Response::Error("no snapshot yet".into()));
        let e = list(&mut { answer }, &mut Vec::new()).unwrap_err();
        assert!(e.to_string().contains("no snapshot yet"));
    }
}
