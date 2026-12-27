//! The command line on Linux: the commands that read, and those that act on
//! processes with the user's own rights. Of what needs the service, only
//! `limit` exists so far.

mod actions;
mod limit;

use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use clap::error::ErrorKind;
use clap::{Parser, Subcommand, ValueEnum};
use wtm_core::control::{self, ControlResult, PriorityClass, ProcessDetails};
use wtm_core::{ProcessInfo, Sampler};

use wtm_core::ports::PortUse;

use crate::{SortArg, list, parse, parse_port, port_uses, ports, table, top};
#[cfg(test)]
pub use actions::{cpu_list, hidden_owner, report, still_held};

#[derive(Parser)]
#[command(
    name = "wtm",
    version,
    about = "RustWTM - task manager (Linux preview)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Targets are PIDs or program names (case-insensitive); a name applies to
/// every process with that name.
#[derive(Subcommand)]
pub enum Command {
    /// Print a one-shot process listing
    List {
        #[arg(long, short, value_enum, default_value_t)]
        sort: SortArg,
        /// Show only the first N processes
        #[arg(long, short = 'n')]
        limit: Option<usize>,
        /// Sampling window used to measure CPU and disk rates
        #[arg(long, default_value_t = 1000, value_name = "MS")]
        sample_ms: u64,
        /// Also show each process's command line
        #[arg(long, short = 'c')]
        cmdline: bool,
        /// Print the sample as JSON (what was not measured is null)
        #[arg(long)]
        json: bool,
    },
    /// Live, auto-refreshing process monitor
    Top {
        #[arg(long, short, value_enum, default_value_t)]
        sort: SortArg,
        /// Refresh interval
        #[arg(long, short, default_value_t = 1000, value_name = "MS")]
        interval_ms: u64,
    },
    /// Show details of processes
    Info {
        #[arg(required = true)]
        targets: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Listening ports and the programs behind them
    Ports {
        /// Include bound UDP ports
        #[arg(long, short)]
        udp: bool,
        /// Only ports of well-known developer tools and servers
        #[arg(long, short)]
        known: bool,
        #[arg(long)]
        json: bool,
    },
    /// End processes: ask them to, and wait up to 5 seconds
    Kill {
        #[arg(required = true)]
        targets: Vec<String>,
        /// Also end all descendants
        #[arg(long, short)]
        tree: bool,
        /// End them at once, without a chance to save or clean up
        #[arg(long, short)]
        force: bool,
    },
    /// Freeze all threads of processes
    Suspend {
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Resume suspended processes
    Resume {
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Change the priority; raising one needs root
    Priority {
        target: String,
        #[arg(value_enum)]
        class: PriorityArg,
    },
    /// Show or set the processors a program may use, e.g. `0-3,6`
    Affinity {
        target: String,
        cpus: Option<String>,
    },
    /// Cap how much CPU processes and what they start may use; the service
    /// holds the caps, so it must run (needs root)
    #[command(group = clap::ArgGroup::new("what").required(true))]
    Limit {
        /// Each gets a cap of its own
        #[arg(required_unless_present = "list")]
        targets: Vec<String>,
        /// Share of the whole machine, e.g. `20` or `12.5%`
        #[arg(long, value_parser = parse::percent, value_name = "PERCENT", group = "what")]
        cpu: Option<f32>,
        /// Lift the caps set by hand
        #[arg(long, group = "what")]
        off: bool,
        /// Show everything the service holds back
        #[arg(long, group = "what", conflicts_with = "targets")]
        list: bool,
    },
    /// End whatever keeps a port busy, e.g. `wtm free-port 3000` (preview
    /// without --yes)
    FreePort {
        #[arg(value_parser = parse_port)]
        port: u16,
        #[arg(long, short)]
        yes: bool,
        /// Also end the processes it started
        #[arg(long, short)]
        tree: bool,
    },
}

/// Windows's classes but realtime, which can freeze a Linux machine.
#[derive(Clone, Copy, ValueEnum)]
pub enum PriorityArg {
    /// Nice 19
    Idle,
    /// Nice 10
    BelowNormal,
    /// Nice 0
    Normal,
    /// Nice -5
    AboveNormal,
    /// Nice -10
    High,
}

impl From<PriorityArg> for PriorityClass {
    fn from(p: PriorityArg) -> Self {
        match p {
            PriorityArg::Idle => Self::Idle,
            PriorityArg::BelowNormal => Self::BelowNormal,
            PriorityArg::Normal => Self::Normal,
            PriorityArg::AboveNormal => Self::AboveNormal,
            PriorityArg::High => Self::High,
        }
    }
}

/// The other commands of `wtm.exe`.
const WINDOWS_ONLY: &[&str] = &[
    "ai",
    "app-limit",
    "clean",
    "config",
    "cores",
    "dump",
    "eco",
    "gui-startup",
    "history",
    "kill-list",
    "mcp",
    "panic",
    "power",
    "repair",
    "risk",
    "sensors",
    "task-manager",
    "tasks",
    "trim",
    "tweaks",
];

/// The message for a command that `wtm.exe` has and this one does not.
pub fn windows_only(args: &[String], kind: ErrorKind) -> Option<String> {
    let name = args.get(1)?;
    (kind == ErrorKind::InvalidSubcommand && WINDOWS_ONLY.contains(&name.as_str()))
        .then(|| format!("`wtm {name}` is not available on Linux (`wtm --help` lists what is)"))
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            if let Some(message) = windows_only(&args, e.kind()) {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
            e.exit()
        }
    };
    match run(cli.command) {
        Ok(code) => code,
        // `wtm list | head` closes the pipe when it has seen enough.
        Err(e) if is_broken_pipe(&e) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

pub fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        let kind = cause
            .downcast_ref::<io::Error>()
            .map(io::Error::kind)
            .or_else(|| {
                cause
                    .downcast_ref::<serde_json::Error>()
                    .and_then(serde_json::Error::io_error_kind)
            });
        kind == Some(io::ErrorKind::BrokenPipe)
    })
}

fn run(command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::List {
            sort,
            limit,
            sample_ms,
            cmdline,
            json,
        } => list(sort.into(), limit, sample_ms, cmdline, json)?,
        Command::Top { sort, interval_ms } => {
            top::run(sort.into(), Duration::from_millis(interval_ms.max(100)))?;
        }
        Command::Info { targets, json } => {
            return info(&targets, json, &mut io::stdout().lock());
        }
        Command::Kill {
            targets,
            tree,
            force,
        } => return actions::kill(&targets, tree, force),
        Command::Suspend { targets } => return actions::suspend(&targets),
        Command::Resume { targets } => return actions::resume(&targets),
        Command::Priority { target, class } => return actions::priority(target, class.into()),
        Command::Affinity { target, cpus } => return actions::affinity(target, cpus.as_deref()),
        // Without `--cpu` and `--off` it is `--list`.
        Command::Limit {
            targets, cpu, off, ..
        } => {
            let change = cpu.map(limit::Change::Cap);
            return limit::run(&targets, change.or(off.then_some(limit::Change::Lift)));
        }
        Command::FreePort { port, yes, tree } => return actions::free_port(port, yes, tree),
        Command::Ports { udp, known, json } => {
            let (uses, procs) = port_uses()?;
            let mut out = io::stdout().lock();
            if json {
                serde_json::to_writer_pretty(&mut out, &ports::json(&uses, &procs, udp, known))?;
                writeln!(out)?;
            } else {
                ports::render(&uses, &procs, udp, known, &mut out)?;
                let hidden = |u: &PortUse| {
                    u.pid == 0
                        && (udp || u.protocol == wtm_core::Protocol::Tcp)
                        && (!known || u.known().is_some())
                };
                if uses.iter().any(hidden) {
                    let why = if control::reads_all_users() {
                        "No program holds the ports shown with ?; the kernel itself may."
                    } else {
                        "Programs shown as ? belong to other users: run with sudo to see them."
                    };
                    writeln!(out, "\n{why}")?;
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Sets what Linux does not tell to `null` in a process's JSON: 0 would read
/// as a measurement.
pub fn mark_unmeasured(row: &mut serde_json::Value, p: &ProcessInfo) {
    use serde_json::Value::Null;
    for field in ["gpu_percent", "gpu_memory", "gpu_detail", "cycle_percent"] {
        row[field] = Null;
    }
    for pool in ["paged_pool", "nonpaged_pool"] {
        row["memory"][pool] = Null;
    }
    if table::disk_measured(p) {
        for field in ["other", "other_bytes"] {
            row["io"][field] = Null;
        }
    } else {
        for field in ["io", "io_read_rate", "io_write_rate"] {
            row[field] = Null;
        }
    }
    if !table::handles_measured(p) {
        row["handle_count"] = Null;
    }
}

/// The processes `specs` select, each once, in order of first mention.
pub fn matching<'a>(
    specs: &[String],
    procs: &'a [ProcessInfo],
) -> anyhow::Result<Vec<&'a ProcessInfo>> {
    let mut out: Vec<&ProcessInfo> = Vec::new();
    for spec in specs {
        let before = out.len();
        let name = spec.to_lowercase();
        let pid = spec.parse::<u32>().ok();
        let mut matched = false;
        for p in procs {
            if pid.map_or_else(|| p.name.to_lowercase() == name, |pid| p.pid == pid) {
                matched = true;
                if !out[..before].iter().any(|o| o.pid == p.pid) {
                    out.push(p);
                }
            }
        }
        anyhow::ensure!(matched, "no process matches '{spec}'");
    }
    Ok(out)
}

fn info(specs: &[String], json: bool, out: &mut impl Write) -> anyhow::Result<ExitCode> {
    let procs = Sampler::new().sample()?.processes;
    let mut ok = true;
    let mut rows = Vec::new();
    for p in matching(specs, &procs)? {
        let details = control::inspect(&p.into());
        ok &= details.is_ok();
        if json {
            let mut process = serde_json::to_value(p)?;
            mark_unmeasured(&mut process, p);
            // One sample: nothing is a rate yet.
            process["net_rx_rate"] = serde_json::Value::Null;
            process["net_tx_rate"] = serde_json::Value::Null;
            rows.push(match details {
                Ok(d) => serde_json::json!({ "process": process, "details": d }),
                Err(e) => serde_json::json!({ "process": process, "error": e.to_string() }),
            });
        } else {
            describe(p, details, out)?;
        }
    }
    if json {
        serde_json::to_writer_pretty(&mut *out, &rows)?;
        writeln!(out)?;
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// The `info` lines of one process.
pub fn describe(
    p: &ProcessInfo,
    details: ControlResult<ProcessDetails>,
    out: &mut impl Write,
) -> io::Result<()> {
    let na = || "n/a".to_owned();
    let uptime = p
        .start_time()
        .and_then(|s| SystemTime::now().duration_since(s).ok())
        .map_or_else(na, wtm_core::format_duration);
    let size = |n: u64| table::bytes(n as f64);
    let mut lines = vec![
        ("PID", p.pid.to_string()),
        ("Name", p.name.clone()),
        ("Parent PID", p.parent_pid.to_string()),
        ("Session", p.session_id.to_string()),
        ("Uptime", uptime),
        ("CPU time", format!("{:.1}s", p.cpu_time.as_secs_f64())),
        (
            "Memory",
            format!(
                "{} private, {} resident, {} peak, {} swapped",
                size(p.private_working_set),
                size(p.working_set),
                size(p.memory.peak_working_set),
                size(p.private_bytes.saturating_sub(p.private_working_set)),
            ),
        ),
        ("Threads", p.thread_count.to_string()),
        (
            "Open files",
            if table::handles_measured(p) {
                p.handle_count.to_string()
            } else {
                na()
            },
        ),
    ];
    match details {
        Ok(d) => lines.extend([
            ("State", d.state),
            ("Path", d.path.unwrap_or_else(na)),
            ("Command", d.command_line.unwrap_or_else(na)),
            ("User", d.user.unwrap_or_else(na)),
            ("Nice", d.nice.to_string()),
            ("CPUs", d.cpus.unwrap_or_else(na)),
            ("Cgroup", d.cgroup.unwrap_or_else(na)),
            ("Protected", d.protected.unwrap_or_else(|| "no".into())),
        ]),
        Err(e) => lines.push(("Details", e.to_string())),
    }
    for (label, value) in lines {
        writeln!(out, "{label:<13}{value}")?;
    }
    writeln!(out)
}
