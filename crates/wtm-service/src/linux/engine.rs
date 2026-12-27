//! The sampling, decision and enforcement loop on Linux.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;
use tracing::{error, warn};
use wtm_core::control::{self, ProcessRef};
use wtm_core::{ProcessInfo, Sampler, Snapshot, StartWatcher};
use wtm_ipc::{Command, Outcome, Status};
use wtm_policy::{
    Action, Config, DEFAULT_CONFIG_TOML, Decision, Detail, Governor, RuleEngine, Source,
};

use super::ipc_server;
use crate::events::EventLog;
use crate::executor::Executor;

#[derive(Debug, Clone)]
pub struct Paths {
    pub config: PathBuf,
    pub socket: String,
}

pub enum EngineMsg {
    Stop,
    /// Processes that appeared since the last watcher poll.
    Started(Vec<ProcessInfo>),
    Control {
        target: ProcessRef,
        command: Command,
        reply: Sender<Outcome>,
    },
}

/// State published by the engine for clients.
#[derive(Debug, Default)]
pub struct Shared {
    pub snapshot: RwLock<Option<Arc<Snapshot>>>,
    pub status: RwLock<Status>,
    pub events: EventLog,
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// The configuration, and why the file could not be used when the built-in
/// defaults, a dry run, stand in for it.
fn load_config(path: &Path) -> anyhow::Result<(Config, Option<String>)> {
    if !path.exists() {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        std::fs::write(path, DEFAULT_CONFIG_TOML)
            .with_context(|| format!("writing default config to {}", path.display()))?;
    }
    Ok(match Config::load(path) {
        Ok(c) => (c, None),
        Err(e) => (Config::default(), Some(e.to_string())),
    })
}

/// What the engine decides with, and what carries it out.
struct Engine<'a> {
    paths: &'a Paths,
    config: Config,
    config_error: Option<String>,
    config_seen: Option<SystemTime>,
    governor: Governor,
    rules: RuleEngine,
    executor: Executor,
    details: Details,
    shared: Arc<Shared>,
    /// Whether some rule acts on processes as they start.
    watch_starts: Arc<AtomicBool>,
}

/// Runs until [`EngineMsg::Stop`] arrives (or all senders are dropped), then
/// takes back everything it applied. `tx` is handed to the server.
pub fn run(paths: &Paths, tx: Sender<EngineMsg>, rx: &Receiver<EngineMsg>) -> anyhow::Result<()> {
    // First: it fails while another instance runs, whose caps the clean-up
    // below would take for leftovers.
    let shared = Arc::new(Shared::default());
    let server = ipc_server::start(shared.clone(), tx.clone(), &paths.socket)?;
    let (lifted, errors) = control::lift_leftovers();
    if lifted > 0 {
        shared.events.info(
            None,
            format!("lifted {lifted} CPU caps an earlier run had left"),
        );
    }
    for e in errors {
        shared
            .events
            .warn(None, format!("a CPU cap of an earlier run stays: {e}"));
    }

    let mut engine = Engine::new(paths, shared)?;
    let stop = Arc::new(AtomicBool::new(false));
    let watcher = spawn_watcher(tx, stop.clone(), engine.watch_starts.clone())?;
    let mut sampler = Sampler::new();
    let mut next_tick = Instant::now();
    'run: loop {
        // Serve requests until the next sample is due.
        loop {
            match rx.recv_timeout(next_tick.saturating_duration_since(Instant::now())) {
                Ok(EngineMsg::Stop) | Err(RecvTimeoutError::Disconnected) => break 'run,
                Ok(EngineMsg::Started(started)) => engine.started(&started),
                Ok(EngineMsg::Control {
                    target,
                    command,
                    reply,
                }) => {
                    let _ = reply.send(engine.control(&target, command));
                    engine.publish_status();
                }
                Err(RecvTimeoutError::Timeout) => break,
            }
        }
        next_tick = Instant::now() + Duration::from_millis(engine.config.sample_interval_ms);
        engine.reload_if_changed();
        match sampler.sample() {
            Ok(snap) => engine.tick(Arc::new(snap)),
            Err(e) => warn!(error = %e, "sampling failed"),
        }
    }

    engine
        .shared
        .events
        .info(None, "stopping; restoring all processes");
    engine.executor.restore_all("service stopping");
    stop.store(true, Ordering::SeqCst);
    let _ = watcher.join();
    server.shutdown();
    Ok(())
}

impl<'a> Engine<'a> {
    fn new(paths: &'a Paths, shared: Arc<Shared>) -> anyhow::Result<Self> {
        let (config, config_error) = load_config(&paths.config)?;
        if let Some(e) = &config_error {
            shared.events.warn(
                None,
                format!("configuration invalid, running on defaults (dry run): {e}"),
            );
        }
        shared.events.info(
            None,
            format!(
                "engine started (dry_run={}, governor={}, rules={})",
                config.dry_run,
                config.governor.enabled,
                config.rules.len()
            ),
        );
        let engine = Self {
            paths,
            config_seen: modified(&paths.config),
            governor: Governor::new(config.governor.clone()),
            rules: RuleEngine::new(config.rules.clone()),
            executor: Executor::new(config.dry_run, shared.events.clone()),
            details: Details::default(),
            watch_starts: Arc::new(AtomicBool::new(watches_starts(&config))),
            config,
            config_error,
            shared,
        };
        engine.publish_status();
        Ok(engine)
    }

    fn reload_if_changed(&mut self) {
        let seen = modified(&self.paths.config);
        if seen == self.config_seen {
            return;
        }
        self.config_seen = seen;
        let events = self.shared.events.clone();
        let new = match Config::load(&self.paths.config) {
            Ok(new) => new,
            Err(e) => {
                events.warn(None, format!("config reload failed, keeping previous: {e}"));
                self.config_error = Some(e.to_string());
                return;
            }
        };
        // What the old settings applied is taken back and judged anew. In a
        // changed mode everything is: dry run took its previews as done.
        let mode = new.dry_run != self.config.dry_run;
        if new.rules != self.config.rules {
            self.executor
                .restore_sources(&[Source::Rule], "rules changed");
        }
        if new.governor != self.config.governor {
            self.executor
                .restore_sources(&[Source::Governor], "governor settings changed");
        }
        self.executor.set_dry_run(new.dry_run);
        if mode || new.governor != self.config.governor {
            self.governor = Governor::new(new.governor.clone());
        }
        if mode || new.rules != self.config.rules {
            self.rules = RuleEngine::new(new.rules.clone());
        }
        self.watch_starts
            .store(watches_starts(&new), Ordering::Relaxed);
        events.info(
            None,
            format!(
                "config reloaded{}: {} rules",
                if new.dry_run { " (dry run)" } else { "" },
                new.rules.len()
            ),
        );
        self.config = new;
        self.config_error = None;
    }

    fn started(&mut self, started: &[ProcessInfo]) {
        let details = &mut self.details;
        let decisions = self
            .rules
            .on_started(Instant::now(), started, &mut |p, d| details.get(p, d));
        self.execute(&decisions);
    }

    fn execute(&mut self, decisions: &[Decision]) {
        for d in decisions {
            // Failures are in the event log, and tried again by the executor.
            let _ = self.executor.execute(d);
        }
    }

    fn tick(&mut self, snap: Arc<Snapshot>) {
        let live: HashSet<(u32, i64)> = snap
            .processes
            .iter()
            .map(|p| (p.pid, p.create_time))
            .collect();
        self.executor.forget_exited(&live);
        self.executor.hold_limits();
        self.executor.follow_up_kills(control::PATIENCE);
        self.details.keep(&live);

        let now = Instant::now();
        let mut decisions = self.governor.tick(now, &snap);
        let details = &mut self.details;
        decisions.extend(
            self.rules
                .tick(now, &snap.processes, &mut |p, d| details.get(p, d)),
        );
        self.execute(&decisions);

        *self
            .shared
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(snap);
        self.publish_status();
    }

    fn publish_status(&self) {
        let c = &self.config;
        *self
            .shared
            .status
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Status {
            dry_run: c.dry_run,
            governor_enabled: c.governor.enabled,
            high_cpu_percent: c.governor.high_cpu_percent,
            recover_cpu_percent: c.governor.recover_cpu_percent,
            rules: c.rules.len(),
            config_path: self.paths.config.display().to_string(),
            managed: self.executor.managed(),
            config_error: self.config_error.clone(),
            ..Status::default()
        };
    }

    /// Caps set by hand go through the executor, so that they add to those
    /// of the governor and the rules. They hold in a dry run too.
    fn control(&mut self, target: &ProcessRef, command: Command) -> Outcome {
        let result = match command {
            Command::Limit(limits) => match (limits.cpu_percent, limits.memory_bytes) {
                (_, Some(_)) => Err("a memory cap is not available on Linux".into()),
                (Some(c), None) if c > 0.0 && c <= 100.0 => {
                    self.executor.execute(&Decision::Apply {
                        source: Source::Manual,
                        target: target.clone(),
                        action: Action::CpuCap(c),
                        reason: "manual".into(),
                    })
                }
                _ => Err("the CPU cap must be above 0 and at most 100 percent".into()),
            },
            Command::Unlimit => {
                let sources = self.executor.sources(target);
                if sources.contains(&Source::Manual) {
                    self.executor.execute(&Decision::Restore {
                        source: Source::Manual,
                        target: target.clone(),
                        reason: "manual".into(),
                    })
                } else if sources.is_empty() {
                    Err("RustWTM does not limit it".into())
                } else {
                    let names: Vec<_> = sources.iter().map(|s| format!("{s:?}")).collect();
                    Err(format!(
                        "no limit set by hand; the present one comes from {} and goes when that lets go",
                        names.join(", ")
                    ))
                }
            }
            _ => Err("on Linux the service only sets and lifts limits".into()),
        };
        Outcome {
            target: target.clone(),
            result,
        }
    }
}

/// What rules ask about a process, read once per process.
#[derive(Debug, Default)]
struct Details {
    paths: HashMap<(u32, i64), Option<String>>,
    command_lines: HashMap<(u32, i64), Option<String>>,
}

impl Details {
    fn get(&mut self, p: &ProcessInfo, detail: Detail) -> Option<String> {
        let target = || ProcessRef::from(p);
        let key = (p.pid, p.create_time);
        match detail {
            Detail::Path => self
                .paths
                .entry(key)
                .or_insert_with(|| control::inspect(&target()).ok()?.path),
            Detail::CommandLine => self
                .command_lines
                .entry(key)
                .or_insert_with(|| control::command_line(&target()).ok()),
        }
        .clone()
    }

    fn keep(&mut self, live: &HashSet<(u32, i64)>) {
        self.paths.retain(|k, _| live.contains(k));
        self.command_lines.retain(|k, _| live.contains(k));
    }
}

const WATCH_INTERVAL: Duration = Duration::from_millis(250);

/// Only rules without a `when` act on processes as they start.
fn watches_starts(config: &Config) -> bool {
    config.rules.iter().any(|r| r.when.is_none())
}

/// Polls for new processes between full samples, while `wanted`, so that
/// rules without a condition act within a fraction of a second.
fn spawn_watcher(
    tx: Sender<EngineMsg>,
    stop: Arc<AtomicBool>,
    wanted: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("start-watcher".into())
        .spawn(move || {
            let mut watcher: Option<StartWatcher> = None;
            let mut warned = false;
            while !stop.load(Ordering::SeqCst) {
                if wanted.load(Ordering::Relaxed) {
                    match watcher.get_or_insert_with(StartWatcher::new).poll() {
                        Ok(started) if !started.is_empty() => {
                            if tx.send(EngineMsg::Started(started)).is_err() {
                                return;
                            }
                        }
                        Ok(_) => {}
                        Err(e) if !warned => {
                            error!(error = %e, "watching for new processes failed");
                            warned = true;
                        }
                        Err(_) => {}
                    }
                } else {
                    // Primed afresh when wanted again: what started
                    // meanwhile was seen by the full samples.
                    watcher = None;
                }
                std::thread::sleep(WATCH_INTERVAL);
            }
        })
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
