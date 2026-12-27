//! What the configuration may ask for on Linux. A setting the service there
//! would ignore is an error: the user would believe it is in force.

use crate::{Action, Config};

/// Refuses what the Linux service does not do.
pub(crate) fn check(config: &Config) -> Result<(), String> {
    for a in &config.governor.ladder {
        available(a).map_err(|e| format!("governor.ladder: {e}"))?;
    }
    for r in &config.rules {
        r.actions
            .iter()
            .try_for_each(available)
            .map_err(|e| format!("rule '{}': {e}", r.name))?;
        if r.when.as_ref().is_some_and(|w| w.gpu_above.is_some()) {
            return Err(format!(
                "rule '{}': when.gpu_above is not available on Linux: GPU load is not measured",
                r.name
            ));
        }
    }
    let default = Config::default();
    for (what, untouched) in [
        (
            "governor.protect_foreground",
            !config.governor.protect_foreground,
        ),
        ("history_days", config.history_days == default.history_days),
        ("block", config.block == default.block),
        ("[insights]", config.insights == default.insights),
        (
            "[memory_guard]",
            config.memory_guard == default.memory_guard,
        ),
        ("[swarm]", config.swarm == default.swarm),
        ("[reserve]", config.reserve == default.reserve),
        ("[game_mode]", config.game_mode == default.game_mode),
        ("[[limit]]", config.limits == default.limits),
        ("[[kill]]", config.kill == default.kill),
        ("[[pin]]", config.pins == default.pins),
        ("[[separate]]", config.separate == default.separate),
        (
            "[[reserve_cores]]",
            config.reserve_cores == default.reserve_cores,
        ),
        (
            "[[while_running]]",
            config.while_running == default.while_running,
        ),
    ] {
        if !untouched {
            return Err(format!("{what} is not available on Linux yet"));
        }
    }
    Ok(())
}

fn available(action: &Action) -> Result<(), String> {
    match action {
        Action::Priority(_)
        | Action::CpuCap(_)
        | Action::CpuCapRelative(_)
        | Action::Suspend
        | Action::Kill => Ok(()),
        Action::EcoQos
        | Action::IoPriority(_)
        | Action::MemoryPriority(_)
        | Action::MemoryCapMb(_)
        | Action::TrimMemory => Err(format!("\"{action}\" is not available on Linux")),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use wtm_core::{ProcessInfo, Snapshot, SystemStats};

    use super::*;
    use crate::{DEFAULT_CONFIG_TOML, Decision, Governor, GovernorConfig, PriorityLevel};
    use crate::{Rule, RuleEngine};

    fn checked(toml: &str) -> Result<Config, String> {
        let config = Config::from_toml(toml).map_err(|e| e.to_string())?;
        check(&config).map(|()| config)
    }

    #[test]
    fn the_default_file_and_its_examples_are_available() {
        let config = checked(DEFAULT_CONFIG_TOML).unwrap();
        assert!(config.dry_run);
        assert_eq!(config, Config::default());
        let start = DEFAULT_CONFIG_TOML.find("# [[rule]]").unwrap();
        let examples: Vec<_> = DEFAULT_CONFIG_TOML[start..]
            .lines()
            .map(|l| l.strip_prefix("# ").unwrap_or(l.trim_start_matches('#')))
            .collect();
        assert_eq!(checked(&examples.join("\n")).unwrap().rules.len(), 2);
    }

    #[test]
    fn what_would_be_ignored_is_refused() {
        let rule =
            |rest: &str| format!("[[rule]]\nname = \"r\"\nmatch = {{ name = \"x\" }}\n{rest}");
        for (toml, named) in [
            (
                "[governor]\nladder = [\"eco_qos\"]".to_owned(),
                "efficiency",
            ),
            (rule("actions = [{ memory_cap_mb = 100 }]"), "memory cap"),
            (rule("actions = [\"trim_memory\"]"), "trim memory"),
            (rule("actions = [{ io_priority = \"low\" }]"), "I/O"),
            (
                rule("when = { gpu_above = 50 }\nactions = [\"suspend\"]"),
                "gpu_above",
            ),
            (
                "[governor]\nprotect_foreground = true".to_owned(),
                "protect_foreground",
            ),
            ("[swarm]\nmin_count = 70".to_owned(), "[swarm]"),
            ("history_days = 3".to_owned(), "history_days"),
            (
                "[[limit]]\nname = \"x\"\ncpu_cores = 1".to_owned(),
                "[[limit]]",
            ),
            (
                "[[kill]]\nname = \"x\"\ncmdline = \"y\"".to_owned(),
                "[[kill]]",
            ),
        ] {
            let e = checked(&toml).unwrap_err();
            assert!(e.contains(named) && e.contains("Linux"), "{toml}: {e}");
        }
    }

    #[test]
    fn a_rule_that_would_end_every_program_is_refused() {
        let rule = |matcher: &str| {
            checked(&format!(
                "[[rule]]\nname = \"r\"\nmatch = {{ {matcher} }}\nactions = [\"kill\"]"
            ))
        };
        for all in [
            "name = \"*\"",
            "name = \"?*\"",
            "path = \"/*\"",
            "path = \"*/*\"",
            "path = \"/*\", cmdline = \"*\"",
            "name = \"wtm-service\"",
        ] {
            assert!(rule(all).is_err(), "{all}");
        }
        for some in ["name = \"xmrig*\"", "path = \"/tmp/*\""] {
            assert!(rule(some).is_ok(), "{some}");
        }
    }

    fn busy(pid: u32, name: &str, cpu: f32) -> ProcessInfo {
        ProcessInfo {
            io: Default::default(),
            cycle_percent: 0.0,
            pid,
            parent_pid: 1,
            name: name.into(),
            cpu_percent: cpu,
            cpu_time: Duration::ZERO,
            working_set: 0,
            private_working_set: 0,
            private_bytes: 0,
            thread_count: 1,
            handle_count: 1,
            session_id: 1,
            base_priority: 20,
            gpu_percent: 0.0,
            gpu_memory: 0,
            io_read_rate: 0.0,
            io_write_rate: 0.0,
            net_rx_rate: 0.0,
            net_tx_rate: 0.0,
            suspended: false,
            create_time: i64::from(pid) * 10,
            memory: Default::default(),
            gpu_detail: Default::default(),
        }
    }

    /// PIDs no process here has, so that none is this test or its parents.
    const FREE: u32 = 5_000_000;

    #[test]
    fn the_governor_climbs_its_ladder_and_spares_the_system() {
        let mut g = Governor::new(GovernorConfig::default());
        let snap = |cpu, processes| Snapshot {
            interval: Some(Duration::from_secs(1)),
            system: SystemStats {
                cpu_percent: cpu,
                ..Default::default()
            },
            processes,
            net_traced: false,
            taken_at_ms: 0,
        };
        let load = || {
            vec![
                busy(1, "systemd", 30.0),
                busy(FREE, "sshd", 30.0),
                busy(FREE + 1, "gnome-shell", 30.0),
                busy(FREE + 2, "stress", 40.0),
            ]
        };
        let start = Instant::now();
        let mut steps = Vec::new();
        for s in 0..=20 {
            for d in g.tick(start + Duration::from_secs(s), &snap(98.0, load())) {
                match d {
                    Decision::Apply { target, action, .. } => steps.push((target.pid, action)),
                    Decision::Restore { .. } => panic!("no recovery yet"),
                }
            }
        }
        let hog = FREE + 2;
        assert_eq!(
            steps,
            [
                (hog, Action::Priority(PriorityLevel::BelowNormal)),
                (hog, Action::CpuCap(20.0)),
                (hog, Action::CpuCap(10.0)),
            ]
        );
        let calm = |s| start + Duration::from_secs(s);
        assert!(g.tick(calm(21), &snap(10.0, load())).is_empty());
        let back = g.tick(calm(36), &snap(10.0, load()));
        assert!(matches!(&back[..], [Decision::Restore { target, .. }] if target.pid == hog));
    }

    #[test]
    fn rules_match_linux_names_and_paths_and_spare_the_system() {
        let config = checked(
            "[[rule]]\nname = \"tmp\"\nmatch = { path = \"/tmp/*\" }\nactions = [\"suspend\"]",
        )
        .unwrap();
        let rules: Vec<Rule> = config.rules;
        let mut engine = RuleEngine::new(rules);
        let procs = [
            busy(FREE, "worker", 0.0),
            busy(FREE + 1, "worker", 0.0),
            busy(FREE + 2, "sshd", 0.0),
        ];
        let decisions = engine.tick(Instant::now(), &procs, &mut |p, _| {
            Some(
                if p.pid == FREE {
                    "/usr/bin/worker"
                } else {
                    "/tmp/worker"
                }
                .into(),
            )
        });
        let hit: Vec<u32> = decisions.iter().map(|d| d.target().pid).collect();
        assert_eq!(hit, [FREE + 1]);
    }
}
