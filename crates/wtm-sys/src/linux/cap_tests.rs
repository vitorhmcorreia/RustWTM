use super::*;
use crate::linux::procfs::{Stat, TICK};
use std::process::Command;

#[test]
fn a_cap_is_a_share_of_the_whole_machine() {
    // As on Windows: 100% is every processor.
    assert_eq!(quota(100.0, 8), "800000 100000");
    assert_eq!(quota(12.5, 8), "100000 100000");
    assert_eq!(quota(2.5, 8), "20000 100000");
    for tiny in [0.01, 0.0, -5.0, f32::NAN] {
        assert_eq!(quota(tiny, 8), "1000 100000", "{tiny}");
    }
}

#[test]
fn finds_the_group_or_says_why_there_is_none() {
    let text = "1:name=systemd:/x\n0::/system.slice/nginx.service\n";
    assert_eq!(place(text).unwrap(), "system.slice/nginx.service");
    assert!(matches!(
        place("4:cpu:/docker/ab\n"),
        Err(Error::Unsupported(_))
    ));
    for none in ["0::/\n", "0::/a.scope (deleted)\n", "0::/../../b\n"] {
        assert!(matches!(place(none), Err(Error::Refused(_))), "{none}");
    }
}

/// A folder with the files the kernel would put there.
struct Tree(PathBuf);

impl Tree {
    fn new(test: &str) -> Self {
        let name = format!("wtm-cap-test-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn group(&self, path: &str, kind: &str, controls: &str) -> PathBuf {
        let dir = self.0.join(path);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.type"), kind).unwrap();
        std::fs::write(dir.join("cgroup.subtree_control"), controls).unwrap();
        dir
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn leaves_groups_with_others_inside_alone() {
    let tree = Tree::new("check");
    let unit = tree.group("a.service", "domain\n", "");
    check(&unit).unwrap();
    tree.group("a.service/wtm-cap-12", "threaded\n", "");
    check(&unit).unwrap();
    // A second process of the unit may be capped; one inside a cap may not.
    let refused = |g: &Path| matches!(check(g), Err(Error::Refused(_)));
    assert!(refused(&unit.join("wtm-cap-12")));
    tree.group("a.service/wtm-cap-x", "domain\n", "");
    assert!(refused(&unit), "a group someone else made");
    assert!(refused(&tree.group("b.service", "threaded\n", "")));
    assert!(refused(&tree.group("c.service", "domain invalid\n", "")));
}

#[test]
fn switches_the_controller_on_only_where_it_is_off() {
    let tree = Tree::new("enable");
    tree.group("", "domain\n", "cpuset cpu memory\n");
    tree.group("s.slice", "domain\n", "cpuset memory\n");
    let unit = tree.group("s.slice/a.service", "domain\n", "");
    enable_cpu(&tree.0, &unit).unwrap();
    let control = |g: &str| read(&tree.0.join(g).join("cgroup.subtree_control")).unwrap();
    assert_eq!(control(""), "cpuset cpu memory\n");
    // The kernel would take this in; a plain file shows what was written.
    assert!(control("s.slice").starts_with("+cpu"));
    assert_eq!(control("s.slice/a.service"), "", "the cap itself does that");
}

/// A throwaway systemd unit; stopped, and so gone, at the end.
struct Unit {
    name: String,
    slice: String,
}

impl Unit {
    fn start(test: &str, options: &[&str], script: &str) -> Self {
        Self::start_in("system.slice", test, options, script)
    }

    fn start_in(slice: &str, test: &str, options: &[&str], script: &str) -> Self {
        let unit = Self {
            name: format!("wtm-test-{test}-{}", std::process::id()),
            slice: slice.into(),
        };
        let started = Command::new("systemd-run")
            .args([
                "--quiet",
                "--collect",
                "--unit",
                &unit.name,
                "--slice",
                slice,
            ])
            .args(options)
            .args(["sh", "-c", script])
            .status()
            .unwrap();
        assert!(started.success());
        unit
    }

    fn group(&self) -> PathBuf {
        Path::new(ROOT).join(format!("{}/{}.service", self.slice, self.name))
    }

    fn pids(&self) -> Vec<u32> {
        let text = read(&self.group().join("cgroup.procs")).unwrap_or_default();
        text.lines().filter_map(|l| l.parse().ok()).collect()
    }

    /// Its only process, once systemd has handed over to `sleep`: until then
    /// it still moves the process itself.
    fn sleeper(&self) -> u32 {
        wait_for("sleep", || {
            let pid = *self.pids().first()?;
            let stat = Stat::read(pid, &mut Vec::new()).ok()?;
            (stat.comm == b"sleep").then_some(pid)
        })
    }

    fn systemctl(&self, args: &[&str]) {
        let done = Command::new("systemctl").args(args).status().unwrap();
        assert!(done.success(), "systemctl {args:?}");
    }
}

impl Drop for Unit {
    fn drop(&mut self) {
        let _ = Command::new("systemctl")
            .args(["stop", "--quiet", &self.name])
            .stderr(std::process::Stdio::null())
            .status();
        if self.slice != "system.slice" {
            let _ = Command::new("systemctl")
                .args(["stop", "--quiet", &self.slice])
                .status();
        }
    }
}

fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..500 {
        if let Some(found) = f() {
            return found;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for {what}");
}

/// The processor time of `pid` over a second, in percent of one processor.
fn load(pid: u32) -> f64 {
    let used = || {
        let stat = Stat::read(pid, &mut Vec::new()).unwrap();
        ((stat.user + stat.system) * TICK) as f64 / 1e7
    };
    let (start, before) = (std::time::Instant::now(), used());
    std::thread::sleep(Duration::from_secs(1));
    (used() - before) / start.elapsed().as_secs_f64() * 100.0
}

const BUSY: &str = "while :; do :; done";

/// One busy process, for a few seconds: far from loading the machine.
#[test]
#[ignore = "needs root and systemd"]
fn as_root_caps_one_process_inside_its_unit() {
    let unit = Unit::start(
        "cap",
        &["-p", "MemoryMax=200M"],
        &format!("({BUSY}) & wait"),
    );
    let pids = wait_for("both processes", || {
        Some(unit.pids()).filter(|p| p.len() == 2)
    });
    let busy = *pids
        .iter()
        .max_by(|a, b| load(**a).total_cmp(&load(**b)))
        .unwrap();
    let handle = ProcessHandle::open(busy, 0).unwrap();
    // 20% of one processor, whatever their number.
    let mut cap = CpuCap::new(&handle, 20.0, 1).unwrap();
    let capped = load(busy);
    assert!((5.0..35.0).contains(&capped), "{capped}% of 20%");
    assert_eq!(cap.hold(busy).unwrap(), Held::Yes);
    assert_eq!(unit.pids().len(), 2, "both still belong to the unit");
    let limit = read(&unit.group().join("memory.max")).unwrap();
    assert_eq!(limit.trim(), (200u64 << 20).to_string());

    // What systemd does on `daemon-reload` too, for this unit alone.
    unit.systemctl(&["set-property", "--runtime", &unit.name, "CPUWeight=90"]);
    assert_eq!(cap.hold(busy).unwrap(), Held::Restored);
    assert_eq!(cap.hold(busy).unwrap(), Held::Yes);
    let again = load(busy);
    assert!((5.0..35.0).contains(&again), "{again}% of 20%");

    cap.set(50.0, 1).unwrap();
    let more = load(busy);
    assert!((38.0..62.0).contains(&more), "{more}% of 50%");

    cap.lift().unwrap();
    assert_eq!(cap.hold(busy).unwrap(), Held::Lost);
    assert!(groups(&unit.group()).unwrap().is_empty());
    let kind = read(&unit.group().join("cgroup.type")).unwrap();
    assert_eq!(kind.trim(), "domain", "as systemd made it");
    cap.lift().expect("lifting twice is no error");
}

#[test]
#[ignore = "needs root and systemd"]
fn as_root_what_a_capped_process_starts_shares_the_cap_and_is_let_go() {
    let unit = Unit::start("tree", &[], "sleep 1; sleep 60 & sleep 61 & wait");
    // Once it has a child it runs: until then systemd still moves it.
    let first = wait_for("the shell", || {
        let pids = unit.pids();
        (pids.len() == 2).then(|| pids.into_iter().min().unwrap())
    });
    let cap = CpuCap::new(&ProcessHandle::open(first, 0).unwrap(), 20.0, 1).unwrap();
    let threads = || read(&cap.group.join("cgroup.threads")).unwrap();
    wait_for("its children", || {
        (threads().lines().count() == 3).then_some(())
    });
    let child: u32 = threads().lines().last().unwrap().parse().unwrap();
    let shared = CpuCap::new(&ProcessHandle::open(child, 0).unwrap(), 5.0, 1);
    assert!(matches!(shared, Err(Error::Refused(SHARED))));

    // As after a crash: nothing but the group itself tells of the cap.
    let (lifted, errors) = lift_leftovers_in(&unit.group());
    assert_eq!((lifted, errors.len()), (1, 0));
    assert!(!cap.group.exists());
    assert_eq!(unit.pids().len(), 3);
}

/// Where no other unit has a CPU setting, systemd takes the controller from
/// the slice as well as from the unit.
#[test]
#[ignore = "needs root and systemd"]
fn as_root_comes_back_when_the_slice_lost_the_controller_too() {
    let slice = format!("wtmtest{}.slice", std::process::id());
    let unit = Unit::start_in(&slice, "slice", &[], "exec sleep 60");
    let pid = unit.sleeper();
    let cap = CpuCap::new(&ProcessHandle::open(pid, 0).unwrap(), 20.0, 1).unwrap();
    let max = || read(&cap.group.join("cpu.max"));
    for group in [unit.group(), Path::new(ROOT).join(&slice)] {
        write(&group.join("cgroup.subtree_control"), "-cpu").unwrap();
    }
    assert!(max().is_err());
    assert_eq!(cap.hold(pid).unwrap(), Held::Restored);
    assert_eq!(max().unwrap().trim(), "20000 100000");
    unit.systemctl(&["stop", &unit.name]);
    wait_for("the process to go", || {
        (cap.hold(pid).unwrap() == Held::Ended).then_some(())
    });
}

#[test]
#[ignore = "needs root and systemd"]
fn as_root_stopping_the_unit_ends_the_capped_process() {
    let unit = Unit::start("stop", &[], "exec sleep 60");
    let pid = unit.sleeper();
    let handle = ProcessHandle::open(pid, 0).unwrap();
    let cap = CpuCap::new(&handle, 20.0, 1).unwrap();
    unit.systemctl(&["stop", &unit.name]);
    assert!(handle.wait_exit(Duration::from_secs(10)).unwrap());
    assert!(!cap.group.exists());
    cap.lift().unwrap();
}

#[test]
#[ignore = "needs root and systemd"]
fn as_root_units_with_groups_of_their_own_are_refused() {
    let unit = Unit::start("delegate", &["-p", "Delegate=yes"], "exec sleep 60");
    let pid = unit.sleeper();
    let handle = ProcessHandle::open(pid, 0).unwrap();
    let refused = CpuCap::new(&handle, 20.0, 1).unwrap_err();
    assert!(matches!(refused, Error::Refused(DELEGATED)), "{refused}");
    assert!(groups(&unit.group()).unwrap().is_empty());
}
