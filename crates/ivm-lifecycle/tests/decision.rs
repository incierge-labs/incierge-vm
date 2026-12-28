// SPDX-License-Identifier: Apache-2.0
//! The decision test of M05: 100 jobs that fork, suspend and resume, a manager that
//! is killed in the middle of them, more than once, and nothing that is lost, done
//! twice, or left over.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::BufReader;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use common::{Host, MIB, argv, job, step};
use ivm_lifecycle::fleet::Settings;
use ivm_lifecycle::host::{Order, Plan, Report};
use ivm_lifecycle::journal::history;
use ivm_lifecycle::model::{Event, Phase};
use ivm_lifecycle::spec::{Branch, JobSpec};
use ivm_lifecycle::store::Sink;
use ivm_proto::TaskId;

const JOBS: usize = 100;
const TIMEOUT: Duration = Duration::from_secs(240);

/// Every tenth has no result that passes the verifier.
fn is_bad(n: usize) -> bool {
    n % 10 == 9
}

fn spec(n: usize) -> JobSpec {
    let mut spec = job(&format!("job-{n:03}"), &format!("result-{n}"));
    spec.heap_bytes = 16 * MIB;
    spec.priority = (n % 3) as u8;
    let fill = format!("fill 128 {n}");
    let write = format!("write in {n}");
    spec.work = vec![step(&fill), step(&write)];
    spec.wait_for = Some(format!("event-{n}"));
    spec.after = vec![step(&format!("check 128 {n}")), step("cat in")];
    let result = match is_bad(n) {
        true => "write out something-else".to_string(),
        false => format!("write out result-{n}"),
    };
    let branch = |lines: &[&str]| Branch {
        steps: lines.iter().map(|l| step(l)).collect(),
        ..Branch::default()
    };
    let check = format!("check 128 {n}");
    spec.branches = vec![branch(&["fill 9 0"]), branch(&[&check, &result])];
    spec.check = vec![argv("cat out")];
    spec.max_attempts = 10;
    spec
}

struct Manager {
    child: Child,
    stdin: ChildStdin,
    reports: Receiver<Report>,
    signaled: BTreeSet<TaskId>,
    phases: BTreeMap<TaskId, Phase>,
}

impl Manager {
    fn start(program: &Path, plan: &Plan) -> Self {
        let mut child = Command::new(program)
            .arg("run")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let open = Order::Open(Box::new(plan.clone()));
        open.write(&mut stdin).unwrap();
        let (send, reports) = mpsc::channel();
        thread::spawn(move || {
            // The last one may be cut off.
            while let Ok(report) = Report::read(&mut stdout) {
                if send.send(report).is_err() {
                    break;
                }
            }
        });
        Self {
            stdin,
            child,
            reports,
            signaled: BTreeSet::new(),
            phases: BTreeMap::new(),
        }
    }

    fn count(&self, phase: Phase) -> usize {
        self.phases.values().filter(|p| **p == phase).count()
    }

    fn next(&mut self) -> Option<Report> {
        let report = self.reports.recv_timeout(TIMEOUT).ok()?;
        if let Report::Phases(phases) = &report {
            self.phases = phases.clone();
        }
        Some(report)
    }

    /// Let the events arrive that jobs wait for.
    fn signal(&mut self) {
        let waiting = self.phases.iter().filter(|(_, p)| **p == Phase::Suspended);
        let waiting: Vec<_> = waiting.map(|(id, _)| id.clone()).collect();
        for id in waiting {
            let n = id.as_str().trim_start_matches("job-");
            let n: usize = n.parse().unwrap();
            if self.signaled.insert(id) {
                let arrived = Order::Signal(format!("event-{n}"));
                arrived.write(&mut self.stdin).unwrap();
            }
        }
    }

    /// SIGKILL, which it cannot do anything about. One of its workers is stuck by
    /// then, and will not notice that the manager is gone. Returns `false`, and leaves
    /// all as it was, if there is no worker at the moment that has noted that it exists.
    fn kill_with_a_stuck_worker(&mut self, program: &Path, registry: &Path) -> bool {
        // A manager that goes on could be done with a worker before that is stopped.
        let manager = self.child.id().to_string();
        stop(&manager);
        let has_noted = |pid: &str| {
            let note = fs::metadata(registry.join(format!("{pid}.json")));
            note.is_ok_and(|n| n.len() > 0)
        };
        let workers = processes(program);
        let mut pids = workers
            .iter()
            .filter(|p| p.contains(" worker "))
            .filter_map(|p| p.split_whitespace().next());
        let Some(worker) = pids.find(|pid| has_noted(pid)) else {
            signal("-CONT", &manager);
            return false;
        };
        stop(worker);
        self.kill();
        true
    }

    fn kill(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

/// Processes of the program, by what the system says and not the manager.
fn processes(program: &Path) -> Vec<String> {
    let ps = Command::new("/bin/ps")
        .args(["-axo", "pid=,command="])
        .output()
        .unwrap();
    let program = program.to_str().unwrap();
    let text = String::from_utf8(ps.stdout).unwrap();
    let ours = text.lines().filter(|l| l.contains(program));
    ours.map(Into::into).collect()
}

fn results(host: &Host) -> BTreeMap<String, u64> {
    let entries = fs::read_dir(host.path("results").join("final")).unwrap();
    let with_inode = |e: fs::DirEntry| {
        let artifact = e.path().join("artifact");
        let inode = fs::metadata(artifact).unwrap().ino();
        (e.file_name().into_string().unwrap(), inode)
    };
    entries.map(|e| with_inode(e.unwrap())).collect()
}

fn signal(name: &str, pid: &str) {
    let sent = Command::new("/bin/kill").args([name, pid]).status();
    assert!(sent.unwrap().success(), "{name} {pid}");
}

/// Stop a process, and wait until it has.
fn stop(pid: &str) {
    signal("-STOP", pid);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let ps = Command::new("/bin/ps")
            .args(["-o", "state=", "-p", pid])
            .output()
            .unwrap();
        if ps.stdout.starts_with(b"T") {
            return;
        }
        assert!(Instant::now() < deadline, "{pid} does not stop");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_hundred_jobs_survive_a_manager_that_is_killed_in_the_middle_of_them() {
    let host = Host::new();
    let program = &host.config.worker[0];
    let kernel = host.dir.path().join("kernel");
    fs::write(&kernel, &host.config.kernel).unwrap();
    let mut plan = Plan {
        root: host.config.root.clone(),
        ledger: host.config.ledger.path().into(),
        kernel,
        settings: Settings {
            grant_jti: "fleet".into(),
            limits: host.config.limits,
            models: Vec::new(),
            rules: BTreeMap::new(),
            pool_heap: 16 * MIB,
            lease_ms: None,
        },
        jobs: (0..JOBS).map(spec).collect(),
    };

    let started = Instant::now();
    let mut published = BTreeMap::new();
    let mut orphans = 0;
    let mut recovered = 0;
    // Once so many are over, the manager is killed.
    for enough in [15, 45, 75] {
        let mut manager = Manager::start(program, &plan);
        loop {
            let report = manager.next().expect("it goes on");
            if let Report::Reconciled(found) = report {
                orphans += found.orphans_killed;
                recovered += found.recovered;
            }
            let over = manager.count(Phase::Done) + manager.count(Phase::Held);
            let in_flight =
                manager.count(Phase::Running) >= 2 && manager.count(Phase::Suspended) >= 2;
            if over >= enough
                && in_flight
                && manager.kill_with_a_stuck_worker(program, &host.path("workers"))
            {
                break;
            }
            // Some have to be waiting for this to be the middle.
            if manager.count(Phase::Suspended) >= 6 || over + 20 >= JOBS {
                manager.signal();
            }
        }
        // Recovery has only the journal. Re-reading the original input could
        // silently replace a lost job.
        plan.jobs.clear();
        // What was published stays as it is.
        let now = results(&host);
        assert!(
            published
                .iter()
                .all(|(job, inode)| now.get(job) == Some(inode))
        );
        published = now;
    }
    // Whoever came after the last of them is not asked: it is killed below, before it
    // can answer. That it has left nothing behind is checked at the end.
    assert!(orphans >= 2, "the next manager has found each: {orphans}");
    assert!(recovered >= 1, "somebody went on from an image");

    // This one is killed while it still puts things in order, or right after.
    let mut manager = Manager::start(program, &plan);
    thread::sleep(Duration::from_millis(50));
    manager.kill();

    let mut manager = Manager::start(program, &plan);
    let counters = loop {
        let report = manager.next().expect("it goes on");
        if let Report::Ended(counters) = report {
            break counters;
        }
        manager.signal();
    };
    assert!(manager.child.wait().unwrap().success());
    println!("{} s, {counters:?}", started.elapsed().as_secs());

    // None is lost, and each is what it has to be.
    assert_eq!(manager.phases.len(), JOBS);
    for n in 0..JOBS {
        let expected = if is_bad(n) { Phase::Held } else { Phase::Done };
        let id = common::id(&format!("job-{n:03}"));
        assert_eq!(manager.phases[&id], expected);
    }
    // None is done twice.
    let now = results(&host);
    assert!(published.iter().all(|(job, inode)| now[job] == *inode));
    assert_eq!(now.len(), JOBS - JOBS / 10);
    let mut commits = BTreeMap::<TaskId, u32>::new();
    let mut submissions = BTreeMap::<TaskId, u32>::new();
    let mut failures = 0;
    let mut suspended = BTreeSet::new();
    let mut resumed = BTreeSet::new();
    let mut forked = BTreeSet::new();
    for event in history::<Event>(&host.path("journal")).unwrap() {
        match event {
            Event::Committed { job, .. } => *commits.entry(job).or_default() += 1,
            Event::Submitted(spec) => *submissions.entry(spec.id).or_default() += 1,
            Event::Failed { .. } => failures += 1,
            Event::Suspended { job, .. } => {
                suspended.insert(job);
            }
            Event::Started { job, .. } if suspended.contains(&job) => {
                resumed.insert(job);
            }
            Event::Branched { job, branches, .. }
                if resumed.contains(&job) && branches.len() == 2 =>
            {
                assert_ne!(branches[0].execution(), branches[1].execution());
                forked.insert(job);
            }
            _ => {}
        }
    }
    assert!(failures >= 3, "jobs were interrupted: {failures}");
    assert_eq!(submissions.len(), JOBS);
    assert_eq!(suspended.len(), JOBS);
    assert_eq!(resumed, suspended);
    assert_eq!(forked, resumed);
    assert!(
        submissions
            .values()
            .chain(commits.values())
            .all(|n| *n == 1)
    );
    assert_eq!(commits.len(), now.len());
    let sink = Sink::open(host.path("results")).unwrap();
    for n in (0..JOBS).filter(|n| !is_bad(*n)) {
        let id = common::id(&format!("job-{n:03}"));
        let artifact = fs::read_to_string(sink.path(&id)).unwrap();
        assert_eq!(artifact, format!("result-{n}"));
        assert!(commits.contains_key(&id));
    }

    // Nothing is left: no process, no machine, no file, no budget.
    assert_eq!(processes(program), [""; 0]);
    assert_eq!(host.count("workers"), 0);
    let fleet = host.open();
    assert!(fleet.state().jobs.values().all(|j| {
        let is_over = matches!(j.phase, Phase::Done | Phase::Held);
        is_over && j.grants.values().all(Option::is_some)
    }));
    let kept = fleet
        .state()
        .nodes
        .values()
        .filter(|n| n.image.is_some())
        .count();
    assert!(
        kept > 0,
        "failed branches are kept on purpose, as long as is allowed"
    );
    drop(fleet);
    let mut config = host.config.clone();
    config.retention.warm_ms = 0;
    drop(ivm_lifecycle::fleet::Fleet::open(config).unwrap());
    for dir in ["workers", "work", "images", "artifacts"] {
        assert_eq!(host.count(dir), 0, "{dir}");
    }
    assert_eq!(host.reserved(), 0);
    let grants = host.config.ledger.grants().unwrap();
    let (root, jobs): (Vec<_>, Vec<_>) = grants.iter().partition(|g| g.grant.parent_jti.is_none());
    assert!(jobs.len() >= JOBS && jobs.iter().all(|g| g.settled));
    let spent: u64 = jobs.iter().map(|g| g.spent_micro_usd).sum();
    assert_eq!(root[0].spent_micro_usd, spent);
}
