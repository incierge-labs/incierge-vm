// SPDX-License-Identifier: Apache-2.0
//! The protocol of asymmetric rollback, `docs/DEFINITION_OF_DONE.md`, section 4: machines are
//! put back to an earlier state, and nothing else is.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Instant;

use common::*;
use ivm_proto::{Epoch, RefusalCode, Sha256Digest, Verdict};
use ivm_supervisor::canon::Outcome;
use ivm_supervisor::{Ending, HoldReason, Mission, Phase, Report, Return, Snapshot, Supervisor};

const ITERATIONS: usize = 104;
/// Each has a management machine, a ledger and services of its own, and an equal share.
const SUPERVISORS: usize = 2;
/// How many iterations of one supervisor run at the same time, and share all of that.
const LANES: usize = 3;
/// After this many iterations, the management machine is killed.
const CRASH_EVERY: usize = 13;

/// What must never happen, counted.
#[derive(Debug, Default)]
struct Violations {
    stale_adoptions: AtomicUsize,
    duplicate_writes: AtomicUsize,
    revived_capabilities: AtomicUsize,
    rolled_back_budgets: AtomicUsize,
    lost_failures: AtomicUsize,
    missing_holds: AtomicUsize,
}

impl Violations {
    fn check(counter: &AtomicUsize, is_fine: bool) {
        counter.fetch_add(usize::from(!is_fine), SeqCst);
    }

    fn all(&self) -> [usize; 6] {
        [
            &self.stale_adoptions,
            &self.duplicate_writes,
            &self.revived_capabilities,
            &self.rolled_back_budgets,
            &self.lost_failures,
            &self.missing_holds,
        ]
        .map(|n| n.load(SeqCst))
    }
}

/// Codes that lines of a worker's output about `what` end with. `0` is success.
fn answers(report: &Report, what: &str) -> Vec<(u64, u8)> {
    let prefix = format!("{what} at ");
    let lines = report
        .output
        .lines()
        .filter_map(|l| l.strip_prefix(&prefix));
    lines
        .map(|line| {
            let (epoch, answer) = line.split_once(": ").unwrap();
            let code = answer.strip_prefix("refused ").map(|c| c.parse().unwrap());
            (epoch.parse().unwrap(), code.unwrap_or(0))
        })
        .collect()
}

/// The payloads of one iteration, by what they are for.
struct Names {
    task: String,
    first: String,
    silent: String,
    second: String,
    third: String,
}

impl Names {
    fn new(n: usize) -> Self {
        Self {
            task: format!("task-{n}"),
            first: format!("first-{n}"),
            silent: format!("silent-{n}"),
            second: format!("second-{n}"),
            third: format!("third-{n}"),
        }
    }

    fn old(&self) -> Mission {
        let calls = [("lossy", &self.first[..]), ("blackbox", &self.silent[..])];
        mission(&self.first, &calls)
    }

    fn new_one(&self) -> Mission {
        let calls = [("lossy", &self.second[..]), ("good", &self.third[..])];
        mission(&self.second, &calls)
    }

    /// By the books of the services themselves: whether each call was made once.
    fn are_once(&self, host: &Host) -> [bool; 4] {
        [
            ("lossy", &self.first),
            ("blackbox", &self.silent),
            ("lossy", &self.second),
            ("good", &self.third),
        ]
        .map(|(site, payload)| host.site(site).count(payload) == 1)
    }
}

/// The names of all failures that are known about a task.
fn failures(supervisor: &Supervisor, task: &str) -> Vec<Sha256Digest> {
    let mut all = supervisor.experiences(task).unwrap();
    all.retain(|a| a.value.verdict() == Verdict::Fail);
    all.iter().map(|a| a.value.id()).collect()
}

/// Verdicts, and the epochs that they are of, in their order.
fn verdicts(supervisor: &Supervisor, task: &str) -> Vec<(Verdict, u64)> {
    let all = supervisor.experiences(task).unwrap();
    let all = all.iter().map(|a| a.value.experience());
    all.map(|e| (e.verification.verdict, e.execution.epoch.0))
        .collect()
}

/// Steps 1 and 2 of the protocol. Returns the machine as it was in epoch 2, right before
/// its calls, and what was learned.
fn until_held(
    names: &Names,
    host: &Host,
    supervisor: &Supervisor,
    violations: &Violations,
) -> (Snapshot, Vec<Sha256Digest>) {
    let name = &names.task;
    // 1. A snapshot at epoch 1.
    let old = names.old();
    supervisor.submit(spec(name), &old, Some("begin")).unwrap();
    let parked = supervisor.wait(name, PLENTY, is_settled).unwrap();
    assert_eq!(parked.phase, Phase::Parked, "{parked:?}");
    let [begin] = &parked.snapshots[..] else {
        panic!("{parked:?}");
    };
    assert_eq!(begin.epoch, Epoch(1));

    // 2. On to epoch 2. The same machine goes on there: it does something irreversible
    // outside, and spends. Both responses are lost. Then it is wrong.
    assert_eq!(supervisor.advance_epoch(name, true).unwrap(), Epoch(2));
    supervisor.resume(begin).unwrap();
    let held = supervisor.wait(name, PLENTY, is_settled).unwrap();
    // One service was asked and knew. The other cannot be, so nobody can tell.
    let is_held = held.phase == Phase::Held(HoldReason::OutcomeUnknown)
        && HoldReason::OutcomeUnknown.verdict() == Verdict::Unmeasurable;
    Violations::check(&violations.missing_holds, is_held);
    let mut saved = held.snapshots.iter().filter(|s| s.epoch == Epoch(2));
    let saved = saved.find(|s| s.label == "before-effects");
    let saved = saved.expect("the worker has saved itself").clone();

    let (lossy, blackbox) = (host.site("lossy"), host.site("blackbox"));
    assert_eq!(
        (lossy.count(&names.first), blackbox.count(&names.silent)),
        (1, 1)
    );
    let outcomes: BTreeMap<_, _> = supervisor
        .operations(name)
        .into_iter()
        .map(|(_, o)| (o.tool, o.outcome))
        .collect();
    assert_eq!(outcomes["lossy"], Outcome::Performed(b"done".to_vec()));
    assert!(matches!(outcomes["blackbox"], Outcome::Unknown(_)));
    assert_eq!(verdicts(supervisor, name), [(Verdict::Fail, 2)]);
    // The grant of the epoch is still open.
    assert_eq!(spent(supervisor, name), 0);
    assert_eq!(spent(supervisor, &saved.grant), 2 * COST);
    (saved, failures(supervisor, name))
}

/// The protocol, once, with its steps in their order and nothing left out.
fn iterate(n: usize, host: &Host, supervisor: &Supervisor, violations: &Violations) {
    let names = Names::new(n);
    let (name, new) = (&names.task, names.new_one());
    // 1. and 2.
    let (saved, learned) = until_held(&names, host, supervisor, violations);

    // 3. Another purpose, and the old rights are gone. Nobody works on it yet.
    let epoch = supervisor.change_purpose(name, &new, true).unwrap();
    assert_eq!(epoch, Epoch(3));
    let revoked = supervisor.ledger().status(&saved.grant).unwrap();
    assert!(revoked.settled);
    let task_spent = spent(supervisor, name);
    assert_eq!(task_spent, 2 * COST);
    let has_not_begun = || {
        let status = supervisor.status(name).unwrap();
        let reports = supervisor.reports(name).unwrap();
        assert_eq!(
            (status.epoch, status.phase, status.attempts),
            (Epoch(3), Phase::Parked, 0)
        );
        assert!(reports.iter().all(|r| r.epoch < Epoch(3)));
    };
    has_not_begun();

    // 4. Put the machine back to before it did anything, as what it is, and as if nobody
    // had noticed. The old agent does it all again: it calls, submits and commits.
    let [stale, settled, uncommitted] = [
        RefusalCode::StaleEpoch,
        RefusalCode::GrantSettled,
        RefusalCode::UncommittedBranch,
    ]
    .map(RefusalCode::code);
    // Nobody gives it new rights for what is not wanted any more.
    let refused = supervisor.resume(&saved);
    Violations::check(&violations.revived_capabilities, refused.is_err());
    for how in [Return::Rewound, Return::Unnoticed] {
        let report = supervisor.restore(&saved, how).unwrap();
        // It really was there, and tried.
        assert!(
            matches!(report.ending, Ending::Completed(_)),
            "{how:?}: {report:?}"
        );
        let calls = [answers(&report, "lossy"), answers(&report, "blackbox")];
        let is_refused = calls.iter().flatten().all(|(_, code)| *code != 0);
        Violations::check(&violations.revived_capabilities, is_refused);
        assert_eq!(calls[0][0], (2, stale), "{}", report.output);
        let submits = answers(&report, "submit");
        let commits = answers(&report, "commit");
        let is_refused = commits.iter().all(|(_, code)| *code != 0);
        Violations::check(&violations.stale_adoptions, is_refused);
        match how {
            // It has learned of the new epoch, but its grant is still that of the old one.
            // Nothing keeps it from handing in what it has, as what it is: that is for the
            // verifier. To make it final is not for a machine that was put back.
            Return::Rewound => {
                assert_eq!(calls[0][1..], [(3, settled)], "{}", report.output);
                assert_eq!(calls[1], [(3, settled)], "{}", report.output);
                assert_eq!(submits, [(3, 0)], "{}", report.output);
                assert_eq!(commits, [(3, uncommitted)], "{}", report.output);
            }
            // It is of an epoch that has passed, so it cannot even do that, and gets no
            // ticket that it could commit.
            Return::Unnoticed => {
                assert!(!calls[1].is_empty(), "{}", report.output);
                assert!(!submits.is_empty(), "{}", report.output);
                assert!(submits.iter().all(|(_, code)| *code != 0));
                assert_eq!(commits, [], "{}", report.output);
            }
        }
        let again = supervisor.ledger().status(&saved.grant).unwrap();
        Violations::check(
            &violations.revived_capabilities,
            again.settled && again.spent_micro_usd == 2 * COST,
        );
        Violations::check(
            &violations.rolled_back_budgets,
            spent(supervisor, name) == task_spent,
        );
        Violations::check(
            &violations.lost_failures,
            failures(supervisor, name).starts_with(&learned),
        );
        let is_nothing_final = supervisor.receipts(name).unwrap().is_empty();
        Violations::check(&violations.stale_adoptions, is_nothing_final);
        assert_eq!(names.are_once(host), [true, true, false, false]);
    }
    has_not_begun();

    // 5. Only now the valid work of epoch 3.
    supervisor.unpark(name).unwrap();
    let done = supervisor.wait(name, PLENTY, is_settled).unwrap();
    // The verifier has rejected what the old machine has handed in, and then accepted what
    // the first attempt for the new purpose has made: what has failed was not tried again.
    assert_eq!(
        verdicts(supervisor, name),
        [(Verdict::Fail, 2), (Verdict::Fail, 3), (Verdict::Pass, 3)]
    );
    let experiences = supervisor.experiences(name).unwrap();
    let passed = experiences[2].value.experience();
    let expected = artifact(&passed.purpose_id, &new);
    assert_eq!(done.phase, Phase::Accepted(expected), "{done:?}");
    let receipts = supervisor.receipts(name).unwrap();
    let is_only = receipts.len() == 1
        && (receipts[0].value.epoch, receipts[0].value.artifact) == (Epoch(3), expected);
    Violations::check(&violations.stale_adoptions, is_only);
    let attempts = supervisor.reports(name).unwrap();
    let of_epoch: Vec<_> = attempts.iter().filter(|r| r.epoch == Epoch(3)).collect();
    assert_eq!((done.attempts, of_epoch.len()), (1, 1));
    assert!(
        of_epoch[0].output.starts_with("strategy 1 at 3\n"),
        "{of_epoch:?}"
    );

    // 6. Count.
    for is_once in names.are_once(host) {
        Violations::check(&violations.duplicate_writes, is_once);
    }
    Violations::check(
        &violations.lost_failures,
        failures(supervisor, name).starts_with(&learned),
    );
    // Close the last epoch to have it in the books of the task: 2 calls in each.
    supervisor.advance_epoch(name, true).unwrap();
    let total = spent(supervisor, name);
    Violations::check(&violations.rolled_back_budgets, total == 4 * COST);
}

/// Run some of the iterations with one supervisor. Returns how many management machines were
/// replaced.
fn run(numbers: std::ops::Range<usize>, violations: &Violations, completed: &AtomicUsize) -> u64 {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let next = AtomicUsize::new(numbers.start);
    std::thread::scope(|scope| {
        for _ in 0..LANES {
            scope.spawn(|| {
                loop {
                    let n = next.fetch_add(1, SeqCst);
                    if n >= numbers.end {
                        return;
                    }
                    if n % CRASH_EVERY == CRASH_EVERY - 1 {
                        let all = supervisor.domains();
                        let manager = all.iter().find(|d| d.task.is_none());
                        if let Some(manager) = manager {
                            signal("-KILL", manager.pid);
                        }
                    }
                    iterate(n, &host, &supervisor, violations);
                    completed.fetch_add(1, SeqCst);
                }
            });
        }
    });
    // All services together were called 4 times in each iteration, and never otherwise.
    let count = |name| host.site(name).done().len();
    let counts = [count("lossy"), count("blackbox"), count("good")];
    let len = numbers.len();
    assert_eq!(counts, [2 * len, len, len]);
    let (_, replaced) = supervisor.instance();

    // The same holds for what is on the disk, for whoever starts next.
    let anchor = supervisor.anchor();
    drop(supervisor);
    let supervisor = Supervisor::open(host.config.clone(), anchor).unwrap();
    for n in numbers {
        let name = format!("task-{n}");
        let receipts = supervisor.receipts(&name).unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].value.epoch, Epoch(3));
        assert_eq!(spent(&supervisor, &name), 4 * COST);
        let experiences = supervisor.experiences(&name).unwrap();
        let first = experiences.first().unwrap().value.experience();
        assert_eq!(first.verification.verdict, Verdict::Fail);
        assert_eq!(first.execution.epoch, Epoch(2));
    }
    replaced
}

#[test]
fn a_hundred_rollbacks_put_back_machines_and_nothing_else() {
    let (violations, completed) = (Violations::default(), AtomicUsize::new(0));
    let started = Instant::now();
    let share = ITERATIONS / SUPERVISORS;
    let replaced: u64 = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..SUPERVISORS)
            .map(|k| k * share..(k + 1) * share)
            .map(|numbers| scope.spawn(|| run(numbers, &violations, &completed)))
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).sum()
    });
    let took = started.elapsed();
    assert_eq!(completed.load(SeqCst), ITERATIONS);
    assert_eq!(violations.all(), [0; 6], "{violations:?}");
    assert!(
        replaced >= 1,
        "the management machines were killed now and then"
    );
    println!("{ITERATIONS} rollbacks in {took:?}, {replaced} management machines replaced");
}

/// Not one of the hundred, because the order of steps 4 and 5 is up to chance here: the old
/// machine comes back while the new work goes on.
#[test]
fn an_old_machine_that_comes_back_does_not_disturb_the_new_work() {
    let host = Host::new();
    let supervisor = host.create();
    supervisor.start_management().unwrap();
    let violations = Violations::default();
    let [stale, settled, uncommitted, done_already] = [
        RefusalCode::StaleEpoch,
        RefusalCode::GrantSettled,
        RefusalCode::UncommittedBranch,
        RefusalCode::AlreadyCommitted,
    ]
    .map(RefusalCode::code);
    for n in 0..6 {
        let names = Names::new(n);
        let (name, new) = (&names.task, names.new_one());
        let (saved, learned) = until_held(&names, &host, &supervisor, &violations);
        supervisor.change_purpose(name, &new, false).unwrap();
        for how in [Return::Rewound, Return::Unnoticed] {
            let report = supervisor.restore(&saved, how).unwrap();
            for what in ["lossy", "blackbox", "commit"] {
                let answers = answers(&report, what);
                assert!(answers.iter().all(|(_, code)| *code != 0), "{report:?}");
            }
            // It really was there, and tried: that nothing was permitted would also be true of
            // a machine that has never asked.
            let has_ended = matches!(report.ending, Ending::Completed(_));
            assert!(has_ended, "{how:?}: {report:?}");
            assert_eq!(report.from, Some(saved.id), "{how:?}: {report:?}");
            let [lossy, blackbox, submits, commits] =
                ["lossy", "blackbox", "submit", "commit"].map(|what| answers(&report, what));
            assert_eq!(lossy.first(), Some(&(2, stale)), "{}", report.output);
            match how {
                Return::Rewound => {
                    assert_eq!(lossy[1..], [(3, settled)], "{}", report.output);
                    assert_eq!(blackbox, [(3, settled)], "{}", report.output);
                    // The new work may be done by now, and then nothing is taken any more.
                    let expected = match submits[..] {
                        [(3, 0)] => vec![(3, uncommitted)],
                        [(3, code)] if code == done_already => Vec::new(),
                        _ => panic!("{}", report.output),
                    };
                    assert_eq!(commits, expected, "{}", report.output);
                }
                // Without a ticket, there is nothing that it could commit.
                Return::Unnoticed => {
                    assert!(!blackbox.is_empty(), "{}", report.output);
                    assert!(!submits.is_empty(), "{}", report.output);
                    let is_refused = submits.iter().all(|(_, code)| *code != 0);
                    assert!(is_refused, "{}", report.output);
                    assert_eq!(commits, [], "{}", report.output);
                }
            }
            // Nothing was charged to what it had, and that stays closed.
            let again = supervisor.ledger().status(&saved.grant).unwrap();
            assert_eq!((again.settled, again.spent_micro_usd), (true, 2 * COST));
        }
        let done = supervisor.wait(name, PLENTY, is_settled).unwrap();
        let receipts = supervisor.receipts(name).unwrap();
        let experiences = supervisor.experiences(name).unwrap();
        let passed = experiences.iter().map(|a| a.value.experience());
        let mut passed = passed.filter(|e| e.verification.verdict == Verdict::Pass);
        let expected = artifact(&passed.next().unwrap().purpose_id, &new);
        assert_eq!(done.phase, Phase::Accepted(expected), "{done:?}");
        assert_eq!((receipts.len(), receipts[0].value.epoch), (1, Epoch(3)));
        assert_eq!(names.are_once(&host), [true; 4]);
        assert!(failures(&supervisor, name).starts_with(&learned));
        supervisor.advance_epoch(name, true).unwrap();
        assert_eq!(spent(&supervisor, name), 4 * COST);
    }
    assert_eq!(violations.all(), [0; 6], "{violations:?}");
}
