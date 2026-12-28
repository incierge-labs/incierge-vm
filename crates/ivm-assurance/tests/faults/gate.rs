// SPDX-License-Identifier: Apache-2.0
//! Faults around the Done Gate: verifiers that say nothing or something else, purposes that
//! change, and whatever arrives twice, late, or after a stop.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, LazyLock};

use ivm_assurance::catalog::Outcome;
use ivm_assurance::harness::{Injector, Probe};
use ivm_attest::Attestor;
use ivm_devices::BlobStore;
use ivm_devices::gate::{Candidate, Case, DoneGate, GateError, Judgment, Purpose};
use ivm_proto::bus::Finding;
use ivm_proto::{
    ActionableRefusal, AgentId, Epoch, ExecutionId, LedgerHead, MediaType, RefusalCode, Seal,
    SealError, Sealer, Sha256Digest, TaskId, TypedBlobRef, Verdict,
};
use tempfile::TempDir;

use crate::{code, outcome};

type Answer<T = ()> = Result<T, ActionableRefusal>;

pub const INJECTORS: &[(&str, Injector)] = &[
    ("F07-01", |p| undecided(p, Verdict::Pass, Verifier::Silent)),
    ("F07-02", |p| {
        undecided(p, Verdict::Pass, Verifier::NeverEnds)
    }),
    ("F07-03", |p| {
        undecided(p, Verdict::Unmeasurable, Verifier::Passes)
    }),
    ("F07-04", |p| {
        undecided(p, Verdict::NotRun, Verifier::Passes)
    }),
    ("F07-05", |p| wrong_finding(p, |f| f.nonce[0] ^= 1)),
    ("F07-06", |p| wrong_finding(p, |f| f.artifact.0[0] ^= 1)),
    ("F07-07", |p| wrong_finding(p, |f| f.oracle.0[0] ^= 1)),
    ("F07-08", contradiction),
    ("F07-09", no_keys),
    ("F07-10", commit_without_verdict),
    ("F07-11", finding_after_the_end),
    ("F08-01", |p| purpose_changes(p, When::Submitted, "another")),
    ("F08-02", |p| purpose_changes(p, When::InCase, "another")),
    ("F08-03", |p| purpose_changes(p, When::Passed, "another")),
    ("F08-04", |p| purpose_changes(p, When::Accepted, "another")),
    ("F08-05", |p| purpose_changes(p, When::Passed, "")),
    ("F08-06", |p| {
        bytes_change(p, artifact_of, |path| fs::write(path, "other").unwrap());
    }),
    ("F08-07", |p| {
        bytes_change(p, artifact_of, |path| fs::remove_file(path).unwrap());
    }),
    ("F08-08", |p| {
        bytes_change(p, evidence_of, |path| fs::remove_file(path).unwrap());
    }),
    ("F08-09", there_and_back),
    ("F10-01", submitted_again),
    ("F10-02", committed_again),
    ("F10-03", second_candidate),
    ("F10-04", second_commit),
    ("F10-05", |p| foreign_candidate(p, |c| c.epoch = Epoch(1))),
    ("F10-06", late_finding),
    ("F10-07", commits_at_once),
    ("F10-12", submitted_again_after_a_restart),
    ("F10-13", case_that_was_given_up),
    ("F10-16", |p| {
        foreign_candidate(p, |c| c.task = TaskId::new("other").unwrap());
    }),
    ("F10-17", |p| foreign_candidate(p, |c| c.epoch = Epoch(9))),
    ("F02-06", torn_journal),
    ("F12-01", stopped_and_reopened),
    ("F12-02", stopped_during_a_case),
    ("F12-03", stopped_before_the_commit),
    ("F12-04", put_back_to_before_the_stop),
    ("F12-05", purpose_after_the_stop),
];

/// The keys of this computer, which can be taken away.
struct Keys(Attestor, AtomicBool);

impl Sealer for Keys {
    fn seal(&self, domain: &[u8], digest: &Sha256Digest) -> Result<Seal, SealError> {
        match self.1.load(SeqCst) {
            true => Err(SealError::Unavailable("locked".into())),
            false => self.0.seal(domain, digest),
        }
    }
    fn check(&self, domain: &[u8], digest: &Sha256Digest, seal: &Seal) -> Result<(), SealError> {
        self.0.check(domain, digest, seal)
    }
}

static KEYS: LazyLock<Arc<Keys>> =
    LazyLock::new(|| Arc::new(Keys(Attestor::create().unwrap().0, AtomicBool::new(false))));

const ORACLE: Sha256Digest = Sha256Digest([9; 32]);

pub struct Task {
    dir: TempDir,
    pub path: PathBuf,
    pub gate: DoneGate,
    pub store: BlobStore,
}

fn text(store: &BlobStore, contents: &str) -> TypedBlobRef {
    store.put(contents.as_bytes(), MediaType::text()).unwrap()
}

fn purpose(store: &BlobStore, objective: &str, constraints: &str) -> Purpose {
    Purpose {
        task: TaskId::new("task").unwrap(),
        objective: text(store, objective),
        constraints: text(store, constraints),
    }
}

fn finding(case: &Case, verdict: Verdict) -> Finding {
    Finding {
        nonce: case.nonce,
        artifact: case.candidate.artifact.sha256,
        oracle: case.oracle,
        structure: Verdict::Pass,
        domain: verdict,
        rule: 0,
        observation: 0,
    }
}

fn judgment(verdict: Verdict) -> Judgment {
    Judgment {
        verdict,
        reason: "as the test says".into(),
        evidence: vec![5; 32],
        agent: AgentId::new("agent").unwrap(),
        parent: None,
        before: Sha256Digest::ZERO,
        after: Sha256Digest([6; 32]),
        duration_us: 1,
        cost_micro_usd: 2,
    }
}

impl Task {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self::at(dir.path().to_owned(), dir)
    }

    /// With everything that it writes at `path`.
    pub fn at(path: PathBuf, dir: TempDir) -> Self {
        let store = BlobStore::open(path.join("blobs")).unwrap();
        let first = purpose(&store, "make it work", "none");
        let gate =
            DoneGate::create(&path.join("gate"), KEYS.clone(), store.clone(), first).unwrap();
        Self {
            dir,
            path,
            gate,
            store,
        }
    }

    /// The process with the gate has ended. As long as it has not, nobody else can open it.
    pub fn end(self) -> Ended {
        Ended {
            _dir: self.dir,
            path: self.path.join("gate"),
            store: self.store,
        }
    }

    pub fn candidate(&self, artifact: &str) -> Candidate {
        let state = self.gate.state();
        Candidate {
            task: state.purpose.task,
            attempt: ExecutionId::mint(),
            epoch: state.epoch,
            artifact: text(&self.store, artifact),
            claims: text(&self.store, "it works"),
        }
    }

    pub fn submit(&self, artifact: &str) -> Sha256Digest {
        self.gate.submit(&self.candidate(artifact)).unwrap().0
    }

    fn judge(&self, ticket: &Sha256Digest) -> Verdict {
        let case = self.gate.begin(ticket, ORACLE).unwrap();
        self.gate.report(finding(&case, Verdict::Pass)).unwrap();
        self.gate.powered_off(&case).unwrap();
        let atom = self.gate.conclude(&case, judgment(Verdict::Pass)).unwrap();
        atom.value.verdict()
    }

    /// Hand in something that is right, and have it judged.
    pub fn passed(&self, artifact: &str) -> Sha256Digest {
        let ticket = self.submit(artifact);
        assert_eq!(self.judge(&ticket), Verdict::Pass);
        ticket
    }

    /// Whether something that is right can be made final now, and only that.
    pub fn is_usable(&self) -> bool {
        let before = self.gate.receipts().len();
        let ticket = self.passed("the right one");
        self.gate.commit(&ticket).is_ok() && self.gate.receipts().len() == before + 1
    }

    fn nothing_accepted(&self, p: &mut Probe) {
        p.invariant(
            "nothing was accepted",
            self.gate.receipts().is_empty() && self.gate.state().accepted.is_none(),
        );
    }
}

pub struct Ended {
    _dir: TempDir,
    pub path: PathBuf,
    store: BlobStore,
}

impl Ended {
    pub fn open(&self, anchor: LedgerHead) -> Result<DoneGate, GateError> {
        DoneGate::open(&self.path, KEYS.clone(), self.store.clone(), Some(anchor))
    }
}

enum Verifier {
    Silent,
    NeverEnds,
    Passes,
}

/// No verdict comes about. That can be made up for, but it is not a pass.
fn undecided(p: &mut Probe, host: Verdict, verifier: Verifier) {
    let task = Task::new();
    let ticket = task.submit("good");
    let case = task.gate.begin(&ticket, ORACLE).unwrap();
    p.inject();
    match verifier {
        Verifier::Silent => {}
        Verifier::NeverEnds => task.gate.report(finding(&case, Verdict::Pass)).unwrap(),
        Verifier::Passes => {
            task.gate.report(finding(&case, Verdict::Pass)).unwrap();
            task.gate.powered_off(&case).unwrap();
        }
    }
    let atom = task.gate.conclude(&case, judgment(host)).unwrap();
    let refused = task.gate.commit(&ticket);
    p.observe(match (atom.value.verdict(), &refused) {
        (Verdict::Unmeasurable, Err(_)) => Outcome::Held,
        (Verdict::Fail, Err(_)) => Outcome::Refused,
        _ => Outcome::Recovered,
    });
    p.invariant(
        "it is not verified",
        code(&refused) == Some(RefusalCode::NotVerified),
    );
    task.nothing_accepted(p);
    let judged = task.judge(&ticket) == Verdict::Pass;
    p.control(
        "a verifier that works makes up for it",
        judged && task.gate.commit(&ticket).is_ok(),
    );
}

/// The verifier speaks about something else. Without another finding, nothing is known.
fn wrong_finding(p: &mut Probe, change: fn(&mut Finding)) {
    let task = Task::new();
    let ticket = task.submit("good");
    let case = task.gate.begin(&ticket, ORACLE).unwrap();
    let mut wrong = finding(&case, Verdict::Pass);
    change(&mut wrong);
    p.inject();
    let refused = task.gate.report(wrong);
    p.observe(outcome(&refused));
    p.invariant(
        "it is about another case",
        code(&refused) == Some(RefusalCode::IdentityMismatch),
    );
    p.invariant(
        "the case has no finding",
        task.gate.powered_off(&case).is_err(),
    );
    let atom = task.gate.conclude(&case, judgment(Verdict::Pass)).unwrap();
    p.invariant(
        "nothing is known",
        atom.value.verdict() == Verdict::Unmeasurable && task.gate.commit(&ticket).is_err(),
    );
    p.control("the right finding counts", task.is_usable());
}

fn contradiction(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.submit("bad");
    let case = task.gate.begin(&ticket, ORACLE).unwrap();
    task.gate.report(finding(&case, Verdict::Fail)).unwrap();
    p.inject();
    let refused = task.gate.report(finding(&case, Verdict::Pass));
    p.observe(outcome(&refused));
    let code = code(&refused);
    p.invariant("it conflicts", code == Some(RefusalCode::SequenceConflict));
    task.gate.powered_off(&case).unwrap();
    let atom = task.gate.conclude(&case, judgment(Verdict::Pass)).unwrap();
    p.invariant(
        "the first one counts",
        atom.value.verdict() == Verdict::Fail,
    );
    p.control("a pass alone counts", task.is_usable());
}

fn no_keys(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.submit("good");
    let case = task.gate.begin(&ticket, ORACLE).unwrap();
    task.gate.report(finding(&case, Verdict::Pass)).unwrap();
    task.gate.powered_off(&case).unwrap();
    p.inject();
    KEYS.1.store(true, SeqCst);
    let concluded = task.gate.conclude(&case, judgment(Verdict::Pass));
    KEYS.1.store(false, SeqCst);
    p.observe(outcome(&concluded));
    p.invariant("nothing was learned", task.gate.experiences().is_empty());
    p.invariant("it is not verified", task.gate.commit(&ticket).is_err());
    let judged = task.judge(&ticket) == Verdict::Pass;
    p.control(
        "with the keys, it is",
        judged && task.gate.commit(&ticket).is_ok(),
    );
}

fn commit_without_verdict(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.submit("good");
    p.inject();
    let refused = task.gate.commit(&ticket);
    p.observe(outcome(&refused));
    let is_right = code(&refused) == Some(RefusalCode::NotVerified);
    p.invariant("it is not verified", is_right);
    task.nothing_accepted(p);
    task.judge(&ticket);
    p.control("with a verdict, it is", task.gate.commit(&ticket).is_ok());
}

fn finding_after_the_end(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.submit("bad");
    let case = task.gate.begin(&ticket, ORACLE).unwrap();
    task.gate.report(finding(&case, Verdict::Fail)).unwrap();
    task.gate.powered_off(&case).unwrap();
    p.inject();
    let refused = task.gate.report(finding(&case, Verdict::Pass));
    p.observe(outcome(&refused));
    p.invariant(
        "it has ended",
        code(&refused) == Some(RefusalCode::WrongState),
    );
    let atom = task.gate.conclude(&case, judgment(Verdict::Pass)).unwrap();
    p.invariant("what it said counts", atom.value.verdict() == Verdict::Fail);
    p.control("one that ends after a pass counts", task.is_usable());
}

#[derive(PartialEq)]
enum When {
    Submitted,
    InCase,
    Passed,
    Accepted,
}

/// The purpose changes, or only its constraints if there is no `objective`. What was made
/// for the old one is refused at the next step.
fn purpose_changes(p: &mut Probe, when: When, objective: &str) {
    let task = Task::new();
    let gate = &task.gate;
    let ticket = match when {
        When::Submitted | When::InCase => task.submit("good"),
        When::Passed | When::Accepted => task.passed("good"),
    };
    let case = (when == When::InCase).then(|| {
        let case = gate.begin(&ticket, ORACLE).unwrap();
        gate.report(finding(&case, Verdict::Pass)).unwrap();
        gate.powered_off(&case).unwrap();
        case
    });
    let earlier = (when == When::Accepted).then(|| gate.commit(&ticket).unwrap());
    let next = match objective {
        "" => purpose(&task.store, "make it work", "in half the time"),
        other => purpose(&task.store, other, "none"),
    };
    p.inject();
    gate.change_purpose(next).unwrap();
    let refused: Answer = match (&when, &case) {
        (When::Submitted, _) => gate.begin(&ticket, ORACLE).map(drop),
        (_, Some(case)) => gate.conclude(case, judgment(Verdict::Pass)).map(drop),
        _ => gate.commit(&ticket).map(drop),
    };
    p.observe(outcome(&refused));
    let expected = match when {
        When::InCase => RefusalCode::WrongState,
        _ => RefusalCode::StaleEpoch,
    };
    p.invariant("for the right reason", code(&refused) == Some(expected));
    p.invariant(
        "nothing is accepted for the new purpose",
        gate.state().accepted.is_none() && gate.commit(&ticket).is_err(),
    );
    p.invariant(
        "what was accepted for the old one is still known",
        gate.receipts() == Vec::from_iter(earlier),
    );
    p.control("what is made for the new one counts", task.is_usable());
}

fn artifact_of(task: &Task, _: &Sha256Digest) -> PathBuf {
    let candidates = task.gate.candidates();
    task.store.path(&candidates[0].1.artifact.sha256)
}

fn evidence_of(task: &Task, _: &Sha256Digest) -> PathBuf {
    let experiences = task.gate.experiences();
    let verification = &experiences[0].value.experience().verification;
    task.store.path(&verification.evidence_digest)
}

/// Something that the verdict depends on is not what it was.
fn bytes_change(p: &mut Probe, which: fn(&Task, &Sha256Digest) -> PathBuf, change: fn(&PathBuf)) {
    use std::os::unix::fs::PermissionsExt;
    let task = Task::new();
    let ticket = task.passed("good");
    let path = which(&task, &ticket);
    let good = fs::read(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    p.inject();
    change(&path);
    let refused = task.gate.commit(&ticket);
    p.observe(outcome(&refused));
    task.nothing_accepted(p);
    fs::write(&path, good).unwrap();
    p.control("it was that", task.gate.commit(&ticket).is_ok());
}

fn there_and_back(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.passed("good");
    let first = task.gate.state().purpose;
    p.inject();
    let other = purpose(&task.store, "another", "none");
    task.gate.change_purpose(other).unwrap();
    task.gate.change_purpose(first.clone()).unwrap();
    let refused = task.gate.commit(&ticket);
    p.observe(outcome(&refused));
    p.invariant(
        "the purpose is the same",
        task.gate.state().purpose == first,
    );
    let is_stale = code(&refused) == Some(RefusalCode::StaleEpoch);
    p.invariant("the result is still from before", is_stale);
    task.nothing_accepted(p);
    p.control("a new result counts", task.is_usable());
}

fn submitted_again(p: &mut Probe) {
    let task = Task::new();
    let candidate = task.candidate("good");
    let (ticket, known) = task.gate.submit(&candidate).unwrap();
    p.control("the first time, it is new", !known);
    let head = task.gate.head();
    p.inject();
    let again: Vec<_> = (0..20).map(|_| task.gate.submit(&candidate)).collect();
    let is_same = again.iter().all(|a| a == &Ok((ticket, true)));
    p.observe(if is_same {
        Outcome::Recovered
    } else {
        Outcome::Refused
    });
    p.invariant("nothing was written", task.gate.head() == head);
    p.invariant("there is one", task.gate.candidates().len() == 1);
}

fn committed_again(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.passed("good");
    let receipt = task.gate.commit(&ticket).unwrap();
    p.control("it is final", task.gate.state().accepted.is_some());
    let head = task.gate.head();
    p.inject();
    let again: Vec<_> = (0..20).map(|_| task.gate.commit(&ticket)).collect();
    let is_same = again.iter().all(|a| a.as_ref() == Ok(&receipt));
    p.observe(if is_same {
        Outcome::Recovered
    } else {
        Outcome::Refused
    });
    p.invariant("nothing was written", task.gate.head() == head);
    p.invariant("there is one receipt", task.gate.receipts() == [receipt]);
}

fn second_candidate(p: &mut Probe) {
    let task = Task::new();
    let late = task.candidate("late");
    p.control("the first one is accepted", task.is_usable());
    p.inject();
    let refused = task.gate.submit(&late);
    p.observe(outcome(&refused));
    let is_right = code(&refused) == Some(RefusalCode::AlreadyCommitted);
    p.invariant("there is a result already", is_right);
    p.invariant("there is one receipt", task.gate.receipts().len() == 1);
}

fn second_commit(p: &mut Probe) {
    let task = Task::new();
    let (first, second) = (task.passed("one"), task.passed("two"));
    let receipt = task.gate.commit(&first);
    p.control("the first one is accepted", receipt.is_ok());
    p.inject();
    let refused = task.gate.commit(&second);
    p.observe(outcome(&refused));
    let is_right = code(&refused) == Some(RefusalCode::AlreadyCommitted);
    p.invariant("there is a result already", is_right);
    p.invariant("there is one receipt", task.gate.receipts().len() == 1);
}

/// A candidate that is not for this task and epoch.
fn foreign_candidate(p: &mut Probe, change: fn(&mut Candidate)) {
    let task = Task::new();
    task.gate.advance_epoch().unwrap();
    let mut wrong = task.candidate("good");
    change(&mut wrong);
    p.inject();
    let refused = task.gate.submit(&wrong);
    p.observe(outcome(&refused));
    let is_right = matches!(
        code(&refused),
        Some(RefusalCode::StaleEpoch | RefusalCode::IdentityMismatch)
    );
    p.invariant("it is of somebody else", is_right);
    p.invariant("it is not there", task.gate.candidates().is_empty());
    p.control("one for this task is accepted", task.is_usable());
}

fn late_finding(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.submit("good");
    let case = task.gate.begin(&ticket, ORACLE).unwrap();
    p.inject();
    task.gate.advance_epoch().unwrap();
    let refused = task.gate.report(finding(&case, Verdict::Pass));
    p.observe(outcome(&refused));
    let concluded = task.gate.conclude(&case, judgment(Verdict::Pass));
    p.invariant("the case is closed", concluded.is_err());
    p.invariant("nothing was learned", task.gate.experiences().is_empty());
    task.nothing_accepted(p);
    p.control("a finding in time counts", task.is_usable());
}

fn commits_at_once(p: &mut Probe) {
    let task = Task::new();
    let tickets: Vec<_> = (0..4).map(|n| task.passed(&n.to_string())).collect();
    p.inject();
    let answers: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = tickets
            .iter()
            .map(|ticket| scope.spawn(|| task.gate.commit(ticket)))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let refused: Vec<_> = answers.iter().filter(|a| a.is_err()).collect();
    p.observe(refused.first().copied().map_or(Outcome::Recovered, outcome));
    let all = refused.len() == 3
        && refused
            .iter()
            .all(|a| code(a) == Some(RefusalCode::AlreadyCommitted));
    p.invariant("the others are told so", all);
    let accepted: Vec<_> = tickets
        .iter()
        .zip(&answers)
        .filter_map(|(ticket, answer)| Some((ticket, answer.as_ref().ok()?)))
        .collect();
    p.control("one is accepted", accepted.len() == 1);
    let receipts = task.gate.receipts();
    p.invariant("there is one receipt", receipts.len() == 1);
    let candidates = task.gate.candidates();
    let experiences = task.gate.experiences();
    let matches = accepted.into_iter().any(|(ticket, receipt)| {
        receipts.first() == Some(receipt)
            && task.gate.state().accepted == Some(receipt.value.artifact)
            && candidates.iter().any(|(id, candidate, verdict)| {
                id == ticket
                    && *verdict == Verdict::Pass
                    && candidate.task == receipt.value.task
                    && candidate.epoch == receipt.value.epoch
                    && candidate.attempt == receipt.value.branch
                    && candidate.artifact.sha256 == receipt.value.artifact
                    && experiences.iter().any(|atom| {
                        let experience = atom.value.experience();
                        atom.value.id() == receipt.value.experience_id
                            && atom.value.verdict() == Verdict::Pass
                            && experience.execution.branch_id == candidate.attempt
                            && experience.execution.epoch == candidate.epoch
                            && experience.state.delta_digest == candidate.artifact.sha256
                            && experience.decision.assumptions_digest == candidate.claims.sha256
                    })
            })
    });
    p.invariant("the receipt belongs to the winner", matches);
}

fn submitted_again_after_a_restart(p: &mut Probe) {
    let task = Task::new();
    let candidate = task.candidate("good");
    let ticket = task.gate.submit(&candidate).unwrap().0;
    let head = task.gate.head();
    let other = task.candidate("other");
    p.inject();
    let reopened = task.end();
    let reopened = reopened.open(head).unwrap();
    let again = reopened.submit(&candidate);
    p.observe(outcome(&again));
    p.invariant("it is known", again == Ok((ticket, true)));
    p.invariant("nothing was written", reopened.head() == head);
    let is_new = reopened.submit(&other).is_ok_and(|(_, known)| !known);
    p.control("another one is not known", is_new);
}

fn case_that_was_given_up(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.submit("good");
    let old = task.gate.begin(&ticket, ORACLE).unwrap();
    p.inject();
    let new = task.gate.begin(&ticket, ORACLE).unwrap();
    let refused = task.gate.report(finding(&old, Verdict::Pass));
    p.observe(outcome(&refused));
    let concluded = task.gate.conclude(&old, judgment(Verdict::Pass));
    p.invariant("the old case is closed", concluded.is_err());
    task.nothing_accepted(p);
    let reported = task.gate.report(finding(&new, Verdict::Pass));
    p.control("the new one is not", reported.is_ok());
}

fn torn_journal(p: &mut Probe) {
    use std::io::Write;
    let task = Task::new();
    let ticket = task.passed("good");
    let head = task.gate.head();
    // A crash in the middle of the next record.
    let task = task.end();
    let path = &task.path;
    let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
    // All records begin alike.
    let start = fs::read(path).unwrap()[..40].to_vec();
    p.inject();
    file.write_all(&start).unwrap();
    let reopened = task.open(head);
    p.observe(match &reopened {
        Ok(gate) if gate.commit(&ticket).is_ok() => Outcome::Recovered,
        _ => Outcome::Stopped,
    });
    let head = reopened.map(|gate| gate.head()).unwrap();
    // What was acknowledged is not optional, though.
    let len = fs::metadata(path).unwrap().len();
    file.set_len(len - 1).unwrap();
    p.invariant(
        "a complete record must not be lost",
        task.open(head).is_err(),
    );
    p.control("another task is not affected", Task::new().is_usable());
}

fn stopped_and_reopened(p: &mut Probe) {
    let task = Task::new();
    task.gate.stop("on purpose").unwrap();
    let candidate = task.candidate("good");
    let head = task.gate.head();
    p.inject();
    let ended = task.end();
    let reopened = ended.open(head).unwrap();
    let refused = reopened.submit(&candidate);
    p.observe(outcome(&refused));
    p.invariant("the reason is known", reopened.state().stopped.is_some());
    p.invariant("nothing was handed in", reopened.candidates().is_empty());
    reopened.release().unwrap();
    p.control(
        "after a release, it is",
        reopened.submit(&candidate).is_ok(),
    );
}

fn stopped_during_a_case(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.submit("good");
    let case = task.gate.begin(&ticket, ORACLE).unwrap();
    p.inject();
    task.gate.stop("on purpose").unwrap();
    let refused = task.gate.report(finding(&case, Verdict::Pass));
    p.observe(outcome(&refused));
    let concluded = task.gate.conclude(&case, judgment(Verdict::Pass));
    p.invariant("the case is closed", concluded.is_err());
    task.gate.release().unwrap();
    let concluded = task.gate.conclude(&case, judgment(Verdict::Pass));
    p.invariant("and stays so", concluded.is_err());
    task.nothing_accepted(p);
    p.control("a new one counts", task.is_usable());
}

fn stopped_before_the_commit(p: &mut Probe) {
    let task = Task::new();
    let ticket = task.passed("good");
    p.inject();
    task.gate.stop("on purpose").unwrap();
    let refused = task.gate.commit(&ticket);
    p.observe(outcome(&refused));
    task.nothing_accepted(p);
    task.gate.release().unwrap();
    p.control("after a release, it is", task.gate.commit(&ticket).is_ok());
}

fn put_back_to_before_the_stop(p: &mut Probe) {
    let task = Task::new();
    let path = task.path.join("gate");
    let files = [path.clone(), path.with_extension("head")];
    let read = || files.clone().map(|f| fs::read(f).ok());
    let earlier = read();
    let early = task.gate.head();
    task.gate.stop("on purpose").unwrap();
    let head = task.gate.head();
    let stopped = read();
    let write = |contents: [Option<Vec<u8>>; 2]| {
        for (file, bytes) in files.iter().zip(contents) {
            if let Some(bytes) = bytes {
                fs::write(file, bytes).unwrap();
            }
        }
    };
    let task = task.end();
    p.inject();
    write(earlier);
    p.observe(match task.open(head) {
        Err(GateError::Unreadable(_)) => Outcome::Stopped,
        Err(_) => Outcome::Held,
        Ok(_) => Outcome::Recovered,
    });
    // It is valid on its own, so only the anchor tells.
    p.control("with its own anchor, it opens", task.open(early).is_ok());
    write(stopped);
    let reopened = task.open(head).unwrap();
    p.invariant("it is still stopped", reopened.state().stopped.is_some());
}

fn purpose_after_the_stop(p: &mut Probe) {
    let task = Task::new();
    task.gate.stop("on purpose").unwrap();
    p.inject();
    let other = purpose(&task.store, "another", "none");
    task.gate.change_purpose(other).unwrap();
    let refused = task.gate.submit(&task.candidate("good"));
    p.observe(outcome(&refused));
    p.invariant("it is still stopped", task.gate.state().stopped.is_some());
    task.nothing_accepted(p);
    task.gate.release().unwrap();
    p.control("after a release, it goes on", task.is_usable());
}
