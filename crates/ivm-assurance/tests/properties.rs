// SPDX-License-Identifier: Apache-2.0
//! Random transitions of the real Done Gate, the real ledger and machines in real checkpoints,
//! compared step by step to the table in `ivm_assurance::transitions`.
//!
//! A machine is an agent that knows only what is in its RAM. It is put back again and again,
//! and then does what it believes to be right. The host is not put back.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use ivm_assurance::transitions::{Input, Phase, TRANSITIONS, next, reachable};
use ivm_devices::BlobStore;
use ivm_devices::gate::{Candidate, DoneGate, Judgment, Purpose};
use ivm_proto::bus::Finding;
use ivm_proto::{
    AgentId, Epoch, ExecutionId, MediaType, Receipt, RefusalCode, Reversibility, Seal, SealError,
    Sealed, Sealer, Sha256Digest, TaskId, TypedBlobRef, Verdict, WagError, WagGrant, WagLedger,
};
use ivm_vmm::{ChildVm, PAGE_SIZE, Perms, Vcpu, Vm, VmCheckpoint};
use tempfile::TempDir;

/// At least 1,000 are required.
const SEQUENCES: usize = 1200;
const STEPS: usize = 30;
const CAP: u64 = 1000;
const RAM: u64 = 0x4000_0000;
/// Where the machine has its notes.
const NOTES: u64 = RAM + PAGE_SIZE as u64;

/// Fast, unlike the keys of the computer, which have tests of their own. It still notices
/// everything that was changed.
struct Keyed;

impl Sealer for Keyed {
    fn seal(&self, domain: &[u8], digest: &Sha256Digest) -> Result<Seal, SealError> {
        let bytes = [&b"key"[..], domain, &digest.0].concat();
        Ok(Seal(Sha256Digest::of(&bytes).0.to_vec()))
    }
    fn check(&self, domain: &[u8], digest: &Sha256Digest, seal: &Seal) -> Result<(), SealError> {
        match self.seal(domain, digest)? == *seal {
            true => Ok(()),
            false => Err(SealError::Broken("it is another one".into())),
        }
    }
}

/// A disk in RAM. Each record is flushed to the disk, which a real one takes 14 ms for.
struct RamDisk {
    device: String,
    dir: TempDir,
}

fn output(program: &str, args: &[&str]) -> String {
    let done = Command::new(program).args(args).output().unwrap();
    assert!(done.status.success(), "{program} {args:?}: {done:?}");
    String::from_utf8(done.stdout).unwrap()
}

impl RamDisk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let device = output("/usr/bin/hdiutil", &["attach", "-nomount", "ram://524288"]);
        let disk = Self {
            device: device.trim().into(),
            dir,
        };
        output("/sbin/newfs_hfs", &["-v", "ivm-properties", &disk.device]);
        let point = disk.dir.path().to_str().unwrap();
        let options = ["-t", "hfs", "-o", "nobrowse", &disk.device, point];
        output("/sbin/mount", &options);
        disk
    }
}

impl Drop for RamDisk {
    fn drop(&mut self) {
        // A disk that is mounted by hand is not detached, not even by force.
        let run = |program, args: &[&str]| Command::new(program).args(args).status();
        let _ = run("/sbin/umount", &["-f", &self.device]);
        let detached = run("/usr/bin/hdiutil", &["detach", "-quiet", &self.device]);
        let is_gone = detached.is_ok_and(|s| s.success());
        // It would keep its RAM until the next restart of the host.
        if !std::thread::panicking() {
            assert!(is_gone, "{} is still attached", self.device);
        }
    }
}

/// SplitMix64, so that a seed is enough to repeat a sequence.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// The host: what is true, whatever a machine remembers.
struct World {
    dir: PathBuf,
    gate: Option<DoneGate>,
    store: BlobStore,
    ledger: WagLedger,
}

fn blob(store: &BlobStore, contents: &str) -> TypedBlobRef {
    store.put(contents.as_bytes(), MediaType::text()).unwrap()
}

fn purpose(store: &BlobStore, n: u64) -> Purpose {
    Purpose {
        task: TaskId::new("task").unwrap(),
        objective: blob(store, &format!("objective {n}")),
        constraints: blob(store, "none"),
    }
}

impl World {
    fn new(dir: PathBuf) -> Self {
        fs::create_dir(&dir).unwrap();
        let store = BlobStore::open(dir.join("blobs")).unwrap();
        let first = purpose(&store, 0);
        let gate = DoneGate::create(&dir.join("gate"), Arc::new(Keyed), store.clone(), first);
        let ledger = WagLedger::create(dir.join("wag.jsonl")).unwrap();
        let grant = WagGrant {
            jti: "root".into(),
            parent_jti: None,
            tool_scopes: ["exec".to_string()].into(),
            reversibility: Reversibility::Reversible,
            exp_unix: 1000,
            cost_cap_micro_usd: CAP,
        };
        ledger.issue_root(grant, 0).unwrap();
        Self {
            dir,
            gate: Some(gate.unwrap()),
            store,
            ledger,
        }
    }

    fn gate(&self) -> &DoneGate {
        self.gate.as_ref().expect("it is open")
    }

    /// The process ends, and another one goes on.
    fn restart(&mut self) {
        let head = self.gate().head();
        self.gate = None;
        let path = self.dir.join("gate");
        let gate = DoneGate::open(&path, Arc::new(Keyed), self.store.clone(), Some(head));
        self.gate = Some(gate.unwrap());
        self.ledger = WagLedger::open(self.dir.join("wag.jsonl")).unwrap();
    }

    fn observe(&self) -> Observed {
        let gate = self.gate();
        let state = gate.state();
        let experiences = gate.experiences();
        let experiences = experiences.iter().map(|a| {
            let e = a.value.experience();
            (a.value.id(), e.verification.verdict, e.execution.epoch)
        });
        let receipts = gate.receipts();
        let status = self.ledger.status("root").unwrap();
        Observed {
            epoch: state.epoch,
            purpose_version: state.purpose_version,
            is_stopped: state.stopped.is_some(),
            experiences: experiences.collect(),
            receipts: receipts
                .iter()
                .map(|r| (r.value.epoch, r.value.experience_id))
                .collect(),
            spent: status.spent_micro_usd,
            reserved: status.reserved_micro_usd,
        }
    }
}

/// Everything that the invariants are about.
#[derive(Debug, Clone)]
struct Observed {
    epoch: Epoch,
    purpose_version: u64,
    is_stopped: bool,
    experiences: Vec<(Sha256Digest, Verdict, Epoch)>,
    receipts: Vec<(Epoch, Sha256Digest)>,
    spent: u64,
    reserved: u64,
}

/// Which invariants do not hold from one step to the next. This knows neither the table nor
/// what was done, except whether the operator has released a stop and whether both the host
/// and a verifier that has powered off have said that a candidate is right.
fn violations(
    old: &Observed,
    new: &Observed,
    is_released: bool,
    has_passed: bool,
) -> Vec<&'static str> {
    let mut found = Vec::new();
    let mut check = |is_fine: bool, what| {
        if !is_fine {
            found.push(what);
        }
    };
    check(
        new.spent + new.reserved <= CAP,
        "more is promised than there is",
    );
    check(new.spent >= old.spent, "the budget went back");
    check(new.epoch >= old.epoch, "the epoch went back");
    check(
        new.purpose_version >= old.purpose_version,
        "the purpose went back",
    );
    check(
        new.is_stopped || !old.is_stopped || is_released,
        "the stop is gone",
    );
    check(
        new.experiences.starts_with(&old.experiences),
        "something was forgotten",
    );
    check(new.receipts.starts_with(&old.receipts), "a receipt is gone");
    let passes = |o: &Observed| {
        o.experiences
            .iter()
            .filter(|e| e.1 == Verdict::Pass)
            .count()
    };
    check(
        passes(new) <= passes(old) + usize::from(has_passed),
        "a pass that nobody has given",
    );
    for (epoch, experience) in new.receipts.iter().skip(old.receipts.len()) {
        check(*epoch == new.epoch, "a receipt of another epoch");
        let is_pass = new
            .experiences
            .contains(&(*experience, Verdict::Pass, *epoch));
        check(is_pass, "a receipt without a pass");
        check(!new.is_stopped, "a receipt after the stop");
    }
    let epochs: BTreeSet<_> = new.receipts.iter().map(|(epoch, _)| epoch).collect();
    check(
        epochs.len() == new.receipts.len(),
        "two receipts of an epoch",
    );
    found
}

/// What the machine remembers: the epoch, what it has spent, and how many candidates it made.
type Notes = [u64; 3];

fn notes(machine: &ChildVm) -> Notes {
    let mut bytes = [0; 24];
    machine.read(NOTES, &mut bytes).unwrap();
    std::array::from_fn(|n| u64::from_le_bytes(bytes[8 * n..][..8].try_into().unwrap()))
}

fn note(machine: &mut ChildVm, notes: Notes) {
    machine
        .write(NOTES, &notes.map(u64::to_le_bytes).concat())
        .unwrap();
}

struct Entry {
    candidate: Candidate,
    phase: Phase,
    pass: Option<Sha256Digest>,
}

impl Entry {
    fn matches(&self, receipt: &Receipt) -> bool {
        let candidate = &self.candidate;
        receipt.task == candidate.task
            && receipt.branch == candidate.attempt
            && receipt.epoch == candidate.epoch
            && receipt.artifact == candidate.artifact.sha256
            && self.pass == Some(receipt.experience_id)
    }
}

/// What must be true, by the table.
struct Model {
    entries: Vec<Entry>,
    epoch: u64,
    is_stopped: bool,
    accepted: Option<usize>,
    receipts: Vec<Sealed<Receipt>>,
    spent: u64,
    purposes: u64,
}

impl Model {
    /// Whether the table and what applies to all candidates permit `input` for one of them.
    fn step(&mut self, n: usize, input: Input) -> bool {
        let phase = self.entries[n].phase;
        let Some(to) = next(phase, input) else {
            return false;
        };
        let is_open = !self.is_stopped;
        let is_permitted = match (phase, input) {
            (Phase::Made, Input::Submit) => is_open && self.accepted.is_none(),
            // It is only told what there is already.
            (_, Input::Submit) | (Phase::Accepted, Input::Commit) => true,
            (_, Input::Commit) => is_open && self.accepted.is_none(),
            (_, _) => is_open,
        };
        if is_permitted {
            self.entries[n].phase = to;
            if to == Phase::Accepted {
                assert_eq!(*self.accepted.get_or_insert(n), n);
            }
        }
        is_permitted
    }

    fn check_gate(&self, gate: &DoneGate, at: &str) {
        let expected = self
            .accepted
            .map(|n| self.entries[n].candidate.artifact.sha256);
        assert_eq!(gate.state().accepted, expected, "{at}");
        assert_eq!(gate.receipts(), self.receipts, "{at}");
        let experiences = gate.experiences();
        for entry in &self.entries {
            if let Some(pass) = entry.pass {
                let atom = experiences
                    .iter()
                    .find(|a| a.value.id() == pass)
                    .expect("missing pass");
                let experience = atom.verified(&Keyed).unwrap().experience();
                assert_eq!(experience.verification.verdict, Verdict::Pass, "{at}");
                assert_eq!(
                    experience.execution.branch_id, entry.candidate.attempt,
                    "{at}"
                );
                assert_eq!(experience.execution.epoch, entry.candidate.epoch, "{at}");
                assert_eq!(
                    experience.state.delta_digest, entry.candidate.artifact.sha256,
                    "{at}"
                );
                assert_eq!(
                    experience.decision.assumptions_digest, entry.candidate.claims.sha256,
                    "{at}"
                );
            }
        }
    }

    fn next_epoch(&mut self) {
        self.epoch += 1;
        for entry in &mut self.entries {
            entry.phase = next(entry.phase, Input::NextEpoch).expect("it is in the table");
        }
    }
}

/// How often each kind of thing has happened in all sequences.
#[derive(Default)]
struct Coverage {
    transitions: [usize; TRANSITIONS.len()],
    refusals: usize,
    rewinds: usize,
    restarts: usize,
    denials: usize,
    unreadable: usize,
    stops: usize,
}

impl Coverage {
    fn went(&mut self, from: Phase, input: Input) {
        let at = TRANSITIONS.iter().position(|t| (t.0, t.1) == (from, input));
        self.transitions[at.unwrap()] += 1;
    }
}

/// Return the identity and verdict of the actual judgment when permitted.
fn judge(
    world: &World,
    ticket: &Sha256Digest,
    host: Verdict,
    isolated: Option<Verdict>,
) -> Option<(Sha256Digest, Verdict)> {
    let gate = world.gate();
    let oracle = Sha256Digest([9; 32]);
    let case = gate.begin(ticket, oracle).ok()?;
    assert_eq!(case.candidate.ticket(), *ticket);
    if let Some(domain) = isolated {
        let finding = Finding {
            nonce: case.nonce,
            artifact: case.candidate.artifact.sha256,
            oracle,
            structure: Verdict::Pass,
            domain,
            rule: 0,
            observation: 0,
        };
        gate.report(finding).unwrap();
        gate.powered_off(&case).unwrap();
    }
    let judgment = Judgment {
        verdict: host,
        reason: "at random".into(),
        evidence: vec![1],
        agent: AgentId::new("agent").unwrap(),
        parent: None,
        before: Sha256Digest::ZERO,
        after: Sha256Digest::ZERO,
        duration_us: 1,
        cost_micro_usd: 1,
    };
    let atom = gate.conclude(&case, judgment).ok()?;
    let atom = atom.verified(&Keyed).unwrap();
    Some((atom.id(), atom.verdict()))
}

/// One random sequence. Panics at the first step at which anything is not as it must be.
fn sequence(dir: PathBuf, seed: u64, start: &VmCheckpoint, coverage: &mut Coverage) {
    let mut random = Random(seed);
    let mut world = World::new(dir);
    let mut machine = start.vm_fork(1).unwrap().remove(0);
    let mut guest = [1, 0, 0];
    note(&mut machine, guest);
    let mut saved_notes = guest;
    let mut saved = machine.checkpoint().unwrap();
    let mut model = Model {
        entries: Vec::new(),
        epoch: 1,
        is_stopped: false,
        accepted: None,
        receipts: Vec::new(),
        spent: 0,
        purposes: 0,
    };
    let mut before = world.observe();
    for step in 0..STEPS {
        let (mut is_released, mut has_passed) = (false, false);
        let known = model.entries.len();
        let action = random.below(24);
        // Mostly the last ones, since the others are stale.
        let n = known.saturating_sub(1 + random.below(3).min(known.saturating_sub(1)));
        let at = format!("seed {seed:#x}, step {step}, action {action}, candidate {n}");
        match action {
            // The machine makes something, for the epoch that it believes to be the current.
            0..5 => {
                let [epoch, spent, made] = notes(&machine);
                let artifact = blob(&world.store, &format!("artifact {known}"));
                let candidate = Candidate {
                    task: TaskId::new("task").unwrap(),
                    attempt: ExecutionId::mint(),
                    epoch: Epoch(epoch),
                    claims: artifact.clone(),
                    artifact,
                };
                let phase = match epoch == model.epoch {
                    true => Phase::Made,
                    false => Phase::Stale,
                };
                model.entries.push(Entry {
                    candidate,
                    phase,
                    pass: None,
                });
                guest[2] += 1;
                note(&mut machine, [epoch, spent, made + 1]);
            }
            5..9 if known > 0 => {
                let phase = model.entries[n].phase;
                let answer = world.gate().submit(&model.entries[n].candidate);
                let is_permitted = model.step(n, Input::Submit);
                assert_eq!(answer.is_ok(), is_permitted, "{at}: {phase:?} {answer:?}");
                match answer {
                    Ok((ticket, is_known)) => {
                        assert_eq!(ticket, model.entries[n].candidate.ticket(), "{at}");
                        assert_eq!(is_known, phase != Phase::Made, "{at}");
                        coverage.went(phase, Input::Submit);
                    }
                    Err(_) => coverage.refusals += 1,
                }
            }
            9..13 if known > 0 => {
                use Verdict::{Fail, NotRun, Pass, Unmeasurable};
                let host = [Pass, Pass, Pass, Fail, Unmeasurable, NotRun][random.below(6)];
                let isolated = [Some(Pass), Some(Pass), Some(Fail), None][random.below(4)];
                let input = match (host, isolated) {
                    (Pass, Some(Pass)) => Input::JudgedPass,
                    (Pass | Fail, Some(_)) => Input::JudgedFail,
                    _ => Input::NotJudged,
                };
                let phase = model.entries[n].phase;
                let ticket = model.entries[n].candidate.ticket();
                let judgment = judge(&world, &ticket, host, isolated);
                let was_judged = judgment.is_some();
                let is_permitted = model.step(n, input);
                assert_eq!(was_judged, is_permitted, "{at}: {phase:?} {input:?}");
                has_passed = was_judged && input == Input::JudgedPass;
                if has_passed {
                    let (id, verdict) = judgment.unwrap();
                    assert_eq!(verdict, Verdict::Pass, "{at}");
                    assert!(model.entries[n].pass.replace(id).is_none(), "{at}");
                }
                match was_judged {
                    true => coverage.went(phase, input),
                    false => coverage.refusals += 1,
                }
            }
            13..16 if known > 0 => {
                let phase = model.entries[n].phase;
                let answer = world.gate().commit(&model.entries[n].candidate.ticket());
                let is_permitted = model.step(n, Input::Commit);
                assert_eq!(answer.is_ok(), is_permitted, "{at}: {phase:?} {answer:?}");
                if let Ok(receipt) = answer {
                    assert!(
                        model.entries[n].matches(receipt.verified(&Keyed).unwrap()),
                        "{at}"
                    );
                    if phase == Phase::Accepted {
                        assert_eq!(model.receipts.last(), Some(&receipt), "{at}");
                    } else {
                        model.receipts.push(receipt);
                    }
                }
                match is_permitted {
                    true => coverage.went(phase, Input::Commit),
                    false => coverage.refusals += 1,
                }
            }
            // The operator decides, and the machine is told, if it is not put back later.
            16 => {
                for entry in &model.entries {
                    coverage.went(entry.phase, Input::NextEpoch);
                }
                let epoch = match random.below(2) {
                    0 => world.gate().advance_epoch().unwrap(),
                    _ => {
                        model.purposes += 1;
                        model.accepted = None;
                        let other = purpose(&world.store, model.purposes);
                        world.gate().change_purpose(other).unwrap()
                    }
                };
                model.next_epoch();
                assert_eq!(epoch, Epoch(model.epoch), "{at}");
                let [_, spent, made] = notes(&machine);
                guest[0] = model.epoch;
                note(&mut machine, [epoch.0, spent, made]);
            }
            // It pays, and notes what it believes to have spent.
            17 | 18 => {
                let price = random.below(400) as u64 + 1;
                let answer = world.ledger.charge("root", price, 0);
                match model.spent + price <= CAP {
                    true => {
                        answer.expect(&at);
                        model.spent += price;
                    }
                    false => {
                        let is_right = matches!(answer, Err(WagError::BudgetExceeded { .. }));
                        assert!(is_right, "{at}: {answer:?}");
                        coverage.denials += 1;
                    }
                }
                let [epoch, spent, made] = notes(&machine);
                guest[1] += price;
                note(&mut machine, [epoch, spent + price, made]);
            }
            19 => {
                saved = machine.checkpoint().unwrap();
                saved_notes = guest;
            }
            20 => {
                machine = saved.vm_fork(1).unwrap().remove(0);
                assert!(notes(&machine)[0] <= model.epoch, "{at}");
                assert_eq!(notes(&machine), saved_notes, "{at}");
                guest = saved_notes;
                coverage.rewinds += 1;
            }
            21 => {
                world.restart();
                coverage.restarts += 1;
            }
            22 => {
                if model.is_stopped {
                    world.gate().release().unwrap();
                    is_released = true;
                } else {
                    world.gate().stop("at random").unwrap();
                    coverage.stops += 1;
                }
                model.is_stopped = !model.is_stopped;
            }
            // Nobody can read the ledger for a while.
            23 => {
                let path = world.dir.join("wag.jsonl");
                let good = fs::read(&path).unwrap();
                let mut bad = good.clone();
                let at_byte = random.below(bad.len());
                bad[at_byte] ^= 1;
                fs::write(&path, bad).unwrap();
                let answer = world.ledger.charge("root", 1, 0);
                let is_right = matches!(answer, Err(WagError::Unmeasurable { .. }));
                assert!(is_right, "{at}: {answer:?}");
                fs::write(&path, good).unwrap();
                coverage.unreadable += 1;
            }
            _ => {}
        }
        let now = world.observe();
        let found = violations(&before, &now, is_released, has_passed);
        assert!(found.is_empty(), "{at}: {found:?}");
        let expected = (Epoch(model.epoch), model.is_stopped, model.spent);
        assert_eq!((now.epoch, now.is_stopped, now.spent), expected, "{at}");
        assert_eq!(notes(&machine), guest, "{at}");
        model.check_gate(world.gate(), &at);
        before = now;
    }
    // Everything was on the disk, too.
    world.restart();
    assert_eq!(violations(&before, &world.observe(), false, false), [""; 0]);
    model.check_gate(world.gate(), "final recovery");
    fs::remove_dir_all(&world.dir).unwrap();
}

#[test]
fn random_transitions_keep_all_invariants() {
    let disk = RamDisk::new();
    let mut vm = Vm::new().unwrap();
    vm.map_ram(RAM, 4 * PAGE_SIZE, Perms::RWX).unwrap();
    let start = Vcpu::new(&vm, RAM, NOTES).unwrap().checkpoint().unwrap();
    // Change every guest note and advance real host state before restoring.
    {
        let world = World::new(disk.dir.path().join("rewind"));
        let mut machine = start.vm_fork(1).unwrap().remove(0);
        note(&mut machine, [1, 0, 0]);
        let saved = machine.checkpoint().unwrap();
        world.gate().advance_epoch().unwrap();
        world.ledger.charge("root", 17, 0).unwrap();
        note(&mut machine, [2, 17, 1]);
        let restored = saved.vm_fork(1).unwrap().remove(0);
        assert_eq!(notes(&restored), [1, 0, 0]);
        assert_eq!(notes(&machine), [2, 17, 1]);
        let current = world.observe();
        assert_eq!((current.epoch, current.spent), (Epoch(2), 17));
    }
    let (mut coverage, mut done) = (Coverage::default(), 0);
    let first = Sha256Digest::of(b"M17").0[0];
    for n in 0..SEQUENCES {
        let seed = (u64::from(first) << 32) + n as u64;
        sequence(
            disk.dir.path().join(n.to_string()),
            seed,
            &start,
            &mut coverage,
        );
        done += 1;
    }
    assert_eq!(done, SEQUENCES);
    // Nothing was left out: every line of the table was taken, and many times refused.
    let counts = coverage.transitions;
    let others = [
        coverage.refusals,
        coverage.rewinds,
        coverage.restarts,
        coverage.denials,
        coverage.unreadable,
        coverage.stops,
    ];
    println!("{SEQUENCES} sequences of {STEPS} steps: {counts:?} {others:?}");
    for (count, transition) in counts.iter().zip(TRANSITIONS) {
        assert!(*count > 0, "{transition:?} was never taken");
    }
    assert!(others.iter().all(|&n| n >= 100), "{others:?}");
    let report = serde_json::json!({
        "sequences": SEQUENCES,
        "steps": SEQUENCES * STEPS,
        "first_seed": u64::from(first) << 32,
        "transitions": TRANSITIONS.iter().zip(counts)
            .map(|(t, count)| (format!("{:?} {:?} {:?}", t.0, t.1, t.2), count))
            .collect::<std::collections::BTreeMap<_, _>>(),
        "refusals": others[0],
        "rewinds": others[1],
        "restarts": others[2],
        "denied_charges": others[3],
        "unreadable_ledgers": others[4],
        "stops": others[5],
        "violations": 0,
    });
    let path = ivm_assurance::evidence().unwrap().join("properties.json");
    fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
}

#[test]
fn only_the_selected_pass_can_authorize_the_receipt_after_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(dir.path().join("two-passes"));
    let [chosen, other] = ["first", "second"].map(|text| {
        let candidate = Candidate {
            task: TaskId::new("task").unwrap(),
            attempt: ExecutionId::mint(),
            epoch: Epoch::FIRST,
            artifact: blob(&world.store, text),
            claims: blob(&world.store, "verified"),
        };
        let (ticket, _) = world.gate().submit(&candidate).unwrap();
        let (pass, verdict) = judge(&world, &ticket, Verdict::Pass, Some(Verdict::Pass)).unwrap();
        assert_eq!(verdict, Verdict::Pass);
        Entry {
            candidate,
            phase: Phase::Passed,
            pass: Some(pass),
        }
    });
    let ticket = chosen.candidate.ticket();
    let receipt = world.gate().commit(&ticket).unwrap();
    assert!(chosen.matches(receipt.verified(&Keyed).unwrap()));
    assert!(!other.matches(&receipt.value));
    let mut swapped = receipt.value.clone();
    swapped.experience_id = other.pass.unwrap();
    assert!(!chosen.matches(&swapped));
    world.restart();
    assert_eq!(
        world.gate().state().accepted,
        Some(chosen.candidate.artifact.sha256)
    );
    assert_eq!(world.gate().commit(&ticket).unwrap(), receipt);
    let refused = world.gate().commit(&other.candidate.ticket()).unwrap_err();
    assert_eq!(refused.refusal_code, RefusalCode::AlreadyCommitted);
    assert_eq!(world.gate().receipts(), [receipt]);
}

/// Without this, that there are no violations above would say nothing.
#[test]
fn sabotage_is_noticed_by_the_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let copy = |from: &Path, to: &Path| {
        for file in ["gate", "gate.head", "wag.jsonl"] {
            let _ = fs::copy(from.join(file), to.join(file));
        }
    };
    let mut world = World::new(dir.path().join("world"));
    let earlier = dir.path().join("earlier");
    fs::create_dir(&earlier).unwrap();
    copy(&world.dir, &earlier);
    let old_head = world.gate().head();

    let artifact = blob(&world.store, "artifact");
    let candidate = Candidate {
        task: TaskId::new("task").unwrap(),
        attempt: ExecutionId::mint(),
        epoch: Epoch(1),
        claims: artifact.clone(),
        artifact,
    };
    let start = world.observe();
    let (ticket, _) = world.gate().submit(&candidate).unwrap();
    let refused = world.gate().commit(&ticket).unwrap_err();
    assert_eq!(refused.refusal_code, RefusalCode::NotVerified);
    let (pass, verdict) = judge(&world, &ticket, Verdict::Pass, Some(Verdict::Pass)).unwrap();
    assert_eq!(verdict, Verdict::Pass);
    let passed = world.observe();
    assert_eq!(violations(&start, &passed, false, true), [""; 0]);
    // The same, if nobody has said that it is right.
    assert_eq!(
        violations(&start, &passed, false, false),
        ["a pass that nobody has given"]
    );
    let receipt = world.gate().commit(&ticket).unwrap();
    let entry = Entry {
        candidate,
        phase: Phase::Accepted,
        pass: Some(pass),
    };
    assert!(entry.matches(&receipt.value));
    let mut wrong = receipt.value.clone();
    wrong.branch = ExecutionId::mint();
    assert!(!entry.matches(&wrong));
    wrong = receipt.value.clone();
    wrong.artifact.0[0] ^= 1;
    assert!(!entry.matches(&wrong));
    wrong = receipt.value.clone();
    wrong.experience_id.0[0] ^= 1;
    assert!(!entry.matches(&wrong));
    world.ledger.charge("root", 10, 0).unwrap();
    let accepted = world.observe();
    assert_eq!(violations(&passed, &accepted, false, false), [""; 0]);
    world.gate().stop("on purpose").unwrap();
    let stopped = world.observe();

    // Somebody puts the files of the host back, and not only the machine.
    world.gate = None;
    copy(&earlier, &world.dir);
    let gate = DoneGate::open(
        &world.dir.join("gate"),
        Arc::new(Keyed),
        world.store.clone(),
        Some(old_head),
    );
    world.gate = Some(gate.unwrap());
    let found = violations(&stopped, &world.observe(), false, false);
    let expected = [
        "the budget went back",
        "the stop is gone",
        "something was forgotten",
        "a receipt is gone",
    ];
    assert_eq!(found, expected);

    // What the gate never does, as it would look like.
    type Change = fn(&mut Observed);
    let changes: [(&str, Change); 6] = [
        ("more is promised than there is", |o| o.reserved = CAP),
        ("the epoch went back", |o| o.epoch = Epoch(0)),
        ("the purpose went back", |o| o.purpose_version = 0),
        ("two receipts of an epoch", |o| {
            o.receipts.push(o.receipts[0])
        }),
        ("a receipt without a pass", |o| {
            o.receipts.push((o.epoch, Sha256Digest::ZERO))
        }),
        ("a receipt of another epoch", |o| {
            o.receipts.push((Epoch(7), o.receipts[0].1));
        }),
    ];
    for (what, change) in changes {
        let mut wrong = accepted.clone();
        change(&mut wrong);
        let found = violations(&accepted, &wrong, false, false);
        assert!(found.contains(&what), "{what}: {found:?}");
    }
}

#[test]
fn the_table_permits_no_way_around_a_verdict() {
    // Each step has one result at most.
    let steps: BTreeSet<_> = TRANSITIONS.iter().map(|t| (t.0, t.1)).collect();
    assert_eq!(steps.len(), TRANSITIONS.len());
    // Control: with everything permitted, all that there is can be reached.
    assert_eq!(reachable(Phase::Made, |_| true), Phase::ALL.into());
    let without = |input| reachable(Phase::Made, move |i| i != input);
    assert!(!without(Input::JudgedPass).contains(&Phase::Accepted));
    assert!(!without(Input::Commit).contains(&Phase::Accepted));
    assert!(!without(Input::Submit).contains(&Phase::Passed));
    // What is not known is not a pass, however often it is asked about.
    let unknown = reachable(Phase::Unknown, |i| i != Input::JudgedPass);
    assert!(!unknown.contains(&Phase::Accepted) && !unknown.contains(&Phase::Passed));
    // A failure is final, and nothing comes back from an epoch that has passed.
    assert_eq!(
        reachable(Phase::Failed, |_| true),
        [Phase::Failed, Phase::Stale].into()
    );
    assert_eq!(reachable(Phase::Stale, |_| true), [Phase::Stale].into());
    for phase in Phase::ALL {
        assert_eq!(
            next(phase, Input::NextEpoch),
            Some(Phase::Stale),
            "{phase:?}"
        );
    }
}
