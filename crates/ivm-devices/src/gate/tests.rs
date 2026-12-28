// SPDX-License-Identifier: Apache-2.0
use std::fs;

use ivm_proto::BranchIdentity;
use ivm_proto::bus::Function;

use super::*;
use crate::testing::*;

fn judgment(verdict: Verdict) -> Judgment {
    Judgment {
        verdict,
        reason: "the oracles of the host agree".into(),
        evidence: vec![5; 32],
        agent: AgentId::new("agent").unwrap(),
        parent: None,
        before: Sha256Digest::ZERO,
        after: Sha256Digest([6; 32]),
        duration_us: 1,
        cost_micro_usd: 2,
    }
}

fn candidate(gate: &DoneGate, store: &BlobStore, artifact: &str) -> Candidate {
    let state = gate.state();
    Candidate {
        task: state.purpose.task,
        attempt: ExecutionId::mint(),
        epoch: state.epoch,
        artifact: text(store, artifact),
        claims: text(store, "it works"),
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

const ORACLE: Sha256Digest = Sha256Digest([9; 32]);

/// Submit and judge an artifact. The host and the verifier say what they are told to.
fn judged(
    gate: &DoneGate,
    candidate: &Candidate,
    host: Verdict,
    verifier: Option<Verdict>,
) -> (Sha256Digest, Verdict) {
    let (ticket, _) = gate.submit(candidate).unwrap();
    let case = gate.begin(&ticket, ORACLE).unwrap();
    if let Some(verdict) = verifier {
        gate.report(finding(&case, verdict)).unwrap();
        gate.powered_off(&case).unwrap();
    }
    let atom = gate.conclude(&case, judgment(host)).unwrap();
    atom.verified(&*sealer()).unwrap();
    (ticket, atom.value.verdict())
}

#[test]
fn a_verified_result_is_accepted_once_whatever_arrives_after_it() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let first = candidate(&gate, &store, "good");
    let second = candidate(&gate, &store, "also good");
    let (ticket, verdict) = judged(&gate, &first, Verdict::Pass, Some(Verdict::Pass));
    let (other, _) = judged(&gate, &second, Verdict::Pass, Some(Verdict::Pass));
    assert_eq!(verdict, Verdict::Pass);
    let receipt = gate.commit(&ticket).unwrap();
    receipt.verified(&*sealer()).unwrap();
    // The same again, in any form, changes nothing.
    for _ in 0..3 {
        assert_eq!(gate.submit(&first).unwrap(), (ticket, true));
        assert_eq!(gate.commit(&ticket).unwrap(), receipt);
    }
    refused(gate.commit(&other), RefusalCode::AlreadyCommitted);
    let late = candidate(&gate, &store, "late");
    refused(gate.submit(&late), RefusalCode::AlreadyCommitted);
    assert_eq!(gate.receipts(), [receipt]);
    assert_eq!(gate.state().accepted, Some(first.artifact.sha256));
}

#[test]
fn a_delayed_result_of_an_earlier_epoch_is_never_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let judged_before = candidate(&gate, &store, "judged before");
    let (ticket, _) = judged(&gate, &judged_before, Verdict::Pass, Some(Verdict::Pass));
    let delayed = candidate(&gate, &store, "delayed");
    let open = candidate(&gate, &store, "being judged");
    let (open_ticket, _) = gate.submit(&open).unwrap();
    let case = gate.begin(&open_ticket, ORACLE).unwrap();

    let next = purpose(&store, "make something else work");
    assert_eq!(gate.change_purpose(next).unwrap(), Epoch(2));
    let (verdict, _, observed) = gate.verdict_in_epoch(&ticket).unwrap();
    assert_eq!((verdict, observed), (Verdict::Pass, Epoch(2)));
    refused(gate.commit(&ticket), RefusalCode::StaleEpoch);
    refused(gate.begin(&ticket, ORACLE), RefusalCode::StaleEpoch);
    refused(
        gate.report(finding(&case, Verdict::Pass)),
        RefusalCode::WrongState,
    );
    refused(
        gate.conclude(&case, judgment(Verdict::Pass)),
        RefusalCode::WrongState,
    );
    let before = gate.head();
    for _ in 0..5 {
        refused(gate.submit(&delayed), RefusalCode::StaleEpoch);
    }
    // That is on record, once.
    assert_eq!(gate.head().seq, before.seq + 1);
    assert_eq!(gate.refusals(), 2);
    assert!(gate.receipts().is_empty());

    // Control: the same artifact is fine in the current epoch.
    let current = candidate(&gate, &store, "delayed");
    let (ticket, _) = judged(&gate, &current, Verdict::Pass, Some(Verdict::Pass));
    gate.commit(&ticket).unwrap();
}

#[test]
fn without_a_finding_nothing_passes_and_it_can_be_made_up_for() {
    use Verdict::*;
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let candidate = candidate(&gate, &store, "good");
    // The verifier has crashed or was stopped.
    let (ticket, verdict) = judged(&gate, &candidate, Pass, None);
    assert_eq!(verdict, Unmeasurable);
    refused(gate.commit(&ticket), RefusalCode::NotVerified);
    assert!(gate.verdict(&ticket).unwrap().1.contains("said nothing"));
    let first = gate.experiences();
    assert!(!first[0].value.experience().reuse.eligible);
    // The host alone cannot tell, nor can the verifier.
    assert_eq!(
        judged(&gate, &candidate, Unmeasurable, Some(Pass)).1,
        Unmeasurable
    );
    assert_eq!(
        judged(&gate, &candidate, NotRun, Some(Pass)).1,
        Unmeasurable
    );
    assert_eq!(judged(&gate, &candidate, Pass, Some(Pass)).1, Pass);
    gate.commit(&ticket).unwrap();
    assert_eq!(gate.experiences().len(), 4, "all of it was recorded");
}

#[test]
fn a_failure_is_final_and_what_was_learned_is_kept() {
    use Verdict::*;
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    for (n, (host, verifier)) in [(Fail, Some(Pass)), (Pass, Some(Fail)), (Fail, Some(Fail))]
        .into_iter()
        .enumerate()
    {
        let bad = candidate(&gate, &store, &format!("bad {n}"));
        let (ticket, verdict) = judged(&gate, &bad, host, verifier);
        assert_eq!(verdict, Fail);
        refused(gate.commit(&ticket), RefusalCode::NotVerified);
        refused(gate.begin(&ticket, ORACLE), RefusalCode::WrongState);
        assert_eq!(gate.submit(&bad).unwrap(), (ticket, true));
    }
    let atoms = gate.experiences();
    assert_eq!(atoms.len(), 3);
    for atom in &atoms {
        let experience = atom.verified(&*sealer()).unwrap().experience();
        assert!(experience.reuse.eligible, "do not try that again");
    }
}

#[test]
fn a_finding_counts_only_for_the_case_it_was_made_for() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let candidate = candidate(&gate, &store, "good");
    let (ticket, _) = gate.submit(&candidate).unwrap();
    let old = gate.begin(&ticket, ORACLE).unwrap();
    let case = gate.begin(&ticket, ORACLE).unwrap();
    let good = finding(&case, Verdict::Pass);
    let mut others = [good; 3];
    others[0].nonce = old.nonce;
    others[1].artifact = Sha256Digest::ZERO;
    others[2].oracle = Sha256Digest::ZERO;
    for other in others {
        refused(gate.report(other), RefusalCode::IdentityMismatch);
    }
    gate.report(good).unwrap();
    gate.report(good).unwrap();
    let changed = finding(&case, Verdict::Fail);
    refused(gate.report(changed), RefusalCode::SequenceConflict);
    refused(
        gate.conclude(&old, judgment(Verdict::Pass)),
        RefusalCode::WrongState,
    );
    gate.powered_off(&case).unwrap();
    let atom = gate.conclude(&case, judgment(Verdict::Pass)).unwrap();
    assert_eq!(atom.value.verdict(), Verdict::Pass);
    refused(gate.report(good), RefusalCode::WrongState);
}

#[test]
fn an_artifact_that_was_exchanged_after_its_verdict_is_not_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let candidate = candidate(&gate, &store, "good");
    let (ticket, _) = judged(&gate, &candidate, Verdict::Pass, Some(Verdict::Pass));
    let path = store.path(&candidate.artifact.sha256);
    fs::remove_file(&path).unwrap();
    fs::write(&path, "evil").unwrap();
    refused(gate.commit(&ticket), RefusalCode::Unmeasurable);
    fs::remove_file(&path).unwrap();
    refused(gate.commit(&ticket), RefusalCode::Unmeasurable);
    text(&store, "good");
    gate.commit(&ticket).unwrap();
}

#[test]
fn evidence_that_was_exchanged_is_not_read_without_a_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let candidate = candidate(&gate, &store, "good");
    let (ticket, _) = judged(&gate, &candidate, Verdict::Pass, Some(Verdict::Pass));
    let atom = gate.experiences().remove(0).value;
    let path = store.path(&atom.experience().verification.evidence_digest);
    let evidence = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    // It has no contents on the disk, but would take up all of this in memory.
    let large = fs::File::create(&path).unwrap();
    large.set_len(crate::blobs::MAX_BLOB + 1).unwrap();
    let refusal = gate.commit(&ticket).unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
    assert!(refusal.failed_invariant.contains("too long"), "{refusal}");
    // Nor is another one accepted that is short enough.
    fs::write(&path, "evil").unwrap();
    let refusal = gate.commit(&ticket).unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::Unmeasurable);
    assert!(refusal.failed_invariant.contains("altered"), "{refusal}");
    // Control: with what was there, the same candidate is.
    fs::write(&path, evidence).unwrap();
    gate.commit(&ticket).unwrap();
}

#[test]
fn the_gate_goes_on_after_a_crash_and_notices_any_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gate");
    let (gate, store) = gate(dir.path());
    let first = candidate(&gate, &store, "good");
    let (ticket, _) = judged(&gate, &first, Verdict::Pass, Some(Verdict::Pass));
    let waiting = candidate(&gate, &store, "waiting");
    gate.submit(&waiting).unwrap();
    gate.request_verdict(&waiting.ticket()).unwrap();
    let before = gate.head();
    let short = fs::read(&path).unwrap();
    let receipt = gate.commit(&ticket).unwrap();
    gate.stop("maintenance").unwrap();
    let (state, head) = (gate.state(), gate.head());
    let open = |anchor| DoneGate::open(&path, sealer(), store.clone(), anchor);
    // With the right anchor, which is all it takes once the first user is gone.
    let second = open(Some(head)).err().unwrap().to_string();
    assert!(second.contains("lock"), "{second}");
    drop(gate);

    let gate = open(Some(head)).unwrap();
    assert_eq!((gate.state(), gate.head()), (state, head));
    assert_eq!(gate.wanted(), [waiting.ticket()]);
    gate.request_verdict(&waiting.ticket()).unwrap();
    assert_eq!(gate.head(), head, "that was known");
    assert_eq!(gate.commit(&ticket).unwrap(), receipt);
    refused(
        gate.commit(&waiting.ticket()),
        RefusalCode::KillSwitchEngaged,
    );
    gate.release().unwrap();
    refused(
        gate.commit(&waiting.ticket()),
        RefusalCode::AlreadyCommitted,
    );
    let latest = gate.head();
    drop(gate);
    assert!(open(None).is_err());
    assert!(open(Some(head)).is_err());
    let good = fs::read(&path).unwrap();
    for cut in [1, 100, 3000] {
        fs::write(&path, &good[..good.len() - cut]).unwrap();
        assert!(open(Some(latest)).is_err());
    }
    // A torn append after the acknowledged head is recoverable.
    fs::write(&path, [&good[..], &good[..10]].concat()).unwrap();
    assert_eq!(open(Some(latest)).unwrap().receipts().len(), 1);
    // Any other change is noticed: in each part of a record, and in its lengths.
    let step = good.len() / 40;
    for at in (0..good.len()).step_by(step).chain([4, 5, 6, 7]) {
        let mut bad = good.clone();
        bad[at] ^= 0x40;
        fs::write(&path, bad).unwrap();
        assert!(open(Some(latest)).is_err(), "{at}");
    }
    // That whole records are missing shows only by what was noted elsewhere.
    fs::write(&path, &short).unwrap();
    assert!(open(Some(head)).is_err());
    assert!(open(Some(before)).is_err());
    assert!(open(None).is_err());
}

/// Digests that a guest has a say in are in a record, so the bytes with which a record
/// starts can be anywhere in one.
#[test]
fn a_torn_record_is_dropped_whatever_a_guest_has_put_in_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::create(&path, sealer(), b"first").unwrap();
    journal.append(b"IVMJ second").unwrap();
    let (acknowledged, good) = (journal.head(), fs::read(&path).unwrap());
    let mark = fs::read(dir.path().join("journal.head")).unwrap();
    journal.append(b"a digest with IVMJIVMJ in it").unwrap();
    drop(journal);
    let all = fs::read(&path).unwrap();
    fs::write(dir.path().join("journal.head"), mark).unwrap();
    let open = || Journal::open(&path, sealer(), Some(acknowledged));

    // Each byte up to the seal, which is opaque: some of that, and its end.
    let seal = good.len() + 4 + 4 + 29 + 32 + 4;
    let cuts = (good.len()..=seal).chain((seal..all.len()).step_by(499));
    for end in cuts.chain([all.len() - 1]) {
        fs::write(&path, &all[..end]).unwrap();
        let (journal, bodies) = open().unwrap();
        assert_eq!(journal.head(), acknowledged, "{end}");
        assert_eq!(bodies, [&b"first"[..], b"IVMJ second"]);
        drop(journal);
        assert_eq!(fs::read(&path).unwrap(), good, "{end}");
    }
    // What was acknowledged is never taken for torn, whichever length was altered, and
    // nothing is cut off then.
    let second = 4 + 4 + 5 + 32 + 4 + sealed_len(&good);
    assert_eq!(good[second..second + 4], *b"IVMJ");
    for record in [0, second] {
        for at in record + 4..record + 8 {
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[at] ^= 1 << bit;
                fs::write(&path, &bad).unwrap();
                assert!(open().is_err(), "{at} {bit}");
                assert_eq!(fs::read(&path).unwrap(), bad);
            }
        }
    }
    fs::write(&path, &good).unwrap();
    open().unwrap();
}

/// The length of the seal of a first record whose body has 5 bytes.
fn sealed_len(journal: &[u8]) -> usize {
    let at = 4 + 4 + 5 + 32;
    u32::from_le_bytes(journal[at..at + 4].try_into().unwrap()) as usize
}

/// The record is on the disk before the watermark is.
#[test]
fn a_host_that_stops_between_a_record_and_its_watermark_can_go_on() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let path = dir.path().join("gate");
    let mark = dir.path().join("gate.head");
    let open = |anchor| DoneGate::open(&path, sealer(), store.clone(), Some(anchor));
    let mut heads = Vec::new();
    for why in ["one", "two", "three"] {
        heads.push((gate.head(), fs::read(&mark).unwrap()));
        gate.stop(why).unwrap();
    }
    let (state, head) = (gate.state(), gate.head());
    drop(gate);
    let last = fs::read(&mark).unwrap();

    // Two records too many are no such crash, and neither is an anchor that differs.
    fs::write(&mark, &heads[1].1).unwrap();
    assert!(open(heads[1].0).is_err());
    fs::write(&mark, &heads[2].1).unwrap();
    assert!(open(head).is_err());
    let gate = open(heads[2].0).unwrap();
    assert_eq!((gate.state(), gate.head()), (state, head));
    // The watermark has followed.
    assert_eq!(fs::read(&mark).unwrap(), last);
    drop(gate);
    assert!(open(heads[2].0).is_err());
    open(head).unwrap();
}

#[test]
fn nobody_else_can_have_signed_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let anchor = Some(gate.head());
    drop(gate);
    let (other, _) = ivm_attest::Attestor::create().unwrap();
    let path = dir.path().join("gate");
    let opened = DoneGate::open(&path, Arc::new(other), store.clone(), anchor);
    assert!(matches!(opened, Err(GateError::Unreadable(_))));
    DoneGate::open(&path, sealer(), store, anchor).unwrap();
}

#[test]
fn machines_submit_and_commit_over_the_bus_within_their_rights() {
    let mut m = Machine::worker();
    let attempt = m.bus.identity().branch.execution().clone();
    let artifact = m.put(b"good", "text/plain");
    let claims = m.put(b"it works", "text/plain");
    let candidate = Candidate {
        task: TaskId::new("task").unwrap(),
        attempt,
        epoch: Epoch::FIRST,
        artifact,
        claims,
    };
    let body = candidate.encode();
    let reply = m.call(Function::DoneGateSubmit, &body).unwrap();
    assert_eq!(reply, [&candidate.ticket().0[..], &[0]].concat());
    // The same in another frame, as if the reply had been lost.
    let reply = m.call(Function::DoneGateSubmit, &body).unwrap();
    assert_eq!(reply[32], 1);
    let ticket = candidate.ticket();
    m.call(Function::VerificationRequest, &ticket.0).unwrap();
    assert_eq!(m.gate.wanted(), [ticket]);
    refused(
        m.call(Function::DoneGateCommit, &ticket.0),
        RefusalCode::NotVerified,
    );
    // A machine cannot judge itself.
    let case = m.gate.begin(&ticket, ORACLE).unwrap();
    let verdict = finding(&case, Verdict::Pass).encode();
    refused(
        m.call(Function::DoneGateVerdict, &verdict),
        RefusalCode::NoDevice,
    );
    m.gate.report(finding(&case, Verdict::Pass)).unwrap();
    m.gate.powered_off(&case).unwrap();
    m.gate.conclude(&case, judgment(Verdict::Pass)).unwrap();
    assert!(m.gate.wanted().is_empty());
    let status = m.call(Function::VerificationStatus, &ticket.0).unwrap();
    assert_eq!(status[0], Verdict::Pass.code());

    // For another attempt, with contents of somebody else, or as a branch.
    let mut other = candidate.clone();
    other.attempt = ExecutionId::mint();
    refused(
        m.call(Function::DoneGateSubmit, &other.encode()),
        RefusalCode::IdentityMismatch,
    );
    let mut other = candidate.clone();
    other.artifact = text(m.shelf.store(), "of somebody else");
    refused(
        m.call(Function::DoneGateSubmit, &other.encode()),
        RefusalCode::NotFound,
    );
    let root = m.bus.identity().branch.clone();
    m.bus.assume(identity(root.fork()));
    refused(
        m.call(Function::DoneGateCommit, &ticket.0),
        RefusalCode::UncommittedBranch,
    );
    m.bus.assume(identity(root));
    let receipt = m.call(Function::DoneGateCommit, &ticket.0).unwrap();
    assert_eq!(receipt, m.gate.receipts()[0].value.id().0);
    let branch = BranchIdentity::root(ivm_proto::VmId::new("late").unwrap());
    m.bus.assume(identity(branch));
    refused(
        m.call(Function::DoneGateSubmit, &body),
        RefusalCode::IdentityMismatch,
    );
}

#[test]
fn nobody_can_ask_for_a_verdict_on_a_candidate_of_an_earlier_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let [asked, late] = ["asked", "late"].map(|name| candidate(&gate, &store, name));
    let [asked, late] = [asked, late].map(|c| gate.submit(&c).unwrap().0);
    // Control: in its own epoch that works, also twice.
    gate.request_verdict(&asked).unwrap();
    gate.request_verdict(&asked).unwrap();
    assert_eq!(gate.wanted(), [asked]);
    gate.advance_epoch().unwrap();
    let before = gate.head();
    for ticket in [asked, late] {
        refused(gate.request_verdict(&ticket), RefusalCode::StaleEpoch);
    }
    assert_eq!(gate.head(), before, "nothing was written");
    assert!(gate.wanted().is_empty());
}

#[test]
fn reports_before_abnormal_termination_remain_retryable() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let c = candidate(&gate, &store, "retry");
    let (ticket, _) = gate.submit(&c).unwrap();
    for v in [Verdict::Pass, Verdict::Fail] {
        let case = gate.begin(&ticket, ORACLE).unwrap();
        gate.report(finding(&case, v)).unwrap();
        let atom = gate.conclude(&case, judgment(v)).unwrap();
        assert_eq!(atom.value.verdict(), Verdict::Unmeasurable);
        assert!(!atom.value.experience().reuse.eligible);
        refused(gate.commit(&ticket), RefusalCode::NotVerified);
    }
    assert_eq!(
        judged(&gate, &c, Verdict::Pass, Some(Verdict::Pass)).1,
        Verdict::Pass
    );
}

#[test]
fn a_record_that_could_not_be_read_again_is_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::create(&path, sealer(), b"first").unwrap();
    let before = (journal.head(), fs::read(&path).unwrap());
    let long = vec![0xff; journal::MAX_BODY + 1];
    assert!(matches!(journal.append(&long), Err(GateError::TooLong(_))));
    assert_eq!((journal.head(), fs::read(&path).unwrap()), before);
    // Control: the longest one is read again.
    journal.append(&long[1..]).unwrap();
    let head = journal.head();
    drop(journal);
    let (_, bodies) = Journal::open(&path, sealer(), Some(head)).unwrap();
    assert_eq!(bodies[1], long[1..]);
}

#[test]
fn a_journal_that_could_not_be_started_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let files = || fs::read_dir(dir.path()).unwrap().count();
    let long = vec![0xff; journal::MAX_BODY + 1];
    let refused = Journal::create(&path, sealer(), &long);
    assert!(matches!(refused, Err(GateError::TooLong(_))));
    assert_eq!(files(), 0);
    // What somebody else has left there stays, and nothing is added to it.
    let anchor = dir.path().join("journal.head");
    fs::write(&anchor, b"of another").unwrap();
    assert!(Journal::create(&path, sealer(), b"first").is_err());
    assert_eq!(
        (files(), fs::read(&anchor).unwrap()),
        (1, b"of another".to_vec())
    );
    fs::remove_file(&anchor).unwrap();
    // Control: the same path is still good.
    let journal = Journal::create(&path, sealer(), b"first").unwrap();
    let head = journal.head();
    drop(journal);
    let (_, bodies) = Journal::open(&path, sealer(), Some(head)).unwrap();
    assert_eq!(bodies, [b"first"]);
    // One that exists is neither replaced nor removed.
    assert!(Journal::create(&path, sealer(), b"other").is_err());
    Journal::open(&path, sealer(), Some(head)).unwrap();
}

#[test]
fn a_record_without_its_watermark_is_taken_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let mut journal = Journal::create(&path, sealer(), b"first").unwrap();
    let before = journal.head();
    journal.lose_watermark(&path);
    assert!(journal.append(b"second").is_err());
    assert_eq!(journal.head(), before);
    assert!(journal.append(b"third").is_err());
    drop(journal);
    let (mut journal, bodies) = Journal::open(&path, sealer(), Some(before)).unwrap();
    assert_eq!(bodies, [b"first"]);
    journal.append(b"second").unwrap();
}

#[test]
fn refusals_are_counted_as_they_are_written_down() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let mut other = candidate(&gate, &store, "good");
    other.task = TaskId::new("other").unwrap();
    let mut refuse = |n: u64| {
        other.epoch = Epoch(n);
        refused(gate.submit(&other), RefusalCode::IdentityMismatch);
    };
    refuse(1);
    refuse(1);
    assert_eq!(gate.refusals(), 1);
    gate.lock()
        .refusals
        .extend((0..MAX_REFUSALS as u64 - 1).map(|n| {
            let ticket = Sha256Digest::of(&n.to_le_bytes());
            (ticket, 0)
        }));
    let head = gate.head();
    (0..10).for_each(|_| refuse(2));
    assert_eq!(gate.refusals(), MAX_REFUSALS as u64);
    assert_eq!(gate.head(), head);
}

/// The first record is the purpose, and from then on the task is stopped by each second one.
#[test]
fn a_state_is_reported_with_the_record_that_has_made_it() {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// How often each of the two states has to be seen while they change.
    const ENOUGH: u32 = 20;
    let mut m = Machine::worker();
    let gate = m.gate.clone();
    let has_seen_enough = Arc::new(AtomicBool::new(false));
    let is_enough = Arc::clone(&has_seen_enough);
    let changes = std::thread::spawn(move || {
        let mut rounds = 0u64;
        // The limit is there for a reader that has failed.
        while rounds < 100 || (rounds < 20_000 && !is_enough.load(Ordering::Relaxed)) {
            gate.stop("for now").unwrap();
            // Let the other one have the lock.
            std::thread::sleep(std::time::Duration::from_micros(50));
            gate.release().unwrap();
            std::thread::sleep(std::time::Duration::from_micros(50));
            rounds += 1;
        }
        rounds
    });
    let mut seen = [0; 2];
    while !changes.is_finished() {
        // Not through the bus, which refuses calls while the task is stopped.
        let (state, head) = m.gate.state_at_head();
        assert_eq!(state.stopped.is_some(), head.seq % 2 == 0, "{}", head.seq);
        // The first record is from before the changes.
        if head.seq > 1 {
            seen[usize::from(state.stopped.is_some())] += 1;
        }
        if seen.iter().all(|&n| n >= ENOUGH) {
            has_seen_enough.store(true, Ordering::Relaxed);
        }
    }
    let rounds = changes.join().unwrap();
    assert!(has_seen_enough.load(Ordering::Relaxed), "{seen:?}");
    let reply = m.call(Function::StateGet, &[]).unwrap();
    assert_eq!(reply[8..16], (1 + 2 * rounds).to_le_bytes());
}

#[test]
fn a_tool_returns_no_more_than_the_page_for_replies_holds() {
    use ivm_proto::Reversibility;
    use ivm_proto::bus::{Device, Reply};

    const PAGE: usize = 16 << 10;
    let mut m = Machine::worker();
    let policy = crate::Policy {
        reversibility: Reversibility::Reversible,
        cost_micro_usd: 10,
    };
    m.wag
        .register("echo", policy, |_| Ok(vec![7; PAGE - 32 - 8 + 1]));
    let body = Writer::new().text("text/plain").u8(1).raw(b"hi").finish();
    let mut send = |capacity| {
        let call = Function::CapabilityCall;
        let mut frame = m.frame_for(Device::Capability, call, Some("echo"), &body);
        frame.reversibility = ivm_proto::EffectClass::Idempotent;
        let len = m.send_bytes(&frame.encode().unwrap(), capacity) as usize;
        let spent = m.ledger.status("vm").unwrap().spent_micro_usd;
        (
            len,
            Reply::decode(&m.ram.peek(BUFFER, len.min(PAGE))),
            spent,
        )
    };
    let (len, reply, spent) = send(PAGE);
    assert_eq!((len, spent), (PAGE, 10));
    let reply = reply.unwrap().result.unwrap();
    // One byte is missing, which the length says.
    assert_eq!(reply[..8], (PAGE as u64 - 39).to_le_bytes());
    assert_eq!(reply.len(), PAGE - 32);
    // Without space for the length, it is not even called.
    assert_eq!(send(32 + 7).2, 10);
}

/// Seals of values are as long as it is told, and those of the journal are short.
struct LongSeals(Arc<std::sync::atomic::AtomicUsize>);

impl Sealer for LongSeals {
    fn seal(&self, domain: &[u8], _: &Sha256Digest) -> Result<Seal, ivm_proto::SealError> {
        let len = match domain {
            b"incierge-vm.gate-journal.v1" => 1,
            _ => self.0.load(std::sync::atomic::Ordering::Relaxed),
        };
        Ok(Seal(vec![7; len]))
    }

    fn check(&self, _: &[u8], _: &Sha256Digest, _: &Seal) -> Result<(), ivm_proto::SealError> {
        Ok(())
    }
}

#[test]
fn a_seal_that_could_not_be_read_again_is_not_written() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gate");
    let store = BlobStore::open(dir.path().join("blobs")).unwrap();
    let len = Arc::new(AtomicUsize::new(0));
    let sealer = Arc::new(LongSeals(len.clone()));
    let purpose = purpose(&store, "make it work");
    let gate = DoneGate::create(&path, sealer.clone(), store.clone(), purpose).unwrap();
    let candidate = candidate(&gate, &store, "good");
    let (ticket, _) = gate.submit(&candidate).unwrap();
    let judge = || {
        let case = gate.begin(&ticket, ORACLE).unwrap();
        gate.report(finding(&case, Verdict::Pass)).unwrap();
        gate.powered_off(&case).unwrap();
        gate.conclude(&case, judgment(Verdict::Pass))
    };
    let before = gate.head();
    len.store(MAX_SEALED + 1, Ordering::Relaxed);
    refused(judge(), RefusalCode::Unmeasurable);
    assert_eq!(gate.head(), before);
    assert!(gate.experiences().is_empty());
    // Control: the longest one is fine, for a verdict and for a receipt.
    len.store(MAX_SEALED, Ordering::Relaxed);
    judge().unwrap();
    let before = gate.head();
    len.store(MAX_SEALED + 1, Ordering::Relaxed);
    refused(gate.commit(&ticket), RefusalCode::Unmeasurable);
    assert_eq!((gate.head(), gate.state().accepted), (before, None));
    len.store(MAX_SEALED, Ordering::Relaxed);
    let receipt = gate.commit(&ticket).unwrap();
    let head = gate.head();
    drop(gate);
    let gate = DoneGate::open(&path, sealer, store, Some(head)).unwrap();
    assert_eq!(gate.receipts(), [receipt]);
}

#[test]
fn a_machine_cannot_commit_what_another_has_made() {
    let mut m = Machine::worker();
    let root = m.bus.identity().branch.clone();
    let candidate = Candidate {
        task: TaskId::new("task").unwrap(),
        attempt: root.execution().clone(),
        epoch: Epoch::FIRST,
        artifact: m.put(b"good", "text/plain"),
        claims: m.put(b"it works", "text/plain"),
    };
    m.call(Function::DoneGateSubmit, &candidate.encode())
        .unwrap();
    let pass = Verdict::Pass;
    let (ticket, _) = judged(&m.gate, &candidate, pass, Some(pass));
    let other = root.resume();
    assert!(other.may_commit());
    m.bus.assume(identity(other));
    refused(
        m.call(Function::DoneGateCommit, &ticket.0),
        RefusalCode::IdentityMismatch,
    );
    assert!(m.gate.receipts().is_empty());
    // Control: the one that has made it can.
    m.bus.assume(identity(root));
    m.call(Function::DoneGateCommit, &ticket.0).unwrap();
    assert_eq!(m.gate.receipts()[0].value.branch, candidate.attempt);
}

#[test]
fn whoever_pauses_a_machine_can_use_the_device_for_checkpoints() {
    let mut m = Machine::worker();
    let device = Checkpoints::default();
    let taken = Arc::new(Mutex::new(Vec::new()));
    let (same, seen) = (device.clone(), taken.clone());
    device.pause_with(move || seen.lock().unwrap().push(same.take()));
    m.bus.insert(device.clone()).unwrap();
    let label = Writer::new().text("now").finish();
    for seq in 1..=2_u64 {
        let given = m.call(Function::CheckpointRequest, &label).unwrap();
        assert_eq!(given, seq.to_le_bytes());
    }
    let request = |seq| {
        let label = "now".into();
        Some(CheckpointRequest { seq, label })
    };
    assert_eq!(*taken.lock().unwrap(), [request(1), request(2)]);
    assert_eq!(device.take(), None);
    // Control: without that, the request waits. A new callback replaces the last one.
    device.pause_with(|| ());
    m.call(Function::CheckpointRequest, &label).unwrap();
    assert_eq!(device.take(), request(3));
    assert_eq!(taken.lock().unwrap().len(), 2);
}

#[test]
fn a_gate_stays_with_its_task() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gate");
    let (gate, store) = gate(dir.path());
    let first = candidate(&gate, &store, "good");
    judged(&gate, &first, Verdict::Pass, Some(Verdict::Pass));
    let foreign = Purpose {
        task: TaskId::new("other").unwrap(),
        ..purpose(&store, "something else")
    };
    let before = (gate.state(), gate.head());
    let refused = gate.change_purpose(foreign.clone());
    assert!(matches!(refused, Err(GateError::OtherTask(task)) if task == foreign.task));
    assert_eq!((gate.state(), gate.head()), before, "nothing was written");
    // Control: another purpose of the same task is fine, also for whoever reads that.
    let next = purpose(&store, "something else");
    assert_eq!(gate.change_purpose(next).unwrap(), Epoch(2));
    let head = gate.head();
    drop(gate);
    let open = |head| DoneGate::open(&path, sealer(), store.clone(), Some(head));
    let gate = open(head).unwrap();

    // A journal that has two tasks in it all the same is not believed.
    let mixed = Record::Purpose(foreign, Epoch(3));
    gate.lock().write(mixed).unwrap();
    let head = gate.head();
    drop(gate);
    assert!(matches!(open(head), Err(GateError::Unreadable(_))));
}

#[test]
fn a_journal_whose_epochs_do_not_grow_is_not_believed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gate");
    let (gate, store) = gate(dir.path());
    gate.submit(&candidate(&gate, &store, "good")).unwrap();
    gate.advance_epoch().unwrap();
    let mut head = gate.head();
    drop(gate);
    let open = |head| DoneGate::open(&path, sealer(), store.clone(), Some(head));
    // Control: what the gate has written is fine.
    let gate = open(head).unwrap();
    assert_eq!(gate.state().epoch, Epoch(2));
    assert!(gate.candidates().is_empty());
    drop(gate);
    let good = [&path, &dir.path().join("gate.head")].map(|p| fs::read(p).unwrap());

    let same = purpose(&store, "make it work");
    for record in [
        Record::Epoch(Epoch(1)),
        Record::Epoch(Epoch(2)),
        Record::Purpose(same.clone(), Epoch(1)),
        Record::Purpose(same, Epoch(2)),
    ] {
        let (mut journal, _) = Journal::open(&path, sealer(), Some(head)).unwrap();
        journal.append(&record.encode()).unwrap();
        let end = journal.head();
        drop(journal);
        assert!(matches!(open(end), Err(GateError::Unreadable(_))));
        fs::write(&path, &good[0]).unwrap();
        fs::write(dir.path().join("gate.head"), &good[1]).unwrap();
    }
    // Control: a later one that was added in the same way is.
    let (mut journal, _) = Journal::open(&path, sealer(), Some(head)).unwrap();
    journal.append(&Record::Epoch(Epoch(7)).encode()).unwrap();
    head = journal.head();
    drop(journal);
    assert_eq!(open(head).unwrap().state().epoch, Epoch(7));
}

#[test]
fn there_is_no_epoch_after_the_last_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::open(dir.path().join("blobs")).unwrap();
    let at = |name: &str, epoch| {
        let purpose = purpose(&store, "make it work");
        let path = dir.path().join(name);
        DoneGate::create_at(&path, sealer(), store.clone(), purpose, epoch).unwrap()
    };
    let last = Epoch(u64::MAX);
    let gate = at("last", last);
    let before = (gate.state(), gate.head());
    let refused = [
        gate.advance_epoch(),
        gate.change_purpose(purpose(&store, "something else")),
    ];
    for refused in refused {
        assert_eq!(refused, Err(GateError::NoLaterEpoch(last)));
    }
    assert_eq!((gate.state(), gate.head()), before, "nothing was written");
    // Control: from the one before, there is.
    let gate = at("next to last", Epoch(u64::MAX - 1));
    assert_eq!(gate.advance_epoch(), Ok(last));
}

#[test]
fn evidence_that_is_too_long_leaves_the_case_open() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let (ticket, _) = gate.submit(&candidate(&gate, &store, "good")).unwrap();
    let case = gate.begin(&ticket, ORACLE).unwrap();
    let found = finding(&case, Verdict::Pass);
    gate.report(found).unwrap();
    gate.powered_off(&case).unwrap();
    let longest = MAX_BLOB as usize - 8 - found.encode().len();
    let with = |len| Judgment {
        evidence: vec![5; len],
        ..judgment(Verdict::Pass)
    };
    refused(
        gate.conclude(&case, with(longest + 1)),
        RefusalCode::ResourceLimit,
    );
    // Control: as much as can be stored is, and the finding still counts.
    let atom = gate.conclude(&case, with(longest)).unwrap();
    assert_eq!(atom.value.verdict(), Verdict::Pass);
}

#[test]
fn a_sealed_receipt_without_its_proof_is_unreadable() {
    for case in [
        "valid",
        "no submission",
        "no judgment",
        "failed",
        "stopped",
        "duplicate",
        "task",
        "epoch",
        "branch",
        "artifact",
        "experience",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (gate, store) = gate(dir.path());
        let submitted = candidate(&gate, &store, "result");
        let mut receipt = Receipt {
            task: submitted.task.clone(),
            branch: submitted.attempt.clone(),
            epoch: submitted.epoch,
            artifact: submitted.artifact.sha256,
            experience_id: Sha256Digest::ZERO,
            at_unix_ms: 1,
        };
        match case {
            "no submission" => {}
            "no judgment" => {
                gate.submit(&submitted).unwrap();
            }
            _ => {
                let expected = if case == "failed" {
                    Verdict::Fail
                } else {
                    Verdict::Pass
                };
                let (_, verdict) = judged(&gate, &submitted, expected, Some(Verdict::Pass));
                assert_eq!(verdict, expected);
                receipt.experience_id = gate.experiences()[0].value.id();
            }
        }
        match case {
            "stopped" => gate.stop("enough").unwrap(),
            "task" => receipt.task = TaskId::new("other").unwrap(),
            "epoch" => receipt.epoch = Epoch(2),
            "branch" => receipt.branch = ExecutionId::mint(),
            "artifact" => receipt.artifact = submitted.claims.sha256,
            "experience" => receipt.experience_id = Sha256Digest::ZERO,
            _ => {}
        }
        let signed = receipt.seal(&*sealer()).unwrap();
        signed.verified(&*sealer()).unwrap();
        let record = Record::Committed(Box::new(signed.clone())).encode();
        gate.lock().journal.append(&record).unwrap();
        if case == "duplicate" {
            gate.lock().journal.append(&record).unwrap();
        }
        let head = gate.head();
        drop(gate);
        let reopened = DoneGate::open(&dir.path().join("gate"), sealer(), store, Some(head));
        if case == "valid" {
            let gate = reopened.unwrap();
            assert_eq!(gate.receipts(), [signed]);
            assert_eq!(gate.state().accepted, Some(submitted.artifact.sha256));
        } else {
            assert!(matches!(reopened, Err(GateError::Unreadable(_))), "{case}");
        }
    }
}

#[test]
fn failed_commit_replay_can_be_retried_with_the_retained_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gate");
    let mark = dir.path().join("gate.head");
    let (gate, store) = gate(dir.path());
    let submitted = candidate(&gate, &store, "good");
    let (ticket, _) = judged(&gate, &submitted, Verdict::Pass, Some(Verdict::Pass));
    let original = gate.head();
    let watermark = fs::read(&mark).unwrap();
    let digest = gate.experiences()[0]
        .value
        .experience()
        .verification
        .evidence_digest;
    let receipt = gate.commit(&ticket).unwrap();
    let latest = gate.head();
    drop(gate);
    fs::write(&mark, &watermark).unwrap();
    let unavailable = dir.path().join("missing");
    fs::rename(store.path(&digest), &unavailable).unwrap();
    let open = || DoneGate::open(&path, sealer(), store.clone(), Some(original));
    assert!(matches!(open(), Err(GateError::Unreadable(_))));
    assert_eq!(fs::read(&mark).unwrap(), watermark);
    fs::rename(unavailable, store.path(&digest)).unwrap();
    let recovered = open().unwrap();
    assert_eq!(recovered.head(), latest);
    assert_eq!(Journal::watermark(&path).unwrap(), latest);
    assert_eq!(recovered.commit(&ticket).unwrap(), receipt);
    assert_eq!(recovered.receipts(), [receipt]);
    drop(recovered);
    assert!(open().is_err());
}

#[test]
fn sealed_refusals_must_fit_the_live_distinct_pair_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gate");
    let (gate, store) = gate(dir.path());
    let code = RefusalCode::IdentityMismatch.code();
    let record = |n: usize| Record::Refused(Sha256Digest::of(&n.to_le_bytes()), code).encode();
    {
        let mut inner = gate.lock();
        for n in 0..MAX_REFUSALS {
            inner.journal.append(&record(n)).unwrap();
        }
    }
    let full = gate.head();
    drop(gate);
    let open = |head| DoneGate::open(&path, sealer(), store.clone(), Some(head));
    let gate = open(full).unwrap();
    assert_eq!(gate.refusals(), MAX_REFUSALS as u64);
    gate.lock().journal.append(&record(MAX_REFUSALS)).unwrap();
    let excess = gate.head();
    drop(gate);
    assert!(matches!(open(excess), Err(GateError::Unreadable(_))));
}

#[test]
fn repeated_or_unknown_refusals_are_not_live_journal_transitions() {
    let code = RefusalCode::StaleEpoch.code();
    let ticket = Sha256Digest::of(b"ticket");
    for second in [code, 0, u8::MAX, RefusalCode::NotVerified.code()] {
        let dir = tempfile::tempdir().unwrap();
        let (gate, store) = gate(dir.path());
        for reason in [code, second] {
            gate.lock()
                .journal
                .append(&Record::Refused(ticket, reason).encode())
                .unwrap();
        }
        let head = gate.head();
        drop(gate);
        let reopened = DoneGate::open(&dir.path().join("gate"), sealer(), store, Some(head));
        if second == RefusalCode::NotVerified.code() {
            assert_eq!(reopened.unwrap().refusals(), 2);
        } else {
            assert!(matches!(reopened, Err(GateError::Unreadable(_))));
        }
    }
}

#[test]
fn a_fence_between_device_validation_and_mutation_cannot_be_crossed() {
    let dir = tempfile::tempdir().unwrap();
    let (gate, store) = gate(dir.path());
    let old = gate.state().epoch;
    let now = gate.advance_epoch().unwrap();
    let next = candidate(&gate, &store, "next");
    let (ticket, _) = gate.submit(&next).unwrap();
    let stale = [(old, old), (old, now), (now, old)];
    let current = Some((now, now));
    let before = gate.head();
    for epochs in stale {
        refused(
            gate.request_verdict_from(&ticket, Some(epochs)),
            RefusalCode::StaleEpoch,
        );
    }
    assert_eq!(gate.head(), before);
    assert!(gate.wanted().is_empty());
    gate.request_verdict_from(&ticket, current).unwrap();
    assert_eq!(gate.wanted(), [ticket]);
    let case = gate.begin(&ticket, ORACLE).unwrap();
    refused(
        gate.report_from(finding(&case, Verdict::Fail), Some((old, old))),
        RefusalCode::StaleEpoch,
    );
    gate.report_from(finding(&case, Verdict::Pass), current)
        .unwrap();
    gate.powered_off(&case).unwrap();
    gate.conclude(&case, judgment(Verdict::Pass)).unwrap();
    let before = gate.head();
    for (assigned, frame) in stale {
        refused(
            gate.commit_from(&ticket, Some((&next.attempt, assigned, frame))),
            RefusalCode::StaleEpoch,
        );
    }
    assert_eq!(gate.head(), before);
    assert!(gate.receipts().is_empty());
    let accepted = gate
        .commit_from(&ticket, Some((&next.attempt, now, now)))
        .unwrap();
    assert_eq!(gate.receipts(), [accepted]);
}

#[test]
fn a_pause_that_unwinds_remains_connected() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut m = Machine::worker();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let device = Checkpoints::pausing(move || {
        assert_ne!(seen.fetch_add(1, Ordering::SeqCst), 0);
    });
    m.bus.insert(device.clone()).unwrap();
    let label = Writer::new().text("now").finish();
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        m.call(Function::CheckpointRequest, &label)
    }));
    assert!(first.is_err());
    assert_eq!(device.take().unwrap().seq, 1);
    assert_eq!(
        m.call(Function::CheckpointRequest, &label).unwrap(),
        2_u64.to_le_bytes()
    );
    assert_eq!(device.take().unwrap().seq, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
