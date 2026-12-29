// SPDX-License-Identifier: Apache-2.0
//! Exhaust all insertion points for one concurrent operation among the
//! ordered steps of its peer. The printed name and position identify a replay.
#[path = "common/development.rs"]
mod development;
use development::*;
use ivm_proto::{BackendError, IntentOp, IntentOutcome, RefusalCode, Sha256Digest, Verdict, VmId};
use ivm_server::{
    capability::Verifier,
    engine::{
        VmError,
        model::{KILL_SWITCH, ReuseMode, stream},
    },
    spine::hot::Reader,
};
use serde_json::json;
use std::{
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Start the concurrent operation on a dedicated thread. Both sides must
/// rendezvous before it starts and after it has returned. The timeout only
/// bounds a broken schedule and never establishes ordering.
fn interleave<T: Send>(left: impl FnOnce() -> T + Send, right: impl FnOnce(&dyn Fn())) -> T {
    let start = Barrier::new(2);
    let (go, wait) = mpsc::sync_channel(0);
    let (done, finish) = mpsc::sync_channel(0);
    thread::scope(|scope| {
        let barrier = &start;
        let t = scope.spawn(move || {
            barrier.wait();
            wait.recv_timeout(Duration::from_secs(60)).unwrap();
            let out = left();
            done.send(()).unwrap();
            out
        });
        start.wait();
        right(&|| {
            go.send(()).unwrap();
            finish.recv_timeout(Duration::from_secs(60)).unwrap();
        });
        t.join().unwrap()
    })
}

#[test]
fn staged_publication_and_collection() {
    let lab = Lab::new();
    let e = lab.boot(lab.options());
    let user = worker("sender");
    let op = operator();
    let id = lab.start(&e, &user, ReuseMode::CleanRoom);
    let pinned = Sha256Digest::of(BAD);
    let mut count = 0;
    for duplicate in [false, true] {
        for slot in 0..=2 {
            eprintln!("GC duplicate={duplicate} position={slot}");
            let body = format!("scratch {duplicate} {slot}").into_bytes();
            let digest = Sha256Digest::of(&body);
            if duplicate {
                e.cas_put(&op, &body).unwrap();
            }
            let extra = e.cas_put(&op, b"collectible control").unwrap().body.sha256;
            let gc = interleave(
                || e.cas_gc(&op).unwrap(),
                |run_gc| {
                    if slot == 0 {
                        run_gc();
                    }
                    let publish = e.stage_scratch(&op, &body).unwrap();
                    if slot == 1 {
                        run_gc();
                    }
                    if !duplicate || slot < 2 {
                        assert!(e.cas_get(&op, digest).is_err());
                    }
                    assert_eq!(publish().unwrap().body.sha256, digest);
                    assert_eq!(e.cas_get(&op, digest).unwrap(), body);
                    if slot == 2 {
                        run_gc();
                    }
                },
            );
            assert!(gc.removed.contains(&extra));
            assert_eq!(gc.removed.contains(&digest), duplicate || slot == 2);
            assert_eq!(e.cas_get(&op, digest).is_ok(), slot != 2);
            assert_eq!(e.cas_get(&op, pinned).unwrap(), BAD);
            assert!(!gc.removed.contains(&pinned));
            e.cas_gc(&op).unwrap();
            count += 1;
        }
    }
    assert_eq!(count, 6);
    let quota = e.cas_status().unwrap().cas_max_bytes;
    let upload = e.stage_scratch(&op, &vec![b'x'; quota as usize]).unwrap();
    assert!(
        matches!(e.stage_scratch(&op,b"x"),Err(r) if r.refusal_code==RefusalCode::ResourceExhausted)
    );
    drop(upload);
    assert!(e.stage_scratch(&user, b"x").is_err());
    e.cas_put(&op, b"space released").unwrap();
    e.destroy(&user, id.branch.vm()).unwrap();
}

#[test]
fn handoff_and_sender_actions() {
    let lab = Lab::new();
    let e = lab.boot(lab.options());
    let sender = worker("claude-code");
    let next = worker("codex");
    let mut count = 0;
    for submit_first in [false, true] {
        for slot in 0..=2 {
            eprintln!("handoff submit_first={submit_first} position={slot}");
            let id = lab.start(&e, &sender, ReuseMode::CleanRoom);
            let packet = serde_json::from_value(json!({
                "task":id.task,"epoch":id.epoch,"execution":id.branch.execution(),
                "to_agent":next.agent,"summary":"review","next_hypothesis":"repair",
                "completed_steps":[],"snapshot_or_vm":id.branch.vm()
            }))
            .unwrap();
            let sent = interleave(
                || e.handoff(&sender, packet).unwrap(),
                |handoff| {
                    for pos in 0..=2 {
                        if pos == slot {
                            handoff();
                        }
                        if pos == 2 {
                            break;
                        }
                        if (pos == 0) == submit_first {
                            let result = e.call(&sender, &frame(&id, 1, IntentOp::Submit, BAD));
                            if pos < slot {
                                assert!(matches!(result, Ok(IntentOutcome::Submitted { .. })));
                            } else {
                                assert_eq!(
                                    result.unwrap_err().refusal_code,
                                    RefusalCode::StaleEpoch
                                );
                            }
                        } else {
                            let out = e.exec(&sender, &command(&id, "echo before > marker"));
                            if pos < slot {
                                assert_eq!(out.unwrap().exit_code, Some(0));
                            } else {
                                assert!(
                                    matches!(out,Err(VmError::Refused(r)) if r.refusal_code==RefusalCode::IdentityMismatch)
                                );
                            }
                        }
                    }
                },
            );
            let claimed = e
                .claim_with_mode(&next, Some(&id.task), Some(ReuseMode::Resume))
                .unwrap()
                .unwrap();
            assert_eq!(claimed.handoff.as_ref(), Some(&sent));
            assert_eq!(
                e.call(&sender, &frame(&id, 1, IntentOp::Submit, BAD))
                    .unwrap_err()
                    .refusal_code,
                RefusalCode::StaleEpoch
            );
            let exec_won = usize::from(submit_first) < slot;
            let script = if exec_won {
                "grep -qx before marker"
            } else {
                "test ! -e marker"
            };
            run(&e, &next, &sent.successor, script, 0);
            let log = e.flights(&operator(), Some(&id.task)).unwrap();
            let prior = log
                .iter()
                .filter(|r| {
                    r.execution.as_ref() == Some(id.branch.execution())
                        && matches!(r.event.as_str(), "vm.exec" | "vm.submit")
                })
                .collect::<Vec<_>>();
            assert_eq!(prior.len(), slot);
            assert!(prior.iter().all(|r| r.sequence < sent.flight_cursor));
            e.destroy(&next, id.branch.vm()).unwrap();
            count += 1;
        }
    }
    assert_eq!(count, 6);
}

/// Pause immediately before running the actual host verifier. The hardware
/// Court and all signing, acceptance and halt decisions are production code.
struct PausedVerifier {
    inner: Arc<dyn Verifier>,
    entered: mpsc::SyncSender<()>,
    proceed: Mutex<mpsc::Receiver<()>>,
    pause_digest: AtomicBool,
}
impl PausedVerifier {
    fn rendezvous(&self) {
        self.entered.send(()).unwrap();
        self.proceed
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(60))
            .unwrap();
    }
}
impl Verifier for PausedVerifier {
    fn digest(&self) -> std::io::Result<Sha256Digest> {
        if self.pause_digest.swap(false, Ordering::SeqCst) {
            self.rendezvous();
        }
        self.inner.digest()
    }
    fn judge(&self, objective: &str, artifact: &[u8]) -> (Verdict, String) {
        self.rendezvous();
        self.inner.judge(objective, artifact)
    }
}

#[test]
fn stop_during_verification_and_commit() {
    let lab = Lab::new();
    let mut options = lab.options();
    let (entered, active) = mpsc::sync_channel(1);
    let (resume, proceed) = mpsc::sync_channel(1);
    let verifier = Arc::new(PausedVerifier {
        inner: options.verifier.take().unwrap(),
        entered,
        proceed: Mutex::new(proceed),
        pause_digest: AtomicBool::new(false),
    });
    options.verifier = Some(verifier.clone());
    let e = lab.boot(options);
    let user = worker("worker");
    let mut count = 0;
    for slot in 0_usize..=4 {
        eprintln!("stop position={slot}");
        let id = lab.start(&e, &user, ReuseMode::CleanRoom);
        run(&e, &user, &id, REPAIR, 0);
        let data = submit(&e, &user, &id, 1, GOOD);
        let verify = frame(&id, 2, IntentOp::Verify, &data);
        let commit = frame(&id, 3, IntentOp::Commit, &data);
        let halted = interleave(
            || e.engage_kill_switch(&user, "scheduled hold").unwrap(),
            |stop| {
                if slot == 0 {
                    stop();
                    assert_eq!(
                        e.call(&user, &verify).unwrap_err().refusal_code,
                        RefusalCode::KillSwitchEngaged
                    );
                    assert!(active.try_recv().is_err());
                } else {
                    thread::scope(|s| {
                        let result = s.spawn(|| e.call(&user, &verify));
                        active.recv_timeout(Duration::from_secs(60)).unwrap();
                        if slot == 1 {
                            stop();
                        }
                        resume.send(()).unwrap();
                        assert!(matches!(
                            result.join().unwrap(),
                            Ok(IntentOutcome::Verified {
                                verdict: Verdict::Pass,
                                ..
                            })
                        ));
                    });
                    if slot == 2 {
                        stop();
                    }
                }
                if slot == 4 {
                    // The commit owns the writer and is rereading its oracle.
                    // Wait for the backend gate to close before allowing the
                    // writer to finish. No operation on a live VM is needed.
                    verifier.pause_digest.store(true, Ordering::SeqCst);
                    thread::scope(|s| {
                        let result = s.spawn(|| e.call(&user, &commit));
                        active.recv_timeout(Duration::from_secs(60)).unwrap();
                        s.spawn(|| {
                            let missing = VmId::mint();
                            let start = Instant::now();
                            loop {
                                match e.backend().snapshot(&missing) {
                                    Err(BackendError::Halted) => break,
                                    Err(BackendError::VmNotFound(_)) => thread::yield_now(),
                                    other => panic!("unexpected admission result: {other:?}"),
                                }
                                assert!(start.elapsed() < Duration::from_secs(10));
                            }
                            resume.send(()).unwrap();
                        });
                        stop();
                        assert!(matches!(
                            result.join().unwrap(),
                            Ok(IntentOutcome::Committed { .. })
                        ));
                    });
                } else if slot == 3 {
                    assert!(matches!(
                        e.call(&user, &commit),
                        Ok(IntentOutcome::Committed { .. })
                    ));
                    stop();
                } else {
                    assert_eq!(
                        e.call(&user, &commit).unwrap_err().refusal_code,
                        RefusalCode::KillSwitchEngaged
                    );
                }
            },
        );
        assert!(halted.engaged);
        assert_eq!(
            e.spine()
                .list::<serde_json::Value>(stream::RECEIPT)
                .unwrap()
                .len(),
            slot.saturating_sub(2)
        );
        if slot >= 3 {
            receipt(e.spine(), &id);
            let index = Reader::open(lab.layout.spine()).unwrap();
            let seq = |stream, key| index.get(stream, key).unwrap().unwrap().seq;
            assert!(seq(stream::RECEIPT, id.task.as_str()) < seq(stream::CONTROL, KILL_SWITCH));
        }
        assert!(e.exec(&user, &command(&id, "echo forbidden")).is_err());
        e.release_kill_switch(&operator(), "end of schedule")
            .unwrap();
        e.destroy(&user, id.branch.vm()).unwrap();
        count += 1;
    }
    assert_eq!(count, 5);
}
