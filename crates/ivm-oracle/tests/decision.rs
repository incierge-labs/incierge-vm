// SPDX-License-Identifier: Apache-2.0
//! D04/D05 through the guest driver, HVF, independent verifier and signed gate.
#[macro_use]
mod common;
#[path = "common/hardware.rs"]
mod hardware;

use common::*;
use ivm_oracle::court::Maker;
use ivm_proto::{AgentId, RefusalCode, Verdict, bus::Function};

#[test]
fn current_epoch_wins_once_and_survives_worker_destruction() {
    hardware::require_hvf!();
    session(|stage, court, task, machine| {
        let mut old = Worker::new(machine, task);
        let change = patch(code::fixed());
        let claims = test_claim(court, stage, &mut old, code::fixed(), false);
        let delayed = old.candidate(stage, &change, &claims);
        let checkpoint = old.machine.checkpoint().unwrap();
        task.gate.advance_epoch().unwrap();
        let mut worker = Worker::new(checkpoint.vm_fork(1).unwrap().remove(0), task);
        let claims = test_claim(court, stage, &mut worker, code::fixed(), true);
        let current = worker.candidate(stage, &change, &claims);
        let (ticket, duplicate) = worker.submit(stage, &current).unwrap();
        assert!(!duplicate);
        assert_eq!(worker.submit(stage, &current).unwrap(), (ticket, true));
        refused(old.submit(stage, &delayed), RefusalCode::StaleEpoch);
        worker
            .call(stage, Function::VerificationRequest, &ticket.0)
            .unwrap();
        assert_eq!(task.gate.wanted(), [ticket]);
        refused(task.gate.commit(&ticket), RefusalCode::NotVerified);
        let maker = Maker {
            agent: AgentId::new("agent").unwrap(),
            evidence: worker.evidence(&current.attempt),
            proposed: &[],
            cost_micro_usd: 7,
            parent: None,
        };
        let atom = court.judge(stage, &task.gate, &ticket, &maker).unwrap();
        assert_eq!(
            atom.value.verdict(),
            Verdict::Pass,
            "{:?}",
            atom.value.experience().verification
        );
        let digest = atom.value.experience().verification.evidence_digest;
        let proof_path = task.store.path(&digest);
        let proof = std::fs::read(&proof_path).unwrap();
        let mut corrupt = proof.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        std::fs::remove_file(&proof_path).unwrap();
        std::fs::write(&proof_path, corrupt).unwrap();
        refused(task.gate.commit(&ticket), RefusalCode::Unmeasurable);
        std::fs::write(&proof_path, proof).unwrap();
        let claims_path = task.store.path(&current.claims.sha256);
        let original = std::fs::read(&claims_path).unwrap();
        std::fs::remove_file(&claims_path).unwrap();
        refused(task.gate.commit(&ticket), RefusalCode::Unmeasurable);
        std::fs::write(claims_path, original).unwrap();
        let id = worker
            .call(stage, Function::DoneGateCommit, &ticket.0)
            .unwrap();
        drop(worker);
        drop(old);
        let receipt = task.gate.commit(&ticket).unwrap();
        assert_eq!(receipt.verified(&*sealer()).unwrap().id().0.as_slice(), id);
        assert_eq!(task.gate.receipts().len(), 1);
        assert_eq!(task.gate.experiences(), std::slice::from_ref(&atom));
        assert_eq!(task.store.get(&current.artifact).unwrap(), change.encode());

        use ivm_proto::{bus::Finding, wire::Reader};
        let bytes = std::fs::read(proof_path).unwrap();
        assert_eq!(ivm_proto::Sha256Digest::of(&bytes), digest);
        let mut envelope = Reader::new(&bytes);
        let mut proof = Reader::new(envelope.bytes(bytes.len()).unwrap());
        let finding = Finding::decode(envelope.bytes(256).unwrap()).unwrap();
        envelope.finish().unwrap();
        assert_eq!(finding.artifact, current.artifact.sha256);
        assert_eq!(finding.verdict(), Verdict::Pass);
        assert_eq!(proof.take(4).unwrap(), b"IVME");
        assert_eq!(proof.u16().unwrap(), 2);
        assert_eq!(proof.digest().unwrap(), image().digest());
        assert_eq!(proof.bytes(bytes.len()).unwrap(), court.oracle.encode());
        let mut trials = Reader::new(proof.bytes(bytes.len()).unwrap());
        assert!(proof.text(4096).unwrap().contains("PowerOff"));
        proof.finish().unwrap();
        let head = trials.digest().unwrap();
        let mut recorded = Vec::new();
        let mut last = None;
        for _ in 0..trials.u32().unwrap() {
            trials.text(128).unwrap();
            trials.u64().unwrap();
            trials.u64().unwrap();
            trials.u8().unwrap();
            recorded.push(trials.bytes(bytes.len()).unwrap());
            trials.digest().unwrap();
            last = Some(trials.digest().unwrap());
        }
        assert_eq!(last, Some(head));
        assert_eq!(trials.u32().unwrap() as usize, court.required.len());
        for input in &court.required {
            assert_eq!(trials.bytes(bytes.len()).unwrap(), input);
            let replay = trials.bytes(bytes.len()).unwrap();
            assert!(replay.starts_with(b"IVMW") && recorded.contains(&replay));
        }
        assert!(trials.rest().windows(12).any(|w| w == b"lost-deposit"));

        // Tampering with the ML-DSA-65 half, the Ed25519 half, or the Secure Enclave
        // hardware seal of either the ExperienceAtom or the Receipt must fail closed.
        let offsets = [
            ("ml-dsa-65", 1 + 100),
            (
                "ed25519",
                1 + ivm_attest::hybrid::ML_DSA_65_SIGNATURE_LEN + 3,
            ),
            ("enclave", 1 + ivm_attest::hybrid::SIGNATURE_LEN + 3),
        ];
        for (part, at) in offsets {
            let mut bad_atom = atom.clone();
            bad_atom.seal.0[at] ^= 1;
            assert!(
                matches!(
                    bad_atom.verified(&*sealer()),
                    Err(ivm_proto::SealError::Broken(_))
                ),
                "tampered ExperienceAtom {part} half must fail closed"
            );

            let mut bad_receipt = receipt.clone();
            bad_receipt.seal.0[at] ^= 1;
            assert!(
                matches!(
                    bad_receipt.verified(&*sealer()),
                    Err(ivm_proto::SealError::Broken(_))
                ),
                "tampered Receipt {part} half must fail closed"
            );
        }
    });
}

#[test]
fn fabricated_claim_and_reintroduced_race_are_signed_failures() {
    hardware::require_hvf!();
    session(|stage, court, task, machine| {
        let mut worker = Worker::new(machine, task);
        for (new, reason) in [(code::fixed(), "never run"), (code::racy(), "lost-deposit")] {
            let claims = test_claim(court, stage, &mut worker, new, reason == "lost-deposit");
            let candidate = worker.candidate(stage, &patch(new), &claims);
            let (ticket, _) = worker.submit(stage, &candidate).unwrap();
            let maker = Maker {
                agent: AgentId::new("agent").unwrap(),
                evidence: worker.evidence(&candidate.attempt),
                proposed: &[],
                cost_micro_usd: 3,
                parent: None,
            };
            let atom = court.judge(stage, &task.gate, &ticket, &maker).unwrap();
            let verification = &atom.verified(&*sealer()).unwrap().experience().verification;
            assert_eq!(verification.verdict, Verdict::Fail, "{verification:?}");
            assert!(verification.reason.contains(reason), "{verification:?}");
            refused(task.gate.commit(&ticket), RefusalCode::NotVerified);
        }
        assert_eq!(task.gate.experiences().len(), 2);
        assert!(task.gate.receipts().is_empty());
    });
}

#[test]
fn verifier_write_fault_and_timeout_hold_until_a_fresh_verifier_passes() {
    hardware::require_hvf!();
    use ivm_devices::{gate::Judgment, verifier::ORACLE};
    use ivm_proto::Sha256Digest;
    use ivm_vmm::{Reg, Stop};
    use std::time::Duration;
    session(|stage, court, task, machine| {
        let mut worker = Worker::new(machine, task);
        let claims = test_claim(court, stage, &mut worker, code::fixed(), true);
        let candidate = worker.candidate(stage, &patch(code::fixed()), &claims);
        let (ticket, _) = worker.submit(stage, &candidate).unwrap();
        let gate = &task.gate;
        let original = court.program.code().unwrap();
        let fixed = court
            .program
            .patched(&original, &patch(code::fixed()))
            .unwrap();
        let observations = court.observe(stage, &original, &fixed);
        for (fault, code) in [
            (true, guest!("str xzr, [x5]", "b .")),
            (false, guest!("b .")),
        ] {
            let case = gate.begin(&ticket, court.oracle.digest()).unwrap();
            let mut verifier = court
                .verifier
                .load(&case, &court.oracle, &observations)
                .unwrap();
            let pc = verifier.reg(Reg::PC);
            verifier.write(pc, code).unwrap();
            let report = court
                .verifier
                .launch(stage, gate, &case, &mut verifier, Duration::from_millis(50))
                .unwrap();
            if fault {
                assert!(
                    matches!(report.stop, Stop::Fault(f) if f.ipa == ORACLE),
                    "{report:?}"
                );
            } else {
                assert_eq!(report.stop, Stop::TimedOut);
            }
            let result = gate
                .conclude(
                    &case,
                    Judgment {
                        verdict: Verdict::Pass,
                        reason: format!("{:?}", report.stop),
                        evidence: worker.log.head().0.to_vec(),
                        agent: AgentId::new("agent").unwrap(),
                        parent: None,
                        before: Sha256Digest::of(original.bytes()),
                        after: Sha256Digest::of(fixed.bytes()),
                        duration_us: 0,
                        cost_micro_usd: 0,
                    },
                )
                .unwrap();
            assert_eq!(
                result.verified(&*sealer()).unwrap().verdict(),
                Verdict::Unmeasurable
            );
            refused(gate.commit(&ticket), RefusalCode::NotVerified);
        }
        let maker = Maker {
            agent: AgentId::new("agent").unwrap(),
            evidence: worker.evidence(&candidate.attempt),
            proposed: &[],
            cost_micro_usd: 3,
            parent: None,
        };
        assert_eq!(
            court
                .judge(stage, gate, &ticket, &maker)
                .unwrap()
                .value
                .verdict(),
            Verdict::Pass
        );
        gate.commit(&ticket).unwrap();
        assert_eq!(gate.experiences().len(), 3);
    });
}

#[test]
fn successful_echo_and_another_patch_do_not_prove_execution() {
    hardware::require_hvf!();
    session(|stage, court, task, machine| {
        let mut worker = Worker::new(machine, task);
        assert_eq!(worker.exec(stage, &["echo", "tests", "pass"]).0, Some(0));
        let claims = test_claim(court, stage, &mut worker, code::racy(), true);
        let candidate = worker.candidate(stage, &patch(code::fixed()), &claims);
        let (ticket, _) = worker.submit(stage, &candidate).unwrap();
        let maker = Maker {
            agent: AgentId::new("agent").unwrap(),
            evidence: worker.evidence(&candidate.attempt),
            proposed: &[],
            cost_micro_usd: 1,
            parent: None,
        };
        let atom = court.judge(stage, &task.gate, &ticket, &maker).unwrap();
        assert_eq!(atom.value.verdict(), Verdict::Fail);
        refused(task.gate.commit(&ticket), RefusalCode::NotVerified);
    });
}

#[test]
fn a_valid_tap_chain_with_a_different_trace_cannot_pass() {
    hardware::require_hvf!();
    session(|stage, court, task, machine| {
        let mut worker = Worker::new(machine, task);
        let claims = test_claim(court, stage, &mut worker, code::fixed(), true);
        let mut record = worker
            .log
            .events()
            .iter()
            .rev()
            .find_map(ivm_oracle::claims::Record::of)
            .unwrap();
        record.trace.0[0] ^= 1;
        worker
            .tap
            .record(ivm_proto::TapEventKind::Lifecycle, record.encode())
            .unwrap();
        worker.log.collect(&mut worker.tap);
        let candidate = worker.candidate(stage, &patch(code::fixed()), &claims);
        let (ticket, _) = worker.submit(stage, &candidate).unwrap();
        let maker = Maker {
            agent: AgentId::new("agent").unwrap(),
            evidence: worker.evidence(&candidate.attempt),
            proposed: &[],
            cost_micro_usd: 0,
            parent: None,
        };
        let atom = court.judge(stage, &task.gate, &ticket, &maker).unwrap();
        assert_eq!(atom.value.verdict(), Verdict::Fail);
        assert!(
            atom.value
                .experience()
                .verification
                .reason
                .contains("execution trace differs")
        );
        refused(task.gate.commit(&ticket), RefusalCode::NotVerified);
    })
}

#[test]
fn missing_tap_evidence_holds_even_a_failing_regression() {
    hardware::require_hvf!();
    session(|stage, court, task, machine| {
        let mut worker = Worker::new(machine, task);
        let claims = test_claim(court, stage, &mut worker, code::racy(), true);
        let candidate = worker.candidate(stage, &patch(code::racy()), &claims);
        let (ticket, _) = worker.submit(stage, &candidate).unwrap();
        let missing = ivm_oracle::claims::Log::default();
        let mut maker = Maker {
            agent: AgentId::new("agent").unwrap(),
            evidence: worker.evidence(&candidate.attempt),
            proposed: &[],
            cost_micro_usd: 0,
            parent: None,
        };
        let complete = maker.evidence.log;
        for (log, expected) in [(&missing, Verdict::Unmeasurable), (complete, Verdict::Fail)] {
            maker.evidence.log = log;
            let atom = court.judge(stage, &task.gate, &ticket, &maker).unwrap();
            let exp = atom.verified(&*sealer()).unwrap().experience();
            assert_eq!(exp.verification.verdict, expected);
            assert_eq!(exp.reuse.eligible, expected == Verdict::Fail);
            assert!(exp.verification.reason.contains("lost-deposit"));
            refused(task.gate.commit(&ticket), RefusalCode::NotVerified);
        }
    });
}

#[test]
fn guest_ipc_capacity_and_blob_destinations_are_enforced_on_hvf() {
    hardware::require_hvf!();
    use ivm_devices::io::Ipc;
    use ivm_proto::{MediaType, bus::Device, wire::Writer};
    session(|stage, _, task, machine| {
        let mut worker = Worker::new(machine, task);
        let ipc = Ipc::default();
        let plug = worker.bus.insert(ipc.clone()).unwrap();
        worker
            .call_at(stage, Device::Ipc, Function::Attach, &[], None)
            .unwrap();
        // The guest agent lends a 2048-byte buffer including the header and flag.
        let exact = vec![b'x'; 2048 - ivm_proto::intent::HEADER_LEN - 1];
        assert!(ipc.send(&exact));
        let result = worker.call(stage, Function::IpcReceive, &[]).unwrap();
        assert_eq!(result[0], 1);
        assert_eq!(&result[1..], exact);
        assert!(ipc.send(&vec![b'y'; exact.len() + 1]));
        assert!(ipc.send(b"next"));
        for _ in 0..2 {
            refused(
                worker.call(stage, Function::IpcReceive, &[]),
                RefusalCode::ResourceLimit,
            );
        }
        plug.pull();
        plug.reconnect();
        refused(
            worker.call(stage, Function::IpcReceive, &[]),
            RefusalCode::Disconnected,
        );
        worker
            .call_at(stage, Device::Ipc, Function::Attach, &[], None)
            .unwrap();
        assert_eq!(worker.call(stage, Function::IpcReceive, &[]).unwrap(), [0]);

        let blob = worker.put(stage, b"frozen", &MediaType::text());
        let get = |address| {
            Writer::new()
                .digest(&blob.sha256)
                .u64(0)
                .u64(address)
                .u64(6)
                .finish()
        };
        let image = image();
        let live = image.uninitialized().next().unwrap();
        for address in [
            live.start,
            live.end - 1,
            ivm_devices::bus::REPLY_PAGE,
            u64::MAX,
        ] {
            refused(
                worker.call(stage, Function::BlobGet, &get(address)),
                RefusalCode::InvalidRequest,
            );
        }
        assert_eq!(
            worker.call(stage, Function::BlobGet, &get(0)).unwrap(),
            Writer::new().u64(6).raw(b"frozen").finish()
        );
    });
}

#[test]
fn management_guest_rechecks_grants_and_redacts_split_tcp_on_hvf() {
    hardware::require_hvf!();
    use ivm_devices::{
        Bus, MediaPolicy, Secret, VmRole,
        io::{Destination, Network},
    };
    use ivm_proto::{Reversibility, WagGrant, WagLedger, bus::Device, wire::Writer};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::Duration,
    };
    session(|stage, _, task, machine| {
        let mut guest = Worker::new(machine, task);
        guest.bus = Bus::new(
            VmRole::Management,
            identity_of(&guest.machine),
            task.gate.clone(),
        );
        let ledger = WagLedger::create(task.dir.path().join("network")).unwrap();
        ledger
            .issue_root(
                WagGrant {
                    jti: "management".into(),
                    parent_jti: None,
                    tool_scopes: ["net.peer".into()].into(),
                    reversibility: Reversibility::Irreversible,
                    exp_unix: u64::MAX,
                    cost_cap_micro_usd: 10,
                },
                0,
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = Destination {
            address: listener.local_addr().unwrap().into(),
            cost_micro_usd: 1,
            media: MediaPolicy::default(),
        };
        let secret = b"vm-host-key-0123";
        let plug = guest
            .bus
            .insert(Network::new(
                ledger.clone(),
                "management",
                [("peer".into(), destination)].into(),
                vec![Secret::new(secret.to_vec()).unwrap()],
                guest.shelf.clone(),
            ))
            .unwrap();
        guest
            .call_at(stage, Device::Network, Function::Attach, &[], None)
            .unwrap();
        let id = guest
            .call(
                stage,
                Function::NetworkConnect,
                &Writer::new().text("peer").finish(),
            )
            .unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.write_all(secret).unwrap();
        let receive = Writer::new().raw(&id).u32(1).finish();
        let mut masked = Vec::new();
        for _ in 0..64 {
            match guest.call(stage, Function::NetworkReceive, &receive) {
                Ok(bytes) => masked.extend(bytes),
                Err(e) => assert_eq!(e.refusal_code, RefusalCode::InProgress),
            }
            if masked.len() == secret.len() {
                break;
            }
        }
        assert_eq!(masked, [b'*'; 16]);
        let send = |bytes: &[u8]| {
            Writer::new()
                .raw(&id)
                .text("text/plain")
                .u8(1)
                .raw(bytes)
                .finish()
        };
        guest
            .call(stage, Function::NetworkSend, &send(&secret[..5]))
            .unwrap();
        refused(
            guest.call(stage, Function::NetworkSend, &send(&secret[5..])),
            RefusalCode::MediaDenied,
        );
        guest
            .call(stage, Function::NetworkSend, &send(b"!"))
            .unwrap();
        ledger.settle("management").unwrap();
        assert!(
            guest
                .call(stage, Function::NetworkSend, &send(b"late"))
                .is_err()
        );
        plug.pull();
        plug.reconnect();
        guest
            .call_at(stage, Device::Network, Function::Attach, &[], None)
            .unwrap();
        refused(
            guest.call(stage, Function::NetworkReceive, &receive),
            RefusalCode::NotFound,
        );
        let mut delivered = Vec::new();
        peer.read_to_end(&mut delivered).unwrap();
        assert_eq!(delivered, b"vm-ho!");
    });
}

#[test]
fn a_past_failure_that_no_rule_is_about_is_still_a_failure() {
    hardware::require_hvf!();
    use ivm_devices::verifier::{Demand, Layer, Oracle, Relation, Rule};
    let rule = |id, layer, demand| Rule {
        id,
        layer,
        relation: Some(Relation::Boundary),
        demand,
    };
    let oracle = Oracle::freeze(vec![
        rule(1, Layer::Structure, Demand::Completed),
        rule(2, Layer::Domain, Demand::SameAsBase),
    ]);
    session_with(oracle.unwrap(), |stage, court, task, machine| {
        let mut worker = Worker::new(machine, task);
        for (new, expected) in [
            (code::racy(), Verdict::Fail),
            // Control: without the race, the same rules let it pass.
            (code::fixed(), Verdict::Pass),
        ] {
            let claims = test_claim(court, stage, &mut worker, new, true);
            let candidate = worker.candidate(stage, &patch(new), &claims);
            let (ticket, _) = worker.submit(stage, &candidate).unwrap();
            let maker = Maker {
                agent: AgentId::new("agent").unwrap(),
                evidence: worker.evidence(&candidate.attempt),
                proposed: &[],
                cost_micro_usd: 1,
                parent: None,
            };
            let atom = court.judge(stage, &task.gate, &ticket, &maker).unwrap();
            let verification = &atom.value.experience().verification;
            assert_eq!(verification.verdict, expected, "{verification:?}");
            let is_named = verification.reason.contains("\"lost-deposit\" is back");
            assert_eq!(is_named, expected == Verdict::Fail, "{verification:?}");
            if expected == Verdict::Fail {
                refused(task.gate.commit(&ticket), RefusalCode::NotVerified);
            }
        }
    });
}

#[test]
fn a_witness_passes_on_how_long_its_handler_may_wait() {
    hardware::require_hvf!();
    use ivm_oracle::claims::Witness;
    use ivm_vmm::{Handler, RunLimit};
    use std::time::Duration;
    #[derive(Default)]
    struct Waits(Vec<Option<Duration>>);
    impl Handler for Waits {
        fn starting(&mut self, limit: &RunLimit) {
            self.0.push(limit.left());
        }
    }
    session(|stage, _, _, mut machine| {
        // Without any time the guest does nothing, but whoever serves it is told so.
        let (mut direct, mut watched) = (Waits::default(), Waits::default());
        machine
            .run(stage.vcpu, &mut direct, Duration::ZERO)
            .unwrap();
        // Control: this is what it is told without a witness.
        assert_eq!(direct.0, [Some(Duration::ZERO)]);
        let mut witness = Witness::new(&mut watched);
        machine
            .run(stage.vcpu, &mut witness, Duration::ZERO)
            .unwrap();
        assert_eq!(watched.0, direct.0);
    });
}

#[test]
fn guest_timer_advances_while_resolution_and_peer_wait_on_hvf() {
    hardware::require_hvf!();
    use ivm_devices::{
        Bus, MediaPolicy, VmRole,
        io::{Destination, EndpointAddress, Network},
    };
    use ivm_proto::{Reversibility, WagGrant, WagLedger, bus::Device, wire::Writer};
    use std::{
        io::Write,
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    session(|stage, _, task, machine| {
        let mut guest = Worker::new(machine, task);
        guest.bus = Bus::new(
            VmRole::Management,
            identity_of(&guest.machine),
            task.gate.clone(),
        );
        let ledger = WagLedger::create(task.dir.path().join("network")).unwrap();
        ledger
            .issue_root(
                WagGrant {
                    jti: "management".into(),
                    parent_jti: None,
                    tool_scopes: ["net.peer".into()].into(),
                    reversibility: Reversibility::Irreversible,
                    exp_unix: u64::MAX,
                    cost_cap_micro_usd: 1,
                },
                0,
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let destination = Destination {
            address: EndpointAddress::Dns {
                host: "peer.example".into(),
                port: address.port(),
                ttl: Duration::from_secs(2),
                allow_local: true,
            },
            cost_micro_usd: 1,
            media: MediaPolicy::default(),
        };
        let allow = Arc::new(AtomicBool::new(false));
        let gate = allow.clone();
        let network = Network::new(
            ledger.clone(),
            "management",
            [("peer".into(), destination)].into(),
            vec![],
            guest.shelf.clone(),
        )
        .polling()
        .with_resolver(move |_| {
            let start = Instant::now();
            while !gate.load(Ordering::Acquire) {
                assert!(start.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(vec![address.ip()])
        });
        guest.bus.insert(network).unwrap();
        guest
            .call_at(stage, Device::Network, Function::Attach, &[], None)
            .unwrap();
        let connect = Writer::new().text("peer").finish();
        let pending = guest.call(stage, Function::NetworkConnect, &connect);
        refused(pending, RefusalCode::InProgress);
        assert_eq!(
            guest.exec(stage, &["ticks", "2", "1000"]),
            (Some(0), b"2\n".to_vec())
        );
        assert_eq!(ledger.status("management").unwrap().spent_micro_usd, 0);
        allow.store(true, Ordering::Release);
        let start = Instant::now();
        let id = loop {
            assert!(start.elapsed() < Duration::from_secs(2));
            match guest.call(stage, Function::NetworkConnect, &connect) {
                Ok(id) => break id,
                Err(e) => assert_eq!(e.refusal_code, RefusalCode::InProgress),
            }
        };
        let (mut peer, _) = listener.accept().unwrap();
        let read = Writer::new().raw(&id).u32(1).finish();
        let start = Instant::now();
        refused(
            guest.call(stage, Function::NetworkReceive, &read),
            RefusalCode::InProgress,
        );
        assert_eq!(
            guest.exec(stage, &["ticks", "2", "1000"]),
            (Some(0), b"2\n".to_vec())
        );
        assert!(start.elapsed() < Duration::from_millis(150));
        peer.write_all(b"x").unwrap();
        loop {
            assert!(start.elapsed() < Duration::from_secs(2));
            match guest.call(stage, Function::NetworkReceive, &read) {
                Ok(bytes) => {
                    assert_eq!(bytes, b"x");
                    break;
                }
                Err(e) => assert_eq!(e.refusal_code, RefusalCode::InProgress),
            }
        }
        assert_eq!(ledger.status("management").unwrap().spent_micro_usd, 1);
    });
}
