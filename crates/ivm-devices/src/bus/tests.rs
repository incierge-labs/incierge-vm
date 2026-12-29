// SPDX-License-Identifier: Apache-2.0
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use ivm_proto::bus::{MAX_DATA, frame, payload};
use ivm_proto::{BranchIdentity, MediaType, Reversibility, TypedBlobRef, verify_tap_events};

use super::*;
use crate::io::{Clock, Console, Destination, Disk, Ipc, Network, Rng};
use crate::testing::*;
use crate::{MediaPolicy, Policy, Secret};

fn u32_body(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

#[test]
fn every_device_answers_over_the_bus() {
    let mut m = Machine::worker();
    let sector = [7; 1024];
    let write = Writer::new().u64(3).raw(&sector).finish();
    assert_eq!(m.call(Function::DiskWrite, &write).unwrap(), b"");
    m.call(Function::DiskFlush, &[]).unwrap();
    let read = Writer::new().u64(3).u32(2).finish();
    assert_eq!(m.call(Function::DiskRead, &read).unwrap(), sector);
    let info = m.call(Function::DiskInfo, &[]).unwrap();
    assert_eq!(info, Writer::new().u64(64).u32(512).u8(0).finish());

    assert_eq!(
        m.call(Function::ConsoleWrite, b"hello").unwrap(),
        u32_body(5)
    );
    assert_eq!(m.call(Function::ConsoleRead, &u32_body(9)).unwrap(), b"");
    let mut times = || {
        let time = m.call(Function::ClockNow, &[]).unwrap();
        let mut from = Reader::new(&time);
        (from.u64().unwrap(), from.u64().unwrap())
    };
    let (first, second) = (times(), times());
    assert!(first.0 > 1_700_000_000_000_000_000 && first.1 < second.1);
    let mut random = || m.call(Function::RngFill, &u32_body(32)).unwrap();
    assert_ne!(random(), random());
    m.call(Function::IpcSend, b"to the host").unwrap();
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);

    let list = m.call(Function::CapabilityList, &[]).unwrap();
    assert_eq!(list, [0, 0]);
    let budget = m.call(Function::BudgetGet, &[]).unwrap();
    assert_eq!(budget[..8], 100u64.to_le_bytes());
    let purpose = m.call(Function::PurposeGet, &[]).unwrap();
    assert_eq!(purpose[..32], m.gate.state().purpose.id().0);
    let state = m.call(Function::StateGet, &[]).unwrap();
    assert_eq!(state[..8], 1u64.to_le_bytes());
    let blob = m.put(b"proof", "text/plain");
    let evidence = blob.write(Writer::new()).text("look at this").finish();
    assert_eq!(
        m.call(Function::EvidencePut, &evidence).unwrap(),
        1u64.to_le_bytes()
    );
    let label = Writer::new().text("before the risky part").finish();
    m.call(Function::CheckpointRequest, &label).unwrap();

    // The log has what had an effect, in a chain, and nobody parses it.
    let events = m.tap.drain();
    verify_tap_events(&events).unwrap();
    let logged: BTreeSet<_> = events
        .iter()
        .map(|e| BusEvent::decode(&e.payload).unwrap())
        .map(|e| e.function.unwrap().1)
        .collect();
    let expected = [
        Function::DiskWrite,
        Function::DiskFlush,
        Function::IpcSend,
        Function::EvidencePut,
        Function::CheckpointRequest,
    ];
    assert_eq!(logged, expected.into());
}

#[test]
fn a_repeated_frame_has_one_effect_and_numbers_do_not_go_back() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    let send = m.frame(Function::IpcSend, b"once");
    let first = m.send(&send);
    let again = m.send(&send);
    assert!(!first.is_repeated && again.is_repeated);
    assert_eq!(first.result, again.result);
    // Another request with the same number, and one with a lower one.
    let mut other = send.clone();
    other.payload_bytes = payload(Device::Ipc, Function::IpcSend, b"twice");
    refused(m.send(&other).result, RefusalCode::SequenceConflict);
    other.call_seq = 0;
    refused(m.send(&other).result, RefusalCode::SequenceConflict);
    assert_eq!(ipc.receive().as_deref(), Some(&b"once"[..]));
    assert_eq!(ipc.receive(), None);

    // A reply that did not fit is still there.
    let fill = m.frame(Function::RngFill, &u32_body(100));
    let bytes = fill.encode().unwrap();
    assert_eq!(m.send_bytes(&bytes, HEADER_LEN), 132);
    let whole = m.send(&fill);
    assert!(whole.is_repeated);
    assert_eq!(whole.result.unwrap().len(), 100);
}

#[test]
fn frames_of_others_stale_ones_and_understated_ones_are_refused() {
    let mut m = Machine::worker();
    let mut frame = m.frame(Function::ConsoleWrite, b"x");
    frame.execution_id = ivm_proto::ExecutionId::mint();
    refused(m.send(&frame).result, RefusalCode::IdentityMismatch);
    let mut frame = m.frame(Function::ConsoleWrite, b"x");
    frame.reversibility = EffectClass::Read;
    refused(m.send(&frame).result, RefusalCode::EffectUnderstated);
    // Control: to overstate it is fine.
    frame.reversibility = EffectClass::Irreversible;
    m.send(&frame).result.unwrap();

    m.gate.advance_epoch().unwrap();
    let refusal = m.call(Function::ConsoleWrite, b"x").unwrap_err();
    assert_eq!(refusal.refusal_code, RefusalCode::StaleEpoch);
    assert_eq!(refusal.current_epoch, Some(Epoch(2)));
    // Looking is what it advises, and that works.
    assert_eq!(
        refusal.allowed_next_actions,
        [ivm_proto::NextAction::Observe]
    );
    m.call(Function::StateGet, &[]).unwrap();
    m.epoch = Epoch(2);
    refused(
        m.call(Function::ConsoleWrite, b"x"),
        RefusalCode::StaleEpoch,
    );
    let mut current = m.bus.identity().clone();
    current.epoch = m.epoch;
    m.bus.assume(current);
    m.attach_all();
    m.call(Function::ConsoleWrite, b"x").unwrap();

    m.gate.stop("enough").unwrap();
    refused(
        m.call(Function::ConsoleWrite, b"x"),
        RefusalCode::KillSwitchEngaged,
    );
    m.call(Function::StateGet, &[]).unwrap();
    m.gate.release().unwrap();
    m.call(Function::ConsoleWrite, b"x").unwrap();
}

#[test]
fn a_machine_of_another_task_gets_nowhere() {
    let other = ivm_proto::TaskId::new("other").unwrap();
    let mut m = Machine::worker();
    let candidate = crate::gate::Candidate {
        task: m.gate.state().purpose.task,
        attempt: m.bus.identity().branch.execution().clone(),
        epoch: Epoch::FIRST,
        artifact: m.put(b"done", "text/plain"),
        claims: m.put(b"it works", "text/plain"),
    };
    // Everything is right but the task of the machine: the epochs are equal, too.
    let own = m.bus.identity().clone();
    m.bus.assume(ExecutionIdentity {
        task: other.clone(),
        ..own.clone()
    });
    refused(m.attach(Device::Console), RefusalCode::IdentityMismatch);
    for (function, body) in [
        (Function::StateGet, vec![]),
        (Function::DoneGateSubmit, candidate.encode()),
        (Function::DoneGateCommit, vec![0; 32]),
    ] {
        refused(m.call(function, &body), RefusalCode::IdentityMismatch);
    }
    assert!(m.gate.candidates().is_empty());

    // A port to the gate of another task does not help a machine whose bus is its own.
    m.bus.assume(own);
    let dir = tempfile::tempdir().unwrap();
    let purpose = crate::gate::Purpose {
        task: other.clone(),
        ..m.gate.state().purpose
    };
    let store = m.shelf.store().clone();
    let foreign = DoneGate::create(&dir.path().join("gate"), sealer(), store, purpose).unwrap();
    let port = |gate: &DoneGate, m: &Machine| {
        crate::gate::GatePort::submitting(gate.clone(), m.shelf.clone())
    };
    m.bus.insert(port(&foreign, &m)).unwrap();
    let elsewhere = crate::gate::Candidate {
        task: other,
        ..candidate.clone()
    };
    refused(
        m.call(Function::DoneGateSubmit, &elsewhere.encode()),
        RefusalCode::IdentityMismatch,
    );
    assert!(foreign.candidates().is_empty());

    // Control: the machine of the task submits the same to its gate.
    m.bus.insert(port(&m.gate, &m)).unwrap();
    m.call(Function::DoneGateSubmit, &candidate.encode())
        .unwrap();
    assert_eq!(m.gate.candidates().len(), 1);
}

#[test]
fn in_another_epoch_a_machine_can_look_and_do_nothing_else() {
    use Function::*;
    let looks = [
        PurposeGet,
        StateGet,
        BudgetGet,
        CapabilityList,
        VerificationStatus,
    ];
    let mut m = Machine::worker();
    let (artifact, claims) = (
        m.put(b"done", "text/plain"),
        m.put(b"it works", "text/plain"),
    );
    let candidate = crate::gate::Candidate {
        task: m.gate.state().purpose.task,
        attempt: m.bus.identity().branch.execution().clone(),
        epoch: Epoch::FIRST,
        artifact,
        claims,
    };
    // Both one that has passed and one that has not come yet.
    for epoch in [Epoch(0), Epoch(2), Epoch(u64::MAX)] {
        for &function in Function::ALL {
            if !m.bus.role().permits(function.device(), function) {
                continue;
            }
            m.epoch = epoch;
            // These are well-formed, so that nothing but the epoch is wrong with them.
            let body = match function {
                VerificationStatus | DoneGateCommit => vec![0; 32],
                DoneGateSubmit => crate::gate::Candidate {
                    epoch,
                    ..candidate.clone()
                }
                .encode(),
                _ => Vec::new(),
            };
            let code = m.call(function, &body).err().map(|r| r.refusal_code);
            match function {
                VerificationStatus => assert_eq!(code, Some(RefusalCode::NotFound)),
                _ if looks.contains(&function) => assert_eq!(code, None, "{function:?}"),
                // Those for the gate get as far as the gate itself, which refuses them.
                _ => assert_eq!(code, Some(RefusalCode::StaleEpoch), "{function:?}"),
            }
        }
        // A current candidate does not make up for the epoch of the frame.
        refused(
            m.call(DoneGateSubmit, &candidate.encode()),
            RefusalCode::IdentityMismatch,
        );
    }
    // Control: in the current one, it can do more than that. The gate takes the same
    // candidate, and looks for the ticket.
    m.epoch = Epoch::FIRST;
    m.call(DoneGateSubmit, &candidate.encode()).unwrap();
    refused(m.call(DoneGateCommit, &[0; 32]), RefusalCode::NotFound);
    m.call(ConsoleWrite, b"x").unwrap();
}

#[test]
fn a_device_has_to_be_attached_again_after_a_disconnect_and_in_a_copy() {
    let mut m = Machine::worker();
    let console = Console::default();
    let plug = m.bus.insert(console.clone()).unwrap();
    refused(
        m.call(Function::ConsoleWrite, b"1"),
        RefusalCode::Disconnected,
    );
    m.attach(Device::Console).unwrap();
    m.call(Function::ConsoleWrite, b"2").unwrap();

    plug.pull();
    refused(
        m.call(Function::ConsoleWrite, b"3"),
        RefusalCode::Disconnected,
    );
    refused(m.attach(Device::Console), RefusalCode::Disconnected);
    // Others are not affected.
    m.call(Function::ClockNow, &[]).unwrap();
    plug.reconnect();
    refused(
        m.call(Function::ConsoleWrite, b"4"),
        RefusalCode::Disconnected,
    );
    m.attach(Device::Console).unwrap();
    m.call(Function::ConsoleWrite, b"5").unwrap();

    // A copy of the machine is another execution, whose devices are not attached.
    let old = m.frame(Function::ConsoleWrite, b"6");
    let copy = m.bus.identity().branch.fork();
    m.bus.assume(identity(copy));
    refused(m.send(&old).result, RefusalCode::IdentityMismatch);
    refused(
        m.call(Function::ConsoleWrite, b"7"),
        RefusalCode::Disconnected,
    );
    m.attach(Device::Console).unwrap();
    m.call(Function::ConsoleWrite, b"8").unwrap();
    assert_eq!(console.take_output(), b"258");
}

#[test]
fn a_machine_that_asks_too_much_is_stopped_from_that() {
    let mut m = Machine::worker();
    m.bus.set_quota(Quota {
        calls: 3,
        bytes: 1 << 20,
    });
    let results: Vec<_> = (0..5)
        .map(|_| m.call(Function::ClockNow, &[]).is_ok())
        .collect();
    assert_eq!(results, [true, true, true, false, false]);
    refused(m.call(Function::ClockNow, &[]), RefusalCode::ResourceLimit);
    m.bus.set_quota(Quota {
        calls: 10,
        bytes: 1000,
    });
    refused(
        m.call(Function::ConsoleWrite, &[b'x'; 2000]),
        RefusalCode::ResourceLimit,
    );
    m.call(Function::ClockNow, &[]).unwrap();

    // Queues have ends, too, and a full one loses nothing.
    m.bus.set_quota(Quota::default());
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    let sent = (0..100u32)
        .take_while(|n| m.call(Function::IpcSend, &n.to_le_bytes()).is_ok())
        .count();
    assert_eq!(sent, 64);
    let received: Vec<_> = std::iter::from_fn(|| ipc.receive()).collect();
    assert_eq!(received.len(), sent);
    assert!((0u32..).zip(&received).all(|(n, r)| *r == n.to_le_bytes()));
    m.call(Function::IpcSend, b"room again").unwrap();

    // No call without room in the log.
    let mut small = Machine::worker();
    small.tap = VirtioTap::new(ivm_proto::VmId::new("vm").unwrap(), 2);
    let frame = small.frame(Function::ClockNow, &[]).encode().unwrap();
    assert_eq!(small.send_bytes(&frame, CAPACITY), LOG_FULL);
}

#[test]
fn roles_do_not_get_the_devices_of_others() {
    for role in [VmRole::Worker, VmRole::Verifier] {
        let mut m = Machine::bare(role);
        let network = Network::new(
            m.ledger.clone(),
            "vm",
            BTreeMap::new(),
            Vec::new(),
            m.shelf.clone(),
        );
        assert!(m.bus.insert(network).is_err());
        let connect = Writer::new().text("peer").finish();
        refused(
            m.call(Function::NetworkConnect, &connect),
            RefusalCode::NoDevice,
        );
    }
    let mut m = Machine::bare(VmRole::Verifier);
    assert!(m.bus.insert(Clock::real()).is_err());
    assert!(m.bus.insert(Rng).is_err());
    assert!(m.bus.insert(Console::default()).is_err());
    for function in Function::ALL {
        let device = function.device();
        let name = (*function == Function::CapabilityCall).then_some("echo");
        let frame = m.frame_for(device, *function, name, &[]);
        let refusal = m.send(&frame).result.unwrap_err();
        // It has not been given one either, but that is a mistake of the host.
        assert_eq!(refusal.refusal_code, RefusalCode::NoDevice, "{function:?}");
    }
    let events = m.tap.drain();
    assert_eq!(events.len(), Function::ALL.len());
    assert!(events.iter().all(|e| e.kind == TapEventKind::Denied));

    // Even if the devices are there and attached, the role is what decides.
    let mut m = Machine::worker();
    m.call(Function::ClockNow, &[]).unwrap();
    m.bus.role = VmRole::Verifier;
    m.tap.drain();
    for function in Function::ALL {
        let device = function.device();
        let name = (*function == Function::CapabilityCall).then_some("echo");
        let frame = m.frame_for(device, *function, name, &[]);
        let refusal = m.send(&frame).result.unwrap_err();
        if *function == Function::DoneGateVerdict {
            // Control: this one gets to the gate, which finds nothing in it.
            assert_eq!(refusal.refusal_code, RefusalCode::InvalidRequest);
            continue;
        }
        assert_eq!(refusal.refusal_code, RefusalCode::NoDevice, "{function:?}");
        let why = format!("a Verifier machine has no {}", device.name());
        assert_eq!(refusal.failed_invariant, why, "{function:?}");
    }
    let events = m.tap.drain();
    assert_eq!(events.len(), Function::ALL.len());
    assert!(events.iter().all(|e| e.kind == TapEventKind::Denied));
}

#[test]
fn contents_go_through_shared_pages_and_only_to_who_has_them() {
    let mut m = Machine::worker();
    // More than fits into any frame.
    let contents: Vec<u8> = (0..2_000_000u32).map(|n| (n * 7) as u8).collect();
    let from = WRITABLE + 0x20_0000;
    m.ram.poke(from, &contents);
    let put = |len: u64, address: u64, media: &str| {
        let to = Writer::new().u64(address).u64(len);
        to.text(media).finish()
    };
    let len = contents.len() as u64;
    let reply = m
        .call(Function::BlobPut, &put(len, from, MediaType::OCTETS))
        .unwrap();
    let blob = TypedBlobRef::read(&mut Reader::new(&reply)).unwrap();
    assert!(blob.matches(&contents));
    let get = |blob: &TypedBlobRef, offset: u64, address: u64, len: u64| {
        let to = Writer::new().digest(&blob.sha256);
        to.u64(offset).u64(address).u64(len).finish()
    };
    let to = 0;
    let mut copied = Vec::new();
    while copied.len() < contents.len() - 10 {
        let part = m
            .call(
                Function::BlobGet,
                &get(&blob, 10 + copied.len() as u64, to, 512 << 10),
            )
            .unwrap();
        assert_eq!(&part[..8], &((part.len() - 8) as u64).to_le_bytes());
        copied.extend_from_slice(&part[8..]);
    }
    assert_eq!(copied, contents[10..]);
    for address in [WRITABLE, END - 1, u64::MAX] {
        refused(
            m.call(Function::BlobGet, &get(&blob, 0, address, 16)),
            RefusalCode::InvalidRequest,
        );
    }
    refused(
        m.call(Function::BlobGet, &get(&blob, u64::MAX, 0, 16)),
        RefusalCode::InvalidRequest,
    );
    refused(
        m.call(Function::BlobGet, &get(&blob, 0, 0, u64::MAX)),
        RefusalCode::ResourceLimit,
    );
    // Not into RAM that the guest could not write to, nor from what is no RAM.
    refused(
        m.call(Function::BlobGet, &get(&blob, 0, BASE + 0x2000, 16)),
        RefusalCode::InvalidRequest,
    );
    refused(
        m.call(Function::BlobPut, &put(16, END - 8, MediaType::OCTETS)),
        RefusalCode::InvalidRequest,
    );
    refused(
        m.call(Function::BlobPut, &put(u64::MAX, from, MediaType::OCTETS)),
        RefusalCode::ResourceLimit,
    );
    // The host has these, but this machine does not.
    let foreign = m
        .shelf
        .store()
        .put(b"of another agent", MediaType::text())
        .unwrap();
    refused(
        m.call(Function::BlobGet, &get(&foreign, 0, to, 16)),
        RefusalCode::NotFound,
    );
    // The type is part of what was put, and cannot be changed later.
    refused(
        m.call(Function::BlobPut, &put(len, from, "text/plain")),
        RefusalCode::MediaDenied,
    );
    // What was altered on the disk of the host is not passed on.
    let path = m.shelf.store().path(&blob.sha256);
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"altered").unwrap();
    refused(
        m.call(Function::BlobGet, &get(&blob, 0, to, 16)),
        RefusalCode::Unmeasurable,
    );
}

fn tool_call(media: &str, contents: &[u8]) -> Vec<u8> {
    Writer::new().text(media).u8(1).raw(contents).finish()
}

#[test]
fn tools_are_called_over_the_bus_by_the_same_rules() {
    let mut m = Machine::worker();
    let policy = |reversibility| Policy {
        reversibility,
        cost_micro_usd: 10,
    };
    let secret = Secret::new("vm-host-key-0123").unwrap();
    let echo = |request: &[u8], secret: &[u8]| Ok([request, b"|", secret].concat());
    m.wag
        .register_with_secret("echo", policy(Reversibility::Reversible), secret, echo);
    m.wag
        .register("delete", policy(Reversibility::Irreversible), |_| {
            Ok(b"deleted".to_vec())
        });
    m.wag
        .register("other", policy(Reversibility::Reversible), |_| Ok(vec![]));
    let mut call = |tool: &str, class, body: &[u8]| {
        let function = Function::CapabilityCall;
        let mut frame = m.frame_for(Device::Capability, function, Some(tool), body);
        frame.reversibility = class;
        m.send(&frame).result
    };
    let hi = tool_call("text/plain", b"hi");
    let reply = call("echo", EffectClass::Idempotent, &hi).unwrap();
    assert_eq!(reply[..8], 19u64.to_le_bytes());
    assert_eq!(reply[8..], *b"hi|****************");
    refused(
        call("echo", EffectClass::Read, &hi),
        RefusalCode::EffectUnderstated,
    );
    refused(
        call("delete", EffectClass::Idempotent, &hi),
        RefusalCode::EffectUnderstated,
    );
    call("delete", EffectClass::Irreversible, &hi).unwrap();
    refused(
        call("other", EffectClass::Idempotent, &hi),
        RefusalCode::ScopeDenied,
    );
    refused(
        call("none", EffectClass::Idempotent, &hi),
        RefusalCode::NotFound,
    );
    let png = tool_call("image/png", b"\x89PNG\r\n\x1a\n");
    refused(
        call("echo", EffectClass::Idempotent, &png),
        RefusalCode::MediaDenied,
    );
    let disguised = tool_call("text/plain", b"\x89PNG\r\n\x1a\n");
    refused(
        call("echo", EffectClass::Idempotent, &disguised),
        RefusalCode::MediaDenied,
    );
    // Only the two that were made were charged for.
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 20);
    let check = |name| Writer::new().text(name).finish();
    m.call(Function::CapabilityCheck, &check("echo")).unwrap();
    refused(
        m.call(Function::CapabilityCheck, &check("other")),
        RefusalCode::ScopeDenied,
    );
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 20);
}

/// A machine with the network, whose peer returns what it gets, and the connection to it.
fn connected(media: MediaPolicy) -> (Machine, u32, thread::JoinHandle<Vec<u8>>) {
    let (machine, id, peer, _) = connected_with_plug(media);
    (machine, id, peer)
}

fn connected_with_plug(media: MediaPolicy) -> (Machine, u32, thread::JoinHandle<Vec<u8>>, Plug) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut all = Vec::new();
        let mut buffer = [0; 1024];
        while let Ok(len @ 1..) = stream.read(&mut buffer) {
            all.extend(&buffer[..len]);
            let _ = stream.write_all(&buffer[..len]);
        }
        all
    });
    let mut m = Machine::bare(VmRole::Management);
    let destination = Destination {
        address: address.into(),
        cost_micro_usd: 60,
        media,
    };
    let network = Network::new(
        m.ledger.clone(),
        "vm",
        BTreeMap::from([
            ("peer".into(), destination.clone()),
            ("unscoped".into(), destination),
        ]),
        vec![Secret::new("vm-host-key-0123").unwrap()],
        m.shelf.clone(),
    );
    let plug = m.bus.insert(network).unwrap();
    m.attach(Device::Network).unwrap();
    let connect = Writer::new().text("peer").finish();
    let id = m.call(Function::NetworkConnect, &connect).unwrap();
    let id = u32::from_le_bytes(id.try_into().unwrap());
    (m, id, peer, plug)
}

fn send(id: u32, media: &str, contents: &[u8]) -> Vec<u8> {
    let to = Writer::new().u32(id).text(media);
    to.u8(1).raw(contents).finish()
}

#[test]
fn the_network_goes_only_where_the_host_and_the_grant_permit() {
    let (mut m, id, peer) = connected(MediaPolicy::default());
    m.call(Function::NetworkSend, &send(id, "text/plain", b"hello"))
        .unwrap();
    let receive = Writer::new().u32(id).u32(100).finish();
    // To ask for nothing takes nothing away.
    let nothing = Writer::new().u32(id).u32(0).finish();
    assert_eq!(m.call(Function::NetworkReceive, &nothing).unwrap(), b"");
    // TCP may deliver it in pieces.
    let mut reply = Vec::new();
    while reply.len() < 5 {
        match m.call(Function::NetworkReceive, &receive) {
            Ok(part) => {
                assert!(!part.is_empty(), "the peer has closed the connection");
                reply.extend(part);
            }
            Err(e) => assert_eq!(e.refusal_code, RefusalCode::InProgress),
        }
    }
    assert_eq!(reply, b"hello");
    refused(
        m.call(Function::NetworkReceive, &receive),
        RefusalCode::InProgress,
    );

    let connect = |name| Writer::new().text(name).finish();
    for (name, code) in [
        ("example.com", RefusalCode::ScopeDenied),
        ("127.0.0.1:80", RefusalCode::ScopeDenied),
        ("unscoped", RefusalCode::ScopeDenied),
        // 60 of 100 are spent.
        ("peer", RefusalCode::BudgetExceeded),
    ] {
        refused(m.call(Function::NetworkConnect, &connect(name)), code);
    }
    for (media, contents) in [
        ("image/png", &b"\x89PNG\r\n\x1a\n"[..]),
        (MediaType::OCTETS, b"text, really"),
        ("text/plain", b"%PDF-1.7"),
        ("text/plain", b"the key is vm-host-key-0123"),
    ] {
        refused(
            m.call(Function::NetworkSend, &send(id, media, contents)),
            RefusalCode::MediaDenied,
        );
    }
    // By reference it is no different.
    let png = m.put(b"\x89PNG\r\n\x1a\n", "image/png");
    let by_ref = |media: &str| {
        let to = Writer::new().u32(id).text(media).u8(0);
        png.write(to).finish()
    };
    for media in ["image/png", "text/plain"] {
        refused(
            m.call(Function::NetworkSend, &by_ref(media)),
            RefusalCode::MediaDenied,
        );
    }
    let text = m.put(b"by reference", "text/plain");
    let to = Writer::new().u32(id).text("text/plain").u8(0);
    let trailing = text.write(to).u8(0).finish();
    refused(
        m.call(Function::NetworkSend, &trailing),
        RefusalCode::InvalidRequest,
    );
    m.call(Function::NetworkClose, &u32_body(id)).unwrap();
    refused(
        m.call(Function::NetworkSend, &send(id, "text/plain", b"x")),
        RefusalCode::NotFound,
    );
    // The peer has seen exactly what was permitted.
    assert_eq!(peer.join().unwrap(), b"hello");
}

#[test]
fn a_binary_type_that_was_authorized_gets_out_and_a_copy_gets_no_connection() {
    let png = MediaType::new("image/png").unwrap();
    let (mut m, id, peer) = connected(MediaPolicy::default().permit(png, |_| Ok(())));
    let picture = b"\x89PNG\r\n\x1a\n and so on";
    m.call(Function::NetworkSend, &send(id, "image/png", picture))
        .unwrap();
    refused(
        m.call(
            Function::NetworkSend,
            &send(id, "image/jpeg", b"\xff\xd8\xff"),
        ),
        RefusalCode::MediaDenied,
    );
    let copy = m.bus.identity().branch.fork();
    m.bus.assume(identity(copy));
    m.attach(Device::Network).unwrap();
    // As the copy is a branch, it may not send anything, even if it had a connection.
    refused(
        m.call(Function::NetworkSend, &send(id, "text/plain", b"x")),
        RefusalCode::UncommittedBranch,
    );
    refused(
        m.call(Function::NetworkClose, &u32_body(id)),
        RefusalCode::NotFound,
    );
    assert_eq!(peer.join().unwrap(), picture);
}

#[test]
fn a_disk_keeps_its_contents_its_limits_and_its_snapshots() {
    let mut m = Machine::bare(VmRole::Worker);
    let path = m.dir.path().join("disk");
    let disk = Disk::create(&path, 8).unwrap();
    assert!(Disk::open(&path, false).is_err(), "it has one user");
    assert!(Disk::open(&path, true).is_err());
    assert!(Disk::create(&path, 8).is_err());
    let write = |sector: u64, byte: u8, len: usize| {
        let to = Writer::new().u64(sector);
        to.raw(&vec![byte; len]).finish()
    };
    let read = |sector: u64, count: u32| Writer::new().u64(sector).u32(count).finish();
    disk.snapshot(&m.dir.path().join("empty")).unwrap();
    m.bus.insert(disk).unwrap();
    m.attach(Device::Disk).unwrap();
    m.call(Function::DiskWrite, &write(7, 1, 512)).unwrap();
    for (sector, len) in [(8, 512), (7, 1024), (u64::MAX, 512), (0, 100), (0, 0)] {
        refused(
            m.call(Function::DiskWrite, &write(sector, 2, len)),
            RefusalCode::InvalidRequest,
        );
    }
    for (sector, count) in [(8, 1), (0, 9), (u64::MAX, 1), (0, u32::MAX), (0, 0)] {
        refused(
            m.call(Function::DiskRead, &read(sector, count)),
            RefusalCode::InvalidRequest,
        );
    }
    m.call(Function::DiskFlush, &[]).unwrap();

    // Another machine, or the same one later.
    let snapshot = Disk::open(&m.dir.path().join("empty"), true).unwrap();
    m.bus.insert(snapshot).unwrap();
    m.attach(Device::Disk).unwrap();
    assert_eq!(m.call(Function::DiskRead, &read(7, 1)).unwrap(), [0; 512]);
    refused(
        m.call(Function::DiskWrite, &write(7, 3, 512)),
        RefusalCode::ScopeDenied,
    );
    m.bus.insert(Disk::open(&path, false).unwrap()).unwrap();
    m.attach(Device::Disk).unwrap();
    assert_eq!(m.call(Function::DiskRead, &read(7, 1)).unwrap(), [1; 512]);
}

/// Numbers that look random and are the same each time.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

#[test]
fn no_frame_however_malformed_does_harm_or_goes_unanswered() {
    let mut m = Machine::worker();
    let console = Console::default();
    m.bus.insert(console.clone()).unwrap();
    // A tool that would be called, and charged for, if one of them was taken for a call.
    let policy = Policy {
        reversibility: Reversibility::Reversible,
        cost_micro_usd: 1,
    };
    m.wag.register("echo", policy, |body| Ok(body.to_vec()));
    let mut numbers = Numbers(0x1234_5678_9abc_def1);
    let (mut accepted, mut refused) = (0u32, 0u32);
    let functions: Vec<_> = Function::ALL
        .iter()
        .filter(|f| **f != Function::ConsoleWrite)
        .collect();
    for _ in 0..30_000 {
        let function = *functions[numbers.below(functions.len())];
        let body: Vec<u8> = match numbers.below(3) {
            0 => Vec::new(),
            // Lengths and counts at the limits.
            1 => [u64::MAX, 1 << 63, 0, 1, u64::from(u32::MAX)]
                .map(u64::to_le_bytes)
                .concat(),
            _ => (0..numbers.below(300))
                .map(|_| numbers.next() as u8)
                .collect(),
        };
        let tool = (function == Function::CapabilityCall).then_some("echo");
        let frame = m.frame_for(function.device(), function, tool, &body);
        let mut bytes = frame.encode().unwrap();
        for _ in 0..numbers.below(4) {
            let at = numbers.below(bytes.len());
            match numbers.below(4) {
                0 => bytes[at] ^= 1 << numbers.below(8),
                1 => bytes.truncate(at.max(1)),
                2 => bytes.insert(at, numbers.next() as u8),
                // In the header, where it matters.
                _ => {
                    let at = at.min(HEADER_LEN - 1).min(bytes.len() - 1);
                    bytes[at] = numbers.next() as u8;
                }
            }
        }
        let len = m.send_bytes(&bytes, CAPACITY) as usize;
        let reply = Reply::decode(&m.ram.peek(BUFFER, len)).expect("there is always a reply");
        *if reply.result.is_ok() {
            &mut accepted
        } else {
            &mut refused
        } += 1;
        if reply.call_seq > m.seq {
            // It has skipped numbers, which is its own problem. Start again.
            let same = m.bus.identity().clone();
            m.bus.assume(same);
            m.seq = 0;
            m.attach_all();
        }
        m.tap.drain();
    }
    assert!(accepted > 500 && refused > 10_000, "{accepted} {refused}");
    // Nothing of it was taken for something else, and the bus still works.
    assert_eq!(console.take_output(), b"");
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 0);
    assert!(m.gate.receipts().is_empty() && m.gate.experiences().is_empty());
    m.seq = u64::MAX - 2;
    m.call(Function::ClockNow, &[]).unwrap();
    // Control: a call that is well-formed is charged for.
    let body = Writer::new().text("text/plain").u8(1).raw(b"hi").finish();
    let call = Function::CapabilityCall;
    let mut frame = m.frame_for(Device::Capability, call, Some("echo"), &body);
    frame.reversibility = EffectClass::Idempotent;
    m.send(&frame).result.unwrap();
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 1);
}

#[test]
fn unknown_versions_and_oversized_frames_are_refused_by_name() {
    let mut m = Machine::worker();
    let good = m.frame(Function::ClockNow, &[]).encode().unwrap();
    let mut answer = |bytes: &[u8]| {
        let len = m.send_bytes(bytes, CAPACITY) as usize;
        let reply = Reply::decode(&m.ram.peek(BUFFER, len)).unwrap();
        reply.result.map_err(|r| {
            assert_eq!(r.refusal_code, RefusalCode::InvalidRequest);
            r.failed_invariant
        })
    };
    let payload_at = good.len() - ivm_proto::bus::CALL_HEADER_LEN;
    for (at, value, why) in [
        (0, b'X', "no intent frame"),
        (4, 2, "version is not supported"),
        (5, 99, "no such operation"),
        (6, 9, "no such class"),
        (7, 1, "reserved"),
        (payload_at, 99, "no such device"),
        (payload_at + 1, 99, "no such function"),
        (payload_at + 2, 2, "version of the device"),
        (payload_at + 4, 1, "reserved"),
    ] {
        let mut bad = good.clone();
        bad[at] = value;
        let error = answer(&bad).unwrap_err();
        assert!(error.contains(why), "{error}");
    }
    // A payload that is one byte too long, whose header says so.
    let mut long = m.frame(Function::ConsoleWrite, &[]);
    long.payload_bytes = vec![0; MAX_PAYLOAD];
    let mut long = long.encode().unwrap();
    long.push(0);
    long[28..32].copy_from_slice(&(MAX_PAYLOAD as u32 + 1).to_le_bytes());
    assert!((long.len() as u64) < MAX_FRAME);
    let len = m.send_bytes(&long, CAPACITY) as usize;
    let reply = Reply::decode(&m.ram.peek(BUFFER, len)).unwrap();
    refused(reply.result, RefusalCode::InvalidRequest);
    // Control: the original is fine.
    m.send_bytes(&good, CAPACITY);
    let reply = Reply::decode(&m.ram.peek(BUFFER, HEADER_LEN + 16)).unwrap();
    assert_eq!(reply.result.unwrap().len(), 16);
}

#[test]
fn descriptors_that_point_elsewhere_get_no_reply() {
    let mut m = Machine::worker();
    let good = m.frame(Function::ClockNow, &[]).encode().unwrap();
    let at = BASE + 0x1000;
    m.ram.poke(at, &good);
    let len = good.len() as u64;
    let bad = [
        [at, MAX_FRAME + 1, BUFFER, 64],
        [at, u64::MAX, BUFFER, 64],
        [END - 8, len, BUFFER, 64],
        [u64::MAX, len, BUFFER, 64],
        [at, len, BUFFER, 31],
        [at, len, BASE, 64],
        [at, len, WRITABLE - 8, 64],
        [at, len, WRITABLE, 64],
        [at, len, BUFFER + 1, 64],
        [at, len, END - 8, 64],
        [at, len, u64::MAX, 64],
        [at, len, BUFFER, u64::MAX],
    ];
    for words in bad {
        assert_eq!(m.hypercall(words), INVALID, "{words:x?}");
    }
    let events = m.tap.drain();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == TapEventKind::Denied)
            .count(),
        bad.len()
    );
    let args = [CALL + 1, BASE, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        m.bus.hypercall(&m.ram, &mut m.tap, None, &args),
        NOT_SUPPORTED
    );
    assert_eq!(m.hypercall([at, len, BUFFER, 64]), 48);
}

#[test]
fn a_branch_of_a_worker_has_the_contents_of_its_origin_but_not_the_other_way() {
    let mut m = Machine::worker();
    let common = m.put(b"common", "text/plain");
    let branch = m.shelf.fork();
    let own = branch.put(b"of the branch", MediaType::text()).unwrap();
    assert_eq!(branch.get(&common).unwrap(), b"common");
    refused(m.shelf.get(&own), RefusalCode::NotFound);
    let root = BranchIdentity::root(ivm_proto::VmId::new("x").unwrap());
    let own_id = root.execution().clone();
    let frame = frame(
        (own_id, Epoch::FIRST),
        1,
        Device::Clock,
        Function::ClockNow,
        None,
        &[0; MAX_DATA],
    );
    refused(m.send(&frame).result, RefusalCode::IdentityMismatch);
}

#[test]
fn ipc_short_reply_preserves_message() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    assert!(ipc.send(b"abc"));
    let frame = m.frame(Function::IpcReceive, &[]).encode().unwrap();
    let sentinel = [0xab; HEADER_LEN + 3];
    m.ram.poke(BUFFER, &sentinel);
    assert!(m.send_bytes(&frame, HEADER_LEN + 3) > (HEADER_LEN + 3) as u64);
    assert_eq!(m.ram.peek(BUFFER, sentinel.len()), sentinel);
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), b"\x01abc");
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);
}

#[test]
fn reconnect_between_calls_expires_even_cached_attachment() {
    let mut m = Machine::worker();
    let plug = m.bus.insert(Rng).unwrap();
    m.attach(Device::Rng).unwrap();
    let frame = m.frame(Function::RngFill, &u32_body(8));
    m.send(&frame).result.unwrap();
    plug.pull();
    plug.reconnect();
    refused(m.send(&frame).result, RefusalCode::Disconnected);
    refused(
        m.call(Function::RngFill, &u32_body(8)),
        RefusalCode::Disconnected,
    );
    m.attach(Device::Rng).unwrap();
    assert_eq!(m.call(Function::RngFill, &u32_body(8)).unwrap().len(), 8);
}

#[test]
fn tcp_checks_all_secret_splits() {
    let secret = b"vm-host-key-0123";
    for n in 1..secret.len() {
        let (mut m, id, peer) = connected(MediaPolicy::default());
        m.call(Function::NetworkSend, &send(id, "text/plain", &secret[..n]))
            .unwrap();
        refused(
            m.call(Function::NetworkSend, &send(id, "text/plain", &secret[n..])),
            RefusalCode::MediaDenied,
        );
        drop(m);
        assert_eq!(peer.join().unwrap(), &secret[..n]);
    }
}
#[test]
fn an_open_socket_loses_its_grant() {
    for corrupt in [false, true] {
        let (mut m, id, peer) = connected(MediaPolicy::default());
        let send = send(id, "text/plain", b"ok");
        m.call(Function::NetworkSend, &send).unwrap();
        if corrupt {
            std::fs::write(m.dir.path().join("wag.jsonl"), b"bad").unwrap();
        } else {
            m.ledger.settle("vm").unwrap();
        }
        assert!(m.call(Function::NetworkSend, &send).is_err());
        drop(m);
        assert_eq!(peer.join().unwrap(), b"ok");
    }
}

#[test]
fn reply_header_mutations_and_all_truncations_are_rejected() {
    let mut m = Machine::worker();
    let frame = m.frame(Function::IpcReceive, &[]);
    let bytes = m.send(&frame).encode();
    for end in 0..bytes.len() {
        assert!(Reply::decode(&bytes[..end]).is_err());
    }
    for at in [0, 1, 2, 3, 4, 5, 6, 7, 24, 25, 26, 27, 28, 29, 30, 31] {
        for value in 1..=255 {
            let mut bad = bytes.clone();
            bad[at] = value;
            if bad != bytes && !(at == 6 && value == 1) {
                assert!(Reply::decode(&bad).is_err(), "{at} {value}");
            }
        }
    }
    let mut over = bytes;
    over.resize(HEADER_LEN + MAX_PAYLOAD + 1, 0);
    over[28..32].copy_from_slice(&((MAX_PAYLOAD + 1) as u32).to_le_bytes());
    assert!(Reply::decode(&over).is_err());
    assert!(m.call(Function::IpcReceive, &[]).is_ok());
}

#[test]
fn reconnect_drops_session_mailboxes() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    let plug = m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    assert!(ipc.send(b"old"));
    m.call(Function::IpcSend, b"old").unwrap();
    plug.pull();
    plug.reconnect();
    m.attach(Device::Ipc).unwrap();
    assert_eq!(ipc.receive(), None);
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);
    assert!(ipc.send(b"new"));
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), b"\x01new");
}

#[test]
fn inbound_secrets_are_redacted_even_with_one_byte_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .write_all(b"<vm-host-key-0123><aaaaaaaaaaaaaaaaaaaa>")
            .unwrap();
    });
    let mut m = Machine::bare(VmRole::Management);
    let net = Network::new(
        m.ledger.clone(),
        "vm",
        BTreeMap::from([(
            "peer".into(),
            Destination {
                address: address.into(),
                cost_micro_usd: 1,
                media: MediaPolicy::default(),
            },
        )]),
        vec![
            Secret::new("vm-host-key-0123").unwrap(),
            Secret::new("aaaaaaaaaaaaaaaa").unwrap(),
        ],
        m.shelf.clone(),
    );
    m.bus.insert(net).unwrap();
    m.attach(Device::Network).unwrap();
    let id = m
        .call(
            Function::NetworkConnect,
            &Writer::new().text("peer").finish(),
        )
        .unwrap();
    let receive = Writer::new().raw(&id).u32(1).finish();
    let mut received = Vec::new();
    for _ in 0..96 {
        match m.call(Function::NetworkReceive, &receive) {
            Ok(bytes) if bytes.is_empty() => break,
            Ok(bytes) => received.extend(bytes),
            Err(e) => assert_eq!(e.refusal_code, RefusalCode::InProgress),
        }
    }
    peer.join().unwrap();
    assert_eq!(received, b"<****************><********************>");
}

#[test]
fn console_input_that_nobody_reads_is_bounded() {
    let mut m = Machine::worker();
    let console = Console::default();
    m.bus.insert(console.clone()).unwrap();
    m.attach(Device::Console).unwrap();
    let limit = 256 << 10;
    assert!(!console.type_in(&vec![b'x'; limit + 1]));
    assert!(console.type_in(b"first"));
    assert!(console.type_in(&vec![b'x'; limit - 5]));
    assert!(!console.type_in(b"y"));
    // What was refused is not there in part, and reading makes room again.
    let read = m.call(Function::ConsoleRead, &u32_body(6)).unwrap();
    assert_eq!(read, b"firstx");
    assert!(!console.type_in(b"1234567"));
    assert!(console.type_in(b"123456"));
    assert!(!console.type_in(b"y"));
}

#[test]
fn ipc_messages_must_fit_the_guest_reply_page() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    assert!(!ipc.send(&vec![0; Ipc::MAX_TO_GUEST + 1]));
    let message = vec![0x5a; Ipc::MAX_TO_GUEST];
    assert!(ipc.send(&message));
    let frame = m.frame(Function::IpcReceive, &[]).encode().unwrap();
    let page = 16 << 10;
    assert_eq!(m.send_bytes(&frame, page), page as u64);
    let body = Reply::decode(&m.ram.peek(BUFFER, page))
        .unwrap()
        .result
        .unwrap();
    assert_eq!(body[0], 1);
    assert_eq!(&body[1..], message);
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);
}

#[test]
fn encoded_credentials_are_blocked_across_multiple_sends() {
    for encoded in [
        "766d2d686f73742d6b65792d30313233",
        "766D2D686F73742D6B65792D30313233",
        "dm0taG9zdC1rZXktMDEyMw==",
    ] {
        let (mut m, id, peer) = connected(MediaPolicy::default());
        let mut sent = Vec::new();
        for chunk in encoded.as_bytes().chunks(3) {
            let result = m.call(Function::NetworkSend, &send(id, "text/plain", chunk));
            if result.is_err() {
                refused(result, RefusalCode::MediaDenied);
                break;
            }
            sent.extend_from_slice(chunk);
        }
        assert!(sent.len() >= 18 && sent.len() < encoded.len());
        drop(m);
        assert_eq!(peer.join().unwrap(), sent);
    }
}

#[test]
fn reconnect_discards_the_old_socket_and_cached_reply() {
    let (mut m, id, peer, plug) = connected_with_plug(MediaPolicy::default());
    let request = send(id, "text/plain", b"hello");
    let frame = m.frame(Function::NetworkSend, &request);
    m.send(&frame).result.unwrap();
    let receive = Writer::new().u32(id).u32(100).finish();
    // One read returns what there is, which can be a part of it, or nothing yet.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut echoed = Vec::new();
    let read = loop {
        let read = m.frame(Function::NetworkReceive, &receive);
        match m.send(&read).result {
            Ok(bytes) => {
                assert!(!bytes.is_empty(), "the peer has hung up");
                echoed.extend(bytes);
            }
            Err(e) => assert_eq!(e.refusal_code, RefusalCode::InProgress),
        }
        if echoed.len() >= 5 {
            break read;
        }
        assert!(std::time::Instant::now() < deadline, "{echoed:?}");
        // Refusals are logged, too, and there may be many.
        m.tap.drain();
    };
    assert_eq!(echoed, b"hello");
    plug.pull();
    plug.reconnect();
    refused(m.send(&read).result, RefusalCode::Disconnected);
    m.attach(Device::Network).unwrap();
    refused(
        m.call(Function::NetworkSend, &request),
        RefusalCode::NotFound,
    );
    refused(
        m.call(Function::NetworkReceive, &receive),
        RefusalCode::NotFound,
    );
    drop(m);
    assert_eq!(peer.join().unwrap(), b"hello");
}

#[test]
fn malformed_refusals_and_trailing_reply_bytes_are_rejected() {
    let mut m = Machine::worker();
    let frame = m.frame(Function::DiskRead, &[]);
    let refusal = m.send(&frame);
    assert!(refusal.result.is_err());
    let good = refusal.encode();
    assert!(Reply::decode(&good).unwrap().result.is_err());
    for len in 0..8 {
        let mut short = good[..HEADER_LEN + len].to_vec();
        short[28..32].copy_from_slice(&(len as u32).to_le_bytes());
        assert!(Reply::decode(&short).is_err());
    }
    let mut invalid = good.clone();
    invalid[HEADER_LEN + 8] = 0xff;
    assert!(Reply::decode(&invalid).is_err());
    let mut trailing = good;
    trailing.push(0);
    assert!(Reply::decode(&trailing).is_err());
}

#[test]
fn a_machine_cannot_fill_the_disk_with_checkpoints() {
    let mut m = Machine::worker();
    let label = Writer::new().text("again").finish();
    for seq in 1..=crate::gate::MAX_CHECKPOINTS {
        let given = m.call(Function::CheckpointRequest, &label).unwrap();
        assert_eq!(given, seq.to_le_bytes());
    }
    let refused = m.call(Function::CheckpointRequest, &label).unwrap_err();
    assert_eq!(refused.refusal_code, RefusalCode::ResourceLimit);
    // Only that.
    m.call(Function::PurposeGet, &[]).unwrap();
}

/// Whoever reads the log has to see the same as whoever has hashed it.
#[test]
fn an_event_of_the_bus_has_one_encoding() {
    let event = |function| BusEvent {
        function,
        status: 0,
        epoch: Epoch(1),
        call_seq: 2,
        request: Sha256Digest::of(b"request"),
        reply: Sha256Digest::of(b"reply"),
    };
    let state = Some((Device::State, Function::StateGet));
    for good in [event(None), event(state)] {
        let good = good.encode();
        assert_eq!(BusEvent::decode(&good).unwrap().encode(), good);
        let (mut known, mut unknown) = (0, 0);
        for at in 4..8 {
            for value in 0..=255 {
                let mut bytes = good.clone();
                bytes[at] = value;
                match BusEvent::decode(&bytes) {
                    Ok(event) => {
                        assert_eq!(event.encode(), bytes);
                        known += 1;
                    }
                    Err(_) => unknown += 1,
                }
            }
        }
        // Each status is accepted, and nothing but 0 in the reserved byte.
        assert!(known > 256 && unknown >= 255, "{known} {unknown}");
    }
    // This was found by the fuzzer: it was read as a call without a function.
    let mut found = event(None).encode();
    (found[4], found[5]) = (1, 0x85);
    assert!(BusEvent::decode(&found).is_err());
}

#[test]
fn quotas_include_replies_and_refusals_name_their_call() {
    let mut m = Machine::worker();
    let frame = m.frame(Function::ClockNow, &[]);
    let len = frame.encode().unwrap().len() as u64;
    let quota = |bytes| Quota { calls: 9, bytes };
    m.bus.set_quota(quota(len));
    let reply = m.send(&frame);
    assert_eq!(reply.call_seq, frame.call_seq);
    refused(reply.result, RefusalCode::ResourceLimit);
    m.bus.set_quota(quota(len + REPLY_RESERVE));
    m.send(&frame).result.unwrap();
    assert_eq!(m.bus.left.bytes, REPLY_RESERVE - 48);
    // Without a doorbell it is the same.
    let next = m.frame(Function::ClockNow, &[]).encode().unwrap();
    m.bus.set_quota(quota(len + REPLY_RESERVE));
    let reply = m.bus.serve(&m.ram, &mut m.tap, None, &next);
    reply.result.unwrap();
    assert_eq!(m.bus.left.bytes, REPLY_RESERVE - 48);

    // A result that is too long for what is left is kept, and the limit too.
    let fill = m.frame(Function::RngFill, &u32_body(4096));
    m.bus.set_quota(quota(2000));
    refused(m.send(&fill).result, RefusalCode::ResourceLimit);
    m.bus.set_quota(Quota::default());
    let whole = m.send(&fill);
    assert!(whole.is_repeated);
    assert_eq!(whole.result.unwrap().len(), 4096);
}

#[test]
fn replies_fit_into_the_page_of_the_guest_or_nothing_is_lost() {
    const PAGE: usize = 16 << 10;
    let mut m = Machine::worker();
    let console = Console::default();
    m.bus.insert(console.clone()).unwrap();
    m.attach(Device::Console).unwrap();
    assert!(console.type_in(&vec![b'x'; PAGE]));
    let mut ask = |function, body: &[u8]| {
        let frame = m.frame(function, body).encode().unwrap();
        let len = m.send_bytes(&frame, PAGE) as usize;
        assert!(len <= PAGE, "{len}");
        Reply::decode(&m.ram.peek(BUFFER, len)).unwrap().result
    };
    for expected in [PAGE - HEADER_LEN, HEADER_LEN, 0] {
        let read = ask(Function::ConsoleRead, &u32_body(PAGE as u32)).unwrap();
        assert_eq!(read.len(), expected);
    }
    let sectors = |count| Writer::new().u64(0).u32(count).finish();
    let read = ask(Function::DiskRead, &sectors(31)).unwrap();
    assert_eq!(read.len(), 31 * 512);
    refused(
        ask(Function::DiskRead, &sectors(32)),
        RefusalCode::ResourceLimit,
    );
}

#[test]
fn a_device_that_was_replaced_does_not_repeat_what_the_old_one_said() {
    let mut m = Machine::worker();
    let attach = m.frame_for(Device::Console, Function::Attach, None, &[]);
    m.send(&attach).result.unwrap();
    // Control: it does so as long as the device is there.
    assert!(m.send(&attach).result.is_ok());
    m.bus.insert(Console::default()).unwrap();
    refused(m.send(&attach).result, RefusalCode::Disconnected);
    refused(
        m.call(Function::ConsoleWrite, b"x"),
        RefusalCode::Disconnected,
    );
    m.attach(Device::Console).unwrap();
    m.call(Function::ConsoleWrite, b"x").unwrap();
}

#[test]
fn contents_that_could_not_be_read_again_are_not_stored() {
    let m = Machine::worker();
    let mut contents = vec![7; crate::blobs::MAX_BLOB as usize];
    let blob = m.shelf.store().put(&contents, MediaType::text()).unwrap();
    assert!(m.shelf.store().get(&blob).unwrap() == contents);
    contents.push(7);
    assert!(m.shelf.store().put(&contents, MediaType::text()).is_err());
    assert!(m.shelf.put(&contents, MediaType::text()).is_err());
}

#[test]
fn assigning_the_same_execution_again_does_not_make_it_forget() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    let send = m.frame(Function::IpcSend, b"once");
    m.send(&send).result.unwrap();
    let same = m.bus.identity().clone();
    m.bus.rebind(same.clone()).unwrap();
    // It is still attached, and the call is known.
    assert!(m.send(&send).is_repeated);
    m.call(Function::IpcSend, b"next").unwrap();
    refused(m.send(&send).result, RefusalCode::SequenceConflict);
    let received: Vec<_> = std::iter::from_fn(|| ipc.receive()).collect();
    assert_eq!(received, [b"once", b"next"]);

    // Control: another execution starts anew.
    let mut other = same;
    other.branch = other.branch.resume();
    m.bus.rebind(other).unwrap();
    refused(m.call(Function::IpcSend, b"x"), RefusalCode::Disconnected);
}

#[test]
fn nothing_is_done_that_the_log_has_no_room_for() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    m.tap = VirtioTap::new(ivm_proto::VmId::new("vm").unwrap(), 4);
    let send = m.frame(Function::IpcSend, b"x").encode().unwrap();
    while m.tap.room() > 0 {
        m.tap.record(TapEventKind::Lifecycle, Vec::new()).unwrap();
    }
    let reply = m.bus.serve(&m.ram, &mut m.tap, None, &send);
    refused(reply.result, RefusalCode::ResourceLimit);
    assert_eq!(ipc.receive(), None);
    // Control: the same frame is served once there is room, and that is logged.
    m.tap.drain();
    let reply = m.bus.serve(&m.ram, &mut m.tap, None, &send);
    assert!(!reply.is_repeated);
    reply.result.unwrap();
    assert_eq!(ipc.receive().as_deref(), Some(&b"x"[..]));
    let logged = m.tap.drain();
    assert_eq!(logged.last().unwrap().kind, TapEventKind::Lifecycle);
}

#[test]
fn attaching_twice_loses_no_messages() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    assert!(ipc.send(b"to the guest"));
    m.call(Function::IpcSend, b"to the host").unwrap();
    m.attach(Device::Ipc).unwrap();
    assert_eq!(ipc.receive().as_deref(), Some(&b"to the host"[..]));
    let received = m.call(Function::IpcReceive, &[]).unwrap();
    assert_eq!(received, b"\x01to the guest");
}

#[test]
fn what_the_host_sent_before_the_guest_attached_is_delivered() {
    let mut m = Machine::worker();
    let (ipc, console) = (Ipc::default(), Console::default());
    m.bus.insert(ipc.clone()).unwrap();
    m.bus.insert(console.clone()).unwrap();
    assert!(ipc.send(b"early") && console.type_in(b"early"));
    // Nobody gets it without attaching.
    refused(m.call(Function::IpcReceive, &[]), RefusalCode::Disconnected);
    m.attach(Device::Ipc).unwrap();
    m.attach(Device::Console).unwrap();
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), b"\x01early");
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);
    let read = m.call(Function::ConsoleRead, &u32_body(9)).unwrap();
    assert_eq!(read, b"early");

    // Another execution gets nothing that was meant for the last one, but all that came since.
    assert!(ipc.send(b"old") && console.type_in(b"old"));
    let copy = m.bus.identity().branch.fork();
    m.bus.assume(identity(copy));
    assert!(ipc.send(b"new") && console.type_in(b"new"));
    m.attach(Device::Ipc).unwrap();
    m.attach(Device::Console).unwrap();
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), b"\x01new");
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);
    let read = m.call(Function::ConsoleRead, &u32_body(9)).unwrap();
    assert_eq!(read, b"new");
}

#[test]
fn a_branch_calls_no_irreversible_tool_unless_somebody_holds_it() {
    use std::cell::Cell;
    use std::rc::Rc;
    let mut m = Machine::worker();
    let made = Rc::new(Cell::new(0));
    for (name, reversibility) in [
        ("delete", Reversibility::Irreversible),
        ("echo", Reversibility::Reversible),
    ] {
        let made = Rc::clone(&made);
        let policy = Policy {
            reversibility,
            cost_micro_usd: 10,
        };
        m.wag.register(name, policy, move |_| {
            made.set(made.get() + 1);
            Ok(Vec::new())
        });
    }
    let call = |m: &mut Machine, tool: &str| {
        let body = tool_call("text/plain", b"hi");
        let mut frame = m.frame_for(
            Device::Capability,
            Function::CapabilityCall,
            Some(tool),
            &body,
        );
        frame.reversibility = EffectClass::Irreversible;
        m.send(&frame).result
    };
    let spent = |m: &Machine| m.ledger.status("vm").unwrap().spent_micro_usd;
    // Control: the original may do it.
    call(&mut m, "delete").unwrap();
    assert_eq!((made.get(), spent(&m)), (1, 10));

    let root = m.bus.identity().branch.clone();
    for branch in [root.fork(), root.rewind()] {
        m.bus.assume(identity(branch));
        refused(call(&mut m, "delete"), RefusalCode::UncommittedBranch);
        assert_eq!((made.get(), spent(&m)), (1, 10));
    }
    // What can be undone is fine.
    call(&mut m, "echo").unwrap();
    assert_eq!((made.get(), spent(&m)), (2, 20));

    // The same goes for the original once its rights are gone.
    m.bus.assume(identity(root));
    call(&mut m, "delete").unwrap();
    m.bus.revoke();
    refused(call(&mut m, "delete"), RefusalCode::UncommittedBranch);
    assert_eq!((made.get(), spent(&m)), (3, 30));

    // With somebody to hold it, it is charged for, and not made.
    let held = Rc::new(Cell::new(0));
    let count = Rc::clone(&held);
    m.wag.hold_irreversible(move |_| {
        count.set(count.get() + 1);
        Ok(())
    });
    refused(call(&mut m, "delete"), RefusalCode::UncommittedBranch);
    assert_eq!((made.get(), held.get(), spent(&m)), (3, 1, 40));
}

/// A machine that may connect to `address`, and the network attached.
fn with_peer(address: std::net::SocketAddr) -> Machine {
    let mut m = Machine::bare(VmRole::Management);
    let destination = Destination {
        address: address.into(),
        cost_micro_usd: 1,
        media: MediaPolicy::default(),
    };
    let network = Network::new(
        m.ledger.clone(),
        "vm",
        BTreeMap::from([("peer".into(), destination)]),
        Vec::new(),
        m.shelf.clone(),
    );
    m.bus.insert(network).unwrap();
    m.attach(Device::Network).unwrap();
    m
}

#[test]
fn a_branch_cannot_even_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut m = with_peer(listener.local_addr().unwrap());
    let connect = Writer::new().text("peer").finish();
    let root = m.bus.identity().branch.clone();
    m.bus.assume(identity(root.fork()));
    m.attach(Device::Network).unwrap();
    refused(
        m.call(Function::NetworkConnect, &connect),
        RefusalCode::UncommittedBranch,
    );
    assert!(listener.accept().is_err(), "nobody has connected");
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 0);
    // Control: the original can.
    m.bus.assume(identity(root));
    m.attach(Device::Network).unwrap();
    m.call(Function::NetworkConnect, &connect).unwrap();
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 1);
}

#[test]
fn a_peer_that_takes_a_little_at_a_time_does_not_keep_the_guest_stopped() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut m = with_peer(listener.local_addr().unwrap());
    let (done, is_done) = mpsc::channel::<()>();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0; 4096];
        // Always sooner than any timeout of the socket.
        let pause = Duration::from_millis(20);
        while is_done.recv_timeout(pause) == Err(mpsc::RecvTimeoutError::Timeout) {
            let _ = stream.read(&mut buffer);
        }
    });
    let connect = Writer::new().text("peer").finish();
    let id = m.call(Function::NetworkConnect, &connect).unwrap();
    let id = u32::from_le_bytes(id.try_into().unwrap());
    // Control: what fits is sent.
    m.call(Function::NetworkSend, &send(id, "text/plain", b"short"))
        .unwrap();
    let long = m.put(&vec![b'x'; crate::blobs::MAX_BLOB as usize], "text/plain");
    let to = Writer::new().u32(id).text("text/plain").u8(0);
    let start = Instant::now();
    refused(
        m.call(Function::NetworkSend, &long.write(to).finish()),
        RefusalCode::OutcomeUnknown,
    );
    let took = start.elapsed();
    done.send(()).unwrap();
    peer.join().unwrap();
    assert!(took < Duration::from_secs(10), "{took:?}");
    // Part of it was sent, so there is no going on.
    refused(
        m.call(Function::NetworkSend, &send(id, "text/plain", b"x")),
        RefusalCode::NotFound,
    );
}

#[test]
fn a_repeated_reply_is_about_the_epoch_it_was_given_in() {
    let mut m = Machine::worker();
    let look = m.frame(Function::StateGet, &[]);
    let first = m.send(&look);
    assert_eq!((first.epoch, first.is_repeated), (Epoch(1), false));
    m.gate.advance_epoch().unwrap();
    let again = m.send(&look);
    assert_eq!((again.epoch, again.is_repeated), (Epoch(1), true));
    assert_eq!(again.result.unwrap()[..8], 1u64.to_le_bytes());
    // Without the quota to repeat it, the refusal is about the current one.
    let quota = |bytes| Quota { calls: 9, bytes };
    let len = look.encode().unwrap().len() as u64;
    m.bus.set_quota(quota(len + REPLY_RESERVE - 1));
    let refusal = m.send(&look);
    assert_eq!(refusal.epoch, Epoch(2));
    assert_eq!(refusal.result.unwrap_err().current_epoch, Some(Epoch(2)));
    m.bus.set_quota(Quota::default());
    // Control: who asks anew learns of the current one.
    let look = m.frame(Function::StateGet, &[]);
    let now = m.send(&look);
    assert_eq!((now.epoch, now.is_repeated), (Epoch(2), false));
    assert_eq!(now.result.unwrap()[..8], 2u64.to_le_bytes());
}

#[test]
fn a_reconnect_before_an_execution_costs_it_no_message() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    let plug = m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    assert!(ipc.send(b"for the last one"));
    plug.pull();
    plug.reconnect();
    let copy = m.bus.identity().branch.fork();
    m.bus.assume(identity(copy));
    assert!(ipc.send(b"for this one"));
    m.attach(Device::Ipc).unwrap();
    let received = m.call(Function::IpcReceive, &[]).unwrap();
    assert_eq!(received, b"\x01for this one");
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);
    // Control: a plug that is still pulled stays so.
    plug.pull();
    let copy = m.bus.identity().branch.fork();
    m.bus.assume(identity(copy));
    refused(m.attach(Device::Ipc), RefusalCode::Disconnected);
}

#[test]
fn what_the_host_sends_after_a_reconnect_waits_for_the_guest() {
    let mut m = Machine::worker();
    let (ipc, console) = (Ipc::default(), Console::default());
    let plugs = [
        m.bus.insert(ipc.clone()).unwrap(),
        m.bus.insert(console.clone()).unwrap(),
    ];
    m.attach(Device::Ipc).unwrap();
    m.attach(Device::Console).unwrap();
    m.call(Function::IpcSend, b"old").unwrap();
    plugs.iter().for_each(Plug::pull);
    // That is still of the last session.
    assert!(ipc.send(b"old") && console.type_in(b"old"));
    plugs.iter().for_each(Plug::reconnect);
    assert_eq!(ipc.receive(), None);
    assert!(ipc.send(b"new") && console.type_in(b"new"));
    // To reconnect what is connected does nothing.
    plugs.iter().for_each(Plug::reconnect);
    refused(m.call(Function::IpcReceive, &[]), RefusalCode::Disconnected);
    m.attach(Device::Ipc).unwrap();
    m.attach(Device::Console).unwrap();
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), b"\x01new");
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);
    let read = m.call(Function::ConsoleRead, &u32_body(9)).unwrap();
    assert_eq!(read, b"new");
}

/// The epoch changes right before the device looks at the state, or right after.
struct Overtaken {
    view: crate::gate::StateView,
    before: bool,
}

impl BusDevice for Overtaken {
    fn device(&self) -> Device {
        Device::State
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        if self.before {
            self.view.0.advance_epoch()?;
        }
        let state = self.view.call(function, body, context);
        if !self.before {
            self.view.0.advance_epoch()?;
        }
        state
    }
}

#[test]
fn a_reply_names_the_epoch_that_its_body_is_about() {
    for (before, expected) in [(false, Epoch(1)), (true, Epoch(2))] {
        let mut m = Machine::worker();
        let view = crate::gate::StateView(m.gate.clone());
        m.bus.insert(Overtaken { view, before }).unwrap();
        let look = m.frame(Function::StateGet, &[]);
        for is_repeated in [false, true] {
            let reply = m.send(&look);
            assert_eq!((reply.epoch, reply.is_repeated), (expected, is_repeated));
            assert_eq!(reply.result.unwrap()[..8], expected.0.to_le_bytes());
        }
        assert_eq!(m.gate.state().epoch, Epoch(2));
    }
}

#[test]
fn a_list_of_tools_that_no_guest_could_receive_is_refused() {
    let policy = Policy {
        reversibility: Reversibility::Reversible,
        cost_micro_usd: 1,
    };
    let mut m = Machine::worker();
    let name = |n: usize| format!("{n:0100}");
    (0..100).for_each(|n| m.wag.register(name(n), policy, |_| Ok(Vec::new())));
    // Control: a long one is complete, also if the first buffer is too short for it.
    let list = m.frame(Function::CapabilityList, &[]);
    let bytes = list.encode().unwrap();
    assert!(m.send_bytes(&bytes, HEADER_LEN) > HEADER_LEN as u64);
    let tools = m.send(&list).result.unwrap();
    assert!(tools.len() <= MAX_GUEST_RESULT);
    assert_eq!(tools[..2], 100u16.to_le_bytes());
    (100..200).for_each(|n| m.wag.register(name(n), policy, |_| Ok(Vec::new())));
    refused(
        m.call(Function::CapabilityList, &[]),
        RefusalCode::ResourceLimit,
    );
    // Each of them can still be asked for.
    let one = Writer::new().text(&name(150)).finish();
    refused(
        m.call(Function::CapabilityCheck, &one),
        RefusalCode::ScopeDenied,
    );
}

#[test]
fn the_plug_of_a_device_that_was_replaced_ends_no_session() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    let old = m.bus.insert(ipc.clone()).unwrap();
    // It has the same mailboxes as the first one.
    let new = m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    assert!(ipc.send(b"for this session"));
    old.pull();
    old.reconnect();
    let received = m.call(Function::IpcReceive, &[]).unwrap();
    assert_eq!(received, b"\x01for this session");
    // Control: its own plug does.
    assert!(ipc.send(b"lost"));
    new.pull();
    new.reconnect();
    refused(m.call(Function::IpcReceive, &[]), RefusalCode::Disconnected);
    m.attach(Device::Ipc).unwrap();
    assert_eq!(m.call(Function::IpcReceive, &[]).unwrap(), [0]);
}

#[test]
fn an_identity_of_another_task_does_not_fence_the_gate() {
    let mut m = Machine::worker();
    let own = m.bus.identity().clone();
    let foreign = ExecutionIdentity {
        task: ivm_proto::TaskId::new("other").unwrap(),
        epoch: Epoch(2),
        ..own.clone()
    };
    let head = m.gate.head();
    let failed = m.bus.rebind(foreign);
    assert!(matches!(failed, Err(crate::gate::GateError::OtherTask(_))));
    assert_eq!(m.gate.state().epoch, Epoch(1));
    assert_eq!((m.gate.head(), m.bus.identity()), (head, &own));
    m.call(Function::ConsoleWrite, b"x").unwrap();
    // Control: one of the task does.
    let next = ExecutionIdentity {
        epoch: Epoch(2),
        ..own
    };
    m.bus.rebind(next).unwrap();
    assert_eq!(m.gate.state().epoch, Epoch(2));
}

/// Another gate than that of the bus of `m`, and a candidate of `m` for it.
fn other_gate(
    m: &mut Machine,
    file: &str,
    task: &str,
    epoch: Epoch,
) -> (DoneGate, crate::gate::Candidate) {
    let task = ivm_proto::TaskId::new(task).unwrap();
    let purpose = crate::gate::Purpose {
        task: task.clone(),
        ..m.gate.state().purpose
    };
    let (path, store) = (m.dir.path().join(file), m.shelf.store().clone());
    let gate = DoneGate::create_at(&path, sealer(), store, purpose, epoch).unwrap();
    let candidate = crate::gate::Candidate {
        task,
        attempt: m.bus.identity().branch.execution().clone(),
        epoch,
        artifact: m.put(b"done", "text/plain"),
        claims: m.put(b"it works", "text/plain"),
    };
    (gate, candidate)
}

#[test]
fn a_view_of_another_task_takes_no_requests() {
    use crate::gate::VerificationView;
    let mut m = Machine::worker();
    for (file, task, epoch, expected) in [
        ("b", "other", Epoch(1), Some(RefusalCode::IdentityMismatch)),
        ("c", "task", Epoch(2), Some(RefusalCode::StaleEpoch)),
        // Control: another gate of the same task, in the same epoch.
        ("d", "task", Epoch(1), None),
    ] {
        let (gate, candidate) = other_gate(&mut m, file, task, epoch);
        let (ticket, _) = gate.submit(&candidate).unwrap();
        m.bus.insert(VerificationView(gate.clone())).unwrap();
        let answer = m.call(Function::VerificationRequest, &ticket.0);
        assert_eq!(answer.err().map(|r| r.refusal_code), expected, "{file}");
        assert_eq!(gate.wanted().is_empty(), expected.is_some(), "{file}");
        let status = m.call(Function::VerificationStatus, &ticket.0);
        assert_eq!(status.is_err(), task == "other", "{file}");
    }
}

#[test]
fn a_port_to_a_later_gate_takes_nothing_from_an_earlier_epoch() {
    use crate::gate::GatePort;
    let mut m = Machine::worker();
    let (later, candidate) = other_gate(&mut m, "later", "task", Epoch(2));
    let port = GatePort::submitting(later.clone(), m.shelf.clone());
    m.bus.insert(port).unwrap();
    // The frame and the candidate agree with the gate, and only the machine does not.
    m.epoch = Epoch(2);
    let (ticket, submit) = (candidate.ticket(), candidate.encode());
    refused(
        m.call(Function::DoneGateSubmit, &submit),
        RefusalCode::StaleEpoch,
    );
    assert!(later.candidates().is_empty());
    later.submit(&candidate).unwrap();
    refused(
        m.call(Function::DoneGateSubmit, &submit),
        RefusalCode::StaleEpoch,
    );
    refused(
        m.call(Function::DoneGateCommit, &ticket.0),
        RefusalCode::StaleEpoch,
    );
    // Control: another gate in the epoch of the machine takes the same.
    m.epoch = Epoch(1);
    let (equal, candidate) = other_gate(&mut m, "equal", "task", Epoch(1));
    let port = GatePort::submitting(equal.clone(), m.shelf.clone());
    m.bus.insert(port).unwrap();
    m.call(Function::DoneGateSubmit, &candidate.encode())
        .unwrap();
    assert_eq!(equal.candidates().len(), 1);
}

#[test]
fn a_port_to_another_gate_does_not_get_around_the_gate_of_the_bus() {
    use crate::gate::GatePort;
    type Change = fn(&DoneGate);
    let changes: [(Change, Option<RefusalCode>); 3] = [
        (
            |gate| gate.stop("enough").unwrap(),
            Some(RefusalCode::KillSwitchEngaged),
        ),
        (
            |gate| {
                gate.advance_epoch().unwrap();
            },
            Some(RefusalCode::StaleEpoch),
        ),
        // Control: if nothing has happened, the other gate takes the same.
        (|_| (), None),
    ];
    for (change, expected) in changes {
        let mut m = Machine::worker();
        let (other, candidate) = other_gate(&mut m, "other", "task", Epoch(1));
        let port = GatePort::submitting(other.clone(), m.shelf.clone());
        m.bus.insert(port).unwrap();
        change(&m.gate);
        let submitted = m.call(Function::DoneGateSubmit, &candidate.encode());
        assert_eq!(submitted.err().map(|r| r.refusal_code), expected);
        assert_eq!(other.candidates().is_empty(), expected.is_some());
        // Nobody has judged it, which only a port that gets as far as the gate finds out.
        let committed = m.call(Function::DoneGateCommit, &candidate.ticket().0);
        let expected = expected.unwrap_or(RefusalCode::NotVerified);
        refused(committed, expected);
    }
}

#[test]
fn a_view_of_another_task_shows_nothing_of_it() {
    use crate::gate::{PurposeView, StateView};
    let mut m = Machine::worker();
    for (file, task) in [("b", "other"), ("c", "task")] {
        let (gate, _) = other_gate(&mut m, file, task, Epoch(1));
        m.bus.insert(PurposeView(gate.clone())).unwrap();
        m.bus.insert(StateView(gate.clone())).unwrap();
        let purpose = m.call(Function::PurposeGet, &[]);
        let state = m.call(Function::StateGet, &[]);
        if task == "other" {
            refused(purpose, RefusalCode::IdentityMismatch);
            refused(state, RefusalCode::IdentityMismatch);
        } else {
            // Control: that of another gate of the same task is shown.
            assert_eq!(purpose.unwrap()[..32], gate.state().purpose.id().0);
            assert_eq!(state.unwrap()[16..48], gate.head().hash.0);
        }
    }
}

#[test]
fn a_view_of_a_stopped_task_takes_no_requests() {
    use crate::gate::VerificationView;
    let mut m = Machine::worker();
    let (gate, candidate) = other_gate(&mut m, "other", "task", Epoch(1));
    let (ticket, _) = gate.submit(&candidate).unwrap();
    m.bus.insert(VerificationView(gate.clone())).unwrap();
    // Only this gate is stopped, and not that of the bus.
    gate.stop("enough").unwrap();
    let head = gate.head();
    refused(
        m.call(Function::VerificationRequest, &ticket.0),
        RefusalCode::KillSwitchEngaged,
    );
    refused(
        gate.request_verdict(&ticket),
        RefusalCode::KillSwitchEngaged,
    );
    assert_eq!(gate.head(), head, "nothing was written");
    // To look is still permitted.
    m.call(Function::VerificationStatus, &ticket.0).unwrap();
    // Control: after a release, the same request is taken.
    gate.release().unwrap();
    m.call(Function::VerificationRequest, &ticket.0).unwrap();
    assert_eq!(gate.wanted(), [ticket]);
}

#[test]
fn a_verdict_is_reported_with_the_epoch_of_its_gate() {
    use crate::gate::VerificationView;
    let mut m = Machine::worker();
    for (file, epoch) in [("later", Epoch(2)), ("equal", Epoch(1))] {
        let (gate, candidate) = other_gate(&mut m, file, "task", epoch);
        let (ticket, _) = gate.submit(&candidate).unwrap();
        m.bus.insert(VerificationView(gate)).unwrap();
        let look = m.frame(Function::VerificationStatus, &ticket.0);
        let reply = m.send(&look);
        assert_eq!(reply.epoch, epoch, "{file}");
        assert_eq!(reply.result.unwrap()[0], ivm_proto::Verdict::NotRun.code());
        // Also if it does not know the ticket.
        let look = m.frame(Function::VerificationStatus, &[7; 32]);
        let reply = m.send(&look);
        assert_eq!(reply.epoch, epoch, "{file}");
        refused(reply.result, RefusalCode::NotFound);
    }
}

#[test]
fn nothing_is_stored_if_there_is_no_quota_for_the_longest_reference() {
    let mut m = Machine::worker();
    let from = WRITABLE + 0x20_0000;
    m.ram.poke(from, b"contents");
    // The longest type that there can be.
    let media = format!("{}/{}", "a".repeat(127), "b".repeat(127));
    assert_eq!(media.len(), MAX_MEDIA_TYPE);
    let put = Writer::new().u64(from).u64(8).text(&media).finish();
    let put = m.frame(Function::BlobPut, &put);
    let len = put.encode().unwrap().len() as u64;
    let quota = |bytes| Quota { calls: 9, bytes };
    m.tap.drain();
    for bytes in [len + 288, len + REPLY_RESERVE - 1] {
        m.bus.set_quota(quota(bytes));
        refused(m.send(&put).result, RefusalCode::ResourceLimit);
        assert!(m.shelf.entries().is_empty());
    }
    // Control: with just enough, it is done, and logged as such.
    m.bus.set_quota(quota(len + REPLY_RESERVE));
    let reply = m.send(&put);
    assert!(!reply.is_repeated);
    let body = reply.result.unwrap();
    assert_eq!((HEADER_LEN + body.len()) as u64, REPLY_RESERVE);
    assert_eq!(m.bus.left.bytes, 0);
    assert_eq!(m.shelf.entries().len(), 1);
    let kinds: Vec<_> = m.tap.drain().iter().map(|e| e.kind).collect();
    let denied = TapEventKind::Denied;
    assert_eq!(kinds, [denied, denied, TapEventKind::Lifecycle]);
}

#[test]
fn the_plug_of_a_bus_that_is_gone_ends_no_session() {
    let mut first = Machine::worker();
    let ipc = Ipc::default();
    let old = first.bus.insert(ipc.clone()).unwrap();
    // Control: as long as the bus is there, its plug does.
    assert!(ipc.send(b"lost"));
    old.pull();
    old.reconnect();
    first.attach(Device::Ipc).unwrap();
    assert_eq!(first.call(Function::IpcReceive, &[]).unwrap(), [0]);
    drop(first);

    let mut second = Machine::worker();
    second.bus.insert(ipc.clone()).unwrap();
    second.attach(Device::Ipc).unwrap();
    assert!(ipc.send(b"for this bus"));
    old.pull();
    old.reconnect();
    let received = second.call(Function::IpcReceive, &[]).unwrap();
    assert_eq!(received, b"\x01for this bus");
}

#[test]
fn a_refusal_is_charged_for_as_it_is_sent() {
    for (reason, marks) in [("enough", 0), ("\u{3}enough", 17)] {
        let mut m = Machine::worker();
        m.gate.stop(reason).unwrap();
        let frame = m.frame(Function::ConsoleWrite, b"x");
        let bytes = frame.encode().unwrap();
        m.bus.set_quota(Quota {
            calls: 9,
            bytes: 10_000,
        });
        let sent = m.send_bytes(&bytes, CAPACITY);
        assert_eq!(sent, (HEADER_LEN + 8 + marks + reason.len()) as u64);
        assert_eq!(m.bus.left.bytes, 10_000 - bytes.len() as u64 - sent);
        let reply = Reply::decode(&m.ram.peek(BUFFER, sent as usize)).unwrap();
        assert_eq!(reply.result.unwrap_err().failed_invariant, reason);
    }
}

#[test]
fn a_machine_on_another_execution_gets_nothing_until_the_host_assigns_one() {
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    let sent = m.frame(Function::IpcSend, b"before");
    m.send(&sent).result.unwrap();
    m.bus.check_active().unwrap();
    let own = m.bus.identity().clone();

    m.bus.supersede();
    assert!(!m.bus.identity().branch.may_commit());
    refused(m.bus.check_active(), RefusalCode::IdentityMismatch);
    // Neither the last reply, nor anything new, nor even a look.
    refused(m.send(&sent).result, RefusalCode::IdentityMismatch);
    for function in [Function::IpcSend, Function::StateGet] {
        refused(m.call(function, &[]), RefusalCode::IdentityMismatch);
    }
    assert_eq!(ipc.receive(), None);

    // Control: once it has one, it starts anew, also if that is the same.
    m.bus.rebind(own).unwrap();
    m.bus.check_active().unwrap();
    refused(m.call(Function::IpcSend, b"x"), RefusalCode::Disconnected);
    m.attach(Device::Ipc).unwrap();
    m.call(Function::IpcSend, b"after").unwrap();
    assert_eq!(ipc.receive().as_deref(), Some(&b"after"[..]));
}

#[test]
fn only_a_machine_of_the_current_epoch_of_a_running_task_is_active() {
    let mut m = Machine::worker();
    m.bus.check_active().unwrap();
    m.gate.stop("enough").unwrap();
    refused(m.bus.check_active(), RefusalCode::KillSwitchEngaged);
    m.gate.release().unwrap();
    m.bus.check_active().unwrap();
    m.gate.advance_epoch().unwrap();
    refused(m.bus.check_active(), RefusalCode::StaleEpoch);
    let mut own = m.bus.identity().clone();
    own.epoch = Epoch(2);
    m.bus.rebind(own.clone()).unwrap();
    m.bus.check_active().unwrap();
    own.task = ivm_proto::TaskId::new("other").unwrap();
    m.bus.assume(own);
    refused(m.bus.check_active(), RefusalCode::IdentityMismatch);
}

#[test]
fn a_check_of_a_tool_says_what_a_call_of_it_would() {
    let mut m = Machine::worker();
    for (name, reversibility) in [
        ("delete", Reversibility::Irreversible),
        ("echo", Reversibility::Reversible),
    ] {
        let policy = Policy {
            reversibility,
            cost_micro_usd: 1,
        };
        m.wag.register(name, policy, |_| Ok(Vec::new()));
    }
    let check = |m: &mut Machine, name: &str| {
        let name = Writer::new().text(name).finish();
        m.call(Function::CapabilityCheck, &name)
    };
    // Control: the original may use both.
    check(&mut m, "delete").unwrap();
    check(&mut m, "echo").unwrap();
    let branch = m.bus.identity().branch.fork();
    m.bus.assume(identity(branch));
    refused(check(&mut m, "delete"), RefusalCode::UncommittedBranch);
    check(&mut m, "echo").unwrap();
    refused(check(&mut m, "none"), RefusalCode::NotFound);
    // With somebody to hold the call, it is taken.
    m.wag.hold_irreversible(|_| Ok(()));
    check(&mut m, "delete").unwrap();
}

#[test]
fn cancellation_interrupts_idle_receive_and_spares_the_next_run() {
    use std::sync::Once;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut m = with_peer(listener.local_addr().unwrap());
    let call = |m: &mut Machine, function, body: &[u8], is_over: &dyn Fn() -> bool| {
        let frame = m.frame(function, body).encode().unwrap();
        let at = BASE + 0x1000;
        m.ram.poke(at, &frame);
        let words = [at, frame.len() as u64, BUFFER, CAPACITY as u64];
        m.ram.poke(BASE, &words.map(u64::to_le_bytes).concat());
        let args = [CALL, BASE, 0, 0, 0, 0, 0, 0];
        let end = Instant::now() + Duration::from_secs(10);
        let len = m
            .bus
            .hypercall_while(Some(end), is_over, &m.ram, &mut m.tap, None, &args);
        Reply::decode(&m.ram.peek(BUFFER, len as usize))
            .unwrap()
            .result
    };
    let connect = Writer::new().text("peer").finish();
    refused(
        call(&mut m, Function::NetworkConnect, &connect, &|| true),
        RefusalCode::InProgress,
    );
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 0);
    let ledger = m.ledger.clone();
    let charged = || ledger.status("vm").unwrap().spent_micro_usd > 0;
    refused(
        call(&mut m, Function::NetworkConnect, &connect, &charged),
        RefusalCode::ExternalFailure,
    );
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 1);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    listener.set_nonblocking(false).unwrap();
    let id = m.call(Function::NetworkConnect, &connect).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let receive = Writer::new().raw(&id).u32(1).finish();
    let id = u32::from_le_bytes(id.try_into().unwrap());
    let canceled_send = send(id, "text/plain", b"never");
    refused(
        call(&mut m, Function::NetworkSend, &canceled_send, &|| true),
        RefusalCode::InProgress,
    );

    let canceled = AtomicBool::new(false);
    let entered = Once::new();
    let (start, waiting) = mpsc::channel();
    thread::scope(|scope| {
        let flag = &canceled;
        scope.spawn(move || {
            waiting.recv_timeout(Duration::from_secs(2)).unwrap();
            thread::sleep(Duration::from_millis(20));
            flag.store(true, Ordering::Release);
        });
        let before = Instant::now();
        let result = call(&mut m, Function::NetworkReceive, &receive, &|| {
            entered.call_once(|| start.send(()).unwrap());
            canceled.load(Ordering::Acquire)
        });
        let elapsed = before.elapsed();
        refused(result, RefusalCode::InProgress);
        assert!(canceled.load(Ordering::Acquire));
        assert!(elapsed < Duration::from_millis(150), "{elapsed:?}");
    });

    // The same connection still works in a fresh run, including a delayed reply.
    let hello = send(id, "text/plain", b"hello");
    m.call(Function::NetworkSend, &hello).unwrap();
    let mut bytes = [0; 5];
    peer.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"hello");
    let sender = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        peer.write_all(b"x").unwrap();
    });
    let received = call(&mut m, Function::NetworkReceive, &receive, &|| false);
    sender.join().unwrap();
    assert_eq!(received.unwrap(), b"x");
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 2);
}

#[test]
fn no_device_waits_for_longer_than_the_run_lasts() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut m = with_peer(listener.local_addr().unwrap());
    let connect = Writer::new().text("peer").finish();
    let id = m.call(Function::NetworkConnect, &connect).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let receive = Writer::new().raw(&id).u32(9).finish();
    let id = u32::from_le_bytes(id.try_into().unwrap());

    let mut call = |deadline, function, body: &[u8]| {
        let frame = m.frame(function, body).encode().unwrap();
        let at = BASE + 0x1000;
        m.ram.poke(at, &frame);
        let words = [at, frame.len() as u64, BUFFER, CAPACITY as u64];
        m.ram.poke(BASE, &words.map(u64::to_le_bytes).concat());
        let args = [CALL, BASE, 0, 0, 0, 0, 0, 0];
        let start = Instant::now();
        let (ram, tap) = (&m.ram, &mut m.tap);
        let len = m.bus.hypercall_until(deadline, ram, tap, None, &args);
        let reply = Reply::decode(&m.ram.peek(BUFFER, len as usize)).unwrap();
        (reply.result, start.elapsed())
    };
    // Control: without a limit it waits for what may come.
    let (result, whole) = call(None, Function::NetworkReceive, &receive);
    refused(result, RefusalCode::InProgress);
    assert!(whole >= Duration::from_millis(150), "{whole:?}");
    let allowance = Duration::from_millis(10);
    let soon = Instant::now() + allowance;
    let (result, took) = call(Some(soon), Function::NetworkReceive, &receive);
    refused(result, RefusalCode::InProgress);
    assert!(took < whole, "{took:?}");
    // Allow 40 ms for socket timer granularity and host scheduling.
    assert!(took <= allowance + Duration::from_millis(40), "{took:?}");
    // Without any time left, nothing is sent, and the connection stays.
    let over = Some(Instant::now());
    let hello = send(id, "text/plain", b"hello");
    let (result, _) = call(over, Function::NetworkSend, &hello);
    refused(result, RefusalCode::InProgress);
    let (result, _) = call(over, Function::NetworkConnect, &connect);
    refused(result, RefusalCode::InProgress);
    call(None, Function::NetworkSend, &hello).0.unwrap();
    let mut buffer = [0; 5];
    peer.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"hello");
    assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, 1);
}

#[test]
fn an_unwinding_tool_cannot_repeat_its_effect_or_charge() {
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    let mut m = Machine::worker();
    let effects = Rc::new(Cell::new(0));
    let made = effects.clone();
    let policy = Policy {
        reversibility: Reversibility::Irreversible,
        cost_micro_usd: 10,
    };
    m.wag.register("delete", policy, move |_| {
        made.set(made.get() + 1);
        if made.get() == 1 {
            panic!("reply lost after effect");
        }
        Ok(b"done".to_vec())
    });
    let body = tool_call("text/plain", b"item");
    let mut call = m.frame_for(
        Device::Capability,
        Function::CapabilityCall,
        Some("delete"),
        &body,
    );
    call.reversibility = EffectClass::Irreversible;
    let spent = |m: &Machine| m.ledger.status("vm").unwrap().spent_micro_usd;
    assert!(catch_unwind(AssertUnwindSafe(|| m.send(&call))).is_err());
    assert_eq!((effects.get(), spent(&m)), (1, 10));
    let retry = m.send(&call);
    assert!(retry.is_repeated);
    refused(retry.result, RefusalCode::OutcomeUnknown);
    let mut other = call.clone();
    other.payload_bytes = payload(
        Device::Capability,
        Function::CapabilityCall,
        &tool_call("text/plain", b"other"),
    );
    refused(m.send(&other).result, RefusalCode::SequenceConflict);
    assert_eq!((effects.get(), spent(&m)), (1, 10));

    call.call_seq += 1;
    let fresh = m.send(&call);
    assert!(!fresh.is_repeated);
    assert_eq!(&fresh.result.unwrap()[8..], b"done");
    let retry = m.send(&call);
    assert!(retry.is_repeated);
    assert_eq!(&retry.result.unwrap()[8..], b"done");
    assert_eq!((effects.get(), spent(&m)), (2, 20));
}

#[test]
fn failed_reply_write_reports_invalid_and_preserves_the_completed_call() {
    struct RejectWrite<'a>(&'a Ram);
    impl crate::GuestMemory for RejectWrite<'_> {
        fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
            crate::GuestMemory::read(self.0, ipa, buf)
        }
    }
    impl GuestMemoryMut for RejectWrite<'_> {
        fn bus_reply(&self, ipa: u64, len: usize) -> bool {
            self.0.bus_reply(ipa, len)
        }
        fn is_writable(&self, ipa: u64, len: usize) -> bool {
            self.0.is_writable(ipa, len)
        }
        fn write(&self, _: u64, _: &[u8]) -> bool {
            false
        }
    }
    let mut m = Machine::worker();
    let ipc = Ipc::default();
    m.bus.insert(ipc.clone()).unwrap();
    m.attach(Device::Ipc).unwrap();
    let send = m.frame(Function::IpcSend, b"once");
    let frame = send.encode().unwrap();
    let at = BASE + 0x1000;
    let words = [at, frame.len() as u64, BUFFER, CAPACITY as u64];
    m.ram.poke(BASE, &words.map(u64::to_le_bytes).concat());
    m.ram.poke(at, &frame);
    m.ram.poke(BUFFER, &[0x55; HEADER_LEN]);
    let args = [CALL, BASE, 0, 0, 0, 0, 0, 0];
    let result = m
        .bus
        .hypercall(&RejectWrite(&m.ram), &mut m.tap, None, &args);
    assert_eq!(result, INVALID);
    assert_eq!(m.ram.peek(BUFFER, HEADER_LEN), [0x55; HEADER_LEN]);
    let reply = m.send(&send);
    assert!(reply.is_repeated);
    reply.result.unwrap();
    assert_eq!(ipc.receive().as_deref(), Some(&b"once"[..]));
    assert_eq!(ipc.receive(), None);
}

#[test]
fn dns_ttl_rotates_real_connections_and_charges_once_each() {
    use crate::io::EndpointAddress;
    use std::sync::{Arc, atomic::AtomicUsize};
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = first.local_addr().unwrap().port();
    let second = TcpListener::bind(("::1", port)).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut m = Machine::bare(VmRole::Management);
    let destination = Destination {
        address: EndpointAddress::Dns {
            host: "peer.example".into(),
            port,
            ttl: Duration::from_millis(300),
            allow_local: true,
        },
        cost_micro_usd: 1,
        media: MediaPolicy::default(),
    };
    let n = calls.clone();
    let network = Network::new(
        m.ledger.clone(),
        "vm",
        [("peer".into(), destination)].into(),
        Vec::new(),
        m.shelf.clone(),
    )
    .with_resolver(move |name| {
        assert_eq!(name, "peer.example");
        let ip = match n.fetch_add(1, Ordering::Relaxed) {
            0 => "127.0.0.1",
            _ => "::1",
        };
        Ok(vec![ip.parse().unwrap()])
    })
    .polling();
    m.bus.insert(network).unwrap();
    m.attach(Device::Network).unwrap();
    let connect = Writer::new().text("peer").finish();
    for (i, listener) in [&first, &first, &second].into_iter().enumerate() {
        if i == 2 {
            thread::sleep(Duration::from_millis(310));
        }
        listener.set_nonblocking(true).unwrap();
        let start = Instant::now();
        let id = loop {
            assert!(start.elapsed() < Duration::from_secs(2));
            match m.call(Function::NetworkConnect, &connect) {
                Ok(id) => break id,
                Err(e) => assert_eq!(e.refusal_code, RefusalCode::InProgress),
            }
            thread::sleep(Duration::from_millis(1));
        };
        let (mut peer, _) = listener.accept().unwrap();
        let expected = b'x' + i as u8;
        peer.write_all(&[expected]).unwrap();
        let read = Writer::new().raw(&id).u32(1).finish();
        loop {
            assert!(start.elapsed() < Duration::from_secs(2));
            match m.call(Function::NetworkReceive, &read) {
                Ok(bytes) => {
                    assert_eq!(bytes, [expected]);
                    break;
                }
                Err(e) => assert_eq!(e.refusal_code, RefusalCode::InProgress),
            }
        }
        assert_eq!(calls.load(Ordering::Relaxed), if i == 2 { 2 } else { 1 });
        assert_eq!(m.ledger.status("vm").unwrap().spent_micro_usd, i as u64 + 1);
        m.call(Function::NetworkClose, &id).unwrap();
    }
}
