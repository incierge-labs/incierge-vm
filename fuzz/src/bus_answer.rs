// SPDX-License-Identifier: Apache-2.0
//! Any frame, given to a bus with real devices behind it.

use std::cell::RefCell;
use std::sync::Arc;

use ivm_devices::blobs::Blobs;
use ivm_devices::bus::{Bus, CALL, Quota};
use ivm_devices::gate::{
    BudgetView, Capabilities, Checkpoints, DoneGate, EvidenceLog, GatePort, Purpose, PurposeView, StateView,
    VerificationView,
};
use ivm_devices::io::{Clock, Console, Ipc, Rng};
use ivm_devices::{
    BlobStore, GuestMemory, GuestMemoryMut, Policy, Secret, Shelf, VirtioTap, VirtioWag, VmRole, is_exposed,
};
use ivm_proto::bus::{Call, Function, Reply, frame};
use ivm_proto::{
    AgentId, BranchIdentity, CapabilityId, Epoch, ExecutionIdentity, IntentFrame, MediaType, Reversibility, Seal,
    SealError, Sealer, Sha256Digest, TaskId, VmId, WagGrant, WagLedger, verify_tap_events,
};
use tempfile::TempDir;

use crate::Input;

/// The real keys are in the Secure Enclave, and take too long.
struct Keyed;

impl Sealer for Keyed {
    fn seal(&self, domain: &[u8], digest: &Sha256Digest) -> Result<Seal, SealError> {
        Ok(Seal(Sha256Digest::of(&[&b"key"[..], domain, &digest.0].concat()).0.to_vec()))
    }

    fn check(&self, domain: &[u8], digest: &Sha256Digest, seal: &Seal) -> Result<(), SealError> {
        match self.seal(domain, digest)? == *seal {
            true => Ok(()),
            false => Err(SealError::Broken("it is another one".into())),
        }
    }
}

const RAM: u64 = 0x1_0000;
const REPLY: u64 = 0x100_0000;
const PAGE: usize = 0x4000;

/// Frames at [`RAM`], which the guest can write to, and a page for replies.
struct Ram {
    bytes: Vec<u8>,
    replies: RefCell<Vec<u8>>,
}

impl GuestMemory for Ram {
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
        let at = ipa.checked_sub(RAM).and_then(|at| usize::try_from(at).ok());
        let source = at.and_then(|at| self.bytes.get(at..)?.get(..buf.len()));
        source.map(|s| buf.copy_from_slice(s)).is_some()
    }
}

impl GuestMemoryMut for Ram {
    fn bus_reply(&self, ipa: u64, len: usize) -> bool {
        ipa == REPLY && len <= PAGE
    }

    fn is_writable(&self, ipa: u64, len: usize) -> bool {
        self.bus_reply(ipa, len)
    }

    fn write(&self, ipa: u64, data: &[u8]) -> bool {
        let is_there = self.is_writable(ipa, data.len());
        if is_there {
            self.replies.borrow_mut()[..data.len()].copy_from_slice(data);
        }
        is_there
    }
}

struct Machine {
    bus: Bus,
    tap: VirtioTap,
    wag: VirtioWag,
    ledger: WagLedger,
    identity: ExecutionIdentity,
    gate: DoneGate,
    used: u32,
    _dir: TempDir,
}

/// The secret of the host while a machine is given `data`. No input has its own secret in it, so
/// if that gets to the guest, the host has disclosed it. One that is always the same could also
/// be what the guest has said itself, and a refusal repeats some of that.
fn secret_for(data: &[u8]) -> Secret {
    let digest = Sha256Digest::of(&[&b"the secret of the host for "[..], data].concat());
    Secret::new(format!("sk-{digest}")).unwrap()
}

/// With one tool, which knows the `secret`.
fn wag(ledger: &WagLedger, secret: Secret) -> VirtioWag {
    let mut wag = VirtioWag::new(ledger.clone(), "vm");
    let policy = Policy { reversibility: Reversibility::Reversible, cost_micro_usd: 1 };
    // It gives away what it knows, which must not get to the guest.
    let echo = |body: &[u8], secret: &[u8]| Ok([body, secret].concat());
    wag.register_with_secret("echo", policy, secret, echo);
    wag
}

fn machine() -> Machine {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::open(dir.path().join("blobs")).unwrap();
    let text = |t: &str| store.put(t.as_bytes(), MediaType::text()).unwrap();
    let purpose = Purpose { task: TaskId::new("task").unwrap(), objective: text("o"), constraints: text("c") };
    let gate = DoneGate::create(&dir.path().join("gate"), Arc::new(Keyed), store.clone(), purpose).unwrap();
    let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
    let grant = WagGrant {
        jti: "vm".into(),
        parent_jti: None,
        tool_scopes: ["echo".to_owned()].into(),
        reversibility: Reversibility::Reversible,
        exp_unix: u64::MAX,
        cost_cap_micro_usd: 1000,
    };
    ledger.issue_root(grant, 0).unwrap();
    let wag = wag(&ledger, secret_for(&[]));
    let identity = ExecutionIdentity {
        agent: AgentId::new("agent").unwrap(),
        task: TaskId::new("task").unwrap(),
        epoch: Epoch::FIRST,
        branch: BranchIdentity::root(VmId::new("vm").unwrap()),
    };
    let shelf = Shelf::new(store);
    let mut bus = Bus::new(VmRole::Worker, identity.clone(), gate.clone());
    bus.insert(Blobs(shelf.clone())).unwrap();
    bus.insert(PurposeView(gate.clone())).unwrap();
    bus.insert(StateView(gate.clone())).unwrap();
    bus.insert(BudgetView).unwrap();
    bus.insert(Capabilities(shelf.clone())).unwrap();
    bus.insert(EvidenceLog::new(shelf.clone())).unwrap();
    bus.insert(VerificationView(gate.clone())).unwrap();
    bus.insert(Checkpoints::pausing(|| {})).unwrap();
    bus.insert(GatePort::submitting(gate.clone(), shelf)).unwrap();
    bus.insert(Clock::real()).unwrap();
    bus.insert(Rng).unwrap();
    bus.insert(Ipc::default()).unwrap();
    bus.insert(Console::default()).unwrap();
    Machine { bus, tap: VirtioTap::new(VmId::new("vm").unwrap(), 64), wag, ledger, identity, gate, used: 0, _dir: dir }
}

/// A frame that the bus should at least look into.
fn structured(input: &mut Input, identity: &ExecutionIdentity, seq: u64) -> Vec<u8> {
    let function = Function::ALL[input.below(Function::ALL.len())];
    let device = function.device();
    let tool = (function == Function::CapabilityCall).then(|| CapabilityId::new("echo").unwrap());
    let len = usize::from(input.u8());
    let mut body = Vec::new();
    if input.u8() & 1 == 0 {
        // Contents as devices take them: a media type and text, both after their lengths.
        for part in [&b"text/plain"[..], input.bytes(len % 40)] {
            body.extend((part.len() as u32).to_le_bytes());
            body.extend(part);
        }
    } else {
        body.extend(input.bytes(len));
    }
    let id = (identity.branch.execution().clone(), identity.epoch);
    frame(id, seq, device, function, tool, &body).encode().unwrap()
}

/// What a machine may still ask in an epoch that is not the current one: that is how it
/// finds out which one is. Written down here, and not taken from the operation of the frame,
/// so that a function which does more cannot get there by being called something else.
fn only_looks(function: Function) -> bool {
    use Function::*;
    matches!(function, PurposeGet | StateGet | BudgetGet | CapabilityList | VerificationStatus)
}

pub fn check(data: &[u8]) {
    thread_local!(static MACHINE: RefCell<Option<Machine>> = const { RefCell::new(None) });
    MACHINE.with_borrow_mut(|slot| {
        // What devices keep adds up.
        if slot.as_ref().is_none_or(|m| m.used >= 2000) {
            *slot = Some(machine());
        }
        let machine = slot.as_mut().unwrap();
        machine.used += 1;
        machine.bus.assume(machine.identity.clone());
        machine.bus.set_quota(Quota::default());
        let secret = secret_for(data);
        machine.wag = wag(&machine.ledger, secret.clone());
        attack(machine, &secret, &mut Input(data));
    });
}

fn attack(machine: &mut Machine, secret: &Secret, input: &mut Input) {
    for seq in 1..=8 {
        if input.is_empty() {
            break;
        }
        let kind = input.u8();
        let mut bytes = structured(input, &machine.identity, seq);
        if kind & 3 == 0 {
            let len = input.u8().into();
            Input(input.bytes(len)).mutate(&mut bytes);
        }
        let len = bytes.len();
        // The descriptor comes first, and may be about anything.
        let mut words = [RAM + 32, len as u64, REPLY, PAGE as u64];
        if kind & 0x70 == 0 {
            words[usize::from(kind >> 2 & 3)] = input.u64();
        }
        let mut contents = words.map(u64::to_le_bytes).concat();
        contents.extend(&bytes);
        let ram = Ram { bytes: contents, replies: RefCell::new(vec![0; PAGE]) };
        let args = [CALL, RAM, 0, 0, 0, 0, 0, 0];
        let Machine { bus, tap, wag, .. } = machine;
        let result = bus.hypercall(&ram, tap, Some(wag), &args);
        let page = ram.replies.borrow();
        assert!(!is_exposed(&page, [secret].into_iter()), "a secret got out");
        if result <= words[3].min(PAGE as u64) {
            let reply = Reply::decode(&page[..result as usize]).expect("replies are well-formed");
            if let Ok(frame) = IntentFrame::decode(&bytes)
                && words == [RAM + 32, len as u64, REPLY, PAGE as u64]
            {
                assert_eq!(reply.call_seq, frame.call_seq);
                if frame.epoch_id != machine.identity.epoch && reply.result.is_ok() {
                    let call = Call::of(&frame).expect("only calls are served");
                    assert!(only_looks(call.function), "a stale {:?} was served", call.function);
                    assert_eq!(reply.epoch, machine.identity.epoch, "it does not say what is current");
                }
            }
        } else {
            assert!(page.iter().all(|&b| b == 0), "nothing was delivered");
        }
        assert!(verify_tap_events(&machine.tap.drain()).is_ok());
    }
    // Nobody but a verifier decides, and none has.
    assert!(machine.gate.receipts().is_empty() && machine.gate.experiences().is_empty());
}
