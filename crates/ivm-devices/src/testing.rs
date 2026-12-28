// SPDX-License-Identifier: Apache-2.0
//! A machine without a CPU: RAM, a bus, and somebody who makes calls.

use std::cell::RefCell;
use std::path::Path;
use std::sync::{Arc, LazyLock};

use ivm_attest::Attestor;
use ivm_proto::bus::{self, Device, Function, Reply};
use ivm_proto::{
    ActionableRefusal, AgentId, BranchIdentity, CapabilityId, Epoch, ExecutionIdentity,
    IntentFrame, MediaType, RefusalCode, Reversibility, Sealer, TaskId, TypedBlobRef, VmId,
    WagGrant, WagLedger,
};
use tempfile::TempDir;

use crate::bus::{Bus, CALL, DESCRIPTOR_LEN};
use crate::gate::{
    BudgetView, Capabilities, Checkpoints, DoneGate, EvidenceLog, GatePort, Purpose, PurposeView,
    StateView, VerificationView,
};
use crate::io::{Clock, Console, Disk, Ipc, Rng};
use crate::{BlobStore, GuestMemory, GuestMemoryMut, Shelf, VirtioTap, VirtioWag, VmRole};

/// RAM is from here to [`END`], and read-only below [`WRITABLE`].
pub const BASE: u64 = 0x10_0000;
pub const WRITABLE: u64 = 0x20_0000;
pub const BUFFER: u64 = WRITABLE + 0x1000;
pub const END: u64 = 0xa0_0000;
pub const CAPACITY: usize = 0x11_0000;

pub struct Ram(RefCell<Vec<u8>>);

impl Ram {
    pub fn new() -> Self {
        Self(RefCell::new(vec![0; (END - BASE) as usize]))
    }

    fn range(ipa: u64, len: usize) -> Option<std::ops::Range<usize>> {
        let start = usize::try_from(ipa.checked_sub(BASE)?).ok()?;
        let end = start.checked_add(len)?;
        (end <= (END - BASE) as usize).then_some(start..end)
    }

    pub fn poke(&self, ipa: u64, data: &[u8]) {
        self.0.borrow_mut()[Self::range(ipa, data.len()).unwrap()].copy_from_slice(data);
    }

    pub fn peek(&self, ipa: u64, len: usize) -> Vec<u8> {
        self.0.borrow()[Self::range(ipa, len).unwrap()].to_vec()
    }
}

impl GuestMemory for Ram {
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
        let range = Self::range(ipa, buf.len());
        range
            .map(|r| buf.copy_from_slice(&self.0.borrow()[r]))
            .is_some()
    }
}

impl GuestMemoryMut for Ram {
    fn bus_reply(&self, ipa: u64, len: usize) -> bool {
        ipa == BUFFER && len <= CAPACITY
    }
    fn is_writable(&self, ipa: u64, len: usize) -> bool {
        ipa >= WRITABLE && Self::range(ipa, len).is_some()
    }

    fn write(&self, ipa: u64, data: &[u8]) -> bool {
        let writable = self.is_writable(ipa, data.len());
        if writable {
            self.poke(ipa, data);
        }
        writable
    }
}

pub struct RejectWrite<'a, M>(pub &'a M);

impl<M: GuestMemoryMut> GuestMemory for RejectWrite<'_, M> {
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
        self.0.read(ipa, buf)
    }
}

impl<M: GuestMemoryMut> GuestMemoryMut for RejectWrite<'_, M> {
    fn is_writable(&self, ipa: u64, len: usize) -> bool {
        self.0.is_writable(ipa, len)
    }

    fn write(&self, _: u64, _: &[u8]) -> bool {
        false
    }
}

/// The keys of this computer. Making them takes longer than using them.
pub fn sealer() -> Arc<dyn Sealer> {
    static KEYS: LazyLock<Arc<Attestor>> =
        LazyLock::new(|| Arc::new(Attestor::create().unwrap().0));
    KEYS.clone()
}

pub fn text(store: &BlobStore, contents: &str) -> TypedBlobRef {
    store.put(contents.as_bytes(), MediaType::text()).unwrap()
}

pub fn purpose(store: &BlobStore, objective: &str) -> Purpose {
    Purpose {
        task: TaskId::new("task").unwrap(),
        objective: text(store, objective),
        constraints: text(store, "none"),
    }
}

pub fn gate(dir: &Path) -> (DoneGate, BlobStore) {
    let store = BlobStore::open(dir.join("blobs")).unwrap();
    let purpose = purpose(&store, "make it work");
    let gate = DoneGate::create(&dir.join("gate"), sealer(), store.clone(), purpose).unwrap();
    (gate, store)
}

pub fn identity(branch: BranchIdentity) -> ExecutionIdentity {
    ExecutionIdentity {
        agent: AgentId::new("agent").unwrap(),
        task: TaskId::new("task").unwrap(),
        epoch: Epoch::FIRST,
        branch,
    }
}

pub struct Machine {
    pub dir: TempDir,
    pub ram: Ram,
    pub bus: Bus,
    pub tap: VirtioTap,
    pub wag: VirtioWag,
    pub gate: DoneGate,
    pub shelf: Shelf,
    pub ledger: WagLedger,
    pub epoch: Epoch,
    pub seq: u64,
}

pub type Answer = Result<Vec<u8>, ActionableRefusal>;

impl Machine {
    /// A machine that has nothing but a bus without devices.
    pub fn bare(role: VmRole) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (gate, store) = gate(dir.path());
        let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
        let grant = WagGrant {
            jti: "vm".into(),
            parent_jti: None,
            tool_scopes: ["echo", "delete", "net.peer"].map(String::from).into(),
            reversibility: Reversibility::Irreversible,
            exp_unix: u64::MAX,
            cost_cap_micro_usd: 100,
        };
        ledger.issue_root(grant, 0).unwrap();
        let vm = VmId::new("vm").unwrap();
        let bus = Bus::new(
            role,
            identity(BranchIdentity::root(vm.clone())),
            gate.clone(),
        );
        Self {
            ram: Ram::new(),
            tap: VirtioTap::new(vm, 4096),
            wag: VirtioWag::new(ledger.clone(), "vm"),
            shelf: Shelf::new(store),
            bus,
            gate,
            ledger,
            epoch: Epoch::FIRST,
            seq: 0,
            dir,
        }
    }

    /// One with every device that a worker has.
    pub fn worker() -> Self {
        let mut m = Self::bare(VmRole::Worker);
        let (gate, shelf) = (m.gate.clone(), m.shelf.clone());
        let disk = Disk::create(&m.dir.path().join("disk"), 64).unwrap();
        m.bus.insert(disk).unwrap();
        m.bus.insert(Console::default()).unwrap();
        m.bus.insert(Clock::real()).unwrap();
        m.bus.insert(Rng).unwrap();
        m.bus.insert(Ipc::default()).unwrap();
        m.bus.insert(crate::blobs::Blobs(shelf.clone())).unwrap();
        m.bus.insert(PurposeView(gate.clone())).unwrap();
        m.bus.insert(StateView(gate.clone())).unwrap();
        m.bus.insert(BudgetView).unwrap();
        m.bus.insert(Capabilities(shelf.clone())).unwrap();
        m.bus.insert(EvidenceLog::new(shelf.clone())).unwrap();
        m.bus.insert(VerificationView(gate.clone())).unwrap();
        m.bus.insert(Checkpoints::pausing(|| ())).unwrap();
        m.bus.insert(GatePort::submitting(gate, shelf)).unwrap();
        m.attach_all();
        m
    }

    pub fn attach_all(&mut self) {
        for device in self.bus.devices() {
            if !device.is_governance() {
                self.attach(device).unwrap();
            }
        }
    }

    pub fn attach(&mut self, device: Device) -> Answer {
        let frame = self.frame_for(device, Function::Attach, None, &[]);
        self.send(&frame).result
    }

    pub fn frame_for(
        &mut self,
        device: Device,
        function: Function,
        tool: Option<&str>,
        body: &[u8],
    ) -> IntentFrame {
        self.seq += 1;
        let execution = self.bus.identity().branch.execution().clone();
        let tool = tool.map(|name| CapabilityId::new(name).unwrap());
        bus::frame(
            (execution, self.epoch),
            self.seq,
            device,
            function,
            tool,
            body,
        )
    }

    pub fn frame(&mut self, function: Function, body: &[u8]) -> IntentFrame {
        self.frame_for(function.device(), function, None, body)
    }

    /// Make a call through RAM, as a guest would.
    pub fn send(&mut self, frame: &IntentFrame) -> Reply {
        let bytes = frame.encode().unwrap();
        let len = self.send_bytes(&bytes, CAPACITY) as usize;
        assert!(len <= CAPACITY, "{:x}", len);
        Reply::decode(&self.ram.peek(BUFFER, len)).unwrap()
    }

    pub fn send_bytes(&mut self, bytes: &[u8], capacity: usize) -> u64 {
        let frame = BASE + 0x1000;
        self.ram.poke(frame, bytes);
        self.hypercall([frame, bytes.len() as u64, BUFFER, capacity as u64])
    }

    pub fn hypercall(&mut self, words: [u64; DESCRIPTOR_LEN / 8]) -> u64 {
        self.ram.poke(BASE, &words.map(u64::to_le_bytes).concat());
        let args = [CALL, BASE, 0, 0, 0, 0, 0, 0];
        let wag = Some(&mut self.wag);
        self.bus.hypercall(&self.ram, &mut self.tap, wag, &args)
    }

    pub fn call(&mut self, function: Function, body: &[u8]) -> Answer {
        let frame = self.frame(function, body);
        self.send(&frame).result
    }

    pub fn put(&mut self, contents: &[u8], media: &str) -> TypedBlobRef {
        self.shelf
            .put(contents, MediaType::new(media).unwrap())
            .unwrap()
    }
}

#[track_caller]
pub fn refused<T: std::fmt::Debug>(answer: Result<T, ActionableRefusal>, code: RefusalCode) {
    let refusal = answer.unwrap_err();
    assert_eq!(refusal.refusal_code, code, "{refusal}");
}

/// Bound the regression test itself if a blocking open is reintroduced.
pub fn with_unconnected_fifo(path: &Path, check: impl FnOnce() + Send + 'static) {
    use rustix::fs::{CWD, Mode, mkfifoat};
    use std::os::unix::fs::FileTypeExt;

    mkfifoat(CWD, path, Mode::from_raw_mode(0o600)).unwrap();
    let (done, wait) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        check();
        done.send(()).unwrap();
    });
    wait.recv_timeout(std::time::Duration::from_secs(5))
        .expect("FIFO access blocked or failed");
    worker.join().unwrap();
    assert!(path.symlink_metadata().unwrap().file_type().is_fifo());
}
