// SPDX-License-Identifier: Apache-2.0
//! A host for `ivm-guest-os`: the machine, its devices, and a disk.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use ivm_attest::Attestor;
use ivm_devices::bus::BusDevice;
use ivm_devices::gate::{
    BudgetView, Capabilities, EvidenceLog, GatePort, Purpose, PurposeView, StateView,
    VerificationView,
};
use ivm_devices::io::Disk;
use ivm_devices::{
    BlobStore, Bus, DoneGate, Shelf, Uart, VirtioTap, VirtioWag, VmRole, blobs, uart,
};
use ivm_guest_core::abi::Reason;
use ivm_guest_core::kernel::record::{Event, Record};
use ivm_proto::{
    AgentId, BranchIdentity, ExecutionIdentity, MediaType, Sealer, TapEvent, TapEventKind, TaskId,
    VmId,
};
use ivm_vmm::{
    CancelHandle, ChildVm, Handler, KernelImage, OsBoot, OsGuest, Reg, Stop, SysReg, Tapped, Vcpu,
    Vm,
};
use tempfile::TempDir;

pub const PLENTY: Duration = Duration::from_secs(10);
const DRAIN_EVERY: Duration = Duration::from_millis(100);
pub const RAM: usize = 32 << 20;
/// 4 MiB.
pub const SECTORS: u64 = 8192;
/// What the compiler in the guest puts in front of every program.
pub const RUNTIME: &str = include_str!("../../../ivm-guest-user/lib/rt.c");

fn build(name: &str) -> PathBuf {
    // The crates are next to each other.
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(name);
    let target = "aarch64-unknown-none";
    let built = Command::new(env!("CARGO"))
        .args(["build", "--release", "--locked", "--target", target])
        .arg("--manifest-path")
        .arg(source.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(source.join("target"))
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "{errors}");
    source.join("target").join(target).join("release")
}

/// The OS, compiled from its current source.
pub fn os_elf() -> &'static [u8] {
    static ELF: OnceLock<Vec<u8>> = OnceLock::new();
    ELF.get_or_init(|| fs::read(build("ivm-guest-kernel").join("ivm-guest-os")).unwrap())
}

pub fn image() -> KernelImage {
    KernelImage::parse(os_elf()).unwrap()
}

/// One of the programs of `ivm-guest-user`, compiled from its current source.
pub fn program(name: &str) -> Vec<u8> {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    fs::read(DIR.get_or_init(|| build("ivm-guest-user")).join(name)).unwrap()
}

/// Boot into `program` with everything in `/bin` and `/lib` that there is.
pub fn boot(first: &str, args: &[&str]) -> OsBoot {
    let mut boot = OsBoot::new(&format!("/bin/{first}"), args).file("/lib/rt.c", RUNTIME);
    for name in ["init", "agent", "cc", "testrun", "probe"] {
        boot = boot.file(&format!("/bin/{name}"), program(name));
    }
    boot
}

/// `probe`, with arguments between spaces, and something in `/work`.
pub fn probe(args: &str) -> OsBoot {
    let args: Vec<&str> = args.split(' ').collect();
    boot("probe", &args).file("/work/secret", "of somebody else")
}

/// The keys of this computer, in its Secure Enclave.
pub fn sealer() -> Arc<dyn Sealer> {
    static KEYS: LazyLock<Arc<Attestor>> =
        LazyLock::new(|| Arc::new(Attestor::create().unwrap().0));
    KEYS.clone()
}

/// Everything on the side of the host that outlives a machine.
pub struct Host {
    pub dir: TempDir,
    pub gate: DoneGate,
    pub store: BlobStore,
    pub shelf: Shelf,
    pub evidence: EvidenceLog,
}

pub const TASK: &str = "task";

impl Host {
    pub fn new(objective: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let text = |t: &str| store.put(t.as_bytes(), MediaType::text()).unwrap();
        let purpose = Purpose {
            task: TaskId::new(TASK).unwrap(),
            objective: text(objective),
            constraints: text("change nothing but what you were asked to"),
        };
        let path = dir.path().join("gate");
        let gate = DoneGate::create(&path, sealer(), store.clone(), purpose).unwrap();
        let shelf = Shelf::new(store.clone());
        Self {
            evidence: EvidenceLog::new(shelf.clone()),
            dir,
            gate,
            store,
            shelf,
        }
    }

    pub fn disk_path(&self) -> PathBuf {
        // Not a name that would be kept by accident.
        self.dir.path().join("disk")
    }

    /// The disk, which is new the first time.
    pub fn disk(&self) -> Disk {
        let path = self.disk_path();
        match path.exists() {
            true => Disk::open(&path, false).unwrap(),
            false => Disk::create(&path, SECTORS).unwrap(),
        }
    }

    /// Have a machine work for the task, in its current epoch, and not as a branch of another.
    pub fn adopt(&self, machine: &mut ChildVm) {
        let epoch = self.gate.state().epoch;
        let identity = BranchIdentity::root(VmId::mint());
        machine.succeed(identity, epoch).unwrap();
    }

    fn bus(&self, machine: &ChildVm) -> Bus {
        let gate = &self.gate;
        let mut bus = Bus::new(VmRole::Worker, identity_of(machine), gate.clone());
        bus.insert(blobs::Blobs(self.shelf.clone())).unwrap();
        bus.insert(PurposeView(gate.clone())).unwrap();
        bus.insert(StateView(gate.clone())).unwrap();
        bus.insert(BudgetView).unwrap();
        bus.insert(Capabilities(self.shelf.clone())).unwrap();
        bus.insert(self.evidence.clone()).unwrap();
        bus.insert(VerificationView(gate.clone())).unwrap();
        let port = GatePort::submitting(gate.clone(), self.shelf.clone());
        bus.insert(port).unwrap();
        bus
    }
}

fn identity_of(machine: &ChildVm) -> ExecutionIdentity {
    ExecutionIdentity {
        agent: AgentId::new("agent").unwrap(),
        task: TaskId::new(TASK).unwrap(),
        epoch: machine.epoch(),
        branch: machine.identity().clone(),
    }
}

/// A machine with its devices.
pub struct Guest {
    pub machine: ChildVm,
    pub bus: Bus,
    pub tap: VirtioTap,
    pub wag: Option<VirtioWag>,
    pub uart: Uart,
    /// All events that were taken out of `tap`.
    events: Vec<TapEvent>,
    /// How many there was no room for.
    pub lost: u64,
    /// How long the log can fill up until the host looks.
    pub drain_every: Duration,
}

/// The hardware that machines take turns on.
pub struct Stage<'vm> {
    pub vm: &'vm Vm,
    pub vcpu: Vcpu<'vm>,
}

/// Run `test` with a machine that is about to boot. There must be no other VM.
pub fn machine(boot: &OsBoot, host: &Host, test: impl FnOnce(&mut Stage<'_>, Guest)) {
    let mut vm = Vm::new().unwrap();
    let os = OsGuest::load(&image(), boot, RAM, &mut vm).unwrap();
    let vcpu = os.power_on(&vm).unwrap();
    let mut machine = vcpu.checkpoint().unwrap().vm_fork(1).unwrap().remove(0);
    host.adopt(&mut machine);
    let mut stage = Stage { vm: &vm, vcpu };
    test(&mut stage, Guest::new(machine, host));
}

impl Guest {
    /// With all devices but a disk. If the machine has run already, it is another one now.
    pub fn new(machine: ChildVm, host: &Host) -> Self {
        let mut uart = Uart::new(1 << 20);
        // A machine that runs already has turned its console on.
        uart.mmio_write(uart::CR, 4, 0x301);
        Self {
            bus: host.bus(&machine),
            tap: VirtioTap::new(machine.identity().vm().clone(), 1 << 16),
            wag: None,
            uart,
            machine,
            events: Vec::new(),
            lost: 0,
            drain_every: DRAIN_EVERY,
        }
    }

    pub fn with(mut self, device: impl BusDevice + 'static) -> Self {
        self.bus.insert(device).unwrap();
        self
    }

    /// Take the disk away, and everything else, so that another machine can have it.
    pub fn unplug(&mut self, host: &Host) {
        self.bus = host.bus(&self.machine);
    }

    pub fn output(&self) -> String {
        String::from_utf8_lossy(self.uart.output()).into_owned()
    }

    /// How much of the stack of the kernel was never used. It is full of zeros at first, and
    /// what was on it stays there.
    pub fn unused_stack(&self) -> usize {
        let stack = image().uninitialized().last().unwrap();
        let mut bytes = vec![0; (stack.end - stack.start) as usize];
        self.machine.read(stack.start, &mut bytes).unwrap();
        let used = bytes.iter().position(|&b| b != 0);
        used.expect("the kernel has used its stack")
    }

    /// What there is to know if it did not do what it should.
    pub fn describe(&self) -> String {
        let machine = &self.machine;
        let registers = [
            ("pc", machine.reg(Reg::PC)),
            ("x27", machine.reg(Reg::x(27))),
            ("lr", machine.reg(Reg::x(30))),
            ("elr", machine.sys_reg(SysReg::ELR_EL1)),
            ("esr", machine.sys_reg(SysReg::ESR_EL1)),
            ("far", machine.sys_reg(SysReg::FAR_EL1)),
            ("sctlr", machine.sys_reg(SysReg::SCTLR_EL1)),
        ];
        format!("{:x?}\n{}", registers, self.output())
    }

    /// Run it until it stops, or prints `until`. Now and then, the log is taken out of the
    /// tap: the OS waits for that before it does what it could not log.
    pub fn go_until(&mut self, stage: &mut Stage<'_>, until: &str, timeout: Duration) -> Stop {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let stop = self.go_once(stage, until, left.min(self.drain_every));
            if stop != Stop::TimedOut || Instant::now() >= end {
                return stop;
            }
        }
    }

    fn go_once(&mut self, stage: &mut Stage<'_>, until: &str, timeout: Duration) -> Stop {
        let mut nothing = Nothing;
        let mut tapped = Tapped::new(stage.vm, &mut self.tap, &mut nothing);
        if let Some(wag) = &mut self.wag {
            tapped = tapped.with_wag(wag);
        }
        let start = self.uart.output().len();
        let tapped = tapped.with_uart(&mut self.uart).with_bus(&mut self.bus);
        let mut watcher = Watcher {
            inner: tapped.unwrap(),
            cancel: stage.vcpu.cancel_handle(),
            until: until.as_bytes(),
            start,
        };
        let stop = self.machine.run(&mut stage.vcpu, &mut watcher, timeout);
        let loss = self.tap.loss();
        self.lost += loss.guest + loss.host;
        self.events.extend(self.tap.drain());
        stop.unwrap()
    }

    pub fn go(&mut self, stage: &mut Stage<'_>) -> Stop {
        self.go_until(stage, "", PLENTY)
    }

    pub fn events(&self) -> &[TapEvent] {
        &self.events
    }

    /// What the kernel has said about processes, which cannot say it themselves.
    pub fn records(&self) -> Vec<Record> {
        let events = self.events.iter();
        let events = events.filter(|e| e.kind == TapEventKind::Exec);
        events.filter_map(|e| Record::decode(&e.payload)).collect()
    }

    /// How the process with these arguments has ended: reason, code and address.
    #[track_caller]
    pub fn end_of(&self, args: &str) -> (Reason, u64, u64) {
        let args: String = args.split(' ').map(|a| format!("{a}\0")).collect();
        let digest = ivm_guest_core::sha256::digest(args.as_bytes());
        let ends = self.records().into_iter().filter(|r| r.args == digest);
        let ends: Vec<_> = ends
            .filter_map(|r| match r.event {
                Event::Ended(ended) => Some(ended),
                Event::Started => None,
            })
            .collect();
        let [ended] = &ends[..] else {
            panic!("{args:?} has ended {} times: {}", ends.len(), self.output());
        };
        let reasons = [
            Reason::Exited,
            Reason::Fault,
            Reason::Killed,
            Reason::OverQuota,
        ];
        (reasons[ended.reason as usize], ended.code, ended.address)
    }
}

struct Nothing;
impl Handler for Nothing {}

/// Stops the machine once it has printed something.
struct Watcher<'a> {
    inner: Tapped<'a, Nothing>,
    cancel: CancelHandle,
    until: &'a [u8],
    start: usize,
}

impl Watcher<'_> {
    fn observe(&mut self) {
        if self.until.is_empty() {
            return;
        }
        let output = self.inner.uart_output();
        if output[self.start..]
            .windows(self.until.len())
            .any(|w| w == self.until)
        {
            self.cancel.cancel().unwrap();
        }
        // A match may span two writes.
        self.start = self
            .start
            .max(output.len().saturating_sub(self.until.len() - 1));
    }
}

impl Handler for Watcher<'_> {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        let result = self.inner.hypercall(imm, args);
        if imm == uart::HVC_IMM {
            self.observe();
        }
        result
    }

    fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        self.inner.mmio_read(ipa, size)
    }

    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        let result = self.inner.mmio_write(ipa, size, value);
        if uart::offset(ipa).is_some() {
            self.observe();
        }
        result
    }

    fn stopped(&mut self, stop: &Stop) {
        self.inner.stopped(stop);
    }
}

/// Run a machine with a new disk until it is off, and return what it leaves behind.
#[track_caller]
pub fn run(boot: &OsBoot) -> Guest {
    let host = Host::new("nothing");
    let mut done = None;
    machine(boot, &host, |stage, guest| {
        let mut guest = guest.with(host.disk());
        let stop = guest.go(stage);
        assert_eq!(stop, Stop::PowerOff, "{}", guest.describe());
        done = Some(guest);
    });
    done.unwrap()
}
