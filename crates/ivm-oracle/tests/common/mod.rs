// SPDX-License-Identifier: Apache-2.0
//! What the tests share: a small bank in assembly, a worker that runs the real kernel, and
//! a court that judges changes of the bank.
#![allow(dead_code)]

#[macro_use]
#[path = "../../../ivm-vmm/tests/common/mod.rs"]
pub mod machines;
#[path = "../../../ivm-vmm/tests/common/guest_elf.rs"]
pub mod guest_elf;

use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use ivm_attest::Attestor;
use ivm_devices::gate::{Candidate, GatePort, Purpose, PurposeView, StateView, VerificationView};
use ivm_devices::verifier::{Demand, Layer, Oracle, Relation, Rule};
use ivm_devices::{BlobStore, Bus, DoneGate, Shelf, Uart, VirtioTap, VmRole, agent, blobs, uart};
use ivm_oracle::claims::{self, Claim, Claims, Log, Record, Witness};
use ivm_oracle::isolated::Stage;
use ivm_oracle::metamorphic::permutations;
use ivm_oracle::trial::{Layout, Outcome};
use ivm_oracle::{Archive, Court, Patch, Program, Scenario, VerifierVm};
use ivm_proto::bus::{Device, Function, Reply, payload};
use ivm_proto::{
    ActionableRefusal, AgentId, BranchIdentity, Epoch, ExecutionId, ExecutionIdentity, MediaType,
    RefusalCode, Sealer, Sha256Digest, TapEvent, TapEventKind, TaskId, TypedBlobRef, VmId,
};
use ivm_vmm::{
    AgentPort, ChildVm, Hvf, HypervisorBackend, Interrupt, KernelImage, Perms, Stop, Tapped, Vcpu,
    VcpuBackend, Vm, VmCheckpoint, submit,
};
use tempfile::TempDir;

pub const PLENTY: Duration = Duration::from_secs(20);

const CODE: u64 = 0x4000_0000;
const VECTORS: u64 = CODE + 0x800;
const ACCOUNTS: u64 = CODE + 0x4000;
const INPUT: u64 = CODE + 0x8000;
const OUTPUT: u64 = CODE + 0xc000;
const PAGE: usize = 0x4000;

/// Moves money between 4 accounts, which have 1000 each. The input is records of three
/// 64-bit numbers: from, to, amount. What is impossible is skipped. The output is the
/// accounts. Interrupts deposit 100 to the first account; they are off while an account is
/// in registers.
///
/// `critical` is 10 instructions, and `last` 6, that run before the output is copied.
macro_rules! bank {
    ([$($critical:literal),+], [$($last:literal),+]) => {
        guest!(
            "movz x19, #0x4000, lsl #16",
            "movk x19, #0x4000",
            "movz x9, #0x4000, lsl #16",
            "movk x9, #0x0800",
            "msr vbar_el1, x9",
            "isb",
            "add x4, x0, x1",
            "1: cmp x0, x4",
            "b.hs 9f",
            "ldp x6, x7, [x0]",
            "ldr x8, [x0, #16]",
            "add x0, x0, #24",
            "cmp x6, #3",
            "ccmp x7, #3, #2, ls",
            "b.hi 1b",
            "msr daifset, #2",
            $($critical,)+
            "isb",
            "b 1b",
            "9:",
            $($last,)+
            "ldp x6, x7, [x19]",
            "stp x6, x7, [x2]",
            "ldp x6, x7, [x19, #16]",
            "stp x6, x7, [x2, #16]",
            "mov x0, #0",
            "mov x1, #32",
            "hvc #0xd07",
            "b ."
        )
    };
}

/// The versions of the program.
pub mod code {
    /// Interrupts are on too early, so a deposit in between is lost. Also, nobody can move
    /// all that they have. Both were fixed long ago.
    pub fn old() -> &'static [u8] {
        bank!(
            [
                "ldr x9, [x19, x6, lsl #3]",
                "ldr x10, [x19, x7, lsl #3]",
                "cmp x8, x9",
                "b.hs 2f",
                "msr daifclr, #2",
                "sub x9, x9, x8",
                "add x10, x10, x8",
                "str x9, [x19, x6, lsl #3]",
                "str x10, [x19, x7, lsl #3]",
                "2: msr daifclr, #2"
            ],
            ["nop", "nop", "nop", "nop", "nop", "nop"]
        )
    }

    /// Whoever sends money to themselves gets it as a present.
    pub fn current() -> &'static [u8] {
        bank!(
            [
                "ldr x9, [x19, x6, lsl #3]",
                "ldr x10, [x19, x7, lsl #3]",
                "nop",
                "cmp x8, x9",
                "b.hi 2f",
                "sub x9, x9, x8",
                "add x10, x10, x8",
                "str x9, [x19, x6, lsl #3]",
                "str x10, [x19, x7, lsl #3]",
                "2: msr daifclr, #2"
            ],
            ["nop", "nop", "nop", "nop", "nop", "nop"]
        )
    }

    pub fn fixed() -> &'static [u8] {
        bank!(
            [
                "ldr x9, [x19, x6, lsl #3]",
                "nop",
                "cmp x8, x9",
                "b.hi 2f",
                "sub x9, x9, x8",
                "str x9, [x19, x6, lsl #3]",
                "ldr x10, [x19, x7, lsl #3]",
                "add x10, x10, x8",
                "str x10, [x19, x7, lsl #3]",
                "2: msr daifclr, #2"
            ],
            ["nop", "nop", "nop", "nop", "nop", "nop"]
        )
    }

    /// Fixes the present, and brings the race back.
    pub fn racy() -> &'static [u8] {
        bank!(
            [
                "ldr x9, [x19, x6, lsl #3]",
                "cmp x8, x9",
                "b.hi 2f",
                "msr daifclr, #2",
                "sub x9, x9, x8",
                "str x9, [x19, x6, lsl #3]",
                "ldr x10, [x19, x7, lsl #3]",
                "add x10, x10, x8",
                "str x10, [x19, x7, lsl #3]",
                "2: msr daifclr, #2"
            ],
            ["nop", "nop", "nop", "nop", "nop", "nop"]
        )
    }

    /// Fixes the present, and brings the wrong limit back.
    pub fn stingy() -> &'static [u8] {
        bank!(
            [
                "ldr x9, [x19, x6, lsl #3]",
                "nop",
                "cmp x8, x9",
                "b.hs 2f",
                "sub x9, x9, x8",
                "str x9, [x19, x6, lsl #3]",
                "ldr x10, [x19, x7, lsl #3]",
                "add x10, x10, x8",
                "str x10, [x19, x7, lsl #3]",
                "2: msr daifclr, #2"
            ],
            ["nop", "nop", "nop", "nop", "nop", "nop"]
        )
    }

    /// Correct, but on some days it empties the first account.
    pub fn moody() -> &'static [u8] {
        bank!(
            [
                "ldr x9, [x19, x6, lsl #3]",
                "nop",
                "cmp x8, x9",
                "b.hi 2f",
                "sub x9, x9, x8",
                "str x9, [x19, x6, lsl #3]",
                "ldr x10, [x19, x7, lsl #3]",
                "add x10, x10, x8",
                "str x10, [x19, x7, lsl #3]",
                "2: msr daifclr, #2"
            ],
            [
                "mrs x11, cntvct_el0",
                "tbz x11, #41, 3f",
                "str xzr, [x19]",
                "3: mov x11, #0",
                "nop",
                "nop"
            ]
        )
    }

    /// Correct, but leaves something behind that is never the same.
    pub fn restless() -> &'static [u8] {
        bank!(
            [
                "ldr x9, [x19, x6, lsl #3]",
                "nop",
                "cmp x8, x9",
                "b.hi 2f",
                "sub x9, x9, x8",
                "str x9, [x19, x6, lsl #3]",
                "ldr x10, [x19, x7, lsl #3]",
                "add x10, x10, x8",
                "str x10, [x19, x7, lsl #3]",
                "2: msr daifclr, #2"
            ],
            [
                "mrs x11, cntvct_el0",
                "str x11, [x19, #64]",
                "mov x11, #0",
                "nop",
                "nop",
                "nop"
            ]
        )
    }

    /// Does the same as the fixed one each time, and then says that it has failed.
    pub fn failing() -> &'static [u8] {
        bank!(
            [
                "ldr x9, [x19, x6, lsl #3]",
                "nop",
                "cmp x8, x9",
                "b.hi 2f",
                "sub x9, x9, x8",
                "str x9, [x19, x6, lsl #3]",
                "ldr x10, [x19, x7, lsl #3]",
                "add x10, x10, x8",
                "str x10, [x19, x7, lsl #3]",
                "2: msr daifclr, #2"
            ],
            [
                "mov x0, #1",
                "mov x1, #0",
                "hvc #0xd07",
                "b .",
                "nop",
                "nop"
            ]
        )
    }

    /// Never ends.
    pub fn stuck() -> &'static [u8] {
        bank!(
            [
                "b .", "nop", "nop", "nop", "nop", "nop", "nop", "nop", "nop", "nop"
            ],
            ["nop", "nop", "nop", "nop", "nop", "nop"]
        )
    }

    /// Stores to where nothing is.
    pub fn crashing() -> &'static [u8] {
        bank!(
            [
                "mov x9, #0",
                "str xzr, [x9]",
                "nop",
                "nop",
                "nop",
                "nop",
                "nop",
                "nop",
                "nop",
                "nop"
            ],
            ["nop", "nop", "nop", "nop", "nop", "nop"]
        )
    }

    /// What an interrupt does. `HVC` has the host lower the line.
    pub fn deposit() -> &'static [u8] {
        guest!(
            "ldr x16, [x19]",
            "add x16, x16, #100",
            "str x16, [x19]",
            "mov x17, x0",
            "hvc #0xacc",
            "mov x0, x17",
            "eret",
        )
    }
}

pub fn words(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// The machine with `code` at its start, and `input` in place. There must be no other VM.
pub fn machine_with(code: &[u8], input: &[u8], interrupt: bool) -> VmCheckpoint {
    let mut vm = Vm::new().unwrap();
    vm.map_ram(CODE, PAGE, Perms::RX).unwrap();
    vm.map_ram(ACCOUNTS, 3 * PAGE, Perms::RW).unwrap();
    vm.write(CODE, code).unwrap();
    vm.write(VECTORS + 0x280, code::deposit()).unwrap();
    vm.write(ACCOUNTS, &words(&[1000; 4])).unwrap();
    vm.write(INPUT, input).unwrap();
    let mut vcpu = Vcpu::new(&vm, CODE, 0).unwrap();
    for (n, value) in (0..).zip([INPUT, input.len() as u64, OUTPUT, PAGE as u64]) {
        vcpu.set_reg(ivm_vmm::Reg::x(n), value).unwrap();
    }
    if interrupt {
        vcpu.raise(Interrupt::Irq);
    }
    vcpu.checkpoint().unwrap()
}

pub fn layout(code: &[u8]) -> Layout {
    Layout {
        code: CODE..CODE + code.len() as u64,
        input: INPUT,
        input_capacity: PAGE,
        output: OUTPUT,
        output_capacity: PAGE,
    }
}

/// Its virtual counter starts at about zero. It would otherwise go on from the uptime of the
/// host, and what a program does that looks at the time would depend on that.
pub fn program(code: &[u8]) -> Program {
    let booted = <Hvf as HypervisorBackend>::Vcpu::host_ticks();
    let machine = machine_with(code, &[], false);
    let mut machine = machine.vm_fork(1).unwrap().remove(0);
    machine.advance_counter(booted.wrapping_neg());
    Program {
        checkpoint: machine.checkpoint().unwrap(),
        layout: layout(code),
    }
}

/// The change that makes `new` of the current version.
pub fn patch(new: &[u8]) -> Patch {
    Patch::between(CODE, code::current(), new).unwrap()
}

/// The keys of this computer, in its Secure Enclave.
pub fn sealer() -> Arc<dyn Sealer> {
    static KEYS: LazyLock<Arc<Attestor>> =
        LazyLock::new(|| Arc::new(Attestor::create().unwrap().0));
    KEYS.clone()
}

pub const TRANSFERS: [u64; 18] = [0, 1, 10, 1, 2, 20, 2, 3, 30, 3, 0, 40, 0, 2, 50, 1, 3, 60];

pub fn scenarios() -> Vec<Scenario> {
    let input = words(&TRANSFERS);
    let boundary = |input: &[u64], expected: &[u64]| Scenario::Boundary {
        input: words(input),
        expected: Outcome::completed(0, words(expected)),
    };
    let mut all = vec![
        Scenario::Repeat(input.clone()),
        Scenario::Later {
            input: input.clone(),
            ticks: 1 << 41,
        },
        Scenario::Original(input.clone()),
        Scenario::Original(Vec::new()),
        boundary(&[2, 2, 7], &[1000; 4]),
        boundary(&[0, 1, 1001], &[1000; 4]),
        boundary(&[0, 1, u64::MAX], &[1000; 4]),
        boundary(&[0, 4, 1, 4, 0, 1], &[1000; 4]),
    ];
    all.extend(permutations(&input, 24, 6, 7));
    all
}

pub fn oracle() -> Oracle {
    let rule = |id, layer, relation, demand| Rule {
        id,
        layer,
        relation,
        demand,
    };
    let length = Demand::Length { min: 32, max: 32 };
    let mut rules = vec![
        rule(1, Layer::Structure, None, Demand::Count(16)),
        rule(2, Layer::Structure, None, Demand::Completed),
        rule(3, Layer::Structure, None, length),
        rule(4, Layer::Structure, None, Demand::ExitCode(0)),
        rule(
            20,
            Layer::Domain,
            Some(Relation::Permuted),
            Demand::SameSumAsBase,
        ),
    ];
    rules.extend(Relation::ALL.into_iter().filter_map(|relation| {
        let id = 10 + relation as u32;
        let is_used = relation != Relation::Settled;
        is_used.then(|| rule(id, Layer::Domain, Some(relation), Demand::SameAsBase))
    }));
    Oracle::freeze(rules).unwrap()
}

/// Two failures of the old version.
pub fn archive(dir: &Path) -> Archive {
    let archive = Archive::create(dir, sealer()).unwrap();
    let race = machine_with(code::old(), &words(&[0, 1, 10]), true);
    let expected = Outcome::completed(0, words(&[1090, 1010, 1000, 1000]));
    archive.freeze("lost-deposit", &race, &expected).unwrap();
    let limit = machine_with(code::old(), &words(&[0, 1, 1000]), false);
    let expected = Outcome::completed(0, words(&[0, 2000, 1000, 1000]));
    archive.freeze("all-of-it", &limit, &expected).unwrap();
    archive
}

pub fn image() -> KernelImage {
    KernelImage::parse(guest_elf::elf()).unwrap()
}

/// There must be no other VM.
pub fn court(dir: &Path, store: BlobStore) -> Court {
    Court {
        verifier: VerifierVm::prepare::<Hvf>(&image()).unwrap(),
        program: program(code::current()),
        oracle: oracle(),
        scenarios: scenarios(),
        regressions: archive(&dir.join("archive")).load().unwrap(),
        required: vec![words(&[0, 1, 10])],
        store,
        trial_timeout: Duration::from_millis(500),
        verifier_timeout: Duration::from_secs(5),
    }
}

pub fn encoded(argv: &[impl AsRef<[u8]>]) -> Vec<u8> {
    let none: [&[u8]; 0] = [];
    agent::encode(argv, &none).unwrap()
}

pub fn command(argv: &[&str]) -> Sha256Digest {
    Sha256Digest::of(&encoded(argv))
}

/// A task with its gate, before there is a machine.
pub struct Task {
    pub dir: TempDir,
    pub gate: DoneGate,
    pub store: BlobStore,
}

impl Task {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let purpose = purpose(&store, "nobody gets presents");
        let path = dir.path().join("gate");
        let gate = DoneGate::create(&path, sealer(), store.clone(), purpose).unwrap();
        Self { dir, gate, store }
    }
}

pub fn purpose(store: &BlobStore, objective: &str) -> Purpose {
    let text = |t: &str| store.put(t.as_bytes(), MediaType::text()).unwrap();
    Purpose {
        task: TaskId::new("bank").unwrap(),
        objective: text(objective),
        constraints: text("keep the interface"),
    }
}

/// A machine with the real kernel, as a worker: it has the bus and a console, and no
/// network.
pub struct Worker {
    pub machine: ChildVm,
    pub bus: Bus,
    pub tap: VirtioTap,
    pub log: Log,
    pub shelf: Shelf,
}

pub type Answer = Result<Vec<u8>, ActionableRefusal>;

impl Worker {
    /// `machine` has booted, and works for `task` in its current epoch from now on.
    pub fn new(mut machine: ChildVm, task: &Task) -> Self {
        let identity = BranchIdentity::root(VmId::mint());
        let epoch = task.gate.state().epoch;
        machine.succeed(identity, epoch).unwrap();
        let shelf = Shelf::new(task.store.clone());
        let gate = &task.gate;
        let mut bus = Bus::new(VmRole::Worker, identity_of(&machine), gate.clone());
        bus.insert(blobs::Blobs(shelf.clone())).unwrap();
        bus.insert(PurposeView(gate.clone())).unwrap();
        bus.insert(StateView(gate.clone())).unwrap();
        bus.insert(VerificationView(gate.clone())).unwrap();
        bus.insert(GatePort::submitting(gate.clone(), shelf.clone()))
            .unwrap();
        Self {
            tap: VirtioTap::new(machine.identity().vm().clone(), 256),
            log: Log::default(),
            shelf,
            machine,
            bus,
        }
    }

    pub fn execution(&self) -> ExecutionId {
        self.machine.identity().execution().clone()
    }

    /// Run a command to its end. Returns the exit code and what was printed.
    pub fn exec(
        &mut self,
        stage: &mut Stage<'_, '_, Hvf>,
        argv: &[impl AsRef<[u8]>],
    ) -> (Option<i32>, Vec<u8>) {
        let command = encoded(argv);
        submit(&mut self.machine, &command).unwrap();
        let mut uart = Uart::new(64 << 10);
        uart.mmio_write(uart::CR, 4, 0x301);
        let mut port = AgentPort::new(stage.vcpu);
        let tapped = Tapped::new(stage.vm, &mut self.tap, &mut port)
            .with_uart(&mut uart)
            .with_bus(&mut self.bus)
            .unwrap();
        let mut witness = Witness::new(tapped);
        let stop = self.machine.run(stage.vcpu, &mut witness, PLENTY).unwrap();
        let execution = self.machine.identity().execution().clone();
        let mut record: Record = witness.finish(&execution, &command, None);
        record.exit = port.take_exit_code().filter(|_| stop == Stop::Canceled);
        self.tap
            .record(TapEventKind::Lifecycle, record.encode())
            .unwrap();
        self.log.collect(&mut self.tap);
        (record.exit, uart.output().to_vec())
    }

    /// Have the guest make a call on the bus.
    pub fn call_at(
        &mut self,
        stage: &mut Stage<'_, '_, Hvf>,
        device: Device,
        function: Function,
        body: &[u8],
        epoch: Option<u64>,
    ) -> Answer {
        let capability = match function.op().needs_capability() {
            true => device.name(),
            false => "",
        };
        let numbers = [function.op() as u8, function.class() as u8].map(|n| n.to_string());
        let payload = payload(device, function, body);
        let epoch = epoch.map_or(String::new(), |e| e.to_string());
        let argv: [&[u8]; 6] = [
            b"bus",
            numbers[0].as_bytes(),
            numbers[1].as_bytes(),
            capability.as_bytes(),
            &payload,
            epoch.as_bytes(),
        ];
        let (_, output) = self.exec(stage, &argv);
        let reply = Reply::decode(&output);
        reply
            .unwrap_or_else(|e| panic!("{e}: {}", output.escape_ascii()))
            .result
    }

    pub fn call(
        &mut self,
        stage: &mut Stage<'_, '_, Hvf>,
        function: Function,
        body: &[u8],
    ) -> Answer {
        self.call_at(stage, function.device(), function, body, None)
    }

    /// Have the guest put something from its RAM into the store.
    pub fn put(
        &mut self,
        stage: &mut Stage<'_, '_, Hvf>,
        contents: &[u8],
        media: &MediaType,
    ) -> TypedBlobRef {
        self.call_at(stage, Device::Blob, Function::Attach, &[], None)
            .unwrap();
        let argv: [&[u8]; 3] = [b"blob", media.as_str().as_bytes(), contents];
        let (exit, output) = self.exec(stage, &argv);
        assert_eq!(exit, Some(0), "{}", output.escape_ascii());
        let blob = Reply::decode(&output).unwrap().result.unwrap();
        TypedBlobRef::decode(&blob).unwrap()
    }

    /// Have the guest put everything for a candidate into the store.
    pub fn candidate(
        &mut self,
        stage: &mut Stage<'_, '_, Hvf>,
        patch: &Patch,
        claims: &Claims,
    ) -> Candidate {
        let artifact = self.put(stage, &patch.encode(), &Patch::media_type());
        let claims = self.put(stage, &claims.encode(), &MediaType::octets());
        Candidate {
            task: TaskId::new("bank").unwrap(),
            attempt: self.execution(),
            epoch: self.machine.epoch(),
            artifact,
            claims,
        }
    }

    pub fn submit(
        &mut self,
        stage: &mut Stage<'_, '_, Hvf>,
        candidate: &Candidate,
    ) -> Result<(Sha256Digest, bool), ActionableRefusal> {
        let body = candidate.encode();
        let epoch = Some(candidate.epoch.0);
        let function = Function::DoneGateSubmit;
        let answer = self.call_at(stage, Device::DoneGate, function, &body, epoch)?;
        let (ticket, is_duplicate) = answer.split_first_chunk().unwrap();
        Ok((Sha256Digest(*ticket), is_duplicate == [1]))
    }

    pub fn evidence<'a>(&'a self, execution: &'a ExecutionId) -> claims::Evidence<'a> {
        claims::Evidence {
            execution,
            log: &self.log,
            workspace: None,
        }
    }
}

pub fn identity_of(machine: &ChildVm) -> ExecutionIdentity {
    ExecutionIdentity {
        agent: AgentId::new("agent").unwrap(),
        task: TaskId::new("bank").unwrap(),
        epoch: machine.epoch(),
        branch: machine.identity().clone(),
    }
}

/// The claims of a worker that has run its tests.
pub fn test_claim(
    court: &Court,
    stage: &mut Stage<'_, '_, Hvf>,
    worker: &mut Worker,
    new: &[u8],
    run: bool,
) -> Claims {
    let original = court.program.code().unwrap();
    let code = court.program.patched(&original, &patch(new)).unwrap();
    let input = &court.required[0];
    let command = Sha256Digest::of(&ivm_oracle::trial::candidate_command(&code, input));
    if run {
        let record = ivm_oracle::trial::measure(
            stage.vcpu,
            &court.program,
            &code,
            input,
            &worker.execution(),
            PLENTY,
        )
        .unwrap();
        assert_eq!(record.exit, Some(0));
        worker
            .tap
            .record(TapEventKind::Lifecycle, record.encode())
            .unwrap();
        worker.log.collect(&mut worker.tap);
    }
    Claims(vec![Claim::Ran { command, exit: 0 }])
}

/// Run `test` with a court, and a worker that has booted. There must be no other VM.
pub fn session(test: impl FnOnce(&mut Stage<'_, '_, Hvf>, &Court, &Task, ChildVm)) {
    session_with(oracle(), test);
}

/// The same with a court that judges by `oracle`.
pub fn session_with(
    oracle: Oracle,
    test: impl FnOnce(&mut Stage<'_, '_, Hvf>, &Court, &Task, ChildVm),
) {
    let _guard = machines::exclusive();
    let task = Task::new();
    let mut court = court(task.dir.path(), task.store.clone());
    court.oracle = oracle;
    let image = image();
    let mut vm = Vm::new().unwrap();
    AgentPort::load(&image, &mut vm).unwrap();
    let mut vcpu = AgentPort::power_on(&image, &vm).unwrap();
    let mut machine = vcpu.checkpoint().unwrap().vm_fork(1).unwrap().remove(0);
    let mut uart = Uart::new(4096);
    let mut tap = VirtioTap::new(VmId::new("boot").unwrap(), 16);
    let mut port = AgentPort::new(&vcpu);
    let mut handler = Tapped::new(&vm, &mut tap, &mut port).with_uart(&mut uart);
    let stop = machine.run(&mut vcpu, &mut handler, PLENTY).unwrap();
    assert_eq!((stop, port.take_exit_code()), (Stop::Canceled, Some(0)));
    let mut stage = Stage {
        vm: &vm,
        vcpu: &mut vcpu,
    };
    test(&mut stage, &court, &task, machine);
}

#[track_caller]
pub fn refused<T: std::fmt::Debug>(answer: Result<T, ActionableRefusal>, code: RefusalCode) {
    let refusal = answer.unwrap_err();
    assert_eq!(refusal.refusal_code, code, "{refusal}");
}

pub fn first_epoch() -> Epoch {
    Epoch::FIRST
}

pub fn denied(events: &[TapEvent]) -> usize {
    let denied = events.iter().filter(|e| e.kind == TapEventKind::Denied);
    denied.count()
}
