// SPDX-License-Identifier: Apache-2.0
//! Single-use HVF sibling. The only mutable part of the trial image is
//! length-prefixed, non-executable candidate data. The reader and tests are frozen.
use ivm_attest::Attestor;
use ivm_devices::{
    BlobStore, DoneGate, VirtioTap,
    gate::{Candidate, Purpose},
};
use ivm_oracle::{
    Archive, Claim, Claims, Court, Patch, Program, Scenario, VerifierVm,
    claims::{Evidence, Log},
    court::Maker,
    isolated::Stage,
    trial::{self, Layout, Outcome},
};
use ivm_proto::{
    AgentId, Epoch, ExecutionId, MediaType, TapEventKind, TaskId, VmId,
    wire::{Reader, Writer},
};
use ivm_vmm::{Hvf, KernelImage, PAGE_SIZE, Perms, Reg, Vcpu, Vm, VmCheckpoint};
use std::{
    fs,
    io::{self, Read, Write},
    sync::Arc,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const CODE: u64 = 0x40000000;
const DATA: u64 = 0x41000000;
const INPUT: u64 = 0x42000000;
const OUTPUT: u64 = 0x43000000;
/// The longest data that ends before the input starts, with its length in front of it.
const MAX_CASE: usize = (INPUT - DATA) as usize - 8;
const _: () = assert!((8 + MAX_CASE).next_multiple_of(PAGE_SIZE) as u64 <= INPUT - DATA);
const TIME: Duration = Duration::from_secs(2);
const KERNEL: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/guest/aarch64-unknown-none/release/ivm-guest-kernel"
));

fn checkpoint(data: &[u8], query: &[u8]) -> Result<VmCheckpoint> {
    let mut vm = Vm::new()?;
    vm.map_ram(CODE, PAGE_SIZE, Perms::RX)?;
    vm.map_ram(DATA, data.len().next_multiple_of(PAGE_SIZE), Perms::R)?;
    vm.map_ram(INPUT, PAGE_SIZE, Perms::R)?;
    vm.map_ram(OUTPUT, PAGE_SIZE, Perms::RW)?;
    // Read min(requested, available) bytes at a checked offset. X4 names
    // the immutable length-prefixed data. X0 and X2 are the trial ABI buffers.
    let (start, end): (*const u8, *const u8);
    // SAFETY: only the two ADRs and branch execute on the host. The interval
    // between the labels lies in one immutable text section.
    let code = unsafe {
        std::arch::asm!(
            "adr {start}, 20f","adr {end}, 21f","b 21f","20:",
            "ldp x5,x6,[x0]","ldr x7,[x4],#8","mov x1,#0",
            "cmp x5,x7","b.hs 3f","sub x7,x7,x5","cmp x6,x7",
            "csel x1,x6,x7,lo","cmp x1,x3","b.hi 4f","cbz x1,3f",
            "add x4,x4,x5","mov x8,#0",
            "2: ldrb w9,[x4,x8]","strb w9,[x2,x8]","add x8,x8,#1","cmp x8,x1","b.lo 2b",
            "3: mov x0,#0","hvc #0xd07","4: b .","21:",
            start=out(reg) start,end=out(reg) end,options(nomem,nostack,preserves_flags));
        std::slice::from_raw_parts(start, end.offset_from_unsigned(start))
    };
    vm.write(CODE, code)?;
    vm.write(DATA, data)?;
    vm.write(INPUT, query)?;
    let mut cpu = Vcpu::new(&vm, CODE, 0)?;
    for (n, value) in (0..).zip([INPUT, query.len() as u64, OUTPUT, PAGE_SIZE as u64, DATA]) {
        cpu.set_reg(Reg::x(n), value)?;
    }
    Ok(cpu.checkpoint()?)
}

fn main() -> Result<()> {
    let mut bytes = Vec::new();
    io::stdin().take(32 << 20).read_to_end(&mut bytes)?;
    let mut r = Reader::new(&bytes);
    let key = Arc::new(Attestor::open(r.bytes(1 << 20)?)?);
    let task = TaskId::new(r.text(128)?)?;
    let attempt = ExecutionId::new(r.text(128)?)?;
    let epoch = Epoch(r.u64()?);
    let objective = r.text(1 << 20)?;
    let offset = r.u64()?;
    let required = r.bytes(PAGE_SIZE)?;
    let previous = r.bytes(MAX_CASE)?;
    let artifact = r.bytes(MAX_CASE)?;
    let pins = r.bytes(32)?;
    r.finish()?;
    if !pins.is_empty()
        && (pins.len() != 32 || offset < 32 || artifact.len() < 32 || previous.len() < 32)
    {
        return Err("invalid workspace commitment".into());
    }
    let constraints = [required, pins].concat();
    if required.is_empty() || previous.is_empty() {
        return Err("missing frozen case".into());
    }
    let dir = tempfile::tempdir()?;
    let store = BlobStore::open(dir.path().join("cas"))?;
    let purpose = Purpose {
        task: task.clone(),
        objective: store.put(objective.as_bytes(), MediaType::text())?,
        constraints: store.put(&constraints, MediaType::octets())?,
    };
    let gate = DoneGate::create_at(
        &dir.path().join("gate"),
        key.clone(),
        store.clone(),
        purpose,
        epoch,
    )?;
    let query = |at, count| Writer::new().u64(at).u64(count).finish();
    let input = query(offset, required.len() as u64);
    let expected = Outcome::completed(0, required);
    let size = 8 + previous.len().max(artifact.len());
    let image = |data: &[u8]| {
        let mut b = Writer::new().u64(data.len() as u64).raw(data).finish();
        b.resize(size, 0);
        b
    };
    let old = image(previous);
    let new = image(artifact);
    let program = Program {
        checkpoint: checkpoint(&old, &input)?,
        layout: Layout {
            code: DATA..DATA + size as u64,
            input: INPUT,
            input_capacity: PAGE_SIZE,
            output: OUTPUT,
            output_capacity: PAGE_SIZE,
        },
    };
    let archive = Archive::create(dir.path().join("past"), key)?;
    archive.freeze("previous-failure", &program.checkpoint, &expected)?;
    let mut edits = Vec::new();
    for (i, (a, b)) in old.chunks(65536).zip(new.chunks(65536)).enumerate() {
        if a != b {
            edits.push(trial::Edit {
                at: DATA + (i * 65536) as u64,
                old: a.into(),
                new: b.into(),
            });
        }
    }
    let patch = Patch(edits);
    let code = program.patched(&program.code()?, &patch)?;
    let oracle = ivm_server::engine::frozen_oracle(!pins.is_empty());
    let mut court = Court {
        program,
        oracle,
        regressions: archive.load()?,
        required: vec![input.clone()],
        scenarios: vec![
            Scenario::Repeat(input.clone()),
            Scenario::Later {
                input: input.clone(),
                ticks: 1 << 41,
            },
            Scenario::Boundary {
                input: input.clone(),
                expected,
            },
            Scenario::Boundary {
                input: query(u64::MAX, 1),
                expected: Outcome::completed(0, vec![]),
            },
        ],
        verifier: VerifierVm::prepare::<Hvf>(&KernelImage::parse(KERNEL)?)?,
        store: store.clone(),
        trial_timeout: TIME,
        verifier_timeout: TIME,
    };
    if !pins.is_empty() {
        // Trial data starts with the observed workspace commitment. Check
        // it independently of the implementation bytes and past failure.
        court.scenarios.push(Scenario::Boundary {
            input: query(0, 32),
            expected: Outcome::completed(0, pins),
        });
    }
    let vm = Vm::new()?;
    let mut cpu = Vcpu::new(&vm, CODE, 0)?;
    let mut stage = Stage {
        vm: &vm,
        vcpu: &mut cpu,
    };
    let record = trial::measure(stage.vcpu, &court.program, &code, &input, &attempt, TIME)?;
    let mut tap = VirtioTap::new(VmId::mint(), 64);
    tap.record(TapEventKind::Lifecycle, record.encode())
        .ok_or("lost execution")?;
    let mut log = Log::default();
    log.collect(&mut tap);
    let claims = Claims(vec![Claim::Ran {
        command: record.command,
        exit: 0,
    }]);
    let candidate = Candidate {
        task,
        attempt: attempt.clone(),
        epoch,
        artifact: store.put(&patch.encode(), Patch::media_type())?,
        claims: store.put(&claims.encode(), MediaType::octets())?,
    };
    let (ticket, _) = gate.submit(&candidate)?;
    let maker = Maker {
        agent: AgentId::new("court")?,
        evidence: Evidence {
            execution: &attempt,
            log: &log,
            workspace: None,
        },
        proposed: &[],
        parent: None,
        cost_micro_usd: 0,
    };
    let atom = court.judge(&mut stage, &gate, &ticket, &maker)?;
    let evidence = fs::read(store.path(&atom.value.experience().verification.evidence_digest))?;
    io::stdout().write_all(
        &Writer::new()
            .bytes(&atom.value.encode())
            .bytes(&atom.seal.0)
            .bytes(&evidence)
            .finish(),
    )?;
    Ok(())
}
