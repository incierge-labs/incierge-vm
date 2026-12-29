// SPDX-License-Identifier: Apache-2.0
//! Checkpoints, forks and rewinds of guests on a real vCPU. The test binary
//! must be signed with `entitlements.plist`, as `scripts/verify_gate.sh` does.

#[macro_use]
mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::thread;
use std::time::{Duration, Instant};

use ivm_vmm::{
    Access, Exit, Fault, Handler, PAGE_SIZE, Perms, Reg, Stop, SysReg, Vcpu, Vm, VmCheckpoint,
};

use common::{
    DATA, Nothing, PLENTY, RAM, RAM_SIZE, STACK_TOP, boot, exclusive, power_off, read_u64, vm_with,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// Run a guest that is expected to get to `HVC #imm` by itself.
#[track_caller]
fn run_to_hvc(vcpu: &mut Vcpu, imm: u16) {
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm });
}

#[test]
fn a_child_cannot_reclaim_an_execution_it_ran_under_before_reassignment() {
    use ivm_proto::Epoch;
    use ivm_vmm::Error;

    let _guard = exclusive();
    let vm = vm_with(guest!("mov x1, #42", "hvc #1"));
    let mut host = boot(&vm);
    for (succeed, mut child) in [false, true].into_iter().zip(host.vm_fork(2).unwrap()) {
        let first = child.identity().clone();
        child.succeed(first.clone(), Epoch(7)).unwrap();
        child.enter(&mut host, |cpu| run_to_hvc(cpu, 1)).unwrap();
        if succeed {
            child.succeed(first.resume(), Epoch(7)).unwrap();
        } else {
            child.assume_identity(first.resume()).unwrap();
        }
        let restored = child.checkpoint().unwrap().thaw();
        for mut current in [child, restored] {
            assert_eq!(current.reg(Reg::x(1)), 42);
            assert!(matches!(
                current.succeed(first.clone(), Epoch(8)),
                Err(Error::Superseded("execution"))
            ));
            assert!(matches!(
                current.assume_identity(first.clone()),
                Err(Error::Superseded("execution"))
            ));
            current.succeed(first.resume(), Epoch(8)).unwrap();
        }
    }
}

/// The words of a guest's RAM from `DATA` on.
fn words<const N: usize>(read: impl Fn(u64, &mut [u8]) -> ivm_vmm::Result<()>) -> [u64; N] {
    std::array::from_fn(|n| {
        let mut bytes = [0; 8];
        read(DATA + 8 * n as u64, &mut bytes).unwrap();
        u64::from_le_bytes(bytes)
    })
}

fn all_regs() -> impl Iterator<Item = Reg> {
    (0..=30)
        .map(Reg::x)
        .chain([Reg::PC, Reg::FPCR, Reg::FPSR, Reg::CPSR])
}

/// Everything about the vCPU that is not a clock.
fn cpu_state(vcpu: &Vcpu) -> (Vec<u64>, Vec<u64>, Vec<u128>) {
    (
        all_regs().map(|r| vcpu.reg(r).unwrap()).collect(),
        SysReg::ALL
            .iter()
            .map(|&r| vcpu.sys_reg(r).unwrap())
            .collect(),
        (0..32).map(|n| vcpu.simd_reg(n).unwrap()).collect(),
    )
}

/// Answers `HVC #2` with `input` and logs the reports made with `HVC #3`.
struct Branch {
    input: u64,
    reports: Vec<u64>,
}

impl Branch {
    fn new(input: u64) -> Self {
        Self {
            input,
            reports: Vec::new(),
        }
    }
}

impl Handler for Branch {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        match imm {
            2 => self.input,
            3 => {
                self.reports.push(args[0]);
                0
            }
            _ => panic!("unexpected HVC #{imm}"),
        }
    }
}

/// Counts to 1000 into `DATA`, pauses, asks for an input, mixes it with the
/// count 100 times by way of RAM, reports the result and powers off.
fn mixer() -> &'static [u8] {
    guest!(
        "movz x9, #0x4000, lsl #16",
        "movk x9, #0x4000",
        "mov x19, #0",
        "10:",
        "add x19, x19, #1",
        "str x19, [x9]",
        "cmp x19, #1000",
        "b.ne 10b",
        "hvc #1",
        "hvc #2",
        "str x0, [x9, #8]",
        "mov x10, #100",
        "20:",
        "ldp x11, x12, [x9]",
        "madd x11, x11, x12, x10",
        "str x11, [x9]",
        "str x11, [sp, #-16]!",
        "subs x10, x10, #1",
        "b.ne 20b",
        "mov x0, x11",
        "hvc #3",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
    )
}

/// What [`mixer`] reports.
fn mixed(input: u64) -> u64 {
    (1..=100).rev().fold(1000, |value: u64, round| {
        value.wrapping_mul(input).wrapping_add(round)
    })
}

#[test]
fn three_branches_diverge_then_corruption_is_rewound_and_replayed() {
    let _guard = exclusive();
    let vm = vm_with(mixer());
    let mut vcpu = boot(&vm);
    run_to_hvc(&mut vcpu, 1);
    let paused_at = RAM + 8 * 4;
    assert_eq!(vcpu.reg(Reg::PC).unwrap(), paused_at);
    assert_eq!(read_u64(&vm, DATA), 1000);
    let paused = cpu_state(&vcpu);

    let checkpoint = vcpu.checkpoint().unwrap();
    let mut children = checkpoint.vm_fork(3).unwrap();
    let inputs = [3, 5, 0xdead_beef_0000_0007];
    for (child, input) in children.iter_mut().zip(inputs) {
        assert_eq!(child.reg(Reg::PC), paused_at);
        let mut host = Branch::new(input);
        let stop = child.run(&mut vcpu, &mut host, PLENTY).unwrap();
        assert_eq!(stop, Stop::PowerOff);
        assert_eq!(host.reports, [mixed(input)]);
    }
    // Every branch still has its own RAM now that all of them have run.
    for (child, input) in children.iter().zip(inputs) {
        assert_eq!(words(|a, b| child.read(a, b)), [mixed(input), input]);
    }
    // Neither the parent nor the checkpoint has noticed.
    assert_eq!(cpu_state(&vcpu), paused);
    assert_eq!(words(|a, b| vm.read(a, b)), [1000, 0]);
    assert_eq!(words(|a, b| checkpoint.read(a, b)), [1000, 0]);

    // Corrupted data gives a wrong result.
    vm.write(DATA, &[0xff; 8]).unwrap();
    let mut host = Branch::new(inputs[0]);
    assert_eq!(vcpu.run(&mut host, PLENTY).unwrap(), Stop::PowerOff);
    assert_ne!(host.reports, [mixed(inputs[0])]);

    // Corrupt everything, code included. The guest cannot continue.
    vm.write(RAM, &vec![0; RAM_SIZE]).unwrap();
    vcpu.set_reg(Reg::PC, paused_at).unwrap();
    let stop = vcpu.run(&mut Branch::new(0), PLENTY).unwrap();
    assert_ne!(stop, Stop::PowerOff);

    let mut replays = Vec::new();
    for _ in 0..2 {
        vcpu.vm_rewind(&checkpoint).unwrap();
        assert_eq!(cpu_state(&vcpu), paused);
        let mut host = Branch::new(inputs[0]);
        assert_eq!(vcpu.run(&mut host, PLENTY).unwrap(), Stop::PowerOff);
        assert_eq!(host.reports, [mixed(inputs[0])]);
        let mut ram = vec![0; RAM_SIZE];
        vm.read(RAM, &mut ram).unwrap();
        replays.push((cpu_state(&vcpu), ram));
    }
    assert!(replays[0] == replays[1], "replays end in the same state");
    let mut ram = vec![0; RAM_SIZE];
    children[0].read(RAM, &mut ram).unwrap();
    assert!(ram == replays[0].1, "and in that of the branch");
}

#[test]
fn branches_that_take_turns_do_not_see_each_other() {
    let _guard = exclusive();
    // Adds x1 to a word in RAM, a general-purpose, a SIMD and a system
    // register, and carries a condition flag across the pause.
    let vm = vm_with(guest!(
        "10:",
        "ldr x3, [x2]",
        "add x3, x3, x1",
        "str x3, [x2]",
        "add x4, x4, x1",
        "fmov d9, x4",
        "msr TPIDR_EL1, x4",
        "cmp x1, #2",
        "hvc #1",
        "cset x5, eq",
        "fmov x6, d9",
        "mrs x7, TPIDR_EL1",
        "b 10b",
    ));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DATA).unwrap();
    run_to_hvc(&mut vcpu, 1);

    let mut children = vcpu.vm_fork(3).unwrap();
    for (child, step) in children.iter_mut().zip(1..) {
        child.set_reg(Reg::x(1), step);
    }
    for round in 1..=20 {
        for (child, step) in children.iter_mut().zip(1..) {
            child.enter(&mut vcpu, |vcpu| run_to_hvc(vcpu, 1)).unwrap();
            assert_eq!(words(|a, b| child.read(a, b)), [round * step]);
            assert_eq!(child.reg(Reg::x(4)), round * step);
            assert_eq!(child.sys_reg(SysReg::TPIDR_EL1), round * step);
            // From before the pause, in which the other branches ran.
            let before = (round - 1) * step;
            assert_eq!(child.reg(Reg::x(6)), before);
            assert_eq!(child.reg(Reg::x(7)), before);
            if round > 1 {
                assert_eq!(child.reg(Reg::x(5)), u64::from(step == 2));
            }
        }
    }
    assert_eq!(read_u64(&vm, DATA), 0, "the parent's step is 0");
}

#[test]
fn live_writes_do_not_reach_a_checkpoint() {
    let _guard = exclusive();
    // The guest writes by itself, so the kernel must catch writes made through
    // the guest's mapping, not only those of the host.
    let vm = vm_with(guest!("10:", "hvc #1", "str x1, [x2]", "b 10b"));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DATA).unwrap();
    run_to_hvc(&mut vcpu, 1);

    let mut checkpoints = Vec::new();
    for value in 1..=8 {
        vcpu.set_reg(Reg::x(1), value).unwrap();
        run_to_hvc(&mut vcpu, 1);
        assert_eq!(read_u64(&vm, DATA), value);
        checkpoints.push(vcpu.checkpoint().unwrap());
    }
    vm.write(DATA, &99_u64.to_le_bytes()).unwrap();
    let data = |c: &VmCheckpoint| words::<1>(|a, b| c.read(a, b))[0];
    assert!(checkpoints.iter().map(data).eq(1..=8));

    // Time travel in any order, and with others already dropped.
    for index in [6, 1, 4] {
        let checkpoint = checkpoints.remove(index);
        vcpu.vm_rewind(&checkpoint).unwrap();
        assert_eq!(read_u64(&vm, DATA), data(&checkpoint));
        assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), data(&checkpoint));
        vcpu.set_reg(Reg::x(1), 1000).unwrap();
        run_to_hvc(&mut vcpu, 1);
        assert_eq!(read_u64(&vm, DATA), 1000);
        assert_ne!(data(&checkpoint), 1000);
    }
    assert!(checkpoints.iter().map(data).eq([1, 3, 4, 5, 8]));
}

#[test]
fn rewind_restores_every_register() {
    let _guard = exclusive();
    let vm = vm_with(power_off());
    let mut vcpu = boot(&vm);
    // Registers keep only the bits they implement. Setting everything to one
    // value and then to its complement changes all that can change.
    let fill = |vcpu: &mut Vcpu, value: u64| {
        for reg in all_regs().filter(|&r| r != Reg::CPSR) {
            vcpu.set_reg(reg, value).unwrap();
        }
        let flags = value & (0xf << 28);
        vcpu.set_reg(Reg::CPSR, flags | 0x3c5).unwrap();
        for (n, &reg) in (0..).zip(SysReg::ALL) {
            let value = match reg {
                // The framework accepts only the bit that selects TSO.
                SysReg::ACTLR_EL1 => value & 0b10,
                _ => value.rotate_left(n),
            };
            vcpu.set_sys_reg(reg, value).unwrap();
        }
        for n in 0..32 {
            let value = u128::from(value) << 64 | u128::from(!value.rotate_left(n.into()));
            vcpu.set_simd_reg(n, value).unwrap();
        }
    };
    fill(&mut vcpu, 0x0123_4567_89ab_cdef);
    let before = cpu_state(&vcpu);
    let checkpoint = vcpu.checkpoint().unwrap();
    fill(&mut vcpu, !0x0123_4567_89ab_cdef);
    let clobbered = cpu_state(&vcpu);

    // Control: hardly anything survived.
    for (n, reg) in all_regs().enumerate() {
        assert_ne!(clobbered.0[n], before.0[n], "{reg:?}");
    }
    for (n, reg) in SysReg::ALL.iter().enumerate() {
        assert_ne!(clobbered.1[n], before.1[n], "{reg:?}");
    }
    assert!(clobbered.2.iter().zip(&before.2).all(|(a, b)| a != b));

    vcpu.vm_rewind(&checkpoint).unwrap();
    assert_eq!(cpu_state(&vcpu), before);
    for (n, reg) in all_regs().enumerate() {
        assert_eq!(checkpoint.reg(reg), before.0[n], "{reg:?}");
    }
    for (n, &reg) in SysReg::ALL.iter().enumerate() {
        assert_eq!(checkpoint.sys_reg(reg), before.1[n], "{reg:?}");
    }
}

#[test]
fn guest_finds_its_own_register_writes_restored() {
    let _guard = exclusive();
    // Reads back what the previous iteration wrote, then writes x1.
    let vm = vm_with(guest!(
        "10:",
        "hvc #1",
        "mrs x10, TTBR0_EL1",
        "mrs x11, ELR_EL1",
        "mrs x12, TPIDRRO_EL0",
        "mrs x13, SP_EL0",
        "mrs x14, S3_0_C2_C1_0", // APIAKEYLO_EL1
        "mrs x15, DBGBVR0_EL1",
        "fmov x16, d0",
        "fmov x17, v31.d[1]",
        "mov x18, sp",
        "hvc #2",
        "msr TTBR0_EL1, x1",
        "msr ELR_EL1, x1",
        "msr TPIDRRO_EL0, x1",
        "msr SP_EL0, x1",
        "msr S3_0_C2_C1_0, x1",
        "msr DBGBVR0_EL1, x1",
        "fmov d0, x1",
        "fmov v31.d[1], x1",
        "mov sp, x1",
        "b 10b",
    ));
    // All of these registers implement the bits used here.
    const A: u64 = 0x1234_5670;
    const B: u64 = 0x2bad_cafe_0000;
    let mut vcpu = boot(&vm);
    let write = |vcpu: &mut Vcpu, value| {
        run_to_hvc(vcpu, 2);
        vcpu.set_reg(Reg::x(1), value).unwrap();
        run_to_hvc(vcpu, 1);
    };
    let read = |vcpu: &mut Vcpu| -> Vec<u64> {
        run_to_hvc(vcpu, 2);
        (10..=18).map(|n| vcpu.reg(Reg::x(n)).unwrap()).collect()
    };
    run_to_hvc(&mut vcpu, 1);
    write(&mut vcpu, A);
    let checkpoint = vcpu.checkpoint().unwrap();
    write(&mut vcpu, B);
    assert_eq!(read(&mut vcpu), [B; 9], "control: the guest overwrote them");
    vcpu.vm_rewind(&checkpoint).unwrap();
    assert_eq!(read(&mut vcpu), [A; 9]);
}

#[test]
fn checkpoint_continues_in_a_new_vm_with_its_memory_layout() {
    let _guard = exclusive();
    const ROM: u64 = 0x1000_0000;
    let code = guest!("hvc #1", "ldr x1, [x2]", "hvc #2", "str x1, [x2]", "hvc #3");
    let checkpoint = {
        let mut vm = vm_with(code);
        vm.map_ram(ROM, PAGE_SIZE, Perms::R).unwrap();
        vm.write(ROM, &0xabcd_u64.to_le_bytes()).unwrap();
        let mut vcpu = boot(&vm);
        vcpu.set_reg(Reg::x(2), ROM).unwrap();
        run_to_hvc(&mut vcpu, 1);
        vcpu.checkpoint().unwrap()
    };

    // The first VM is gone. This one has different RAM, and none of the code.
    const OTHER: u64 = 0x7000_0000;
    let mut vm = Vm::new().unwrap();
    vm.map_ram(OTHER, PAGE_SIZE, Perms::RW).unwrap();
    let mut vcpu = Vcpu::new(&vm, OTHER, OTHER).unwrap();
    vcpu.vm_rewind(&checkpoint).unwrap();
    assert!(vm.is_ram(ROM) && vm.is_ram(RAM) && !vm.is_ram(OTHER));
    run_to_hvc(&mut vcpu, 2);
    assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 0xabcd);
    assert_eq!(
        vcpu.run(&mut Nothing, PLENTY).unwrap(),
        Stop::Fault(Fault {
            access: Access::Write,
            ipa: ROM,
            pc: RAM + 3 * 4,
        }),
        "read-only RAM is still read-only"
    );

    // What the rewind removed is gone for the guest too.
    vcpu.set_reg(Reg::PC, RAM + 4).unwrap();
    vcpu.set_reg(Reg::x(2), OTHER).unwrap();
    let stop = vcpu.run(&mut Nothing, PLENTY).unwrap();
    assert!(matches!(stop, Stop::Fault(f) if f.ipa == OTHER), "{stop:?}");
}

#[test]
fn children_can_be_forked_again() {
    let _guard = exclusive();
    let vm = vm_with(guest!("10:", "hvc #1", "str x1, [x2], #8", "b 10b"));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DATA).unwrap();
    run_to_hvc(&mut vcpu, 1);

    let step = |child: &mut ivm_vmm::ChildVm, vcpu: &mut Vcpu, value| {
        child.set_reg(Reg::x(1), value);
        child.enter(vcpu, |vcpu| run_to_hvc(vcpu, 1)).unwrap();
    };
    let mut child = vcpu.vm_fork(1).unwrap().remove(0);
    step(&mut child, &mut vcpu, 1);
    let mut grandchildren = child.checkpoint().unwrap().vm_fork(2).unwrap();
    // The line of descent ends, but its pages live on.
    step(&mut child, &mut vcpu, 2);
    assert_eq!(words(|a, b| child.read(a, b)), [1, 2, 0]);
    drop(child);
    for (grandchild, value) in grandchildren.iter_mut().zip(10..) {
        step(grandchild, &mut vcpu, value);
        step(grandchild, &mut vcpu, value + 10);
    }
    let ram = |n: usize| words(|a, b| grandchildren[n].read(a, b));
    assert_eq!(ram(0), [1, 10, 20]);
    assert_eq!(ram(1), [1, 11, 21]);
    assert_eq!(words(|a, b| vm.read(a, b)), [0; 3]);
}

#[test]
fn address_translations_do_not_leak_between_branches() {
    let _guard = exclusive();
    // With the MMU on, the TLB caches where the page at `VIRTUAL` is. That
    // differs between two branches with the same address space ID.
    const TABLES: u64 = 0x6000_0000;
    const LEVEL_3: u64 = TABLES + PAGE;
    const VIRTUAL: u64 = RAM + 100 * PAGE;
    let page = |ipa: u64| {
        let (valid_page, inner_shareable, accessed) = (0b11, 0b11 << 8, 1 << 10);
        ipa | valid_page | inner_shareable | accessed
    };
    let entry = |table: u64, index: u64| table + 8 * index;

    let mut vm = vm_with(guest!("10:", "ldr x1, [x2]", "hvc #1", "b 10b"));
    vm.map_ram(TABLES, 2 * PAGE_SIZE, Perms::RW).unwrap();
    let write = |ipa: u64, value: u64| vm.write(ipa, &value.to_le_bytes()).unwrap();
    // 36-bit addresses in 16 KiB pages take two levels of tables.
    write(entry(TABLES, RAM >> 25), LEVEL_3 | 0b11);
    write(entry(LEVEL_3, 0), page(RAM));
    write(entry(LEVEL_3, 100), page(RAM + PAGE));
    write(RAM + PAGE, 0xaaaa);
    write(RAM + 2 * PAGE, 0xbbbb);

    let mut vcpu = boot(&vm);
    let cacheable_16k_36_bit = 28 | 1 << 8 | 1 << 10 | 0b11 << 12 | 0b10 << 14 | 1 << 23 | 1 << 32;
    let mmu_and_caches = 1 | 1 << 2 | 1 << 12;
    let sctlr = vcpu.sys_reg(SysReg::SCTLR_EL1).unwrap();
    for (reg, value) in [
        (SysReg::MAIR_EL1, 0xff),
        (SysReg::TCR_EL1, cacheable_16k_36_bit),
        (SysReg::TTBR0_EL1, TABLES),
        (SysReg::SCTLR_EL1, sctlr | mmu_and_caches),
    ] {
        vcpu.set_sys_reg(reg, value).unwrap();
    }
    vcpu.set_reg(Reg::x(2), VIRTUAL).unwrap();
    run_to_hvc(&mut vcpu, 1);
    assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 0xaaaa);

    let checkpoint = vcpu.checkpoint().unwrap();
    let mut children = checkpoint.vm_fork(2).unwrap();
    let moved = page(RAM + 2 * PAGE).to_le_bytes();
    children[1].write(entry(LEVEL_3, 100), &moved).unwrap();
    for _ in 0..50 {
        for (child, expected) in children.iter_mut().zip([0xaaaa, 0xbbbb]) {
            child.enter(&mut vcpu, |vcpu| run_to_hvc(vcpu, 1)).unwrap();
            assert_eq!(child.reg(Reg::x(1)), expected);
        }
    }
}

#[test]
fn guest_time_stands_still_between_checkpoint_and_rewind() {
    let _guard = exclusive();
    const PAUSE: Duration = Duration::from_millis(50);
    let vm = vm_with(guest!(
        "mrs x3, CNTFRQ_EL0",
        "10:",
        "isb",
        "mrs x1, CNTVCT_EL0",
        "hvc #1",
        "b 10b",
    ));
    let mut vcpu = boot(&vm);
    run_to_hvc(&mut vcpu, 1);
    let start = vcpu.reg(Reg::x(1)).unwrap();
    let frequency = vcpu.reg(Reg::x(3)).unwrap();
    let pause = frequency * PAUSE.as_millis() as u64 / 1000;
    let checkpoint = vcpu.checkpoint().unwrap();
    let mut child = checkpoint.vm_fork(1).unwrap().remove(0);
    thread::sleep(PAUSE);

    child.enter(&mut vcpu, |vcpu| run_to_hvc(vcpu, 1)).unwrap();
    // Control: the parent stayed on the hardware and has seen time pass.
    run_to_hvc(&mut vcpu, 1);
    let parent = vcpu.reg(Reg::x(1)).unwrap() - start;
    assert!(parent >= pause, "{parent} of {pause} ticks");
    vcpu.vm_rewind(&checkpoint).unwrap();
    run_to_hvc(&mut vcpu, 1);
    for after in [child.reg(Reg::x(1)), vcpu.reg(Reg::x(1)).unwrap()] {
        assert!(after > start, "time does not go backwards");
        assert!(after - start < pause, "{} of {pause} ticks", after - start);
    }
}

#[test]
fn rewind_rearms_a_timer_that_has_fired() {
    let _guard = exclusive();
    // Starts a timer that expires at once, then loops until x1 is set, or for
    // long enough that the timer must have interrupted it.
    let vm = vm_with(guest!(
        "msr CNTV_CVAL_EL0, xzr",
        "mov x3, #1",
        "hvc #1",
        "msr CNTV_CTL_EL0, x3",
        "isb",
        "movz x4, #0x1000, lsl #16",
        "10:",
        "subs x4, x4, #1",
        "b.eq 20f",
        "cbz x1, 10b",
        "20:",
        "hvc #2",
    ));
    let mut vcpu = boot(&vm);
    run_to_hvc(&mut vcpu, 1);
    let checkpoint = vcpu.checkpoint().unwrap();
    for _ in 0..2 {
        assert_eq!(vcpu.run_once().unwrap(), Exit::VtimerActivated);
        // Control: having fired, it is masked and does not fire again.
        vcpu.set_reg(Reg::x(1), 1).unwrap();
        run_to_hvc(&mut vcpu, 2);
        vcpu.vm_rewind(&checkpoint).unwrap();
        assert_eq!(vcpu.sys_reg(SysReg::CNTV_CTL_EL0).unwrap() & 1, 0);
    }
}

#[test]
fn parent_is_back_after_a_child_hangs_or_its_handler_panics() {
    let _guard = exclusive();
    let vm = vm_with(guest!("hvc #1", "str x1, [x2]", "hvc #2", "b ."));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DATA).unwrap();
    run_to_hvc(&mut vcpu, 1);
    let before = cpu_state(&vcpu);
    let mut children = vcpu.vm_fork(2).unwrap();
    children.iter_mut().for_each(|c| c.set_reg(Reg::x(1), 7));

    let limit = Duration::from_millis(20);
    let stop = children[0].run(&mut vcpu, &mut Nothing, limit).unwrap();
    assert_eq!(stop, Stop::TimedOut);

    struct Panics(ivm_vmm::CancelHandle);
    impl Handler for Panics {
        fn hypercall(&mut self, _: u16, _: &[u64; 8]) -> u64 {
            self.0.cancel().unwrap();
            panic!("this panic is part of the test")
        }
    }
    let mut handler = Panics(vcpu.cancel_handle());
    let panicking = AssertUnwindSafe(|| children[1].run(&mut vcpu, &mut handler, PLENTY));
    assert!(catch_unwind(panicking).is_err());

    for child in &children {
        assert_eq!(child.reg(Reg::PC), RAM + 3 * 4);
        assert_eq!(words(|a, b| child.read(a, b)), [7]);
    }
    assert_eq!(cpu_state(&vcpu), before);
    assert_eq!(read_u64(&vm, DATA), 0);
    run_to_hvc(&mut vcpu, 2);
}

#[test]
fn fork_and_rewind_take_less_than_a_millisecond() {
    let _guard = exclusive();
    const SIZE: usize = 64 << 20;
    const BIG: u64 = 0x8000_0000;
    // Writes x1 to every page from x2 to x3.
    let mut vm = vm_with(guest!(
        "10:",
        "hvc #1",
        "mov x4, x2",
        "20:",
        "str x1, [x4]",
        "add x4, x4, #0x4, lsl #12",
        "cmp x4, x3",
        "b.ne 20b",
        "b 10b",
    ));
    vm.map_ram(BIG, SIZE, Perms::RW).unwrap();
    let mut vcpu = Vcpu::new(&vm, RAM, STACK_TOP).unwrap();
    vcpu.set_reg(Reg::x(1), 1).unwrap();
    vcpu.set_reg(Reg::x(2), BIG).unwrap();
    vcpu.set_reg(Reg::x(3), BIG + SIZE as u64).unwrap();
    run_to_hvc(&mut vcpu, 1);
    run_to_hvc(&mut vcpu, 1);
    let everywhere = |vm: &Vm, value| {
        (0..SIZE / PAGE_SIZE).all(|n| read_u64(vm, BIG + n as u64 * PAGE) == value)
    };
    assert!(everywhere(&vm, 1));

    // The best of a few, as the machine may be busy with other things.
    let mut best = [Duration::MAX; 4];
    let mut split = Duration::MAX;
    for _ in 0..10 {
        let split_start = Instant::now();
        let checkpoint = vcpu.checkpoint().unwrap();
        let checkpointed = split_start.elapsed();
        let start = Instant::now();
        let mut children = checkpoint.vm_fork(3).unwrap();
        let forked = start.elapsed();
        let start = Instant::now();
        let ready = children[0].enter(&mut vcpu, |_| Instant::now()).unwrap();
        let entered = ready.duration_since(start);
        split = split.min(ready.duration_since(split_start));

        // Corrupt all pages, so that none is shared with the checkpoint.
        vcpu.set_reg(Reg::x(1), 2).unwrap();
        run_to_hvc(&mut vcpu, 1);
        assert!(everywhere(&vm, 2));
        let start = Instant::now();
        vcpu.vm_rewind(&checkpoint).unwrap();
        let rewound = start.elapsed();
        assert!(everywhere(&vm, 1));
        drop(children);
        for (best, time) in best
            .iter_mut()
            .zip([checkpointed, forked, entered, rewound])
        {
            *best = time.min(*best);
        }
    }
    let [checkpoint, fork, enter, rewind] = best;
    println!(
        "64 MiB: checkpoint {checkpoint:?}, 3 forks {fork:?}, enter {enter:?}, rewind {rewind:?}, split {split:?}"
    );
    // From a running parent to a child ready to execute its next instruction.
    assert!(
        split < Duration::from_millis(1),
        "split {split:?}, phases {best:?}"
    );
    assert!(rewind < Duration::from_millis(1), "{best:?}");
}

#[test]
fn copies_and_rewound_machines_have_identities_of_their_own() {
    let _guard = exclusive();
    let vm = vm_with(mixer());
    let mut vcpu = boot(&vm);
    run_to_hvc(&mut vcpu, 1);
    let root = vcpu.identity().clone();
    assert!(root.may_commit() && root.may_act_irreversibly());

    let checkpoint = vcpu.checkpoint().unwrap();
    let mut children = checkpoint.vm_fork(8).unwrap();
    children.extend(children[0].checkpoint().unwrap().vm_fork(1).unwrap());
    let mut vms: Vec<_> = children.iter().map(|c| c.identity().vm().clone()).collect();
    let mut executions: Vec<_> = children
        .iter()
        .map(|c| c.identity().execution().clone())
        .collect();
    vms.push(root.vm().clone());
    executions.push(root.execution().clone());
    vms.sort();
    vms.dedup();
    executions.sort();
    executions.dedup();
    assert_eq!((vms.len(), executions.len()), (10, 10));
    for child in &children {
        assert!(!child.identity().may_commit());
        assert!(!child.identity().may_act_irreversibly());
    }

    // The identity goes with the machine onto the hardware, and off it again.
    let of_child = children[0].identity().clone();
    let on_hardware = children[0]
        .enter(&mut vcpu, |vcpu| vcpu.identity().clone())
        .unwrap();
    assert_eq!(on_hardware, of_child);
    assert_eq!(children[0].identity(), &of_child);
    assert_eq!(
        vcpu.identity(),
        &root,
        "forking has not changed the original"
    );

    vcpu.vm_rewind(&checkpoint).unwrap();
    let rewound = vcpu.identity();
    assert_eq!(rewound.vm(), root.vm());
    assert_ne!(rewound.execution(), root.execution());
    assert!(rewound.may_commit() && !rewound.may_act_irreversibly());
}

#[test]
fn a_late_cancel_can_be_kept_from_stopping_the_next_run() {
    let _guard = exclusive();
    let vm = vm_with(power_off());
    let mut vcpu = boot(&vm);
    vcpu.cancel_handle().cancel().unwrap();
    assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::Canceled);
    vcpu.cancel_handle().cancel().unwrap();
    vcpu.discard_cancel();
    assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
}

#[test]
fn waiting_after_rewind_does_not_charge_virtual_time() {
    let _guard = exclusive();
    let vm = vm_with(guest!(
        "mrs x3, CNTFRQ_EL0",
        "isb",
        "mrs x1, CNTVCT_EL0",
        "hvc #1",
        "isb",
        "mrs x2, CNTVCT_EL0",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
    ));
    let mut cpu = boot(&vm);
    run_to_hvc(&mut cpu, 1);
    let start = cpu.reg(Reg::x(1)).unwrap();
    let hz = cpu.reg(Reg::x(3)).unwrap();
    let saved = cpu.checkpoint().unwrap();
    let pause = Duration::from_millis(100);
    thread::sleep(pause);
    assert_eq!(cpu.run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
    assert!(cpu.reg(Reg::x(2)).unwrap() - start >= hz / 10);

    cpu.vm_rewind(&saved).unwrap();
    thread::sleep(pause);
    // A canceled entry and another checkpoint must not consume the offset.
    cpu.cancel_handle().cancel().unwrap();
    assert_eq!(cpu.run(&mut Nothing, PLENTY).unwrap(), Stop::Canceled);
    let again = cpu.checkpoint().unwrap();
    for rewind in [false, true] {
        if rewind {
            cpu.vm_rewind(&again).unwrap();
        }
        thread::sleep(pause);
        assert_eq!(cpu.run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
        let ticks = cpu.reg(Reg::x(2)).unwrap() - start;
        assert!(ticks > 0 && ticks < hz / 50, "{ticks} ticks at {hz} Hz");
    }
}

#[test]
fn feature_baseline_matches_guest_and_is_checked_before_restore() {
    use ivm_proto::Sha256Digest;
    use ivm_vmm::{CheckpointFile, Error};

    let _guard = exclusive();
    let vm = vm_with(guest!("mrs x1, ID_AA64PFR1_EL1", "hvc #1"));
    let mut cpu = boot(&vm);
    run_to_hvc(&mut cpu, 1);
    let pfr1 = cpu.reg(Reg::x(1)).unwrap();
    assert_eq!(pfr1, cpu.features().id_aa64pfr1_el1);
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("original");
    cpu.checkpoint().unwrap().save(&original).unwrap();
    let saved = CheckpointFile::open(&original).unwrap().load().unwrap();
    cpu.vm_rewind(&saved).unwrap();

    // A valid header digest and RAM do not establish CPU compatibility.
    let mut file = std::fs::read(&original).unwrap();
    let len = u64::from_le_bytes(file[8..16].try_into().unwrap()) as usize;
    let mut header: serde_json::Value = serde_json::from_slice(&file[48..48 + len]).unwrap();
    let id = &mut header["machine"]["features"]["id_aa64pfr1_el1"];
    assert_eq!(id.as_u64(), Some(pfr1));
    *id = (pfr1 ^ (1 << 24)).into();
    let text = serde_json::to_vec(&header).unwrap();
    assert!(48 + text.len() <= PAGE_SIZE);
    file[8..16].copy_from_slice(&(text.len() as u64).to_le_bytes());
    file[16..48].copy_from_slice(&Sha256Digest::of(&text).0);
    file[48..48 + text.len()].copy_from_slice(&text);
    let path = dir.path().join("different");
    std::fs::write(&path, file).unwrap();
    let other = CheckpointFile::open(&path).unwrap().load().unwrap();
    cpu.set_reg(Reg::x(1), 42).unwrap();
    let incompatible =
        |e| matches!(e, Error::InvalidCheckpoint(why) if why.contains("incompatible CPU"));
    assert!(incompatible(cpu.vm_rewind(&other).unwrap_err()));
    let mut child = other.thaw();
    assert!(incompatible(
        child
            .enter(&mut cpu, |_| panic!("unexpected entry"))
            .unwrap_err()
    ));
    assert_eq!(cpu.reg(Reg::x(1)).unwrap(), 42);
    cpu.vm_rewind(&saved).unwrap();
    assert_eq!(cpu.reg(Reg::x(1)).unwrap(), pfr1);
}
