// SPDX-License-Identifier: Apache-2.0
//! The seam below the VMM: a guest on another backend, and one that fails. Both use the
//! real hypervisor. The test binary must be signed with `entitlements.plist`.

#[macro_use]
mod common;

use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::ops::Range;

use ivm_vmm::{
    Error, Exit, HvStatus, Hvf, HypervisorBackend, Interrupt, PAGE_SIZE, Perms, Reg, Result,
    SysReg, Vcpu, VcpuBackend, Vm,
};

use common::{DATA, RAM, RAM_SIZE, STACK_TOP, exclusive};

thread_local! {
    static CALLS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    /// How many bytes those that change the address space were about.
    static BYTES: Cell<usize> = const { Cell::new(0) };
    /// How many calls succeed before one fails.
    static UNTIL_FAILURE: Cell<Option<usize>> = const { Cell::new(None) };
    /// Calls that all fail once the first one has.
    static THEN_BROKEN: Cell<Option<&'static str>> = const { Cell::new(None) };
    static BROKEN: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// Let `calls` succeed, and then one fail. If there is a `then`, all calls of this name fail
/// from there on, until [`repair`].
fn fail_after(calls: usize, then: Option<&'static str>) {
    UNTIL_FAILURE.set(Some(calls));
    THEN_BROKEN.set(then);
}

fn repair() {
    assert_eq!(UNTIL_FAILURE.take(), None, "nothing has failed");
    BROKEN.take();
}

fn call(name: &'static str, len: usize) -> Result<()> {
    BYTES.set(BYTES.get() + len);
    CALLS.with_borrow_mut(|calls| calls.push(name));
    let failure = Err(Error::Hypervisor {
        call: name,
        status: HvStatus::NO_RESOURCES,
    });
    if BROKEN.get() == Some(name) {
        return failure;
    }
    match UNTIL_FAILURE.get() {
        Some(0) => {
            UNTIL_FAILURE.set(None);
            BROKEN.set(THEN_BROKEN.take());
            failure
        }
        left => {
            UNTIL_FAILURE.set(left.map(|n| n - 1));
            Ok(())
        }
    }
}

/// `Hypervisor.framework`, with calls that fail without having any effect.
struct Failing<const READS_RAM: bool>(Hvf);

impl<const READS_RAM: bool> HypervisorBackend for Failing<READS_RAM> {
    const NAME: &'static str = "test";
    const HOST_READS_RAM: bool = READS_RAM;
    type Vcpu = <Hvf as HypervisorBackend>::Vcpu;

    fn create_vm() -> Result<Self> {
        Ok(Self(Hvf::create_vm()?))
    }

    fn destroy(&mut self) -> Result<()> {
        self.0.destroy()
    }

    unsafe fn map(&self, host: *mut c_void, ipa: u64, len: usize, perms: Perms) -> Result<()> {
        call("map", len)?;
        // SAFETY: up to the caller.
        unsafe { self.0.map(host, ipa, len, perms) }
    }

    fn unmap(&self, ipa: u64, len: usize) -> Result<()> {
        call("unmap", len)?;
        self.0.unmap(ipa, len)
    }

    fn protect(&self, ipa: u64, len: usize, perms: Perms) -> Result<()> {
        call("protect", len)?;
        self.0.protect(ipa, len, perms)
    }

    fn create_vcpu(&self) -> Result<Self::Vcpu> {
        self.0.create_vcpu()
    }
}

/// Adds one to a word in each of two regions, over and over.
fn counter<B: HypervisorBackend>() -> Vm<B> {
    let mut vm = Vm::on_backend().unwrap();
    vm.map_ram(RAM, RAM_SIZE, Perms::RWX).unwrap();
    vm.map_ram(OTHER, OTHER_PAGES * PAGE_SIZE, Perms::RW)
        .unwrap();
    let code = guest!(
        "10:",
        "add x1, x1, #1",
        "str x1, [x2]",
        "str x1, [x3]",
        "hvc #1",
        "b 10b",
    );
    vm.write(RAM, code).unwrap();
    vm
}

const OTHER: u64 = 0x5000_0000;
const OTHER_PAGES: usize = 2048;
/// Pages that only the host writes to, enough that they are not copied one by one.
const MANY: Range<usize> = 100..900;

fn fill_many<B: HypervisorBackend>(vm: &Vm<B>, value: u8) {
    let bytes = vec![value; MANY.len() * PAGE_SIZE];
    vm.write(OTHER + (MANY.start * PAGE_SIZE) as u64, &bytes)
        .unwrap();
}

/// What is in all of them, and nothing else is anywhere around them.
fn many<B: HypervisorBackend>(vm: &Vm<B>) -> u8 {
    let mut bytes = vec![0; (OTHER_PAGES - 1) * PAGE_SIZE];
    vm.read(OTHER + PAGE_SIZE as u64, &mut bytes).unwrap();
    let (start, end) = ((MANY.start - 1) * PAGE_SIZE, (MANY.end - 1) * PAGE_SIZE);
    let value = bytes[start];
    assert!(bytes[start..end].iter().all(|&b| b == value));
    assert!(bytes[..start].iter().chain(&bytes[end..]).all(|&b| b == 0));
    value
}

fn boot<B: HypervisorBackend>(vm: &Vm<B>) -> Vcpu<'_, B> {
    let mut vcpu = Vcpu::new(vm, RAM, STACK_TOP).unwrap();
    vcpu.set_reg(Reg::x(2), DATA).unwrap();
    vcpu.set_reg(Reg::x(3), OTHER).unwrap();
    vcpu
}

/// One round of the guest, which must be the one after `count`.
#[track_caller]
fn step<B: HypervisorBackend>(vm: &Vm<B>, vcpu: &mut Vcpu<'_, B>, count: u64) {
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    assert_eq!(state(vm, vcpu), [count + 1; 3]);
}

fn state<B: HypervisorBackend>(vm: &Vm<B>, vcpu: &Vcpu<'_, B>) -> [u64; 3] {
    let word = |ipa| {
        let mut bytes = [0; 8];
        vm.read(ipa, &mut bytes).unwrap();
        u64::from_le_bytes(bytes)
    };
    [vcpu.reg(Reg::x(1)).unwrap(), word(DATA), word(OTHER)]
}

#[test]
fn a_failed_store_retry_keeps_manual_interrupts_until_the_visible_exit() {
    let _guard = exclusive();
    let mut vm = Vm::<Failing<true>>::on_backend().unwrap();
    vm.map_ram(RAM, RAM_SIZE, Perms::RWX).unwrap();
    let code = guest!("10:", "str x2, [x2]", "mrs x1, ISR_EL1", "hvc #1", "b 10b");
    vm.write(RAM, code).unwrap();
    let mut cpu = boot(&vm);
    for (interrupt, bit) in [(Interrupt::Irq, 1 << 7), (Interrupt::Fiq, 1 << 6)] {
        vm.write(DATA, &[0; 8]).unwrap();
        let saved = cpu.checkpoint().unwrap();
        cpu.raise(interrupt);
        fail_after(0, None);
        let failed = cpu.run_once();
        repair();
        assert!(matches!(
            failed,
            Err(Error::Hypervisor {
                call: "protect",
                ..
            })
        ));
        assert_eq!(vm.dirty_pages(), Some(0));
        for expected in [bit, 0] {
            assert_eq!(cpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
            assert_eq!(cpu.reg(Reg::x(1)).unwrap(), expected);
        }
        let mut bytes = [0; 8];
        vm.read(DATA, &mut bytes).unwrap();
        assert_eq!(bytes, DATA.to_le_bytes());
        saved.read(DATA, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 8]);
    }
}

#[test]
fn a_full_rewind_keeps_the_chain_limit_of_the_live_machine() {
    let _guard = exclusive();
    let machine = || {
        let mut vm = Vm::<Failing<true>>::on_backend().unwrap();
        vm.map_ram(RAM, RAM_SIZE, Perms::RWX).unwrap();
        vm
    };
    for limit in [Some(1), Some(3), None] {
        let saved = {
            let source = machine();
            if limit.is_none() {
                source.set_chain_limit(Some(1));
            }
            source.write(DATA, b"then").unwrap();
            let cpu = boot(&source);
            cpu.checkpoint().unwrap()
        };
        let vm = machine();
        vm.set_chain_limit(limit);
        vm.write(DATA, b"live").unwrap();
        let mut cpu = boot(&vm);
        let mut bytes = [0; 4];
        fail_after(1, None);
        let failed = cpu.vm_rewind(&saved);
        repair();
        assert!(matches!(failed, Err(Error::Hypervisor { call: "map", .. })));
        vm.read(DATA, &mut bytes).unwrap();
        assert_eq!(bytes, *b"live");
        for rewind in [false, true] {
            if rewind {
                cpu.vm_rewind(&saved).unwrap();
                vm.read(DATA, &mut bytes).unwrap();
                assert_eq!(bytes, *b"then");
            }
            let mut deepest = 0;
            for n in 0..8 {
                vm.write(DATA, &[n]).unwrap();
                let copy = cpu.checkpoint().unwrap();
                assert_eq!(copy.chain_depth(), vm.chain_depth());
                deepest = deepest.max(copy.chain_depth());
            }
            assert_eq!(deepest, limit.unwrap_or(8));
        }
        saved.read(DATA, &mut bytes).unwrap();
        assert_eq!(bytes, *b"then");
    }
}

#[test]
fn a_failure_of_the_hypervisor_costs_no_machine_its_state() {
    let _guard = exclusive();
    type Operation = fn(&mut Vcpu<'_, Failing<true>>, &mut Parts) -> Result<()>;
    struct Parts {
        recent: ivm_vmm::VmCheckpoint,
        old: ivm_vmm::VmCheckpoint,
        child: ivm_vmm::ChildVm,
    }
    // With the state that the machine has after each.
    let operations: [(&str, Operation, u64); 5] = [
        ("checkpoint", |vcpu, _| vcpu.checkpoint().map(drop), 3),
        ("rewind a little", |v, p| v.vm_rewind(&p.recent), 2),
        ("rewind far", |v, p| v.vm_rewind(&p.old), 1),
        (MUCH, |v, p| v.vm_rewind(&p.recent), 2),
        ("switch", |v, p| p.child.enter(v, |_| ()), 3),
    ];
    const MUCH: &str = "rewind much";
    for (name, operation, after) in operations {
        // What is in many pages before and after.
        let (full, left) = if name == MUCH { (7, 0) } else { (0, 0) };
        let mut failures = 0;
        for calls in 0.. {
            let vm = counter::<Failing<true>>();
            let mut vcpu = boot(&vm);
            step(&vm, &mut vcpu, 0);
            let old = vcpu.checkpoint().unwrap();
            let child = old.vm_fork(1).unwrap().remove(0);
            step(&vm, &mut vcpu, 1);
            let recent = vcpu.checkpoint().unwrap();
            step(&vm, &mut vcpu, 2);
            if full != 0 {
                fill_many(&vm, full);
            }
            let mut parts = Parts { recent, old, child };

            UNTIL_FAILURE.set(Some(calls));
            let result = operation(&mut vcpu, &mut parts);
            if UNTIL_FAILURE.take().is_some() {
                result.unwrap();
                assert_eq!(many(&vm), left);
                break;
            }
            failures += 1;
            let what = format!("{name}, call {calls}");
            assert!(matches!(result, Err(Error::Hypervisor { .. })), "{what}");
            let now = state(&vm, &vcpu);
            if what.starts_with("switch") && now != [3; 3] {
                // It could not be put back, which is why the two are still exchanged.
                assert_eq!(now, [1; 3], "{what}");
                assert_eq!(parts.child.reg(Reg::x(1)), 3, "{what}");
                step(&vm, &mut vcpu, 1);
                continue;
            }
            assert_eq!(now, [3; 3], "{what}");
            assert_eq!(many(&vm), full, "{what}");
            // It can go on, and what has failed can be tried again.
            step(&vm, &mut vcpu, 3);
            vcpu.set_reg(Reg::x(1), 2).unwrap();
            step(&vm, &mut vcpu, 2);
            operation(&mut vcpu, &mut parts).unwrap();
            step(&vm, &mut vcpu, after);
            assert_eq!(many(&vm), left, "{what}");
        }
        assert!(failures > 0, "{name} does not use the hypervisor");
    }
}

#[test]
fn contents_are_put_back_even_if_nothing_can_be_unmapped_any_more() {
    let _guard = exclusive();
    let vm = counter::<Failing<true>>();
    let mut vcpu = boot(&vm);
    step(&vm, &mut vcpu, 0);
    let checkpoint = vcpu.checkpoint().unwrap();
    step(&vm, &mut vcpu, 1);
    fill_many(&vm, 7);
    // The pages are all replaced by then, which takes one call of each kind.
    CALLS.take();
    fail_after(2, Some("unmap"));
    let failed = vcpu.vm_rewind(&checkpoint);
    repair();
    assert!(matches!(failed, Err(Error::Hypervisor { .. })));
    assert_eq!(CALLS.take()[..4], ["unmap", "map", "protect", "unmap"]);
    assert_eq!(state(&vm, &vcpu), [2; 3]);
    assert_eq!(many(&vm), 7);
    step(&vm, &mut vcpu, 2);
    // What the guest sees is what the host sees.
    let replaced = OTHER + (200 * PAGE_SIZE) as u64;
    vcpu.set_reg(Reg::x(3), replaced).unwrap();
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    let mut bytes = [0; 16];
    vm.read(replaced, &mut bytes).unwrap();
    assert_eq!(bytes[..8], 4_u64.to_le_bytes());
    assert_eq!(bytes[8..], [7; 8]);
    vcpu.set_reg(Reg::x(3), OTHER).unwrap();
    // Control: once it works again, so does the same rewind.
    vcpu.vm_rewind(&checkpoint).unwrap();
    assert_eq!(state(&vm, &vcpu), [1; 3]);
    assert_eq!(many(&vm), 0);
    step(&vm, &mut vcpu, 1);
}

#[test]
fn changes_are_still_noted_if_ram_cannot_be_added() {
    const MORE: u64 = 0x6000_0000;
    let _guard = exclusive();
    let mut vm = counter::<Failing<true>>();
    let checkpoint = {
        let mut vcpu = boot(&vm);
        step(&vm, &mut vcpu, 0);
        vcpu.checkpoint().unwrap()
    };
    assert_eq!(vm.dirty_pages(), Some(0));
    // The first region is writable without a trap by then, and the second is not.
    fail_after(1, None);
    let failed = vm.map_ram(MORE, PAGE_SIZE, Perms::RW);
    repair();
    assert!(matches!(failed, Err(Error::Hypervisor { .. })));
    assert!(!vm.is_ram(MORE));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(1), 1).unwrap();
    step(&vm, &mut vcpu, 1);
    assert_eq!(vm.dirty_pages(), Some(2), "one in each region");
    vcpu.vm_rewind(&checkpoint).unwrap();
    assert_eq!(state(&vm, &vcpu), [1; 3]);
    drop(vcpu);
    // Control: it can be added, and then nothing is known about earlier changes.
    vm.map_ram(MORE, PAGE_SIZE, Perms::RW).unwrap();
    assert!(vm.is_ram(MORE));
    assert_eq!(vm.dirty_pages(), None);
}

#[test]
fn failed_ram_recovery_prevents_entry_with_missing_or_protected_pages() {
    let _guard = exclusive();
    for (operation, skip, rollback) in [
        ("protect", 1, "protect"),
        ("unmap", 1, "map"),
        ("map", 2, "map"),
    ] {
        for broken in [false, true] {
            let vm = counter::<Failing<true>>();
            let mut cpu = boot(&vm);
            step(&vm, &mut cpu, 0);
            let failure = broken.then_some(rollback);
            let result = if operation == "protect" {
                fail_after(skip, failure);
                cpu.checkpoint().map(drop)
            } else {
                let mut child = cpu.vm_fork(1).unwrap().remove(0);
                fail_after(skip, failure);
                child.enter(&mut cpu, |_| panic!("unexpected entry"))
            };
            repair();
            assert!(matches!(result, Err(Error::Hypervisor { call, .. }) if call == operation));
            if broken {
                assert!(matches!(cpu.run_once(), Err(Error::Condemned)));
                assert!(matches!(cpu.checkpoint(), Err(Error::Condemned)));
                assert!(vm.ram_ranges().is_empty());
            } else {
                step(&vm, &mut cpu, 1);
                cpu.checkpoint().unwrap();
            }
        }
    }
}

#[test]
fn failed_rewind_recovery_never_leaves_a_hole_in_a_runnable_vm() {
    let _guard = exclusive();
    for operation in ["protect", "map"] {
        for broken in [false, true] {
            let vm = counter::<Failing<true>>();
            let mut cpu = boot(&vm);
            step(&vm, &mut cpu, 0);
            let saved = cpu.checkpoint().unwrap();
            if operation == "map" {
                fill_many(&vm, 7);
            }
            // Either the first page was disabled to flush translations, or
            // a run was unmapped to replace it with pages from the checkpoint.
            fail_after(1, broken.then_some(operation));
            let result = cpu.vm_rewind(&saved);
            repair();
            assert!(matches!(result, Err(Error::Hypervisor { call, .. }) if call == operation));
            if broken {
                assert!(matches!(cpu.run_once(), Err(Error::Condemned)));
            } else {
                if operation == "map" {
                    assert_eq!(many(&vm), 7);
                }
                step(&vm, &mut cpu, 1);
            }
        }
    }
}

#[test]
fn no_guest_runs_with_the_ram_of_another() {
    let _guard = exclusive();
    for then in [None, Some("unmap")] {
        let vm = counter::<Failing<true>>();
        let mut vcpu = boot(&vm);
        step(&vm, &mut vcpu, 0);
        let checkpoint = vcpu.checkpoint().unwrap();
        let mut child = checkpoint.vm_fork(1).unwrap().remove(0);
        step(&vm, &mut vcpu, 1);
        // Both regions are unmapped, and one of the other machine is mapped.
        fail_after(3, then);
        let failed = child.enter(&mut vcpu, |_| ());
        repair();
        assert!(matches!(failed, Err(Error::Hypervisor { .. })));
        if then.is_none() {
            // Control: if that can be undone, everything goes on.
            step(&vm, &mut vcpu, 2);
            child.enter(&mut vcpu, |vcpu| step(&vm, vcpu, 1)).unwrap();
            continue;
        }
        let refused = [
            vcpu.run_once().map(drop),
            vcpu.checkpoint().map(drop),
            vcpu.vm_rewind(&checkpoint),
            child.enter(&mut vcpu, |_| ()),
        ];
        for refused in refused {
            assert!(matches!(refused, Err(Error::Condemned)));
        }
    }
}

#[test]
fn the_backend_does_all_the_work_on_the_address_space() {
    let _guard = exclusive();
    let vm = counter::<Failing<true>>();
    let mut vcpu = boot(&vm);
    step(&vm, &mut vcpu, 0);
    let checkpoint = vcpu.checkpoint().unwrap();
    CALLS.take();
    step(&vm, &mut vcpu, 1);
    assert_eq!(CALLS.take(), ["protect"; 2], "the first store to each page");
    step(&vm, &mut vcpu, 2);
    assert!(CALLS.take().is_empty(), "the others are free");
    vcpu.vm_rewind(&checkpoint).unwrap();
    assert!(CALLS.take().iter().all(|&c| c == "protect"), "no RAM moves");
    let mut child = checkpoint.vm_fork(1).unwrap().remove(0);
    CALLS.take();
    child.enter(&mut vcpu, |_| ()).unwrap();
    let calls = CALLS.take();
    assert_eq!(calls.iter().filter(|&&c| c == "map").count(), 4);
    assert_eq!(calls.iter().filter(|&&c| c == "unmap").count(), 4);
}

#[test]
fn a_rewind_touches_nothing_but_what_was_changed() {
    let _guard = exclusive();
    let vm = counter::<Failing<true>>();
    let mut vcpu = boot(&vm);
    let mut checkpoints = Vec::new();
    for count in 0..10 {
        step(&vm, &mut vcpu, count);
        checkpoints.push(vcpu.checkpoint().unwrap());
    }
    step(&vm, &mut vcpu, 10);
    // Two pages have changed again and again. That is also true for the oldest, for one
    // from in between, and on the way forth again.
    for (n, checkpoint) in [(9, &checkpoints[9]), (0, &checkpoints[0])]
        .into_iter()
        .chain([(5, &checkpoints[5]), (8, &checkpoints[8])])
    {
        CALLS.take();
        BYTES.take();
        vcpu.vm_rewind(checkpoint).unwrap();
        assert!(CALLS.take().iter().all(|&c| c == "protect"), "{n}");
        assert!(BYTES.take() <= 4 * PAGE_SIZE, "{n}");
        assert_eq!(state(&vm, &vcpu), [n + 1; 3]);
        step(&vm, &mut vcpu, n + 1);
    }
    // Many are replaced, but no others. There are 2048.
    fill_many(&vm, 9);
    vcpu.vm_rewind(&checkpoints[8]).unwrap();
    fill_many(&vm, 9);
    CALLS.take();
    BYTES.take();
    vcpu.vm_rewind(&checkpoints[8]).unwrap();
    let limit = 2 * (MANY.len() + 64) * PAGE_SIZE + 3 * PAGE_SIZE;
    let bytes = BYTES.take();
    assert!(bytes <= limit, "{bytes}");
    assert_eq!(many(&vm), 0);

    // A branch that has saved itself knows its way as well.
    let mut child = checkpoints[3].vm_fork(1).unwrap().remove(0);
    let own = child.checkpoint().unwrap();
    child
        .enter(&mut vcpu, |vcpu| {
            step(&vm, vcpu, 4);
            CALLS.take();
            BYTES.take();
            vcpu.vm_rewind(&own).unwrap();
            assert!(BYTES.take() <= 4 * PAGE_SIZE);
            assert_eq!(state(&vm, vcpu), [4; 3]);
        })
        .unwrap();
    // Control: about another machine nothing is known, so all RAM is exchanged.
    CALLS.take();
    BYTES.take();
    vcpu.vm_rewind(&own).unwrap();
    assert!(BYTES.take() > 2 * OTHER_PAGES * PAGE_SIZE);
    assert_eq!(state(&vm, &vcpu), [4; 3]);
}

#[test]
fn guests_whose_ram_is_private_run_but_cannot_be_copied() {
    let _guard = exclusive();
    let vm = counter::<Failing<false>>();
    let mut vcpu = boot(&vm);
    step(&vm, &mut vcpu, 0);
    let refused = vcpu.checkpoint().map(drop);
    assert!(matches!(refused, Err(Error::PrivateRam("test"))));
    assert!(vcpu.vm_fork(1).is_err());
    step(&vm, &mut vcpu, 1);
}

#[test]
fn a_handle_does_nothing_to_a_later_vm() {
    let _guard = exclusive();
    let mut old = Hvf::create_vm().unwrap();
    old.destroy().unwrap();
    let mut new = Hvf::create_vm().unwrap();
    let gone = |result: Result<()>| {
        let status = HvStatus::NO_DEVICE;
        assert!(matches!(result, Err(Error::Hypervisor { status: s, .. }) if s == status));
    };
    gone(old.destroy());
    gone(old.create_vcpu().map(drop));
    gone(old.unmap(RAM, PAGE_SIZE));
    gone(old.protect(RAM, PAGE_SIZE, Perms::R));
    // Control: the later one still exists, and is destroyed by its own handle, once.
    drop(new.create_vcpu().unwrap());
    new.destroy().unwrap();
    gone(new.destroy());
}

#[test]
fn a_kicker_does_nothing_to_a_later_vcpu() {
    let _guard = exclusive();
    let mut vm = Hvf::create_vm().unwrap();
    let old = vm.create_vcpu().unwrap();
    let kick_old = old.kicker();
    drop(old);
    let mut new = vm.create_vcpu().unwrap();
    // At EL1, with the MMU off and interrupts masked.
    new.set_reg(Reg::CPSR, 0x3c5).unwrap();
    new.set_sys_reg(SysReg::SCTLR_EL1, 0x30d0_0800).unwrap();
    kick_old().unwrap();
    // There is no RAM, so that the guest exits at once in any case.
    assert_ne!(new.enter().unwrap(), Exit::Canceled);
    // Control: its own kicker stops it before that.
    new.kicker()().unwrap();
    assert_eq!(new.enter().unwrap(), Exit::Canceled);
    drop(new);
    vm.destroy().unwrap();
}

#[test]
fn canceled_guest_returns_the_host_even_after_an_unmap_error() {
    use ivm_vmm::{CancelHandle, Handler, RunLimit, Stop};
    use std::time::Duration;

    struct CancelOnCall {
        cancel: CancelHandle,
        limit: Option<RunLimit>,
        stopped: Option<Stop>,
    }

    impl Handler for CancelOnCall {
        fn starting(&mut self, limit: &RunLimit) {
            assert!(!limit.is_over());
            self.limit = Some(limit.clone());
        }

        fn hypercall(&mut self, imm: u16, _: &[u64; 8]) -> u64 {
            assert_eq!(imm, 1);
            self.cancel.cancel().unwrap();
            0
        }

        fn stopped(&mut self, stop: &Stop) {
            self.stopped = Some(*stop);
        }
    }

    let _guard = exclusive();
    for fail in [false, true] {
        let mut vm = Vm::<Failing<true>>::on_backend().unwrap();
        vm.map_ram(RAM, RAM_SIZE, Perms::RWX).unwrap();
        vm.write(RAM, guest!("add x1, x1, #1", "hvc #1")).unwrap();
        vm.write(DATA, b"host").unwrap();
        let mut host = boot(&vm);
        host.set_reg(Reg::x(1), 77).unwrap();
        let original = host.identity().clone();
        let mut child = host.vm_fork(1).unwrap().remove(0);
        let branch = child.identity().clone();
        child.write(DATA, b"copy").unwrap();
        child.set_reg(Reg::x(1), 10);
        let mut handler = CancelOnCall {
            cancel: host.cancel_handle(),
            limit: None,
            stopped: None,
        };
        if fail {
            // The guest only uses registers. Entry unmaps and maps one region.
            fail_after(2, None);
        }
        let result = child.run(&mut host, &mut handler, common::PLENTY);
        if fail {
            repair();
            assert!(matches!(
                result,
                Err(Error::Hypervisor { call: "unmap", .. })
            ));
        } else {
            assert_eq!(result.unwrap(), Stop::Canceled);
        }
        assert_eq!(handler.stopped, Some(Stop::Canceled));
        let limit = handler.limit.unwrap();
        assert!(limit.left().unwrap() > Duration::ZERO);
        assert!(
            std::thread::spawn(move || limit.wait(Duration::from_millis(10)))
                .join()
                .unwrap()
        );
        assert_eq!(host.identity(), &original);
        assert_eq!(child.identity(), &branch);
        assert_eq!(host.reg(Reg::x(1)).unwrap(), 77);
        assert_eq!(child.reg(Reg::x(1)), 11);
        let mut bytes = [0; 4];
        child.read(DATA, &mut bytes).unwrap();
        assert_eq!(bytes, *b"copy");
        vm.read(DATA, &mut bytes).unwrap();
        assert_eq!(bytes, *b"host");
        assert_eq!(host.run_once().unwrap(), Exit::Hvc { imm: 1 });
        assert_eq!(host.reg(Reg::x(1)).unwrap(), 78);
    }
}
