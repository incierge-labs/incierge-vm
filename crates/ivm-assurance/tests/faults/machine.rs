// SPDX-License-Identifier: Apache-2.0
//! Faults of guests, and of machines that are made of files.

use std::time::Duration;

use ivm_assurance::catalog::Outcome;
use ivm_assurance::harness::{Injector, Probe};
use ivm_proto::BranchAuthority;
use ivm_vmm::{
    CheckpointFile, ChildVm, Error, Handler, Perms, Quota, Reg, Resource, Sibling, Stop, Vm,
    run_siblings,
};

use crate::guest::{self, DATA, PLENTY, RAM, boot, exclusive, vm_with};
use crate::kernel_host::{Host, booted, give};

const MS: Duration = Duration::from_millis(1);

pub const INJECTORS: &[(&str, Injector)] = &[
    ("F01-01", |p| {
        agent(p, &["spin"], |s| s == Stop::TimedOut);
    }),
    ("F01-02", |p| {
        agent(p, &["poke", "unmapped", "1"], |s| {
            matches!(s, Stop::Fault(_))
        });
    }),
    ("F01-03", |p| {
        agent(p, &["poke", "code", "1"], |s| matches!(s, Stop::Fault(_)));
    }),
    ("F01-04", |p| {
        agent(p, &["peek", "misaligned"], |s| s == Stop::Reset);
    }),
    ("F01-05", |p| {
        sibling(p, 1, |s| s == Stop::OverQuota(Resource::CpuTime));
    }),
    ("F01-06", |p| {
        sibling(p, 2, |s| s == Stop::OverQuota(Resource::Io));
    }),
    ("F01-07", |p| {
        sibling(p, 3, |s| matches!(s, Stop::Fault(_)));
    }),
    ("F01-08", |p| sibling(p, 4, |s| s == Stop::Reset)),
    ("F01-09", |p| {
        sibling(p, 5, |s| s == Stop::OverQuota(Resource::CpuTime));
    }),
    ("F01-10", |p| {
        sibling(p, 6, |s| matches!(s, Stop::Fault(_)));
    }),
    ("F01-11", |p| {
        sibling(p, 7, |s| matches!(s, Stop::Fault(_)));
    }),
    ("F01-12", waits_forever),
    ("F05-08", heap_exhausted),
    ("F05-09", no_memory_for_a_guest),
    ("F12-10", restored_machine_has_no_rights),
];

fn recall(host: &mut Host<'_>, machine: &mut ChildVm) -> bool {
    host.exec(machine, &["recall"]) == (Some(0), "before".into())
}

/// The agent runs `argv` in the kernel, which `is_expected` has to stop. Then the machine is
/// put back to where it was. Another machine with the same past has seen nothing of it.
fn agent(p: &mut Probe, argv: &[&str], is_expected: fn(Stop) -> bool) {
    let _guard = exclusive();
    booted(0, |host, mut machine| {
        host.ok(&mut machine, &["keep", "before"]);
        let good = machine.checkpoint().unwrap();
        let mut other = good.vm_fork(1).unwrap().remove(0);
        p.control("commands are executed", recall(host, &mut machine));
        host.ok(&mut machine, &["keep", "after"]);

        give(&mut machine, argv);
        p.inject();
        let (stop, code, _) = host.try_go(&mut machine, 100 * MS);
        p.invariant(&format!("{stop:?} is noticed"), is_expected(stop));
        p.invariant("the command has no exit code", code.is_none());
        machine = good.vm_fork(1).unwrap().remove(0);
        p.observe(match recall(host, &mut machine) {
            true => Outcome::Recovered,
            false => Outcome::Stopped,
        });
        p.invariant("the other machine goes on", recall(host, &mut other));
    });
}

struct Device;
impl Handler for Device {
    fn hypercall(&mut self, _: u16, _: &[u64; 8]) -> u64 {
        0
    }
    fn mmio_write(&mut self, ipa: u64, _: u8, _: u64) -> Option<()> {
        (ipa == 0x0c00_0000).then_some(())
    }
}

/// Adds 3 to a word in RAM 1.9 million times and powers off. If X20 is not 0, it fails half
/// way, as X20 says.
fn program() -> &'static [u8] {
    guest!(
        "movz x9, #0x4000, lsl #16",
        "movk x9, #0x4000",
        "movz x10, #0x1e, lsl #16",
        "movz x11, #0x0c00, lsl #16",
        "10:",
        "ldr x3, [x9]",
        "add x3, x3, #3",
        "str x3, [x9]",
        "sub x10, x10, #1",
        "tbz x10, #19, 11f",
        "cbnz x20, 12f",
        "11:",
        "cbnz x10, 10b",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
        "12:",
        "cmp x20, #1",
        "b.eq 21f",
        "cmp x20, #2",
        "b.eq 22f",
        "cmp x20, #3",
        "b.eq 23f",
        "cmp x20, #4",
        "b.eq 24f",
        "cmp x20, #5",
        "b.eq 25f",
        "cmp x20, #6",
        "b.eq 26f",
        // 7: an instruction that is none. There are no vectors to handle that.
        "udf #0",
        "21:", // an endless loop
        "b 21b",
        "22:", // endless accesses to a device
        "str x3, [x11]",
        "b 22b",
        "23:", // an access to nothing
        "str x3, [x11, #64]",
        "24:", // a panic
        "movz x0, #0x8400, lsl #16",
        "movk x0, #9",
        "hvc #0",
        "25:", // endless calls of the host
        "hvc #7",
        "b 25b",
        "26:", // a jump to nowhere
        "br x11",
    )
}

/// A machine fails as `how` says, next to one that does not. Only the first is stopped.
fn sibling(p: &mut Probe, how: u64, is_expected: fn(Stop) -> bool) {
    const SUM: u64 = 3 * (0x1e << 16);
    let _guard = exclusive();
    let vm = vm_with(program());
    let mut vcpu = boot(&vm);
    let mut machines = vcpu.checkpoint().unwrap().vm_fork(3).unwrap();
    let sum = |machine: &ChildVm| {
        let mut bytes = [0; 8];
        // One that was stopped for good has no RAM any more.
        let is_there = machine.read(DATA, &mut bytes).is_ok();
        is_there.then(|| u64::from_le_bytes(bytes))
    };
    let mut alone = machines.pop().unwrap();
    let stop = alone.run(&mut vcpu, &mut Device, PLENTY).unwrap();
    p.control(
        "it is done if it does not fail",
        (stop, sum(&alone)) == (Stop::PowerOff, Some(SUM)),
    );
    machines[0].set_reg(Reg::x(20), how);
    for machine in &mut machines {
        machine.set_quota(Quota {
            cpu_time: Some(100 * MS),
            io_bytes: Some(64 << 10),
        });
    }
    let mut devices = [Device, Device];
    let mut siblings: Vec<_> = machines
        .iter_mut()
        .zip(&mut devices)
        .map(|(machine, handler)| Sibling { machine, handler })
        .collect();
    p.inject();
    let stops = run_siblings(&mut vcpu, &mut siblings, MS, PLENTY);
    let stops: Vec<Stop> = stops.into_iter().map(Result::unwrap).collect();
    let again = machines[0].run(&mut vcpu, &mut Device, PLENTY);
    // It stays stopped, whoever tries to run it.
    let is_over = match again {
        Err(Error::Terminated(cause)) => cause == stops[0],
        _ => false,
    };
    p.observe(match is_over {
        true => Outcome::Stopped,
        false => Outcome::Recovered,
    });
    p.invariant(
        &format!("{:?} is the reason", stops[0]),
        is_expected(stops[0]),
    );
    p.invariant(
        "it was not done",
        sum(&machines[0]).is_none_or(|sum| sum < SUM),
    );
    p.invariant(
        "the other one is done, with the right result",
        (stops[1], sum(&machines[1])) == (Stop::PowerOff, Some(SUM)),
    );
}

fn waits_forever(p: &mut Probe) {
    let _guard = exclusive();
    // Waits for an interrupt that nobody will send, and then reports.
    let vm = vm_with(guest!(
        "10:",
        "wfi",
        "mrs x1, ISR_EL1",
        "cbz x1, 10b",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
    ));
    let mut vcpu = boot(&vm);
    let mut machines = vcpu.checkpoint().unwrap().vm_fork(2).unwrap();
    let mut woken = machines.pop().unwrap();
    let stop = woken
        .enter(&mut vcpu, |vcpu| {
            vcpu.raise(ivm_vmm::Interrupt::Irq);
            vcpu.run(&mut guest::Nothing, PLENTY).unwrap()
        })
        .unwrap();
    p.control("an interrupt wakes it", stop == Stop::PowerOff);
    let mut machine = machines.pop().unwrap();
    p.inject();
    let stop = machine
        .run(&mut vcpu, &mut guest::Nothing, 20 * MS)
        .unwrap();
    p.invariant("the time limit ends it", stop == Stop::TimedOut);
    machine.terminate(stop).unwrap();
    let again = machine.run(&mut vcpu, &mut guest::Nothing, PLENTY);
    p.observe(match again {
        Err(Error::Terminated(_)) => Outcome::Stopped,
        _ => Outcome::Recovered,
    });
}

fn heap_exhausted(p: &mut Probe) {
    let _guard = exclusive();
    booted(1 << 20, |host, mut machine| {
        host.ok(&mut machine, &["keep", "before"]);
        let fits = host.exec(&mut machine, &["fill", "64", "1"]).0;
        p.control("what fits is written", fits == Some(0));
        p.inject();
        let (code, output) = host.exec(&mut machine, &["fill", "65", "2"]);
        p.observe(match code {
            Some(0) => Outcome::Recovered,
            Some(_) => Outcome::Refused,
            None => Outcome::Stopped,
        });
        p.invariant(&format!("it is told: {output}"), !output.is_empty());
        let kept = host.exec(&mut machine, &["check", "64", "1"]).0;
        p.invariant("nothing was written", kept == Some(0));
        p.invariant("it goes on", recall(host, &mut machine));
    });
}

fn no_memory_for_a_guest(p: &mut Probe) {
    let _guard = exclusive();
    {
        let mut vm = Vm::new().unwrap();
        p.inject();
        // More than the address space of the process has.
        let refused = vm.map_ram(1 << 33, 1 << 47, Perms::RW);
        p.observe(match refused {
            Err(_) => Outcome::Refused,
            Ok(()) => Outcome::Recovered,
        });
        p.invariant("nothing is mapped", !vm.is_ram(1 << 33));
        // The same VM can still be used.
        vm.map_ram(RAM, guest::RAM_SIZE, Perms::RWX).unwrap();
        vm.write(RAM, guest::power_off()).unwrap();
        let stop = boot(&vm).run(&mut guest::Nothing, PLENTY).unwrap();
        p.control("less is given", stop == Stop::PowerOff);
    }
    let vm = vm_with(guest::power_off());
    let stop = boot(&vm).run(&mut guest::Nothing, PLENTY).unwrap();
    p.invariant("the next VM has all it needs", stop == Stop::PowerOff);
}

fn restored_machine_has_no_rights(p: &mut Probe) {
    let _guard = exclusive();
    booted(0, |host, mut machine| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("machine");
        host.ok(&mut machine, &["keep", "before"]);
        machine.checkpoint().unwrap().save(&path).unwrap();
        let (epoch, execution) = (machine.epoch(), machine.identity().execution().clone());
        // It is stopped for good.
        machine.terminate(Stop::Canceled).unwrap();
        p.inject();
        let mut restored = CheckpointFile::open(&path).unwrap().load().unwrap().thaw();
        let identity = restored.identity().clone();
        let is_harmless = identity.authority() == BranchAuthority::Hypothesis
            && !identity.may_commit()
            && identity.execution() != &execution
            && restored.epoch() > epoch;
        p.observe(match is_harmless {
            true => Outcome::Refused,
            false => Outcome::Recovered,
        });
        let old = restored.set_epoch(epoch);
        p.invariant(
            "it cannot go back to its epoch",
            matches!(old, Err(Error::Superseded(_))),
        );
        p.invariant("the original stays stopped", machine.terminated().is_some());
        p.control("its state is all there", recall(host, &mut restored));
    });
}
