// SPDX-License-Identifier: Apache-2.0
//! Interrupts, the account of each machine, and stopping one without the others. The
//! test binary must be signed with `entitlements.plist`.

#[macro_use]
mod common;
#[path = "common/kernel_host.rs"]
mod kernel_host;

use std::thread;
use std::time::{Duration, Instant};

use ivm_devices::Workspace;
use ivm_vmm::{
    CheckpointFile, ChildVm, Error, Exit, Handler, Interrupt, PAGE_SIZE, Quota, Reg, Resource,
    Sibling, Stop, Usage, Vcpu, gic, run_siblings,
};

use common::{Nothing, PLENTY, RAM, STACK_TOP, boot, exclusive, vm_with};
use kernel_host::{Host, booted, booted_with, give};

const MS: Duration = Duration::from_millis(1);

#[test]
fn the_guest_kernel_sleeps_until_its_timer_interrupts_it() {
    let _guard = exclusive();
    booted(0, |host, mut machine| {
        let before = machine.usage().unwrap();
        host.ok(&mut machine, &["echo", "awake"]);
        assert_eq!(
            machine.usage().unwrap().interrupts,
            0,
            "nothing asks for any"
        );

        let start = Instant::now();
        assert_eq!(host.ok(&mut machine, &["ticks", "20", "2000"]), "20\n");
        let elapsed = start.elapsed();
        assert!(elapsed >= 40 * MS, "{elapsed:?}");
        let usage = machine.usage().unwrap();
        assert_eq!(usage.interrupts, 20);
        // Waiting is not computing.
        let busy = usage.cpu_time - before.cpu_time;
        assert!(busy < elapsed / 4, "{busy:?} of {elapsed:?}");

        // The timer goes on after the machine was paused in the middle of a sleep.
        give(&mut machine, &["ticks", "2", "30000"]);
        assert_eq!(host.try_go(&mut machine, 10 * MS).0, Stop::TimedOut);
        let mut branch = machine.checkpoint().unwrap().vm_fork(1).unwrap().remove(0);
        for machine in [&mut machine, &mut branch] {
            assert_eq!(host.go(machine), (Some(0), "2\n".to_owned()));
        }
    });
    // Without a controller, the kernel does not wait for what cannot come.
    booted_with(0, &[(Reg::x(4), 0)], |host, mut machine| {
        let (code, output) = host.exec(&mut machine, &["ticks", "1", "1000"]);
        assert_ne!(code, Some(0));
        assert_eq!(output, "this machine has no interrupt controller\n");
    });
}

/// Enables the interrupts in X20 in the distributor, starts a timer that expires after
/// X21 ticks, waits for an interrupt, takes its ID and powers off. Interrupts are
/// masked in the CPU, for which `wfi` does not care.
fn waiter() -> &'static [u8] {
    guest!(
        "movz x9, #0x0800, lsl #16",
        "movz x10, #0x0801, lsl #16",
        "mov w11, #1",
        "mov w12, #0xff",
        "str w11, [x9]",
        "str w20, [x9, #0x100]",
        "str w12, [x10, #4]",
        "str w11, [x10]",
        "msr CNTV_TVAL_EL0, x21",
        "msr CNTV_CTL_EL0, x11",
        "isb",
        "10:",
        "wfi",
        "ldr w19, [x10, #0xc]",
        "cmp w19, #1020",
        "b.hs 10b",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
    )
}

#[test]
fn interrupts_need_a_source_and_permission() {
    let _guard = exclusive();
    let run = |enabled: u64, ticks: u64| {
        let vm = vm_with(waiter());
        let mut vcpu = boot(&vm);
        vcpu.attach_board();
        vcpu.set_reg(Reg::x(20), enabled).unwrap();
        vcpu.set_reg(Reg::x(21), ticks).unwrap();
        let stop = vcpu.run(&mut Nothing, 50 * MS).unwrap();
        let taken = vcpu.usage().unwrap().interrupts;
        let id = vcpu.reg(Reg::x(19)).unwrap();
        // Whether it has looked too early or not at all does not matter.
        (stop, Some(id).filter(|id| (1..1020).contains(id)), taken)
    };
    let timer = 1 << gic::VTIMER;
    // 24 ticks are a microsecond.
    assert_eq!(
        run(timer, 24_000),
        (Stop::PowerOff, Some(gic::VTIMER.into()), 1),
        "it expires after a millisecond"
    );
    let never = (Stop::TimedOut, None, 0);
    assert_eq!(run(timer, 1 << 30), never, "it does not expire");
    assert_eq!(
        run(!timer & 0xffff_ffff, 24_000),
        never,
        "it is not enabled"
    );
}

#[test]
fn a_raised_interrupt_gets_to_no_other_machine() {
    const IRQ: u64 = 1 << 7;
    const FIQ: u64 = 1 << 6;
    let _guard = exclusive();
    // Reads which interrupts are pending, over and over.
    let vm = vm_with(guest!("10:", "mrs x1, ISR_EL1", "hvc #1", "b 10b"));
    let mut vcpu = boot(&vm);
    let pending = |vcpu: &mut Vcpu<'_>| {
        assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
        vcpu.reg(Reg::x(1)).unwrap()
    };
    assert_eq!(pending(&mut vcpu), 0);
    let mut siblings = vcpu.vm_fork(2).unwrap();
    for (interrupt, bit) in [(Interrupt::Irq, IRQ), (Interrupt::Fiq, FIQ)] {
        // Control: the guest sees it, until it exits.
        vcpu.raise(interrupt);
        assert_eq!(pending(&mut vcpu), bit);
        assert_eq!(pending(&mut vcpu), 0);

        // It is raised, and the machine is exchanged before it is entered.
        vcpu.raise(interrupt);
        for sibling in &mut siblings {
            assert_eq!(sibling.enter(&mut vcpu, pending).unwrap(), 0);
        }
        assert_eq!(pending(&mut vcpu), bit, "it was not lost either");

        // The same for a machine that is only on the hardware for a while.
        let [one, other] = &mut siblings[..] else {
            unreachable!()
        };
        one.enter(&mut vcpu, |vcpu| vcpu.raise(interrupt)).unwrap();
        assert_eq!(pending(&mut vcpu), 0);
        assert_eq!(other.enter(&mut vcpu, pending).unwrap(), 0);
        assert_eq!(one.enter(&mut vcpu, pending).unwrap(), bit);
        assert_eq!(one.enter(&mut vcpu, pending).unwrap(), 0);

        // It is a part of the state that is saved, and of no other.
        let without = vcpu.checkpoint().unwrap();
        vcpu.raise(interrupt);
        let with = vcpu.checkpoint().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("machine");
        with.save(&path).unwrap();
        let saved = CheckpointFile::open(&path).unwrap().load().unwrap();
        for (checkpoint, expected) in [(&without, 0), (&with, bit), (&saved, bit)] {
            let mut copy = checkpoint.vm_fork(1).unwrap().remove(0);
            assert_eq!(copy.enter(&mut vcpu, pending).unwrap(), expected);
            vcpu.raise(interrupt);
            vcpu.vm_rewind(checkpoint).unwrap();
            assert_eq!(pending(&mut vcpu), expected);
        }
    }
}

#[test]
fn a_waiting_guest_can_be_stopped() {
    let _guard = exclusive();
    let vm = vm_with(waiter());
    let mut vcpu = boot(&vm);
    vcpu.attach_board();
    let handle = vcpu.cancel_handle();
    let start = Instant::now();
    let canceler = thread::spawn(move || {
        thread::sleep(20 * MS);
        handle.cancel().unwrap();
    });
    assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::Canceled);
    canceler.join().unwrap();
    assert!((20 * MS..2000 * MS).contains(&start.elapsed()));
}

/// Registers without any function at `DEVICE`.
struct Device;
const DEVICE: u64 = 0x0c00_0000;

impl Handler for Device {
    fn mmio_read(&mut self, ipa: u64, _size: u8) -> Option<u64> {
        (ipa == DEVICE).then_some(7)
    }

    fn mmio_write(&mut self, ipa: u64, _size: u8, _value: u64) -> Option<()> {
        (ipa == DEVICE).then_some(())
    }
}

/// Does X1 times 3 loads of 8 bytes, 2 stores of 2 bytes, and a hypercall.
fn accessor() -> &'static [u8] {
    guest!(
        "movz x9, #0x0c00, lsl #16",
        "10:",
        "ldr x3, [x9]",
        "ldr x3, [x9]",
        "ldr x3, [x9]",
        "strh w3, [x9]",
        "strh w3, [x9]",
        "mov x0, #0",
        "hvc #1",
        "subs x1, x1, #1",
        "b.ne 10b",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
    )
}

#[test]
fn every_access_is_on_the_account_of_the_machine_that_made_it() {
    let _guard = exclusive();
    let vm = vm_with(accessor());
    let mut vcpu = boot(&vm);
    let mut machines = vcpu.vm_fork(3).unwrap();
    for (machine, rounds) in machines.iter_mut().zip([5, 70, 0]) {
        if rounds == 0 {
            continue;
        }
        machine.set_reg(Reg::x(1), rounds);
        let stop = machine.run(&mut vcpu, &mut Device, PLENTY).unwrap();
        assert_eq!(stop, Stop::PowerOff);
        let usage = machine.usage().unwrap();
        let expected = Usage {
            hypercalls: rounds + 1,
            mmio_reads: 3 * rounds,
            mmio_writes: 2 * rounds,
            mmio_read_bytes: 24 * rounds,
            mmio_write_bytes: 4 * rounds,
            // Not known in advance.
            cpu_time: usage.cpu_time,
            peak_ram_bytes: usage.peak_ram_bytes,
            exits: usage.exits,
            ..Usage::default()
        };
        assert_eq!(usage, expected);
        assert!(usage.exits > 6 * rounds && !usage.cpu_time.is_zero());
    }
    let nothing = |usage: Usage| (usage.exits, usage.cpu_time, usage.io_bytes());
    let none = (0, Duration::ZERO, 0);
    assert_eq!(nothing(machines[2].usage().unwrap()), none, "it never ran");
    assert_eq!(nothing(vcpu.usage().unwrap()), none, "nor did the original");
}

#[test]
fn a_guest_without_time_executes_nothing() {
    let _guard = exclusive();
    let vm = vm_with(guest!(
        "mov x1, #7",
        "mov x0, #0x84000000",
        "add x0, x0, #8",
        "hvc #0"
    ));
    let mut vcpu = boot(&vm);
    // So short that it could be over before anybody can interrupt it.
    for _ in 0..200 {
        let stop = vcpu.run(&mut Nothing, Duration::ZERO).unwrap();
        assert_eq!(stop, Stop::TimedOut);
        assert_eq!(vcpu.reg(Reg::PC).unwrap(), RAM);
    }
    assert_eq!(vcpu.usage().unwrap().exits, 0);
    // Control: with time, the same guest comes to its end.
    assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
    assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 7);
}

#[test]
fn cpu_time_ram_and_files_are_measured_for_each_machine() {
    let _guard = exclusive();
    let dir = tempfile::tempdir().unwrap();
    booted(16 << 20, |host, machine| {
        host.workspace = Some(Workspace::open(dir.path()).unwrap());
        let mut machines = machine.checkpoint().unwrap().vm_fork(3).unwrap();
        let [spins, fills, writes] = &mut machines[..] else {
            unreachable!()
        };
        let start = Instant::now();
        give(spins, &["spin"]);
        assert_eq!(host.try_go(spins, 100 * MS).0, Stop::TimedOut);
        let elapsed = start.elapsed();
        host.ok(fills, &["fill", "500", "1"]);
        let data = "x".repeat(3000);
        host.ok(writes, &["write", "file", &data]);

        let usage = [&*spins, fills, writes].map(|m| m.usage().unwrap());
        // It may have to share the CPU of the host with other programs.
        assert!(usage[0].cpu_time > 20 * MS && usage[0].cpu_time <= elapsed);
        assert!(usage[1].cpu_time < usage[0].cpu_time);
        assert!(usage[2].cpu_time < usage[0].cpu_time);
        let more = usage[1].peak_ram_bytes - usage[0].peak_ram_bytes;
        let filled = 500 * PAGE_SIZE as u64;
        assert!((filled..filled + (1 << 20)).contains(&more), "{more}");
        assert!(usage[2].io_out_bytes >= 3000, "{:?}", usage[2]);
        assert!(usage[0].io_out_bytes < 1000 && usage[1].io_out_bytes < 1000);

        // Neither what was used nor its peak goes back in time.
        let before = usage[1];
        let earlier = machine.checkpoint().unwrap();
        fills
            .enter(&mut host.vcpu, |vcpu| vcpu.vm_rewind(&earlier))
            .unwrap()
            .unwrap();
        let after = fills.usage().unwrap();
        assert!(fills.resident_bytes().unwrap() < filled as usize, "control");
        assert_eq!(after.cpu_time, before.cpu_time);
        assert!(after.peak_ram_bytes >= before.peak_ram_bytes);
    });
}

#[test]
fn quotas_stop_a_machine_at_its_limit() {
    let _guard = exclusive();
    booted(0, |host, machine| {
        let mut spin = |cpu_time| {
            let mut machine = machine.checkpoint().unwrap().vm_fork(1).unwrap().remove(0);
            machine.set_quota(Quota {
                cpu_time,
                io_bytes: None,
            });
            give(&mut machine, &["spin"]);
            let stop = host.try_go(&mut machine, 300 * MS).0;
            (stop, machine.usage().unwrap().cpu_time)
        };
        let (stop, used) = spin(Some(20 * MS));
        assert_eq!(stop, Stop::OverQuota(Resource::CpuTime));
        assert!((20 * MS..100 * MS).contains(&used), "{used:?}");
        assert_eq!(spin(None).0, Stop::TimedOut);
        assert_eq!(spin(Some(PLENTY)).0, Stop::TimedOut);
    });

    let vm = vm_with(accessor());
    let mut vcpu = boot(&vm);
    let checkpoint = vcpu.checkpoint().unwrap();
    // A round moves 28 bytes, the last 2 with the second store.
    let mut access = |rounds: u64, io_bytes| {
        let mut machine = checkpoint.vm_fork(1).unwrap().remove(0);
        machine.set_reg(Reg::x(1), rounds);
        machine.set_quota(Quota {
            cpu_time: None,
            io_bytes: Some(io_bytes),
        });
        let stop = machine.run(&mut vcpu, &mut Device, PLENTY).unwrap();
        // It stays stopped.
        if stop != Stop::PowerOff {
            let again = machine.run(&mut vcpu, &mut Device, PLENTY).unwrap();
            assert_eq!(again, stop);
        }
        (stop, machine.usage().unwrap().io_bytes())
    };
    let over = Stop::OverQuota(Resource::Io);
    assert_eq!(access(10, 281), (Stop::PowerOff, 280));
    assert_eq!(access(10, 280), (over, 280));
    assert_eq!(access(u64::MAX, 1 << 10), (over, 1024));
}

#[test]
fn only_the_machines_that_fail_are_stopped() {
    let _guard = exclusive();
    // Adds X1 to a word in RAM 2 million times, and reports the sum. With other values
    // in X20, it does something else half way.
    let vm = vm_with(guest!(
        "movz x9, #0x4000, lsl #16",
        "movk x9, #0x4000",
        "movz x10, #0x1e, lsl #16",
        "10:",
        "ldr x3, [x9]",
        "add x3, x3, x1",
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
        "movz x11, #0x0c00, lsl #16",
        "cmp x20, #1",
        "b.eq 20f",
        "cmp x20, #2",
        "b.eq 30f",
        "cmp x20, #3",
        "b.eq 40f",
        "movz x0, #0x8400, lsl #16", // 4: a panic
        "movk x0, #9",
        "hvc #0",
        "20:",
        "b 20b", // 1: an infinite loop
        "30:",
        "str x3, [x11]", // 2: endless device accesses
        "b 30b",
        "40:",
        "str x3, [x11, #64]", // 3: an access to nothing
    ));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(1), 1).unwrap();
    let checkpoint = vcpu.checkpoint().unwrap();

    let mut alone = checkpoint.vm_fork(1).unwrap().remove(0);
    alone.set_reg(Reg::x(1), 3);
    assert_eq!(
        alone.run(&mut vcpu, &mut Device, PLENTY).unwrap(),
        Stop::PowerOff
    );
    let sum = |machine: &ChildVm| {
        let mut bytes = [0; 8];
        machine.read(common::DATA, &mut bytes).unwrap();
        u64::from_le_bytes(bytes)
    };
    assert_eq!(sum(&alone), 3 * (0x1e << 16));

    let mut machines = checkpoint.vm_fork(6).unwrap();
    for (machine, does) in machines.iter_mut().zip([0, 1, 2, 3, 4, 0]) {
        machine.set_reg(Reg::x(1), 3);
        machine.set_reg(Reg::x(20), does);
        machine.set_quota(Quota {
            cpu_time: Some(100 * MS),
            io_bytes: Some(64 << 10),
        });
    }
    let mut devices = [const { Device }; 6];
    let mut siblings: Vec<Sibling> = machines
        .iter_mut()
        .zip(&mut devices)
        .map(|(machine, handler)| Sibling { machine, handler })
        .collect();
    let stops = run_siblings(&mut vcpu, &mut siblings, MS, PLENTY);
    let stops: Vec<Stop> = stops.into_iter().map(|r| r.unwrap()).collect();
    assert_eq!(stops[0], Stop::PowerOff);
    assert_eq!(stops[1], Stop::OverQuota(Resource::CpuTime));
    assert_eq!(stops[2], Stop::OverQuota(Resource::Io));
    assert!(matches!(stops[3], Stop::Fault(f) if f.ipa == DEVICE + 64));
    assert_eq!(stops[4], Stop::Reset);
    assert_eq!(stops[5], Stop::PowerOff);

    for healthy in [0, 5] {
        assert_eq!(sum(&machines[healthy]), sum(&alone));
        assert_eq!(machines[healthy].terminated(), None);
        machines[healthy].checkpoint().unwrap();
    }
    for failed in 1..=4 {
        let machine = &mut machines[failed];
        assert_eq!(machine.terminated(), Some(stops[failed]));
        assert_eq!(machine.resident_bytes().unwrap(), 0, "its RAM is free");
        let used = machine.usage().unwrap();
        assert!(
            used.exits > 0 && used.peak_ram_bytes > 0,
            "its account remains"
        );
        let run = machine.run(&mut vcpu, &mut Device, PLENTY);
        assert!(matches!(run, Err(Error::Terminated(_))));
        assert!(machine.checkpoint().is_err());
        assert_eq!(machine.usage().unwrap(), used, "it has not run again");
    }
    // The machine on the hardware has not noticed.
    assert_eq!(vcpu.reg(Reg::PC).unwrap(), RAM);
    assert_eq!(vcpu.run(&mut Device, PLENTY).unwrap(), Stop::PowerOff);
}

#[test]
fn siblings_share_the_time_limit() {
    let _guard = exclusive();
    let vm = vm_with(guest!("10:", "add x1, x1, #1", "b 10b"));
    let mut vcpu = Vcpu::new(&vm, RAM, STACK_TOP).unwrap();
    let mut machines = vcpu.vm_fork(3).unwrap();
    let mut handlers = [const { Nothing }; 3];
    let mut siblings: Vec<Sibling> = machines
        .iter_mut()
        .zip(&mut handlers)
        .map(|(machine, handler)| Sibling { machine, handler })
        .collect();
    let start = Instant::now();
    let stops = run_siblings(&mut vcpu, &mut siblings, 2 * MS, 60 * MS);
    assert!((60 * MS..1000 * MS).contains(&start.elapsed()));
    assert!(stops.iter().all(|s| matches!(s, Ok(Stop::TimedOut))));
    // None had to wait for another to end, and all can go on.
    for machine in &machines {
        assert!(machine.reg(Reg::x(1)) > 0);
        assert_eq!(machine.terminated(), None);
    }
}

#[test]
fn siblings_without_a_slice_time_out_at_once() {
    let _guard = exclusive();
    let vm = vm_with(guest!("10:", "add x1, x1, #1", "b 10b"));
    let mut vcpu = Vcpu::new(&vm, RAM, STACK_TOP).unwrap();
    let mut machine = vcpu.vm_fork(1).unwrap().remove(0);
    let mut stop = |slice, timeout| {
        let before = machine.reg(Reg::x(1));
        let mut siblings = [Sibling {
            machine: &mut machine,
            handler: &mut Nothing,
        }];
        let start = Instant::now();
        let stops = run_siblings(&mut vcpu, &mut siblings, slice, timeout);
        assert!(matches!(stops[..], [Ok(Stop::TimedOut)]));
        (machine.reg(Reg::x(1)) - before, start.elapsed())
    };
    let (progress, took) = stop(Duration::ZERO, PLENTY);
    assert!(progress == 0 && took < PLENTY / 2, "{progress} {took:?}");
    assert_eq!(stop(MS, Duration::ZERO).0, 0);
    assert!(stop(MS, 20 * MS).0 > 0);
}

#[test]
fn a_machine_without_a_slice_does_not_exceed_its_quota() {
    let _guard = exclusive();
    let vm = vm_with(guest!("10:", "b 10b"));
    let mut vcpu = Vcpu::new(&vm, RAM, STACK_TOP).unwrap();
    let mut machine = vcpu.vm_fork(1).unwrap().remove(0);
    machine.set_quota(Quota {
        cpu_time: Some(Duration::ZERO),
        io_bytes: None,
    });
    let mut stop = |slice| {
        let mut siblings = [Sibling {
            machine: &mut machine,
            handler: &mut Nothing,
        }];
        let stop = run_siblings(&mut vcpu, &mut siblings, slice, PLENTY).remove(0);
        (stop, machine.terminated())
    };
    let (timed_out, terminated) = stop(Duration::ZERO);
    assert!(matches!(timed_out, Ok(Stop::TimedOut)) && terminated.is_none());
    // Control: with one, it does, and is terminated for that.
    let cause = Stop::OverQuota(Resource::CpuTime);
    let (exceeded, terminated) = stop(MS);
    assert!(matches!(exceeded, Ok(stop) if stop == cause));
    assert_eq!(terminated, Some(cause));
    let (refused, _) = stop(Duration::ZERO);
    assert!(matches!(refused, Err(Error::Terminated(why)) if why == cause));
}

#[test]
fn a_quota_does_not_get_in_the_way_of_the_agent() {
    let _guard = exclusive();
    booted(0, |host: &mut Host, mut machine| {
        machine.set_quota(Quota {
            cpu_time: Some(PLENTY),
            io_bytes: Some(1 << 20),
        });
        assert_eq!(host.ok(&mut machine, &["echo", "hello"]), "hello\n");
        // The next command would be beyond a quota that is already used up.
        machine.set_quota(Quota {
            cpu_time: None,
            io_bytes: Some(machine.usage().unwrap().io_bytes()),
        });
        give(&mut machine, &["echo", "hello"]);
        let (stop, code, output) = host.try_go(&mut machine, PLENTY);
        assert_eq!(stop, Stop::OverQuota(Resource::Io));
        assert_eq!((code, &*output), (None, ""));
    });
}

/// Asks for a stop at each store, as a device does that wants to have the machine saved.
struct Pausing(ivm_vmm::CancelHandle);

impl Handler for Pausing {
    fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        Device.mmio_read(ipa, size)
    }

    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        self.0.cancel().unwrap();
        Device.mmio_write(ipa, size, value)
    }
}

#[test]
fn a_machine_that_is_stopped_for_its_quota_does_not_stop_the_next_one() {
    let _guard = exclusive();
    let vm = vm_with(accessor());
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(1), 1).unwrap();
    let checkpoint = vcpu.checkpoint().unwrap();
    // The first store gets to 26 bytes. Without a limit, it only pauses the machine.
    let over = Stop::OverQuota(Resource::Io);
    for (io_bytes, expected) in [(Some(26), over), (None, Stop::Canceled)] {
        let mut machines = checkpoint.vm_fork(2).unwrap();
        machines[0].set_quota(Quota {
            cpu_time: None,
            io_bytes,
        });
        let mut pausing = Pausing(vcpu.cancel_handle());
        let mut device = Device;
        let [first, second] = &mut machines[..] else {
            panic!("two machines");
        };
        let mut siblings = [
            Sibling {
                machine: first,
                handler: &mut pausing,
            },
            Sibling {
                machine: second,
                handler: &mut device,
            },
        ];
        let stops = run_siblings(&mut vcpu, &mut siblings, PLENTY, PLENTY);
        let stops: Vec<Stop> = stops.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(stops, [expected, Stop::PowerOff]);
    }
}
