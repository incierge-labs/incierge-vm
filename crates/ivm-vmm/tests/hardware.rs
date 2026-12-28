// SPDX-License-Identifier: Apache-2.0
//! Guests executing on a real vCPU. The test binary must be signed with
//! `entitlements.plist`, as `scripts/verify_gate.sh` does.

#[macro_use]
mod common;

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use ivm_vmm::{
    Access, DataAbort, Error, Exit, Fault, Handler, HvStatus, NOT_SUPPORTED, PAGE_SIZE, Perms, Reg,
    Stop, SysReg, Vcpu, Vm, psci,
};

use common::{
    DATA, Nothing, PLENTY, RAM, STACK_TOP, boot, exclusive, power_off, read_u64, vm_with,
};

const DEVICE: u64 = 0x0900_0000;
/// Neither RAM nor a device.
const HOLE: u64 = 0x5000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// The immediate, `X0` and `X1`.
    Hvc(u16, u64, u64),
    Read(u64, u8),
    Write(u64, u8, u64),
}

/// Logs everything. Has one page of device registers at `DEVICE`, all of which
/// read as `value`, and answers a hypercall with `X0 + 1`.
#[derive(Default)]
struct Recorder {
    value: u64,
    events: Vec<Event>,
}

fn is_device(ipa: u64) -> bool {
    (DEVICE..DEVICE + 0x1000).contains(&ipa)
}

impl Handler for Recorder {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        self.events.push(Event::Hvc(imm, args[0], args[1]));
        args[0].wrapping_add(1)
    }

    fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        self.events.push(Event::Read(ipa, size));
        is_device(ipa).then_some(self.value)
    }

    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        self.events.push(Event::Write(ipa, size, value));
        is_device(ipa).then_some(())
    }
}

#[test]
fn guest_computes_and_reports_through_hvc_and_mmio_then_powers_off() {
    let _guard = exclusive();
    let code = guest!(
        // x2 = 1 + 2 + ... + x0
        "mov x2, #0",
        "10:",
        "add x2, x2, x0",
        "subs x0, x0, #1",
        "b.ne 10b",
        "mov x0, x2",
        "mov x1, #7",
        "hvc #0x42",
        // The answer to the hypercall goes to the device.
        "movz x3, #0x0900, lsl #16",
        "str x0, [x3, #8]",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
        // Never reached.
        "str x0, [x3, #16]",
    );
    for (n, sum) in [(100, 5050), (65_537, 2_147_581_953)] {
        let vm = vm_with(code);
        let mut vcpu = boot(&vm);
        vcpu.set_reg(Reg::x(0), n).unwrap();
        let mut host = Recorder::default();
        assert_eq!(vcpu.run(&mut host, PLENTY).unwrap(), Stop::PowerOff);
        assert_eq!(
            host.events,
            [
                Event::Hvc(0x42, sum, 7),
                Event::Write(DEVICE + 8, 8, sum + 1),
            ]
        );
    }
}

#[test]
fn guest_starts_at_el1h_in_the_documented_state() {
    let _guard = exclusive();
    let vm = vm_with(guest!(
        "adr x9, .",
        "movz x10, #0x4000, lsl #16",
        "movk x10, #0x4000",
        "mrs x11, CurrentEL",
        "mrs x12, SPSel",
        "mrs x13, DAIF",
        "mov x14, sp",
        "mrs x15, SCTLR_EL1",
        "stp x9, x11, [x10]",
        "stp x12, x13, [x10, #16]",
        "stp x14, x15, [x10, #32]",
        // FP instructions must not trap, and the stack must work.
        "fmov d0, #1.5",
        "str d0, [sp, #-16]!",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
    ));
    let mut vcpu = boot(&vm);
    assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
    assert_eq!(read_u64(&vm, DATA), RAM, "entry point");
    assert_eq!(read_u64(&vm, DATA + 8), 1 << 2, "CurrentEL is EL1");
    assert_eq!(read_u64(&vm, DATA + 16), 1, "SP_EL1 is selected");
    assert_eq!(read_u64(&vm, DATA + 24), 0xf << 6, "DAIF is masked");
    assert_eq!(read_u64(&vm, DATA + 32), STACK_TOP);
    assert_eq!(read_u64(&vm, DATA + 40) & 1, 0, "the MMU is off");
    assert_eq!(read_u64(&vm, STACK_TOP - 16), 1.5f64.to_bits());
}

#[test]
fn mmio_stores_carry_exact_address_size_and_value() {
    let _guard = exclusive();
    let vm = vm_with(guest!(
        "strb w1, [x2, #1]",
        "strh w1, [x2, #2]",
        "str w1, [x2, #4]",
        "str x1, [x2, #8]",
        "str xzr, [x2, #16]",
        "movz x0, #0x8400, lsl #16",
        "movk x0, #8",
        "hvc #0",
    ));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(1), 0x1122_3344_5566_7788).unwrap();
    vcpu.set_reg(Reg::x(2), DEVICE).unwrap();
    let mut host = Recorder::default();
    assert_eq!(vcpu.run(&mut host, PLENTY).unwrap(), Stop::PowerOff);
    assert_eq!(
        host.events,
        [
            Event::Write(DEVICE + 1, 1, 0x88),
            Event::Write(DEVICE + 2, 2, 0x7788),
            Event::Write(DEVICE + 4, 4, 0x5566_7788),
            Event::Write(DEVICE + 8, 8, 0x1122_3344_5566_7788),
            Event::Write(DEVICE + 16, 8, 0),
        ]
    );
}

#[test]
fn mmio_loads_extend_like_the_hardware_does() {
    let _guard = exclusive();
    const VALUE: u64 = 0x8182_8384_8586_8788;
    let vm = vm_with(guest!(
        "10:",
        "ldrb w3, [x2]",
        "ldrsb w4, [x2]",
        "ldrsb x5, [x2]",
        "ldrh w6, [x2]",
        "ldrsh w7, [x2]",
        "ldrsh x8, [x2]",
        "ldr w9, [x2]",
        "ldrsw x10, [x2]",
        "ldr x11, [x2]",
        "ldr xzr, [x2]",
        "hvc #1",
        "b 10b",
    ));
    // The same loads from RAM, which the hardware completes by itself, are the
    // reference for the emulated ones.
    vm.write(DATA, &VALUE.to_le_bytes()).unwrap();
    let mut vcpu = boot(&vm);

    vcpu.set_reg(Reg::x(2), DATA).unwrap();
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    let loaded = |vcpu: &Vcpu| (3..=11).map(|n| vcpu.reg(Reg::x(n)).unwrap()).collect();
    let from_ram: Vec<u64> = loaded(&vcpu);
    assert_eq!(from_ram[1], 0xffff_ff88);
    assert_eq!(from_ram[8], VALUE);

    /// Stops the run at the hypercall.
    struct Device {
        reads: Vec<u8>,
        cancel: ivm_vmm::CancelHandle,
    }
    impl Handler for Device {
        fn hypercall(&mut self, _: u16, _: &[u64; 8]) -> u64 {
            self.cancel.cancel().unwrap();
            0
        }
        fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
            assert_eq!(ipa, DEVICE);
            self.reads.push(size);
            Some(VALUE)
        }
    }
    for n in 3..=11 {
        vcpu.set_reg(Reg::x(n), 0x5a5a).unwrap();
    }
    vcpu.set_reg(Reg::x(2), DEVICE).unwrap();
    let mut device = Device {
        reads: Vec::new(),
        cancel: vcpu.cancel_handle(),
    };
    assert_eq!(vcpu.run(&mut device, PLENTY).unwrap(), Stop::Canceled);
    assert_eq!(device.reads, [1, 1, 1, 2, 2, 2, 4, 4, 8, 8]);
    let from_device: Vec<u64> = loaded(&vcpu);
    assert_eq!(from_device, from_ram);
}

#[test]
fn ram_and_system_registers_are_shared_with_the_host() {
    let _guard = exclusive();
    let vm = vm_with(guest!(
        "ldr x3, [x2]",
        "mvn x3, x3",
        "str x3, [x2, #8]",
        "mrs x4, TPIDR_EL1",
        "add x4, x4, #1",
        "msr CONTEXTIDR_EL1, x4",
        "hvc #1",
    ));
    assert_eq!(read_u64(&vm, DATA + 8), 0, "new RAM is zeroed");
    vm.write(DATA, &0x0123_4567_89ab_cdef_u64.to_le_bytes())
        .unwrap();
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DATA).unwrap();
    vcpu.set_sys_reg(SysReg::TPIDR_EL1, 0x1000).unwrap();
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    assert_eq!(read_u64(&vm, DATA + 8), !0x0123_4567_89ab_cdef);
    assert_eq!(vcpu.sys_reg(SysReg::CONTEXTIDR_EL1).unwrap(), 0x1001);
    assert_eq!(vcpu.reg(Reg::PC).unwrap(), RAM + 7 * 4);
}

#[test]
fn rewritten_code_is_what_executes() {
    let _guard = exclusive();
    let vm = vm_with(guest!("10:", "mov x1, #1", "hvc #1", "b 10b"));
    let mut vcpu = boot(&vm);
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 1);
    vm.write(RAM, guest!("mov x1, #2")).unwrap();
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 2);
}

#[test]
fn psci_is_served_and_unknown_calls_are_not_supported() {
    let _guard = exclusive();
    let vm = vm_with(guest!(
        "10:",
        "hvc #0",
        "str x0, [x19], #8",
        "mov x0, x20",
        "b 10b"
    ));
    let mut vcpu = boot(&vm);
    // CPU_ON: a PSCI function, but there are no other CPUs.
    vcpu.set_reg(Reg::x(0), 0xc400_0003).unwrap();
    vcpu.set_reg(Reg::x(19), DATA).unwrap();
    vcpu.set_reg(Reg::x(20), psci::SYSTEM_RESET).unwrap();
    let mut host = Recorder::default();
    assert_eq!(vcpu.run(&mut host, PLENTY).unwrap(), Stop::Reset);
    assert_eq!(read_u64(&vm, DATA), NOT_SUPPORTED);

    vcpu.set_reg(Reg::PC, RAM).unwrap();
    vcpu.set_reg(Reg::x(0), psci::VERSION).unwrap();
    assert_eq!(vcpu.run(&mut host, PLENTY).unwrap(), Stop::Reset);
    assert_eq!(read_u64(&vm, DATA + 8), psci::VERSION_1_1);
    assert_eq!(host.events, [], "PSCI calls do not reach the handler");

    // Neither PSCI nor known to the handler.
    vcpu.set_reg(Reg::PC, RAM).unwrap();
    vcpu.set_reg(Reg::x(0), 0x1234).unwrap();
    assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::Reset);
    assert_eq!(read_u64(&vm, DATA + 16), NOT_SUPPORTED);
}

#[test]
fn access_to_unmapped_memory_faults_before_taking_effect() {
    let _guard = exclusive();
    let load = guest!("ldr x1, [x2]", "mov x3, #1", "hvc #1");
    let store = guest!("str x1, [x2]", "mov x3, #1", "hvc #1");
    for (code, access) in [(load, Access::Read), (store, Access::Write)] {
        let mut vm = vm_with(code);
        {
            let mut vcpu = boot(&vm);
            vcpu.set_reg(Reg::x(1), 0x77).unwrap();
            vcpu.set_reg(Reg::x(2), HOLE + 0x128).unwrap();
            let fault = Stop::Fault(Fault {
                access,
                ipa: HOLE + 0x128,
                pc: RAM,
            });
            assert_eq!(vcpu.run(&mut Recorder::default(), PLENTY).unwrap(), fault);
            assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 0x77);
            assert_eq!(vcpu.reg(Reg::x(3)).unwrap(), 0, "execution stopped");
        }

        // Control: with RAM there, the same guest gets through.
        vm.map_ram(HOLE, PAGE_SIZE, Perms::RW).unwrap();
        {
            let mut vcpu = boot(&vm);
            vcpu.set_reg(Reg::x(2), HOLE + 0x128).unwrap();
            assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
        }

        // And once it is gone, it faults again.
        vm.unmap_ram(HOLE).unwrap();
        assert!(vm.read(HOLE, &mut [0]).is_err());
        let mut vcpu = boot(&vm);
        vcpu.set_reg(Reg::x(2), HOLE + 0x128).unwrap();
        let stop = vcpu.run(&mut Nothing, PLENTY).unwrap();
        assert!(
            matches!(stop, Stop::Fault(f) if f.access == access),
            "{stop:?}"
        );
    }
}

#[test]
fn jump_to_unmapped_memory_faults_as_execute() {
    let _guard = exclusive();
    let vm = vm_with(guest!("br x2"));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), HOLE).unwrap();
    assert_eq!(
        vcpu.run(&mut Recorder::default(), PLENTY).unwrap(),
        Stop::Fault(Fault {
            access: Access::Execute,
            ipa: HOLE,
            pc: HOLE,
        })
    );
}

#[test]
fn store_to_read_only_ram_faults_and_changes_nothing() {
    let _guard = exclusive();
    let mut vm = vm_with(guest!("ldr x1, [x2]", "hvc #1", "str x3, [x2]", "hvc #2"));
    vm.map_ram(DEVICE, PAGE_SIZE, Perms::R).unwrap();
    vm.write(DEVICE, &0xabcd_u64.to_le_bytes()).unwrap();
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DEVICE).unwrap();
    vcpu.set_reg(Reg::x(3), 0x6666).unwrap();
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 0xabcd);

    // The handler claims this address, but RAM takes precedence.
    let mut host = Recorder::default();
    assert_eq!(
        vcpu.run(&mut host, PLENTY).unwrap(),
        Stop::Fault(Fault {
            access: Access::Write,
            ipa: DEVICE,
            pc: RAM + 8,
        })
    );
    assert_eq!(host.events, []);
    assert_eq!(read_u64(&vm, DEVICE), 0xabcd);
}

#[test]
fn device_access_the_hardware_does_not_describe_is_not_guessed() {
    let _guard = exclusive();
    // Writeback addressing: the syndrome has no register information.
    let vm = vm_with(guest!("str x1, [x2], #8", "hvc #1"));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DEVICE).unwrap();
    assert_eq!(
        vcpu.run_once().unwrap(),
        Exit::DataAbort(DataAbort {
            ipa: DEVICE,
            write: true,
            transfer: None,
        })
    );
    let mut host = Recorder::default();
    let stop = vcpu.run(&mut host, PLENTY).unwrap();
    assert!(
        matches!(stop, Stop::Fault(f) if f.ipa == DEVICE),
        "{stop:?}"
    );
    assert_eq!(host.events, []);
}

#[test]
fn undefined_instruction_is_the_guests_own_exception() {
    let _guard = exclusive();
    let vm = vm_with(guest!("nop", "udf #0"));
    let mut vcpu = boot(&vm);
    vcpu.set_sys_reg(SysReg::VBAR_EL1, HOLE).unwrap();
    // The vector for synchronous exceptions from EL1h is not mapped.
    assert_eq!(
        vcpu.run(&mut Nothing, PLENTY).unwrap(),
        Stop::Fault(Fault {
            access: Access::Execute,
            ipa: HOLE + 0x200,
            pc: HOLE + 0x200,
        })
    );
    assert_eq!(vcpu.sys_reg(SysReg::ELR_EL1).unwrap(), RAM + 4);
    assert_eq!(vcpu.sys_reg(SysReg::ESR_EL1).unwrap() >> 26, 0);
}

#[test]
fn guest_that_never_exits_is_timed_out_and_can_be_resumed() {
    let _guard = exclusive();
    let vm = vm_with(guest!("10:", "add x1, x1, #1", "b 10b"));
    let mut vcpu = boot(&vm);
    let limit = Duration::from_millis(50);
    let mut before = 0;
    for _ in 0..2 {
        let start = Instant::now();
        assert_eq!(vcpu.run(&mut Nothing, limit).unwrap(), Stop::TimedOut);
        assert!(start.elapsed() >= limit);
        assert!(start.elapsed() < PLENTY);
        let count = vcpu.reg(Reg::x(1)).unwrap();
        assert!(count > before, "the guest was running");
        before = count;
    }

    // Control: a guest that finishes is not held up until its time limit.
    vm.write(RAM, power_off()).unwrap();
    vcpu.set_reg(Reg::PC, RAM).unwrap();
    let start = Instant::now();
    assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
    assert!(start.elapsed() < PLENTY / 2);
}

#[test]
fn guest_that_exits_all_the_time_is_timed_out_too() {
    let _guard = exclusive();
    let codes = [
        guest!("10:", "str x1, [x2]", "b 10b"),
        guest!("10:", "wfi", "wfe", "b 10b"),
    ];
    for code in codes {
        let vm = vm_with(code);
        let mut vcpu = boot(&vm);
        vcpu.set_reg(Reg::x(2), DEVICE).unwrap();
        let stop = vcpu.run(&mut Recorder::default(), Duration::from_millis(50));
        assert_eq!(stop.unwrap(), Stop::TimedOut);
    }
}

#[test]
fn time_limit_that_passes_as_the_guest_stops_does_not_leak_into_the_next_run() {
    let _guard = exclusive();
    const LIMIT: Duration = Duration::from_millis(5);

    /// Takes longer than the time limit, so that it passes while the guest is
    /// not running.
    struct Slow {
        served: Option<()>,
    }
    impl Handler for Slow {
        fn mmio_write(&mut self, _: u64, _: u8, _: u64) -> Option<()> {
            thread::sleep(20 * LIMIT);
            self.served
        }
    }
    let vm = vm_with(guest!("str x1, [x2]", "hvc #1"));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DEVICE).unwrap();

    // The guest stops for a reason of its own, which is what gets reported.
    let stop = vcpu.run(&mut Slow { served: None }, LIMIT).unwrap();
    assert!(matches!(stop, Stop::Fault(_)), "{stop:?}");
    assert!(matches!(vcpu.run_once().unwrap(), Exit::DataAbort(_)));

    // Control: a guest that would have continued is timed out.
    let mut slow = Slow { served: Some(()) };
    assert_eq!(vcpu.run(&mut slow, LIMIT).unwrap(), Stop::TimedOut);
    assert_eq!(vcpu.reg(Reg::PC).unwrap(), RAM + 4);
    assert_eq!(vcpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
}

#[test]
fn another_thread_can_force_an_exit() {
    let _guard = exclusive();
    let vm = vm_with(guest!("str x1, [x2]", "b ."));
    let mut vcpu = boot(&vm);
    vcpu.set_reg(Reg::x(2), DEVICE).unwrap();

    struct Signal(mpsc::Sender<()>);
    impl Handler for Signal {
        fn mmio_write(&mut self, _: u64, _: u8, _: u64) -> Option<()> {
            self.0.send(()).ok()
        }
    }
    let (started, wait) = mpsc::channel();
    let handle = vcpu.cancel_handle();
    let canceler = thread::spawn(move || {
        wait.recv().unwrap();
        // Let the guest get into its endless loop.
        thread::sleep(Duration::from_millis(20));
        handle.cancel().unwrap();
    });
    assert_eq!(
        vcpu.run(&mut Signal(started), PLENTY).unwrap(),
        Stop::Canceled
    );
    canceler.join().unwrap();
    assert_eq!(vcpu.reg(Reg::PC).unwrap(), RAM + 4);
}

#[test]
fn cancel_before_a_run_prevents_exactly_that_run() {
    let _guard = exclusive();
    let vm = vm_with(power_off());
    let handle = {
        let mut vcpu = boot(&vm);
        let handle = vcpu.cancel_handle();
        handle.cancel().unwrap();
        assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::Canceled);
        assert_eq!(vcpu.reg(Reg::PC).unwrap(), RAM, "nothing was executed");
        assert_eq!(vcpu.run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
        handle
    };
    // A handle that outlives its vCPU does nothing, also to the next one.
    handle.cancel().unwrap();
    let mut next = boot(&vm);
    handle.cancel().unwrap();
    assert_eq!(next.run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
}

fn status(error: Error) -> HvStatus {
    match error {
        Error::Hypervisor { status, .. } => status,
        error => panic!("not from the framework: {error}"),
    }
}

#[test]
fn vm_and_vcpu_are_exclusive_until_dropped() {
    let _guard = exclusive();
    {
        let vm = vm_with(power_off());
        assert_eq!(status(Vm::new().err().unwrap()), HvStatus::BUSY);
        let _vcpu = boot(&vm);
        assert_eq!(
            status(Vcpu::new(&vm, RAM, STACK_TOP).err().unwrap()),
            HvStatus::BUSY
        );
    }
    let vm = vm_with(power_off());
    assert_eq!(boot(&vm).run(&mut Nothing, PLENTY).unwrap(), Stop::PowerOff);
}

#[test]
fn invalid_regions_and_out_of_bounds_copies_are_rejected() {
    let _guard = exclusive();
    let mut vm = Vm::new().unwrap();
    vm.map_ram(RAM, 2 * PAGE_SIZE, Perms::RW).unwrap();
    let page = PAGE_SIZE as u64;
    for (base, size) in [
        (HOLE, 0),
        (HOLE + 4096, PAGE_SIZE),
        (HOLE, PAGE_SIZE + 4096),
        (0u64.wrapping_sub(page), 2 * PAGE_SIZE),
        (RAM + page, PAGE_SIZE),
        (RAM - page, 2 * PAGE_SIZE),
    ] {
        let result = vm.map_ram(base, size, Perms::RW);
        assert!(
            matches!(result, Err(Error::InvalidRegion { .. })),
            "{base:#x}+{size:#x}: {result:?}"
        );
    }
    // Directly adjacent regions are fine.
    vm.map_ram(RAM + 2 * page, PAGE_SIZE, Perms::RW).unwrap();
    vm.map_ram(RAM - page, PAGE_SIZE, Perms::RW).unwrap();

    let end = RAM + 3 * page;
    vm.write(end - 4, &[1; 4]).unwrap();
    for (ipa, len) in [(end - 4, 5), (end, 1), (RAM - page - 1, 1), (u64::MAX, 2)] {
        assert!(vm.write(ipa, &vec![2; len]).is_err(), "{ipa:#x}+{len}");
        assert!(vm.read(ipa, &mut vec![0; len]).is_err(), "{ipa:#x}+{len}");
    }
    let mut tail = [0; 4];
    vm.read(end - 4, &mut tail).unwrap();
    assert_eq!(tail, [1; 4], "a rejected write is not partial");
    assert!(vm.unmap_ram(HOLE).is_err());
}
