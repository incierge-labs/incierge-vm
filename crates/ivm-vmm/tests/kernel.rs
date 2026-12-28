// SPDX-License-Identifier: Apache-2.0
//! Boots the real `ivm-guest-kernel` on a real vCPU. The test binary must be
//! signed with `entitlements.plist`, as `scripts/verify_gate.sh` does.

#[macro_use]
mod common;
#[path = "common/guest_elf.rs"]
mod guest_elf;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use ivm_devices::{Policy, Secret, Uart, VirtioTap, VirtioWag, uart, wag};
use ivm_proto::{Reversibility, TapEvent, TapEventKind, VmId, WagGrant, WagLedger};
use ivm_vmm::{
    Access, Fault, Handler, Interrupt, KernelImage, Reg, Stop, SysReg, Tapped, Vcpu, Vm,
};
use tempfile::TempDir;

use common::{Nothing, PLENTY, RAM, exclusive};
use guest_elf::elf;

const SENTINEL: &[u8] = b"IVM-HOST-SECRET-SENTINEL-5f1c9a7e";
/// Neither RAM nor a device.
const HOLE: u64 = 0x5000_0000;

fn image() -> KernelImage {
    KernelImage::parse(elf()).unwrap()
}

/// Load the kernel, and fill all RAM it does not have data for with garbage.
fn vm_with_kernel() -> Vm {
    let image = image();
    let mut vm = Vm::new().unwrap();
    image.load(&mut vm).unwrap();
    for range in image.uninitialized() {
        let garbage = vec![0xaa; (range.end - range.start) as usize];
        vm.write(range.start, &garbage).unwrap();
    }
    vm
}

/// A vCPU about to enter the kernel, which has to set up its own stack.
fn power_on(vm: &Vm) -> Vcpu<'_> {
    Vcpu::new(vm, image().entry(), 0).unwrap()
}

/// The devices of the machine, and the services behind the tools.
struct Host {
    _dir: TempDir,
    ledger: WagLedger,
    wag: VirtioWag,
    tap: VirtioTap,
    uart: Uart,
    upstream: Rc<RefCell<Vec<String>>>,
}

/// The tools are `http.get` for 40 and `mail.send`, which is irreversible, for
/// 5. Both echo their credentials.
fn host(scopes: &[&str], reversibility: Reversibility, cap: u64) -> Host {
    let dir = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(dir.path().join("wag.jsonl")).unwrap();
    let grant = WagGrant {
        jti: "kernel".into(),
        parent_jti: None,
        tool_scopes: scopes.iter().map(|&s| s.into()).collect(),
        reversibility,
        exp_unix: u64::MAX,
        cost_cap_micro_usd: cap,
    };
    ledger.issue_root(grant, 0).unwrap();
    let mut wag = VirtioWag::new(ledger.clone(), "kernel");
    let upstream = Rc::new(RefCell::new(Vec::new()));
    for (name, reversibility, cost_micro_usd) in [
        ("http.get", Reversibility::Reversible, 40),
        ("mail.send", Reversibility::Irreversible, 5),
    ] {
        let upstream = Rc::clone(&upstream);
        let policy = Policy {
            reversibility,
            cost_micro_usd,
        };
        let secret = Secret::new(SENTINEL).unwrap();
        wag.register_with_secret(name, policy, secret, move |request, secret| {
            assert_eq!(secret, SENTINEL);
            let request = String::from_utf8_lossy(request);
            upstream.borrow_mut().push(format!("{name} {request}"));
            Ok([b"200 ", secret].concat())
        });
    }
    Host {
        _dir: dir,
        ledger,
        wag,
        tap: VirtioTap::new(VmId::new("kernel").unwrap(), 64),
        uart: Uart::new(16 << 10),
        upstream,
    }
}

/// The grant that the kernel's first call is within, and its second is not.
fn default_host() -> Host {
    host(&["http.get"], Reversibility::Reversible, 100)
}

impl Host {
    fn run(&mut self, vm: &Vm, vcpu: &mut Vcpu, timeout: Duration) -> Stop {
        let mut inner = Nothing;
        let mut handler = Tapped::new(vm, &mut self.tap, &mut inner)
            .with_wag(&mut self.wag)
            .with_uart(&mut self.uart);
        vcpu.run(&mut handler, timeout).unwrap()
    }

    /// Run the kernel from its entry point to the end.
    fn boot(&mut self, vm: &Vm, vcpu: &mut Vcpu) {
        let stop = self.run(vm, vcpu, PLENTY);
        assert_eq!(stop, Stop::PowerOff, "{}", self.console());
    }

    fn console(&self) -> &str {
        assert_eq!(self.uart.lost(), 0);
        str::from_utf8(self.uart.output()).unwrap()
    }

    fn wag_lines(&self) -> Vec<&str> {
        let lines = self.console().lines();
        lines.filter(|line| line.starts_with("wag: ")).collect()
    }
}

fn redacted() -> String {
    format!("ok: 200 {}", "*".repeat(SENTINEL.len()))
}

fn kinds(log: &[TapEvent]) -> Vec<TapEventKind> {
    log.iter().map(|e| e.kind).collect()
}

/// The vCPU after a boot, about to execute `code` instead of parking. The host
/// can write to the kernel's code, which the kernel itself cannot.
fn inject(vm: &Vm, vcpu: &mut Vcpu, code: &[u8]) -> u64 {
    let pc = vcpu.reg(Reg::PC).unwrap();
    vm.write(pc, code).unwrap();
    pc
}

#[test]
fn kernel_boots_attests_itself_uses_a_tool_and_powers_off() {
    let _guard = exclusive();
    let vm = vm_with_kernel();
    let mut vcpu = power_on(&vm);
    let mut host = default_host();
    host.boot(&vm, &mut vcpu);

    let vbar = vcpu.sys_reg(SysReg::VBAR_EL1).unwrap();
    assert_ne!(vbar, 0);
    assert!(vbar.is_multiple_of(2048));

    let log = host.tap.drain();
    assert_eq!(ivm_proto::verify_tap_events(&log), Ok(()));
    let version = env!("CARGO_PKG_VERSION");
    let expected = [
        format!("ivm-guest-kernel {version} (Lv.5-B)"),
        // One, from a counter in `.bss`, which was full of garbage.
        format!("vectors at {vbar:#x}, exceptions resumed: 1"),
        // The guest has seen the host's hash of its event.
        format!("tap: event 0, head {}", hex(&log[0].hash.0)),
        format!("wag: http.get: {}", redacted()),
        "wag: mail.send: error -4".to_owned(),
        "power off".to_owned(),
    ];
    assert_eq!(host.console().lines().collect::<Vec<_>>(), expected);

    assert_eq!(
        kinds(&log),
        [
            TapEventKind::Exec,
            TapEventKind::Egress,
            TapEventKind::Wag,
            TapEventKind::Wag,
            TapEventKind::Egress,
            TapEventKind::Denied,
        ]
    );
    let boot = format!("boot ivm-guest-kernel {version}");
    assert_eq!(log[0].payload, boot.as_bytes());
    assert_eq!(log[1].payload, b"http.get");
    assert_eq!(log[4].payload, b"mail.send");

    // The rejected call never got to its service, nor was it charged for.
    assert_eq!(*host.upstream.borrow(), ["http.get /boot"]);
    assert_eq!(host.ledger.status("kernel").unwrap().spent_micro_usd, 40);

    for range in vm.ram_ranges() {
        let mut ram = vec![0; (range.end - range.start) as usize];
        vm.read(range.start, &mut ram).unwrap();
        assert!(ram.windows(16).all(|w| w != &SENTINEL[..16]));
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn outcomes_of_calls_are_up_to_the_grant() {
    let _guard = exclusive();
    let both = &["http.get", "mail.send"][..];
    let (reversible, irreversible) = (Reversibility::Reversible, Reversibility::Irreversible);
    let ok = redacted();
    let cases = [
        (&[][..], irreversible, 100, "error -4", "error -4", 0),
        (both, reversible, 100, &*ok, "error -5", 40),
        (both, irreversible, 45, &*ok, &*ok, 45),
        (both, irreversible, 44, &*ok, "error -7", 40),
        (both, irreversible, 39, "error -7", &*ok, 5),
    ];
    for (scopes, reversibility, cap, get, send, spent) in cases {
        let vm = vm_with_kernel();
        let mut host = host(scopes, reversibility, cap);
        host.boot(&vm, &mut power_on(&vm));
        let expected = [
            format!("wag: http.get: {get}"),
            format!("wag: mail.send: {send}"),
        ];
        assert_eq!(host.wag_lines(), expected);
        let status = host.ledger.status("kernel").unwrap();
        assert_eq!(status.spent_micro_usd, spent);
    }
}

/// A machine that has a console and nothing else.
struct Bare(Uart);

impl Handler for Bare {
    fn mmio_read(&mut self, ipa: u64, _: u8) -> Option<u64> {
        Some(uart::offset(ipa).map_or(0, |offset| self.0.mmio_read(offset)))
    }

    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        self.0.mmio_write(uart::offset(ipa)?, size, value);
        Some(())
    }
}

#[test]
fn kernel_does_not_claim_what_a_machine_without_devices_cannot_do() {
    let _guard = exclusive();
    let vm = vm_with_kernel();
    let mut bare = Bare(Uart::new(4096));
    let stop = power_on(&vm).run(&mut bare, PLENTY).unwrap();
    assert_eq!(stop, Stop::PowerOff);
    let console = str::from_utf8(bare.0.output()).unwrap();
    let lines: Vec<_> = console.lines().skip(2).collect();
    assert_eq!(
        lines,
        [
            "tap: no device",
            "tap: error -1",
            "wag: http.get: error -1",
            "tap: error -1",
            "wag: mail.send: error -1",
            "power off",
        ]
    );
}

#[test]
fn interrupts_are_taken_and_resumed_from() {
    let _guard = exclusive();
    let vm = vm_with_kernel();
    let mut vcpu = power_on(&vm);
    let mut host = default_host();
    host.boot(&vm, &mut vcpu);
    let booted = host.console().len();
    let pc = inject(&vm, &mut vcpu, guest!("20:", "b 20b"));

    // Control: without an interrupt, there is nothing but the loop.
    let short = Duration::from_millis(20);
    assert_eq!(host.run(&vm, &mut vcpu, short), Stop::TimedOut);
    assert_eq!(host.console().len(), booted);

    let mut expected = String::new();
    for (interrupt, name) in [(Interrupt::Irq, "IRQ"), (Interrupt::Fiq, "FIQ")] {
        vcpu.raise(interrupt);
        assert_eq!(host.run(&vm, &mut vcpu, short), Stop::TimedOut);
        expected += &format!("spurious {name} at {pc:#x}\n");
        assert_eq!(&host.console()[booted..], expected);
        assert_eq!(vcpu.reg(Reg::PC).unwrap(), pc);
    }
}

#[test]
fn undefined_instruction_resets_the_machine() {
    let _guard = exclusive();
    let vm = vm_with_kernel();
    let mut vcpu = power_on(&vm);
    let mut host = default_host();
    host.boot(&vm, &mut vcpu);
    let pc = inject(&vm, &mut vcpu, guest!("udf #0"));
    assert_eq!(host.run(&vm, &mut vcpu, PLENTY), Stop::Reset);
    let last = host.console().lines().last().unwrap();
    // Exception class 0, 32-bit instruction.
    let expected = format!("fatal sync from EL1h: esr=0x2000000 elr={pc:#x} ");
    assert!(last.starts_with(&expected), "{last}");
}

/// Enters all 16 vectors the way the CPU does, as most of those exceptions
/// cannot be caused from the outside.
#[test]
fn every_vector_resumes_with_all_registers_intact_or_resets() {
    const BRK: u64 = 0xf200_0000;
    const DATA_ABORT: u64 = 0x9600_0021;
    /// `EL1h`, DAIF masked, and the flags N and C set.
    const SPSR: u64 = 0xa000_03c5;

    let _guard = exclusive();
    let vm = vm_with_kernel();
    let mut vcpu = power_on(&vm);
    let mut host = default_host();
    host.boot(&vm, &mut vcpu);
    let vbar = vcpu.sys_reg(SysReg::VBAR_EL1).unwrap();
    let sp = vcpu.sys_reg(SysReg::SP_EL1).unwrap();

    let origins = ["EL1t", "EL1h", "EL0/64", "EL0/32"];
    let kinds = ["sync", "IRQ", "FIQ", "SError"];
    let vectors = (0..16).map(|n| (n, 0));
    for (vector, esr) in vectors.chain([(4, BRK), (4, DATA_ABORT), (0, BRK)]) {
        let general = |n: u8| 0x0101_0101_0101_0101 * u64::from(n + 1);
        let simd = |n: u8| u128::from(general(n)) << 64 | u128::from(!general(n));
        for n in 0..=30 {
            vcpu.set_reg(Reg::x(n), general(n)).unwrap();
        }
        for n in 0..=31 {
            vcpu.set_simd_reg(n, simd(n)).unwrap();
        }
        // Rounding mode and the cumulative exception flags.
        vcpu.set_reg(Reg::FPCR, 0x40_0000).unwrap();
        vcpu.set_reg(Reg::FPSR, 0x1f).unwrap();
        vcpu.set_sys_reg(SysReg::ESR_EL1, esr).unwrap();
        // Resuming there stops the guest before it executes anything.
        vcpu.set_sys_reg(SysReg::ELR_EL1, HOLE).unwrap();
        vcpu.set_sys_reg(SysReg::SPSR_EL1, SPSR).unwrap();
        vcpu.set_sys_reg(SysReg::SP_EL1, sp).unwrap();
        vcpu.set_reg(Reg::CPSR, 0x3c5).unwrap();
        vcpu.set_reg(Reg::PC, vbar + vector * 128).unwrap();

        let before = host.console().len();
        let stop = host.run(&vm, &mut vcpu, PLENTY);
        let printed = &host.console()[before..];
        let kind = kinds[vector as usize % 4];

        let resumed_at = match (vector, esr) {
            // After the instruction.
            (4, BRK) => HOLE + 4,
            (5 | 6, _) => HOLE,
            _ => {
                assert_eq!(stop, Stop::Reset, "vector {vector}");
                let origin = origins[vector as usize / 4];
                let expected = format!("fatal {kind} from {origin}: esr={esr:#x} elr={HOLE:#x} ");
                assert!(printed.starts_with(&expected), "{printed}");
                continue;
            }
        };
        assert_eq!(
            stop,
            Stop::Fault(Fault {
                access: Access::Execute,
                ipa: resumed_at,
                pc: resumed_at,
            }),
            "vector {vector}: {printed}"
        );
        let expected = match vector {
            4 => String::new(),
            _ => format!("spurious {kind} at {HOLE:#x}\n"),
        };
        assert_eq!(printed, expected);
        for n in 0..=30 {
            assert_eq!(vcpu.reg(Reg::x(n)).unwrap(), general(n), "X{n}");
        }
        for n in 0..=31 {
            assert_eq!(vcpu.simd_reg(n).unwrap(), simd(n), "Q{n}");
        }
        assert_eq!(vcpu.reg(Reg::FPCR).unwrap(), 0x40_0000);
        assert_eq!(vcpu.reg(Reg::FPSR).unwrap(), 0x1f);
        assert_eq!(vcpu.reg(Reg::CPSR).unwrap(), SPSR);
        assert_eq!(vcpu.sys_reg(SysReg::SP_EL1).unwrap(), sp);
    }
}

#[test]
fn kernel_cannot_change_its_code_execute_data_or_overflow_its_stack() {
    let _guard = exclusive();
    let vm = vm_with_kernel();
    let mut vcpu = power_on(&vm);
    let mut host = default_host();
    host.boot(&vm, &mut vcpu);

    let stack = image().uninitialized().last().unwrap();
    assert_eq!(stack.end - stack.start, 16 << 10);
    // The segments are in the order of the linker script: code comes first.
    let ranges = vm.ram_ranges();
    assert_eq!(ranges[0].start, RAM);
    let rodata = ranges[1].start;
    let fault = |access, ipa, pc| Stop::Fault(Fault { access, ipa, pc });

    // Pushes to the last slot of the stack, and then beyond it.
    let push = guest!("str xzr, [sp, #-16]!", "str xzr, [sp, #-16]!");
    let pc = inject(&vm, &mut vcpu, push);
    let top = stack.start + 16;
    vcpu.set_sys_reg(SysReg::SP_EL1, top).unwrap();
    let stop = host.run(&vm, &mut vcpu, PLENTY);
    assert_eq!(stop, fault(Access::Write, stack.start - 16, pc + 4));

    for target in [RAM, rodata] {
        let pc = inject(&vm, &mut vcpu, guest!("str xzr, [x0]"));
        vcpu.set_reg(Reg::x(0), target).unwrap();
        let stop = host.run(&vm, &mut vcpu, PLENTY);
        assert_eq!(stop, fault(Access::Write, target, pc));
    }

    for target in [stack.start, rodata] {
        vcpu.set_reg(Reg::PC, target).unwrap();
        let stop = host.run(&vm, &mut vcpu, PLENTY);
        assert_eq!(stop, fault(Access::Execute, target, target));
    }
}

/// Passes everything on, and measures how long calls for tools take. A call that is
/// permitted returns after the charge for it is on the disk of the host.
struct Timed<'a, H> {
    inner: &'a mut H,
    calls: Duration,
}

impl<H: Handler> Handler for Timed<'_, H> {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        let start = Instant::now();
        let result = self.inner.hypercall(imm, args);
        if imm == wag::HVC_IMM {
            self.calls += start.elapsed();
        }
        result
    }

    fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        self.inner.mmio_read(ipa, size)
    }

    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        self.inner.mmio_write(ipa, size, value)
    }

    fn sent(&mut self, output: &[u8]) {
        self.inner.sent(output);
    }

    fn stopped(&mut self, stop: &Stop) {
        self.inner.stopped(stop);
    }
}

/// From nothing, not even a VM, to the kernel's request to power off. Returns the complete
/// time, and how much of it calls for tools took.
fn timed_cold_boot(elf: &[u8], host: &mut Host) -> (Duration, Duration) {
    let start = Instant::now();
    let image = KernelImage::parse(elf).unwrap();
    let mut vm = Vm::new().unwrap();
    image.load(&mut vm).unwrap();
    let mut vcpu = Vcpu::new(&vm, image.entry(), 0).unwrap();
    let mut inner = Nothing;
    let mut tapped = Tapped::new(&vm, &mut host.tap, &mut inner)
        .with_wag(&mut host.wag)
        .with_uart(&mut host.uart);
    let mut timed = Timed {
        inner: &mut tapped,
        calls: Duration::ZERO,
    };
    let stop = vcpu.run(&mut timed, PLENTY).unwrap();
    let elapsed = start.elapsed();
    let calls = timed.calls;

    assert_eq!(stop, Stop::PowerOff);
    // It was a complete boot, with both calls.
    assert!(host.console().ends_with("power off\n"));
    let get = format!("wag: http.get: {}", redacted());
    assert_eq!(host.wag_lines(), [&*get, "wag: mail.send: error -4"]);
    (elapsed, calls)
}

/// Keep one host thread runnable while the vCPU waits for synchronous disk I/O.
/// This makes the host load explicit on an otherwise idle M1. The longest
/// gap in the observer's clock samples is diagnostic only.
fn observe_host(done: Receiver<()>) -> Duration {
    let start = Instant::now();
    let mut last = start;
    let mut gap = Duration::ZERO;
    while let Err(TryRecvError::Empty) = done.try_recv() {
        let now = Instant::now();
        gap = gap.max(now - last);
        last = now;
        // Bound CPU use even if a guest stalls.
        if now - start >= Duration::from_secs(1) {
            break;
        }
    }
    gap
}

/// The limit is for the complete time: nothing is subtracted, not even the flush of the
/// charge for the tool call to the disk of the host, which takes most of it.
///
/// That flush also waits for what other processes have the disk do, which can take longer
/// than the limit. They can only add to the time, never take from it. So the boots have to
/// be fast enough in one of the rounds, and there is no pass without such a round. What
/// does not depend on the disk has a stricter limit, which holds in every round.
#[test]
fn cold_boot_to_power_off_takes_less_than_5_ms() {
    const BOOTS: usize = 21;
    const COMPLETE: Duration = Duration::from_millis(5);
    const WITHOUT_CALLS: Duration = Duration::from_millis(2);
    const PATIENCE: Duration = Duration::from_secs(60);
    // The median, as other processes can delay any single boot.
    let median = |mut times: Vec<Duration>| {
        times.sort();
        times[times.len() / 2]
    };
    let _guard = exclusive();
    let elf = elf();
    let start = Instant::now();
    let mut rounds = Vec::new();
    loop {
        // Prepare independent grants together. Creating and unlinking ledger files
        // between samples makes their metadata traffic compete with the measured
        // durable charge. Each sample still creates a VM and flushes its own charge.
        let mut hosts: Vec<_> = (0..BOOTS).map(|_| default_host()).collect();
        let (boots, gap) = std::thread::scope(|scope| {
            // Dropping the sender also stops the observer if a boot panics.
            let (running, done) = mpsc::channel();
            let observer = scope.spawn(move || observe_host(done));
            let boots = hosts
                .iter_mut()
                .map(|host| timed_cold_boot(elf, host))
                .collect::<Vec<_>>();
            drop(running);
            (boots, observer.join().unwrap())
        });
        for host in &hosts {
            assert_eq!(host.ledger.status("kernel").unwrap().spent_micro_usd, 40);
            assert_eq!(*host.upstream.borrow(), ["http.get /boot"]);
        }
        let complete = median(boots.iter().map(|(all, _)| *all).collect());
        let own = median(boots.iter().map(|(all, calls)| *all - *calls).collect());
        println!(
            "cold boots: {complete:?}, without calls for tools {own:?}, host observer gap {gap:?}"
        );
        assert!(own < WITHOUT_CALLS, "{boots:?}");
        rounds.push(complete);
        if complete < COMPLETE {
            break;
        }
        assert!(
            start.elapsed() < PATIENCE,
            "no round was fast enough. If only the calls were slow, it is the disk: {rounds:?}"
        );
    }
}

#[test]
fn bus_replies_exclude_the_live_kernel_stack_and_data() {
    use ivm_devices::{GuestMemoryMut, bus::REPLY_PAGE};
    use ivm_vmm::{AgentPort, PAGE_SIZE};
    let _guard = exclusive();
    let image = image();
    let mut vm = Vm::new().unwrap();
    AgentPort::load(&image, &mut vm).unwrap();
    let _cpu = AgentPort::power_on(&image, &vm).unwrap();
    assert!(vm.bus_reply(REPLY_PAGE, PAGE_SIZE) && vm.is_writable(REPLY_PAGE, PAGE_SIZE));
    assert!(!vm.bus_reply(REPLY_PAGE, PAGE_SIZE + 1));
    assert!(!vm.bus_reply(REPLY_PAGE + 1, PAGE_SIZE));
    assert!(!vm.bus_reply(u64::MAX, 32));
    let mut checked = 0;
    for range in image.uninitialized() {
        if range.end - range.start >= 32 && vm.is_writable(range.start, 32) {
            assert!(!vm.bus_reply(range.start, 32));
            assert!(!vm.bus_reply(range.end - 32, 32));
            checked += 1;
        }
    }
    assert!(checked >= 2);
}

#[test]
fn no_heap_is_larger_than_the_guest_supports() {
    use ivm_devices::agent;
    use ivm_vmm::{AgentPort, Error, PAGE_SIZE};
    let _guard = exclusive();
    let mut vm = Vm::new().unwrap();
    let too_large = agent::MAX_HEAP as usize + PAGE_SIZE;
    let refused = AgentPort::load_with_heap(&image(), &mut vm, too_large);
    assert!(matches!(refused, Err(Error::InvalidRegion { size, .. }) if size == too_large));
    // Nothing was loaded, so the VM can still be used.
    AgentPort::load_with_heap(&image(), &mut vm, agent::MAX_HEAP as usize).unwrap();
}
