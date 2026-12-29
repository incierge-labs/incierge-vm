// SPDX-License-Identifier: Apache-2.0
//! The vCPU: registers, the run loop and forced exits.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use ivm_devices::generation;
use ivm_proto::{BranchIdentity, Epoch, VmId};

use crate::backend::{HypervisorBackend, Kicker, VcpuBackend};
use crate::board::Board;
use crate::error::Result;
use crate::exit::{DataAbort, Exit, SystemAccess};
use crate::gic;
use crate::hvf::Hvf;
use crate::mach;
use crate::machine::{Machine, Raised};
use crate::memory::PAGE_SIZE;
use crate::sys::{Reg, SysReg};
use crate::usage::{Quota, Resource, Usage};
use crate::vm::{Perms, Vm};

/// PSCI function IDs (Arm DEN 0022) that [`Vcpu::run`] serves on `HVC #0`.
pub mod psci {
    pub const VERSION: u64 = 0x8400_0000;
    pub const SYSTEM_OFF: u64 = 0x8400_0008;
    pub const SYSTEM_RESET: u64 = 0x8400_0009;

    /// What `VERSION` returns: PSCI 1.1.
    pub const VERSION_1_1: u64 = 0x1_0001;

    /// Whether `function` is in the range reserved for PSCI, with 32-bit or
    /// 64-bit arguments.
    pub(super) fn is_psci(function: u64) -> bool {
        matches!(function, 0x8400_0000..=0x8400_001f | 0xc400_0000..=0xc400_001f)
    }
}

/// Result of a hypercall that does not exist: -1, as in SMCCC and PSCI.
pub const NOT_SUPPORTED: u64 = u64::MAX;

/// EL1 with its own stack pointer (`EL1h`), and D, A, I and F masked.
const CPSR_EL1H_MASKED: u64 = 0x3c5;
/// MMU and caches off, little endian; the bits set are RES1 or disable traps.
const SCTLR_MMU_OFF: u64 = 0x30d0_0800;
/// Do not trap FP and SIMD instructions.
const CPACR_FP_ENABLED: u64 = 0b11 << 20;
/// Bit 31 is RES1. The affinity is that of CPU 0.
const MPIDR_CPU0: u64 = 1 << 31;

/// `CNTV_CTL_EL0`: the timer is on, its interrupt is not masked, and it has expired.
const TIMER_ENABLED: u64 = 1;
const TIMER_MASKED: u64 = 1 << 1;
const TIMER_EXPIRED: u64 = 1 << 2;

/// How long to wait after a kick has failed.
const KICK_AGAIN: Duration = Duration::from_millis(1);

/// The host side of a guest: its devices and hypercalls.
///
/// It is called on the thread of the vCPU, where nothing can interrupt it. The guest does not
/// run meanwhile, but the time that it has goes by. So whatever waits for something here has
/// to give up when the [`RunLimit`] says so that it gets from [`Self::starting`].
pub trait Handler {
    /// The guest is about to be run, for no longer than `limit`.
    fn starting(&mut self, limit: &RunLimit) {
        let _ = limit;
    }

    /// Serve `HVC #imm`. `args` are `X0` to `X7`; the result goes into `X0`.
    /// PSCI calls on `HVC #0` do not get here.
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        let _ = (imm, args);
        NOT_SUPPORTED
    }

    /// Serve a load of `size` bytes, or return `None` if no device is at `ipa`.
    fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        let _ = (ipa, size);
        None
    }

    /// Serve a store of `size` bytes, or return `None` if no device is at `ipa`.
    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        let _ = (ipa, size, value);
        None
    }

    /// The guest has sent a byte through the serial port of its [`Board`]. `output` is
    /// all that it has sent, up to the limit of that.
    fn sent(&mut self, output: &[u8]) {
        let _ = output;
    }

    /// The guest is about to be stopped. This is how a device learns of
    /// accesses that never get to [`Self::mmio_read`] or [`Self::mmio_write`],
    /// such as those the hardware does not describe.
    fn stopped(&mut self, stop: &Stop) {
        let _ = stop;
    }
}

impl<H: Handler + ?Sized> Handler for &mut H {
    fn starting(&mut self, limit: &RunLimit) {
        (**self).starting(limit);
    }

    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        (**self).hypercall(imm, args)
    }

    fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        (**self).mmio_read(ipa, size)
    }

    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        (**self).mmio_write(ipa, size, value)
    }

    fn sent(&mut self, output: &[u8]) {
        (**self).sent(output);
    }

    fn stopped(&mut self, stop: &Stop) {
        (**self).stopped(stop);
    }
}

/// Why [`Vcpu::run`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The guest called PSCI `SYSTEM_OFF`.
    PowerOff,
    /// The guest called PSCI `SYSTEM_RESET`.
    Reset,
    /// [`CancelHandle::cancel`] was called. The guest can be resumed.
    Canceled,
    /// The time limit passed. The guest can be resumed.
    TimedOut,
    /// The guest accessed an address that neither RAM nor a device serves.
    Fault(Fault),
    /// The machine has used up what its [`Quota`] permits.
    OverQuota(Resource),
    /// An exit the run loop has no answer to.
    Unhandled(Exit),
}

impl Stop {
    /// Whether the guest has failed, as opposed to being done or interrupted. A guest
    /// kernel resets the machine if it cannot go on.
    pub fn is_abnormal(&self) -> bool {
        match self {
            Self::PowerOff | Self::Canceled | Self::TimedOut => false,
            Self::Reset | Self::Fault(_) | Self::OverQuota(_) | Self::Unhandled(_) => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub access: Access,
    /// Guest physical address of the access.
    pub ipa: u64,
    /// Address of the instruction, which has not taken effect.
    pub pc: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

/// An interrupt line of the vCPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interrupt {
    Irq,
    Fiq,
}

/// What other threads share with a vCPU.
struct Shared {
    requests: Mutex<Requests>,
    /// Wakes the vCPU up when it waits for an interrupt.
    wake: Condvar,
}

struct Requests {
    /// `None` once the vCPU is destroyed, as its ID may then be reused.
    kicker: Option<Kicker>,
    cancel: bool,
    /// Latched for the active run, even after take() consumes its exit.
    run_canceled: Option<Arc<AtomicBool>>,
    timeout: bool,
}

impl Requests {
    /// The forced exit that was asked for, if any.
    fn take(&mut self) -> Option<Exit> {
        if std::mem::take(&mut self.cancel) {
            Some(Exit::Canceled)
        } else if std::mem::take(&mut self.timeout) {
            Some(Exit::TimedOut)
        } else {
            None
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Requests> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Make the vCPU exit, or not enter the guest the next time it is run, because of
    /// what `request` notes.
    fn kick(&self, request: impl FnOnce(&mut Requests)) -> Result<()> {
        let mut requests = self.lock();
        request(&mut requests);
        self.wake.notify_all();
        // The vCPU cannot be destroyed while the lock is held.
        requests.kicker.as_ref().map_or(Ok(()), |kick| kick())
    }

    /// Have the vCPU exit because its time is up. The guest may never exit by itself, so a
    /// kick that fails is tried again until one succeeds, or the run `is_over`.
    fn time_out(&self, is_over: impl Fn() -> bool) -> Result<()> {
        while let Err(error) = self.kick(|requests| requests.timeout = true) {
            if is_over() {
                return Err(error);
            }
            thread::sleep(KICK_AGAIN);
        }
        Ok(())
    }

    /// Wait until there is a request, but no longer than `limit`.
    fn wait(&self, limit: Option<Duration>) {
        let none = |r: &mut Requests| !r.cancel && !r.timeout;
        let requests = self.lock();
        // It does not matter which of the two it was.
        match limit {
            Some(limit) => drop(self.wake.wait_timeout_while(requests, limit, none)),
            None => drop(self.wake.wait_while(requests, none)),
        }
    }
}

/// Stops a vCPU from any thread.
#[derive(Clone)]
pub struct CancelHandle(Arc<Shared>);

impl CancelHandle {
    /// Force the vCPU out of the guest. If it is not running, its next run
    /// returns at once. Does nothing if the vCPU no longer exists.
    pub fn cancel(&self) -> Result<()> {
        self.0.kick(|requests| {
            requests.cancel = true;
            if let Some(canceled) = &requests.run_canceled {
                canceled.store(true, Ordering::Release);
            }
        })
    }
}

/// When a [run](Vcpu::run) has to be over, for a [`Handler`] that waits for something. Any
/// thread can use it. It does not depend on the vCPU leaving the guest.
#[derive(Clone)]
pub struct RunLimit {
    shared: Arc<Shared>,
    canceled: Arc<AtomicBool>,
    /// `None` if that is too far away to have a name.
    end: Option<Instant>,
}

impl RunLimit {
    fn start(shared: &Arc<Shared>, end: Option<Instant>) -> Self {
        let mut requests = shared.lock();
        // A request between runs belongs to this run.
        let canceled = Arc::new(AtomicBool::new(requests.cancel));
        requests.run_canceled = Some(Arc::clone(&canceled));
        Self {
            shared: Arc::clone(shared),
            canceled,
            end,
        }
    }

    /// How much time is left, or `None` if there is no end to it.
    pub fn left(&self) -> Option<Duration> {
        let end = self.end?;
        Some(end.saturating_duration_since(Instant::now()))
    }

    /// The time by which it has to be over, if there is one.
    pub(crate) fn end(&self) -> Option<Instant> {
        self.end
    }

    /// Whether the time has passed, or [`CancelHandle::cancel`] was called.
    pub fn is_over(&self) -> bool {
        self.left().is_some_and(|left| left.is_zero()) || self.canceled.load(Ordering::Acquire)
    }

    /// Wait for `time`, but no longer than until [`Self::is_over`], which is returned.
    pub fn wait(&self, time: Duration) -> bool {
        let requests = self.shared.lock();
        let time = self.left().map_or(time, |left| left.min(time));
        let wake = &self.shared.wake;
        drop(wake.wait_timeout_while(requests, time, |_| !self.is_over()));
        self.is_over()
    }
}

/// A hardware vCPU, bound to the thread that created it.
pub struct Vcpu<'vm, B: HypervisorBackend = Hvf> {
    vm: &'vm Vm<B>,
    hv: B::Vcpu,
    pub(crate) features: crate::CpuFeatures,
    /// Restored time remains frozen through host work, cancellation and later
    /// checkpoints until an entry is actually attempted.
    pub(crate) pending_counter: Option<u64>,
    shared: Arc<Shared>,
    /// Of the machine that is on the hardware now.
    pub(crate) machine: Machine,
}

// Outlives the scoped watchdog, including during handler unwinding.
struct RunGuard<'a, 'vm, B: HypervisorBackend>(&'a mut Vcpu<'vm, B>);

impl<B: HypervisorBackend> Drop for RunGuard<'_, '_, B> {
    fn drop(&mut self) {
        self.0.charge_transfers();
        self.0.machine.charge_interrupts();
        let mut requests = self.0.shared.lock();
        requests.run_canceled = None;
        requests.cancel = false;
        requests.timeout = false;
    }
}

impl<'vm, B: HypervisorBackend> Vcpu<'vm, B> {
    /// Create a vCPU about to execute `entry` at `EL1h`, with the MMU off,
    /// interrupts masked, the stack pointer at `stack_top` and `X0` to `X30`
    /// zeroed.
    pub fn new(vm: &'vm Vm<B>, entry: u64, stack_top: u64) -> Result<Self> {
        vm.check_sound()?;
        let mut hv = vm.backend().create_vcpu()?;
        let features = hv.configure_features()?;
        let mut vcpu = Self {
            vm,
            shared: Arc::new(Shared {
                requests: Mutex::new(Requests {
                    kicker: Some(hv.kicker()),
                    cancel: false,
                    run_canceled: None,
                    timeout: false,
                }),
                wake: Condvar::new(),
            }),
            hv,
            features,
            pending_counter: None,
            machine: Machine::new(BranchIdentity::root(VmId::mint())),
        };

        for n in 0..=30 {
            vcpu.set_reg(Reg::x(n), 0)?;
        }
        vcpu.set_reg(Reg::PC, entry)?;
        vcpu.set_reg(Reg::CPSR, CPSR_EL1H_MASKED)?;
        vcpu.set_sys_reg(SysReg::SP_EL1, stack_top)?;
        vcpu.set_sys_reg(SysReg::SCTLR_EL1, SCTLR_MMU_OFF)?;
        vcpu.set_sys_reg(SysReg::CPACR_EL1, CPACR_FP_ENABLED)?;
        vcpu.set_sys_reg(SysReg::VBAR_EL1, 0)?;
        vcpu.set_sys_reg(SysReg::MPIDR_EL1, MPIDR_CPU0)?;
        // Transfers before creation belong to no part of this new root account.
        vm.take_transferred();
        Ok(vcpu)
    }

    pub fn reg(&self, reg: Reg) -> Result<u64> {
        self.vm.check_sound()?;
        self.hv.reg(reg)
    }

    pub fn set_reg(&mut self, reg: Reg, value: u64) -> Result<()> {
        self.vm.check_sound()?;
        self.hv.set_reg(reg, value)
    }

    pub fn sys_reg(&self, reg: SysReg) -> Result<u64> {
        self.vm.check_sound()?;
        self.hv.sys_reg(reg)
    }

    pub fn set_sys_reg(&mut self, reg: SysReg, value: u64) -> Result<()> {
        self.vm.check_sound()?;
        self.hv.set_sys_reg(reg, value)
    }

    pub(crate) fn vm(&self) -> &'vm Vm<B> {
        self.vm
    }

    /// `Q0` to `Q31`, of which `V`, `D`, `S`, `H` and `B` registers are parts.
    ///
    /// # Panics
    /// If `n > 31`.
    pub fn simd_reg(&self, n: u8) -> Result<u128> {
        assert!(n <= 31, "SIMD registers are Q0 to Q31");
        self.vm.check_sound()?;
        self.hv.simd_reg(n)
    }

    /// Set `Q0` to `Q31`.
    ///
    /// # Panics
    /// If `n > 31`.
    pub fn set_simd_reg(&mut self, n: u8, value: u128) -> Result<()> {
        assert!(n <= 31, "SIMD registers are Q0 to Q31");
        self.vm.check_sound()?;
        self.hv.set_simd_reg(n, value)
    }

    pub(crate) fn backend(&self) -> &B::Vcpu {
        &self.hv
    }

    pub(crate) fn backend_mut(&mut self) -> &mut B::Vcpu {
        &mut self.hv
    }

    /// Raise an interrupt line until the next time the guest exits, for whatever
    /// reason that [`Self::run_once`] would return. The guest takes the interrupt
    /// if it unmasks it before that. With a [`Board`], either the controller or
    /// a manual IRQ asserts IRQ. Manual FIQ is independent of the controller.
    ///
    /// The line is that of the machine which is on the hardware now. It goes with it when
    /// machines are exchanged, and is in its checkpoints.
    pub fn raise(&mut self, interrupt: Interrupt) {
        match interrupt {
            Interrupt::Irq => self.machine.raised.irq = true,
            Interrupt::Fiq => self.machine.raised.fiq = true,
        }
    }

    /// Give the machine an interrupt controller, which the virtual timer is connected
    /// to, a serial port and a clock. This has to happen before it is run.
    pub fn attach_board(&mut self) {
        self.machine.charge_interrupts();
        self.machine.board = Some(Board::default());
    }

    pub fn board(&self) -> Option<&Board> {
        self.machine.board.as_ref()
    }

    pub fn board_mut(&mut self) -> Option<&mut Board> {
        self.machine.board.as_mut()
    }

    pub fn cancel_handle(&self) -> CancelHandle {
        CancelHandle(Arc::clone(&self.shared))
    }

    /// Forget a [`CancelHandle::cancel`] that came too late for the last run, and
    /// would otherwise stop the next one.
    pub fn discard_cancel(&mut self) {
        self.shared.lock().cancel = false;
    }

    /// The identity of the machine that is on the hardware now, with the authority that
    /// it has now. That is lost as soon as another machine gets it, see
    /// [`ChildVm::assume_identity`](crate::ChildVm::assume_identity).
    pub fn identity(&self) -> &BranchIdentity {
        self.machine.identity()
    }

    /// The epoch of the task that the machine works on.
    pub fn epoch(&self) -> Epoch {
        self.machine.epoch()
    }

    /// Have the machine work under `epoch`, which the host knows from its ledger. The
    /// guest learns of it before it executes anything else. Fails if it is an earlier one
    /// than the host has set before, or, for a copy, not later than that of the original.
    pub fn set_epoch(&mut self, epoch: Epoch) -> Result<()> {
        self.machine.set_epoch(epoch)
    }

    /// Limit what the machine may use in total. A copy of it has no limits.
    pub fn set_quota(&mut self, quota: Quota) {
        self.machine.quota = quota;
    }

    /// What the machine has used until now. This looks at all of its RAM, which takes
    /// about 0.3 ms for each 16 MiB. If measuring CPU time failed after
    /// guest entry, this machine cannot report usage, resume, or checkpoint.
    pub fn usage(&self) -> Result<Usage> {
        self.usage_with_ram(self.vm.resident_pages()?)
    }

    fn usage_with_ram(&self, pages: usize) -> Result<Usage> {
        let mut usage = self.machine.current_usage()?;
        self.vm.pending_transfers().add_to(&mut usage);
        usage.peak_ram_bytes = usage.peak_ram_bytes.max((pages * PAGE_SIZE) as u64);
        Ok(usage)
    }

    /// Feature registers as read back after configuring the vCPU.
    pub fn features(&self) -> &crate::CpuFeatures {
        &self.features
    }

    /// The guest's virtual counter.
    pub(crate) fn counter(&self) -> Result<u64> {
        if let Some(counter) = self.pending_counter {
            return Ok(counter);
        }
        Ok(B::Vcpu::host_ticks().wrapping_sub(self.hv.counter_offset()?))
    }

    /// Tell the guest what it is, if it does not know. No machine executes an
    /// instruction without this: it is part of entering the guest, and whatever
    /// creates, copies, restores or renames a machine asks for it.
    fn announce(&mut self) -> Result<()> {
        if !self.machine.is_outdated() {
            return Ok(());
        }
        let counter = self.counter()?;
        let page = self.machine.announcement(counter)?;
        // Not all machines have the page. Some have RAM of their own there.
        if self.vm.is_device_page(generation::BASE, Perms::R) {
            self.vm.write(generation::BASE, &page)?;
        }
        self.machine.announce = false;
        Ok(())
    }

    /// Have the interrupt controller know whether the timer has expired.
    fn update_timer(&mut self) -> Result<()> {
        let Some(board) = &mut self.machine.board else {
            return Ok(());
        };
        // Once the timer has caused an exit, it is up to the host to notice when its
        // interrupt has ended.
        if self.hv.timer_masked()? {
            let control = self.hv.sys_reg(SysReg::CNTV_CTL_EL0)?;
            let relevant = control & (TIMER_ENABLED | TIMER_MASKED | TIMER_EXPIRED);
            let high = relevant == TIMER_ENABLED | TIMER_EXPIRED;
            board.gic.set_line(gic::VTIMER, high);
            if !high {
                self.hv.set_timer_masked(false)?;
            }
        }
        Ok(())
    }

    /// The interrupt lines of the machine.
    fn lines(&self) -> Raised {
        let board = self.machine.board.as_ref();
        let Raised { irq, fiq } = self.machine.raised;
        Raised {
            irq: irq || board.is_some_and(|b| b.gic.interrupts()),
            fiq,
        }
    }

    /// Enter the guest once and return the next exit, without acting on it.
    /// There is no time limit; use [`Self::cancel_handle`] to interrupt it.
    pub fn run_once(&mut self) -> Result<Exit> {
        Ok(self
            .next_exit(None)?
            .expect("unrestricted entries have no quota"))
    }

    // None means the quota ran out at an exit hidden from the handler.
    fn next_exit(&mut self, limit: Option<&RunLimit>) -> Result<Option<Exit>> {
        self.vm.check_sound()?;
        self.machine.check_accounting()?;
        loop {
            if limit.is_some() && self.machine.usage.exhausts(&self.machine.quota).is_some() {
                return Ok(None);
            }
            if let Some(exit) = self.shared.lock().take() {
                return Ok(Some(exit));
            }
            self.announce()?;
            // The timer line depends on the restored counter offset. Keep the
            // saved value pending if any pre-entry check below fails.
            if let Some(counter) = self.pending_counter {
                self.hv
                    .set_counter_offset(B::Vcpu::host_ticks().wrapping_sub(counter))?;
            }
            self.update_timer()?;
            let before = self.hv.run_ticks()?;
            // Both, whatever they are: the vCPU may have been that of another machine.
            // Nowhere else does the hardware learn of interrupts.
            let lines = self.lines();
            self.hv.set_pending(Interrupt::Irq, lines.irq)?;
            self.hv.set_pending(Interrupt::Fiq, lines.fiq)?;
            // Timer installation, thread startup and servicing a hidden fault
            // all consume wall time even if the watchdog has not run yet.
            if limit
                .and_then(RunLimit::end)
                .is_some_and(|end| Instant::now() >= end)
            {
                return Ok(Some(Exit::TimedOut));
            }
            let exit = self.hv.enter();
            if exit.is_ok() {
                self.pending_counter = None;
                self.machine.started = true;
                self.machine.ran = true;
            }
            self.machine.usage.exits = self.machine.usage.exits.saturating_add(1);
            let after = self.hv.run_ticks().inspect_err(|_| {
                // The next baseline would silently forgive this interval. Retire
                // this account from execution even across machine exchanges.
                self.machine.unmeasured_cpu = true;
            })?;
            let ticks = after.wrapping_sub(before);
            self.machine.charge_cpu(ticks, B::Vcpu::ticks_to_ns);
            match exit? {
                // Either there is a request now, or this is the echo of one
                // that has been answered already: a kick that arrives while
                // the guest is exiting anyway stays pending in the framework.
                // A kick left over from another machine is invisible to this
                // guest. Preserve its interrupt lines until a visible exit.
                Exit::Canceled => {}
                // The first store to a page since the last checkpoint. An access to a
                // page table is not always described as one.
                Exit::DataAbort(DataAbort { ipa, .. }) | Exit::InstructionAbort { ipa }
                    if self.vm.open_page(ipa)? => {}
                exit => {
                    self.machine.raised = Raised::default();
                    return Ok(Some(exit));
                }
            }
        }
    }

    /// Run the guest until it stops, serving its hypercalls and device
    /// accesses with `handler`, for at most `timeout`. Without any time, the guest does not
    /// execute anything.
    ///
    /// Nothing can interrupt `handler`, so this only returns in time if each call of that
    /// does. It gets a [`RunLimit`] for this, by which it has to end whatever it waits for.
    /// Each entry checks the deadline. A watchdog interrupts a running guest,
    /// subject to host scheduling and hardware exit latency.
    pub fn run(&mut self, handler: &mut impl Handler, timeout: Duration) -> Result<Stop> {
        let guard = RunGuard(self);
        guard.0.run_guarded(handler, timeout)
    }

    fn run_guarded(&mut self, handler: &mut impl Handler, timeout: Duration) -> Result<Stop> {
        self.vm.check_sound()?;
        let start = Instant::now();
        self.machine.check_accounting()?;
        self.charge_transfers();
        let limit = RunLimit::start(&self.shared, start.checked_add(timeout));
        handler.starting(&limit);
        self.charge_transfers();
        // What that has taken is a part of it.
        let mut left = timeout.saturating_sub(start.elapsed());
        let stop = loop {
            // The CPU time cannot run out before this much time has passed.
            let usage = &self.machine.usage;
            let quota = self.machine.quota.cpu_time;
            let cpu_left = quota.map(|quota| quota.saturating_sub(usage.cpu_time));
            if let Some(resource) = usage.exhausts(&self.machine.quota) {
                break Stop::OverQuota(resource);
            }
            // Interrupting it at once would be too late now and then.
            if left.is_zero() {
                break Stop::TimedOut;
            }
            let stop = self.run_for(handler, cpu_left.map_or(left, |cpu| cpu.min(left)), &limit)?;
            left = timeout.saturating_sub(start.elapsed());
            if stop != Stop::TimedOut {
                break stop;
            }
        };
        handler.stopped(&stop);
        Ok(stop)
    }

    fn run_for(
        &mut self,
        handler: &mut impl Handler,
        limit: Duration,
        deadline: &RunLimit,
    ) -> Result<Stop> {
        let shared = Arc::clone(&self.shared);
        let (disarm, wait) = crate::sys::deadline(limit).map_err(crate::Error::Deadline)?;
        // This is dropped when the run is over, whatever ends it.
        let running = Arc::new(());
        let run = Arc::downgrade(&running);
        let stop = thread::scope(|scope| {
            let watchdog = thread::Builder::new().spawn_scoped(scope, move || {
                mach::be_punctual();
                let fired = wait();
                if !matches!(fired, Ok(false)) {
                    shared.time_out(|| run.strong_count() == 0)?;
                }
                fired.map(|_| ()).map_err(crate::Error::Deadline)
            });
            // Without it, the guest is not entered at all.
            let watchdog = watchdog.map_err(crate::Error::Deadline)?;
            let stop = self.run_loop(handler, deadline);
            drop((disarm, running));
            watchdog.join().expect("the watchdog does not panic")?;
            stop
        });
        // The time limit may have passed just after the guest stopped.
        self.shared.lock().timeout = false;
        stop
    }

    fn run_loop(&mut self, handler: &mut impl Handler, deadline: &RunLimit) -> Result<Stop> {
        loop {
            let served = self.serve_exit(handler, deadline)?;
            self.charge_transfers();
            self.machine.charge_interrupts();
            match (served, self.machine.usage.exhausts(&self.machine.quota)) {
                // How the guest failed takes precedence over quota exhaustion.
                (Some(stop), _) if stop.is_abnormal() => return Ok(stop),
                (_, Some(resource)) => return Ok(Stop::OverQuota(resource)),
                (Some(stop), None) => return Ok(stop),
                (None, None) => {}
            }
        }
    }

    /// Charge the machine that is on the hardware now for all that devices have transferred
    /// since the last time.
    pub(crate) fn charge_transfers(&mut self) {
        self.vm.take_transferred().add_to(&mut self.machine.usage);
    }

    /// Run the guest until its next exit, and act on that. Returns whether it has to stop.
    fn serve_exit(
        &mut self,
        handler: &mut impl Handler,
        deadline: &RunLimit,
    ) -> Result<Option<Stop>> {
        let has_board = self.machine.board.is_some();
        let Some(exit) = self.next_exit(Some(deadline))? else {
            return Ok(None);
        };
        Ok(match exit {
            Exit::Canceled => Some(Stop::Canceled),
            Exit::TimedOut => Some(Stop::TimedOut),
            Exit::Hvc { imm } => self.hypercall(handler, imm)?,
            Exit::DataAbort(abort) => self.data_abort(handler, abort)?,
            Exit::InstructionAbort { ipa } => Some(self.fault(Access::Execute, ipa)?),
            // The controller gets to know before the guest is entered again.
            Exit::VtimerActivated if has_board => None,
            Exit::WaitForInterrupt if has_board => {
                self.wait_for_interrupt(None)?;
                self.skip_instruction()?;
                None
            }
            Exit::WaitForInterruptUntil { reg: Some(reg) } if has_board => {
                let deadline = match reg {
                    31 => 0,
                    n => self.reg(Reg::x(n))?,
                };
                self.wait_for_interrupt(Some(deadline))?;
                self.skip_instruction()?;
                None
            }
            Exit::WaitForEvent | Exit::WaitForInterrupt | Exit::WaitForInterruptUntil { .. } => {
                // Waking up early is always allowed.
                thread::yield_now();
                self.skip_instruction()?;
                None
            }
            Exit::SystemRegister(access) if is_ignored(access.register) => {
                self.ignore(access)?;
                None
            }
            exit => Some(Stop::Unhandled(exit)),
        })
    }

    /// Sleep until the virtual timer expires, the virtual counter gets to `deadline`, or
    /// somebody wants the guest to stop. All other interrupts are caused by the guest itself,
    /// or while it is not running.
    fn wait_for_interrupt(&mut self, deadline: Option<u64>) -> Result<()> {
        self.update_timer()?;
        if self.lines() != Raised::default() {
            return Ok(());
        }
        let control = self.hv.sys_reg(SysReg::CNTV_CTL_EL0)?;
        let ticks = control & (TIMER_ENABLED | TIMER_MASKED) == TIMER_ENABLED;
        // If its exits are masked, it has expired, but its interrupt is not enabled.
        let expires = if ticks && !self.hv.timer_masked()? {
            Some(self.hv.sys_reg(SysReg::CNTV_CVAL_EL0)?)
        } else {
            None
        };
        let limit = match expires.into_iter().chain(deadline).min() {
            Some(end) => {
                let ticks = end.saturating_sub(self.counter()?);
                Some(Duration::from_nanos(B::Vcpu::ticks_to_ns(ticks)))
            }
            None => None,
        };
        self.shared.wait(limit);
        Ok(())
    }

    /// Complete an access to a register that reads as zero and ignores stores.
    fn ignore(&mut self, access: SystemAccess) -> Result<()> {
        if !access.write && access.reg != 31 {
            self.set_reg(Reg::x(access.reg), 0)?;
        }
        self.skip_instruction()
    }

    fn hypercall(&mut self, handler: &mut impl Handler, imm: u16) -> Result<Option<Stop>> {
        self.machine.usage.hypercalls = self.machine.usage.hypercalls.saturating_add(1);
        let mut args = [0; 8];
        for (n, arg) in (0..).zip(&mut args) {
            *arg = self.reg(Reg::x(n))?;
        }
        let result = match args[0] {
            psci::SYSTEM_OFF if imm == 0 => return Ok(Some(Stop::PowerOff)),
            psci::SYSTEM_RESET if imm == 0 => return Ok(Some(Stop::Reset)),
            psci::VERSION if imm == 0 => psci::VERSION_1_1,
            function if imm == 0 && psci::is_psci(function) => NOT_SUPPORTED,
            _ => {
                // The devices have to know who asks, and it can have lost its rights since.
                self.vm
                    .note_caller(self.machine.identity(), self.machine.epoch());
                handler.hypercall(imm, &args)
            }
        };
        self.set_reg(Reg::x(0), result)?;
        Ok(None)
    }

    fn data_abort(
        &mut self,
        handler: &mut impl Handler,
        DataAbort {
            ipa,
            write,
            transfer,
        }: DataAbort,
    ) -> Result<Option<Stop>> {
        // An abort inside RAM is a violation of its permissions, which no
        // device may paper over.
        let transfer = transfer.filter(|t| t.is_valid() && !self.vm.is_ram(ipa));
        self.vm
            .note_caller(self.machine.identity(), self.machine.epoch());
        let board = &mut self.machine.board;
        let usage = &mut self.machine.usage;
        let served = match transfer {
            None => None,
            Some(t) if write => {
                let value = match t.reg {
                    31 => 0,
                    n => t.truncate(self.hv.reg(Reg::x(n))?),
                };
                usage.mmio_writes = usage.mmio_writes.saturating_add(1);
                usage.mmio_write_bytes = usage.mmio_write_bytes.saturating_add(u64::from(t.size));
                let sent = |output: &[u8]| handler.sent(output);
                let by_board = board
                    .as_mut()
                    .and_then(|b| b.mmio_write(ipa, t.size, value, sent));
                by_board.or_else(|| handler.mmio_write(ipa, t.size, value))
            }
            Some(t) => {
                usage.mmio_reads = usage.mmio_reads.saturating_add(1);
                usage.mmio_read_bytes = usage.mmio_read_bytes.saturating_add(u64::from(t.size));
                let by_board = board.as_mut().and_then(|b| b.mmio_read(ipa, t.size));
                match by_board.or_else(|| handler.mmio_read(ipa, t.size)) {
                    None => None,
                    Some(_) if t.reg == 31 => Some(()),
                    Some(value) => Some(self.set_reg(Reg::x(t.reg), t.extend(value))?),
                }
            }
        };
        if served.is_none() {
            let access = if write { Access::Write } else { Access::Read };
            return Ok(Some(self.fault(access, ipa)?));
        }
        self.skip_instruction()?;
        Ok(None)
    }

    fn fault(&self, access: Access, ipa: u64) -> Result<Stop> {
        let pc = self.reg(Reg::PC)?;
        Ok(Stop::Fault(Fault { access, ipa, pc }))
    }

    fn skip_instruction(&mut self) -> Result<()> {
        let pc = self.reg(Reg::PC)?;
        self.set_reg(Reg::PC, pc.wrapping_add(4))
    }
}

/// Whether a register belongs to a feature that these machines do not have, but that
/// Linux turns off without asking: the lock of the debug registers, and the counters
/// of the performance monitor.
fn is_ignored(register: u16) -> bool {
    const OSLAR_EL1: u16 = 0x8084;
    const OSLSR_EL1: u16 = 0x808c;
    const OSDLR_EL1: u16 = 0x809c;
    match register {
        OSLAR_EL1 | OSLSR_EL1 | OSDLR_EL1 => true,
        // op0 = 3, op1 = 0 or 3, CRn = 9, CRm = 12 to 14.
        _ => {
            matches!(register >> 11 & 7, 0 | 3)
                && matches!(register & !0x3807, 0xc4e0 | 0xc4e8 | 0xc4f0)
        }
    }
}

impl<B: HypervisorBackend> Drop for Vcpu<'_, B> {
    fn drop(&mut self) {
        // From here on, handles do nothing. The vCPU is destroyed after this.
        self.shared.lock().kicker = None;
        self.charge_transfers();
        self.machine.charge_interrupts();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;
    use std::sync::atomic::AtomicU32;

    use ivm_devices::agent;

    use super::*;
    use crate::agent::AgentPort;
    use crate::error::{Error, HvStatus};
    use crate::fake::{self, Fake, FakeVcpu};

    #[test]
    fn board_and_manual_interrupts_drive_independent_lines() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        cpu.attach_board();
        cpu.raise(Interrupt::Irq);
        cpu.raise(Interrupt::Fiq);
        assert_eq!(
            cpu.lines(),
            Raised {
                irq: true,
                fiq: true
            }
        );
        fake::exits([Exit::Hvc { imm: 0 }]);
        cpu.run_once().unwrap();
        assert_eq!(cpu.lines(), Raised::default());
        let board = cpu.board_mut().unwrap();
        for (addr, value) in [
            (gic::DISTRIBUTOR, 1),
            (gic::CPU_INTERFACE, 1),
            (gic::CPU_INTERFACE + 4, 255),
        ] {
            board.mmio_write(addr, 4, value, |_| ()).unwrap();
        }
        board.gic.pulse(1);
        assert_eq!(
            cpu.lines(),
            Raised {
                irq: true,
                fiq: false
            }
        );
        cpu.raise(Interrupt::Fiq);
        assert_eq!(
            cpu.lines(),
            Raised {
                irq: true,
                fiq: true
            }
        );
    }

    #[test]
    fn an_announcement_before_failed_entry_does_not_interrupt_boot() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        cpu.attach_board();
        let exit = Exit::Hvc { imm: 1 };
        fake::exits([exit, exit]);
        fake::fail("run_ticks", 0, 1);
        let failed = cpu.run_once();
        fake::repair();
        assert!(matches!(
            failed,
            Err(Error::Hypervisor {
                call: "run_ticks",
                ..
            })
        ));
        let irq = crate::GENERATION_INTERRUPT;
        let pending = gic::DISTRIBUTOR + 0x200 + u64::from(irq / 32) * 4;
        for (epoch, expected) in [(2, 0), (3, 1_u64 << (irq % 32))] {
            cpu.set_epoch(Epoch(epoch)).unwrap();
            assert_eq!(cpu.run_once().unwrap(), exit);
            assert_eq!(
                cpu.board_mut().unwrap().mmio_read(pending, 4),
                Some(expected)
            );
        }
    }

    #[test]
    fn malformed_backend_transfers_cannot_reach_mmio() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        cpu.attach_board();
        let ipa = ivm_devices::serial::BASE;
        for (size, reg) in [(0, 0), (9, 0), (1, 32)] {
            for write in [true, false] {
                let transfer = Some(crate::Transfer {
                    size,
                    reg,
                    sign_extend: true,
                    wide: true,
                });
                let abort = DataAbort {
                    ipa,
                    write,
                    transfer,
                };
                assert!(matches!(
                    cpu.data_abort(&mut port(), abort).unwrap(),
                    Some(Stop::Fault(_))
                ));
            }
        }
        assert!(cpu.board().unwrap().output().is_empty());
        assert_eq!(cpu.usage().unwrap().io_bytes(), 0);
        let transfer = Some(crate::Transfer {
            size: 1,
            reg: 31,
            sign_extend: false,
            wide: false,
        });
        let abort = DataAbort {
            ipa,
            write: true,
            transfer,
        };
        assert_eq!(cpu.data_abort(&mut port(), abort).unwrap(), None);
        assert_eq!(cpu.board().unwrap().output(), &[0]);
    }

    #[test]
    fn failed_measurement_after_entry_prevents_a_fresh_baseline() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        for skip in [0, 1] {
            let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
            cpu.set_quota(Quota {
                cpu_time: Some(PLENTY),
                io_bytes: None,
            });
            cpu.set_reg(Reg::x(0), psci::SYSTEM_OFF).unwrap();
            fake::exits([Exit::Hvc { imm: 0 }]);
            fake::fail("run_ticks", skip, 1);
            let result = cpu.run(&mut port(), PLENTY);
            fake::repair();
            assert!(matches!(result, Err(Error::Hypervisor { .. })));
            assert_eq!(cpu.machine.usage.exits, skip as u64);
            if skip == 0 {
                assert_eq!(cpu.run(&mut port(), PLENTY).unwrap(), Stop::PowerOff);
            } else {
                assert!(matches!(
                    cpu.run(&mut port(), PLENTY),
                    Err(Error::UnmeasuredCpu)
                ));
                assert!(matches!(cpu.run_once(), Err(Error::UnmeasuredCpu)));
                assert!(matches!(cpu.usage(), Err(Error::UnmeasuredCpu)));
                assert!(matches!(cpu.checkpoint(), Err(Error::UnmeasuredCpu)));
            }
        }
    }

    #[test]
    fn expired_deadline_prevents_entry_without_a_watchdog_request() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        let limit = RunLimit::start(&cpu.shared, Some(Instant::now()));
        let off = Exit::Hvc { imm: 0 };
        fake::exits([off]);
        assert_eq!(cpu.next_exit(Some(&limit)).unwrap(), Some(Exit::TimedOut));
        assert_eq!(cpu.usage().unwrap().exits, 0);
        assert_eq!(cpu.run_once().unwrap(), off);
    }

    #[test]
    fn three_one_tick_exits_exhaust_the_same_quota_as_three_ticks_together() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        let quota = Duration::from_nanos(FakeVcpu::ticks_to_ns(3));
        cpu.set_quota(Quota {
            cpu_time: Some(quota),
            io_bytes: None,
        });
        let limit = RunLimit::start(&cpu.shared, None);
        let exit = Exit::Hvc { imm: 1 };
        fake::exits([exit; 4]);
        fake::take_time(1);
        for _ in 0..3 {
            assert_eq!(cpu.next_exit(Some(&limit)).unwrap(), Some(exit));
        }
        fake::take_time(0);
        assert_eq!(cpu.usage().unwrap().cpu_time, quota);
        assert_eq!(cpu.next_exit(Some(&limit)).unwrap(), None);
        assert_eq!(cpu.run_once().unwrap(), exit);
    }

    #[test]
    fn hidden_page_fault_charges_cpu_before_retry() {
        let mut vm = Vm::<Fake>::on_backend().unwrap();
        let ipa = 0x4000_0000;
        vm.map_ram(ipa, PAGE_SIZE, Perms::RW).unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        let _checkpoint = cpu.checkpoint().unwrap();
        cpu.set_quota(Quota {
            cpu_time: Some(Duration::from_millis(100)),
            io_bytes: None,
        });
        let off = Exit::Hvc { imm: 0 };
        fake::exits([
            Exit::DataAbort(DataAbort {
                ipa,
                write: true,
                transfer: None,
            }),
            off,
        ]);
        fake::take_time(FakeVcpu::ns_to_ticks(200_000_000));
        let stop = cpu.run(&mut port(), PLENTY);
        fake::take_time(0);
        assert_eq!(stop.unwrap(), Stop::OverQuota(Resource::CpuTime));
        assert_eq!(cpu.usage().unwrap().exits, 1);
        assert_eq!(cpu.usage().unwrap().hypercalls, 0);
        assert_eq!(cpu.run_once().unwrap(), off);
    }

    #[test]
    fn a_panicking_child_leaves_no_request_or_transfer_for_the_host() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        struct Panics<'a>(&'a Vm<Fake>, CancelHandle);
        impl Handler for Panics<'_> {
            fn hypercall(&mut self, _: u16, _: &[u64; 8]) -> u64 {
                self.0.note_transfer(17, 0);
                self.1.cancel().unwrap();
                self.1.0.lock().timeout = true;
                panic!("interrupted handler");
            }
        }
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        let mut child = cpu.vm_fork(1).unwrap().remove(0);
        fake::exits([Exit::Hvc { imm: 1 }, Exit::Hvc { imm: 0 }]);
        let mut handler = Panics(&vm, cpu.cancel_handle());
        let caught = catch_unwind(AssertUnwindSafe(|| {
            child.run(&mut cpu, &mut handler, PLENTY)
        }));
        assert!(caught.is_err());
        assert_eq!(child.usage().unwrap().io_out_bytes, 17);
        assert_eq!(cpu.usage().unwrap().io_out_bytes, 0);
        assert!(!cpu.shared.lock().timeout);
        cpu.set_reg(Reg::x(0), psci::SYSTEM_OFF).unwrap();
        assert_eq!(cpu.run(&mut port(), PLENTY).unwrap(), Stop::PowerOff);
    }

    #[test]
    fn only_registers_of_the_performance_monitor_are_ignored() {
        // PMCR_EL0, PMCCNTR_EL0, PMUSERENR_EL0, PMINTENSET_EL1, and the lock.
        for register in [0xdce0, 0xdce8, 0xdcf0, 0xc4f1, 0x8084, 0x808c, 0x809c] {
            assert!(is_ignored(register), "{register:#x}");
        }
        for base in [0xc4e0, 0xc4e8, 0xc4f0] {
            for op1 in 0..8 {
                let register = base | op1 << 11;
                assert_eq!(is_ignored(register), matches!(op1, 0 | 3), "{register:#x}");
            }
        }
        // The next CRm, and another op0.
        assert!(!is_ignored(0xc4f8) && !is_ignored(0x84e0));
    }

    /// A vCPU for which the first `failures` kicks fail.
    fn stubborn(failures: u32) -> (Shared, Arc<AtomicU32>) {
        let kicks = Arc::new(AtomicU32::new(0));
        let count = Arc::clone(&kicks);
        let kicker = move || {
            if count.fetch_add(1, Ordering::Relaxed) < failures {
                return Err(Error::Hypervisor {
                    call: "kick",
                    status: HvStatus::ERROR,
                });
            }
            Ok(())
        };
        let shared = Shared {
            requests: Mutex::new(Requests {
                kicker: Some(Box::new(kicker)),
                cancel: false,
                run_canceled: None,
                timeout: false,
            }),
            wake: Condvar::new(),
        };
        (shared, kicks)
    }

    /// A handle for such a vCPU.
    pub(crate) fn stubborn_handle(failures: u32) -> CancelHandle {
        CancelHandle(Arc::new(stubborn(failures).0))
    }

    pub(crate) fn is_canceled(handle: &CancelHandle) -> bool {
        handle.0.lock().cancel
    }

    #[test]
    fn a_time_limit_is_enforced_even_if_a_kick_fails() {
        let (shared, kicks) = stubborn(3);
        shared.time_out(|| false).unwrap();
        assert_eq!(kicks.load(Ordering::Relaxed), 4);
        assert_eq!(shared.lock().take(), Some(Exit::TimedOut));
        // It is not tried for longer than there is something to stop.
        let (shared, kicks) = stubborn(u32::MAX);
        let left = Cell::new(5);
        let failed = shared.time_out(|| {
            left.set(left.get() - 1);
            left.get() == 0
        });
        assert!(matches!(failed, Err(Error::Hypervisor { .. })));
        assert_eq!(kicks.load(Ordering::Relaxed), 5);
        // Control: one that succeeds is enough.
        let (shared, kicks) = stubborn(0);
        shared.time_out(|| false).unwrap();
        assert_eq!(kicks.load(Ordering::Relaxed), 1);
    }

    const PLENTY: Duration = Duration::from_secs(10);

    #[test]
    fn a_run_that_fails_leaves_no_cancellation_behind() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        for fails in [true, false] {
            let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
            let mut port = AgentPort::new(&vcpu);
            vcpu.set_reg(Reg::x(0), agent::NEXT).unwrap();
            fake::exits([Exit::Hvc {
                imm: agent::HVC_IMM,
            }]);
            if fails {
                // The result of the call, after the port has asked for the pause.
                fake::fail("set_reg", 0, 1);
            }
            let stop = vcpu.run(&mut port, PLENTY);
            assert_eq!(port.take_exit_code(), Some(0), "the port was asked");
            if fails {
                assert!(matches!(stop, Err(Error::Hypervisor { .. })));
            } else {
                // Control: otherwise, that is what stops it.
                assert_eq!(stop.unwrap(), Stop::Canceled);
            }
            // Whatever runs next does run.
            vcpu.set_reg(Reg::x(0), psci::SYSTEM_OFF).unwrap();
            fake::exits([Exit::Hvc { imm: 0 }]);
            assert_eq!(vcpu.run(&mut port, PLENTY).unwrap(), Stop::PowerOff);
        }
    }

    /// Asks for a stop while it is asked for a device that is not there.
    struct Cancels(CancelHandle);

    impl Handler for Cancels {
        fn mmio_write(&mut self, _ipa: u64, _size: u8, _value: u64) -> Option<()> {
            self.0.cancel().unwrap();
            None
        }
    }

    #[test]
    fn a_guest_that_fails_leaves_no_cancellation_to_the_next_one() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
        let handle = vcpu.cancel_handle();
        let transfer = Some(crate::exit::Transfer {
            size: 4,
            reg: 1,
            sign_extend: false,
            wide: false,
        });
        fake::exits([Exit::DataAbort(DataAbort {
            ipa: 0x5000_0000,
            write: true,
            transfer,
        })]);
        let stop = vcpu.run(&mut Cancels(handle.clone()), PLENTY).unwrap();
        assert!(matches!(stop, Stop::Fault(_)), "{stop:?}");
        assert!(!is_canceled(&handle));
        // Whatever runs next does run.
        let off = |vcpu: &mut Vcpu<'_, Fake>| {
            vcpu.set_reg(Reg::x(0), psci::SYSTEM_OFF).unwrap();
            fake::exits([Exit::Hvc { imm: 0 }]);
            vcpu.run(&mut port(), PLENTY).unwrap()
        };
        assert_eq!(off(&mut vcpu), Stop::PowerOff);
        // Control: one that is asked for after that does stop it.
        handle.cancel().unwrap();
        assert_eq!(off(&mut vcpu), Stop::Canceled);
        fake::exits([]);
    }

    #[test]
    fn the_time_that_a_handler_takes_to_start_is_a_part_of_the_limit() {
        /// Takes so long to start, and counts the calls of the guest.
        struct Slow(Duration, u32);
        impl Handler for Slow {
            fn starting(&mut self, limit: &RunLimit) {
                limit.wait(self.0);
            }

            fn hypercall(&mut self, _imm: u16, _args: &[u64; 8]) -> u64 {
                self.1 += 1;
                0
            }
        }
        let vm = Vm::<Fake>::on_backend().unwrap();
        let run = |takes, limit| {
            let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
            fake::exits([Exit::Hvc { imm: 1 }]);
            let mut slow = Slow(takes, 0);
            let stop = vcpu.run(&mut slow, limit).unwrap();
            fake::exits([]);
            (stop, slow.1)
        };
        let limit = Duration::from_millis(20);
        assert_eq!(run(PLENTY, limit), (Stop::TimedOut, 0));
        // Control: with time left, the guest gets to its call.
        assert_eq!(run(Duration::ZERO, PLENTY).1, 1);
    }

    #[test]
    fn a_wait_with_a_time_limit_ends_when_that_has_passed() {
        const WAIT: Duration = Duration::from_millis(20);
        let vm = Vm::<Fake>::on_backend().unwrap();
        let run = |exit, limit| {
            let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
            vcpu.attach_board();
            vcpu.set_reg(Reg::x(0), psci::SYSTEM_OFF).unwrap();
            let start = Instant::now();
            let ticks = FakeVcpu::ns_to_ticks(WAIT.as_nanos() as u64);
            let end = vcpu.counter().unwrap() + ticks;
            vcpu.set_reg(Reg::x(9), end).unwrap();
            fake::exits([exit, Exit::Hvc { imm: 0 }]);
            let stop = vcpu.run(&mut port(), limit).unwrap();
            fake::exits([]);
            (stop, start.elapsed())
        };
        let until = |reg| Exit::WaitForInterruptUntil { reg };
        // The timer is off, so nothing else would wake it up.
        let (stop, took) = run(until(Some(9)), PLENTY);
        assert_eq!(stop, Stop::PowerOff);
        assert!(took >= WAIT / 2 && took < PLENTY / 2, "{took:?}");
        // The zero register, and one that is not known, do not make it wait.
        for reg in [Some(31), None] {
            let (stop, took) = run(until(reg), PLENTY);
            assert!(stop == Stop::PowerOff && took < PLENTY / 2, "{took:?}");
        }
        // Control: without a limit it waits until the run is over.
        let (stop, _) = run(Exit::WaitForInterrupt, 2 * WAIT);
        assert_eq!(stop, Stop::TimedOut);
    }

    /// Waits for something that never happens, for as long as it may.
    #[derive(Default)]
    struct Waiting {
        limit: Option<RunLimit>,
        calls: u32,
    }

    impl Handler for Waiting {
        fn starting(&mut self, limit: &RunLimit) {
            self.limit = Some(limit.clone());
        }

        fn hypercall(&mut self, _imm: u16, _args: &[u64; 8]) -> u64 {
            self.calls += 1;
            let limit = self.limit.as_ref().unwrap();
            while !limit.wait(PLENTY) {}
            0
        }
    }

    #[test]
    fn usage_includes_device_transfers_without_draining_them() {
        let mut vm = Vm::<Fake>::on_backend().unwrap();
        let base = 0x4000_0000;
        vm.map_ram(base, PAGE_SIZE, Perms::RW).unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        assert!(ivm_devices::GuestMemory::read(&vm, base, &mut [0; 8]));
        assert!(ivm_devices::GuestMemoryMut::write(&vm, base, &[1; 3]));
        for _ in 0..2 {
            let used = cpu.usage().unwrap();
            assert_eq!((used.io_out_bytes, used.io_in_bytes), (8, 3));
        }
        cpu.set_quota(Quota {
            cpu_time: None,
            io_bytes: Some(11),
        });
        assert_eq!(
            cpu.run(&mut port(), PLENTY).unwrap(),
            Stop::OverQuota(Resource::Io)
        );
        assert_eq!(cpu.usage().unwrap().io_bytes(), 11);
        assert_eq!(cpu.usage().unwrap().exits, 0);
    }

    #[test]
    fn transferred_bytes_saturate_before_and_after_charging() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        vm.note_transfer(1, 2);
        cpu.charge_transfers();
        let used = cpu.usage().unwrap();
        assert_eq!((used.io_out_bytes, used.io_in_bytes), (1, 2));
        vm.note_transfer(usize::MAX, usize::MAX);
        vm.note_transfer(1, 1);
        cpu.charge_transfers();
        let used = cpu.usage().unwrap();
        assert_eq!((used.io_out_bytes, used.io_in_bytes), (u64::MAX, u64::MAX));
        cpu.set_quota(Quota {
            cpu_time: None,
            io_bytes: Some(u64::MAX),
        });
        assert_eq!(
            cpu.run(&mut port(), PLENTY).unwrap(),
            Stop::OverQuota(Resource::Io)
        );
    }

    #[test]
    fn a_consumed_cancellation_stays_with_its_run_only() {
        let vm = Vm::<Fake>::on_backend().unwrap();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        let handle = cpu.cancel_handle();
        let mut handler = Waiting::default();
        cpu.set_reg(Reg::x(0), psci::SYSTEM_OFF).unwrap();
        fake::exits([Exit::Hvc { imm: 0 }]);
        handle.cancel().unwrap();
        assert_eq!(cpu.run(&mut handler, PLENTY).unwrap(), Stop::Canceled);
        let canceled = handler.limit.take().unwrap();
        assert!(!is_canceled(&handle));
        assert!(canceled.is_over());
        assert!(
            thread::spawn(move || canceled.wait(Duration::from_millis(1)))
                .join()
                .unwrap()
        );
        assert_eq!(cpu.run(&mut handler, PLENTY).unwrap(), Stop::PowerOff);
        let completed = handler.limit.take().unwrap();
        assert!(!completed.is_over());
        handle.cancel().unwrap();
        assert!(!completed.wait(Duration::ZERO));
        assert_eq!(cpu.run_once().unwrap(), Exit::Canceled);
    }

    #[test]
    fn a_handler_that_waits_learns_that_the_run_is_over() {
        const LIMIT: Duration = Duration::from_millis(20);
        let vm = Vm::<Fake>::on_backend().unwrap();
        let run = |timeout, cancels: bool| {
            let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
            vcpu.attach_board();
            // If the watchdog is late, the guest waits for it.
            fake::exits([Exit::Hvc { imm: 1 }, Exit::WaitForInterrupt]);
            let handle = vcpu.cancel_handle();
            let mut waiting = Waiting::default();
            let start = Instant::now();
            let stop = thread::scope(|scope| {
                if cancels {
                    scope.spawn(move || {
                        thread::sleep(LIMIT);
                        handle.cancel().unwrap();
                    });
                }
                // With a wrapper around it, as most are.
                vcpu.run(&mut &mut waiting, timeout).unwrap()
            });
            fake::exits([]);
            assert_eq!(waiting.calls, 1);
            assert!(waiting.limit.as_ref().unwrap().is_over());
            (stop, start.elapsed())
        };
        let (stop, took) = run(LIMIT, false);
        assert_eq!(stop, Stop::TimedOut);
        assert!(took >= LIMIT && took < PLENTY / 2, "{took:?}");
        // The same if somebody else does not want to wait any longer.
        let (stop, took) = run(PLENTY, true);
        assert_eq!(stop, Stop::Canceled);
        assert!(took >= LIMIT && took < PLENTY / 2, "{took:?}");
    }

    #[test]
    fn the_last_entry_counts_for_the_quota_too() {
        const ENTRY: Duration = Duration::from_millis(200);
        let vm = Vm::<Fake>::on_backend().unwrap();
        let run = |exit, quota| {
            let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
            vcpu.set_reg(Reg::x(0), psci::SYSTEM_OFF).unwrap();
            vcpu.set_quota(Quota {
                cpu_time: Some(quota),
                io_bytes: None,
            });
            fake::exits([exit]);
            fake::take_time(FakeVcpu::ns_to_ticks(ENTRY.as_nanos() as u64));
            let stop = vcpu.run(&mut port(), PLENTY).unwrap();
            fake::take_time(0);
            stop
        };
        let off = Exit::Hvc { imm: 0 };
        let over = Stop::OverQuota(Resource::CpuTime);
        assert_eq!(run(off, ENTRY / 2), over);
        // Control: with enough, it is just done.
        assert_eq!(run(off, 2 * ENTRY), Stop::PowerOff);
        // How a guest has failed is not hidden by that.
        let fails = Exit::Unknown { reason: 1 };
        assert_eq!(run(fails, ENTRY / 2), Stop::Unhandled(fails));
    }

    /// A host side without any devices.
    fn port() -> impl Handler {
        struct Nothing;
        impl Handler for Nothing {}
        Nothing
    }
}
