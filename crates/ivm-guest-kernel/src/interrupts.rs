// SPDX-License-Identifier: Apache-2.0
//! The interrupt controller of `ivm-vmm`, a GICv2, and the virtual timer behind it.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

const DISTRIBUTOR: usize = 0x0800_0000;
const INTERFACE: usize = 0x0801_0000;
const ENABLE: usize = 0x100;
const PRIORITY: usize = 0x400;
const MASK: usize = 0x4;
const ACKNOWLEDGE: usize = 0xc;
const END: usize = 0x10;

/// Interrupt of the virtual timer.
const TIMER: u32 = 27;
const NONE: u32 = 1020;

static TICKS: AtomicU64 = AtomicU64::new(0);

/// There is a controller. Only the host can know that.
#[derive(Clone, Copy)]
pub struct Controller(());

impl Controller {
    /// `None` if the host has passed no address.
    ///
    /// # Safety
    /// If there is one, the controller must be there.
    pub unsafe fn at(address: u64) -> Option<Self> {
        (address == DISTRIBUTOR as u64).then_some(Self(()))
    }

    /// Sleep until the timer has interrupted the CPU `count` times, each after
    /// `microseconds`. Returns how often it has.
    pub fn sleep(self, count: u64, microseconds: u64) -> u64 {
        write(DISTRIBUTOR, 1);
        write(DISTRIBUTOR + PRIORITY + (TIMER as usize & !3), 0);
        write(DISTRIBUTOR + ENABLE, 1 << TIMER);
        write(INTERFACE + MASK, 0xff);
        write(INTERFACE, 1);
        let before = ticks();
        for n in 0..count {
            start_timer(microseconds);
            while ticks() == before + n {
                // With interrupts masked, none can come between the check and `wfi`,
                // which one that is masked ends as well.
                // SAFETY: interrupts are only masked until the next line.
                unsafe { asm!("msr daifset, #2", options(nostack)) };
                if ticks() == before + n {
                    // SAFETY: this only pauses the CPU.
                    unsafe { asm!("wfi", options(nostack)) };
                }
                // SAFETY: the kernel has its vectors.
                unsafe { asm!("msr daifclr, #2", "isb", options(nostack)) };
            }
        }
        write(INTERFACE, 0);
        ticks() - before
    }
}

fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

/// Sets the deadline itself: the register for the time that is left has only 32 bits and a
/// sign, which is not enough for each interval at each frequency.
///
/// No register keeps the time once the timer is on: the interrupt would save it on the stack,
/// and RAM would depend on when this machine ran.
fn start_timer(microseconds: u64) {
    // SAFETY: the handler turns the timer off.
    unsafe {
        asm!(
            "mrs {frequency}, cntfrq_el0",
            "mul {ticks}, {frequency}, {ticks}",
            "udiv {ticks}, {ticks}, {million}",
            "isb",
            "mrs {now}, cntvct_el0",
            "add {ticks}, {now}, {ticks}",
            "msr cntv_cval_el0, {ticks}",
            "mov {now}, xzr",
            "mov {ticks}, xzr",
            "msr cntv_ctl_el0, {on}",
            "isb",
            frequency = out(reg) _,
            now = out(reg) _,
            ticks = inout(reg) microseconds => _,
            million = in(reg) 1_000_000_u64,
            on = in(reg) 1_u64,
            options(nostack),
        );
    }
}

/// Serve an interrupt from the controller, if it is in use. Returns whether there was
/// one.
pub fn serve() -> bool {
    // The timer is the only interrupt that this kernel enables, and it is on whenever
    // the controller is in use.
    let control: u64;
    // SAFETY: reading this register has no side effects.
    unsafe { asm!("mrs {}, cntv_ctl_el0", out(reg) control, options(nomem, nostack)) };
    if control & 1 == 0 {
        return false;
    }
    let id = read(INTERFACE + ACKNOWLEDGE);
    if id & 0x3ff >= NONE {
        return false;
    }
    if id == TIMER {
        // SAFETY: this only turns the timer off, and with it the interrupt.
        unsafe { asm!("msr cntv_ctl_el0, xzr", "isb", options(nostack)) };
        // Only this changes it. While the MMU is off, there are no atomic additions.
        TICKS.store(ticks() + 1, Ordering::Relaxed);
    }
    write(INTERFACE + END, id);
    true
}

fn write(register: usize, value: u32) {
    // SAFETY: a `Controller` exists, so the registers are there. They are not RAM.
    unsafe { (register as *mut u32).write_volatile(value) }
}

fn read(register: usize) -> u32 {
    // SAFETY: as in `write`.
    unsafe { (register as *const u32).read_volatile() }
}
