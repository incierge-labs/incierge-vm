// SPDX-License-Identifier: Apache-2.0
//! The interrupt controller of `ivm-vmm`, a GICv2, and the virtual timer behind it.

use core::arch::asm;

use ivm_guest_core::hal::Interrupt;

use crate::LINEAR_OFFSET;

pub const DISTRIBUTOR_ADDRESS: u64 = 0x0800_0000;
/// Pages with registers that the kernel uses: the interrupt controller in two parts, the
/// UART, and the log.
pub const DEVICES: [u64; 4] = [DISTRIBUTOR_ADDRESS, 0x0801_0000, 0x0900_0000, 0x0a00_0000];

const DISTRIBUTOR: usize = LINEAR_OFFSET + DISTRIBUTOR_ADDRESS as usize;
const INTERFACE: usize = LINEAR_OFFSET + 0x0801_0000;
const ENABLE: usize = 0x100;
const PRIORITY: usize = 0x400;
const MASK: usize = 0x4;
const ACKNOWLEDGE: usize = 0xc;
const END: usize = 0x10;

/// Interrupt of the virtual timer.
const TIMER: u32 = 27;
const NONE: u32 = 1020;

fn write(register: usize, value: u32) {
    // SAFETY: `complete` has mapped the registers. They are not RAM.
    unsafe { (register as *mut u32).write_volatile(value) }
}

fn read(register: usize) -> u32 {
    // SAFETY: as in `write`.
    unsafe { (register as *const u32).read_volatile() }
}

/// Turn the controller on, for the timer only. Take the counters away from processes: what
/// time it is, they learn from the kernel.
pub fn init() {
    stop_timer();
    // SAFETY: EL0 can access less after this.
    unsafe { asm!("msr cntkctl_el1, xzr", "isb", options(nomem, nostack)) };
    write(DISTRIBUTOR, 1);
    write(DISTRIBUTOR + PRIORITY + (TIMER as usize & !3), 0);
    write(DISTRIBUTOR + ENABLE, 1 << TIMER);
    write(INTERFACE + MASK, 0xff);
    write(INTERFACE, 1);
}

fn frequency() -> u64 {
    let frequency: u64;
    // SAFETY: reading this register has no side effects.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) frequency, options(nomem, nostack)) };
    frequency.max(1)
}

fn scale(value: u64, by: u64, of: u64) -> u64 {
    u64::try_from(u128::from(value) * u128::from(by) / u128::from(of)).unwrap_or(u64::MAX)
}

/// Nanoseconds since the counter was zero.
pub fn now() -> u64 {
    let counter;
    // SAFETY: reading this register has no side effects.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) counter, options(nomem, nostack)) };
    scale(counter, 1_000_000_000, frequency())
}

pub fn set_timer(ns: u64) {
    // The register has 32 bits and a sign.
    let ticks = scale(ns, frequency(), 1_000_000_000).clamp(1, i32::MAX as u64);
    // SAFETY: the kernel masks interrupts. In a process, this one gets back to the kernel.
    unsafe {
        asm!(
            "msr cntv_tval_el0, {}",
            "msr cntv_ctl_el0, {}",
            "isb",
            in(reg) ticks,
            in(reg) 1_u64,
            options(nomem, nostack)
        );
    }
}

fn stop_timer() {
    // SAFETY: this only turns the timer off, and with it the interrupt.
    unsafe { asm!("msr cntv_ctl_el0, xzr", "isb", options(nomem, nostack)) };
}

pub fn take_interrupt() -> Option<Interrupt> {
    let acknowledged = read(INTERFACE + ACKNOWLEDGE);
    let number = acknowledged & 0x3ff;
    if number >= NONE {
        return None;
    }
    if number == TIMER {
        stop_timer();
    }
    write(INTERFACE + END, acknowledged);
    Some(match number {
        TIMER => Interrupt::Timer,
        other => Interrupt::Other(other),
    })
}

/// Sleep until there is an interrupt, which stays masked.
pub fn idle() {
    // SAFETY: this only pauses the CPU.
    unsafe { asm!("dsb sy", "wfi", options(nostack, preserves_flags)) };
}
