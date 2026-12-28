// SPDX-License-Identifier: Apache-2.0
//! What the kernel does about exceptions. `vectors.s` has the vector table.
//!
//! `BRK` and interrupts are counted and resumed from. [`interrupts`](crate::interrupts)
//! has those of the interrupt controller. Anything else is a bug or a broken machine,
//! and resets it.

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::mem::{offset_of, size_of};

use crate::hvc::psci;
use crate::{interrupts, println};

global_asm!(include_str!("vectors.s"));

/// The interrupted context, as `vectors.s` saves it.
#[repr(C)]
struct Frame {
    x: [u64; 31],
    elr: u64,
    spsr: u64,
    esr: u64,
    far: u64,
    fpsr: u64,
    fpcr: u64,
    _padding: u64,
    q: [u128; 32],
}

const _: () = {
    assert!(size_of::<Frame>() == 816);
    assert!(offset_of!(Frame, elr) == 248);
    assert!(offset_of!(Frame, fpcr) == 288);
    assert!(offset_of!(Frame, q) == 304);
};

/// In `.bss`, so the count is only right if that was zeroed.
struct Counter(UnsafeCell<u64>);

// SAFETY: there is one CPU, and every access is a single volatile load or store.
// Should an interrupt come between the two of `increment`, the count of that
// interrupt is lost, which is harmless; handlers themselves run masked.
unsafe impl Sync for Counter {}

static RESUMED: Counter = Counter(UnsafeCell::new(0));

impl Counter {
    fn get(&self) -> u64 {
        // SAFETY: see `Sync`.
        unsafe { self.0.get().read_volatile() }
    }

    fn increment(&self) {
        // SAFETY: see `Sync`.
        unsafe { self.0.get().write_volatile(self.get().wrapping_add(1)) }
    }
}

/// How many exceptions the kernel has resumed from since it booted.
pub fn resumed() -> u64 {
    RESUMED.get()
}

/// Take a synchronous exception, on purpose. Returns if the vectors work.
pub fn breakpoint() {
    // SAFETY: the handler restores all registers and resumes after this.
    unsafe { asm!("brk #0") };
}

/// Let the CPU take SErrors, IRQs and FIQs.
pub fn unmask_interrupts() {
    // SAFETY: the vector table is in place since `_start`.
    unsafe { asm!("msr daifclr, #7") };
}

/// The address of the vector table that the CPU uses.
pub fn vector_base() -> u64 {
    let base;
    // SAFETY: reading this register has no side effects.
    unsafe { asm!("mrs {}, vbar_el1", out(reg) base, options(nomem, nostack)) };
    base
}

/// Exception class of `BRK` in AArch64 state.
const EC_BRK64: u64 = 0x3c;

/// `vector` is the index in the vector table. Returning resumes at `frame.elr`.
#[unsafe(no_mangle)]
extern "C" fn handle_exception(vector: u64, frame: &mut Frame) {
    const ORIGINS: [&str; 4] = ["EL1t", "EL1h", "EL0/64", "EL0/32"];
    const KINDS: [&str; 4] = ["sync", "IRQ", "FIQ", "SError"];
    let origin = ORIGINS[(vector / 4 % 4) as usize];
    let kind = KINDS[(vector % 4) as usize];

    match (origin, kind) {
        ("EL1h", "sync") if frame.esr >> 26 & 0x3f == EC_BRK64 => {
            // ELR is the address of the instruction itself.
            frame.elr = frame.elr.wrapping_add(4);
            RESUMED.increment();
        }
        ("EL1h", "IRQ") if interrupts::serve() => RESUMED.increment(),
        ("EL1h", "IRQ" | "FIQ") => {
            RESUMED.increment();
            println!("spurious {kind} at {:#x}", frame.elr);
        }
        _ => {
            println!(
                "fatal {kind} from {origin}: esr={:#x} elr={:#x} far={:#x} spsr={:#x}",
                frame.esr, frame.elr, frame.far, frame.spsr
            );
            psci::system_reset()
        }
    }
}
