// SPDX-License-Identifier: Apache-2.0
//! The registers of a process, as `vectors.s` saves them.

use core::arch::{asm, global_asm};
use core::mem::offset_of;

use ivm_guest_core::arm64::syndrome;
use ivm_guest_core::hal::{Context, Trap};

global_asm!(include_str!("vectors.s"));

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Registers {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    /// What it runs as: EL0, with interrupts.
    pstate: u64,
    syndrome: u64,
    fault_address: u64,
    thread: u64,
    fpsr: u64,
    fpcr: u64,
    _padding: u64,
    q: [u128; 32],
}

const _: () = {
    assert!(size_of::<Registers>() == 832);
    assert!(offset_of!(Registers, sp) == 248);
    assert!(offset_of!(Registers, fpcr) == 304);
    assert!(offset_of!(Registers, q) == 320);
};

impl Context for Registers {
    const EMPTY: Self = Self {
        x: [0; 31],
        sp: 0,
        pc: 0,
        pstate: 0,
        syndrome: 0,
        fault_address: 0,
        thread: 0,
        fpsr: 0,
        fpcr: 0,
        _padding: 0,
        q: [0; 32],
    };

    fn new(entry: u64, stack: u64, args: [u64; 2]) -> Self {
        let mut registers = Self {
            pc: entry,
            sp: stack,
            ..Self::EMPTY
        };
        registers.x[..2].copy_from_slice(&args);
        registers
    }

    fn call(&self) -> (u64, [u64; 6]) {
        (self.x[8], core::array::from_fn(|n| self.x[n]))
    }

    fn set_result(&mut self, result: [u64; 2]) {
        self.x[..2].copy_from_slice(&result);
    }

    fn repeat_call(&mut self) {
        self.pc = self.pc.wrapping_sub(4);
    }

    fn pc(&self) -> u64 {
        self.pc
    }
}

impl Registers {
    /// Why the process does not run any more.
    pub fn trap(&mut self, is_interrupt: bool) -> Trap {
        if is_interrupt {
            return Trap::Interrupt;
        }
        let trap = syndrome::decode(self.syndrome, self.fault_address);
        if trap == Trap::Yield {
            // Unlike after `SVC`, this is still the address of the instruction itself.
            self.pc = self.pc.wrapping_add(4);
        }
        trap
    }
}

/// Start to run processes.
///
/// # Safety
/// The registers must be those of a process, and the CPU must use its tables. Nothing on the
/// stack is used any more.
pub unsafe fn enter(registers: &Registers) -> ! {
    // SAFETY: up to the caller.
    unsafe {
        asm!("b enter_process", in("x0") registers, options(noreturn));
    }
}

/// The last exception: its syndrome, where it was, and the address that it is about.
pub fn exception() -> [u64; 3] {
    let (syndrome, pc, address);
    // SAFETY: reading these registers has no side effects.
    unsafe {
        asm!(
            "mrs {}, esr_el1",
            "mrs {}, elr_el1",
            "mrs {}, far_el1",
            out(reg) syndrome,
            out(reg) pc,
            out(reg) address,
            options(nomem, nostack),
        );
    }
    [syndrome, pc, address]
}
