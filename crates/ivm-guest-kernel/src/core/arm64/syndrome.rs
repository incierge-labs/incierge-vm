// SPDX-License-Identifier: Apache-2.0
//! Why the CPU has taken an exception from a process, by `ESR_EL1`.

use crate::hal::Trap;

const UNKNOWN: u64 = 0x00;
const WAIT: u64 = 0x01;
const SVC: u64 = 0x15;
const INSTRUCTION_ABORT: u64 = 0x20;
const DATA_ABORT: u64 = 0x24;

/// The exception class.
pub fn class(syndrome: u64) -> u64 {
    syndrome >> 26 & 0x3f
}

/// A synchronous exception from EL0. `far` only counts for some.
pub fn decode(syndrome: u64, far: u64) -> Trap {
    let address = match class(syndrome) {
        SVC if syndrome & 0xffff == 0 => return Trap::Call,
        WAIT => return Trap::Yield,
        INSTRUCTION_ABORT | DATA_ABORT => far,
        _ => 0,
    };
    Trap::Fault {
        class: class(syndrome),
        address,
    }
}

/// What to tell a human about a class of exceptions.
pub fn describe(class: u64) -> &'static str {
    match class {
        UNKNOWN => "undefined instruction",
        0x07 => "SIMD access",
        0x15 => "unknown SVC",
        0x18 => "system register",
        INSTRUCTION_ABORT => "instruction abort",
        0x22 => "misaligned PC",
        DATA_ABORT => "data abort",
        0x26 => "misaligned SP",
        0x2c => "floating point",
        0x3c => "breakpoint",
        _ => "exception",
    }
}
