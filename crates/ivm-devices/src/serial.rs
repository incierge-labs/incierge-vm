// SPDX-License-Identifier: Apache-2.0
//! A serial port that Linux has a driver for in every configuration: a 16550A, with
//! registers of one byte each.
//!
//! It is never busy and has no baud rate. Unlike the [`Uart`](crate::Uart), it can
//! receive, and has an interrupt.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Guest physical address of the registers.
pub const BASE: u64 = 0x0901_0000;
/// Size of the window that belongs to the device.
pub const SIZE: u64 = 0x1000;

/// Input that the guest has not read yet, at most.
const MAX_INPUT: usize = 64 << 10;

const IER_RECEIVED: u8 = 1;
const IER_EMPTY: u8 = 1 << 1;
const LCR_DLAB: u8 = 1 << 7;
const MCR_LOOP: u8 = 1 << 4;
/// The bits that there are of the two registers above. Stores to others are ignored.
const IER_BITS: u8 = 0xf;
const MCR_BITS: u8 = 0x1f;
const LSR_RECEIVED: u8 = 1;
/// The transmitter and its FIFO are empty, as they always are.
const LSR_EMPTY: u8 = 0b11 << 5;
/// Carrier, ready, and clear to send.
const MSR_CONNECTED: u8 = 0xb0;

/// Offset of `ipa` in the window of the device, if it is there.
pub fn offset(ipa: u64) -> Option<u64> {
    ipa.checked_sub(BASE).filter(|&offset| offset < SIZE)
}

/// The registers, which are part of the state of the machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Serial {
    interrupts: u8,
    line: u8,
    modem: u8,
    scratch: u8,
    fifo: bool,
    divisor: [u8; 2],
    /// The interrupt that says that there is room has not been noticed yet.
    empty_pending: bool,
    input: VecDeque<u8>,
}

impl Serial {
    /// Serve a load of the register at `offset`.
    pub fn mmio_read(&mut self, offset: u64) -> u8 {
        let divisor = self.line & LCR_DLAB != 0;
        match offset {
            0 | 1 if divisor => self.divisor[offset as usize],
            0 => self.input.pop_front().unwrap_or(0),
            1 => self.interrupts,
            2 => {
                let fifo = if self.fifo { 0xc0 } else { 0 };
                fifo | if self.wants_reader() {
                    0b100
                } else if self.wants_writer() {
                    // Reading this is how the guest takes note.
                    self.empty_pending = false;
                    0b010
                } else {
                    0b001
                }
            }
            3 => self.line,
            4 => self.modem,
            5 if self.input.is_empty() => LSR_EMPTY,
            5 => LSR_EMPTY | LSR_RECEIVED,
            // Drivers look for the device by connecting its outputs to its inputs.
            6 if self.modem & MCR_LOOP != 0 => {
                let out = self.modem;
                (out & 0b10) << 3 | (out & 0b1) << 5 | (out & 0b1100) << 4
            }
            6 => MSR_CONNECTED,
            7 => self.scratch,
            _ => 0,
        }
    }

    /// Serve a store to the register at `offset`. Returns what is sent, if anything.
    pub fn mmio_write(&mut self, offset: u64, value: u8) -> Option<u8> {
        let divisor = self.line & LCR_DLAB != 0;
        match offset {
            0 | 1 if divisor => self.divisor[offset as usize] = value,
            0 => {
                self.empty_pending = true;
                if self.modem & MCR_LOOP == 0 {
                    return Some(value);
                }
                // It comes back. As in a real one, what there is no room for is lost.
                let _ = self.receive(&[value]);
            }
            1 => {
                self.empty_pending |= value & !self.interrupts & IER_EMPTY != 0;
                self.interrupts = value & IER_BITS;
            }
            2 => {
                self.fifo = value & 1 != 0;
                if value & 0b10 != 0 {
                    self.input.clear();
                }
            }
            3 => self.line = value,
            4 => self.modem = value & MCR_BITS,
            7 => self.scratch = value,
            _ => {}
        }
        None
    }

    /// Send something to the guest. Returns whether it has room for all of it; if
    /// not, it gets nothing.
    #[must_use]
    pub fn receive(&mut self, bytes: &[u8]) -> bool {
        let fits = self.input.len() + bytes.len() <= MAX_INPUT;
        if fits {
            self.input.extend(bytes);
        }
        fits
    }

    /// Whether this can be the state of a port, for one that comes from a file.
    pub fn is_sound(&self) -> bool {
        self.input.len() <= MAX_INPUT
            && self.interrupts & !IER_BITS == 0
            && self.modem & !MCR_BITS == 0
    }

    /// Take back what the guest has not read.
    pub fn take_input(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.input).into()
    }

    /// The level of the interrupt line.
    pub fn interrupts(&self) -> bool {
        self.wants_reader() || self.wants_writer()
    }

    fn wants_reader(&self) -> bool {
        self.interrupts & IER_RECEIVED != 0 && !self.input.is_empty()
    }

    fn wants_writer(&self) -> bool {
        self.interrupts & IER_EMPTY != 0 && self.empty_pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupts_say_why_and_end_when_served() {
        let mut serial = Serial::default();
        assert_eq!(serial.mmio_read(2), 1);
        assert_eq!(serial.mmio_write(0, b'x'), Some(b'x'));
        assert!(!serial.interrupts(), "none are enabled");
        serial.mmio_write(1, 0b11);
        assert!(serial.interrupts());
        assert!(serial.receive(b"ab"));
        // What was received has priority, until all of it was read.
        assert_eq!(serial.mmio_read(2), 4);
        assert_eq!((serial.mmio_read(0), serial.mmio_read(2)), (b'a', 4));
        assert_eq!((serial.mmio_read(5), serial.mmio_read(0)), (0x61, b'b'));
        assert_eq!((serial.mmio_read(5), serial.mmio_read(2)), (0x60, 2));
        assert_eq!(serial.mmio_read(2), 1, "noticed");
        assert!(!serial.interrupts());
        serial.mmio_write(0, b'y');
        assert!(serial.interrupts());
    }

    #[test]
    fn divisor_and_loopback_send_nothing() {
        let mut serial = Serial::default();
        serial.mmio_write(3, 0x83);
        assert_eq!(serial.mmio_write(0, 0x41), None);
        assert_eq!((serial.mmio_read(0), serial.mmio_read(1)), (0x41, 0));
        serial.mmio_write(3, 3);
        serial.mmio_write(4, 0x1a);
        assert_eq!(serial.mmio_write(0, 0x41), None);
        assert_eq!(serial.mmio_read(5), LSR_EMPTY | LSR_RECEIVED);
        assert_eq!(
            (serial.mmio_read(0), serial.mmio_read(5)),
            (0x41, LSR_EMPTY)
        );
        // What Linux checks for.
        assert_eq!(serial.mmio_read(6) & 0xf0, 0x90);
        serial.mmio_write(4, 0);
        assert_eq!(serial.mmio_write(0, 0x41), Some(0x41));
    }

    #[test]
    fn input_is_bounded() {
        let mut serial = Serial::default();
        assert!(serial.receive(&[1; MAX_INPUT]));
        assert!(!serial.receive(&[2]));
        assert_eq!(serial.input.len(), MAX_INPUT);
        assert!(serial.is_sound());
        serial.input.push_back(2);
        assert!(!serial.is_sound());
    }

    #[test]
    fn a_saved_register_has_no_bits_that_a_store_cannot_set() {
        // Control: whatever the guest stores is sound.
        let mut live = Serial::default();
        live.mmio_write(1, 0xff);
        live.mmio_write(4, 0xff);
        assert_eq!((live.mmio_read(1), live.mmio_read(4)), (0x0f, 0x1f));
        assert!(live.is_sound());
        for bit in 0..8 {
            let interrupts = Serial {
                interrupts: 1 << bit,
                ..Serial::default()
            };
            assert_eq!(interrupts.is_sound(), bit < 4, "{bit}");
            let modem = Serial {
                modem: 1 << bit,
                ..Serial::default()
            };
            assert_eq!(modem.is_sound(), bit < 5, "{bit}");
        }
    }
}
