// SPDX-License-Identifier: Apache-2.0
//! A serial console: the transmitting half of an Arm PL011 UART (DDI 0183).
//!
//! One register is an addition: [`BULK`] sends 8 bytes at once, because every
//! store costs an exit from the guest.
//!
//! It has no receiver, no interrupts and no baud rate, and it is never busy.
//! What the guest writes is untrusted, like all of its output: it may contain
//! terminal escape sequences, and unlike the [tap](crate::tap) it proves nothing.

/// Optional transmit hypercall. X0 is the guest address and X1 the byte
/// count (1..=128). Zero means the write was handled, including any loss
/// under the same enable and capacity rules as a data register write.
pub const HVC_IMM: u16 = 0x551;
const MAX_WRITE: usize = 128;

/// Guest physical address of the registers.
pub const BASE: u64 = 0x0900_0000;
/// Size of the window that belongs to the device.
pub const SIZE: u64 = 0x1000;

/// Register offset: data. The low 8 bits of a store are sent.
pub const DR: u64 = 0x00;
/// Register offset, read-only: flags.
pub const FR: u64 = 0x18;
/// Register offset: control.
pub const CR: u64 = 0x30;

/// Register offset, not in a PL011, which reserves it: a 64-bit store sends 8
/// bytes, the lowest first. Narrower ones have no effect.
pub const BULK: u64 = 0xf00;

/// `FR`: the receive FIFO is empty.
const FR_RXFE: u64 = 1 << 4;
/// `FR`: the transmit FIFO is empty.
const FR_TXFE: u64 = 1 << 7;
/// `CR`: the UART and its transmitter are enabled.
const CR_UARTEN: u64 = 1;
const CR_TXE: u64 = 1 << 8;
/// `CR` after a reset: receiver and transmitter are enabled, the UART is not.
const CR_RESET: u64 = 0x300;

/// Offset of `ipa` in the window of the device, if it is there.
pub fn offset(ipa: u64) -> Option<u64> {
    ipa.checked_sub(BASE).filter(|&offset| offset < SIZE)
}

/// The console of one VM, and what was written to it.
#[derive(Debug)]
pub struct Uart {
    control: u64,
    output: Vec<u8>,
    capacity: usize,
    lost: u64,
}

impl Uart {
    /// A UART that keeps the first `capacity` bytes, so that a guest cannot use
    /// up the memory of the host.
    pub fn new(capacity: usize) -> Self {
        Self {
            control: CR_RESET,
            output: Vec::new(),
            capacity,
            lost: 0,
        }
    }

    /// Serve a load. Registers that do not exist read as zero.
    pub fn mmio_read(&self, offset: u64) -> u64 {
        match offset {
            FR => FR_RXFE | FR_TXFE,
            CR => self.control,
            _ => 0,
        }
    }

    /// Serve a store of `size` bytes. As on the hardware, data is discarded
    /// unless the UART and its transmitter are enabled.
    pub fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        match (offset, size) {
            (CR, _) => self.control = value & 0xffff,
            (DR, _) => self.send(&[value as u8]),
            (BULK, 8) => self.send(&value.to_le_bytes()),
            _ => {}
        }
    }

    /// Copy the entire write once before emitting any bytes.
    pub fn transmit(&mut self, memory: &impl crate::GuestMemory, ipa: u64, len: u64) -> bool {
        if !(1..=MAX_WRITE as u64).contains(&len) {
            return false;
        }
        let mut buffer = [0; MAX_WRITE];
        let bytes = &mut buffer[..len as usize];
        if !memory.read(ipa, bytes) {
            return false;
        }
        self.send(bytes);
        true
    }

    fn send(&mut self, bytes: &[u8]) {
        const ENABLED: u64 = CR_UARTEN | CR_TXE;
        if self.control & ENABLED != ENABLED {
            return;
        }
        let room = self.capacity - self.output.len();
        let (kept, lost) = bytes.split_at(bytes.len().min(room));
        self.output.extend_from_slice(kept);
        self.lost += lost.len() as u64;
    }

    /// What the guest has written.
    pub fn output(&self) -> &[u8] {
        &self.output
    }

    /// How many bytes did not fit.
    pub fn lost(&self) -> u64 {
        self.lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_needs_the_uart_and_its_transmitter_enabled() {
        let mut uart = Uart::new(16);
        for (control, enabled) in [(0x300, false), (1, false), (0x100, false), (0x101, true)] {
            uart.mmio_write(CR, 4, control);
            assert_eq!(uart.mmio_read(CR), control);
            let before = uart.output().len();
            uart.mmio_write(DR, 4, 0x141);
            uart.mmio_write(FR, 4, 0x42);
            uart.mmio_write(DR + 4, 4, 0x42);
            let expected: &[u8] = if enabled { b"A" } else { b"" };
            assert_eq!(&uart.output()[before..], expected, "{control:#x}");
        }
        assert_eq!(uart.lost(), 0);
        let reset = Uart::new(1);
        assert_eq!(reset.mmio_read(CR), 0x300);
        // Never full, which is bit 5.
        assert_eq!(reset.mmio_read(FR), 0x90);
    }

    #[test]
    fn output_is_bounded() {
        let mut uart = Uart::new(3);
        uart.mmio_write(CR, 4, 0x101);
        for byte in b"abcde" {
            uart.mmio_write(DR, 4, u64::from(*byte));
        }
        assert_eq!((uart.output(), uart.lost()), (&b"abc"[..], 2));
    }

    #[test]
    fn transmit_checks_the_whole_range_and_obeys_console_limits() {
        use crate::testing::{BUFFER, END, Ram};
        let memory = Ram::new();
        memory.poke(BUFFER, &[0x41; 128]);
        let mut uart = Uart::new(127);
        assert!(uart.transmit(&memory, BUFFER, 1));
        uart.mmio_write(CR, 4, 0x101);
        for (ipa, len) in [(BUFFER, 0), (BUFFER, 129), (END - 1, 2), (u64::MAX, 2)] {
            assert!(!uart.transmit(&memory, ipa, len));
        }
        assert_eq!((uart.output(), uart.lost()), (&b""[..], 0));
        assert!(uart.transmit(&memory, BUFFER, 128));
        assert_eq!(uart.output(), &[0x41; 127]);
        assert_eq!(uart.lost(), 1);
    }

    #[test]
    fn window_has_exact_bounds() {
        assert_eq!(offset(BASE), Some(0));
        assert_eq!(offset(BASE + SIZE - 1), Some(SIZE - 1));
        assert_eq!(offset(BASE - 1), None);
        assert_eq!(offset(BASE + SIZE), None);
    }

    #[test]
    fn bulk_store_sends_eight_bytes_in_order_within_the_same_limits() {
        let mut uart = Uart::new(12);
        let word = u64::from_le_bytes(*b"abcdefgh");
        uart.mmio_write(BULK, 8, word);
        assert_eq!(uart.output(), b"", "the UART is not enabled yet");
        uart.mmio_write(CR, 4, 0x101);
        for narrow in [1, 2, 4] {
            uart.mmio_write(BULK, narrow, word);
        }
        assert_eq!(uart.output(), b"");
        uart.mmio_write(BULK, 8, word);
        assert_eq!((uart.output(), uart.lost()), (&b"abcdefgh"[..], 0));
        uart.mmio_write(BULK, 8, word);
        assert_eq!((uart.output(), uart.lost()), (&b"abcdefghabcd"[..], 4));
    }
}
