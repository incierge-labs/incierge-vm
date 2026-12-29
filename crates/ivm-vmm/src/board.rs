// SPDX-License-Identifier: Apache-2.0
//! What surrounds the CPU of a machine that has interrupts: the [controller](Gic), a
//! serial port and a clock. Linux has drivers for all of them.
//!
//! The devices are part of the machine: they are in its checkpoints, and a branch has
//! its own. Each access to them is complete before the guest goes on, so there are no
//! transfers in progress when a checkpoint is made. The one thing that can be on its
//! way is input that the guest has not read, and that is saved.

use std::time::{SystemTime, UNIX_EPOCH};

use ivm_devices::{Serial, rtc, serial};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::gic::{self, Gic};

/// Interrupt of the serial port.
pub const SERIAL_INTERRUPT: u32 = gic::FIRST_SHARED + 1;
/// Interrupt that says that the [generation](ivm_devices::generation) has changed.
pub const GENERATION_INTERRUPT: u32 = gic::FIRST_SHARED + 2;

/// How much output of the serial port is kept. A guest cannot use up the memory of
/// the host.
const MAX_OUTPUT: usize = 1 << 20;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Board {
    pub(crate) gic: Gic,
    serial: Serial,
    /// What the guest has sent since it was started or forked. It is a record of the
    /// host, and not a part of the machine.
    #[serde(skip)]
    output: Vec<u8>,
}

impl Board {
    /// Check a state that comes from a file.
    pub(crate) fn check(&self) -> Result<()> {
        self.gic.check()?;
        if !self.serial.is_sound() {
            let why = "the serial port is in a state that no port can be in";
            return Err(Error::InvalidCheckpoint(why.into()));
        }
        // It follows the port after every access, and nothing else would put it right.
        if self.gic.line(SERIAL_INTERRUPT) != self.serial.interrupts() {
            let why = "the interrupt line of the serial port is not as the port drives it";
            return Err(Error::InvalidCheckpoint(why.into()));
        }
        Ok(())
    }

    /// The interrupt controller.
    pub fn gic(&self) -> &Gic {
        &self.gic
    }

    /// What the guest has sent through the serial port, up to 1 MiB.
    pub fn output(&self) -> &[u8] {
        &self.output
    }

    /// Remove the retained prefix. A lossless reader stops the vCPU in
    /// Handler::sent before the next byte would exceed the retention cap.
    pub fn drain_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Send something to the guest through the serial port. Fails if the guest has
    /// left too much unread.
    pub fn send(&mut self, bytes: &[u8]) -> Result<()> {
        if !self.serial.receive(bytes) {
            return Err(Error::SerialFull);
        }
        self.update();
        Ok(())
    }

    /// Take back what was sent to the guest and it has not read.
    pub fn take_input(&mut self) -> Vec<u8> {
        let input = self.serial.take_input();
        self.update();
        input
    }

    /// The state for a copy of the machine, which has not sent anything.
    pub(crate) fn fork(&self) -> Self {
        let mut gic = self.gic.clone();
        gic.count_taken();
        Self {
            gic,
            serial: self.serial.clone(),
            output: Vec::new(),
        }
    }

    /// Replace the state by that of a checkpoint. What was sent was sent.
    pub(crate) fn rewind(&mut self, earlier: &Self) {
        self.gic = earlier.gic.clone();
        self.serial = earlier.serial.clone();
    }

    /// The interrupt lines follow the devices.
    fn update(&mut self) {
        let level = self.serial.interrupts();
        self.gic.set_line(SERIAL_INTERRUPT, level);
    }

    /// Serve a load, or return `None` if none of the devices is at `ipa`.
    pub fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        if let Some(offset) = serial::offset(ipa) {
            let value = self.serial.mmio_read(offset);
            self.update();
            return Some(value.into());
        }
        if let Some(offset) = rtc::offset(ipa) {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            return Some(rtc::mmio_read(offset, now.map_or(0, |t| t.as_secs())).into());
        }
        self.gic.mmio_read(ipa, size)
    }

    /// Serve a store, or return `None` if none of the devices is at `ipa`. If the
    /// guest has sent something, `sent` gets it.
    pub fn mmio_write(
        &mut self,
        ipa: u64,
        size: u8,
        value: u64,
        sent: impl FnOnce(&[u8]),
    ) -> Option<()> {
        if let Some(offset) = serial::offset(ipa) {
            let sent_byte = self.serial.mmio_write(offset, value as u8);
            self.update();
            if let Some(byte) = sent_byte {
                if self.output.len() < MAX_OUTPUT {
                    self.output.push(byte);
                }
                sent(&self.output);
            }
            return Some(());
        }
        if rtc::offset(ipa).is_some() {
            return Some(());
        }
        self.gic.mmio_write(ipa, size, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drained_uart_is_lossless_and_undrained_uart_is_bounded() {
        let bytes: Vec<_> = (0..(2 * MAX_OUTPUT + 321)).map(|i| i as u8).collect();
        for drain in [false, true] {
            let mut board = Board::default();
            let mut received = Vec::new();
            for &b in &bytes {
                board
                    .mmio_write(serial::BASE, 1, b.into(), |out| {
                        assert!(out.len() <= MAX_OUTPUT)
                    })
                    .unwrap();
                if drain && board.output().len() == MAX_OUTPUT {
                    received.extend(board.drain_output());
                }
            }
            received.extend(board.drain_output());
            let expected = if drain {
                &bytes[..]
            } else {
                &bytes[..MAX_OUTPUT]
            };
            assert_eq!(received.len(), expected.len());
            assert_eq!(
                ivm_proto::Sha256Digest::of(&received),
                ivm_proto::Sha256Digest::of(expected)
            );
            assert!(board.output().is_empty());
        }
    }

    #[test]
    fn serial_interrupt_is_consistent_even_if_the_output_callback_unwinds() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let mut board = Board::default();
        board.mmio_write(serial::BASE + 1, 1, 2, |_| ()).unwrap();
        assert_eq!(board.mmio_read(serial::BASE + 2, 1), Some(2));
        assert!(!board.gic.line(SERIAL_INTERRUPT));
        let caught = catch_unwind(AssertUnwindSafe(|| {
            board.mmio_write(serial::BASE, 1, 65, |_| panic!("output failed"))
        }));
        assert!(caught.is_err());
        assert_eq!(board.output(), b"A");
        assert!(board.gic.line(SERIAL_INTERRUPT));
        board.check().unwrap();
        board
            .mmio_write(serial::BASE, 1, 66, |bytes| assert_eq!(bytes, b"AB"))
            .unwrap();
        board.check().unwrap();
    }

    #[test]
    fn a_saved_board_has_no_more_input_than_a_live_one() {
        let mut full = Board::default();
        full.send(&[1; 64 << 10]).unwrap();
        assert!(matches!(full.send(&[1]), Err(Error::SerialFull)));
        let mut saved = serde_json::to_value(&full).unwrap();
        let open =
            |saved: &serde_json::Value| -> Board { serde_json::from_value(saved.clone()).unwrap() };
        // Control: as much as there can be is fine.
        assert_eq!(open(&saved), full);
        open(&saved).check().unwrap();
        let input = saved["serial"]["input"].as_array_mut().unwrap();
        input.push(1.into());
        let refused = open(&saved).check();
        assert!(matches!(refused, Err(Error::InvalidCheckpoint(_))));
    }

    #[test]
    fn a_saved_board_has_its_interrupt_line_as_the_serial_port_drives_it() {
        const WORD: usize = SERIAL_INTERRUPT as usize / 32;
        const LINE: u32 = 1 << (SERIAL_INTERRUPT % 32);
        let check = |board: &Board, line: u32| {
            let mut saved = serde_json::to_value(board).unwrap();
            saved["gic"]["lines"][WORD] = line.into();
            serde_json::from_value::<Board>(saved).unwrap().check()
        };
        let quiet = Board::default();
        let mut waiting = Board::default();
        // Interrupts for what is received.
        waiting.mmio_write(serial::BASE + 1, 1, 1, |_| ()).unwrap();
        waiting.send(b"x").unwrap();
        for (board, right, wrong) in [(&quiet, 0, LINE), (&waiting, LINE, 0)] {
            let refused = check(board, wrong);
            assert!(matches!(refused, Err(Error::InvalidCheckpoint(_))));
            // Control: as it was.
            check(board, right).unwrap();
        }
    }
}
