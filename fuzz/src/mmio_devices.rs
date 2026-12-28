// SPDX-License-Identifier: Apache-2.0
//! Loads and stores of any size at any address, whatever is there.

use ivm_devices::{GuestMemory, Uart, VirtioTap, rtc, serial, tap, uart};
use ivm_proto::VmId;
use ivm_vmm::{Board, gic};

use crate::Input;

struct NoRam;
impl GuestMemory for NoRam {
    fn read(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
}

/// How much input the serial port keeps for the guest.
const CAPACITY: usize = 64 << 10;

/// How much input of the serial port the guest has not read, by the data sheet of a 16550A.
#[derive(Default)]
struct Waiting {
    len: usize,
    /// The first two registers are those of the divisor.
    is_divisor: bool,
    /// What the guest sends comes back to it.
    is_loop: bool,
}

impl Waiting {
    fn load(&mut self, offset: u64) {
        if offset == 0 && !self.is_divisor {
            self.len = self.len.saturating_sub(1);
        }
    }

    fn store(&mut self, offset: u64, value: u8) {
        match offset {
            // What there is no room for is lost.
            0 if !self.is_divisor && self.is_loop => self.len = CAPACITY.min(self.len + 1),
            2 if value & 0b10 != 0 => self.len = 0,
            3 => self.is_divisor = value & 0x80 != 0,
            4 => self.is_loop = value & 0x10 != 0,
            _ => {}
        }
    }
}

/// The devices of a board, by the memory map of the documentation.
const WINDOWS: [(u64, u64); 4] = [
    (0x0800_0000, 0x1_0000),
    (0x0801_0000, 0x1_0000),
    (0x0901_0000, 0x1000),
    (0x0902_0000, 0x1000),
];

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let mut board = Board::default();
    let mut uart = Uart::new(64);
    let mut tap = VirtioTap::new(VmId::new("vm").unwrap(), 16);
    let (mut sent, mut waiting) = (0_usize, Waiting::default());
    assert_eq!((gic::DISTRIBUTOR, serial::BASE, rtc::BASE), (WINDOWS[0].0, WINDOWS[2].0, WINDOWS[3].0));
    while !input.is_empty() {
        let what = input.u8();
        let size = 1 << (what & 3);
        let bases = [WINDOWS[0].0, WINDOWS[1].0, WINDOWS[2].0, WINDOWS[3].0, uart::BASE, tap::BASE, 0, u64::MAX - 0xffff];
        let base = bases[usize::from(what >> 2 & 7)];
        // The registers are at the start, and the ends of windows are of interest, too.
        let offset = match what >> 5 {
            0..5 => input.below(0x1040) as u64,
            5 => input.below(65536) as u64,
            6 => 0xfff8 + u64::from(input.u8() % 16),
            _ => 0xff8 + u64::from(input.u8() % 16),
        };
        let ipa = base.saturating_add(offset);
        let is_store = input.u8();
        let is_there = WINDOWS.iter().any(|&(at, len)| ipa >= at && ipa - at < len);
        if is_store & 1 == 0 {
            let value = board.mmio_read(ipa, size);
            assert_eq!(value.is_some(), is_there, "{ipa:#x}");
            assert!(value.is_none_or(|v| v <= u32::MAX.into()), "no register is wider");
            if let Some(offset) = serial::offset(ipa) {
                waiting.load(offset);
            }
        } else {
            let value = input.u64();
            let mut heard = false;
            let done = board.mmio_write(ipa, size, value, |_| heard = true);
            assert_eq!(done.is_some(), is_there, "{ipa:#x}");
            assert!(!heard || (0x0901_0000..0x0901_1000).contains(&ipa));
            sent += usize::from(heard);
            if let Some(offset) = serial::offset(ipa) {
                waiting.store(offset, value as u8);
            }
            if let Some(offset) = uart::offset(ipa) {
                uart.mmio_write(offset, size, value);
            }
            if let Some(offset) = tap::offset(ipa) {
                let before = (tap.head(), tap.loss().host);
                tap.mmio_write(&NoRam, offset, size, value);
                // This one is on the record, or there was no room for it, which is.
                let is_logged = tap.head() != before.0;
                let lost = tap.loss().host - before.1;
                assert_eq!(lost, u64::from(!is_logged), "{offset:#x}");
            }
        }
        if let Some(offset) = uart::offset(ipa) {
            uart.mmio_read(offset);
        }
        if let Some(offset) = tap::offset(ipa) {
            let value = tap.mmio_read(offset, size);
            assert!(size == 8 || value >> (8 * u32::from(size)) == 0);
        }
        if is_store & 0x80 != 0 {
            // There is room for it unless the guest has left that much unread.
            let is_taken = board.send(&[is_store]).is_ok();
            assert_eq!(is_taken, waiting.len < CAPACITY, "{} bytes wait", waiting.len);
            waiting.len += usize::from(is_taken);
        }
        board.gic().interrupts();
        assert!(uart.output().len() <= 64);
    }
    assert_eq!(board.output().len(), sent.min(1 << 20));
    // A checkpoint of it is the same machine. What was sent is not in there.
    let text = serde_json::to_vec(&board).unwrap();
    let mut copy: Board = serde_json::from_slice(&text).unwrap();
    assert_eq!(serde_json::to_vec(&copy).unwrap(), text);
    assert!(copy.output().is_empty(), "{} bytes were sent by another one", copy.output().len());
    assert_eq!(copy.gic().interrupts(), board.gic().interrupts());
    // However the guest has used the controller, no more can be served than there are.
    let state: serde_json::Value = serde_json::from_slice(&text).unwrap();
    let serving = state["gic"]["serving"].as_array().expect("it is a list");
    assert!(
        serving.len() <= 96,
        "{} interrupts are being served",
        serving.len()
    );
    let pending = board.take_input();
    assert_eq!(pending.len(), waiting.len);
    assert_eq!(copy.take_input(), pending);
}

#[test]
fn checkpoint_preserves_only_unread_bytes() {
    for consumed in 0..=3 {
        let mut board = Board::default();
        board.send(b"abc").unwrap();
        for &byte in &b"abc"[..consumed] {
            assert_eq!(board.mmio_read(serial::BASE, 1), Some(byte.into()));
        }
        let mut copy: Board = serde_json::from_slice(&serde_json::to_vec(&board).unwrap()).unwrap();
        assert_eq!(copy.take_input(), &b"abc"[consumed..]);
        assert!(copy.take_input().is_empty());
        assert_eq!(board.take_input(), &b"abc"[consumed..]);
    }
}
