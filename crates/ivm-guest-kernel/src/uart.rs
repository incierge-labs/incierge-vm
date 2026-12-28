// SPDX-License-Identifier: Apache-2.0
//! Console on the PL011 UART of `ivm-vmm`, see `ivm_devices::uart`.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

/// Address of the registers. The rest are offsets from it.
const BASE: usize = crate::LINEAR_OFFSET + 0x0900_0000;
const DR: usize = 0x00;
const FR: usize = 0x18;
const LCR_H: usize = 0x2c;
const CR: usize = 0x30;
/// Sends 8 bytes with one 64-bit store. Only the UART of `ivm-vmm` has this.
const BULK: usize = 0xf00;

/// `FR`: the transmit FIFO is empty.
const FR_TXFE: u32 = 1 << 7;
/// Optional bounded transmit operation of ivm_devices::uart.
const HVC_IMM: u16 = 0x551;
const MAX_WRITE: usize = 128;
/// How many bytes fit into the FIFO, in every revision of the PL011.
const FIFO_DEPTH: usize = 16;
/// How often to look whether the FIFO is empty. At 115200 baud, it takes 1.4 ms to send all of
/// it, which is much less than so many reads of a device register take.
const MAX_LOOKS: u32 = 1 << 17;
/// The transmitter did not get done in that time. Until it does, nobody waits for it again.
static IS_STALLED: AtomicBool = AtomicBool::new(false);
/// `LCR_H`: 8 data bits, FIFOs enabled.
const LCR_H_8N1_FIFO: u32 = 0b11 << 5 | 1 << 4;
/// `CR`: UART and transmitter enabled.
const CR_UARTEN_TXE: u32 = 1 | 1 << 8;

fn write(register: usize, value: u32) {
    // SAFETY: the registers are device memory outside of RAM, so this cannot
    // break any reference. The compiler emits a plain `STR`, as the VMM needs.
    unsafe { ((BASE + register) as *mut u32).write_volatile(value) }
}

fn write_bulk(bytes: [u8; 8]) {
    // SAFETY: as in `write`.
    unsafe { ((BASE + BULK) as *mut u64).write_volatile(u64::from_le_bytes(bytes)) }
}

fn read(register: usize) -> u32 {
    // SAFETY: as in `write`.
    unsafe { ((BASE + register) as *const u32).read_volatile() }
}

/// Wait until the FIFO is empty. Returns whether it is. The kernel cannot be interrupted
/// here, so output is lost rather than waited for without an end.
fn is_drained() -> bool {
    let looks = match IS_STALLED.load(Ordering::Relaxed) {
        true => 1,
        false => MAX_LOOKS,
    };
    let is_empty = (0..looks).any(|_| {
        core::hint::spin_loop();
        read(FR) & FR_TXFE != 0
    });
    IS_STALLED.store(!is_empty, Ordering::Relaxed);
    is_empty
}

/// Turn the UART on. It ignores output before that.
pub fn init() {
    write(CR, 0);
    write(LCR_H, LCR_H_8N1_FIFO);
    write(CR, CR_UARTEN_TXE);
}

/// Batch short formatting fragments into one console write.
///
/// Flush on drop so each line is visible before the guest continues.
pub struct Console {
    pending: [u8; MAX_WRITE],
    len: usize,
}

impl Console {
    pub fn new() -> Self {
        Self {
            pending: [0; MAX_WRITE],
            len: 0,
        }
    }

    // Else there is a copy for every `println!`.
    #[inline(never)]
    fn flush(&mut self) {
        if self.len == 0 {
            return;
        }
        let bytes = &self.pending[..self.len];
        let args = [
            crate::physical(bytes.as_ptr().addr()),
            bytes.len() as u64,
            0,
            0,
        ];
        // SAFETY: the host only reads the live buffer during this call.
        if unsafe { crate::hvc::hvc::<HVC_IMM>(args) } != 0 {
            // Machines with only the MMIO UART still accept FIFO writes.
            for chunk in bytes.chunks(FIFO_DEPTH) {
                if !is_drained() {
                    break;
                }
                let (words, rest) = chunk.as_chunks();
                for &word in words {
                    write_bulk(word);
                }
                for &byte in rest {
                    write(DR, byte.into());
                }
            }
        }
        self.len = 0;
    }
}

impl Console {
    fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.pending[self.len] = byte;
            self.len += 1;
            if self.len == MAX_WRITE {
                self.flush();
            }
        }
    }
}

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Print bytes, which need not be text, to the console.
pub fn print(bytes: &[u8]) {
    Console::new().write_bytes(bytes);
}

/// Print a line to the console.
#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => {{
        // The console cannot fail.
        let _ = ::core::fmt::Write::write_fmt(
            &mut $crate::uart::Console::new(),
            format_args!("{}\n", format_args!($($arg)*)),
        );
    }};
}
