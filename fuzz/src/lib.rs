// SPDX-License-Identifier: Apache-2.0
//! What has to hold for any input, one module for each target.
//!
//! libFuzzer executes these with AddressSanitizer (`fuzz_targets/`), and Miri executes the
//! same on fewer inputs (`tests/miri.rs`). None of them only calls something: each compares
//! with a model that was written down independently, or takes the result apart again.
#![forbid(unsafe_code)]

pub mod archive;
pub mod bus_answer;
pub mod bus_frame;
pub mod elf_images;
pub mod esr_exit;
pub mod fdt;
pub mod frames_paging;
pub mod fs_mount;
pub mod init_frame;
#[cfg(feature = "server")]
pub mod json_rpc;
pub mod mmio_devices;
pub mod secret_scan;
pub mod tap_ring;
pub mod wag_ledger;

/// Takes an input apart. There are zeros once it is used up.
pub struct Input<'a>(pub &'a [u8]);

impl<'a> Input<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn bytes(&mut self, len: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        taken
    }

    pub fn u8(&mut self) -> u8 {
        self.bytes(1).first().copied().unwrap_or(0)
    }

    pub fn u64(&mut self) -> u64 {
        let mut word = [0; 8];
        let bytes = self.bytes(8);
        word[..bytes.len()].copy_from_slice(bytes);
        u64::from_le_bytes(word)
    }

    /// Less than `end`, which is at most 65536.
    pub fn below(&mut self, end: usize) -> usize {
        usize::from(u16::from_le_bytes([self.u8(), self.u8()])) % end
    }

    /// Change some of `base`, and maybe cut it off or append to it.
    pub fn mutate(&mut self, base: &mut Vec<u8>) {
        while !self.is_empty() {
            match self.u8() % 8 {
                0 => base.truncate(self.below(base.len().min(65535) + 1)),
                1 => {
                    let len = self.u8().into();
                    base.extend(self.bytes(len));
                }
                2 => {
                    // Interesting numbers are at the ends.
                    let value = (self.u8() as i8 as i64 as u64).to_le_bytes();
                    let at = self.below(65536);
                    overwrite(base, at, &value);
                }
                _ => {
                    let at = self.below(65536);
                    let len = usize::from(self.u8() % 8) + 1;
                    let bytes = self.bytes(len);
                    overwrite(base, at, bytes);
                }
            }
        }
    }
}

fn overwrite(base: &mut [u8], at: usize, bytes: &[u8]) {
    if base.is_empty() {
        return;
    }
    let at = at % base.len();
    let len = bytes.len().min(base.len() - at);
    base[at..at + len].copy_from_slice(&bytes[..len]);
}
