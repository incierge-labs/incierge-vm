// SPDX-License-Identifier: Apache-2.0
//! Which generation of a machine this is.
//!
//! A copy of a machine has the same RAM as the original, and so the same random
//! numbers, the same idea of the time and the same belief about what it may do. The
//! VMM therefore keeps a page at [`BASE`] that the guest can only read, and replaces
//! its contents whenever the machine was started, copied, restored or given another
//! identity, before it executes another instruction.
//!
//! The page starts with an ID of 128 random bits, as Microsoft's *Virtual Machine
//! Generation ID* defines it, which Linux knows as `microsoft,vmgenid`. A guest that
//! finds an ID other than the last one has to forget what it has derived from the
//! rest of the page, and read that again. All numbers are little endian:
//!
//! | Offset | Bytes | |
//! | ---: | ---: | :--- |
//! | `0x000` | 16 | generation ID |
//! | `0x010` | 8 | [`MAGIC`], which includes the version of the layout |
//! | `0x018` | 8 | epoch of the task |
//! | `0x020` | 8 | time of the host, in nanoseconds since 1970 |
//! | `0x028` | 8 | `CNTVCT_EL0` at that time |
//! | `0x030` | 4 | rights: [`MAY_COMMIT`], [`MAY_ACT_IRREVERSIBLY`] |
//! | `0x034` | 4 | 1 if results of earlier work may be reused, 0 if not |
//! | `0x040` | 32 | seed for random numbers, from the generator of the host |
//! | `0x060` | 4 + 4 | lengths of the next two |
//! | `0x068` | 128 | VM ID |
//! | `0x0e8` | 128 | execution ID of the branch |
//!
//! This informs the guest and does not restrain it. What a machine may do is up to
//! the host, which never reads this page.

/// Guest physical address of the page.
pub const BASE: u64 = 0x0b00_0000;
/// Size of the RAM that belongs to it: one page of the hardware.
pub const SIZE: usize = 0x4000;
/// How much of it is in use.
pub const LEN: usize = 0x168;

pub const MAGIC: u64 = u64::from_le_bytes(*b"IVMGEN\0\x01");
/// The branch may ask for its result to be made final.
pub const MAY_COMMIT: u32 = 1;
/// Irreversible calls of the branch are performed at once.
pub const MAY_ACT_IRREVERSIBLY: u32 = 2;

/// Longest ID, in bytes.
const MAX_ID: usize = 128;

/// What the page says.
#[derive(Clone, PartialEq, Eq)]
pub struct Generation<'a> {
    pub id: [u8; 16],
    pub epoch: u64,
    pub unix_ns: u64,
    pub counter: u64,
    pub rights: u32,
    pub may_reuse: bool,
    pub seed: [u8; 32],
    pub vm: &'a str,
    pub execution: &'a str,
}

impl Generation<'_> {
    /// # Panics
    /// If an ID is longer than 128 bytes, which no valid one is.
    pub fn encode(&self) -> [u8; LEN] {
        let mut page = [0; LEN];
        let mut put = |at: usize, bytes: &[u8]| page[at..][..bytes.len()].copy_from_slice(bytes);
        put(0x00, &self.id);
        put(0x10, &MAGIC.to_le_bytes());
        put(0x18, &self.epoch.to_le_bytes());
        put(0x20, &self.unix_ns.to_le_bytes());
        put(0x28, &self.counter.to_le_bytes());
        put(0x30, &self.rights.to_le_bytes());
        put(0x34, &u32::from(self.may_reuse).to_le_bytes());
        put(0x40, &self.seed);
        for (id, len_at, at) in [(self.vm, 0x60, 0x68), (self.execution, 0x64, 0x68 + MAX_ID)] {
            assert!(id.len() <= MAX_ID, "IDs have at most {MAX_ID} bytes");
            put(len_at, &(id.len() as u32).to_le_bytes());
            put(at, id.as_bytes());
        }
        page
    }

    /// The reverse of [`Self::encode`]. `None` if this is no such page.
    pub fn decode(page: &[u8; LEN]) -> Option<Generation<'_>> {
        fn array<const N: usize>(page: &[u8; LEN], at: usize) -> [u8; N] {
            *page[at..].first_chunk().expect("inside the page")
        }
        let long = |at| u64::from_le_bytes(array(page, at));
        let word = |at| u32::from_le_bytes(array(page, at));
        let id = |len_at, at: usize| {
            let len = word(len_at) as usize;
            str::from_utf8(page[at..at + MAX_ID].get(..len)?).ok()
        };
        if long(0x10) != MAGIC {
            return None;
        }
        Some(Generation {
            id: array(page, 0),
            epoch: long(0x18),
            unix_ns: long(0x20),
            counter: long(0x28),
            rights: word(0x30),
            may_reuse: match word(0x34) {
                0 => false,
                1 => true,
                _ => return None,
            },
            seed: array(page, 0x40),
            vm: id(0x60, 0x68)?,
            execution: id(0x64, 0x68 + MAX_ID)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(vm: &str) -> Generation<'_> {
        Generation {
            id: [1; 16],
            epoch: 7,
            unix_ns: 1 << 60,
            counter: 99,
            rights: MAY_COMMIT,
            may_reuse: true,
            seed: std::array::from_fn(|n| n as u8),
            vm,
            execution: "exec-1",
        }
    }

    #[test]
    fn pages_say_what_was_put_into_them() {
        let longest = "v".repeat(MAX_ID);
        for vm in ["vm-1", &longest] {
            let page = sample(vm).encode();
            assert!(Generation::decode(&page) == Some(sample(vm)));
        }
        let mut unknown = sample("vm-1").encode();
        unknown[0x34] = 2;
        assert!(Generation::decode(&unknown).is_none());
        // Where guests look for it.
        let page = sample("vm-1").encode();
        assert_eq!(page[..16], [1; 16]);
        assert_eq!(page[0x18], 7);
        assert_eq!(page[0x40..0x44], [0, 1, 2, 3]);
        assert_eq!(&page[0xe8..0xee], b"exec-1");
    }

    #[test]
    fn other_pages_are_not_taken_for_one() {
        let good = sample("vm").encode();
        assert!(Generation::decode(&[0; LEN]).is_none());
        // Another version, an ID that is too long, and one that is not text.
        for (at, value) in [(0x17, 2), (0x61, 1), (0x68, 0xff)] {
            let mut page = good;
            page[at] = value;
            assert!(Generation::decode(&page).is_none(), "{at:#x}");
        }
    }
}
