// SPDX-License-Identifier: Apache-2.0
//! RAM beyond what the kernel needs, for work that has a large state.
//!
//! The host chooses its size and passes it at power on. Nothing in the kernel
//! refers to it, so it is only ever accessed through this.

use core::ptr;

/// Of the words that are written.
const ALIGN: u64 = align_of::<u64>() as u64;

const PAGE: u64 = 16 << 10;
/// Bytes from one word that is used to the next.
const STRIDE: u64 = 2 << 10;

pub struct Heap {
    base: u64,
    pages: u64,
}

impl Heap {
    /// What comes before the first aligned word is not used.
    ///
    /// # Safety
    /// There must be `len` bytes of RAM at `base` that nothing else uses.
    pub unsafe fn new(base: u64, len: u64) -> Self {
        let skipped = base.wrapping_neg() % ALIGN;
        let pages = len.saturating_sub(skipped) / PAGE;
        Self {
            // Without a page, no address is ever used.
            base: base.checked_add(skipped).unwrap_or(0),
            pages,
        }
    }

    /// Write a pattern that depends on `seed` to the first `pages` pages. Returns
    /// whether there are as many.
    pub fn fill(&mut self, pages: u64, seed: u64) -> bool {
        let words = self.words(pages);
        for address in words.into_iter().flatten() {
            // SAFETY: it is aligned and inside of the heap, see `new`.
            unsafe {
                ptr::with_exposed_provenance_mut::<u64>(address as usize)
                    .write_volatile(pattern(address, seed))
            };
        }
        pages <= self.pages
    }

    /// How many words of the first `pages` pages do not have the pattern of
    /// `seed`. `None` if there are not as many.
    pub fn mismatches(&self, pages: u64, seed: u64) -> Option<u64> {
        let mut mismatches = 0;
        for address in self.words(pages)? {
            // SAFETY: as in `fill`.
            let word =
                unsafe { ptr::with_exposed_provenance::<u64>(address as usize).read_volatile() };
            mismatches += u64::from(word != pattern(address, seed));
        }
        Some(mismatches)
    }

    fn words(&self, pages: u64) -> Option<impl Iterator<Item = u64> + use<>> {
        let base = self.base;
        (pages <= self.pages).then(|| (0..pages * PAGE / STRIDE).map(move |n| base + n * STRIDE))
    }
}

/// Differs for every word and every seed, since the factor is odd. It is only zero, like
/// memory that nobody has written to, for the one seed that the factor turns into `address`.
fn pattern(address: u64, seed: u64) -> u64 {
    address ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

// `ivm-vmm` has this file in its tests, which run on the host.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_heap_only_has_aligned_words() {
        let mut memory = vec![0_u64; PAGE as usize / 8 + 1];
        let start = memory.as_mut_ptr().expose_provenance() as u64;
        for offset in 1..8 {
            // SAFETY: all of these are inside of `memory`, which nobody else uses.
            let short = unsafe { Heap::new(start + offset, PAGE) };
            assert_eq!(short.mismatches(1, 1), None, "{offset}");
            // SAFETY: as above.
            let mut heap = unsafe { Heap::new(start + offset, PAGE + 8 - offset) };
            assert!(heap.base.is_multiple_of(ALIGN));
            assert!(heap.fill(1, offset) && !heap.fill(2, offset));
            assert_eq!(heap.mismatches(1, offset), Some(0));
        }
        // Control: nothing is lost if it is aligned.
        // SAFETY: as above.
        let mut heap = unsafe { Heap::new(start, PAGE) };
        assert!(heap.fill(1, 9));
        assert_eq!((heap.base, heap.mismatches(1, 9)), (start, Some(0)));
        drop(memory);
    }
}
