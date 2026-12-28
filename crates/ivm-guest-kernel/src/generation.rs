// SPDX-License-Identifier: Apache-2.0
//! What the host says this machine is, and what depends on that: random numbers and
//! the time.
//!
//! The page is described in `ivm_devices::generation`. The host replaces it whenever
//! the machine was copied or put back, without asking. So nothing derived from it is
//! used before a look at its ID: there is no moment at which two copies of this machine
//! return the same random numbers.

use core::arch::asm;
use core::cell::UnsafeCell;

use ivm_guest_core::fields;

const LEN: usize = 0x168;
const MAGIC: u64 = u64::from_le_bytes(*b"IVMGEN\0\x01");
const MAX_ID: usize = 128;

/// The page. Only this module reads it.
#[derive(Clone, Copy)]
pub struct Page(u64);

/// A copy of the page, so that the host cannot change what is in use.
pub struct Generation([u64; LEN / 8]);

impl Page {
    /// `None` if the host has passed no address.
    ///
    /// # Safety
    /// If there is one, the page must be there, aligned to 8 bytes, and only the host may
    /// write to it.
    ///
    /// # Panics
    /// If the address is not aligned, as a machine must not go on as if it had no page then.
    pub unsafe fn at(address: u64) -> Option<Self> {
        let is_aligned = address.is_multiple_of(align_of::<u64>() as u64);
        assert!(is_aligned, "the generation page is not aligned");
        (address != 0).then_some(Self(address))
    }

    fn word(self, index: usize) -> u64 {
        let page = core::ptr::with_exposed_provenance::<u64>(self.0 as usize);
        // SAFETY: `at` has the promise that this is RAM, and has checked that it is aligned.
        // `index` is inside of it.
        unsafe { page.add(index).read_volatile() }
    }

    pub fn id(self) -> [u64; 2] {
        [self.word(0), self.word(1)]
    }

    /// `None` if this is not such a page, or if a name in it is malformed. Nobody may take a
    /// part of one for who this is.
    pub fn read(self) -> Option<Generation> {
        loop {
            let copy = Generation(core::array::from_fn(|n| self.word(n)));
            // This machine may have been copied between two words.
            if copy.id() == self.id() {
                let is_sound = copy.0[2] == MAGIC
                    && copy.vm().text().is_some()
                    && copy.execution().text().is_some();
                return is_sound.then_some(copy);
            }
        }
    }
}

impl Generation {
    pub fn id(&self) -> [u64; 2] {
        [self.0[0], self.0[1]]
    }

    pub fn epoch(&self) -> u64 {
        self.0[3]
    }

    /// Bit 0: may ask for a commit. Bit 1: may act irreversibly.
    pub fn rights(&self) -> u32 {
        self.0[6] as u32
    }

    pub fn may_reuse(&self) -> bool {
        self.0[6] >> 32 != 0
    }

    fn seed(&self) -> [u32; 8] {
        core::array::from_fn(|n| (self.0[8 + n / 2] >> (32 * (n % 2))) as u32)
    }

    /// Nanoseconds since 1970, by the host's clock and what has passed since.
    pub fn now(&self) -> u64 {
        let (counter, frequency): (u64, u64);
        // SAFETY: reading these registers has no side effects.
        unsafe {
            asm!(
                "isb",
                "mrs {}, cntvct_el0",
                "mrs {}, cntfrq_el0",
                out(reg) counter,
                out(reg) frequency,
                options(nomem, nostack),
            );
        }
        let passed = u128::from(counter.wrapping_sub(self.0[5])) * 1_000_000_000;
        self.0[4].wrapping_add((passed / u128::from(frequency.max(1))) as u64)
    }

    pub fn vm(&self) -> Id {
        Id::at(self, 0x68, self.0[12] as u32)
    }

    pub fn execution(&self) -> Id {
        Id::at(self, 0x68 + MAX_ID, (self.0[12] >> 32) as u32)
    }
}

/// The name of something.
pub struct Id {
    bytes: [u8; MAX_ID],
    len: u32,
}

impl Id {
    fn at(page: &Generation, at: usize, len: u32) -> Self {
        let byte = |n: usize| page.0[(at + n) / 8].to_le_bytes()[(at + n) % 8];
        Self {
            bytes: core::array::from_fn(byte),
            len,
        }
    }

    fn text(&self) -> Option<&str> {
        fields::name(&self.bytes, self.len)
    }

    pub fn as_str(&self) -> &str {
        // [`Page::read`] returns no page without one.
        self.text().unwrap_or("?")
    }
}

/// A generator that starts over from the seed of the host with each generation. Every
/// output replaces the key, so earlier output cannot be computed from what is in RAM.
struct Random {
    /// `None` until the first use.
    generation: Option<[u64; 2]>,
    key: [u32; 8],
}

struct Shared(UnsafeCell<Random>);

// SAFETY: there is one CPU, and exception handlers do not use this.
unsafe impl Sync for Shared {}

static RANDOM: Shared = Shared(UnsafeCell::new(Random {
    generation: None,
    key: [0; 8],
}));

/// 32 random bytes. `None` if the host has not given any seed.
pub fn random(page: Page) -> Option<[u8; 32]> {
    // SAFETY: see `Sync`. The borrow ends with this function.
    let random = unsafe { &mut *RANDOM.0.get() };
    loop {
        if random.generation != Some(page.id()) {
            let generation = page.read()?;
            random.key = generation.seed();
            random.generation = Some(generation.id());
        }
        let block = chacha20(&random.key);
        let (key, output) = block.split_first_chunk().expect("16 words");
        random.key = *key;
        // Another copy of this machine may have computed the same since.
        if random.generation == Some(page.id()) {
            let mut bytes = [0; 32];
            for (bytes, word) in bytes.as_chunks_mut().0.iter_mut().zip(output) {
                *bytes = word.to_le_bytes();
            }
            return Some(bytes);
        }
    }
}

/// The first block of the ChaCha20 stream (RFC 8439) with this key.
pub fn chacha20(key: &[u32; 8]) -> [u32; 16] {
    let mut start = [0; 16];
    start[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    start[4..12].copy_from_slice(key);
    let mut state = start;
    let mut quarter = |[a, b, c, d]: [usize; 4]| {
        for (x, y, z, by) in [(a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)] {
            state[x] = state[x].wrapping_add(state[y]);
            state[z] = (state[z] ^ state[x]).rotate_left(by);
        }
    };
    for _ in 0..10 {
        for n in 0..4 {
            quarter([n, 4 + n, 8 + n, 12 + n]);
        }
        for n in 0..4 {
            quarter([n, 4 + (n + 1) % 4, 8 + (n + 2) % 4, 12 + (n + 3) % 4]);
        }
    }
    for (word, start) in state.iter_mut().zip(start) {
        *word = word.wrapping_add(start);
    }
    state
}
