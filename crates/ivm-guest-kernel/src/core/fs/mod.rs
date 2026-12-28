// SPDX-License-Identifier: Apache-2.0
//! The file system: files and directories on a disk of the host, which are intact after a
//! crash at any point.
//!
//! Every change is made to blocks in memory first. [`Fs::sync`] makes all changes since the
//! last one permanent at once, see [`journal`]. If the machine stops at any moment, even
//! while it writes, and even if the disk has not kept writes in their order, the next
//! [`Fs::mount`] finds the files as they were after some operation, with everything that was
//! synced. An operation is what one method here does, so half of one is never seen.
//!
//! Before the memory for changes is used up, they are synced without being asked.
//!
//! What contradicts itself is not repaired by guessing. It is an error, and after that
//! nothing is written any more.
//!
//! | Blocks    | Contents                                                    |
//! |----------:|-------------------------------------------------------------|
//! |         0 | [`SUPER_MAGIC`], version, number of blocks, digest of these |
//! | 1 to 66   | the journal                                                 |
//! |        67 | one bit for each block that is in use                       |
//! | 68 to 99  | 1024 nodes: files and directories                           |
//! | from 100  | contents                                                    |

mod journal;
mod nodes;
#[cfg(test)]
mod tests;

use crate::abi::Error;
use crate::sha256;

pub use journal::{COMMIT, LIST};
pub use nodes::{Kind, Listing, MAX_FILE, Space, parts};

pub const BLOCK: usize = 4096;
pub type Block = [u8; BLOCK];

const SUPER_MAGIC: [u8; 8] = *b"IVMFS\0\0\x01";
/// How many blocks can change between two syncs.
pub const MAX_CHANGES: usize = 64;
const JOURNAL: u32 = 1;
const BITMAP: u32 = JOURNAL + 2 + MAX_CHANGES as u32;
const NODES: u32 = BITMAP + 1;
const NODE_BLOCKS: u32 = 32;
const DATA: u32 = NODES + NODE_BLOCKS;
/// One bitmap block has a bit for each of these.
pub const MAX_BLOCKS: u32 = 8 * BLOCK as u32;
pub const MIN_BLOCKS: u32 = DATA + 28;
/// No operation changes more blocks than this.
const MAX_PER_OPERATION: usize = 12;
/// How often the disk is asked to change something at most, whatever is done here once.
pub const MAX_WRITES: u64 = 2 * MAX_CHANGES as u64 + 7;
/// How many blocks have to be in memory at least.
pub const MIN_SLOTS: usize = MAX_CHANGES + 16;

/// The disk did not do what it was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskError;

impl From<DiskError> for Error {
    fn from(_: DiskError) -> Self {
        Self::Io
    }
}

/// If the machine is restored or copied, and the disk is not the one that belongs to it any
/// more, everything has to fail from then on. The implementation has to find out: it is the
/// only one that sees that, and [`COMMIT`] tells which sync the disk has seen last.
pub trait BlockDevice {
    fn blocks(&self) -> u32;
    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError>;
    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError>;
    /// Returns once everything that was written before is permanent. Fails if this is not the
    /// disk any more that it was written to, even if there was nothing to write since.
    fn flush(&mut self) -> Result<(), DiskError>;
    /// Whether it has failed only because the host does nothing for this machine any more. That
    /// says nothing about what is on the disk, but this machine cannot have any effect, either.
    fn is_fenced(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Empty,
    Clean,
    Changed,
}

/// Memory for one block.
#[derive(Clone)]
pub struct Slot {
    data: Block,
    block: u32,
    state: State,
    used: u64,
}

impl Slot {
    pub const EMPTY: Self = Self {
        data: [0; BLOCK],
        block: 0,
        state: State::Empty,
        used: 0,
    };
}

/// Why there is no file system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountError {
    /// Nothing was ever finished on this disk.
    Blank,
    /// It is too small, or too large.
    Size,
    /// There is something, but it contradicts itself.
    Corrupt,
    Io,
}

impl From<DiskError> for MountError {
    fn from(_: DiskError) -> Self {
        Self::Io
    }
}

pub struct Fs<'a, D> {
    disk: D,
    slots: &'a mut [Slot],
    clock: u64,
    blocks: u32,
    free: u32,
    changed: usize,
    /// Of the last sync.
    committed: u64,
    /// Of the next one.
    sequence: u64,
    /// The digest in the last commit record, which the next sync continues.
    history: [u8; 32],
    has_failed: bool,
    /// It was the disk, and not what is on it.
    has_disk_failed: bool,
}

impl<'a, D: BlockDevice> Fs<'a, D> {
    fn new(disk: D, slots: &'a mut [Slot]) -> Result<Self, MountError> {
        let blocks = disk.blocks();
        if !(MIN_BLOCKS..=MAX_BLOCKS).contains(&blocks) || slots.len() < MIN_SLOTS {
            return Err(MountError::Size);
        }
        for slot in slots.iter_mut() {
            slot.state = State::Empty;
        }
        Ok(Self {
            disk,
            slots,
            clock: 0,
            blocks,
            free: 0,
            changed: 0,
            committed: 0,
            sequence: 1,
            history: [0; 32],
            has_failed: false,
            has_disk_failed: false,
        })
    }

    /// Use what is on `disk`. If the machine has stopped in the middle of a sync, that is
    /// completed, or it has not happened. Everything is checked before anything is used.
    /// Gives the disk back if there is nothing on it.
    pub fn mount(disk: D, slots: &'a mut [Slot]) -> Result<Self, MountError> {
        let mut fs = Self::new(disk, slots)?;
        fs.recognize()?;
        fs.recover()?;
        let checked = fs.count_free().and_then(|()| fs.check());
        checked.map_err(|e| fs.why(e))?;
        Ok(fs)
    }

    /// Whether the first block says that this is such a file system, and all of it. The stack
    /// of a kernel is small, so the blocks in here are gone before anything else is checked.
    #[inline(never)]
    fn recognize(&mut self) -> Result<(), MountError> {
        let mut first = [0; BLOCK];
        self.disk.read(0, &mut first)?;
        if first.iter().all(|&b| b == 0) {
            return Err(MountError::Blank);
        }
        if first[..48] != super_block(self.blocks)[..48] {
            return Err(MountError::Corrupt);
        }
        Ok(())
    }

    /// Begin to make an empty file system. Until [`Self::finish`], the disk counts as blank,
    /// so that it is never used with only some of the files that belong there.
    pub fn format(disk: D, slots: &'a mut [Slot]) -> Result<Self, MountError> {
        let mut fs = Self::new(disk, slots)?;
        // What was there before is gone first, or it would seem to be finished.
        fs.disk.write(0, &[0; BLOCK])?;
        fs.disk.flush()?;
        fs.clear_journal()?;
        let made = fs.make_tables();
        made.map_err(|e| fs.why(e))?;
        Ok(fs)
    }

    fn make_tables(&mut self) -> Result<(), Error> {
        let bitmap = self.fresh(BITMAP)?;
        for block in 0..DATA as usize {
            self.slots[bitmap].data[block / 8] |= 1 << (block % 8);
        }
        for block in NODES..DATA {
            self.fresh(block)?;
        }
        self.free = self.blocks - DATA;
        self.make_root()?;
        self.sync()
    }

    /// Why a file system cannot be used after `error`.
    fn why(&self, error: Error) -> MountError {
        match error {
            _ if self.has_disk_failed => MountError::Io,
            Error::NoSpace | Error::Quota => MountError::Size,
            _ => MountError::Corrupt,
        }
    }

    /// Everything that belongs on a new disk is there.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.sync()?;
        let written = self.disk.write(0, &super_block(self.blocks));
        let flushed = written.and_then(|()| self.disk.flush());
        self.note(flushed)
    }

    pub fn disk(&mut self) -> &mut D {
        &mut self.disk
    }

    /// In bytes.
    pub fn free(&self) -> u64 {
        u64::from(self.free) * BLOCK as u64
    }

    /// How often something was synced.
    pub fn committed(&self) -> u64 {
        self.committed
    }

    /// Nothing can be trusted after a failure.
    fn note<T>(&mut self, result: Result<T, DiskError>) -> Result<T, Error> {
        result.map_err(|_| {
            self.has_disk_failed = true;
            self.fail()
        })
    }

    fn fail(&mut self) -> Error {
        self.has_failed = true;
        Error::Io
    }

    /// Before each operation that changes something.
    fn begin(&mut self) -> Result<(), Error> {
        if self.has_failed {
            return Err(Error::Io);
        }
        if self.changed + MAX_PER_OPERATION > MAX_CHANGES {
            self.sync()?;
        }
        Ok(())
    }

    // Blocks in memory.

    fn find(&mut self, block: u32) -> Option<usize> {
        self.clock += 1;
        let is_it = |s: &Slot| s.state != State::Empty && s.block == block;
        let found = self.slots.iter().position(is_it)?;
        self.slots[found].used = self.clock;
        Some(found)
    }

    /// Room for another block. There always is, as not all can have changed.
    fn evict(&mut self) -> Result<usize, Error> {
        let candidates = self.slots.iter().enumerate();
        let oldest = candidates
            .filter(|(_, s)| s.state != State::Changed)
            .min_by_key(|(_, s)| (s.state != State::Empty, s.used));
        match oldest {
            Some((slot, _)) => Ok(slot),
            None => Err(self.fail()),
        }
    }

    /// The slot that has `block`. After a failure there is none, as what is in memory can be
    /// from half of an operation.
    fn load(&mut self, block: u32) -> Result<usize, Error> {
        if self.has_failed {
            return Err(Error::Io);
        }
        if let Some(slot) = self.find(block) {
            return Ok(slot);
        }
        let slot = self.evict()?;
        self.slots[slot].state = State::Empty;
        let read = self.disk.read(block, &mut self.slots[slot].data);
        self.note(read)?;
        let slot_ref = &mut self.slots[slot];
        (slot_ref.block, slot_ref.state, slot_ref.used) = (block, State::Clean, self.clock);
        Ok(slot)
    }

    /// The same, to change it.
    fn change(&mut self, block: u32) -> Result<&mut Block, Error> {
        let slot = self.load(block)?;
        if self.slots[slot].state != State::Changed {
            self.slots[slot].state = State::Changed;
            self.changed += 1;
        }
        Ok(&mut self.slots[slot].data)
    }

    /// A block of zeros in the place of whatever is in `block`.
    fn fresh(&mut self, block: u32) -> Result<usize, Error> {
        let slot = match self.find(block) {
            Some(slot) => slot,
            None => self.evict()?,
        };
        let place = &mut self.slots[slot];
        if place.state != State::Changed {
            self.changed += 1;
        }
        place.data.fill(0);
        (place.block, place.state, place.used) = (block, State::Changed, self.clock);
        Ok(slot)
    }

    // Which blocks are in use.

    fn count_free(&mut self) -> Result<(), Error> {
        let slot = self.load(BITMAP)?;
        let bits = &self.slots[slot].data[..];
        let is_free = |block: &u32| bits[*block as usize / 8] >> (block % 8) & 1 == 0;
        self.free = (DATA..self.blocks).filter(is_free).count() as u32;
        Ok(())
    }

    /// A block of zeros.
    fn allocate(&mut self) -> Result<u32, Error> {
        let blocks = self.blocks;
        let bits = self.change(BITMAP)?;
        let is_free = |block: &u32| bits[*block as usize / 8] >> (block % 8) & 1 == 0;
        // The caller has made sure that there is one.
        let Some(block) = (DATA..blocks).find(is_free) else {
            return Err(self.fail());
        };
        bits[block as usize / 8] |= 1 << (block % 8);
        self.free -= 1;
        self.fresh(block)?;
        Ok(block)
    }

    fn release(&mut self, block: u32) -> Result<(), Error> {
        let bits = self.change(BITMAP)?;
        let (byte, bit) = (block as usize / 8, 1 << (block % 8));
        if bits[byte] & bit == 0 {
            return Err(self.fail());
        }
        bits[byte] &= !bit;
        self.free += 1;
        // Nobody needs its contents any more.
        if let Some(slot) = self.find(block) {
            if self.slots[slot].state == State::Changed {
                self.changed -= 1;
            }
            self.slots[slot].state = State::Empty;
        }
        Ok(())
    }

    fn is_data(&self, block: u32) -> bool {
        (DATA..self.blocks).contains(&block)
    }
}

fn super_block(blocks: u32) -> Block {
    let mut block = [0; BLOCK];
    block[..8].copy_from_slice(&SUPER_MAGIC);
    block[8..12].copy_from_slice(&1_u32.to_le_bytes());
    block[12..16].copy_from_slice(&blocks.to_le_bytes());
    let digest = sha256::digest(&block[..16]);
    block[16..48].copy_from_slice(&digest);
    block
}
