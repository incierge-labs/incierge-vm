// SPDX-License-Identifier: Apache-2.0
//! How changes become permanent all at once.
//!
//! 1. A list of the blocks that have changed and their new contents are written to the
//!    journal, and flushed.
//! 2. A commit record is written, and flushed. It has the number of the sync and the digest
//!    of everything from step 1. From here on, the changes have happened.
//! 3. The blocks are written to where they belong, and flushed.
//! 4. The commit record is marked as completed, and flushed. Only then is the journal used
//!    for the next sync.
//!
//! After a crash in step 1 or 2, the record is not there, or it is that of an earlier sync,
//! which is completed, and does not match what the journal has. After one in step 3, it
//! matches, and step 3 is done again, however often that takes. If the record is not
//! completed and does not match, the journal is damaged. Then nobody knows which blocks are
//! old and which are new, and the disk is not used. The same goes for a record that is not
//! recognized, or not there at all: a format commits its tables before the disk counts as
//! finished, so there always was one.
//!
//! The list also has the digest of the commit record before it. So each record depends on
//! everything that was ever synced, and two copies of a disk that have been changed in
//! different ways never have the same one again.

use super::{BITMAP, Block, BlockDevice, DiskError, Fs, JOURNAL, MAX_CHANGES, MountError, State};
use crate::abi::Error;
use crate::sha256::Sha256;

const LIST_MAGIC: [u8; 8] = *b"IVMLIST\x01";
const COMMIT_MAGIC: [u8; 8] = *b"IVMDONE\x01";
/// The first block of the journal. All up to [`COMMIT`] are written before that one is.
pub const LIST: u32 = JOURNAL;
/// Where the list has the digest of the last commit record: after the targets.
const PREVIOUS: usize = 24 + 4 * MAX_CHANGES;
const IMAGES: u32 = JOURNAL + 1;
/// Where the commit record says that it is completed. It is in the same sector as the rest,
/// so that a disk never keeps only one of them.
pub(super) const COMPLETED: usize = 48;
/// The block of the commit record, which each sync makes a different one.
pub const COMMIT: u32 = IMAGES + MAX_CHANGES as u32;

fn word(block: &Block, at: usize) -> u64 {
    let bytes = block[at..].first_chunk();
    u64::from_le_bytes(*bytes.expect("inside of the block"))
}

fn target(list: &Block, n: usize) -> u32 {
    let bytes = list[24 + 4 * n..].first_chunk();
    u32::from_le_bytes(*bytes.expect("inside of the block"))
}

impl<D: BlockDevice> Fs<'_, D> {
    /// Make everything that has happened so far permanent.
    pub fn sync(&mut self) -> Result<(), Error> {
        if self.has_failed {
            return Err(Error::Io);
        }
        if self.changed == 0 {
            // That nothing is missing is only true for the disk that everything was written
            // to. Whether it still is that one shows when it is asked for something.
            let flushed = self.disk.flush();
            return self.note(flushed);
        }
        // The number is from the disk. Without another one after it, this is the last sync
        // that the next mount would accept, so it does not even begin.
        let Some(next) = self.sequence.checked_add(1) else {
            return Err(self.fail());
        };
        let done = self.write_changes();
        self.history = self.note(done)?;
        for slot in self.slots.iter_mut().filter(|s| s.state == State::Changed) {
            slot.state = State::Clean;
        }
        self.changed = 0;
        self.committed = self.sequence;
        self.sequence = next;
        Ok(())
    }

    /// Before an effect, or the end: nothing that has happened so far may get lost. If nothing
    /// has changed since the last sync, a host that does nothing for this machine any more is no
    /// reason to fail. It refuses the effect as well, and says why. For everything else, the
    /// disk has failed all the same.
    pub fn settle(&mut self) -> Result<(), Error> {
        if self.has_failed || self.changed != 0 {
            return self.sync();
        }
        match self.disk.flush() {
            Err(_) if self.disk.is_fenced() => Ok(()),
            flushed => self.note(flushed),
        }
    }

    /// Returns the digest in the commit record.
    fn write_changes(&mut self) -> Result<[u8; 32], DiskError> {
        let changed = || self.slots.iter().filter(|s| s.state == State::Changed);
        let mut list = [0; _];
        list[..8].copy_from_slice(&LIST_MAGIC);
        list[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        list[16..24].copy_from_slice(&(self.changed as u64).to_le_bytes());
        let targets = list[24..PREVIOUS].as_chunks_mut().0;
        for (target, slot) in targets.iter_mut().zip(changed()) {
            *target = slot.block.to_le_bytes();
        }
        list[PREVIOUS..PREVIOUS + 32].copy_from_slice(&self.history);
        let mut digest = Sha256::new();
        digest.update(&list);
        self.disk.write(LIST, &list)?;
        for (at, slot) in (IMAGES..COMMIT).zip(changed()) {
            digest.update(&slot.data);
            self.disk.write(at, &slot.data)?;
        }
        self.disk.flush()?;

        let digest = digest.finish();
        let mut commit = [0; _];
        commit[..8].copy_from_slice(&COMMIT_MAGIC);
        commit[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        commit[16..48].copy_from_slice(&digest);
        self.disk.write(COMMIT, &commit)?;
        self.disk.flush()?;

        for slot in changed() {
            self.disk.write(slot.block, &slot.data)?;
        }
        self.disk.flush()?;
        self.complete(&mut commit)?;
        Ok(digest)
    }

    /// Everything is where it belongs, and flushed, so the journal can be used again.
    fn complete(&mut self, commit: &mut Block) -> Result<(), DiskError> {
        commit[COMPLETED] = 1;
        self.disk.write(COMMIT, commit)?;
        self.disk.flush()
    }

    /// Complete the last sync, if it has got to its commit record. As with
    /// [`Self::recognize`], its blocks are not on the stack any more during what follows.
    #[inline(never)]
    pub(super) fn recover(&mut self) -> Result<(), MountError> {
        let mut list = [0; _];
        let mut block = [0; _];
        self.disk.read(LIST, &mut list)?;
        self.disk.read(COMMIT, &mut block)?;
        let sequence_of = |block: &Block, magic| {
            let is_one = block[..8] == magic;
            is_one.then(|| word(block, 8))
        };
        let commit = sequence_of(&block, COMMIT_MAGIC);
        let listed = sequence_of(&list, LIST_MAGIC);
        // The record is in one sector, so an interrupted write never leaves a part of it, and
        // each disk that is finished has had one. Without it, nobody knows whether its sync
        // was completed. The first sync has the number one, so no record has zero.
        let Some(committed) = commit.filter(|&number| number > 0) else {
            return Err(MountError::Corrupt);
        };
        self.committed = committed;
        // Whatever is left of a sync that did not happen must not look like the next one.
        let last = self.committed.max(listed.unwrap_or(0));
        self.sequence = last.checked_add(1).ok_or(MountError::Corrupt)?;
        let expected: [u8; 32] = *block[16..].first_chunk().expect("inside of the block");
        self.history = expected;
        // Nothing is missing if the journal does not have a completed sync any more. That of
        // another one is still needed.
        let is_completed = match block[COMPLETED] {
            0 => false,
            1 => true,
            // No sync has written this.
            _ => return Err(MountError::Corrupt),
        };
        let without_journal = match is_completed {
            true => Ok(()),
            false => Err(MountError::Corrupt),
        };
        if commit != listed {
            return without_journal;
        }
        let count = word(&list, 16);
        // No sync has written this, as one without changes writes nothing at all. The one that
        // was committed may be only half done, and nobody knows any more what is missing.
        if !(1..=MAX_CHANGES as u64).contains(&count) {
            return Err(MountError::Corrupt);
        }
        let count = count as usize;
        let mut digest = Sha256::new();
        digest.update(&list);
        // They stay in memory until they are where they belong. If they were read again, they
        // could be others by then. There is a slot for each, and none is in use yet.
        for (at, slot) in (IMAGES..COMMIT).zip(self.slots.iter_mut()).take(count) {
            self.disk.read(at, &mut slot.data)?;
            digest.update(&slot.data);
        }
        if digest.finish() != expected {
            return without_journal;
        }
        // All of them, before the first one is written to.
        let is_home = |n| (BITMAP..self.blocks).contains(&target(&list, n));
        // A sync has one image of each block. Of two, nobody knows which one is right.
        let is_first = |n| (0..n).all(|before| target(&list, before) != target(&list, n));
        if !(0..count).all(|n| is_home(n) && is_first(n)) {
            return Err(MountError::Corrupt);
        }
        for (n, slot) in self.slots.iter().enumerate().take(count) {
            self.disk.write(target(&list, n), &slot.data)?;
        }
        self.disk.flush()?;
        if !is_completed {
            self.complete(&mut block)?;
        }
        Ok(())
    }

    pub(super) fn clear_journal(&mut self) -> Result<(), DiskError> {
        self.disk.write(LIST, &[0; _])?;
        self.disk.write(COMMIT, &[0; _])?;
        self.disk.flush()
    }
}
