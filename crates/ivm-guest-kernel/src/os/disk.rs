// SPDX-License-Identifier: Apache-2.0
//! The disk of the host, for the file system.

use ivm_guest_core::disk::{INFO_LEN, PER_BLOCK, usable_blocks};
use ivm_guest_core::fs::{Block, BlockDevice, COMMIT, DiskError, LIST, MAX_CHANGES};
use ivm_guest_core::hal::{Answer, Request};
use ivm_guest_core::sha256;

use crate::generation::Page;
use crate::host;

const DISK: u8 = 1;
const READ: u8 = 1;
const WRITE: u8 = 2;
const FLUSH: u8 = 3;
const INFO: u8 = 4;
const INVOKE: u8 = 2;
/// Of a reply.
const HEADER: usize = 32;

/// If the machine is restored or copied, the disk has to be connected again. Then it may be
/// another copy, that does not belong to what is in memory. That shows in the record of the
/// last sync, which depends on everything that was ever synced, in what was read from the
/// journal or written to it since then, in all blocks that were written to where they belong
/// since then, and in the last block that was written. Before there is any such record, it
/// shows in the first block, which says if there are files at all. A blank disk of another
/// size has the same blocks, so the size has to be the same as well, always.
#[derive(Clone)]
pub struct HostDisk {
    page: Page,
    blocks: u32,
    /// Blocks, and the digests of what they have to contain.
    last_write: Option<(u32, [u8; 32])>,
    /// Of the first block.
    first: Option<[u8; 32]>,
    commit: Option<[u8; 32]>,
    /// Of the blocks of the journal that were used since the last sync, from [`LIST`] on.
    journal: [Option<[u8; 32]>; (COMMIT - LIST) as usize],
    home: Home,
    has_failed: bool,
    /// See [`BlockDevice::is_fenced`].
    is_fenced: bool,
}

/// The blocks behind the journal that were written since the last commit record, in their
/// order. There is only one digest for all of them, as this is copied on a small stack.
#[derive(Clone)]
struct Home {
    blocks: [u32; MAX_CHANGES],
    count: usize,
    digest: [u8; 32],
}

impl Home {
    const NONE: Self = Self {
        blocks: [0; MAX_CHANGES],
        count: 0,
        digest: [0; 32],
    };

    /// `None` if there are more than any sync writes.
    fn add(&mut self, block: u32, digest: &[u8; 32]) -> Option<()> {
        *self.blocks.get_mut(self.count)? = block;
        self.count += 1;
        self.digest = chain(&self.digest, digest);
        Some(())
    }
}

fn chain(before: &[u8; 32], next: &[u8; 32]) -> [u8; 32] {
    sha256::digest([*before, *next].as_flattened())
}

fn request(function: u8, body: &[u8]) -> Request<'_> {
    Request {
        device: DISK,
        function,
        operation: INVOKE,
        class: u8::from(function == WRITE || function == FLUSH),
        capability: b"io.disk",
        body,
    }
}

fn sector(block: u32) -> [u8; 8] {
    (u64::from(block) * u64::from(PER_BLOCK)).to_le_bytes()
}

impl HostDisk {
    /// `None` if there is no disk that can be used.
    pub fn attach(page: Page) -> Option<Self> {
        if !host::attach(page, &request(INFO, &[])) {
            return None;
        }
        Some(Self {
            page,
            blocks: Self::capacity(page)?,
            last_write: None,
            first: None,
            commit: None,
            journal: [None; _],
            home: Home::NONE,
            has_failed: false,
            is_fenced: false,
        })
    }

    /// How many blocks the disk has that is connected now. `None` if it cannot be used.
    fn capacity(page: Page) -> Option<u32> {
        let mut reply = [0; HEADER + 64];
        match host::call(page, &request(INFO, &[]), &[], &mut reply) {
            Answer::Done(INFO_LEN) => usable_blocks(reply[HEADER..].first_chunk()?),
            _ => None,
        }
    }

    /// Somebody has found out, with a clone of this, that nothing was ever finished on the
    /// disk. If it is replaced by one of which that is not true, that one is not used.
    pub fn expect_blank(&mut self) {
        self.first = Some(sha256::digest(&[0; 4096]));
    }

    /// This is what `block` has now.
    fn note(&mut self, block: u32, digest: [u8; 32]) {
        if block == 0 {
            self.first = Some(digest);
        } else if block == COMMIT {
            self.commit = Some(digest);
        } else if (LIST..COMMIT).contains(&block) {
            self.journal[(block - LIST) as usize] = Some(digest);
        }
    }

    /// Returns the length of the answer.
    fn ask(
        &mut self,
        function: u8,
        body: &[u8],
        data: &[u8],
        reply: &mut [u8],
    ) -> Result<usize, DiskError> {
        self.is_fenced = false;
        if self.has_failed {
            return Err(DiskError);
        }
        let request = request(function, body);
        let mut answer = host::call(self.page, &request, &[data], reply);
        if host::is_new_machine(answer) && self.reconnect() {
            answer = host::call(self.page, &request, &[data], reply);
        }
        match answer {
            Answer::Done(len) => Ok(len),
            _ => {
                // Nothing was done then, so what is known about the disk is still true. If the
                // host does something for this machine again, all of it is checked first.
                self.is_fenced = matches!(answer, Answer::Refused(host::STALE_EPOCH, _))
                    && host::is_fenced(self.page, &request);
                self.has_failed = !self.is_fenced;
                Err(DiskError)
            }
        }
    }

    /// Returns whether it is still the disk that it was. This can happen in the deepest call of
    /// the file system, so nothing of it may take up room in calls that do not need it.
    #[inline(never)]
    fn reconnect(&mut self) -> bool {
        if !host::attach(self.page, &request(INFO, &[])) {
            return false;
        }
        // Everything that is known about its blocks can also be true for one of another size,
        // or for one that cannot be written to any more.
        if Self::capacity(self.page) != Some(self.blocks) {
            return false;
        }
        let known = |(block, digest): (u32, Option<[u8; 32]>)| Some((block, digest?));
        let journal = (LIST..).zip(self.journal).filter_map(known);
        let first = self.first.map(|digest| (0, digest));
        let commit = self.commit.map(|digest| (COMMIT, digest));
        let one_each = first.into_iter().chain(commit).chain(self.last_write);
        let mut all = one_each.chain(journal);
        if !all.all(|(block, digest)| self.digest_of(block) == Some(digest)) {
            return false;
        }
        // The record is the same as soon as it is written, and what comes after it may still
        // be missing.
        let blocks = &self.home.blocks[..self.home.count];
        let found = blocks.iter().try_fold([0; 32], |before, &block| {
            Some(chain(&before, &self.digest_of(block)?))
        });
        found == Some(self.home.digest)
    }

    /// The room for a block is only taken once, and is free again before the next one is read,
    /// however many places call this.
    #[inline(never)]
    fn digest_of(&self, block: u32) -> Option<[u8; 32]> {
        let mut reply = [0; HEADER + 4096];
        let body = read_body(block);
        let said = host::call(self.page, &request(READ, &body), &[], &mut reply);
        (said == Answer::Done(4096)).then(|| sha256::digest(&reply[HEADER..]))
    }
}

fn read_body(block: u32) -> [u8; 12] {
    let mut body = [0; 12];
    body[..8].copy_from_slice(&sector(block));
    body[8..].copy_from_slice(&PER_BLOCK.to_le_bytes());
    body
}

impl BlockDevice for HostDisk {
    fn blocks(&self) -> u32 {
        self.blocks
    }

    fn read(&mut self, block: u32, into: &mut Block) -> Result<(), DiskError> {
        let mut reply = [0; HEADER + 4096];
        if self.ask(READ, &read_body(block), &[], &mut reply)? != 4096 {
            return Err(DiskError);
        }
        into.copy_from_slice(&reply[HEADER..]);
        if block <= COMMIT {
            self.note(block, sha256::digest(into));
        }
        Ok(())
    }

    fn write(&mut self, block: u32, from: &Block) -> Result<(), DiskError> {
        self.ask(WRITE, &sector(block), from, &mut [0; HEADER + 256])?;
        let digest = sha256::digest(from);
        self.last_write = Some((block, digest));
        self.note(block, digest);
        if block == COMMIT {
            // Everything before it was flushed.
            self.journal = [None; _];
            self.home = Home::NONE;
        } else if block > COMMIT && self.home.add(block, &digest).is_none() {
            self.has_failed = true;
            return Err(DiskError);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DiskError> {
        self.ask(FLUSH, &[], &[], &mut [0; HEADER + 256])?;
        Ok(())
    }

    fn is_fenced(&self) -> bool {
        self.is_fenced
    }
}
