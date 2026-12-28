// SPDX-License-Identifier: Apache-2.0
//! Memory of processes, and programs in it.

use super::process::{MAX_DESCRIPTORS, Path, Process, State, Used, owner};
use super::record::{Event, Record};
use super::{Kernel, MAX_PROCESSES, digest};
use crate::abi::{self, Error, MAX_ARGS, PAGE, Quota, prot};
use crate::elf::HEAD;
use crate::frames::{FRAME, Frames};
use crate::hal::{Context, PlatformHal, Protection, SpaceError};
use crate::sha256::Sha256;

const PAGE_BYTES: u64 = PAGE as u64;

pub(super) struct Launch<'p> {
    pub path: &'p [u8],
    pub args: &'p [u8],
    pub workspace: Path,
    pub rights: u64,
    pub quota: Quota,
    /// Open files. `None` stands for the console.
    pub input: Option<u16>,
    pub output: Option<u16>,
}

/// Take a frame for a process, unless it has as many as it may.
fn take<H: PlatformHal>(frames: &mut Frames, process: &mut Process<H>, slot: usize) -> Option<u64> {
    if process.memory_left() < FRAME {
        return None;
    }
    let frame = frames.allocate(owner(slot))?;
    process.used.memory_bytes += FRAME;
    process.peak_memory_bytes = process.peak_memory_bytes.max(process.used.memory_bytes);
    Some(frame)
}

impl<H: PlatformHal> Kernel<'_, H> {
    /// Why there was no frame.
    fn shortage(&self, slot: usize) -> Error {
        if self.processes[slot].memory_left() < FRAME {
            Error::Quota
        } else {
            Error::NoMemory
        }
    }

    /// Give a process a page with the start of `contents`, and zeros after that.
    fn add_page(
        &mut self,
        slot: usize,
        address: u64,
        protection: Protection,
        contents: &[u8],
    ) -> Result<(), Error> {
        let process = &mut self.processes[slot];
        let frame = take(&mut self.frames, process, slot);
        let frame = frame.ok_or_else(|| self.shortage(slot))?;
        let page = self.hal.frame_mut(frame);
        page[..contents.len()].copy_from_slice(contents);
        page[contents.len()..].fill(0);
        let process = &mut self.processes[slot];
        let space = process.space.ok_or(Error::Invalid)?;
        let frames = &mut self.frames;
        // Seen before the frame is returned, which makes room in the quota again.
        let mut shortage = Error::NoMemory;
        let mapped = self.hal.map(space, address, frame, protection, &mut || {
            if process.memory_left() < FRAME {
                shortage = Error::Quota;
            }
            take(frames, process, slot)
        });
        match mapped {
            Ok(()) => Ok(()),
            Err(error) => {
                self.return_frame(slot, frame);
                // Some tables may be there already.
                self.return_tables(slot, address, FRAME);
                Err(match error {
                    SpaceError::NoMemory => shortage,
                    SpaceError::Taken => Error::Exists,
                })
            }
        }
    }

    fn return_frame(&mut self, slot: usize, frame: u64) {
        self.hal.reclaim(frame);
        if self.frames.release(owner(slot), frame).is_ok() {
            self.processes[slot].used.memory_bytes -= FRAME;
        }
    }

    /// Return the frames of the page tables that nothing but these addresses has needed.
    fn return_tables(&mut self, slot: usize, address: u64, len: u64) {
        let process = &mut self.processes[slot];
        let Some(space) = process.space else {
            return;
        };
        let frames = &mut self.frames;
        // Tables are never sealed, so there is nothing to reclaim.
        self.hal.release_tables(space, address, len, &mut |table| {
            if frames.release(owner(slot), table).is_ok() {
                process.used.memory_bytes -= FRAME;
            }
        });
    }

    // What processes point to. The kernel never uses their addresses: it looks up the frame
    // and what they can do with it themselves.

    fn part(&mut self, slot: usize, address: u64, is_write: bool) -> Result<(u64, usize), Error> {
        if address >= abi::USER_END {
            return Err(Error::BadAddress);
        }
        let space = self.processes[slot].space.ok_or(Error::BadAddress)?;
        match self.hal.translate(space, address) {
            Some((_, Protection::Read | Protection::Execute)) if is_write => Err(Error::BadAddress),
            Some((frame, _)) => Ok((frame, (address % PAGE_BYTES) as usize)),
            None => Err(Error::BadAddress),
        }
    }

    pub(super) fn copy_in(
        &mut self,
        slot: usize,
        address: u64,
        into: &mut [u8],
    ) -> Result<(), Error> {
        let mut done = 0;
        while done < into.len() {
            let at = address.checked_add(done as u64).ok_or(Error::BadAddress)?;
            let (frame, start) = self.part(slot, at, false)?;
            let len = (into.len() - done).min(PAGE - start);
            let page = self.hal.frame(frame);
            into[done..done + len].copy_from_slice(&page[start..start + len]);
            done += len;
        }
        Ok(())
    }

    pub(super) fn copy_out(&mut self, slot: usize, address: u64, from: &[u8]) -> Result<(), Error> {
        self.check_writable(slot, address, from.len())?;
        let mut done = 0;
        while done < from.len() {
            let (frame, start) = self.part(slot, address + done as u64, true)?;
            let len = (from.len() - done).min(PAGE - start);
            let page = self.hal.frame_mut(frame);
            page[start..start + len].copy_from_slice(&from[done..done + len]);
            done += len;
        }
        Ok(())
    }

    /// Fails unless the process itself could write there, so that nothing has happened yet
    /// if it could not.
    pub(super) fn check_writable(
        &mut self,
        slot: usize,
        address: u64,
        len: usize,
    ) -> Result<(), Error> {
        if len == 0 {
            return Ok(());
        }
        let last = address
            .checked_add(len as u64 - 1)
            .ok_or(Error::BadAddress)?;
        if last >= abi::USER_END {
            return Err(Error::BadAddress);
        }
        for page in address / PAGE_BYTES..=last / PAGE_BYTES {
            self.part(slot, page * PAGE_BYTES, true)?;
        }
        Ok(())
    }

    pub(super) fn map_memory(&mut self, slot: usize, len: u64, wanted: u64) -> Result<u64, Error> {
        let protection = protection_of(wanted)?;
        let pages = len.div_ceil(PAGE_BYTES);
        if pages == 0 {
            return Err(Error::Invalid);
        }
        // So nobody waits for a large request that cannot succeed.
        if pages > self.processes[slot].memory_left() / PAGE_BYTES {
            return Err(Error::Quota);
        }
        let start = self.processes[slot].next_map;
        // One page in between is never mapped.
        let end = start + (pages + 1) * PAGE_BYTES;
        if end > abi::MAP_END {
            return Err(Error::NoMemory);
        }
        for page in 0..pages {
            let added = self.add_page(slot, start + page * PAGE_BYTES, protection, &[]);
            if let Err(error) = added {
                self.unmap_memory(slot, start, page * PAGE_BYTES)?;
                return Err(error);
            }
        }
        self.processes[slot].next_map = end;
        Ok(start)
    }

    /// Checks that all of it is there, and that the process has asked for it.
    fn check_mapped(&mut self, slot: usize, address: u64, len: u64) -> Result<(), Error> {
        let end = address.checked_add(len).ok_or(Error::Invalid)?;
        if !address.is_multiple_of(PAGE_BYTES)
            || !len.is_multiple_of(PAGE_BYTES)
            || address < abi::MAP_START
            || end > self.processes[slot].next_map.max(abi::MAP_START)
        {
            return Err(Error::Invalid);
        }
        for page in (address..end).step_by(PAGE) {
            self.part(slot, page, false)?;
        }
        Ok(())
    }

    pub(super) fn unmap_memory(
        &mut self,
        slot: usize,
        address: u64,
        len: u64,
    ) -> Result<(), Error> {
        if len == 0 {
            return Ok(());
        }
        let space = self.processes[slot].space.ok_or(Error::Invalid)?;
        for page in (address..address + len).step_by(PAGE) {
            if let Some(frame) = self.hal.unmap(space, page) {
                self.return_frame(slot, frame);
            }
        }
        self.return_tables(slot, address, len);
        Ok(())
    }

    pub(super) fn unmap_checked(&mut self, slot: usize, at: u64, len: u64) -> Result<(), Error> {
        self.check_mapped(slot, at, len)?;
        self.unmap_memory(slot, at, len)
    }

    pub(super) fn protect_memory(
        &mut self,
        slot: usize,
        address: u64,
        len: u64,
        wanted: u64,
    ) -> Result<(), Error> {
        let protection = protection_of(wanted)?;
        self.check_mapped(slot, address, len)?;
        let space = self.processes[slot].space.ok_or(Error::Invalid)?;
        for page in (address..address + len).step_by(PAGE) {
            // Those before it have changed, but nobody is told that all of them have.
            if !self.hal.protect(space, page, protection) {
                return Err(Error::BadAddress);
            }
        }
        Ok(())
    }

    // Programs.

    /// Start a process. If anything fails, there is none, and nobody has lost anything.
    pub(super) fn launch(
        &mut self,
        parent: Option<usize>,
        launch: Launch<'_>,
    ) -> Result<u32, Error> {
        // Those of the first process are from the host, and nobody has looked at them yet.
        if launch.args.len() > MAX_ARGS {
            return Err(Error::TooLong);
        }
        if launch.quota.cpu_ns == 0 {
            return Err(Error::Quota);
        }
        let is_free = |p: &Process<H>| matches!(p.state, State::None);
        let slot = self.processes.iter().position(is_free);
        let slot = slot.ok_or(Error::TooMany)?;
        debug_assert!(slot < MAX_PROCESSES);
        let mut process = Process::NONE;
        process.workspace = launch.workspace;
        process.rights = launch.rights;
        process.limit = launch.quota;
        process.next_map = abi::MAP_START;
        process.used = Used::default();
        process.args = digest(launch.args);
        self.processes[slot] = process;

        let loaded = self.load(slot, parent, &launch);
        let loaded = loaded.and_then(|()| self.check_time(parent, launch.quota.cpu_ns));
        let Err(error) = loaded else {
            return self.commit(slot, parent, &launch);
        };
        self.discard(slot);
        Err(error)
    }

    /// To load a program has taken some of the time of the parent, which needs to have more
    /// left than it gives away.
    fn check_time(&mut self, parent: Option<usize>, wanted: u64) -> Result<(), Error> {
        let Some(parent) = parent else {
            return Ok(());
        };
        self.charge(parent);
        if wanted >= self.processes[parent].cpu_left() {
            return Err(Error::Quota);
        }
        Ok(())
    }

    /// Everything is in memory. Now it becomes a process.
    fn commit(
        &mut self,
        slot: usize,
        parent: Option<usize>,
        launch: &Launch<'_>,
    ) -> Result<u32, Error> {
        let id = self.next_id;
        let parent_id = parent.map_or(0, |p| self.processes[p].id);
        let record = Record {
            process: id,
            parent: parent_id,
            program: self.processes[slot].program,
            args: self.processes[slot].args,
            event: Event::Started,
        };
        let Some(next) = id.checked_add(1) else {
            self.discard(slot);
            return Err(Error::TooMany);
        };
        // Its end has to be logged, too.
        if self.check_log(2).is_err() || !self.hal.log(&record.encode()) {
            self.discard(slot);
            return Err(Error::NoEvidence);
        }
        self.next_id = next;
        let mut descriptors = [None; MAX_DESCRIPTORS];
        descriptors[0] = Some(self.share(launch.input));
        descriptors[1] = Some(self.share(launch.output));
        let process = &mut self.processes[slot];
        process.descriptors = descriptors;
        (process.id, process.parent) = (id, parent_id);
        process.state = State::Ready;
        if let Some(parent) = parent {
            let reserved = &mut self.processes[parent].reserved;
            reserved.cpu_ns += launch.quota.cpu_ns;
            reserved.memory_bytes += launch.quota.memory_bytes;
            reserved.storage_bytes += launch.quota.storage_bytes;
            reserved.processes += 1 + launch.quota.processes;
        }
        Ok(id)
    }

    fn discard(&mut self, slot: usize) {
        if let Some(space) = self.processes[slot].space {
            self.hal.retire(space);
        }
        let hal = &mut self.hal;
        self.frames
            .release_all(owner(slot), |frame| hal.reclaim(frame));
        self.forget(slot);
    }

    fn load(
        &mut self,
        slot: usize,
        parent: Option<usize>,
        launch: &Launch<'_>,
    ) -> Result<(), Error> {
        // Who starts a program must be able to read it.
        let source = self.program(parent, launch.path)?;
        let len = self.source_len(&source)?;
        let mut page = [0; PAGE];
        let mut hash = Sha256::new();
        for at in (0..len).step_by(PAGE) {
            let read = self.read_source(&source, at, &mut page)?;
            hash.update(&page[..read]);
        }
        self.processes[slot].program = hash.finish();

        let read = self.read_source(&source, 0, &mut page)?;
        let program = match H::executable(&page[..read.min(HEAD)], len) {
            Ok(program) => program,
            Err(why) => {
                self.say(format_args!("os: not executable: {}", why.0));
                return Err(Error::NotExecutable);
            }
        };

        let process = &mut self.processes[slot];
        let frames = &mut self.frames;
        let space = self
            .hal
            .create_space(owner(slot), &mut || take(frames, process, slot));
        self.processes[slot].space = Some(space.ok_or_else(|| self.shortage(slot))?);

        for segment in program.segments() {
            let first = segment.address / PAGE_BYTES;
            let last = (segment.address + segment.len - 1) / PAGE_BYTES;
            // Fails early for segments that can never fit.
            if last - first >= self.processes[slot].memory_left() / PAGE_BYTES {
                return Err(self.shortage_of(slot, last - first + 1));
            }
            for number in first..=last {
                let address = number * PAGE_BYTES;
                page.fill(0);
                // The part of the file that belongs on this page.
                let start = address.max(segment.address);
                let end = (address + PAGE_BYTES).min(segment.address + segment.file_len);
                if start < end {
                    let into = &mut page[(start - address) as usize..(end - address) as usize];
                    let offset = segment.offset + (start - segment.address);
                    let wanted = into.len();
                    if self.read_source(&source, offset, into)? != wanted {
                        return Err(Error::Io);
                    }
                }
                let added = self.add_page(slot, address, segment.protection, &page);
                added.map_err(|error| match error {
                    // Two segments want the same page.
                    Error::Exists => Error::NotExecutable,
                    error => error,
                })?;
            }
        }
        let bottom = abi::STACK_TOP - abi::STACK_SIZE as u64;
        for address in (bottom..abi::STACK_TOP).step_by(PAGE) {
            self.add_page(slot, address, Protection::Write, &[])?;
        }
        self.add_page(slot, abi::ARGS, Protection::Read, launch.args)?;
        let args = [abi::ARGS, launch.args.len() as u64];
        self.processes[slot].context = Context::new(program.entry, abi::STACK_TOP, args);
        Ok(())
    }

    fn shortage_of(&self, slot: usize, pages: u64) -> Error {
        if pages > self.processes[slot].memory_left() / PAGE_BYTES {
            Error::Quota
        } else {
            Error::NoMemory
        }
    }
}

fn protection_of(wanted: u64) -> Result<Protection, Error> {
    match wanted {
        prot::READ => Ok(Protection::Read),
        prot::READ_WRITE => Ok(Protection::Write),
        // Code only comes from executables.
        _ => Err(Error::Denied),
    }
}
