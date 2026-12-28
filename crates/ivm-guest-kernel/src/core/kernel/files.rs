// SPDX-License-Identifier: Apache-2.0
//! Descriptors, and what a process can reach in the file system.
//!
//! A process can use the files in its workspace, with the rights that it has, and read the
//! sealed ones. A descriptor that it was started with stands for something that its parent
//! could use, wherever that is.

use super::process::Path;
use super::{Kernel, MAX_FILES};
use crate::abi::{self, ENTRY_LEN, Error, PAGE, Stat, open, rights};
use crate::fs::{Fs, Kind, MAX_FILE, MAX_WRITES, Space};
use crate::hal::PlatformHal;

/// Something to read from.
#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    Sealed(&'a [u8]),
    Node(u32),
}

#[derive(Clone, Copy)]
enum Target<'a> {
    Console,
    File(Source<'a>),
    Directory(u32),
}

pub(super) struct OpenFile<'a> {
    target: Target<'a>,
    offset: u64,
    flags: u64,
    /// How many descriptors stand for it.
    users: u16,
}

const BLOCK_BYTES: u64 = PAGE as u64;

impl<'a, H: PlatformHal> Kernel<'a, H> {
    fn disk(&mut self) -> Result<&mut Fs<'a, H::Disk>, Error> {
        self.fs.as_mut().ok_or(Error::NoDevice)
    }

    /// A path of a process, which is in its workspace, or sealed if it only wants to look.
    fn permitted(&mut self, slot: usize, path: (u64, u64), right: u64) -> Result<Path, Error> {
        let path = self.path(slot, path)?;
        if path.is_sealed() {
            return if right == rights::READ {
                Ok(path)
            } else {
                Err(Error::Denied)
            };
        }
        let process = &self.processes[slot];
        if !process.has(right) || !process.workspace.contains(&path) {
            return Err(Error::Denied);
        }
        Ok(path)
    }

    pub(super) fn path(&mut self, slot: usize, (at, len): (u64, u64)) -> Result<Path, Error> {
        let mut bytes = [0; abi::MAX_PATH];
        let len = usize::try_from(len).map_err(|_| Error::TooLong)?;
        let path = bytes.get_mut(..len).ok_or(Error::TooLong)?;
        self.copy_in(slot, at, path)?;
        Path::new(path)
    }

    /// The directory for a child.
    pub(super) fn check_workspace(&mut self, slot: usize, path: &Path) -> Result<(), Error> {
        if !self.processes[slot].workspace.contains(path) {
            return Err(Error::Denied);
        }
        if self.fs.is_none() {
            return Ok(());
        }
        let fs = self.disk()?;
        let node = fs.lookup(path.as_bytes())?;
        match fs.stat(node)?.0 {
            Kind::Directory => Ok(()),
            Kind::File => Err(Error::NotDirectory),
        }
    }

    // Sources, which programs are also loaded from.

    /// The program at `path`, for the process `slot`, or for the kernel itself.
    pub(super) fn program(
        &mut self,
        slot: Option<usize>,
        path: &[u8],
    ) -> Result<Source<'a>, Error> {
        let path = Path::new(path)?;
        if path.is_sealed() {
            let file = self.archive.and_then(|a| a.sealed(path.as_bytes()));
            return Ok(Source::Sealed(file.ok_or(Error::NotFound)?.contents));
        }
        if let Some(slot) = slot {
            let process = &self.processes[slot];
            if !process.has(rights::READ) || !process.workspace.contains(&path) {
                return Err(Error::Denied);
            }
        }
        let fs = self.disk()?;
        let node = fs.lookup(path.as_bytes())?;
        match fs.stat(node)?.0 {
            Kind::File => Ok(Source::Node(node)),
            Kind::Directory => Err(Error::IsDirectory),
        }
    }

    pub(super) fn source_len(&mut self, source: &Source<'a>) -> Result<u64, Error> {
        match source {
            Source::Sealed(contents) => Ok(contents.len() as u64),
            Source::Node(node) => Ok(self.disk()?.stat(*node)?.1),
        }
    }

    /// Returns how much there was.
    pub(super) fn read_source(
        &mut self,
        source: &Source<'a>,
        offset: u64,
        into: &mut [u8],
    ) -> Result<usize, Error> {
        match source {
            Source::Sealed(contents) => {
                let rest = usize::try_from(offset)
                    .ok()
                    .and_then(|at| contents.get(at..));
                let rest = rest.unwrap_or(&[]);
                let len = rest.len().min(into.len());
                into[..len].copy_from_slice(&rest[..len]);
                Ok(len)
            }
            Source::Node(node) => self.disk()?.read(*node, offset, into),
        }
    }

    // Descriptors.

    fn open_index(&self, slot: usize, descriptor: u64) -> Result<usize, Error> {
        let descriptor = usize::try_from(descriptor).map_err(|_| Error::BadDescriptor)?;
        let table = &self.processes[slot].descriptors;
        let index = table.get(descriptor).copied().flatten();
        index.map(usize::from).ok_or(Error::BadDescriptor)
    }

    fn open_file(&mut self, slot: usize, descriptor: u64) -> Result<&mut OpenFile<'a>, Error> {
        let index = self.open_index(slot, descriptor)?;
        self.files[index].as_mut().ok_or(Error::BadDescriptor)
    }

    /// What a child gets if its parent wants it to have `descriptor`.
    pub(super) fn inherit(&self, slot: usize, descriptor: u64) -> Result<Option<u16>, Error> {
        if descriptor == abi::CONSOLE {
            return Ok(None);
        }
        Ok(Some(self.open_index(slot, descriptor)? as u16))
    }

    fn add_file(&mut self, file: OpenFile<'a>) -> Result<u16, Error> {
        let index = self.files.iter().position(Option::is_none);
        let index = index.ok_or(Error::TooMany)?;
        self.files[index] = Some(file);
        Ok(index as u16)
    }

    /// One more user of an open file, or of the console.
    pub(super) fn share(&mut self, file: Option<u16>) -> u16 {
        let index = match file {
            Some(index) => usize::from(index),
            // It needs no entry of its own for everybody.
            None => {
                let is_console = |f: &Option<OpenFile>| matches!(f, Some(f) if matches!(f.target, Target::Console));
                let found = self.files.iter().position(is_console);
                found.unwrap_or(MAX_FILES - 1)
            }
        };
        let console = OpenFile {
            target: Target::Console,
            offset: 0,
            flags: open::READ | open::WRITE,
            users: 0,
        };
        self.files[index].get_or_insert(console).users += 1;
        index as u16
    }

    pub(super) fn close(&mut self, slot: usize, descriptor: u64) -> Result<(), Error> {
        let index = self.open_index(slot, descriptor)?;
        self.processes[slot].descriptors[descriptor as usize] = None;
        let file = &mut self.files[index];
        if let Some(open) = file {
            open.users -= 1;
            // The console keeps its place, so that a new process can always have it.
            if open.users == 0 && !matches!(open.target, Target::Console) {
                *file = None;
            }
        }
        Ok(())
    }

    /// Whether a descriptor stands for something that can change on the disk.
    pub(super) fn is_on_disk(&self, slot: usize, descriptor: u64) -> bool {
        let index = self.open_index(slot, descriptor);
        let file = index.ok().and_then(|index| self.files[index].as_ref());
        file.is_some_and(|f| {
            matches!(
                f.target,
                Target::File(Source::Node(_)) | Target::Directory(_)
            )
        })
    }

    fn is_open(&self, node: u32) -> bool {
        self.files.iter().flatten().any(|f| match f.target {
            Target::File(Source::Node(other)) | Target::Directory(other) => other == node,
            _ => false,
        })
    }

    /// Fails if somebody has open what is at `path`, or there is nothing.
    fn check_unused(&mut self, path: &Path) -> Result<(), Error> {
        let node = self.disk()?.lookup(path.as_bytes())?;
        if self.is_open(node) {
            return Err(Error::Busy);
        }
        Ok(())
    }

    pub(super) fn open(&mut self, slot: usize, path: (u64, u64), flags: u64) -> Result<u64, Error> {
        let is_write = flags & open::WRITE != 0;
        let changes = flags & (open::CREATE | open::TRUNCATE | open::APPEND) != 0;
        if flags & !open::ALL != 0
            || flags & (open::READ | open::WRITE) == 0
            || (changes && !is_write)
        {
            return Err(Error::Invalid);
        }
        if flags & open::READ != 0 {
            self.permitted(slot, path, rights::READ)?;
        }
        let right = if is_write {
            rights::WRITE
        } else {
            rights::READ
        };
        let path = self.permitted(slot, path, right)?;
        let table = &self.processes[slot].descriptors;
        let descriptor = table.iter().position(Option::is_none);
        let descriptor = descriptor.ok_or(Error::TooMany)?;
        // One place is for the console, which may have it already.
        let used = self.files.iter().flatten().count();
        let is_console = |f: &OpenFile| matches!(f.target, Target::Console);
        let has_console = self.files.iter().flatten().any(is_console);
        if used + usize::from(!has_console) >= MAX_FILES {
            return Err(Error::TooMany);
        }
        let target = if path.is_sealed() {
            Target::File(self.program(Some(slot), path.as_bytes())?)
        } else {
            self.open_node(slot, &path, flags)?
        };
        let index = self.add_file(OpenFile {
            target,
            offset: 0,
            flags,
            users: 1,
        })?;
        self.processes[slot].descriptors[descriptor] = Some(index);
        Ok(descriptor as u64)
    }

    fn open_node(&mut self, slot: usize, path: &Path, flags: u64) -> Result<Target<'a>, Error> {
        let limit = self.block_limit(slot);
        let fs = self.disk()?;
        let node = match fs.lookup(path.as_bytes()) {
            Err(Error::NotFound) if flags & open::CREATE != 0 => {
                let (node, space) = fs.create(path.as_bytes(), Kind::File, limit)?;
                self.settle(slot, space);
                node
            }
            found => found?,
        };
        let fs = self.disk()?;
        match fs.stat(node)? {
            (Kind::Directory, _) if flags & open::WRITE != 0 => Err(Error::IsDirectory),
            (Kind::Directory, _) => Ok(Target::Directory(node)),
            (Kind::File, size) => {
                if flags & open::TRUNCATE != 0 && size > 0 {
                    let space = fs.truncate(node, 0)?;
                    self.settle(slot, space);
                }
                Ok(Target::File(Source::Node(node)))
            }
        }
    }

    /// How many blocks the process may still use.
    fn block_limit(&self, slot: usize) -> u64 {
        self.processes[slot].storage_left() / BLOCK_BYTES
    }

    fn settle(&mut self, slot: usize, space: Space) {
        let change =
            (i128::from(space.allocated) - i128::from(space.released)) * i128::from(BLOCK_BYTES);
        self.processes[slot].used.storage_bytes += change as i64;
    }

    /// The file to read from, for the kernel.
    pub(super) fn readable(&mut self, slot: usize, descriptor: u64) -> Result<Source<'a>, Error> {
        let file = self.open_file(slot, descriptor)?;
        match file.target {
            Target::File(source) if file.flags & open::READ != 0 => Ok(source),
            Target::Directory(_) => Err(Error::IsDirectory),
            _ => Err(Error::BadDescriptor),
        }
    }

    /// If a page cannot be read after others were, the result is what was read until then, and
    /// the next call gets the error.
    pub(super) fn read(&mut self, slot: usize, fd: u64, at: u64, len: u64) -> Result<u64, Error> {
        if matches!(self.open_file(slot, fd)?.target, Target::Console) {
            // Nobody types.
            return Ok(0);
        }
        let source = self.readable(slot, fd)?;
        // At most as much as a file can have.
        let len = len.min(MAX_FILE) as usize;
        self.check_writable(slot, at, len)?;
        let mut page = [0; PAGE];
        let mut done = 0;
        while done < len {
            let offset = self.open_file(slot, fd)?.offset;
            let wanted = (len - done).min(PAGE);
            let read = self.read_source(&source, offset, &mut page[..wanted]);
            let copied = read.and_then(|read| {
                self.copy_out(slot, at + done as u64, &page[..read])?;
                Ok(read)
            });
            match copied {
                Ok(0) => break,
                Ok(read) => {
                    self.open_file(slot, fd)?.offset += read as u64;
                    done += read;
                }
                Err(error) if done == 0 => return Err(error),
                Err(_) => break,
            }
        }
        Ok(done as u64)
    }

    /// Whatever the length, each page of the buffer is one operation of the file system. If
    /// one fails after others did not, the result is what was written until then.
    pub(super) fn write(&mut self, slot: usize, fd: u64, at: u64, len: u64) -> Result<u64, Error> {
        let len = len.min(MAX_FILE) as usize;
        let mut page = [0; PAGE];
        let mut done = 0;
        let is_on_disk = self.is_on_disk(slot, fd);
        while done < len {
            if done > 0 && is_on_disk && self.check_log(MAX_WRITES).is_err() {
                // The next call waits for room in the log.
                break;
            }
            let part = &mut page[..(len - done).min(PAGE)];
            let address = at.checked_add(done as u64).ok_or(Error::BadAddress)?;
            let copied = self.copy_in(slot, address, part);
            let written = copied.and_then(|()| self.write_part(slot, fd, part));
            match written {
                Ok(()) => done += part.len(),
                Err(error) if done == 0 => return Err(error),
                Err(_) => break,
            }
        }
        if len == 0 {
            // It still has to be a descriptor.
            self.open_file(slot, fd)?;
        }
        Ok(done as u64)
    }

    /// Fails unless something can be written to a descriptor.
    pub(super) fn check_target(&mut self, slot: usize, fd: u64) -> Result<(), Error> {
        let file = self.open_file(slot, fd)?;
        match file.target {
            Target::Console | Target::File(Source::Node(_)) if file.flags & open::WRITE != 0 => {
                Ok(())
            }
            _ => Err(Error::BadDescriptor),
        }
    }

    /// At most a page.
    pub(super) fn write_part(&mut self, slot: usize, fd: u64, part: &[u8]) -> Result<(), Error> {
        self.check_target(slot, fd)?;
        let file = self.open_file(slot, fd)?;
        let (target, flags, mut offset) = (file.target, file.flags, file.offset);
        match target {
            Target::Console => {
                self.hal.print(part);
                return Ok(());
            }
            Target::File(Source::Node(node)) => {
                let limit = self.block_limit(slot);
                let fs = self.disk()?;
                if flags & open::APPEND != 0 {
                    offset = fs.stat(node)?.1;
                }
                let space = fs.write(node, offset, part, limit)?;
                self.settle(slot, space);
            }
            _ => return Err(Error::BadDescriptor),
        }
        self.open_file(slot, fd)?.offset = offset + part.len() as u64;
        Ok(())
    }

    pub(super) fn seek(&mut self, slot: usize, fd: u64, offset: u64) -> Result<u64, Error> {
        let file = self.open_file(slot, fd)?;
        if matches!(file.target, Target::Console) {
            return Err(Error::Invalid);
        }
        if offset > MAX_FILE {
            return Err(Error::TooLong);
        }
        file.offset = offset;
        Ok(offset)
    }

    pub(super) fn fsync(&mut self, slot: usize, fd: u64) -> Result<u64, Error> {
        match self.open_file(slot, fd)?.target {
            Target::Console | Target::File(Source::Sealed(_)) => Err(Error::Invalid),
            _ => self.disk()?.sync().map(|()| 0),
        }
    }

    pub(super) fn truncate(&mut self, slot: usize, fd: u64, len: u64) -> Result<u64, Error> {
        let file = self.open_file(slot, fd)?;
        match file.target {
            Target::File(Source::Node(node)) if file.flags & open::WRITE != 0 => {
                let space = self.disk()?.truncate(node, len)?;
                self.settle(slot, space);
                Ok(0)
            }
            _ => Err(Error::BadDescriptor),
        }
    }

    pub(super) fn unlink(&mut self, slot: usize, path: (u64, u64)) -> Result<u64, Error> {
        let path = self.permitted(slot, path, rights::WRITE)?;
        self.check_unused(&path)?;
        // Somebody else may be confined to it.
        let is_workspace = |p: &super::Process<H>| p.is_alive() && path.contains(&p.workspace);
        if self.processes.iter().any(is_workspace) {
            return Err(Error::Busy);
        }
        let space = self.disk()?.unlink(path.as_bytes())?;
        self.settle(slot, space);
        Ok(0)
    }

    pub(super) fn mkdir(&mut self, slot: usize, path: (u64, u64)) -> Result<u64, Error> {
        let path = self.permitted(slot, path, rights::WRITE)?;
        let limit = self.block_limit(slot);
        let created = self.disk()?.create(path.as_bytes(), Kind::Directory, limit);
        self.settle(slot, created?.1);
        Ok(0)
    }

    pub(super) fn rename(
        &mut self,
        slot: usize,
        old: (u64, u64),
        new: (u64, u64),
    ) -> Result<u64, Error> {
        let old = self.permitted(slot, old, rights::WRITE)?;
        let new = self.permitted(slot, new, rights::WRITE)?;
        match self.check_unused(&new) {
            Ok(()) | Err(Error::NotFound) => {}
            Err(error) => return Err(error),
        }
        let limit = self.block_limit(slot);
        let space = self.disk()?.rename(old.as_bytes(), new.as_bytes(), limit)?;
        self.settle(slot, space);
        Ok(0)
    }

    pub(super) fn stat(&mut self, slot: usize, path: (u64, u64), into: u64) -> Result<u64, Error> {
        let path = self.permitted(slot, path, rights::READ)?;
        let stat = if path.is_sealed() {
            let source = self.program(Some(slot), path.as_bytes())?;
            Stat {
                kind: Kind::File as u64,
                size: self.source_len(&source)?,
                is_sealed: 1,
            }
        } else {
            let fs = self.disk()?;
            let node = fs.lookup(path.as_bytes())?;
            let (kind, size) = fs.stat(node)?;
            Stat {
                kind: kind as u64,
                size,
                is_sealed: 0,
            }
        };
        self.copy_out(slot, into, &stat.encode())?;
        Ok(0)
    }

    pub(super) fn read_directory(
        &mut self,
        slot: usize,
        fd: u64,
        at: u64,
        len: u64,
    ) -> Result<u64, Error> {
        let file = self.open_file(slot, fd)?;
        let Target::Directory(node) = file.target else {
            return Err(Error::NotDirectory);
        };
        let mut from = file.offset;
        let room = len / ENTRY_LEN as u64;
        // An entry counts as read only if the process gets to know of it.
        let bytes = usize::try_from(room * ENTRY_LEN as u64).map_err(|_| Error::BadAddress)?;
        self.check_writable(slot, at, bytes)?;
        let mut count = 0;
        while count < room {
            let Some(found) = self.disk()?.list(node, from)? else {
                break;
            };
            let mut entry = [0; ENTRY_LEN];
            entry[0] = found.len as u8;
            entry[1..=found.len].copy_from_slice(&found.name[..found.len]);
            self.copy_out(slot, at + count * ENTRY_LEN as u64, &entry)?;
            from = found.next;
            count += 1;
        }
        self.open_file(slot, fd)?.offset = from;
        Ok(count)
    }
}
