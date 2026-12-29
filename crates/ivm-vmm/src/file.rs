// SPDX-License-Identifier: Apache-2.0
//! Checkpoints in files.
//!
//! A file has a header, which is JSON after a fixed [`Prologue`], and behind it the
//! RAM, each region on pages of its own, so that it can be mapped. Pages that are
//! zero are holes.
//!
//! Loading verifies an unlinked APFS clone and maps the same private inode. A clone has to
//! be on the volume of the file, which need not be that of the temporary directory.
//!
//! The digest of the header names the checkpoint. The header has the digests of all
//! regions, so that covers everything the machine consists of.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::thread;

use ivm_proto::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::checkpoint::{MachineDescriptor, VmCheckpoint};
use crate::error::{Error, Result};
use crate::memory::{FrozenPages, HostPages, PAGE_SIZE};

/// The last byte is the version of the format. Files of others are refused.
const MAGIC: [u8; 8] = *b"IVMCKPT\x03";
const PROLOGUE: usize = MAGIC.len() + 8 + 32;
/// Far more than a header needs.
const MAX_HEADER: u64 = 1 << 20;
/// How much RAM one thread hashes at a time.
const CHUNK: usize = 4 << 20;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    machine: MachineDescriptor,
    /// In the order of the regions of the machine.
    ram: Vec<RamImage>,
    /// Of the whole file.
    len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RamImage {
    offset: u64,
    /// Of the digests of all [`CHUNK`]s.
    sha256: Sha256Digest,
}

fn invalid(why: impl Into<String>) -> Error {
    Error::InvalidCheckpoint(why.into())
}

/// The digest of a region, computed on all CPUs.
fn digest(
    len: usize,
    read: impl Fn(usize, &mut [u8]) -> io::Result<Sha256Digest> + Sync,
) -> Result<Sha256Digest> {
    let chunks = len.div_ceil(CHUNK);
    let threads = thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(chunks);
    let mut digests = vec![Sha256Digest::ZERO; chunks];
    let per_thread = chunks.div_ceil(threads.max(1)).max(1);
    let result: io::Result<()> = thread::scope(|scope| {
        let read = &read;
        let workers: Vec<_> = digests
            .chunks_mut(per_thread)
            .enumerate()
            .map(|(n, digests)| {
                thread::Builder::new().spawn_scoped(scope, move || {
                    let mut buffer = vec![0; CHUNK.min(len)];
                    for (k, digest) in digests.iter_mut().enumerate() {
                        let offset = (n * per_thread + k) * CHUNK;
                        let buffer = &mut buffer[..CHUNK.min(len - offset)];
                        *digest = read(offset, buffer)?;
                    }
                    Ok(())
                })
            })
            .collect();
        let mut result = Ok(());
        for worker in workers {
            // The scope waits for the others if one could not be started.
            result = result.and(worker?.join().expect("hashing does not panic"));
        }
        result
    });
    result.map_err(Error::File)?;
    let all: Vec<u8> = digests.iter().flat_map(|d| d.0).collect();
    Ok(Sha256Digest::of(&all))
}

fn page_aligned(offset: u64) -> u64 {
    offset.next_multiple_of(PAGE_SIZE as u64)
}

impl VmCheckpoint {
    /// Write this to a new file at `path`, readable by its owner only, and on the
    /// disk when this returns. Returns the digest that names the checkpoint. If
    /// publication fails, the destination is untouched. A directory sync failure
    /// after publication can leave a complete checkpoint at the requested path.
    pub fn save(&self, path: &Path) -> Result<Sha256Digest> {
        self.save_with_sync(path, File::sync_all)
    }

    fn save_with_sync(
        &self,
        path: &Path,
        sync_dir: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<Sha256Digest> {
        let machine = self.descriptor();
        machine.check()?;
        let mut ram = Vec::new();
        let mut masks = Vec::new();
        for pages in self.pages() {
            // The checkpoint is immutable, so both passes can use one query.
            let mask = pages.pages_to_read()?;
            let read = |offset: usize, buffer: &mut [u8]| {
                static ZERO_CHUNK: std::sync::OnceLock<Sha256Digest> = std::sync::OnceLock::new();
                if buffer.len() == CHUNK && !has_data(&mask, offset, CHUNK) {
                    return Ok(*ZERO_CHUNK.get_or_init(|| Sha256Digest::of(&vec![0; CHUNK])));
                }
                read_sparse(&pages, &mask, offset, buffer);
                Ok(Sha256Digest::of(buffer))
            };
            ram.push(RamImage {
                offset: u64::MAX,
                sha256: digest(pages.len(), read)?,
            });
            masks.push(mask);
        }
        // How long the header is depends on the offsets, and they on it.
        let mut header = Header {
            machine,
            ram,
            len: u64::MAX,
        };
        let room = page_aligned((PROLOGUE + encode(&header)?.len()) as u64);
        header.len = room;
        for (image, pages) in header.ram.iter_mut().zip(self.pages()) {
            image.offset = header.len;
            header.len += pages.len() as u64;
        }
        let text = encode(&header)?;
        if text.len() as u64 > MAX_HEADER {
            return Err(invalid("the header is too long"));
        }
        let id = Sha256Digest::of(&text);

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut staged = tempfile::Builder::new()
            .prefix(".ivm-save-")
            .permissions(Permissions::from_mode(0o400))
            .tempfile_in(parent)
            .map_err(Error::File)?;
        let file = staged.as_file_mut();
        let mut write = || -> io::Result<()> {
            file.set_len(header.len)?;
            file.write_all(&MAGIC)?;
            file.write_all(&(text.len() as u64).to_le_bytes())?;
            file.write_all(&id.0)?;
            file.write_all(&text)?;
            for ((image, pages), mask) in header.ram.iter().zip(self.pages()).zip(&masks) {
                write_sparse(file, image.offset, &pages, mask)?;
            }
            file.sync_all()
        };
        write().map_err(Error::File)?;
        // A failed write, including ENOSPC, must not consume the final
        // name. Never replace a checkpoint published by another writer.
        staged
            .persist_noclobber(path)
            .map_err(|e| Error::File(e.error))?;
        let directory = File::open(parent).map_err(Error::File)?;
        sync_dir(&directory).map_err(Error::File)?;
        Ok(id)
    }
}

fn encode(header: &Header) -> Result<Vec<u8>> {
    serde_json::to_vec(header).map_err(|e| invalid(e.to_string()))
}

fn has_data(mask: &[bool], offset: usize, len: usize) -> bool {
    mask[offset / PAGE_SIZE..(offset + len) / PAGE_SIZE].contains(&true)
}

/// Hash holes as zeros without faulting them into the guest mapping.
fn read_sparse(pages: &FrozenPages<'_>, mask: &[bool], offset: usize, buffer: &mut [u8]) {
    let (chunks, tail) = buffer.as_chunks_mut::<PAGE_SIZE>();
    debug_assert!(tail.is_empty());
    for (i, page) in chunks.iter_mut().enumerate() {
        if mask[offset / PAGE_SIZE + i] {
            pages.read(offset + i * PAGE_SIZE, page);
        } else {
            page.fill(0);
        }
    }
}

/// Write what is not zero.
fn write_sparse(
    file: &mut File,
    start: u64,
    pages: &FrozenPages<'_>,
    mask: &[bool],
) -> io::Result<()> {
    let mut buffer = vec![0; CHUNK.min(pages.len())];
    let mut offset = 0;
    while offset < pages.len() {
        let buffer = &mut buffer[..CHUNK.min(pages.len() - offset)];
        if !has_data(mask, offset, buffer.len()) {
            offset += buffer.len();
            continue;
        }
        read_sparse(pages, mask, offset, buffer);
        let mut at = 0;
        while at < buffer.len() {
            let is_zero = |at: usize| buffer[at..at + PAGE_SIZE].iter().all(|&b| b == 0);
            if is_zero(at) {
                at += PAGE_SIZE;
                continue;
            }
            let first = at;
            while at < buffer.len() && !is_zero(at) {
                at += PAGE_SIZE;
            }
            file.seek(SeekFrom::Start(start + (offset + first) as u64))?;
            file.write_all(&buffer[first..at])?;
        }
        offset += buffer.len();
    }
    Ok(())
}

/// A clone of `file` that has no name any more. It only had one in a directory in `parent`
/// that nobody else may enter.
fn clone_in(file: &File, parent: &Path) -> io::Result<File> {
    use rustix::fs::{CWD, CloneFlags, fclonefileat};
    let dir = tempfile::Builder::new()
        .prefix(".ivm-load-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let path = dir.path().join("snapshot");
    fclonefileat(file, CWD, &path, CloneFlags::empty())?;
    let clone = File::open(&path)?;
    dir.close()?;
    Ok(clone)
}

/// A checkpoint on the disk.
#[derive(Debug)]
pub struct CheckpointFile {
    file: File,
    header: Header,
    id: Sha256Digest,
}

impl CheckpointFile {
    /// Open a file that [`VmCheckpoint::save`] has written, and check its header.
    pub fn open(path: &Path) -> Result<Self> {
        // A FIFO must not wait for a writer before we can inspect the descriptor.
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(Error::File)?;
        if !file.metadata().map_err(Error::File)?.is_file() {
            return Err(invalid("the checkpoint is not a regular file"));
        }
        let mut prologue = [0; PROLOGUE];
        let cut_off = |_| invalid("it is cut off");
        file.read_exact(&mut prologue).map_err(cut_off)?;
        let (magic, rest) = prologue.split_at(MAGIC.len());
        let (len, expected) = rest.split_at(8);
        if magic != MAGIC {
            return Err(invalid("it is of another format or version"));
        }
        let len = u64::from_le_bytes(len.try_into().expect("8 bytes"));
        if len > MAX_HEADER {
            return Err(invalid("the header is too long"));
        }
        let mut text = vec![0; len as usize];
        file.read_exact(&mut text).map_err(cut_off)?;
        let id = Sha256Digest::of(&text);
        if id.0 != expected {
            return Err(invalid("the header was changed"));
        }
        let header: Header = serde_json::from_slice(&text).map_err(|e| invalid(e.to_string()))?;
        header.machine.check()?;
        if file.metadata().map_err(Error::File)?.len() != header.len {
            return Err(invalid("it is cut off, or something was added"));
        }
        let mut end = PROLOGUE as u64 + len;
        let regions: Vec<_> = header.machine.region_sizes().collect();
        if regions.len() != header.ram.len() {
            return Err(invalid("the header contradicts itself"));
        }
        for (image, size) in header.ram.iter().zip(regions) {
            let next = image.offset.checked_add(size as u64);
            let fits = image.offset >= end && image.offset.is_multiple_of(PAGE_SIZE as u64);
            end = next
                .filter(|&next| fits && next <= header.len)
                .ok_or_else(|| invalid("the header contradicts itself"))?;
        }
        Ok(Self { file, header, id })
    }

    /// What [`VmCheckpoint::save`] has returned.
    pub fn id(&self) -> Sha256Digest {
        self.id
    }

    /// How much RAM the machine has, in all regions.
    pub fn ram_bytes(&self) -> u64 {
        let sizes = self.header.machine.region_sizes();
        sizes.fold(0, |sum, size| sum.saturating_add(size as u64))
    }

    /// Read all of the RAM, and check that it is what was saved. [`Self::load`] does it
    /// as well.
    pub fn verify(&self) -> Result<()> {
        self.verify_file(&self.file)
    }

    fn verify_file(&self, file: &File) -> Result<()> {
        if file.metadata().map_err(Error::File)?.len() != self.header.len {
            return Err(invalid("checkpoint size changed"));
        }
        for (image, size) in self
            .header
            .ram
            .iter()
            .zip(self.header.machine.region_sizes())
        {
            let read = |offset: usize, buffer: &mut [u8]| {
                file.read_exact_at(buffer, image.offset + offset as u64)?;
                Ok(Sha256Digest::of(buffer))
            };
            if digest(size, read)? != image.sha256 {
                return Err(invalid("the RAM was changed"));
            }
        }
        Ok(())
    }

    /// Clone from the open descriptor so path replacement cannot redirect us.
    /// Remove the private name before checking any RAM. The mappings keep the
    /// clone alive even after the last descriptor is closed.
    pub fn load(&self) -> Result<VmCheckpoint> {
        self.load_by_way_of(&std::env::temp_dir())
    }

    /// Clone into `temporary`, or if that is impossible, for instance because it is on
    /// another volume, next to the file.
    fn load_by_way_of(&self, temporary: &Path) -> Result<VmCheckpoint> {
        let frozen = clone_in(&self.file, temporary)
            .or_else(|error| {
                let path = rustix::fs::getpath(&self.file)?;
                let beside = Path::new(OsStr::from_bytes(path.to_bytes())).parent();
                clone_in(&self.file, beside.ok_or(error)?)
            })
            .map_err(Error::File)?;
        self.verify_file(&frozen)?;
        VmCheckpoint::assemble(&self.header.machine, |n, size| {
            HostPages::map_file(&frozen, self.header.ram[n].offset, size)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use ivm_proto::Epoch;

    use super::*;
    use crate::checkpoint::tests::checkpoint;
    use crate::mandate::MAX_SAVED_EPOCH;

    #[test]
    fn an_unconnected_fifo_is_refused_before_reading_a_checkpoint() {
        use rustix::fs::{CWD, Mode, mkfifoat};
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        mkfifoat(CWD, &fifo, Mode::from_raw_mode(0o600)).unwrap();
        let (done, wait) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            done.send(CheckpointFile::open(&fifo)).unwrap();
        });
        let result = wait
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        worker.join().unwrap();
        assert!(
            matches!(result, Err(Error::InvalidCheckpoint(why)) if why.contains("regular file"))
        );
        let regular = dir.path().join("regular");
        let id = checkpoint().save(&regular).unwrap();
        assert_eq!(CheckpointFile::open(&regular).unwrap().id(), id);
    }

    #[test]
    fn save_reports_directory_sync_failure_after_writing_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved");
        let failed = checkpoint().save_with_sync(&path, |parent| {
            assert!(parent.metadata()?.is_dir());
            CheckpointFile::open(&path).unwrap().verify().unwrap();
            Err(io::ErrorKind::PermissionDenied.into())
        });
        assert!(
            matches!(failed, Err(Error::File(e)) if e.kind() == io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn whatever_is_saved_can_be_opened() {
        let dir = tempfile::tempdir().unwrap();
        let mut machine = checkpoint();
        machine.put_in(MAX_SAVED_EPOCH);
        let id = machine.save(&dir.path().join("last")).unwrap();
        let file = CheckpointFile::open(&dir.path().join("last")).unwrap();
        assert_eq!(file.id(), id);

        machine.put_in(Epoch(MAX_SAVED_EPOCH.0 + 1));
        let path = dir.path().join("late");
        assert!(matches!(
            machine.save(&path),
            Err(Error::InvalidCheckpoint(_))
        ));
        assert!(!path.exists());
    }

    #[test]
    fn loading_does_not_need_the_temporary_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved");
        checkpoint().save(&path).unwrap();
        let file = CheckpointFile::open(&path).unwrap();
        // The last one is on another volume if `TMPDIR` is.
        let missing = dir.path().join("missing");
        for temporary in [dir.path(), &missing, Path::new("/private/tmp")] {
            let loaded = file.load_by_way_of(temporary).unwrap();
            let machine = loaded.vm_fork(1).unwrap().remove(0);
            let mut kept = [0; 4];
            machine.read(0x4000_0000, &mut kept).unwrap();
            assert_eq!(&kept, b"kept");
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "no residue");
        }
        // It is nowhere to be cloned to once its directory is gone.
        drop(dir);
        assert!(matches!(
            file.load_by_way_of(Path::new("/missing")),
            Err(Error::File(_))
        ));
    }
}
