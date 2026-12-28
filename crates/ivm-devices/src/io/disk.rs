// SPDX-License-Identifier: Apache-2.0
//! A block device whose blocks are in a file of the host.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;

use ivm_proto::bus::{Device, Function, MAX_DATA};
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{ActionableRefusal, RefusalCode};
use rustix::fs::{CWD, CloneFlags, Mode, OFlags, fclonefileat, fcntl_fullfsync, open};

use crate::bus::{BusDevice, Context, Refusable, invalid, refuse};

/// In bytes.
pub const SECTOR_SIZE: u32 = 512;

/// [`Device::Disk`]. One machine has the file to itself.
#[derive(Debug)]
pub struct Disk {
    file: File,
    sectors: u64,
    read_only: bool,
}

impl Disk {
    /// Make a new, empty disk of `sectors` sectors. Takes no space until it is written to.
    /// If this fails, it leaves no file behind that was not there before.
    pub fn create(path: &Path, sectors: u64) -> io::Result<Self> {
        let bytes = sectors
            .checked_mul(SECTOR_SIZE.into())
            .filter(|&bytes| bytes > 0 && i64::try_from(bytes).is_ok())
            .ok_or_else(|| io::Error::other("this is no size for a disk"))?;
        Self::create_by(path, |file| {
            file.set_len(bytes)?;
            Self::new(file, false)
        })
    }

    /// Have `prepare` make a disk of the new file `path`, which is removed if that fails.
    fn create_by(path: &Path, prepare: impl FnOnce(File) -> io::Result<Self>) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        prepare(file).inspect_err(|_| drop(fs::remove_file(path)))
    }

    /// Use an existing one. Others can use it at the same time only if all of them do no
    /// more than read.
    pub fn open(path: &Path, read_only: bool) -> io::Result<Self> {
        let access = if read_only {
            OFlags::RDONLY
        } else {
            OFlags::RDWR
        };
        let flags = access | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(open(path, flags, Mode::empty())?);
        Self::new(file, read_only)
    }

    fn new(file: File, read_only: bool) -> io::Result<Self> {
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("a disk must be a regular file"));
        }
        let locked = match read_only {
            true => file.try_lock_shared(),
            false => file.try_lock(),
        };
        locked.map_err(|e| io::Error::other(format!("another machine has this disk: {e}")))?;
        let bytes = file.metadata()?.len();
        if bytes == 0 || !bytes.is_multiple_of(SECTOR_SIZE.into()) {
            return Err(io::Error::other("the file does not consist of sectors"));
        }
        Ok(Self {
            file,
            sectors: bytes / u64::from(SECTOR_SIZE),
            read_only,
        })
    }

    /// A copy of the disk as it is now, in the new file `path`. It is a clone of APFS, so
    /// it takes no space, and the same time whatever the size.
    pub fn snapshot(&self, path: &Path) -> io::Result<()> {
        Ok(fclonefileat(&self.file, CWD, path, CloneFlags::empty())?)
    }

    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// Where `len` bytes from `sector` on are in the file.
    fn offset(&self, sector: u64, len: usize) -> Refusable<u64> {
        let size = SECTOR_SIZE as usize;
        if len == 0 || !len.is_multiple_of(size) || len > MAX_DATA {
            return invalid("this is no number of sectors for one call");
        }
        let end = sector.checked_add((len / size) as u64);
        if end.is_none_or(|end| end > self.sectors) {
            return invalid("the disk has no such sector");
        }
        Ok(sector * u64::from(SECTOR_SIZE))
    }
}

fn failed(e: impl Into<io::Error>) -> ActionableRefusal {
    let why = format!("the disk has failed: {}", e.into());
    ActionableRefusal::new(RefusalCode::Internal, why)
}

impl BusDevice for Disk {
    fn device(&self) -> Device {
        Device::Disk
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut from = Reader::new(body);
        match function {
            Function::DiskInfo => {
                from.finish()?;
                Ok(Writer::new()
                    .u64(self.sectors)
                    .u32(SECTOR_SIZE)
                    .u8(self.read_only.into())
                    .finish())
            }
            Function::DiskRead => {
                let (sector, count) = (from.u64()?, from.u32()?);
                from.finish()?;
                let len = u64::from(count) * u64::from(SECTOR_SIZE);
                let offset = self.offset(sector, len as usize)?;
                if len > context.reply_space as u64 {
                    let why = "the reply has no room for so many sectors";
                    return refuse(RefusalCode::ResourceLimit, why);
                }
                let mut data = vec![0; len as usize];
                self.file.read_exact_at(&mut data, offset).map_err(failed)?;
                Ok(data)
            }
            Function::DiskWrite => {
                let sector = from.u64()?;
                let data = from.rest();
                let offset = self.offset(sector, data.len())?;
                if self.read_only {
                    return refuse(RefusalCode::ScopeDenied, "the disk is read-only");
                }
                self.file.write_all_at(data, offset).map_err(failed)?;
                Ok(Vec::new())
            }
            Function::DiskFlush => {
                from.finish()?;
                if !self.read_only {
                    // `fsync` would leave it in the cache of the drive.
                    fcntl_fullfsync(&self.file).map_err(failed)?;
                }
                Ok(Vec::new())
            }
            _ => invalid("this device has no such function"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_rejects_a_fifo_without_waiting_for_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk");
        let fifo = path.clone();
        crate::testing::with_unconnected_fifo(&path, move || {
            for read_only in [true, false] {
                assert!(Disk::open(&fifo, read_only).is_err());
            }
        });
        fs::remove_file(&path).unwrap();
        fs::write(&path, [0; SECTOR_SIZE as usize - 1]).unwrap();
        assert!(Disk::open(&path, true).is_err());
        fs::write(&path, [0; SECTOR_SIZE as usize]).unwrap();
        for read_only in [true, false] {
            assert_eq!(Disk::open(&path, read_only).unwrap().sectors(), 1);
        }
    }

    #[test]
    fn a_disk_that_could_not_be_made_leaves_no_file_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk");
        let failed = Disk::create_by(&path, |_| Err(io::ErrorKind::FileTooLarge.into()));
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        assert!(!path.exists());
        // Control: the same path is still good, and a disk that is there stays.
        assert_eq!(Disk::create(&path, 8).unwrap().sectors(), 8);
        let again = Disk::create(&path, 16).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(Disk::open(&path, true).unwrap().sectors(), 8);
    }
}
