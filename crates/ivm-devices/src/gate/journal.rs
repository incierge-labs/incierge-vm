// SPDX-License-Identifier: Apache-2.0
//! The file that the Done Gate keeps, so that no crash makes it forget what it accepted.
//!
//! Records follow each other without gaps:
//!
//! | Size | Field                                              |
//! |-----:|----------------------------------------------------|
//! |    4 | `IVMJ`                                             |
//! |    4 | length of the body                                 |
//! |      | body                                               |
//! |   32 | digest of the previous digest and this body        |
//! |    4 | length of the seal                                 |
//! |      | [seal](ivm_proto::Seal) of that digest by the host |
//!
//! A record that a crash has cut off was never acknowledged, and is dropped. Anything else
//! that is wrong makes the whole file [`Unreadable`](GateError::Unreadable). That complete
//! records are missing at the end shows only by comparison with a [`LedgerHead`] that was
//! noted elsewhere, which is what [`Journal::open`] takes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;

use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{LedgerHead, Seal, Sealer, Sha256Digest};
use rustix::fs::{Mode, OFlags, open, openat};

use super::GateError;

const MAGIC: [u8; 4] = *b"IVMJ";
const DOMAIN: &[u8] = b"incierge-vm.gate-journal.v1";
/// The longest body of a record. [`Journal::append`] refuses a longer one.
pub const MAX_BODY: usize = 1 << 20;
const MAX_SEAL: usize = 64 << 10;

pub struct Journal {
    file: File,
    watermark: Watermark,
    len: u64,
    head: LedgerHead,
    /// Digests of all records, in their order.
    hashes: Vec<Sha256Digest>,
    sealer: Arc<dyn Sealer>,
    /// No append or watermark publication until the owner accepts replay.
    pending: Option<Recovery>,
    /// The file may not be what this believes it to be.
    is_broken: bool,
}

struct Recovery {
    anchor: LedgerHead,
    torn: bool,
}

fn link(previous: &Sha256Digest, body: &[u8]) -> Sha256Digest {
    Sha256Digest::of(&Writer::new().digest(previous).raw(body).finish())
}

fn unreadable(why: impl std::fmt::Display) -> GateError {
    GateError::Unreadable(why.to_string())
}

fn anchor_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".head");
    name.into()
}
fn encode_head(head: LedgerHead) -> Vec<u8> {
    Writer::new().u64(head.seq).digest(&head.hash).finish()
}

// Keep the directory open across renames of the enclosing task directory.
struct Watermark {
    dir: File,
    name: std::ffi::OsString,
}

/// A complete watermark on the disk that does not have its name yet.
struct Staged(String);

impl Watermark {
    fn new(path: &Path) -> io::Result<Self> {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let name = anchor_path(path);
        Ok(Self {
            dir: File::from(open(
                parent.unwrap_or(Path::new(".")),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?),
            name: name
                .file_name()
                .ok_or(io::ErrorKind::InvalidInput)?
                .to_owned(),
        })
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = File::from(openat(
            &self.dir,
            self.name.as_os_str(),
            flags,
            Mode::empty(),
        )?);
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("the watermark must be a regular file"));
        }
        let mut bytes = Vec::new();
        // One extra byte makes an overlong watermark fail validation.
        file.take(8 + 32 + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Write `head` next to the prior watermark. Whether or not this works, that one is not
    /// touched.
    fn stage(&self, head: LedgerHead) -> io::Result<Staged> {
        let suffix = getrandom::u64().map_err(|e| io::Error::other(e.to_string()))?;
        let temp = format!(".ivm-head-{suffix:016x}");
        let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC;
        let mut file = File::from(openat(
            &self.dir,
            temp.as_str(),
            flags,
            Mode::from_raw_mode(0o600),
        )?);
        let written = file
            .write_all(&encode_head(head))
            .and_then(|()| file.sync_all());
        match written {
            Ok(()) => Ok(Staged(temp)),
            Err(e) => {
                self.discard(&temp);
                Err(e)
            }
        }
    }

    // Until rename succeeds the prior watermark is intact. The caller then
    // syncs the directory before acknowledging or discarding any record.
    fn publish(&self, Staged(temp): Staged) -> io::Result<()> {
        rustix::fs::renameat(&self.dir, temp.as_str(), &self.dir, self.name.as_os_str())
            .inspect_err(|_| self.discard(&temp))?;
        Ok(())
    }

    fn replace(&self, head: LedgerHead) -> io::Result<()> {
        self.publish(self.stage(head)?)
    }

    fn discard(&self, temp: &str) {
        let _ = rustix::fs::unlinkat(&self.dir, temp, rustix::fs::AtFlags::empty());
    }
}

/// A record that is not in the file yet.
struct Sealed {
    hash: Sha256Digest,
    bytes: Vec<u8>,
}

/// The record with `body` that follows the one with the digest `previous`.
fn sealed(sealer: &dyn Sealer, previous: &Sha256Digest, body: &[u8]) -> Result<Sealed, GateError> {
    // It could be written, but never read again.
    if body.len() > MAX_BODY {
        return Err(GateError::TooLong(body.len()));
    }
    let hash = link(previous, body);
    let seal = sealer
        .seal(DOMAIN, &hash)
        .map_err(|e| GateError::Seal(e.to_string()))?;
    if seal.0.len() > MAX_SEAL {
        return Err(GateError::Seal("the seal is too long".into()));
    }
    let bytes = Writer::new()
        .raw(&MAGIC)
        .bytes(body)
        .digest(&hash)
        .bytes(&seal.0)
        .finish();
    Ok(Sealed { hash, bytes })
}

impl Journal {
    /// Start a new file, whose first record is `body`. If this fails, it leaves no file
    /// behind that was not there before.
    pub fn create(path: &Path, sealer: Arc<dyn Sealer>, body: &[u8]) -> Result<Self, GateError> {
        let first = sealed(&*sealer, &Sha256Digest::ZERO, body)?;
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(unreadable)?;
        Self::start(path, file, sealer, &first).inspect_err(|_| drop(fs::remove_file(path)))
    }

    /// The part of [`Self::create`] that comes after `file` was made.
    fn start(
        path: &Path,
        file: File,
        sealer: Arc<dyn Sealer>,
        first: &Sealed,
    ) -> Result<Self, GateError> {
        lock(&file)?;
        let anchor_path = anchor_path(path);
        let watermark = Watermark::new(path).map_err(unreadable)?;
        // Reserve the name exclusively before publishing the first record.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&anchor_path)
            .map_err(unreadable)?;
        let mut journal = Self {
            watermark,
            file,
            len: 0,
            head: LedgerHead {
                seq: 0,
                hash: Sha256Digest::ZERO,
            },
            hashes: Vec::new(),
            pending: None,
            sealer,
            is_broken: false,
        };
        journal
            .write(first)
            .inspect_err(|_| drop(fs::remove_file(&anchor_path)))?;
        Ok(journal)
    }

    /// Open a file, and return all bodies that are in it. It must have the record `anchor`,
    /// matching both the independently retained latest head and the durable watermark.
    pub fn open(
        path: &Path,
        sealer: Arc<dyn Sealer>,
        anchor: Option<LedgerHead>,
    ) -> Result<(Self, Vec<Vec<u8>>), GateError> {
        let (mut journal, bodies) = Self::prepare_open(path, sealer, anchor)?;
        journal.finish_open()?;
        Ok((journal, bodies))
    }

    /// Keep the journal locked while the gate checks the meaning of every
    /// record. Dropping it before finish_open leaves both files untouched.
    pub(super) fn prepare_open(
        path: &Path,
        sealer: Arc<dyn Sealer>,
        anchor: Option<LedgerHead>,
    ) -> Result<(Self, Vec<Vec<u8>>), GateError> {
        let anchor = anchor.ok_or_else(|| unreadable("no retained head"))?;
        let flags = OFlags::RDWR | OFlags::APPEND | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let mut file = File::from(open(path, flags, Mode::empty()).map_err(unreadable)?);
        if !file.metadata().map_err(unreadable)?.is_file() {
            return Err(unreadable("the journal must be a regular file"));
        }
        lock(&file)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(unreadable)?;
        let mut head = LedgerHead {
            seq: 0,
            hash: Sha256Digest::ZERO,
        };
        let mut bodies = Vec::new();
        let mut hashes = Vec::new();
        let mut rest = &bytes[..];

        while let Some((record, after)) = split(rest)? {
            let hash = link(&head.hash, record.body);
            if hash != record.hash {
                return Err(unreadable("a record does not continue the journal"));
            }
            sealer
                .check(DOMAIN, &hash, &Seal(record.seal.to_vec()))
                .map_err(unreadable)?;
            head = LedgerHead {
                seq: head.seq + 1,
                hash,
            };

            bodies.push(record.body.to_vec());
            hashes.push(hash);
            rest = after;
        }
        if bodies.is_empty() {
            return Err(unreadable("there is no complete record"));
        }
        let watermark = Watermark::new(path).map_err(unreadable)?;
        let saved = watermark.read().map_err(unreadable)?;
        if saved != encode_head(anchor) {
            return Err(unreadable("records are missing at the end"));
        }
        if anchor != head {
            // `append` writes the record first. If the host stopped before the watermark
            // followed, there is one more, which is whole and has its seal.
            let before = hashes.iter().rev().nth(1).map(|&hash| LedgerHead {
                seq: head.seq - 1,
                hash,
            });
            if Some(anchor) != before {
                return Err(unreadable("records are missing at the end"));
            }
        }
        let len = (bytes.len() - rest.len()) as u64;
        let journal = Self {
            watermark,
            file,
            len,
            head,
            hashes,
            pending: Some(Recovery {
                anchor,
                torn: !rest.is_empty(),
            }),
            sealer,
            is_broken: false,
        };
        Ok((journal, bodies))
    }

    pub(super) fn finish_open(&mut self) -> Result<(), GateError> {
        self.finish_with_sync(File::sync_all)
    }

    fn finish_with_sync(
        &mut self,
        mut sync_dir: impl FnMut(&File) -> io::Result<()>,
    ) -> Result<(), GateError> {
        let Some(recovery) = &self.pending else {
            return Ok(());
        };
        let advance = recovery.anchor != self.head;
        // Finish all fallible repairs to the data before updating its name.
        if recovery.torn {
            self.cut_back().map_err(unreadable)?;
        } else if advance {
            self.file.sync_all().map_err(unreadable)?;
        }
        if advance {
            self.watermark.replace(self.head).map_err(unreadable)?;
        }
        // A prior writer may have stopped between rename and directory sync.
        if let Err(error) = sync_dir(&self.watermark.dir) {
            if advance {
                // Keep the complete record for another attempt from the retained head.
                self.watermark
                    .replace(recovery.anchor)
                    .and_then(|()| sync_dir(&self.watermark.dir))
                    .map_err(unreadable)?;
            }
            return Err(unreadable(error));
        }
        self.pending = None;
        Ok(())
    }

    /// The last record.
    pub fn head(&self) -> LedgerHead {
        self.head
    }

    /// Whether `earlier` was the head once. If not, records were removed since, together
    /// with the watermark.
    pub fn extends(&self, earlier: &LedgerHead) -> bool {
        let index = earlier.seq.checked_sub(1).map(usize::try_from);
        matches!(index, Some(Ok(n)) if self.hashes.get(n) == Some(&earlier.hash))
    }

    /// The head that the watermark next to the file at `path` names. Whoever takes it for
    /// an anchor notices a file that was cut off, but not both being replaced by earlier
    /// ones: that takes [`Self::extends`], and a head that was noted elsewhere.
    pub fn watermark(path: &Path) -> Result<LedgerHead, GateError> {
        let bytes = Watermark::new(path)
            .and_then(|mark| mark.read())
            .map_err(unreadable)?;
        let read = || {
            let mut from = Reader::new(&bytes);
            let (seq, hash) = (from.u64()?, from.digest()?);
            from.finish()?;
            Ok::<_, ivm_proto::intent::InvalidFrame>(LedgerHead { seq, hash })
        };
        read().map_err(unreadable)
    }

    /// Once this returns, the record is on the disk. If it fails, there is none. If not even
    /// that can be made sure of, the journal takes no more records, and may not open again.
    pub fn append(&mut self, body: &[u8]) -> Result<(), GateError> {
        if self.pending.is_some() {
            return Err(unreadable("journal recovery is incomplete"));
        }
        if self.is_broken {
            return Err(unreadable("an earlier record was written in part"));
        }
        let record = sealed(&*self.sealer, &self.head.hash, body)?;
        self.write(&record)
    }

    fn write(&mut self, record: &Sealed) -> Result<(), GateError> {
        self.write_with_sync(record, File::sync_all)
    }

    fn write_with_sync(
        &mut self,
        record: &Sealed,
        mut sync_dir: impl FnMut(&File) -> io::Result<()>,
    ) -> Result<(), GateError> {
        let written = self
            .file
            .write_all(&record.bytes)
            .and_then(|()| self.file.sync_all());
        if let Err(e) = written {
            self.is_broken = self.cut_back().is_err();
            return Err(unreadable(e));
        }
        let head = LedgerHead {
            seq: self.head.seq + 1,
            hash: record.hash,
        };
        let staged = match self.watermark.stage(head) {
            Ok(staged) => staged,
            Err(error) => {
                // The prior watermark was not touched, so without the record all is as before.
                // This also happens if no file can be opened for a while.
                self.is_broken = self.cut_back().is_err();
                return Err(unreadable(error));
            }
        };
        if let Err(error) = self.watermark.publish(staged) {
            // Nothing was published. Stop using the faulty watermark writer.
            self.is_broken = true;
            self.cut_back().map_err(unreadable)?;
            return Err(unreadable(error));
        }
        if let Err(error) = sync_dir(&self.watermark.dir) {
            // Either name may survive. Keep both records until the old name
            // is durable again. Recovery can handle one extra sealed record.
            self.is_broken = self
                .watermark
                .replace(self.head)
                .and_then(|()| sync_dir(&self.watermark.dir))
                .and_then(|()| self.cut_back())
                .is_err();
            return Err(unreadable(error));
        }
        self.len += record.bytes.len() as u64;
        self.head = head;
        self.hashes.push(record.hash);
        Ok(())
    }

    /// Remove whatever follows the last record that was acknowledged.
    fn cut_back(&self) -> io::Result<()> {
        self.file.set_len(self.len)?;
        self.file.sync_all()
    }

    /// Have every write of the watermark fail from now on.
    #[cfg(test)]
    pub(super) fn lose_watermark(&mut self, path: &Path) {
        self.watermark.dir = File::open(anchor_path(path)).unwrap();
    }
}

fn lock(file: &File) -> Result<(), GateError> {
    file.try_lock()
        .map_err(|e: fs::TryLockError| unreadable(io::Error::from(e)))
}

struct Record<'a> {
    body: &'a [u8],
    hash: Sha256Digest,
    seal: &'a [u8],
}

/// Take the first record off. `None` if there is no complete one, and the start of one at
/// most. A length that was altered can look the same. Then the records from there on are
/// missing, which [`Journal::open`] notices by the anchor. What the bytes contain says
/// nothing about it, as a guest has a say in them.
fn split(bytes: &[u8]) -> Result<Option<(Record<'_>, &[u8])>, GateError> {
    let magic = bytes.len().min(MAGIC.len());
    if bytes[..magic] != MAGIC[..magic] {
        return Err(unreadable("this is no record"));
    }
    // Nothing longer is ever written.
    let len_at = |at: usize, max: usize| match bytes.get(at..at + 4) {
        None => Ok(None),
        Some(len) => {
            let len = u32::from_le_bytes(len.try_into().expect("4 bytes")) as usize;
            if len > max {
                return Err(unreadable("a record is too long"));
            }
            Ok(Some(len))
        }
    };
    let Some(body) = len_at(4, MAX_BODY)? else {
        return Ok(None);
    };
    let Some(seal) = len_at(8 + body + 32, MAX_SEAL)? else {
        return Ok(None);
    };
    let end = 8 + body + 32 + 4 + seal;
    if bytes.len() < end {
        return Ok(None);
    }
    let mut from = Reader::new(&bytes[4..end]);
    let malformed = |_| unreadable("a record is malformed");
    let record = Record {
        body: from.bytes(MAX_BODY).map_err(malformed)?,
        hash: from.digest().map_err(malformed)?,
        seal: from.bytes(MAX_SEAL).map_err(malformed)?,
    };
    Ok(Some((record, &bytes[end..])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::sealer;

    #[test]
    fn recovery_rejects_an_unconnected_watermark_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let journal = Journal::create(&path, sealer(), b"one").unwrap();
        let head = journal.head();
        drop(journal);
        let mark = anchor_path(&path);
        fs::remove_file(&mark).unwrap();
        let copy = path.clone();
        crate::testing::with_unconnected_fifo(&mark, move || {
            assert!(matches!(
                Journal::watermark(&copy),
                Err(GateError::Unreadable(_))
            ));
            assert!(matches!(
                Journal::open(&copy, sealer(), Some(head)),
                Err(GateError::Unreadable(_))
            ));
        });
        fs::remove_file(&mark).unwrap();
        fs::write(mark, encode_head(head)).unwrap();
        assert_eq!(
            Journal::open(&path, sealer(), Some(head)).unwrap().0.head(),
            head
        );
    }

    #[test]
    fn failed_recovery_sync_preserves_the_anchor_and_complete_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut journal = Journal::create(&path, sealer(), b"one").unwrap();
        let old = journal.head();
        let next = sealed(&*sealer(), &old.hash, b"two").unwrap();
        journal.file.write_all(&next.bytes).unwrap();
        journal.file.write_all(b"IV").unwrap();
        drop(journal);

        let (mut pending, _) = Journal::prepare_open(&path, sealer(), Some(old)).unwrap();
        assert!(pending.append(b"too soon").is_err());
        let mut syncs = 0;
        let result = pending.finish_with_sync(|dir| {
            syncs += 1;
            if syncs == 1 {
                Err(io::Error::other("failed to sync recovered head"))
            } else {
                dir.sync_all()
            }
        });
        assert!(matches!(result, Err(GateError::Unreadable(_))));
        assert_eq!(syncs, 2);
        assert_eq!(Journal::watermark(&path).unwrap(), old);
        drop(pending);
        let (mut journal, bodies) = Journal::open(&path, sealer(), Some(old)).unwrap();
        assert_eq!(bodies, [b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(Journal::watermark(&path).unwrap(), journal.head());
        journal.append(b"three").unwrap();
    }

    #[test]
    fn truncation_requires_a_durable_rollback() {
        for restore_fails in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("journal");
            let mut journal = Journal::create(&path, sealer(), b"one").unwrap();
            let old = journal.head();
            let len = journal.len;
            let next = sealed(&*sealer(), &old.hash, b"two").unwrap();
            let mut syncs = 0;
            let result = journal.write_with_sync(&next, |directory| {
                syncs += 1;
                // Even on the rollback sync, the new record must still exist.
                assert!(path.metadata().unwrap().len() > len);
                if syncs == 1 || restore_fails {
                    Err(io::Error::other("directory sync failed"))
                } else {
                    directory.sync_all()
                }
            });
            assert!(matches!(result, Err(GateError::Unreadable(_))));
            assert_eq!(syncs, 2);
            assert_eq!(journal.head(), old);
            assert_eq!(Journal::watermark(&path).unwrap(), old);
            if restore_fails {
                assert!(journal.append(b"three").is_err());
                assert_eq!(
                    path.metadata().unwrap().len(),
                    len + next.bytes.len() as u64
                );
            } else {
                assert_eq!(path.metadata().unwrap().len(), len);
            }
            drop(journal);
            let (_, bodies) = Journal::open(&path, sealer(), Some(old)).unwrap();
            if restore_fails {
                assert_eq!(bodies, [b"one".to_vec(), b"two".to_vec()]);
            } else {
                assert_eq!(bodies, [b"one".to_vec()]);
            }
        }
    }

    /// Files in the directory of a journal: itself, and its watermark.
    fn files(dir: &Path) -> usize {
        fs::read_dir(dir).unwrap().count()
    }

    #[test]
    fn a_watermark_that_could_not_be_staged_does_not_end_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut journal = Journal::create(&path, sealer(), b"one").unwrap();
        let (old, len) = (journal.head(), journal.len);
        let works = journal.watermark.dir.try_clone().unwrap();
        journal.lose_watermark(&path);
        for _ in 0..2 {
            assert!(journal.append(b"refused").is_err());
            assert_eq!(journal.head(), old);
            assert_eq!(path.metadata().unwrap().len(), len);
            assert_eq!(Journal::watermark(&path).unwrap(), old);
        }
        journal.watermark.dir = works;
        journal.append(b"two").unwrap();
        let head = journal.head();
        drop(journal);
        assert_eq!(files(dir.path()), 2);
        let (_, bodies) = Journal::open(&path, sealer(), Some(head)).unwrap();
        assert_eq!(bodies, [b"one".to_vec(), b"two".to_vec()]);
    }

    #[test]
    fn a_watermark_that_could_not_be_published_ends_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut journal = Journal::create(&path, sealer(), b"one").unwrap();
        let (old, len) = (journal.head(), journal.len);
        // No file can take the name of a directory.
        fs::remove_file(anchor_path(&path)).unwrap();
        fs::create_dir(anchor_path(&path)).unwrap();
        assert!(journal.append(b"refused").is_err());
        assert_eq!(path.metadata().unwrap().len(), len);
        assert_eq!(files(dir.path()), 2);
        fs::remove_dir(anchor_path(&path)).unwrap();
        fs::write(anchor_path(&path), encode_head(old)).unwrap();
        assert!(journal.append(b"refused as well").is_err());
        drop(journal);
        // Control: once it was read again, it goes on.
        let (mut journal, bodies) = Journal::open(&path, sealer(), Some(old)).unwrap();
        assert_eq!(bodies, [b"one".to_vec()]);
        journal.append(b"two").unwrap();
    }

    #[test]
    fn durable_boundaries_of_watermark_rollback_are_recoverable() {
        for phase in 0..=4 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("journal");
            let mut journal = Journal::create(&path, sealer(), b"one").unwrap();
            let old = journal.head();
            let next = sealed(&*sealer(), &old.hash, b"two").unwrap();
            let new = LedgerHead {
                seq: old.seq + 1,
                hash: next.hash,
            };
            journal.file.write_all(&next.bytes).unwrap();
            journal.file.sync_all().unwrap();
            if phase >= 1 {
                journal.watermark.replace(new).unwrap();
            }
            if phase >= 2 {
                journal.watermark.dir.sync_all().unwrap();
            }
            if phase >= 3 {
                journal.watermark.replace(old).unwrap();
                journal.watermark.dir.sync_all().unwrap();
            }
            if phase >= 4 {
                journal.cut_back().unwrap();
            }
            drop(journal);
            let saved = Journal::watermark(&path).unwrap();
            assert_eq!(saved, if (1..=2).contains(&phase) { new } else { old });
            let (reopened, bodies) = Journal::open(&path, sealer(), Some(saved)).unwrap();
            assert_eq!(reopened.head(), if phase == 4 { old } else { new });
            assert_eq!(bodies.len() as u64, reopened.head().seq);
            assert_eq!(Journal::watermark(&path).unwrap(), reopened.head());
        }
    }
}
