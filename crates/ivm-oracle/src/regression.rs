// SPDX-License-Identifier: Apache-2.0
//! Failures of the past that can be executed again.
//!
//! When a machine is about to fail, or was put back to where it was before it did, it is
//! frozen into an [`Archive`], with what must come out instead. A race is frozen with the
//! interrupt pending that causes it, a wrong limit with the input that is just beyond it.
//! Every later candidate has to go on from there, with its own code in the place of that
//! which has failed, and must not fail.
//!
//! The machine as it was frozen has to fail still. If it does not, the archive does not say
//! what it seems to, and nothing follows from what the candidate does.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ivm_devices::verifier::{Observation, Relation, Status};
use ivm_proto::intent::InvalidFrame;
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{Seal, SealError, Sealer, Sha256Digest};
use ivm_vmm::{CheckpointFile, HypervisorBackend, Vcpu, VmCheckpoint};

use crate::metamorphic::compare;
use crate::trial::{self, Code, Outcome, Program};

const INVENTORY: &[u8] = b"incierge-vm.regression.inventory.v1";
const DOMAIN: &[u8] = b"incierge-vm.regression.v1";
const MAGIC: [u8; 4] = *b"IVMH";
const MAX_OUTPUT: usize = 64 << 10;
const MAX_NAME: usize = 64;
/// Of a seal. A longer one is not read, so it is not written either.
const MAX_SEAL: usize = 64 << 10;
/// Of the list of all failures. A longer one is not read, so it is not written either.
const MAX_INVENTORY: usize = 16 << 20;

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("{0:?} is no name for a failure")]
    Name(String),
    #[error("the result that is right for {name} is too long, with {len} bytes")]
    Output { name: String, len: usize },
    #[error("cannot read or write the archive: {0}")]
    Io(#[from] io::Error),
    #[error("{name} is malformed: {error}")]
    Malformed { name: String, error: InvalidFrame },
    #[error("{name}: {error}")]
    Seal { name: String, error: SealError },
    /// The checkpoint is not the one that was archived.
    #[error("{0} has another checkpoint than when it was archived")]
    Replaced(String),
    /// Only what a run that has ended by itself returns can be compared to anything.
    #[error("{0} is to be frozen without a result that is right")]
    Expected(String),
    #[error(transparent)]
    Machine(#[from] ivm_vmm::Error),
}

/// A machine that is about to fail.
pub struct Regression {
    pub name: String,
    pub checkpoint: VmCheckpoint,
    pub expected: Outcome,
    /// Of the checkpoint.
    pub id: Sha256Digest,
}

/// Failures in a directory: for each a checkpoint, and a note sealed by the host that says
/// which one, and what is right.
pub struct Archive {
    dir: PathBuf,
    head: std::sync::Mutex<Sha256Digest>,
    sealer: Arc<dyn Sealer>,
}

fn check_name(name: &str) -> Result<(), ArchiveError> {
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if name.is_empty() || name.len() > MAX_NAME || !name.bytes().all(is_plain) {
        return Err(ArchiveError::Name(name.into()));
    }
    Ok(())
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn encode(name: &str, id: Sha256Digest, expected: &Outcome) -> Vec<u8> {
    let to = Writer::new().raw(&MAGIC).u16(1).text(name).digest(&id);
    to.u32(expected.exit).bytes(&expected.output).finish()
}

fn decode(bytes: &[u8]) -> Result<(String, Sha256Digest, Outcome), InvalidFrame> {
    let mut from = Reader::new(bytes);
    if from.array()? != MAGIC || from.u16()? != 1 {
        return Err(InvalidFrame("this is no note about a failure"));
    }
    let (name, id) = (from.text(MAX_NAME)?.to_owned(), from.digest()?);
    let expected = Outcome::completed(from.u32()?, from.bytes(MAX_OUTPUT)?);
    from.finish()?;
    Ok((name, id, expected))
}

fn encode_inventory(entries: &BTreeMap<String, Sha256Digest>) -> io::Result<Vec<u8>> {
    let to = Writer::new().u32(entries.len() as u32);
    let add = |to: Writer, (name, digest): (&String, _)| to.text(name).digest(digest);
    let inventory = entries.iter().fold(to, add).finish();
    match inventory.len() <= MAX_INVENTORY {
        true => Ok(inventory),
        false => Err(io::Error::other(
            "the archive cannot take any more failures",
        )),
    }
}

impl Archive {
    pub fn create(dir: impl Into<PathBuf>, sealer: Arc<dyn Sealer>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir(&dir)?;
        let archive = Self {
            dir,
            sealer,
            head: std::sync::Mutex::new(Sha256Digest::ZERO),
        };
        archive.publish(&Default::default())?;
        Ok(archive)
    }

    /// `body` with its seal, as it is read again.
    fn sealed(&self, domain: &[u8], body: &[u8]) -> Result<Vec<u8>, SealError> {
        let seal = self.sealer.seal(domain, &Sha256Digest::of(body))?;
        match seal.0.len() <= MAX_SEAL {
            true => Ok(Writer::new().bytes(body).bytes(&seal.0).finish()),
            false => Err(SealError::Unavailable(
                "the seal is too long to be read again".into(),
            )),
        }
    }

    fn publish(&self, entries: &BTreeMap<String, Sha256Digest>) -> io::Result<()> {
        use std::io::Write;
        let inventory = encode_inventory(entries)?;
        let contents = self
            .sealed(INVENTORY, &inventory)
            .map_err(io::Error::other)?;
        // Left by one that was interrupted. Whoever publishes has the lock.
        remove(&self.dir.join("pending"))?;
        let mut file = fs::File::create_new(self.dir.join("pending"))?;
        file.write_all(&contents)?;
        file.sync_all()?;
        fs::rename(self.dir.join("pending"), self.dir.join("manifest"))?;
        // From here on this is what is in the directory, also if the sync fails.
        *self.head.lock().unwrap() = Sha256Digest::of(&inventory);
        fs::File::open(&self.dir)?.sync_all()
    }

    fn inventory(&self) -> Result<BTreeMap<String, Sha256Digest>, ArchiveError> {
        let bytes = fs::read(self.dir.join("manifest"))?;
        let malformed = |error| ArchiveError::Malformed {
            name: "manifest".into(),
            error,
        };
        let mut envelope = Reader::new(&bytes);
        let body = envelope.bytes(MAX_INVENTORY).map_err(malformed)?;
        let seal = Seal(envelope.bytes(MAX_SEAL).map_err(malformed)?.to_vec());
        envelope.finish().map_err(malformed)?;
        let digest = Sha256Digest::of(body);
        if digest != self.head() {
            return Err(ArchiveError::Replaced("manifest".into()));
        }
        self.sealer
            .check(INVENTORY, &digest, &seal)
            .map_err(|error| ArchiveError::Seal {
                name: "manifest".into(),
                error,
            })?;
        let mut from = Reader::new(body);
        let mut entries = BTreeMap::new();
        for _ in 0..from.u32().map_err(malformed)? {
            let name = from.text(MAX_NAME).map_err(malformed)?;
            check_name(name)?;
            if entries
                .insert(name.to_owned(), from.digest().map_err(malformed)?)
                .is_some()
            {
                return Err(ArchiveError::Replaced(name.into()));
            }
        }
        from.finish().map_err(malformed)?;
        // Nothing of what is in there may be missing. Other files are of a freeze that was
        // interrupted: they were never part of the archive, and are not looked at.
        for name in entries.keys() {
            if !self.checkpoint(name).is_file() || !self.note(name).is_file() {
                return Err(ArchiveError::Replaced("inventory".into()));
            }
        }
        Ok(entries)
    }

    /// Retain this digest outside the archive after each successful freeze.
    pub fn head(&self) -> Sha256Digest {
        *self.head.lock().unwrap()
    }

    /// A signature alone cannot distinguish a complete archive from a signed prefix.
    pub fn open(
        dir: impl Into<PathBuf>,
        sealer: Arc<dyn Sealer>,
        head: Sha256Digest,
    ) -> io::Result<Self> {
        let dir = dir.into();
        fs::File::open(dir.join("manifest"))?;
        Ok(Self {
            dir,
            sealer,
            head: std::sync::Mutex::new(head),
        })
    }

    fn checkpoint(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.machine"))
    }

    fn note(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.note"))
    }

    /// Add a machine that is about to fail, and what it should have returned. A name can be
    /// used only once. If this fails, the archive is as it was, unless [`Self::head`] has
    /// changed.
    pub fn freeze(
        &self,
        name: &str,
        checkpoint: &VmCheckpoint,
        expected: &Outcome,
    ) -> Result<(), ArchiveError> {
        check_name(name)?;
        let lock = fs::File::open(&self.dir)?;
        lock.lock()?;
        let mut entries = self.inventory()?;
        if expected.output.len() > MAX_OUTPUT {
            return Err(ArchiveError::Output {
                name: name.into(),
                len: expected.output.len(),
            });
        }
        if expected.status != Status::Completed {
            return Err(ArchiveError::Expected(name.into()));
        }
        // The names of files may not differ in case only.
        if entries.keys().any(|k| k.eq_ignore_ascii_case(name)) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
        }
        let before = self.head();
        self.discard(name)?;
        let frozen = self.add(name, checkpoint, expected, &mut entries);
        if frozen.is_err() && self.head() == before {
            // What cannot be removed now is ignored, and removed by the next attempt.
            let _ = self.discard(name);
        }
        frozen
    }

    /// Remove what an attempt to freeze `name` has left that did not succeed.
    fn discard(&self, name: &str) -> io::Result<()> {
        remove(&self.checkpoint(name))?;
        remove(&self.note(name))?;
        remove(&self.dir.join("pending"))
    }

    fn add(
        &self,
        name: &str,
        checkpoint: &VmCheckpoint,
        expected: &Outcome,
        entries: &mut BTreeMap<String, Sha256Digest>,
    ) -> Result<(), ArchiveError> {
        let id = checkpoint.save(&self.checkpoint(name))?;
        let note = encode(name, id, expected);
        let sealed = self.sealed(DOMAIN, &note);
        let contents = sealed.map_err(|error| ArchiveError::Seal {
            name: name.into(),
            error,
        })?;
        let mut file = fs::File::create_new(self.note(name))?;
        io::Write::write_all(&mut file, &contents)?;
        file.sync_all()?;
        entries.insert(name.into(), Sha256Digest::of(&contents));
        Ok(self.publish(entries)?)
    }

    /// All failures. If a single one was changed or is incomplete, none is returned: what is
    /// not checked any more must not go unnoticed.
    pub fn load(&self) -> Result<Vec<Regression>, ArchiveError> {
        let lock = fs::File::open(&self.dir)?;
        lock.lock_shared()?;
        self.inventory()?
            .into_iter()
            .map(|(name, hash)| self.load_one(&name, hash))
            .collect()
    }

    fn load_one(&self, name: &str, hash: Sha256Digest) -> Result<Regression, ArchiveError> {
        let malformed = |error| ArchiveError::Malformed {
            name: name.into(),
            error,
        };
        let contents = fs::read(self.note(name))?;
        if Sha256Digest::of(&contents) != hash {
            return Err(ArchiveError::Replaced(name.into()));
        }
        let mut from = Reader::new(&contents);
        let note = from.bytes(2 * MAX_OUTPUT).map_err(malformed)?;
        let seal = Seal(from.bytes(MAX_SEAL).map_err(malformed)?.to_vec());
        from.finish().map_err(malformed)?;
        let checked = self.sealer.check(DOMAIN, &Sha256Digest::of(note), &seal);
        checked.map_err(|error| ArchiveError::Seal {
            name: name.into(),
            error,
        })?;
        let (own_name, id, expected) = decode(note).map_err(malformed)?;
        let file = CheckpointFile::open(&self.checkpoint(name))?;
        if own_name != name || file.id() != id {
            return Err(ArchiveError::Replaced(name.into()));
        }
        Ok(Regression {
            name: own_name,
            checkpoint: file.load()?,
            expected,
            id,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Regression {
    /// Go on from the frozen machine with `code`, or with its own.
    fn replay<B: HypervisorBackend>(
        &self,
        host: &mut Vcpu<'_, B>,
        program: &Program,
        code: Option<&Code>,
        timeout: Duration,
    ) -> ivm_vmm::Result<Outcome> {
        let mut machine = self.checkpoint.vm_fork(1)?.remove(0);
        if let Some(code) = code {
            program.install(&mut machine, code)?;
        }
        Ok(trial::run(host, &mut machine, &program.layout, timeout))
    }

    /// Whether `code` still fails.
    pub fn observe<B: HypervisorBackend>(
        &self,
        host: &mut Vcpu<'_, B>,
        program: &Program,
        code: &Code,
        timeout: Duration,
    ) -> Observation {
        let mut replay = |code| {
            let outcome = self.replay(host, program, code, timeout);
            outcome.unwrap_or_else(|_| Outcome::unknown())
        };
        let control = replay(None);
        let seen = if control == self.expected || control == Outcome::unknown() {
            Outcome::unknown()
        } else {
            replay(Some(code))
        };
        compare(Relation::Regression, seen, self.expected.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_that_could_not_be_read_again_is_not_written() {
        // The count, and for each a length, a name and a digest.
        let most = (MAX_INVENTORY - 4) / encode_inventory(&entries(1)).unwrap()[4..].len();
        assert!(encode_inventory(&entries(most)).unwrap().len() <= MAX_INVENTORY);
        assert!(encode_inventory(&entries(most + 1)).is_err());
    }

    /// Its seals have this many bytes, and are all good.
    struct Verbose(usize);

    impl Sealer for Verbose {
        fn seal(&self, _: &[u8], _: &Sha256Digest) -> Result<Seal, SealError> {
            Ok(Seal(vec![7; self.0]))
        }

        fn check(&self, _: &[u8], _: &Sha256Digest, _: &Seal) -> Result<(), SealError> {
            Ok(())
        }
    }

    #[test]
    fn a_seal_that_could_not_be_read_again_is_not_written() {
        let tmp = tempfile::tempdir().unwrap();
        // Control: the longest one that is read.
        let dir = tmp.path().join("longest");
        let archive = Archive::create(&dir, Arc::new(Verbose(MAX_SEAL))).unwrap();
        assert!(archive.inventory().unwrap().is_empty());
        assert!(archive.sealed(DOMAIN, b"note").is_ok());

        let dir = tmp.path().join("longer");
        assert!(Archive::create(&dir, Arc::new(Verbose(MAX_SEAL + 1))).is_err());
        assert!(!dir.join("manifest").exists());
        // An archive that is there already stays as it was, and can still be read.
        let (dir, head) = (archive.dir.clone(), archive.head());
        let longer = Archive::open(dir, Arc::new(Verbose(MAX_SEAL + 1)), head).unwrap();
        assert!(longer.sealed(DOMAIN, b"note").is_err());
        assert!(longer.publish(&entries(1)).is_err());
        assert_eq!(longer.head(), head);
        assert!(archive.inventory().unwrap().is_empty());
    }

    fn entries(count: usize) -> BTreeMap<String, Sha256Digest> {
        let name = |n| format!("{n:0width$}", width = MAX_NAME);
        (0..count).map(|n| (name(n), Sha256Digest::ZERO)).collect()
    }
}
