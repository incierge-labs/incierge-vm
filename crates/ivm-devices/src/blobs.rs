// SPDX-License-Identifier: Apache-2.0
//! Contents that are too large, or not text, for a frame: stored by their digest.
//!
//! A [`BlobStore`] is a directory of the host. A guest puts contents there from pages of
//! its RAM, and only their [reference](TypedBlobRef) goes over the bus. What it can get
//! from there, and pass on, is what is on the [`Shelf`] of its machine. To know a digest
//! is not enough.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ivm_proto::bus::{Device, Function};
use ivm_proto::types::random_hex;
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{ActionableRefusal, MediaType, RefusalCode, Sha256Digest, TypedBlobRef, blob};
use rustix::fs::{Mode, OFlags, open};

use crate::bus::{BusDevice, Context, Refusable, invalid, refuse};

/// The longest contents, in bytes.
pub const MAX_BLOB: u64 = 16 << 20;
/// How many contents one machine can refer to.
const MAX_ON_SHELF: usize = 1024;

/// The contents that the host has.
#[derive(Debug, Clone)]
pub struct BlobStore {
    dir: Arc<PathBuf>,
}

impl BlobStore {
    /// Use the directory `dir`, which is created if it does not exist. It stays the same one
    /// if the working directory of the process changes.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = std::path::absolute(dir.into())?;
        fs::create_dir_all(&dir)?;
        Ok(Self { dir: Arc::new(dir) })
    }

    pub fn path(&self, digest: &Sha256Digest) -> PathBuf {
        self.dir.join(digest.to_string())
    }

    /// Store `contents`, durably. Fails if they are longer than [`MAX_BLOB`].
    pub fn put(&self, contents: &[u8], media_type: MediaType) -> io::Result<TypedBlobRef> {
        if contents.len() as u64 > MAX_BLOB {
            return Err(io::Error::other("the contents are too long"));
        }
        let blob = TypedBlobRef::of(contents, media_type);
        match self.get(&blob) {
            Ok(_) => {
                // The last writer may have stopped before the name was durable.
                self.sync_names()?;
                return Ok(blob);
            }
            // Repair damaged regular files, but leave special objects alone.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) => {}
            Err(e) => return Err(e),
        }
        let staged = self.dir.join(format!("tmp-{}", random_hex()));
        let write = || {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&staged)?;
            file.write_all(contents)?;
            file.sync_all()?;
            fs::rename(&staged, self.path(&blob.sha256))?;
            self.sync_names()
        };
        write().inspect_err(|_| drop(fs::remove_file(&staged)))?;
        Ok(blob)
    }

    /// Have the names of all files survive a crash.
    fn sync_names(&self) -> io::Result<()> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        File::from(open(self.dir.as_path(), flags, Mode::empty())?).sync_all()
    }

    /// What is in the file for `digest`, whatever that is, but no more than can be stored.
    fn read(&self, digest: &Sha256Digest) -> io::Result<Vec<u8>> {
        // A FIFO can block in open itself. Check the opened descriptor so a
        // replacement between path lookup and read cannot change its type.
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = File::from(open(self.path(digest), flags, Mode::empty())?);
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("a blob must be a regular file"));
        }
        let mut contents = Vec::new();
        file.take(MAX_BLOB + 1).read_to_end(&mut contents)?;
        if contents.len() as u64 > MAX_BLOB {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the contents are too long",
            ));
        }
        Ok(contents)
    }

    /// The contents with this digest, of which nothing else is known.
    pub(crate) fn get_by_digest(&self, digest: &Sha256Digest) -> io::Result<Vec<u8>> {
        let contents = self.read(digest)?;
        if Sha256Digest::of(&contents) != *digest {
            return Err(io::Error::other(format!("blob {digest} was altered")));
        }
        Ok(contents)
    }

    /// The contents, which are checked to be the ones that were stored.
    pub fn get(&self, blob: &TypedBlobRef) -> io::Result<Vec<u8>> {
        if blob.size_bytes > MAX_BLOB {
            return Err(io::Error::other("the contents are too long"));
        }
        let contents = self.read(&blob.sha256)?;
        if !blob.matches(&contents) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("blob {} was altered", blob.sha256),
            ));
        }
        Ok(contents)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// The contents that one machine may refer to. Clones are the same shelf.
#[derive(Debug, Clone)]
pub struct Shelf {
    store: BlobStore,
    blobs: Arc<Mutex<BTreeMap<Sha256Digest, TypedBlobRef>>>,
}

impl Shelf {
    pub fn new(store: BlobStore) -> Self {
        Self {
            store,
            blobs: Arc::default(),
        }
    }

    /// One for a copy of the machine, with the same contents on it for now.
    #[must_use]
    pub fn fork(&self) -> Self {
        Self {
            store: self.store.clone(),
            blobs: Arc::new(Mutex::new(self.blobs().clone())),
        }
    }

    /// One with these on it, as [`Self::entries`] has returned them. That never are more than
    /// a machine can refer to. Of a longer list, the machine does not get the rest.
    pub fn with_entries(store: BlobStore, entries: Vec<TypedBlobRef>) -> Self {
        let mut blobs = BTreeMap::new();
        for blob in entries {
            if blobs.len() < MAX_ON_SHELF || blobs.contains_key(&blob.sha256) {
                blobs.insert(blob.sha256, blob);
            }
        }
        Self {
            store,
            blobs: Arc::new(Mutex::new(blobs)),
        }
    }

    /// What the machine has, without the contents.
    pub fn entries(&self) -> Vec<TypedBlobRef> {
        self.blobs().values().cloned().collect()
    }

    pub fn store(&self) -> &BlobStore {
        &self.store
    }

    fn blobs(&self) -> MutexGuard<'_, BTreeMap<Sha256Digest, TypedBlobRef>> {
        self.blobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Store contents and let the machine have them.
    pub fn put(&self, contents: &[u8], media_type: MediaType) -> Refusable<TypedBlobRef> {
        let digest = Sha256Digest::of(contents);
        let mut blobs = self.blobs();
        if let Some(earlier) = blobs.get(&digest)
            && earlier.media_type != media_type
        {
            let why = format!("{digest} is {} already", earlier.media_type);
            return refuse(RefusalCode::MediaDenied, why);
        }
        if blobs.len() >= MAX_ON_SHELF && !blobs.contains_key(&digest) {
            let why = "this machine has too many contents already";
            return refuse(RefusalCode::ResourceLimit, why);
        }
        let blob = self.store.put(contents, media_type).map_err(|e| {
            ActionableRefusal::new(RefusalCode::Internal, format!("cannot store: {e}"))
        })?;
        blobs.insert(digest, blob.clone());
        Ok(blob)
    }

    /// Get contents that are on the shelf, exactly as `wanted` says.
    pub fn get(&self, wanted: &TypedBlobRef) -> Refusable<Vec<u8>> {
        if self.blobs().get(&wanted.sha256) != Some(wanted) {
            let why = format!(
                "this machine has no {} of this type and size",
                wanted.sha256
            );
            return refuse(RefusalCode::NotFound, why);
        }
        self.store
            .get(wanted)
            .map_err(|e| ActionableRefusal::unmeasurable(e.to_string()))
    }

    fn find(&self, digest: &Sha256Digest) -> Option<TypedBlobRef> {
        self.blobs().get(digest).cloned()
    }

    /// Read what a frame has in it or refers to: `{media_type, inline: u8, data | blob}`.
    /// If both name a type, it must be the same.
    pub fn contents(&self, from: &mut Reader<'_>) -> Refusable<(MediaType, Vec<u8>)> {
        let media = MediaType::new(from.text(blob::MAX_MEDIA_TYPE)?)
            .map_err(|e| ActionableRefusal::new(RefusalCode::InvalidRequest, e.to_string()))?;
        if from.flag()? {
            let data = std::mem::replace(from, Reader::new(&[])).rest();
            return Ok((media, data.to_vec()));
        }
        let blob = TypedBlobRef::read(from)?;
        if blob.media_type != media {
            return refuse(RefusalCode::MediaDenied, "there are two different types");
        }
        Ok((media, self.get(&blob)?))
    }
}

/// [`Device::Blob`].
pub struct Blobs(pub Shelf);

impl BusDevice for Blobs {
    fn device(&self) -> Device {
        Device::Blob
    }

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>> {
        let mut from = Reader::new(body);
        match function {
            Function::BlobPut => {
                let (address, len) = (from.u64()?, from.u64()?);
                let media = MediaType::new(from.text(blob::MAX_MEDIA_TYPE)?);
                from.finish()?;
                let Ok(media) = media else {
                    return invalid("the media type is malformed");
                };
                if len > MAX_BLOB {
                    return refuse(RefusalCode::ResourceLimit, "the contents are too long");
                }
                let mut contents = vec![0; len as usize];
                if !contents.is_empty() && !context.memory.read(address, &mut contents) {
                    return invalid("the contents are not in RAM");
                }
                Ok(self.0.put(&contents, media)?.encode())
            }
            Function::BlobGet => {
                let digest = from.digest()?;
                let (offset, address, len) = (from.u64()?, from.u64()?, from.u64()?);
                from.finish()?;
                let Some(blob) = self.0.find(&digest) else {
                    return refuse(RefusalCode::NotFound, "this machine has no such contents");
                };
                // Zero selects the descriptor reply. Never perform a second DMA write
                // to a supplied address, even when it names writable kernel RAM.
                if address != 0 || offset > blob.size_bytes {
                    return invalid("invalid blob destination or offset");
                }
                // What a restored shelf says about a size was not checked by anybody.
                if blob.size_bytes > MAX_BLOB {
                    return refuse(RefusalCode::ResourceLimit, "the contents are too long");
                }
                let left = (blob.size_bytes - offset).min(len) as usize;
                if left + 8 > context.reply_space {
                    return refuse(RefusalCode::ResourceLimit, "blob reply too large");
                }
                let contents = self.0.get(&blob)?;
                Ok(Writer::new()
                    .u64(left as u64)
                    .raw(&contents[offset as usize..][..left])
                    .finish())
            }
            _ => invalid("this device has no such function"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::testing::{Machine, refused};

    #[test]
    fn a_fifo_is_never_read_or_replaced_as_a_blob() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        let blob = TypedBlobRef::of(b"proof", MediaType::text());
        let path = store.path(&blob.sha256);
        let other = store.clone();
        let reference = blob.clone();
        crate::testing::with_unconnected_fifo(&path, move || {
            assert!(other.get(&reference).is_err());
            assert!(other.get_by_digest(&reference.sha256).is_err());
            assert!(other.put(b"proof", MediaType::text()).is_err());
        });
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"wrong").unwrap();
        assert!(store.get(&blob).is_err());
        assert_eq!(store.put(b"proof", MediaType::text()).unwrap(), blob);
        assert_eq!(store.get_by_digest(&blob.sha256).unwrap(), b"proof");
    }

    #[test]
    fn contents_are_not_stored_until_their_name_is_durable() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let mode = |mode| fs::set_permissions(store.dir(), fs::Permissions::from_mode(mode));
        // Files can be made and renamed in there, but the directory cannot be opened, and so
        // not be synchronized.
        mode(0o300).unwrap();
        let first = store.put(b"kept", MediaType::text());
        let is_named = store.path(&Sha256Digest::of(b"kept")).exists();
        let again = store.put(b"kept", MediaType::text());
        mode(0o700).unwrap();
        assert!(first.is_err() && is_named);
        assert!(again.is_err(), "the name is not durable yet");
        // Control: once that is possible, it is stored.
        let blob = store.put(b"kept", MediaType::text()).unwrap();
        assert_eq!(store.get(&blob).unwrap(), b"kept");
    }

    #[test]
    fn a_store_does_not_depend_on_the_working_directory() {
        // Tests share that directory, so this one does not change it. What matters is that
        // no path of the store is resolved against it later.
        let here = std::env::current_dir().unwrap();
        let dir = tempfile::tempdir_in(&here).unwrap();
        let relative = dir.path().strip_prefix(&here).unwrap().join("blobs");
        assert!(relative.is_relative());
        let store = BlobStore::open(&relative).unwrap();
        assert_eq!(store.dir(), here.join(&relative));
        let blob = store.put(b"kept", MediaType::text()).unwrap();
        assert!(store.path(&blob.sha256).is_absolute());
        // Control: it is the directory that was meant.
        let same = BlobStore::open(dir.path().join("blobs")).unwrap();
        assert_eq!(same.dir(), store.dir());
        assert_eq!(same.get(&blob).unwrap(), b"kept");
    }

    #[test]
    fn a_restored_size_that_cannot_be_is_refused() {
        let mut m = Machine::worker();
        let kept = m.put(b"kept", "text/plain");
        let get = Writer::new().digest(&kept.sha256);
        let get = get.u64(0).u64(0).u64(u64::MAX).finish();
        for size_bytes in [MAX_BLOB + 1, u64::MAX] {
            let entry = TypedBlobRef {
                size_bytes,
                ..kept.clone()
            };
            let shelf = Shelf::with_entries(m.shelf.store().clone(), vec![entry]);
            m.bus.insert(Blobs(shelf)).unwrap();
            m.attach(Device::Blob).unwrap();
            refused(m.call(Function::BlobGet, &get), RefusalCode::ResourceLimit);
        }
        // Control: with its true size, the same request gets it.
        let shelf = Shelf::with_entries(m.shelf.store().clone(), vec![kept]);
        m.bus.insert(Blobs(shelf)).unwrap();
        m.attach(Device::Blob).unwrap();
        let reply = m.call(Function::BlobGet, &get).unwrap();
        assert_eq!(reply, Writer::new().u64(4).raw(b"kept").finish());
    }

    #[test]
    fn a_restored_shelf_holds_no_more_than_any_other() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        let kept = store.put(b"kept", MediaType::text()).unwrap();
        let mut entries = vec![kept.clone()];
        entries.extend(
            (0..MAX_ON_SHELF as u64).map(|n| TypedBlobRef::of(&n.to_le_bytes(), MediaType::text())),
        );
        assert_eq!(entries.len(), MAX_ON_SHELF + 1);
        let last = entries[MAX_ON_SHELF].clone();
        let shelf = Shelf::with_entries(store.clone(), entries.clone());
        assert_eq!(shelf.entries().len(), MAX_ON_SHELF);
        assert_eq!(shelf.find(&last.sha256), None);
        let refusal = shelf.put(b"another", MediaType::text()).unwrap_err();
        assert_eq!(refusal.refusal_code, RefusalCode::ResourceLimit);
        // Control: as many as there can be are all there, and can be read.
        entries.pop();
        let full = Shelf::with_entries(store, entries.clone());
        assert!(
            entries
                .iter()
                .all(|e| full.find(&e.sha256).as_ref() == Some(e))
        );
        assert_eq!(full.get(&kept).unwrap(), b"kept");
    }
}
