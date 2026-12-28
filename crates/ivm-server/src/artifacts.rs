// SPDX-License-Identifier: Apache-2.0
//! Contents that are too long for the log, stored by their digest.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ivm_proto::Sha256Digest;

use crate::spine::{Unmeasurable, sync_dir};

pub(crate) struct Artifacts {
    dir: PathBuf,
}

impl Artifacts {
    pub(crate) fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// Store `contents`, durably.
    pub(crate) fn put(&self, contents: &[u8]) -> Result<Sha256Digest, Unmeasurable> {
        self.put_with_sync(contents, sync_dir)
    }

    fn put_with_sync(
        &self,
        contents: &[u8],
        sync: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<Sha256Digest, Unmeasurable> {
        let digest = Sha256Digest::of(contents);
        let write = || {
            if self.get(&digest).is_err() {
                let mut file = tempfile::NamedTempFile::new_in(&self.dir)?;
                file.write_all(contents)?;
                file.as_file().sync_all()?;
                file.persist(self.dir.join(digest.to_string()))?;
            }
            // A visible entry may still be awaiting another writer's directory sync.
            sync(&self.dir)
        };
        write().map_err(|e| Unmeasurable(format!("cannot store artifact {digest}: {e}")))?;
        Ok(digest)
    }

    /// The contents, which are checked to be the ones that were stored.
    pub(crate) fn get(&self, digest: &Sha256Digest) -> Result<Vec<u8>, Unmeasurable> {
        let contents = fs::read(self.dir.join(digest.to_string()))
            .map_err(|e| Unmeasurable(format!("artifact {digest}: {e}")))?;
        if Sha256Digest::of(&contents) != *digest {
            return Err(Unmeasurable(format!("artifact {digest} was altered")));
        }
        Ok(contents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_artifacts_need_a_successful_directory_sync_on_retry() {
        let dir = tempfile::tempdir().unwrap();
        let store = Artifacts::open(dir.path().into()).unwrap();
        let contents = b"published";
        let digest = Sha256Digest::of(contents);
        for _ in 0..3 {
            let result = store.put_with_sync(contents, |_| Err(io::Error::other("sync failed")));
            assert!(result.unwrap_err().to_string().contains("sync failed"));
            assert_eq!(store.get(&digest).unwrap(), contents);
        }
        assert_eq!(store.put(contents).unwrap(), digest);
        assert_eq!(store.put(contents).unwrap(), digest);
    }
}
