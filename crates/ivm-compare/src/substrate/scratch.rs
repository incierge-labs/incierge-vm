// SPDX-License-Identifier: Apache-2.0
//! Files that are gone with whoever has them, also if the process ends in the meantime.

use std::collections::BTreeSet;
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// All files of a kind that there are now.
pub struct Registry(Mutex<BTreeSet<PathBuf>>);

/// Those of this process.
static ALL: Registry = Registry::new();

impl Registry {
    const fn new() -> Self {
        Self(Mutex::new(BTreeSet::new()))
    }

    fn lock(&self) -> MutexGuard<'_, BTreeSet<PathBuf>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have `make` create a file at a new path.
    fn create<T>(
        &'static self,
        make: impl FnOnce(&Path) -> io::Result<T>,
    ) -> io::Result<(Scratch, T)> {
        let path = std::env::temp_dir().join(ivm_proto::random_hex());
        // Until it is there, nobody else can remove all, and miss it.
        let mut files = self.lock();
        match make(&path) {
            Ok(made) => {
                files.insert(path.clone());
                let registry = self;
                Ok((Scratch { path, registry }, made))
            }
            Err(e) => {
                // It may be there in part.
                let _ = std::fs::remove_file(&path);
                Err(e)
            }
        }
    }

    /// Remove all files. There cannot be another one until the result is dropped.
    fn clear(&self) -> MutexGuard<'_, BTreeSet<PathBuf>> {
        let mut files = self.lock();
        for path in std::mem::take(&mut *files) {
            let _ = std::fs::remove_file(path);
        }
        files
    }
}

/// A file that is removed when this is dropped, or by [`exit`].
pub struct Scratch {
    path: PathBuf,
    registry: &'static Registry,
}

impl Scratch {
    /// Have `make` create a file at a new path. It is not to create another one of these.
    pub fn create<T>(make: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<(Self, T)> {
        ALL.create(make)
    }
}

impl Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let mut files = self.registry.lock();
        if files.remove(&self.path) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// End the process at once, whatever its other threads do. Nothing is dropped then, so the
/// files are removed here.
pub fn exit() -> ! {
    let _none = ALL.clear();
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_that_nobody_has_dropped_are_removed_at_the_end() {
        // The other tests go on, so this is not to remove their files.
        static OWN: Registry = Registry::new();
        let write = |path: &Path| std::fs::write(path, "x");
        let (first, ()) = OWN.create(write).unwrap();
        let (second, ()) = OWN.create(write).unwrap();
        assert!(first.exists() && second.exists());
        // Control: one is gone with its owner, and the other one stays.
        let gone = first.to_path_buf();
        drop(first);
        assert!(!gone.exists() && second.exists());
        assert!(OWN.clear().is_empty());
        assert!(!second.exists());
        drop(second);
    }

    #[test]
    fn nothing_is_left_of_a_file_that_could_not_be_made() {
        static OWN: Registry = Registry::new();
        let mut at = PathBuf::new();
        let made = OWN.create(|path| -> io::Result<()> {
            at = path.into();
            std::fs::write(path, "half")?;
            Err(io::Error::other("on purpose"))
        });
        assert!(made.is_err());
        assert!(!at.exists() && OWN.lock().is_empty());
    }
}
