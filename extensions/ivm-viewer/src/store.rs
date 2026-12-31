// SPDX-License-Identifier: Apache-2.0
//! Reads bodies from beside the ledger, and hashes them every single time.
//!
//! Nothing here writes. Of the control directory only cold segments and
//! referenced CAS blobs are opened. The operator's token and the sealed keys are never read.

use crate::integrity::Found;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Exactly 64 lowercase hexadecimal digits, so that no name can leave its directory.
pub fn is_digest(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// Reject links before opening files. On Darwin also require a link-free path
// at open time, including intermediate components under the control root.
pub(crate) fn regular(path: &Path) -> std::io::Result<File> {
    use std::io::{Error, ErrorKind};
    if path.file_name().is_some_and(|n| {
        let name = n.to_string_lossy().to_ascii_lowercase();
        name == "operator.token" || name.starts_with("signing.")
    }) || path.ancestors().any(|p| {
        p.file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("artifacts"))
            && p.parent().and_then(Path::file_name).is_some_and(|n| {
                n.to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(".control")
            })
    }) {
        return Err(Error::new(ErrorKind::PermissionDenied, "private input"));
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(Error::other("refusing a shared inode"));
        }
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        options.custom_flags(0x20000000 | 4); // O_NOFOLLOW_ANY | O_NONBLOCK
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0x8000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0x20000;
        #[cfg(target_os = "linux")]
        options.custom_flags(O_NOFOLLOW | 0x800); // O_NONBLOCK
    }
    #[cfg(windows)]
    let file = ivm_windows_fs::open(&mut options, path)?;
    #[cfg(not(windows))]
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() || opened.nlink() != 1 {
            return Err(Error::other("file changed during open"));
        }
    }
    Ok(file)
}

pub(crate) fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    regular(path)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[derive(Debug, Clone)]
pub struct Store {
    pub ledger: PathBuf,
    pub control: PathBuf,
}

impl Store {
    pub fn beside(ledger: &Path) -> Self {
        // Resolve only the user-supplied parent (e.g. the system temp directory).
        let ledger = ledger
            .parent()
            .zip(ledger.file_name())
            .and_then(|(p, n)| Some(p.canonicalize().ok()?.join(n)))
            .unwrap_or_else(|| ledger.to_owned());
        let mut control = ledger.as_os_str().to_owned();
        control.push(".control");
        Self {
            ledger: ledger.to_owned(),
            control: control.into(),
        }
    }

    pub fn segments(&self) -> PathBuf {
        self.control.join("spine/cold")
    }

    pub fn cas(&self) -> PathBuf {
        self.control.join("cas/blobs")
    }

    pub(crate) fn directory(&self, path: &Path) -> std::io::Result<&Self> {
        for dir in [self.control.as_path(), path.parent().unwrap(), path] {
            if !fs::symlink_metadata(dir)?.is_dir() {
                return Err(std::io::Error::other("expected a directory without links"));
            }
        }
        Ok(self)
    }

    fn open(&self, name: &str) -> Result<File, Found> {
        if !is_digest(name) {
            return Err(Found::Unreadable("malformed digest".into()));
        }
        let dir = self.cas();
        self.directory(&dir)
            .and_then(|_| regular(&dir.join(name)))
            .map_err(|e| match e.kind() {
                ErrorKind::NotFound => Found::Absent,
                _ => Found::Unreadable(e.to_string()),
            })
    }

    /// Read and hash all of it. The size alone would prove nothing.
    pub fn find(&self, name: &str) -> Found {
        let mut file = match self.open(name) {
            Ok(file) => file,
            Err(found) => return found,
        };
        let (mut hash, mut bytes, mut buffer) = (Sha256::new(), 0, vec![0; 1 << 16]);
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    hash.update(&buffer[..n]);
                    bytes += n as u64;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Found::Unreadable(e.to_string()),
            }
        }
        Found::Body {
            sha256: hex(&hash.finalize()),
            bytes,
        }
    }

    /// Hash the exact buffer being returned. Never expose an unchecked preview.
    pub(crate) fn verified(&self, name: &str) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open(name).ok()?.read_to_end(&mut bytes).ok()?;
        (sha256(&bytes) == name).then_some(bytes)
    }

    pub(crate) fn text(&self, name: &str) -> Option<String> {
        self.verified(name)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// Changes whenever a file that the viewer reads was written, added or removed.
    pub fn fingerprint(&self) -> String {
        let mut hash = Sha256::new();
        let mut note = |path: &Path| {
            hash.update(path.as_os_str().as_encoded_bytes());
            if let Ok(meta) = fs::symlink_metadata(path) {
                hash.update(meta.len().to_le_bytes());
                if let Ok(age) = meta
                    .modified()
                    .map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default())
                {
                    hash.update(age.as_nanos().to_le_bytes());
                }
            }
        };
        note(&self.ledger);
        for dir in [self.segments(), self.cas()] {
            if self.directory(&dir).is_err() {
                continue;
            }
            let mut names: Vec<_> = fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .collect();
            names.sort();
            for path in names {
                note(&path);
            }
        }
        hex(&hash.finalize())[..16].to_owned()
    }
}
