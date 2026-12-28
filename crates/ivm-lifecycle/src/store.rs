// SPDX-License-Identifier: Apache-2.0
//! Files that outlive machines: artifacts, and the results that others can see.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ivm_devices::Workspace;
use ivm_proto::{Epoch, Sha256Digest, TaskId, random_hex};
use serde::{Deserialize, Serialize};

use crate::journal::sync_dir;

/// The largest file that is kept, in bytes.
const MAX_ARTIFACT: u64 = 64 << 20;
/// The largest file with a credential, in bytes.
const MAX_SECRET: u64 = 1 << 20;

/// Make a directory for the owner only, unless it is there.
pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        result => result,
    }
}

/// Write a new file, for the owner only, and wait for the disk.
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Read a regular file that is in `dir`. What the guest could not read there, such as
/// what a symbolic link leads to, is refused here as well.
pub(crate) fn read_inside(dir: &Path, path: &str) -> io::Result<Vec<u8>> {
    let file = Workspace::open(dir)?.file(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_ARTIFACT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ARTIFACT {
        let why = format!("{path} has more than {MAX_ARTIFACT} bytes");
        return Err(io::Error::new(io::ErrorKind::FileTooLarge, why));
    }
    Ok(bytes)
}

/// Read a file with a credential, wherever the operator has put it. Whoever does so cannot
/// be interrupted, so it has to be a regular file: a pipe might never have a writer, and a
/// device might never end.
pub(crate) fn read_secret(path: &Path) -> io::Result<String> {
    // Without this, opening a pipe already waits for the other side.
    let flags = libc::O_NONBLOCK | libc::O_NOCTTY;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?;
    if !file.metadata()?.is_file() {
        let why = "it is not a regular file";
        return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    }
    let mut text = String::new();
    file.take(MAX_SECRET + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_SECRET {
        let why = format!("it has more than {MAX_SECRET} bytes");
        return Err(io::Error::new(io::ErrorKind::FileTooLarge, why));
    }
    Ok(text)
}

fn is_staged(entry: &fs::DirEntry) -> bool {
    entry.file_name().to_string_lossy().starts_with("tmp-")
}

/// Files by the digest of their contents.
#[derive(Debug, Clone)]
pub struct Blobs(PathBuf);

impl Blobs {
    /// Nobody else may use the directory yet.
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        private_dir(&dir)?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            // A crash has left it.
            if is_staged(&entry) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Self(dir))
    }

    fn path(&self, digest: &Sha256Digest) -> PathBuf {
        self.0.join(digest.to_string())
    }

    pub fn put(&self, bytes: &[u8]) -> io::Result<Sha256Digest> {
        let digest = Sha256Digest::of(bytes);
        if self.get(&digest).is_err() {
            let staged = self.0.join(format!("tmp-{}", random_hex()));
            write_new(&staged, bytes)?;
            fs::rename(&staged, self.path(&digest))?;
        }
        // A previous publisher may have renamed the file but failed to sync its name.
        sync_dir(&self.0)?;
        Ok(digest)
    }

    /// Fails if the file is not what it was.
    pub fn get(&self, digest: &Sha256Digest) -> io::Result<Vec<u8>> {
        let bytes = fs::read(self.path(digest))?;
        if Sha256Digest::of(&bytes) != *digest {
            let why = format!("artifact {digest} was changed");
            return Err(io::Error::new(io::ErrorKind::InvalidData, why));
        }
        Ok(bytes)
    }

    /// Remove all but those that `keep` wants, or that are being written. Returns how
    /// many.
    pub fn retain(&self, keep: impl Fn(&Sha256Digest) -> bool) -> io::Result<u64> {
        let mut removed = 0;
        for entry in fs::read_dir(&self.0)? {
            let entry = entry?;
            if is_staged(&entry) {
                continue;
            }
            let digest = entry.file_name().to_str().and_then(|n| n.parse().ok());
            if !digest.is_some_and(|d| keep(&d)) {
                fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// What the sink knows about a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub job: TaskId,
    pub epoch: Epoch,
    pub artifact: Sha256Digest,
}

#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    #[error("epoch {epoch} of the job has passed, {floor} is the first that may publish")]
    Stale { epoch: Epoch, floor: Epoch },
    /// There is a result already, of another epoch or with other contents.
    #[error("there is another result of the job, of epoch {}", .0.epoch)]
    Conflict(Box<Receipt>),
    #[error("results are not readable: {0}")]
    Io(#[from] io::Error),
}

/// Where results become final. There is one for each job, forever.
///
/// It does not rely on the manager: it has its own record of the epochs that may not
/// publish any more, and decides with a lock on that. So not even a manager that was
/// stopped in the middle of a commit, and goes on when another has taken over, can
/// get in a result that is out of date, or a second one.
#[derive(Debug, Clone)]
pub struct Sink(PathBuf);

impl Sink {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        private_dir(&dir)?;
        private_dir(&dir.join("fences"))?;
        private_dir(&dir.join("final"))?;
        Ok(Self(dir))
    }

    /// Where the result of a job is, if there is one.
    pub fn path(&self, job: &TaskId) -> PathBuf {
        self.0.join("final").join(job.as_str()).join("artifact")
    }

    /// Until the file is dropped, nobody else changes anything.
    fn lock(&self) -> io::Result<File> {
        let mut options = OpenOptions::new();
        let options = options.create(true).truncate(false).write(true).mode(0o600);
        let file = options.open(self.0.join("lock"))?;
        file.lock()?;
        Ok(file)
    }

    fn floor(&self, job: &TaskId) -> io::Result<Epoch> {
        match fs::read_to_string(self.0.join("fences").join(job.as_str())) {
            Ok(text) => text
                .parse()
                .map(Epoch)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Epoch::FIRST),
            Err(e) => Err(e),
        }
    }

    /// Refuse results of epochs before `epoch` from now on.
    pub fn fence(&self, job: &TaskId, epoch: Epoch) -> io::Result<()> {
        let _lock = self.lock()?;
        let dir = self.0.join("fences");
        if self.floor(job)? < epoch {
            let staged = self.0.join(format!("tmp-{}", random_hex()));
            write_new(&staged, epoch.to_string().as_bytes())?;
            fs::rename(&staged, dir.join(job.as_str()))?;
        }
        sync_dir(&dir)
    }

    /// What was published for a job. Fails if something was, and it is not complete.
    pub fn receipt(&self, job: &TaskId) -> io::Result<Option<Receipt>> {
        let dir = self.0.join("final").join(job.as_str());
        // Before looking into it: it appears with all that is in it, so whatever is missing
        // after that was lost.
        match fs::symlink_metadata(&dir) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        match fs::read(dir.join("receipt")) {
            Ok(bytes) => {
                let receipt: Receipt = serde_json::from_slice(&bytes)?;
                let artifact = read_inside(&dir, "artifact")?;
                if receipt.job != *job || Sha256Digest::of(&artifact) != receipt.artifact {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "result does not match its receipt",
                    ));
                }
                Ok(Some(receipt))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "there is a result without its receipt",
            )),
            Err(e) => Err(e),
        }
    }

    /// Wait until the results that are there would also be after a crash.
    pub(crate) fn sync(&self) -> io::Result<()> {
        sync_dir(&self.0.join("final"))
    }

    /// Make `bytes` the result of a job. Doing so again is no error, and changes
    /// nothing. Returns whether it was the first time.
    pub fn publish(&self, job: &TaskId, epoch: Epoch, bytes: &[u8]) -> Result<bool, SinkError> {
        // It could never be read again.
        if bytes.len() as u64 > MAX_ARTIFACT {
            let why = format!("the result has more than {MAX_ARTIFACT} bytes");
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, why).into());
        }
        let _lock = self.lock()?;
        let receipt = Receipt {
            job: job.clone(),
            epoch,
            artifact: Sha256Digest::of(bytes),
        };
        match self.receipt(job)? {
            Some(old) if old == receipt => {
                self.sync()?;
                return Ok(false);
            }
            Some(old) => return Err(SinkError::Conflict(Box::new(old))),
            None => {}
        }
        let floor = self.floor(job)?;
        if epoch < floor {
            return Err(SinkError::Stale { epoch, floor });
        }
        let staged = self.0.join(format!("tmp-{}", random_hex()));
        private_dir(&staged)?;
        write_new(&staged.join("artifact"), bytes)?;
        let text = serde_json::to_vec(&receipt).map_err(io::Error::from)?;
        write_new(&staged.join("receipt"), &text)?;
        sync_dir(&staged)?;
        let dir = self.0.join("final");
        // Fails if it is there, since directories are not replaced unless empty.
        fs::rename(&staged, dir.join(job.as_str()))?;
        self.sync()?;
        Ok(true)
    }

    /// Remove what a crash has left. Nobody else may use the sink meanwhile.
    pub fn clean(&self) -> io::Result<()> {
        let _lock = self.lock()?;
        for entry in fs::read_dir(&self.0)? {
            let entry = entry?;
            if is_staged(&entry) {
                match entry.file_type()?.is_dir() {
                    true => fs::remove_dir_all(entry.path())?,
                    false => fs::remove_file(entry.path())?,
                }
            }
        }
        Ok(())
    }
}

/// Makes sure that there is one manager for a directory. `None` if there is another.
pub(crate) fn claim_dir(dir: &Path) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    let options = options.create(true).truncate(false).write(true).mode(0o600);
    let file = options.open(dir.join("LOCK"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::thread;

    use super::*;

    fn job() -> TaskId {
        TaskId::new("job").unwrap()
    }

    #[test]
    fn a_readable_artifact_is_not_acknowledged_until_its_directory_syncs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("blobs");
        let blobs = Blobs::open(dir.clone()).unwrap();
        let digest = Sha256Digest::of(b"artifact");
        // Allow rename and lookup, but deny opening the directory for sync.
        let permit = |mode| fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        permit(0o300);
        let first = blobs.put(b"artifact");
        let visible = blobs.get(&digest);
        let retry = blobs.put(b"artifact");
        permit(0o700);
        assert_eq!(visible.unwrap(), b"artifact");
        for result in [first, retry] {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        let inode = || fs::metadata(blobs.path(&digest)).unwrap().ino();
        let before = inode();
        assert_eq!(blobs.put(b"artifact").unwrap(), digest);
        assert_eq!(inode(), before);
    }

    #[test]
    fn visible_fences_and_results_also_require_a_directory_sync_on_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("results");
        let sink = Sink::open(dir.clone()).unwrap();
        let permit = |name, mode| {
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
        };
        permit("fences", 0o300);
        let first = sink.fence(&job(), Epoch(3));
        let floor = sink.floor(&job());
        let retry = sink.fence(&job(), Epoch(2));
        permit("fences", 0o700);
        assert_eq!(floor.unwrap(), Epoch(3));
        for result in [first, retry] {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        sink.fence(&job(), Epoch(2)).unwrap();
        assert_eq!(sink.floor(&job()).unwrap(), Epoch(3));

        let publish = || sink.publish(&job(), Epoch(3), b"x");
        permit("final", 0o300);
        let first = publish();
        let visible = sink.receipt(&job());
        let retry = publish();
        permit("final", 0o700);
        assert_eq!(visible.unwrap().unwrap().artifact, Sha256Digest::of(b"x"));
        for result in [first, retry] {
            assert!(matches!(result, Err(SinkError::Io(e))
                if e.kind() == io::ErrorKind::PermissionDenied));
        }
        assert!(!publish().unwrap());
    }

    #[test]
    fn a_job_has_one_result_whoever_tries_and_however_often() {
        let tmp = tempfile::tempdir().unwrap();
        let sink = Sink::open(tmp.path().join("results")).unwrap();
        let firsts: Vec<_> = thread::scope(|scope| {
            let publish = |n: u64| {
                let sink = &sink;
                scope.spawn(move || sink.publish(&job(), Epoch(n), b"x").ok())
            };
            let threads: Vec<_> = (0..16).map(|n| publish(1 + n % 4)).collect();
            threads
                .into_iter()
                .filter_map(|t| t.join().unwrap())
                .collect()
        });
        assert_eq!(firsts.iter().filter(|first| **first).count(), 1);
        let receipt = sink.receipt(&job()).unwrap().unwrap();
        assert!(!sink.publish(&job(), receipt.epoch, b"x").unwrap());
        let other = sink.publish(&job(), receipt.epoch, b"y");
        assert!(matches!(other, Err(SinkError::Conflict(_))));
        assert_eq!(fs::read(sink.path(&job())).unwrap(), b"x");
    }

    #[test]
    fn what_could_not_be_read_again_is_not_published() {
        let tmp = tempfile::tempdir().unwrap();
        let sink = Sink::open(tmp.path().join("results")).unwrap();
        let mut bytes = vec![0; MAX_ARTIFACT as usize + 1];
        let refused = sink.publish(&job(), Epoch(1), &bytes);
        assert!(matches!(refused, Err(SinkError::Io(e))
            if e.kind() == io::ErrorKind::FileTooLarge));
        assert_eq!(sink.receipt(&job()).unwrap(), None);
        // Control: the largest one there can be.
        bytes.pop();
        assert!(sink.publish(&job(), Epoch(1), &bytes).unwrap());
        let receipt = sink.receipt(&job()).unwrap().unwrap();
        assert_eq!(receipt.artifact, Sha256Digest::of(&bytes));
    }

    #[test]
    fn a_result_that_has_lost_its_receipt_is_not_taken_for_none() {
        let tmp = tempfile::tempdir().unwrap();
        let sink = Sink::open(tmp.path().join("results")).unwrap();
        // Control: nothing was published.
        assert_eq!(sink.receipt(&job()).unwrap(), None);
        assert!(sink.publish(&job(), Epoch(1), b"x").unwrap());
        fs::remove_file(sink.path(&job()).with_file_name("receipt")).unwrap();
        let lost = sink.receipt(&job()).unwrap_err();
        assert_eq!(lost.kind(), io::ErrorKind::InvalidData);
        for epoch in [1, 2] {
            let refused = sink.publish(&job(), Epoch(epoch), b"x");
            assert!(matches!(refused, Err(SinkError::Io(_))));
        }
        assert_eq!(fs::read(sink.path(&job())).unwrap(), b"x");
    }

    #[test]
    fn results_of_an_epoch_that_has_passed_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let sink = Sink::open(tmp.path().join("results")).unwrap();
        sink.fence(&job(), Epoch(3)).unwrap();
        sink.fence(&job(), Epoch(2)).unwrap();
        let stale = sink.publish(&job(), Epoch(2), b"x");
        assert!(matches!(
            stale,
            Err(SinkError::Stale {
                floor: Epoch(3),
                ..
            })
        ));
        assert!(!sink.path(&job()).exists());
        assert!(sink.publish(&job(), Epoch(3), b"x").unwrap());
        // It cannot be told whether there is a fence, so nothing gets past it.
        let other = TaskId::new("other").unwrap();
        fs::write(tmp.path().join("results/fences/other"), "?").unwrap();
        assert!(matches!(
            sink.publish(&other, Epoch(9), b""),
            Err(SinkError::Io(_))
        ));
    }

    #[test]
    fn artifacts_are_checked_and_unused_ones_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let blobs = Blobs::open(tmp.path().join("blobs")).unwrap();
        let (a, b) = (blobs.put(b"a").unwrap(), blobs.put(b"b").unwrap());
        fs::write(blobs.path(&a), "changed").unwrap();
        assert!(blobs.get(&a).is_err());
        blobs.put(b"a").unwrap();
        assert_eq!(blobs.get(&a).unwrap(), b"a");
        // Somebody is about to rename this one.
        fs::write(tmp.path().join("blobs/tmp-1"), "").unwrap();
        assert_eq!(blobs.retain(|d| *d == a).unwrap(), 1);
        assert!(tmp.path().join("blobs/tmp-1").exists());
        Blobs::open(tmp.path().join("blobs")).unwrap();
        assert!(!tmp.path().join("blobs/tmp-1").exists());
        assert!(blobs.get(&b).is_err());
        assert!(blobs.get(&a).is_ok());
    }

    #[test]
    fn a_secret_that_would_never_end_or_come_is_refused_at_once() {
        use std::process::Command;
        use std::sync::mpsc;
        use std::time::Duration;
        let tmp = tempfile::tempdir().unwrap();
        let pipe = tmp.path().join("pipe");
        let made = Command::new("/usr/bin/mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let large = tmp.path().join("large");
        fs::write(&large, vec![b'x'; MAX_SECRET as usize + 1]).unwrap();
        for path in [pipe, "/dev/zero".into(), tmp.path().into(), large] {
            let (sender, receiver) = mpsc::channel();
            let wanted = path.clone();
            // If it waits, this must not wait for it.
            thread::spawn(move || sender.send(read_secret(&wanted).is_err()));
            let is_refused = receiver.recv_timeout(Duration::from_secs(10));
            assert_eq!(is_refused, Ok(true), "{}", path.display());
        }
        // Control: a file, also through a link, up to the largest one.
        let file = tmp.path().join("token");
        fs::write(&file, vec![b'x'; MAX_SECRET as usize]).unwrap();
        symlink("token", tmp.path().join("link")).unwrap();
        for name in ["token", "link"] {
            let text = read_secret(&tmp.path().join(name)).unwrap();
            assert_eq!(text.len() as u64, MAX_SECRET);
        }
    }

    #[test]
    fn files_outside_the_workspace_are_not_read() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("w");
        fs::create_dir(&dir).unwrap();
        fs::write(tmp.path().join("secret"), "x").unwrap();
        fs::write(dir.join("out"), "y").unwrap();
        symlink("../secret", dir.join("link")).unwrap();
        symlink("out", dir.join("inside")).unwrap();
        symlink("none", dir.join("dangling")).unwrap();
        assert_eq!(read_inside(&dir, "out").unwrap(), b"y");
        assert!(read_inside(&dir, "link").is_err());
        assert!(read_inside(&dir, "../secret").is_err());
        // The guest cannot read these either. In particular, it does not find that
        // there is nothing.
        for link in ["inside", "dangling"] {
            let denied = read_inside(&dir, link).unwrap_err();
            assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied, "{link}");
        }
        let none = read_inside(&dir, "none").unwrap_err();
        assert_eq!(none.kind(), io::ErrorKind::NotFound);
    }
}
