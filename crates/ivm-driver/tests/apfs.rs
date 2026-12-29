// SPDX-License-Identifier: Apache-2.0
//! Tests against the real `clonefile(2)`. The temporary directory must be on
//! APFS, as it is by default on macOS.

use std::collections::BTreeSet;
use std::ffi::{CString, c_char, c_int, c_ulong, c_void};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use ivm_driver::tree::{self, hash_reader};
use ivm_driver::{Manifest, SnapshotStore, clone_file, clone_tree};
use ivm_proto::{BackendError, DiffEntry, Sha256Digest, SnapshotId};
use tempfile::TempDir;

const MIB: u64 = 1 << 20;
const IMAGE_LEN: u64 = 32 * MIB;

/// Bytes of storage that only `path` uses, as accounted by APFS: what deleting
/// it would free. Zero for a file that shares everything with a clone.
fn private_bytes(path: &Path) -> u64 {
    // <sys/attr.h>
    #[repr(C)]
    struct AttrList {
        bitmap_count: u16,
        reserved: u16,
        common: u32,
        vol: u32,
        dir: u32,
        file: u32,
        fork: u32,
    }
    #[repr(C, packed(4))]
    struct Reply {
        len: u32,
        private_size: i64,
    }
    const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x8;
    const FSOPT_ATTR_CMN_EXTENDED: c_ulong = 0x20;
    unsafe extern "C" {
        fn getattrlist(
            path: *const c_char,
            list: *mut c_void,
            buf: *mut c_void,
            size: usize,
            options: c_ulong,
        ) -> c_int;
    }

    // Blocks are only accounted for once they are allocated.
    File::open(path).unwrap().sync_all().unwrap();
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut list = AttrList {
        bitmap_count: 5,
        reserved: 0,
        common: 0,
        vol: 0,
        dir: 0,
        file: 0,
        fork: ATTR_CMNEXT_PRIVATESIZE,
    };
    let mut reply = Reply {
        len: 0,
        private_size: -1,
    };
    // SAFETY: the pointers are valid for the call, and the size is the reply's.
    let result = unsafe {
        getattrlist(
            c_path.as_ptr(),
            (&raw mut list).cast(),
            (&raw mut reply).cast(),
            size_of::<Reply>(),
            FSOPT_ATTR_CMN_EXTENDED,
        )
    };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    let len = reply.len;
    let private_size = reply.private_size;
    assert_eq!(len as usize, size_of::<Reply>());
    u64::try_from(private_size).unwrap()
}

/// A raw disk image of deterministic, incompressible content.
fn write_image(path: &Path) {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let words = std::iter::repeat_with(|| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x.to_le_bytes()
    });
    let bytes: Vec<u8> = words.take(IMAGE_LEN as usize / 8).flatten().collect();
    fs::write(path, bytes).unwrap();
}

/// Flip the bits of one byte in place.
fn flip_byte(path: &Path, offset: u64) {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut byte = [0];
    file.read_exact_at(&mut byte, offset).unwrap();
    file.write_all_at(&[!byte[0]], offset).unwrap();
}

fn sha256(path: &Path) -> Sha256Digest {
    hash_reader(File::open(path).unwrap()).unwrap()
}

fn digest(root: &Path) -> Sha256Digest {
    Manifest::scan(root).unwrap().digest()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn inode(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().ino()
}

fn names(dir: &Path) -> BTreeSet<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into())
        .collect()
}

const ENTRIES: [&str; 6] = ["etc", "etc/conf", "etc/empty", "link", "ro", "ro/data"];

/// A store and a workspace containing [`ENTRIES`].
struct Fixture {
    tmp: TempDir,
    store: SnapshotStore,
    ws: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::open(tmp.path().join("store")).unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("etc/empty")).unwrap();
        fs::write(ws.join("etc/conf"), "v1").unwrap();
        fs::create_dir(ws.join("ro")).unwrap();
        fs::write(ws.join("ro/data"), "locked").unwrap();
        chmod(&ws.join("ro"), 0o555);
        symlink("etc/conf", ws.join("link")).unwrap();
        Self { tmp, store, ws }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // `TempDir` cannot delete the contents of read-only directories.
        let _ = tree::remove(self.tmp.path());
    }
}

#[test]
fn image_clone_shares_storage_and_isolates_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let path = |name| tmp.path().join(name);
    let (parent, child, copy) = (path("parent"), path("child"), path("copy"));
    write_image(&parent);
    let original = sha256(&parent);
    // Control: the measurement does report storage that is not shared.
    assert_eq!(private_bytes(&parent), IMAGE_LEN);
    fs::write(&copy, fs::read(&parent).unwrap()).unwrap();
    assert_eq!(private_bytes(&copy), IMAGE_LEN);

    clone_file(&parent, &child).unwrap();
    assert_ne!(inode(&parent), inode(&child));
    assert_eq!(fs::metadata(&child).unwrap().len(), IMAGE_LEN);
    assert_eq!(sha256(&child), original);
    assert_eq!((private_bytes(&parent), private_bytes(&child)), (0, 0));

    flip_byte(&child, 5 * MIB + 1);
    let changed = sha256(&child);
    assert_ne!(changed, original);
    assert_eq!(sha256(&parent), original);
    let private = private_bytes(&child);
    assert!((1..=MIB).contains(&private), "{private} bytes unshared");

    // Isolation holds in the other direction too.
    flip_byte(&parent, 9 * MIB);
    assert_ne!(sha256(&parent), original);
    assert_eq!(sha256(&child), changed);
}

#[test]
fn clone_refuses_wrong_sources_and_existing_destinations() {
    let f = Fixture::new();
    let (file, link, new) = (f.ws.join("etc/conf"), f.ws.join("link"), f.path("new"));
    let taken = f.path("taken");
    fs::write(&taken, "precious").unwrap();

    let kind = |r: io::Result<()>| r.unwrap_err().kind();
    assert_eq!(kind(clone_file(&file, &taken)), ErrorKind::AlreadyExists);
    assert_eq!(kind(clone_tree(&f.ws, &taken)), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&taken).unwrap(), b"precious");

    assert_eq!(kind(clone_file(&f.ws, &new)), ErrorKind::InvalidInput);
    assert_eq!(kind(clone_file(&link, &new)), ErrorKind::InvalidInput);
    assert_eq!(kind(clone_tree(&file, &new)), ErrorKind::InvalidInput);
    assert_eq!(kind(clone_file(&f.path("gone"), &new)), ErrorKind::NotFound);
    let nul = Path::new("a\0b");
    assert_eq!(kind(clone_file(&file, nul)), ErrorKind::InvalidInput);
    // Into itself.
    assert!(clone_tree(&f.ws, &f.ws.join("etc/self")).is_err());
    assert!(!new.exists());

    clone_file(&file, &new).unwrap();
    assert_eq!(fs::read(&new).unwrap(), b"v1");
}

#[test]
fn unreadable_file_fails_the_whole_tree_clone() {
    let f = Fixture::new();
    let before = names(&f.path("store/snapshots"));
    chmod(&f.ws.join("etc/conf"), 0o000);
    let denied = File::open(f.ws.join("etc/conf"))
        .expect_err("UNMEASURABLE: this account can read the mode-000 fixture");
    assert_eq!(denied.kind(), ErrorKind::PermissionDenied);
    let child = f.path("child");
    let error = clone_tree(&f.ws, &child).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    assert!(!child.exists());
    assert!(matches!(
        f.store.capture(&f.ws),
        Err(BackendError::Io(e)) if e.kind() == ErrorKind::PermissionDenied
    ));
    assert_eq!(names(&f.path("store/snapshots")), before);
    assert!(names(&f.path("store/staging")).is_empty());

    chmod(&f.ws.join("etc/conf"), 0o644);
    clone_tree(&f.ws, &child).unwrap();
    assert_eq!(digest(&child), digest(&f.ws));
}

#[test]
fn restored_permissions_allow_cloning_and_snapshot_capture() {
    let f = Fixture::new();
    let file = f.ws.join("etc/conf");
    chmod(&file, 0o000);
    chmod(&file, 0o644);
    let child = f.path("child");
    clone_tree(&f.ws, &child).unwrap();
    assert_eq!(fs::read(child.join("etc/conf")).unwrap(), b"v1");
    assert_eq!(digest(&child), digest(&f.ws));
    let id = f.store.capture(&f.ws).unwrap();
    f.store.verify(&id).unwrap();
    assert!(names(&f.path("store/staging")).is_empty());
}

#[test]
fn tree_clone_has_its_own_inodes_and_isolates_mutations() {
    let f = Fixture::new();
    let child = f.path("child");
    let before = Manifest::scan(&f.ws).unwrap();
    clone_tree(&f.ws, &child).unwrap();
    assert_eq!(Manifest::scan(&child).unwrap(), before);
    assert_ne!(inode(&f.ws), inode(&child));
    for entry in ENTRIES {
        assert_ne!(
            inode(&f.ws.join(entry)),
            inode(&child.join(entry)),
            "{entry}"
        );
    }
    assert_eq!(
        fs::read_link(child.join("link")).unwrap(),
        Path::new("etc/conf")
    );

    flip_byte(&child.join("etc/conf"), 0);
    fs::remove_file(child.join("link")).unwrap();
    fs::write(child.join("new"), "n").unwrap();
    chmod(&child.join("ro"), 0o755);
    assert_ne!(digest(&child), before.digest());
    assert_eq!(Manifest::scan(&f.ws).unwrap(), before);
}

#[test]
fn snapshots_are_addressed_by_content() {
    let f = Fixture::new();
    let first = f.store.capture(&f.ws).unwrap();
    assert_eq!(first.as_str(), format!("sha256-{}", digest(&f.ws)));

    let twin = f.path("twin");
    tree::copy(&f.ws, &twin).unwrap();
    assert_eq!(f.store.capture(&twin).unwrap(), first);
    assert_eq!(names(&f.path("store/snapshots")).len(), 1);

    flip_byte(&f.ws.join("etc/conf"), 0);
    let second = f.store.capture(&f.ws).unwrap();
    assert_ne!(second, first);
    assert_eq!(names(&f.path("store/snapshots")).len(), 2);
    assert!(names(&f.path("store/staging")).is_empty());
    f.store.verify(&first).unwrap();
    f.store.verify(&second).unwrap();
}

#[test]
fn diff_lists_exactly_the_changes_with_digests() {
    let f = Fixture::new();
    let base = f.store.capture(&f.ws).unwrap();
    assert_eq!(f.store.diff(&base, &f.ws).unwrap(), []);

    fs::write(f.ws.join("etc/conf"), "v2").unwrap();
    fs::remove_file(f.ws.join("link")).unwrap();
    fs::write(f.ws.join("new"), "n").unwrap();
    let expected = [
        DiffEntry::Modified {
            path: "etc/conf".into(),
            before: Sha256Digest::of(b"v1"),
            after: Sha256Digest::of(b"v2"),
        },
        DiffEntry::Deleted {
            path: "link".into(),
            before: Sha256Digest::of(b"etc/conf"),
        },
        DiffEntry::Added {
            path: "new".into(),
            after: Sha256Digest::of(b"n"),
        },
    ];
    assert_eq!(f.store.diff(&base, &f.ws).unwrap(), expected);
}

#[test]
fn rollback_restores_the_exact_tree_without_copying_data() {
    let f = Fixture::new();
    let image = f.ws.join("disk");
    write_image(&image);
    // A root that is not writable must not get in the way of the swap.
    chmod(&f.ws, 0o555);
    let before = Manifest::scan(&f.ws).unwrap();
    let base = f.store.capture(&f.ws).unwrap();
    let siblings = names(f.tmp.path());

    // The second round shows that using the snapshot did not wear it out.
    for _ in 0..2 {
        chmod(&f.ws, 0o755);
        flip_byte(&image, 7 * MIB);
        fs::write(f.ws.join("etc/conf"), "corrupted").unwrap();
        fs::remove_file(f.ws.join("link")).unwrap();
        fs::remove_dir(f.ws.join("etc/empty")).unwrap();
        fs::create_dir_all(f.ws.join("added/deep")).unwrap();
        fs::write(f.ws.join("added/deep/file"), "new").unwrap();
        fs::write(f.ws.join("ro/data"), "unlocked").unwrap();
        chmod(&f.ws.join("ro"), 0o700);
        chmod(&f.ws, 0o555);
        assert_eq!(f.store.diff(&base, &f.ws).unwrap().len(), 9);

        let old = inode(&f.ws);
        f.store.rollback(&f.ws, &base).unwrap();
        assert_ne!(inode(&f.ws), old);
        assert_eq!(Manifest::scan(&f.ws).unwrap(), before);
        assert!(!f.ws.join("added").exists());
        assert_eq!(fs::metadata(&f.ws).unwrap().mode() & 0o777, 0o555);
        assert_eq!(private_bytes(&image), 0);
        assert_eq!(names(f.tmp.path()), siblings, "leftovers");
        f.store.verify(&base).unwrap();
    }
}

#[test]
fn a_workspace_with_the_longest_name_can_be_rolled_back() {
    let f = Fixture::new();
    let ws = f.path(&"w".repeat(255));
    fs::create_dir(&ws).unwrap();
    fs::write(ws.join("file"), "before").unwrap();
    let base = f.store.capture(&ws).unwrap();
    fs::write(ws.join("file"), "after").unwrap();
    f.store.rollback(&ws, &base).unwrap();
    assert_eq!(fs::read(ws.join("file")).unwrap(), b"before");
}

#[test]
fn failed_rollback_leaves_the_workspace_alone() {
    let f = Fixture::new();
    let base = f.store.capture(&f.ws).unwrap();
    fs::write(f.ws.join("etc/conf"), "keep me").unwrap();
    let (current, id) = (digest(&f.ws), inode(&f.ws));
    let alias = f.path("alias");
    symlink(&f.ws, &alias).unwrap();
    let siblings = names(f.tmp.path());

    let unknown = SnapshotId::new("sha256-0").unwrap();
    let missing = f.path("missing");
    let not_found = |r: Result<(), BackendError>| {
        assert!(matches!(r, Err(BackendError::SnapshotNotFound(id)) if id == unknown));
    };
    not_found(f.store.rollback(&f.ws, &unknown));
    not_found(f.store.checkout(&unknown, &missing));
    not_found(f.store.diff(&unknown, &f.ws).map(drop));
    not_found(f.store.verify(&unknown));
    assert!(matches!(
        f.store.rollback(&alias, &base),
        Err(BackendError::InvalidRequest(_))
    ));
    assert!(matches!(
        f.store.rollback(&missing, &base),
        Err(BackendError::Io(e)) if e.kind() == ErrorKind::NotFound
    ));
    assert_eq!((digest(&f.ws), inode(&f.ws)), (current, id));
    assert_eq!(names(f.tmp.path()), siblings);
}

#[test]
fn forks_of_one_snapshot_diverge_independently() {
    let f = Fixture::new();
    let base = f.store.capture(&f.ws).unwrap();
    let forks = ["a", "b", "c"].map(|name| f.path(name));
    for fork in &forks {
        f.store.checkout(&base, fork).unwrap();
        assert_eq!(f.store.diff(&base, fork).unwrap(), []);
    }
    for (fork, text) in forks.iter().zip(["one", "two"]) {
        fs::write(fork.join("etc/conf"), text).unwrap();
    }
    for (fork, text) in forks.iter().zip(["one", "two", "v1"]) {
        assert_eq!(fs::read_to_string(fork.join("etc/conf")).unwrap(), text);
    }
    assert_eq!(f.store.diff(&base, &f.ws).unwrap(), []);
    f.store.verify(&base).unwrap();
}

#[test]
fn reopened_store_serves_intact_snapshots_and_rejects_altered_ones() {
    let f = Fixture::new();
    let good = f.store.capture(&f.ws).unwrap();
    fs::write(f.ws.join("etc/conf"), "v2").unwrap();
    let bad = f.store.capture(&f.ws).unwrap();
    let stored = f.path("store/snapshots").join(bad.as_str());
    flip_byte(&stored.join("tree/etc/conf"), 0);

    let altered = |r: Result<(), BackendError>| {
        assert!(matches!(r, Err(BackendError::Io(e)) if e.kind() == ErrorKind::InvalidData));
    };
    altered(f.store.verify(&bad));
    f.store.verify(&good).unwrap();

    let store = SnapshotStore::open(f.path("store")).unwrap();
    let current = digest(&f.ws);
    altered(store.rollback(&f.ws, &bad));
    altered(store.checkout(&bad, &f.path("new")));
    // Capturing the same content again must not vouch for the altered copy.
    altered(store.capture(&f.ws).map(drop));
    assert_eq!(digest(&f.ws), current);
    store.rollback(&f.ws, &good).unwrap();
    assert_eq!(fs::read(f.ws.join("etc/conf")).unwrap(), b"v1");
}

/// Re-executes itself, as the working directory is that of all tests in the process.
#[test]
fn a_change_of_the_working_directory_does_not_change_the_store() {
    const DIR_VAR: &str = "IVM_TEST_STORE_DIR";

    if let Some(dir) = std::env::var_os(DIR_VAR) {
        let dir = PathBuf::from(dir);
        let enter = |name: &str| std::env::set_current_dir(dir.join(name)).unwrap();
        let ws = dir.join("ws");
        enter("a");
        let store = SnapshotStore::open("store").unwrap();
        let first = store.capture(&ws).unwrap();
        enter("b");
        // Control: here, the same path is that of another store.
        let other = SnapshotStore::open("store").unwrap();
        let missing = other.checkout(&first, &dir.join("missing"));
        assert!(matches!(missing, Err(BackendError::SnapshotNotFound(_))));

        store.checkout(&first, &dir.join("new")).unwrap();
        assert_eq!(digest(&dir.join("new")), digest(&ws));
        fs::write(ws.join("file"), "v2").unwrap();
        let second = store.capture(&ws).unwrap();
        let expected = [&first, &second].map(|id| PathBuf::from(id.as_str()));
        assert_eq!(
            names(&dir.join("a/store/snapshots")),
            BTreeSet::from(expected)
        );
        assert!(names(&dir.join("b/store/snapshots")).is_empty());
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    for name in ["a", "b", "ws"] {
        fs::create_dir(dir.path().join(name)).unwrap();
    }
    fs::write(dir.path().join("ws/file"), "v1").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_change_of_the_working_directory_does_not_change_the_store",
        ])
        .env(DIR_VAR, dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    // The other process has run the test, and not merely found none of this name.
    assert!(dir.path().join("a/store").is_dir());
}
