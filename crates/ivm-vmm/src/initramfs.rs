// SPDX-License-Identifier: Apache-2.0
//! The first files of a Linux guest: an archive in the `newc` format of `cpio`.

const DIRECTORY: u32 = 0o040_000;
const CHARACTER_DEVICE: u32 = 0o020_000;
const FILE: u32 = 0o100_000;
/// All bits of a mode that do not say what kind of file it is.
const PERMISSIONS: u32 = 0o7777;
/// The name of the entry that ends an archive.
const TRAILER: &str = "TRAILER!!!";

// Linux unpacks names into PATH_MAX bytes including the terminator.
fn name_size(len: usize) -> Option<u32> {
    let size = u32::try_from(len.checked_add(1)?).ok()?;
    (size <= 4096).then_some(size)
}

/// Files for the root directory of a Linux guest, all of which belong to root. Linux
/// starts `init`.
///
/// Whatever adds an entry panics if its name has a NUL in it or is `TRAILER!!!`. Whoever reads
/// the archive would take the first for a shorter name, and the second for its end.
/// Names longer than 4095 bytes and files of 4 GiB or more also panic before insertion.
#[derive(Debug, Default)]
pub struct Initramfs {
    archive: Vec<u8>,
    entries: u32,
}

impl Initramfs {
    pub fn new() -> Self {
        Self::default()
    }

    /// The parent has to come first. `path` is relative to the root.
    #[must_use]
    pub fn directory(mut self, path: &str) -> Self {
        self.add(path, DIRECTORY | 0o755, (0, 0), &[]);
        self
    }

    /// A regular file, also if `permissions` is the whole mode of something else: only the
    /// permissions in it count.
    #[must_use]
    pub fn file(mut self, path: &str, permissions: u32, contents: &[u8]) -> Self {
        self.add(path, FILE | (permissions & PERMISSIONS), (0, 0), contents);
        self
    }

    #[must_use]
    pub fn character_device(mut self, path: &str, major: u32, minor: u32) -> Self {
        self.add(path, CHARACTER_DEVICE | 0o600, (major, minor), &[]);
        self
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.entry(TRAILER, 0, (0, 0), &[]);
        self.archive
    }

    /// # Panics
    /// If the archive would mean something else with this name in it.
    fn add(&mut self, path: &str, mode: u32, device: (u32, u32), contents: &[u8]) {
        assert!(!path.contains('\0'), "the name {path:?} has a NUL in it");
        assert!(path != TRAILER, "the name {path:?} ends the archive");
        self.entry(path, mode, device, contents);
    }

    /// # Panics
    /// If the name or contents exceed the Linux archive limits.
    fn entry(&mut self, path: &str, mode: u32, (major, minor): (u32, u32), contents: &[u8]) {
        let size = u32::try_from(contents.len()).expect("a file has less than 4 GiB");
        let namesize =
            name_size(path.len()).expect("a Linux archive name fits in 4096 bytes with its NUL");
        self.entries = self
            .entries
            .checked_add(1)
            .expect("too many archive entries");
        let links = if mode & DIRECTORY != 0 { 2 } else { 1 };
        let fields = [
            self.entries,
            mode,
            0,
            0,
            links,
            0,
            size,
            0,
            0,
            major,
            minor,
            namesize,
            0,
        ];
        self.archive.extend(b"070701");
        for field in fields {
            self.archive.extend(format!("{field:08x}").bytes());
        }
        self.archive.extend(path.bytes());
        self.archive.push(0);
        self.align();
        self.archive.extend(contents);
        self.align();
    }

    fn align(&mut self) {
        let len = self.archive.len().next_multiple_of(4);
        self.archive.resize(len, 0);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use super::*;

    /// Have `cpio` read `archive` in the directory `dir`. Returns what it prints.
    fn cpio(dir: &Path, options: &str, archive: &[u8]) -> String {
        let mut cpio = Command::new("/usr/bin/cpio")
            .args([options, "--quiet"])
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        cpio.stdin.take().unwrap().write_all(archive).unwrap();
        let output = cpio.wait_with_output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    #[test]
    fn terminated_names_fit_before_any_archive_change() {
        assert_eq!(name_size(4095), Some(4096));
        for len in [4096, u32::MAX as usize, usize::MAX] {
            assert_eq!(name_size(len), None);
        }
        let mut archive = Initramfs::new().directory(&"x".repeat(4095));
        assert_eq!(&archive.archive[94..102], b"00001000");
        let before = archive.archive.clone();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            archive.add(&"x".repeat(4096), FILE, (0, 0), b"x");
        }));
        assert!(failed.is_err());
        assert_eq!(archive.archive, before);
        assert_eq!(archive.entries, 1);
    }

    #[test]
    fn a_file_is_a_regular_one_whatever_its_permissions_say() {
        let mode = |permissions| {
            let archive = Initramfs::new().file("a", permissions, b"").finish();
            // After the magic number and that of the file.
            let digits = str::from_utf8(&archive[14..22]).unwrap();
            u32::from_str_radix(digits, 16).unwrap()
        };
        for kind in [DIRECTORY, CHARACTER_DEVICE, FILE, 0o170_000, !PERMISSIONS] {
            assert_eq!(mode(kind | 0o755), 0o100_755, "{kind:o}");
        }
        // Control: all of the permissions are kept.
        assert_eq!(mode(0o7777), 0o107_777);
        assert_eq!(mode(0), 0o100_000);
    }

    #[test]
    fn a_name_that_would_change_the_archive_is_not_added() {
        let adds = |path: &str| {
            let new = Initramfs::new;
            let add: [&dyn Fn() -> Initramfs; 3] = [
                &|| new().directory(path),
                &|| new().file(path, 0o644, b"x"),
                &|| new().character_device(path, 5, 1),
            ];
            add.map(|add| std::panic::catch_unwind(std::panic::AssertUnwindSafe(add)).is_ok())
        };
        for path in ["init\0.sh", "\0", "TRAILER!!!"] {
            assert_eq!(adds(path), [false; 3], "{path:?}");
        }
        // Control: names that only look like them are fine, and what follows is there.
        for path in ["init.sh", "TRAILER!!", "etc/TRAILER!!!"] {
            assert_eq!(adds(path), [true; 3], "{path:?}");
        }
        let archive = Initramfs::new()
            .file("TRAILER!!", 0o644, b"")
            .file("init", 0o755, b"")
            .finish();
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(cpio(dir.path(), "-it", &archive), "TRAILER!!\ninit\n");
    }

    #[test]
    fn cpio_unpacks_what_was_packed() {
        let dir = tempfile::tempdir().unwrap();
        let archive = Initramfs::new()
            .directory("dev")
            .character_device("dev/console", 5, 1)
            .file("init", 0o755, b"12345")
            .finish();
        let listing = cpio(dir.path(), "-itv", &archive);
        let lines: Vec<_> = listing.lines().collect();
        let [dev, console, init] = lines[..] else {
            panic!("{listing}");
        };
        assert!(dev.starts_with("drwxr-xr-x") && dev.ends_with(" dev"));
        assert!(console.starts_with("crw-------") && console.ends_with(" dev/console"));
        assert!(console.contains("5,"), "{console}");
        assert!(init.starts_with("-rwxr-xr-x") && init.ends_with(" init"));
        // The contents are aligned, with the length before the padding.
        let at = archive.windows(5).position(|w| w == b"12345").unwrap();
        assert!(at.is_multiple_of(4) && archive.len().is_multiple_of(4));

        // Only root can make devices, so this one has none.
        let archive = Initramfs::new()
            .directory("etc")
            .file("etc/config", 0o644, b"a = b\0\n")
            .file("etc/empty", 0o600, b"")
            .file("init", 0o755, b"12345")
            .finish();
        cpio(dir.path(), "-i", &archive);
        for (path, permissions, contents) in [
            ("etc/config", 0o644, &b"a = b\0\n"[..]),
            ("etc/empty", 0o600, b""),
            ("init", 0o755, b"12345"),
        ] {
            let path = dir.path().join(path);
            assert_eq!(fs::read(&path).unwrap(), contents, "{path:?}");
            // The umask can take other bits away.
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o700, permissions & 0o700, "{path:?}");
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
