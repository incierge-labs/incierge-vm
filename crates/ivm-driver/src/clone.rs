// SPDX-License-Identifier: Apache-2.0
//! Copy-on-write cloning with `clonefile(2)`.
//!
//! A clone shares the storage of its source until either side is written, and
//! writes are private to the side that makes them. No file data is copied, so
//! the cost does not depend on file sizes. For a tree it does grow with the
//! number of entries, each of which gets an inode of its own.
//!
//! There is no fallback to copying: on a filesystem without clones, or across
//! volumes, these functions fail.

use std::fs;
use std::io;
use std::path::Path;

use crate::sys;

/// Clone the regular file `src`, such as a raw disk image, to `dst`, which must
/// not exist.
pub fn clone_file(src: &Path, dst: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(src)?.is_file() {
        return Err(wrong_type(src, "a regular file"));
    }
    sys::clone(src, dst)
}

/// Clone the directory `src` and everything below it to `dst`, which must not
/// exist. Either the whole tree is cloned or nothing is.
///
/// Symlinks are cloned, not followed. Files that were hard links to each other
/// become separate files, and setuid and setgid bits of files are dropped.
/// Every file and directory in the tree must be readable.
pub fn clone_tree(src: &Path, dst: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(src)?.is_dir() {
        return Err(wrong_type(src, "a directory"));
    }
    sys::clone(src, dst)
}

fn wrong_type(path: &Path, expected: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is not {expected}", path.display()),
    )
}
