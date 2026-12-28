// SPDX-License-Identifier: Apache-2.0
//! The two Darwin system calls the driver is built on.
#![allow(unsafe_code)]

use std::ffi::{CString, c_char, c_int, c_uint};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// `<sys/clonefile.h>`: clone a symlink itself instead of its target.
const CLONE_NOFOLLOW: u32 = 0x0001;
/// `<sys/stdio.h>`: atomically exchange the two paths.
const RENAME_SWAP: c_uint = 0x0000_0002;

unsafe extern "C" {
    fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
    fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
}

/// Clone `src`, a file or a whole directory hierarchy, to the new path `dst`.
pub fn clone(src: &Path, dst: &Path) -> io::Result<()> {
    let (src, dst) = (c_path(src)?, c_path(dst)?);
    // SAFETY: both pointers are NUL-terminated strings that outlive the call,
    // which does not retain them.
    check(unsafe { clonefile(src.as_ptr(), dst.as_ptr(), CLONE_NOFOLLOW) })
}

/// Atomically exchange what two existing paths refer to.
pub fn swap(a: &Path, b: &Path) -> io::Result<()> {
    let (a, b) = (c_path(a)?, c_path(b)?);
    // SAFETY: as in `clone`.
    check(unsafe { renamex_np(a.as_ptr(), b.as_ptr(), RENAME_SWAP) })
}

fn c_path(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

fn check(result: c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
