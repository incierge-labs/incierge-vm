// SPDX-License-Identifier: Apache-2.0
//! Stable handle identity and link count for the portable tools on Windows.
#![cfg(windows)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
};

pub fn open(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    let file = options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    identity(&file)?;
    Ok(file)
}

/// Open or create an index or rollback journal without following reparse
/// points or truncating recovery data. Allow SQLite to read and write while
/// denying delete sharing for the lifetime of this guard.
pub fn pin_index(path: &Path) -> io::Result<File> {
    open(
        File::options()
            .read(true)
            .write(true)
            .create(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE),
        path,
    )
}

pub fn identity(file: &File) -> io::Result<(u32, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the borrowed File owns the live handle throughout the call and
    // info is writable, aligned storage for the complete output structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.nNumberOfLinks != 1
        || !file.metadata()?.is_file()
    {
        return Err(io::Error::other("expected an unshared regular file"));
    }
    let index = u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber, index))
}
