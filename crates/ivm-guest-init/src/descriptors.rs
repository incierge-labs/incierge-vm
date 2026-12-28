// SPDX-License-Identifier: Apache-2.0
//! Keeps commands from inheriting open files.
//!
//! Everything that this program opens closes on exec by itself. What it was
//! started with does not have to: a shell or a boot script may have left files,
//! sockets or pipes open, and each would be passed on to every command.

use std::fs;
use std::io;
use std::os::fd::RawFd;

#[cfg(test)]
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};

/// The first descriptor that is not a standard stream.
const FIRST: RawFd = 3;

/// Make every open descriptor but the standard streams close on exec. That
/// includes the connection to the host, which goes on working in this process.
///
/// Fails if the open descriptors cannot be determined, and then no command must
/// be started.
pub fn seal() -> io::Result<()> {
    if sealed_by_kernel() {
        return Ok(());
    }
    for fd in open_descriptors()? {
        if fd < FIRST {
            continue;
        }
        // The directory descriptor itself is already closed. A stale
        // number cannot safely be turned into a Rust BorrowedFd.
        // SAFETY: both fcntl commands take only integer arguments.
        #[allow(unsafe_code)]
        let failed = unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0
        };
        if failed {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EBADF) {
                return Err(error);
            }
        }
    }
    Ok(())
}

/// Linux 5.11 can do this in one call, which also works before `/proc` is there.
#[cfg(target_os = "linux")]
fn sealed_by_kernel() -> bool {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    // SAFETY: no memory is involved, and with this flag nothing is closed.
    #[allow(unsafe_code)]
    let result = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            FIRST as libc::c_uint,
            libc::c_uint::MAX,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    result == 0
}

#[cfg(not(target_os = "linux"))]
fn sealed_by_kernel() -> bool {
    false
}

/// The kernel's own list. Trying all numbers up to the limit on open files could
/// miss some, since that limit can be lowered below what is open already.
fn open_descriptors() -> io::Result<Vec<RawFd>> {
    let list = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let invalid = |name: &std::ffi::OsStr| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{list} contains {name:?}, which is no descriptor"),
        )
    };
    fs::read_dir(list)?
        .map(|entry| {
            let name = entry?.file_name();
            let number = name.to_str().and_then(|name| name.parse().ok());
            number.ok_or_else(|| invalid(&name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::AsRawFd;

    #[test]
    fn seals_inherited_descriptors_and_leaves_them_open() {
        let file = File::open("/dev/null").unwrap();
        let high = rustix::io::fcntl_dupfd_cloexec(&file, 200).unwrap();
        for fd in [file.as_raw_fd(), high.as_raw_fd()] {
            assert!(open_descriptors().unwrap().contains(&fd));
        }
        fcntl_setfd(&file, FdFlags::empty()).unwrap();
        fcntl_setfd(&high, FdFlags::empty()).unwrap();
        let stdin = fcntl_getfd(io::stdin()).unwrap();
        seal().unwrap();
        assert_eq!(fcntl_getfd(&file).unwrap(), FdFlags::CLOEXEC);
        assert_eq!(fcntl_getfd(&high).unwrap(), FdFlags::CLOEXEC);
        assert_eq!(fcntl_getfd(io::stdin()).unwrap(), stdin);
    }
}
