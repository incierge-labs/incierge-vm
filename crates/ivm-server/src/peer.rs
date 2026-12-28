// SPDX-License-Identifier: Apache-2.0
//! Who is at the other end of a Unix socket, according to the kernel.
//!
//! macOS keeps the credentials of the process that has called `connect`. Unlike
//! anything the process says about itself, they cannot be made up. The process
//! id alone would not do, since ids are reused; the audit token also has the
//! version of the id, which is not.
#![allow(unsafe_code)]

use std::io;
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use ivm_proto::{ActionableRefusal, PeerIdentity, RefusalCode, Sha256Digest};

/// Words of an `audit_token_t`, of which there are 8.
mod token {
    pub const EUID: usize = 1;
    pub const EGID: usize = 2;
    pub const PID: usize = 5;
    pub const PIDVERSION: usize = 7;
}

/// Types that any bytes are a valid value of.
///
/// # Safety
/// That must be true, and there must be no padding.
unsafe trait Plain: Default {}
// SAFETY: these are integers.
unsafe impl Plain for libc::pid_t {}
// SAFETY: as above.
unsafe impl Plain for [u32; 8] {}

/// Read a socket option that has exactly the size of `T`.
fn option<T: Plain>(stream: &UnixStream, name: libc::c_int) -> io::Result<T> {
    let mut value = T::default();
    let mut len = size_of::<T>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes to `value`, which has that
    // many, and any bytes are valid for it.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            name,
            (&raw mut value).cast(),
            &mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<T>() {
        return Err(io::Error::other(format!("option {name} has {len} bytes")));
    }
    Ok(value)
}

/// The effective user and group of the peer.
fn credentials(stream: &UnixStream) -> io::Result<(u32, u32)> {
    // SAFETY: all fields are integers, for which zero is valid.
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::xucred>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes to `cred`.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::xucred>()
        || cred.cr_version != libc::XUCRED_VERSION
        || !(1..=16).contains(&cred.cr_ngroups)
    {
        return Err(io::Error::other("the credentials have another layout"));
    }
    Ok((cred.cr_uid, cred.cr_groups[0]))
}

/// Identify the process that has connected `stream`.
///
/// The three sources must agree. There is no fallback for a kernel that lacks
/// one, because without the audit token a process could pass for an earlier one.
pub fn identify(stream: &UnixStream) -> Result<PeerIdentity, ActionableRefusal> {
    let read = || -> io::Result<_> {
        Ok((
            credentials(stream)?,
            option::<libc::pid_t>(stream, libc::LOCAL_PEERPID)?,
            option::<[u32; 8]>(stream, libc::LOCAL_PEERTOKEN)?,
        ))
    };
    let refuse = |why: String| ActionableRefusal::new(RefusalCode::PeerNotAdmitted, why);
    let ((uid, gid), pid, words) =
        read().map_err(|e| refuse(format!("the kernel does not identify the peer: {e}")))?;
    let agree = (words[token::EUID], words[token::EGID]) == (uid, gid)
        && words[token::PID].cast_signed() == pid
        && pid > 0
        && words[token::PIDVERSION] != 0;
    if !agree {
        let why = "the kernel's descriptions of the peer contradict each other";
        return Err(refuse(why.into()));
    }
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
    Ok(PeerIdentity {
        uid,
        gid,
        pid,
        pidversion: words[token::PIDVERSION],
        audit_token_sha256: Sha256Digest::of(&bytes),
    })
}

/// Admit only processes of the user that this one runs as.
pub fn admit(peer: &PeerIdentity) -> Result<(), ActionableRefusal> {
    let own = rustix::process::geteuid().as_raw();
    if peer.uid == own {
        return Ok(());
    }
    Err(ActionableRefusal::new(
        RefusalCode::PeerNotAdmitted,
        format!("the peer runs as user {}, not {own}", peer.uid),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};

    /// Have another process connect, and identify it.
    fn stranger(listener: &UnixListener, path: &std::path::Path) -> (u32, PeerIdentity) {
        let mut nc = Command::new("/usr/bin/nc")
            .arg("-U")
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let (stream, _) = listener.accept().unwrap();
        let peer = identify(&stream).unwrap();
        let pid = nc.id();
        nc.kill().unwrap();
        nc.wait().unwrap();
        (pid, peer)
    }

    #[test]
    fn peers_are_who_the_kernel_says_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();

        let connect = || {
            let client = UnixStream::connect(&path).unwrap();
            let (server, _) = listener.accept().unwrap();
            (client, identify(&server).unwrap())
        };
        let (_a, own) = connect();
        assert_eq!(own.pid as u32, std::process::id());
        assert_eq!(own.uid, rustix::process::geteuid().as_raw());
        assert_eq!(own.gid, rustix::process::getegid().as_raw());
        assert_ne!(own.pidversion, 0);
        // The same for every connection of a process.
        assert_eq!(connect().1, own);

        let (pid, first) = stranger(&listener, &path);
        assert_eq!(first.pid as u32, pid);
        let (_, second) = stranger(&listener, &path);
        // Not only the ids differ, which could be reused.
        assert_ne!(first.pidversion, second.pidversion);
        assert_ne!(first.audit_token_sha256, second.audit_token_sha256);
        assert_ne!(first.audit_token_sha256, own.audit_token_sha256);
    }

    #[test]
    fn other_users_and_unidentified_peers_are_not_admitted() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut peer = identify(&a).unwrap();
        admit(&peer).unwrap();
        peer.uid += 1;
        let refusal = admit(&peer).unwrap_err();
        assert_eq!(refusal.refusal_code, RefusalCode::PeerNotAdmitted);

        // Once the peer is gone, there is nobody to identify.
        drop(b);
        let refusal = identify(&a).unwrap_err();
        assert_eq!(refusal.refusal_code, RefusalCode::PeerNotAdmitted);
    }
}
