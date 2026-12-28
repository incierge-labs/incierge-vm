// SPDX-License-Identifier: Apache-2.0
//! What the kernel says about the host and about processes.
#![allow(unsafe_code)]

use std::io;
use std::mem;

use serde::{Deserialize, Serialize};

fn last_error<T>() -> io::Result<T> {
    Err(io::Error::last_os_error())
}

fn sysctl<T: Default>(name: &std::ffi::CStr) -> io::Result<T> {
    let mut value = T::default();
    let mut len = size_of::<T>();
    // SAFETY: the kernel writes at most `len` bytes, and callers only ask for
    // integers and arrays of bytes.
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == 0 { Ok(value) } else { last_error() }
}

/// Bytes of RAM that the host has.
pub fn total_memory() -> io::Result<u64> {
    sysctl(c"hw.memsize")
}

/// The port of the host. Each call of `mach_host_self` adds a reference to it that somebody
/// has to give back, so it is only asked once.
fn host_port() -> libc::mach_port_t {
    static PORT: std::sync::OnceLock<libc::mach_port_t> = std::sync::OnceLock::new();
    // SAFETY: this only returns a port.
    #[allow(deprecated)]
    *PORT.get_or_init(|| unsafe { libc::mach_host_self() })
}

fn vm_statistics() -> io::Result<libc::vm_statistics64> {
    // SAFETY: plain integers, for which zero is valid.
    let mut stats: libc::vm_statistics64 = unsafe { mem::zeroed() };
    let words = size_of::<libc::vm_statistics64>() / size_of::<libc::integer_t>();
    let mut count = words as libc::mach_msg_type_number_t;
    // SAFETY: the kernel writes at most `count` integers.
    let status = unsafe {
        libc::host_statistics64(
            host_port(),
            libc::HOST_VM_INFO64,
            (&raw mut stats).cast(),
            &mut count,
        )
    };
    match status {
        0 => Ok(stats),
        _ => Err(io::Error::other(format!("host_statistics64: {status}"))),
    }
}

/// Bytes of RAM that can be used without compressing or swapping anything: what is
/// free, and what is only a cache of files.
///
/// The kernel only counts again a few times in each second, for all processes together, and
/// repeats its last answer in between. So this can be about a second old.
pub fn available_memory() -> io::Result<u64> {
    let stats = vm_statistics()?;
    let free = u64::from(stats.free_count).saturating_sub(stats.speculative_count.into());
    let pages = free + u64::from(stats.external_page_count) + u64::from(stats.purgeable_count);
    let page_size: u64 = sysctl(c"hw.pagesize")?;
    Ok(pages * page_size)
}

/// Bytes that all processes of the host together have in RAM, compressed or not, and
/// that are in no file. RAM of guests is part of this.
pub fn anonymous_memory() -> io::Result<u64> {
    let stats = vm_statistics()?;
    let pages = u64::from(stats.internal_page_count) + stats.total_uncompressed_pages_in_compressor;
    let page_size: u64 = sysctl(c"hw.pagesize")?;
    Ok(pages * page_size)
}

/// Tells one boot of the host from another.
pub fn boot_session() -> io::Result<String> {
    let bytes: [u8; 32] = sysctl(c"kern.bootsessionuuid").or_else(|e| {
        // It is longer than 32 bytes, of which the first ones do.
        if e.raw_os_error() != Some(libc::ENOMEM) {
            return Err(e);
        }
        let mut long = [[0u8; 32]; 2];
        let mut len = size_of_val(&long);
        // SAFETY: as in `sysctl`.
        let status = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                long.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if status == 0 {
            Ok(long[0])
        } else {
            last_error()
        }
    })?;
    let text: Vec<u8> = bytes.into_iter().take_while(|&b| b != 0).collect();
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// The RAM that a process accounts for, as the kernel sees it. Pages of a guest are
/// only part of that if the process has accessed them itself.
pub fn footprint(pid: u32) -> io::Result<u64> {
    Ok(usage(pid)?.ri_phys_footprint)
}

/// Fails with `ESRCH` if the process has ended, also if nobody has waited for it yet. The
/// kernel may still answer for one of those, and only the time of its end tells.
fn usage(pid: u32) -> io::Result<libc::rusage_info_v4> {
    // SAFETY: plain integers, for which zero is valid.
    let mut info: libc::rusage_info_v4 = unsafe { mem::zeroed() };
    // SAFETY: the structure is the one that belongs to this flavor.
    let status = unsafe {
        libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V4,
            (&raw mut info).cast(),
        )
    };
    match status {
        0 if info.ri_proc_exit_abstime == 0 => Ok(info),
        0 => Err(io::Error::from_raw_os_error(libc::ESRCH)),
        _ => last_error(),
    }
}

/// What names a process to the kernel, so that a signal cannot get to another one that has
/// the same ID by then. The kernel changes the last word with each process and each `exec`.
type AuditToken = [u32; 8];

unsafe extern "C" {
    /// Part of `libproc.h`. Returns the error, or zero.
    fn proc_signal_with_audittoken(token: *mut AuditToken, signal: libc::c_int) -> libc::c_int;
}

/// The token of the process that has the ID `pid` now.
fn audit_token(pid: u32) -> io::Result<AuditToken> {
    /// `PROC_PIDUNIQIDENTIFIERINFO` of the kernel.
    const FLAVOR: libc::c_int = 17;
    /// The place of the version in that: after a UUID and two numbers of 64 bits.
    const VERSION: usize = 8;
    let mut info = [0u32; 14];
    let size = size_of_val(&info) as libc::c_int;
    // SAFETY: the kernel writes at most `size` bytes, all of which are integers.
    let len =
        unsafe { libc::proc_pidinfo(pid as libc::c_int, FLAVOR, 0, (&raw mut info).cast(), size) };
    if len != size {
        return last_error();
    }
    Ok([0, 0, 0, 0, 0, pid, 0, info[VERSION]])
}

/// Send a signal to the process that `token` names. Fails with `ESRCH` if it is gone.
fn signal(mut token: AuditToken, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: the kernel only reads the token, and this affects nothing in this process.
    match unsafe { proc_signal_with_audittoken(&raw mut token, signal) } {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

/// A process, and not another one that gets the same ID later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessId {
    pub pid: u32,
    /// When it was started, in ticks since the boot.
    started: u64,
    boot: String,
}

impl ProcessId {
    pub fn of(pid: u32) -> io::Result<Self> {
        Ok(Self {
            pid,
            started: usage(pid)?.ri_proc_start_abstime,
            boot: boot_session()?,
        })
    }

    /// For a file that belongs to it, and to no other since the boot.
    pub(crate) fn file_name(&self) -> String {
        format!("{}-{}", self.pid, self.started)
    }

    /// Whether it still runs. A process that has ended and was not waited for yet
    /// does not.
    pub fn is_alive(&self) -> bool {
        Self::of(self.pid).is_ok_and(|now| now == *self)
    }

    /// The same, but fails if the kernel does not say.
    pub(crate) fn is_running(&self) -> io::Result<bool> {
        match Self::of(self.pid) {
            Ok(now) => Ok(now == *self),
            // There is none, or it is of another user, and so not this one.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH | libc::EPERM)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Kill it, if it is still there, whatever it does. Returns whether it was.
    pub fn kill(&self) -> bool {
        self.try_kill().unwrap_or(false)
    }

    /// The same, but fails if it may still run and could not be killed.
    pub(crate) fn try_kill(&self) -> io::Result<bool> {
        loop {
            // The token comes first. If the process is still the same one after that, the
            // token is its own, and does not fit whoever gets the ID later.
            let token = audit_token(self.pid);
            if !self.is_running()? {
                return Ok(false);
            }
            match token.and_then(|token| signal(token, libc::SIGKILL)) {
                Ok(()) => return Ok(true),
                // It has ended, or has only called `exec`, which the next look tells.
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// For tests that look at how much memory is in use, which others would disturb.
#[cfg(test)]
pub(crate) static MEMORY_IN_USE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Use a private mapping so the allocator cannot retain pages between samples.
#[cfg(test)]
pub(crate) struct TestMapping(*mut libc::c_void, usize);

#[cfg(test)]
impl TestMapping {
    pub(crate) fn new(size: usize) -> Self {
        // SAFETY: fresh anonymous mapping, exclusively owned until drop.
        unsafe {
            let ptr = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANON | libc::MAP_PRIVATE,
                -1,
                0,
            );
            assert_ne!(ptr, libc::MAP_FAILED);
            ptr.write_bytes(1, size);
            Self(ptr, size)
        }
    }
}

#[cfg(test)]
impl Drop for TestMapping {
    fn drop(&mut self) {
        // SAFETY: no pointers into this mapping have escaped.
        assert_eq!(unsafe { libc::munmap(self.0, self.1) }, 0);
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn processes_are_told_apart_and_killed_only_if_they_are_the_same() {
        let me = ProcessId::of(std::process::id()).unwrap();
        assert!(me.is_alive());
        assert_eq!(boot_session().unwrap().len(), 32);
        let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let real = ProcessId::of(child.id()).unwrap();
        let earlier = ProcessId {
            started: real.started - 1,
            ..real.clone()
        };
        let other_boot = ProcessId {
            boot: "x".into(),
            ..real.clone()
        };
        assert!(!earlier.kill() && !other_boot.kill());
        assert!(child.try_wait().unwrap().is_none(), "it was not that one");
        assert!(real.is_alive() && footprint(real.pid).is_ok());
        assert!(real.kill());
        // Until it has ended, but leave it as it is, so that it can still be waited for.
        // SAFETY: plain integers and pointers, for which zero is valid.
        let mut info: libc::siginfo_t = unsafe { mem::zeroed() };
        let flags = libc::WEXITED | libc::WNOWAIT;
        // SAFETY: the kernel only writes to `info`.
        let status = unsafe { libc::waitid(libc::P_PID, real.pid, &raw mut info, flags) };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        assert!(!real.is_alive(), "nobody has waited for it yet");
        assert!(!real.is_running().unwrap() && !real.try_kill().unwrap());
        let gone = footprint(real.pid).unwrap_err();
        assert_eq!(gone.raw_os_error(), Some(libc::ESRCH));
        assert!(!child.wait().unwrap().success());
        assert!(!real.is_alive() && !real.kill());
        assert!(!real.is_running().unwrap() && !real.try_kill().unwrap());
    }

    #[test]
    fn a_signal_does_not_get_to_another_process_with_the_same_id() {
        let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        // It has to have called `exec`, which changes its token.
        std::thread::sleep(std::time::Duration::from_millis(200));
        // As if the ID had been given to this one after somebody has looked at it.
        let mut earlier = audit_token(child.id()).unwrap();
        earlier[7] = earlier[7].wrapping_sub(1);
        let missed = signal(earlier, libc::SIGKILL).unwrap_err();
        assert_eq!(missed.raw_os_error(), Some(libc::ESRCH));
        assert!(child.try_wait().unwrap().is_none());
        // Control: its own token.
        signal(audit_token(child.id()).unwrap(), libc::SIGKILL).unwrap();
        assert!(!child.wait().unwrap().success());
    }

    #[test]
    fn looking_at_the_host_leaves_no_references_to_its_port() {
        unsafe extern "C" {
            fn mach_port_get_refs(
                task: libc::mach_port_t,
                name: libc::mach_port_t,
                right: u32,
                refs: *mut u32,
            ) -> i32;
        }
        let refs = || {
            let mut refs = 0;
            // SAFETY: this only writes to `refs`. Zero is the right to send.
            #[allow(deprecated)]
            let status =
                unsafe { mach_port_get_refs(libc::mach_task_self(), host_port(), 0, &mut refs) };
            assert_eq!(status, 0);
            refs
        };
        available_memory().unwrap();
        let before = refs();
        for _ in 0..1000 {
            available_memory().unwrap();
        }
        // Others may ask for the port as well, but not that often.
        assert!(refs() < before + 100);
    }

    #[test]
    fn a_footprint_shows_memory_that_is_used_and_returned() {
        const SIZE: usize = 64 << 20;
        let _alone = MEMORY_IN_USE.lock().unwrap_or_else(|e| e.into_inner());
        let me = std::process::id();
        let before = footprint(me).unwrap();
        let memory = TestMapping::new(SIZE);
        let during = footprint(me).unwrap();
        assert!(during >= before + SIZE as u64 * 9 / 10);
        drop(memory);
        assert!(footprint(me).unwrap() < before + SIZE as u64 / 2);
    }
}
