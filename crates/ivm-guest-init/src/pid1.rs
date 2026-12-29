// SPDX-License-Identifier: Apache-2.0
//! Duties of the first process of a system. In any other process these
//! functions do nothing.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use rustix::process::{WaitOptions, getpid, wait};

/// Whether this process is PID 1.
pub fn is_pid1() -> bool {
    getpid().is_init()
}

/// Mount the kernel's filesystems that programs expect. Ones that are already
/// mounted, or not supported by the kernel, are skipped.
#[cfg(target_os = "linux")]
pub fn mount_filesystems() {
    use rustix::mount::{MountFlags, mount};

    if !is_pid1() {
        return;
    }
    let restricted = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    for (kind, target, flags) in [
        (c"proc", c"/proc", restricted),
        (c"sysfs", c"/sys", restricted),
        (c"devtmpfs", c"/dev", MountFlags::NOSUID),
        (c"tmpfs", c"/tmp", MountFlags::NOSUID | MountFlags::NODEV),
    ] {
        let path = target.to_str().expect("ASCII");
        let _ = std::fs::create_dir(path);
        // Linux would put another one on top, and hide what is there.
        if is_mounted(path) {
            continue;
        }
        if let Err(e) = mount(kind, target, kind, flags, None) {
            eprintln!("ivm-guest-init: mount {target:?}: {e}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn mount_filesystems() {}

/// Whether something is mounted at `path`.
#[cfg(target_os = "linux")]
fn is_mounted(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;

    if let Ok(table) = std::fs::read("/proc/self/mountinfo") {
        return is_mount_point(&table, path);
    }
    // Without `/proc`, another device than that of the root tells.
    let device = |path| std::fs::metadata(path).map(|m| m.dev());
    matches!((device("/"), device(path)), (Ok(root), Ok(own)) if root != own)
}

/// Whether `table`, in the format of `/proc/self/mountinfo`, has a mount at `path`, which
/// has no characters that are escaped there.
#[cfg(any(target_os = "linux", test))]
fn is_mount_point(table: &[u8], path: &str) -> bool {
    table
        .split(|&b| b == b'\n')
        .any(|line| line.split(|&b| b == b' ').nth(4) == Some(path.as_bytes()))
}

/// Send `SIGKILL` to every other process.
#[allow(unsafe_code)]
pub(crate) fn kill_everything_else() {
    if is_pid1() {
        // SAFETY: no memory is involved. -1 addresses all processes except PID 1
        // and the caller, which are the same here.
        unsafe { libc::kill(-1, libc::SIGKILL) };
    }
}

/// How many [`Claim`]s there are.
static CLAIMS: Mutex<usize> = Mutex::new(0);

fn claims() -> MutexGuard<'static, usize> {
    // A number is never left half changed.
    CLAIMS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Held by whoever starts a child, from before that until the child was reaped or handed to
/// the holder of another claim. Orphans are only reaped while there is none: nobody can tell
/// them from a child that somebody still waits for, whose number would be free too early.
/// When the last claim ends, what has ended up to then is reaped.
#[derive(Debug)]
pub(crate) struct Claim(());

impl Claim {
    pub(crate) fn new() -> Self {
        *claims() += 1;
        Self(())
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut claims = claims();
        *claims -= 1;
        if *claims == 0 && is_pid1() {
            reap_ended();
        }
    }
}

/// Reap all children that have ended. Returns whether there are others. Only for PID 1, and
/// while no [`Claim`] can begin.
fn reap_ended() -> bool {
    loop {
        match wait(WaitOptions::NOHANG) {
            Ok(Some(_)) => {}
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

/// Reap the processes that were killed and, their parents being dead, became
/// children of this one.
pub(crate) fn reap_orphans(deadline: Instant) {
    while is_pid1() && Instant::now() < deadline {
        let claims = claims();
        if *claims == 0 && !reap_ended() {
            return;
        }
        drop(claims);
        // Some are still dying, or somebody still waits for a child.
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Turn the machine off, since the kernel panics if PID 1 exits.
#[cfg(target_os = "linux")]
pub fn power_off() {
    if is_pid1() {
        rustix::fs::sync();
        if let Err(e) = rustix::system::reboot(rustix::system::RebootCommand::PowerOff) {
            eprintln!("ivm-guest-init: power off: {e}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn power_off() {}

/// Reconcile wall time at the host's ready barrier. The monotonic sample
/// remains entirely under the kernel's virtual timer discipline.
#[cfg(target_os = "linux")]
pub(crate) fn sync_clock(unix_ns: u64) -> std::io::Result<(u64, u64)> {
    use rustix::time::{ClockId, Timespec, clock_gettime, clock_settime};
    use std::time::Duration;
    let invalid = || std::io::Error::other("unrepresentable wall or monotonic time");
    if !is_pid1() || unix_ns == 0 {
        return Err(invalid());
    }
    let wall = Timespec::try_from(Duration::from_nanos(unix_ns)).map_err(|_| invalid())?;
    clock_settime(ClockId::Realtime, wall)?;
    let read = |id| {
        Duration::try_from(clock_gettime(id))
            .map_err(|_| invalid())?
            .as_nanos()
            .try_into()
            .map_err(|_| invalid())
    };
    Ok((read(ClockId::Realtime)?, read(ClockId::Monotonic)?))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn sync_clock(_: u64) -> std::io::Result<(u64, u64)> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_mount_point_itself_counts_as_mounted() {
        let table = b"22 1 0:20 / / rw - ext4 /dev/vda rw\n\
            23 22 0:21 / /proc rw,nosuid shared:5 - proc proc rw\n\
            24 22 0:22 /tmp /tmp/inner rw - tmpfs /dev rw\n";
        assert!(is_mount_point(table, "/proc"));
        assert!(is_mount_point(table, "/tmp/inner"));
        // Neither a root inside of a filesystem, a source, nor a part of a path.
        for path in ["/tmp", "/dev", "/sys"] {
            assert!(!is_mount_point(table, path), "{path}");
        }
        assert!(!is_mount_point(b"", "/proc"));
    }
}
