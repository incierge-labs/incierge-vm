// SPDX-License-Identifier: Apache-2.0
//! Running one command confined to a workspace directory.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use ivm_driver::tree::hash_reader;
use ivm_proto::Sha256Digest;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};

/// Seatbelt profile. In it, later rules win.
///
/// The command may only write below its workspace, whose root it can neither
/// replace nor chmod. It cannot read other VMs' files or the keys and records of
/// the control plane, use the network or the control socket, ask system services to act for it, or signal host processes.
/// File flags and ACLs are off limits because they could make files undeletable.
/// Hard links to host files need no rule: Seatbelt treats them as writes to the
/// linked file.
const PROFILE: &str = r#"(version 1)
(allow default)
(deny network* mach-lookup signal)
(allow signal (target same-sandbox))
(deny file-write*)
(allow file-write* (subpath (param "WORKSPACE")) (literal "/dev/null"))
(deny file-write* (literal (param "WORKSPACE")))
(deny file-write-flags file-write-acl)
(deny file-read-data (subpath (param "STATE_ROOT")) (subpath (param "HIDDEN"))
    (literal (param "LEDGER")))
(allow file-read-data (subpath (param "WORKSPACE")))
"#;

/// Bytes of each output stream returned to the caller.
pub(crate) const OUTPUT_LIMIT: u64 = 1 << 20;

const POLL: Duration = Duration::from_millis(2);

pub(crate) struct Captured {
    /// The first [`OUTPUT_LIMIT`] bytes.
    pub bytes: Vec<u8>,
    /// Length and digest of the complete stream.
    pub total_len: u64,
    pub digest: Sha256Digest,
}

pub(crate) struct Outcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: Captured,
    pub stderr: Captured,
    pub duration: Duration,
}

/// Where a command runs. All paths are canonical.
pub(crate) struct Confinement<'a> {
    /// Contains the workspaces of all VMs, which only their owners can read.
    pub state_root: &'a Path,
    /// Another directory that commands cannot read.
    pub hidden: &'a Path,
    /// A file that they cannot read either, as it names everybody's grants.
    pub ledger: &'a Path,
    pub workspace: &'a Path,
}

/// Run `argv` and wait for it, or until `is_halted`. Whatever is left of its
/// process group is killed before this returns.
///
/// A program that cannot be executed exits with a nonzero code, like in a shell. Nothing is
/// started if the time is up by then, which the preparations count towards, or if `is_halted`.
pub(crate) fn run(
    confinement: &Confinement<'_>,
    argv: &[String],
    env: &BTreeMap<String, String>,
    timeout: Duration,
    is_halted: impl Fn() -> bool,
) -> io::Result<Outcome> {
    let start = Instant::now();
    let &Confinement {
        state_root,
        hidden,
        ledger,
        workspace,
    } = confinement;
    // Files rather than pipes: a leaked descriptor cannot block us, and output
    // does not accumulate in memory.
    let mut stdout = tempfile::tempfile_in(state_root)?;
    let mut stderr = tempfile::tempfile_in(state_root)?;
    let define = |key: &str, path: &Path| {
        let mut arg = std::ffi::OsString::from(format!("{key}="));
        arg.push(path);
        arg
    };
    let mut command = Command::new("/usr/bin/sandbox-exec");
    // Directory workers share the host filesystem. Apply the same isolation
    // as VM workers even when a credential lives outside the control directory.
    // Only indices enter the profile. Paths are opaque Seatbelt parameters.
    let mut profile = PROFILE.to_owned();
    if let Some(watcher) = crate::state::watcher() {
        for (i, path) in watcher.protected_files.iter().enumerate() {
            let name = format!("PROTECTED_{i}");
            command.arg("-D").arg(define(&name, path));
            profile.push_str(&format!(
                "(deny file-read-data (literal (param \"{name}\")))\n"
            ));
        }
    }
    command
        .arg("-D")
        .arg(define("STATE_ROOT", state_root))
        .arg("-D")
        .arg(define("HIDDEN", hidden))
        .arg("-D")
        .arg(define("LEDGER", ledger))
        .arg("-D")
        .arg(define("WORKSPACE", workspace))
        .args(["-p", &profile, "--"])
        .args(argv)
        .env_clear()
        .envs(env)
        .current_dir(workspace)
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .process_group(0);

    // Asking can take a while as well, so the clock comes last.
    let is_stopped = is_halted();
    let timed_out = start.elapsed() >= timeout;
    if is_stopped || timed_out {
        return Ok(Outcome {
            exit_code: None,
            timed_out,
            stdout: capture(&mut stdout)?,
            stderr: capture(&mut stderr)?,
            duration: start.elapsed(),
        });
    }
    let mut child = command.spawn()?;

    let exited = wait_for_exit(&child, start, timeout, is_halted);
    // Kill before reaping: until then the group id cannot be reused.
    kill_group(&child);
    if exited.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let duration = start.elapsed();
    let timed_out = exited? == Ended::TimedOut;
    Ok(Outcome {
        // One that came too late does not count.
        exit_code: status.code().filter(|_| !timed_out),
        timed_out,
        stdout: capture(&mut stdout)?,
        stderr: capture(&mut stderr)?,
        duration,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    Exited,
    TimedOut,
    Halted,
}

/// Wait without reaping. Whatever has ended by the time that this looks for it after
/// `timeout` may have ended too late, and so counts as that.
pub(crate) fn wait_for_exit(
    child: &Child,
    start: Instant,
    timeout: Duration,
    is_halted: impl Fn() -> bool,
) -> io::Result<Ended> {
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    loop {
        let has_ended = waitid(WaitId::Pid(Pid::from_child(child)), options)?.is_some();
        if start.elapsed() >= timeout {
            return Ok(Ended::TimedOut);
        }
        if has_ended {
            return Ok(Ended::Exited);
        }
        if is_halted() {
            return Ok(Ended::Halted);
        }
        sleep(POLL);
    }
}

/// Kill the child's group and wait until only zombies remain, which macOS
/// reports as an error. The wait is bounded in case a member is stuck in the
/// kernel.
pub(crate) fn kill_group(child: &Child) {
    let deadline = Instant::now() + Duration::from_secs(1);
    while kill_process_group(Pid::from_child(child), Signal::KILL).is_ok()
        && Instant::now() < deadline
    {
        sleep(POLL);
    }
}

fn capture(file: &mut File) -> io::Result<Captured> {
    let total_len = file.metadata()?.len();
    file.rewind()?;
    let digest = hash_reader(file.by_ref().take(total_len))?;
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(total_len.min(OUTPUT_LIMIT))
        .read_to_end(&mut bytes)?;
    Ok(Captured {
        bytes,
        total_len,
        digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_without_any_time_is_not_started() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let workspace = root.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let confinement = Confinement {
            state_root: &root,
            hidden: &root,
            ledger: &root.join("ledger"),
            workspace: &workspace,
        };
        let argv = ["/usr/bin/touch", "f"].map(String::from);
        let touch = |timeout| run(&confinement, &argv, &BTreeMap::new(), timeout, || false);
        let late = touch(Duration::ZERO).unwrap();
        assert_eq!((late.exit_code, late.timed_out), (None, true));
        assert_eq!(late.stdout.total_len, 0);
        assert!(!workspace.join("f").exists());
        // Control: with time, it is.
        let in_time = touch(Duration::from_secs(20)).unwrap();
        assert_eq!((in_time.exit_code, in_time.timed_out), (Some(0), false));
        assert!(workspace.join("f").exists());
    }

    #[test]
    fn a_command_is_not_started_once_its_time_is_up_or_it_is_halted() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let workspace = root.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let confinement = Confinement {
            state_root: &root,
            hidden: &root,
            ledger: &root.join("ledger"),
            workspace: &workspace,
        };
        let argv = ["/usr/bin/touch", "f"].map(String::from);
        let touch = |timeout, is_halted: &dyn Fn() -> bool| {
            let outcome = run(&confinement, &argv, &BTreeMap::new(), timeout, is_halted).unwrap();
            (outcome.exit_code, outcome.timed_out)
        };
        // The time passes between the call and the start.
        let short = Duration::from_millis(50);
        let slow = || {
            sleep(short * 2);
            false
        };
        assert_eq!(touch(short, &slow), (None, true));
        assert!(!workspace.join("f").exists());
        // There is enough time, but it was halted before it could start.
        let long = Duration::from_secs(20);
        assert_eq!(touch(long, &|| true), (None, false));
        assert!(!workspace.join("f").exists());
        // Control: the same delay does not matter to one that has the time.
        assert_eq!(touch(long, &slow), (Some(0), false));
        assert!(workspace.join("f").exists());
    }

    #[test]
    fn whoever_is_seen_to_end_after_the_deadline_was_too_late() {
        let mut child = Command::new("/usr/bin/true").spawn().unwrap();
        let start = Instant::now();
        let long = Duration::from_secs(20);
        // Not reaped by this, so it can be asked again.
        let ended = wait_for_exit(&child, start, long, || false).unwrap();
        assert_eq!(ended, Ended::Exited);
        let late = wait_for_exit(&child, start, Duration::from_nanos(1), || false).unwrap();
        assert_eq!(late, Ended::TimedOut);
        child.wait().unwrap();
    }
}
