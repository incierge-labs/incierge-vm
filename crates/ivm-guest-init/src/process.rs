// SPDX-License-Identifier: Apache-2.0
//! Running one command.

use std::io::{self, ErrorKind, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SendError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, ioctl_fionread};
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, waitid,
};
use sha2::{Digest, Sha256};

use crate::descriptors;
use crate::env;
use crate::pid1::{self, Claim};
use crate::protocol::{ExecCommand, Exit, ExitReceipt, Output};
use ivm_proto::Sha256Digest;

/// Bytes of each output stream included in a receipt. Two such streams fit into
/// a frame with room to spare.
pub const OUTPUT_LIMIT: usize = 64 << 10;

/// How much is read from a stream at once, at most.
const CHUNK: usize = 16 << 10;
/// Captured bytes per stream for the developer guest.
pub const SERIAL_OUTPUT_LIMIT: usize = 16 << 20;
const POLL: Duration = Duration::from_millis(2);
/// Bound on cleaning up after a command that has ended.
const CLEANUP: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("cannot run {program:?}: {source}")]
    Spawn { program: String, source: io::Error },
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Run `command` to its end or its timeout.
///
/// It gets no input, and a process group of its own. When its first process
/// ends, or time is up, the rest of the group is killed. As PID 1, so is every
/// other process in the machine, which also covers those that left the group.
///
/// It inherits no open files. For that, all descriptors of this process but the
/// standard streams are made to close on exec, see [`descriptors::seal`].
///
/// The timeout includes finding and loading the program, which a filesystem that does not
/// respond can hold up without limit.
pub fn run(command: &ExecCommand) -> Result<ExitReceipt, ExecError> {
    run_limited(command, OUTPUT_LIMIT)
}

pub(crate) fn run_limited(command: &ExecCommand, limit: usize) -> Result<ExitReceipt, ExecError> {
    let Some((program, args)) = command.argv.split_first() else {
        return Err(ExecError::Invalid("argv is empty"));
    };
    if command.timeout_ms == 0 {
        return Err(ExecError::Invalid("timeout_ms must be positive"));
    }
    let timeout = Duration::from_millis(command.timeout_ms);
    let scrubbed = env::scrub(&command.env);

    // Again for each command, in case something was opened without the flag.
    descriptors::seal()?;

    let start = Instant::now();
    let mut prepared = Command::new(program);
    prepared
        .args(args)
        .env_clear()
        .envs(&scrubbed.env)
        .current_dir(command.cwd.as_deref().unwrap_or(Path::new("/")))
        .stdin(Stdio::null())
        .process_group(0);
    let (mut stdout, mut stderr) = capture_output(&mut prepared)?;
    stdout.limit = limit;
    stderr.limit = limit;
    let announced = Announcement::new()?;
    refuse_after(&mut prepared, start, timeout, &announced);
    let claim = Claim::new();
    let spawned = spawn_within(start, timeout, &announced, move || prepared.spawn())?;
    let Some(spawned) = spawned else {
        // Its process, if there was one already, was killed. One that comes later does not get
        // to the program.
        pid1::kill_everything_else();
        let duration = start.elapsed();
        drop(claim);
        pid1::reap_orphans(Instant::now() + CLEANUP);
        // It may have run for a while without anybody getting to know it.
        read_rest(&mut stdout, &mut stderr)?;
        return Ok(ExitReceipt {
            exit: Exit::TimedOut,
            duration_ms: duration.as_millis() as u64,
            stdout: stdout.finish(),
            stderr: stderr.finish(),
            scrubbed_env: scrubbed.removed,
        });
    };
    let child = spawned.map_err(|source| ExecError::Spawn {
        program: program.clone(),
        source,
    })?;

    let supervised = supervise(&child, &mut stdout, &mut stderr, start, timeout);
    let duration = start.elapsed();
    // Kill before reaping: until then the group id cannot be reused.
    let status = kill_and_reap(child, claim, !matches!(supervised, Ok(true)));
    let timed_out = !supervised?;
    let status = status?;

    read_rest(&mut stdout, &mut stderr)?;

    Ok(ExitReceipt {
        exit: if timed_out {
            Exit::TimedOut
        } else if let Some(code) = status.code() {
            Exit::Exited { code }
        } else {
            Exit::Signaled {
                signal: status.signal().unwrap_or_default(),
            }
        },
        duration_ms: duration.as_millis() as u64,
        stdout: stdout.finish(),
        stderr: stderr.finish(),
        scrubbed_env: scrubbed.removed,
    })
}

/// Have what `command` prints go to pipes. They belong to the caller from the start, so that
/// the output is there even if the child is never handed over.
fn capture_output(command: &mut Command) -> io::Result<(Capture<PipeReader>, Capture<PipeReader>)> {
    let (stdout, writer) = io::pipe()?;
    command.stdout(writer);
    let (stderr, writer) = io::pipe()?;
    command.stderr(writer);
    Ok((Capture::new(stdout)?, Capture::new(stderr)?))
}

/// Read only what the dead have left in the pipes. A process that escaped may
/// hold them open or even keep writing, so do not wait for their end.
fn read_rest(
    stdout: &mut Capture<impl Read + AsFd>,
    stderr: &mut Capture<impl Read + AsFd>,
) -> io::Result<()> {
    read_rest_until(stdout, stderr, Instant::now() + CLEANUP)
}

/// The deadline is only for what is written from now on. What is in the pipes already is
/// read however late it is: it is no more than they have room for, and without it, the
/// length and the digest would be those of a part of the output.
fn read_rest_until(
    stdout: &mut Capture<impl Read + AsFd>,
    stderr: &mut Capture<impl Read + AsFd>,
    deadline: Instant,
) -> io::Result<()> {
    let (stdout_end, stderr_end) = (stdout.buffered_end()?, stderr.buffered_end()?);
    while stdout.read_available()? | stderr.read_available()? {
        let has_all = stdout.total_len >= stdout_end && stderr.total_len >= stderr_end;
        if has_all && Instant::now() >= deadline {
            break;
        }
    }
    Ok(())
}

/// How a new process says that it is about to become the program. Whoever started it only
/// learns of it from `spawn`, which may return much later than that.
struct Announcement {
    reader: PipeReader,
    writer: PipeWriter,
}

impl Announcement {
    fn new() -> io::Result<Arc<Self>> {
        let (reader, writer) = io::pipe()?;
        set_nonblocking(reader.as_fd())?;
        Ok(Arc::new(Self { reader, writer }))
    }

    /// Called by the new process. There is always room for the few bytes.
    fn send(&self) -> io::Result<()> {
        (&self.writer).write_all(&std::process::id().to_ne_bytes())
    }

    /// The process that has said so, if one has.
    fn child(&self) -> Option<Pid> {
        let mut id = [0; 4];
        (&self.reader).read_exact(&mut id).ok()?;
        Pid::from_raw(i32::from_ne_bytes(id))
    }
}

/// Have the new process of `command` announce itself right before it becomes the program, and
/// then look at the clock, and give up if `timeout` has passed since `start`. In this order,
/// one that has not announced itself by the deadline never gets to the program.
#[allow(unsafe_code)]
fn refuse_after(
    command: &mut Command,
    start: Instant,
    timeout: Duration,
    announced: &Arc<Announcement>,
) {
    let announced = Arc::clone(announced);
    let check = move || {
        announced.send()?;
        match start.elapsed() < timeout {
            true => Ok(()),
            false => Err(io::Error::from(Errno::TIMEDOUT)),
        }
    };
    // SAFETY: between `fork` and `exec`, this only asks for the process ID, writes to a pipe
    // and reads the clock. It neither allocates nor takes a lock.
    unsafe { command.pre_exec(check) };
}

/// What `spawn` returns, or `None` if `timeout` has passed since `start` before it has
/// succeeded. If it has not begun by then, it never does. Otherwise it goes on in a thread of
/// its own, and what it starts after all is killed. A process that was `announced` in time
/// is killed before this returns, so that it cannot overlap with the next command.
fn spawn_within(
    start: Instant,
    timeout: Duration,
    announced: &Announcement,
    spawn: impl FnOnce() -> io::Result<Child> + Send + 'static,
) -> io::Result<Option<io::Result<Child>>> {
    // Without a buffer, a child is either received here or returned to the thread.
    let (sender, receiver) = mpsc::sync_channel(0);
    let is_decided = Arc::new(AtomicBool::new(false));
    let decision = Arc::clone(&is_decided);
    let claim = Claim::new();
    let launching = thread::Builder::new().spawn(move || {
        launch(&decision, &sender, spawn);
        // Its child has a new owner by now, or was reaped.
        drop(claim);
    })?;
    // Whatever has happened since the start has taken some of the time.
    match receiver.recv_timeout(timeout.saturating_sub(start.elapsed())) {
        // After the deadline, it does not matter any more why it has failed.
        Ok(Err(_)) if start.elapsed() >= timeout => Ok(None),
        Ok(spawned) => Ok(Some(spawned)),
        Err(RecvTimeoutError::Timeout) => {
            is_decided.store(true, Ordering::SeqCst);
            // The thread keeps what it cannot hand over, and discards it.
            drop(receiver);
            // Only what comes after the deadline is refused by the new process itself.
            sleep(timeout.saturating_sub(start.elapsed()));
            if let Some(child) = announced.child() {
                end_unreceived(child, &launching);
            }
            Ok(None)
        }
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other(
            "the thread that starts commands has failed",
        )),
    }
}

/// Spawn and hand over the child, unless it was decided already that there will be none.
fn launch(
    is_decided: &AtomicBool,
    sender: &SyncSender<io::Result<Child>>,
    spawn: impl FnOnce() -> io::Result<Child>,
) {
    if is_decided.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Err(SendError(Ok(child))) = sender.send(spawn()) {
        discard(child);
    }
}

/// Held to signal a child that somebody else may reap, and to reap one that somebody else may
/// signal: as long as it was not reaped, its number belongs to nobody else.
fn reaping() -> MutexGuard<'static, ()> {
    static REAPING: Mutex<()> = Mutex::new(());
    REAPING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Kill a child that the thread `launching` has not handed over, and wait until that has
/// disposed of it. That takes longer if the kernel is still busy with loading the program, but
/// then the signal arrives before the first instruction of it.
fn end_unreceived(child: Pid, launching: &JoinHandle<()>) {
    if pid1::is_pid1() {
        // This needs no number.
        pid1::kill_everything_else();
    } else {
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        // Once it was reaped, the number may be that of somebody else. `discard` cannot do that
        // in between. Only `spawn` itself still can, right when the program fails to load.
        let _reaping = reaping();
        if waitid(WaitId::Pid(child), options).is_ok() {
            let _ = kill_process_group(child, Signal::KILL);
            // It may have left its group.
            let _ = kill_process(child, Signal::KILL);
        }
    }
    let deadline = Instant::now() + CLEANUP;
    while !launching.is_finished() && Instant::now() < deadline {
        sleep(POLL);
    }
}

/// End a child that nobody waits for any more, with its group. Others may be running a
/// command by now, so this must not touch anything else.
fn discard(mut child: Child) {
    let id = Pid::from_child(&child);
    let _ = kill_process_group(id, Signal::KILL);
    let _ = child.kill();
    // This may take long, so it is not reaped yet, and others can still signal it.
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
    while let Err(Errno::INTR) = waitid(WaitId::Pid(id), options) {}
    let _reaping = reaping();
    let _ = child.wait();
}

/// Collect output until the child has exited, without reaping it. Returns
/// `false` on timeout, also if the child has ended since: whether that was in time is
/// not known if this process was not running at the time.
fn supervise(
    child: &Child,
    stdout: &mut Capture<impl Read + AsFd>,
    stderr: &mut Capture<impl Read + AsFd>,
    start: Instant,
    timeout: Duration,
) -> io::Result<bool> {
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    loop {
        // One chunk each, so that endless output cannot defeat the timeout.
        stdout.read_available()?;
        stderr.read_available()?;
        if waitid(WaitId::Pid(Pid::from_child(child)), options)?.is_some() {
            // Read only now, so that an end after the deadline is never taken for success.
            return Ok(start.elapsed() < timeout);
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok(false);
        }
        let mut fds: Vec<PollFd<'_>> = [stdout.open_fd(), stderr.open_fd()]
            .into_iter()
            .flatten()
            .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN))
            .collect();
        let tick = Timespec::try_from(remaining.min(POLL))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid poll interval"))?;
        match poll(&mut fds, Some(&tick)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Kill what is left of the child's group, or of the machine as PID 1. If
/// `ensure` is set, the child itself may still be running, maybe in another group, and
/// is also killed directly. The `claim` is the one on the child.
fn kill_and_reap(mut child: Child, claim: Claim, ensure: bool) -> io::Result<ExitStatus> {
    let group = Pid::from_child(&child);
    let deadline = Instant::now() + CLEANUP;
    // A zombie leader makes macOS report an error and Linux success, so repeat
    // only where that tells whether others are left.
    while kill_process_group(group, Signal::KILL).is_ok()
        && cfg!(target_os = "macos")
        && Instant::now() < deadline
    {
        sleep(POLL);
    }
    if ensure {
        let _ = child.kill();
    }
    pid1::kill_everything_else();
    // Not the deadline from above, which others in the group may have used up.
    let deadline = Instant::now() + CLEANUP;
    let status = wait_until(&mut child, deadline);
    match status {
        Ok(_) => drop(claim),
        Err(_) => reap_later(child, claim),
    }
    pid1::reap_orphans(deadline);
    status
}

/// Reap a child whenever it ends, without keeping anybody waiting. It was killed already.
fn reap_later(mut child: Child, claim: Claim) {
    let waiting = thread::Builder::new().spawn(move || {
        let _ = child.wait();
        drop(claim);
    });
    if let Err(error) = waiting {
        // As PID 1, it is reaped with the orphans, as nobody has a claim on it any more.
        eprintln!("ivm-guest-init: cannot wait for a killed command: {error}");
    }
}

/// Reap the child, unless that takes longer: one that is stuck in the kernel must not keep
/// the supervisor from serving others.
fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "the command was killed, but does not end",
            ));
        }
        sleep(POLL);
    }
}

fn set_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)?;
    Ok(())
}

/// Reads one output stream, keeping its beginning and hashing all of it.
struct Capture<R> {
    pipe: R,
    open: bool,
    bytes: Vec<u8>,
    limit: usize,
    total_len: u64,
    hasher: Sha256,
    /// How much to read at once: [`CHUNK`], or less, but not nothing. Tests need less, as
    /// nobody promises how much a pipe has room for.
    chunk_len: usize,
}

impl<R: Read + AsFd> Capture<R> {
    fn new(pipe: R) -> io::Result<Self> {
        set_nonblocking(pipe.as_fd())?;
        Ok(Self {
            pipe,
            open: true,
            bytes: Vec::new(),
            limit: OUTPUT_LIMIT,
            total_len: 0,
            hasher: Sha256::new(),
            chunk_len: CHUNK,
        })
    }

    /// What to poll, unless the stream has ended.
    fn open_fd(&self) -> Option<BorrowedFd<'_>> {
        self.open.then(|| self.pipe.as_fd())
    }

    /// The length of the stream with what is in the pipe at this moment.
    fn buffered_end(&self) -> io::Result<u64> {
        Ok(self.total_len + ioctl_fionread(&self.pipe)?)
    }

    /// Read at most one chunk without blocking. Returns whether there was one.
    fn read_available(&mut self) -> io::Result<bool> {
        if !self.open {
            return Ok(false);
        }
        let mut chunk = [0; CHUNK];
        let len = loop {
            match self.pipe.read(&mut chunk[..self.chunk_len]) {
                Ok(len) => break len,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        };
        self.open = len > 0;
        let chunk = &chunk[..len];
        self.hasher.update(chunk);
        self.total_len += len as u64;
        let kept = len.min(self.limit - self.bytes.len());
        self.bytes.extend_from_slice(&chunk[..kept]);
        Ok(self.open)
    }

    fn finish(self) -> Output {
        Output {
            bytes: self.bytes,
            total_len: self.total_len,
            sha256: Sha256Digest(self.hasher.finalize().into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Child {
        Command::new("/bin/sh")
            .args(["-c", script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    #[test]
    fn an_end_after_the_deadline_is_a_timeout() {
        for (timeout, is_in_time) in [(100, false), (60_000, true)] {
            let start = Instant::now();
            let mut child = sh("exit 0");
            let mut stdout = Capture::new(child.stdout.take().unwrap()).unwrap();
            let mut stderr = Capture::new(child.stderr.take().unwrap()).unwrap();
            // As if this process had not been running meanwhile.
            sleep(Duration::from_millis(300));
            let timeout = Duration::from_millis(timeout);
            let result = supervise(&child, &mut stdout, &mut stderr, start, timeout);
            assert_eq!(result.unwrap(), is_in_time);
            assert!(child.wait().unwrap().success());
        }
    }

    #[test]
    fn a_program_that_does_not_start_in_time_is_a_timeout_and_is_killed() {
        let (sender, receiver) = mpsc::channel();
        let start = Instant::now();
        let nobody = Announcement::new().unwrap();
        let spawned = spawn_within(start, Duration::from_millis(50), &nobody, move || {
            // As if the program were on a filesystem that does not respond.
            sleep(Duration::from_millis(500));
            let child = sh("exec sleep 20");
            sender.send(Pid::from_child(&child)).unwrap();
            Ok(child)
        });
        assert!(spawned.unwrap().is_none());
        assert!(start.elapsed() < Duration::from_millis(400));
        // It does start later, but not for long.
        let pid = receiver.recv_timeout(Duration::from_secs(10)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while rustix::process::test_kill_process(pid).is_ok() {
            assert!(Instant::now() < deadline, "it was not killed");
            sleep(POLL);
        }

        // Control: in time, it belongs to the caller.
        let timeout = Duration::from_secs(20);
        let spawned = spawn_within(Instant::now(), timeout, &nobody, || Ok(sh("exit 3")));
        let mut child = spawned.unwrap().unwrap().unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    #[test]
    fn what_has_passed_before_the_spawn_counts_and_a_late_failure_is_a_timeout() {
        let failure = || Err(io::Error::from(ErrorKind::NotFound));
        let timeout = Duration::from_secs(20);
        let nobody = Announcement::new().unwrap();
        let now = Instant::now();
        // Almost all of the time is over already.
        let start = now - Duration::from_millis(19_900);
        let spawned = spawn_within(start, timeout, &nobody, move || {
            sleep(Duration::from_secs(10));
            failure()
        });
        assert!(spawned.unwrap().is_none());
        assert!(now.elapsed() < Duration::from_secs(8));
        // It fails at once, but that is too late.
        let spawned = spawn_within(now - timeout, timeout, &nobody, failure);
        assert!(spawned.unwrap().is_none());

        // Control: in time, the caller gets to know why.
        let spawned = spawn_within(Instant::now(), timeout, &nobody, failure);
        let error = spawned.unwrap().unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn a_command_that_was_given_up_is_never_started() {
        for is_given_up in [true, false] {
            let (sender, receiver) = mpsc::sync_channel(1);
            let mut has_spawned = false;
            launch(&AtomicBool::new(is_given_up), &sender, || {
                has_spawned = true;
                Err(ErrorKind::NotFound.into())
            });
            assert_eq!(has_spawned, !is_given_up);
            assert_eq!(receiver.try_recv().is_ok(), !is_given_up);
        }
        // Also if the thread has begun in time, but the process does not get to the program.
        for (timeout, is_late) in [(Duration::ZERO, true), (Duration::from_secs(20), false)] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "exit 3"]);
            let announced = Announcement::new().unwrap();
            refuse_after(&mut command, Instant::now(), timeout, &announced);
            match command.spawn() {
                Ok(mut child) => {
                    assert!(!is_late);
                    assert_eq!(child.wait().unwrap().code(), Some(3));
                }
                Err(error) => {
                    assert!(is_late, "{error}");
                    assert_eq!(error.kind(), ErrorKind::TimedOut);
                }
            }
        }
    }

    #[test]
    fn a_program_that_is_handed_over_too_late_has_ended_before_the_timeout_is_reported() {
        let timeout = Duration::from_secs(1);
        // Until the thread goes on: within the time for cleaning up, and long after it.
        for delay in [Duration::from_millis(1300), Duration::from_secs(6)] {
            let (sender, receiver) = mpsc::channel();
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "exec sleep 20"]).process_group(0);
            let announced = Announcement::new().unwrap();
            let start = Instant::now();
            refuse_after(&mut command, start, timeout, &announced);
            let spawned = spawn_within(start, timeout, &announced, move || {
                let child = command.spawn()?;
                sender.send(Pid::from_child(&child)).unwrap();
                // The program runs, but nobody gets to know it.
                sleep(delay);
                Ok(child)
            });
            assert!(spawned.unwrap().is_none());
            assert!(start.elapsed() < Duration::from_secs(5));
            // It was started in time. Now it is a zombie, or was reaped already.
            let pid = receiver.try_recv().unwrap();
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            let state = waitid(WaitId::Pid(pid), options);
            assert!(
                matches!(state, Ok(Some(_)) | Err(Errno::CHILD)),
                "it is still running, or nobody knows: {state:?}"
            );
        }

        // Control: one that is handed over in time is not touched.
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 3"]).process_group(0);
        let announced = Announcement::new().unwrap();
        let (start, timeout) = (Instant::now(), Duration::from_secs(20));
        refuse_after(&mut command, start, timeout, &announced);
        let spawned = spawn_within(start, timeout, &announced, move || command.spawn());
        let mut child = spawned.unwrap().unwrap().unwrap();
        assert_eq!(announced.child(), Some(Pid::from_child(&child)));
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    #[test]
    fn what_a_program_has_printed_is_known_even_if_it_is_handed_over_too_late() {
        let timeout = Duration::from_secs(1);
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf out; printf error >&2; exec sleep 20"]);
        command.process_group(0);
        let (mut stdout, mut stderr) = capture_output(&mut command).unwrap();
        let announced = Announcement::new().unwrap();
        let start = Instant::now();
        refuse_after(&mut command, start, timeout, &announced);
        let spawned = spawn_within(start, timeout, &announced, move || {
            let child = command.spawn();
            sleep(Duration::from_millis(1300));
            child
        });
        assert!(spawned.unwrap().is_none());
        read_rest(&mut stdout, &mut stderr).unwrap();
        for (capture, expected) in [(stdout, &b"out"[..]), (stderr, b"error")] {
            let output = capture.finish();
            assert_eq!(output.bytes, expected);
            assert_eq!(output.total_len, expected.len() as u64);
            assert_eq!(output.sha256, Sha256Digest::of(expected));
        }
    }

    #[test]
    fn what_is_in_the_pipes_is_read_even_after_the_deadline() {
        // Not the same everywhere, so that the digest shows if a part is missing or moved.
        let contents: Vec<u8> = (0..48 << 10).map(|n| (n % 251) as u8).collect();
        let filled = || {
            let (reader, writer) = io::pipe().unwrap();
            set_nonblocking(writer.as_fd()).unwrap();
            // As much as there is room for, whatever that is on this system.
            let mut len = 0;
            while len < contents.len() {
                match (&writer).write(&contents[len..]) {
                    Ok(more) => len += more,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => panic!("{e}"),
                }
            }
            let mut capture = Capture::new(reader).unwrap();
            // It takes at least four of these to read all of it.
            capture.chunk_len = (len / 4).clamp(1, CHUNK);
            assert!(len > 3 * capture.chunk_len, "{len}: this shows nothing");
            // The writer stays open, as if somebody had escaped with it.
            (capture, writer, len)
        };
        // Control: one chunk is not all.
        let (mut one, _writer, len) = filled();
        assert!(one.read_available().unwrap());
        assert!(one.total_len > 0 && one.total_len < len as u64);

        let ((mut stdout, _out, out_len), (mut stderr, _err, err_len)) = (filled(), filled());
        let late = Instant::now();
        read_rest_until(&mut stdout, &mut stderr, late).unwrap();
        for (capture, len) in [(stdout, out_len), (stderr, err_len)] {
            let output = capture.finish();
            assert_eq!(output.total_len, len as u64);
            assert_eq!(output.sha256, Sha256Digest::of(&contents[..len]));
        }
    }

    #[test]
    fn a_child_that_was_given_up_is_reaped_once_it_ends() {
        let child = sh("exec sleep 1");
        let pid = Pid::from_child(&child);
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        let start = Instant::now();
        reap_later(child, Claim::new());
        assert!(start.elapsed() < Duration::from_millis(900));
        // Control: until then, it is a child of this process.
        assert!(waitid(WaitId::Pid(pid), options).is_ok());
        while waitid(WaitId::Pid(pid), options).is_ok() {
            assert!(start.elapsed() < Duration::from_secs(10), "it is a zombie");
            sleep(POLL);
        }
    }

    #[test]
    fn a_child_that_does_not_end_is_not_waited_for_without_limit() {
        let mut child = sh("exec sleep 20");
        let start = Instant::now();
        let result = wait_until(&mut child, start + Duration::from_millis(50));
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(5));
        child.kill().unwrap();
        let status = wait_until(&mut child, Instant::now() + Duration::from_secs(5));
        assert_eq!(status.unwrap().signal(), Some(9));
    }
}
