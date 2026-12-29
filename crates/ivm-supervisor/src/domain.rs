// SPDX-License-Identifier: Apache-2.0
//! The outside of a domain: a process that the supervisor has started and can kill at any
//! time, whatever its guest does.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStdin, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ivm_devices::{GuestMemoryMut, VmRole};
use ivm_proto::{BranchIdentity, Epoch, Sha256Digest, random_hex};
use ivm_vmm::CheckpointFile;
use rustix::fs::{CWD, CloneFlags, Mode, OFlags, fclonefileat, openat};
use sha2::{Digest, Sha256};

use crate::channel::{Answer, Channel, Command, Ending, Event, OnSilence, Stopped, deadline};
use crate::machine::{RemoteMemory, role_name};
use crate::sandbox::Sandbox;

const START_TIMEOUT: Duration = Duration::from_secs(20);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
/// How much longer than its guest a domain may take to say that this was stopped.
const SLACK: Duration = Duration::from_secs(5);
/// Far more RAM than any machine here has.
const MAX_RAM: u64 = 1 << 30;

/// Who decides whether a file is the checkpoint that it should be.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Format {
    /// It is one of `ivm-vmm`, which has its own id.
    #[default]
    Checkpoint,
    /// It is whatever another substrate has written. Its id is the SHA-256 of all of it.
    Opaque,
}

/// Something else than `ivm-domain` that runs workers. It serves the same
/// [channel](crate::channel) and is trusted no more. This is how other kinds of machines
/// are compared under the same supervisor.
#[derive(Debug, Clone)]
pub struct Substrate {
    /// Signed with what it needs.
    pub program: PathBuf,
    /// Only a Virtualization.framework worker needs its machine service.
    pub uses_virtualization_framework: bool,
    /// Come before the role and the kernel.
    pub args: Vec<OsString>,
    /// What it reads from the directory of the supervisor, if anything.
    pub readable: Vec<PathBuf>,
    pub format: Format,
}

/// How to start domains.
#[derive(Debug, Clone)]
pub struct Launcher {
    /// `ivm-domain`, signed so that it may use the hypervisor.
    pub program: PathBuf,
    /// What domains cannot read. Their own directories are in `domains` in there.
    pub root: PathBuf,
    pub kernel: PathBuf,
    /// Runs the workers, if it is not `program`.
    pub workers: Option<Substrate>,
}

impl Launcher {
    /// Of the checkpoints of workers.
    pub(crate) fn format(&self) -> Format {
        self.workers
            .as_ref()
            .map_or_else(Format::default, |s| s.format)
    }
}

/// Kills a domain. This is not a request: neither the guest nor the process around it is
/// asked, and it works while they hang.
#[derive(Debug, Clone)]
pub struct Killer(Arc<Mutex<Child>>);

impl Killer {
    pub fn kill(&self) {
        let mut child = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // It has not been waited for before, so the PID is still that of the domain.
        if child.kill().is_ok() {
            let _ = child.wait();
        }
    }

    pub fn pid(&self) -> u32 {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).id()
    }

    pub fn is_dead(&self) -> bool {
        let mut child = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        !matches!(child.try_wait(), Ok(None))
    }
}

/// The directory of a domain. It is removed when this is dropped.
#[derive(Debug)]
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Everything that a domain needs, but its process.
pub(crate) struct Prepared {
    dir: Dir,
    scratch: PathBuf,
    scratch_dir: File,
    inbox: PathBuf,
    command: process::Command,
    format: Format,
}

/// A process with one machine. It is killed when this is dropped.
#[derive(Debug)]
pub struct Domain {
    channel: Channel,
    /// Whether it still owes an answer. Answers do not say what they are about, so a late one
    /// would be taken for that to the next command, and there is none any more.
    is_owing: bool,
    killer: Killer,
    /// The domain can write to this only, so nothing in here is what it was a moment ago.
    scratch: PathBuf,
    /// The same, opened before the domain could put anything in its place.
    scratch_dir: File,
    /// What the supervisor hands over. The domain can read it.
    inbox: PathBuf,
    format: Format,
    /// Has the other two in it.
    _dir: Dir,
    /// Ends when the supervisor does, and the domain with it.
    _lifeline: ChildStdin,
}

/// Serves a call of the bus: the guest's memory, the frame, and the room for the reply.
/// Returns what to answer, and whether to pause the machine then.
pub type Serve<'a> =
    &'a mut dyn FnMut(&dyn GuestMemoryMut, &[u8], usize) -> (Result<Vec<u8>, u64>, bool);

impl Prepared {
    pub(crate) fn new(launcher: &Launcher, role: VmRole) -> io::Result<Self> {
        // The process starts in another directory, where a relative path is another one.
        let kernel = launcher.kernel.canonicalize()?;
        // Commands name files in here, too.
        fs::create_dir_all(&launcher.root)?;
        let root = launcher.root.canonicalize()?;
        let dir = Dir(root.join("domains").join(random_hex()));
        let (scratch, inbox) = (dir.0.join("scratch"), dir.0.join("inbox"));
        fs::create_dir_all(&scratch)?;
        fs::create_dir(&inbox)?;
        let scratch_dir = File::open(&scratch)?;
        let workers = launcher.workers.as_ref();
        let substrate = workers.filter(|_| role == VmRole::Worker);
        let mut readable = vec![kernel.clone(), inbox.clone()];
        readable.extend(substrate.iter().flat_map(|s| s.readable.clone()));
        let sandbox = Sandbox {
            root,
            scratch: scratch.clone(),
            readable,
        };
        let mut args = substrate.map_or_else(Vec::new, |s| s.args.clone());
        args.extend([role_name(role).into(), kernel.into()]);
        let program = substrate.map_or(&launcher.program, |s| &s.program);
        let command = sandbox.domain_command(
            program,
            &args,
            substrate.is_some_and(|s| s.uses_virtualization_framework),
        )?;
        Ok(Self {
            dir,
            scratch,
            scratch_dir,
            inbox,
            command,
            format: substrate.map_or(Format::Checkpoint, |s| s.format),
        })
    }

    /// Start the process, and do not wait for anything that it does. From here on, it can
    /// be killed. There is none if `end` is over by then, and this fails because of that.
    pub(crate) fn spawn_by(mut self, end: Instant) -> io::Result<Domain> {
        // Two at once could inherit each other's ends of the channel, before they are
        // marked as private, and would not notice their end.
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let (ours, theirs) = UnixStream::pair()?;
        // Nothing may fail once there is a process, or nobody would kill it.
        let channel = Channel::new(ours)?;
        // It took time to get here, and to wait for the others.
        if Instant::now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut child = self
            .command
            .stdin(Stdio::piped())
            .stdout(OwnedFd::from(theirs))
            .spawn()?;
        let lifeline = child.stdin.take().expect("it is piped");
        Ok(Domain {
            channel,
            is_owing: false,
            killer: Killer(Arc::new(Mutex::new(child))),
            scratch: self.scratch,
            scratch_dir: self.scratch_dir,
            inbox: self.inbox,
            format: self.format,
            _dir: self.dir,
            _lifeline: lifeline,
        })
    }
}

impl Domain {
    /// Start one, and wait until its machine has booted. This is for whoever measures it:
    /// the supervisor has a list of those that it starts, and its kill switch.
    pub fn launch(launcher: &Launcher, role: VmRole) -> io::Result<Self> {
        let prepared = Prepared::new(launcher, role)?;
        let mut domain = prepared.spawn_by(deadline(Duration::MAX))?;
        domain.boot_by(deadline(START_TIMEOUT))?;
        Ok(domain)
    }

    /// Wait until its machine has booted, which it has to by `end`, and never has more time
    /// for than any other.
    pub(crate) fn boot_by(&mut self, end: Instant) -> io::Result<()> {
        let left = end.saturating_duration_since(Instant::now());
        let timeout = left.min(START_TIMEOUT);
        self.is_owing = true;
        match self.receive(timeout, &mut || None)? {
            Event::Ready => {
                self.is_owing = false;
                Ok(())
            }
            other => Err(unexpected(&other)),
        }
    }

    /// Hand over a command, unless the answer to an earlier one may still come.
    fn send(&mut self, command: &Command, timeout: Duration) -> io::Result<()> {
        if self.is_owing {
            let why = "the domain has not answered what it was asked before";
            return Err(io::Error::other(why));
        }
        // If this fails, the domain has not got all of it, and answers nothing.
        self.channel.send_within(command, timeout)?;
        self.is_owing = true;
        Ok(())
    }

    /// Whoever gets the answer that was asked for notes that nothing is owed any more. That
    /// the domain has failed is an answer to everything.
    fn receive(&mut self, timeout: Duration, on_silence: OnSilence<'_>) -> io::Result<Event> {
        let event = self.channel.receive_within(timeout, on_silence)?;
        if matches!(event, Event::Failed(_)) {
            self.is_owing = false;
        }
        Ok(event)
    }

    pub fn killer(&self) -> &Killer {
        &self.killer
    }

    pub fn assume(&mut self, identity: BranchIdentity, epoch: Epoch) -> io::Result<()> {
        self.assume_by(identity, epoch, deadline(COMMAND_TIMEOUT))
    }

    /// Like [`Self::assume`], for a domain that has only until `end`.
    pub(crate) fn assume_by(
        &mut self,
        identity: BranchIdentity,
        epoch: Epoch,
        end: Instant,
    ) -> io::Result<()> {
        self.command_by(&Command::Assume { identity, epoch }, end)
    }

    /// Replace the machine by the checkpoint `id`, of which there is a file at `path`. The
    /// domain gets a copy, and can change neither that nor the file.
    pub fn load(
        &mut self,
        path: &Path,
        id: Sha256Digest,
        identity: BranchIdentity,
        epoch: Epoch,
    ) -> io::Result<()> {
        // What it takes to copy the file is not a matter of the domain.
        self.load_by(path, id, identity, epoch, deadline(Duration::MAX))
    }

    /// Like [`Self::load`], for a domain that has only until `end`.
    pub(crate) fn load_by(
        &mut self,
        path: &Path,
        id: Sha256Digest,
        identity: BranchIdentity,
        epoch: Epoch,
        end: Instant,
    ) -> io::Result<()> {
        let copy = self.inbox.join(random_hex());
        fs::copy(path, &copy)?;
        let command = Command::Load {
            path: copy,
            id,
            identity,
            epoch,
        };
        self.command_by(&command, end)
    }

    /// Write the machine to a new file at `path`, and return its id. The domain writes to
    /// its own directory, and the supervisor [adopts](adopt) what is there.
    pub fn save(&mut self, path: &Path) -> io::Result<Sha256Digest> {
        self.save_within(path, COMMAND_TIMEOUT)
    }

    /// Like [`Self::save`], for a domain that has only `timeout` left.
    pub(crate) fn save_within(
        &mut self,
        path: &Path,
        timeout: Duration,
    ) -> io::Result<Sha256Digest> {
        let end = deadline(timeout.min(COMMAND_TIMEOUT));
        let name = random_hex();
        let command = Command::Save {
            path: self.scratch.join(&name),
        };
        self.send(&command, timeout)?;
        let left = end.saturating_duration_since(Instant::now());
        match self.receive(left, &mut || None)? {
            Event::Saved(id) => {
                self.is_owing = false;
                take(self.format, &self.scratch_dir, &name, path, id)?;
                Ok(id)
            }
            other => Err(unexpected(&other)),
        }
    }

    /// It has to be done by `end`, and never has more time than any other command.
    fn command_by(&mut self, command: &Command, end: Instant) -> io::Result<()> {
        let end = end.min(deadline(COMMAND_TIMEOUT));
        let left = || end.saturating_duration_since(Instant::now());
        self.send(command, left())?;
        match self.receive(left(), &mut || None)? {
            Event::Done => {
                self.is_owing = false;
                Ok(())
            }
            other => Err(unexpected(&other)),
        }
    }

    /// Run a command until the guest stops, and serve what it calls in the meantime. It has
    /// `timeout` for all of it. The domain may take a little longer to say how it has ended,
    /// but no call is served any more, and nothing that ends after that has succeeded.
    ///
    /// A command that cannot be handed over in that time is not executed, and has run out of
    /// time, too. The domain takes no others then, and neither does one that has not said in
    /// time how this one has ended.
    pub fn run(
        &mut self,
        command: &Command,
        timeout: Duration,
        serve: Serve<'_>,
    ) -> io::Result<Stopped> {
        let end = deadline(timeout);
        let is_late = |e: &io::Error| e.kind() == io::ErrorKind::TimedOut && Instant::now() >= end;
        let timed_out = Stopped {
            ending: Ending::TimedOut,
            output: Vec::new(),
            events: Vec::new(),
        };
        let left = end.saturating_duration_since(Instant::now());
        match self.send(command, left) {
            Err(e) if is_late(&e) => return Ok(timed_out),
            sent => sent?,
        }
        loop {
            let left = (end + SLACK).saturating_duration_since(Instant::now());
            let stopped = match self.step(left, &mut || None, serve, Some(end)) {
                Err(e) if is_late(&e) => return Ok(timed_out),
                stepped => stepped?,
            };
            if let Some(mut stopped) = stopped {
                stopped.ending = ended_by(stopped.ending, Instant::now(), end);
                return Ok(stopped);
            }
        }
    }

    /// Like [`Self::run`], for a guest that is not to end, but to be heard of: if it says
    /// nothing for `patience`, `on_silence` decides.
    pub fn attend(
        &mut self,
        command: &Command,
        patience: Duration,
        on_silence: OnSilence<'_>,
        serve: Serve<'_>,
    ) -> io::Result<Stopped> {
        self.send(command, patience)?;
        loop {
            if let Some(stopped) = self.step(patience, on_silence, serve, None)? {
                return Ok(stopped);
            }
        }
    }

    /// Returns whether the guest has stopped. Calls are served until `end`, which also limits
    /// how long the domain may take to say what is in the memory of its guest.
    fn step(
        &mut self,
        timeout: Duration,
        on_silence: OnSilence<'_>,
        serve: Serve<'_>,
        end: Option<Instant>,
    ) -> io::Result<Option<Stopped>> {
        match self.receive(timeout, on_silence)? {
            Event::Stopped(stopped) => {
                self.is_owing = false;
                Ok(Some(stopped))
            }
            Event::Hypercall { .. } if end.is_some_and(|end| Instant::now() > end) => {
                Err(io::ErrorKind::TimedOut.into())
            }
            Event::Hypercall { frame, capacity } => {
                let capacity = usize::try_from(capacity).unwrap_or(0);
                let memory = RemoteMemory::new(&mut self.channel, end);
                let (reply, pause) = serve(&memory, &frame, capacity);
                if let Some(error) = memory.into_lost() {
                    return Err(error);
                }
                let answer = match reply {
                    Ok(bytes) => Answer::Reply { bytes, pause },
                    Err(code) => Answer::Code(code),
                };
                let left = end.map_or(timeout, |end| {
                    (end + SLACK).saturating_duration_since(Instant::now())
                });
                self.channel.send_within(&answer, left)?;
                Ok(None)
            }
            other => Err(unexpected(&other)),
        }
    }
}

impl Drop for Domain {
    fn drop(&mut self) {
        // Before its directory is removed.
        self.killer.kill();
    }
}

/// Take the checkpoint `id` out of a directory that somebody else can write to, who may
/// replace or change anything in there at any moment.
///
/// So the file is opened once, without following links, and cloned from that descriptor to
/// `path`, where nobody else can write and nothing may be yet. Only the clone is checked,
/// with all of its RAM, and only the clone is ever used.
pub fn adopt(from: &File, name: &str, path: &Path, id: Sha256Digest) -> io::Result<()> {
    adopt_as(Format::Checkpoint, from, name, path, id)
}

/// [Adopt](adopt) a checkpoint, and remove what the domain has left of it.
///
/// Once it is adopted, it is the supervisor's, whatever has become of the original: the
/// domain may have removed that itself, or prevent that anybody does. If that were an error,
/// nobody would know of the copy. What is left goes with the directory of the domain.
fn take(format: Format, from: &File, name: &str, path: &Path, id: Sha256Digest) -> io::Result<()> {
    adopt_as(format, from, name, path, id)?;
    let _ = rustix::fs::unlinkat(from, name, rustix::fs::AtFlags::empty());
    Ok(())
}

fn adopt_as(
    format: Format,
    from: &File,
    name: &str,
    path: &Path,
    id: Sha256Digest,
) -> io::Result<()> {
    // Opening a pipe would wait for somebody to write to it.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let staged = File::from(openat(from, name, flags, Mode::empty())?);
    if !staged.metadata()?.is_file() {
        return Err(io::Error::other("the domain has saved no file"));
    }
    fclonefileat(&staged, CWD, path, CloneFlags::empty())?;
    let check = || {
        fs::set_permissions(path, fs::Permissions::from_mode(0o400))?;
        verify(format, path, id)
    };
    check().inspect_err(|_| drop(fs::remove_file(path)))
}

/// Read all of the file at `path`, and check that it is the checkpoint `id`.
pub(crate) fn verify(format: Format, path: &Path, id: Sha256Digest) -> io::Result<()> {
    if format == Format::Opaque {
        return match digest_of(path)? == id {
            true => Ok(()),
            false => Err(io::Error::other("this is another checkpoint")),
        };
    }
    let file = CheckpointFile::open(path).map_err(io::Error::other)?;
    if file.id() != id || file.ram_bytes() > MAX_RAM {
        return Err(io::Error::other("this is another checkpoint"));
    }
    file.verify().map_err(io::Error::other)
}

/// Of all that is in a file.
pub fn digest_of(path: &Path) -> io::Result<Sha256Digest> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    Ok(Sha256Digest(hash.finalize().into()))
}

fn unexpected(event: &Event) -> io::Error {
    io::Error::other(match event {
        Event::Failed(why) => format!("the domain has failed: {why}"),
        _ => "the domain has said something else than it was asked".into(),
    })
}

/// What `ending` counts as if it is known only `now`, and had to come by `end`: nothing that
/// ends after that has succeeded.
pub(crate) fn ended_by(ending: Ending, now: Instant, end: Instant) -> Ending {
    match ending {
        Ending::Failed(why) => Ending::Failed(why),
        _ if now > end => Ending::TimedOut,
        in_time => in_time,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn what_ends_after_its_time_has_not_succeeded() {
        let end = Instant::now();
        let late = end + Duration::from_nanos(1);
        let failed = || Ending::Failed("it broke".into());
        for ending in [Ending::PoweredOff, Ending::Completed(0), Ending::Paused] {
            assert_eq!(ended_by(ending.clone(), late, end), Ending::TimedOut);
            // Control: in time, up to the very end, it counts as what it is.
            assert_eq!(ended_by(ending.clone(), end, end), ending);
        }
        // Why it has failed says more than that it was late.
        assert_eq!(ended_by(failed(), late, end), failed());
        assert_eq!(ended_by(failed(), end, end), failed());
    }

    /// A domain whose process does nothing, and the other end of its channel.
    fn silent(dir: &Path) -> (Domain, UnixStream) {
        let (scratch, inbox) = (dir.join("scratch"), dir.join("inbox"));
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir(&inbox).unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut child = process::Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let lifeline = child.stdin.take().unwrap();
        let domain = Domain {
            channel: Channel::new(ours).unwrap(),
            is_owing: false,
            killer: Killer(Arc::new(Mutex::new(child))),
            scratch_dir: File::open(&scratch).unwrap(),
            scratch,
            inbox,
            format: Format::Opaque,
            _dir: Dir(dir.into()),
            _lifeline: lifeline,
        };
        (domain, theirs)
    }

    #[test]
    fn a_command_whose_time_is_over_never_gets_to_the_domain() {
        let dir = tempfile::tempdir().unwrap();
        let command = Command::Run {
            command: b"work".to_vec(),
            timeout_ms: 1000,
        };
        let serve: Serve<'_> = &mut |_, _, _| unreachable!("nothing is called");
        // Control: with time left it arrives, and ends as the domain says.
        let (mut domain, theirs) = silent(&dir.path().join("first"));
        let mut theirs = Channel::new(theirs).unwrap();
        let completed = Stopped {
            ending: Ending::Completed(0),
            output: Vec::new(),
            events: Vec::new(),
        };
        theirs.send(&Event::Stopped(completed.clone())).unwrap();
        let stopped = domain.run(&command, COMMAND_TIMEOUT, serve).unwrap();
        assert_eq!(stopped, completed);
        assert!(matches!(theirs.receive(), Ok(Command::Run { .. })));

        let (mut domain, mut theirs) = silent(&dir.path().join("second"));
        let stopped = domain.run(&command, Duration::ZERO, serve).unwrap();
        assert_eq!(stopped.ending, Ending::TimedOut);
        drop(domain);
        let mut arrived = Vec::new();
        theirs.read_to_end(&mut arrived).unwrap();
        assert!(arrived.is_empty(), "{arrived:?}");
    }

    #[test]
    fn a_domain_that_does_not_say_what_is_in_its_memory_has_no_more_time_than_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let command = Command::Continue { timeout_ms: 1 };
        let call = Event::Hypercall {
            frame: Vec::new(),
            capacity: 0,
        };
        let completed = Stopped {
            ending: Ending::Completed(0),
            output: Vec::new(),
            events: Vec::new(),
        };

        // Control: one that says so in time gets its reply, and to its end.
        let (mut domain, theirs) = silent(&dir.path().join("answers"));
        let mut theirs = Channel::new(theirs).unwrap();
        theirs.send(&call).unwrap();
        theirs.send(&Event::Memory(Some(vec![1, 2]))).unwrap();
        theirs.send(&Event::Stopped(completed.clone())).unwrap();
        let stopped = domain.run(&command, COMMAND_TIMEOUT, &mut |memory, _, _| {
            let mut bytes = [0; 2];
            assert!(memory.read(0, &mut bytes));
            (Ok(bytes.to_vec()), false)
        });
        assert_eq!(stopped.unwrap(), completed);
        assert!(matches!(theirs.receive(), Ok(Command::Continue { .. })));
        let asked = theirs.receive();
        assert!(matches!(asked, Ok(Answer::Read { address: 0, len: 2 })));
        let reply = theirs.receive();
        assert!(matches!(reply, Ok(Answer::Reply { bytes, .. }) if bytes == [1, 2]));

        let (mut domain, theirs) = silent(&dir.path().join("silent"));
        let mut theirs = Channel::new(theirs).unwrap();
        theirs.send(&call).unwrap();
        let started = Instant::now();
        let limit = Duration::from_millis(200);
        let stopped = domain.run(&command, limit, &mut |memory, _, _| {
            // Not each of them has that time, but all together.
            for _ in 0..3 {
                assert!(!memory.read(0, &mut [0; 2]));
            }
            (Err(1), false)
        });
        assert_eq!(stopped.unwrap().ending, Ending::TimedOut);
        let took = started.elapsed();
        assert!(took >= limit && took < Duration::from_secs(4), "{took:?}");
    }

    #[test]
    fn a_late_answer_is_not_taken_for_that_to_the_next_command() {
        let dir = tempfile::tempdir().unwrap();
        let command = Command::Continue { timeout_ms: 1 };
        let stopped = |code| Stopped {
            ending: Ending::Completed(code),
            output: Vec::new(),
            events: Vec::new(),
        };
        let serve: Serve<'_> = &mut |_, _, _| unreachable!("nothing is served");

        // Control: one that has answered in time, or has failed, takes the next command.
        let (mut domain, theirs) = silent(&dir.path().join("answers"));
        let mut theirs = Channel::new(theirs).unwrap();
        for code in [1, 2] {
            theirs.send(&Event::Stopped(stopped(code))).unwrap();
            let ran = domain.run(&command, COMMAND_TIMEOUT, serve).unwrap();
            assert_eq!(ran, stopped(code));
        }
        theirs.send(&Event::Failed("no".into())).unwrap();
        assert!(domain.run(&command, COMMAND_TIMEOUT, serve).is_err());
        theirs.send(&Event::Stopped(stopped(3))).unwrap();
        let ran = domain.run(&command, COMMAND_TIMEOUT, serve).unwrap();
        assert_eq!(ran, stopped(3));

        // This one calls when its time is over, which is not served, and then says how the
        // first command has ended.
        let (mut domain, theirs) = silent(&dir.path().join("late"));
        let mut rest = theirs.try_clone().unwrap();
        let mut theirs = Channel::new(theirs).unwrap();
        let limit = Duration::from_millis(100);
        let late = std::thread::spawn(move || {
            assert!(matches!(theirs.receive(), Ok(Command::Continue { .. })));
            std::thread::sleep(limit * 2);
            let call = Event::Hypercall {
                frame: Vec::new(),
                capacity: 0,
            };
            theirs.send(&call).unwrap();
            theirs.send(&Event::Stopped(stopped(1))).unwrap();
        });
        let ran = domain.run(&command, limit, serve).unwrap();
        assert_eq!(ran.ending, Ending::TimedOut);
        late.join().unwrap();
        assert!(domain.run(&command, COMMAND_TIMEOUT, serve).is_err());
        assert!(domain.save(&dir.path().join("saved")).is_err());
        // It was not even asked.
        drop(domain);
        let mut arrived = Vec::new();
        rest.read_to_end(&mut arrived).unwrap();
        assert!(arrived.is_empty(), "{arrived:?}");
    }

    #[test]
    fn a_relative_path_of_a_kernel_is_that_of_the_supervisor() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let kernel = root.join("kernel.elf");
        fs::write(&kernel, "kernel").unwrap();
        let depth = std::env::current_dir().unwrap().components().count() - 1;
        let up: PathBuf = std::iter::repeat_n("..", depth).collect();
        let relative = up.join(kernel.strip_prefix("/").unwrap());
        assert!(relative.is_relative() && relative.is_file());
        let prepared = |kernel: &Path| {
            let launcher = Launcher {
                program: "/usr/bin/true".into(),
                root: root.clone(),
                kernel: kernel.into(),
                workers: None,
            };
            Prepared::new(&launcher, VmRole::Worker)
        };
        // Control: an absolute path stays as it is.
        for path in [&kernel, &relative] {
            let prepared = prepared(path).unwrap();
            let last = prepared.command.get_args().last().unwrap();
            assert_eq!(last, kernel.as_os_str());
        }
        assert!(prepared(Path::new("no/such/kernel")).is_err());
    }

    #[test]
    fn a_relative_root_is_that_of_the_supervisor_in_every_command() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let kernel = root.join("kernel.elf");
        fs::write(&kernel, "kernel").unwrap();
        let depth = std::env::current_dir().unwrap().components().count() - 1;
        let up: PathBuf = std::iter::repeat_n("..", depth).collect();
        let relative = up.join(root.strip_prefix("/").unwrap());
        assert!(relative.is_relative() && relative.is_dir());
        // Control: an absolute path stays as it is.
        for path in [&root, &relative] {
            let launcher = Launcher {
                program: "/usr/bin/true".into(),
                root: path.clone(),
                kernel: kernel.clone(),
                workers: None,
            };
            let prepared = Prepared::new(&launcher, VmRole::Worker).unwrap();
            // The names of checkpoints are added to these, and mean the same everywhere.
            for named in [&prepared.scratch, &prepared.inbox] {
                assert!(named.starts_with(root.join("domains")), "{named:?}");
                assert!(named.is_dir());
            }
        }
    }

    #[test]
    fn a_domain_that_does_not_answer_has_no_more_time_than_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let saved = dir.path().join("saved");
        fs::write(&saved, "state").unwrap();
        let id = Sha256Digest::of(b"state");
        let branch = || BranchIdentity::root(crate::machine::new_vm(VmRole::Worker));
        let soon = || deadline(Duration::from_millis(200));
        type Step<'a> = &'a dyn Fn(&mut Domain) -> io::Result<()>;
        let steps: [(Event, Step<'_>); 3] = [
            (Event::Ready, &|d| d.boot_by(soon())),
            (Event::Done, &|d| d.assume_by(branch(), Epoch(1), soon())),
            (Event::Done, &|d| {
                d.load_by(&saved, id, branch(), Epoch(1), soon())
            }),
        ];
        for (n, (answer, step)) in steps.into_iter().enumerate() {
            let (mut domain, theirs) = silent(&dir.path().join(format!("silent-{n}")));
            let started = Instant::now();
            let error = step(&mut domain).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{n}");
            assert!(started.elapsed() < COMMAND_TIMEOUT / 2, "{n}");
            drop((domain, theirs));

            // Control: one that has answered is fine.
            let (mut domain, theirs) = silent(&dir.path().join(format!("answers-{n}")));
            let mut theirs = Channel::new(theirs).unwrap();
            theirs.send(&answer).unwrap();
            step(&mut domain).unwrap();
        }
    }

    #[test]
    fn a_checkpoint_that_was_adopted_counts_even_if_the_original_cannot_be_removed() {
        let dir = tempfile::tempdir().unwrap();
        let scratch = dir.path().join("scratch");
        fs::create_dir(&scratch).unwrap();
        let staged = scratch.join("saved");
        let opened = File::open(&scratch).unwrap();
        let id = Sha256Digest::of(b"state");
        let take = |to: &Path, id| super::take(Format::Opaque, &opened, "saved", to, id);

        // Control: usually, nothing is left of the original.
        fs::write(&staged, "state").unwrap();
        let first = dir.path().join("first");
        take(&first, id).unwrap();
        assert_eq!(fs::read(&first).unwrap(), b"state");
        assert!(!staged.exists());

        // Nobody can remove anything from the directory now.
        fs::write(&staged, "state").unwrap();
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o500)).unwrap();
        let (second, third) = (dir.path().join("second"), dir.path().join("third"));
        let taken = take(&second, id);
        // Another one than was announced is still refused, and leaves nothing.
        let other = take(&third, Sha256Digest::of(b"other"));
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
        taken.unwrap();
        assert_eq!(fs::read(&second).unwrap(), b"state");
        assert!(other.is_err());
        assert!(!third.exists());
    }
}
