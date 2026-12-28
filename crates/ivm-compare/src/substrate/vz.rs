// SPDX-License-Identifier: Apache-2.0
//! System A: Linux on Apple's Virtualization.framework, as it is.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use ivm_driver::vz::{VzConfig, VzMachine, VzState};
use ivm_proto::{BranchIdentity, Epoch, Sha256Digest};

use super::scratch::Scratch;
use super::{
    BOOT_TIMEOUT, LINUX_RAM, Machine, PROMPT, Work, checked, failed, has_prompt, seal, unseal,
};

/// Of a line with its end, or of all messages before the first prompt.
const BUFFER_LIMIT: usize = 1 << 20;
/// What is taken from the guest at once.
const CHUNK: usize = 4096;
/// How many of these wait for somebody to read them. A guest that sends more waits, too.
const QUEUED: usize = 64;

pub struct Vz {
    config: VzConfig,
    /// Removed once there is another one, or none.
    identity: Scratch,
    machine: VzMachine,
    input: Input,
    output: Output,
    work: Work,
}

/// What the guest has sent, and what of that is not a whole line yet.
struct Output {
    from: Receiver<Vec<u8>>,
    buffer: Vec<u8>,
    // After losing framing, only a fresh machine can supply trustworthy lines.
    invalid: bool,
}

/// Have `write` make a new checkpoint at `path`, of which nothing is left if that fails. If there
/// is something already, that is another checkpoint, and stays what it is.
fn write_new(
    path: &Path,
    write: impl FnOnce(&Path) -> io::Result<Sha256Digest>,
) -> io::Result<Sha256Digest> {
    if path.symlink_metadata().is_ok() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    // The existence check is only an early exit. Publication must still
    // fail exclusively if another writer finishes while we are saving.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staging = tempfile::tempdir_in(parent)?;
    let private = staging.path().join("state");
    let id = write(&private)?;
    std::fs::hard_link(&private, path)?;
    Ok(id)
}

fn create(config: &VzConfig, identity: &Path) -> io::Result<(VzMachine, Input, Output)> {
    let (machine, port) = VzMachine::with_identity(config, identity).map_err(failed)?;
    Ok((machine, Input::of(port.input)?, Output::of(port.output)))
}

/// What the guest reads from. It may never do that, so nothing waits for it without an end.
struct Input {
    to: io::PipeWriter,
    /// The guest has only a part of a line, and would take the next one for the rest of it.
    is_cut_off: bool,
}

impl Input {
    #[allow(unsafe_code)]
    fn of(to: io::PipeWriter) -> io::Result<Self> {
        let fd = to.as_raw_fd();
        // SAFETY: both only read and set the flags of a descriptor that is open. Nobody else
        // writes to this end of the pipe, and the other end has flags of its own.
        let is_set = unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0
        };
        match is_set {
            true => Ok(Self {
                to,
                is_cut_off: false,
            }),
            false => Err(io::Error::last_os_error()),
        }
    }

    /// Write all of `line` before `end`, or fail with [`io::ErrorKind::TimedOut`].
    fn write(&mut self, line: &[u8], end: Instant) -> io::Result<()> {
        if self.is_cut_off {
            return Err(failed("the guest did not take all of an earlier line"));
        }
        let mut rest = line;
        while !rest.is_empty() {
            let left = end.saturating_duration_since(Instant::now());
            let written: io::Result<usize> = if left.is_zero() {
                Err(io::ErrorKind::TimedOut.into())
            } else {
                match self.to.write(rest) {
                    Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.wait_for_room(left).map(|()| 0)
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(0),
                    result => result,
                }
            };
            match written {
                Ok(len) => rest = &rest[len..],
                Err(e) => {
                    self.is_cut_off = rest.len() < line.len();
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Returns after `timeout` at the latest, whether or not there is room then.
    #[allow(unsafe_code)]
    fn wait_for_room(&self, timeout: Duration) -> io::Result<()> {
        let mut poll = libc::pollfd {
            fd: self.to.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // Rounded up, so that this is not called again and again in the last millisecond.
        let ms = i32::try_from(timeout.as_millis() + 1).unwrap_or(i32::MAX);
        // SAFETY: it is a pointer to one structure, as it says.
        if unsafe { libc::poll(&mut poll, 1, ms) } >= 0 {
            return Ok(());
        }
        match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => Ok(()),
            e => Err(e),
        }
    }
}

impl Output {
    fn of(mut port: impl Read + Send + 'static) -> Self {
        let (sender, from) = mpsc::sync_channel(QUEUED);
        thread::spawn(move || {
            let mut buffer = [0; CHUNK];
            loop {
                match port.read(&mut buffer) {
                    Ok(len @ 1..) if sender.send(buffer[..len].to_vec()).is_ok() => {}
                    // There is still something to come.
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    _ => break,
                }
            }
        });
        Self::new(from, Vec::new())
    }

    fn new(from: Receiver<Vec<u8>>, buffer: Vec<u8>) -> Self {
        Self {
            from,
            buffer,
            invalid: false,
        }
    }

    fn check(&self) -> io::Result<()> {
        if self.invalid {
            return Err(failed("the guest output exceeded its limit"));
        }
        Ok(())
    }

    /// Returns whether there was anything until `end`. What comes later does not count, even
    /// if it is there already.
    fn receive(&mut self, end: Instant) -> io::Result<bool> {
        self.check()?;
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        match self.from.recv_timeout(left) {
            Ok(bytes) => {
                // Each line counts for itself, however they are spread over what arrives.
                let ended = self.buffer.iter().rposition(|&b| b == b'\n');
                let mut len = self.buffer.len() - ended.map_or(0, |at| at + 1);
                for &byte in &bytes {
                    len += 1;
                    if len > BUFFER_LIMIT {
                        self.invalid = true;
                        self.buffer.clear();
                        return Err(failed("the guest never ends its line"));
                    }
                    if byte == b'\n' {
                        len = 0;
                    }
                }
                self.buffer.extend(bytes);
                Ok(true)
            }
            Err(RecvTimeoutError::Timeout) => Ok(false),
            Err(RecvTimeoutError::Disconnected) => Err(failed("the machine is gone")),
        }
    }

    /// Wait until the shell asks for a command after an agent is done, and leave out what it
    /// says until then, wherever that is on its way. It would be taken for the start of the
    /// next line otherwise. Fails with [`io::ErrorKind::TimedOut`] after `end`.
    fn finish(&mut self, end: Instant) -> io::Result<()> {
        self.check()?;
        while !has_prompt(&self.buffer) {
            if !self.receive(end)? {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if self.buffer.len() > BUFFER_LIMIT {
                self.invalid = true;
                self.buffer.clear();
                return Err(failed("Linux says too much before its prompt"));
            }
        }
        self.buffer.clear();
        Ok(())
    }

    /// A line as the guest has sent it, with its end. `None` after `end`, also if there is a
    /// line already.
    fn line(&mut self, end: Instant) -> io::Result<Option<Vec<u8>>> {
        self.check()?;
        loop {
            if Instant::now() >= end {
                return Ok(None);
            }
            if let Some(at) = self.buffer.iter().position(|&b| b == b'\n') {
                return Ok(Some(self.buffer.drain(..=at).collect()));
            }
            if !self.receive(end)? {
                return Ok(None);
            }
        }
    }
}

impl Vz {
    pub fn boot(kernel: &Path, initramfs: &Path) -> io::Result<Self> {
        let config = VzConfig {
            kernel: kernel.into(),
            initrd: Some(initramfs.into()),
            command_line: "console=hvc0 quiet loglevel=1 panic=-1".into(),
            disk: None,
            vcpus: 1,
            memory_bytes: LINUX_RAM as u64,
        };
        let (identity, created) = Scratch::create(|path| create(&config, path))?;
        let (machine, input, output) = created;
        machine.start().map_err(failed)?;
        let mut vz = Self {
            config,
            identity,
            machine,
            input,
            output,
            work: Work::None,
        };
        let end = Instant::now() + BOOT_TIMEOUT;
        while !vz.output.buffer.ends_with(PROMPT) {
            if !vz.output.receive(end)? {
                let said = String::from_utf8_lossy(&vz.output.buffer);
                return Err(failed(format!("Linux did not boot: {said}")));
            }
            if vz.output.buffer.len() > BUFFER_LIMIT {
                return Err(failed("Linux says too much before its prompt"));
            }
        }
        Ok(vz)
    }

    fn resume(&self) -> io::Result<()> {
        match self.machine.state() {
            VzState::Paused => self.machine.resume().map_err(failed),
            _ => Ok(()),
        }
    }
}

impl Machine for Vz {
    fn begin(&mut self, task: &str, strategy: &str, end: Instant) -> io::Result<()> {
        self.output.check()?;
        self.work.check_not_open()?;
        if self.work == Work::Ended {
            self.resume()?;
            self.output.finish(end)?;
            self.work = Work::None;
        }
        // The guest waits, so what it says to the command has not been received yet.
        self.output.buffer.clear();
        self.send(format!("agent {task} {strategy}\n").as_bytes(), end)?;
        self.work = Work::Open;
        Ok(())
    }

    fn line(&mut self, end: Instant) -> io::Result<Option<Vec<u8>>> {
        let line = self.output.line(end)?;
        if let Some(line) = &line {
            self.work.note(line);
        }
        Ok(line)
    }

    fn send(&mut self, line: &[u8], end: Instant) -> io::Result<()> {
        self.output.check()?;
        self.resume()?;
        self.input.write(line, end)
    }

    fn assume(&mut self, _: &BranchIdentity, _: Epoch) -> io::Result<()> {
        // There is no device that would tell the guest.
        Ok(())
    }

    fn save(&mut self, path: &Path, pending: &[u8]) -> io::Result<Sha256Digest> {
        self.output.check()?;
        if self.input.is_cut_off {
            // Whoever goes on would send all of the answer after a part of it.
            return Err(failed("the guest has only a part of its answer"));
        }
        if self.machine.state() == VzState::Running {
            self.machine.pause().map_err(failed)?;
        }
        let identity = std::fs::read(&self.identity)?;
        write_new(path, |path| {
            self.machine.save(path).map_err(failed)?;
            seal(path, &[pending, &identity])
        })
    }

    fn load(
        &mut self,
        path: &Path,
        id: Sha256Digest,
        _: &BranchIdentity,
        _: Epoch,
    ) -> io::Result<Vec<u8>> {
        let (state, [pending, identity]) = unseal::<2>(path, id)?;
        let pending = checked(pending)?;
        let (file, created) = Scratch::create(|path| {
            std::fs::write(path, identity)?;
            create(&self.config, path)
        })?;
        let (machine, input, output) = created;
        machine.restore(&state).map_err(failed)?;
        drop(state);
        self.machine = machine;
        (self.input, self.output, self.identity) = (input, output, file);
        self.work = Work::Open;
        Ok(pending)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use super::super::without_end;
    use super::*;

    /// Never ends, and counts how much was read.
    struct Endless(Arc<AtomicUsize>);

    impl Read for Endless {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            buffer.fill(b'\n');
            self.0.fetch_add(buffer.len(), SeqCst);
            Ok(buffer.len())
        }
    }

    #[test]
    fn a_guest_that_nobody_listens_to_has_to_wait() {
        let read = Arc::new(AtomicUsize::new(0));
        let mut output = Output::of(Endless(read.clone()));
        // One more is held by whoever waits for room.
        let most = (QUEUED + 1) * CHUNK;
        let end = Instant::now() + Duration::from_secs(10);
        while read.load(SeqCst) < most && Instant::now() < end {
            thread::sleep(Duration::from_millis(1));
        }
        thread::sleep(Duration::from_millis(100));
        assert_eq!(read.load(SeqCst), most);
        // It goes on once somebody does: this is one line more than there was.
        for _ in 0..=most {
            assert_eq!(output.line(end).unwrap().unwrap(), b"\n");
        }
        assert!(read.load(SeqCst) > most);
    }

    /// Is interrupted before each of its lines.
    struct Interrupted(Vec<&'static [u8]>, bool);

    impl Read for Interrupted {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.1 = !self.1;
            if self.1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let line = self.0.pop().unwrap_or_default();
            buffer[..line.len()].copy_from_slice(line);
            Ok(line.len())
        }
    }

    #[test]
    fn an_interrupted_read_is_not_the_end() {
        let mut output = Output::of(Interrupted(vec![&b"two\n"[..], &b"one\n"[..]], false));
        let end = Instant::now() + Duration::from_secs(10);
        assert_eq!(output.line(end).unwrap().unwrap(), b"one\n");
        assert_eq!(output.line(end).unwrap().unwrap(), b"two\n");
        // Control: this is.
        assert!(output.line(end).is_err());
    }

    #[test]
    fn a_prompt_is_no_part_of_the_first_line_of_the_next_agent() {
        let (sender, from) = mpsc::channel();
        let buffer = Vec::new();
        let mut output = Output::new(from, buffer);
        let soon = || Instant::now() + Duration::from_secs(10);
        sender.send(b".0\r\n".to_vec()).unwrap();
        assert_eq!(output.line(soon()).unwrap().unwrap(), b".0\r\n");
        // It has not come yet, and then does so in parts.
        let late = output.finish(Instant::now() + Duration::from_millis(20));
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
        sender.send(b"\r\n".to_vec()).unwrap();
        sender.send(b"> ".to_vec()).unwrap();
        output.finish(soon()).unwrap();
        sender.send(b"?\r\n".to_vec()).unwrap();
        assert_eq!(output.line(soon()).unwrap().unwrap(), b"?\r\n");
    }

    #[test]
    fn a_carriage_return_within_a_line_is_a_part_of_it() {
        let said = |parts: &[&[u8]]| {
            let (sender, from) = mpsc::channel();
            let buffer = Vec::new();
            let mut output = Output::new(from, buffer);
            parts
                .iter()
                .for_each(|part| sender.send(part.to_vec()).unwrap());
            let end = Instant::now() + Duration::from_secs(10);
            without_end(&output.line(end).unwrap().unwrap()).to_vec()
        };
        assert_eq!(said(&[b".\r0\n"]), b".\r0");
        assert_eq!(said(&[b"\r.0\r\r\n"]), b"\r.0\r");
        // Control: at the end, it is what the terminal has put there, however it arrives.
        assert_eq!(said(&[b".0\r\n"]), b".0");
        assert_eq!(said(&[b".0\r", b"\n"]), b".0");
    }

    #[test]
    fn nothing_is_left_of_a_checkpoint_that_was_not_completed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved");
        let state = |path: &Path| std::fs::write(path, b"state");
        let cut_off = write_new(&path, |path| {
            state(path)?;
            Err(failed("the disk is full"))
        });
        assert!(
            cut_off
                .unwrap_err()
                .to_string()
                .contains("the disk is full")
        );
        assert!(!path.exists());
        // Control: a whole one stays, also if there is to be another one at its path.
        let whole = |path: &Path| {
            state(path)?;
            seal(path, &[b"pending", b"identity"])
        };
        let id = write_new(&path, whole).unwrap();
        let again = write_new(&path, |_| Err(failed("not even tried"))).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert!(unseal::<2>(&path, id).is_ok());
    }

    #[test]
    fn a_losing_writer_never_removes_a_competing_checkpoint() {
        for fail_early in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("saved");
            let lost = write_new(&path, |private| {
                std::fs::write(private, b"loser")?;
                write_new(&path, |other| {
                    std::fs::write(other, b"winner")?;
                    super::super::digest_of(other)
                })?;
                if fail_early {
                    return Err(failed("interrupted"));
                }
                super::super::digest_of(private)
            });
            assert!(lost.is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"winner");
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn a_line_that_is_there_already_is_late_as_well() {
        let (sender, from) = mpsc::channel();
        let buffer = Vec::new();
        let mut output = Output::new(from, buffer);
        let soon = || Instant::now() + Duration::from_secs(10);
        sender.send(b"one\ntwo\n".to_vec()).unwrap();
        assert_eq!(output.line(soon()).unwrap().unwrap(), b"one\n");
        assert_eq!(output.line(Instant::now()).unwrap(), None);
        assert_eq!(output.line(soon()).unwrap().unwrap(), b"two\n");
    }

    #[test]
    fn files_with_identities_are_gone_with_their_machine() {
        let new = |text: &str| {
            Scratch::create(|path| std::fs::write(path, text))
                .unwrap()
                .0
        };
        let mut identity = new("first");
        let first = identity.to_path_buf();
        let second = new("second");
        assert!(first.exists());
        identity = second;
        assert!(!first.exists() && identity.exists());
        let second = identity.to_path_buf();
        drop(identity);
        assert!(!second.exists());
    }

    #[test]
    fn a_guest_that_reads_nothing_is_not_waited_for() {
        let (mut from, to) = io::pipe().unwrap();
        let mut input = Input::of(to).unwrap();
        let soon = || Instant::now() + Duration::from_secs(10);
        // Control: what it does read arrives.
        input.write(b"a line\n", soon()).unwrap();
        let mut line = [0; 7];
        from.read_exact(&mut line).unwrap();
        assert_eq!(&line, b"a line\n");
        // It is too late for this one, but nothing of it was sent.
        let late = input.write(b"late\n", Instant::now()).unwrap_err();
        assert_eq!(late.kind(), io::ErrorKind::TimedOut);
        assert!(!input.is_cut_off);

        // Longer than any pipe has room for.
        let started = Instant::now();
        let end = started + Duration::from_millis(50);
        let stuck = input.write(&vec![b'x'; 4 << 20], end).unwrap_err();
        assert_eq!(stuck.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        // Another line would be taken for the rest of that.
        assert!(input.write(b"next\n", soon()).is_err());
    }

    #[test]
    fn a_line_that_fits_does_so_whatever_arrives_with_it() {
        let received = |chunk: &[u8]| {
            let (sender, from) = mpsc::channel();
            let buffer = vec![b'x'; BUFFER_LIMIT - 1];
            let mut output = Output::new(from, buffer);
            sender.send(chunk.to_vec()).unwrap();
            let end = Instant::now() + Duration::from_secs(10);
            let first = output.line(end)?.unwrap().len();
            Ok::<_, io::Error>((first, output.line(end)?.unwrap()))
        };
        let (first, second) = received(b"\nshort\n").unwrap();
        assert_eq!((first, &second[..]), (BUFFER_LIMIT, &b"short\n"[..]));
        // Control: with one more byte, the first one is too long.
        assert!(received(b"x\nshort\n").is_err());
    }

    #[test]
    fn an_oversized_line_invalidates_the_stream() {
        let (sender, from) = mpsc::channel();
        let mut output = Output::new(from, vec![b'x'; BUFFER_LIMIT - 1]);
        let end = Instant::now() + BOOT_TIMEOUT;
        sender.send(b"x\n.1\n".to_vec()).unwrap();
        assert!(output.line(end).is_err());
        sender.send(b"\n.0\n> ".to_vec()).unwrap();
        assert!(output.line(end).is_err());
        assert!(output.finish(end).is_err());
        assert!(output.receive(end).is_err());
        assert!(output.buffer.is_empty());
    }

    #[test]
    fn output_without_an_end_is_neither_kept_nor_waited_for() {
        let (sender, from) = mpsc::channel();
        let buffer = Vec::new();
        let mut output = Output::new(from, buffer);
        let soon = || Instant::now() + Duration::from_secs(10);
        sender.send(b"a line\r\nand".to_vec()).unwrap();
        assert_eq!(output.line(soon()).unwrap().unwrap(), b"a line\r\n");
        // There is more, but it is too late for that.
        sender.send(b" more\n".to_vec()).unwrap();
        assert_eq!(output.line(Instant::now()).unwrap(), None);
        assert_eq!(output.line(soon()).unwrap().unwrap(), b"and more\n");
        for _ in 0..=BUFFER_LIMIT / 4096 {
            sender.send(vec![b'x'; 4096]).unwrap();
        }
        assert!(output.line(soon()).is_err());
        assert!(output.buffer.len() <= BUFFER_LIMIT);
    }
}
