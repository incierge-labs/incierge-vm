// SPDX-License-Identifier: Apache-2.0
//! What workers run on, besides the machines of `ivm-domain`.
//!
//! Each of these is a process that serves the [channel](ivm_supervisor::channel) of a
//! domain, in the same sandbox and with the same rights. The supervisor cannot tell them
//! apart. In each, the same source runs as the agent, `ivm_guest_core::agent`, and what it
//! asks for are the same frames. They get here over a [line](ivm_guest_core::line).

mod process;
mod scratch;
mod serial;
mod vz;

use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use ivm_proto::{BranchIdentity, Epoch, Sha256Digest};
use ivm_supervisor::channel::{Answer, Channel, Command, Ending, Event, Stopped};
use ivm_supervisor::domain::digest_of;

use scratch::Scratch;

pub const BOOT_TIMEOUT: Duration = Duration::from_secs(20);
/// Of the RAM of Linux guests, in both kinds of VMs.
pub const LINUX_RAM: usize = 128 << 20;
const PROMPT: &[u8] = b"\n> ";
const OUTPUT_LIMIT: usize = 64 << 10;
/// How often the supervisor may ask for memory for one call after the time of the run is over.
/// Far more than any call needs that is told each time that there is none.
const LATE_READS: usize = 64;
/// Of a reply, in bytes: as much as fits into a line, together with the identity.
const REPLY_CAPACITY: usize = 1800;
/// How long after the time of the run is over a call may still be answered. The supervisor
/// waits longer than that for a domain to say that its time was over.
const LATE_ANSWER: Duration = Duration::from_secs(2);

fn failed(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// A paused or running machine with a line to it.
trait Machine {
    /// Have the agent start with this. If it fails, whatever was there before goes on as it
    /// is. It does if an agent is there that is not done, unless this one can replace it. For
    /// `end`, see [`Self::send`].
    fn begin(&mut self, task: &str, strategy: &str, end: Instant) -> io::Result<()>;

    /// Run until the guest has sent another line. `None` if there is none until `end`.
    fn line(&mut self, end: Instant) -> io::Result<Option<Vec<u8>>>;

    /// Give the guest a line. If it does not take that until `end`, the error is
    /// [`io::ErrorKind::TimedOut`].
    fn send(&mut self, line: &[u8], end: Instant) -> io::Result<()>;

    fn assume(&mut self, identity: &BranchIdentity, epoch: Epoch) -> io::Result<()>;

    /// Write the state to a new file. The guest has asked for this, and `pending` is the
    /// answer that it waits for. Whoever goes on, here or elsewhere, sends it that.
    fn save(&mut self, path: &Path, pending: &[u8]) -> io::Result<Sha256Digest>;

    /// Become what was saved, and return the answer that it waits for, once it is [`checked`].
    fn load(
        &mut self,
        path: &Path,
        id: Sha256Digest,
        identity: &BranchIdentity,
        epoch: Epoch,
    ) -> io::Result<Vec<u8>>;
}

/// What the only agent of a guest does that has room for no other one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Work {
    /// Nothing: the guest waits for a command.
    None,
    /// It works, or waits for an answer. Whatever is sent now is taken for that.
    Open,
    /// It has said that it is done, and the guest has yet to say that it waits again.
    Ended,
}

impl Work {
    /// Fails while there is an agent that a command would get to instead of the guest.
    fn check_not_open(self) -> io::Result<()> {
        match self {
            Self::Open => Err(failed("the agent before that is not done")),
            Self::None | Self::Ended => Ok(()),
        }
    }

    /// The guest has said this.
    fn note(&mut self, line: &[u8]) {
        if *self == Self::Open && exit_code(line).is_some() {
            *self = Self::Ended;
        }
    }
}

/// Whether the shell of a guest has asked for a command somewhere in this.
fn has_prompt(output: &[u8]) -> bool {
    output.windows(PROMPT.len()).any(|w| w == PROMPT)
}

/// A line without its end, for which a terminal may have put two characters. Everything else
/// is what the guest has said, and counts.
fn without_end(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// The code that an agent has ended with, if it says that in this line.
fn exit_code(line: &[u8]) -> Option<u8> {
    match without_end(line) {
        [b'.', digit @ b'0'..=b'9'] => Some(digit - b'0'),
        _ => None,
    }
}

/// Be a domain of this kind. `args` are those of `ivm_supervisor::Substrate`, the role and
/// the kernel.
pub fn serve(args: &[&str]) -> io::Result<()> {
    std::thread::spawn(|| {
        let _ = io::copy(&mut io::stdin(), &mut io::sink());
        // This also ends a guest that does not stop on its own.
        scratch::exit();
    });
    let stream = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    let channel = Channel::new(stream)?;
    match args {
        ["process", "worker", _] => execute(channel, process::Process::new()?),
        ["vz", image, initramfs, "worker", _] => {
            execute(channel, vz::Vz::boot(image.as_ref(), initramfs.as_ref())?)
        }
        ["linux", image, initramfs, "worker", _] => {
            serial::linux(image.as_ref(), initramfs.as_ref(), |machine| {
                execute(channel, machine)
            })
        }
        ["serial", "worker", kernel] => {
            serial::kernel(kernel.as_ref(), |machine| execute(channel, machine))
        }
        _ => Err(failed("there is no such substrate")),
    }
}

/// The answer that a machine waits for, from its checkpoint. One that is too long for a call
/// was never given, whatever digest the checkpoint has.
fn checked(pending: Vec<u8>) -> io::Result<Vec<u8>> {
    match pending.len() {
        0..=REPLY_CAPACITY => Ok(pending),
        len => Err(failed(format!("an answer of {len} bytes is too long"))),
    }
}

/// The two numbers and the bytes that a command of an agent consists of.
fn arguments(command: &[u8]) -> Option<Vec<String>> {
    let mut from = ivm_proto::wire::Reader::new(command);
    let (count, env) = (from.u32().ok()?, from.u32().ok()?);
    let args: Option<Vec<String>> = (0..count)
        .map(|_| Some(from.text(1024).ok()?.to_owned()))
        .collect();
    from.finish().ok()?;
    args.filter(|_| env == 0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = vec![0; text.len() / 2];
    ivm_guest_core::line::from_hex(text, &mut bytes)?;
    Some(bytes)
}

/// The frame of a call and what it shares, both in hex. The second one can be empty, with or
/// without the space before it. There is nothing else.
fn call_of(call: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut parts = call.split(|&b| b == b' ');
    let frame = unhex(parts.next()?)?;
    let shared = parts.next().map_or(Some(Vec::new()), unhex)?;
    parts.next().is_none().then_some((frame, shared))
}

struct Session<M> {
    channel: Channel,
    machine: M,
    identity: Option<(BranchIdentity, Epoch)>,
    /// The guest is waiting for this until a send succeeds, including after a timeout.
    pending: Option<Vec<u8>>,
    /// The supervisor still owes an answer, of which a part may have been read. Whatever comes
    /// next is not the start of a command.
    is_out_of_step: bool,
}

/// Serve the supervisor for as long as both agree about where a message begins.
fn execute(channel: Channel, machine: impl Machine) -> io::Result<()> {
    let mut session = Session {
        channel,
        machine,
        identity: None,
        pending: None,
        is_out_of_step: false,
    };
    session.channel.send(&Event::Ready)?;
    loop {
        let command = session.channel.receive()?;
        let event = session
            .handle(command)
            .unwrap_or_else(|e| Event::Failed(e.to_string()));
        session.channel.send(&event)?;
        if session.is_out_of_step {
            return Err(failed("the supervisor has not answered a call in time"));
        }
    }
}

fn after(timeout_ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(timeout_ms)
}

fn stopped(ending: Ending, output: Vec<u8>) -> Event {
    Event::Stopped(Stopped {
        ending,
        output,
        events: Vec::new(),
    })
}

impl<M: Machine> Session<M> {
    fn handle(&mut self, command: Command) -> io::Result<Event> {
        match command {
            Command::Assume { identity, epoch } => {
                self.machine.assume(&identity, epoch)?;
                self.identity = Some((identity, epoch));
                Ok(Event::Done)
            }
            Command::Load {
                path,
                id,
                identity,
                epoch,
            } => {
                self.pending = Some(self.machine.load(&path, id, &identity, epoch)?);
                self.identity = Some((identity, epoch));
                Ok(Event::Done)
            }
            Command::Run {
                command,
                timeout_ms,
            } => {
                let args = arguments(&command).ok_or_else(|| failed("malformed command"))?;
                let [work, task, strategy] = &args[..] else {
                    return Err(failed("this is no command for an agent"));
                };
                if work != "work" {
                    return Err(failed("there is only one command"));
                }
                let end = after(timeout_ms);
                match self.machine.begin(task, strategy, end) {
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                        return Ok(stopped(Ending::TimedOut, Vec::new()));
                    }
                    begun => begun?,
                }
                // Whoever has waited for this does not any more. Until here, it still did.
                self.pending = None;
                self.run_until(end)
            }
            Command::Continue { timeout_ms } => {
                let end = after(timeout_ms);
                if !self.deliver(end)? {
                    return Ok(stopped(Ending::TimedOut, Vec::new()));
                }
                self.run_until(end)
            }
            Command::Save { path } => {
                let pending = self.pending.as_deref();
                let pending = pending.ok_or_else(|| failed("the guest has not asked for this"))?;
                Ok(Event::Saved(self.machine.save(&path, pending)?))
            }
            Command::Judge { .. } => Err(failed("this is no verifier")),
        }
    }

    fn answer(&mut self, reply: Vec<u8>, end: Instant) -> io::Result<bool> {
        self.pending = Some(reply);
        self.deliver(end)
    }

    /// Keep the reply for Continue or Save until the whole line has been sent.
    fn deliver(&mut self, end: Instant) -> io::Result<bool> {
        let Some(reply) = self.pending.as_deref() else {
            return Err(failed("the guest has no pending answer"));
        };
        if Instant::now() >= end {
            return Ok(false);
        }
        let (identity, epoch) = self.identity.as_ref().ok_or_else(|| failed("nobody"))?;
        let execution = identity.execution().as_str();
        let line = format!("={} {execution} {}\n", epoch.0, hex(reply));
        match self.machine.send(line.as_bytes(), end) {
            Ok(()) => {
                self.pending = None;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Serve what the guest asks for until it stops.
    fn run_until(&mut self, end: Instant) -> io::Result<Event> {
        let mut output = Vec::new();
        let ending = loop {
            // Nothing that is there already counts after that, whichever machine it is.
            if Instant::now() >= end {
                break Ending::TimedOut;
            }
            let Some(line) = self.machine.line(end)? else {
                break Ending::TimedOut;
            };
            // It may have taken longer than it was to, and then it is too late for the line.
            if Instant::now() >= end {
                break Ending::TimedOut;
            }
            if let Some(code) = exit_code(&line) {
                break Ending::Completed(code.into());
            }
            let is_answered = match without_end(&line) {
                b"?" => self.answer(Vec::new(), end)?,
                [b'#', text @ ..] if output.len() + text.len() < OUTPUT_LIMIT => {
                    output.extend_from_slice(text);
                    output.push(b'\n');
                    true
                }
                [b'.', _] => return Err(failed("the agent has ended with a malformed code")),
                [b'!', call @ ..] => match call_of(call) {
                    // It said it itself, so this is what it gets.
                    None => self.answer(Vec::new(), end)?,
                    Some((frame, shared)) => match self.ask(frame, &shared, end)? {
                        None => break Ending::TimedOut,
                        Some((reply, true)) => {
                            self.pending = Some(reply);
                            break Ending::Paused;
                        }
                        Some((reply, false)) => self.answer(reply, end)?,
                    },
                },
                // Messages of a kernel, and the prompt of a shell.
                _ => true,
            };
            if !is_answered {
                break Ending::TimedOut;
            }
        };
        Ok(stopped(ending, output))
    }

    /// Pass a call on. A timely answer returns the reply and whether to pause. From `end`
    /// on, reads get no memory and the run times out (`None`). Keep a late terminal reply
    /// for Continue or Save without delivering it or honoring a pause.
    ///
    /// After [`LATE_READS`] late reads or [`LATE_ANSWER`] past `end`, stop waiting. Without
    /// a terminal answer the domain [ends](execute) to avoid decoding it as a command.
    fn ask(
        &mut self,
        frame: Vec<u8>,
        shared: &[u8],
        end: Instant,
    ) -> io::Result<Option<(Vec<u8>, bool)>> {
        // Until a terminal answer has been consumed, every exit from this
        // exchange (including I/O errors) must end command decoding.
        self.is_out_of_step = true;
        self.channel.send(&Event::Hypercall {
            frame,
            capacity: REPLY_CAPACITY as u64,
        })?;
        let mut late_reads = 0;
        loop {
            let left = (end + LATE_ANSWER).saturating_duration_since(Instant::now());
            let answer = match self.channel.receive_within(left, &mut || None) {
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    return Ok(None);
                }
                answer => answer?,
            };
            self.is_out_of_step = matches!(&answer, Answer::Read { .. });
            let is_late = Instant::now() >= end;
            let (reply, pause) = match answer {
                Answer::Read { .. } if is_late => {
                    if late_reads == LATE_READS {
                        return Ok(None);
                    }
                    late_reads += 1;
                    self.channel.send(&Event::Memory(None))?;
                    continue;
                }
                Answer::Read { address, len } => {
                    let range = usize::try_from(address)
                        .ok()
                        .zip(usize::try_from(len).ok())
                        .and_then(|(at, len)| shared.get(at..at.checked_add(len)?));
                    let memory = range.map(<[u8]>::to_vec);
                    self.channel.send(&Event::Memory(memory))?;
                    continue;
                }
                Answer::Reply { bytes, pause } if bytes.len() <= REPLY_CAPACITY => (bytes, pause),
                Answer::Code(_) | Answer::Reply { .. } => (Vec::new(), false),
            };
            if is_late {
                self.pending = Some(reply);
                return Ok(None);
            }
            return Ok(Some((reply, pause)));
        }
    }
}

/// Files of substrates without a format of their own: what the machine has written, and
/// after it `parts`, their lengths, and a magic number.
const MAGIC: &[u8; 8] = b"IVMSNAP1";

fn seal(path: &Path, parts: &[&[u8]]) -> io::Result<Sha256Digest> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)?;
    let mut trailer = parts.concat();
    for part in parts {
        trailer.extend((part.len() as u64).to_le_bytes());
    }
    trailer.extend(MAGIC);
    file.write_all(&trailer)?;
    file.sync_all()?;
    drop(file);
    digest_of(path)
}

/// Undo [`seal`] on a private copy of the file, which then is what the machine has written.
/// The copy is removed when it is dropped.
fn unseal<const N: usize>(path: &Path, id: Sha256Digest) -> io::Result<(Scratch, [Vec<u8>; N])> {
    use std::io::{Read, Seek, SeekFrom};
    let (copy, _) = Scratch::create(|copy| std::fs::copy(path, copy))?;
    let mut permissions = std::fs::metadata(&copy)?.permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
    std::fs::set_permissions(&copy, permissions)?;
    if digest_of(&copy)? != id {
        return Err(failed("this is another checkpoint"));
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&copy)?;
    let foot = (N as u64 + 1) * 8;
    let start = file.metadata()?.len().checked_sub(foot);
    file.seek(SeekFrom::Start(
        start.ok_or_else(|| failed("it is cut off"))?,
    ))?;
    let mut lens = [0; N];
    let mut word = [0; 8];
    for len in &mut lens {
        file.read_exact(&mut word)?;
        *len = u64::from_le_bytes(word);
    }
    file.read_exact(&mut word)?;
    let total = lens.iter().try_fold(0_u64, |sum, &n| sum.checked_add(n));
    let begin = total.and_then(|total| start?.checked_sub(total));
    let begin = begin.filter(|_| word == *MAGIC);
    let begin = begin.ok_or_else(|| failed("it is no checkpoint of this kind"))?;
    file.seek(SeekFrom::Start(begin))?;
    let mut parts = [const { Vec::new() }; N];
    for (part, len) in parts.iter_mut().zip(lens) {
        *part = vec![0; len as usize];
        file.read_exact(part)?;
    }
    file.set_len(begin)?;
    Ok((copy, parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_files_open_only_as_what_they_were() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved");
        std::fs::write(&path, b"state").unwrap();
        let id = seal(&path, &[b"pending", b""]).unwrap();
        let (copy, [pending, empty]) = unseal::<2>(&path, id).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"state");
        assert_eq!((&pending[..], &empty[..]), (&b"pending"[..], &b""[..]));
        let left = copy.to_path_buf();
        drop(copy);
        assert!(!left.exists());

        let whole = std::fs::read(&path).unwrap();
        for at in 0..whole.len() {
            let mut bytes = whole.clone();
            bytes[at] ^= 1;
            std::fs::write(&path, &bytes).unwrap();
            assert!(unseal::<2>(&path, id).is_err(), "byte {at}");
        }
        // Lengths that do not fit are noticed, even if the digest is right.
        // What is before the parts is up to the machine, so that may have any length.
        for len in [0, 8, 16, 23, 30] {
            std::fs::write(&path, &whole[whole.len() - len..]).unwrap();
            let id = digest_of(&path).unwrap();
            assert!(unseal::<2>(&path, id).is_err(), "{len} bytes");
        }
    }

    #[test]
    fn calls_have_a_frame_and_what_it_shares() {
        let call = |frame: &[u8], shared: &[u8]| Some((frame.to_vec(), shared.to_vec()));
        assert_eq!(call_of(b"00ff 01"), call(&[0, 255], &[1]));
        assert_eq!(call_of(b"00ff"), call(&[0, 255], &[]));
        // This is how the agent says that it shares nothing.
        assert_eq!(call_of(b"00ff "), call(&[0, 255], &[]));
        for malformed in [
            &b"00 00 extra"[..],
            b"00 00 00",
            b"00 00 ",
            b"0",
            b"zz 00",
            b"00 zz",
        ] {
            assert_eq!(call_of(malformed), None, "{malformed:?}");
        }
    }

    #[test]
    fn only_the_end_of_a_line_is_not_what_was_said() {
        let lines: [(&[u8], &[u8]); 6] = [
            (b"?\n", b"?"),
            (b"?\r\n", b"?"),
            (b".0", b".0"),
            (b"!00 00 \n", b"!00 00 "),
            (b" ?\n", b" ?"),
            (b"\n", b""),
        ];
        for (line, said) in lines {
            assert_eq!(without_end(line), said, "{line:?}");
        }
    }

    #[test]
    fn a_call_with_something_after_it_gets_to_nobody() {
        let identity =
            BranchIdentity::root(ivm_supervisor::machine::new_vm(ivm_devices::VmRole::Worker));
        let asked = |line: &'static [u8]| {
            let (mut session, mut supervisor) = session(Some(line));
            session.identity = Some((identity.clone(), Epoch::FIRST));
            // It is answered, so the run ends since nothing more is said, however slow this is.
            let serving = std::thread::spawn(move || {
                let is_asked = matches!(supervisor.receive(), Ok(Event::Hypercall { .. }));
                if is_asked {
                    let (bytes, pause) = (Vec::new(), false);
                    supervisor.send(&Answer::Reply { bytes, pause }).unwrap();
                }
                is_asked
            });
            assert_eq!(ending(session.run(10_000)), Ending::TimedOut);
            // Without a call, this is what the supervisor waits for.
            drop(session);
            serving.join().unwrap()
        };
        assert!(!asked(b"!00 00 \n"));
        // Control: without that, it does, also if nothing is shared.
        assert!(asked(b"!00 00\n"));
        assert!(asked(b"!00 \r\n"));
    }

    #[test]
    fn a_guest_has_room_for_an_agent_once_the_last_one_is_done() {
        let mut work = Work::Open;
        for line in [&b"?\n"[..], b"!00 07\n", b"#.0\n", b"\n"] {
            work.note(line);
            assert!(work.check_not_open().is_err(), "{line:?}");
        }
        // Nobody takes these for the end of a run either.
        for line in [&b".10\n"[..], b".\n", b".x\n", b".0 \n", b"..\n"] {
            work.note(line);
            assert!(work.check_not_open().is_err(), "{line:?}");
        }
        work.note(b".0\n");
        assert_eq!(work, Work::Ended);
        assert!(work.check_not_open().is_ok());
        let mut idle = Work::None;
        idle.note(b".0\n");
        assert_eq!(idle, Work::None);
        assert!(has_prompt(b"\r\n> ") && has_prompt(b"mount\n\n> late"));
        assert!(!has_prompt(b"\n>") && !has_prompt(b"> ") && !has_prompt(b""));
    }

    /// Says one line, and then nothing more.
    #[derive(Default)]
    struct Says {
        line: Option<&'static [u8]>,
        timeout_once: bool,
        sent: Vec<Vec<u8>>,
    }

    impl Says {
        fn new(line: Option<&'static [u8]>) -> Self {
            Self {
                line,
                ..Self::default()
            }
        }
    }

    impl<M: Machine> Session<M> {
        fn run(&mut self, timeout_ms: u64) -> io::Result<Event> {
            self.run_until(after(timeout_ms))
        }
    }

    /// Says its line only once it is too late.
    struct SaysLate(&'static [u8]);

    impl Machine for SaysLate {
        fn begin(&mut self, _: &str, _: &str, _: Instant) -> io::Result<()> {
            Err(failed("no"))
        }
        fn line(&mut self, end: Instant) -> io::Result<Option<Vec<u8>>> {
            std::thread::sleep(end.saturating_duration_since(Instant::now()));
            Ok(Some(self.0.into()))
        }
        fn send(&mut self, _: &[u8], _: Instant) -> io::Result<()> {
            Err(io::ErrorKind::TimedOut.into())
        }
        fn assume(&mut self, _: &BranchIdentity, _: Epoch) -> io::Result<()> {
            Ok(())
        }
        fn save(&mut self, _: &Path, _: &[u8]) -> io::Result<Sha256Digest> {
            Err(failed("no"))
        }
        fn load(
            &mut self,
            _: &Path,
            _: Sha256Digest,
            _: &BranchIdentity,
            _: Epoch,
        ) -> io::Result<Vec<u8>> {
            Err(failed("no"))
        }
    }

    /// What has become of a run.
    fn ending(event: io::Result<Event>) -> Ending {
        match event.unwrap() {
            Event::Stopped(stopped) => stopped.ending,
            other => panic!("it has not stopped: {other:?}"),
        }
    }

    #[test]
    fn a_line_that_comes_too_late_completes_nothing_and_calls_nobody() {
        for line in [&b".0\n"[..], b"!00 07\n"] {
            let (ours, _theirs) = UnixStream::pair().unwrap();
            let mut session = Session {
                channel: Channel::new(ours).unwrap(),
                machine: SaysLate(line),
                identity: None,
                pending: None,
                is_out_of_step: false,
            };
            assert_eq!(ending(session.run(20)), Ending::TimedOut, "{line:?}");
        }
        // Control: in time, it does complete.
        let (mut session, _supervisor) = session(Some(b".0\n"));
        assert_eq!(ending(session.run(10_000)), Ending::Completed(0));
    }

    #[test]
    fn a_nonpausing_reply_survives_a_delivery_timeout() {
        let identity =
            BranchIdentity::root(ivm_supervisor::machine::new_vm(ivm_devices::VmRole::Worker));
        let (mut session, mut supervisor) = session(Some(b"!00 07\n"));
        session.identity = Some((identity, Epoch::FIRST));
        let bytes = b"answer".to_vec();
        supervisor
            .send(&Answer::Reply {
                bytes: bytes.clone(),
                pause: false,
            })
            .unwrap();
        session.machine.timeout_once = true;
        assert_eq!(ending(session.run(10_000)), Ending::TimedOut);
        assert!(matches!(supervisor.receive(), Ok(Event::Hypercall { .. })));
        assert!(session.machine.sent.is_empty());
        assert_eq!(session.pending.as_ref(), Some(&bytes));
        session.machine.line = Some(b".0\n");
        assert_eq!(
            ending(session.handle(Command::Continue { timeout_ms: 10_000 })),
            Ending::Completed(0)
        );
        assert!(session.pending.is_none());
        assert_eq!(session.machine.sent.len(), 1);
        assert!(session.machine.sent[0].ends_with(b" 616e73776572\n"));
    }

    #[test]
    fn a_guest_that_does_not_take_its_answer_has_run_out_of_time() {
        use ivm_supervisor::machine::new_vm;
        let identity = BranchIdentity::root(new_vm(ivm_devices::VmRole::Worker));
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let mut session = Session {
            channel: Channel::new(ours).unwrap(),
            machine: SaysLate(b"?\n"),
            identity: Some((identity, Epoch::FIRST)),
            pending: Some(b"reply".to_vec()),
            is_out_of_step: false,
        };
        for timeout_ms in [10_000, 0] {
            let go_on = Command::Continue { timeout_ms };
            assert_eq!(ending(session.handle(go_on)), Ending::TimedOut);
            // It still waits for the same answer.
            assert_eq!(session.pending.as_deref(), Some(&b"reply"[..]));
        }
    }

    #[test]
    fn a_guest_that_has_taken_its_answer_does_not_get_it_again() {
        use ivm_supervisor::machine::new_vm;
        let identity = BranchIdentity::root(new_vm(ivm_devices::VmRole::Worker));
        let (mut session, _supervisor) = session(Some(b".0\n"));
        session.identity = Some((identity, Epoch::FIRST));
        session.pending = Some(b"reply".to_vec());
        let go_on = Command::Continue { timeout_ms: 10_000 };
        assert_eq!(ending(session.handle(go_on)), Ending::Completed(0));
        assert_eq!(session.pending, None);
        let again = session.handle(Command::Continue { timeout_ms: 10_000 });
        assert_eq!(
            again.unwrap_err().to_string(),
            "the guest has no pending answer"
        );
        assert_eq!(session.machine.sent.len(), 1);
    }

    fn paused_process() -> Session<process::Process> {
        use ivm_supervisor::machine::new_vm;
        let identity = BranchIdentity::root(new_vm(ivm_devices::VmRole::Worker));
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut supervisor = Channel::new(theirs).unwrap();
        let mut session = Session {
            channel: Channel::new(ours).unwrap(),
            machine: process::Process::new().unwrap(),
            identity: Some((identity, Epoch::FIRST)),
            pending: None,
            is_out_of_step: false,
        };
        let end = Instant::now() + BOOT_TIMEOUT;
        session.machine.begin("t", "1", end).unwrap();
        assert_eq!(session.machine.line(end).unwrap().unwrap(), b"?\n");
        assert!(session.answer(Vec::new(), end).unwrap());
        supervisor
            .send(&Answer::Reply {
                bytes: b"reply".to_vec(),
                pause: true,
            })
            .unwrap();
        assert_eq!(ending(session.run_until(end)), Ending::Paused);
        assert!(matches!(supervisor.receive(), Ok(Event::Hypercall { .. })));
        assert_eq!(session.pending.as_deref(), Some(&b"reply"[..]));
        session
    }

    #[test]
    fn an_answer_that_is_too_late_is_kept_and_can_be_saved() {
        let mut session = paused_process();
        let go_on = Command::Continue { timeout_ms: 0 };
        assert_eq!(ending(session.handle(go_on)), Ending::TimedOut);
        assert_eq!(session.pending.as_deref(), Some(&b"reply"[..]));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved");
        let saved = session
            .handle(Command::Save { path: path.clone() })
            .unwrap();
        let Event::Saved(id) = saved else {
            panic!("it was not saved: {saved:?}");
        };
        let (identity, epoch) = session.identity.unwrap();
        let mut loaded = process::Process::new().unwrap();
        assert_eq!(loaded.load(&path, id, &identity, epoch).unwrap(), b"reply");

        let mut asking = process::Process::new().unwrap();
        let end = Instant::now() + BOOT_TIMEOUT;
        asking.begin("t", "1", end).unwrap();
        assert_eq!(asking.line(end).unwrap().unwrap(), b"?\n");
        let path = dir.path().join("identity");
        let id = asking.save(&path, b"reply").unwrap();
        let refused = loaded.load(&path, id, &identity, epoch).unwrap_err();
        assert!(refused.to_string().contains("has not made the call"));
    }

    #[test]
    fn a_supervisor_that_says_nothing_is_not_waited_for() {
        let (mut session, _silent) = session(Some(b"!00 07\n"));
        let started = Instant::now();
        assert_eq!(ending(session.run(50)), Ending::TimedOut);
        assert_eq!(session.pending, None);
        assert!(session.is_out_of_step);
        assert!(started.elapsed() < LATE_ANSWER + Duration::from_secs(10));
    }

    #[test]
    fn a_domain_with_a_part_of_an_answer_takes_no_more_commands() {
        use std::io::Write;
        // Returns how the run has ended, and whether the domain has as well.
        let run = |timeout_ms, answer: &dyn Fn(&mut UnixStream, &mut Channel)| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let mut raw = theirs.try_clone().unwrap();
            let mut supervisor = Channel::new(theirs).unwrap();
            let channel = Channel::new(ours).unwrap();
            let domain = std::thread::spawn(move || execute(channel, Says::new(Some(b"!00 07\n"))));
            assert!(matches!(supervisor.receive(), Ok(Event::Ready)));
            let command = ivm_supervisor::machine::encode(&["work", "t", "1"]).unwrap();
            let run = Command::Run {
                command,
                timeout_ms,
            };
            supervisor.send(&run).unwrap();
            assert!(matches!(supervisor.receive(), Ok(Event::Hypercall { .. })));
            answer(&mut raw, &mut supervisor);
            let ending = ending(supervisor.receive());
            // The other end is closed if it does not wait for a command any more.
            let is_over = supervisor.receive_within::<Event>(BOOT_TIMEOUT, &mut || None);
            let _ = raw.shutdown(std::net::Shutdown::Both);
            assert!(domain.join().unwrap().is_err());
            (
                ending,
                is_over.is_err_and(|e| e.kind() == io::ErrorKind::UnexpectedEof),
            )
        };
        // The length of an answer, and nothing of the answer itself.
        let cut_off = run(100, &|raw, _| raw.write_all(&64_u32.to_le_bytes()).unwrap());
        assert_eq!(cut_off, (Ending::TimedOut, true));
        let excessive = run(100, &|_, supervisor| {
            std::thread::sleep(Duration::from_millis(150));
            let read = Answer::Read { address: 0, len: 1 };
            for _ in 0..LATE_READS {
                supervisor.send(&read).unwrap();
                assert!(matches!(supervisor.receive(), Ok(Event::Memory(None))));
            }
            supervisor.send(&read).unwrap();
        });
        assert_eq!(excessive, (Ending::TimedOut, true));
        // Control: after a whole one, it does answer the next command, if only with a failure.
        let whole = run(10_000, &|_, supervisor| {
            let bytes = Vec::new();
            supervisor
                .send(&Answer::Reply { bytes, pause: true })
                .unwrap();
            let save = Command::Save { path: "x".into() };
            supervisor.send(&save).unwrap();
        });
        assert_eq!(whole, (Ending::Paused, false));
    }

    #[test]
    fn a_command_that_is_refused_leaves_the_paused_agent_as_it_is() {
        let mut session = paused_process();

        let run = |strategy: &str| Command::Run {
            command: ivm_supervisor::machine::encode(&["work", "t", strategy]).unwrap(),
            timeout_ms: 0,
        };
        assert!(session.handle(run("one")).is_err());
        assert_eq!(session.pending.as_deref(), Some(&b"reply"[..]));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved");
        let saved = session.handle(Command::Save { path }).unwrap();
        assert!(matches!(saved, Event::Saved(_)), "{saved:?}");
        // Control: one that is accepted does replace it.
        assert_eq!(ending(session.handle(run("1"))), Ending::TimedOut);
        assert_eq!(session.pending, None);
    }

    #[test]
    fn a_supervisor_that_never_replies_does_not_keep_the_run_from_its_end() {
        let (mut session, mut supervisor) = session(Some(b"!00 07\n"));
        let serving = std::thread::spawn(move || {
            let _: Event = supervisor.receive().unwrap();
            // Until the other end is closed, or says something else.
            let mut reads = 0;
            while supervisor
                .send(&Answer::Read { address: 0, len: 1 })
                .is_ok()
                && let Ok(Event::Memory(_)) = supervisor.receive()
            {
                reads += 1;
            }
            reads
        });
        assert_eq!(ending(session.run(100)), Ending::TimedOut);
        assert_eq!(session.pending, None);
        assert!(session.is_out_of_step);
        drop(session);
        assert!(serving.join().unwrap() >= LATE_READS);
    }

    impl Machine for Says {
        fn begin(&mut self, _: &str, _: &str, _: Instant) -> io::Result<()> {
            Ok(())
        }
        fn line(&mut self, _: Instant) -> io::Result<Option<Vec<u8>>> {
            Ok(self.line.take().map(Into::into))
        }
        fn send(&mut self, line: &[u8], _: Instant) -> io::Result<()> {
            if std::mem::take(&mut self.timeout_once) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.sent.push(line.to_vec());
            Ok(())
        }
        fn assume(&mut self, _: &BranchIdentity, _: Epoch) -> io::Result<()> {
            Ok(())
        }
        fn save(&mut self, _: &Path, _: &[u8]) -> io::Result<Sha256Digest> {
            Err(failed("no"))
        }
        fn load(
            &mut self,
            _: &Path,
            _: Sha256Digest,
            _: &BranchIdentity,
            _: Epoch,
        ) -> io::Result<Vec<u8>> {
            Err(failed("no"))
        }
    }

    fn session(line: Option<&'static [u8]>) -> (Session<Says>, Channel) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let session = Session {
            channel: Channel::new(ours).unwrap(),
            machine: Says::new(line),
            identity: None,
            pending: None,
            is_out_of_step: false,
        };
        (session, Channel::new(theirs).unwrap())
    }

    #[test]
    fn a_new_run_has_no_reply_to_the_one_before() {
        let (mut session, _supervisor) = session(None);
        session.pending = Some(b"reply".to_vec());
        let command = ivm_supervisor::machine::encode(&["work", "t", "1"]).unwrap();
        let run = Command::Run {
            command,
            timeout_ms: 0,
        };
        let Event::Stopped(stopped) = session.handle(run).unwrap() else {
            panic!("it has not stopped");
        };
        assert_eq!(stopped.ending, Ending::TimedOut);
        assert_eq!(session.pending, None);
        let save = Command::Save { path: "x".into() };
        let refused = session.handle(save).unwrap_err().to_string();
        assert!(refused.contains("has not asked"), "{refused}");
    }

    #[test]
    fn a_call_that_is_answered_too_late_does_not_pause_the_machine() {
        // Ask for memory after `delay`, then reply. Returns how it has ended, whether the
        // memory was there, and what the guest would still be told.
        let call = |timeout_ms, delay| {
            let (mut session, mut supervisor) = session(Some(b"!00 07\n"));
            let serving = std::thread::spawn(move || {
                let asked: Event = supervisor.receive().unwrap();
                assert!(matches!(asked, Event::Hypercall { .. }), "{asked:?}");
                std::thread::sleep(Duration::from_millis(delay));
                let read = Answer::Read { address: 0, len: 1 };
                supervisor.send(&read).unwrap();
                let answered: Event = supervisor.receive().unwrap();
                let Event::Memory(memory) = answered else {
                    panic!("this is no memory");
                };
                let bytes = b"reply".to_vec();
                supervisor
                    .send(&Answer::Reply { bytes, pause: true })
                    .unwrap();
                // Its end stays open until the machine has stopped.
                (memory, supervisor)
            });
            let Event::Stopped(stopped) = session.run(timeout_ms).unwrap() else {
                panic!("it has not stopped");
            };
            assert!(!session.is_out_of_step);
            (stopped.ending, serving.join().unwrap().0, session.pending)
        };
        let paused = (Ending::Paused, Some(vec![7]), Some(b"reply".to_vec()));
        assert_eq!(call(10_000, 0), paused);
        assert_eq!(
            call(200, 400),
            (Ending::TimedOut, None, Some(b"reply".to_vec()))
        );
    }

    #[test]
    fn continue_delivers_a_late_answer_once() {
        let identity =
            BranchIdentity::root(ivm_supervisor::machine::new_vm(ivm_devices::VmRole::Worker));
        let reply = |bytes| Answer::Reply { bytes, pause: true };
        for (answer, expected) in [
            (reply(b"reply".to_vec()), "7265706c79"),
            (reply(vec![0; REPLY_CAPACITY + 1]), ""),
            (Answer::Code(1), ""),
        ] {
            let (mut session, mut supervisor) = session(Some(b".0\n"));
            session.identity = Some((identity.clone(), Epoch::FIRST));
            supervisor.send(&answer).unwrap();
            assert_eq!(session.ask(vec![0], &[], Instant::now()).unwrap(), None);
            assert!(matches!(supervisor.receive(), Ok(Event::Hypercall { .. })));
            assert!(!session.is_out_of_step);
            assert!(session.machine.sent.is_empty());
            assert_eq!(
                ending(session.handle(Command::Continue { timeout_ms: 10_000 })),
                Ending::Completed(0)
            );
            let line = format!(
                "={} {} {expected}\n",
                Epoch::FIRST.0,
                identity.execution().as_str()
            );
            assert_eq!(session.machine.sent, [line.into_bytes()]);
            assert_eq!(session.pending, None);
        }
    }

    #[test]
    fn only_digits_are_exit_codes() {
        let end = |line| {
            let channel = Channel::new(UnixStream::pair().unwrap().0).unwrap();
            let mut session = Session {
                channel,
                machine: Says::new(Some(line)),
                identity: None,
                pending: None,
                is_out_of_step: false,
            };
            session.run(1000)
        };
        for (line, code) in [(b".0\n", 0), (b".9\n", 9)] {
            let Event::Stopped(stopped) = end(line).unwrap() else {
                panic!("it has not stopped");
            };
            assert_eq!(stopped.ending, Ending::Completed(code));
        }
        for line in [b".x\n", b"./\n", b".:\n"] {
            assert!(end(line).is_err(), "{line:?}");
        }
    }

    #[test]
    fn commands_are_read_as_the_supervisor_encodes_them() {
        let encoded = ivm_supervisor::machine::encode(&["work", "t", "1"]).unwrap();
        assert_eq!(arguments(&encoded).unwrap(), ["work", "t", "1"]);
        for len in 0..encoded.len() {
            assert_eq!(arguments(&encoded[..len]), None);
        }
    }
}
