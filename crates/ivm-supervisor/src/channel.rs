// SPDX-License-Identifier: Apache-2.0
//! What the supervisor and a domain say to each other, over a socket that nobody else has.
//!
//! Each message is preceded by its length in 32 bits. The supervisor gives a [`Command`],
//! and the domain answers with [`Event`]s, the last of which is not a
//! [`Hypercall`](Event::Hypercall). To each of those, the supervisor answers in turn.
//!
//! The supervisor does not trust a domain any more than the guest in it. Whatever comes
//! from there is limited in length and time, and says nothing about who is allowed what.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ivm_proto::{BranchIdentity, Epoch, Sha256Digest, TapEvent};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const MAX_MESSAGE: usize = 8 << 20;
/// For all of a message, however slowly the other end takes it.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// No time limit is longer than this, so each can be added to any moment.
const LONGEST: Duration = Duration::from_secs(365 * 24 * 3600);
/// How long to wait at once. Not every kernel takes any time limit for a socket.
const READ_AT_ONCE: Duration = Duration::from_secs(3600);

/// When `timeout` is over. One that is too long to have an end ends in a year.
pub(crate) fn deadline(timeout: Duration) -> Instant {
    Instant::now() + timeout.min(LONGEST)
}

/// `timeout` as commands have it.
pub(crate) fn millis(timeout: Duration) -> u64 {
    timeout.min(LONGEST).as_millis() as u64
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    /// Give the machine this identity. What it knows about any other is void.
    Assume {
        identity: BranchIdentity,
        epoch: Epoch,
    },
    /// Replace the machine by the one in a file, which must be the checkpoint `id`.
    Load {
        path: PathBuf,
        id: Sha256Digest,
        identity: BranchIdentity,
        epoch: Epoch,
    },
    /// Have the guest run a command, as [`ivm_devices::agent::encode`] returns it.
    Run { command: Vec<u8>, timeout_ms: u64 },
    /// Go on after a pause.
    Continue { timeout_ms: u64 },
    /// Write the machine to a new file.
    Save { path: PathBuf },
    /// Have a verifier judge a case.
    Judge {
        identity: BranchIdentity,
        epoch: Epoch,
        oracle: Vec<u8>,
        case: Vec<u8>,
        timeout_ms: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Event {
    /// The machine is there.
    Ready,
    Done,
    /// The guest has called the bus. It is stopped until there is an answer.
    Hypercall {
        frame: Vec<u8>,
        capacity: u64,
    },
    /// Guest RAM, if it was that.
    Memory(Option<Vec<u8>>),
    Stopped(Stopped),
    Saved(Sha256Digest),
    Failed(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Answer {
    /// A reply of the bus, and whether to pause the machine once it has it.
    Reply { bytes: Vec<u8>, pause: bool },
    /// There is no reply. This is for `X0`.
    Code(u64),
    /// Say first what is in guest RAM there.
    Read { address: u64, len: u64 },
}

/// Why a machine does not run any more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ending {
    /// The guest has completed its command, with this code.
    Completed(i32),
    /// It was paused on request, and can go on.
    Paused,
    PoweredOff,
    TimedOut,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stopped {
    pub ending: Ending,
    /// What the guest has printed since it was started last.
    pub output: Vec<u8>,
    /// What the guest has logged on its own.
    pub events: Vec<TapEvent>,
}

/// One end of the socket.
#[derive(Debug)]
pub struct Channel(UnixStream);

/// Decides what to do when nothing has arrived in time: wait that much longer, or give up.
pub type OnSilence<'a> = &'a mut dyn FnMut() -> Option<Duration>;

impl Channel {
    pub fn new(stream: UnixStream) -> io::Result<Self> {
        // Only while something is sent is it otherwise.
        stream.set_nonblocking(false)?;
        Ok(Self(stream))
    }

    pub fn send(&mut self, message: &impl Serialize) -> io::Result<()> {
        self.send_within(message, WRITE_TIMEOUT)
    }

    /// The other end has to take the complete message in `timeout`, and never has more time
    /// than [`Self::send`] gives it. If this fails, nothing can be sent any more: it would be
    /// taken for the rest of this message.
    pub(crate) fn send_within(
        &mut self,
        message: &impl Serialize,
        timeout: Duration,
    ) -> io::Result<()> {
        let end = deadline(timeout.min(WRITE_TIMEOUT));
        let body = rmp_serde::to_vec_named(message).map_err(io::Error::other)?;
        if body.len() > MAX_MESSAGE {
            return Err(io::Error::other("the message is too long"));
        }
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(body);
        // The time limit of a socket is for each time that it waits, and not for all of them.
        self.0.set_nonblocking(true)?;
        let sent = self.write_until(&bytes, end);
        if sent.is_err() {
            let _ = self.0.shutdown(Shutdown::Write);
        }
        sent.and(self.0.set_nonblocking(false))
    }

    fn write_until(&mut self, mut bytes: &[u8], end: Instant) -> io::Result<()> {
        loop {
            // Before anything is written: a command that is too late must not arrive at all.
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match self.0.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(len) => bytes = &bytes[len..],
                Err(e) => match e.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {}
                    _ => return Err(e),
                },
            }
            if bytes.is_empty() {
                return Ok(());
            }
            let left = Timespec::try_from(left).map_err(io::Error::other)?;
            match poll(&mut [PollFd::new(&self.0, PollFlags::OUT)], Some(&left)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Wait for a message for as long as it takes.
    pub fn receive<T: DeserializeOwned>(&mut self) -> io::Result<T> {
        limit_reads(&self.0, None)?;
        self.read_message(|stream, bytes| stream.read_exact(bytes))
    }

    /// The complete message has to be there after `timeout`, however it is chopped up.
    pub fn receive_within<T: DeserializeOwned>(
        &mut self,
        timeout: Duration,
        on_silence: OnSilence<'_>,
    ) -> io::Result<T> {
        let mut end = deadline(timeout);
        self.read_message(|stream, mut bytes| {
            while !bytes.is_empty() {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    match on_silence() {
                        Some(more) => end = deadline(more),
                        None => return Err(io::ErrorKind::TimedOut.into()),
                    }
                    continue;
                }
                limit_reads(stream, Some(left.min(READ_AT_ONCE)))?;
                match stream.read(bytes) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(len) => bytes = &mut bytes[len..],
                    Err(e) => match e.kind() {
                        io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted => {}
                        _ => return Err(e),
                    },
                }
            }
            Ok(())
        })
    }

    fn read_message<T: DeserializeOwned>(
        &mut self,
        mut read: impl FnMut(&mut UnixStream, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<T> {
        let mut len = [0; 4];
        read(&mut self.0, &mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_MESSAGE {
            return Err(io::Error::other("the message is too long"));
        }
        let mut body = vec![0; len];
        read(&mut self.0, &mut body)?;
        let mut decoder = rmp_serde::Deserializer::new(io::Cursor::new(body));
        let message = T::deserialize(&mut decoder).map_err(io::Error::other)?;
        match decoder.position() == len as u64 {
            true => Ok(message),
            false => Err(io::Error::other("something follows the message")),
        }
    }
}

/// Set how long one read may wait.
fn limit_reads(stream: &UnixStream, limit: Option<Duration>) -> io::Result<()> {
    match stream.set_read_timeout(limit) {
        // macOS says this when the other end is closed. What it has sent before is still
        // there, and reading does not block any more.
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
        set => set,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Channel, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        (Channel::new(a).unwrap(), b)
    }

    #[test]
    fn messages_arrive_whole_or_not_at_all() {
        let (mut here, there) = pair();
        let mut there = Channel::new(there).unwrap();
        there.send(&Event::Memory(Some(vec![1, 2, 255]))).unwrap();
        let mut give_up = || None;
        let received = here.receive_within(Duration::from_secs(5), &mut give_up);
        assert!(matches!(received, Ok(Event::Memory(Some(m))) if m == [1, 2, 255]));

        // Too long, trailing bytes, not a message, and cut off.
        let ready = rmp_serde::to_vec_named(&Event::Ready).unwrap();
        let mut trailing = ready.clone();
        trailing.push(0);
        let framed = |body: &[u8]| [&(body.len() as u32).to_le_bytes()[..], body].concat();
        for (bytes, is_fine) in [
            (framed(&ready), true),
            (u32::MAX.to_le_bytes().to_vec(), false),
            (framed(&trailing), false),
            (framed(b"\xc1"), false),
            (framed(&ready)[..3].to_vec(), false),
        ] {
            let (mut here, mut there) = pair();
            there.write_all(&bytes).unwrap();
            drop(there);
            let received = here.receive_within::<Event>(Duration::from_secs(5), &mut || None);
            assert_eq!(received.is_ok(), is_fine, "{bytes:?}");
        }
    }

    #[test]
    fn what_was_sent_before_the_end_is_received_and_then_the_end() {
        let (mut here, there) = pair();
        let mut there = Channel::new(there).unwrap();
        there.send(&Event::Ready).unwrap();
        drop(there);
        let received = here.receive::<Event>();
        assert!(matches!(received, Ok(Event::Ready)), "{received:?}");
        let end = here.receive::<Event>().unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::UnexpectedEof, "{end:?}");
    }

    #[test]
    fn a_time_limit_can_be_as_long_as_there_are_any() {
        let (mut here, there) = pair();
        let mut there = Channel::new(there).unwrap();
        there.send(&Event::Ready).unwrap();
        let received = here.receive_within(Duration::MAX, &mut || None);
        assert!(matches!(received, Ok(Event::Ready)));
        // And so can what is given in addition.
        let (silent, is_silent) = std::sync::mpsc::channel();
        let answer = std::thread::spawn(move || {
            is_silent.recv().unwrap();
            there.send(&Event::Done).unwrap();
        });
        let received = here.receive_within(Duration::from_millis(1), &mut || {
            silent.send(()).unwrap();
            Some(Duration::MAX)
        });
        assert!(matches!(received, Ok(Event::Done)));
        answer.join().unwrap();
        assert_eq!(millis(Duration::MAX), millis(LONGEST));
        assert_eq!(millis(Duration::from_secs(2)), 2000);
    }

    #[test]
    fn a_message_that_is_taken_slowly_does_not_extend_the_time_limit() {
        let message = Event::Memory(Some(vec![1; 4 << 20]));
        // Control: whoever takes it at once gets all of it.
        let (mut here, there) = pair();
        let mut there = Channel::new(there).unwrap();
        let reader = std::thread::spawn(move || there.receive::<Event>());
        here.send(&message).unwrap();
        let received = reader.join().unwrap();
        assert!(matches!(received, Ok(Event::Memory(Some(m))) if m.len() == 4 << 20));

        // There is always a little more room before long, but never enough.
        let (mut here, mut there) = pair();
        let reader = std::thread::spawn(move || {
            let mut some = [0; 4096];
            while there.read(&mut some).is_ok_and(|len| len > 0) {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let sent = here.send_within(&message, Duration::from_millis(300));
        assert_eq!(sent.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let took = started.elapsed();
        assert!((300..3000).contains(&took.as_millis()), "{took:?}");
        // The other end cannot take anything else for the rest of it.
        assert!(here.send(&Event::Ready).is_err());
        drop(here);
        reader.join().unwrap();
    }

    #[test]
    fn a_message_whose_time_is_over_is_not_sent_even_if_there_is_room() {
        // Control: with time left, it arrives.
        let (mut here, there) = pair();
        let mut there = Channel::new(there).unwrap();
        here.send_within(&Event::Ready, Duration::from_secs(5))
            .unwrap();
        assert!(matches!(there.receive(), Ok(Event::Ready)));

        let (mut here, mut there) = pair();
        let sent = here.send_within(&Event::Ready, Duration::ZERO);
        assert_eq!(sent.unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(here);
        let mut arrived = Vec::new();
        there.read_to_end(&mut arrived).unwrap();
        assert!(arrived.is_empty(), "{arrived:?}");
    }

    #[test]
    fn bytes_that_trickle_in_do_not_extend_the_time_limit() {
        let (mut here, mut there) = pair();
        let feeder = std::thread::spawn(move || {
            while there.write_all(&[0]).is_ok() {
                std::thread::sleep(Duration::from_millis(20));
                if there.peer_addr().is_err() {
                    break;
                }
            }
        });
        // It announces a message of 1 MiB, and sends a byte every now and then.
        let (mut slow, mut sender) = pair();
        sender.write_all(&(1u32 << 20).to_le_bytes()).unwrap();
        let trickle = std::thread::spawn(move || {
            while sender.write_all(&[0]).is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let mut silences = 0;
        let received = slow.receive_within::<Event>(Duration::from_millis(200), &mut || {
            silences += 1;
            (silences == 1).then_some(Duration::from_millis(100))
        });
        assert_eq!(received.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(silences, 2);
        let took = started.elapsed();
        assert!((300..3000).contains(&took.as_millis()), "{took:?}");
        drop(slow);
        trickle.join().unwrap();
        // Zero is the length of an empty message, which is none.
        assert!(here.receive::<Event>().is_err());
        drop(here);
        feeder.join().unwrap();
    }
}
