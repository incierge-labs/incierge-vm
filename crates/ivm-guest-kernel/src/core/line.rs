// SPDX-License-Identifier: Apache-2.0
//! Calls of the host over a line of bytes, such as a serial port or a pipe, for machines
//! without the bus.
//!
//! Everything is a line of text, since a terminal may be in between. The guest sends
//!
//! * `?`, once, to be told who it is,
//! * `!FRAME SHARED`, which are a frame of `ivm_proto` and what that refers to by an
//!   address, counted from zero, both in hexadecimal,
//! * `#TEXT`, for the console,
//! * `.CODE`, when it is done.
//!
//! The host answers the first two with `=EPOCH EXECUTION REPLY`: a decimal number, a name
//! and hexadecimal. A machine that was put back learns from the next answer who it is now.
//! Its call for the old one was refused, so it makes that again.
//!
//! An answer can come so late that nobody waits for it any more. It is told apart from the
//! right one by the number of the call in the reply, or because it has none, and skipped. Who
//! this is does not depend on it, as the right one says that, too.
//!
//! An answer to `?` has no number. But the host answers everything once and in its order, so
//! the guest counts: as long as there are answers to earlier questions to come, the next one is
//! none to the last question. It may be from before the machine was put back, and name somebody
//! else. If one of them never comes, [`Line::open`] fails until a call was answered, since
//! nothing from before that call can come after it. It does not guess who this is.

use core::fmt::{self, Write};

use crate::agent::{NO_FRAME, NO_REPLY, Port, Request, answered_call, is_reply};

/// Of a line in bytes, with its end, in both directions. Terminals of Linux cut off what is longer.
pub const MAX_LINE: usize = 4095;
/// The refusal of `ivm_proto` for frames of another execution.
const IDENTITY_MISMATCH: u8 = 5;
/// How many answers to earlier questions are skipped at most while waiting for one, so that
/// this ends whatever comes. The next question goes on after them.
const MAX_LATE: usize = 32;

/// Moves bytes.
pub trait Wire {
    /// Send all of it.
    fn send(&mut self, bytes: &[u8]) -> Result<(), i64>;
    /// Wait until there is something, and return how much that is. It can be more than one
    /// line, or less. Fails, or returns 0, if nothing comes any more.
    fn receive(&mut self, into: &mut [u8]) -> Result<usize, i64>;
}

/// A machine at one end of a [`Wire`].
pub struct Line<W> {
    wire: W,
    epoch: u64,
    execution: [u8; 128],
    execution_len: usize,
    /// Of the last request that was sent.
    call_seq: u64,
    /// The last request may still be answered.
    is_call_open: bool,
    /// How many questions who this is may still be answered.
    open_questions: usize,
    /// What is sent.
    line: [u8; MAX_LINE + 1],
    /// What was received and not used yet, which begins with a line. There is room for one
    /// byte more than a line has, so that one that is too long is noticed.
    input: [u8; MAX_LINE + 1],
    input_len: usize,
    /// The input begins inside of a line that was too long, whose rest is no answer.
    is_inside: bool,
    /// The start of a line was given up, as the rest did not come in time. That may still come.
    is_cut: bool,
}

/// Collects a line, so that it is sent at once.
struct Buffer<'a> {
    bytes: &'a mut [u8],
    len: usize,
}

impl Buffer<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), i64> {
        let end = self.len + bytes.len();
        let to = self.bytes.get_mut(self.len..end).ok_or(NO_FRAME)?;
        to.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn put_hex(&mut self, bytes: &[u8]) -> Result<(), i64> {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        bytes
            .iter()
            .try_for_each(|b| self.put(&[DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]]))
    }
}

impl Write for Buffer<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.put(text.as_bytes()).map_err(|_| fmt::Error)
    }
}

/// Whether the host takes this for the name of an execution, as `ivm_proto::ExecutionId` does.
fn is_execution(name: &[u8]) -> bool {
    let is_allowed = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    matches!(name.len(), 1..=128) && !matches!(name[0], b'.' | b'-') && name.iter().all(is_allowed)
}

/// Decode hexadecimal digits into `into`. Returns how many bytes there are.
pub fn from_hex(text: &[u8], into: &mut [u8]) -> Option<usize> {
    let digit = |b: u8| char::from(b).to_digit(16).map(|d| d as u8);
    let (pairs, rest) = text.as_chunks::<2>();
    if !rest.is_empty() || pairs.len() > into.len() {
        return None;
    }
    for (to, [high, low]) in into.iter_mut().zip(pairs) {
        *to = digit(*high)? << 4 | digit(*low)?;
    }
    Some(pairs.len())
}

/// The call that a reply in hexadecimal digits is an answer to, whether whoever waits has room
/// for it or not. `None` if it is no complete one, which includes the reason of a refusal.
fn call_of(reply: &[u8]) -> Option<u64> {
    // Whatever fits into a line fits into this.
    let mut bytes = [0; MAX_LINE / 2];
    let len = from_hex(reply, &mut bytes)?;
    answered_call(&bytes[..len])
}

/// Whether a line, or the start of one, is an answer without a reply. That is one to the
/// question who this is, since every answer to a call has a reply.
fn is_greeting(line: &[u8]) -> bool {
    let answer = line.trim_ascii().strip_prefix(b"=");
    answer.is_some_and(|answer| answer.split(|&b| b == b' ').count() <= 2)
}

impl<W> Line<W> {
    /// It is large, so whoever has little of a stack puts it elsewhere. It has to be
    /// [opened](Self::open).
    pub const fn new(wire: W) -> Self {
        Self {
            wire,
            epoch: 0,
            execution: [0; 128],
            execution_len: 0,
            call_seq: 0,
            is_call_open: false,
            open_questions: 0,
            line: [0; MAX_LINE + 1],
            input: [0; MAX_LINE + 1],
            input_len: 0,
            is_inside: false,
            is_cut: false,
        }
    }
}

impl<W: Wire> Line<W> {
    /// Ask the host who this is. If answers to earlier questions are still to come, they are
    /// skipped. Fails if the one to this question does not come after them.
    pub fn open(&mut self) -> Result<(), i64> {
        // Whatever came before the question is no answer to it.
        self.drop_input();
        // Also if it cannot be sent, as it may have got there all the same.
        self.open_questions = self.open_questions.saturating_add(1);
        self.wire.send(b"?\n")?;
        self.answer(&mut [], None).map(drop)
    }

    /// Tell the host that this is over.
    pub fn close(&mut self, code: u8) -> Result<(), i64> {
        self.wire.send(&[b'.', b'0' + code.min(9), b'\n'])
    }

    /// Forget what was received and not used yet.
    fn drop_input(&mut self) {
        let input = &self.input[..self.input_len];
        let is_whole = matches!(input.last(), None | Some(b'\n'));
        if !self.is_inside {
            // They were answers all the same. One that is cut off could also be to a call.
            let is_one =
                |line: &&[u8]| is_greeting(line) && (line.ends_with(b"\n") || !self.is_call_open);
            let answered = input
                .split_inclusive(|&b| b == b'\n')
                .filter(is_one)
                .count();
            self.open_questions = self.open_questions.saturating_sub(answered);
        }
        // The rest of a line that is too long is skipped by itself.
        self.is_cut |= !is_whole && !self.is_inside;
        self.input_len = 0;
    }

    /// Wait for an answer, and put the reply in it into `buffer`, which has to be one to the
    /// call `call_seq` if there was one. Who this is only changes if all of it is right. What
    /// was meant for earlier questions is skipped.
    fn answer(&mut self, buffer: &mut [u8], call_seq: Option<u64>) -> Result<usize, i64> {
        for _ in 0..=MAX_LATE {
            let end = match self.receive_line() {
                Ok(end) => end,
                Err(error) => {
                    // The rest of a line that has not come is not waited for again.
                    self.drop_input();
                    return Err(error);
                }
            };
            // An answer begins with a mark that is nowhere else in it.
            let is_marked = self.input[..end].trim_ascii_start().starts_with(b"=");
            let is_rest = self.is_cut && !is_marked;
            self.is_cut = false;
            let taken = match is_rest {
                true => Ok(None),
                false => self.take_answer(end, buffer, call_seq),
            };
            // What follows it belongs to the next answer.
            self.input.copy_within(end + 1..self.input_len, 0);
            self.input_len -= end + 1;
            if let Some(len) = taken? {
                return Ok(len);
            }
        }
        Err(NO_REPLY)
    }

    /// Wait until there is a whole line in the input. Returns where it ends. The rest of one
    /// that was too long is skipped first, but not more than another line at once, so that
    /// this ends even if that does not.
    fn receive_line(&mut self) -> Result<usize, i64> {
        let mut searched = 0;
        let mut skipped = 0;
        loop {
            let new = &self.input[searched..self.input_len];
            if let Some(at) = new.iter().position(|&b| b == b'\n') {
                let end = searched + at;
                // The end is a part of the line.
                let is_rest = self.is_inside;
                if !is_rest && end < MAX_LINE {
                    return Ok(end);
                }
                (self.is_inside, self.is_cut) = (false, false);
                // No host sends such a line, so nobody knows what it has been the answer to.
                // The count begins again after it.
                self.open_questions = 0;
                self.input.copy_within(end + 1..self.input_len, 0);
                self.input_len -= end + 1;
                if !is_rest {
                    // All of it has come, so there is no rest to skip.
                    return Err(NO_REPLY);
                }
                searched = 0;
                continue;
            }
            if self.is_inside {
                skipped += self.input_len;
                self.input_len = 0;
                if skipped > MAX_LINE {
                    return Err(NO_REPLY);
                }
            }
            searched = self.input_len;
            let room = &mut self.input[searched..];
            if room.is_empty() {
                self.is_inside = true;
                return Err(NO_REPLY);
            }
            let got = self.wire.receive(room)?;
            if got == 0 || got > room.len() {
                return Err(NO_REPLY);
            }
            self.input_len += got;
        }
    }

    /// Use the line that ends at `end`. `None` if it is an answer, but to an earlier question.
    fn take_answer(
        &mut self,
        end: usize,
        buffer: &mut [u8],
        call_seq: Option<u64>,
    ) -> Result<Option<usize>, i64> {
        // Those before this one, and the one that it answers.
        let questions = self.open_questions;
        if is_greeting(&self.input[..end]) {
            self.open_questions = questions.saturating_sub(1);
        }
        let line = self.input[..end].trim_ascii().strip_prefix(b"=");
        let mut parts = line.ok_or(NO_REPLY)?.split(|&b| b == b' ');
        let mut next = || parts.next().ok_or(NO_REPLY);
        let epoch = str::from_utf8(next()?).ok().and_then(|t| t.parse().ok());
        let execution = next()?;
        let reply = parts.next();
        if !is_execution(execution) || parts.next().is_some() {
            return Err(NO_REPLY);
        }
        let epoch = epoch.ok_or(NO_REPLY)?;
        let answered = reply.and_then(call_of);
        let is_late = match (reply, call_seq) {
            // There is no reply to the question who this is. Only the last answer is to the
            // last question.
            (None, None) => questions > 1,
            (None, Some(_)) => true,
            (Some(_), Some(call_seq)) => answered.is_some_and(|n| n < call_seq),
            // To the last call at most.
            (Some(_), None) => match answered {
                Some(n) if n <= self.call_seq => true,
                _ => return Err(NO_REPLY),
            },
        };
        if answered == Some(self.call_seq) {
            self.is_call_open = false;
            if call_seq.is_some() {
                // All questions were asked before this call, so no answer to them comes any
                // more, whether there is room for the reply or not.
                self.open_questions = 0;
            }
        }
        if is_late {
            return Ok(None);
        }
        let len = from_hex(reply.unwrap_or_default(), buffer).ok_or(NO_REPLY)?;
        if call_seq.is_some_and(|call_seq| !is_reply(&buffer[..len], call_seq)) {
            return Err(NO_REPLY);
        }
        let to = self.execution.get_mut(..execution.len()).ok_or(NO_REPLY)?;
        to.copy_from_slice(execution);
        self.execution_len = execution.len();
        self.epoch = epoch;
        Ok(Some(len))
    }

    fn ask(
        &mut self,
        request: &Request<'_>,
        shared: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize, i64> {
        let call_seq = self.call_seq + 1;
        let payload_len: usize = request.payload.iter().map(|part| part.len()).sum();
        // The frame goes right into the line, whose length is the only limit.
        let mut line = Buffer {
            bytes: &mut self.line[..MAX_LINE],
            len: 0,
        };
        line.put(b"!")?;
        line.put_hex(b"IVMI")?;
        line.put_hex(&[1, request.op, request.class, 0])?;
        line.put_hex(&request.epoch.unwrap_or(self.epoch).to_le_bytes())?;
        line.put_hex(&call_seq.to_le_bytes())?;
        line.put_hex(&(self.execution_len as u16).to_le_bytes())?;
        line.put_hex(&(request.capability.len() as u16).to_le_bytes())?;
        line.put_hex(&(payload_len as u32).to_le_bytes())?;
        line.put_hex(&self.execution[..self.execution_len])?;
        line.put_hex(request.capability)?;
        request
            .payload
            .iter()
            .try_for_each(|part| line.put_hex(part))?;
        line.put(b" ")?;
        line.put_hex(shared)?;
        line.put(b"\n")?;
        let len = line.len;
        // Only now, as the host never gets to know of a request that does not fit. One that
        // could not be sent may have got there all the same.
        self.call_seq = call_seq;
        self.is_call_open = true;
        self.wire.send(&self.line[..len])?;

        self.answer(buffer, Some(call_seq))
    }
}

impl<W: Wire> Port for Line<W> {
    fn call(
        &mut self,
        request: &Request<'_>,
        shared: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize, i64> {
        let len = self.ask(request, shared, buffer)?;
        if buffer[5] == IDENTITY_MISMATCH {
            return self.ask(request, shared, buffer);
        }
        Ok(len)
    }

    fn address(&self, _: &[u8]) -> u64 {
        0
    }

    fn identity(&self, name: &mut [u8; 128]) -> Option<(u64, usize)> {
        *name = self.execution;
        Some((self.epoch, self.execution_len))
    }

    fn print(&mut self, text: fmt::Arguments<'_>) {
        let mut line = Buffer {
            bytes: &mut self.line[..MAX_LINE],
            len: 0,
        };
        // What is too long is cut off, and nobody depends on it.
        let _ = write!(line, "#{text}");
        let len = line.len.min(MAX_LINE - 1);
        // Whatever is in the text, it must not begin another line, which could be a call.
        for byte in &mut self.line[..len] {
            if matches!(byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
        self.line[len] = b'\n';
        let _ = self.wire.send(&self.line[..=len]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    /// Says the same all the time.
    struct Script(Vec<u8>);

    impl Wire for Script {
        fn send(&mut self, _: &[u8]) -> Result<(), i64> {
            Ok(())
        }

        fn receive(&mut self, into: &mut [u8]) -> Result<usize, i64> {
            into[..self.0.len()].copy_from_slice(&self.0);
            Ok(self.0.len())
        }
    }

    /// Keeps what is sent.
    struct Sent(Vec<u8>);

    impl Wire for Sent {
        fn send(&mut self, bytes: &[u8]) -> Result<(), i64> {
            self.0.extend(bytes);
            Ok(())
        }

        fn receive(&mut self, _: &mut [u8]) -> Result<usize, i64> {
            Err(NO_REPLY)
        }
    }

    #[test]
    fn a_text_for_the_console_is_one_line_whatever_is_in_it() {
        let print = |text: &str| {
            let mut line = Line::new(Sent(Vec::new()));
            line.print(format_args!("{text}: ok"));
            String::from_utf8(line.wire.0).unwrap()
        };
        assert_eq!(print("tool"), "#tool: ok\n");
        assert_eq!(print("a\n!00 \r\n.0"), "#a !00   .0: ok\n");
        let long = print(&"\n".repeat(2 * MAX_LINE));
        assert!(long.len() <= MAX_LINE && long.starts_with('#'));
        assert_eq!(long.find('\n'), Some(long.len() - 1));
    }

    fn identity(line: &Line<Script>) -> (u64, Vec<u8>) {
        let mut name = [0; 128];
        let (epoch, len) = line.identity(&mut name).unwrap();
        (epoch, name[..len].to_vec())
    }

    #[test]
    fn a_greeting_is_an_epoch_and_a_name_and_nothing_else() {
        for good in ["=7 worker\n", "=7 worker \n", "=7 worker\r\n"] {
            let mut line = Line::new(Script(good.into()));
            assert_eq!(line.open(), Ok(()), "{good:?}");
            assert_eq!(identity(&line), (7, b"worker".to_vec()), "{good:?}");
        }
        for bad in [
            "=7 worker  ignored\n",
            "=7 worker ignored\n",
            "=7 worker 00\n",
            "=7  worker\n",
            "=7  \n",
            "=7\n",
            "=\n",
            // The host would not know any of these.
            "=7 -worker\n",
            "=7 .worker\n",
            "=7 work/er\n",
            "=7 w\u{f6}rker\n",
        ] {
            let mut line = Line::new(Script(bad.into()));
            assert_eq!(line.open(), Err(NO_REPLY), "{bad:?}");
            assert_eq!(identity(&line), (0, Vec::new()), "{bad:?}");
        }
    }

    #[test]
    fn the_name_of_an_execution_has_at_most_128_bytes() {
        let open = |len| {
            let mut line = Line::new(Script(format!("=7 {}\n", "x".repeat(len)).into()));
            line.open().map(|()| identity(&line).1.len())
        };
        assert_eq!(open(128), Ok(128));
        assert_eq!(open(129), Err(NO_REPLY));
    }

    /// A reply without a body to call `call_seq`.
    fn reply_to(call_seq: u64) -> Vec<u8> {
        let mut reply = b"IVMR\x01\0\0\0".to_vec();
        reply.extend(4_u64.to_le_bytes());
        reply.extend(call_seq.to_le_bytes());
        reply.extend([0; 8]);
        reply
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn request<'a>(payload: &'a [&'a [u8]]) -> Request<'a> {
        Request {
            op: 5,
            class: 0,
            capability: b"",
            payload,
            epoch: None,
        }
    }

    /// Says each of these once, and then nothing any more. Keeps what is sent.
    struct Chunks {
        chunks: Vec<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Chunks {
        fn line(chunks: Vec<Vec<u8>>) -> Line<Self> {
            let sent = Vec::new();
            Line::new(Self { chunks, sent })
        }
    }

    impl Wire for Chunks {
        fn send(&mut self, bytes: &[u8]) -> Result<(), i64> {
            self.sent.extend(bytes);
            Ok(())
        }

        fn receive(&mut self, into: &mut [u8]) -> Result<usize, i64> {
            if self.chunks.is_empty() {
                return Err(NO_REPLY);
            }
            let chunk = self.chunks.remove(0);
            into[..chunk.len()].copy_from_slice(&chunk);
            Ok(chunk.len())
        }
    }

    #[test]
    fn what_comes_after_an_answer_belongs_to_the_next_one() {
        let answer = |n| format!("=4 other {}\n", hex(&reply_to(n)));
        let all = [answer(1), answer(2), answer(3)].concat().into_bytes();
        // Everything at once, and cut off within the second answer and the third.
        for cuts in [
            vec![],
            vec![answer(1).len() + 9],
            vec![1, 2 * answer(1).len()],
        ] {
            let mut chunks = Vec::new();
            let mut from = 0;
            for at in cuts.into_iter().chain([all.len()]) {
                chunks.push(all[from..at].to_vec());
                from = at;
            }
            let mut line = Chunks::line(chunks);
            for n in 1..=3 {
                let mut buffer = [0; 64];
                let result = line.call(&request(&[]), &[], &mut buffer);
                assert_eq!(result, Ok(32), "{n}");
                assert_eq!(buffer[..32], reply_to(n), "{n}");
                // This goes through the memory of a line, too.
                line.print(format_args!("{n}"));
            }
            // Control: there is no fourth one.
            let more = line.call(&request(&[]), &[], &mut [0; 64]);
            assert_eq!(more, Err(NO_REPLY));
        }
    }

    #[test]
    fn a_line_that_has_not_come_as_a_whole_is_no_part_of_a_later_one() {
        let mut line = Chunks::line(vec![b"=7 wor".to_vec()]);
        assert_eq!(line.open(), Err(NO_REPLY));
        line.wire.chunks = vec![b"=7 worker\n".to_vec()];
        assert_eq!(line.open(), Ok(()));
        // One that is too long ends as well.
        line.wire.chunks = vec![vec![b'x'; MAX_LINE], vec![b'x'], b"\n".to_vec()];
        assert_eq!(line.open(), Err(NO_REPLY));
    }

    #[test]
    fn the_rest_of_a_line_that_is_too_long_is_no_answer() {
        let long = || vec![b'x'; MAX_LINE + 1];
        let rest = || b"=7 worker\n".to_vec();
        let mut line = Chunks::line(vec![long(), rest()]);
        assert_eq!(line.open(), Err(NO_REPLY));
        assert_eq!(line.open(), Err(NO_REPLY));
        let mut name = [0; 128];
        assert_eq!(line.identity(&mut name), Some((0, 0)));
        // Control: the next line is one again, also if it comes together with the rest.
        line.wire.chunks = vec![b"=8 other\n".to_vec()];
        assert_eq!(line.open(), Ok(()));
        assert_eq!(line.identity(&mut name), Some((8, 5)));
        line.wire.chunks = vec![long(), [rest(), b"=9 third\n".to_vec()].concat()];
        assert_eq!(line.open(), Err(NO_REPLY));
        assert_eq!(line.open(), Ok(()));
        assert_eq!(line.identity(&mut name), Some((9, 5)));
        // One that does not end is not waited for forever.
        line.wire.chunks = vec![long(), long(), long()];
        assert_eq!(line.open(), Err(NO_REPLY));
        assert_eq!(line.open(), Err(NO_REPLY));
        assert_eq!(line.wire.chunks.len(), 1);
    }

    #[test]
    fn an_answer_can_be_as_long_as_the_line_permits() {
        let call = |name: &str, len: usize, is_at_once: bool| {
            let mut reply = reply_to(1);
            reply[28..32].copy_from_slice(&(len as u32 - 32).to_le_bytes());
            reply.resize(len, 0xa5);
            let answer = format!("=4 {name} {}\n", hex(&reply)).into_bytes();
            let answer_len = answer.len();
            let chunks = match is_at_once {
                true => vec![answer],
                false => answer.chunks(1).map(<[u8]>::to_vec).collect(),
            };
            let mut line = Chunks::line(chunks);
            let mut buffer = [0; MAX_LINE];
            let result = line.call(&request(&[]), &[], &mut buffer);
            assert!(result.is_err() || buffer[..len] == reply);
            let mut name = [0; 128];
            let (epoch, _) = line.identity(&mut name).unwrap();
            // Either way, the next line is an answer again.
            line.wire.chunks.push(answer_to(2, "second"));
            assert_eq!(next_call(&mut line), (Ok(2), "second".into()));
            (answer_len, result, epoch)
        };
        for is_at_once in [true, false] {
            // Control: with its end, this one has just the length that is permitted.
            let longest = call("abcd", 2043, is_at_once);
            assert_eq!(longest, (MAX_LINE, Ok(2043), 4));
            // One byte more, and nothing of it is used, not even who this is.
            let longer = call("abc", 2044, is_at_once);
            assert_eq!(longer, (MAX_LINE + 1, Err(NO_REPLY), 0));
        }
    }

    #[test]
    fn a_frame_can_be_as_long_as_the_line_permits() {
        // The mark, the space and the end of the line are no part of the frame.
        const LONGEST: usize = (MAX_LINE - 3) / 2;
        const HEADER: usize = 32;
        let call = |payload_len: usize| {
            let answer = format!("=4 other {}\n", hex(&reply_to(1)));
            let mut line = Chunks::line(vec![answer.into_bytes()]);
            let payload = vec![0xa5; payload_len];
            let result = line.call(&request(&[&payload[..]]), &[], &mut [0; 64]);
            (result, line.wire.sent)
        };
        for len in [1024, 1080, LONGEST] {
            let (result, sent) = call(len - HEADER);
            assert_eq!(result, Ok(32), "{len}");
            assert_eq!(sent.len(), 2 * len + 3);
            let mut frame = vec![0; len];
            assert_eq!(from_hex(&sent[1..=2 * len], &mut frame), Some(len));
            assert_eq!(frame[28..32], ((len - HEADER) as u32).to_le_bytes());
            assert!(frame[HEADER..].iter().all(|&b| b == 0xa5));
        }
        assert_eq!(call(LONGEST + 1 - HEADER), (Err(NO_FRAME), Vec::new()));
    }

    #[test]
    fn a_request_that_does_not_fit_has_no_number() {
        let answer = format!("=4 other {}\n", hex(&reply_to(1)));
        let mut line = Chunks::line(vec![answer.into_bytes()]);
        let large: [&[u8]; 1] = [&[0; MAX_LINE / 2]];
        let refused = line.call(&request(&large), &[], &mut [0; 64]);
        assert_eq!(refused, Err(NO_FRAME));
        let refused = line.call(&request(&[]), &[0; MAX_LINE], &mut [0; 64]);
        assert_eq!(refused, Err(NO_FRAME));
        assert!(line.wire.sent.is_empty());
        // The first one that is sent is the first one.
        assert_eq!(line.call(&request(&[]), &[], &mut [0; 64]), Ok(32));
        let mut frame = [0; 64];
        let digits = line.wire.sent[1..].split(|&b| b == b' ').next().unwrap();
        from_hex(digits, &mut frame).unwrap();
        assert_eq!(frame[16..24], 1_u64.to_le_bytes());
    }

    #[test]
    fn an_answer_has_nothing_after_the_reply() {
        let reply = reply_to(1);
        let hex = hex(&reply);
        let request = request(&[]);
        let call = |answer: String| {
            let mut line = Line::new(Script(answer.into_bytes()));
            let result = line.call(&request, &[], &mut [0; 64]);
            (result, identity(&line))
        };
        let good = call(format!("=4 other {hex}\n"));
        assert_eq!(good, (Ok(reply.len()), (4, b"other".to_vec())));
        let nobody = (0, Vec::new());
        for bad in [
            format!("=4 other {hex} more\n"),
            format!("=4 other {hex}  more\n"),
            format!("=4  {hex}\n"),
            "=4 other\n".into(),
        ] {
            assert_eq!(call(bad.clone()), (Err(NO_REPLY), nobody.clone()), "{bad}");
        }
    }

    /// An answer to call `n`, of a host that calls this machine `name`.
    fn answer_to(n: u64, name: &str) -> Vec<u8> {
        format!("={n} {name} {}\n", hex(&reply_to(n))).into_bytes()
    }

    /// The result of the next call, the call that the reply is to, and who this is then.
    fn next_call(line: &mut Line<Chunks>) -> (Result<u64, i64>, String) {
        let mut buffer = [0; 64];
        let result = line.call(&request(&[]), &[], &mut buffer);
        let mut name = [0; 128];
        let (_, len) = line.identity(&mut name).unwrap();
        let answered = u64::from_le_bytes(*buffer[16..].first_chunk().unwrap());
        let name = String::from_utf8(name[..len].to_vec()).unwrap();
        (result.map(|_| answered), name)
    }

    #[test]
    fn an_answer_that_comes_too_late_is_not_one_to_a_later_call() {
        let mut line = Chunks::line(Vec::new());
        let nobody = String::new();
        // Nothing comes in time, twice.
        assert_eq!(next_call(&mut line), (Err(NO_REPLY), nobody.clone()));
        assert_eq!(next_call(&mut line), (Err(NO_REPLY), nobody.clone()));
        // Then everything does. Who this was then is of no interest any more.
        line.wire.chunks = vec![
            answer_to(1, "first"),
            [answer_to(2, "second"), answer_to(3, "third")].concat(),
            answer_to(4, "fourth"),
        ];
        assert_eq!(next_call(&mut line), (Ok(3), "third".into()));
        assert_eq!(next_call(&mut line), (Ok(4), "fourth".into()));
        // Control: one to a call that nobody has made yet is no answer, and not skipped.
        line.wire.chunks = vec![answer_to(6, "sixth"), answer_to(5, "fifth")];
        assert_eq!(next_call(&mut line), (Err(NO_REPLY), "fourth".into()));
        assert_eq!(line.wire.chunks.len(), 1);
        // If only late ones come, there is no answer, and nothing changes.
        assert_eq!(next_call(&mut line), (Err(NO_REPLY), "fourth".into()));
        line.wire.chunks = vec![answer_to(7, "seventh")];
        assert_eq!(next_call(&mut line), (Ok(7), "seventh".into()));
    }

    #[test]
    fn a_late_answer_is_skipped_even_if_there_is_no_room_for_it() {
        let long = |status: u8| {
            let mut reply = reply_to(1);
            reply[5] = status;
            // Whoever refuses something says what can be done.
            reply[24] = u8::from(status != 0);
            reply[28..32].copy_from_slice(&200_u32.to_le_bytes());
            reply.extend([0; 200]);
            hex(&reply)
        };
        let call = |late: String| {
            let mut line = Chunks::line(Vec::new());
            assert_eq!(next_call(&mut line).0, Err(NO_REPLY));
            line.wire.chunks = vec![late.into_bytes(), answer_to(2, "second")];
            (next_call(&mut line).0, line.wire.chunks.len())
        };
        assert_eq!(call(format!("=1 first {}\n", long(0))), (Ok(2), 0));
        assert_eq!(call(format!("=1 first {}\n", long(14))), (Ok(2), 0));
        // Control: what is no reply is an error, whatever number it seems to have.
        let cut = &long(0)[..462];
        let odd = &long(0)[..463];
        let mut no_digit = long(0);
        no_digit.replace_range(400..401, "g");
        let mut no_magic = long(0);
        no_magic.replace_range(..2, "00");
        for bad in [
            format!("=1 first {cut}\n"),
            format!("=1 first {odd}\n"),
            format!("=1 first {no_digit}\n"),
            format!("=1 first {no_magic}\n"),
            format!("=1 first {} more\n", long(0)),
            format!("=x first {}\n", long(0)),
            format!("=1 .first {}\n", long(0)),
            format!("1 first {}\n", long(0)),
        ] {
            assert_eq!(call(bad.clone()), (Err(NO_REPLY), 1), "{bad}");
        }
    }

    #[test]
    fn late_answers_are_not_skipped_for_ever() {
        let late = MAX_LATE as u64;
        for (count, result, left) in [(late, Ok(2), 0), (late + 1, Err(NO_REPLY), 1)] {
            let mut line = Chunks::line(Vec::new());
            assert_eq!(next_call(&mut line).0, Err(NO_REPLY));
            line.wire.chunks = (0..count).map(|_| answer_to(1, "first")).collect();
            line.wire.chunks.push(answer_to(2, "second"));
            assert_eq!(next_call(&mut line).0, result, "{count}");
            assert_eq!(line.wire.chunks.len(), left, "{count}");
            // The next one goes on after them.
            line.wire.chunks.push(answer_to(3, "third"));
            assert_eq!(next_call(&mut line).0, Ok(3), "{count}");
        }
    }

    #[test]
    fn the_rest_of_an_answer_that_comes_too_late_is_no_answer() {
        let late = answer_to(1, "first");
        // Within the mark, the epoch, the name and the reply, and before the end of the line.
        for cut in [1, 2, 5, 30, late.len() - 1] {
            let (start, rest) = late.split_at(cut);
            let mut line = Chunks::line(vec![start.to_vec()]);
            assert_eq!(next_call(&mut line).0, Err(NO_REPLY), "{cut}");
            // More of it, and still not all.
            let (middle, end) = rest.split_at(rest.len() / 2);
            line.wire.chunks = vec![middle.to_vec()];
            assert_eq!(next_call(&mut line).0, Err(NO_REPLY), "{cut}");
            line.wire.chunks = vec![end.to_vec(), answer_to(2, "second"), answer_to(3, "third")];
            assert_eq!(next_call(&mut line), (Ok(3), "third".into()), "{cut}");
            // Control: nothing was cut off this time, so this is no rest of anything.
            line.wire.chunks = vec![end.to_vec(), answer_to(5, "fifth")];
            assert_eq!(next_call(&mut line).0, Err(NO_REPLY), "{cut}");
            assert_eq!(next_call(&mut line), (Ok(5), "fifth".into()), "{cut}");
        }
    }

    /// Who this is after asking, if that has succeeded.
    fn next_open(line: &mut Line<Chunks>) -> Result<(u64, String), i64> {
        line.open()?;
        let mut name = [0; 128];
        let (epoch, len) = line.identity(&mut name).unwrap();
        Ok((epoch, String::from_utf8(name[..len].to_vec()).unwrap()))
    }

    #[test]
    fn an_answer_to_an_earlier_question_does_not_say_who_this_is_now() {
        let old = || b"=1 old \n".to_vec();
        let new = || b"=2 new \n".to_vec();
        let both = [old(), new()].concat();
        // One after the other, at once, and cut off within the first one and the second.
        for chunks in [
            vec![old(), new()],
            vec![both.clone()],
            vec![both[..3].to_vec(), both[3..].to_vec()],
            vec![both[..11].to_vec(), both[11..].to_vec()],
        ] {
            let mut line = Chunks::line(Vec::new());
            assert_eq!(line.open(), Err(NO_REPLY));
            line.wire.chunks = chunks;
            assert_eq!(next_open(&mut line), Ok((2, "new".into())));
            // Nothing is open any more, so the next answer is the right one again.
            line.wire.chunks = vec![b"=3 third\n".to_vec()];
            assert_eq!(next_open(&mut line), Ok((3, "third".into())));
            assert_eq!(line.wire.sent, b"?\n?\n?\n");
        }
        // Control: the first question is answered by the first answer.
        let mut line = Chunks::line(vec![old()]);
        assert_eq!(next_open(&mut line), Ok((1, "old".into())));
    }

    #[test]
    fn an_answer_to_an_earlier_question_is_not_used_if_the_right_one_is_missing() {
        let mut line = Chunks::line(Vec::new());
        assert_eq!(line.open(), Err(NO_REPLY));
        line.wire.chunks = vec![b"=1 old\n".to_vec()];
        assert_eq!(line.open(), Err(NO_REPLY));
        let mut name = [0; 128];
        assert_eq!(line.identity(&mut name), Some((0, 0)));
        // That to the second question is late, too.
        line.wire.chunks = vec![b"=2 older\n".to_vec(), b"=3 new\n".to_vec()];
        assert_eq!(next_open(&mut line), Ok((3, "new".into())));
    }

    #[test]
    fn a_dropped_answer_to_an_earlier_question_is_not_waited_for() {
        let mut line = Chunks::line(vec![b"noise\n=1 old\n".to_vec()]);
        assert_eq!(line.open(), Err(NO_REPLY));
        // The answer is still in the input when this asks again.
        line.wire.chunks = vec![b"=2 new\n".to_vec()];
        assert_eq!(next_open(&mut line), Ok((2, "new".into())));
    }

    #[test]
    fn no_answer_to_a_question_is_waited_for_after_that_to_a_later_call() {
        // The first answer is lost, or comes while the call waits.
        for early in [b"".to_vec(), b"=1 old\n".to_vec()] {
            let mut line = Chunks::line(Vec::new());
            assert_eq!(line.open(), Err(NO_REPLY));
            line.wire.chunks = vec![[early, answer_to(1, "first")].concat()];
            assert_eq!(next_call(&mut line), (Ok(1), "first".into()));
            line.wire.chunks = vec![b"=2 new\n".to_vec()];
            assert_eq!(next_open(&mut line), Ok((2, "new".into())));
        }
    }

    #[test]
    fn a_reply_that_there_is_no_room_for_still_ends_the_wait_for_earlier_answers() {
        // A question that nobody answers, then a call with room for half a reply, which gets
        // `answer`, and then a question with one answer.
        let ask = |answer: Vec<u8>| {
            let mut line = Chunks::line(Vec::new());
            assert_eq!(line.open(), Err(NO_REPLY));
            line.wire.chunks = vec![answer];
            let result = line.call(&request(&[]), &[], &mut [0; 16]);
            assert_eq!(result, Err(NO_REPLY));
            // Nothing of it is used, not even who this is.
            assert_eq!(line.identity(&mut [0; 128]), Some((0, 0)));
            line.wire.chunks = vec![b"=2 new\n".to_vec()];
            next_open(&mut line)
        };
        assert_eq!(ask(answer_to(1, "first")), Ok((2, "new".into())));
        // Control: that to another call says nothing, and neither does a part of one.
        assert_eq!(ask(answer_to(2, "second")), Err(NO_REPLY));
        let cut = format!("=1 first {}\n", hex(&reply_to(1)[..30]));
        assert_eq!(ask(cut.into_bytes()), Err(NO_REPLY));
    }

    #[test]
    fn a_late_reply_does_not_end_the_wait_for_answers_to_later_questions() {
        let mut line = Chunks::line(Vec::new());
        assert_eq!(next_call(&mut line).0, Err(NO_REPLY));
        assert_eq!(line.open(), Err(NO_REPLY));
        line.wire.chunks = vec![
            answer_to(1, "first"),
            b"=1 old\n".to_vec(),
            b"=2 new\n".to_vec(),
        ];
        assert_eq!(next_open(&mut line), Ok((2, "new".into())));
    }

    #[test]
    fn the_start_of_an_answer_to_a_call_is_not_taken_for_one_to_a_question() {
        let late = answer_to(1, "first");
        let mut line = Chunks::line(Vec::new());
        assert_eq!(next_call(&mut line).0, Err(NO_REPLY));
        // Up to here, it could be either.
        line.wire.chunks = vec![late[..5].to_vec()];
        assert_eq!(line.open(), Err(NO_REPLY));
        line.wire.chunks = vec![
            late[5..].to_vec(),
            b"=1 old\n".to_vec(),
            b"=2 new\n".to_vec(),
        ];
        assert_eq!(next_open(&mut line), Ok((2, "new".into())));
    }

    #[test]
    fn a_late_refusal_without_a_budget_or_a_reason_is_an_error() {
        let refusal = |body: &[u8]| {
            let mut reply = reply_to(1);
            (reply[5], reply[24]) = (14, 1);
            reply[28..32].copy_from_slice(&(body.len() as u32).to_le_bytes());
            reply.extend(body);
            format!("=1 first {}\n", hex(&reply)).into_bytes()
        };
        // Whether a call waits, or the question who this is.
        for is_call in [true, false] {
            let next = |late: Vec<u8>| {
                let mut line = Chunks::line(Vec::new());
                assert_eq!(next_call(&mut line).0, Err(NO_REPLY));
                let right = match is_call {
                    true => answer_to(2, "second"),
                    false => b"=2 second\n".to_vec(),
                };
                line.wire.chunks = vec![late, right];
                let result = match is_call {
                    true => next_call(&mut line).0.map(drop),
                    false => line.open(),
                };
                (result, line.wire.chunks.len())
            };
            let no_text = [&[0; 8][..], b"\xff"].concat();
            // The order of its only action is the usual one, which nobody writes down.
            let no_order = [&[0; 8][..], b"\x02awhy"].concat();
            for bad in [&b""[..], &[0; 7], &no_text, &no_order] {
                assert_eq!(next(refusal(bad)), (Err(NO_REPLY), 1), "{bad:?}");
            }
            // Control.
            for good in [&[0; 8][..], b"\0\0\0\0\0\0\0\0why"] {
                assert_eq!(next(refusal(good)), (Ok(()), 0), "{good:?}");
            }
        }
    }

    #[test]
    fn questions_and_calls_do_not_get_each_others_late_answers() {
        let mut line = Chunks::line(Vec::new());
        assert_eq!(next_call(&mut line).0, Err(NO_REPLY));
        // One to the last call, and then who this is.
        line.wire.chunks = vec![answer_to(1, "first"), b"=7 worker\n".to_vec()];
        assert_eq!(line.open(), Ok(()));
        let mut name = [0; 128];
        assert_eq!(line.identity(&mut name), Some((7, 6)));
        // Who this was, twice, and then the one to the call.
        line.wire.chunks = vec![b"=8 a\n=9 b\n".to_vec(), answer_to(2, "second")];
        assert_eq!(next_call(&mut line), (Ok(2), "second".into()));
        // Control: one to a call that nobody has made is none to the question.
        line.wire.chunks = vec![answer_to(3, "third"), b"=7 worker\n".to_vec()];
        assert_eq!(line.open(), Err(NO_REPLY));
        assert_eq!(line.identity(&mut name), Some((2, 6)));
    }
}
