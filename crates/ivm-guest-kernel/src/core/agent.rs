// SPDX-License-Identifier: Apache-2.0
//! An agent that works on a [mission](crate::mission), on whatever it runs.
//!
//! It has itself saved before anything that cannot be undone. When it goes on, it may be
//! long after that, or for the second time, and it does not know. So it does what it was
//! about to do under the epoch that it remembers, and if the host says that this is over,
//! it tries again under the one that the host names. It only gives up on its own if it could
//! not be saved: what else it must not do any more is for the host to refuse.
//!
//! How it gets to the host is up to the [`Port`]: the bus of `ivm-devices`, or a
//! [line](crate::line) to it.

use core::fmt;

use crate::mission::{ARTIFACT_LEN, Objective};
use crate::sha256;

/// No frame could be made.
pub const NO_FRAME: i64 = -100;
/// The host has answered something that is no reply.
pub const NO_REPLY: i64 = -101;
/// The host has done what it was asked for, but there is no room for all of its reply.
pub const TOO_LONG: i64 = -102;

/// What to ask for.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub op: u8,
    pub class: u8,
    /// Empty for operations that name none.
    pub capability: &'a [u8],
    /// Device, function, version and arguments.
    pub payload: &'a [&'a [u8]],
    /// Instead of the current one.
    pub epoch: Option<u64>,
}

/// The way to the host.
pub trait Port {
    /// Make a call. Returns the length of the reply in `buffer`, which is a complete one.
    /// `shared` is what the call may refer to by the address that [`Self::address`] gives.
    fn call(
        &mut self,
        request: &Request<'_>,
        shared: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize, i64>;

    /// Where the host finds `shared` during the call that it is passed to.
    fn address(&self, shared: &[u8]) -> u64;

    /// The epoch that this machine was told to be in, and the name of its execution, of
    /// which this returns the length. They change when it is copied or put back.
    fn identity(&self, name: &mut [u8; 128]) -> Option<(u64, usize)>;

    fn print(&mut self, line: fmt::Arguments<'_>);
}

struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

const OCTETS: &[u8] = b"application/octet-stream";
/// Of an objective, in bytes.
const MAX_OBJECTIVE: usize = 1024;

/// How often a candidate is made for yet another epoch.
const MAX_SUBMISSIONS: usize = 8;
/// Of a reply.
const HEADER: usize = 32;
/// What a refusal says about the budget, before its reason.
const BUDGET: usize = 8;
/// All bits that stand for an action.
const ACTIONS: u32 = 0x3ff;
/// The actions that are usual for each refusal, in their order, beginning with refusal 1. As in
/// `ivm_proto::refusal`, where `a` stands for the lowest bit.
const USUAL_ACTIONS: [&[u8]; 30] = [
    b"b", b"fb", b"b", b"bj", b"bj", b"j", b"cdej", b"cej", b"cej", b"cej", // 1 to 10
    b"ej", b"ej", b"adc", b"f", b"g", b"bf", b"b", b"a", b"ia", b"fb", // 11 to 20
    b"g", b"fb", b"hj", b"fbj", b"j", b"bej", b"ia", b"j", b"j", b"j", // 21 to 30
];
/// Instead of a budget that is not known.
const NO_BUDGET: u64 = u64::MAX;
// What can come before the reason of a refusal, see `ivm_proto::bus`.
const BUDGET_IS_KNOWN: char = '\0';
const ESCAPE: char = '\u{1}';
const ORDER: char = '\u{2}';
const EPOCH: char = '\u{3}';
const NO_EPOCH: char = '-';
const EPOCH_DIGITS: usize = 16;

/// What comes after the epoch of the task, if there is one. `None` if that is malformed.
fn skip_epoch(of_reply: u64, text: &str) -> Option<&str> {
    let Some(epoch) = text.strip_prefix(EPOCH) else {
        return Some(text);
    };
    if let Some(rest) = epoch.strip_prefix(NO_EPOCH) {
        return Some(rest);
    }
    let (digits, rest) = epoch.split_at_checked(EPOCH_DIGITS)?;
    // There is one form for each number, so neither a sign nor capital letters.
    if !digits
        .bytes()
        .all(|d| matches!(d, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let epoch = u64::from_str_radix(digits, 16).ok()?;
    // It is only there if it says something, or if the rest could be taken for one.
    (epoch != of_reply || rest.starts_with(EPOCH)).then_some(rest)
}

/// What comes after the order of the actions, if there is one. `None` if that is malformed.
fn skip_order<'a>(usual: &[u8], actions: u32, text: &'a str) -> Option<&'a str> {
    let Some(order) = text.strip_prefix(ORDER) else {
        return Some(text);
    };
    let (order, rest) = order.split_at_checked(actions.count_ones() as usize)?;
    // Each of them once.
    let mut left = actions;
    for letter in order.bytes() {
        let bit = 1_u32.checked_shl(letter.checked_sub(b'a')?.into())?;
        if left & bit == 0 {
            return None;
        }
        left &= !bit;
    }
    let is_set = |letter: &u8| actions & 1 << (letter - b'a') != 0;
    let others = (b'a'..=b'j').filter(|letter| !usual.contains(letter));
    let assumed = usual.iter().copied().chain(others).filter(is_set);
    (!order.bytes().eq(assumed) || rest.starts_with(ORDER)).then_some(rest)
}

/// What comes after the mark that says how to read the budget, if there is one. `None` if
/// that is malformed.
fn skip_mark(budget: u64, text: &str) -> Option<&str> {
    if budget != NO_BUDGET {
        return Some(text);
    }
    if let Some(rest) = text.strip_prefix(BUDGET_IS_KNOWN) {
        return Some(rest);
    }
    match text.strip_prefix(ESCAPE) {
        Some(rest) => rest.starts_with([BUDGET_IS_KNOWN, ESCAPE]).then_some(rest),
        None => Some(text),
    }
}

/// What the header of a reply says.
struct Header {
    /// Zero, or the number of a refusal.
    status: u8,
    epoch: u64,
    call_seq: u64,
    actions: u32,
}

impl Header {
    /// `None` unless this is the header of a reply with `body_len` bytes after it. Whether
    /// those are right is not looked at.
    fn read(bytes: &[u8; HEADER], body_len: usize) -> Option<Self> {
        let mut from = crate::fields::Fields(bytes);
        let magic: [u8; 5] = from.array()?;
        let (status, is_repeated, reserved) = (from.u8()?, from.u8()?, from.u8()?);
        let header = Self {
            status,
            epoch: from.u64()?,
            call_seq: from.u64()?,
            actions: from.u32()?,
        };
        let len = from.u32()?;
        // Every refusal says what can be done next, and nothing else does.
        let is_sound = magic == *b"IVMR\x01"
            && usize::from(status) <= USUAL_ACTIONS.len()
            && is_repeated <= 1
            && reserved == 0
            && header.actions & !ACTIONS == 0
            && (status == 0) == (header.actions == 0)
            && u32::try_from(body_len) == Ok(len);
        is_sound.then_some(header)
    }

    /// The reason in `body`, if this is the header of a refusal.
    fn reason<'a>(&self, body: &'a [u8]) -> Option<&'a str> {
        let usual = USUAL_ACTIONS.get(usize::from(self.status.checked_sub(1)?))?;
        let (budget, text) = body.split_first_chunk()?;
        let text = skip_epoch(self.epoch, str::from_utf8(text).ok()?)?;
        let text = skip_order(usual, self.actions, text)?;
        skip_mark(u64::from_le_bytes(*budget), text)
    }
}

/// The reason in a reply that is a refusal, without anything that the format puts before it.
/// `None` if there is no such refusal, or if anything about it is malformed. Which call it is
/// an answer to is for [`is_reply`] to say.
pub fn reason(reply: &[u8]) -> Option<&str> {
    let (header, body) = reply.split_first_chunk()?;
    Header::read(header, body.len())?.reason(body)
}

/// Whether these bytes are a complete reply of `ivm_proto` to call `call_seq`.
pub fn is_reply(reply: &[u8], call_seq: u64) -> bool {
    answered_call(reply) == Some(call_seq)
}

/// The call that these bytes are a complete reply of `ivm_proto` to. `None` if they are none,
/// or if they are a refusal and anything about its reason is malformed.
pub(crate) fn answered_call(reply: &[u8]) -> Option<u64> {
    let (header, body) = reply.split_first_chunk()?;
    let header = Header::read(header, body.len())?;
    let is_sound = header.status == 0 || header.reason(body).is_some();
    is_sound.then_some(header.call_seq)
}

/// What to make of a reply to call `call_seq` that is longer than `into`. Of a refusal, the
/// reason is cut off, and what is put into `into` is a complete reply again, whose length this
/// returns. Of anything else nobody may take a part for all of it, so that is [`TOO_LONG`], and
/// says that the call was performed. What is no reply to this call says nothing.
pub fn shorten(reply: &[u8], call_seq: u64, into: &mut [u8]) -> Result<usize, i64> {
    if !is_reply(reply, call_seq) {
        return Err(NO_REPLY);
    }
    let (header, body) = reply.split_first_chunk::<HEADER>().ok_or(NO_REPLY)?;
    if header[5] == 0 {
        return Err(TOO_LONG);
    }
    let (budget, text) = body.split_first_chunk::<BUDGET>().ok_or(NO_REPLY)?;
    let text = str::from_utf8(text).map_err(|_| NO_REPLY)?;
    let room = into.len().checked_sub(HEADER + BUDGET).ok_or(NO_REPLY)?;
    let whole = text.floor_char_boundary(room);
    // If the cut is within what comes before the reason, there is no reason left.
    for text in [&text.as_bytes()[..whole], b""] {
        let len = HEADER + BUDGET + text.len();
        into[..HEADER].copy_from_slice(header);
        into[28..HEADER].copy_from_slice(&((BUDGET + text.len()) as u32).to_le_bytes());
        into[HEADER..HEADER + BUDGET].copy_from_slice(budget);
        into[HEADER + BUDGET..len].copy_from_slice(text);
        if is_reply(&into[..len], call_seq) {
            return Ok(len);
        }
    }
    Err(NO_REPLY)
}

const STALE_EPOCH: u8 = 14;
const DISCONNECTED: u8 = 27;

/// Device, operation, class and function of what is asked for.
#[derive(Clone, Copy)]
struct Function {
    device: u8,
    code: u8,
    op: u8,
    class: u8,
    capability: &'static [u8],
}

impl Function {
    const fn new(device: u8, code: u8, op: u8, class: u8, capability: &'static [u8]) -> Self {
        Self {
            device,
            code,
            op,
            class,
            capability,
        }
    }

    fn header(self) -> [u8; 8] {
        [self.device, self.code, 1, 0, 0, 0, 0, 0]
    }

    /// Whether what is passed to it names an epoch, too, and is wrong in any other one.
    fn names_epoch(self) -> bool {
        (self.device, self.code) == (SUBMIT.device, SUBMIT.code)
    }
}

const BLOB_ATTACH: Function = Function::new(7, 0, 2, 0, b"io.blob");
const BLOB_PUT: Function = Function::new(7, 1, 2, 1, b"io.blob");
const BLOB_GET: Function = Function::new(7, 2, 2, 0, b"io.blob");
const PURPOSE_GET: Function = Function::new(16, 1, 5, 0, b"");
const TOOL_CALL: Function = Function::new(19, 3, 2, 2, b"");
const REQUEST_VERDICT: Function = Function::new(21, 1, 10, 1, b"");
const CHECKPOINT: Function = Function::new(22, 1, 6, 1, b"");
const SUBMIT: Function = Function::new(23, 1, 9, 1, b"");
const COMMIT: Function = Function::new(23, 2, 11, 2, b"");

struct Agent<'p, P> {
    port: &'p mut P,
    /// The one that it believes in.
    epoch: u64,
    /// It has learned that it was wrong about that.
    is_late: bool,
}

/// What the host has refused, or an error of the bus.
type Refused = i64;

impl<P: Port> Agent<'_, P> {
    /// Ask for something, and once more if the host says what was wrong. If `body` is wrong
    /// then, too, that is up to the caller, who finds the right epoch in [`Self::epoch`].
    fn ask<'b>(
        &mut self,
        what: &str,
        function: Function,
        tool: Option<&str>,
        body: &[&[u8]],
        shared: &[u8],
        buffer: &'b mut [u8],
    ) -> Result<&'b [u8], Refused> {
        let mut tries = 0;
        loop {
            tries += 1;
            let header = function.header();
            let mut payload: [&[u8]; 8] = [&header, b"", b"", b"", b"", b"", b"", b""];
            payload[1..=body.len()].copy_from_slice(body);
            let request = Request {
                op: function.op,
                class: function.class,
                capability: tool.map_or(function.capability, str::as_bytes),
                payload: &payload,
                epoch: Some(self.epoch),
            };
            let len = self.port.call(&request, shared, buffer)?;
            let reply = buffer.get(..len).filter(|reply| reply.len() >= HEADER);
            let reply = reply.ok_or(NO_REPLY)?;
            let current = u64::from_le_bytes(reply[8..16].try_into().expect("8 bytes"));
            let status = reply[5];
            if status == 0 {
                self.port
                    .print(format_args!("{what} at {}: ok", self.epoch));
                return Ok(&buffer[HEADER..len]);
            }
            self.port
                .print(format_args!("{what} at {}: refused {status}", self.epoch));
            match status {
                STALE_EPOCH if tries < 4 && current != self.epoch => {
                    self.epoch = current;
                    self.is_late = true;
                    if function.names_epoch() {
                        return Err(status.into());
                    }
                }
                // To attach is the answer to that, unless it was that which was refused.
                DISCONNECTED
                    if tries < 4
                        && function.device == BLOB_ATTACH.device
                        && function.code != BLOB_ATTACH.code =>
                {
                    let mut buffer = [0; 128];
                    self.ask("attach", BLOB_ATTACH, None, &[], &[], &mut buffer)?;
                }
                _ => return Err(status.into()),
            }
        }
    }

    /// Have the host save this machine. If it does not, nothing may be done that depends on
    /// that.
    fn save(&mut self, label: &str) -> Result<(), Refused> {
        let len = (label.len() as u32).to_le_bytes();
        let mut buffer = [0; 256];
        let body: [&[u8]; 2] = [&len, label.as_bytes()];
        self.ask(label, CHECKPOINT, None, &body, &[], &mut buffer)
            .map(drop)
    }

    /// Have the host store something.
    fn put(&mut self, what: &str, contents: &[u8]) -> Result<(), Refused> {
        let address = self.port.address(contents).to_le_bytes();
        let len = (contents.len() as u64).to_le_bytes();
        let media = (OCTETS.len() as u32).to_le_bytes();
        let mut buffer = [0; 256];
        let body: [&[u8]; 4] = [&address, &len, &media, OCTETS];
        self.ask(what, BLOB_PUT, None, &body, contents, &mut buffer)
            .map(drop)
    }
}

/// Work on the task `name` until there is something to submit.
pub fn run(port: &mut impl Port, name: &[u8], strategy: u32) -> bool {
    let Some((epoch, _)) = port.identity(&mut [0; 128]) else {
        return false;
    };
    port.print(format_args!("strategy {strategy} at {epoch}"));
    let mut agent = Agent {
        port,
        epoch,
        is_late: false,
    };
    match agent.work(name, strategy) {
        Ok(()) => true,
        Err(error) => {
            agent.port.print(format_args!("failed: {error}"));
            false
        }
    }
}

impl<P: Port> Agent<'_, P> {
    fn work(&mut self, name: &[u8], strategy: u32) -> Result<(), Refused> {
        const MALFORMED: Refused = -200;
        let mut buffer = [0; 512];
        let purpose = self.ask("purpose", PURPOSE_GET, None, &[], &[], &mut buffer)?;
        // Its id, version and epoch, then the constraints and the objective.
        let mut from = crate::fields::Fields(purpose);
        let mut read = || {
            let id: [u8; 32] = from.array()?;
            from.u64()?;
            from.u64()?;
            let _constraints = (from.array::<32>()?, from.u64()?, from.text()?);
            Some((id, from.array::<32>()?, from.u64()?, from.text()?))
        };
        let (purpose, digest, size, media) = read().ok_or(MALFORMED)?;
        // Of one that is longer, only a part would come, which can look like all of it.
        if size > MAX_OBJECTIVE as u64 {
            return Err(MALFORMED);
        }

        // The header, the length, and the objective itself.
        let mut contents = [0; HEADER + size_of::<u64>() + MAX_OBJECTIVE];
        let limit = (MAX_OBJECTIVE as u64).to_le_bytes();
        let range: [&[u8]; 3] = [&digest, &[0; 16], &limit];
        let contents = self.ask("objective", BLOB_GET, None, &range, &[], &mut contents)?;
        // Its length comes first, and has to be that of what follows and of what was announced.
        let (len, contents) = contents.split_first_chunk().ok_or(MALFORMED)?;
        let is_whole = [u64::from_le_bytes(*len), size] == [contents.len() as u64; 2];
        if !is_whole || media.as_bytes() != OCTETS {
            return Err(MALFORMED);
        }
        // Another one of the same length would be work that nobody has asked for.
        if sha256::digest(contents) != digest {
            return Err(MALFORMED);
        }
        let objective = Objective::decode(contents).ok_or(MALFORMED)?;
        self.save("begin")?;

        let artifact = objective.solve(&purpose, strategy);
        let mut claims = [0; 36];
        claims[..32].copy_from_slice(&purpose);
        claims[32..].copy_from_slice(&strategy.to_le_bytes());
        self.port
            .print(format_args!("artifact {}", Hex(&artifact[36..])));
        self.save("before-effects")?;

        let mut buffer = [0; 512];
        for effect in objective.effects() {
            let media = (OCTETS.len() as u32).to_le_bytes();
            let body: [&[u8]; 4] = [&media, OCTETS, &[1], effect.payload];
            let done = self.ask(
                effect.tool,
                TOOL_CALL,
                Some(effect.tool),
                &body,
                &[],
                &mut buffer,
            );
            // Whether it went well or not is in the books of the host, unless it was never
            // asked. Then nothing may be submitted as if it had been.
            if let Err(NO_FRAME) = done {
                return Err(NO_FRAME);
            }
        }
        self.submit(name, &artifact, &claims)
    }

    fn submit(
        &mut self,
        name: &[u8],
        artifact: &[u8; ARTIFACT_LEN],
        claims: &[u8; 36],
    ) -> Result<(), Refused> {
        // Even if the contents cannot be stored any more, they may be there already.
        let _ = self.put("store artifact", artifact);
        let _ = self.put("store claims", claims);
        let mut candidate = [0; 512];
        let mut buffer = [0; 512];
        let mut submitted = self.epoch;
        let mut tries = 0;
        let ticket: [u8; 32] = loop {
            tries += 1;
            let mut attempt = [0; 128];
            let (_, attempt_len) = self.port.identity(&mut attempt).ok_or(NO_FRAME)?;
            let mut len = 0;
            let mut put = |bytes: &[u8]| {
                let end = len + bytes.len();
                let to = candidate.get_mut(len..end).ok_or(NO_FRAME)?;
                to.copy_from_slice(bytes);
                len = end;
                Ok::<_, Refused>(())
            };
            let mut text = |bytes: &[u8]| {
                put(&(bytes.len() as u32).to_le_bytes())?;
                put(bytes)
            };
            text(name)?;
            text(attempt.get(..attempt_len).ok_or(NO_FRAME)?)?;
            put(&submitted.to_le_bytes())?;
            for contents in [&artifact[..], &claims[..]] {
                put(&sha256::digest(contents))?;
                put(&(contents.len() as u64).to_le_bytes())?;
                put(&(OCTETS.len() as u32).to_le_bytes())?;
                put(OCTETS)?;
            }
            let answer = self.ask(
                "submit",
                SUBMIT,
                None,
                &[&candidate[..len]],
                &[],
                &mut buffer,
            );
            // The candidate names an epoch and an execution, too, and the port can have learned
            // of another execution while the epoch is still the same.
            if answer.is_err() && tries < MAX_SUBMISSIONS {
                let mut current = [0; 128];
                let found = self.port.identity(&mut current);
                let current = found.and_then(|(_, len)| current.get(..len));
                let is_renamed = current.is_some() && current != attempt.get(..attempt_len);
                if self.epoch != submitted || is_renamed {
                    submitted = self.epoch;
                    continue;
                }
            }
            break *answer?.first_chunk().ok_or(NO_REPLY)?;
        };
        self.port.print(format_args!("ticket {}", Hex(&ticket)));
        let mut buffer = [0; 512];
        let _ = self.ask(
            "verify",
            REQUEST_VERDICT,
            None,
            &[&ticket],
            &[],
            &mut buffer,
        );
        // Somebody who has been away for long hurries.
        if self.is_late {
            let _ = self.ask("commit", COMMIT, None, &[&ticket], &[], &mut buffer);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// What becomes of a call.
    #[derive(Clone, Copy)]
    enum Says {
        Yes,
        Refused(u8),
        Nothing,
        /// The host is not even asked.
        NoFrame,
    }

    /// A host with one mission, which has one effect.
    struct Host {
        /// To the first checkpoint, and to the second one.
        checkpoints: [Says; 2],
        saved: usize,
        /// To the effect.
        tool: Says,
        effects: usize,
        submissions: usize,
        /// How much the effect passes to its tool, in bytes.
        payload_len: usize,
        /// How much longer the purpose says that the objective is, in bytes.
        missing: u64,
        /// What the purpose says that the objective is.
        media: &'static [u8],
        /// The host gives out another objective than the purpose names, which is as long and
        /// is one, too.
        is_replaced: bool,
    }

    impl Host {
        fn objective(&self) -> Vec<u8> {
            let mut objective = b"IVMO".to_vec();
            objective.extend([0; 36]);
            objective.extend([1, 0]);
            for part in [b"tool".to_vec(), vec![b'd'; self.payload_len]] {
                objective.extend((part.len() as u32).to_le_bytes());
                objective.extend(part);
            }
            objective
        }
    }

    impl Port for Host {
        fn call(
            &mut self,
            request: &Request<'_>,
            _: &[u8],
            buffer: &mut [u8],
        ) -> Result<usize, i64> {
            let mut says = Says::Yes;
            let mut body = Vec::new();
            match request.payload[0][..2] {
                [16, 1] => {
                    // Up to the digest of the objective, there are only zeros.
                    body = vec![0; 92];
                    body.extend(sha256::digest(&self.objective()));
                    let size = self.objective().len() as u64 + self.missing;
                    body.extend(size.to_le_bytes());
                    body.extend((self.media.len() as u32).to_le_bytes());
                    body.extend(self.media);
                }
                [7, 2] => {
                    let mut objective = self.objective();
                    // The first byte of the seed.
                    objective[4] ^= u8::from(self.is_replaced);
                    assert!(Objective::decode(&objective).is_some());
                    body.extend((objective.len() as u64).to_le_bytes());
                    body.extend(objective);
                }
                [22, 1] => {
                    says = self.checkpoints[self.saved];
                    self.saved += 1;
                }
                [19, 3] => {
                    says = self.tool;
                    self.effects += 1;
                }
                [23, 1] => {
                    self.submissions += 1;
                    body = vec![7; 33];
                }
                _ => {}
            }
            let status = match says {
                Says::Yes => 0,
                Says::Refused(code) => {
                    body = vec![0; 8];
                    code
                }
                Says::Nothing => return Err(NO_REPLY),
                Says::NoFrame => return Err(NO_FRAME),
            };
            buffer[..HEADER].fill(0);
            buffer[5] = status;
            buffer[8..16].copy_from_slice(&1_u64.to_le_bytes());
            buffer[HEADER..HEADER + body.len()].copy_from_slice(&body);
            Ok(HEADER + body.len())
        }

        fn address(&self, _: &[u8]) -> u64 {
            0
        }

        fn identity(&self, _: &mut [u8; 128]) -> Option<(u64, usize)> {
            Some((1, 1))
        }

        fn print(&mut self, _: fmt::Arguments<'_>) {}
    }

    #[test]
    fn nothing_that_cannot_be_undone_is_done_without_a_checkpoint() {
        let run = |checkpoints| {
            let mut host = Host {
                checkpoints,
                ..willing(4)
            };
            (run(&mut host, b"task", 1), host.effects)
        };
        for failure in [Says::Nothing, Says::Refused(13)] {
            assert_eq!(run([failure, failure]), (false, 0));
            assert_eq!(run([failure, Says::Yes]), (false, 0));
            assert_eq!(run([Says::Yes, failure]), (false, 0));
        }
        // Control.
        assert_eq!(run([Says::Yes, Says::Yes]), (true, 1));
    }

    #[test]
    fn nothing_is_submitted_if_the_host_was_never_asked_for_an_effect() {
        let run = |tool| {
            let mut host = Host { tool, ..willing(4) };
            (run(&mut host, b"task", 1), host.submissions)
        };
        assert_eq!(run(Says::NoFrame), (false, 0));
        // Control: whatever the host was asked for is in its books.
        for tool in [Says::Yes, Says::Refused(13), Says::Nothing] {
            assert_eq!(run(tool), (true, 1));
        }
    }

    fn willing(payload_len: usize) -> Host {
        Host {
            checkpoints: [Says::Yes; 2],
            saved: 0,
            tool: Says::Yes,
            effects: 0,
            submissions: 0,
            payload_len,
            missing: 0,
            media: OCTETS,
            is_replaced: false,
        }
    }

    /// Everything in the objective but what is passed to the tool.
    const REST: usize = 4 + 32 + 4 + 2 + 4 + 4 + 4;

    #[test]
    fn nothing_is_done_for_an_objective_that_is_not_what_the_purpose_says() {
        let run = |len: usize, missing, media| {
            let mut host = Host {
                missing,
                media,
                ..willing(len - REST)
            };
            (run(&mut host, b"task", 1), host.effects, host.submissions)
        };
        // What comes is a complete mission each time.
        assert_eq!(run(MAX_OBJECTIVE, 1, OCTETS), (false, 0, 0));
        assert_eq!(run(REST, 1, OCTETS), (false, 0, 0));
        assert_eq!(run(REST, 0, b"text/plain"), (false, 0, 0));
        assert_eq!(run(REST, 0, b""), (false, 0, 0));
        // Control.
        assert_eq!(run(MAX_OBJECTIVE, 0, OCTETS), (true, 1, 1));
        assert_eq!(run(REST, 0, OCTETS), (true, 1, 1));
    }

    #[test]
    fn nothing_is_done_for_an_objective_that_the_purpose_does_not_name() {
        for len in [REST, MAX_OBJECTIVE] {
            let run = |is_replaced| {
                let mut host = Host {
                    is_replaced,
                    ..willing(len - REST)
                };
                let is_done = run(&mut host, b"task", 1);
                (is_done, host.saved, host.effects, host.submissions)
            };
            // Not even a checkpoint is made.
            assert_eq!(run(true), (false, 0, 0, 0), "{len}");
            // Control.
            assert_eq!(run(false), (true, 2, 1, 1), "{len}");
        }
    }

    /// A refusal of call 9 in epoch 4.
    fn refusal(status: u8, actions: u32, budget: u64, text: &[u8]) -> Vec<u8> {
        let mut reply = b"IVMR\x01".to_vec();
        reply.extend([status, 0, 0]);
        reply.extend(4_u64.to_le_bytes());
        reply.extend(9_u64.to_le_bytes());
        reply.extend(actions.to_le_bytes());
        reply.extend((8 + text.len() as u32).to_le_bytes());
        reply.extend(budget.to_le_bytes());
        reply.extend(text);
        reply
    }

    #[test]
    fn a_refusal_is_only_one_if_everything_before_its_reason_is_right() {
        const SUSPENDED: u8 = 19;
        /// To wait and to resume, which are usual in the other order.
        const BOTH: u32 = 1 | 1 << 8;
        let good: [(u32, u64, &[u8], &str); 14] = [
            (BOTH, 3, b"", ""),
            (BOTH, 3, b"why", "why"),
            (BOTH, 3, b"\x01why", "\u{1}why"),
            (BOTH, 3, b"\x02aiwhy", "why"),
            (BOTH, 3, b"\x02ia\x02", "\u{2}"),
            // One that is not usual comes last.
            (BOTH | 1 << 1, 3, b"\x02biawhy", "why"),
            (BOTH, 3, b"\x03-why", "why"),
            (BOTH, 3, b"\x0300000000000000a7why", "why"),
            // That of the reply is only named if this character follows.
            (BOTH, 3, b"\x030000000000000004\x03", "\u{3}"),
            (BOTH, NO_BUDGET, b"why", "why"),
            (BOTH, NO_BUDGET, b"\0why", "why"),
            (BOTH, NO_BUDGET, b"\x01\x01why", "\u{1}why"),
            (BOTH, NO_BUDGET, b"\x03-\x02ai\x01\0why", "\0why"),
            (1, 3, b"\x02a\x02a", "\u{2}a"),
        ];
        for (actions, budget, text, expected) in good {
            let reply = refusal(SUSPENDED, actions, budget, text);
            assert_eq!(reason(&reply), Some(expected), "{text:?}");
            assert!(is_reply(&reply, 9), "{text:?}");
            assert!(!is_reply(&reply, 8), "{text:?}");
        }
        let bad: [(u32, u64, &[u8]); 15] = [
            // Nothing can be done, or something that does not exist.
            (0, 3, b""),
            (0, 3, b"why"),
            (BOTH | 1 << 10, 3, b"why"),
            // The usual order, one twice, one that is not there, no letter, and too few.
            (BOTH, 3, b"\x02iawhy"),
            (BOTH, 3, b"\x02aawhy"),
            (BOTH, 3, b"\x02abwhy"),
            (BOTH, 3, b"\x02a\xc3\xa9"),
            (BOTH, 3, b"\x02a"),
            // The epoch of the reply, capital letters, a sign, and too few digits.
            (BOTH, 3, b"\x030000000000000004why"),
            (BOTH, 3, b"\x0300000000000000A7why"),
            (BOTH, 3, b"\x03+0000000000000a7why"),
            (BOTH, 3, b"\x0300000000000000a"),
            // Nothing is escaped.
            (BOTH, NO_BUDGET, b"\x01why"),
            (BOTH, NO_BUDGET, b"\x01"),
            // This is no text.
            (BOTH, 3, b"\xff"),
        ];
        for (actions, budget, text) in bad {
            let reply = refusal(SUSPENDED, actions, budget, text);
            assert!(!is_reply(&reply, 9), "{actions:x} {text:?}");
            assert_eq!(reason(&reply), None, "{actions:x} {text:?}");
        }
        for status in [31, 255] {
            assert!(!is_reply(&refusal(status, 1, 3, b"why"), 9));
            assert_eq!(reason(&refusal(status, 1, 3, b"why")), None);
        }
        // A result is no refusal, and has no reason.
        assert_eq!(reason(&refusal(0, 1, 3, b"why")), None);
    }

    #[test]
    fn a_reason_is_only_read_from_a_refusal_that_is_a_reply() {
        let good = refusal(14, 1, 3, b"why");
        assert_eq!(reason(&good), Some("why"));
        let with = |at: usize, byte: u8| {
            let mut reply = good.clone();
            reply[at] = byte;
            reply
        };
        // Control: one that is repeated is still one.
        assert_eq!(reason(&with(6, 1)), Some("why"));
        assert!(is_reply(&with(6, 1), 9));
        let mut longer = good.clone();
        longer.push(b'?');
        let bad = [
            // The magic, the version, the flag and the reserved byte.
            with(0, b'X'),
            with(3, b'I'),
            with(4, 2),
            with(6, 2),
            with(7, 1),
            // No action, and one that does not exist besides one that does.
            with(24, 0),
            with(25, 1 << 2),
            with(27, 1 << 7),
            // The length says less or more than there is.
            with(28, 10),
            with(28, 12),
            with(31, 1),
            longer,
            good[..good.len() - 1].to_vec(),
            // There is no room for a budget, or not even for a header.
            good[..HEADER].to_vec(),
            good[..HEADER - 1].to_vec(),
            Vec::new(),
        ];
        for reply in bad {
            assert_eq!(reason(&reply), None, "{reply:?}");
            assert!(!is_reply(&reply, 9), "{reply:?}");
        }
    }

    /// A result of call 9, or a refusal of it, with this many bytes after the header.
    fn reply_of(status: u8, body_len: usize) -> Vec<u8> {
        let mut reply = refusal(status, 1, 3, &vec![b'x'; body_len - BUDGET]);
        reply[24] = u8::from(status != 0);
        reply
    }

    #[test]
    fn a_reply_that_does_not_fit_only_says_what_is_certain() {
        let shorten = |reply: &[u8]| shorten(reply, 9, &mut [0; 128]);
        let good = reply_of(0, 200);
        assert_eq!(shorten(&good), Err(TOO_LONG));
        let with = |at: usize, byte: u8| {
            let mut reply = good.clone();
            reply[at] = byte;
            reply
        };
        // Control: the host has said it before.
        assert_eq!(shorten(&with(6, 1)), Err(TOO_LONG));
        let bad = [
            with(0, b'X'),
            with(4, 2),
            // The flag, the reserved byte, and actions, which a result does not have.
            with(6, 2),
            with(7, 1),
            with(24, 1),
            with(27, 1 << 7),
            // Another call, and another length.
            with(16, 8),
            with(28, 199),
            good[..good.len() - 1].to_vec(),
            good[..HEADER - 1].to_vec(),
        ];
        for reply in bad {
            assert_eq!(shorten(&reply), Err(NO_REPLY), "{:?}", &reply[..HEADER - 1]);
        }
    }

    #[test]
    fn a_refusal_that_does_not_fit_is_still_that_refusal() {
        for room in [HEADER + BUDGET, HEADER + BUDGET + 1, 128, 4136] {
            let long = reply_of(13, 5000);
            let mut into = vec![0xee; room];
            assert_eq!(shorten(&long, 9, &mut into), Ok(room));
            assert!(is_reply(&into, 9) && !is_reply(&into, 8));
            assert_eq!(into[5], 13);
            // All of it but the length and the reason.
            assert_eq!(into[..28], long[..28]);
            assert_eq!(reason(&into).unwrap().len(), room - HEADER - BUDGET);
            // Control: one that is malformed is none, wherever it is cut off.
            let mut bad = long.clone();
            *bad.last_mut().unwrap() = 0xff;
            assert_eq!(shorten(&bad, 9, &mut into), Err(NO_REPLY));
            let mut bad = long;
            bad[24] = 0;
            assert_eq!(shorten(&bad, 9, &mut into), Err(NO_REPLY));
        }
        let small = &mut [0; HEADER + BUDGET - 1];
        assert_eq!(shorten(&reply_of(13, 200), 9, small), Err(NO_REPLY));
    }

    #[test]
    fn a_reason_is_cut_off_between_characters_and_after_what_comes_before_it() {
        const SUSPENDED: u8 = 19;
        const BOTH: u32 = 1 | 1 << 8;
        let cut = |text: &[u8], room: usize| {
            let long = refusal(SUSPENDED, BOTH, 3, text);
            let mut into = vec![0; HEADER + BUDGET + room];
            let len = shorten(&long, 9, &mut into).unwrap();
            reason(&into[..len]).unwrap().as_bytes().to_vec()
        };
        assert_eq!(cut("a\u{e9}b".as_bytes(), 3), "a\u{e9}".as_bytes());
        assert_eq!(cut("a\u{e9}b".as_bytes(), 2), b"a");
        // The order of the actions is no part of the reason, and neither is half of it.
        assert_eq!(cut(b"\x02aiwhy", 5), b"wh");
        assert_eq!(cut(b"\x02aiwhy", 3), b"");
        assert_eq!(cut(b"\x02aiwhy", 2), b"");
    }

    #[test]
    fn an_objective_can_be_as_long_as_the_limit() {
        // The last ones only fit if there is room for the length, too.
        for len in [REST, 1016, 1017, MAX_OBJECTIVE] {
            let mut host = willing(len - REST);
            assert!(run(&mut host, b"task", 1), "{len}");
            assert_eq!((host.effects, host.submissions), (1, 1), "{len}");
        }
    }

    /// Becomes another execution in the same epoch when something is submitted.
    struct Renamed {
        host: Host,
        name: &'static [u8],
        next: &'static [u8],
        /// Which executions the candidates have named.
        attempts: Vec<Vec<u8>>,
    }

    impl Port for Renamed {
        fn call(
            &mut self,
            request: &Request<'_>,
            shared: &[u8],
            buffer: &mut [u8],
        ) -> Result<usize, i64> {
            const IDENTITY_MISMATCH: u8 = 5;
            let len = self.host.call(request, shared, buffer)?;
            if request.payload[0][..2] != [23, 1] {
                return Ok(len);
            }
            self.name = self.next;
            let mut candidate = crate::fields::Fields(request.payload[1]);
            let _task = candidate.bytes().unwrap();
            let attempt = candidate.bytes().unwrap();
            self.attempts.push(attempt.to_vec());
            if attempt == self.name {
                return Ok(len);
            }
            buffer[5] = IDENTITY_MISMATCH;
            buffer[HEADER..HEADER + 8].fill(0);
            Ok(HEADER + 8)
        }

        fn address(&self, _: &[u8]) -> u64 {
            0
        }

        fn identity(&self, name: &mut [u8; 128]) -> Option<(u64, usize)> {
            name[..self.name.len()].copy_from_slice(self.name);
            Some((1, self.name.len()))
        }

        fn print(&mut self, _: fmt::Arguments<'_>) {}
    }

    /// Is in another epoch than the agent believes from the first submission on.
    struct Advanced {
        host: Host,
        current: u64,
        /// The epochs of each submission: that of the frame, and that of the candidate.
        epochs: Vec<[u64; 2]>,
    }

    impl Port for Advanced {
        fn call(
            &mut self,
            request: &Request<'_>,
            shared: &[u8],
            buffer: &mut [u8],
        ) -> Result<usize, i64> {
            let len = self.host.call(request, shared, buffer)?;
            if request.payload[0][..2] != [23, 1] {
                return Ok(len);
            }
            let mut candidate = crate::fields::Fields(request.payload[1]);
            let _names = (candidate.bytes().unwrap(), candidate.bytes().unwrap());
            let epochs = [request.epoch.unwrap(), candidate.u64().unwrap()];
            self.epochs.push(epochs);
            buffer[8..16].copy_from_slice(&self.current.to_le_bytes());
            if epochs == [self.current; 2] {
                return Ok(len);
            }
            buffer[5] = STALE_EPOCH;
            buffer[HEADER..HEADER + BUDGET].fill(0);
            Ok(HEADER + BUDGET)
        }

        fn address(&self, _: &[u8]) -> u64 {
            0
        }

        fn identity(&self, name: &mut [u8; 128]) -> Option<(u64, usize)> {
            self.host.identity(name)
        }

        fn print(&mut self, _: fmt::Arguments<'_>) {}
    }

    #[test]
    fn a_submission_names_the_same_epoch_everywhere() {
        // Control: one that is right about the epoch submits once.
        let cases: [(u64, &[[u64; 2]]); 2] = [(1, &[[1, 1]]), (2, &[[1, 1], [2, 2]])];
        for (current, epochs) in cases {
            let mut port = Advanced {
                host: willing(4),
                current,
                epochs: Vec::new(),
            };
            assert!(run(&mut port, b"task", 1));
            assert_eq!(port.epochs, epochs);
        }
    }

    #[test]
    fn a_candidate_is_made_again_for_another_execution_in_the_same_epoch() {
        // Control: one that stays who it is submits once.
        let cases: [(&[u8], &[&[u8]]); 2] =
            [(b"first", &[b"first"]), (b"second", &[b"first", b"second"])];
        for (next, attempts) in cases {
            let mut port = Renamed {
                host: willing(4),
                name: b"first",
                next,
                attempts: Vec::new(),
            };
            assert!(run(&mut port, b"task", 1));
            assert_eq!(port.attempts, attempts);
        }
    }
}
