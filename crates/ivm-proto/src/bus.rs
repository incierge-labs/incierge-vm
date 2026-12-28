// SPDX-License-Identifier: Apache-2.0
//! What guests ask of virtual devices.
//!
//! All devices share one port and one format. A request is an [`IntentFrame`], whose
//! payload starts with 8 bytes that say which function of which [`Device`] is meant:
//!
//! | Offset | Size | Field                                 |
//! |-------:|-----:|---------------------------------------|
//! |      0 |    1 | [`Device`]                            |
//! |      1 |    1 | function                              |
//! |      2 |    2 | [`VERSION`] of the device functions   |
//! |      4 |    4 | zero                                  |
//! |      8 |      | arguments of the function             |
//!
//! The reply has a header of the same size as that of the request:
//!
//! | Offset | Size | Field                                             |
//! |-------:|-----:|---------------------------------------------------|
//! |      0 |    4 | [`REPLY_MAGIC`]                                   |
//! |      4 |    1 | [`VERSION`](crate::intent::VERSION) of the frames |
//! |      5 |    1 | zero, or the [`RefusalCode`]                      |
//! |      6 |    1 | 1 if this is the reply to an earlier, equal frame |
//! |      7 |    1 | zero                                              |
//! |      8 |    8 | current epoch                                     |
//! |     16 |    8 | number of the call                                |
//! |     24 |    4 | what can be done next, see [`NextAction::bits`]   |
//! |     28 |    4 | length of the body                                |
//! |     32 |      | result, or the refusal                            |
//!
//! A refusal is the budget that remains, in 8 bytes, and the reason in UTF-8. The actions are
//! in the order that is usual for the [`RefusalCode`], with those that are not usual for it
//! at the end by their bits. If they are in another, then the reason comes after U+0002 and
//! one letter for each action, in their order: `a` for that of the lowest bit, and so on.
//!
//! The task that a refusal is about is in the epoch of the header. If it is in another, then
//! U+0003 and that epoch in 16 hexadecimal digits come before all of the text, or U+0003 and
//! `-` if the refusal names none.
//!
//! Large contents are not in frames, but in the blob store, see [`Device::Blob`].

use crate::blob::MAX_MEDIA_TYPE;
use crate::identity::Epoch;
use crate::intent::{EffectClass, HEADER_LEN, IntentFrame, IntentOp, InvalidFrame, MAX_PAYLOAD};
use crate::refusal::{ActionableRefusal, NextAction, RefusalCode};
use crate::types::{CapabilityId, ExecutionId};
use crate::wire::{Reader, Writer};

/// Of the device functions. A host refuses all others.
pub const VERSION: u16 = 1;
pub const REPLY_MAGIC: [u8; 4] = *b"IVMR";
/// Of the part of the payload that is the same for all functions.
pub const CALL_HEADER_LEN: usize = 8;
/// The most data that one call can carry in either direction.
pub const MAX_DATA: usize = 64 << 10;

/// The devices. Their numbers are part of the wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Device {
    // Input and output.
    Disk = 1,
    Network = 2,
    Console = 3,
    Clock = 4,
    Rng = 5,
    Ipc = 6,
    Blob = 7,
    /// How a management machine has the host do something about other machines.
    Control = 8,
    // Governance.
    Purpose = 16,
    State = 17,
    Budget = 18,
    Capability = 19,
    Evidence = 20,
    Verification = 21,
    Checkpoint = 22,
    DoneGate = 23,
}

impl Device {
    pub const ALL: [Self; 16] = [
        Self::Disk,
        Self::Network,
        Self::Console,
        Self::Clock,
        Self::Rng,
        Self::Ipc,
        Self::Blob,
        Self::Control,
        Self::Purpose,
        Self::State,
        Self::Budget,
        Self::Capability,
        Self::Evidence,
        Self::Verification,
        Self::Checkpoint,
        Self::DoneGate,
    ];

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|&d| d as u8 == code)
    }

    /// The capability that frames for this device name when they invoke something.
    /// Those for [`Device::Capability`] name the tool instead.
    pub fn name(self) -> &'static str {
        match self {
            Self::Disk => "io.disk",
            Self::Network => "io.network",
            Self::Console => "io.console",
            Self::Clock => "io.clock",
            Self::Rng => "io.rng",
            Self::Ipc => "io.ipc",
            Self::Blob => "io.blob",
            Self::Control => "io.control",
            Self::Purpose => "gov.purpose",
            Self::State => "gov.state",
            Self::Budget => "gov.budget",
            Self::Capability => "gov.capability",
            Self::Evidence => "gov.evidence",
            Self::Verification => "gov.verification",
            Self::Checkpoint => "gov.checkpoint",
            Self::DoneGate => "gov.done_gate",
        }
    }

    /// Whether it is one of the 8 governance devices.
    pub fn is_governance(self) -> bool {
        self as u8 >= Self::Purpose as u8
    }
}

macro_rules! functions {
    ($($(#[$doc:meta])* $name:ident = ($device:ident, $code:literal, $op:ident, $class:ident);)*) => {
        /// The functions of all devices. Each is asked for with one operation and at
        /// least one class of effect.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Function {
            $($(#[$doc])* $name,)*
        }

        impl Function {
            pub const ALL: &[Self] = &[$(Self::$name,)*];

            fn spec(self) -> (Device, u8, IntentOp, EffectClass) {
                match self {
                    $(Self::$name => {
                        (Device::$device, $code, IntentOp::$op, EffectClass::$class)
                    })*
                }
            }
        }
    };
}

functions! {
    /// Say hello to a device of input and output, which none answers otherwise. Takes the
    /// number of the device in the header, and returns the numbers of its functions.
    Attach = (Disk, 0, Invoke, Read);

    /// `{sector: u64, count: u32}`, returns `count` sectors.
    DiskRead = (Disk, 1, Invoke, Read);
    /// `{sector: u64, data}`, a multiple of the sector size.
    DiskWrite = (Disk, 2, Invoke, Idempotent);
    /// Returns once everything written before is on the disk of the host.
    DiskFlush = (Disk, 3, Invoke, Idempotent);
    /// Returns `{sectors: u64, sector_size: u32, read_only: u8}`.
    DiskInfo = (Disk, 4, Invoke, Read);

    /// `{destination: text}`, returns `{connection: u32}`. Each call opens another
    /// connection and is charged for, and nobody can take it back.
    NetworkConnect = (Network, 1, Invoke, Irreversible);
    /// `{connection: u32, media_type: text, inline: u8, data | blob}`.
    NetworkSend = (Network, 2, Invoke, Irreversible);
    /// `{connection: u32, max: u32}`, returns what has arrived. Nothing at the end.
    NetworkReceive = (Network, 3, Invoke, Read);
    /// `{connection: u32}`.
    NetworkClose = (Network, 4, Invoke, Idempotent);

    /// The data to print. Returns `{accepted: u32}`.
    ConsoleWrite = (Console, 1, Invoke, Idempotent);
    /// `{max: u32}`, returns what was typed.
    ConsoleRead = (Console, 2, Invoke, Read);

    /// Returns `{unix_ns: u64, monotonic_ns: u64}`.
    ClockNow = (Clock, 1, Invoke, Read);

    /// `{len: u32}`, returns as many random bytes of the host.
    RngFill = (Rng, 1, Invoke, Read);

    /// The message, for a process of the host.
    IpcSend = (Ipc, 1, Invoke, Idempotent);
    /// Returns `{is_message: u8, message}`.
    IpcReceive = (Ipc, 2, Invoke, Read);

    /// `{address: u64, len: u64, media_type: text}`: store the contents of these pages.
    /// Returns the reference.
    BlobPut = (Blob, 1, Invoke, Idempotent);
    /// `{sha256, offset: u64, zero: u64, len: u64}` returns `{len: u64, data}`
    /// through the borrowed reply only. Nonzero legacy addresses are refused.
    BlobGet = (Blob, 2, Invoke, Read);

    /// `{wait_ms: u32}`: what there is to decide, see `ivm_supervisor::control`. Waits
    /// for something to turn up at most that long.
    ControlNext = (Control, 1, Observe, Read);
    /// `{task: text, epoch: u64, strategy: u32, cost_cap: u64}`: start a worker. The host
    /// makes its grant, from that of the task.
    ControlLaunch = (Control, 2, Invoke, Idempotent);
    /// `{task: text, epoch: u64, ticket}`: have a verifier look at a candidate.
    ControlJudge = (Control, 3, Verify, Idempotent);
    /// `{task: text, epoch: u64, ticket}`: make a verified candidate final. Returns the id
    /// of the receipt.
    ControlCommit = (Control, 4, Commit, Irreversible);
    /// `{task: text, epoch: u64, reason: u8}`: leave the task to a human.
    ControlHold = (Control, 5, Suspend, Idempotent);
    /// `{task: text, epoch: u64}`: find out about effects whose outcome is unknown. Returns
    /// `{performed: u32, not_performed: u32, unknown: u32}`.
    ControlReconcile = (Control, 6, Reconcile, Idempotent);

    /// Returns `{purpose_id, version: u64, epoch: u64, constraints: blob, objective: blob}`.
    PurposeGet = (Purpose, 1, Observe, Read);
    /// Returns `{epoch: u64, revision: u64, head, stopped: u8, accepted: u8 [, artifact]}`.
    StateGet = (State, 1, Observe, Read);
    /// Returns `{cap: u64, spent: u64, reserved: u64, available: u64, exp_unix: u64}`.
    BudgetGet = (Budget, 1, Observe, Read);
    /// Returns `{count: u16, {name: text, class: u8, cost: u64}…}`.
    CapabilityList = (Capability, 1, Discover, Read);
    /// `{name: text}`: whether a call would be permitted now. Charges nothing.
    CapabilityCheck = (Capability, 2, Authorize, Read);
    /// `{media_type: text, inline: u8, data | blob}`, returns `{len: u64, data}`, where `data`
    /// is the start of what the tool returns, and `len` the length of all of it. The frame
    /// names the tool as its capability.
    CapabilityCall = (Capability, 3, Invoke, Idempotent);
    /// `{blob, note: text}`, returns `{seq: u64}`.
    EvidencePut = (Evidence, 1, Submit, Idempotent);
    /// `{ticket}`: have a candidate judged.
    VerificationRequest = (Verification, 1, Verify, Idempotent);
    /// `{ticket}`, returns `{verdict: u8, reason: text}`.
    VerificationStatus = (Verification, 2, Observe, Read);
    /// `{label: text}`: save the machine as it is after this call. Returns `{seq: u64}`.
    CheckpointRequest = (Checkpoint, 1, Suspend, Idempotent);
    /// `{task: text, attempt: text, epoch: u64, artifact: blob, claims: blob}`, returns
    /// `{ticket, is_duplicate: u8}`.
    DoneGateSubmit = (DoneGate, 1, Submit, Idempotent);
    /// `{ticket}`: make a verified candidate final. Returns the id of the receipt.
    DoneGateCommit = (DoneGate, 2, Commit, Irreversible);
    /// A [`Finding`], from a verifier.
    DoneGateVerdict = (DoneGate, 3, Verify, Idempotent);
}

impl Function {
    pub fn device(self) -> Device {
        self.spec().0
    }

    /// Its number on the wire, which is unique for its device.
    pub fn code(self) -> u8 {
        self.spec().1
    }

    pub fn op(self) -> IntentOp {
        self.spec().2
    }

    /// The least that a frame has to admit.
    pub fn class(self) -> EffectClass {
        self.spec().3
    }

    pub fn of(device: Device, code: u8) -> Option<Self> {
        if code == Self::Attach.code() {
            return (!device.is_governance()).then_some(Self::Attach);
        }
        let mut all = Self::ALL.iter().copied();
        all.find(|f| f.device() == device && f.code() == code)
    }
}

/// A frame, taken apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call<'a> {
    pub device: Device,
    pub function: Function,
    pub body: &'a [u8],
}

/// Instead of the number of a function that the device does not have. No device has one with
/// this number, so whoever gets it refuses it, and does not take it for another function.
const NO_FUNCTION: u8 = u8::MAX;

/// The payload of a frame that calls `function`, which has to be one of `device`: any other
/// is refused by [`Call::of`].
pub fn payload(device: Device, function: Function, body: &[u8]) -> Vec<u8> {
    let is_own = Function::of(device, function.code()) == Some(function);
    let code = if is_own { function.code() } else { NO_FUNCTION };
    let header = Writer::new().u8(device as u8).u8(code);
    header.u16(VERSION).u32(0).raw(body).finish()
}

/// A complete frame. `tool` is only for [`Function::CapabilityCall`].
///
/// It admits the least effect that the call can have, which for any tool is
/// [`EffectClass::Idempotent`]. Whoever calls a tool that is irreversible has to say so in the
/// frame, as nothing here knows which ones are.
pub fn frame(
    (execution_id, epoch_id): (ExecutionId, Epoch),
    call_seq: u64,
    device: Device,
    function: Function,
    tool: Option<CapabilityId>,
    body: &[u8],
) -> IntentFrame {
    let own_name = || CapabilityId::new(device.name()).expect("names of devices are valid");
    IntentFrame {
        epoch_id,
        execution_id,
        call_seq,
        capability_id: function
            .op()
            .needs_capability()
            .then(|| tool.unwrap_or_else(own_name)),
        reversibility: function.class(),
        intent_op: function.op(),
        payload_bytes: payload(device, function, body),
    }
}

impl<'a> Call<'a> {
    /// Find out what a frame asks for. That says nothing about whether it may.
    pub fn of(frame: &'a IntentFrame) -> Result<Self, InvalidFrame> {
        frame.check()?;
        let mut from = Reader::new(&frame.payload_bytes);
        let (device, function) = (from.u8()?, from.u8()?);
        if from.u16()? != VERSION {
            return Err(InvalidFrame("the version of the device is not supported"));
        }
        if from.u32()? != 0 {
            return Err(InvalidFrame("the reserved bytes are not zero"));
        }
        let device = Device::from_code(device).ok_or(InvalidFrame("there is no such device"))?;
        let function =
            Function::of(device, function).ok_or(InvalidFrame("there is no such function"))?;
        if frame.intent_op != function.op() {
            return Err(InvalidFrame("the function belongs to another operation"));
        }
        if frame.reversibility < function.class() {
            return Err(InvalidFrame::UNDERSTATED);
        }
        // Who invokes something says what, and it must be the same in both places.
        let named = frame.capability_id.as_ref().map(CapabilityId::as_str);
        if function != Function::CapabilityCall && named.is_some_and(|name| name != device.name()) {
            return Err(InvalidFrame("the capability is that of another device"));
        }
        let body = from.rest();
        if data_of(function, body).len() > MAX_DATA {
            return Err(InvalidFrame("there is too much data for one call"));
        }
        Ok(Self {
            device,
            function,
            body,
        })
    }
}

/// The part of `body` that [`MAX_DATA`] is about: what comes after the arguments that precede
/// the data. It is all of the body if those are malformed, which the device refuses.
fn data_of(function: Function, body: &[u8]) -> &[u8] {
    let mut from = Reader::new(body);
    let arguments = match function {
        Function::DiskWrite => from.u64().map(drop),
        Function::NetworkSend => from.u32().and_then(|_| skip_type(&mut from)),
        Function::CapabilityCall => skip_type(&mut from),
        _ => Ok(()),
    };
    arguments.map_or(body, |()| from.rest())
}

/// Skip `{media_type: text, inline: u8}`.
fn skip_type(from: &mut Reader<'_>) -> Result<(), InvalidFrame> {
    from.text(MAX_MEDIA_TYPE)?;
    from.flag().map(drop)
}

/// What a device answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub epoch: Epoch,
    pub call_seq: u64,
    /// The call was answered before, and nothing was done again.
    pub is_repeated: bool,
    pub result: Result<Vec<u8>, ActionableRefusal>,
}

/// Instead of a budget that is not known. If it is known to be just this, then
/// [`BUDGET_IS_KNOWN`] comes before the reason.
const NO_BUDGET: u64 = u64::MAX;
const BUDGET_IS_KNOWN: char = '\0';
/// Comes before a reason that starts with one of these two characters itself.
const ESCAPE: char = '\u{1}';
/// Comes before the order of the actions, if that is not the usual one or if what follows
/// starts with this character itself.
const ORDER: char = '\u{2}';
/// Comes before the epoch of the task, if that is not the one of the reply or if what follows
/// starts with this character itself.
const EPOCH: char = '\u{3}';
/// Instead of an epoch, if the refusal names none.
const NO_EPOCH: char = '-';
const EPOCH_DIGITS: usize = 16;

/// What precedes `text` for the epoch `of_task` to be decoded from a reply of epoch `of_reply`.
fn encode_epoch(of_task: Option<Epoch>, of_reply: Epoch, text: &str) -> String {
    match of_task {
        Some(epoch) if epoch == of_reply && !text.starts_with(EPOCH) => String::new(),
        Some(epoch) => format!("{EPOCH}{:0EPOCH_DIGITS$x}", epoch.0),
        None => format!("{EPOCH}{NO_EPOCH}"),
    }
}

/// The epoch of the task, and what comes after it.
fn decode_epoch(of_reply: Epoch, text: &str) -> Result<(Option<Epoch>, &str), InvalidFrame> {
    let Some(rest) = text.strip_prefix(EPOCH) else {
        return Ok((Some(of_reply), text));
    };
    if let Some(rest) = rest.strip_prefix(NO_EPOCH) {
        return Ok((None, rest));
    }
    let invalid = InvalidFrame("this is no epoch of a task");
    let (digits, rest) = rest.split_at_checked(EPOCH_DIGITS).ok_or(invalid.clone())?;
    // There is one form for each number, so neither a sign nor capital letters.
    if !digits
        .bytes()
        .all(|d| matches!(d, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid);
    }
    let epoch = Epoch(u64::from_str_radix(digits, 16).map_err(|_| invalid)?);
    if epoch == of_reply && !rest.starts_with(EPOCH) {
        return Err(InvalidFrame("the epoch of the task is that of the reply"));
    }
    Ok((Some(epoch), rest))
}

/// These actions in the order that is assumed if a reply does not say another.
fn usual_order(code: RefusalCode, actions: u32) -> Vec<NextAction> {
    let is_set = |a: &NextAction| actions & NextAction::bits(&[*a]) != 0;
    let usual = code.next_actions().iter().copied().filter(is_set);
    let mut order: Vec<_> = usual.collect();
    for action in NextAction::from_bits(actions) {
        if !order.contains(&action) {
            order.push(action);
        }
    }
    order
}

fn letter(action: NextAction) -> char {
    char::from(b'a' + NextAction::bits(&[action]).trailing_zeros() as u8)
}

/// What precedes `text` for `actions` to be decoded in their order. Repeated ones count once.
fn encode_order(code: RefusalCode, actions: &[NextAction], text: &str) -> String {
    let mut order = Vec::new();
    for &action in actions {
        if !order.contains(&action) {
            order.push(action);
        }
    }
    if order == usual_order(code, NextAction::bits(&order)) && !text.starts_with(ORDER) {
        return String::new();
    }
    let letters = order.into_iter().map(letter);
    std::iter::once(ORDER).chain(letters).collect()
}

/// The actions in their order, and what comes after it.
fn decode_order(
    code: RefusalCode,
    actions: u32,
    text: &str,
) -> Result<(Vec<NextAction>, &str), InvalidFrame> {
    let usual = usual_order(code, actions);
    let Some(mut rest) = text.strip_prefix(ORDER) else {
        return Ok((usual, text));
    };
    let mut order = Vec::new();
    while order.len() < usual.len() {
        let mut left = usual.iter().copied().filter(|a| !order.contains(a));
        let next = left.find_map(|a| Some((a, rest.strip_prefix(letter(a))?)));
        let (action, after) = next.ok_or(InvalidFrame("this is no order of the actions"))?;
        order.push(action);
        rest = after;
    }
    if order == usual && !rest.starts_with(ORDER) {
        return Err(InvalidFrame("the order of the actions is the usual one"));
    }
    Ok((order, rest))
}

fn encode_refusal(refusal: &ActionableRefusal, of_reply: Epoch) -> (u8, u32, Vec<u8>) {
    let reason = &refusal.failed_invariant;
    let mark = match refusal.remaining_budget_micro_usd {
        Some(NO_BUDGET) => Some(BUDGET_IS_KNOWN),
        None if reason.starts_with([BUDGET_IS_KNOWN, ESCAPE]) => Some(ESCAPE),
        _ => None,
    };
    let mark = mark.map(String::from).unwrap_or_default();
    let code = refusal.refusal_code;
    let actions = match &refusal.allowed_next_actions[..] {
        [] => code.next_actions(),
        actions => actions,
    };
    let start = if mark.is_empty() { reason } else { &mark };
    let order = encode_order(code, actions, start);
    let start = if order.is_empty() { start } else { &order };
    let epoch = encode_epoch(refusal.current_epoch, of_reply, start);
    let space = MAX_PAYLOAD - size_of::<u64>() - epoch.len() - order.len() - mark.len();
    let mut end = reason.len().min(space);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    let body = Writer::new()
        .u64(refusal.remaining_budget_micro_usd.unwrap_or(NO_BUDGET))
        .raw(epoch.as_bytes())
        .raw(order.as_bytes())
        .raw(mark.as_bytes())
        .raw(&reason.as_bytes()[..end])
        .finish();
    (code.code(), NextAction::bits(actions), body)
}

impl Reply {
    /// What [`Self::decode`] accepts, always. A reason that is longer than the format permits
    /// is cut off. Instead of such a result there is a refusal, so whoever performs a call has
    /// to see to it that its result fits into [`MAX_PAYLOAD`].
    pub fn encode(&self) -> Vec<u8> {
        let refused;
        let (status, actions, body) = match &self.result {
            Ok(body) if body.len() <= MAX_PAYLOAD => (0, 0, body),
            result => {
                let too_long = || {
                    let reason = "the result is longer than a reply can be";
                    ActionableRefusal::new(RefusalCode::ResourceLimit, reason).at(self.epoch)
                };
                refused = match result {
                    Ok(_) => encode_refusal(&too_long(), self.epoch),
                    Err(refusal) => encode_refusal(refusal, self.epoch),
                };
                (refused.0, refused.1, &refused.2)
            }
        };
        Writer::new()
            .raw(&REPLY_MAGIC)
            .u8(crate::intent::VERSION)
            .u8(status)
            .u8(self.is_repeated.into())
            .u8(0)
            .u64(self.epoch.0)
            .u64(self.call_seq)
            .u32(actions)
            .bytes(body)
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        if from.array()? != REPLY_MAGIC || from.u8()? != crate::intent::VERSION {
            return Err(InvalidFrame("this is no reply"));
        }
        let (status, is_repeated, zero) = (from.u8()?, from.flag()?, from.u8()?);
        let (epoch, call_seq, actions) = (Epoch(from.u64()?), from.u64()?, from.u32()?);
        let body = from.bytes(MAX_PAYLOAD)?;
        from.finish()?;
        if zero != 0 {
            return Err(InvalidFrame("the reserved byte is not zero"));
        }
        // Every refusal says what can be done next, and nothing else does.
        if (status == 0) != (actions == 0)
            || NextAction::bits(&NextAction::from_bits(actions)) != actions
        {
            return Err(InvalidFrame("invalid reply actions"));
        }
        let result = if status == 0 {
            Ok(body.to_vec())
        } else {
            let code =
                RefusalCode::from_code(status).ok_or(InvalidFrame("there is no such refusal"))?;
            let mut from = Reader::new(body);
            let budget = from.u64()?;
            let text =
                str::from_utf8(from.rest()).map_err(|_| InvalidFrame("a text is not UTF-8"))?;
            let (current_epoch, text) = decode_epoch(epoch, text)?;
            let (allowed_next_actions, mut reason) = decode_order(code, actions, text)?;
            let mut is_known = budget != NO_BUDGET;
            if !is_known {
                if let Some(rest) = reason.strip_prefix(BUDGET_IS_KNOWN) {
                    (is_known, reason) = (true, rest);
                } else if let Some(rest) = reason.strip_prefix(ESCAPE) {
                    if !rest.starts_with([BUDGET_IS_KNOWN, ESCAPE]) {
                        return Err(InvalidFrame("nothing is escaped"));
                    }
                    reason = rest;
                }
            }
            Err(ActionableRefusal {
                refusal_code: code,
                current_epoch,
                remaining_budget_micro_usd: is_known.then_some(budget),
                failed_invariant: reason.into(),
                allowed_next_actions,
            })
        };
        Ok(Self {
            epoch,
            call_seq,
            is_repeated,
            result,
        })
    }
}

const _: () = assert!(HEADER_LEN == 32, "replies have a header of the same size");

/// What a verifier has found out about one case, as it reports it to the Done Gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    /// The random number of the case, so that no other finding can be passed off as this.
    pub nonce: [u8; 16],
    pub artifact: crate::Sha256Digest,
    pub oracle: crate::Sha256Digest,
    /// Whether the observations have the right form.
    pub structure: crate::Verdict,
    /// Whether they are right.
    pub domain: crate::Verdict,
    /// The first rule that did not hold, or zero.
    pub rule: u32,
    /// The observation that it did not hold for.
    pub observation: u32,
}

impl Finding {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
            .raw(&self.nonce)
            .digest(&self.artifact)
            .digest(&self.oracle)
            .u8(self.structure.code())
            .u8(self.domain.code())
            .u16(0)
            .u32(self.rule)
            .u32(self.observation)
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        let verdict = |from: &mut Reader| {
            crate::Verdict::from_code(from.u8()?).ok_or(InvalidFrame("there is no such verdict"))
        };
        let (nonce, artifact, oracle) = (from.array()?, from.digest()?, from.digest()?);
        let (structure, domain) = (verdict(&mut from)?, verdict(&mut from)?);
        if from.u16()? != 0 {
            return Err(InvalidFrame("the reserved bytes are not zero"));
        }
        let (rule, observation) = (from.u32()?, from.u32()?);
        from.finish()?;
        let finding = Self {
            nonce,
            artifact,
            oracle,
            structure,
            domain,
            rule,
            observation,
        };
        if finding.contradicts_itself() {
            return Err(InvalidFrame(
                "a rule did not hold, and all is said to be right",
            ));
        }
        Ok(finding)
    }

    fn contradicts_itself(&self) -> bool {
        let passes = self.structure.and(self.domain) == crate::Verdict::Pass;
        passes && (self.rule, self.observation) != (0, 0)
    }

    /// Of both layers. A finding that names a rule that did not hold is never a pass.
    pub fn verdict(&self) -> crate::Verdict {
        if self.contradicts_itself() {
            return crate::Verdict::Unmeasurable;
        }
        self.structure.and(self.domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Sha256Digest, Verdict};

    fn call(device: Device, function: Function) -> IntentFrame {
        let id = (ExecutionId::new("exec-1").unwrap(), Epoch(2));
        frame(id, 7, device, function, None, b"\0body\xff")
    }

    #[test]
    fn every_function_has_a_number_of_its_own_and_survives_the_wire() {
        let mut numbers = std::collections::BTreeSet::new();
        for &function in Function::ALL {
            let device = function.device();
            assert!(numbers.insert((device, function.code())), "{function:?}");
            let sent = call(device, function);
            let received = IntentFrame::decode(&sent.encode().unwrap()).unwrap();
            let expected = Call {
                device,
                function,
                body: b"\0body\xff",
            };
            assert_eq!(Call::of(&received), Ok(expected));
        }
        let governance = Device::ALL.iter().filter(|d| d.is_governance());
        assert_eq!(governance.count(), 8);
        for device in Device::ALL {
            assert_eq!(Device::from_code(device as u8), Some(device));
            // All devices of input and output can be attached to, and no others.
            let attach = Function::of(device, 0);
            assert_eq!(attach.is_some(), !device.is_governance(), "{device:?}");
            assert!(Function::ALL.iter().any(|f| f.device() == device));
        }
    }

    #[test]
    fn frames_that_contradict_themselves_are_refused() {
        let good = call(Device::Disk, Function::DiskRead);
        assert!(Call::of(&good).is_ok());
        type Edit = (&'static str, fn(&mut IntentFrame));
        let edits: [Edit; 10] = [
            ("device", |f| f.payload_bytes[0] = 99),
            ("function", |f| f.payload_bytes[1] = 99),
            ("version", |f| f.payload_bytes[2] = 2),
            ("version", |f| f.payload_bytes[3] = 1),
            ("reserved", |f| f.payload_bytes[4] = 1),
            ("short", |f| f.payload_bytes.truncate(7)),
            ("operation", |f| f.intent_op = IntentOp::Delegate),
            ("capability", |f| {
                f.capability_id = Some(CapabilityId::new("io.network").unwrap());
            }),
            ("no capability", |f| f.capability_id = None),
            ("long", |f| f.payload_bytes.resize(MAX_PAYLOAD + 1, 0)),
        ];
        for (what, edit) in edits {
            let mut bad = good.clone();
            edit(&mut bad);
            assert!(Call::of(&bad).is_err(), "{what}");
        }
    }

    #[test]
    fn a_call_carries_no_more_data_than_is_documented() {
        let id = (ExecutionId::new("exec-1").unwrap(), Epoch(2));
        let typed = |to: Writer| to.text("text/plain").u8(1).finish();
        // What precedes the data does not count.
        for (function, arguments) in [
            (Function::ConsoleWrite, Vec::new()),
            (Function::IpcSend, Vec::new()),
            (Function::DiskWrite, Writer::new().u64(3).finish()),
            (Function::NetworkSend, typed(Writer::new().u32(1))),
            (Function::CapabilityCall, typed(Writer::new())),
        ] {
            for (len, fits) in [(MAX_DATA, true), (MAX_DATA + 1, false)] {
                let body = [&arguments[..], &vec![7; len]].concat();
                let sent = frame(id.clone(), 7, function.device(), function, None, &body);
                let received = IntentFrame::decode(&sent.encode().unwrap()).unwrap();
                let called = Call::of(&received).map(|c| c.body);
                let too_much = InvalidFrame("there is too much data for one call");
                let expected = if fits { Ok(&body[..]) } else { Err(too_much) };
                assert!(called == expected, "{function:?} with {len}");
            }
        }
    }

    #[test]
    fn a_frame_that_understates_its_effect_is_no_call() {
        use EffectClass::{Idempotent, Irreversible, Read};
        for &function in Function::ALL {
            for class in [Read, Idempotent, Irreversible] {
                let mut sent = call(function.device(), function);
                sent.reversibility = class;
                let received = IntentFrame::decode(&sent.encode().unwrap()).unwrap();
                let called = Call::of(&received).map(|c| c.function);
                // To overstate it is fine.
                let expected = if class < function.class() {
                    Err(InvalidFrame::UNDERSTATED)
                } else {
                    Ok(function)
                };
                assert_eq!(called, expected, "{function:?} as {class:?}");
            }
        }
        let code = |e: InvalidFrame| ActionableRefusal::from(e).refusal_code;
        assert_eq!(
            code(InvalidFrame::UNDERSTATED),
            RefusalCode::EffectUnderstated
        );
        assert_eq!(code(InvalidFrame("other")), RefusalCode::InvalidRequest);
    }

    #[test]
    fn a_connection_is_irreversible_and_a_new_frame_for_a_tool_is_not_a_read() {
        let mut connect = call(Device::Network, Function::NetworkConnect);
        assert_eq!(connect.reversibility, EffectClass::Irreversible);
        assert!(Call::of(&connect).is_ok());
        connect.reversibility = EffectClass::Idempotent;
        assert_eq!(Call::of(&connect), Err(InvalidFrame::UNDERSTATED));

        let id = (ExecutionId::new("exec-1").unwrap(), Epoch(2));
        let tool = CapabilityId::new("echo").unwrap();
        let function = Function::CapabilityCall;
        let body = Writer::new().text("text/plain").u8(1).raw(b"hi").finish();
        let named = Some(tool.clone());
        let mut sent = frame(id, 7, function.device(), function, named, &body);
        assert_eq!(function.class(), EffectClass::Idempotent);
        assert_eq!(sent.reversibility, EffectClass::Idempotent);
        assert_eq!(sent.capability_id, Some(tool));
        assert!(Call::of(&sent).is_ok());
        sent.reversibility = EffectClass::Read;
        let received = IntentFrame::decode(&sent.encode().unwrap()).unwrap();
        assert_eq!(Call::of(&received), Err(InvalidFrame::UNDERSTATED));
        sent.reversibility = EffectClass::Irreversible;
        let received = IntentFrame::decode(&sent.encode().unwrap()).unwrap();
        assert_eq!(Call::of(&received).unwrap().function, function);
        // Control: what only reads still says so.
        let read = call(Device::Capability, Function::CapabilityList);
        assert_eq!(read.reversibility, EffectClass::Read);
    }

    #[test]
    fn the_order_of_the_next_actions_survives_the_wire() {
        use NextAction::{AskHuman, Observe, Resume, Wait};
        let encode = |refusal: &ActionableRefusal| {
            let reply = Reply {
                epoch: Epoch(4),
                call_seq: 9,
                is_repeated: false,
                result: Err(refusal.clone()),
            };
            reply.encode()
        };
        let received = |bytes: &[u8]| Reply::decode(bytes).unwrap().result.unwrap_err();
        for number in 1..=u8::MAX {
            let Some(code) = RefusalCode::from_code(number) else {
                continue;
            };
            let sent = ActionableRefusal::new(code, "why").at(Epoch(4));
            let bytes = encode(&sent);
            // The usual order takes no space.
            assert_eq!(bytes[HEADER_LEN + 8..], *b"why");
            assert_eq!(received(&bytes), sent);
        }

        let mut sent = ActionableRefusal::new(RefusalCode::Suspended, "").at(Epoch(4));
        assert_eq!(sent.allowed_next_actions, [Resume, Wait]);
        let orders: [&[NextAction]; 5] = [
            &[Resume, Wait],
            &[Wait, Resume],
            &[Wait],
            &[AskHuman, Observe],
            &[Observe, Resume, AskHuman, Wait],
        ];
        for actions in orders {
            for budget in [None, Some(3), Some(u64::MAX)] {
                for reason in ["", "why", "\0", "\u{1}", "\u{2}", "\u{2}ia", "\u{1}\u{2}"] {
                    sent.allowed_next_actions = actions.to_vec();
                    sent.remaining_budget_micro_usd = budget;
                    sent.failed_invariant = reason.into();
                    let bytes = encode(&sent);
                    assert_eq!(received(&bytes), sent);
                    assert_eq!(encode(&received(&bytes)), bytes);
                }
            }
        }
        sent.allowed_next_actions = vec![Wait, Resume, Wait];
        sent.failed_invariant = "why".into();
        sent.remaining_budget_micro_usd = None;
        let good = encode(&sent);
        assert_eq!(good[HEADER_LEN + 8..], *b"\x02aiwhy");
        assert_eq!(received(&good).allowed_next_actions, [Wait, Resume]);
        // The usual order, one action twice, and one that is not there.
        for bad in [b"ia", b"aa", b"ab"] {
            let mut bytes = good.clone();
            bytes[HEADER_LEN + 9..][..2].copy_from_slice(bad);
            assert!(Reply::decode(&bytes).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_epoch_of_the_task_survives_the_wire() {
        let encode = |refusal: &ActionableRefusal| {
            let reply = Reply {
                epoch: Epoch(4),
                call_seq: 9,
                is_repeated: false,
                result: Err(refusal.clone()),
            };
            reply.encode()
        };
        let mut sent = ActionableRefusal::new(RefusalCode::Suspended, "why");
        let usual = sent.allowed_next_actions.clone();
        let reversed: Vec<_> = usual.iter().rev().copied().collect();
        assert_ne!(reversed, usual);
        let reasons = ["", "why", "-", "\0", "\u{1}", "\u{2}", "\u{3}", "\u{3}-"];
        for epoch in [None, Some(0), Some(4), Some(7), Some(u64::MAX)] {
            for actions in [&usual, &reversed] {
                for budget in [None, Some(3), Some(u64::MAX)] {
                    for reason in reasons {
                        sent.current_epoch = epoch.map(Epoch);
                        sent.allowed_next_actions = actions.clone();
                        sent.remaining_budget_micro_usd = budget;
                        sent.failed_invariant = reason.into();
                        let bytes = encode(&sent);
                        let received = Reply::decode(&bytes).unwrap();
                        assert_eq!(received.epoch, Epoch(4));
                        assert_eq!(received.encode(), bytes);
                        assert_eq!(received.result, Err(sent.clone()));
                    }
                }
            }
        }

        let sent = ActionableRefusal::new(RefusalCode::StaleEpoch, "why");
        // That of the reply takes no space.
        assert_eq!(
            encode(&sent.clone().at(Epoch(4)))[HEADER_LEN + 8..],
            *b"why"
        );
        assert_eq!(encode(&sent)[HEADER_LEN + 8..], *b"\x03-why");
        let good = encode(&sent.clone().at(Epoch(0xa7)));
        assert_eq!(good[HEADER_LEN + 8..], *b"\x0300000000000000a7why");
        // That of the reply, capital letters, a sign, and what is no number.
        for bad in [
            b"0000000000000004",
            b"00000000000000A7",
            b"+0000000000000a7",
            b"00000000000000g7",
        ] {
            let mut bytes = good.clone();
            bytes[HEADER_LEN + 9..][..EPOCH_DIGITS].copy_from_slice(bad);
            assert!(Reply::decode(&bytes).is_err(), "{bad:?}");
        }
        let mut short = good[..HEADER_LEN + 9 + EPOCH_DIGITS - 1].to_vec();
        let len = (short.len() - HEADER_LEN) as u32;
        short[28..32].copy_from_slice(&len.to_le_bytes());
        assert!(Reply::decode(&short).is_err());

        // The longest reason is cut off, and the epoch is not.
        let long = ActionableRefusal::new(RefusalCode::StaleEpoch, "x".repeat(MAX_PAYLOAD));
        let received = Reply::decode(&encode(&long.at(Epoch(7)))).unwrap();
        assert_eq!(received.result.unwrap_err().current_epoch, Some(Epoch(7)));
    }

    #[test]
    fn a_function_of_another_device_is_never_taken_for_one_of_this() {
        for device in Device::ALL {
            for &function in Function::ALL {
                let is_attach = function == Function::Attach && !device.is_governance();
                let frame = call(device, function);
                let called = Call::of(&frame).map(|c| (c.device, c.function));
                if function.device() == device || is_attach {
                    assert_eq!(called, Ok((device, function)));
                } else {
                    assert!(called.is_err(), "{device:?} {function:?}: {called:?}");
                }
            }
        }
    }

    #[test]
    fn whatever_is_encoded_can_be_decoded() {
        let sent = |result| {
            let reply = Reply {
                epoch: Epoch(4),
                call_seq: 9,
                is_repeated: false,
                result,
            };
            Reply::decode(&reply.encode()).unwrap().result
        };
        let longest = vec![7; MAX_PAYLOAD];
        assert_eq!(sent(Ok(longest.clone())), Ok(longest));
        let refused = sent(Ok(vec![7; MAX_PAYLOAD + 1])).unwrap_err();
        assert_eq!(refused.refusal_code, RefusalCode::ResourceLimit);

        let refusal = |budget, reason: &str| ActionableRefusal {
            remaining_budget_micro_usd: budget,
            ..ActionableRefusal::new(RefusalCode::BudgetExceeded, reason).at(Epoch(4))
        };
        for budget in [None, Some(0), Some(u64::MAX - 1), Some(u64::MAX)] {
            for reason in ["", "why", "\0", "\0why", "\u{1}", "\u{1}\0", "\u{1}why"] {
                let got = sent(Err(refusal(budget, reason))).unwrap_err();
                let got = (got.remaining_budget_micro_usd, got.failed_invariant);
                assert_eq!(got, (budget, reason.to_string()));
            }
            // Cut off between two characters. What is far from there is ASCII, which Miri
            // checks in a small part of the time.
            let long = "x".repeat(MAX_PAYLOAD - 16) + &"é".repeat(MAX_PAYLOAD);
            let got = sent(Err(refusal(budget, &long))).unwrap_err();
            assert_eq!(got.remaining_budget_micro_usd, budget);
            let len = got.failed_invariant.len();
            assert!(long.starts_with(&got.failed_invariant) && len > MAX_PAYLOAD - 12);
        }

        // Without an action nobody knows what to do.
        let mut silent = refusal(None, "why");
        silent.allowed_next_actions.clear();
        assert!(
            !sent(Err(silent))
                .unwrap_err()
                .allowed_next_actions
                .is_empty()
        );
        let reply = Reply {
            epoch: Epoch(4),
            call_seq: 9,
            is_repeated: false,
            result: Err(refusal(None, "why")),
        };
        let mut bytes = reply.encode();
        bytes[24..28].fill(0);
        assert!(Reply::decode(&bytes).is_err());
        let mut bytes = reply.encode();
        bytes[HEADER_LEN + 8] = 1;
        assert!(Reply::decode(&bytes).is_err(), "nothing is escaped");
    }

    #[test]
    fn replies_and_findings_survive_the_wire() {
        let refusal = ActionableRefusal {
            remaining_budget_micro_usd: Some(5),
            ..ActionableRefusal::new(RefusalCode::BudgetExceeded, "too much").at(Epoch(4))
        };
        for result in [Ok(b"\xff\0".to_vec()), Ok(Vec::new()), Err(refusal)] {
            let reply = Reply {
                epoch: Epoch(4),
                call_seq: 9,
                is_repeated: result.is_ok(),
                result,
            };
            let bytes = reply.encode();
            assert_eq!(Reply::decode(&bytes).unwrap(), reply);
            for len in 0..bytes.len() {
                assert!(Reply::decode(&bytes[..len]).is_err());
            }
        }
        for code in 1..=u8::MAX {
            let known = RefusalCode::from_code(code);
            assert!(known.is_none_or(|c| c.code() == code), "{code}");
        }
        assert_eq!(RefusalCode::from_code(0), None);

        let finding = Finding {
            nonce: [7; 16],
            artifact: Sha256Digest::of(b"a"),
            oracle: Sha256Digest::of(b"o"),
            structure: Verdict::Pass,
            domain: Verdict::Fail,
            rule: 3,
            observation: 1,
        };
        assert_eq!(Finding::decode(&finding.encode()), Ok(finding));
        assert_eq!(finding.verdict(), Verdict::Fail);
        assert!(Finding::decode(&finding.encode()[1..]).is_err());

        let contradiction = Finding {
            domain: Verdict::Pass,
            ..finding
        };
        assert_eq!(contradiction.verdict(), Verdict::Unmeasurable);
        assert!(Finding::decode(&contradiction.encode()).is_err());
        let pass = Finding {
            rule: 0,
            observation: 0,
            ..contradiction
        };
        assert_eq!(Finding::decode(&pass.encode()), Ok(pass));
        assert_eq!(pass.verdict(), Verdict::Pass);
    }
}
