// SPDX-License-Identifier: Apache-2.0
//! The port that all devices of [`ivm_proto::bus`] share.
//!
//! The guest executes `HVC #`[`HVC_IMM`] with [`CALL`] in `X0` and in `X1` the guest
//! physical address of a descriptor in RAM: four 64-bit words, the address and length of
//! an [`IntentFrame`], and those of a buffer for the [`Reply`]. `X0` returns the length
//! of the reply. If that is longer than the buffer, nothing is written and the same frame
//! returns it again. A negative number means that there is no reply at all.
//!
//! The device copies the frame once, while the guest is stopped, and looks at nothing but
//! the copy. Then, in this order:
//!
//! 1. the machine has to have calls left, see [`Quota`], also for the reply, and the log room;
//! 2. the frame has to be one, of a version and a function that exist;
//! 3. the [role](VmRole) of the machine has to have the function;
//! 4. the frame has to name the execution that the machine is on, and that has to work for
//!    the task of the Done Gate;
//! 5. nobody must have stopped the task, and the epoch has to be the current one. Only
//!    observing is possible all the same, as that is what the refusal advises. The Done
//!    Gate checks this itself, since it keeps a record of it;
//! 6. the number has to be higher than the last one. If it is the last one, and so is the
//!    frame, the last reply is returned, with the epoch that it was given in, and nothing
//!    is done;
//! 7. the frame must not understate the effect;
//! 8. a device of input and output has to be attached: since the start of this
//!    [generation](crate::generation), and since the host has disconnected it last.
//!
//! What has an effect, and whatever is refused, is logged as a [`BusEvent`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ivm_proto::blob::MAX_MEDIA_TYPE;
use ivm_proto::bus::{Call, Device, Function, Reply};
use ivm_proto::intent::{HEADER_LEN, InvalidFrame, MAX_PAYLOAD};
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{
    ActionableRefusal, EffectClass, Epoch, ExecutionIdentity, IntentFrame, IntentOp, RefusalCode,
    Sha256Digest, TapEventKind,
};

use crate::gate::{DoneGate, State};
use crate::topology::{TopologyViolation, VmRole};
use crate::{GuestMemoryMut, VirtioTap, VirtioWag};

/// Exclusive bus DMA page, mapped separately from kernel and heap.
pub const REPLY_PAGE: u64 = 0x4800_8000;
/// The immediate of the `HVC` instruction that reaches the bus.
pub const HVC_IMM: u16 = 0xb05;
/// The only function there is.
pub const CALL: u64 = 1;

/// Error: there is no such function.
pub const NOT_SUPPORTED: u64 = -1i64 as u64;
/// Error: the descriptor, the frame or the buffer is too long, not in RAM, or, for the
/// buffer, not in RAM the guest can write to.
pub const INVALID: u64 = -2i64 as u64;
/// Error: the host has to drain the log first.
pub const LOG_FULL: u64 = -9i64 as u64;

/// Size of a descriptor, in bytes.
pub const DESCRIPTOR_LEN: usize = 32;
/// The longest frame: header, two ids and the payload.
pub const MAX_FRAME: u64 = (HEADER_LEN + 2 * 128 + MAX_PAYLOAD) as u64;

/// What has to be left of [`Quota::bytes`] for the reply before anything is done. That is
/// enough for the result of whatever has an effect, except for a tool, which is told how
/// much there is. The longest is a [`TypedBlobRef`](ivm_proto::TypedBlobRef): a digest, a size,
/// and the type after its length.
const REPLY_RESERVE: u64 = (HEADER_LEN + 32 + 8 + 4 + MAX_MEDIA_TYPE) as u64;
/// The longest result that fits behind the header into the page that a guest has for replies.
pub(crate) const MAX_GUEST_RESULT: usize = (16 << 10) - HEADER_LEN;
/// So much of a reason is given if there is no room for all of it, in bytes.
const SHORT_REASON: usize = 128;
/// How many events a call can add to the log: two for a tool, and one for the bus.
const LOG_RESERVE: usize = 3;

pub type Refusable<T> = Result<T, ActionableRefusal>;

pub(crate) fn refuse<T>(code: RefusalCode, why: impl Into<String>) -> Refusable<T> {
    Err(ActionableRefusal::new(code, why))
}

pub(crate) fn invalid<T>(why: &str) -> Refusable<T> {
    refuse(RefusalCode::InvalidRequest, why)
}

/// A call, copied out of guest RAM, and where its reply goes.
#[derive(Debug)]
pub struct Doorbell {
    pub frame: Vec<u8>,
    pub capacity: usize,
    buffer: u64,
}

impl Doorbell {
    /// Follow the descriptor in `args`, which are `X0` to `X7`. Fails with what to return
    /// to the guest.
    pub fn read(memory: &dyn GuestMemoryMut, args: &[u64; 8]) -> Result<Self, u64> {
        let [function, descriptor, ..] = *args;
        if function != CALL {
            return Err(NOT_SUPPORTED);
        }
        let mut bytes = [0; DESCRIPTOR_LEN];
        if !memory.read(descriptor, &mut bytes) {
            return Err(INVALID);
        }
        let mut words = [0; DESCRIPTOR_LEN / 8];
        for (word, bytes) in words.iter_mut().zip(bytes.as_chunks().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        let [address, len, buffer, capacity] = words;
        if len > MAX_FRAME {
            return Err(INVALID);
        }
        let mut frame = vec![0; len as usize];
        // The header at least, or the guest could not learn what has happened.
        if capacity < HEADER_LEN as u64
            || !memory.bus_reply(buffer, capacity as usize)
            || !memory.is_writable(buffer, capacity as usize)
            || (!frame.is_empty() && !memory.read(address, &mut frame))
        {
            return Err(INVALID);
        }
        Ok(Self {
            frame,
            capacity: capacity as usize,
            buffer,
        })
    }

    /// Put the reply there if it fits. Returns what the guest gets in `X0`.
    pub fn deliver(&self, memory: &dyn GuestMemoryMut, reply: &[u8]) -> u64 {
        if reply.len() <= self.capacity
            && (!memory.bus_reply(self.buffer, reply.len()) || !memory.write(self.buffer, reply))
        {
            return INVALID;
        }
        reply.len() as u64
    }
}

/// What a device gets to know about a call.
pub struct Context<'a> {
    pub memory: &'a dyn GuestMemoryMut,
    pub tap: &'a mut VirtioTap,
    pub wag: Option<&'a mut VirtioWag>,
    pub identity: &'a ExecutionIdentity,
    pub reply_space: usize,
    pub frame: &'a IntentFrame,
    /// The one that the reply is about: the current one when the call was accepted. A device
    /// that has looked at the state of the task itself puts the epoch here that it has seen.
    pub epoch: Epoch,
    /// When the guest has to be able to go on, or to be stopped, if there is a limit.
    pub deadline: Option<Instant>,
}

/// How long a device may wait that would wait for `limit` otherwise: no longer than until
/// `deadline`. `None` if that has passed.
pub(crate) fn time_until(deadline: Option<Instant>, limit: Duration) -> Option<Duration> {
    let left = deadline.map(|end| end.saturating_duration_since(Instant::now()));
    let time = left.map_or(limit, |left| left.min(limit));
    (!time.is_zero()).then_some(time)
}

/// A device. It is only asked for its own functions, after all checks of the bus.
pub trait BusDevice {
    fn device(&self) -> Device;

    fn call(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
    ) -> Refusable<Vec<u8>>;

    /// Devices that wait must also stop when the running guest is canceled.
    fn call_while(
        &mut self,
        function: Function,
        body: &[u8],
        context: &mut Context<'_>,
        _is_over: &dyn Fn() -> bool,
    ) -> Refusable<Vec<u8>> {
        self.call(function, body, context)
    }

    /// The machine is another one now. Forget whatever belonged to the last one.
    fn reset(&mut self) {}

    /// For a device that takes something from the host at any time: what ends its session
    /// when its [`Plug`] is put in again. It runs before [`Plug::reconnect`] returns, instead
    /// of [`Self::reset`] at the next call, so that what the host hands over after that stays.
    /// Calls of such a device must not use its plug.
    fn on_reconnect(&self) -> Option<Box<dyn FnMut() + Send>> {
        None
    }
}

/// What a machine may ask of the bus before the host has to agree to more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    pub calls: u64,
    /// Of frames and replies. Only refusals are still sent when there are none left.
    pub bytes: u64,
}

impl Default for Quota {
    fn default() -> Self {
        Self {
            calls: 1 << 20,
            bytes: 1 << 30,
        }
    }
}

/// Lets the host pull the plug of a device, also from another thread, and put it in
/// again. The guest then has to attach to it once more.
#[derive(Clone, Default)]
pub struct Plug {
    /// Odd while it is pulled.
    generation: Arc<AtomicU64>,
    /// See [`BusDevice::on_reconnect`]. This is locked during each call of the device, so
    /// that none of the last session can leave something behind for the next one.
    session: Option<Arc<Mutex<EndSession>>>,
}

type EndSession = Box<dyn FnMut() + Send>;

impl fmt::Debug for Plug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Plug").field(&self.generation).finish()
    }
}

impl Plug {
    fn of(device: &dyn BusDevice) -> Self {
        Self {
            generation: Arc::default(),
            session: device.on_reconnect().map(|end| Arc::new(Mutex::new(end))),
        }
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    fn lock_session(&self) -> Option<MutexGuard<'_, EndSession>> {
        let session = self.session.as_ref()?;
        Some(session.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn pull(&self) {
        self.generation.fetch_or(1, Ordering::SeqCst);
    }

    pub fn reconnect(&self) {
        let mut session = self.lock_session();
        let now = self.generation();
        if now & 1 == 1 {
            if let Some(end) = &mut session {
                (**end)();
            }
            // It only changes meanwhile if another thread does the same.
            let next = now.saturating_add(1);
            let (set, get) = (Ordering::SeqCst, Ordering::SeqCst);
            let _ = self.generation.compare_exchange(now, next, set, get);
        }
    }

    /// Another device is in the slot now. It may share its state with the one that this was
    /// for, so whoever still has this must not be able to end the session of that. A
    /// reconnect that has begun is over before this returns.
    fn retire(&self) {
        if let Some(mut end) = self.lock_session() {
            *end = Box::new(|| ());
        }
    }
}

struct Slot {
    device: Box<dyn BusDevice>,
    plug: Plug,
    attached: bool,
    generation: u64,
}

struct Last {
    device: Device,
    call_seq: u64,
    frame: Sha256Digest,
    /// The one that the result is about.
    epoch: Epoch,
    // Reserved before dispatch. An unwind leaves the outcome unknown.
    result: Option<Refusable<Vec<u8>>>,
}

/// Per-call limits must disappear even when a device unwinds.
struct Request<'a> {
    bytes: &'a [u8],
    capacity: usize,
    deadline: Option<Instant>,
    is_over: &'a dyn Fn() -> bool,
}

/// The devices of one machine.
pub struct Bus {
    role: VmRole,
    identity: ExecutionIdentity,
    gate: DoneGate,
    slots: BTreeMap<Device, Slot>,
    left: Quota,
    last: Option<Last>,
    /// The machine is on another execution, and the host has not said yet on which.
    is_superseded: bool,
}

/// Whoever still has a plug must not be able to end the session of another bus, whose device
/// may share its state with the one that was here.
impl Drop for Bus {
    fn drop(&mut self) {
        self.slots.values().for_each(|slot| slot.plug.retire());
    }
}

impl Bus {
    /// A bus without devices, for a machine that is on the execution `identity`. The epoch
    /// is that of `gate`.
    pub fn new(role: VmRole, identity: ExecutionIdentity, gate: DoneGate) -> Self {
        Self {
            role,
            identity,
            gate,
            slots: BTreeMap::new(),
            left: Quota::default(),
            last: None,
            is_superseded: false,
        }
    }

    pub fn role(&self) -> VmRole {
        self.role
    }

    pub fn identity(&self) -> &ExecutionIdentity {
        &self.identity
    }

    /// Add a device, or replace it. Fails if machines in this role must not have it. The
    /// plug of one that was replaced does nothing any more.
    pub fn insert(&mut self, device: impl BusDevice + 'static) -> Result<Plug, TopologyViolation> {
        let id = device.device();
        self.role.check_device(id)?;
        let plug = Plug::of(&device);
        let slot = Slot {
            device: Box::new(device),
            plug: plug.clone(),
            attached: false,
            generation: 0,
        };
        if let Some(replaced) = self.slots.insert(id, slot) {
            replaced.plug.retire();
        }
        self.expire(id);
        Ok(plug)
    }

    /// What the last call to `device` has returned is not true any more.
    fn expire(&mut self, device: Device) {
        let now = self.gate.state().epoch;
        if let Some(last) = &mut self.last
            && last.device == device
            && last.result.is_some()
        {
            last.epoch = now;
            last.result = Some(refuse(RefusalCode::Disconnected, "attachment expired"));
        }
    }

    pub fn plugs(&self) -> BTreeMap<Device, Plug> {
        self.slots
            .iter()
            .map(|(&id, slot)| (id, slot.plug.clone()))
            .collect()
    }

    pub fn devices(&self) -> BTreeSet<Device> {
        self.slots.keys().copied().collect()
    }

    /// The machine was copied, restored, or put on another execution. All devices have to
    /// be attached again, and numbers start anew.
    pub fn assume(&mut self, identity: ExecutionIdentity) {
        self.identity = identity;
        self.is_superseded = false;
        self.detach();
    }

    /// Forget the last reply, and have all devices forget their connections.
    fn detach(&mut self) {
        self.last = None;
        for slot in self.slots.values_mut() {
            slot.attached = false;
            // Whatever has happened to the plug before is dealt with by this. If it changes
            // from here on, that is noticed by the next call.
            slot.generation = slot.plug.generation();
            slot.device.reset();
        }
    }

    /// Install a supervisor-assigned successor and fence the old execution. If it is the
    /// same execution in the same epoch, nothing has been copied or put back: what it has
    /// done stays known, and is not done again. Fails, and changes nothing, if `identity`
    /// works for another task than the one of the gate.
    pub fn rebind(&mut self, identity: ExecutionIdentity) -> Result<(), crate::gate::GateError> {
        self.gate.fence(&identity.task, identity.epoch)?;
        let is_same = !self.is_superseded
            && identity.epoch == self.identity.epoch
            && identity.branch.execution() == self.identity.branch.execution();
        if is_same {
            self.identity = identity;
        } else {
            self.assume(identity);
        }
        Ok(())
    }

    /// The machine has lost the rights that its identity came with, for instance because
    /// another one has got them. It stays the same execution, but can neither commit nor
    /// act irreversibly until the host assigns it an identity again.
    pub fn revoke(&mut self) {
        self.identity.branch = self.identity.branch.stripped();
    }

    /// The machine is on another execution now, for instance because it was rewound, and nobody
    /// has told the bus which. Nothing that it asks for is done, by whatever name, until the
    /// host assigns it an identity. All of its connections are gone.
    pub fn supersede(&mut self) {
        if !self.is_superseded {
            self.is_superseded = true;
            self.revoke();
            self.detach();
        }
    }

    /// Whether the machine may have any effect now: it is on the execution that the host has
    /// assigned, for the task of the gate, in its current epoch, and nobody has stopped that.
    /// This is for ports next to the bus, whose calls it does not see.
    pub fn check_active(&self) -> Refusable<()> {
        self.check_execution()?;
        let state = self.gate.state();
        self.check_task(&state)?;
        state.check_running()?;
        state.check_epoch(self.identity.epoch)
    }

    fn check_execution(&self) -> Refusable<()> {
        if self.is_superseded {
            let why = "this machine is on another execution than the host has assigned";
            return refuse(RefusalCode::IdentityMismatch, why);
        }
        Ok(())
    }

    /// Epochs of different tasks have nothing to do with each other, even if they are equal.
    fn check_task(&self, state: &State) -> Refusable<()> {
        if self.identity.task != state.purpose.task {
            let why = "this machine works for another task";
            return refuse(RefusalCode::IdentityMismatch, why);
        }
        Ok(())
    }

    /// Let the machine use this much from now on.
    pub fn set_quota(&mut self, quota: Quota) {
        self.left = quota;
    }

    /// Serve `HVC #`[`HVC_IMM`]. `args` are `X0` to `X7`; the result is for `X0`.
    pub fn hypercall(
        &mut self,
        memory: &dyn GuestMemoryMut,
        tap: &mut VirtioTap,
        wag: Option<&mut VirtioWag>,
        args: &[u64; 8],
    ) -> u64 {
        self.hypercall_until(None, memory, tap, wag, args)
    }

    /// The same, for a run that has to be over at `deadline`. No device waits for longer.
    pub fn hypercall_until(
        &mut self,
        deadline: Option<Instant>,
        memory: &dyn GuestMemoryMut,
        tap: &mut VirtioTap,
        wag: Option<&mut VirtioWag>,
        args: &[u64; 8],
    ) -> u64 {
        self.hypercall_while(deadline, &|| false, memory, tap, wag, args)
    }

    /// Like [`Self::hypercall_until`], with a run that can end before its deadline.
    pub fn hypercall_while(
        &mut self,
        deadline: Option<Instant>,
        is_over: &dyn Fn() -> bool,
        memory: &dyn GuestMemoryMut,
        tap: &mut VirtioTap,
        wag: Option<&mut VirtioWag>,
        args: &[u64; 8],
    ) -> u64 {
        let doorbell = match Doorbell::read(memory, args) {
            Ok(doorbell) => doorbell,
            Err(code) => {
                tap.record(TapEventKind::Denied, BusEvent::default().encode());
                return code;
            }
        };
        let request = Request {
            bytes: &doorbell.frame,
            capacity: doorbell.capacity,
            deadline,
            is_over,
        };
        let reply = match self.answer_request(memory, tap, wag, request) {
            Ok(reply) => reply,
            Err(code) => return code,
        };
        doorbell.deliver(memory, &reply)
    }

    /// Answer a frame that a [`Doorbell`] has read, maybe in another process. The reply is
    /// complete, and may be longer than `capacity`; it must not be delivered then.
    pub fn answer(
        &mut self,
        memory: &dyn GuestMemoryMut,
        tap: &mut VirtioTap,
        wag: Option<&mut VirtioWag>,
        frame: &[u8],
        capacity: usize,
    ) -> Result<Vec<u8>, u64> {
        let request = Request {
            bytes: frame,
            capacity,
            deadline: None,
            is_over: &|| false,
        };
        self.answer_request(memory, tap, wag, request)
    }

    fn answer_request(
        &mut self,
        memory: &dyn GuestMemoryMut,
        tap: &mut VirtioTap,
        wag: Option<&mut VirtioWag>,
        request: Request<'_>,
    ) -> Result<Vec<u8>, u64> {
        if request.bytes.len() as u64 > MAX_FRAME || request.capacity < HEADER_LEN {
            tap.record(TapEventKind::Denied, BusEvent::default().encode());
            return Err(INVALID);
        }
        if tap.room() < LOG_RESERVE {
            tap.record(TapEventKind::Denied, BusEvent::default().encode());
            return Err(LOG_FULL);
        }
        Ok(self.serve_request(memory, tap, wag, request).encode())
    }

    /// Answer a frame. It may be anything. Without room in the log, it is refused.
    pub fn serve(
        &mut self,
        memory: &dyn GuestMemoryMut,
        tap: &mut VirtioTap,
        wag: Option<&mut VirtioWag>,
        bytes: &[u8],
    ) -> Reply {
        let request = Request {
            bytes,
            capacity: HEADER_LEN + MAX_PAYLOAD,
            deadline: None,
            is_over: &|| false,
        };
        self.serve_request(memory, tap, wag, request)
    }

    fn serve_request(
        &mut self,
        memory: &dyn GuestMemoryMut,
        tap: &mut VirtioTap,
        wag: Option<&mut VirtioWag>,
        request: Request<'_>,
    ) -> Reply {
        let digest = Sha256Digest::of(request.bytes);
        let mut event = BusEvent {
            request: digest,
            epoch: self.gate.state().epoch,
            ..BusEvent::default()
        };
        let mut repeated = None;
        let served = self.dispatch(memory, tap, wag, request, &mut event, &mut repeated);
        let is_repeated = repeated.is_some();
        let (epoch, result) = self.charge(served, event.epoch, repeated);
        event.reply = Sha256Digest::of(match &result {
            Ok(body) => body,
            Err(refusal) => refusal.failed_invariant.as_bytes(),
        });
        event.status = match &result {
            Ok(_) => 0,
            Err(refusal) => refusal.refusal_code.code(),
        };
        let kind = match result {
            Err(_) => Some(TapEventKind::Denied),
            Ok(_) if event.has_effect() && !is_repeated => Some(TapEventKind::Lifecycle),
            Ok(_) => None,
        };
        if let Some(kind) = kind {
            tap.record(kind, event.encode());
        }
        Reply {
            epoch,
            call_seq: event.call_seq,
            is_repeated,
            result,
        }
    }

    /// Charge for the reply, for all that is sent of it. If too few bytes are left for a
    /// result, it is not returned, but the same frame does so when the host has agreed to more.
    /// Returns the epoch that the reply is about as well: `repeated` if it was given before.
    fn charge(
        &mut self,
        served: Refusable<Vec<u8>>,
        now: Epoch,
        repeated: Option<Epoch>,
    ) -> (Epoch, Refusable<Vec<u8>>) {
        let left = self.left.bytes;
        // What was said before is about the epoch it was said in. That there is no quota left
        // to say it again is about this one.
        let (epoch, served) = match served {
            Ok(body) if (HEADER_LEN + body.len()) as u64 > left => {
                let refused = refuse(RefusalCode::ResourceLimit, "the bus is used too much");
                (now, refused)
            }
            served => (repeated.unwrap_or(now), served),
        };
        let served = served.map_err(|refusal| {
            let mut refusal = match refusal.current_epoch {
                Some(_) => refusal,
                None => refusal.at(epoch),
            };
            if refusal_len(&refusal, epoch) > left {
                let why = &mut refusal.failed_invariant;
                let mut ends = (0..=SHORT_REASON.min(why.len())).rev();
                let end = ends.find(|&at| why.is_char_boundary(at));
                why.truncate(end.unwrap_or(0));
            }
            refusal
        });
        let len = match &served {
            Ok(body) => (HEADER_LEN + body.len()) as u64,
            Err(refusal) => refusal_len(refusal, epoch),
        };
        self.left.bytes = left.saturating_sub(len);
        (epoch, served)
    }

    /// `event` gets the epoch that the result is about, and `repeated` that of the last reply if this is it.
    fn dispatch(
        &mut self,
        memory: &dyn GuestMemoryMut,
        tap: &mut VirtioTap,
        wag: Option<&mut VirtioWag>,
        request: Request<'_>,
        event: &mut BusEvent,
        repeated: &mut Option<Epoch>,
    ) -> Refusable<Vec<u8>> {
        let Request {
            bytes,
            capacity,
            deadline,
            is_over,
        } = request;
        let len = bytes.len() as u64;
        let decoded = IntentFrame::decode(bytes);
        // Also a refusal has to say which call it is about.
        event.call_seq = decoded.as_ref().map_or(0, |frame| frame.call_seq);
        // What could not be logged is not done.
        if tap.room() < LOG_RESERVE {
            return refuse(RefusalCode::ResourceLimit, "the log is full");
        }
        if self.left.calls == 0 || self.left.bytes < len + REPLY_RESERVE {
            return refuse(RefusalCode::ResourceLimit, "the bus is used too much");
        }
        self.left.calls -= 1;
        self.left.bytes -= len;
        let room = usize::try_from(self.left.bytes).unwrap_or(usize::MAX) - HEADER_LEN;

        let frame = decoded?;
        let call = Call::of(&frame)?;
        event.function = Some((call.device, call.function));
        if !self.role.permits(call.device, call.function) {
            let why = format!("a {:?} machine has no {}", self.role, call.device.name());
            return refuse(RefusalCode::NoDevice, why);
        }
        self.check_execution()?;
        if frame.execution_id != *self.identity.branch.execution() {
            let why = "the frame is of another execution";
            return refuse(RefusalCode::IdentityMismatch, why);
        }
        let state = self.gate.state();
        event.epoch = state.epoch;
        self.check_task(&state)?;
        let is_look = matches!(frame.intent_op, IntentOp::Observe | IntentOp::Discover);
        if !is_look {
            state.check_running()?;
            // A port to a gate compares the frame with what is handed in, and with its own
            // gate. That need not be this one, so all else is checked here as well.
            if call.device != Device::DoneGate {
                state.check_epoch(frame.epoch_id)?;
            }
            state.check_epoch(self.identity.epoch)?;
        }
        if let Some(slot) = self.slots.get_mut(&call.device) {
            let generation = slot.plug.generation();
            if slot.generation != generation {
                slot.generation = generation;
                slot.attached = false;
                // Otherwise the plug has done so, and what is there now is of this session.
                if slot.plug.session.is_none() {
                    slot.device.reset();
                }
                self.expire(call.device);
            }
            if generation & 1 != 0 {
                return refuse(RefusalCode::Disconnected, "device disconnected");
            }
        }
        if let Some(last) = &self.last {
            if last.call_seq == frame.call_seq && last.frame == event.request {
                *repeated = Some(last.epoch);
                return last.result.clone().unwrap_or_else(|| {
                    refuse(
                        RefusalCode::OutcomeUnknown,
                        "device did not return a result",
                    )
                });
            }
            if frame.call_seq <= last.call_seq {
                let why = format!("the number has to be greater than {}", last.call_seq);
                return refuse(RefusalCode::SequenceConflict, why);
            }
        }
        if frame.reversibility < call.function.class() {
            let why = format!("this is {:?} at least", call.function.class());
            return refuse(RefusalCode::EffectUnderstated, why);
        }
        // A callback can finish an effect and then panic. Reserve its number
        // first so retrying can never repeat the effect or the ledger charge.
        let last = self.last.insert(Last {
            device: call.device,
            call_seq: frame.call_seq,
            frame: event.request,
            epoch: event.epoch,
            result: None,
        });
        let result = match self.slots.get_mut(&call.device) {
            None => {
                let why = format!("this machine has no {}", call.device.name());
                refuse(RefusalCode::NoDevice, why)
            }
            Some(slot) => {
                let mut context = Context {
                    memory,
                    tap,
                    wag,
                    identity: &self.identity,
                    frame: &frame,
                    reply_space: (capacity - HEADER_LEN).min(MAX_PAYLOAD).min(room),
                    epoch: state.epoch,
                    deadline,
                };
                let result = slot.call(&call, &mut context, is_over);
                // Not the current one: that can have changed since the device has looked.
                let refused_at = result.as_ref().err().and_then(|r| r.current_epoch);
                event.epoch = refused_at.unwrap_or(context.epoch);
                result
            }
        };
        last.epoch = event.epoch;
        last.result = Some(result.clone());
        result
    }
}

/// How long the reply is that has this refusal in it, with all that the encoding adds.
fn refusal_len(refusal: &ActionableRefusal, epoch: Epoch) -> u64 {
    let reply = Reply {
        epoch,
        call_seq: 0,
        is_repeated: false,
        result: Err(refusal.clone()),
    };
    reply.encode().len() as u64
}

impl Slot {
    fn call(
        &mut self,
        call: &Call<'_>,
        context: &mut Context<'_>,
        is_over: &dyn Fn() -> bool,
    ) -> Refusable<Vec<u8>> {
        let _session = self.plug.lock_session();
        if self.plug.generation() != self.generation {
            return refuse(RefusalCode::Disconnected, "device disconnected");
        }
        if call.function == Function::Attach {
            if !call.body.is_empty() {
                return invalid("attaching takes no arguments");
            }
            // Whatever ended the last connection has reset the device already. What waits there
            // now was accepted from the host since then, and must not be lost.
            self.attached = true;
            let own = Function::ALL.iter().filter(|f| f.device() == call.device);
            let codes = own.map(|f| f.code()).filter(|&code| code != 0);
            return Ok(codes.collect());
        }
        if !self.attached && !call.device.is_governance() {
            let why = format!("nobody has attached to {} yet", call.device.name());
            return refuse(RefusalCode::Disconnected, why);
        }
        self.device
            .call_while(call.function, call.body, context, is_over)
    }
}

/// How a call is logged: 88 bytes.
///
/// | Offset | Size | Field                                    |
/// |-------:|-----:|------------------------------------------|
/// |      0 |    4 | `IVMB`                                   |
/// |      4 |    1 | device, or zero if there was none        |
/// |      5 |    1 | function                                 |
/// |      6 |    1 | zero, or the refusal                     |
/// |      7 |    1 | zero                                     |
/// |      8 |    8 | current epoch                            |
/// |     16 |    8 | number of the call                       |
/// |     24 |   32 | digest of the frame                      |
/// |     56 |   32 | digest of the result, or of the reason   |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusEvent {
    pub function: Option<(Device, Function)>,
    pub status: u8,
    pub epoch: Epoch,
    pub call_seq: u64,
    pub request: Sha256Digest,
    pub reply: Sha256Digest,
}

const EVENT_MAGIC: [u8; 4] = *b"IVMB";

/// What was not even a frame.
impl Default for BusEvent {
    fn default() -> Self {
        Self {
            function: None,
            status: RefusalCode::InvalidRequest.code(),
            epoch: Epoch(0),
            call_seq: 0,
            request: Sha256Digest::ZERO,
            reply: Sha256Digest::ZERO,
        }
    }
}

impl BusEvent {
    fn has_effect(&self) -> bool {
        // What is printed has no effect that anybody would look for here.
        self.function
            .is_some_and(|(_, f)| f.class() != EffectClass::Read && f != Function::ConsoleWrite)
    }

    pub fn encode(&self) -> Vec<u8> {
        let (device, function) = self.function.map_or((0, 0), |(d, f)| (d as u8, f.code()));
        Writer::new()
            .raw(&EVENT_MAGIC)
            .u8(device)
            .u8(function)
            .u8(self.status)
            .u8(0)
            .u64(self.epoch.0)
            .u64(self.call_seq)
            .digest(&self.request)
            .digest(&self.reply)
            .finish()
    }

    /// Fails for events of anything but the bus.
    pub fn decode(payload: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(payload);
        if from.array()? != EVENT_MAGIC {
            return Err(InvalidFrame("this is no event of the bus"));
        }
        let (device, function, status, zero) = (from.u8()?, from.u8()?, from.u8()?, from.u8()?);
        if zero != 0 {
            return Err(InvalidFrame("the reserved byte is not zero"));
        }
        // Without a function, there was none in the call. That is no way to say that it is unknown.
        let function = match (device, function) {
            (0, 0) => None,
            (device, function) => Some(
                Device::from_code(device)
                    .and_then(|d| Some((d, Function::of(d, function)?)))
                    .ok_or(InvalidFrame("there is no such function"))?,
            ),
        };
        let event = Self {
            function,
            status,
            epoch: Epoch(from.u64()?),
            call_seq: from.u64()?,
            request: from.digest()?,
            reply: from.digest()?,
        };
        from.finish()?;
        Ok(event)
    }
}

#[cfg(test)]
mod tests;
