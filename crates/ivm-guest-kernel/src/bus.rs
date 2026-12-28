// SPDX-License-Identifier: Apache-2.0
//! Client side of the bus that all devices of the host share.
//!
//! `ivm_devices::bus` and `ivm_proto::bus` document the interface. A call names the
//! execution and the epoch that the host has put into the [generation page](Page) last, so
//! one from before a copy or a change of the epoch is refused, and not mistaken for a new
//! one.

use core::cell::UnsafeCell;

use ivm_guest_core::agent::shorten;

use crate::generation::Page;
use crate::hvc::{check, hvc};

const HVC_IMM: u16 = 0xb05;
const CALL: u64 = 1;
// Reserved by the VMM, never part of the stack or allocator.
pub(crate) const REPLY_PAGE: usize = 0x4800_8000;

const MAGIC: [u8; 4] = *b"IVMI";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 32;
/// Of the payload, all of which is on the stack. What is longer goes through the blob store.
pub const MAX_PAYLOAD: usize = crate::MAX_PAYLOAD;
const MAX_FRAME: usize = HEADER_LEN + 2 * 128 + MAX_PAYLOAD;

pub use ivm_guest_core::agent::{NO_FRAME, NO_REPLY, Request};
/// The size of the page for replies, which is the most that the host can write.
const REPLY_PAGE_LEN: u64 = 0x4000;

/// Addresses and lengths.
#[repr(C)]
struct Descriptor {
    frame: u64,
    frame_len: u64,
    reply: u64,
    reply_len: u64,
}

/// The number of the last call. It only ever grows: a copy of this machine goes on with it,
/// and the host starts anew.
struct Sequence(UnsafeCell<u64>);

// SAFETY: there is one CPU, and exception handlers do not use this.
unsafe impl Sync for Sequence {}

static SEQUENCE: Sequence = Sequence(UnsafeCell::new(0));

fn next_number() -> u64 {
    // SAFETY: see `Sync`. The borrow ends with this function.
    let last = unsafe { &mut *SEQUENCE.0.get() };
    *last += 1;
    *last
}

/// Puts a frame together. Whatever does not fit makes [`Self::len`] return `None`.
struct Frame {
    bytes: [u8; MAX_FRAME],
    len: Option<usize>,
}

impl Frame {
    fn put(&mut self, bytes: &[u8]) {
        self.len = self.len.and_then(|at| {
            let end = at.checked_add(bytes.len())?;
            self.bytes.get_mut(at..end)?.copy_from_slice(bytes);
            Some(end)
        });
    }
}

/// Have the host answer the frame that this refers to. Returns the length of the reply, of
/// which nothing is there if that is more than there is room for.
fn ring(descriptor: &Descriptor) -> Result<u64, i64> {
    let address = crate::physical(core::ptr::from_ref(descriptor).expose_provenance());
    // SAFETY: the host can write only to the isolated reply page.
    check(unsafe { hvc::<HVC_IMM>([CALL, address, 0, 0]) })
}

/// Copy the start of the reply page.
fn copy_reply(into: &mut [u8]) {
    let page = crate::LINEAR_OFFSET + REPLY_PAGE;
    for (i, b) in into.iter_mut().enumerate().take(REPLY_PAGE_LEN as usize) {
        // SAFETY: one vCPU and no calls from interrupt handlers. Only this page
        // is shared with the host, and the synchronous HVC has completed.
        *b = unsafe { core::ptr::read_volatile(core::ptr::without_provenance(page + i)) };
    }
}

/// What to say about a reply that did not fit into `buffer`. The host returns the last one
/// again for the same frame, without doing anything, so with all of the page it can be read.
/// Only that tells whether the call was performed or refused. Of a refusal, the start is put
/// into `buffer`, and its length is returned.
fn too_long(mut descriptor: Descriptor, call_seq: u64, buffer: &mut [u8]) -> Result<usize, i64> {
    descriptor.reply_len = REPLY_PAGE_LEN;
    let len = ring(&descriptor)?;
    if len > REPLY_PAGE_LEN {
        return Err(NO_REPLY);
    }
    let page = core::ptr::with_exposed_provenance::<u8>(crate::LINEAR_OFFSET + REPLY_PAGE);
    // SAFETY: this is inside of the page, which is always there, and nothing of the kernel. Only
    // the host writes to it, during a call, and the next one is after the last use of this.
    let reply = unsafe { core::slice::from_raw_parts(page, len as usize) };
    shorten(reply, call_seq, buffer)
}

/// Only complete replies in the exclusively borrowed buffer are accepted. The reason of a
/// refusal is cut off if there is no room for it. Anything else that does not fit is an error,
/// which is [`TOO_LONG`](ivm_guest_core::agent::TOO_LONG) if the call was performed.
pub fn call<'a>(page: Page, request: &Request, buffer: &'a mut [u8]) -> Result<&'a [u8], i64> {
    let now = page.read().ok_or(NO_FRAME)?;
    let execution = now.execution();
    let execution = execution.as_str().as_bytes();
    let payload_len = request
        .payload
        .iter()
        .try_fold(0usize, |len, part| len.checked_add(part.len()))
        .ok_or(NO_FRAME)?;
    if payload_len > MAX_PAYLOAD || request.capability.len() > 128 {
        return Err(NO_FRAME);
    }

    let call_seq = next_number();
    let mut frame = Frame {
        bytes: [0; MAX_FRAME],
        len: Some(0),
    };
    frame.put(&MAGIC);
    frame.put(&[VERSION, request.op, request.class, 0]);
    frame.put(&request.epoch.unwrap_or(now.epoch()).to_le_bytes());
    frame.put(&call_seq.to_le_bytes());
    frame.put(&(execution.len() as u16).to_le_bytes());
    frame.put(&(request.capability.len() as u16).to_le_bytes());
    frame.put(&(payload_len as u32).to_le_bytes());
    frame.put(execution);
    frame.put(request.capability);
    for part in request.payload {
        frame.put(part);
    }

    let descriptor = Descriptor {
        frame: crate::physical(frame.bytes.as_ptr().addr()),
        frame_len: frame.len.ok_or(NO_FRAME)? as u64,
        reply: REPLY_PAGE as u64,
        reply_len: (buffer.len() as u64).min(REPLY_PAGE_LEN),
    };
    let len = ring(&descriptor)?;
    if len > descriptor.reply_len {
        let len = too_long(descriptor, call_seq, buffer)?;
        return buffer.get(..len).ok_or(NO_REPLY);
    }
    let reply = buffer.get_mut(..len as usize).ok_or(NO_REPLY)?;
    copy_reply(reply);
    if !ivm_guest_core::agent::is_reply(reply, call_seq) {
        return Err(NO_REPLY);
    }
    Ok(reply)
}

/// Whether a reply says that the call was performed.
pub fn is_ok(reply: &[u8]) -> bool {
    reply.get(5) == Some(&0)
}
