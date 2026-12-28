// SPDX-License-Identifier: Apache-2.0
//! Calls of the devices of the host.

use core::sync::atomic::{AtomicU64, Ordering};

use ivm_guest_core::agent;
use ivm_guest_core::hal::{Answer, Request};

use crate::generation::Page;
use crate::{board, bus};

/// The header of a reply.
const HEADER: usize = 32;
/// A refusal starts with what is left of the budget. The reason comes after that.
const BUDGET: usize = 8;
/// For what comes after the header of a reply to a process.
const ROOM: usize = BUDGET + 4096;
/// The numbers of refusals, as in `ivm_proto::refusal`, that are about the machine and not
/// about the call: it was restored or copied since the last one.
pub const IDENTITY_MISMATCH: u8 = 5;
pub const STALE_EPOCH: u8 = 14;
pub const DISCONNECTED: u8 = 27;

/// How long the host has taken since somebody has asked, in nanoseconds.
static WAITED: AtomicU64 = AtomicU64::new(0);

/// Have the host do something, and note how long that takes.
pub fn timed<T>(call: impl FnOnce() -> T) -> T {
    let start = board::now();
    let result = call();
    let taken = board::now().saturating_sub(start);
    WAITED.fetch_add(taken, Ordering::Relaxed);
    result
}

pub fn take_waited() -> u64 {
    WAITED.swap(0, Ordering::Relaxed)
}

/// Make one call, without trying again. `reply` needs room for the header, too. If the call
/// was performed and the answer does not fit, nothing of it is there, and its length is only
/// said to be more than there is room for. A refusal always comes, with as much of its reason
/// as there is room for.
pub fn call(page: Page, request: &Request<'_>, body: &[&[u8]], reply: &mut [u8]) -> Answer {
    let header = [request.device, request.function, 1, 0, 0, 0, 0, 0];
    let mut parts: [&[u8]; 4] = [&header, request.body, &[], &[]];
    for (part, body) in parts[2..].iter_mut().zip(body) {
        *part = body;
    }
    let frame = bus::Request {
        op: request.operation,
        class: request.class,
        capability: request.capability,
        payload: &parts,
        epoch: None,
    };
    let room = reply.len() - HEADER;
    let reply = match timed(|| bus::call(page, &frame, reply)) {
        Ok(reply) => reply,
        Err(agent::TOO_LONG) => return Answer::Done(room + 1),
        Err(_) => return Answer::Nobody,
    };
    let len = u32::from_le_bytes([reply[28], reply[29], reply[30], reply[31]]) as usize;
    let len = len.min(reply.len() - HEADER);
    if bus::is_ok(reply) {
        Answer::Done(len)
    } else {
        Answer::Refused(reply[5], len)
    }
}

/// Whether the call has not happened, only because the machine is another one now.
pub fn is_new_machine(answer: Answer) -> bool {
    matches!(
        answer,
        Answer::Refused(IDENTITY_MISMATCH | STALE_EPOCH | DISCONNECTED, _)
    )
}

/// Connect to a device again.
pub fn attach(page: Page, request: &Request<'_>) -> bool {
    matches!(try_attach(page, request), Answer::Done(_))
}

/// Whether the task goes on in another epoch, and the host has not put this machine into that
/// one. It refuses every effect then, and also to connect to any device. That tells this from
/// a machine that was just restored or copied, which can connect.
pub fn is_fenced(page: Page, request: &Request<'_>) -> bool {
    matches!(try_attach(page, request), Answer::Refused(STALE_EPOCH, _))
}

fn try_attach(page: Page, request: &Request<'_>) -> Answer {
    let attach = Request {
        function: 0,
        class: 0,
        body: &[],
        ..*request
    };
    let mut reply = [0; HEADER + 256];
    call(page, &attach, &[], &mut reply)
}

/// Make a call for a process, and put the answer without its header into `answer`. If there
/// is more than fits, the length still says so, so that nobody takes a part for the whole.
/// Of a refusal, only the reason is put there.
pub fn ask(page: Page, request: &Request<'_>, answer: &mut [u8]) -> Answer {
    let mut reply = [0; HEADER + ROOM];
    let mut said = call(page, request, &[], &mut reply);
    if is_new_machine(said) {
        // Devices for data have to be connected first. The others just know the new epoch.
        if request.device < 16 && !attach(page, request) {
            return said_without_reason(said);
        }
        said = call(page, request, &[], &mut reply);
    }
    let contents = match said {
        Answer::Nobody => return said,
        Answer::Done(len) => &reply[HEADER..][..len.min(ROOM)],
        // The bus has checked that there is one.
        Answer::Refused(_, len) => agent::reason(&reply[..HEADER + len])
            .unwrap_or_default()
            .as_bytes(),
    };
    let copied = contents.len().min(answer.len());
    answer[..copied].copy_from_slice(&contents[..copied]);
    match said {
        // A reason can be cut off.
        Answer::Refused(code, _) => Answer::Refused(code, copied),
        said => said,
    }
}

fn said_without_reason(said: Answer) -> Answer {
    match said {
        Answer::Refused(code, _) => Answer::Refused(code, 0),
        said => said,
    }
}
