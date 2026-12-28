// SPDX-License-Identifier: Apache-2.0
//! Devices of the host that processes can use, through the kernel.
//!
//! A process names a device and a function, and the kernel makes the frame. It cannot name
//! an address of the machine, another execution, or another epoch, and only what is in
//! [`FUNCTIONS`] exists. The disk and the network do not: the disk belongs to the file
//! system, and there is no network but the tools of the host.

use super::{EVENTS_OF_A_CALL, Kernel};
use crate::abi::{DeviceCall, Error, MAX_BLOB, MAX_BODY, PAGE, rights};
use crate::frames::{FRAME, KERNEL};
use crate::fs::MAX_FILE;
use crate::hal::{Answer, PlatformHal, Request};

struct Function {
    device: u8,
    function: u8,
    operation: u8,
    class: u8,
    right: u64,
}

const fn function(numbers: [u8; 4], right: u64) -> Function {
    let [device, function, operation, class] = numbers;
    Function {
        device,
        function,
        operation,
        class,
        right,
    }
}

const CALL_TOOL: (u8, u8) = (19, 3);

/// Device, function, operation and class of effect, as in `ivm_proto::bus`.
const FUNCTIONS: [Function; 11] = [
    // Purpose, state and budget.
    function([16, 1, 5, 0], rights::OBSERVE),
    function([17, 1, 5, 0], rights::OBSERVE),
    function([18, 1, 5, 0], rights::OBSERVE),
    // Tools: list, check, call.
    function([19, 1, 1, 0], rights::CAPABILITY),
    function([19, 2, 4, 0], rights::CAPABILITY),
    function([19, 3, 2, 0], rights::CAPABILITY),
    function([20, 1, 9, 1], rights::EVIDENCE),
    // Verification: request, status.
    function([21, 1, 10, 1], rights::DONE_GATE),
    function([21, 2, 5, 0], rights::DONE_GATE),
    // Done Gate: submit, commit.
    function([23, 1, 9, 1], rights::DONE_GATE),
    function([23, 2, 11, 2], rights::DONE_GATE),
];

const BLOB: u8 = 7;
const BLOB_NAME: &[u8] = b"io.blob";
const INVOKE: u8 = 2;
const MAX_NAME: usize = 128;
const MAX_MEDIA_TYPE: usize = 255;
/// Leave space for the length in each inline blob reply.
const PART: usize = PAGE - 8;

impl<H: PlatformHal> Kernel<'_, H> {
    pub(super) fn device_call(&mut self, slot: usize, at: u64) -> Result<[u64; 2], Error> {
        let mut bytes = [0; DeviceCall::LEN];
        self.copy_in(slot, at, &mut bytes)?;
        let call = DeviceCall::decode(&bytes);
        let is_it = |f: &&Function| {
            (u64::from(f.device), u64::from(f.function)) == (call.device, call.function)
        };
        let function = FUNCTIONS.iter().find(is_it).ok_or(Error::NoDevice)?;
        if !self.processes[slot].has(function.right) {
            return Err(Error::Denied);
        }
        let is_tool = (function.device, function.function) == CALL_TOOL;
        let mut name = [0; MAX_NAME];
        let mut body = [0; MAX_BODY];
        let name_len = usize::try_from(call.name_len).map_err(|_| Error::TooLong)?;
        let body_len = usize::try_from(call.body_len).map_err(|_| Error::TooLong)?;
        let name = name.get_mut(..name_len).ok_or(Error::TooLong)?;
        let body = body.get_mut(..body_len).ok_or(Error::TooLong)?;
        if is_tool == name.is_empty() || call.class > 2 {
            return Err(Error::Invalid);
        }
        self.copy_in(slot, call.name, name)?;
        self.copy_in(slot, call.body, body)?;
        // Before anything happens that could not be reported.
        let room = call.answer_len.min(PAGE as u64) as usize;
        self.check_writable(slot, call.answer, room)?;
        self.check_log(EVENTS_OF_A_CALL)?;
        // What was changed before must not be lost if it had led to this.
        let class = if is_tool {
            call.class as u8
        } else {
            function.class
        };
        if class > 0
            && let Some(fs) = &mut self.fs
        {
            fs.settle()?;
        }

        let mut answer = [0; PAGE];
        let request = Request {
            device: function.device,
            function: function.function,
            operation: function.operation,
            class,
            capability: name,
            body,
        };
        let said = self.hal.ask(&request, &mut answer);
        let (len, code) = match said {
            Answer::Nobody => return Err(Error::NoDevice),
            Answer::Done(len) => (len, 0),
            Answer::Refused(code, len) => (len, code),
        };
        // A reason can be cut off, but nobody may take a part of an answer for all of it.
        if code == 0 && len > room {
            return Err(Error::TooLong);
        }
        let len = len.min(room);
        self.copy_out(slot, call.answer, &answer[..len])?;
        if code != 0 {
            let refused = -(Error::Refused as i64);
            return Ok([refused.cast_unsigned(), code.into()]);
        }
        Ok([len as u64, 0])
    }

    /// Returns the length of the answer, all of which is in `answer`.
    fn ask_blob(&mut self, function: u8, body: &[u8], answer: &mut [u8]) -> Result<usize, Error> {
        self.check_log(EVENTS_OF_A_CALL)?;
        let class = u8::from(function == 1);
        // The host keeps what it gets, so the files that it is from must not be lost.
        if class > 0
            && let Some(fs) = &mut self.fs
        {
            fs.settle()?;
        }
        let request = Request {
            device: BLOB,
            function,
            operation: INVOKE,
            class,
            capability: BLOB_NAME,
            body,
        };
        match self.hal.ask(&request, answer) {
            Answer::Done(len) if len <= answer.len() => Ok(len),
            // It did not fit, so nobody knows what is there instead.
            Answer::Done(_) => Err(Error::Io),
            Answer::Refused(..) => Err(Error::Refused),
            Answer::Nobody => Err(Error::NoDevice),
        }
    }

    /// Run `work` with `len` bytes of memory in one piece.
    fn with_run<T>(
        &mut self,
        len: usize,
        work: impl FnOnce(&mut Self, u64) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let count = len.div_ceil(PAGE).max(1);
        let start = self.frames.allocate_run(KERNEL, count);
        let start = start.ok_or(Error::NoMemory)?;
        let result = work(self, start);
        for n in 0..count as u64 {
            let released = self.frames.release(KERNEL, start + n * FRAME);
            debug_assert!(released.is_ok());
        }
        result
    }

    pub(super) fn blob_put(
        &mut self,
        slot: usize,
        fd: u64,
        media: (u64, u64),
        into: u64,
    ) -> Result<u64, Error> {
        if !self.processes[slot].has(rights::EVIDENCE) {
            return Err(Error::Denied);
        }
        self.check_writable(slot, into, 32)?;
        let source = self.readable(slot, fd)?;
        let len = self.source_len(&source)?;
        let len = usize::try_from(len).ok().filter(|&len| len <= MAX_BLOB);
        let len = len.ok_or(Error::TooLong)?;
        let mut body = [0; 20 + MAX_MEDIA_TYPE];
        let media_len = usize::try_from(media.1).map_err(|_| Error::TooLong)?;
        let name = body[20..].get_mut(..media_len).ok_or(Error::TooLong)?;
        self.copy_in(slot, media.0, name)?;
        body[8..16].copy_from_slice(&(len as u64).to_le_bytes());
        body[16..20].copy_from_slice(&(media_len as u32).to_le_bytes());

        self.with_run(len, |kernel, start| {
            let mut page = [0; PAGE];
            for at in (0..len as u64).step_by(PAGE) {
                let read = kernel.read_source(&source, at, &mut page)?;
                kernel.hal.frame_mut(start + at)[..read].copy_from_slice(&page[..read]);
            }
            body[..8].copy_from_slice(&start.to_le_bytes());
            let mut answer = [0; 512];
            let said = kernel.ask_blob(1, &body[..20 + media_len], &mut answer)?;
            if said < 32 {
                return Err(Error::Io);
            }
            kernel.copy_out(slot, into, &answer[..32])
        })?;
        Ok(len as u64)
    }

    pub(super) fn blob_get(&mut self, slot: usize, digest: u64, fd: u64) -> Result<u64, Error> {
        if !self.processes[slot].has(rights::EVIDENCE) {
            return Err(Error::Denied);
        }
        let mut body = [0; 56];
        self.copy_in(slot, digest, &mut body[..32])?;
        // Before anything is asked for, and even if there is nothing to write in the end.
        self.check_target(slot, fd)?;
        // A zero destination selects the isolated bus reply page.
        body[48..].copy_from_slice(&(PART as u64).to_le_bytes());
        let mut done = 0_u64;
        loop {
            body[32..40].copy_from_slice(&done.to_le_bytes());
            let mut answer = [0; PAGE];
            let said = match self.ask_blob(2, &body, &mut answer) {
                // That would say that nothing has happened, but a part is in the file already.
                Err(Error::NoEvidence) if done > 0 => return Err(Error::Io),
                said => said?,
            };
            let len = u64::from_le_bytes(*answer.first_chunk().ok_or(Error::Io)?);
            if len > PART as u64 || said != 8 + len as usize {
                return Err(Error::Io);
            }
            // The console would take more than any file can have.
            if len > MAX_FILE - done {
                return Err(Error::TooLong);
            }
            if len != 0 {
                self.write_part(slot, fd, &answer[8..said])?;
            }
            done += len;
            if len < PART as u64 {
                return Ok(done);
            }
        }
    }
}
