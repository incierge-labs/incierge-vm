// SPDX-License-Identifier: Apache-2.0
//! One run of a program in a machine of its own.
//!
//! The machine starts at the entry of the program, with the address and length of the input
//! in `X0` and `X1`, and the address and size of a buffer for the output in `X2` and `X3`.
//! It ends with `HVC #`[`HVC_IMM`], the exit code in `X0` and the length of the output in
//! `X1`. It has no devices. Whatever else ends it is a crash, and if nothing does, a hang.
//! An exit code has 32 bits: if there is more in `X0`, that is none, and a crash, too.

use std::ops::Range;
use std::time::{Duration, Instant};

use ivm_devices::verifier::Status;
use ivm_proto::intent::InvalidFrame;
use ivm_proto::wire::{Reader, Writer};
use ivm_proto::{MediaType, Sha256Digest};
use ivm_vmm::{
    CancelHandle, ChildVm, Handler, HypervisorBackend, NOT_SUPPORTED, Reg, Stop, Vcpu, VmCheckpoint,
};
use sha2::{Digest, Sha256};

/// The immediate of the `HVC` instruction that ends a program.
pub const HVC_IMM: u16 = 0xd07;
/// The type of an encoded [`Patch`].
pub const PATCH_MEDIA_TYPE: &str = "application/vnd.incierge.guest-patch";
/// How many places one patch can change.
const MAX_EDITS: usize = 1024;
const MAX_EDIT: usize = 64 << 10;

/// Where a program expects things, in guest physical addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub code: Range<u64>,
    pub input: u64,
    pub input_capacity: usize,
    pub output: u64,
    pub output_capacity: usize,
}

impl Layout {
    /// For code, in bytes.
    fn room(&self) -> u64 {
        self.code.end.saturating_sub(self.code.start)
    }
}

/// A machine that is about to execute a program.
pub struct Program {
    pub checkpoint: VmCheckpoint,
    pub layout: Layout,
}

/// One place to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub at: u64,
    /// What has to be there now.
    pub old: Vec<u8>,
    /// As long as what was there.
    pub new: Vec<u8>,
}

/// A change of a program: what a candidate consists of.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Patch(pub Vec<Edit>);

const PATCH_MAGIC: [u8; 4] = *b"IVMP";

impl Patch {
    pub fn media_type() -> MediaType {
        MediaType::new(PATCH_MEDIA_TYPE).expect("it is well-formed")
    }

    /// The changes that make `new` of `old`, which starts at the address `base`.
    ///
    /// Fails if they do not have the same length, go beyond the last address, or differ in
    /// more places than one patch can change.
    pub fn between(base: u64, old: &[u8], new: &[u8]) -> Result<Self, PatchError> {
        if old.len() != new.len() {
            return Err(PatchError::Length(base));
        }
        if base.checked_add(old.len() as u64).is_none() {
            return Err(PatchError::Outside(base));
        }
        let words = old.chunks(4).zip(new.chunks(4));
        let mut edits: Vec<Edit> = Vec::new();
        for (n, (old, new)) in (0..).zip(words).filter(|(_, (old, new))| old != new) {
            let at = base + 4 * n;
            // Words next to each other are one place.
            let goes_on = |last: &&mut Edit| {
                last.at + last.old.len() as u64 == at && last.old.len() + old.len() <= MAX_EDIT
            };
            if let Some(last) = edits.last_mut().filter(goes_on) {
                last.old.extend(old);
                last.new.extend(new);
                continue;
            }
            if edits.len() == MAX_EDITS {
                return Err(PatchError::TooMany);
            }
            edits.push(Edit {
                at,
                old: old.into(),
                new: new.into(),
            });
        }
        Ok(Self(edits))
    }

    pub fn encode(&self) -> Vec<u8> {
        let to = Writer::new().raw(&PATCH_MAGIC).u16(1);
        let to = to.u32(self.0.len() as u32);
        let edits = self.0.iter();
        edits
            .fold(to, |to, e| to.u64(e.at).bytes(&e.old).bytes(&e.new))
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        if from.array()? != PATCH_MAGIC || from.u16()? != 1 {
            return Err(InvalidFrame("this is no patch"));
        }
        let count = from.u32()? as usize;
        if count > MAX_EDITS {
            return Err(InvalidFrame("the patch changes too many places"));
        }
        let mut edits = Vec::new();
        for _ in 0..count {
            let edit = Edit {
                at: from.u64()?,
                old: from.bytes(MAX_EDIT)?.into(),
                new: from.bytes(MAX_EDIT)?.into(),
            };
            if edit.old.len() != edit.new.len() || edit.new.is_empty() {
                return Err(InvalidFrame("a patch replaces bytes by as many others"));
            }
            edits.push(edit);
        }
        from.finish()?;
        Ok(Self(edits))
    }
}

/// A patch that cannot be applied. That is the fault of whoever made it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatchError {
    #[error("the patch changes {0:#x}, which is not code of the program")]
    Outside(u64),
    #[error("the patch is for another version of what is at {0:#x}")]
    Conflict(u64),
    #[error("the patch replaces what is at {0:#x} by something of another length")]
    Length(u64),
    #[error("a patch cannot change more than {} places", MAX_EDITS)]
    TooMany,
}

/// Code that is ready to be put into machines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code(Vec<u8>);

impl Code {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Read `len` bytes from `start` on. Room is made only for what is there, whatever a layout
/// or a guest says.
fn read_all(
    start: u64,
    len: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> ivm_vmm::Result<()>,
) -> ivm_vmm::Result<Vec<u8>> {
    const STEP: u64 = 64 << 10;
    let Some(end) = start.checked_add(len) else {
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        return Err(ivm_vmm::Error::OutOfBounds { ipa: start, len });
    };
    let (mut at, mut all) = (start, Vec::new());
    while at < end {
        let len = STEP.min(end - at);
        let from = all.len();
        all.resize(from + len as usize, 0);
        read(at, &mut all[from..])?;
        at += len;
    }
    Ok(all)
}

impl Program {
    /// The code as it is in the machine.
    pub fn code(&self) -> ivm_vmm::Result<Code> {
        let Range { start, end } = self.layout.code;
        let Some(len) = end.checked_sub(start) else {
            return Err(ivm_vmm::Error::OutOfBounds { ipa: start, len: 0 });
        };
        let read = |at, to: &mut [u8]| self.checkpoint.read(at, to);
        Ok(Code(read_all(start, len, read)?))
    }

    /// What `patch` makes of `code`. Nothing but code can be changed, so that a patch cannot
    /// reach what the program is judged by.
    pub fn patched(&self, code: &Code, patch: &Patch) -> Result<Code, PatchError> {
        let mut code = code.clone();
        // The code may be that of another program, with more room for it.
        let room = self.layout.room();
        for edit in &patch.0 {
            if edit.old.len() != edit.new.len() {
                return Err(PatchError::Length(edit.at));
            }
            let start = edit.at.checked_sub(self.layout.code.start);
            let start = start.and_then(|s| usize::try_from(s).ok());
            let range = start.and_then(|s| Some(s..s.checked_add(edit.old.len())?));
            let range = range.filter(|r| r.end as u64 <= room);
            let place = range.and_then(|r| code.0.get_mut(r));
            let place = place.ok_or(PatchError::Outside(edit.at))?;
            if *place != *edit.old {
                return Err(PatchError::Conflict(edit.at));
            }
            place.copy_from_slice(&edit.new);
        }
        Ok(code)
    }

    /// Put `code` in the place of that of `machine`. Fails if there is no room for it.
    pub fn install(&self, machine: &mut ChildVm, code: &Code) -> ivm_vmm::Result<()> {
        let (ipa, len) = (self.layout.code.start, code.0.len());
        if len as u64 > self.layout.room() {
            return Err(ivm_vmm::Error::OutOfBounds { ipa, len });
        }
        machine.write(ipa, &code.0)
    }

    /// A copy of the machine with `code` and `input`. Fails if the input is too long.
    pub fn prepare(&self, code: &Code, input: &[u8]) -> Result<ChildVm, TrialError> {
        let mut machine = self.checkpoint.vm_fork(1)?.remove(0);
        self.install(&mut machine, code)?;
        self.feed(&mut machine, input)?;
        Ok(machine)
    }

    /// Have a machine start over with `input`. Its RAM remains as it is.
    pub fn feed(&self, machine: &mut ChildVm, input: &[u8]) -> Result<(), TrialError> {
        if input.len() > self.layout.input_capacity {
            return Err(TrialError::InputTooLong(input.len()));
        }
        machine.set_reg(Reg::PC, self.checkpoint.reg(Reg::PC));
        if !input.is_empty() {
            machine.write(self.layout.input, input)?;
        }
        let args = [
            self.layout.input,
            input.len() as u64,
            self.layout.output,
            self.layout.output_capacity as u64,
        ];
        for (n, arg) in (0..).zip(args) {
            machine.set_reg(Reg::x(n), arg);
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TrialError {
    #[error("an input of {0} bytes does not fit")]
    InputTooLong(usize),
    #[error(transparent)]
    Machine(#[from] ivm_vmm::Error),
}

/// How a run has ended, and with what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: Status,
    pub exit: u32,
    pub output: Vec<u8>,
}

impl Outcome {
    /// What a run that went well has returned.
    pub fn completed(exit: u32, output: impl Into<Vec<u8>>) -> Self {
        Self {
            status: Status::Completed,
            exit,
            output: output.into(),
        }
    }

    fn ended(status: Status) -> Self {
        Self {
            status,
            exit: 0,
            output: Vec::new(),
        }
    }

    /// Nothing is known, because of the host.
    pub fn unknown() -> Self {
        Self::ended(Status::Unknown)
    }
}

struct EndPort {
    pause: CancelHandle,
    /// All of `X0` and `X1`, as the guest has left them.
    ended: Option<(u64, u64)>,
}

impl Handler for EndPort {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        if imm == HVC_IMM && self.pause.cancel().is_ok() {
            self.ended = Some((args[0], args[1]));
            return 0;
        }
        NOT_SUPPORTED
    }
}

/// The command and trace cover the installed code, actual input, terminal
/// trap, output and architectural state of an independently replayable run.
pub fn candidate_command(code: &Code, input: &[u8]) -> Vec<u8> {
    Writer::new()
        .raw(b"IVMT")
        .u16(1)
        .digest(&Sha256Digest::of(code.bytes()))
        .bytes(input)
        .finish()
}

pub fn measure<B: HypervisorBackend>(
    host: &mut Vcpu<'_, B>,
    program: &Program,
    code: &Code,
    input: &[u8],
    execution: &ivm_proto::ExecutionId,
    timeout: Duration,
) -> Result<crate::claims::Record, TrialError> {
    let mut machine = program.prepare(code, input)?;
    let mut witness = crate::claims::Witness::new(EndPort {
        pause: host.cancel_handle(),
        ended: None,
    });
    let start = Instant::now();
    let stop = machine.run(host, &mut witness, timeout);
    let on_time = start.elapsed() < timeout;
    host.discard_cancel();
    let end = witness.inner.ended.and_then(|(exit, len)| {
        let is_good = on_time
            && len <= program.layout.output_capacity as u64
            && matches!(stop, Ok(Stop::Canceled));
        // What is no exit code is not cut down to one.
        let exit = u32::try_from(exit).ok()?;
        is_good.then_some((exit, len))
    });
    let len = end.map_or(0, |(_, len)| len);
    let output = read_all(program.layout.output, len, |at, to| machine.read(at, to))?;
    let mut record = witness.finish(
        execution,
        &candidate_command(code, input),
        end.map(|(exit, _)| exit as i32),
    );
    record.trace = Sha256Digest::of(
        &Writer::new()
            .digest(&record.trace)
            .digest(&state_digest(&machine)?)
            .bytes(&output)
            .finish(),
    );
    Ok(record)
}

/// Run `machine` to its end. A problem of the hypervisor is [`Status::Unknown`].
pub fn run<B: HypervisorBackend>(
    host: &mut Vcpu<'_, B>,
    machine: &mut ChildVm,
    layout: &Layout,
    timeout: Duration,
) -> Outcome {
    let mut port = EndPort {
        pause: host.cancel_handle(),
        ended: None,
    };
    let start = Instant::now();
    let stop = machine.run(host, &mut port, timeout);
    let late = start.elapsed() >= timeout;
    host.discard_cancel();
    if late && matches!(stop, Ok(Stop::Canceled)) && port.ended.is_some() {
        return Outcome::unknown();
    }
    match (stop, port.ended) {
        (Ok(Stop::Canceled), Some((exit, len))) => {
            // It ends with what is no exit code, which is not cut down to one, or claims to
            // have written more than there is room for.
            let Ok(exit) = u32::try_from(exit) else {
                return Outcome::ended(Status::Crashed);
            };
            if len > layout.output_capacity as u64 {
                return Outcome::ended(Status::Crashed);
            }
            match read_all(layout.output, len, |at, to| machine.read(at, to)) {
                Ok(output) => Outcome::completed(exit, output),
                Err(_) => Outcome::unknown(),
            }
        }
        (Ok(Stop::TimedOut | Stop::OverQuota(_)), _) => Outcome::ended(Status::Hung),
        // Somebody else has stopped it.
        (Ok(Stop::Canceled), None) | (Err(_), _) => Outcome::unknown(),
        (Ok(_), _) => Outcome::ended(Status::Crashed),
    }
}

/// More ticks of the virtual counter than go by in `timeout`. Of two runs that end in time,
/// one that starts this much later never reads what the other has read. By chance alone they
/// may read the same tick. No counter is faster than 1 GHz.
pub(crate) fn ticks_beyond(timeout: Duration) -> u64 {
    u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX)
}

/// Of all RAM and deterministic architectural registers of a machine.
pub fn state_digest(machine: &ChildVm) -> ivm_vmm::Result<Sha256Digest> {
    let mut hash = Sha256::new();
    for range in machine.ram_ranges() {
        let mut ram = vec![0; (range.end - range.start) as usize];
        machine.read(range.start, &mut ram)?;
        hash.update(range.start.to_le_bytes());
        hash.update(&ram);
    }
    hash.update(machine.architectural_state());
    Ok(Sha256Digest(hash.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_patch_survives_the_wire_and_nothing_else_is_one() {
        let patch = Patch::between(
            0x1000,
            &[0; 16],
            &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0],
        )
        .unwrap();
        let places: Vec<u64> = patch.0.iter().map(|e| e.at).collect();
        assert_eq!(places, [0x1004, 0x100c]);
        let bytes = patch.encode();
        assert_eq!(Patch::decode(&bytes), Ok(patch));
        for len in 0..bytes.len() {
            assert!(Patch::decode(&bytes[..len]).is_err(), "{len}");
        }
        let longer = Patch(vec![Edit {
            at: 0,
            old: vec![1],
            new: vec![1, 2],
        }]);
        assert!(Patch::decode(&longer.encode()).is_err());
    }

    #[test]
    fn every_patch_that_is_made_can_be_read_again() {
        let base = 0x1000;
        for len in [4100, MAX_EDIT - 3, MAX_EDIT, 2 * MAX_EDIT + 5] {
            let (old, new) = (vec![0u8; len], vec![1u8; len]);
            let patch = Patch::between(base, &old, &new).unwrap();
            assert_eq!(patch.0.len(), len.div_ceil(MAX_EDIT));
            let changed: Vec<u8> = patch.0.iter().flat_map(|e| e.new.clone()).collect();
            assert_eq!(changed, new);
            assert_eq!(Patch::decode(&patch.encode()), Ok(patch));
        }
        // Every other word is a place of its own.
        let apart = |places: usize| {
            let new: Vec<u8> = (0..8 * places).map(|n| u8::from(n % 8 == 0)).collect();
            Patch::between(base, &vec![0u8; new.len()], &new)
        };
        let most = apart(MAX_EDITS).unwrap();
        assert_eq!(Patch::decode(&most.encode()), Ok(most));
        assert_eq!(apart(MAX_EDITS + 1), Err(PatchError::TooMany));
    }

    #[test]
    fn room_is_made_only_for_what_is_there() {
        const RAM: u64 = 100 << 10;
        let read = |at: u64, to: &mut [u8]| match at + to.len() as u64 <= RAM {
            true => {
                to.fill(7);
                Ok(())
            }
            false => Err(ivm_vmm::Error::OutOfBounds {
                ipa: at,
                len: to.len(),
            }),
        };
        assert_eq!(read_all(0, RAM, read).unwrap(), vec![7; RAM as usize]);
        assert_eq!(read_all(RAM, 0, read).unwrap(), Vec::<u8>::new());
        for (start, len) in [(0, RAM + 1), (0, u64::MAX), (1, u64::MAX)] {
            assert!(read_all(start, len, read).is_err(), "{len:#x} at {start}");
        }
    }

    #[test]
    fn a_patch_is_not_made_of_what_has_no_address_or_another_length() {
        let (old, new) = ([0; 8], [0, 0, 0, 0, 1, 0, 0, 0]);
        let high = u64::MAX - 3;
        assert_eq!(
            Patch::between(high, &old, &new),
            Err(PatchError::Outside(high))
        );
        assert_eq!(
            Patch::between(8, &old, &new[1..]),
            Err(PatchError::Length(8))
        );
        let last = Patch::between(u64::MAX - 8, &old, &new).unwrap();
        assert_eq!(last.0[0].at, u64::MAX - 4);
    }
}
