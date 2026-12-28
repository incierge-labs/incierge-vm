// SPDX-License-Identifier: Apache-2.0
//! Machines of `ivm-vmm` that get to the host over the serial port of their board: system
//! C, which is Linux on the custom VMM, and system D without its devices.

use std::io;
use std::path::Path;
use std::time::Instant;

use ivm_devices::{Uart, VirtioTap};
use ivm_proto::{BranchIdentity, Epoch, Sha256Digest};
use ivm_supervisor::machine::encode;
use ivm_vmm::{
    AgentPort, CancelHandle, CheckpointFile, ChildVm, Handler, KernelImage, LinuxGuest, LinuxImage,
    Stop, Tapped, Vcpu, Vm, submit,
};

use super::{BOOT_TIMEOUT, LINUX_RAM, Machine, PROMPT, Work, checked, failed, has_prompt};

pub struct Serial<'a, 'vm> {
    vm: &'vm Vm,
    vcpu: &'a mut Vcpu<'vm>,
    machine: ChildVm,
    /// How much of the output has been read.
    seen: usize,
    /// It takes commands from a mailbox, and not from a shell.
    is_kernel: bool,
    exit_code: Option<i32>,
    work: Work,
}

/// Stops the machine at the end of each line, or once it waits for a command.
struct AtLine<'p> {
    cancel: CancelHandle,
    port: &'p mut AgentPort,
    until: &'static [u8],
}

impl Handler for AtLine<'_> {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        self.port.hypercall(imm, args)
    }

    fn sent(&mut self, output: &[u8]) {
        if output.ends_with(self.until) {
            self.cancel.cancel().expect("the vCPU is there");
        }
    }
}

impl Serial<'_, '_> {
    /// Run until the output ends with `until`, or `end`.
    fn run(&mut self, until: &'static [u8], end: Instant) -> io::Result<Stop> {
        let mut port = AgentPort::new(self.vcpu);
        let mut handler = AtLine {
            cancel: self.vcpu.cancel_handle(),
            port: &mut port,
            until,
        };
        let left = end.saturating_duration_since(Instant::now());
        let stop = if self.is_kernel {
            let mut tap = VirtioTap::new(self.machine.identity().vm().clone(), 256);
            let mut uart = Uart::new(64 << 10);
            let mut tapped = Tapped::new(self.vm, &mut tap, &mut handler).with_uart(&mut uart);
            self.machine.run(self.vcpu, &mut tapped, left)
        } else {
            self.machine.run(self.vcpu, &mut handler, left)
        };
        self.exit_code = port.take_exit_code();
        stop.map_err(failed)
    }

    /// Run until the shell asks for a command after an agent is done, and leave out what it
    /// says until then. It would be taken for the start of the next line otherwise.
    fn finish(&mut self, end: Instant) -> io::Result<()> {
        // The kernel is done with the command once there is its exit code.
        while !self.is_kernel && !has_prompt(&self.output()[self.seen..]) {
            match self.run(PROMPT, end)? {
                Stop::Canceled => {}
                Stop::TimedOut => return Err(io::ErrorKind::TimedOut.into()),
                stop => return Err(failed(format!("the machine has stopped: {stop:?}"))),
            }
        }
        Ok(())
    }

    fn next_line(&mut self, end: Instant) -> io::Result<Option<Vec<u8>>> {
        loop {
            let new = &self.output()[self.seen..];
            if let Some(at) = new.iter().position(|&b| b == b'\n') {
                let line = new[..=at].to_vec();
                self.seen += at + 1;
                return Ok(Some(line));
            }
            if let Some(code) = self.exit_code.take() {
                let digit = b'0' + u8::try_from(code).unwrap_or(9).min(9);
                return Ok(Some(vec![b'.', digit]));
            }
            match self.run(b"\n", end)? {
                Stop::Canceled => {}
                Stop::TimedOut => return Ok(None),
                stop => return Err(failed(format!("the machine has stopped: {stop:?}"))),
            }
        }
    }

    fn output(&self) -> &[u8] {
        self.machine.board().map_or(&[], |board| board.output())
    }
}

/// Boot Linux, and pass it on once its shell is there.
pub fn linux(
    image: &Path,
    initramfs: &Path,
    then: impl FnOnce(Serial<'_, '_>) -> io::Result<()>,
) -> io::Result<()> {
    let image = LinuxImage::parse(&std::fs::read(image)?).map_err(failed)?;
    let initramfs = std::fs::read(initramfs)?;
    let guest = LinuxGuest {
        image: &image,
        initramfs: &initramfs,
        command_line: "console=ttyS0 quiet loglevel=1 panic=-1",
        ram_bytes: LINUX_RAM,
    };
    let mut vm = Vm::new().map_err(failed)?;
    let entry = guest.load(&mut vm).map_err(failed)?;
    let mut vcpu = entry.power_on(&vm).map_err(failed)?;
    let machine = vcpu.checkpoint().and_then(|c| c.vm_fork(1));
    let mut serial = Serial {
        vm: &vm,
        machine: machine.map_err(failed)?.remove(0),
        vcpu: &mut vcpu,
        seen: 0,
        is_kernel: false,
        exit_code: None,
        work: Work::None,
    };
    let stop = serial.run(PROMPT, Instant::now() + BOOT_TIMEOUT)?;
    if stop != Stop::Canceled {
        return Err(failed(format!("Linux did not boot: {stop:?}")));
    }
    serial.seen = serial.output().len();
    then(serial)
}

/// Boot the custom kernel without its devices for agents.
pub fn kernel(elf: &Path, then: impl FnOnce(Serial<'_, '_>) -> io::Result<()>) -> io::Result<()> {
    let image = KernelImage::parse(&std::fs::read(elf)?).map_err(failed)?;
    let mut vm = Vm::new().map_err(failed)?;
    AgentPort::load(&image, &mut vm).map_err(failed)?;
    let mut vcpu = AgentPort::power_on(&image, &vm).map_err(failed)?;
    let machine = vcpu.checkpoint().and_then(|c| c.vm_fork(1));
    let mut serial = Serial {
        vm: &vm,
        machine: machine.map_err(failed)?.remove(0),
        vcpu: &mut vcpu,
        seen: 0,
        is_kernel: true,
        exit_code: None,
        work: Work::None,
    };
    serial.run(b"\n", Instant::now() + BOOT_TIMEOUT)?;
    if serial.exit_code.take() != Some(0) {
        return Err(failed("the kernel did not boot"));
    }
    then(serial)
}

/// The answer that a machine waits for, by what its board had as input when it was saved: one
/// line of hexadecimal digits, and nothing else.
fn saved_answer(input: &[u8]) -> io::Result<Vec<u8>> {
    let line = input.strip_suffix(b"\n");
    let pending = line.and_then(super::unhex);
    checked(pending.ok_or_else(|| failed("it does not wait for an answer"))?)
}

fn in_time(end: Instant) -> io::Result<()> {
    if Instant::now() >= end {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn enqueue(board: &mut ivm_vmm::Board, line: &[u8], end: Instant) -> io::Result<()> {
    in_time(end)?;
    board.send(line).map_err(failed)
}

/// Restore the live input and interrupt state even if checkpointing unwinds.
struct StagedBoard<'a> {
    machine: &'a mut ChildVm,
    original: ivm_vmm::Board,
}

impl Drop for StagedBoard<'_> {
    fn drop(&mut self) {
        if let Some(board) = self.machine.board_mut() {
            std::mem::swap(board, &mut self.original);
        }
    }
}

impl Machine for Serial<'_, '_> {
    fn begin(&mut self, task: &str, strategy: &str, end: Instant) -> io::Result<()> {
        self.work.check_not_open()?;
        in_time(end)?;
        if self.work == Work::Ended {
            self.finish(end)?;
        }
        if self.is_kernel {
            let command = encode(&["serial", task, strategy])?;
            in_time(end)?;
            submit(&mut self.machine, &command).map_err(failed)?;
        } else {
            self.send(format!("agent {task} {strategy}\n").as_bytes(), end)?;
        }
        // Commit the cursor and work transition only after delivery.
        if self.work == Work::Ended {
            self.seen = self.output().len();
        }
        self.work = Work::Open;
        Ok(())
    }

    fn line(&mut self, end: Instant) -> io::Result<Option<Vec<u8>>> {
        let line = self.next_line(end)?;
        if let Some(line) = &line {
            self.work.note(line);
        }
        Ok(line)
    }

    fn send(&mut self, line: &[u8], end: Instant) -> io::Result<()> {
        // It goes to a buffer of the board, and never has to wait.
        let board = self.machine.board_mut();
        let board = board.ok_or_else(|| failed("the machine has no board"))?;
        enqueue(board, line, end)
    }

    fn assume(&mut self, identity: &BranchIdentity, epoch: Epoch) -> io::Result<()> {
        self.machine
            .succeed(identity.clone(), epoch)
            .map_err(failed)
    }

    fn save(&mut self, path: &Path, pending: &[u8]) -> io::Result<Sha256Digest> {
        // Next to the checkpoint there is no room for anything, but the board has some: the
        // answer is in its input for as long as this takes, and in that of its successor,
        // which moves it out again.
        let line = format!("{}\n", super::hex(pending));
        // Staging is local to the checkpoint and has no delivery deadline.
        let board = self.machine.board_mut().ok_or_else(|| failed("no board"))?;
        let mut staged = board.clone();
        if !staged.take_input().is_empty() {
            return Err(failed("the board still has unread input"));
        }
        staged.send(line.as_bytes()).map_err(failed)?;
        let original = std::mem::replace(board, staged);
        let guard = StagedBoard {
            machine: &mut self.machine,
            original,
        };
        let checkpoint = guard.machine.checkpoint().map_err(failed)?;
        drop(guard);
        checkpoint.save(path).map_err(failed)
    }

    fn load(
        &mut self,
        path: &Path,
        id: Sha256Digest,
        identity: &BranchIdentity,
        epoch: Epoch,
    ) -> io::Result<Vec<u8>> {
        let file = CheckpointFile::open(path).map_err(failed)?;
        if file.id() != id {
            return Err(failed("this is another checkpoint"));
        }
        let mut machine = file.load().map_err(failed)?.thaw();
        let board = machine.board_mut().ok_or_else(|| failed("no board"))?;
        let pending = saved_answer(&board.take_input())?;
        // Until all of that is right, the machine stays the one that it is. That includes its
        // rights, which this takes away from it, so nothing may fail after this.
        machine.succeed(identity.clone(), epoch).map_err(failed)?;
        self.machine = machine;
        self.seen = 0;
        self.exit_code = None;
        self.work = Work::Open;
        Ok(pending)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{REPLY_CAPACITY, hex};
    use super::*;

    #[test]
    fn expired_commands_and_answers_leave_the_queue_unchanged() {
        let mut board = ivm_vmm::Board::default();
        for line in [&b"agent t 1\n"[..], b"=1 e 00\n"] {
            let before = board.clone();
            let error = enqueue(&mut board, line, Instant::now()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(board, before);
            enqueue(&mut board, line, Instant::now() + super::BOOT_TIMEOUT).unwrap();
            assert_eq!(board.take_input(), line);
        }
    }

    #[test]
    fn only_a_whole_line_is_a_saved_answer() {
        // As they are saved.
        for answer in [&b"reply"[..], b"", &[7; REPLY_CAPACITY]] {
            let line = format!("{}\n", hex(answer));
            assert_eq!(saved_answer(line.as_bytes()).unwrap(), answer);
        }
        for input in [
            &b""[..],
            b"07",
            b"zz\n",
            b"7\n",
            b" 07\n",
            b"07 \n",
            b"07\r\n",
            b"07\n\n",
            b"07\n07\n",
            b"\n07",
        ] {
            assert!(saved_answer(input).is_err(), "{input:?}");
        }
        let long = format!("{}\n", hex(&[7; REPLY_CAPACITY + 1]));
        assert!(saved_answer(long.as_bytes()).is_err());
    }
}
