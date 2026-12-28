// SPDX-License-Identifier: Apache-2.0
//! The inside of a domain: one machine, whose guest gets its log and its console here, and
//! everything else from the supervisor.
//!
//! macOS gives a process one hardware VM, and the hardware of an M1 cannot nest them. So
//! the machines are next to each other, each in a process of its own, and the one that
//! manages the others can only ask for that.

use std::cell::RefCell;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use ivm_devices::bus::{self, Doorbell};
use ivm_devices::{GuestMemory, GuestMemoryMut, Uart, VirtioTap, VmRole, agent};
use ivm_oracle::VerifierVm;
use ivm_proto::{Sha256Digest, VmId};
use ivm_vmm::{
    AgentPort, CheckpointFile, ChildVm, Handler, Hvf, KernelImage, Stop, Tapped, Vcpu, Vm, scrub,
    submit,
};

use crate::channel::{Answer, Channel, Command, Ending, Event, Stopped, deadline};

const BOOT_TIMEOUT: Duration = Duration::from_secs(5);
/// Of what a guest prints, in bytes. More is dropped.
const OUTPUT_LIMIT: usize = 64 << 10;
const TAP_CAPACITY: usize = 256;

pub fn role_name(role: VmRole) -> &'static str {
    match role {
        VmRole::Management => "management",
        VmRole::Worker => "worker",
        VmRole::Verifier => "verifier",
    }
}

fn failed(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Be a domain, until the supervisor is gone. Its end of the channel is standard output.
/// Standard input never has anything, and ends when the supervisor does.
pub fn serve(role: &str, kernel: &Path) -> io::Result<()> {
    std::thread::spawn(|| {
        let _ = io::copy(&mut io::stdin(), &mut io::sink());
        // This also ends a guest that does not stop on its own.
        std::process::exit(0);
    });
    let stream = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    let channel = RefCell::new(Channel::new(stream)?);
    let image = KernelImage::parse(&std::fs::read(kernel)?).map_err(failed)?;
    let role = VmRole::ALL.into_iter().find(|&r| role_name(r) == role);
    match role.ok_or_else(|| failed("there is no such role"))? {
        VmRole::Verifier => judge(&image, &channel),
        _ => execute(&image, &channel),
    }
}

/// Passes calls of the bus on to the supervisor. The guest is stopped in the meantime.
struct Forward<'a> {
    channel: &'a RefCell<Channel>,
    vm: &'a Vm,
    /// Verifiers take no commands.
    port: Option<AgentPort>,
    pause: ivm_vmm::CancelHandle,
    paused: bool,
}

impl Forward<'_> {
    fn ask(&mut self, args: &[u64; 8]) -> io::Result<u64> {
        let doorbell = match Doorbell::read(self.vm, args) {
            Ok(doorbell) => doorbell,
            Err(code) => return Ok(code),
        };
        let mut channel = self.channel.borrow_mut();
        channel.send(&Event::Hypercall {
            frame: doorbell.frame.clone(),
            capacity: doorbell.capacity as u64,
        })?;
        loop {
            match channel.receive()? {
                Answer::Read { address, len } => {
                    let mut bytes = vec![0; len.min(ivm_devices::blobs::MAX_BLOB) as usize];
                    let is_ram = GuestMemory::read(self.vm, address, &mut bytes);
                    channel.send(&Event::Memory(is_ram.then_some(bytes)))?;
                }
                Answer::Code(code) => return Ok(code),
                Answer::Reply { bytes, pause } => {
                    if pause {
                        self.pause.cancel().map_err(failed)?;
                        self.paused = true;
                    }
                    return Ok(doorbell.deliver(self.vm, &bytes));
                }
            }
        }
    }
}

impl Handler for Forward<'_> {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        match (imm, &mut self.port) {
            (bus::HVC_IMM, _) => self.ask(args).unwrap_or_else(|e| {
                // Without the supervisor, nothing here means anything.
                eprintln!("ivm-domain: the supervisor is gone: {e}");
                std::process::exit(1)
            }),
            (_, Some(port)) => port.hypercall(imm, args),
            _ => ivm_vmm::NOT_SUPPORTED,
        }
    }
}

/// The console of a machine, as the guest believes that it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Console {
    /// Verifiers have none, and take no commands either.
    None,
    /// The guest turns it on before each command.
    Off,
    /// It has done so before it was saved in the middle of one.
    On,
}

/// The UART and its transmitter are enabled.
const UART_ON: u64 = 1 | 1 << 8;

/// Run `machine` until something stops it.
fn run(
    vm: &Vm,
    vcpu: &mut Vcpu<'_, Hvf>,
    channel: &RefCell<Channel>,
    machine: &mut ChildVm,
    console: Console,
    timeout: Duration,
) -> io::Result<Stopped> {
    let takes_commands = console != Console::None;
    let mut tap = VirtioTap::new(machine.identity().vm().clone(), TAP_CAPACITY);
    let mut uart = Uart::new(OUTPUT_LIMIT);
    if console == Console::On {
        uart.mmio_write(ivm_devices::uart::CR, 4, UART_ON);
    }
    let mut forward = Forward {
        channel,
        vm,
        port: takes_commands.then(|| AgentPort::new(vcpu)),
        pause: vcpu.cancel_handle(),
        paused: false,
    };
    let mut handler = Tapped::new(vm, &mut tap, &mut forward);
    if takes_commands {
        handler = handler.with_uart(&mut uart);
    }
    let stop = machine.run(vcpu, &mut handler, timeout).map_err(failed)?;
    let exit_code = forward.port.as_mut().and_then(AgentPort::take_exit_code);
    let ending = match (stop, exit_code) {
        (Stop::Canceled, Some(code)) => Ending::Completed(code),
        (Stop::Canceled, None) if forward.paused => Ending::Paused,
        (Stop::PowerOff, _) => Ending::PoweredOff,
        (Stop::TimedOut, _) => Ending::TimedOut,
        (stop, _) => Ending::Failed(format!("{stop:?}")),
    };
    let mut events = tap.drain();
    // If something was lost, the event that says so is still in there.
    events.extend(tap.drain());
    Ok(Stopped {
        ending,
        output: uart.output().to_vec(),
        events,
    })
}

/// Take commands for a machine that runs the kernel in agent mode.
fn execute(image: &KernelImage, channel: &RefCell<Channel>) -> io::Result<()> {
    let mut vm = Vm::new().map_err(failed)?;
    AgentPort::load(image, &mut vm).map_err(failed)?;
    let mut vcpu = AgentPort::power_on(image, &vm).map_err(failed)?;
    let power_on = vcpu.checkpoint().map_err(failed)?;
    let mut machine = power_on.vm_fork(1).map_err(failed)?.remove(0);
    drop(power_on);
    let booted = run(
        &vm,
        &mut vcpu,
        channel,
        &mut machine,
        Console::Off,
        BOOT_TIMEOUT,
    )?;
    if booted.ending != Ending::Completed(0) {
        return Err(failed("the kernel did not boot"));
    }
    channel.borrow_mut().send(&Event::Ready)?;
    loop {
        let command = channel.borrow_mut().receive()?;
        let handle = || -> io::Result<Event> {
            match command {
                Command::Assume { identity, epoch } => {
                    machine.succeed(identity, epoch).map_err(failed)?;
                    Ok(Event::Done)
                }
                Command::Load {
                    path,
                    id,
                    identity,
                    epoch,
                } => {
                    let file = CheckpointFile::open(&path).map_err(failed)?;
                    if file.id() != id {
                        return Err(failed("this is another checkpoint"));
                    }
                    let mut loaded = file.load().map_err(failed)?.thaw();
                    loaded.succeed(identity, epoch).map_err(failed)?;
                    machine = loaded;
                    Ok(Event::Done)
                }
                Command::Run {
                    command,
                    timeout_ms,
                } => {
                    submit(&mut machine, &command).map_err(failed)?;
                    let timeout = Duration::from_millis(timeout_ms);
                    let stopped =
                        run(&vm, &mut vcpu, channel, &mut machine, Console::Off, timeout)?;
                    if matches!(stopped.ending, Ending::Completed(_)) {
                        scrub(&mut machine).map_err(failed)?;
                    }
                    Ok(Event::Stopped(stopped))
                }
                Command::Continue { timeout_ms } => {
                    let timeout = Duration::from_millis(timeout_ms);
                    run(&vm, &mut vcpu, channel, &mut machine, Console::On, timeout)
                        .map(Event::Stopped)
                }
                Command::Save { path } => {
                    let checkpoint = machine.checkpoint().map_err(failed)?;
                    let id: Sha256Digest = checkpoint.save(&path).map_err(failed)?;
                    Ok(Event::Saved(id))
                }
                Command::Judge { .. } => Err(failed("this is no verifier")),
            }
        };
        let event = handle().unwrap_or_else(|e| Event::Failed(e.to_string()));
        channel.borrow_mut().send(&event)?;
    }
}

/// Judge cases, each with a machine of its own.
fn judge(image: &KernelImage, channel: &RefCell<Channel>) -> io::Result<()> {
    let verifier = VerifierVm::prepare::<Hvf>(image).map_err(failed)?;
    let vm = Vm::new().map_err(failed)?;
    let mut vcpu = Vcpu::new(&vm, image.entry(), 0).map_err(failed)?;
    channel.borrow_mut().send(&Event::Ready)?;
    loop {
        let command = channel.borrow_mut().receive()?;
        let event = match command {
            Command::Judge {
                identity,
                epoch,
                oracle,
                case,
                timeout_ms,
            } => {
                let timeout = Duration::from_millis(timeout_ms);
                let mut machine = verifier
                    .load_encoded(identity, epoch, &oracle, &case)
                    .map_err(failed)?;
                run(
                    &vm,
                    &mut vcpu,
                    channel,
                    &mut machine,
                    Console::None,
                    timeout,
                )
                .map(Event::Stopped)
            }
            _ => Err(failed("this is a verifier")),
        };
        let event = event.unwrap_or_else(|e| Event::Failed(e.to_string()));
        channel.borrow_mut().send(&event)?;
    }
}

/// Encode a command for the guest.
pub fn encode(argv: &[impl AsRef<[u8]>]) -> io::Result<Vec<u8>> {
    agent::encode(argv, &[] as &[&str]).ok_or_else(|| failed("the command is too long"))
}

/// A new name for a machine.
pub fn new_vm(role: VmRole) -> VmId {
    let name = format!("{}-{}", role_name(role), ivm_proto::random_hex());
    VmId::new(name).expect("it is well-formed")
}

/// RAM of a guest in another process. Only what that offers can be read, and nothing can be
/// written: replies are delivered over there.
///
/// Once a read got no answer, there are no others: a late answer would be taken for that to
/// the next question.
pub struct RemoteMemory<'a> {
    channel: RefCell<&'a mut Channel>,
    /// When the time of the domain is over, if it is limited.
    end: Option<Instant>,
    lost: RefCell<Option<io::Error>>,
}

/// For one read, however much time the domain has.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

impl<'a> RemoteMemory<'a> {
    pub fn new(channel: &'a mut Channel, end: Option<Instant>) -> Self {
        Self {
            channel: RefCell::new(channel),
            end,
            lost: RefCell::new(None),
        }
    }

    /// Why the other end cannot be talked to any more, if so.
    pub fn into_lost(self) -> Option<io::Error> {
        self.lost.into_inner()
    }

    fn ask(&self, address: u64, len: u64) -> io::Result<Option<Vec<u8>>> {
        let limit = deadline(READ_TIMEOUT);
        let end = self.end.map_or(limit, |end| end.min(limit));
        let left = || end.saturating_duration_since(Instant::now());
        let mut channel = self.channel.borrow_mut();
        channel.send_within(&Answer::Read { address, len }, left())?;
        match channel.receive_within(left(), &mut || None)? {
            Event::Memory(bytes) => Ok(bytes),
            _ => Err(failed("the domain has not said what is in its memory")),
        }
    }
}

impl GuestMemory for RemoteMemory<'_> {
    fn read(&self, address: u64, buf: &mut [u8]) -> bool {
        if self.lost.borrow().is_some() {
            return false;
        }
        match self.ask(address, buf.len() as u64) {
            Ok(Some(bytes)) if bytes.len() == buf.len() => {
                buf.copy_from_slice(&bytes);
                true
            }
            Ok(_) => false,
            Err(error) => {
                self.lost.replace(Some(error));
                false
            }
        }
    }
}

impl GuestMemoryMut for RemoteMemory<'_> {
    fn is_writable(&self, _address: u64, _len: usize) -> bool {
        false
    }

    fn write(&self, _address: u64, _data: &[u8]) -> bool {
        false
    }
}
