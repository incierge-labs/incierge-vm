// SPDX-License-Identifier: Apache-2.0
//! A process with one machine, and the handle to it.
//!
//! macOS gives a process one hardware VM, so whatever is to run at the same time runs
//! in processes of its own. A worker boots its machine before anybody needs it, and
//! then does what it is told in bounded binary frames on its standard input. It never
//! outlives the manager: when that is gone, its input ends, and it exits, also in the
//! middle of a command.
//!
//! What a worker does, it does under a [`Lease`]. It only ever accepts a later epoch
//! than the one before, and refuses requests that name any other than the current.
//! That is not what keeps old results out, which the manager and the sink do, but it
//! stops the work itself.

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use ivm_devices::verifier::{CASE_SIZE, Case, Observation, Relation, Status};
use ivm_devices::{Uart, VirtioTap, Workspace, agent, generation};
use ivm_proto::wire::Writer;
use ivm_proto::{BranchIdentity, Epoch, Sha256Digest, TapEvent, TapEventKind, TaskId};
use ivm_vmm::{
    AgentPort, CheckpointFile, ChildVm, KernelImage, PAGE_SIZE, RamExchange, RamTicket, Stop,
    SysReg, Tapped, Vcpu, Vm, VmCheckpoint, adopt, scrub, submit,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fleet::now_unix_ms;
use crate::governance::Governance;
use crate::sys::ProcessId;

const BOOT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a new process may take until its machine is ready, however busy the host is.
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// How often somebody looks whether a process that starts is still wanted.
const START_CHECK: Duration = Duration::from_millis(10);
/// Output of one command that is kept, in bytes.
const OUTPUT_LIMIT: usize = 64 << 10;
const TAP_CAPACITY: usize = 256;
/// The directory with those of all workers, next to the kernel.
pub(crate) const DEVICES: &str = "devices";
/// What a worker needs besides the heap of its machine: the rest of the guest's RAM,
/// and the process itself.
pub const OVERHEAD_BYTES: u64 = 24 << 20;

/// The right to work on a job, for a limited time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub job: TaskId,
    pub epoch: Epoch,
    pub identity: BranchIdentity,
    pub expires_unix_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Adopt takes a RamTicket by value in the public worker API"
)]
pub enum Request {
    /// Use the machine that has booted.
    Bind(Lease),
    Verify {
        lease: Lease,
        artifact: Vec<u8>,
        expected: Vec<u8>,
        directory: PathBuf,
        timeout_ms: u64,
        kernel: Sha256Digest,
    },
    /// Use one from a file, which has to be the checkpoint `id`, and undamaged. If the
    /// lease is for the same VM, it must be for another execution, and no earlier epoch.
    Load {
        lease: Lease,
        path: PathBuf,
        id: Sha256Digest,
    },
    /// Use one that another worker offers.
    Adopt { lease: Lease, ticket: RamTicket },
    Exec {
        lease: Lease,
        ledger: PathBuf,
        grant_jti: String,
        workspace: PathBuf,
        argv: Vec<String>,
        env: Vec<String>,
        timeout_ms: u64,
    },
    /// Write the machine to a new file.
    Save { lease: Lease, path: PathBuf },
    /// Let these processes have copies of the machine as it is now.
    Offer { lease: Lease, to: Vec<u32> },
    /// Say how much RAM the machine takes up.
    Measure { lease: Lease },
    /// End all offers.
    Withdraw { lease: Lease },
    /// The boot stack before setup, or the stack and remaining RAM after setup.
    PrefixState { lease: Lease, after_setup: bool },
}

/// What came of a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ran {
    /// `None` if it did not complete. The machine is of no use then.
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
    /// Why there is no exit code.
    pub failure: Option<String>,
    pub duration_us: u64,
    pub events: Vec<TapEvent>,
    /// Digests of the files that the command depends on, by path.
    pub reads: Vec<(String, Option<Sha256Digest>)>,
    pub writes: Vec<String>,
    /// The command may depend on something that is not in `reads`.
    pub irregular: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Offered returns a RamTicket by value in the public worker API"
)]
pub enum Response {
    Ready {
        boot_us: u64,
    },
    Done,
    Verified {
        passed: bool,
        digest: Sha256Digest,
        events: Vec<TapEvent>,
    },
    Ran(Box<Ran>),
    Saved(Sha256Digest),
    Offered(RamTicket),
    /// How much of the RAM is not shared, in bytes.
    Bound {
        private_bytes: u64,
    },
    /// How much is in RAM.
    Measured {
        resident_bytes: u64,
    },
    /// The request was made under an epoch that has passed.
    Fenced {
        current: Option<Epoch>,
    },
    /// The machine cannot be loaded, because the file is not what was saved.
    Damaged(String),
    Failed(String),
    PrefixState {
        stack: Vec<u8>,
        ram: Option<Sha256Digest>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("the worker is gone: {0}")]
    Gone(#[from] io::Error),
    #[error("the worker works for epoch {current:?}")]
    Fenced { current: Option<Epoch> },
    #[error("the machine is damaged: {0}")]
    Damaged(String),
    #[error("the worker failed: {0}")]
    Failed(String),
}

type Result<T, E = WorkerError> = std::result::Result<T, E>;

fn failed(e: impl std::fmt::Display) -> WorkerError {
    WorkerError::Failed(e.to_string())
}

/// Where a worker notes that it exists.
pub(crate) fn note(registry: &Path, pid: u32) -> PathBuf {
    registry.join(format!("{pid}.json"))
}

/// Where a worker keeps the files of its devices, which are of no use without it.
fn devices(kernel: &Path, id: &ProcessId) -> PathBuf {
    let root = kernel.parent().unwrap_or(Path::new("."));
    root.join(DEVICES).join(id.file_name())
}

/// Be a worker, until standard input ends. `registry` is the directory in which it
/// notes that it exists, before it does anything else, so that a manager that has
/// lost track can find it. It takes the note back if it ends before it was asked for
/// anything: the next manager may have looked for notes before this one was written.
/// Later than that, the note stays until the process is gone, as that may still write
/// to files.
pub fn serve(kernel: &Path, heap: usize, registry: &Path) -> Result<()> {
    let me = std::process::id();
    let id = serde_json::to_vec(&ProcessId::of(me)?).map_err(failed)?;
    let note = note(registry, me);
    fs::write(&note, id)?;
    let is_used = Arc::new(AtomicBool::new(false));
    let take_back = {
        let is_used = Arc::clone(&is_used);
        move || {
            if !is_used.load(SeqCst) {
                let _ = fs::remove_file(&note);
            }
        }
    };
    let served = work(kernel, heap, is_used, take_back.clone());
    if served.is_err() {
        take_back();
    }
    served
}

/// `on_end` is called when standard input ends, before the process does.
fn work(
    kernel: &Path,
    heap: usize,
    is_used: Arc<AtomicBool>,
    on_end: impl FnOnce() + Send + 'static,
) -> Result<()> {
    let (send, requests) = mpsc::channel();
    thread::spawn(move || {
        let mut input = io::stdin().lock();
        // Even a partial first frame makes the process the manager's
        // responsibility. Only EOF before any request is an unused worker.
        while matches!(io::BufRead::fill_buf(&mut input),Ok(bytes) if !bytes.is_empty()) {
            is_used.store(true, SeqCst);
            let Ok(request) = read_frame::<Request>(&mut input, b"IVMQ") else {
                break;
            };
            if send.send(request).is_err() {
                break;
            }
        }
        on_end();
        // Nobody is there any more to get a result. This also ends the machine.
        std::process::exit(0);
    });
    let elf = fs::read(kernel)?;
    let started = Instant::now();
    let image = KernelImage::parse(&elf).map_err(failed)?;
    let verifier = ivm_oracle::VerifierVm::prepare::<ivm_vmm::Hvf>(&image).map_err(failed)?;
    let mut vm = Vm::new().map_err(failed)?;
    AgentPort::load_with_heap(&image, &mut vm, heap).map_err(failed)?;
    let vcpu = AgentPort::power_on(&image, &vm).map_err(failed)?;
    let power_on = vcpu.checkpoint().map_err(failed)?;
    let mut hardware = Hardware {
        device_root: devices(kernel, &ProcessId::of(std::process::id())?),
        verifier,
        kernel: image.digest(),
        vm: &vm,
        vcpu,
        exchange: None,
        offers: Vec::new(),
        verified: None,
        boot_stack: 0,
    };
    let mut machine = power_on.vm_fork(1).map_err(failed)?.remove(0);
    drop(power_on);
    let mut tap = VirtioTap::new(machine.identity().vm().clone(), TAP_CAPACITY);
    let booted = hardware.go(&mut machine, &mut tap, None, BOOT_TIMEOUT)?;
    if booted.0 != Some(0) {
        return Err(failed("the kernel did not boot"));
    }
    // Pin the stack page before any setup can change the stack pointer.
    let sp = machine.sys_reg(SysReg::SP_EL1);
    hardware.boot_stack = sp - sp % PAGE_SIZE as u64;
    respond(&Response::Ready {
        boot_us: started.elapsed().as_micros() as u64,
    })?;
    let mut bound: Option<Bound> = None;
    let mut spare = Some(machine);
    for request in requests {
        let response = match hardware.handle(request, &mut bound, &mut spare) {
            Ok(response) => response,
            Err(WorkerError::Fenced { current }) => Response::Fenced { current },
            Err(WorkerError::Damaged(why)) => Response::Damaged(why),
            Err(WorkerError::Failed(why)) => Response::Failed(why),
            Err(gone) => return Err(gone),
        };
        respond(&response)?;
    }
    Ok(())
}

const FRAME_LIMIT: usize = 8 << 20;
// A byte takes up to two in a request, so whatever fits a case can also be sent.
const _: () = assert!(4 * CASE_SIZE <= FRAME_LIMIT);

/// What a verifier is shown: the artifact, compared to what must come out.
fn observation(artifact: &[u8], expected: &[u8]) -> Observation {
    Observation {
        relation: Relation::Boundary,
        status: Status::Completed,
        exit: 0,
        base_exit: 0,
        output: artifact.into(),
        base: expected.into(),
    }
}

/// Whether a verifier can be shown both.
pub(crate) fn fits_verifier(artifact: &[u8], expected: &[u8]) -> bool {
    // Before anything is copied.
    if artifact.len().saturating_add(expected.len()) > CASE_SIZE {
        return false;
    }
    let case = Case {
        nonce: [0; 16],
        artifact: Sha256Digest::ZERO,
        observations: vec![observation(artifact, expected)],
    };
    case.encode().is_some()
}

/// How long a command may take that is started now. Nothing is once the lease is over.
fn time_left(lease: &Lease, timeout_ms: u64) -> Result<Duration> {
    let remaining = lease.expires_unix_ms.saturating_sub(now_unix_ms());
    if remaining == 0 {
        return Err(WorkerError::Fenced {
            current: Some(lease.epoch),
        });
    }
    Ok(Duration::from_millis(timeout_ms.min(remaining)))
}

pub(crate) fn write_frame(
    out: &mut impl Write,
    magic: &[u8; 4],
    message: &impl Serialize,
) -> Result<()> {
    let bytes = rmp_serde::to_vec_named(message).map_err(failed)?;
    if bytes.len() > FRAME_LIMIT {
        return Err(failed("worker frame too long"));
    }
    out.write_all(&Writer::new().raw(magic).u16(1).bytes(&bytes).finish())?;
    Ok(out.flush()?)
}

pub(crate) fn read_frame<T: serde::de::DeserializeOwned>(
    input: &mut impl Read,
    magic: &[u8; 4],
) -> Result<T> {
    let mut header = [0; 10];
    input.read_exact(&mut header)?;
    if &header[..4] != magic || header[4..6] != 1u16.to_le_bytes() {
        return Err(failed("invalid worker header"));
    }
    let len = u32::from_le_bytes(header[6..].try_into().unwrap()) as usize;
    if len > FRAME_LIMIT {
        return Err(failed("oversized worker frame"));
    }
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    let mut decoder = rmp_serde::Deserializer::new(io::Cursor::new(bytes));
    let message = T::deserialize(&mut decoder).map_err(failed)?;
    if decoder.position() != len as u64 {
        return Err(failed("trailing worker bytes"));
    }
    Ok(message)
}

fn respond(response: &Response) -> Result<()> {
    write_frame(&mut io::stdout().lock(), b"IVMS", response)
}

/// The machine and what it is for.
struct Bound {
    devices: Governance,
    lease: Lease,
    machine: ChildVm,
    tap: VirtioTap,
}

struct Hardware<'vm> {
    device_root: PathBuf,
    verifier: ivm_oracle::VerifierVm,
    kernel: Sha256Digest,
    vm: &'vm Vm,
    vcpu: Vcpu<'vm>,
    exchange: Option<RamExchange>,
    offers: Vec<u64>,
    /// The epoch for which this has verified something, which took the spare machine.
    verified: Option<Epoch>,
    boot_stack: u64,
}

/// The agent kernel has a one-page stack. Its boot diagnostics include the
/// per-VM tap hash. Compare this page separately against each machine's own
/// baseline. All other RAM is hashed here without copying it to the scheduler.
fn prefix_state(machine: &ChildVm, base: u64, after_setup: bool) -> Result<Response> {
    let mut stack = vec![0; PAGE_SIZE];
    machine.read(base, &mut stack).map_err(failed)?;
    if !after_setup {
        return Ok(Response::PrefixState { stack, ram: None });
    }
    let mut hash = Sha256::new();
    hash.update(base.to_le_bytes());
    hash.update(machine.sys_reg(SysReg::SP_EL1).to_le_bytes());
    let mut buffer = vec![0; PAGE_SIZE];
    for range in machine.ram_ranges() {
        hash.update(range.start.to_le_bytes());
        hash.update(range.end.to_le_bytes());
        for address in range.step_by(PAGE_SIZE) {
            if address == base {
                continue;
            }
            machine.read(address, &mut buffer).map_err(failed)?;
            if address == generation::BASE {
                // The VMM replaces these fields before the next instruction.
                buffer[..generation::LEN].fill(0);
            }
            hash.update(&buffer);
        }
    }
    let ram = Some(Sha256Digest(hash.finalize().into()));
    Ok(Response::PrefixState { stack, ram })
}

/// Only the supervisor owns the pipe. It sends the latest durable renewal
/// with each command, never an authority supplied by guest memory.
fn current(bound: &mut Option<Bound>, lease: Lease) -> Result<&mut Bound> {
    let current = bound.as_ref().map(|b| b.lease.epoch);
    match bound {
        Some(bound)
            if bound.lease.epoch == lease.epoch
                && bound.lease.job == lease.job
                && bound.lease.identity == lease.identity
                && bound.lease.expires_unix_ms <= lease.expires_unix_ms
                && now_unix_ms() < lease.expires_unix_ms =>
        {
            bound.lease = lease;
            Ok(bound)
        }
        _ => Err(WorkerError::Fenced { current }),
    }
}

impl Hardware<'_> {
    fn verify(
        &mut self,
        lease: &Lease,
        artifact: &[u8],
        expected: &[u8],
        directory: &Path,
        timeout_ms: u64,
    ) -> Result<Response> {
        use ivm_devices::{
            BlobStore, DoneGate,
            gate::{Candidate, Judgment, Purpose},
            verifier::{Demand, Layer, Oracle, Rule},
        };
        use ivm_proto::{AgentId, MediaType, Verdict};
        if timeout_ms == 0 {
            return Err(failed("verification deadline expired"));
        }
        fs::create_dir(directory)?;
        let store = BlobStore::open(directory.join("objects"))?;
        let (key, bundle) = ivm_attest::Attestor::create().map_err(failed)?;
        fs::write(directory.join("signing.sealed"), bundle)?;
        let expected_blob = store.put(expected, MediaType::octets())?;
        let purpose = Purpose {
            task: lease.job.clone(),
            objective: expected_blob.clone(),
            constraints: store.put(&self.kernel.0, MediaType::octets())?,
        };
        let gate = DoneGate::create_at(
            &directory.join("gate"),
            Arc::new(key),
            store.clone(),
            purpose,
            lease.epoch,
        )
        .map_err(failed)?;
        let candidate = Candidate {
            task: lease.job.clone(),
            attempt: lease.identity.execution().clone(),
            epoch: lease.epoch,
            artifact: store.put(artifact, MediaType::octets())?,
            claims: expected_blob,
        };
        let (ticket, _) = gate.submit(&candidate).map_err(failed)?;
        let oracle = Oracle::freeze(vec![
            Rule {
                id: 1,
                layer: Layer::Structure,
                relation: Some(Relation::Boundary),
                demand: Demand::Completed,
            },
            Rule {
                id: 2,
                layer: Layer::Domain,
                relation: Some(Relation::Boundary),
                demand: Demand::SameAsBase,
            },
        ])
        .map_err(failed)?;
        let case = gate.begin(&ticket, oracle.digest()).map_err(failed)?;
        let input = Case {
            nonce: case.nonce,
            artifact: candidate.artifact.sha256,
            observations: vec![observation(artifact, expected)],
        };
        let mut stage = ivm_oracle::isolated::Stage {
            vm: self.vm,
            vcpu: &mut self.vcpu,
        };
        // Only now, since all of the above has taken some of the time.
        let timeout = time_left(lease, timeout_ms)?;
        let start = Instant::now();
        let report = self
            .verifier
            .run(
                &mut stage,
                &gate,
                &case,
                &oracle,
                &input.observations,
                timeout,
            )
            .map_err(failed)?;
        // Nothing is concluded or committed for somebody who has lost the job.
        time_left(lease, timeout_ms)?;
        let verdict = if report.stop == Stop::PowerOff && start.elapsed() < timeout {
            oracle.judge(&input).verdict()
        } else {
            Verdict::Unmeasurable
        };
        let evidence = Writer::new()
            .digest(&self.kernel)
            .bytes(&oracle.encode())
            .bytes(&input.encode().ok_or_else(|| failed("case too large"))?)
            .finish();
        let atom = gate
            .conclude(
                &case,
                Judgment {
                    verdict,
                    reason: format!("isolated comparison {:?}", report.stop),
                    evidence,
                    agent: AgentId::new("fleet").map_err(failed)?,
                    parent: None,
                    before: self.kernel,
                    after: candidate.artifact.sha256,
                    duration_us: start.elapsed().as_micros() as u64,
                    cost_micro_usd: 0,
                },
            )
            .map_err(failed)?;
        let passed = match atom.value.verdict() {
            Verdict::Pass => {
                time_left(lease, timeout_ms)?;
                gate.commit(&ticket).map_err(failed)?;
                true
            }
            Verdict::Fail => false,
            _ => return Err(failed("incomplete verifier run")),
        };
        Ok(Response::Verified {
            passed,
            digest: candidate.artifact.sha256,
            events: report.events,
        })
    }

    fn go(
        &mut self,
        machine: &mut ChildVm,
        tap: &mut VirtioTap,
        execution: Option<(&Workspace, &mut Governance, &mut ivm_devices::VirtioWag)>,
        timeout: Duration,
    ) -> Result<(Option<i32>, Vec<u8>, Option<String>)> {
        let mut uart = Uart::new(OUTPUT_LIMIT);
        let mut port = AgentPort::new(&self.vcpu);
        let start = Instant::now();
        let stop = if let Some((workspace, devices, wag)) = execution {
            loop {
                let left = timeout.saturating_sub(start.elapsed());
                if left.is_zero() {
                    break Stop::TimedOut;
                }
                let mut handler = Tapped::new(self.vm, tap, &mut port)
                    .with_uart(&mut uart)
                    .with_workspace(workspace)
                    .with_wag(wag)
                    .with_bus(&mut devices.bus)
                    .map_err(failed)?;
                let stop = machine
                    .run(&mut self.vcpu, &mut handler, left)
                    .map_err(failed)?;
                let Some(request) = devices.checkpoints.take() else {
                    break stop;
                };
                if stop != Stop::Canceled {
                    break stop;
                }
                let id = devices.save_pause(machine, request.seq).map_err(failed)?;
                tap.record(
                    TapEventKind::Lifecycle,
                    Writer::new().text(&request.label).digest(&id).finish(),
                );
            }
        } else {
            let mut handler = Tapped::new(self.vm, tap, &mut port).with_uart(&mut uart);
            machine
                .run(&mut self.vcpu, &mut handler, timeout)
                .map_err(failed)?
        };
        // The end of the command can hide that its time was over just before.
        let is_late = stop == Stop::Canceled && start.elapsed() >= timeout;
        let stop = if is_late { Stop::TimedOut } else { stop };
        let exit_code = port.take_exit_code().filter(|_| stop == Stop::Canceled);
        let failure = exit_code.is_none().then(|| format!("{stop:?}"));
        Ok((exit_code, uart.output().to_vec(), failure))
    }

    fn handle(
        &mut self,
        request: Request,
        bound: &mut Option<Bound>,
        spare: &mut Option<ChildVm>,
    ) -> Result<Response> {
        // The latest epoch that this has worked for, with a machine or as a verifier.
        let latest = bound.as_ref().map(|b| b.lease.epoch).max(self.verified);
        match request {
            Request::Verify {
                lease,
                artifact,
                expected,
                directory,
                timeout_ms,
                kernel,
            } => {
                check_later(latest, &lease)?;
                if kernel != self.kernel || spare.take().is_none() || bound.is_some() {
                    return Err(failed(
                        "verifier needs a fresh machine with the pinned kernel",
                    ));
                }
                // Whatever comes of it.
                self.verified = Some(lease.epoch);
                self.verify(&lease, &artifact, &expected, &directory, timeout_ms)
            }
            Request::Bind(lease) => {
                check_later(latest, &lease)?;
                let machine = spare
                    .take()
                    .ok_or_else(|| failed("the machine was used already"))?;
                bind(self, bound, lease, machine)
            }
            Request::Load { lease, path, id } => {
                check_later(latest, &lease)?;
                let machine = load(&path, id)?.thaw();
                *spare = None;
                bind(self, bound, lease, machine)
            }
            Request::Adopt { lease, ticket } => {
                check_later(latest, &lease)?;
                let machine = adopt(&ticket).map_err(failed)?.thaw();
                *spare = None;
                bind(self, bound, lease, machine)
            }
            Request::Exec {
                lease,
                ledger,
                grant_jti,
                workspace,
                argv,
                env,
                timeout_ms,
            } => {
                let bound = current(bound, lease)?;
                // Only the supervisor supplies the charged grant. No guest
                // argument selects a ledger, a tool or a different budget.
                let ledger = ivm_proto::WagLedger::open(ledger).map_err(failed)?;
                let mut wag = ivm_devices::VirtioWag::new(ledger, grant_jti);
                let command = agent::encode(&argv, &env)
                    .ok_or_else(|| failed("the command is too long for the mailbox"))?;
                let workspace = Workspace::observing(&workspace)?;
                // Names only: values may be secrets.
                let names: Vec<_> = env.iter().filter_map(|e| e.split('=').next()).collect();
                let start = Writer::new()
                    .u8(1)
                    .u64(bound.lease.epoch.0)
                    .text(bound.lease.identity.execution().as_str())
                    .digest(&Sha256Digest::of(
                        &agent::encode(&argv, &[] as &[String])
                            .ok_or_else(|| failed("invalid argv"))?,
                    ));
                let start = names.iter().fold(start, |w, n| w.text(n));
                bound.tap.record(TapEventKind::Exec, start.finish());
                submit(&mut bound.machine, &command).map_err(failed)?;
                let timeout = time_left(&bound.lease, timeout_ms)?;
                let start = Instant::now();
                let (machine, tap) = (&mut bound.machine, &mut bound.tap);
                let (exit_code, output, failure) = self.go(
                    machine,
                    tap,
                    Some((&workspace, &mut bound.devices, &mut wag)),
                    timeout,
                )?;
                let duration_us = start.elapsed().as_micros() as u64;
                // Its arguments and environment must not outlive it.
                scrub(machine).map_err(failed)?;
                let mut events = tap.drain();
                tap.record(
                    TapEventKind::Exec,
                    Writer::new()
                        .u8(2)
                        .u8(exit_code.is_some() as u8)
                        .u32(exit_code.unwrap_or_default() as u32)
                        .text(failure.as_deref().unwrap_or(""))
                        .finish(),
                );
                loop {
                    let more = tap.drain();
                    if more.is_empty() {
                        break;
                    }
                    events.extend(more);
                }
                let access = workspace.access().unwrap_or_default();
                Ok(Response::Ran(Box::new(Ran {
                    exit_code,
                    output,
                    failure,
                    duration_us,
                    events,
                    reads: access.reads.into_iter().collect(),
                    writes: access.writes.into_iter().collect(),
                    irregular: access.irregular,
                })))
            }
            Request::Save { lease, path } => {
                let checkpoint = current(bound, lease)?.machine.checkpoint();
                let id = checkpoint.and_then(|c| c.save(&path)).map_err(failed)?;
                Ok(Response::Saved(id))
            }
            Request::Measure { lease } => {
                let machine = &current(bound, lease)?.machine;
                let resident_bytes = machine.resident_bytes().map_err(failed)? as u64;
                Ok(Response::Measured { resident_bytes })
            }
            Request::PrefixState { lease, after_setup } => prefix_state(
                &current(bound, lease)?.machine,
                self.boot_stack,
                after_setup,
            ),
            Request::Offer { lease, to } => {
                let checkpoint = current(bound, lease)?
                    .machine
                    .checkpoint()
                    .map_err(failed)?;
                let exchange = match &mut self.exchange {
                    Some(exchange) => exchange,
                    none => none.insert(RamExchange::open().map_err(failed)?),
                };
                let ticket = exchange.offer(&checkpoint, &to).map_err(failed)?;
                self.offers.push(ticket.id());
                Ok(Response::Offered(ticket))
            }
            Request::Withdraw { lease } => {
                current(bound, lease)?;
                if let Some(exchange) = &self.exchange {
                    self.offers.drain(..).for_each(|id| exchange.withdraw(id));
                }
                Ok(Response::Done)
            }
        }
    }
}

/// The checkpoint `id`. Whoever has asked for it may have looked at the file before, but
/// that is no reason to trust what is there now.
fn load(path: &Path, id: Sha256Digest) -> Result<VmCheckpoint> {
    let load = || {
        let file = CheckpointFile::open(path)?;
        if file.id() != id {
            return Err(ivm_vmm::Error::InvalidCheckpoint(
                "it is another one".into(),
            ));
        }
        file.load()
    };
    load().map_err(|e| match e {
        ivm_vmm::Error::InvalidCheckpoint(why) => WorkerError::Damaged(why),
        e => failed(e),
    })
}

/// Fails unless `lease` is for a later epoch than `current`, and not over.
fn check_later(current: Option<Epoch>, lease: &Lease) -> Result<()> {
    let is_over = lease.expires_unix_ms <= now_unix_ms();
    if is_over || current.is_some_and(|epoch| epoch >= lease.epoch) {
        return Err(WorkerError::Fenced { current });
    }
    Ok(())
}

fn bind(
    hw: &Hardware<'_>,
    bound: &mut Option<Bound>,
    lease: Lease,
    mut machine: ChildVm,
) -> Result<Response> {
    // The manager only leases a VM again once the worker that had it is gone.
    machine
        .succeed(lease.identity.clone(), lease.epoch)
        .map_err(failed)?;
    let private_bytes = machine.private_bytes().map_err(failed)? as u64;
    let tap = VirtioTap::new(lease.identity.vm().clone(), TAP_CAPACITY);
    // A restored or adopted machine receives fresh host state for this lease.
    fs::create_dir_all(&hw.device_root)?;
    let directory = hw.device_root.join(ivm_proto::random_hex());
    let (signer, bundle) = ivm_attest::Attestor::create().map_err(failed)?;
    let devices = Governance::mount(
        directory,
        ivm_devices::BlobStore::open(hw.device_root.join("objects"))?,
        Arc::new(signer),
        ivm_proto::ExecutionIdentity {
            task: lease.job.clone(),
            branch: lease.identity.clone(),
            epoch: lease.epoch,
            agent: ivm_proto::AgentId::new("fleet").map_err(failed)?,
        },
        hw.kernel,
        hw.vcpu.cancel_handle(),
        None,
        |_| None,
    )?;
    fs::write(devices.directory.join("signing.sealed"), bundle)?;
    *bound = Some(Bound {
        devices,
        lease,
        machine,
        tap,
    });
    Ok(Response::Bound { private_bytes })
}

/// Fails if no machine can have a heap of `heap` bytes.
pub(crate) fn check_heap(heap: u64) -> Result<()> {
    if !heap.is_multiple_of(PAGE_SIZE as u64) || heap > agent::MAX_HEAP {
        return Err(failed(format!("no machine has a heap of {heap} bytes")));
    }
    Ok(())
}

/// How to start a worker.
#[derive(Debug, Clone)]
pub struct Launcher {
    /// A program, signed with the hypervisor entitlement, and its first arguments.
    /// It is given the kernel, the size of the heap and the registry besides, and
    /// has to call [`serve`] with them.
    pub command: Vec<PathBuf>,
    pub kernel: PathBuf,
    pub registry: PathBuf,
}

/// A process with a machine. It is killed when this is dropped.
#[derive(Debug)]
pub struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    id: ProcessId,
    registry: PathBuf,
    devices: PathBuf,
    heap: u64,
    /// How long it took from nothing to a machine that waits for a command.
    pub start_us: u64,
}

fn check_start(unwanted: bool, elapsed: Duration) -> Result<()> {
    if unwanted || elapsed >= START_TIMEOUT {
        return Err(failed("worker startup was cancelled or timed out"));
    }
    Ok(())
}

impl Worker {
    /// Start one, and wait for its machine to boot.
    pub fn spawn(launcher: &Launcher, heap: u64) -> Result<Self> {
        Self::spawn_unless(launcher, heap, || false)
    }

    /// The same, but give up once `is_unwanted`.
    pub(crate) fn spawn_unless(
        launcher: &Launcher,
        heap: u64,
        is_unwanted: impl Fn() -> bool + Send,
    ) -> Result<Self> {
        // If two were started at once, each could inherit the pipes of the other,
        // before they are marked as private, and would not notice their end.
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        check_heap(heap)?;
        let (program, args) = launcher
            .command
            .split_first()
            .ok_or_else(|| failed("there is no command for workers"))?;
        let started = Instant::now();
        check_start(is_unwanted(), started.elapsed())?;
        let turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        check_start(is_unwanted(), started.elapsed())?;
        let mut child = Command::new(program)
            .env_clear()
            .args(args)
            .arg(&launcher.kernel)
            .arg(heap.to_string())
            .arg(&launcher.registry)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        drop(turn);
        let stdin = child.stdin.take().expect("it is piped");
        let stdout = BufReader::new(child.stdout.take().expect("it is piped"));
        let id = ProcessId::of(child.id()).inspect_err(|_| {
            let _ = child.kill();
            let _ = child.wait();
        })?;
        let mut worker = Self {
            child,
            stdin,
            stdout,
            devices: devices(&launcher.kernel, &id),
            id,
            registry: launcher.registry.clone(),
            heap,
            start_us: 0,
        };
        // Nobody else knows the process yet, so nobody else would end it if it says nothing.
        let process = worker.id.clone();
        let (ready, cancelled, is_unwanted) = thread::scope(|scope| -> Result<_> {
            let (done, wait) = mpsc::channel::<()>();
            let watchdog = thread::Builder::new().spawn_scoped(scope, move || {
                while wait.recv_timeout(START_CHECK) == Err(mpsc::RecvTimeoutError::Timeout) {
                    if check_start(is_unwanted(), started.elapsed()).is_err() {
                        process.kill();
                        return (true, is_unwanted);
                    }
                }
                (false, is_unwanted)
            })?;
            let ready = worker.receive();
            drop(done);
            let (cancelled, is_unwanted) = watchdog
                .join()
                .map_err(|_| failed("worker startup watchdog panicked"))?;
            Ok((ready?, cancelled, is_unwanted))
        })?;
        match ready {
            Response::Ready { .. } => {}
            other => return Err(unexpected(&other)),
        }
        // Ready may arrive between polls, even after a cancellation or the deadline.
        let unwanted = cancelled || is_unwanted();
        let elapsed = started.elapsed();
        check_start(unwanted, elapsed)?;
        worker.start_us = elapsed.as_micros() as u64;
        Ok(worker)
    }

    pub fn process(&self) -> &ProcessId {
        &self.id
    }

    pub fn heap(&self) -> u64 {
        self.heap
    }

    fn receive(&mut self) -> Result<Response> {
        match read_frame(&mut self.stdout, b"IVMS")? {
            Response::Fenced { current } => Err(WorkerError::Fenced { current }),
            Response::Damaged(why) => Err(WorkerError::Damaged(why)),
            Response::Failed(why) => Err(WorkerError::Failed(why)),
            response => Ok(response),
        }
    }

    /// Have it do something, and wait until it has.
    pub fn call(&mut self, request: &Request) -> Result<Response> {
        write_frame(&mut self.stdin, b"IVMQ", request)?;
        self.receive()
    }

    /// Have it use a machine. Returns how much of its RAM is not shared.
    pub fn bind(&mut self, request: &Request) -> Result<u64> {
        match self.call(request)? {
            Response::Bound { private_bytes } => Ok(private_bytes),
            other => Err(unexpected(&other)),
        }
    }

    pub fn exec(&mut self, request: &Request) -> Result<Ran> {
        match self.call(request)? {
            Response::Ran(ran) => Ok(*ran),
            other => Err(unexpected(&other)),
        }
    }

    pub fn save(&mut self, lease: Lease, path: &Path) -> Result<Sha256Digest> {
        let path = path.into();
        match self.call(&Request::Save { lease, path })? {
            Response::Saved(id) => Ok(id),
            other => Err(unexpected(&other)),
        }
    }

    /// How much RAM of the host the machine takes up.
    pub fn resident_bytes(&mut self, lease: Lease) -> Result<u64> {
        match self.call(&Request::Measure { lease })? {
            Response::Measured { resident_bytes } => Ok(resident_bytes),
            other => Err(unexpected(&other)),
        }
    }

    pub(crate) fn boot_stack(&mut self, lease: Lease) -> Result<Vec<u8>> {
        match self.call(&Request::PrefixState {
            lease,
            after_setup: false,
        })? {
            Response::PrefixState { stack, ram: None } if stack.len() == PAGE_SIZE => Ok(stack),
            other => Err(unexpected(&other)),
        }
    }

    pub(crate) fn prefix_state(&mut self, lease: Lease) -> Result<(Vec<u8>, Sha256Digest)> {
        match self.call(&Request::PrefixState {
            lease,
            after_setup: true,
        })? {
            Response::PrefixState {
                stack,
                ram: Some(ram),
            } if stack.len() == PAGE_SIZE => Ok((stack, ram)),
            other => Err(unexpected(&other)),
        }
    }

    pub fn offer(&mut self, lease: Lease, to: Vec<u32>) -> Result<RamTicket> {
        match self.call(&Request::Offer { lease, to })? {
            Response::Offered(ticket) => Ok(ticket),
            other => Err(unexpected(&other)),
        }
    }
}

fn unexpected(response: &Response) -> WorkerError {
    if matches!(response, Response::PrefixState { .. }) {
        return failed("unexpected prefix state");
    }
    failed(format!("it has answered {response:?}"))
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        if self.child.wait().is_ok() {
            // Also checkpoints, with what was in the RAM of the guest. What is left after a
            // failure goes when the next manager starts.
            let _ = fs::remove_dir_all(&self.devices);
            let _ = fs::remove_file(note(&self.registry, self.id.pid));
        }
    }
}

/// Kill the workers that a manager has left behind. Returns how many still ran. Fails if
/// one may still run, and keeps its note then, so that the next manager finds it as well.
pub(crate) fn kill_orphans(registry: &Path) -> io::Result<u32> {
    kill_orphans_with(registry, ProcessId::try_kill)
}

fn kill_orphans_with(
    registry: &Path,
    kill: impl Fn(&ProcessId) -> io::Result<bool>,
) -> io::Result<u32> {
    let mut killed = 0;
    for entry in fs::read_dir(registry)? {
        let path = entry?.path();
        let Some(note) = unless_gone(fs::read(&path))? else {
            continue;
        };
        // One that was cut off belongs to a worker that got no further.
        if let Ok(id) = serde_json::from_slice::<ProcessId>(&note) {
            let was_there = kill(&id).map_err(|e| {
                let why = format!(
                    "the worker {} of {} is not killed: {e}",
                    id.pid,
                    path.display()
                );
                io::Error::new(e.kind(), why)
            })?;
            killed += u32::from(was_there);
            // It is not a child of this process, so there is nothing to wait for.
            while was_there && id.is_running()? {
                thread::sleep(Duration::from_millis(1));
            }
        }
        unless_gone(fs::remove_file(&path))?;
    }
    Ok(killed)
}

/// `None` if there is no such file: a worker that was not used has taken its note back.
fn unless_gone<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

#[test]
fn a_worker_must_be_wanted_and_ready_before_the_deadline() {
    let tick = Duration::from_nanos(1);
    check_start(false, START_TIMEOUT - tick).unwrap();
    assert!(check_start(false, START_TIMEOUT).is_err());
    assert!(check_start(false, START_TIMEOUT + tick).is_err());
    assert!(check_start(true, Duration::ZERO).is_err());
}

#[test]
fn binary_worker_rejects_bad_lengths_versions_and_truncations() {
    let mut frame = Vec::new();
    write_frame(&mut frame, b"IVMS", &Response::Done).unwrap();
    assert!(matches!(
        read_frame(&mut &frame[..], b"IVMS"),
        Ok(Response::Done)
    ));
    for n in 0..frame.len() {
        assert!(read_frame::<Response>(&mut &frame[..n], b"IVMS").is_err());
    }
    for offset in [0, 4, 9] {
        let mut bad = frame.clone();
        bad[offset] = 255;
        assert!(read_frame::<Response>(&mut &bad[..], b"IVMS").is_err());
    }
}

#[test]
fn a_worker_that_cannot_be_killed_is_not_forgotten() {
    let registry = tempfile::tempdir().unwrap();
    let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let id = ProcessId::of(child.id()).unwrap();
    let path = note(registry.path(), id.pid);
    fs::write(&path, serde_json::to_vec(&id).unwrap()).unwrap();
    let denied = |_: &ProcessId| Err(io::Error::from_raw_os_error(libc::EPERM));
    assert!(kill_orphans_with(registry.path(), denied).is_err());
    assert!(path.exists() && id.is_alive());

    // Control: it can be, and then nothing is left of it.
    let reaper = thread::spawn(move || child.wait().unwrap());
    assert_eq!(kill_orphans(registry.path()).unwrap(), 1);
    assert!(!reaper.join().unwrap().success());
    assert!(!path.exists());
    // Nor of one that had ended before.
    fs::write(&path, serde_json::to_vec(&id).unwrap()).unwrap();
    assert_eq!(kill_orphans(registry.path()).unwrap(), 0);
    assert!(!path.exists());
}

#[test]
fn a_command_gets_no_more_time_than_is_left_of_the_lease() {
    let lease = |expires_unix_ms| Lease {
        job: TaskId::new("test").unwrap(),
        epoch: Epoch::FIRST,
        identity: BranchIdentity::root(ivm_proto::VmId::mint()),
        expires_unix_ms,
    };
    let now = now_unix_ms();
    let left = time_left(&lease(now + 60_000), 600_000).unwrap();
    assert!(left <= Duration::from_secs(60), "{left:?}");
    let left = time_left(&lease(now + 60_000), 5).unwrap();
    assert_eq!(left, Duration::from_millis(5));
    let over = time_left(&lease(now), 600_000);
    assert!(matches!(over, Err(WorkerError::Fenced { .. })));
}

#[test]
fn whatever_a_verifier_can_be_shown_can_also_be_sent() {
    // The largest there is. Each of these bytes takes two in a request.
    let mut largest = CASE_SIZE / 2;
    while !fits_verifier(&vec![0xff; largest], &vec![0xff; largest]) {
        largest -= 8;
    }
    assert!(largest > CASE_SIZE / 2 - 128);
    let request = Request::Verify {
        lease: Lease {
            job: TaskId::new("test").unwrap(),
            epoch: Epoch::FIRST,
            identity: BranchIdentity::root(ivm_proto::VmId::mint()),
            expires_unix_ms: 42,
        },
        artifact: vec![0xff; largest],
        expected: vec![0xff; largest],
        directory: "/d".into(),
        timeout_ms: 1,
        kernel: Sha256Digest::ZERO,
    };
    write_frame(&mut Vec::<u8>::new(), b"IVMQ", &request).unwrap();
    assert!(!fits_verifier(&vec![0; 64 << 20], b"x"));
}

#[test]
fn worker_request_rejects_trailing_data_and_wrong_direction() {
    let lease = Lease {
        job: TaskId::new("test").unwrap(),
        epoch: Epoch::FIRST,
        identity: BranchIdentity::root(ivm_proto::VmId::mint()),
        expires_unix_ms: 42,
    };
    let mut frame = Vec::new();
    write_frame(&mut frame, b"IVMQ", &Request::Bind(lease.clone())).unwrap();
    let decode = |mut bytes: &[u8]| read_frame::<Request>(&mut bytes, b"IVMQ");
    assert!(matches!(decode(&frame), Ok(Request::Bind(found)) if found == lease));
    for n in 0..frame.len() {
        assert!(decode(&frame[..n]).is_err());
    }
    assert!(read_frame::<Request>(&mut &frame[..], b"IVMS").is_err());
    frame.push(0);
    let len = (frame.len() - 10) as u32;
    frame[6..10].copy_from_slice(&len.to_le_bytes());
    assert!(decode(&frame).is_err());
}
