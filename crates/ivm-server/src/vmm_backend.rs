// SPDX-License-Identifier: Apache-2.0
//! The [`SandboxBackend`] on real hardware: every VM is a machine of its own on
//! `Hypervisor.framework`, running `ivm-guest-kernel` in agent mode.
//!
//! | A VM's       | is                                      | and forks by        |
//! |--------------|-----------------------------------------|---------------------|
//! | CPU and RAM  | an [`ivm_vmm::ChildVm`]                 | copy-on-write pages |
//! | files        | a directory, behind [`Workspace`]       | `clonefile(2)`      |
//! | log          | a [`VirtioTap`]                         | starting a new one  |
//! | tools        | a [`VirtioWag`], new for each `exec`    |                     |
//!
//! `exec` runs one of the commands that the kernel has built in, such as `write`
//! or `call`; there are no processes, so `stderr` only ever holds what the host
//! has to say. Tool calls that a command makes are charged to the grant of the
//! `exec`, on top of its own cost, and it is the grant that they are judged by,
//! not the `tool` and `reversibility` the `exec` was requested with.
//!
//! A command that does not complete, because it ran out of time or crashed the
//! machine, has no exit code, and its machine is put back to where it was before
//! the command. What the command did to files, budget and log stays done.
//!
//! An irreversible tool is only called at once if the VM is neither a fork nor
//! was ever rewound. For all others the call is held in an [`EffectOutbox`] until
//! the branch is accepted, since several branches could make the same call.
//!
//! macOS gives a process one hardware VM, so there is one `VmmBackend` in a
//! process at a time, and its machines take turns: all operations but `tap_read`
//! wait for the `exec` that is running, whichever VM it is in.
//!
//! The RAM of a VM that is [suspended](SandboxBackend::suspend) is in a file, from
//! which it is mapped again, page by page, when the VM is used next. Pages that a
//! snapshot or another VM shares stay in RAM as long as those need them.
//!
//! Like with [`DirBackend`](crate::DirBackend), only the WAG ledger survives a
//! restart. Snapshots are kept until then unless released.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ivm_devices::{
    BlobStore, Shelf, VmRole,
    io::{Destination, Network},
};
use ivm_devices::{Policy, Secret, Uart, VirtioTap, VirtioWag, Workspace, agent, redact};
use ivm_driver::{SnapshotStore, clone_tree, tree};
use ivm_lifecycle::governance::{Governance, HostDevices};
use ivm_proto::{AgentId, ExecutionIdentity, TaskId};
use ivm_proto::{
    BackendError, BranchIdentity, DiffEntry, EffectOutbox, ExecReceipt, ExecRequest, ForkRequest,
    HeldEffect, Reversibility, SandboxBackend, Sha256Digest, SnapshotId, TapEvent, TapEventKind,
    VmId, VmSpec, WagError, WagLedger, random_hex,
};
use ivm_vmm::{
    AgentPort, CancelHandle, CheckpointFile, ChildVm, KernelImage, Stop, Tapped, Vcpu, Vm,
    VmCheckpoint, scrub, submit,
};
use serde_json::{Value, json};

use crate::process::OUTPUT_LIMIT;
use crate::state::{self, Assignment, Gate, Watcher, check_guest_exec, lock, now_unix};

/// Far more than a boot takes, which is less than a millisecond.
const BOOT_TIMEOUT: Duration = Duration::from_secs(5);
/// Events that one command can log. Those beyond are counted, see
/// [`ivm_devices::TapRing`].
const TAP_CAPACITY: usize = 256;

/// Performs a call, given the request and the secret of the tool.
pub type ToolHandler = dyn Fn(&[u8], &[u8]) -> Result<Vec<u8>, String> + Send + Sync;

/// A tool that guests can use through [`VirtioWag`], if their grant permits.
#[derive(Clone)]
pub struct HostTool {
    /// Also the scope that the grant must include.
    pub name: String,
    pub policy: Policy,
    /// Never gets into a guest. See [`VirtioWag::register_with_secret`].
    pub secret: Option<Secret>,
    /// All VMs wait while it runs, and nothing interrupts it.
    pub handler: Arc<ToolHandler>,
}

impl HostTool {
    fn call(&self, request: &[u8]) -> Result<Vec<u8>, String> {
        let secret = self.secret.as_ref().map_or(&[][..], Secret::bytes);
        run_handler(&*self.handler, request, secret)
    }
}

/// A bug in one tool must not take down the thread, and all VMs.
fn run_handler(handler: &ToolHandler, request: &[u8], secret: &[u8]) -> Result<Vec<u8>, String> {
    catch_unwind(AssertUnwindSafe(|| handler(request, secret)))
        .unwrap_or_else(|_| Err("the tool panicked".into()))
}

/// A region of a guest's RAM: where it is, and a copy of it.
pub type RamRegion = (Range<u64>, Vec<u8>);

/// What `tap_read` returns. It outlives the VMs, and is apart from them so that
/// it can be read during an `exec`.
type Logs = Mutex<HashMap<VmId, Vec<TapEvent>>>;

/// Work for the thread that owns the hardware VM, which cannot leave it.
type Job = Box<dyn FnOnce(&mut Hardware) + Send>;

type Controls = Arc<Mutex<HashMap<VmId, HostDevices>>>;

pub struct VmmBackend {
    kernel_digest: Sha256Digest,
    controls: Controls,
    /// `None` only while dropping.
    jobs: Option<mpsc::Sender<Job>>,
    thread: Option<JoinHandle<()>>,
    logs: Arc<Logs>,
    tools: Arc<[HostTool]>,
    gate: Arc<Gate>,
    /// Stops the guest that is running.
    cancel: CancelHandle,
}

impl VmmBackend {
    /// Use `root` for all VM state. It is created if missing, must be empty, and
    /// has to be on an APFS volume, as must everything VMs are seeded from.
    /// `kernel` is the ELF file of `ivm-guest-kernel`.
    ///
    /// Fails if the process lacks the hypervisor entitlement or has a VM.
    pub fn new(
        root: impl AsRef<Path>,
        ledger: WagLedger,
        kernel: &[u8],
        tools: Vec<HostTool>,
    ) -> Result<Self, BackendError> {
        let mut names = BTreeSet::new();
        if let Some(tool) = tools.iter().find(|t| !names.insert(&t.name)) {
            let why = format!("there are two tools named {:?}", tool.name);
            return Err(BackendError::InvalidRequest(why));
        }
        let image = KernelImage::parse(kernel).map_err(|e| hypervisor(e.into()))?;
        let root = state::claim(root.as_ref(), &["vms", "parked"])?;
        let store = SnapshotStore::open(root.join("store"))?;
        let logs = Arc::new(Logs::default());
        let files = Files {
            root,
            store,
            next: 0,
        };

        let (jobs, queue) = mpsc::channel::<Job>();
        let (ready, started) = mpsc::channel();
        let shared_logs = Arc::clone(&logs);
        let tools: Arc<[HostTool]> = tools.into();
        let shared_tools = Arc::clone(&tools);
        let gate = Arc::<Gate>::default();
        let shared_gate = Arc::clone(&gate);
        let thread = thread::Builder::new()
            .name("ivm-hardware".into())
            .spawn(move || {
                let mut vm = match load(&image) {
                    Ok(vm) => vm,
                    Err(e) => return drop(ready.send(Err(e))),
                };
                let hardware = Hardware::new(
                    &mut vm,
                    &image,
                    files,
                    ledger,
                    shared_tools,
                    shared_logs,
                    shared_gate,
                );
                match hardware {
                    Ok(mut hardware) => {
                        // Fails if `new` is gone, and then so is the queue.
                        let _ = ready.send(Ok((
                            hardware.vcpu.cancel_handle(),
                            hardware.controls.clone(),
                        )));
                        queue.iter().for_each(|job| job(&mut hardware));
                    }
                    Err(e) => drop(ready.send(Err(e))),
                }
            })?;
        // If this fails, the thread is about to end, or has.
        let (cancel, controls) = started.recv().map_err(|_| gone())??;
        Ok(Self {
            kernel_digest: Sha256Digest::of(kernel),
            controls,
            jobs: Some(jobs),
            thread: Some(thread),
            logs,
            tools,
            gate,
            cancel,
        })
    }

    /// A copy of all RAM of `vm`, for audits of what got into the guest.
    pub fn read_ram(&self, vm: &VmId) -> Result<Vec<RamRegion>, BackendError> {
        let vm = vm.clone();
        self.on_hardware(move |hw| hw.read_ram(&vm))
    }

    /// Provision a sibling with host-selected destinations and no worker WAG.
    pub fn create_management(
        &self,
        spec: VmSpec,
        destinations: std::collections::BTreeMap<String, Destination>,
    ) -> Result<(), BackendError> {
        let assignment = state::assignment();
        self.on_hardware(move |hw| {
            hw.gated(move |hw| hw.create_vm(&spec, Some(destinations), assignment.as_ref()))
        })
    }

    fn on_hardware<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Hardware) -> Result<T, BackendError> + Send + 'static,
    ) -> Result<T, BackendError> {
        let (reply, result) = mpsc::channel();
        let job: Job = Box::new(move |hw| drop(reply.send(job(hw))));
        let jobs = self.jobs.as_ref().ok_or_else(gone)?;
        jobs.send(job).map_err(|_| gone())?;
        result.recv().map_err(|_| gone())?
    }
}

impl Drop for VmmBackend {
    /// Waits for the hardware VM to be destroyed, so that there can be another.
    fn drop(&mut self) {
        self.jobs = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// After a panic on the hardware thread the state of the VMs is unknown, so the
/// thread is not restarted.
fn gone() -> BackendError {
    BackendError::Hypervisor("the hardware thread has died".into())
}

fn hypervisor(error: ivm_vmm::Error) -> BackendError {
    BackendError::Hypervisor(error.to_string())
}

fn load(image: &KernelImage) -> Result<Vm, BackendError> {
    let mut vm = Vm::new().map_err(hypervisor)?;
    AgentPort::load(image, &mut vm).map_err(hypervisor)?;
    Ok(vm)
}

impl SandboxBackend for VmmBackend {
    fn create_management(
        &self,
        spec: &VmSpec,
        destinations: ivm_proto::backend::Destinations,
    ) -> Result<(), BackendError> {
        let destinations = destinations
            .into_iter()
            .map(|(name, endpoint)| {
                (
                    name,
                    Destination {
                        address: endpoint.address,
                        cost_micro_usd: endpoint.cost_micro_usd,
                        media: Default::default(),
                    },
                )
            })
            .collect();
        self.create_management(spec.clone(), destinations)
    }

    fn control_device(
        &self,
        vm: &VmId,
        control: ivm_proto::backend::DeviceControl,
    ) -> Result<Option<Vec<u8>>, BackendError> {
        use ivm_proto::backend::DeviceControl::*;
        let controls = lock(&self.controls);
        let devices = controls
            .get(vm)
            .ok_or_else(|| BackendError::VmNotFound(vm.clone()))?;
        match control {
            ConsoleInput { bytes } => {
                if !devices.console.type_in(&bytes) {
                    return Err(BackendError::InvalidRequest(
                        "too much console input waits".into(),
                    ));
                }
            }
            ConsoleOutput => return Ok(Some(devices.console.take_output())),
            IpcSend { bytes } => {
                if !devices.ipc.send(&bytes) {
                    return Err(BackendError::InvalidRequest(
                        "IPC full or message too large".into(),
                    ));
                }
            }
            IpcReceive => return Ok(devices.ipc.receive()),
            Pull { ref device } | Reconnect { ref device } => {
                let (_, plug) = devices
                    .plugs
                    .iter()
                    .find(|(id, _)| id.name() == device)
                    .ok_or_else(|| BackendError::InvalidRequest(format!("no device {device}")))?;
                if matches!(control, Pull { .. }) {
                    plug.pull()
                } else {
                    plug.reconnect()
                }
            }
        }
        Ok(None)
    }

    fn create(&self, spec: &VmSpec) -> Result<(), BackendError> {
        let (spec, assignment) = (spec.clone(), state::assignment());
        self.on_hardware(move |hw| hw.create(&spec, assignment.as_ref()))
    }

    fn workspace_root(&self, vm: &VmId) -> Result<std::path::PathBuf, BackendError> {
        let vm = vm.clone();
        self.on_hardware(move |hw| Ok(live(&mut hw.vms, &vm)?.workspace.clone()))
    }

    fn export_base(
        &self,
        vm: &VmId,
        base: Option<&SnapshotId>,
        dest: &Path,
    ) -> Result<Option<PathBuf>, BackendError> {
        let (vm, base, dest) = (vm.clone(), base.cloned(), dest.to_owned());
        self.on_hardware(move |hw| {
            state::check_export(&hw.files.root, &dest)?;
            check_usable(&vm, live(&mut hw.vms, &vm)?)?;
            base.map(|id| hw.files.store.verified_tree(&hw.snapshot_of(&id)?.tree))
                .transpose()
        })
    }

    fn snapshot(&self, vm: &VmId) -> Result<SnapshotId, BackendError> {
        let vm = vm.clone();
        self.on_hardware(move |hw| hw.snapshot(&vm))
    }

    fn release_snapshot(&self, id: &SnapshotId) -> Result<(), BackendError> {
        let id = id.clone();
        self.on_hardware(move |hw| hw.release_snapshot(&id))
    }

    fn fork(&self, req: &ForkRequest) -> Result<(), BackendError> {
        let (req, assignment) = (req.clone(), state::assignment());
        self.on_hardware(move |hw| hw.fork(&req, assignment.as_ref()))
    }

    fn exec(&self, req: &ExecRequest) -> Result<ExecReceipt, BackendError> {
        let (req, deadline, check) = (req.clone(), state::deadline(), state::start_check());
        let watcher = state::watcher();
        self.on_hardware(move |hw| hw.exec(&req, deadline, check.as_ref(), watcher.as_deref()))
    }

    /// Also works during an `exec`, whose events appear when it ends, and after
    /// the VM was destroyed.
    fn tap_read(&self, vm: &VmId, from_seq: u64) -> Result<Vec<TapEvent>, BackendError> {
        let logs = lock(&self.logs);
        let log = logs
            .get(vm)
            .ok_or_else(|| BackendError::VmNotFound(vm.clone()))?;
        let start = usize::try_from(from_seq).unwrap_or(usize::MAX);
        Ok(log.get(start..).unwrap_or_default().to_vec())
    }

    fn diff(&self, vm: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>, BackendError> {
        let (vm, base) = (vm.clone(), base.clone());
        self.on_hardware(move |hw| hw.diff(&vm, &base))
    }

    fn rollback(&self, vm: &VmId, to: &SnapshotId) -> Result<(), BackendError> {
        let (vm, to) = (vm.clone(), to.clone());
        self.on_hardware(move |hw| hw.rollback(&vm, &to))
    }

    fn destroy(&self, vm: &VmId) -> Result<(), BackendError> {
        let vm = vm.clone();
        self.on_hardware(move |hw| hw.destroy(&vm))
    }

    /// Waits for the `exec` that is running.
    fn suspend(&self, vm: &VmId) -> Result<(), BackendError> {
        let vm = vm.clone();
        self.on_hardware(move |hw| hw.suspend(&vm))
    }

    fn resume(&self, vm: &VmId) -> Result<(), BackendError> {
        let vm = vm.clone();
        self.on_hardware(move |hw| hw.resume(&vm))
    }

    fn environment_digest(&self) -> Option<Sha256Digest> {
        Some(self.kernel_digest)
    }

    fn reassign(&self, identity: &ExecutionIdentity) -> Result<(), BackendError> {
        let identity = identity.clone();
        self.on_hardware(move |hw| {
            let sandbox = live(&mut hw.vms, identity.branch.vm())?;
            if sandbox.machine.identity().authority() != identity.branch.authority() {
                return Err(BackendError::InvalidRequest(
                    "branch authority changed".into(),
                ));
            }
            if sandbox.machine.identity() != &identity.branch {
                sandbox
                    .machine
                    .succeed(identity.branch.clone(), identity.epoch)
                    .map_err(hypervisor)?;
            }
            sandbox
                .devices
                .bus
                .rebind(identity)
                .map_err(|e| BackendError::Hypervisor(e.to_string()))
        })
    }

    /// Waits for the `exec` that is running.
    fn identity(&self, vm: &VmId) -> Result<BranchIdentity, BackendError> {
        let vm = vm.clone();
        self.on_hardware(move |hw| Ok(live(&mut hw.vms, &vm)?.machine.identity().clone()))
    }

    /// Interrupts the guest, but not a tool that the host is running for it.
    fn set_halted(&self, halted: bool) -> Result<(), BackendError> {
        if halted {
            self.gate.halt(|| self.cancel.cancel().map_err(hypervisor))
        } else {
            self.gate.open();
            Ok(())
        }
    }

    fn attach_outbox(&self, outbox: Arc<dyn EffectOutbox>) {
        // Fails only if the thread has died, and with it all guests.
        let _ = self.on_hardware(move |hw| {
            hw.outbox = Some(outbox);
            Ok(())
        });
    }

    fn perform_held(&self, tool: &str, request: &[u8]) -> Result<Vec<u8>, BackendError> {
        let found = self.tools.iter().find(|t| t.name == tool);
        let found = found
            .ok_or_else(|| BackendError::InvalidRequest(format!("there is no tool {tool:?}")))?;
        let secrets = || self.tools.iter().filter_map(|t| t.secret.as_ref());
        match found.call(request) {
            Ok(mut response) => {
                redact(&mut response, secrets());
                Ok(response)
            }
            Err(error) => {
                let mut error = error.into_bytes();
                redact(&mut error, secrets());
                let error = String::from_utf8_lossy(&error).into_owned();
                Err(std::io::Error::other(error).into())
            }
        }
    }
}

fn device_error(e: impl std::fmt::Display) -> BackendError {
    BackendError::Hypervisor(e.to_string())
}

/// `assignment` says whom the VM is for. Without one, it has a task and an agent of its own.
fn mount(
    hw: &Hardware<'_>,
    assignment: Option<&Assignment>,
    machine: &ChildVm,
    grant: &str,
    parent: Option<&Shelf>,
    management: Option<std::collections::BTreeMap<String, Destination>>,
) -> Result<Governance, BackendError> {
    let directory = hw.files.root.join(format!("devices-{}", random_hex()));

    let store = BlobStore::open(hw.files.root.join("objects"))?;
    let Assignment { task, agent, epoch } = match assignment {
        Some(assignment) => assignment.clone(),
        None => {
            let name = machine.identity().vm().as_str();
            Assignment {
                task: TaskId::new(name).map_err(device_error)?,
                agent: AgentId::new(name).map_err(device_error)?,
                epoch: machine.epoch(),
            }
        }
    };
    let identity = ExecutionIdentity {
        task,
        branch: machine.identity().clone(),
        agent,
        epoch,
    };
    let mounted = Governance::mount(
        directory.clone(),
        store,
        hw.signer.clone(),
        identity,
        Sha256Digest::of(grant.as_bytes()),
        hw.vcpu.cancel_handle(),
        parent,
        |shelf| {
            management.map(|destinations| {
                let secrets = hw.tools.iter().filter_map(|t| t.secret.clone()).collect();
                Network::new(
                    hw.ledger.clone(),
                    grant,
                    destinations,
                    secrets,
                    shelf.clone(),
                )
                .polling()
            })
        },
    );
    if mounted.is_err() {
        // Nobody knows its name any more.
        let _ = tree::remove(&directory);
    }
    Ok(mounted?)
}

/// Remove the workspace of a VM that has not come to be.
fn abandon(workspace: &Path) {
    if let Err(e) = tree::remove(workspace) {
        eprintln!("ivm: {}: {e}", workspace.display());
    }
}

struct Sandbox {
    devices: Governance,
    /// Paused, waiting for a command. If the VM is parked, this only has the right
    /// identity, and is otherwise a machine that was never run and takes up nothing.
    machine: ChildVm,
    parked: Option<Parked>,
    /// It has stopped in the middle of a command and was not put back, so nothing can go on
    /// from here.
    interrupted: bool,
    workspace: PathBuf,
    tap: VirtioTap,
}

/// A machine in a file.
struct Parked {
    path: PathBuf,
    id: Sha256Digest,
}

struct Snapshot {
    machine: VmCheckpoint,
    /// In the [`SnapshotStore`], which names snapshots by content.
    tree: SnapshotId,
}

struct Files {
    root: PathBuf,
    store: SnapshotStore,
    next: u64,
}

impl Files {
    /// Numbered rather than named after the VM: ids that differ only in case
    /// would collide on a case-insensitive filesystem.
    fn new_workspace(&mut self, source: Option<&Path>) -> Result<PathBuf, BackendError> {
        let path = self.root.join("vms").join(self.next.to_string());
        self.next += 1;
        match source {
            Some(source) => clone_tree(source, &path)?,
            None => fs::create_dir(&path)?,
        }
        Ok(path)
    }
}

/// Everything that lives on the hardware thread.
struct Hardware<'vm> {
    controls: Controls,
    // One host identity per supervisor. Each machine has a distinct signed
    // purpose and journal, and none receives the host's key material.
    signer: Arc<ivm_attest::Attestor>,
    vm: &'vm Vm,
    /// The machine that is on it between two runs is of no interest: it has
    /// never been run.
    vcpu: Vcpu<'vm>,
    /// A machine that is about to execute its first instruction.
    power_on: VmCheckpoint,
    memory_bytes: u64,
    files: Files,
    ledger: WagLedger,
    tools: Arc<[HostTool]>,
    outbox: Option<Arc<dyn EffectOutbox>>,
    gate: Arc<Gate>,
    /// `None` once destroyed, as ids are not reused.
    vms: HashMap<VmId, Option<Sandbox>>,
    snapshots: HashMap<SnapshotId, Snapshot>,
    logs: Arc<Logs>,
}

fn live<'a>(
    vms: &'a mut HashMap<VmId, Option<Sandbox>>,
    id: &VmId,
) -> Result<&'a mut Sandbox, BackendError> {
    vms.get_mut(id)
        .and_then(Option::as_mut)
        .ok_or_else(|| BackendError::VmNotFound(id.clone()))
}

/// Fails if only a rollback can bring the machine of `sandbox` back to work.
fn check_usable(id: &VmId, sandbox: &Sandbox) -> Result<(), BackendError> {
    if sandbox.interrupted {
        return Err(BackendError::Hypervisor(format!(
            "vm {id} has stopped in the middle of a command: roll it back, or destroy it"
        )));
    }
    Ok(())
}

/// Have `machine` be `identity`, in the epoch of its task if it is known whom it is for. The
/// guest calls its devices in the epoch of its machine, so both have to be in the same one.
fn assign(
    machine: &mut ChildVm,
    identity: BranchIdentity,
    assignment: Option<&Assignment>,
) -> Result<(), BackendError> {
    let assigned = match assignment {
        Some(assignment) => machine.succeed(identity, assignment.epoch),
        None => machine.assume_identity(identity),
    };
    assigned.map_err(hypervisor)
}

/// Why a command has ended whose machine has stopped because of `stop`. The time that it takes
/// to exchange machines is not part of what the machine was given, so it can be over all the
/// same. Whoever has halted everything comes first.
fn ended_by(stop: Stop, is_halted: bool, is_over: bool) -> Stop {
    match stop {
        Stop::Canceled if is_over && !is_halted => Stop::TimedOut,
        stop => stop,
    }
}

fn only_child(checkpoint: &VmCheckpoint) -> Result<ChildVm, BackendError> {
    let mut children = checkpoint.vm_fork(1).map_err(hypervisor)?;
    Ok(children.pop().expect("asked for one"))
}

/// Move what the tap has logged to where `tap_read` finds it. Returns the head
/// of the log.
fn publish(logs: &Logs, id: &VmId, tap: &mut VirtioTap) -> Sha256Digest {
    let mut logs = lock(logs);
    let log = logs.entry(id.clone()).or_default();
    // Draining logs an event itself if any were lost.
    loop {
        let events = tap.drain();
        if events.is_empty() {
            return tap.head();
        }
        log.extend(events);
    }
}

impl<'vm> Hardware<'vm> {
    fn new(
        vm: &'vm mut Vm,
        image: &KernelImage,
        files: Files,
        ledger: WagLedger,
        tools: Arc<[HostTool]>,
        logs: Arc<Logs>,
        gate: Arc<Gate>,
    ) -> Result<Self, BackendError> {
        let vm: &'vm Vm = vm;
        let vcpu = AgentPort::power_on(image, vm).map_err(hypervisor)?;
        let power_on = vcpu.checkpoint().map_err(hypervisor)?;
        let memory_bytes = vm.ram_ranges().iter().map(|r| r.end - r.start).sum();
        let (signer, bundle) = ivm_attest::Attestor::create().map_err(device_error)?;
        let key_file = fs::File::create_new(files.root.join("signing.sealed"))?;
        std::io::Write::write_all(&mut &key_file, &bundle)?;
        key_file.sync_all()?;
        fs::File::open(&files.root)?.sync_all()?;
        Ok(Self {
            controls: Default::default(),
            signer: Arc::new(signer),
            vm,
            vcpu,
            power_on,
            memory_bytes,
            files,
            ledger,
            tools,
            outbox: None,
            gate,
            vms: HashMap::new(),
            snapshots: HashMap::new(),
            logs,
        })
    }

    fn check_grant(&self, jti: &str) -> Result<(), WagError> {
        self.ledger.status(jti)?.check_usable(now_unix())
    }

    fn check_new(&self, id: &VmId) -> Result<(), BackendError> {
        if self.vms.contains_key(id) {
            return Err(BackendError::VmExists(id.clone()));
        }
        Ok(())
    }

    fn insert(&mut self, id: &VmId, mut sandbox: Sandbox) {
        publish(&self.logs, id, &mut sandbox.tap);
        lock(&self.controls).insert(id.clone(), sandbox.devices.host.clone());
        self.vms.insert(id.clone(), Some(sandbox));
    }

    /// Run `op`, which can run guests, unless the backend is halted.
    fn gated<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let running = self.gate.enter()?;
        let result = op(self);
        running.finish(|| self.vcpu.discard_cancel());
        result
    }

    fn create(
        &mut self,
        spec: &VmSpec,
        assignment: Option<&Assignment>,
    ) -> Result<(), BackendError> {
        self.gated(|hw| hw.create_vm(spec, None, assignment))
    }

    fn create_vm(
        &mut self,
        spec: &VmSpec,
        management: Option<std::collections::BTreeMap<String, Destination>>,
        assignment: Option<&Assignment>,
    ) -> Result<(), BackendError> {
        if spec.dependency_source.is_some() {
            return Err(BackendError::InvalidRequest(
                "dependency_source requires LinuxVmmBackend".into(),
            ));
        }
        let needed = self.memory_bytes;
        if spec.vcpus != 1 || spec.memory_bytes < needed {
            return Err(BackendError::InvalidRequest(format!(
                "this backend's VMs have 1 vCPU and {needed} bytes of RAM"
            )));
        }
        let source = match &spec.source {
            Some(source) => Some(state::check_source(&self.files.root, source)?),
            None => None,
        };
        self.check_grant(&spec.grant_jti)?;
        self.check_new(&spec.id)?;

        let mut machine = only_child(&self.power_on)?;
        let identity = BranchIdentity::root(spec.id.clone());
        assign(&mut machine, identity, assignment)?;
        let mut tap = VirtioTap::new(spec.id.clone(), TAP_CAPACITY);
        tap.observe(
            TapEventKind::Lifecycle,
            json!({"event": "created", "spec": spec}),
        );
        self.boot(&mut machine, &mut tap)?;
        let workspace = self.files.new_workspace(source.as_deref())?;
        if spec.strip_git_future_history {
            state::strip_git_future_history(&workspace).inspect_err(|_| abandon(&workspace))?;
        }
        let devices = mount(
            self,
            assignment,
            &machine,
            &spec.grant_jti,
            None,
            management,
        )
        .inspect_err(|_| abandon(&workspace))?;
        let sandbox = Sandbox {
            devices,
            machine,
            parked: None,
            interrupted: false,
            workspace,
            tap,
        };
        self.insert(&spec.id, sandbox);
        Ok(())
    }

    /// Run the kernel from its entry point until it asks for its first command.
    fn boot(&mut self, machine: &mut ChildVm, tap: &mut VirtioTap) -> Result<(), BackendError> {
        let mut uart = Uart::new(OUTPUT_LIMIT as usize);
        let mut port = AgentPort::new(&self.vcpu);
        let start = Instant::now();
        let mut handler = Tapped::new(self.vm, tap, &mut port).with_uart(&mut uart);
        let stop = machine
            .run(&mut self.vcpu, &mut handler, BOOT_TIMEOUT)
            .map_err(hypervisor)?;
        let elapsed = start.elapsed();
        if port.take_exit_code() != Some(0) {
            let console = String::from_utf8_lossy(uart.output());
            let why = format!("the kernel did not boot: {stop:?}, console: {console}");
            return Err(BackendError::Hypervisor(why));
        }
        tap.observe(
            TapEventKind::Lifecycle,
            json!({
                "event": "booted",
                "duration_us": elapsed.as_micros() as u64,
                "console": String::from_utf8_lossy(uart.output()),
            }),
        );
        Ok(())
    }

    fn suspend(&mut self, id: &VmId) -> Result<(), BackendError> {
        let mut stand_in = only_child(&self.power_on)?;
        let path = self.files.root.join("parked").join(random_hex());
        let sandbox = live(&mut self.vms, id)?;
        if sandbox.parked.is_some() {
            return Ok(());
        }
        // What the last command was given must not get to the disk.
        scrub(&mut sandbox.machine).map_err(hypervisor)?;
        let resident_bytes = sandbox.machine.resident_bytes().map_err(hypervisor)?;
        // No copy can pass for the execution that it is of. This is none: the machine ends once
        // it is saved, and what comes back is the execution that the engine knows, in the epoch
        // that it had.
        let away = sandbox.machine.checkpoint_to_move();
        let saved = away.and_then(|c| c.save(&path));
        let checkpoint = saved.map_err(|e| {
            let _ = fs::remove_file(&path);
            hypervisor(e)
        })?;
        let (identity, epoch) = (sandbox.machine.identity().clone(), sandbox.machine.epoch());
        stand_in.succeed(identity, epoch).map_err(hypervisor)?;
        sandbox.machine = stand_in;
        sandbox.parked = Some(Parked {
            path,
            id: checkpoint,
        });
        sandbox.tap.observe(
            TapEventKind::Lifecycle,
            json!({"event": "suspended", "checkpoint": checkpoint, "reclaimed_bytes": resident_bytes}),
        );
        publish(&self.logs, id, &mut sandbox.tap);
        Ok(())
    }

    /// Get the machine back from its file, if that is where it is.
    fn resume(&mut self, id: &VmId) -> Result<(), BackendError> {
        let sandbox = live(&mut self.vms, id)?;
        let Some(parked) = &sandbox.parked else {
            return Ok(());
        };
        let file = CheckpointFile::open(&parked.path).map_err(hypervisor)?;
        if file.id() != parked.id {
            let why = format!("the RAM of vm {id} was replaced while it was suspended");
            return Err(BackendError::Hypervisor(why));
        }
        let mut machine = file.load().map_err(hypervisor)?.thaw();
        // The file says nothing about what it may do. The machine that was saved has
        // ended, and this one goes on as the same execution: nothing was repeated or
        // undone, and what it has asked for is recorded under that name.
        let (identity, epoch) = (sandbox.machine.identity().clone(), sandbox.machine.epoch());
        machine.succeed(identity, epoch).map_err(hypervisor)?;
        sandbox.machine = machine;
        // The mapping keeps the contents.
        fs::remove_file(&parked.path)?;
        sandbox.parked = None;
        sandbox
            .tap
            .observe(TapEventKind::Lifecycle, json!({"event": "resumed"}));
        publish(&self.logs, id, &mut sandbox.tap);
        Ok(())
    }

    fn snapshot(&mut self, id: &VmId) -> Result<SnapshotId, BackendError> {
        self.resume(id)?;
        let sandbox = live(&mut self.vms, id)?;
        check_usable(id, sandbox)?;
        scrub(&mut sandbox.machine).map_err(hypervisor)?;
        let snapshot = Snapshot {
            machine: sandbox.machine.checkpoint().map_err(hypervisor)?,
            tree: self.files.store.capture(&sandbox.workspace)?,
        };
        // Not by content: the state of a machine includes its clock.
        // Nor by number, as the next run would use the same ones again.
        let name = SnapshotId::new(format!("vmm-{}", random_hex()))
            .expect("a prefix and digits form a valid id");
        sandbox.tap.observe(
            TapEventKind::Lifecycle,
            json!({"event": "snapshot", "snapshot": name, "tree": snapshot.tree}),
        );
        publish(&self.logs, id, &mut sandbox.tap);
        self.snapshots.insert(name.clone(), snapshot);
        Ok(name)
    }

    fn release_snapshot(&mut self, id: &SnapshotId) -> Result<(), BackendError> {
        // Machine checkpoints have unique names, but identical workspaces
        // share an APFS tree. Both are owned by this hardware thread.
        let tree = self.snapshot_of(id)?.tree.clone();
        let shared = self
            .snapshots
            .iter()
            .any(|(other, snapshot)| other != id && snapshot.tree == tree);
        if !shared {
            self.files.store.remove_unreferenced(&tree)?;
        }
        self.snapshots.remove(id);
        Ok(())
    }

    fn fork(
        &mut self,
        req: &ForkRequest,
        assignment: Option<&Assignment>,
    ) -> Result<(), BackendError> {
        self.gated(|hw| hw.fork_vm(req, assignment))
    }

    fn fork_vm(
        &mut self,
        req: &ForkRequest,
        assignment: Option<&Assignment>,
    ) -> Result<(), BackendError> {
        let granted = self.check_grant(&req.grant_jti);
        let is_new = self.check_new(&req.child);
        self.resume(&req.parent)?;
        let parent = live(&mut self.vms, &req.parent)?;
        if let Err(e) = granted {
            parent.tap.observe(
                TapEventKind::Denied,
                json!({"op": "fork", "request": req, "error": e}),
            );
            publish(&self.logs, &req.parent, &mut parent.tap);
            return Err(e.into());
        }
        is_new?;
        check_usable(&req.parent, parent)?;

        if parent.devices.bus.role() != VmRole::Worker {
            return Err(BackendError::InvalidRequest(
                "management machines require supervisor provisioning".into(),
            ));
        }
        let shelf = parent.devices.shelf.clone();
        scrub(&mut parent.machine).map_err(hypervisor)?;
        let checkpoint = parent.machine.checkpoint().map_err(hypervisor)?;
        let mut machine = only_child(&checkpoint)?;
        // An identity of its own, but by the name that was asked for.
        let identity = machine.identity().clone().named(req.child.clone());
        assign(&mut machine, identity, assignment)?;
        let workspace = self.files.new_workspace(Some(&parent.workspace))?;
        let devices = mount(
            self,
            assignment,
            &machine,
            &req.grant_jti,
            Some(&shelf),
            None,
        )
        .inspect_err(|_| abandon(&workspace))?;
        // Nothing can be taken back from the log, so only once there is a child.
        let parent = live(&mut self.vms, &req.parent)?;
        parent.tap.observe(
            TapEventKind::Lifecycle,
            json!({"event": "forked", "request": req}),
        );
        publish(&self.logs, &req.parent, &mut parent.tap);
        let mut tap = VirtioTap::new(req.child.clone(), TAP_CAPACITY);
        tap.observe(
            TapEventKind::Lifecycle,
            json!({"event": "forked_from", "request": req}),
        );
        let sandbox = Sandbox {
            devices,
            machine,
            parked: None,
            interrupted: false,
            workspace,
            tap,
        };
        self.insert(&req.child, sandbox);
        Ok(())
    }

    /// The tools, for calls that are charged to the grant `jti`. What was charged for them is
    /// added to `charged`, unless the call is held, as whoever holds it records that.
    fn wag(&self, jti: &str, identity: &BranchIdentity, charged: &Arc<AtomicU64>) -> VirtioWag {
        let mut wag = VirtioWag::new(self.ledger.clone(), jti);
        if !identity.may_act_irreversibly() {
            let (outbox, identity) = (self.outbox.clone(), identity.clone());
            let charged = Arc::clone(charged);
            wag.hold_irreversible(move |call| {
                let cost = call.cost_micro_usd;
                let held = match &outbox {
                    None => Err("there is no outbox to hold it in".into()),
                    Some(outbox) => outbox.hold(HeldEffect {
                        vm: identity.vm().clone(),
                        execution: identity.execution().clone(),
                        tool: call.tool,
                        grant_jti: call.jti,
                        cost_micro_usd: cost,
                        request: call.request,
                    }),
                };
                // It only fails if neither the call nor its cost is on record.
                held.inspect_err(|_| {
                    charged.fetch_add(cost, Ordering::SeqCst);
                })
            });
        }
        for tool in &*self.tools {
            let handler = Arc::clone(&tool.handler);
            let (charged, cost) = (Arc::clone(charged), tool.policy.cost_micro_usd);
            // It is only called once the ledger has charged the call.
            let handler = move |request: &[u8], secret: &[u8]| {
                charged.fetch_add(cost, Ordering::SeqCst);
                run_handler(&*handler, request, secret)
            };
            match tool.secret.clone() {
                Some(secret) => {
                    wag.register_with_secret(&tool.name, tool.policy, secret, handler);
                }
                None => wag.register(&tool.name, tool.policy, move |r| handler(r, &[])),
            }
        }
        wag
    }

    /// The task that it is for ends at `deadline`, which can be before its turn has come. Until
    /// then, other things can change as well, which `check` knows about. `watcher` hears of the
    /// charge, and before the machine is put back.
    fn exec(
        &mut self,
        req: &ExecRequest,
        deadline: Option<u64>,
        check: Option<&state::StartCheck>,
        watcher: Option<&Watcher>,
    ) -> Result<ExecReceipt, BackendError> {
        self.gated(|hw| hw.exec_command(req, deadline, check, watcher))
    }

    fn exec_command(
        &mut self,
        req: &ExecRequest,
        deadline: Option<u64>,
        check: Option<&state::StartCheck>,
        watcher: Option<&Watcher>,
    ) -> Result<ExecReceipt, BackendError> {
        self.resume(&req.vm)?;
        let identity = live(&mut self.vms, &req.vm)?.machine.identity().clone();
        let of_tools = Arc::<AtomicU64>::default();
        let mut wag = self.wag(&req.grant_jti, &identity, &of_tools);
        let sandbox = live(&mut self.vms, &req.vm)?;
        check_guest_exec(req)?;
        check_usable(&req.vm, sandbox)?;
        let env: Vec<_> = req.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let command = agent::encode(&req.argv, &env).ok_or_else(|| {
            let limit = agent::MAILBOX_SIZE;
            BackendError::InvalidRequest(format!("argv and env exceed {limit} bytes"))
        })?;
        // All that can fail on the host's side does so before the charge.
        let before = sandbox.machine.checkpoint().map_err(hypervisor)?;
        let workspace = Workspace::open(&sandbox.workspace)?;

        // Names only: values may be secrets, and the tap is readable.
        let env_names: Vec<_> = req.env.keys().collect();
        let summary = json!({
            "grant_jti": req.grant_jti,
            "tool": req.tool,
            "reversibility": req.reversibility,
            "argv": req.argv,
            "env_names": env_names,
            "timeout_ms": req.timeout_ms,
            "cost_micro_usd": req.cost_micro_usd,
        });
        if req.reversibility == Reversibility::Irreversible && !identity.may_act_irreversibly() {
            let e = BackendError::Uncommitted(req.vm.clone());
            sandbox.tap.observe(
                TapEventKind::Denied,
                json!({"op": "exec", "request": summary, "error": e.to_string()}),
            );
            publish(&self.logs, &req.vm, &mut sandbox.tap);
            return Err(e);
        }
        // Whatever was halted meanwhile must not be charged.
        if let Err(e) =
            state::check_start(req, deadline, check).and_then(|()| self.gate.check_open())
        {
            sandbox.tap.observe(
                TapEventKind::Denied,
                json!({"op": "exec", "request": summary, "error": e.to_string()}),
            );
            publish(&self.logs, &req.vm, &mut sandbox.tap);
            return Err(e);
        }
        if let Err(e) = self.ledger.authorize(
            &req.grant_jti,
            &req.tool,
            req.reversibility,
            req.cost_micro_usd,
            now_unix(),
        ) {
            sandbox.tap.observe(
                TapEventKind::Denied,
                json!({"op": "exec", "request": summary, "error": e}),
            );
            publish(&self.logs, &req.vm, &mut sandbox.tap);
            return Err(e.into());
        }
        if let Some(watcher) = watcher {
            watcher.note_charge(req.cost_micro_usd);
        }
        sandbox.tap.observe(
            TapEventKind::Exec,
            json!({"phase": "start", "request": summary}),
        );

        let mut uart = Uart::new(OUTPUT_LIMIT as usize);
        let mut port = AgentPort::new(&self.vcpu);
        let start = Instant::now();
        let timeout = state::time_left(req, deadline);
        let result = submit(&mut sandbox.machine, &command).and_then(|()| {
            let devices = &mut sandbox.devices;
            let mut assigned = devices.bus.identity().clone();
            if assigned.branch != identity || assigned.epoch != sandbox.machine.epoch() {
                assigned.branch = identity.clone();
                assigned.epoch = sandbox.machine.epoch();
                devices
                    .bus
                    .rebind(assigned)
                    .map_err(|e| ivm_vmm::Error::File(std::io::Error::other(e.to_string())))?;
            }
            loop {
                // run_once consumed the pause. A later cancel belongs to the host
                // and must remain pending even if it races this check.
                if self.gate.is_halted() {
                    return Ok(Stop::Canceled);
                }
                if start.elapsed() >= timeout {
                    return Ok(Stop::TimedOut);
                }
                let mut handler =
                    Tapped::new(self.vm, &mut sandbox.tap, &mut port).with_uart(&mut uart);
                if devices.bus.role() == VmRole::Worker {
                    handler = handler.with_wag(&mut wag).with_workspace(&workspace);
                }
                let mut handler = handler
                    .with_bus(&mut devices.bus)
                    .map_err(|e| ivm_vmm::Error::File(std::io::Error::other(e)))?;
                let stop = sandbox.machine.run(
                    &mut self.vcpu,
                    &mut handler,
                    timeout.saturating_sub(start.elapsed()),
                )?;
                let Some(request) = devices.checkpoints.take() else {
                    let is_over = start.elapsed() >= timeout;
                    return Ok(ended_by(stop, self.gate.is_halted(), is_over));
                };
                if stop != Stop::Canceled {
                    return Ok(stop);
                }
                if self.gate.is_halted() {
                    return Ok(Stop::Canceled);
                }
                // It was stopped for the pause, but it is the time that ends the command.
                if start.elapsed() >= timeout {
                    return Ok(Stop::TimedOut);
                }
                let id = devices.save_pause(&mut sandbox.machine, request.seq)?;
                sandbox.tap.record(
                    TapEventKind::Lifecycle,
                    ivm_proto::wire::Writer::new()
                        .text(&request.label)
                        .digest(&id)
                        .finish(),
                );
            }
        });
        let duration_ms = start.elapsed().as_millis() as u64;
        // Before anything else can fail.
        if let Some(watcher) = watcher {
            watcher.note_tool_charges(of_tools.load(Ordering::SeqCst));
        }
        // Makes room for what is logged below, whatever the guest has logged.
        publish(&self.logs, &req.vm, &mut sandbox.tap);

        let exit_code = port
            .take_exit_code()
            .filter(|_| matches!(result, Ok(Stop::Canceled)));
        let mut stderr = String::new();
        if exit_code.is_none() {
            stderr = match &result {
                Ok(stop) => format!("the machine stopped: {stop:?}\n"),
                Err(e) => format!("the machine failed: {e}\n"),
            };
            sandbox.interrupted = true;
            match watcher.map_or(Ok(()), Watcher::before_rewind) {
                Ok(()) => {
                    // The guest will not remember what it did, and may do it again.
                    let mut restored = only_child(&before)?;
                    // Another execution of the same task, in the same epoch.
                    let (identity, epoch) = (identity.rewind(), sandbox.machine.epoch());
                    restored.succeed(identity, epoch).map_err(hypervisor)?;
                    sandbox.machine = restored;
                    sandbox.interrupted = false;
                    sandbox.tap.observe(
                        TapEventKind::Lifecycle,
                        json!({"event": "machine_restored", "reason": stderr.trim_end()}),
                    );
                }
                Err(e) => {
                    // It stays the same execution, which has done all that it has asked for.
                    // Otherwise that could still be accepted, although it was undone.
                    sandbox.tap.observe(
                        TapEventKind::Lifecycle,
                        json!({"event": "machine_interrupted", "reason": stderr.trim_end(),
                               "error": e.to_string()}),
                    );
                    stderr += &format!("the machine was not put back: {e}\n");
                }
            }
        }
        let timed_out = matches!(result, Ok(Stop::TimedOut));
        let stream = |bytes: &[u8], lost: u64| json!({"len": bytes.len() as u64 + lost, "lost": lost, "sha256": Sha256Digest::of(bytes)});
        sandbox.tap.observe(
            TapEventKind::Exec,
            json!({
                "phase": if result.is_ok() { "exit" } else { "failed" },
                "exit_code": exit_code,
                "timed_out": timed_out,
                "duration_ms": duration_ms,
                "stdout": stream(uart.output(), uart.lost()),
                "stderr": stream(stderr.as_bytes(), 0),
            }),
        );
        let tap_head = publish(&self.logs, &req.vm, &mut sandbox.tap);
        result.map_err(hypervisor)?;
        Ok(ExecReceipt {
            vm: req.vm.clone(),
            exit_code,
            timed_out,
            stdout: uart.output().to_vec(),
            stderr: stderr.into_bytes(),
            duration_ms,
            cost_micro_usd: req.cost_micro_usd,
            tap_head,
        })
    }

    fn snapshot_of(&self, id: &SnapshotId) -> Result<&Snapshot, BackendError> {
        self.snapshots
            .get(id)
            .ok_or_else(|| BackendError::SnapshotNotFound(id.clone()))
    }

    fn diff(&mut self, id: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>, BackendError> {
        let workspace = live(&mut self.vms, id)?.workspace.clone();
        let base = self.snapshot_of(base)?;
        self.files.store.diff(&base.tree, &workspace)
    }

    /// Restores the RAM, the CPU and the files. The log goes on, and what was
    /// spent stays spent.
    fn rollback(&mut self, id: &VmId, to: &SnapshotId) -> Result<(), BackendError> {
        let workspace = live(&mut self.vms, id)?.workspace.clone();
        self.snapshot_of(to)?;
        self.resume(id)?;
        let epoch = live(&mut self.vms, id)?.machine.epoch();
        let snapshot = self.snapshot_of(to)?;
        debug_assert!(
            snapshot.machine.identity().vm() != id || snapshot.machine.epoch() <= epoch,
            "a snapshot of vm {id} is from a later epoch than the vm"
        );
        let mut machine = only_child(&snapshot.machine)?;
        // Last of what can fail, and atomic.
        self.files.store.rollback(&workspace, &snapshot.tree)?;
        let sandbox = live(&mut self.vms, id)?;
        let identity = sandbox.machine.identity().rewind();
        // This cannot fail: it is a new execution, and the epoch of a VM stays the same. How far
        // it may go back is kept for each VM, so if this is a snapshot of another one, the epoch
        // of that does not matter. It has to come after the files: it takes the rights of the VM
        // from the machine that would have to go on without them if those could not be put back.
        machine.succeed(identity, epoch).map_err(hypervisor)?;
        sandbox.machine = machine;
        sandbox.interrupted = false;
        sandbox.tap.observe(
            TapEventKind::Lifecycle,
            json!({"event": "rolled_back", "snapshot": to}),
        );
        publish(&self.logs, id, &mut sandbox.tap);
        Ok(())
    }

    fn destroy(&mut self, id: &VmId) -> Result<(), BackendError> {
        // All that can fail comes first, and can be repeated: as long as anything is left, the
        // VM exists, and can be destroyed again.
        let sandbox = live(&mut self.vms, id)?;
        let missing_is_fine = |result: std::io::Result<()>| match result {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        missing_is_fine(tree::remove(&sandbox.workspace))?;
        // With the disk, the journal of the gate, and the checkpoints. Nobody else knows its
        // name.
        missing_is_fine(tree::remove(&sandbox.devices.directory))?;
        // Last, as a VM that stays for now cannot go on without its RAM.
        if let Some(parked) = &sandbox.parked {
            missing_is_fine(fs::remove_file(&parked.path))?;
        }
        let mut sandbox = self
            .vms
            .get_mut(id)
            .and_then(Option::take)
            .ok_or_else(|| BackendError::VmNotFound(id.clone()))?;
        lock(&self.controls).remove(id);
        let event: Value = json!({"event": "destroyed"});
        sandbox.tap.observe(TapEventKind::Lifecycle, event);
        publish(&self.logs, id, &mut sandbox.tap);
        Ok(())
    }

    fn read_ram(&mut self, id: &VmId) -> Result<Vec<RamRegion>, BackendError> {
        self.resume(id)?;
        let machine = &live(&mut self.vms, id)?.machine;
        let copy = |range: Range<u64>| {
            let mut bytes = vec![0; (range.end - range.start) as usize];
            machine.read(range.start, &mut bytes).map_err(hypervisor)?;
            Ok((range, bytes))
        };
        machine.ram_ranges().into_iter().map(copy).collect()
    }
}

#[cfg(test)]
#[path = "../../ivm-vmm/tests/common/guest_elf.rs"]
mod guest_elf;

/// A backend with one VM, and a command that has the VM ask for a checkpoint. A process can
/// only have one hardware VM, so tests take turns.
#[cfg(test)]
fn pausing() -> (
    std::sync::MutexGuard<'static, ()>,
    tempfile::TempDir,
    VmmBackend,
    VmId,
    ExecRequest,
) {
    use ivm_proto::{
        WagGrant,
        bus::{Device, Function, payload},
    };
    static TURN: Mutex<()> = Mutex::new(());
    let turn = lock(&TURN);
    let root = tempfile::tempdir().unwrap();
    let ledger = WagLedger::create(root.path().join("ledger")).unwrap();
    ledger
        .issue_root(
            WagGrant {
                jti: "test".into(),
                parent_jti: None,
                tool_scopes: ["exec".to_string()].into(),
                reversibility: Reversibility::Reversible,
                exp_unix: u64::MAX,
                cost_cap_micro_usd: 10,
            },
            0,
        )
        .unwrap();
    let backend =
        VmmBackend::new(root.path().join("vm"), ledger, guest_elf::elf(), vec![]).unwrap();
    let id = VmId::mint();
    backend
        .create(&VmSpec {
            dependency_source: None,
            strip_git_future_history: false,
            id: id.clone(),
            grant_jti: "test".into(),
            vcpus: 1,
            memory_bytes: 1 << 20,
            source: None,
        })
        .unwrap();
    let f = Function::CheckpointRequest;
    let body = ivm_proto::wire::Writer::new().text("pause").finish();
    let request = ExecRequest {
        vm: id.clone(),
        grant_jti: "test".into(),
        tool: "exec".into(),
        reversibility: Reversibility::Reversible,
        cost_micro_usd: 1,
        timeout_ms: 5000,
        env: Default::default(),
        argv: vec![
            "bus".into(),
            (f.op() as u8).to_string(),
            (f.class() as u8).to_string(),
            String::new(),
            String::from_utf8(payload(Device::Checkpoint, f, &body)).unwrap(),
        ],
    };
    (turn, root, backend, id, request)
}

#[test]
fn releasing_machine_checkpoints_removes_only_the_last_shared_tree() {
    crate::hardware::require_hvf!();
    let (_turn, root, backend, vm, _) = pausing();
    let first = backend.snapshot(&vm).unwrap();
    let second = backend.snapshot(&vm).unwrap();
    assert_ne!(first, second);
    let count = || {
        fs::read_dir(root.path().join("vm/store/snapshots"))
            .unwrap()
            .count()
    };
    assert_eq!(count(), 1);
    backend.release_snapshot(&second).unwrap();
    assert_eq!(count(), 1);
    assert!(matches!(
        backend.rollback(&vm, &second),
        Err(BackendError::SnapshotNotFound(_))
    ));
    backend.rollback(&vm, &first).unwrap();
    backend.release_snapshot(&first).unwrap();
    assert_eq!(count(), 0);
    assert!(matches!(
        backend.release_snapshot(&first),
        Err(BackendError::SnapshotNotFound(_))
    ));
    assert!(matches!(
        backend.diff(&vm, &first),
        Err(BackendError::SnapshotNotFound(_))
    ));
}

#[test]
fn a_command_whose_time_is_up_during_a_pause_has_timed_out() {
    crate::hardware::require_hvf!();
    let (_turn, _root, backend, id, mut request) = pausing();
    // Control: with time left, a pause does not end the command.
    let receipt = backend.exec(&request).unwrap();
    assert_eq!((receipt.exit_code, receipt.timed_out), (Some(0), false));
    request.timeout_ms = 500;
    let vm = id.clone();
    backend
        .on_hardware(move |hw| {
            let cancel = hw.vcpu.cancel_handle();
            live(&mut hw.vms, &vm)?
                .devices
                .checkpoints
                .pause_with(move || {
                    cancel.cancel().unwrap();
                    thread::sleep(Duration::from_millis(600));
                });
            Ok(())
        })
        .unwrap();
    let receipt = backend.exec(&request).unwrap();
    assert_eq!((receipt.exit_code, receipt.timed_out), (None, true));
    let log = backend.tap_read(&id, 0).unwrap();
    let last: Value = serde_json::from_slice(&log.last().unwrap().payload).unwrap();
    assert_eq!(last["timed_out"], true);
}

#[test]
fn a_command_that_completes_too_late_has_timed_out() {
    assert_eq!(ended_by(Stop::Canceled, false, true), Stop::TimedOut);
    // Controls: in time it has completed, and a halt is not a matter of time.
    assert_eq!(ended_by(Stop::Canceled, false, false), Stop::Canceled);
    assert_eq!(ended_by(Stop::Canceled, true, true), Stop::Canceled);
    assert_eq!(ended_by(Stop::PowerOff, false, true), Stop::PowerOff);
}

#[test]
fn a_command_whose_task_is_over_when_its_turn_comes_does_not_start() {
    crate::hardware::require_hvf!();
    let (_turn, _root, backend, id, request) = pausing();
    // The kernel has logged its own boot as an execution, before any command.
    let booted = backend.tap_read(&id, 0).unwrap().len() as u64;
    let log = || backend.tap_read(&id, booted).unwrap();
    let started = || {
        log()
            .iter()
            .filter(|e| e.kind == TapEventKind::Exec)
            .count()
    };
    let (busy, wait) = mpsc::channel();
    let deadline = now_unix() + 1;
    thread::scope(|scope| {
        scope.spawn(|| {
            // As a long command of another VM would.
            backend
                .on_hardware(move |_| {
                    busy.send(()).unwrap();
                    thread::sleep(Duration::from_millis(1200));
                    Ok(())
                })
                .unwrap();
        });
        wait.recv_timeout(Duration::from_secs(3)).unwrap();
        let late = state::until(Some(deadline), || backend.exec(&request)).unwrap_err();
        assert!(late.to_string().contains("deadline"), "{late}");
    });
    assert_eq!(started(), 0);
    assert_eq!(log().last().unwrap().kind, TapEventKind::Denied);
    // Nor does one that whoever has sent it does not permit any more.
    let refuse: state::StartCheck =
        Arc::new(|| Err(BackendError::InvalidRequest("the goal has changed".into())));
    let stale = state::checked(refuse, || backend.exec(&request)).unwrap_err();
    assert!(stale.to_string().contains("goal"), "{stale}");
    assert_eq!(started(), 0);
    // Control: with time left, it runs.
    let in_time = state::until(Some(now_unix() + 60), || backend.exec(&request));
    assert_eq!(in_time.unwrap().exit_code, Some(0));
    assert!(started() > 0);
}

#[test]
fn a_machine_is_only_put_back_once_its_execution_is_fenced() {
    crate::hardware::require_hvf!();
    let (_turn, _root, backend, id, request) = pausing();
    let base = backend.snapshot(&id).unwrap();
    let spin = ExecRequest {
        argv: vec!["spin".into()],
        timeout_ms: 50,
        ..request.clone()
    };
    let old = backend.identity(&id).unwrap();
    let refusing = Arc::new(Watcher::new(|| {
        Err(std::io::Error::other("disk full").into())
    }));
    let receipt = state::watched(Arc::clone(&refusing), || backend.exec(&spin)).unwrap();
    assert_eq!((receipt.exit_code, receipt.timed_out), (None, true));
    let stderr = String::from_utf8(receipt.stderr).unwrap();
    assert!(stderr.contains("disk full"), "{stderr}");
    assert_eq!(refusing.charged(), Some(1));
    // Nothing was undone, and nothing goes on from there.
    assert_eq!(backend.identity(&id).unwrap(), old);
    let unused = Arc::new(Watcher::new(|| Ok(())));
    state::watched(Arc::clone(&unused), || backend.exec(&request)).unwrap_err();
    assert_eq!(unused.charged(), None);
    backend.snapshot(&id).unwrap_err();
    backend.rollback(&id, &base).unwrap();
    assert_eq!(backend.exec(&request).unwrap().exit_code, Some(0));

    // Control: once it is fenced, the machine is put back, and lives on.
    let old = backend.identity(&id).unwrap();
    let receipt = state::watched(Arc::new(Watcher::new(|| Ok(()))), || backend.exec(&spin));
    assert!(receipt.unwrap().timed_out);
    assert_ne!(backend.identity(&id).unwrap().execution(), old.execution());
    assert_eq!(backend.exec(&request).unwrap().exit_code, Some(0));
}

#[test]
fn devices_know_whom_their_machine_works_for() {
    crate::hardware::require_hvf!();
    let (_turn, _root, backend, id, request) = pausing();
    let assignment = Assignment {
        task: TaskId::new("task-beta").unwrap(),
        agent: AgentId::new("agent-c").unwrap(),
        epoch: ivm_proto::Epoch(7),
    };
    let (made, child) = (VmId::mint(), VmId::mint());
    let spec = VmSpec {
        dependency_source: None,
        strip_git_future_history: false,
        id: made.clone(),
        grant_jti: "test".into(),
        vcpus: 1,
        memory_bytes: 1 << 20,
        source: None,
    };
    state::assigned(assignment.clone(), || backend.create(&spec)).unwrap();
    let fork = ForkRequest {
        parent: made.clone(),
        child: child.clone(),
        grant_jti: "test".into(),
    };
    state::assigned(assignment.clone(), || backend.fork(&fork)).unwrap();
    let known = |vm: &VmId| {
        let vm = vm.clone();
        let identity = backend
            .on_hardware(move |hw| Ok(live(&mut hw.vms, &vm)?.devices.bus.identity().clone()));
        let identity = identity.unwrap();
        Assignment {
            task: identity.task,
            agent: identity.agent,
            epoch: identity.epoch,
        }
    };
    assert_eq!(known(&made), assignment);
    assert_eq!(known(&child), assignment);
    // Also after a command, which can put them on another execution.
    let command = ExecRequest {
        vm: made.clone(),
        ..request
    };
    assert_eq!(backend.exec(&command).unwrap().exit_code, Some(0));
    assert_eq!(known(&made), assignment);
    let of_child = ExecRequest {
        vm: child.clone(),
        ..command.clone()
    };
    assert_eq!(backend.exec(&of_child).unwrap().exit_code, Some(0));
    assert_eq!(known(&child), assignment);
    // Nor does the epoch change with the execution, or on the disk. The guest calls a device
    // here, which would refuse a call in any other.
    let base = backend.snapshot(&made).unwrap();
    let spin = ExecRequest {
        argv: vec!["spin".into()],
        timeout_ms: 50,
        ..command.clone()
    };
    let changes: [&dyn Fn(); 3] = [
        &|| assert!(backend.exec(&spin).unwrap().timed_out),
        &|| backend.rollback(&made, &base).unwrap(),
        &|| backend.suspend(&made).unwrap(),
    ];
    for change in changes {
        change();
        assert_eq!(backend.exec(&command).unwrap().exit_code, Some(0));
        assert_eq!(known(&made), assignment);
    }
    // Control: without a control plane, a VM is on its own.
    assert_eq!(known(&id).task.as_str(), id.as_str());
}

#[test]
fn halt_during_checkpoint_prevents_guest_reentry() {
    crate::hardware::require_hvf!();
    let (_turn, _root, backend, id, request) = pausing();
    assert_eq!(backend.exec(&request).unwrap().exit_code, Some(0));
    // Hold the real device callback until the host has issued its own kick.
    // Both cancellations are now pending before the vCPU can consume either.
    let (paused, wait) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    backend
        .on_hardware(move |hw| {
            let cancel = hw.vcpu.cancel_handle();
            live(&mut hw.vms, &id)?
                .devices
                .checkpoints
                .pause_with(move || {
                    cancel.cancel().unwrap();
                    paused.send(()).unwrap();
                    resume.recv_timeout(Duration::from_secs(3)).unwrap();
                });
            Ok(())
        })
        .unwrap();
    thread::scope(|scope| {
        let ran = scope.spawn(|| backend.exec(&request));
        wait.recv_timeout(Duration::from_secs(3)).unwrap();
        backend
            .gate
            .halt(|| {
                backend.cancel.cancel().map_err(hypervisor)?;
                release.send(()).unwrap();
                Ok(())
            })
            .unwrap();
        let receipt = ran.join().unwrap().unwrap();
        assert_eq!(receipt.exit_code, None);
        assert!(!receipt.timed_out);
        assert!(receipt.stdout.is_empty());
    });
    assert!(matches!(backend.exec(&request), Err(BackendError::Halted)));
    backend.set_halted(false).unwrap();
    let echo = ExecRequest {
        argv: vec!["echo".into(), "alive".into()],
        ..request
    };
    assert_eq!(backend.exec(&echo).unwrap().exit_code, Some(0));
}
