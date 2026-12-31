// SPDX-License-Identifier: Apache-2.0
//! Single-vCPU System C workers. Only the owning thread enters HVF. Each
//! worker starts at a quiescent PID 1 barrier, with its own APFS workspace.
//! A suspended worker is published by sealing its checkpoint and tree together.
mod recovery;
mod serial;
mod sync;

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ivm_attest::Attestor;
use ivm_driver::{Manifest, SnapshotStore, clone_tree, tree};
use ivm_guest_init::{ExecCommand, Exit, Request, Response, env, workspace};
use ivm_proto::{
    BackendError, BranchIdentity, DiffEntry, Epoch, ExecReceipt, ExecRequest, ExecutionIdentity,
    ForkRequest, Reversibility, SandboxBackend, Sealed, Sealer, Sha256Digest, SnapshotId, TapEvent,
    TapEventKind, VmId, VmSpec, WagLedger, link_tap_event, try_random_hex, verify_tap_events,
};
use ivm_vmm::{
    CancelHandle, CheckpointFile, ChildVm, LinuxGuest, LinuxImage, Vcpu, Vm, VmCheckpoint,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::state::{self, Gate};
use serial::Serial;

type Result<T> = std::result::Result<T, BackendError>;
type Job = Box<dyn FnOnce(&mut Hardware<'_>) + Send>;
const DOMAIN: &[u8] = b"ivm.linux.suspend.v1";
const BOOT: Duration = Duration::from_secs(90);
/// Accommodates both the uncompressed archive and the unpacked rootfs.
pub const RAM_BYTES: usize = 1536 << 20;
fn fault(e: impl std::fmt::Display) -> BackendError {
    BackendError::Hypervisor(e.to_string())
}

pub struct LinuxVmmBackend {
    jobs: Option<mpsc::Sender<Job>>,
    owner: Option<JoinHandle<()>>,
    cancel: CancelHandle,
    gate: Arc<Gate>,
    image: Sha256Digest,
}

impl LinuxVmmBackend {
    pub fn new(
        root: impl AsRef<Path>,
        ledger: WagLedger,
        kernel: &[u8],
        initramfs: &[u8],
    ) -> Result<Self> {
        Self::new_with_ram_limit(root, ledger, kernel, initramfs, None)
    }

    /// The limit covers resident guest workers. A parked checkpoint and the
    /// shared boot template do not consume a worker slot.
    pub fn new_with_ram_limit(
        root: impl AsRef<Path>,
        ledger: WagLedger,
        kernel: &[u8],
        initramfs: &[u8],
        max_total_ram_bytes: Option<u64>,
    ) -> Result<Self> {
        let image =
            Sha256Digest::of(&[Sha256Digest::of(kernel).0, Sha256Digest::of(initramfs).0].concat());
        let kernel = LinuxImage::parse(kernel).map_err(fault)?;
        let archive = initramfs.to_vec();
        let root = root.as_ref().to_owned();
        let gate = Arc::<Gate>::default();
        let control = gate.clone();
        let (jobs, queue) = mpsc::channel::<Job>();
        let (ready, started) = mpsc::channel();
        let owner =
            thread::Builder::new()
                .name("ivm-linux".into())
                .spawn(move || {
                    let boot =
                        || -> Result<_> {
                            let mut vm = Vm::new().map_err(fault)?;
                            // The default tmpfs limit is calculated before Linux
                            // has reclaimed the archive. Use RAM-backed rootfs
                            // within the VM's fixed physical memory budget.
                            let entry = LinuxGuest {
                                image: &kernel,
                                initramfs: &archive,
                                command_line: "console=ttyS0 quiet loglevel=0 panic=-1 rootfstype=ramfs rdinit=/init",
                                ram_bytes: RAM_BYTES,
                            }.load(&mut vm).map_err(fault)?;
                            Ok((vm, entry))
                        };
                    let (vm, entry) = match boot() {
                        Ok(v) => v,
                        Err(e) => return drop(ready.send(Err(e))),
                    };
                    drop(archive);
                    let hardware = entry
                        .power_on(&vm)
                        .map_err(fault)
                        .and_then(|cpu| Hardware::start(cpu, root, ledger, control, image, max_total_ram_bytes));
                    match hardware {
                        Ok(mut hw) => {
                            let _ = ready.send(Ok(hw.cpu.cancel_handle()));
                            for job in queue {
                                job(&mut hw);
                            }
                        }
                        Err(e) => drop(ready.send(Err(e))),
                    }
                })?;
        let cancel = started.recv().map_err(fault)??;
        Ok(Self {
            jobs: Some(jobs),
            owner: Some(owner),
            cancel,
            gate,
            image,
        })
    }

    fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Hardware<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (reply, result) = mpsc::channel();
        self.jobs
            .as_ref()
            .ok_or_else(|| fault("Linux worker queue closed"))?
            .send(Box::new(move |hw| drop(reply.send(job(hw)))))
            .map_err(fault)?;
        result.recv().map_err(fault)?
    }
}

impl Drop for LinuxVmmBackend {
    fn drop(&mut self) {
        self.jobs.take();
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
    }
}

struct Hardware<'vm> {
    cpu: Vcpu<'vm>,
    golden: VmCheckpoint,
    gate: Arc<Gate>,
    ledger: WagLedger,
    root: PathBuf,
    _lock: File,
    signer: Attestor,
    image: Sha256Digest,
    store: SnapshotStore,
    snapshots: HashMap<SnapshotId, Snapshot>,
    workers: HashMap<VmId, Worker>,
    max_total_ram_bytes: Option<u64>,
    logs: HashMap<VmId, Vec<TapEvent>>,
}

struct Snapshot {
    ram: VmCheckpoint,
    tree: SnapshotId,
    dependency: Option<Sha256Digest>,
}

enum Origin<'a> {
    New(&'a VmSpec),
    Fork(&'a VmId),
}

struct Worker {
    // The private source clone is never read by the per-command sync path.
    dependency_tree: Option<(PathBuf, Sha256Digest)>,
    vendor_seeded: bool,
    synced_workspace: Option<Sha256Digest>,
    dir: PathBuf,
    identity: BranchIdentity,
    epoch: Epoch,
    machine: Option<ChildVm>,
    // A restored machine keeps its recovery point until the first use.
    resumed: bool,
    // A serial interruption is not a valid checkpoint boundary.
    interrupted: bool,
}

impl Worker {
    fn dependency(&self) -> Option<Sha256Digest> {
        self.dependency_tree.as_ref().map(|(_, digest)| *digest)
    }

    fn workspace(&self) -> PathBuf {
        self.dir.join("workspace")
    }
    fn active(&mut self) -> Result<&mut ChildVm> {
        if self.interrupted {
            return Err(fault("incomplete serial operation, rollback required"));
        }
        self.machine
            .as_mut()
            .ok_or_else(|| fault("Linux worker suspended"))
    }

    /// Resume may precede the durable handoff claim. Keep both files through
    /// that window, then fence the disk copy before changing the live one.
    fn retire_checkpoint(&mut self) -> Result<()> {
        if self.resumed {
            let marker = self.dir.join("suspended");
            if marker.try_exists()? {
                fs::remove_file(marker)?;
            }
            File::open(&self.dir)?.sync_all()?;
            fs::remove_file(self.dir.join("ram"))?;
            self.resumed = false;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Parked {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dependency: Option<Sha256Digest>,
    image: Sha256Digest,
    checkpoint: Sha256Digest,
    workspace: Sha256Digest,
    identity: BranchIdentity,
    epoch: Epoch,
    log: Vec<TapEvent>,
}

fn publish(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| fault("missing state directory"))?;
    let mut stage = tempfile::NamedTempFile::new_in(parent)?;
    stage.write_all(data)?;
    stage.as_file().sync_all()?;
    stage.persist(path).map_err(|e| e.error)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

impl<'vm> Hardware<'vm> {
    fn start(
        mut cpu: Vcpu<'vm>,
        root: PathBuf,
        ledger: WagLedger,
        gate: Arc<Gate>,
        image: Sha256Digest,
        max_total_ram_bytes: Option<u64>,
    ) -> Result<Self> {
        fs::create_dir_all(&root)?;
        let root = root.canonicalize()?;
        let lock = File::open(&root)?;
        lock.try_lock().map_err(fault)?;
        let key = root.join("linux.sealed");
        let signer = if key.exists() {
            Attestor::open(&fs::read(key)?).map_err(fault)?
        } else {
            let (signer, bundle) = Attestor::create().map_err(fault)?;
            if fs::read_dir(&root)?.next().is_some() {
                return Err(fault("unrecognized Linux state directory"));
            }
            publish(&key, &bundle)?;
            signer
        };
        Serial {
            cpu: &mut cpu,
            until: Instant::now() + BOOT,
            gate: &gate,
        }
        .ready()?;
        let golden = cpu.checkpoint().map_err(fault)?;
        let store = recovery::reset_snapshots(&root)?;
        let mut hw = Self {
            cpu,
            golden,
            gate,
            ledger,
            root,
            _lock: lock,
            signer,
            image,
            store,
            workers: HashMap::new(),
            max_total_ram_bytes,
            snapshots: HashMap::new(),
            logs: HashMap::new(),
        };
        hw.recover_workers()?;
        Ok(hw)
    }

    fn read_parked(&self, dir: &Path) -> Result<(Parked, CheckpointFile)> {
        for name in ["suspended", "ram"] {
            if !fs::symlink_metadata(dir.join(name))?.is_file() {
                return Err(fault(format!("expected regular {name} file")));
            }
        }
        let record: Sealed<Parked> =
            serde_json::from_slice(&fs::read(dir.join("suspended"))?).map_err(fault)?;
        let hash = Sha256Digest::of(&serde_json::to_vec(&record.value).map_err(fault)?);
        self.signer
            .check(DOMAIN, &hash, &record.seal)
            .map_err(fault)?;
        let record = record.value;
        verify_tap_events(&record.log).map_err(fault)?;
        let file = CheckpointFile::open(&dir.join("ram")).map_err(fault)?;
        if record.image != self.image {
            return Err(fault("suspended Linux kernel or rootfs digest changed"));
        }
        if file.id() != record.checkpoint
            || file.ram_bytes() != (RAM_BYTES + ivm_devices::generation::SIZE) as u64
            || Manifest::scan(&dir.join("workspace"))?.digest() != record.workspace
        {
            return Err(fault("suspended checkpoint or workspace changed"));
        }
        if let Some(expected) = record.dependency
            && Sha256Digest::of(&workspace::pack(&dir.join("dependency"))?) != expected
        {
            return Err(fault("suspended dependency changed"));
        }
        Ok((record, file))
    }

    fn seal(&self, dir: &Path, value: Parked) -> Result<()> {
        let hash = Sha256Digest::of(&serde_json::to_vec(&value).map_err(fault)?);
        let seal = self.signer.seal(DOMAIN, &hash).map_err(fault)?;
        publish(
            &dir.join("suspended"),
            &serde_json::to_vec(&Sealed { value, seal }).map_err(fault)?,
        )
    }

    fn worker(&mut self, id: &VmId) -> Result<&mut Worker> {
        self.workers
            .get_mut(id)
            .ok_or_else(|| BackendError::VmNotFound(id.clone()))
    }

    fn note(&mut self, id: &VmId, kind: TapEventKind, payload: serde_json::Value) -> Sha256Digest {
        let log = self.logs.entry(id.clone()).or_default();
        let prev = log.last().map_or(Sha256Digest::ZERO, |event| event.hash);
        let event = link_tap_event(
            id,
            log.len() as u64,
            prev,
            kind,
            payload.to_string().into_bytes(),
            state::since_epoch().as_millis() as u64,
        );
        let head = event.hash;
        log.push(event);
        head
    }

    fn suspend(&mut self, id: &VmId) -> Result<()> {
        let worker = self.worker(id)?;
        if worker.machine.is_none() {
            return Ok(());
        }
        worker.retire_checkpoint()?;
        let dir = worker.dir.clone();
        let ram = dir.join("ram");
        if ram.try_exists()? {
            fs::remove_file(&ram)?;
        }
        let checkpoint = worker
            .active()?
            .checkpoint_to_move()
            .and_then(|cp| cp.save(&ram))
            .map_err(fault)?;
        let workspace = Manifest::scan(&worker.workspace())?.digest();
        let dependency = worker.dependency();
        let identity = worker.identity.clone();
        let epoch = worker.epoch;
        self.note(
            id,
            TapEventKind::Lifecycle,
            json!({"event":"suspend","checkpoint":checkpoint}),
        );
        self.seal(
            &dir,
            Parked {
                dependency,
                image: self.image,
                identity,
                epoch,
                workspace,
                checkpoint,
                log: self
                    .logs
                    .get(id)
                    .ok_or_else(|| fault("missing tap log"))?
                    .clone(),
            },
        )?;
        self.worker(id)?.machine = None;
        Ok(())
    }

    // All admissions and releases run on the HVF owner thread. Count the
    // actual machines so failed launches and interrupted suspends cannot
    // leave a detached reservation or release RAM prematurely.
    fn check_capacity(&self, additional: u64) -> Result<()> {
        if let Some(limit) = self.max_total_ram_bytes {
            let resident = self
                .workers
                .values()
                .filter(|w| w.machine.is_some())
                .count() as u64;
            if resident.saturating_add(additional) > limit / RAM_BYTES as u64 {
                return Err(BackendError::ResourceExhausted(format!(
                    "resident guest RAM limit {limit} bytes, {resident} workers of {RAM_BYTES} bytes"
                )));
            }
        }
        Ok(())
    }

    fn check_new_worker(&self, id: &VmId, slots: u64) -> Result<()> {
        if self.logs.contains_key(id) {
            return Err(BackendError::VmExists(id.clone()));
        }
        self.check_capacity(slots)
    }

    fn resume(&mut self, id: &VmId) -> Result<()> {
        let worker = self.worker(id)?;
        if worker.machine.is_some() {
            return Ok(());
        }
        let dir = worker.dir.clone();
        self.check_capacity(1)?;
        let (saved, file) = self.read_parked(&dir)?;
        let worker = self.worker(id)?;
        if saved.identity != worker.identity
            || saved.epoch != worker.epoch
            || saved.dependency != worker.dependency()
        {
            return Err(fault("parked execution changed"));
        }
        let mut machine = file.load().map_err(fault)?.thaw();
        machine
            .succeed(saved.identity, saved.epoch)
            .map_err(fault)?;
        machine
            .enter(&mut self.cpu, |cpu| {
                Serial {
                    cpu,
                    until: Instant::now() + BOOT,
                    gate: &self.gate,
                }
                .synchronize()
            })
            .map_err(fault)??;
        let worker = self.worker(id)?;
        worker.machine = Some(machine);
        worker.resumed = true;
        worker.synced_workspace = None;
        worker.vendor_seeded = saved.dependency.is_some();
        self.note(id, TapEventKind::Lifecycle, json!({"event":"resume"}));
        Ok(())
    }

    fn provision(
        &mut self,
        identity: BranchIdentity,
        epoch: Epoch,
        origin: Origin<'_>,
        mut machine: ChildVm,
    ) -> Result<()> {
        let id = identity.vm().clone();
        machine.succeed(identity.clone(), epoch).map_err(fault)?;
        let stage = tempfile::tempdir_in(self.root.join("workers"))?;
        let path = stage.path().join("workspace");
        let dependency = stage.path().join("dependency");
        let (dependency_tree, synced_workspace) = match origin {
            Origin::New(spec) => {
                let check = |p: &Path| state::check_source(&self.root, p);
                let source = spec.source.as_deref().map(check).transpose()?;
                let deps = spec.dependency_source.as_deref().map(check).transpose()?;
                if let (Some(source), Some(deps)) = (&source, &deps)
                    && (source.starts_with(deps) || deps.starts_with(source))
                {
                    return Err(BackendError::InvalidRequest(
                        "dependency and workspace sources overlap".into(),
                    ));
                }
                match source {
                    Some(src) => clone_tree(&src, &path)?,
                    None => fs::create_dir(&path)?,
                }
                if spec.strip_git_future_history {
                    state::strip_git_future_history(&path)?;
                }
                let seeded = if let Some(src) = deps {
                    clone_tree(&src, &dependency)?;
                    let tree = workspace::pack(&dependency)?;
                    let sha256 = Sha256Digest::of(&tree);
                    let reply = machine
                        .enter(&mut self.cpu, |cpu| {
                            Serial {
                                cpu,
                                until: Instant::now() + BOOT,
                                gate: &self.gate,
                            }
                            .request(Request::SeedReadOnly { id: 5, tree })
                        })
                        .map_err(fault)??;
                    if reply != (Response::Imported { id: 5, sha256 }) {
                        return Err(fault("dependency import digest mismatch"));
                    }
                    Some((dependency, sha256))
                } else {
                    None
                };
                (seeded, None)
            }
            Origin::Fork(parent) => {
                let parent = self.worker(parent)?;
                clone_tree(&parent.workspace(), &path)?;
                if parent.synced_workspace.is_some() {
                    clone_tree(
                        &parent.dir.join("synced_base"),
                        &stage.path().join("synced_base"),
                    )?;
                }
                let seeded = if let Some((src, digest)) = &parent.dependency_tree {
                    clone_tree(src, &dependency)?;
                    Some((dependency, *digest))
                } else {
                    None
                };
                (seeded, parent.synced_workspace)
            }
        };
        self.gate.check_open()?;
        self.workers.insert(
            id.clone(),
            Worker {
                vendor_seeded: dependency_tree.is_some(),
                dependency_tree,
                synced_workspace,
                identity,
                epoch,
                dir: stage.keep(),
                machine: Some(machine),
                resumed: false,
                interrupted: false,
            },
        );
        self.note(
            &id,
            TapEventKind::Lifecycle,
            json!({"event":"created","image":self.image}),
        );
        Ok(())
    }

    fn gated<T>(&mut self, op: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let running = self.gate.enter()?;
        let result = op(self);
        running.finish(|| self.cpu.discard_cancel());
        result
    }

    fn execute(
        &mut self,
        req: &ExecRequest,
        deadline: Option<u64>,
        check: Option<&state::StartCheck>,
        watcher: Option<&state::Watcher>,
    ) -> Result<ExecReceipt> {
        let id = &req.vm;
        state::check_exec(req)?;
        state::check_start(req, deadline, check)?;
        self.resume(id)?;
        let worker = self.worker(id)?;
        if req.reversibility == Reversibility::Irreversible
            && !worker.identity.may_act_irreversibly()
        {
            return Err(BackendError::Uncommitted(id.clone()));
        }
        let before = worker.active()?.checkpoint().map_err(fault)?;
        let path = worker.workspace();
        let packing = Instant::now();
        let sync::Input {
            request,
            expected,
            bytes: input_bytes,
        } = worker.prepare()?;
        let incremental = matches!(request, Request::ImportDelta { .. });
        let pack_time = packing.elapsed();
        state::check_start(req, deadline, check)?;
        worker.retire_checkpoint()?;
        self.gate.check_open()?;
        self.ledger.authorize(
            &req.grant_jti,
            &req.tool,
            req.reversibility,
            req.cost_micro_usd,
            state::now_unix(),
        )?;
        if let Some(w) = watcher {
            w.note_charge(req.cost_micro_usd);
        }
        self.note(id,TapEventKind::Exec,json!({"phase":"start","input":expected,"tool":req.tool,"execution_locus":"inside_ivm_linux_guest"}));
        let started = Instant::now();
        let until = started
            .checked_add(state::time_left(req, deadline))
            .ok_or_else(|| fault("invalid timeout"))?;
        let worker = self
            .workers
            .get_mut(id)
            .ok_or_else(|| BackendError::VmNotFound(id.clone()))?;
        worker.interrupted = true;
        let result = worker
            .machine
            .as_mut()
            .ok_or_else(|| fault("Linux worker suspended"))?
            .enter(&mut self.cpu, |cpu| -> Result<_> {
                let mut serial = Serial {
                    cpu,
                    until,
                    gate: &self.gate,
                };
                let import = Instant::now();
                let imported = serial.request(request)?;
                let import_time = import.elapsed();
                if imported
                    != (Response::Imported {
                        id: 2,
                        sha256: expected,
                    })
                {
                    return Err(fault("workspace import digest mismatch"));
                }
                serial.synchronize()?;
                state::check_start(req, deadline, check)?;
                self.ledger
                    .status(&req.grant_jti)?
                    .check_usable(state::now_unix())?;
                // Workspace imports preserve content and modes, not mtimes.
                // A size-preserving edit within a second can otherwise load
                // stale Python bytecode from the previous exported tree.
                let (mut env, _) = env::withhold(req.env.clone());
                if worker.vendor_seeded {
                    env.entry("IVM_VENDOR_DIR".into())
                        .or_insert_with(|| "/vendor".into());
                }
                env.entry("PYTHONDONTWRITEBYTECODE".into())
                    .or_insert_with(|| "1".into());
                env.entry("PYTHONPYCACHEPREFIX".into())
                    .or_insert_with(|| "/run/ivm-pyc".into());
                let command = ExecCommand {
                    argv: req.argv.clone(),
                    env,
                    cwd: Some("/workspace".into()),
                    timeout_ms: until.saturating_duration_since(Instant::now()).as_millis() as u64,
                };
                let Response::Exit { id: 3, receipt } =
                    serial.request(Request::Exec { id: 3, command })?
                else {
                    return Err(fault("invalid execution receipt"));
                };
                let export = Instant::now();
                let reply = serial.request(if incremental {
                    Request::ExportDelta { id: 4 }
                } else {
                    Request::Export { id: 4 }
                })?;
                Ok((receipt, reply, export, import_time))
            })
            .map_err(fault)
            .and_then(|reply| reply)
            .and_then(|(receipt, reply, export, import_time)| {
                self.gate.check_open()?;
                let export_time = export.elapsed();
                let publication = Instant::now();
                let used_delta = matches!(reply, Response::Delta { .. });
                let (post, output_bytes) = sync::publish(&path, expected, incremental, reply)?;
                let apply_time = publication.elapsed();
                let cache = Instant::now();
                worker.refresh(post);
                let refresh_time = cache.elapsed();
                let sync_time = pack_time + import_time + export.elapsed();
                Ok((
                    receipt,
                    used_delta,
                    output_bytes,
                    sync_time,
                    [
                        pack_time,
                        import_time,
                        export_time,
                        apply_time,
                        refresh_time,
                    ]
                    .map(|t| t.as_micros() as u64),
                ))
            });
        let (result, used_delta, output_bytes, sync_time, phases) = match result {
            Ok(success) => success,
            Err(error) => {
                // Never resume a partial frame. Fence the old execution in
                // Spine before restoring CPU and RAM. Spending stays charged.
                worker.synced_workspace = None;
                if let Some(w) = watcher {
                    w.before_rewind()?;
                }
                let mut restored = fork_one(&before)?;
                let identity = worker.identity.rewind();
                restored
                    .succeed(identity.clone(), worker.epoch)
                    .map_err(fault)?;
                worker.machine = Some(restored);
                worker.identity = identity;
                worker.interrupted = false;
                if Instant::now() < until || self.gate.is_halted() {
                    return Err(error);
                }
                let tap_head = self.note(
                    id,
                    TapEventKind::Exec,
                    json!({"phase":"exit","timed_out":true}),
                );
                return Ok(ExecReceipt {
                    vm: id.clone(),
                    exit_code: None,
                    timed_out: true,
                    stdout: Vec::new(),
                    stderr: b"Linux operation exceeded deadline".to_vec(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    cost_micro_usd: req.cost_micro_usd,
                    tap_head,
                });
            }
        };
        worker.interrupted = false;
        // decode_serial already checked min(total_len, SERIAL_OUTPUT_LIMIT)
        // and the full digest for each complete stream. A prefix has a
        // different digest. Preserve it and mark recording incomplete.
        if let Some(w) = watcher
            && [&result.stdout, &result.stderr]
                .iter()
                .any(|s| s.total_len > s.bytes.len() as u64)
        {
            let _ = w.output_gap.set(format!(
                "truncated Linux output: stdout {}/{}, stderr {}/{} bytes",
                result.stdout.bytes.len(),
                result.stdout.total_len,
                result.stderr.bytes.len(),
                result.stderr.total_len
            ));
        }
        let exit_code = match result.exit {
            Exit::Exited { code } => Some(code),
            _ => None,
        };
        let timed_out = result.exit == Exit::TimedOut;
        if timed_out {
            worker.synced_workspace = None;
        }
        let tap_head = self.note(
            id,
            TapEventKind::Exec,
            json!({"phase":"end","exit_code":exit_code,"timed_out":timed_out,
            "delta":used_delta,"workspace_input_bytes":input_bytes,"workspace_output_bytes":output_bytes,
            "workspace_sync_us":sync_time.as_micros() as u64,"sync_parts": phases,
            "stdout":result.stdout.sha256,"stderr":result.stderr.sha256,
            "stdout_bytes":result.stdout.total_len,"stderr_bytes":result.stderr.total_len}),
        );
        Ok(ExecReceipt {
            vm: id.clone(),
            exit_code,
            timed_out,
            stdout: result.stdout.bytes,
            stderr: result.stderr.bytes,
            duration_ms: result.duration_ms,
            cost_micro_usd: req.cost_micro_usd,
            tap_head,
        })
    }
}

fn fork_one(cp: &VmCheckpoint) -> Result<ChildVm> {
    cp.vm_fork(1)
        .map_err(fault)?
        .pop()
        .ok_or_else(|| fault("missing forked Linux worker"))
}

impl SandboxBackend for LinuxVmmBackend {
    fn create(&self, spec: &VmSpec) -> Result<()> {
        let spec = spec.clone();
        let epoch = state::assignment().map_or(Epoch::FIRST, |a| a.epoch);
        self.run(move |hw| {
            hw.gated(|hw| {
                if spec.vcpus != 1 || spec.memory_bytes < RAM_BYTES as u64 {
                    return Err(BackendError::InvalidRequest(format!(
                        "Linux requires 1 vCPU and {RAM_BYTES} bytes"
                    )));
                }
                hw.ledger
                    .status(&spec.grant_jti)?
                    .check_usable(state::now_unix())?;
                hw.check_new_worker(&spec.id, 1)?;
                hw.provision(
                    BranchIdentity::root(spec.id.clone()),
                    epoch,
                    Origin::New(&spec),
                    fork_one(&hw.golden)?,
                )
            })
        })
    }
    fn workspace_root(&self, id: &VmId) -> Result<PathBuf> {
        let id = id.clone();
        self.run(move |hw| Ok(hw.worker(&id)?.workspace()))
    }
    fn edit_workspace(&self, id: &VmId) -> Result<PathBuf> {
        let id = id.clone();
        self.run(move |hw| {
            hw.gated(|hw| {
                // A parked worker is sealed together with the digest of its workspace, and
                // could not be loaded any more once that has changed.
                hw.resume(&id)?;
                let worker = hw.worker(&id)?;
                worker.active()?;
                worker.retire_checkpoint()?;
                Ok(worker.workspace())
            })
        })
    }
    fn export_base(
        &self,
        vm: &VmId,
        base: Option<&SnapshotId>,
        dest: &Path,
    ) -> Result<Option<PathBuf>> {
        let (vm, base, dest) = (vm.clone(), base.cloned(), dest.to_owned());
        self.run(move |hw| {
            state::check_export(&hw.root, &dest)?;
            hw.worker(&vm)?.active()?;
            base.map(|id| {
                let snapshot = hw
                    .snapshots
                    .get(&id)
                    .ok_or(BackendError::SnapshotNotFound(id))?;
                hw.store.verified_tree(&snapshot.tree)
            })
            .transpose()
        })
    }

    fn snapshot(&self, id: &VmId) -> Result<SnapshotId> {
        let id = id.clone();
        self.run(move |hw| {
            hw.gated(|hw| {
                hw.resume(&id)?;
                let worker = hw.worker(&id)?;
                worker.retire_checkpoint()?;
                let ram = worker.active()?.checkpoint().map_err(fault)?;
                let path = worker.workspace();
                let dependency = worker.dependency();
                let snap =
                    SnapshotId::new(format!("linux-{}", try_random_hex()?)).map_err(fault)?;
                let tree = hw.store.capture(&path)?;
                hw.snapshots.insert(
                    snap.clone(),
                    Snapshot {
                        ram,
                        tree,
                        dependency,
                    },
                );
                hw.note(
                    &id,
                    TapEventKind::Lifecycle,
                    json!({"event":"snapshot","snapshot":snap}),
                );
                Ok(snap)
            })
        })
    }
    fn release_snapshot(&self, id: &SnapshotId) -> Result<()> {
        let id = id.clone();
        self.run(move |hw| {
            let Snapshot { tree, .. } = hw
                .snapshots
                .get(&id)
                .ok_or_else(|| BackendError::SnapshotNotFound(id.clone()))?;
            if !hw
                .snapshots
                .iter()
                .any(|(other, other_snap)| other != &id && &other_snap.tree == tree)
            {
                hw.store.remove_unreferenced(tree)?;
            }
            hw.snapshots.remove(&id);
            Ok(())
        })
    }
    fn fork(&self, req: &ForkRequest) -> Result<()> {
        let req = req.clone();
        let epoch = state::assignment().map(|a| a.epoch);
        self.run(move |hw| {
            hw.gated(|hw| {
                hw.ledger
                    .status(&req.grant_jti)?
                    .check_usable(state::now_unix())?;
                // Check both slots before making a parked parent resident.
                let parked = hw.worker(&req.parent)?.machine.is_none();
                hw.check_new_worker(&req.child, 1 + u64::from(parked))?;
                hw.resume(&req.parent)?;
                let parent = hw.worker(&req.parent)?;
                parent.retire_checkpoint()?;
                let machine = fork_one(&parent.active()?.checkpoint().map_err(fault)?)?;
                let branch = parent.identity.fork().named(req.child);
                let epoch = epoch.unwrap_or(parent.epoch);
                hw.provision(branch, epoch, Origin::Fork(&req.parent), machine)
            })
        })
    }
    fn exec(&self, req: &ExecRequest) -> Result<ExecReceipt> {
        let (req, deadline, check, watcher) = (
            req.clone(),
            state::deadline(),
            state::start_check(),
            state::watcher(),
        );
        self.run(move |hw| {
            hw.gated(|hw| {
                let result = hw.execute(&req, deadline, check.as_ref(), watcher.as_deref());
                if result.is_err() && hw.workers.contains_key(&req.vm) {
                    hw.note(
                        &req.vm,
                        TapEventKind::Denied,
                        json!({"op":"exec","tool":req.tool}),
                    );
                }
                result
            })
        })
    }
    fn tap_read(&self, id: &VmId, from: u64) -> Result<Vec<TapEvent>> {
        let id = id.clone();
        self.run(move |hw| {
            Ok(hw
                .logs
                .get(&id)
                .ok_or(BackendError::VmNotFound(id))?
                .get(from as usize..)
                .unwrap_or_default()
                .to_vec())
        })
    }
    fn diff(&self, id: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>> {
        let (id, base) = (id.clone(), base.clone());
        self.run(move |hw| {
            let path = hw.worker(&id)?.workspace();
            let Snapshot { tree, .. } = hw
                .snapshots
                .get(&base)
                .ok_or(BackendError::SnapshotNotFound(base))?;
            hw.store.diff(tree, &path)
        })
    }
    fn rollback(&self, id: &VmId, to: &SnapshotId) -> Result<()> {
        let (id, to) = (id.clone(), to.clone());
        self.run(move |hw| {
            hw.gated(|hw| {
                hw.resume(&id)?;
                let worker = hw.worker(&id)?;
                worker.retire_checkpoint()?;
                let branch = worker.identity.rewind();
                let epoch = worker.epoch;
                let path = worker.workspace();
                let dependency = worker.dependency();
                let snapshot = hw
                    .snapshots
                    .get(&to)
                    .ok_or_else(|| BackendError::SnapshotNotFound(to.clone()))?;
                if snapshot.dependency != dependency {
                    return Err(fault("snapshot dependency mismatch"));
                }
                let mut machine = fork_one(&snapshot.ram)?;
                // Transfer the old machine's mandate only after the atomic
                // workspace swap succeeds.
                hw.store.rollback(&path, &snapshot.tree)?;
                machine.succeed(branch.clone(), epoch).map_err(fault)?;
                let worker = hw.worker(&id)?;
                worker.synced_workspace = None;
                worker.identity = branch;
                worker.machine = Some(machine);
                worker.interrupted = false;
                hw.note(
                    &id,
                    TapEventKind::Lifecycle,
                    json!({"event":"rollback","snapshot":to}),
                );
                Ok(())
            })
        })
    }
    fn destroy(&self, id: &VmId) -> Result<()> {
        let id = id.clone();
        self.run(move |hw| {
            tree::remove(&hw.worker(&id)?.dir)?;
            hw.workers.remove(&id);
            hw.note(&id, TapEventKind::Lifecycle, json!({"event":"destroy"}));
            Ok(())
        })
    }
    fn suspend(&self, id: &VmId) -> Result<()> {
        let id = id.clone();
        self.run(move |hw| hw.suspend(&id))
    }
    fn resume(&self, id: &VmId) -> Result<()> {
        let id = id.clone();
        self.run(move |hw| hw.gated(|hw| hw.resume(&id)))
    }
    fn identity(&self, id: &VmId) -> Result<BranchIdentity> {
        let id = id.clone();
        self.run(move |hw| Ok(hw.worker(&id)?.identity.clone()))
    }
    fn reassign(&self, identity: &ExecutionIdentity) -> Result<()> {
        let next = identity.clone();
        self.run(move |hw| {
            let id = next.branch.vm().clone();
            let worker = hw.worker(&id)?;
            if worker.identity == next.branch && worker.epoch == next.epoch {
                return Ok(());
            }
            if next.epoch <= worker.epoch
                || worker.identity.authority() != next.branch.authority()
                || worker.identity.execution() == next.branch.execution()
                || (!worker.identity.may_act_irreversibly() && next.branch.may_act_irreversibly())
            {
                return Err(fault("invalid Linux execution succession"));
            }
            if worker.machine.is_none() {
                hw.check_capacity(1)?;
            }
            let worker = hw.worker(&id)?;
            worker.retire_checkpoint()?;
            if let Some(machine) = &mut worker.machine {
                machine
                    .succeed(next.branch.clone(), next.epoch)
                    .map_err(fault)?;
            } else {
                let dir = worker.dir.clone();
                let (mut parked, file) = hw.read_parked(&dir)?;
                file.verify().map_err(fault)?;
                let worker = hw.worker(&id)?;
                if parked.identity != worker.identity || parked.epoch != worker.epoch {
                    return Err(fault("stale parked execution"));
                }
                parked.identity = next.branch.clone();
                parked.epoch = next.epoch;
                hw.seal(&dir, parked)?;
            }
            let worker = hw.worker(&id)?;
            worker.identity = next.branch;
            worker.epoch = next.epoch;
            Ok(())
        })
    }
    fn persistent_suspension(&self, vm: &VmId) -> bool {
        let id = vm.clone();
        self.run(move |hw| Ok(hw.worker(&id)?.machine.is_none()))
            .unwrap_or(false)
    }
    fn environment_digest(&self) -> Option<Sha256Digest> {
        Some(self.image)
    }
    fn set_halted(&self, halted: bool) -> Result<()> {
        if halted {
            self.gate.halt(|| self.cancel.cancel().map_err(fault))
        } else {
            self.gate.open();
            Ok(())
        }
    }
}
