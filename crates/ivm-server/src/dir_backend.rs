// SPDX-License-Identifier: Apache-2.0
//! Reference [`SandboxBackend`]: a VM is a directory, and commands are host
//! processes confined to it with macOS Seatbelt (`sandbox-exec`).
//!
//! It pins down the behavior that the hardware-backed layers must reproduce. It
//! is not a security boundary against hostile code: commands share the host
//! kernel, can read host files outside the state directory, and a process that
//! leaves its process group outlives its `exec`. `vcpus` and `memory_bytes`
//! are validated but not enforced. A receipt carries the first MiB of each
//! output stream; the tap records the length and digest of all of it.
//!
//! VMs, snapshots and tap logs belong to the backend instance; only the WAG
//! ledger survives a restart. Snapshots are content-addressed, shared by all
//! VMs and kept until released or the state directory is deleted.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ivm_driver::tree::{self, Manifest};
use ivm_proto::{
    BackendError, BranchIdentity, DiffEntry, ExecReceipt, ExecRequest, ForkRequest, Reversibility,
    SandboxBackend, Sha256Digest, SnapshotId, TapChain, TapEvent, TapEventKind, VmId, VmSpec,
    WagError, WagLedger,
};
use serde_json::{Value, json};

use crate::process::{self, Captured, Confinement};
use crate::state::{self, Gate, check_exec, lock, now_unix, since_epoch};

struct VmSlot {
    /// Workspace path; `None` while the VM is being built and once destroyed.
    /// Held for the whole of every operation on the VM except `tap_read`.
    workspace: Mutex<Option<PathBuf>>,
    /// Only appended to while `workspace` is held. Outlives the VM, so that
    /// destroying it does not erase its history.
    tap: Mutex<TapChain>,
    identity: Mutex<BranchIdentity>,
    /// Whether there is a workspace. Apart from it, for those who cannot wait for an `exec`.
    is_live: AtomicBool,
}

impl VmSlot {
    fn record(&self, kind: TapEventKind, payload: Value) -> Sha256Digest {
        let at = since_epoch().as_millis() as u64;
        lock(&self.tap).append(kind, payload.to_string().into_bytes(), at)
    }
}

struct StoredSnapshot {
    manifest: Arc<Manifest>,
    captures: usize,
}

pub struct DirBackend {
    root: PathBuf,
    ledger: WagLedger,
    /// Slots are never removed once their VM existed, so ids are not reused.
    vms: Mutex<HashMap<VmId, Arc<VmSlot>>>,
    snapshots: Mutex<HashMap<SnapshotId, StoredSnapshot>>,
    next_path: AtomicU64,
    gate: Arc<Gate>,
    /// See [`Confinement::hidden`].
    hidden: PathBuf,
    /// Resolved, see [`Confinement::ledger`].
    ledger_path: PathBuf,
}

impl DirBackend {
    /// Also called before daemon startup so refusal precedes any state changes.
    pub fn check_mode() -> io::Result<()> {
        let tier = ivm_proto::IsolationTier::HostSeatbeltDevOnly;
        if std::env::var_os("IVM_UNATTENDED").as_deref() == Some(std::ffi::OsStr::new("1"))
            && !tier.unattended_allowed()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DirBackend is unavailable with IVM_UNATTENDED=1",
            ));
        }
        Ok(())
    }

    /// Use `root` for all VM state. It is created if missing and must be empty.
    pub fn new(root: impl AsRef<Path>, ledger: WagLedger) -> io::Result<Self> {
        Self::check_mode()?;
        // Seatbelt matches resolved paths, which this returns.
        let root = state::claim(root.as_ref(), &["vms", "snapshots", "tmp"])?;
        Ok(Self {
            gate: Arc::default(),
            hidden: root.clone(),
            root,
            ledger_path: ledger.path().canonicalize()?,
            ledger,
            vms: Mutex::default(),
            snapshots: Mutex::default(),
            next_path: AtomicU64::new(0),
        })
    }

    /// Keep commands from reading `dir`, which must exist, such as the directory
    /// of the control plane with its keys.
    pub fn hiding(mut self, dir: impl AsRef<Path>) -> io::Result<Self> {
        self.hidden = dir.as_ref().canonicalize()?;
        Ok(self)
    }

    /// Numbered rather than named after the VM: ids that differ only in case
    /// would collide on a case-insensitive filesystem.
    fn unique_path(&self, dir: &str) -> PathBuf {
        let n = self.next_path.fetch_add(1, Ordering::Relaxed);
        self.root.join(dir).join(n.to_string())
    }

    fn slot(&self, vm: &VmId) -> Result<Arc<VmSlot>, BackendError> {
        lock(&self.vms)
            .get(vm)
            .cloned()
            .ok_or_else(|| BackendError::VmNotFound(vm.clone()))
    }

    /// Run `op` on a live VM, excluding all other operations on it.
    fn with_vm<T>(
        &self,
        vm: &VmId,
        op: impl FnOnce(&VmSlot, &Path) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let slot = self.slot(vm)?;
        let workspace = lock(&slot.workspace);
        let path = workspace
            .as_deref()
            .ok_or_else(|| BackendError::VmNotFound(vm.clone()))?;
        op(&slot, path)
    }

    fn check_grant(&self, jti: &str) -> Result<(), WagError> {
        self.ledger.status(jti)?.check_usable(now_unix())
    }

    /// Reserve the id of the VM, fill its workspace from `source`, then make it live.
    fn build_vm(
        &self,
        identity: BranchIdentity,
        source: Option<&Path>,
        strip_history: bool,
        origin: Value,
    ) -> Result<(), BackendError> {
        let _running = self.gate.enter()?;
        let id = identity.vm().clone();
        let slot = Arc::new(VmSlot {
            workspace: Mutex::new(None),
            tap: Mutex::new(TapChain::new(id.clone())),
            identity: Mutex::new(identity),
            is_live: AtomicBool::new(false),
        });
        let mut workspace = lock(&slot.workspace);
        {
            let mut vms = lock(&self.vms);
            if vms.contains_key(&id) {
                return Err(BackendError::VmExists(id));
            }
            vms.insert(id.clone(), Arc::clone(&slot));
        }
        let path = self.unique_path("vms");
        let built = match source {
            Some(source) => tree::copy(source, &path),
            None => fs::create_dir(&path),
        }
        .map_err(BackendError::from)
        .and_then(|()| {
            if strip_history {
                state::strip_git_future_history(&path)?;
            }
            Ok(())
        });
        if let Err(e) = built {
            lock(&self.vms).remove(&id);
            let _ = tree::remove(&path);
            return Err(e);
        }
        slot.record(TapEventKind::Lifecycle, origin);
        *workspace = Some(path);
        slot.is_live.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn manifest(&self, id: &SnapshotId) -> Result<Arc<Manifest>, BackendError> {
        lock(&self.snapshots)
            .get(id)
            .map(|snapshot| Arc::clone(&snapshot.manifest))
            .ok_or_else(|| BackendError::SnapshotNotFound(id.clone()))
    }

    fn snapshot_path(&self, id: &SnapshotId) -> PathBuf {
        self.root.join("snapshots").join(id.as_str())
    }
}

impl SandboxBackend for DirBackend {
    fn create(&self, spec: &VmSpec) -> Result<(), BackendError> {
        if spec.dependency_source.is_some() {
            return Err(BackendError::InvalidRequest(
                "dependency_source requires LinuxVmmBackend".into(),
            ));
        }
        if spec.vcpus == 0 || spec.memory_bytes == 0 {
            return Err(BackendError::InvalidRequest(
                "vcpus and memory_bytes must be positive".into(),
            ));
        }
        let source = match &spec.source {
            Some(source) => Some(state::check_source(&self.root, source)?),
            None => None,
        };
        self.check_grant(&spec.grant_jti)?;
        self.build_vm(
            BranchIdentity::root(spec.id.clone()),
            source.as_deref(),
            spec.strip_git_future_history,
            json!({"event": "created", "spec": spec}),
        )
    }

    fn workspace_root(&self, vm: &VmId) -> Result<std::path::PathBuf, BackendError> {
        self.with_vm(vm, |_, path| Ok(path.to_path_buf()))
    }

    fn export_base(
        &self,
        vm: &VmId,
        base: Option<&SnapshotId>,
        dest: &Path,
    ) -> Result<Option<PathBuf>, BackendError> {
        state::check_export(&self.root, dest)?;
        self.with_vm(vm, |_, _| {
            base.map(|id| {
                let expected = self.manifest(id)?;
                let path = self.snapshot_path(id);
                if Manifest::scan(&path)? != *expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("snapshot {id} was altered on disk"),
                    )
                    .into());
                }
                Ok(path)
            })
            .transpose()
        })
    }

    fn snapshot(&self, vm: &VmId) -> Result<SnapshotId, BackendError> {
        self.with_vm(vm, |slot, workspace| {
            let staging = self.unique_path("tmp");
            let captured = tree::copy(workspace, &staging).and_then(|()| Manifest::scan(&staging));
            let manifest = match captured {
                Ok(manifest) => manifest,
                Err(e) => {
                    let _ = tree::remove(&staging);
                    return Err(e.into());
                }
            };
            let id = SnapshotId::new(format!("sha256-{}", manifest.digest()))
                .expect("prefix and hex digits form a valid id");
            {
                let mut snapshots = lock(&self.snapshots);
                let stored = self.snapshot_path(&id);
                let is_known = snapshots.contains_key(&id);
                if is_known && Manifest::scan(&stored).is_ok_and(|found| found == manifest) {
                    // Identical content is already stored.
                    let _ = tree::remove(&staging);
                } else {
                    // What is stored of a known one is not what its name says any more, and
                    // could not be put back. The new copy is.
                    let damaged = self.unique_path("tmp");
                    let moved = match fs::rename(&stored, &damaged) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                        moved => moved,
                    };
                    let placed = moved.and_then(|()| fs::rename(&staging, &stored));
                    let _ = tree::remove(&damaged);
                    if let Err(e) = placed {
                        let _ = tree::remove(&staging);
                        return Err(e.into());
                    }
                }
                // Restoring a damaged copy also preserves its previous owners.
                let snapshot = snapshots
                    .entry(id.clone())
                    .or_insert_with(|| StoredSnapshot {
                        manifest: Arc::new(manifest),
                        captures: 0,
                    });
                snapshot.captures += 1;
            }
            slot.record(
                TapEventKind::Lifecycle,
                json!({"event": "snapshot", "snapshot": id}),
            );
            Ok(id)
        })
    }

    fn release_snapshot(&self, id: &SnapshotId) -> Result<(), BackendError> {
        let mut snapshots = lock(&self.snapshots);
        let snapshot = snapshots
            .get_mut(id)
            .ok_or_else(|| BackendError::SnapshotNotFound(id.clone()))?;
        if snapshot.captures > 1 {
            snapshot.captures -= 1;
        } else {
            tree::remove(&self.snapshot_path(id))?;
            snapshots.remove(id);
        }
        Ok(())
    }

    /// A VM that runs no command is a directory, which takes up neither RAM nor CPU.
    fn suspend(&self, vm: &VmId) -> Result<(), BackendError> {
        self.with_vm(vm, |slot, _| {
            slot.record(TapEventKind::Lifecycle, json!({"event": "suspended"}));
            Ok(())
        })
    }

    fn resume(&self, vm: &VmId) -> Result<(), BackendError> {
        self.with_vm(vm, |slot, _| {
            slot.record(TapEventKind::Lifecycle, json!({"event": "resumed"}));
            Ok(())
        })
    }

    fn fork(&self, req: &ForkRequest) -> Result<(), BackendError> {
        self.with_vm(&req.parent, |parent, workspace| {
            if let Err(e) = self.check_grant(&req.grant_jti) {
                parent.record(
                    TapEventKind::Denied,
                    json!({"op": "fork", "request": req, "error": e}),
                );
                return Err(e.into());
            }
            let identity = lock(&parent.identity).fork().named(req.child.clone());
            self.build_vm(
                identity,
                Some(workspace),
                false,
                json!({"event": "forked_from", "request": req}),
            )?;
            parent.record(
                TapEventKind::Lifecycle,
                json!({"event": "forked", "request": req}),
            );
            Ok(())
        })
    }

    fn exec(&self, req: &ExecRequest) -> Result<ExecReceipt, BackendError> {
        let (deadline, check) = (state::deadline(), state::start_check());
        let watcher = state::watcher();
        self.with_vm(&req.vm, |slot, workspace| {
            check_exec(req)?;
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
            let _running = self.gate.enter()?;
            if req.reversibility == Reversibility::Irreversible
                && !lock(&slot.identity).may_act_irreversibly()
            {
                let e = BackendError::Uncommitted(req.vm.clone());
                slot.record(
                    TapEventKind::Denied,
                    json!({"op": "exec", "request": summary, "error": e.to_string()}),
                );
                return Err(e);
            }
            // This can take long, so it comes before the last look at the clock.
            let before = Manifest::scan(workspace);
            // Whatever was halted meanwhile must not be charged.
            if let Err(e) = state::check_start(req, deadline, check.as_ref())
                .and_then(|()| self.gate.check_open())
            {
                slot.record(
                    TapEventKind::Denied,
                    json!({"op": "exec", "request": summary, "error": e.to_string()}),
                );
                return Err(e);
            }
            if let Err(e) = self.ledger.authorize(
                &req.grant_jti,
                &req.tool,
                req.reversibility,
                req.cost_micro_usd,
                now_unix(),
            ) {
                slot.record(
                    TapEventKind::Denied,
                    json!({"op": "exec", "request": summary, "error": e}),
                );
                return Err(e.into());
            }
            if let Some(watcher) = &watcher {
                watcher.note_charge(req.cost_micro_usd);
            }

            slot.record(
                TapEventKind::Exec,
                json!({"phase": "start", "request": summary}),
            );
            let confinement = Confinement {
                state_root: &self.root,
                hidden: &self.hidden,
                ledger: &self.ledger_path,
                workspace,
            };
            let result = process::run(
                &confinement,
                &req.argv,
                &req.env,
                state::time_left(req, deadline),
                || self.gate.is_halted(),
            );
            let after = Manifest::scan(workspace);

            // Whatever became of the command, its effects are recorded. A tree
            // the host cannot read is reported as such, not as unchanged.
            match (before, after) {
                (Ok(before), Ok(after)) => {
                    let changes = before.diff(&after);
                    if !changes.is_empty() {
                        slot.record(TapEventKind::Mutation, json!({"changes": changes}));
                    }
                }
                (Err(e), _) | (_, Err(e)) => {
                    slot.record(
                        TapEventKind::Mutation,
                        json!({"unmeasurable": e.to_string()}),
                    );
                }
            }
            let outcome = result.inspect_err(|e| {
                slot.record(
                    TapEventKind::Exec,
                    json!({"phase": "failed", "error": e.to_string()}),
                );
            })?;
            let duration_ms = outcome.duration.as_millis() as u64;
            let stream = |c: &Captured| json!({"len": c.total_len, "sha256": c.digest});
            let tap_head = slot.record(
                TapEventKind::Exec,
                json!({
                    "phase": "exit",
                    "exit_code": outcome.exit_code,
                    "timed_out": outcome.timed_out,
                    "duration_ms": duration_ms,
                    "stdout": stream(&outcome.stdout),
                    "stderr": stream(&outcome.stderr),
                }),
            );
            Ok(ExecReceipt {
                vm: req.vm.clone(),
                exit_code: outcome.exit_code,
                timed_out: outcome.timed_out,
                stdout: outcome.stdout.bytes,
                stderr: outcome.stderr.bytes,
                duration_ms,
                cost_micro_usd: req.cost_micro_usd,
                tap_head,
            })
        })
    }

    /// Also works during an `exec` and after the VM was destroyed.
    fn tap_read(&self, vm: &VmId, from_seq: u64) -> Result<Vec<TapEvent>, BackendError> {
        let slot = self.slot(vm)?;
        let tap = lock(&slot.tap);
        if tap.head() == Sha256Digest::ZERO {
            // Still being built, and may yet fail.
            return Err(BackendError::VmNotFound(vm.clone()));
        }
        Ok(tap.since(from_seq).to_vec())
    }

    fn diff(&self, vm: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>, BackendError> {
        self.with_vm(vm, |_, workspace| {
            let base = self.manifest(base)?;
            Ok(base.diff(&Manifest::scan(workspace)?))
        })
    }

    fn rollback(&self, vm: &VmId, to: &SnapshotId) -> Result<(), BackendError> {
        self.with_vm(vm, |slot, workspace| {
            let manifest = self.manifest(to)?;
            // Build and verify the replacement before touching the workspace.
            let staging = self.unique_path("tmp");
            let restored = tree::copy(&self.snapshot_path(to), &staging)
                .and_then(|()| Manifest::scan(&staging))
                .and_then(|found| {
                    if found == *manifest {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("snapshot {to} was altered on disk"),
                        ))
                    }
                });
            if let Err(e) = restored {
                let _ = tree::remove(&staging);
                return Err(e.into());
            }
            let old = self.unique_path("tmp");
            if let Err(e) = fs::rename(workspace, &old) {
                let _ = tree::remove(&staging);
                return Err(e.into());
            }
            if let Err(e) = fs::rename(&staging, workspace) {
                let _ = tree::remove(&staging);
                fs::rename(&old, workspace)?;
                return Err(e.into());
            }
            let mut identity = lock(&slot.identity);
            *identity = identity.rewind();
            slot.record(
                TapEventKind::Lifecycle,
                json!({"event": "rolled_back", "snapshot": to}),
            );
            // The rollback is complete; a leftover in `tmp` affects no VM.
            let _ = tree::remove(&old);
            Ok(())
        })
    }

    fn destroy(&self, vm: &VmId) -> Result<(), BackendError> {
        let slot = self.slot(vm)?;
        let mut workspace = lock(&slot.workspace);
        let path = workspace
            .as_deref()
            .ok_or_else(|| BackendError::VmNotFound(vm.clone()))?;
        // The removal can fail, for instance because a process that outlived its
        // `exec` keeps adding files. The VM then still exists, and can be
        // destroyed again.
        if let Err(e) = tree::remove(path) {
            // A file that such a process deleted first is also reported as
            // missing, so look at the workspace itself.
            let is_gone = matches!(
                fs::symlink_metadata(path),
                Err(e) if e.kind() == io::ErrorKind::NotFound
            );
            if !is_gone {
                return Err(e.into());
            }
        }
        *workspace = None;
        slot.is_live.store(false, Ordering::SeqCst);
        slot.record(TapEventKind::Lifecycle, json!({"event": "destroyed"}));
        Ok(())
    }

    fn reassign(&self, identity: &ivm_proto::ExecutionIdentity) -> Result<(), BackendError> {
        self.with_vm(identity.branch.vm(), |slot, _| {
            let mut current = lock(&slot.identity);
            if current.authority() != identity.branch.authority() {
                return Err(BackendError::InvalidRequest(
                    "branch authority changed".into(),
                ));
            }
            *current = identity.branch.clone();
            slot.record(
                TapEventKind::Lifecycle,
                json!({"event":"reassigned","identity":identity}),
            );
            Ok(())
        })
    }

    fn environment_digest(&self) -> Option<Sha256Digest> {
        // A reference host worker runs against this system shell and sandbox.
        let mut env = b"ivm.directory.v1".to_vec();
        for tool in ["/bin/sh", "/usr/bin/sandbox-exec"] {
            env.extend_from_slice(&fs::read(tool).ok()?);
        }
        Some(Sha256Digest::of(&env))
    }

    fn identity(&self, vm: &VmId) -> Result<BranchIdentity, BackendError> {
        // Not `with_vm`, which would wait for a running `exec`.
        let slot = self.slot(vm)?;
        if !slot.is_live.load(Ordering::SeqCst) {
            return Err(BackendError::VmNotFound(vm.clone()));
        }
        Ok(lock(&slot.identity).clone())
    }

    fn set_halted(&self, halted: bool) -> Result<(), BackendError> {
        if halted {
            // Commands look at the gate themselves.
            self.gate.halt(|| Ok(()))
        } else {
            self.gate.open();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    use ivm_proto::WagGrant;

    use super::*;

    fn backend_with_vm(root: &Path) -> (DirBackend, VmId) {
        let ledger = WagLedger::create(root.join("ledger")).unwrap();
        let grant = WagGrant {
            jti: "test".into(),
            parent_jti: None,
            tool_scopes: ["exec".to_string()].into(),
            reversibility: Reversibility::Reversible,
            exp_unix: u64::MAX,
            cost_cap_micro_usd: 10,
        };
        ledger.issue_root(grant, 0).unwrap();
        let backend = DirBackend::new(root.join("state"), ledger).unwrap();
        let id = VmId::mint();
        let spec = VmSpec {
            dependency_source: None,
            strip_git_future_history: false,
            id: id.clone(),
            grant_jti: "test".into(),
            vcpus: 1,
            memory_bytes: 1 << 20,
            source: None,
        };
        backend.create(&spec).unwrap();
        (backend, id)
    }

    fn workspace(backend: &DirBackend, vm: &VmId) -> PathBuf {
        backend.with_vm(vm, |_, path| Ok(path.to_owned())).unwrap()
    }

    fn assert_destroyed(backend: &DirBackend, vm: &VmId, workspace: &Path) {
        assert!(!workspace.exists());
        assert!(matches!(
            backend.identity(vm),
            Err(BackendError::VmNotFound(_))
        ));
        let log = backend.tap_read(vm, 0).unwrap();
        let destroyed = |e: &&TapEvent| {
            serde_json::from_slice::<Value>(&e.payload).unwrap()["event"] == "destroyed"
        };
        assert_eq!(log.iter().filter(destroyed).count(), 1);
        assert!(matches!(
            backend.destroy(vm),
            Err(BackendError::VmNotFound(_))
        ));
    }

    #[test]
    fn failed_destroy_keeps_the_vm_and_can_be_repeated() {
        let root = tempfile::tempdir().unwrap();
        let (backend, id) = backend_with_vm(root.path());
        let path = workspace(&backend, &id);
        fs::write(path.join("file"), "content").unwrap();
        let before = backend.tap_read(&id, 0).unwrap();

        // Nothing can be unlinked from a directory that is not writable.
        let vms = path.parent().unwrap();
        fs::set_permissions(vms, Permissions::from_mode(0o500)).unwrap();
        let failed = [backend.destroy(&id), backend.destroy(&id)];
        fs::set_permissions(vms, Permissions::from_mode(0o700)).unwrap();
        for result in failed {
            let error = result.unwrap_err();
            assert!(!matches!(error, BackendError::VmNotFound(_)), "{error}");
        }
        assert!(path.exists());
        // Control: as long as it exists, it has an identity.
        assert_eq!(backend.identity(&id).unwrap().vm(), &id);
        assert_eq!(backend.tap_read(&id, 0).unwrap(), before);

        backend.destroy(&id).unwrap();
        assert_destroyed(&backend, &id, &path);
    }

    #[test]
    fn releasing_one_capture_preserves_another_owner_of_the_same_tree() {
        let root = tempfile::tempdir().unwrap();
        let (backend, vm) = backend_with_vm(root.path());
        let backend = Arc::new(backend);
        let file = workspace(&backend, &vm).join("file");
        fs::write(&file, "retained").unwrap();
        let owned = backend.snapshot(&vm).unwrap();
        let extra = backend.snapshot(&vm).unwrap();
        assert_eq!(owned, extra);
        backend.release_snapshot(&extra).unwrap();
        fs::write(&file, "changed").unwrap();
        backend.rollback(&vm, &owned).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"retained");

        backend.release_snapshot(&owned).unwrap();
        assert!(!backend.snapshot_path(&owned).try_exists().unwrap());
        assert!(matches!(
            backend.diff(&vm, &owned),
            Err(BackendError::SnapshotNotFound(_))
        ));
        assert!(matches!(
            backend.release_snapshot(&owned),
            Err(BackendError::SnapshotNotFound(_))
        ));
        assert_eq!(fs::read(&file).unwrap(), b"retained");
    }

    #[test]
    fn snapshots_and_rollbacks_that_fail_leave_no_copy_behind() {
        let root = tempfile::tempdir().unwrap();
        let (backend, id) = backend_with_vm(root.path());
        let path = workspace(&backend, &id);
        let file = path.join("file");
        fs::write(&file, "old").unwrap();
        let state = root.path().join("state");
        let left = || fs::read_dir(state.join("tmp")).unwrap().count();
        // Nothing can be moved into or out of a directory that is not writable.
        let allow = |dir: &str, mode| {
            fs::set_permissions(state.join(dir), Permissions::from_mode(mode)).unwrap();
        };

        allow("snapshots", 0o500);
        let failed = backend.snapshot(&id);
        allow("snapshots", 0o700);
        failed.unwrap_err();
        assert_eq!(left(), 0);
        // Control: otherwise there is one.
        let snapshot = backend.snapshot(&id).unwrap();

        fs::write(&file, "new").unwrap();
        allow("vms", 0o500);
        let failed = backend.rollback(&id, &snapshot);
        allow("vms", 0o700);
        failed.unwrap_err();
        assert_eq!(left(), 0);
        assert_eq!(fs::read(&file).unwrap(), b"new");
        // Control: otherwise the VM is put back.
        backend.rollback(&id, &snapshot).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"old");
        assert_eq!(left(), 0);
    }

    #[test]
    fn a_snapshot_whose_copy_was_damaged_is_stored_again() {
        let root = tempfile::tempdir().unwrap();
        let (backend, id) = backend_with_vm(root.path());
        let file = workspace(&backend, &id).join("file");
        fs::write(&file, "good").unwrap();
        let snapshot = backend.snapshot(&id).unwrap();
        let stored = backend.snapshot_path(&snapshot);
        let left = || fs::read_dir(root.path().join("state/tmp")).unwrap().count();
        let intact = || {};
        let altered = || fs::write(stored.join("file"), "bad").unwrap();
        let removed = || tree::remove(&stored).unwrap();
        let cases: [(&dyn Fn(), bool); 3] = [(&intact, true), (&altered, false), (&removed, false)];
        for (n, (damage, is_usable)) in cases.into_iter().enumerate() {
            damage();
            assert_eq!(backend.rollback(&id, &snapshot).is_ok(), is_usable, "{n}");
            assert_eq!(fs::read(&file).unwrap(), b"good");
            // It has the same content, so the same name, which can be relied on again.
            assert_eq!(backend.snapshot(&id).unwrap(), snapshot, "{n}");
            assert_eq!(left(), 0, "{n}");
            fs::write(&file, "changed").unwrap();
            backend.rollback(&id, &snapshot).unwrap();
            assert_eq!(fs::read(&file).unwrap(), b"good");
        }
    }

    #[test]
    fn a_command_that_is_halted_right_before_its_start_is_neither_charged_nor_started() {
        let root = tempfile::tempdir().unwrap();
        let (backend, id) = backend_with_vm(root.path());
        let file = workspace(&backend, &id).join("f");
        let req = ExecRequest {
            vm: id.clone(),
            grant_jti: "test".into(),
            tool: "exec".into(),
            reversibility: Reversibility::Reversible,
            argv: ["/usr/bin/touch", "f"].map(String::from).into(),
            env: Default::default(),
            timeout_ms: 20_000,
            cost_micro_usd: 3,
        };
        let spent = || backend.ledger.status("test").unwrap().spent_micro_usd;
        let count = |kind: TapEventKind| {
            let log = backend.tap_read(&id, 0).unwrap();
            log.iter().filter(|e| e.kind == kind).count()
        };
        // It was let in already, and is halted while the last questions are asked.
        let gate = Arc::clone(&backend.gate);
        let halting = Arc::new(Mutex::new(None));
        let check: state::StartCheck = {
            let halting = Arc::clone(&halting);
            Arc::new(move || {
                let other = Arc::clone(&gate);
                // This waits for the command, so it cannot be done on this thread.
                let halt = std::thread::spawn(move || other.halt(|| Ok(())));
                *halting.lock().unwrap() = Some(halt);
                while !gate.is_halted() {
                    std::thread::yield_now();
                }
                Ok(())
            })
        };
        let result = state::checked(check, || backend.exec(&req));
        assert!(matches!(result, Err(BackendError::Halted)), "{result:?}");
        let halt = halting.lock().unwrap().take().unwrap();
        halt.join().unwrap().unwrap();
        assert_eq!(spent(), 0);
        assert_eq!(
            (count(TapEventKind::Denied), count(TapEventKind::Exec)),
            (1, 0)
        );
        assert!(!file.exists());

        // Control: once work is permitted again, the same command runs and is paid for.
        backend.gate.open();
        let receipt = state::checked(Arc::new(|| Ok(())), || backend.exec(&req)).unwrap();
        assert_eq!((receipt.exit_code, spent()), (Some(0), 3));
        assert_eq!(count(TapEventKind::Exec), 2);
        assert!(file.exists());
    }

    #[test]
    fn destroy_accepts_a_workspace_that_is_already_gone() {
        let root = tempfile::tempdir().unwrap();
        let (backend, id) = backend_with_vm(root.path());
        let path = workspace(&backend, &id);
        fs::remove_dir(&path).unwrap();
        backend.destroy(&id).unwrap();
        assert_destroyed(&backend, &id, &path);
    }
}
