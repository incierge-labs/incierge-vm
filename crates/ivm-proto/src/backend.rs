// SPDX-License-Identifier: Apache-2.0
//! The contract between the control plane and whatever executes VMs.

use std::sync::Arc;

use crate::identity::{BranchIdentity, ExecutionIdentity};
use crate::types::{
    DiffEntry, ExecReceipt, ExecRequest, ExecutionId, ForkRequest, SnapshotId, TapEvent, VmId,
    VmSpec,
};
use crate::wag::WagError;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BackendError {
    #[error("vm {0} not found")]
    VmNotFound(VmId),
    #[error("snapshot {0} not found")]
    SnapshotNotFound(SnapshotId),
    #[error("vm {0} already exists")]
    VmExists(VmId),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("resource exhausted: {0}")]
    ResourceExhausted(String),
    #[error(transparent)]
    Wag(#[from] WagError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("hypervisor: {0}")]
    Hypervisor(String),
    /// The VM is a branch whose result nobody has accepted yet.
    #[error("vm {0} is an uncommitted branch, which may not act irreversibly")]
    Uncommitted(VmId),
    #[error("all VMs are halted")]
    Halted,
}

/// An irreversible call that a guest has made and that was not performed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldEffect {
    pub vm: VmId,
    pub execution: ExecutionId,
    /// The name of the tool.
    pub tool: String,
    /// The grant that has already been charged for the call.
    pub grant_jti: String,
    pub cost_micro_usd: u64,
    pub request: Vec<u8>,
}

/// Where a backend puts the irreversible calls of branches that are not
/// committed. They are performed if and when the branch is accepted.
pub trait EffectOutbox: Send + Sync {
    /// Once this returns `Ok`, the call must survive a crash of the host.
    fn hold(&self, effect: HeldEffect) -> Result<(), String>;
}

/// A numeric address keeps its existing representation. The resolver can
/// choose an IP for a named destination, never its port or policy.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged, deny_unknown_fields)]
pub enum EndpointAddress {
    Fixed(std::net::SocketAddr),
    Dns {
        host: String,
        port: u16,
        ttl: std::time::Duration,
        #[serde(default)]
        allow_local: bool,
    },
}

impl From<std::net::SocketAddr> for EndpointAddress {
    fn from(address: std::net::SocketAddr) -> Self {
        Self::Fixed(address)
    }
}

/// Operator-selected egress. Guests can only refer to a name.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Endpoint {
    pub address: EndpointAddress,
    pub cost_micro_usd: u64,
}
pub type Destinations = std::collections::BTreeMap<String, Endpoint>;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum DeviceControl {
    ConsoleInput { bytes: Vec<u8> },
    ConsoleOutput,
    IpcSend { bytes: Vec<u8> },
    IpcReceive,
    Pull { device: String },
    Reconnect { device: String },
}

/// An execution layer that can create, branch, run and rewind sandboxes.
///
/// The trait is object safe, so the server can hold a `Box<dyn SandboxBackend>`
/// and stay unchanged while implementations move closer to the hardware.
/// Methods take `&self`; implementations synchronize internally.
///
/// Implementations do not know whom a VM or a snapshot belongs to: `diff` and
/// `rollback` take any snapshot. The caller has to check that first.
pub trait SandboxBackend: Send + Sync {
    fn create(&self, spec: &VmSpec) -> Result<(), BackendError>;

    fn create_management(
        &self,
        _spec: &VmSpec,
        _destinations: Destinations,
    ) -> Result<(), BackendError> {
        Err(BackendError::InvalidRequest(
            "management requires a VMM".into(),
        ))
    }

    fn control_device(
        &self,
        _vm: &VmId,
        _control: DeviceControl,
    ) -> Result<Option<Vec<u8>>, BackendError> {
        Err(BackendError::InvalidRequest(
            "device control requires a VMM".into(),
        ))
    }

    /// Host-only path for recording a quiescent workspace under the VM lock.
    fn workspace_root(&self, _vm: &VmId) -> Result<std::path::PathBuf, BackendError> {
        Err(BackendError::InvalidRequest(
            "workspace capture unavailable".into(),
        ))
    }

    /// Like [`workspace_root`](Self::workspace_root), for the host to change files there
    /// under the VM lock. Once this returns, nothing that the backend has saved of the VM
    /// relies on what the workspace contains.
    fn edit_workspace(&self, vm: &VmId) -> Result<std::path::PathBuf, BackendError> {
        self.workspace_root(vm)
    }

    /// Under the VM lock, check workspace consistency and destination separation.
    /// Return the verified, read-only snapshot tree when review needs one.
    fn export_base(
        &self,
        _vm: &VmId,
        _base: Option<&SnapshotId>,
        _dest: &std::path::Path,
    ) -> Result<Option<std::path::PathBuf>, BackendError> {
        Err(BackendError::InvalidRequest(
            "workspace export unavailable".into(),
        ))
    }

    /// Capture the current state of `vm` as an immutable snapshot.
    fn snapshot(&self, vm: &VmId) -> Result<SnapshotId, BackendError>;

    /// Undo one successful capture when its owner could not be recorded.
    /// Other captures of the same contents must remain usable.
    fn release_snapshot(&self, _id: &SnapshotId) -> Result<(), BackendError> {
        Err(BackendError::InvalidRequest(
            "snapshot release unavailable".into(),
        ))
    }

    /// Create `req.child` from the current state of `req.parent`. Later changes
    /// in either VM must not be visible in the other.
    fn fork(&self, req: &ForkRequest) -> Result<(), BackendError>;

    /// Run a command. The grant must be checked and charged before anything
    /// executes; a denial is returned as [`BackendError::Wag`].
    fn exec(&self, req: &ExecRequest) -> Result<ExecReceipt, BackendError>;

    /// Tap events of `vm` with `seq >= from_seq`, in order.
    fn tap_read(&self, vm: &VmId, from_seq: u64) -> Result<Vec<TapEvent>, BackendError>;

    /// Changes in `vm` since `base`, ordered by path.
    fn diff(&self, vm: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>, BackendError>;

    /// Restore `vm` to exactly the state captured in `to`.
    fn rollback(&self, vm: &VmId, to: &SnapshotId) -> Result<(), BackendError>;

    fn destroy(&self, vm: &VmId) -> Result<(), BackendError>;

    /// Nobody is going to use `vm` for a while, so the backend should give back the
    /// RAM and CPU that it takes up. This changes nothing about the VM: whatever is
    /// done with it next works as before, and may take longer. Backends whose VMs use
    /// nothing while they are idle ignore this.
    fn suspend(&self, _vm: &VmId) -> Result<(), BackendError> {
        Ok(())
    }

    /// `vm` is about to be used again.
    fn resume(&self, _vm: &VmId) -> Result<(), BackendError> {
        Ok(())
    }

    /// Rebind an existing, quiescent VM to a host-authorized successor.
    /// Repeating an assignment is safe. Never promote a hypothesis to root.
    fn reassign(&self, _identity: &ExecutionIdentity) -> Result<(), BackendError> {
        Err(BackendError::InvalidRequest(
            "session transfer unavailable".into(),
        ))
    }

    /// Can this parked machine be recovered across a daemon restart?
    fn persistent_suspension(&self, _vm: &VmId) -> bool {
        false
    }

    /// Identity of the execution environment. Unknown precludes experience reads.
    fn environment_digest(&self) -> Option<crate::Sha256Digest> {
        None
    }

    /// Which line of computation `vm` is on, and what it may do. Forks and
    /// rollbacks start a new one, see [`BranchIdentity`].
    fn identity(&self, vm: &VmId) -> Result<BranchIdentity, BackendError>;

    /// Stop all commands, or permit them again. When this returns after halting,
    /// none is running, and until it is undone, `create`, `fork` and `exec` fail
    /// with [`BackendError::Halted`]. Must not wait for commands to complete.
    fn set_halted(&self, halted: bool) -> Result<(), BackendError>;

    /// Hold irreversible tool calls of uncommitted branches in `outbox`. Without
    /// one they are refused. Backends whose guests have no tools ignore this.
    fn attach_outbox(&self, _outbox: Arc<dyn EffectOutbox>) {}

    /// Perform a call that was held, now that its branch is accepted.
    fn perform_held(&self, tool: &str, _request: &[u8]) -> Result<Vec<u8>, BackendError> {
        Err(BackendError::InvalidRequest(format!("no tool {tool:?}")))
    }
}

/// Shares a backend between a server and its owner.
impl<T: SandboxBackend + ?Sized> SandboxBackend for Arc<T> {
    fn create(&self, spec: &VmSpec) -> Result<(), BackendError> {
        (**self).create(spec)
    }

    fn create_management(
        &self,
        spec: &VmSpec,
        destinations: Destinations,
    ) -> Result<(), BackendError> {
        (**self).create_management(spec, destinations)
    }

    fn control_device(
        &self,
        vm: &VmId,
        control: DeviceControl,
    ) -> Result<Option<Vec<u8>>, BackendError> {
        (**self).control_device(vm, control)
    }

    fn workspace_root(&self, vm: &VmId) -> Result<std::path::PathBuf, BackendError> {
        (**self).workspace_root(vm)
    }

    fn edit_workspace(&self, vm: &VmId) -> Result<std::path::PathBuf, BackendError> {
        (**self).edit_workspace(vm)
    }

    fn export_base(
        &self,
        vm: &VmId,
        base: Option<&SnapshotId>,
        dest: &std::path::Path,
    ) -> Result<Option<std::path::PathBuf>, BackendError> {
        (**self).export_base(vm, base, dest)
    }

    fn snapshot(&self, vm: &VmId) -> Result<SnapshotId, BackendError> {
        (**self).snapshot(vm)
    }

    fn release_snapshot(&self, id: &SnapshotId) -> Result<(), BackendError> {
        (**self).release_snapshot(id)
    }

    fn fork(&self, req: &ForkRequest) -> Result<(), BackendError> {
        (**self).fork(req)
    }

    fn exec(&self, req: &ExecRequest) -> Result<ExecReceipt, BackendError> {
        (**self).exec(req)
    }

    fn tap_read(&self, vm: &VmId, from_seq: u64) -> Result<Vec<TapEvent>, BackendError> {
        (**self).tap_read(vm, from_seq)
    }

    fn diff(&self, vm: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>, BackendError> {
        (**self).diff(vm, base)
    }

    fn rollback(&self, vm: &VmId, to: &SnapshotId) -> Result<(), BackendError> {
        (**self).rollback(vm, to)
    }

    fn destroy(&self, vm: &VmId) -> Result<(), BackendError> {
        (**self).destroy(vm)
    }

    fn suspend(&self, vm: &VmId) -> Result<(), BackendError> {
        (**self).suspend(vm)
    }

    fn resume(&self, vm: &VmId) -> Result<(), BackendError> {
        (**self).resume(vm)
    }

    fn reassign(&self, identity: &ExecutionIdentity) -> Result<(), BackendError> {
        (**self).reassign(identity)
    }

    fn persistent_suspension(&self, vm: &VmId) -> bool {
        (**self).persistent_suspension(vm)
    }

    fn environment_digest(&self) -> Option<crate::Sha256Digest> {
        (**self).environment_digest()
    }

    fn identity(&self, vm: &VmId) -> Result<BranchIdentity, BackendError> {
        (**self).identity(vm)
    }

    fn set_halted(&self, halted: bool) -> Result<(), BackendError> {
        (**self).set_halted(halted)
    }

    fn attach_outbox(&self, outbox: Arc<dyn EffectOutbox>) {
        (**self).attach_outbox(outbox);
    }

    fn perform_held(&self, tool: &str, request: &[u8]) -> Result<Vec<u8>, BackendError> {
        (**self).perform_held(tool, request)
    }
}

// Compile-time guarantee that the trait stays object safe.
const _: Option<&dyn SandboxBackend> = None;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingBackend {
        management_calls: AtomicUsize,
        control_calls: AtomicUsize,
    }

    impl SandboxBackend for CountingBackend {
        fn create(&self, _: &VmSpec) -> Result<(), BackendError> {
            Ok(())
        }
        fn create_management(&self, _: &VmSpec, _: Destinations) -> Result<(), BackendError> {
            self.management_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn control_device(
            &self,
            _: &VmId,
            _: DeviceControl,
        ) -> Result<Option<Vec<u8>>, BackendError> {
            self.control_calls.fetch_add(1, Ordering::Relaxed);
            Ok(Some(b"ok".to_vec()))
        }
        fn snapshot(&self, _: &VmId) -> Result<SnapshotId, BackendError> {
            unimplemented!()
        }
        fn fork(&self, _: &ForkRequest) -> Result<(), BackendError> {
            unimplemented!()
        }
        fn exec(&self, _: &ExecRequest) -> Result<ExecReceipt, BackendError> {
            unimplemented!()
        }
        fn tap_read(&self, _: &VmId, _: u64) -> Result<Vec<TapEvent>, BackendError> {
            unimplemented!()
        }
        fn diff(&self, _: &VmId, _: &SnapshotId) -> Result<Vec<DiffEntry>, BackendError> {
            unimplemented!()
        }
        fn rollback(&self, _: &VmId, _: &SnapshotId) -> Result<(), BackendError> {
            unimplemented!()
        }
        fn destroy(&self, _: &VmId) -> Result<(), BackendError> {
            unimplemented!()
        }
        fn identity(&self, _: &VmId) -> Result<BranchIdentity, BackendError> {
            unimplemented!()
        }
        fn set_halted(&self, _: bool) -> Result<(), BackendError> {
            Ok(())
        }
    }

    #[test]
    fn arc_forwards_create_management_and_control_device() {
        let inner = Arc::new(CountingBackend {
            management_calls: AtomicUsize::new(0),
            control_calls: AtomicUsize::new(0),
        });
        let dyn_arc: Arc<dyn SandboxBackend> = inner.clone();
        let vm = VmId::new("mgmt-1").unwrap();
        let spec = VmSpec {
            dependency_source: None,
            strip_git_future_history: false,
            id: vm.clone(),
            grant_jti: "g-1".into(),
            vcpus: 1,
            memory_bytes: 16 << 20,
            source: None,
        };
        dyn_arc
            .create_management(&spec, Destinations::new())
            .unwrap();
        let out = dyn_arc
            .control_device(&vm, DeviceControl::ConsoleOutput)
            .unwrap();
        assert_eq!(out, Some(b"ok".to_vec()));
        assert_eq!(inner.management_calls.load(Ordering::Relaxed), 1);
        assert_eq!(inner.control_calls.load(Ordering::Relaxed), 1);
        assert!(matches!(
            dyn_arc.release_snapshot(&SnapshotId::new("unknown").unwrap()),
            Err(BackendError::InvalidRequest(_))
        ));
    }
}
