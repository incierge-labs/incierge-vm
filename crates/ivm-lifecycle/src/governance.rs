// SPDX-License-Identifier: Apache-2.0
//! Per-execution host devices shared by the daemon and fleet workers.
use ivm_devices::{
    BlobStore, Bus, Shelf, VmRole, agent,
    blobs::Blobs,
    bus::Plug,
    gate::{
        BudgetView, Capabilities, Checkpoints, DoneGate, EvidenceLog, GatePort, MAX_CHECKPOINTS,
        Purpose, PurposeView, StateView, VerificationView,
    },
    io::{Clock, Console, Disk, Ipc, Network, Rng},
};
use ivm_proto::{ExecutionIdentity, MediaType, Sha256Digest, bus::Device};
use ivm_vmm::{CancelHandle, ChildVm, scrub};
use std::{collections::BTreeMap, fs, io, path::PathBuf, sync::Arc};

pub struct Governance {
    pub bus: Bus,
    pub checkpoints: Checkpoints,
    pub directory: PathBuf,
    pub shelf: Shelf,
    pub host: HostDevices,
}

/// Clones remain usable while the hardware thread is in the guest.
#[derive(Clone)]
pub struct HostDevices {
    pub console: Console,
    pub ipc: Ipc,
    pub plugs: BTreeMap<Device, Plug>,
}

impl Governance {
    #[expect(
        clippy::too_many_arguments,
        reason = "The daemon and fleet share this public device constructor"
    )]
    pub fn mount(
        directory: PathBuf,
        store: BlobStore,
        signer: Arc<ivm_attest::Attestor>,
        identity: ExecutionIdentity,
        constraints: Sha256Digest,
        cancel: CancelHandle,
        parent: Option<&Shelf>,
        network: impl FnOnce(&Shelf) -> Option<Network>,
    ) -> io::Result<Self> {
        fs::create_dir(&directory)?;
        let shelf = parent.map_or_else(|| Shelf::new(store.clone()), Shelf::fork);
        let network = network(&shelf);
        let role = if network.is_some() {
            VmRole::Management
        } else {
            VmRole::Worker
        };
        let purpose = Purpose {
            task: identity.task.clone(),
            objective: store.put(identity.task.as_str().as_bytes(), MediaType::text())?,
            constraints: store.put(&constraints.0, MediaType::octets())?,
        };
        let gate = DoneGate::create_at(
            &directory.join("gate"),
            signer,
            store,
            purpose,
            identity.epoch,
        )
        .map_err(io::Error::other)?;
        let mut bus = Bus::new(role, identity, gate.clone());
        let checkpoints = Checkpoints::pausing(move || {
            let _ = cancel.cancel();
        });
        let console = Console::default();
        let ipc = Ipc::default();
        bus.insert(Disk::create(&directory.join("disk"), 2048)?)
            .map_err(io::Error::other)?;
        bus.insert(console.clone()).map_err(io::Error::other)?;
        bus.insert(Clock::real()).map_err(io::Error::other)?;
        bus.insert(Rng).map_err(io::Error::other)?;
        bus.insert(ipc.clone()).map_err(io::Error::other)?;
        bus.insert(Blobs(shelf.clone())).map_err(io::Error::other)?;
        bus.insert(PurposeView(gate.clone()))
            .map_err(io::Error::other)?;
        bus.insert(StateView(gate.clone()))
            .map_err(io::Error::other)?;
        bus.insert(EvidenceLog::new(shelf.clone()))
            .map_err(io::Error::other)?;
        if let Some(network) = network {
            bus.insert(network).map_err(io::Error::other)?;
        } else {
            bus.insert(BudgetView).map_err(io::Error::other)?;
            bus.insert(Capabilities(shelf.clone()))
                .map_err(io::Error::other)?;
            bus.insert(VerificationView(gate.clone()))
                .map_err(io::Error::other)?;
            bus.insert(checkpoints.clone()).map_err(io::Error::other)?;
            bus.insert(GatePort::submitting(gate, shelf.clone()))
                .map_err(io::Error::other)?;
        }
        let plugs = bus.plugs();
        Ok(Self {
            bus,
            checkpoints,
            directory,
            shelf,
            host: HostDevices {
                console,
                ipc,
                plugs,
            },
        })
    }

    /// Save a machine in the middle of a command. The file does not have the command, whose
    /// arguments and environment may be secrets. The machine still does.
    pub fn save_pause(&self, machine: &mut ChildVm, seq: u64) -> ivm_vmm::Result<Sha256Digest> {
        let mut command = vec![0; agent::MAILBOX_SIZE];
        machine.read(agent::MAILBOX, &mut command)?;
        scrub(machine)?;
        let checkpoint = machine.checkpoint();
        machine.write(agent::MAILBOX, &command)?;
        checkpoint?.save(&self.checkpoint(seq))
    }

    fn checkpoint(&self, seq: u64) -> PathBuf {
        self.directory.join(format!("{seq}.checkpoint"))
    }

    /// Delete what [`save_pause`](Self::save_pause) has saved, as the machine is gone.
    pub fn delete_checkpoints(&self) -> io::Result<()> {
        for seq in 1..=MAX_CHECKPOINTS {
            match fs::remove_file(self.checkpoint(seq)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }
}
