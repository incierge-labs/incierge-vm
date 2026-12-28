// SPDX-License-Identifier: Apache-2.0
//! The wiring between the run loop and the agent-native devices.

use ivm_devices::topology::{Port, TopologyViolation};
use ivm_devices::{
    Bus, GuestMemory, GuestMemoryMut, Uart, VirtioTap, VirtioWag, Workspace, bus, tap, uart, wag,
    workspace,
};
use ivm_proto::TapEventKind;
use serde_json::json;

use crate::backend::HypervisorBackend;
use crate::hvf::Hvf;
use crate::vcpu::{Access, Handler, NOT_SUPPORTED, RunLimit, Stop};
use crate::vm::{Perms, Vm};

impl<B: HypervisorBackend> GuestMemory for Vm<B> {
    fn read(&self, ipa: u64, buf: &mut [u8]) -> bool {
        let done = Vm::read(self, ipa, buf).is_ok();
        if done {
            self.note_transfer(buf.len(), 0);
        }
        done
    }
}

impl<B: HypervisorBackend> GuestMemoryMut for Vm<B> {
    fn bus_reply(&self, ipa: u64, len: usize) -> bool {
        ipa == bus::REPLY_PAGE
            && len <= crate::PAGE_SIZE
            && self.is_device_page(bus::REPLY_PAGE, Perms::RW)
    }
    fn is_writable(&self, ipa: u64, len: usize) -> bool {
        self.is_guest_writable(ipa, len)
    }

    fn write(&self, ipa: u64, data: &[u8]) -> bool {
        let done = self.is_guest_writable(ipa, data.len()) && Vm::write(self, ipa, data).is_ok();
        if done {
            self.note_transfer(0, data.len());
        }
        done
    }
}

/// A [`Handler`] that connects a guest to its [`VirtioTap`] and leaves all
/// other traps to `inner`, which does not get to see those of the tap.
///
/// It also logs what the guest is stopped for, if that is a fault or an exit
/// nobody handles: as an attempt to tamper if it was to store to or execute the
/// tap's registers, and as denied otherwise.
///
/// If there is a [`Bus`], the machine has a [role](ivm_devices::VmRole). It then has no
/// device that the role does not permit, whatever else is connected here: calls to it are
/// logged as denied, and are not passed on. The bus loses the rights of its identity as soon
/// as the machine that calls it has [lost](crate::Vcpu::identity) them. If the machine is on
/// another execution than that of the bus, for instance because it was rewound, the bus does
/// [nothing](Bus::supersede) until the host has [assigned](Bus::rebind) it the new one. The
/// workspace and tools return [`wag::FENCED`] unless the bus is [active](Bus::check_active)
/// and the execution and epoch agree with the running machine.
pub struct Tapped<'a, H, B: HypervisorBackend = Hvf> {
    vm: &'a Vm<B>,
    tap: &'a mut VirtioTap,
    wag: Option<&'a mut VirtioWag>,
    workspace: Option<&'a Workspace>,
    uart: Option<&'a mut Uart>,
    bus: Option<&'a mut Bus>,
    inner: &'a mut H,
    /// The deadline and cancellation latch of this run.
    limit: Option<RunLimit>,
}

impl<'a, H: Handler, B: HypervisorBackend> Tapped<'a, H, B> {
    /// `vm` must be the one whose vCPU is going to run with this handler. A
    /// [`ChildVm`](crate::ChildVm) needs a tap of its own.
    pub fn new(vm: &'a Vm<B>, tap: &'a mut VirtioTap, inner: &'a mut H) -> Self {
        Self {
            vm,
            tap,
            wag: None,
            workspace: None,
            uart: None,
            bus: None,
            inner,
            limit: None,
        }
    }

    /// Also let the guest use the tools of `wag`. What it does with them is
    /// logged to the tap. A machine without the right to act irreversibly gets no
    /// irreversible call made, see [`VirtioWag::hold_irreversible`].
    pub fn with_wag(mut self, wag: &'a mut VirtioWag) -> Self {
        self.wag = Some(wag);
        self
    }

    /// Also let the guest use the files of `workspace`. What it changes is logged
    /// to the tap.
    pub fn with_workspace(mut self, workspace: &'a Workspace) -> Self {
        self.workspace = Some(workspace);
        self
    }

    /// Also give the guest a console. What it prints is not logged to the tap.
    pub fn with_uart(mut self, uart: &'a mut Uart) -> Self {
        self.uart = Some(uart);
        self
    }

    /// Bytes accepted by the console through MMIO or the transmit hypercall.
    pub fn uart_output(&self) -> &[u8] {
        self.uart.as_deref().map_or(&[], Uart::output)
    }

    /// Also give the guest the devices of `bus`, and from now on nothing that its role does
    /// not permit. Fails if something like that is connected already.
    pub fn with_bus(mut self, bus: &'a mut Bus) -> Result<Self, TopologyViolation> {
        let connected = [
            (Port::Wag, self.wag.is_some()),
            (Port::Workspace, self.workspace.is_some()),
            (Port::Uart, self.uart.is_some()),
        ];
        for (port, _) in connected.into_iter().filter(|(_, is)| *is) {
            bus.role().check_port(port)?;
        }
        self.bus = Some(bus);
        Ok(self)
    }

    fn has(&self, port: Port) -> bool {
        self.bus.as_ref().is_none_or(|b| b.role().has_port(port))
    }

    /// Have the bus know what the machine is that makes a hypercall now. The host has told it
    /// what that was.
    fn check_caller(&mut self) {
        let Some(bus) = &mut self.bus else {
            return;
        };
        let assigned = &bus.identity().branch;
        let epoch = bus.identity().epoch;
        if !self.vm.caller_is(assigned, epoch) {
            bus.supersede();
        } else if !self.vm.caller_has_rights_of(assigned, epoch) {
            bus.revoke();
        }
    }
}

impl<H: Handler, B: HypervisorBackend> Handler for Tapped<'_, H, B> {
    fn starting(&mut self, limit: &RunLimit) {
        self.limit = Some(limit.clone());
        self.inner.starting(limit);
    }

    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        if imm == tap::HVC_IMM {
            return self.tap.hypercall(self.vm, args);
        }
        let port = match imm {
            uart::HVC_IMM => Port::Uart,
            wag::HVC_IMM => Port::Wag,
            workspace::HVC_IMM => Port::Workspace,
            _ => Port::Other,
        };
        self.check_caller();
        let may_use = self.has(port);
        match (imm, &mut self.bus, &mut self.wag, self.workspace) {
            (bus::HVC_IMM, Some(bus), wag, _) => {
                let wag = wag
                    .as_deref_mut()
                    .filter(|_| bus.role().has_port(Port::Wag));
                let limit = self.limit.as_ref();
                bus.hypercall_while(
                    limit.and_then(RunLimit::end),
                    &|| limit.is_some_and(RunLimit::is_over),
                    self.vm,
                    self.tap,
                    wag,
                    args,
                )
            }
            _ if !may_use => {
                self.tap.observe(
                    TapEventKind::Denied,
                    json!({"denied": "topology", "hypercall": imm}),
                );
                NOT_SUPPORTED
            }
            (uart::HVC_IMM, _, _, _) => {
                if self
                    .uart
                    .as_mut()
                    .is_some_and(|uart| uart.transmit(self.vm, args[0], args[1]))
                {
                    0
                } else {
                    NOT_SUPPORTED
                }
            }
            (wag::HVC_IMM, bus, Some(wag), _) => {
                // The bus does not see this call, but it is no less one of the task.
                if let Some(Err(refusal)) = bus.as_ref().map(|b| b.check_active()) {
                    let reason = refusal.failed_invariant;
                    self.tap.observe(
                        TapEventKind::Denied,
                        json!({"denied": "wag", "tool": null, "reason": reason}),
                    );
                    return wag::FENCED;
                }
                // The same as for calls by way of the bus: a branch needs somebody to hold
                // what cannot be undone. The host may have told the bus of fewer rights.
                let may = self.vm.caller_may_act_irreversibly()
                    && bus
                        .as_ref()
                        .is_none_or(|b| b.identity().branch.may_act_irreversibly());
                wag.hypercall_of(may, self.vm, self.tap, args)
            }
            (workspace::HVC_IMM, bus, _, Some(workspace)) => {
                if let Some(Err(refusal)) = bus.as_ref().map(|b| b.check_active()) {
                    self.tap.observe(
                        TapEventKind::Denied,
                        format_args!("workspace fenced {}", refusal.failed_invariant),
                    );
                    return wag::FENCED;
                }
                workspace.hypercall(self.vm, self.tap, args)
            }
            _ => self.inner.hypercall(imm, args),
        }
    }

    fn mmio_read(&mut self, ipa: u64, size: u8) -> Option<u64> {
        if let Some(offset) = tap::offset(ipa) {
            return Some(self.tap.mmio_read(offset, size));
        }
        if let (Some(uart), Some(offset), true) =
            (&self.uart, uart::offset(ipa), self.has(Port::Uart))
        {
            return Some(uart.mmio_read(offset));
        }
        if !self.has(Port::Other) {
            return None;
        }
        self.inner.mmio_read(ipa, size)
    }

    fn mmio_write(&mut self, ipa: u64, size: u8, value: u64) -> Option<()> {
        if let Some(offset) = tap::offset(ipa) {
            self.tap.mmio_write(self.vm, offset, size, value);
            return Some(());
        }
        let has_uart = self.has(Port::Uart);
        if let (Some(uart), Some(offset), true) = (&mut self.uart, uart::offset(ipa), has_uart) {
            uart.mmio_write(offset, size, value);
            return Some(());
        }
        if !self.has(Port::Other) {
            return None;
        }
        self.inner.mmio_write(ipa, size, value)
    }

    fn sent(&mut self, output: &[u8]) {
        self.check_caller();
        if self.has(Port::Uart) {
            self.inner.sent(output);
        } else {
            self.tap.observe(
                TapEventKind::Denied,
                "board serial output denied by topology",
            );
        }
    }

    fn stopped(&mut self, stop: &Stop) {
        match stop {
            Stop::Fault(fault) => {
                let access = match fault.access {
                    Access::Read => "read",
                    Access::Write => "write",
                    Access::Execute => "execute",
                };
                let tampers = tap::offset(fault.ipa).is_some() && fault.access != Access::Read;
                let (kind, key) = if tampers {
                    (TapEventKind::Tamper, "attempt")
                } else {
                    (TapEventKind::Denied, "denied")
                };
                self.tap.observe(
                    kind,
                    json!({key: "fault", "access": access, "ipa": fault.ipa, "pc": fault.pc}),
                );
            }
            Stop::Unhandled(exit) => {
                self.tap.observe(
                    TapEventKind::Denied,
                    json!({"denied": "exit", "exit": format!("{exit:?}")}),
                );
            }
            Stop::OverQuota(resource) => {
                self.tap.observe(
                    TapEventKind::Denied,
                    json!({"denied": "quota", "resource": format!("{resource:?}")}),
                );
            }
            Stop::PowerOff | Stop::Reset | Stop::Canceled | Stop::TimedOut => {}
        }
        self.inner.stopped(stop);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use ivm_attest::Attestor;
    use ivm_devices::bus::{BusDevice, Context, Refusable};
    use ivm_devices::gate::Purpose;
    use ivm_devices::io::Ipc;
    use ivm_devices::{BlobStore, DoneGate, Policy, VmRole};
    use ivm_proto::bus::{Device, Function, Reply, frame};
    use ivm_proto::{
        AgentId, ExecutionId, ExecutionIdentity, MediaType, RefusalCode, Reversibility, TaskId,
        VmId, WagGrant, WagLedger,
    };

    use super::*;
    use crate::exit::Exit;
    use crate::fake::{self, Fake};
    use crate::memory::PAGE_SIZE;
    use crate::sys::Reg;
    use crate::vcpu::Vcpu;

    const DATA: u64 = 0x4000_0000;
    const PLENTY: Duration = Duration::from_secs(10);

    struct Nothing;
    impl Handler for Nothing {}

    /// What a worker is connected to, on the side of the host.
    struct Host {
        dir: tempfile::TempDir,
        gate: DoneGate,
        bus: Bus,
        tap: VirtioTap,
        wag: Option<VirtioWag>,
        seq: u64,
    }

    fn vm() -> Vm<Fake> {
        let mut vm = Vm::on_backend().unwrap();
        vm.map_ram(DATA, PAGE_SIZE, Perms::RW).unwrap();
        vm.map_ram(bus::REPLY_PAGE, PAGE_SIZE, Perms::RW).unwrap();
        vm
    }

    impl Host {
        /// For the machine that is on `vcpu`, as it is now.
        fn new(vcpu: &Vcpu<'_, Fake>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = BlobStore::open(dir.path().join("blobs")).unwrap();
            let text = store.put(b"make it work", MediaType::text()).unwrap();
            let task = TaskId::new("task").unwrap();
            let purpose = Purpose {
                task: task.clone(),
                objective: text.clone(),
                constraints: text,
            };
            let sealer = Arc::new(Attestor::create().unwrap().0);
            let path = dir.path().join("gate");
            let gate = DoneGate::create_at(&path, sealer, store, purpose, vcpu.epoch()).unwrap();
            let identity = ExecutionIdentity {
                agent: AgentId::new("agent").unwrap(),
                task,
                epoch: vcpu.epoch(),
                branch: vcpu.identity().clone(),
            };
            Self {
                bus: Bus::new(VmRole::Worker, identity, gate.clone()),
                tap: VirtioTap::new(VmId::new("vm").unwrap(), 256),
                wag: None,
                seq: 0,
                dir,
                gate,
            }
        }

        /// Tell the bus what the machine is now.
        fn rebind(&mut self, vcpu: &Vcpu<'_, Fake>) {
            let identity = ExecutionIdentity {
                epoch: vcpu.epoch(),
                branch: vcpu.identity().clone(),
                ..self.bus.identity().clone()
            };
            self.bus.rebind(identity).unwrap();
        }

        /// Have the guest make one hypercall. Returns what it gets in `X0`.
        fn hypercall(&mut self, vm: &Vm<Fake>, vcpu: &mut Vcpu<'_, Fake>, imm: u16) -> u64 {
            // The numbers of the function are the same for both ports.
            vcpu.set_reg(Reg::x(0), bus::CALL).unwrap();
            vcpu.set_reg(Reg::x(1), DATA).unwrap();
            fake::exits([Exit::Hvc { imm }]);
            let mut nothing = Nothing;
            let mut handler = Tapped::new(vm, &mut self.tap, &mut nothing);
            if let Some(wag) = &mut self.wag {
                handler = handler.with_wag(wag);
            }
            let mut handler = handler.with_bus(&mut self.bus).unwrap();
            // There is no guest, so the next exit is one that nobody knows.
            let stop = vcpu.run(&mut handler, PLENTY).unwrap();
            assert!(matches!(stop, Stop::Unhandled(_)), "{stop:?}");
            vcpu.reg(Reg::x(0)).unwrap()
        }

        fn call(
            &mut self,
            vm: &Vm<Fake>,
            vcpu: &mut Vcpu<'_, Fake>,
            execution: &ExecutionId,
            (device, function): (Device, Function),
        ) -> Reply {
            self.seq += 1;
            let by = (execution.clone(), self.gate.state().epoch);
            let frame = frame(by, self.seq, device, function, None, &[]);
            let frame = frame.encode().unwrap();
            let words = [
                DATA + 64,
                frame.len() as u64,
                bus::REPLY_PAGE,
                PAGE_SIZE as u64,
            ];
            vm.write(DATA, &words.map(u64::to_le_bytes).concat())
                .unwrap();
            vm.write(DATA + 64, &frame).unwrap();
            let len = self.hypercall(vm, vcpu, bus::HVC_IMM) as usize;
            assert!(len <= PAGE_SIZE, "{len:#x}");
            let mut reply = vec![0; len];
            Vm::read(vm, bus::REPLY_PAGE, &mut reply).unwrap();
            Reply::decode(&reply).unwrap()
        }
    }

    #[test]
    fn a_machine_that_was_rewound_does_not_go_on_as_it_was() {
        let vm = vm();
        let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
        for has_rights in [true, false] {
            let mut host = Host::new(&vcpu);
            if !has_rights {
                // As for a branch, which has nothing to lose.
                host.bus.revoke();
            }
            let ipc = Ipc::default();
            host.bus.insert(ipc.clone()).unwrap();
            let before = vcpu.identity().execution().clone();
            let checkpoint = vcpu.checkpoint().unwrap();
            let attach = (Device::Ipc, Function::Attach);
            let send = (Device::Ipc, Function::IpcSend);
            // Control: until then, it is served.
            for call in [attach, send] {
                let reply = host.call(&vm, &mut vcpu, &before, call);
                reply.result.unwrap();
            }
            assert!(ipc.receive().is_some());

            vcpu.vm_rewind(&checkpoint).unwrap();
            let now = vcpu.identity().execution().clone();
            for execution in [&before, &now] {
                for call in [attach, send] {
                    let refused = host.call(&vm, &mut vcpu, execution, call).result;
                    let code = refused.unwrap_err().refusal_code;
                    assert_eq!(code, RefusalCode::IdentityMismatch);
                }
            }
            assert_eq!(ipc.receive(), None);

            // Control: once the host has said what it is now, it is served by that name.
            host.rebind(&vcpu);
            for call in [attach, send] {
                let reply = host.call(&vm, &mut vcpu, &now, call);
                reply.result.unwrap();
            }
            assert!(ipc.receive().is_some());
        }
        fake::exits([]);
    }

    #[test]
    fn a_tool_is_not_there_for_a_task_that_was_stopped_or_has_gone_on() {
        let vm = vm();
        let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
        let mut host = Host::new(&vcpu);
        let ledger = WagLedger::create(host.dir.path().join("wag")).unwrap();
        let grant = WagGrant {
            jti: "vm".into(),
            parent_jti: None,
            tool_scopes: ["echo".to_string()].into(),
            reversibility: Reversibility::Reversible,
            exp_unix: u64::MAX,
            cost_cap_micro_usd: 100,
        };
        ledger.issue_root(grant, 0).unwrap();
        let mut wag = VirtioWag::new(ledger.clone(), "vm");
        let made = Rc::new(Cell::new(0));
        let count = Rc::clone(&made);
        let policy = Policy {
            reversibility: Reversibility::Reversible,
            cost_micro_usd: 1,
        };
        wag.register("echo", policy, move |_| {
            count.set(count.get() + 1);
            Ok(b"done".to_vec())
        });
        host.wag = Some(wag);
        let call = |host: &mut Host, vcpu: &mut Vcpu<'_, Fake>| {
            let words = [DATA + 64, 4, DATA + 64, 4, DATA + 128, 64];
            vm.write(DATA, &words.map(u64::to_le_bytes).concat())
                .unwrap();
            vm.write(DATA + 64, b"echo").unwrap();
            let result = host.hypercall(&vm, vcpu, wag::HVC_IMM);
            let spent = ledger.status("vm").unwrap().spent_micro_usd;
            assert_eq!(spent, made.get());
            (result, spent)
        };
        // Control: while the task runs, it is.
        assert_eq!(call(&mut host, &mut vcpu), (4, 1));
        host.gate.stop("enough").unwrap();
        host.tap.drain();
        assert_eq!(call(&mut host, &mut vcpu), (wag::FENCED, 1));
        let logged = host.tap.drain();
        assert_eq!(logged[0].kind, TapEventKind::Denied);
        host.gate.release().unwrap();
        assert_eq!(call(&mut host, &mut vcpu), (4, 2));

        let next = host.gate.advance_epoch().unwrap();
        assert_eq!(call(&mut host, &mut vcpu), (wag::FENCED, 2));
        let mut ahead = host.bus.identity().clone();
        ahead.epoch = next;
        host.bus.rebind(ahead).unwrap();
        // Same branch and execution, but the CPU is still in the old epoch.
        assert_eq!(call(&mut host, &mut vcpu), (wag::FENCED, 2));
        vcpu.set_epoch(next).unwrap();
        host.rebind(&vcpu);
        assert_eq!(call(&mut host, &mut vcpu), (4, 3));

        // Nor is it for an execution that the host does not know of.
        let checkpoint = vcpu.checkpoint().unwrap();
        vcpu.vm_rewind(&checkpoint).unwrap();
        assert_eq!(call(&mut host, &mut vcpu), (wag::FENCED, 3));
        host.rebind(&vcpu);
        assert_eq!(call(&mut host, &mut vcpu), (4, 4));
        fake::exits([]);
    }

    #[test]
    fn workspace_calls_require_an_active_assignment() {
        let vm = vm();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        let mut host = Host::new(&cpu);
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("item");
        let workspace = Workspace::open(root.path()).unwrap();
        let call = |host: &mut Host, cpu: &mut Vcpu<'_, Fake>, function| {
            let words = [DATA + 64, 4, DATA + 128, 3, 0];
            vm.write(DATA, &words.map(u64::to_le_bytes).concat())
                .unwrap();
            vm.write(DATA + 64, b"item").unwrap();
            vm.write(DATA + 128, b"new").unwrap();
            cpu.set_reg(Reg::x(0), function).unwrap();
            cpu.set_reg(Reg::x(1), DATA).unwrap();
            fake::exits([Exit::Hvc {
                imm: workspace::HVC_IMM,
            }]);
            let mut nothing = Nothing;
            let mut handler = Tapped::new(&vm, &mut host.tap, &mut nothing)
                .with_workspace(&workspace)
                .with_bus(&mut host.bus)
                .unwrap();
            assert!(matches!(
                cpu.run(&mut handler, PLENTY),
                Ok(Stop::Unhandled(_))
            ));
            cpu.reg(Reg::x(0)).unwrap()
        };
        assert_eq!(call(&mut host, &mut cpu, workspace::WRITE), 3);
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        std::fs::write(&file, b"old").unwrap();
        let denied = |host: &mut Host, cpu: &mut Vcpu<'_, Fake>| {
            for function in [workspace::READ, workspace::WRITE, workspace::REMOVE] {
                host.tap.drain();
                assert_eq!(call(host, cpu, function), wag::FENCED);
                assert_eq!(host.tap.drain()[0].kind, TapEventKind::Denied);
                assert_eq!(std::fs::read(&file).unwrap(), b"old");
            }
        };
        host.gate.stop("enough").unwrap();
        denied(&mut host, &mut cpu);
        host.gate.release().unwrap();
        let next = host.gate.advance_epoch().unwrap();
        denied(&mut host, &mut cpu);
        cpu.set_epoch(next).unwrap();
        host.rebind(&cpu);
        let saved = cpu.checkpoint().unwrap();
        cpu.vm_rewind(&saved).unwrap();
        denied(&mut host, &mut cpu);
        host.rebind(&cpu);
        assert_eq!(call(&mut host, &mut cpu, workspace::REMOVE), 0);
        assert!(!file.exists());
    }

    #[test]
    fn board_serial_output_respects_the_role() {
        struct Sink(Vec<u8>);
        impl Handler for Sink {
            fn sent(&mut self, output: &[u8]) {
                self.0 = output.to_vec();
            }
        }
        let vm = vm();
        for role in [VmRole::Verifier, VmRole::Worker] {
            let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
            cpu.attach_board();
            let mut host = Host::new(&cpu);
            let mut bus = Bus::new(role, host.bus.identity().clone(), host.gate.clone());
            let mut sink = Sink(Vec::new());
            let mut handler = Tapped::new(&vm, &mut host.tap, &mut sink)
                .with_bus(&mut bus)
                .unwrap();
            cpu.set_reg(Reg::x(1), u64::from(b'x')).unwrap();
            cpu.set_reg(Reg::x(0), crate::vcpu::psci::SYSTEM_OFF)
                .unwrap();
            fake::exits([
                Exit::DataAbort(crate::exit::DataAbort {
                    ipa: ivm_devices::serial::BASE,
                    write: true,
                    transfer: Some(crate::exit::Transfer {
                        size: 1,
                        reg: 1,
                        sign_extend: false,
                        wide: false,
                    }),
                }),
                Exit::Hvc { imm: 0 },
            ]);
            assert_eq!(cpu.run(&mut handler, PLENTY).unwrap(), Stop::PowerOff);
            assert_eq!(cpu.board().unwrap().output(), b"x");
            if role == VmRole::Worker {
                assert_eq!(sink.0, b"x");
                assert!(host.tap.drain().is_empty());
            } else {
                assert!(sink.0.is_empty());
                assert_eq!(host.tap.drain()[0].kind, TapEventKind::Denied);
            }
        }
    }

    /// Notes until when it may wait.
    struct Patient(Arc<Mutex<Option<Instant>>>);

    impl BusDevice for Patient {
        fn device(&self) -> Device {
            Device::Clock
        }

        fn call(
            &mut self,
            _function: Function,
            _body: &[u8],
            context: &mut Context<'_>,
        ) -> Refusable<Vec<u8>> {
            *self.0.lock().unwrap() = context.deadline;
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_device_sees_cancellation_only_during_the_run_that_was_canceled() {
        struct Probe(Option<crate::CancelHandle>);

        impl BusDevice for Probe {
            fn device(&self) -> Device {
                Device::Clock
            }

            fn call(&mut self, _: Function, _: &[u8], _: &mut Context<'_>) -> Refusable<Vec<u8>> {
                panic!("missing run limit")
            }

            fn call_while(
                &mut self,
                _: Function,
                _: &[u8],
                context: &mut Context<'_>,
                is_over: &dyn Fn() -> bool,
            ) -> Refusable<Vec<u8>> {
                assert!(!is_over());
                if let Some(cancel) = self.0.take() {
                    std::thread::spawn(move || cancel.cancel().unwrap())
                        .join()
                        .unwrap();
                    assert!(is_over());
                    assert!(Instant::now() < context.deadline.unwrap());
                }
                Ok(vec![u8::from(is_over())])
            }
        }

        let vm = vm();
        let mut cpu = Vcpu::new(&vm, 0, 0).unwrap();
        let mut host = Host::new(&cpu);
        host.bus.insert(Probe(Some(cpu.cancel_handle()))).unwrap();
        let execution = cpu.identity().execution().clone();
        host.call(&vm, &mut cpu, &execution, (Device::Clock, Function::Attach))
            .result
            .unwrap();
        let mut nothing = Nothing;
        let mut handler = Tapped::new(&vm, &mut host.tap, &mut nothing)
            .with_bus(&mut host.bus)
            .unwrap();
        for (seq, canceled) in [(2, true), (3, false)] {
            let by = (execution.clone(), cpu.epoch());
            let frame = frame(by, seq, Device::Clock, Function::ClockNow, None, &[]);
            let bytes = frame.encode().unwrap();
            let words = [
                DATA + 64,
                bytes.len() as u64,
                bus::REPLY_PAGE,
                PAGE_SIZE as u64,
            ];
            vm.write(DATA, &words.map(u64::to_le_bytes).concat())
                .unwrap();
            vm.write(DATA + 64, &bytes).unwrap();
            cpu.set_reg(Reg::x(0), bus::CALL).unwrap();
            cpu.set_reg(Reg::x(1), DATA).unwrap();
            fake::exits([Exit::Hvc { imm: bus::HVC_IMM }]);
            let stop = cpu.run(&mut handler, PLENTY).unwrap();
            if canceled {
                assert_eq!(stop, Stop::Canceled);
            } else {
                assert!(matches!(stop, Stop::Unhandled(_)));
            }
            let len = cpu.reg(Reg::x(0)).unwrap() as usize;
            assert!(len <= PAGE_SIZE);
            let mut reply = vec![0; len];
            vm.read(bus::REPLY_PAGE, &mut reply).unwrap();
            assert_eq!(
                Reply::decode(&reply).unwrap().result.unwrap(),
                [u8::from(canceled)]
            );
        }
    }

    #[test]
    fn devices_on_the_bus_learn_when_the_run_is_over() {
        let vm = vm();
        let mut vcpu = Vcpu::new(&vm, 0, 0).unwrap();
        let mut host = Host::new(&vcpu);
        let noted = Arc::new(Mutex::new(None));
        host.bus.insert(Patient(Arc::clone(&noted))).unwrap();
        let execution = vcpu.identity().execution().clone();
        let start = Instant::now();
        for function in [Function::Attach, Function::ClockNow] {
            let call = (Device::Clock, function);
            let reply = host.call(&vm, &mut vcpu, &execution, call);
            reply.result.unwrap();
        }
        let end = noted.lock().unwrap().expect("the run has a limit");
        assert!(end >= start + PLENTY && end <= Instant::now() + PLENTY);
        fake::exits([]);
    }
}
