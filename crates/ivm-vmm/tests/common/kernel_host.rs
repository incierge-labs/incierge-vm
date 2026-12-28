// SPDX-License-Identifier: Apache-2.0
//! A host that gives commands to `ivm-guest-kernel`.
#![allow(dead_code)]

#[path = "guest_elf.rs"]
pub mod guest_elf;

use std::time::Duration;

use ivm_devices::{Uart, VirtioTap, Workspace, agent, uart};
use ivm_vmm::{AgentPort, ChildVm, KernelImage, Reg, Stop, Tapped, Vcpu, Vm, submit};

pub const PLENTY: Duration = Duration::from_secs(20);

pub struct Host<'vm> {
    pub vm: &'vm Vm,
    pub vcpu: Vcpu<'vm>,
    /// The files that the machines can use.
    pub workspace: Option<Workspace>,
}

/// Run `test` with a machine that has booted and waits for its first command. There
/// must be no other VM.
pub fn booted(heap: usize, test: impl FnOnce(&mut Host<'_>, ChildVm)) {
    booted_with(heap, &[], test);
}

/// The same, with other values in some registers when the kernel starts.
pub fn booted_with(
    heap: usize,
    registers: &[(Reg, u64)],
    test: impl FnOnce(&mut Host<'_>, ChildVm),
) {
    let image = KernelImage::parse(guest_elf::elf()).unwrap();
    let mut vm = Vm::new().unwrap();
    AgentPort::load_with_heap(&image, &mut vm, heap).unwrap();
    let mut vcpu = AgentPort::power_on(&image, &vm).unwrap();
    for &(register, value) in registers {
        vcpu.set_reg(register, value).unwrap();
    }
    let mut machine = vcpu.checkpoint().unwrap().vm_fork(1).unwrap().remove(0);
    let mut host = Host {
        vm: &vm,
        vcpu,
        workspace: None,
    };
    assert_eq!(host.go(&mut machine).0, Some(0));
    test(&mut host, machine);
}

impl Host<'_> {
    /// Run `machine` until it asks for a command. Returns the exit code of the last one
    /// and what it has printed.
    pub fn go(&mut self, machine: &mut ChildVm) -> (Option<i32>, String) {
        let (stop, code, output) = self.try_go(machine, PLENTY);
        assert_eq!(stop, Stop::Canceled, "{output}");
        (code, output)
    }

    /// The same, but it may stop for any reason.
    pub fn try_go(
        &mut self,
        machine: &mut ChildVm,
        timeout: Duration,
    ) -> (Stop, Option<i32>, String) {
        // A machine that was paused in the middle of a command has turned its console on.
        let mut uart = Uart::new(4096);
        uart.mmio_write(uart::CR, 4, 0x301);
        let mut tap = VirtioTap::new(machine.identity().vm().clone(), 16);
        let mut port = AgentPort::new(&self.vcpu);
        let mut handler = Tapped::new(self.vm, &mut tap, &mut port).with_uart(&mut uart);
        if let Some(workspace) = &self.workspace {
            handler = handler.with_workspace(workspace);
        }
        let stop = machine.run(&mut self.vcpu, &mut handler, timeout).unwrap();
        let output = String::from_utf8_lossy(uart.output()).into_owned();
        (stop, port.take_exit_code(), output)
    }

    pub fn exec(&mut self, machine: &mut ChildVm, argv: &[&str]) -> (Option<i32>, String) {
        give(machine, argv);
        self.go(machine)
    }

    #[track_caller]
    pub fn ok(&mut self, machine: &mut ChildVm, argv: &[&str]) -> String {
        let (code, output) = self.exec(machine, argv);
        assert_eq!(code, Some(0), "{argv:?}: {output}");
        output
    }
}

/// Have `machine` run a command as soon as it goes on.
pub fn give(machine: &mut ChildVm, argv: &[&str]) {
    let none: [&str; 0] = [];
    submit(machine, &agent::encode(argv, &none).unwrap()).unwrap();
}
