// SPDX-License-Identifier: Apache-2.0
//! The host side of a guest kernel in agent mode. [`ivm_devices::agent`]
//! describes the protocol.

use ivm_devices::{agent, generation};

use crate::backend::HypervisorBackend;
use crate::checkpoint::ChildVm;
use crate::error::{Error, Result};
use crate::gic;
use crate::image::KernelImage;
use crate::memory::PAGE_SIZE;
use crate::sys::Reg;
use crate::vcpu::{CancelHandle, Handler, NOT_SUPPORTED, Vcpu};
use crate::vm::{Perms, Vm};

const _: () = assert!(agent::MAILBOX_SIZE.is_multiple_of(PAGE_SIZE));
const _: () = assert!(generation::SIZE == PAGE_SIZE);

/// Pauses the guest whenever it asks for a command, so that
/// [`Vcpu::run`] returns [`Stop::Canceled`](crate::Stop::Canceled).
pub struct AgentPort {
    pause: CancelHandle,
    exit_code: Option<i32>,
}

impl AgentPort {
    /// `vcpu` must be the one that the guest is going to run on.
    pub fn new<B: HypervisorBackend>(vcpu: &Vcpu<'_, B>) -> Self {
        Self {
            pause: vcpu.cancel_handle(),
            exit_code: None,
        }
    }

    /// Load `image` into `vm`, together with the mailbox that tells it to enter
    /// agent mode, and the page that tells it [which generation](generation) it is.
    /// Then [`Self::power_on`] makes a vCPU for it.
    pub fn load<B: HypervisorBackend>(image: &KernelImage, vm: &mut Vm<B>) -> Result<()> {
        Self::load_with_heap(image, vm, 0)
    }

    /// Like [`Self::load`], and give the guest `heap` bytes of RAM besides, a
    /// multiple of [`PAGE_SIZE`] and at most [`agent::MAX_HEAP`].
    pub fn load_with_heap<B: HypervisorBackend>(
        image: &KernelImage,
        vm: &mut Vm<B>,
        heap: usize,
    ) -> Result<()> {
        check_heap(heap)?;
        image.load(vm)?;
        vm.map_ram(ivm_devices::bus::REPLY_PAGE, generation::SIZE, Perms::RW)?;
        vm.map_ram(agent::MAILBOX, agent::MAILBOX_SIZE, Perms::R)?;
        vm.map_ram(generation::BASE, generation::SIZE, Perms::R)?;
        if heap > 0 {
            vm.map_ram(agent::HEAP, heap, Perms::RW)?;
        }
        Ok(())
    }

    /// A vCPU about to boot the kernel that [`Self::load`] has put into `vm`. It has a
    /// [`Board`](crate::Board).
    pub fn power_on<'vm, B: HypervisorBackend>(
        image: &KernelImage,
        vm: &'vm Vm<B>,
    ) -> Result<Vcpu<'vm, B>> {
        // Only a host mapping can be a heap. It may have been added after loading.
        let heap = vm.host_region(agent::HEAP, Perms::RW);
        if let Some(region) = &heap {
            check_heap((region.end - region.start) as usize)?;
        }
        // The kernel sets up its own stack.
        let mut vcpu = Vcpu::new(vm, image.entry(), 0)?;
        vcpu.attach_board();
        vcpu.set_reg(Reg::x(0), agent::MAILBOX)?;
        vcpu.set_reg(Reg::x(3), generation::BASE)?;
        vcpu.set_reg(Reg::x(4), gic::DISTRIBUTOR)?;
        if let Some(heap) = heap {
            vcpu.set_reg(Reg::x(1), heap.start)?;
            vcpu.set_reg(Reg::x(2), heap.end - heap.start)?;
        }
        Ok(vcpu)
    }

    /// The exit code of the command that the guest has completed since the last
    /// call of this, or zero if it has completed its boot. `None` if it did not
    /// get that far.
    pub fn take_exit_code(&mut self) -> Option<i32> {
        self.exit_code.take()
    }
}

fn check_heap(size: usize) -> Result<()> {
    if size as u64 > agent::MAX_HEAP {
        return Err(Error::InvalidRegion {
            base: agent::HEAP,
            size,
            reason: "the heap is larger than the guest supports",
        });
    }
    Ok(())
}

impl Handler for AgentPort {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        let [function, exit_code, ..] = *args;
        if (imm, function) != (agent::HVC_IMM, agent::NEXT) {
            return NOT_SUPPORTED;
        }
        // The guest is not running, so it stops before it goes on even if the kick fails: the
        // request is noted in any case.
        let _ = self.pause.cancel();
        self.exit_code = Some(exit_code as i32);
        0
    }
}

/// Give a machine that an [`AgentPort`] has paused its next command, as
/// [`agent::encode`] returns it. It starts once the machine is run.
///
/// Fails if `command` is longer than the mailbox.
pub fn submit(machine: &mut ChildVm, command: &[u8]) -> Result<()> {
    // The region that the mailbox is in can be longer than that.
    if command.len() > agent::MAILBOX_SIZE {
        return Err(Error::OutOfBounds {
            ipa: agent::MAILBOX,
            len: command.len(),
        });
    }
    machine.write(agent::MAILBOX, command)?;
    machine.set_reg(Reg::x(0), command.len() as u64);
    Ok(())
}

/// Erase the last command from the RAM of a paused machine. Its arguments and
/// environment may be secrets, which must not get into copies of the machine that
/// outlive it. The next [`submit`] is not affected.
pub fn scrub(machine: &mut ChildVm) -> Result<()> {
    let mut mailbox = vec![0; agent::MAILBOX_SIZE];
    machine.read(agent::MAILBOX, &mut mailbox)?;
    if mailbox.iter().any(|&b| b != 0) {
        mailbox.fill(0);
        machine.write(agent::MAILBOX, &mailbox)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::tests::checkpoint_at;
    use crate::fake::Fake;
    use crate::image::tests::elf;
    use crate::vcpu::tests::{is_canceled, stubborn_handle};

    #[test]
    fn an_exit_code_is_kept_even_if_the_kick_fails() {
        for failures in [1, 0] {
            let pause = stubborn_handle(failures);
            let mut port = AgentPort {
                pause: pause.clone(),
                exit_code: None,
            };
            let args = [agent::NEXT, 7, 0, 0, 0, 0, 0, 0];
            assert_eq!(port.hypercall(agent::HVC_IMM, &args), 0);
            assert!(is_canceled(&pause));
            assert_eq!(port.take_exit_code(), Some(7));
            assert_eq!(port.take_exit_code(), None);
        }
        // Control: any other call neither pauses the guest nor completes a command.
        let pause = stubborn_handle(0);
        let mut port = AgentPort {
            pause: pause.clone(),
            exit_code: None,
        };
        let args = [agent::NEXT + 1, 7, 0, 0, 0, 0, 0, 0];
        assert_eq!(port.hypercall(agent::HVC_IMM, &args), NOT_SUPPORTED);
        assert!(!is_canceled(&pause));
        assert_eq!(port.take_exit_code(), None);
    }

    #[test]
    fn a_command_is_no_longer_than_the_mailbox_wherever_that_is() {
        // There is more RAM behind it.
        let origin = checkpoint_at(agent::MAILBOX, 2 * agent::MAILBOX_SIZE);
        let mut machine = origin.vm_fork(1).unwrap().remove(0);
        let mut command = vec![7; agent::MAILBOX_SIZE + 1];
        let before = machine.reg(Reg::x(0));
        let refused = submit(&mut machine, &command);
        assert!(matches!(refused, Err(Error::OutOfBounds { len, .. }) if len == command.len()));
        assert_eq!(machine.reg(Reg::x(0)), before);
        let mut first = [0; 4];
        machine.read(agent::MAILBOX, &mut first).unwrap();
        assert_eq!(&first, b"kept", "nothing was written");
        // Control: one that fits is there, up to its end.
        command.pop();
        submit(&mut machine, &command).unwrap();
        assert_eq!(machine.reg(Reg::x(0)), agent::MAILBOX_SIZE as u64);
    }

    #[test]
    fn power_on_checks_the_size_of_a_separately_mapped_heap() {
        let image = KernelImage::parse(&elf()).unwrap();
        for extra in [PAGE_SIZE, 0] {
            let mut vm = Vm::<Fake>::on_backend().unwrap();
            AgentPort::load(&image, &mut vm).unwrap();
            let len = agent::MAX_HEAP as usize + extra;
            vm.map_ram(agent::HEAP, len, Perms::RW).unwrap();
            let boot = AgentPort::power_on(&image, &vm);
            if extra == 0 {
                assert_eq!(boot.unwrap().reg(Reg::x(2)).unwrap(), agent::MAX_HEAP);
            } else {
                assert!(
                    matches!(boot, Err(Error::InvalidRegion { base: agent::HEAP, size, .. }) if size == len)
                );
            }
        }
    }

    #[test]
    fn a_segment_of_the_kernel_is_no_heap() {
        let image = KernelImage::parse(&elf()).unwrap();
        let told = |vm: &Vm<Fake>| {
            let vcpu = AgentPort::power_on(&image, vm).unwrap();
            [1, 2].map(|n| vcpu.reg(Reg::x(n)).unwrap())
        };
        for perms in [Perms::RX, Perms::RW] {
            let mut vm = Vm::<Fake>::on_backend().unwrap();
            AgentPort::load(&image, &mut vm).unwrap();
            vm.map_image(agent::HEAP, PAGE_SIZE, perms).unwrap();
            assert_eq!(told(&vm), [0, 0]);
        }
        // Control: one that the host has asked for is.
        let mut vm = Vm::<Fake>::on_backend().unwrap();
        AgentPort::load_with_heap(&image, &mut vm, PAGE_SIZE).unwrap();
        assert_eq!(told(&vm), [agent::HEAP, PAGE_SIZE as u64]);
    }
}
