// SPDX-License-Identifier: Apache-2.0
//! Lv.3 ARM64 VMM on Hypervisor.framework, for the custom guest kernel and for Linux.
//!
//! * [`HypervisorBackend`]: what the VMM needs from the host, and [`Hvf`], which is
//!   that on macOS.
//! * [`Vm`]: the guest physical address space and the RAM mapped into it.
//! * [`KernelImage`]: a guest kernel, to be loaded from an ELF file.
//! * [`Vcpu`]: a hardware vCPU, its registers and its run loop.
//! * [`Exit`]: why the hardware returned control to the host, decoded.
//! * [`VmCheckpoint`]: a paused machine, frozen: rewind to it with
//!   [`Vcpu::vm_rewind`], or branch it with [`Vcpu::vm_fork`].
//! * [`ChildVm`]: an independent machine that takes turns on the hardware.
//! * [`CheckpointFile`]: a checkpoint on the disk, whose RAM is only read when it
//!   is used.
//! * [`RamExchange`]: gives the RAM of a checkpoint to other processes, without
//!   copying it.
//! * [`Tapped`]: connects a guest to the host-owned execution log and, optionally,
//!   to the tools and files it may use.
//! * [`AgentPort`]: gives commands to a kernel in agent mode.
//! * [`Board`]: the interrupt controller, serial port and clock of a machine.
//! * [`LinuxGuest`]: an ARM64 Linux kernel, its files and its device tree.
//! * [`Usage`] and [`Quota`]: what a machine has used, and may use.
//! * [`run_siblings`]: runs many machines, and ends only those that fail.
//!
//! The process needs the `com.apple.security.hypervisor` entitlement. Without
//! it [`Vm::new`] fails with [`HvStatus::DENIED`].
//!
//! macOS allows one VM per process and one vCPU per thread. [`Vm`] cannot leave
//! its thread, so it has at most one vCPU, and the host never touches guest RAM
//! while the guest runs.
#![deny(unsafe_code)]

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("ivm-vmm requires macOS on Apple silicon");

mod agent;
mod backend;
mod board;
mod checkpoint;
mod error;
mod exchange;
mod exit;
#[cfg(test)]
mod fake;
mod fdt;
mod file;
pub mod gic;
mod history;
mod hvf;
mod image;
mod initramfs;
mod linux;
mod mach;
mod machine;
mod mandate;
mod memory;
mod os;
mod schedule;
mod sys;
mod tapped;
mod usage;
mod vcpu;
mod vm;

pub use agent::{AgentPort, scrub, submit};
pub use backend::{HypervisorBackend, Kicker, VcpuBackend};
pub use board::{Board, GENERATION_INTERRUPT, SERIAL_INTERRUPT};
pub use checkpoint::{ChildVm, MachineDescriptor, VmCheckpoint};
pub use error::{Error, HvStatus, Result};
pub use exchange::{RamExchange, RamTicket, adopt};
pub use exit::{DataAbort, Exit, SystemAccess, Transfer};
pub use fdt::Fdt;
pub use file::CheckpointFile;
pub use hvf::{Hvf, HvfVcpu};
pub use image::{InvalidImage, KernelImage};
pub use initramfs::Initramfs;
pub use linux::{LINUX_RAM, LinuxEntry, LinuxGuest, LinuxImage};
pub use memory::PAGE_SIZE;
pub use os::{InvalidBoot, OsBoot, OsGuest};
pub use schedule::{MAX_VCPUS, Sibling, VcpuTopology, run_siblings};
pub use sys::{CpuFeatures, Reg, SysReg};
pub use tapped::Tapped;
pub use usage::{Quota, Resource, Usage};
pub use vcpu::{
    Access, CancelHandle, Fault, Handler, Interrupt, NOT_SUPPORTED, RunLimit, Stop, Vcpu, psci,
};
pub use vm::{CHAIN_LIMIT, Layout, Perms, Vm};
