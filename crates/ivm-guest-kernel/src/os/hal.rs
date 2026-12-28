// SPDX-License-Identifier: Apache-2.0
//! What the kernel asks of the machine, for ARM64 and `ivm-vmm`.

use ivm_guest_core::abi::MAX_IDENTITY;
use ivm_guest_core::arm64::{paging::MapError, syndrome};
use ivm_guest_core::elf::{Executable, NotExecutable};
use ivm_guest_core::hal::{Answer, Interrupt, PlatformHal, Protection, Request, SpaceError};

use crate::context::Registers;
use crate::disk::HostDisk;
use crate::generation::{self, Page};
use crate::hvc::{psci, tap};
use crate::mmu::{self, AddressSpace};
use crate::{board, host, linear, uart};

pub struct Arm64 {
    /// `None` if the host has not passed any. Then there are no devices, either.
    pub page: Option<Page>,
}

impl Arm64 {
    pub const NEW: Self = Self { page: None };
}

impl PlatformHal for Arm64 {
    type Context = Registers;
    type Space = AddressSpace;
    type Disk = HostDisk;

    fn executable(head: &[u8], len: u64) -> Result<Executable, NotExecutable> {
        Executable::parse(head, len)
    }

    fn fault_description(class: u64) -> &'static str {
        syndrome::describe(class)
    }

    fn frame(&self, frame: u64) -> &[u8; 4096] {
        // SAFETY: mapped allocator frame. No process runs during the borrow.
        unsafe { &*(linear(frame) as *const [u8; 4096]) }
    }

    fn frame_mut(&mut self, frame: u64) -> &mut [u8; 4096] {
        // SAFETY: the trait promises that this is one of the frames, which are all mapped.
        // The borrow of `self` is the only one of any frame. No process runs meanwhile, and
        // tables are only used by `mmu`.
        unsafe { &mut *(linear(frame) as *mut [u8; 4096]) }
    }

    fn create_space(
        &mut self,
        slot: u8,
        allocate: &mut dyn FnMut() -> Option<u64>,
    ) -> Option<AddressSpace> {
        let root = mmu::new_root(allocate)?;
        let space = AddressSpace { root, id: slot };
        mmu::forget(space);
        Some(space)
    }

    fn map(
        &mut self,
        space: AddressSpace,
        address: u64,
        frame: u64,
        protection: Protection,
        allocate: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<(), SpaceError> {
        mmu::map(space, address, frame, protection, allocate).map_err(|error| match error {
            MapError::NoMemory => SpaceError::NoMemory,
            MapError::Taken | MapError::Misaligned => SpaceError::Taken,
        })
    }

    fn unmap(&mut self, space: AddressSpace, address: u64) -> Option<u64> {
        mmu::change(space, address, None)
    }

    fn release_tables(
        &mut self,
        space: AddressSpace,
        address: u64,
        len: u64,
        release: &mut dyn FnMut(u64),
    ) {
        mmu::release_tables(space, address, len, release);
    }

    fn protect(&mut self, space: AddressSpace, address: u64, protection: Protection) -> bool {
        mmu::change(space, address, Some(protection)).is_some()
    }

    fn translate(&mut self, space: AddressSpace, address: u64) -> Option<(u64, Protection)> {
        mmu::translate(space, address)
    }

    fn activate(&mut self, space: Option<AddressSpace>) {
        mmu::activate(space);
    }

    fn retire(&mut self, space: AddressSpace) {
        mmu::forget(space);
    }

    fn reclaim(&mut self, frame: u64) {
        mmu::unseal(frame);
    }

    fn now(&mut self) -> u64 {
        board::now()
    }

    fn unix_time(&mut self) -> Option<u64> {
        Some(self.page?.read()?.now())
    }

    fn waited(&mut self) -> u64 {
        // That the machine was copied or put back is no reason to add anything: the counter
        // stands still while it does not run, and goes on where it was. So what has passed
        // by it, before and after, is what the process has used.
        host::take_waited()
    }

    fn set_timer(&mut self, ns: u64) {
        board::set_timer(ns);
    }

    fn take_interrupt(&mut self) -> Option<Interrupt> {
        board::take_interrupt()
    }

    fn idle(&mut self) {
        board::idle();
    }

    fn print(&mut self, bytes: &[u8]) {
        host::timed(|| uart::print(bytes));
    }

    fn log(&mut self, event: &[u8]) -> bool {
        host::timed(|| tap::emit(tap::Kind::Exec, event).is_ok())
    }

    fn log_room(&mut self) -> u64 {
        host::timed(tap::room)
    }

    fn ask(&mut self, request: &Request<'_>, answer: &mut [u8]) -> Answer {
        match self.page {
            Some(page) => host::ask(page, request, answer),
            None => Answer::Nobody,
        }
    }

    fn random(&mut self) -> Option<[u8; 32]> {
        generation::random(self.page?)
    }

    fn generation(&mut self) -> [u64; 2] {
        self.page.map_or([0; 2], Page::id)
    }

    fn identity(&mut self) -> Option<([u8; MAX_IDENTITY], usize, u64)> {
        let now = self.page?.read()?;
        let execution = now.execution();
        let name = execution.as_str().as_bytes();
        let mut bytes = [0; MAX_IDENTITY];
        bytes.get_mut(..name.len())?.copy_from_slice(name);
        Some((bytes, name.len(), now.epoch()))
    }

    fn power_off(&mut self) -> ! {
        psci::system_off()
    }

    fn reset(&mut self) -> ! {
        psci::system_reset()
    }
}
