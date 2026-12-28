// SPDX-License-Identifier: Apache-2.0
//! Lv.5 guest OS for `ivm-vmm`: processes at EL0, each in an address space of its own, with
//! quotas, files that survive crashes, and the devices of the host behind system calls.
//!
//! What it does is in `ivm_guest_core`, which has no `unsafe` and does not know this
//! machine. Here is only what does: `boot.s` turns on the MMU, `vectors.s` changes between
//! processes and the kernel, and [`Arm64`] is the implementation of `PlatformHal`.
//!
//! The VMM passes the physical addresses of the [archive](ivm_guest_core::archive), of the
//! RAM that the OS can hand out, with its length, of the [generation page](generation), and
//! of the interrupt controller. `docs/M15.md` describes the whole.
#![no_std]
#![no_main]

// Shared with the other kernel, which uses more of them.
#[path = "../bus.rs"]
mod bus;
#[allow(dead_code)]
#[path = "../generation.rs"]
mod generation;
#[allow(dead_code)]
#[path = "../hvc.rs"]
mod hvc;
#[path = "../uart.rs"]
mod uart;

mod board;
mod context;
mod disk;
mod hal;
mod host;
mod mmu;

use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use context::Registers;
use disk::HostDisk;
use hal::Arm64;
use hvc::{psci, tap};
use ivm_guest_core::abi::Error;
use ivm_guest_core::archive::{self, Archive};
use ivm_guest_core::arm64::{paging, syndrome};
use ivm_guest_core::frames::{FRAME, KERNEL};
use ivm_guest_core::fs::{Fs, Kind, MIN_SLOTS, MountError, Slot, parts};
use ivm_guest_core::hal::PlatformHal;
use ivm_guest_core::kernel::Kernel;

global_asm!(
    include_str!("boot.s"),
    mair = const paging::MAIR,
    tcr = const paging::TCR,
    sctlr = const paging::SCTLR,
);

/// What to add to a physical address to get the one where the kernel has it.
const LINEAR_OFFSET: usize = 0xffff_0000_0000_0000;
/// The longest payload of a call of the bus: a block for the disk, and where it goes.
const MAX_PAYLOAD: usize = 4096 + 64;
/// How many blocks of the disk are kept in memory.
const SLOTS: usize = MIN_SLOTS + 48;
const BOOT_EVENT: &[u8] = concat!("boot ivm-guest-os ", env!("CARGO_PKG_VERSION")).as_bytes();

/// The address that the host knows something in RAM by.
fn physical(address: usize) -> u64 {
    (address - LINEAR_OFFSET) as u64
}

/// Where the kernel has physical memory.
fn linear(address: u64) -> usize {
    address as usize + LINEAR_OFFSET
}

struct Shared(UnsafeCell<Kernel<'static, Arm64>>);

// SAFETY: there is one CPU, and the kernel is never interrupted. Only `os_main`, which
// happens once and before all processes, and `process_trap` use this, and never both.
unsafe impl Sync for Shared {}

static OS: Shared = Shared(UnsafeCell::new(Kernel::new(Arm64::NEW)));

/// Whether the UART is mapped.
static HAS_CONSOLE: AtomicBool = AtomicBool::new(false);

/// Something without which the OS cannot start.
struct Failure(&'static str);

#[unsafe(no_mangle)]
extern "C" fn os_main(
    boot_archive: u64,
    pool: u64,
    pool_len: u64,
    generation: u64,
    controller: u64,
) -> ! {
    // SAFETY: see `Sync`.
    let os = unsafe { &mut *OS.0.get() };
    // SAFETY: the VMM vouches for the addresses it has passed, and this is the first and
    // only time that anything uses them.
    let started = unsafe { start(os, [boot_archive, pool, pool_len, generation, controller]) };
    match started {
        // SAFETY: `start` returns the registers of a process whose tables are in use.
        Ok(registers) => unsafe { context::enter(&registers) },
        Err(Failure(why)) => {
            // Without the UART, to say so would be a fault itself.
            if HAS_CONSOLE.load(Ordering::Relaxed) {
                println!("os: cannot start: {why}");
            }
            psci::system_reset()
        }
    }
}

/// # Safety
/// Only once, at boot, with the addresses from the VMM.
unsafe fn start(os: &mut Kernel<'static, Arm64>, given: [u64; 5]) -> Result<Registers, Failure> {
    let [boot_archive, pool, pool_len, generation, controller] = given;
    // Only whole frames are managed, and what is mapped has to begin with the first of them.
    if !pool.is_multiple_of(FRAME) {
        return Err(Failure("the memory is not aligned to frames"));
    }
    os.frames.manage(pool, pool_len);
    let pool_end = pool + os.frames.count() as u64 * FRAME;
    // SAFETY: the boot tables are still in use, and have all of RAM.
    unsafe { mmu::map_devices(&mut os.frames) }.map_err(Failure)?;
    // Whatever goes wrong from here on can be printed.
    uart::init();
    HAS_CONSOLE.store(true, Ordering::Relaxed);
    // SAFETY: as above.
    let len = unsafe {
        let given = mmu::Given {
            pool: pool..pool_end,
            generation,
            archive: boot_archive,
        };
        mmu::complete(&mut os.frames, &given)
    };
    let len = len.map_err(Failure)?;

    // SAFETY: the page is mapped now, and only the host writes to it.
    // Zero stands for none, wherever the kernel has its memory.
    if generation != 0 {
        os.hal.page = unsafe { generation::Page::at(linear(generation) as u64) };
    }
    if controller != board::DISTRIBUTOR_ADDRESS {
        return Err(Failure("there is no interrupt controller"));
    }
    board::init();

    // SAFETY: the VMM never changes the archive, nor can the kernel. It stays mapped.
    let bytes = unsafe { core::slice::from_raw_parts(linear(boot_archive) as *const u8, len) };
    let archive = Archive::parse(bytes).ok_or(Failure("the archive is malformed"))?;
    if !archive.is_quiet {
        println!(
            "ivm-guest-os {}: MMU on, {} KiB free",
            env!("CARGO_PKG_VERSION"),
            os.frames.free() * 4
        );
    }
    // What happens in here has to be in the log of the host, so there has to be one.
    if !tap::present() || !os.hal.log(BOOT_EVENT) {
        return Err(Failure("the boot could not be logged"));
    }

    let fs = file_system(os, &archive)?;
    os.start(archive, fs)
        .map_err(|_| Failure("the first process could not be started"))
}

type Files = Fs<'static, HostDisk>;

/// `None` if there is no disk, which some machines have no use for.
fn file_system(
    os: &mut Kernel<'static, Arm64>,
    archive: &Archive<'_>,
) -> Result<Option<Files>, Failure> {
    let Some(page) = os.hal.page else {
        return Ok(None);
    };
    let Some(mut disk) = HostDisk::attach(page) else {
        return Ok(None);
    };
    let count = (SLOTS * size_of::<Slot>()).div_ceil(FRAME as usize);
    let run = os.frames.allocate_run(KERNEL, count);
    let run = run.ok_or(Failure("there is not enough memory for files"))?;
    let place = linear(run) as *mut Slot;
    // Only called again once the file system that had them before is gone.
    let slots = || {
        for n in 0..SLOTS {
            // SAFETY: these frames are large enough, mapped, and nobody else's.
            unsafe { place.add(n).write(Slot::EMPTY) };
        }
        // SAFETY: as above, and they are initialized now. They are never released, and there
        // is no other borrow, see above.
        unsafe { core::slice::from_raw_parts_mut(place, SLOTS) }
    };
    match Fs::mount(disk.clone(), slots()) {
        Ok(fs) => Ok(Some(fs)),
        Err(MountError::Blank) => {
            // Only the clone has seen that.
            disk.expect_blank();
            let fs = Fs::format(disk, slots());
            let mut fs = fs.map_err(|_| Failure("the disk could not be formatted"))?;
            let seeded = seed(&mut fs, archive).and_then(|()| fs.finish());
            seeded.map_err(|_| Failure("the files do not fit on the disk"))?;
            Ok(Some(fs))
        }
        // Nothing is lost that way. To start over is up to who owns the disk.
        Err(MountError::Corrupt) => Err(Failure("the file system contradicts itself")),
        Err(MountError::Size) => Err(Failure("the disk has an unsupported size")),
        Err(MountError::Io) => Err(Failure("the disk has failed")),
    }
}

/// Put the files on the new disk that belong there.
fn seed(fs: &mut Files, archive: &Archive<'_>) -> Result<(), Error> {
    for file in archive.files().filter(|f| !archive::is_sealed(f.path)) {
        let mut end = 0;
        for part in parts(file.path)? {
            end += 1 + part.len();
            if end < file.path.len() {
                match fs.create(&file.path[..end], Kind::Directory, u64::MAX) {
                    Ok(_) | Err(Error::Exists) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let (node, _) = fs.create(file.path, Kind::File, u64::MAX)?;
        for (n, part) in file.contents.chunks(4096).enumerate() {
            fs.write(node, 4096 * n as u64, part, u64::MAX)?;
        }
    }
    Ok(())
}

/// A process has done something, or was interrupted. `vectors.s` goes on with whatever
/// process is in `registers` afterwards.
#[unsafe(no_mangle)]
extern "C" fn process_trap(registers: &mut Registers, is_interrupt: u64) {
    // SAFETY: see `Sync`.
    let os = unsafe { &mut *OS.0.get() };
    let trap = registers.trap(is_interrupt != 0);
    os.trap(trap, registers);
}

/// The kernel has a bug, or the machine is broken. Processes cannot cause this. `vector` is
/// the index in the table.
#[unsafe(no_mangle)]
extern "C" fn kernel_fault(vector: u64) -> ! {
    if !HAS_CONSOLE.load(Ordering::Relaxed) {
        // The registers of the CPU still say what has happened.
        psci::system_reset()
    }
    let [syndrome, pc, address] = context::exception();
    println!(
        "os: kernel: {} (vector {vector}, syndrome {syndrome:#x}) at {pc:#x}, address {address:#x}",
        syndrome::describe(syndrome::class(syndrome)),
    );
    psci::system_reset()
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    if HAS_CONSOLE.load(Ordering::Relaxed) {
        println!("os: {info}");
    }
    psci::system_reset()
}
