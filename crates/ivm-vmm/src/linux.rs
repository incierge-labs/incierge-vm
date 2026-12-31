// SPDX-License-Identifier: Apache-2.0
//! Boots an unmodified ARM64 Linux kernel, without any firmware or boot loader.
//!
//! The kernel is entered as `Documentation/arch/arm64/booting.rst` prescribes: at
//! EL1 with the MMU off, and the address of a device tree in `X0`. The tree describes
//! what [`Board`](crate::Board) provides, and the page with the
//! [generation](ivm_devices::generation) of the machine, from which Linux seeds its
//! random numbers again after a fork or rewind.

use ivm_devices::{generation, rtc, serial};

use crate::backend::HypervisorBackend;
use crate::board::{GENERATION_INTERRUPT, SERIAL_INTERRUPT};
use crate::error::{Error, Result};
use crate::fdt::Fdt;
use crate::gic;
use crate::machine;
use crate::memory::PAGE_SIZE;
use crate::schedule::VcpuTopology;
use crate::sys::Reg;
use crate::vcpu::Vcpu;
use crate::vm::{Perms, Vm};

/// Guest physical address of the RAM of Linux guests.
pub const LINUX_RAM: u64 = 0x8000_0000;

/// The kernel has to be at an offset from a multiple of this.
const PLACEMENT: u64 = 2 << 20;
const HEADER: usize = 64;
const MAGIC: [u8; 4] = *b"ARM\x64";

/// References between nodes of the device tree.
const CONTROLLER: u32 = 1;
const CLOCK: u32 = 2;
/// Types and flags of interrupts in the device tree.
const SHARED: u32 = 0;
const PRIVATE: u32 = 1;
const EDGE: u32 = 1;
const LEVEL: u32 = 4;
/// Of the UART and of the bus, which nothing here depends on.
const CLOCK_HZ: u32 = 1_843_200;

/// An uncompressed kernel, as `arch/arm64/boot/Image` of a build is.
pub struct LinuxImage {
    bytes: Vec<u8>,
    offset: u64,
    /// With what the file has no data for.
    size: u64,
}

impl LinuxImage {
    pub fn parse(file: &[u8]) -> Result<Self> {
        let invalid = |why| Err(Error::InvalidLinux(why));
        if file.starts_with(&[0x1f, 0x8b]) || file.get(4..8) == Some(b"zimg") {
            return invalid("the kernel is compressed");
        }
        let Some(header) = file.first_chunk::<HEADER>() else {
            return invalid("the header of the kernel is cut off");
        };
        if header[56..60] != MAGIC {
            return invalid("this is no ARM64 kernel image");
        }
        let long = |at: usize| u64::from_le_bytes(*header[at..].first_chunk().expect("8 bytes"));
        let (offset, size, flags) = (long(8), long(16), long(24));
        if flags & 1 != 0 {
            return invalid("the kernel is big endian");
        }
        if flags >> 1 & 3 == 3 {
            return invalid("the kernel uses pages of 64 KiB, which Apple silicon lacks");
        }
        if offset >= PLACEMENT || size < file.len() as u64 || size > 1 << 30 {
            return invalid("the header of the kernel contradicts itself");
        }
        // The first instruction is there.
        if !offset.is_multiple_of(4) {
            return invalid("the kernel is not aligned to its instructions");
        }
        Ok(Self {
            bytes: file.to_vec(),
            offset,
            size,
        })
    }
}

/// What to boot.
pub struct LinuxGuest<'a> {
    pub image: &'a LinuxImage,
    /// See [`Initramfs`](crate::Initramfs).
    pub initramfs: &'a [u8],
    /// The kernel uses the serial port as its console if this has `console=ttyS0`.
    pub command_line: &'a str,
    /// A multiple of [`PAGE_SIZE`].
    pub ram_bytes: usize,
}

/// Where a kernel that was [loaded](LinuxGuest::load) starts.
#[derive(Debug, Clone, Copy)]
pub struct LinuxEntry {
    kernel: u64,
    device_tree: u64,
}

impl LinuxEntry {
    /// A vCPU about to enter the kernel, with a [`Board`](crate::Board).
    pub fn power_on<'vm, B: HypervisorBackend>(&self, vm: &'vm Vm<B>) -> Result<Vcpu<'vm, B>> {
        let mut vcpu = Vcpu::new(vm, self.kernel, 0)?;
        vcpu.attach_board();
        vcpu.set_reg(Reg::x(0), self.device_tree)?;
        Ok(vcpu)
    }
}

// An empty bootargs property already occupies one padded cell in the template.
fn tree_size(empty: usize, command_len: usize) -> Result<u32> {
    let size = command_len
        .checked_add(1)
        .and_then(|len| len.checked_next_multiple_of(4))
        .and_then(|len| empty.checked_sub(4)?.checked_add(len))
        .and_then(|len| u32::try_from(len).ok());
    size.ok_or(Error::InvalidLinux(
        "the device tree exceeds the format limit",
    ))
}

impl LinuxGuest<'_> {
    /// Check what does not depend on the kernel. Returns where the RAM ends.
    fn check(&self) -> Result<u64> {
        if self.command_line.len() >= u32::MAX as usize {
            return Err(Error::InvalidLinux("the command line is too long"));
        }
        if self.command_line.contains('\0') {
            // The device tree would end it there.
            return Err(Error::InvalidLinux("the command line has a NUL"));
        }
        LINUX_RAM
            .checked_add(self.ram_bytes as u64)
            .ok_or(Error::InvalidLinux("the RAM exceeds the address space"))
    }

    /// Put everything into the RAM of `vm`, which must not have any at [`LINUX_RAM`]
    /// yet. Then [`LinuxEntry::power_on`] makes a vCPU for it.
    pub fn load<B: HypervisorBackend>(&self, vm: &mut Vm<B>) -> Result<LinuxEntry> {
        let (initramfs, tree_at, tree) = self.prepare_tree(VcpuTopology::SINGLE)?;
        let entry = LINUX_RAM + self.image.offset;
        vm.map_ram(LINUX_RAM, self.ram_bytes, Perms::RWX)?;
        vm.map_ram(generation::BASE, generation::SIZE, Perms::R)?;
        vm.write(entry, &self.image.bytes)?;
        vm.write(initramfs, self.initramfs)?;
        vm.write(tree_at, &tree)?;
        Ok(LinuxEntry {
            kernel: entry,
            device_tree: tree_at,
        })
    }

    /// Build the full Linux FDT for a proposed CPU count without mapping RAM.
    /// This validates the description only. [`Self::load`] still boots one CPU
    /// until the runtime can service PSCI CPU_ON and secondary interrupts.
    pub fn device_tree_for_vcpus(&self, vcpus: usize) -> Result<Vec<u8>> {
        let (_, _, tree) = self.prepare_tree(VcpuTopology::new(vcpus)?)?;
        Ok(tree)
    }

    /// Addresses of the initramfs and tree, and the bytes to write for the tree.
    fn prepare_tree(&self, topology: VcpuTopology) -> Result<(u64, u64, Vec<u8>)> {
        let ram_end = self.check()?;
        let entry = LINUX_RAM + self.image.offset;
        // Right behind the kernel, where it surely can access them.
        let initramfs = (entry + self.image.size).next_multiple_of(PAGE_SIZE as u64);
        let initramfs = initramfs..initramfs + self.initramfs.len() as u64;
        let tree_at = initramfs.end.next_multiple_of(PAGE_SIZE as u64);
        // Only bootargs has variable length. Size the fixed part without copying
        // any caller-supplied bytes, including the final four-byte alignment.
        let fixed = self.device_tree(topology, &initramfs, &[0; 32], "").len();
        let size = tree_size(fixed, self.command_line.len())?;
        if tree_at
            .checked_add(u64::from(size))
            .is_none_or(|end| end > ram_end)
        {
            return Err(Error::InvalidLinux(
                "the kernel and its files do not fit into RAM",
            ));
        }
        let seed = machine::random()?;
        let tree = self.device_tree(topology, &initramfs, &seed, self.command_line);
        debug_assert_eq!(tree.len(), size as usize);
        Ok((initramfs.start, tree_at, tree))
    }

    fn device_tree(
        &self,
        topology: VcpuTopology,
        initramfs: &std::ops::Range<u64>,
        seed: &[u8; 32],
        command_line: &str,
    ) -> Vec<u8> {
        let serial_path = format!("/serial@{:x}", serial::BASE);
        let shared = |n: u32, trigger| [SHARED, n - gic::FIRST_SHARED, trigger];
        Fdt::build(|root| {
            root.texts("compatible", &["incierge,ivm"]);
            root.texts("model", &["ivm-vmm"]);
            root.words("#address-cells", &[2]);
            root.words("#size-cells", &[2]);
            root.words("interrupt-parent", &[CONTROLLER]);
            root.node("chosen", |chosen| {
                chosen.texts("bootargs", &[command_line]);
                chosen.texts("stdout-path", &[&serial_path]);
                chosen.longs("linux,initrd-start", &[initramfs.start]);
                chosen.longs("linux,initrd-end", &[initramfs.end]);
                chosen.property("rng-seed", seed);
            });
            root.node(&format!("memory@{LINUX_RAM:x}"), |memory| {
                memory.texts("device_type", &["memory"]);
                memory.longs("reg", &[LINUX_RAM, self.ram_bytes as u64]);
            });
            root.arm_cpus(topology);
            root.node(
                &format!("interrupt-controller@{:x}", gic::DISTRIBUTOR),
                |node| {
                    node.texts("compatible", &["arm,cortex-a15-gic"]);
                    node.flag("interrupt-controller");
                    node.words("#interrupt-cells", &[3]);
                    let windows = [gic::DISTRIBUTOR, gic::CPU_INTERFACE];
                    node.longs("reg", &windows.map(|base| [base, gic::WINDOW]).concat());
                    node.words("phandle", &[CONTROLLER]);
                },
            );
            root.node("timer", |timer| {
                timer.texts("compatible", &["arm,armv8-timer"]);
                timer.flag("always-on");
                // Secure, physical, virtual, and that of the hypervisor.
                let lines = [13, 14, gic::VTIMER - 16, 10];
                let flags = LEVEL | topology.timer_cpu_mask();
                timer.words("interrupts", &lines.map(|n| [PRIVATE, n, flags]).concat());
            });
            root.node("clock", |clock| {
                clock.texts("compatible", &["fixed-clock"]);
                clock.words("#clock-cells", &[0]);
                clock.words("clock-frequency", &[CLOCK_HZ]);
                clock.words("phandle", &[CLOCK]);
            });
            root.node(&serial_path[1..], |node| {
                node.texts("compatible", &["ns16550a"]);
                node.longs("reg", &[serial::BASE, serial::SIZE]);
                node.words("interrupts", &shared(SERIAL_INTERRUPT, LEVEL));
                node.words("clock-frequency", &[CLOCK_HZ]);
            });
            root.node(&format!("rtc@{:x}", rtc::BASE), |node| {
                node.texts("compatible", &["arm,pl031", "arm,primecell"]);
                node.longs("reg", &[rtc::BASE, rtc::SIZE]);
                node.words("clocks", &[CLOCK]);
                node.texts("clock-names", &["apb_pclk"]);
            });
            root.node(&format!("generation@{:x}", generation::BASE), |node| {
                node.texts("compatible", &["microsoft,vmgenid"]);
                node.longs("reg", &[generation::BASE, 0x1000]);
                node.words("interrupts", &shared(GENERATION_INTERRUPT, EDGE));
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Vec<u8> {
        let mut file = vec![0; 100];
        file[16..24].copy_from_slice(&4096_u64.to_le_bytes());
        file[24] = 0b1010;
        file[56..60].copy_from_slice(&MAGIC);
        file
    }

    #[test]
    fn bootargs_and_the_whole_tree_are_checked_before_allocation() {
        let image = LinuxImage::parse(&image()).unwrap();
        let guest = LinuxGuest {
            image: &image,
            initramfs: &[],
            command_line: "",
            ram_bytes: 1 << 28,
        };
        let size = |args: &str| {
            guest
                .device_tree(VcpuTopology::SINGLE, &(0..0), &[0; 32], args)
                .len()
        };
        for args in ["", "a", "abc", "abcd", "console=ttyS0"] {
            assert_eq!(
                tree_size(size(""), args.len()).unwrap() as usize,
                size(args)
            );
        }
        let last = (u32::MAX as usize - size("")) / 4 * 4 + 3;
        assert!(tree_size(size(""), last).is_ok());
        for len in [
            last + 1,
            u32::MAX as usize - 1,
            u32::MAX as usize,
            usize::MAX,
        ] {
            assert!(matches!(
                tree_size(size(""), len),
                Err(Error::InvalidLinux(_))
            ));
        }
    }

    #[test]
    fn linux_tree_checks_cpu_count_and_sizes_the_requested_topology() {
        let image = LinuxImage::parse(&image()).unwrap();
        let mut guest = LinuxGuest {
            image: &image,
            initramfs: &[],
            command_line: "console=ttyS0",
            ram_bytes: 1 << 28,
        };
        for count in [0, crate::MAX_VCPUS + 1, usize::MAX] {
            assert!(matches!(
                guest.device_tree_for_vcpus(count),
                Err(Error::InvalidLinux(_))
            ));
        }
        let single = guest.device_tree_for_vcpus(1).unwrap();
        let eight = guest.device_tree_for_vcpus(8).unwrap();
        assert!(eight.len() > single.len());
        // Check the assembled Linux tree too. Sizing, CPU nodes and timer
        // routing must all use the same topology, including intermediate counts.
        for count in 1..=crate::MAX_VCPUS {
            let tree = guest.device_tree_for_vcpus(count).unwrap();
            let lines = crate::fdt::tests::read(&tree);
            let cpus: Vec<_> = lines
                .iter()
                .filter(|line| line.starts_with("/cpus/cpu@"))
                .collect();
            assert_eq!(cpus.len(), count);
            for (id, path) in cpus.into_iter().enumerate() {
                assert_eq!(path, &format!("/cpus/cpu@{id:x}/"));
            }
            assert_eq!(lines.iter().filter(|line| *line == "/psci/").count(), 1);
            let flags = (0..count).fold(4_u32, |mask, id| mask | (1 << (8 + id)));
            let timer = [13, 14, 11, 10]
                .into_iter()
                .flat_map(|irq| [1, irq, flags])
                .flat_map(u32::to_be_bytes)
                .collect::<Vec<_>>();
            assert!(lines.contains(&format!("interrupts={timer:?}")));
        }

        // Pad bootargs until only the one-CPU tree fits in a page.
        let extra = (PAGE_SIZE - single.len()) & !3;
        let args = "x".repeat(guest.command_line.len() + extra);
        guest.command_line = &args;
        guest.ram_bytes = (image.size as usize).next_multiple_of(PAGE_SIZE) + PAGE_SIZE;
        assert!(guest.device_tree_for_vcpus(1).is_ok());
        assert!(guest.device_tree_for_vcpus(8).is_err());
    }

    #[test]
    fn kernels_that_cannot_run_are_refused() {
        assert!(LinuxImage::parse(&image()).is_ok());
        let mut placed = image();
        placed[8] = 4;
        assert_eq!(LinuxImage::parse(&placed).unwrap().offset, 4);
        let cases: &[(&str, usize, &[u8])] = &[
            ("compressed", 0, &[0x1f, 0x8b]),
            ("compressed for EFI", 4, b"zimg"),
            ("another format", 56, b"ARM\x65"),
            ("big endian", 24, &[0b1011]),
            ("64 KiB pages", 24, &[0b1110]),
            ("offset beyond the placement", 10, &[0x20]),
            ("offset inside an instruction", 8, &[1]),
            ("offset at half an instruction", 8, &[2]),
            ("smaller than the file", 16, &[99, 0]),
            ("enormous", 20, &[1]),
        ];
        for (what, at, bytes) in cases {
            let mut file = image();
            file[*at..][..bytes.len()].copy_from_slice(bytes);
            assert!(LinuxImage::parse(&file).is_err(), "{what}");
        }
        for len in 0..HEADER {
            assert!(LinuxImage::parse(&image()[..len]).is_err(), "{len} bytes");
        }
    }

    #[test]
    fn guests_that_cannot_exist_are_refused() {
        let image = LinuxImage::parse(&image()).unwrap();
        let check = |command_line, ram_bytes| {
            let guest = LinuxGuest {
                image: &image,
                initramfs: &[],
                command_line,
                ram_bytes,
            };
            guest.check()
        };
        let most = (u64::MAX - LINUX_RAM) as usize;
        assert_eq!(
            check("console=ttyS0", 1 << 28).unwrap(),
            LINUX_RAM + (1 << 28)
        );
        assert_eq!(check("", most).unwrap(), u64::MAX);
        for (command_line, ram_bytes) in [
            ("", most + 1),
            ("", usize::MAX),
            ("quiet\0init=/bin/sh", 1 << 28),
            ("\0", 1 << 28),
        ] {
            let refused = check(command_line, ram_bytes);
            assert!(matches!(refused, Err(Error::InvalidLinux(_))));
        }
    }
}
