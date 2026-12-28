// SPDX-License-Identifier: Apache-2.0
//! Boots the guest OS, `ivm-guest-os`, of which `docs/M15.md` describes the interface.
//!
//! The VMM puts an [archive](ivm_guest_core::archive) into RAM that the machine can only
//! read, with the first process and the files that it needs, and says where there is RAM
//! for the OS to hand out.

use std::collections::BTreeSet;
use std::ops::Range;

use ivm_devices::generation;
use ivm_guest_core::abi::{self, Quota, rights};
use ivm_guest_core::archive::{self, Archive};
use ivm_guest_core::frames::{FRAME, MAX_FRAMES};
use ivm_guest_core::fs::{MAX_FILE, parts};

use crate::backend::HypervisorBackend;
use crate::checkpoint::ChildVm;
use crate::error::Result;
use crate::gic;
use crate::image::KernelImage;
use crate::memory::PAGE_SIZE;
use crate::sys::Reg;
use crate::vcpu::Vcpu;
use crate::vm::{Perms, Vm};

/// Where the archive is.
const ARCHIVE: u64 = 0x5800_0000;
/// The RAM that the OS hands out. The boot tables of the OS end at `0x8000_0000`.
const POOL: u64 = 0x6000_0000;

/// Why the OS cannot be booted like this.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cannot boot the guest OS: {0}")]
pub struct InvalidBoot(String);

/// The first process, and the files that there are.
#[derive(Clone, Debug)]
pub struct OsBoot {
    program: Vec<u8>,
    /// Each followed by a NUL.
    args: Vec<u8>,
    /// One of the arguments has a NUL itself, so the guest would get other ones.
    is_ambiguous: bool,
    files: Vec<(Vec<u8>, Vec<u8>)>,
    /// What the first process, and so any, may do: see [`rights`].
    pub rights: u64,
    /// What all processes together may use. The OS lowers it to what there is.
    pub quota: Quota,
    /// Whether only programs may print something, and not the OS.
    pub is_quiet: bool,
}

impl OsBoot {
    /// Start the executable at the path `program` first. It has every right, and all that
    /// the machine has, unless that is changed.
    pub fn new(program: &str, args: &[impl AsRef<[u8]>]) -> Self {
        let mut block = Vec::new();
        let mut is_ambiguous = false;
        for arg in args {
            let bytes = arg.as_ref();
            is_ambiguous |= bytes.contains(&0);
            block.extend_from_slice(bytes);
            block.push(0);
        }
        Self {
            program: program.into(),
            args: block,
            is_ambiguous,
            files: Vec::new(),
            rights: rights::ALL,
            quota: Quota {
                cpu_ns: u64::MAX,
                memory_bytes: u64::MAX,
                storage_bytes: u64::MAX,
                processes: u64::MAX,
            },
            is_quiet: false,
        }
    }

    /// Add a file. In `/bin` and `/lib`, it can only be read. Elsewhere it is put on the
    /// disk, if that is new.
    #[must_use]
    pub fn file(mut self, path: &str, contents: impl Into<Vec<u8>>) -> Self {
        self.files.push((path.into(), contents.into()));
        self
    }

    /// As the OS reads it.
    pub fn encode(&self) -> std::result::Result<Vec<u8>, InvalidBoot> {
        let invalid = |why: String| Err(InvalidBoot(why));
        if self.is_ambiguous {
            return invalid("an argument has a NUL".into());
        }
        if self.args.len() > abi::MAX_ARGS {
            return invalid("the arguments are too long".into());
        }
        let mut paths = BTreeSet::new();
        for (path, contents) in &self.files {
            let name = path.escape_ascii();
            if parts(path).is_err() || path == b"/" {
                return invalid(format!("{name} is no path of a file"));
            }
            if !paths.insert(path) {
                return invalid(format!("{name} is there twice"));
            }
            if contents.len() as u64 > MAX_FILE {
                return invalid(format!("{name} is too long"));
            }
        }
        let mut bytes = archive::MAGIC.to_vec();
        // The length, once it is known.
        bytes.extend([0; 8]);
        let flags = if self.is_quiet { archive::QUIET } else { 0 };
        bytes.extend(flags.to_le_bytes());
        bytes.extend(self.rights.to_le_bytes());
        bytes.extend(self.quota.encode());
        // All lengths have been checked, or are those of things in the memory of a caller
        // who then cannot boot.
        let len = |bytes: &[u8]| (bytes.len() as u32).to_le_bytes();
        bytes.extend(len(&self.program));
        bytes.extend(len(&self.args));
        bytes.extend((self.files.len() as u64).to_le_bytes());
        bytes.extend(&self.program);
        bytes.extend(&self.args);
        for (path, contents) in &self.files {
            bytes.extend(len(path));
            bytes.extend(len(contents));
            bytes.extend(path);
            bytes.extend(contents);
        }
        let total = bytes.len() as u64;
        bytes[8..16].copy_from_slice(&total.to_le_bytes());
        if total > POOL - ARCHIVE || Archive::parse(&bytes).is_none() {
            return invalid("the files are too large".into());
        }
        Ok(bytes)
    }
}

/// The OS in the RAM of a machine, about to start.
#[derive(Clone, Debug)]
pub struct OsGuest {
    entry: u64,
    /// How long an archive can be.
    room: usize,
    pool: Range<u64>,
}

impl OsGuest {
    /// Put the OS, which is `image`, into `vm`, with `ram_bytes` that it can hand out, a
    /// multiple of [`PAGE_SIZE`]. Then [`Self::power_on`] makes a vCPU for it.
    pub fn load<B: HypervisorBackend>(
        image: &KernelImage,
        boot: &OsBoot,
        ram_bytes: usize,
        vm: &mut Vm<B>,
    ) -> Result<Self> {
        Self::load_with_room(image, boot, 0, ram_bytes, vm)
    }

    /// The same, with an archive that [`Self::repack`] can replace by one of up to `room`
    /// bytes.
    pub fn load_with_room<B: HypervisorBackend>(
        image: &KernelImage,
        boot: &OsBoot,
        room: usize,
        ram_bytes: usize,
        vm: &mut Vm<B>,
    ) -> Result<Self> {
        if ram_bytes as u64 > MAX_FRAMES as u64 * FRAME {
            return Err(InvalidBoot("the OS cannot use so much RAM".into()).into());
        }
        let archive = boot.encode()?;
        if room as u64 > POOL - ARCHIVE {
            return Err(InvalidBoot("the files are too large".into()).into());
        }
        let room = archive.len().max(room).next_multiple_of(PAGE_SIZE);
        image.load(vm)?;
        vm.map_ram(ivm_devices::bus::REPLY_PAGE, PAGE_SIZE, Perms::RW)?;
        vm.map_ram(ARCHIVE, room, Perms::R)?;
        vm.write(ARCHIVE, &archive)?;
        vm.map_ram(generation::BASE, generation::SIZE, Perms::R)?;
        // Any of it can become code of a process, and data later on. The OS takes care that
        // it never is both: this is up to its page tables, unlike for the OS itself.
        vm.map_ram(POOL, ram_bytes, Perms::RWX)?;
        Ok(Self {
            entry: image.entry(),
            room,
            pool: POOL..POOL + ram_bytes as u64,
        })
    }

    /// Have a copy of the machine boot into something else. It must not have started yet.
    pub fn repack(&self, machine: &mut ChildVm, boot: &OsBoot) -> Result<()> {
        let packed = boot.encode()?;
        if packed.len() > self.room {
            return Err(InvalidBoot("the files are larger than there is room for".into()).into());
        }
        // Its length follows the magic number. What the last one had after the end of this one
        // must not be left there, as the guest can read all of the room.
        let mut last = [0; 8];
        machine.read(ARCHIVE + archive::MAGIC.len() as u64, &mut last)?;
        let last = usize::try_from(u64::from_le_bytes(last)).unwrap_or(usize::MAX);
        let len = packed.len().max(last.min(self.room));
        let mut contents = packed;
        contents.resize(len, 0);
        machine.write(ARCHIVE, &contents)
    }

    /// The RAM that the OS hands out.
    pub fn pool(&self) -> Range<u64> {
        self.pool.clone()
    }

    /// A vCPU about to boot the OS, with a [`Board`](crate::Board).
    pub fn power_on<'vm, B: HypervisorBackend>(&self, vm: &'vm Vm<B>) -> Result<Vcpu<'vm, B>> {
        let mut vcpu = Vcpu::new(vm, self.entry, 0)?;
        vcpu.attach_board();
        let args = [
            ARCHIVE,
            self.pool.start,
            self.pool.end - self.pool.start,
            generation::BASE,
            gic::DISTRIBUTOR,
        ];
        for (n, value) in (0..).zip(args) {
            vcpu.set_reg(Reg::x(n), value)?;
        }
        Ok(vcpu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::tests::checkpoint_at;

    #[test]
    fn boot_validates_exactly_the_argument_it_copies() {
        struct Changing(std::cell::Cell<bool>);
        impl AsRef<[u8]> for Changing {
            fn as_ref(&self) -> &[u8] {
                if self.0.replace(true) {
                    b"a\0b"
                } else {
                    b"one"
                }
            }
        }
        let args = [Changing(false.into())];
        let bytes = OsBoot::new("/bin/init", &args).encode().unwrap();
        assert_eq!(Archive::parse(&bytes).unwrap().args, b"one\0");
        assert!(OsBoot::new("/bin/init", &args).encode().is_err());
    }

    #[test]
    fn nothing_of_the_last_archive_is_left_after_a_shorter_one() {
        let none: [&str; 0] = [];
        let boot = |contents: &[u8]| OsBoot::new("/bin/init", &none).file("/bin/init", contents);
        let room = 2 * PAGE_SIZE;
        let os = OsGuest {
            entry: 0,
            room,
            pool: POOL..POOL,
        };
        let template = checkpoint_at(ARCHIVE, room);
        let mut machine = template.vm_fork(1).unwrap().remove(0);
        // The first one goes over the page that the others end on.
        let mut packed = |contents: &[u8]| {
            os.repack(&mut machine, &boot(contents)).unwrap();
            let mut ram = vec![0; room];
            machine.read(ARCHIVE, &mut ram).unwrap();
            let archive = boot(contents).encode().unwrap();
            assert_eq!(ram[..archive.len()], archive);
            ram.split_off(archive.len())
        };
        let secret = [0x5a; PAGE_SIZE + 100];
        // Control: longer ones, and those that follow, replace all there was.
        for contents in [&secret[..], b"code", b"", &secret, b"code"] {
            assert!(packed(contents).iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn the_os_reads_what_the_host_has_packed() {
        let mut boot = OsBoot::new("/bin/init", &["one", ""])
            .file("/bin/init", "code")
            .file("/work/empty", "");
        (boot.rights, boot.is_quiet) = (rights::SPAWN, true);
        boot.quota.processes = 3;
        let bytes = boot.encode().unwrap();
        let archive = Archive::parse(&bytes).unwrap();
        assert_eq!(
            (archive.path, archive.args),
            (&b"/bin/init"[..], &b"one\0\0"[..])
        );
        assert_eq!((archive.rights, archive.quota), (rights::SPAWN, boot.quota));
        assert!(archive.is_quiet);
        let files: Vec<_> = archive.files().map(|f| (f.path, f.contents)).collect();
        let expected: [(&[u8], &[u8]); 2] = [(b"/bin/init", b"code"), (b"/work/empty", b"")];
        assert_eq!(files, expected);
        // Only what is sealed can be found as such.
        assert!(archive.sealed(b"/bin/init").is_some());
        assert!(archive.sealed(b"/work/empty").is_none());

        for len in 0..bytes.len() {
            assert!(Archive::parse(&bytes[..len]).is_none(), "{len} bytes");
        }
        for (at, byte) in [(0, b'X'), (8, 1), (64, 200), (72, 1), (72, 3)] {
            let mut bytes = bytes.clone();
            bytes[at] = byte;
            assert!(Archive::parse(&bytes).is_none(), "byte {at}");
        }
    }

    #[test]
    fn what_the_os_could_not_use_is_not_packed() {
        let none: [&str; 0] = [];
        let boot = || OsBoot::new("/bin/init", &none);
        assert!(boot().encode().is_ok());
        for path in ["", "/", "relative", "/a//b", "/a/../b", "/a/"] {
            assert!(boot().file(path, "").encode().is_err(), "{path:?}");
        }
        let twice = boot().file("/a", "1").file("/a", "2");
        assert!(twice.encode().is_err());
        let large = vec![0; MAX_FILE as usize + 1];
        assert!(boot().file("/a", large).encode().is_err());
        let args = OsBoot::new("/bin/init", &["x".repeat(abi::MAX_ARGS)]);
        assert!(args.encode().is_err());
        // It would be the same as two arguments, which are fine.
        for args in [&["a\0b"][..], &["a", "\0"], &["a\0", "b"]] {
            assert!(OsBoot::new("/bin/init", args).encode().is_err(), "{args:?}");
        }
        assert!(OsBoot::new("/bin/init", &["a", "b"]).encode().is_ok());
    }
}
