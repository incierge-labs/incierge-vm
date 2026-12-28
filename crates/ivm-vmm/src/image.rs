// SPDX-License-Identifier: Apache-2.0
//! Guest kernels in ELF files.

use std::ops::Range;

use crate::backend::HypervisorBackend;
use crate::error::Result;
use crate::memory::PAGE_SIZE;
use crate::vm::{Perms, Vm};

/// Why a file is not a kernel this VMM can boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid kernel image: {0}")]
pub struct InvalidImage(&'static str);

/// A bare-metal ARM64 kernel: a statically linked ELF executable. The entry point is a
/// guest physical address, as is where each segment is loaded. The kernel may be linked to
/// run elsewhere, once it has turned on the MMU, but all of it at the same distance.
pub struct KernelImage {
    digest: ivm_proto::Sha256Digest,
    entry: u64,
    segments: Vec<Segment>,
}

struct Segment {
    base: u64,
    /// From there to where the kernel is linked.
    distance: u64,
    /// Size in RAM, a multiple of [`PAGE_SIZE`].
    size: usize,
    perms: Perms,
    data: Vec<u8>,
    /// The part of RAM that the file has no data for.
    uninitialized: Range<u64>,
}

const HEADER_LEN: usize = 64;
const PROGRAM_HEADER_LEN: usize = 56;
const INSTRUCTION_LEN: u64 = 4;
/// The magic number, 64-bit, little endian, version 1.
const IDENT: [u8; 7] = *b"\x7fELF\x02\x01\x01";
const ET_EXEC: u16 = 2;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

impl KernelImage {
    pub fn digest(&self) -> ivm_proto::Sha256Digest {
        self.digest
    }
    /// Parse an ELF file. Every segment must start on a page of its own and be
    /// readable, and none may be both writable and executable, or share a page with another.
    pub fn parse(elf: &[u8]) -> std::result::Result<Self, InvalidImage> {
        let header = elf
            .get(..HEADER_LEN)
            .ok_or(InvalidImage("the ELF header is truncated"))?;
        if !header.starts_with(&IDENT) {
            return Err(InvalidImage("it is not a little-endian ELF64 file"));
        }
        if u16_at(header, 16) != ET_EXEC || u16_at(header, 18) != EM_AARCH64 {
            return Err(InvalidImage("it is not an ARM64 executable"));
        }
        if usize::from(u16_at(header, 54)) != PROGRAM_HEADER_LEN {
            return Err(InvalidImage("the program headers have an unknown size"));
        }
        let entry = u64_at(header, 24);
        let count = usize::from(u16_at(header, 56));
        let table = slice(elf, u64_at(header, 32), (count * PROGRAM_HEADER_LEN) as u64)
            .ok_or(InvalidImage("the program headers are truncated"))?;

        let mut segments = Vec::new();
        for header in table.as_chunks::<PROGRAM_HEADER_LEN>().0 {
            // One without RAM is nothing to load, unless it claims to have data for it.
            let is_empty = u64_at(header, 32) == 0 && u64_at(header, 40) == 0;
            match u32_at(header, 0) {
                PT_INTERP | PT_DYNAMIC => {
                    return Err(InvalidImage("the kernel must be statically linked"));
                }
                PT_LOAD if !is_empty => segments.push(Segment::parse(elf, header)?),
                _ => {}
            }
        }
        if segments.windows(2).any(|s| s[0].distance != s[1].distance) {
            return Err(InvalidImage(
                "the segments are not where they belong together",
            ));
        }
        for (n, a) in segments.iter().enumerate() {
            // Neither end exceeds the address space.
            let overlaps =
                |b: &Segment| a.base < b.base + b.size as u64 && b.base < a.base + a.size as u64;
            if segments[..n].iter().any(overlaps) {
                return Err(InvalidImage("two segments overlap"));
            }
        }
        // All of the first instruction has to come from the file.
        let executable = |s: &Segment| {
            let code = s.base..s.base + s.data.len() as u64;
            let end = entry.checked_add(INSTRUCTION_LEN);
            s.perms == Perms::RX && code.start <= entry && end.is_some_and(|end| end <= code.end)
        };
        if !entry.is_multiple_of(INSTRUCTION_LEN) || !segments.iter().any(executable) {
            return Err(InvalidImage("the entry point is not in its code"));
        }
        Ok(Self {
            entry,
            segments,
            digest: ivm_proto::Sha256Digest::of(elf),
        })
    }

    /// Where the vCPU has to start.
    pub fn entry(&self) -> u64 {
        self.entry
    }

    /// The parts of RAM that the file has no data for: `.bss` and the stack.
    pub fn uninitialized(&self) -> impl Iterator<Item = Range<u64>> {
        let ranges = self.segments.iter().map(|s| s.uninitialized.clone());
        ranges.filter(|r| !r.is_empty())
    }

    /// Map RAM for each segment, with its permissions and no others, and copy
    /// the segment there. If this fails, some segments may remain mapped.
    pub fn load<B: HypervisorBackend>(&self, vm: &mut Vm<B>) -> Result<()> {
        for segment in &self.segments {
            vm.map_image(segment.base, segment.size, segment.perms)?;
            vm.write(segment.base, &segment.data)?;
        }
        Ok(())
    }
}

impl Segment {
    fn parse(elf: &[u8], header: &[u8]) -> std::result::Result<Self, InvalidImage> {
        let flags = u32_at(header, 4);
        let base = u64_at(header, 24);
        let (file_size, size) = (u64_at(header, 32), u64_at(header, 40));

        let perms = match flags & (PF_R | PF_W | PF_X) {
            PF_R => Perms::R,
            f if f == PF_R | PF_W => Perms::RW,
            f if f == PF_R | PF_X => Perms::RX,
            _ => return Err(InvalidImage("a segment has unsupported permissions")),
        };
        if !base.is_multiple_of(PAGE_SIZE as u64) {
            return Err(InvalidImage("a segment is not aligned to 16 KiB pages"));
        }
        if file_size > size {
            return Err(InvalidImage("a segment has more data than RAM"));
        }
        let data = slice(elf, u64_at(header, 8), file_size)
            .ok_or(InvalidImage("the data of a segment is truncated"))?;
        let rounded = size
            .checked_next_multiple_of(PAGE_SIZE as u64)
            .filter(|&rounded| base.checked_add(rounded).is_some())
            .ok_or(InvalidImage("a segment exceeds the address space"))?;
        Ok(Self {
            base,
            distance: u64_at(header, 16).wrapping_sub(base),
            size: rounded as usize,
            perms,
            data: data.to_vec(),
            uninitialized: base + file_size..base + size,
        })
    }
}

fn slice(bytes: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let offset = usize::try_from(offset).ok()?;
    bytes.get(offset..)?.get(..usize::try_from(len).ok()?)
}

fn array<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    *bytes[offset..].first_chunk().expect("inside a header")
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(array(bytes, offset))
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(array(bytes, offset))
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(array(bytes, offset))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const BASE: u64 = 0x4000_0000;
    const PAGE: u64 = PAGE_SIZE as u64;
    /// Where the second program header is, and the data of the first segment.
    const SECOND: usize = HEADER_LEN + PROGRAM_HEADER_LEN;
    const DATA: usize = SECOND + PROGRAM_HEADER_LEN;

    /// Eight bytes of code, and a page and a byte of zeroed RAM.
    pub(crate) fn elf() -> Vec<u8> {
        let mut elf = vec![0; DATA];
        elf[..7].copy_from_slice(&IDENT);
        put(&mut elf, 16, &ET_EXEC.to_le_bytes());
        put(&mut elf, 18, &EM_AARCH64.to_le_bytes());
        put(&mut elf, 24, &(BASE + 4).to_le_bytes());
        put(&mut elf, 32, &(HEADER_LEN as u64).to_le_bytes());
        put(&mut elf, 54, &(PROGRAM_HEADER_LEN as u16).to_le_bytes());
        put(&mut elf, 56, &2u16.to_le_bytes());
        let code = (PF_R | PF_X, DATA as u64, BASE, 8, 8);
        let zeroed = (PF_R | PF_W, 0, BASE + PAGE, 0, PAGE + 1);
        for (at, header) in [(HEADER_LEN, code), (SECOND, zeroed)] {
            let (flags, offset, address, file_size, size) = header;
            put(&mut elf, at, &PT_LOAD.to_le_bytes());
            put(&mut elf, at + 4, &flags.to_le_bytes());
            let words = [offset, address, address, file_size, size];
            put(&mut elf, at + 8, &words.map(u64::to_le_bytes).concat());
        }
        elf.extend(b"codecode");
        elf
    }

    fn put(elf: &mut [u8], at: usize, bytes: &[u8]) {
        elf[at..][..bytes.len()].copy_from_slice(bytes);
    }

    #[test]
    fn an_executable_with_a_loader_is_not_a_kernel() {
        let mut bytes = elf();
        let loader = b"/lib/ld.so\0";
        let offset = bytes.len() as u64;
        bytes.extend(loader);
        put(&mut bytes, SECOND + 8, &offset.to_le_bytes());
        put(
            &mut bytes,
            SECOND + 32,
            &(loader.len() as u64).to_le_bytes(),
        );
        for kind in [PT_INTERP, PT_DYNAMIC] {
            put(&mut bytes, SECOND, &kind.to_le_bytes());
            assert_eq!(
                KernelImage::parse(&bytes).err(),
                Some(InvalidImage("the kernel must be statically linked"))
            );
        }
        put(&mut bytes, SECOND, &PT_LOAD.to_le_bytes());
        KernelImage::parse(&bytes).unwrap();
    }

    #[test]
    fn segments_and_entry_are_those_of_the_file() {
        let image = KernelImage::parse(&elf()).unwrap();
        assert_eq!(image.entry(), BASE + 4);
        let [code, zeroed] = &image.segments[..] else {
            panic!("two segments");
        };
        assert_eq!((code.base, code.size), (BASE, PAGE_SIZE));
        assert_eq!((code.perms, &code.data[..]), (Perms::RX, &b"codecode"[..]));
        assert_eq!((zeroed.base, zeroed.size), (BASE + PAGE, 2 * PAGE_SIZE));
        assert_eq!((zeroed.perms, zeroed.data.len()), (Perms::RW, 0));
        // All of the code comes from the file, so there is one range.
        let mut ranges = image.uninitialized();
        assert_eq!(ranges.next(), Some(BASE + PAGE..BASE + 2 * PAGE + 1));
        assert_eq!(ranges.next(), None);
    }

    #[test]
    fn a_kernel_can_be_linked_elsewhere_but_only_as_a_whole() {
        const HIGH: u64 = 0xffff << 48;
        let mut elf = elf();
        put(&mut elf, HEADER_LEN + 16, &(HIGH + BASE).to_le_bytes());
        assert!(KernelImage::parse(&elf).is_err(), "only the code");
        put(&mut elf, SECOND + 16, &(HIGH + BASE + PAGE).to_le_bytes());
        let image = KernelImage::parse(&elf).unwrap();
        // It is loaded, and entered, where it was before.
        assert_eq!(image.entry(), BASE + 4);
        let bases = image.segments.iter().map(|s| s.base);
        assert!(bases.eq([BASE, BASE + PAGE]));
    }

    #[test]
    fn segments_that_share_a_page_are_rejected() {
        let at = |base: u64| {
            let mut elf = elf();
            // As the distance stays the same, nothing else is wrong.
            put(
                &mut elf,
                SECOND + 16,
                &[base, base].map(u64::to_le_bytes).concat(),
            );
            KernelImage::parse(&elf).map(drop)
        };
        // The second one has two pages, and the first one of them a single one.
        for base in [BASE, BASE - PAGE] {
            assert_eq!(at(base), Err(InvalidImage("two segments overlap")));
        }
        // Control: next to each other they are fine, in any order.
        for base in [BASE + PAGE, BASE + 5 * PAGE, BASE - 2 * PAGE] {
            at(base).unwrap();
        }
    }

    #[test]
    fn every_truncated_file_is_rejected() {
        let elf = elf();
        for len in 0..elf.len() {
            assert!(KernelImage::parse(&elf[..len]).is_err(), "{len} bytes");
        }
    }

    #[test]
    fn malformed_files_are_rejected() {
        let cases: &[(&str, usize, &[u8])] = &[
            ("magic", 0, b"\x7fELG"),
            ("32-bit", 4, &[1]),
            ("big endian", 5, &[2]),
            ("position independent", 16, &[3]),
            ("x86-64", 18, &[62]),
            ("entry before the code", 24, &(BASE - 4).to_le_bytes()),
            ("entry after the code", 24, &(BASE + 8).to_le_bytes()),
            ("entry in data", 24, &(BASE + PAGE).to_le_bytes()),
            ("entry unaligned", 24, &(BASE + 2).to_le_bytes()),
            ("headers outside", 32, &u64::MAX.to_le_bytes()),
            ("header size", 54, &[55]),
            ("no segments", 56, &[0]),
            ("writable code", HEADER_LEN + 4, &[7]),
            ("unreadable code", HEADER_LEN + 4, &[1]),
            ("data outside", HEADER_LEN + 8, &u64::MAX.to_le_bytes()),
            ("virtual address", HEADER_LEN + 16, &0u64.to_le_bytes()),
            ("more data than RAM", HEADER_LEN + 40, &[7]),
            ("size overflow", SECOND + 40, &u64::MAX.to_le_bytes()),
            (
                "end overflow",
                SECOND + 40,
                &(u64::MAX - BASE).to_le_bytes(),
            ),
        ];
        for (what, at, bytes) in cases {
            let mut elf = elf();
            put(&mut elf, *at, bytes);
            assert!(KernelImage::parse(&elf).is_err(), "{what}");
        }
        // Data for no RAM at all. Control: a segment without either is ignored.
        let mut elf = elf();
        put(&mut elf, SECOND + 40, &0u64.to_le_bytes());
        assert_eq!(KernelImage::parse(&elf).unwrap().segments.len(), 1);
        put(&mut elf, SECOND + 32, &1u64.to_le_bytes());
        let error = KernelImage::parse(&elf).err().unwrap();
        assert_eq!(error.0, "a segment has more data than RAM");
        // Both addresses, so that only the alignment is wrong.
        let mut elf = self::elf();
        put(&mut elf, SECOND + 16, &[1]);
        put(&mut elf, SECOND + 24, &[1]);
        let error = KernelImage::parse(&elf).err().unwrap();
        assert_eq!(error.0, "a segment is not aligned to 16 KiB pages");
    }

    #[test]
    fn the_first_instruction_is_all_in_the_file() {
        let with = |file_size: u64, size: u64, entry: u64| {
            let mut elf = elf();
            put(&mut elf, 24, &entry.to_le_bytes());
            let sizes = [file_size, size].map(u64::to_le_bytes).concat();
            put(&mut elf, HEADER_LEN + 32, &sizes);
            KernelImage::parse(&elf).map(drop)
        };
        for file_size in 4..8 {
            for size in [file_size, 8] {
                let refused = Err(InvalidImage("the entry point is not in its code"));
                assert_eq!(with(file_size, size, BASE + 4), refused, "{file_size}");
                // Control: the one before is.
                with(file_size, size, BASE).unwrap();
            }
        }
        with(8, 8, BASE + 4).unwrap();
    }
}
