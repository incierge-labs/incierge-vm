// SPDX-License-Identifier: Apache-2.0
//! Executables and kernels, compared with what they may ask for.

use ivm_guest_core::elf::{Executable, NOTE_NAME};
use ivm_guest_core::hal::Protection;
use ivm_vmm::{KernelImage, LinuxImage, PAGE_SIZE};

use crate::Input;

/// A file that both the VMM and the guest OS can load.
pub fn template() -> Vec<u8> {
    let mut elf = vec![0; 64 + 3 * 56];
    let mut put = |at: usize, bytes: &[u8]| elf[at..at + bytes.len()].copy_from_slice(bytes);
    let base = 0x4000_0000_u64;
    put(0, b"\x7fELF\x02\x01\x01");
    put(16, &[2, 0, 183, 0]);
    put(24, &(base + 4).to_le_bytes());
    put(32, &64_u64.to_le_bytes());
    put(54, &[56, 0, 3, 0]);
    let page = PAGE_SIZE as u64;
    let headers = [
        (1_u32, 5_u32, [232, base, base, 8, 8, page]),
        (1, 6, [0, base + page, base + page, 0, page + 1, page]),
        (4, 4, [240, 0, 0, 28, 28, 4]),
    ];
    for (n, (kind, flags, words)) in headers.into_iter().enumerate() {
        let at = 64 + 56 * n;
        put(at, &kind.to_le_bytes());
        put(at + 4, &flags.to_le_bytes());
        put(at + 8, &words.map(u64::to_le_bytes).concat());
    }
    elf.extend(b"codecode");
    elf.extend([12_u32, 4, 1].map(u32::to_le_bytes).concat());
    elf.extend(NOTE_NAME);
    elf.extend(1_u32.to_le_bytes());
    elf
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let kind = input.u8();
    // First, as the file takes all that is left.
    let other_len = (kind & 0x40 != 0).then(|| input.u64());
    let mut file = match kind % 4 {
        0 | 1 => template(),
        2 => {
            let mut file = vec![0; 128];
            file[16..24].copy_from_slice(&4096_u64.to_le_bytes());
            file[24] = 0b1010;
            file[56..60].copy_from_slice(b"ARM\x64");
            file
        }
        _ => input.bytes(usize::MAX).to_vec(),
    };
    input.mutate(&mut file);

    if let Ok(image) = KernelImage::parse(&file) {
        assert!(image.entry().is_multiple_of(4));
        assert_eq!(image.entry().to_le_bytes(), file[24..32]);
        for range in image.uninitialized() {
            assert!(range.start < range.end);
        }
    }
    let claimed = other_len.unwrap_or(file.len() as u64);
    if let Ok(program) = Executable::parse(&file[..file.len().min(4096)], claimed) {
        let mut has_entry = false;
        for s in program.segments() {
            assert!(s.file_len <= s.len && s.offset + s.file_len <= claimed);
            assert!(s.address >= 0x1_0000 && s.address + s.len <= 1 << 44);
            let covers = (s.address..s.address + s.len).contains(&program.entry);
            has_entry |= covers && s.protection == Protection::Execute;
        }
        assert!(has_entry && program.entry.is_multiple_of(4));
    }
    let long = |at: usize| u64::from_le_bytes(*file[at..].first_chunk().unwrap());
    let is_linux = file.len() >= 64
        && file[56..60] == *b"ARM\x64"
        && file[..2] != [0x1f, 0x8b]
        && file[4..8] != *b"zimg"
        && long(24) & 1 == 0
        && long(24) & 0b110 != 0b110
        && long(8) < 2 << 20
        && long(8) & 0b11 == 0
        && (file.len() as u64..=1 << 30).contains(&long(16));
    assert_eq!(LinuxImage::parse(&file).is_ok(), is_linux);
}
