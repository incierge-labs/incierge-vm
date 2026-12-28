// SPDX-License-Identifier: Apache-2.0
//! Writes the executable.

use alloc::vec::Vec;

use ivm_guest_core::abi;
use ivm_guest_core::elf::{NOTE_NAME, NOTE_TYPE};

use super::emit::{BASE, Code, PAGE};

const HEADER: u64 = 64;
const PROGRAM_HEADER: u64 = 56;
const SEGMENTS: u64 = 4;
const NOTE_AT: u64 = HEADER + SEGMENTS * PROGRAM_HEADER;
const NOTE_LEN: u64 = 12 + NOTE_NAME.len() as u64 + 4;
/// Where the code starts in the file, and from [`BASE`] on.
pub const CODE_AT: u64 = NOTE_AT + NOTE_LEN.next_multiple_of(8);

const LOAD: u32 = 1;
const NOTE: u32 = 4;
const READ: u32 = 4;
const READ_EXECUTE: u32 = 5;
const READ_WRITE: u32 = 6;

pub fn write(code: &Code) -> Vec<u8> {
    let text_end = CODE_AT + 4 * code.text.len() as u64;
    let texts_at = text_end;
    let data_at = (texts_at + code.texts.len() as u64).next_multiple_of(8);

    // All at once, as memory that is outgrown is not used again.
    let mut file = Vec::with_capacity(data_at as usize + code.data.len());
    file.extend(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    // A program at fixed addresses, for ARM64, version 1.
    file.extend(2_u16.to_le_bytes());
    file.extend(183_u16.to_le_bytes());
    file.extend(1_u32.to_le_bytes());
    for word in [BASE + CODE_AT, HEADER, 0] {
        file.extend(word.to_le_bytes());
    }
    file.extend(0_u32.to_le_bytes());
    // Sizes and numbers of headers. There are no sections.
    for half in [
        HEADER as u16,
        PROGRAM_HEADER as u16,
        SEGMENTS as u16,
        64,
        0,
        0,
    ] {
        file.extend(half.to_le_bytes());
    }

    let (texts_len, data_len) = (code.texts.len() as u64, code.data.len() as u64);
    let segments = [
        (LOAD, READ_EXECUTE, 0, BASE, text_end, text_end),
        (LOAD, READ, texts_at, code.texts_at, texts_len, texts_len),
        (
            LOAD,
            READ_WRITE,
            data_at,
            code.data_at,
            data_len,
            data_len + code.zeros,
        ),
        (NOTE, READ, NOTE_AT, BASE + NOTE_AT, NOTE_LEN, NOTE_LEN),
    ];
    for (kind, flags, offset, address, file_len, len) in segments {
        file.extend(kind.to_le_bytes());
        file.extend(flags.to_le_bytes());
        // Nobody maps this file, so offsets need not match addresses.
        for word in [offset, address, address, file_len, len, 1] {
            file.extend(word.to_le_bytes());
        }
    }

    for word in [NOTE_NAME.len() as u32, 4, NOTE_TYPE] {
        file.extend(word.to_le_bytes());
    }
    file.extend(NOTE_NAME);
    file.extend((abi::VERSION as u32).to_le_bytes());
    file.resize(CODE_AT as usize, 0);
    for instruction in &code.text {
        file.extend(instruction.to_le_bytes());
    }
    file.extend(&code.texts);
    file.resize(data_at as usize, 0);
    file.extend(&code.data);
    file
}

const _: () = assert!(BASE.is_multiple_of(PAGE));
