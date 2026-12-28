// SPDX-License-Identifier: Apache-2.0
//! Executables: static ELF64 files for ARM64 with a note that says that they are for this
//! OS, and for which version of its [ABI](crate::abi).
//!
//! The note has the name `incierge-vm`, type 1 and 32 bits of version. Without it, a file
//! is refused before anything of it is loaded. That is what happens to programs for Linux,
//! whose calls would mean something else here.

use crate::abi::{self, USER_START};
use crate::hal::Protection;

/// All headers and the note have to be in this many bytes from the start of the file.
pub const HEAD: usize = 4096;
pub const NOTE_NAME: [u8; 12] = *b"incierge-vm\0";
pub const NOTE_TYPE: u32 = 1;
pub const MAX_SEGMENTS: usize = 8;

const HEADER_LEN: usize = 64;
const PROGRAM_HEADER_LEN: usize = 56;
const LOAD: u32 = 1;
const NOTE: u32 = 4;
/// Ask for things that there are not: a dynamic linker, and storage for each thread.
const DYNAMIC: u32 = 2;
const INTERPRETER: u32 = 3;
const THREAD_LOCAL: u32 = 7;

/// This is no program for this OS. The text says why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotExecutable(pub &'static str);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub address: u64,
    pub offset: u64,
    pub file_len: u64,
    /// The rest is zero.
    pub len: u64,
    pub protection: Protection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Executable {
    pub entry: u64,
    segments: [Option<Segment>; MAX_SEGMENTS],
}

impl Executable {
    pub fn segments(&self) -> impl Iterator<Item = &Segment> {
        self.segments.iter().flatten()
    }

    /// `head` is the start of the file, up to [`HEAD`] bytes, and `file_len` the length of
    /// all of it.
    pub fn parse(head: &[u8], file_len: u64) -> Result<Self, NotExecutable> {
        let header = head
            .get(..HEADER_LEN)
            .ok_or(NotExecutable("it is too short"))?;
        if header[..7] != *b"\x7fELF\x02\x01\x01" {
            return Err(NotExecutable("it is no little-endian ELF64 file"));
        }
        // Fixed addresses, ARM64.
        if u16_at(header, 16) != Some(2) || u16_at(header, 18) != Some(183) {
            return Err(NotExecutable("it is no static program for ARM64"));
        }
        let malformed = NotExecutable("the headers are malformed");
        let entry = u64_at(header, 24).ok_or(malformed)?;
        let table = u64_at(header, 32).ok_or(malformed)?;
        let size = u16_at(header, 54).ok_or(malformed)?;
        let count = u16_at(header, 56).ok_or(malformed)?;
        if usize::from(size) != PROGRAM_HEADER_LEN {
            return Err(malformed);
        }
        let mut segments = [None; MAX_SEGMENTS];
        let mut used = 0;
        let mut has_note = false;
        for n in 0..usize::from(count) {
            let at = usize::try_from(table)
                .ok()
                .and_then(|t| t.checked_add(n * PROGRAM_HEADER_LEN))
                .ok_or(malformed)?;
            let header = at
                .checked_add(PROGRAM_HEADER_LEN)
                .and_then(|end| head.get(at..end))
                .ok_or(malformed)?;
            match u32_at(header, 0).ok_or(malformed)? {
                LOAD => {
                    let segment = Segment::parse(header, file_len)?;
                    if segment.len == 0 {
                        continue;
                    }
                    *segments
                        .get_mut(used)
                        .ok_or(NotExecutable("it has too many segments"))? = Some(segment);
                    used += 1;
                }
                NOTE => has_note |= is_for_us(head, header)?,
                DYNAMIC | INTERPRETER | THREAD_LOCAL => {
                    return Err(NotExecutable("it needs a dynamic linker or threads"));
                }
                _ => {}
            }
        }
        if !has_note {
            return Err(NotExecutable("it is not for this OS"));
        }
        let program = Self { entry, segments };
        let is_code = |s: &Segment| {
            s.protection == Protection::Execute && (s.address..s.address + s.len).contains(&entry)
        };
        if !entry.is_multiple_of(4) || !program.segments().any(is_code) {
            return Err(NotExecutable("it does not start in its code"));
        }
        Ok(program)
    }
}

impl Segment {
    fn parse(header: &[u8], file_len: u64) -> Result<Self, NotExecutable> {
        let malformed = NotExecutable("a segment is malformed");
        let word = |at| u64_at(header, at).ok_or(malformed);
        let (offset, address, in_file, len) = (word(8)?, word(16)?, word(32)?, word(40)?);
        let protection = match u32_at(header, 4).ok_or(malformed)? & 7 {
            4 => Protection::Read,
            5 => Protection::Execute,
            6 => Protection::Write,
            _ => return Err(NotExecutable("a segment can be written to and executed")),
        };
        if in_file > len || offset.checked_add(in_file).is_none_or(|end| end > file_len) {
            return Err(malformed);
        }
        // The heap comes after all programs.
        let end = address.checked_add(len);
        if address < USER_START || end.is_none_or(|end| end > abi::MAP_START) {
            return Err(NotExecutable(
                "a segment is outside of the program's memory",
            ));
        }
        Ok(Self {
            address,
            offset,
            file_len: in_file,
            len,
            protection,
        })
    }
}

/// Whether one of the notes is ours. Fails if any is, but for another version.
fn is_for_us(head: &[u8], header: &[u8]) -> Result<bool, NotExecutable> {
    let malformed = NotExecutable("a note is malformed");
    let offset = usize::try_from(u64_at(header, 8).ok_or(malformed)?).map_err(|_| malformed)?;
    let len = usize::try_from(u64_at(header, 32).ok_or(malformed)?).map_err(|_| malformed)?;
    let end = offset.checked_add(len).ok_or(malformed)?;
    let mut notes = head.get(offset..end).ok_or(malformed)?;
    let mut is_ours = false;
    while notes.len() >= 12 {
        let name_len = u32_at(notes, 0).ok_or(malformed)? as usize;
        let value_len = u32_at(notes, 4).ok_or(malformed)? as usize;
        let kind = u32_at(notes, 8);
        if name_len > HEAD || value_len > HEAD {
            return Err(malformed);
        }
        let value_at = 12 + name_len.next_multiple_of(4);
        let name = notes.get(12..12 + name_len).ok_or(malformed)?;
        // Only the padding after the last note may be missing.
        if value_len > 0 && notes.len() < value_at + value_len {
            return Err(malformed);
        }
        if name == NOTE_NAME && kind == Some(NOTE_TYPE) && value_len == 4 {
            if u32_at(notes, value_at).map(u64::from) != Some(abi::VERSION) {
                return Err(NotExecutable("it is for another version of the ABI"));
            }
            is_ours = true;
        }
        let next = value_at + value_len.next_multiple_of(4);
        notes = notes.get(next..).unwrap_or(&[]);
    }
    // What is left is too short for a note, so it can only be padding, to a multiple of 8.
    if notes.len() >= 8 || notes.iter().any(|&b| b != 0) {
        return Err(malformed);
    }
    Ok(is_ours)
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    array(bytes, at).map(u16::from_le_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    array(bytes, at).map(u32::from_le_bytes)
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    array(bytes, at).map(u64::from_le_bytes)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::vec::Vec;

    const BASE: u64 = 0x4000_0000;

    fn note(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut note = Vec::new();
        for word in [name.len() as u32, value.len() as u32, NOTE_TYPE] {
            note.extend(word.to_le_bytes());
        }
        note.extend(name);
        note.resize(note.len().next_multiple_of(4), 0);
        note.extend(value);
        note
    }

    /// A program with one segment of code and these notes.
    fn program(notes: &[u8]) -> Vec<u8> {
        let mut file = std::vec![0; HEADER_LEN + 2 * PROGRAM_HEADER_LEN];
        let code = file.len() as u64;
        let mut put = |at: usize, bytes: &[u8]| file[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"\x7fELF\x02\x01\x01");
        put(16, &[2, 0, 183, 0]);
        put(24, &BASE.to_le_bytes());
        put(32, &(HEADER_LEN as u64).to_le_bytes());
        put(54, &[PROGRAM_HEADER_LEN as u8, 0, 2, 0]);
        let len = notes.len() as u64;
        let headers = [
            (LOAD, 5_u32, [code, BASE, BASE, 8, 8, 4]),
            (NOTE, 4, [code + 8, 0, 0, len, len, 4]),
        ];
        for (n, (kind, flags, words)) in headers.into_iter().enumerate() {
            let at = HEADER_LEN + n * PROGRAM_HEADER_LEN;
            put(at, &kind.to_le_bytes());
            put(at + 4, &flags.to_le_bytes());
            put(at + 8, words.map(u64::to_le_bytes).as_flattened());
        }
        file.extend(b"codecode");
        file.extend(notes);
        file
    }

    /// A program that can be loaded.
    pub(crate) fn executable() -> Vec<u8> {
        program(&note(&NOTE_NAME, &(abi::VERSION as u32).to_le_bytes()))
    }

    #[test]
    fn a_note_has_to_be_there_as_a_whole() {
        let parse = |notes: &[u8]| {
            let file = program(notes);
            Executable::parse(&file, file.len() as u64).map(drop)
        };
        let ours = note(&NOTE_NAME, &(abi::VERSION as u32).to_le_bytes());
        let with = |other: &[u8]| [&ours[..], other].concat();
        assert_eq!(parse(&ours), Ok(()));
        let other = note(b"else", &[1, 2, 3, 4]);
        assert_eq!(parse(&with(&other)), Ok(()));
        // Padding at the end, after a value and after a name, can be missing.
        assert_eq!(parse(&with(&note(b"else", &[1, 2, 3]))), Ok(()));
        let name_only = note(b"els", &[]);
        assert_eq!(parse(&with(&name_only[..15])), Ok(()));

        let malformed = Err(NotExecutable("a note is malformed"));
        for missing in 1..=8 {
            let cut = &other[..other.len() - missing];
            assert_eq!(parse(&with(cut)), malformed, "{missing}");
        }
    }

    #[test]
    fn a_part_of_the_header_of_a_note_is_not_ignored() {
        let ours = note(&NOTE_NAME, &(abi::VERSION as u32).to_le_bytes());
        let parse = |rest: &[u8]| {
            let file = program(&[&ours[..], rest].concat());
            Executable::parse(&file, file.len() as u64).map(drop)
        };
        let malformed = Err(NotExecutable("a note is malformed"));
        let other = note(b"else", &[1, 2, 3, 4]);
        for len in 1..12 {
            assert_eq!(parse(&other[..len]), malformed, "{len}");
        }
        assert_eq!(parse(&[0; 8]), malformed);
        // Controls: a whole one, and padding.
        assert_eq!(parse(&other), Ok(()));
        assert_eq!(parse(&[0; 4]), Ok(()));
    }
}
