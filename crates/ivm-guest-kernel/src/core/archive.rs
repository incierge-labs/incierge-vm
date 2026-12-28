// SPDX-License-Identifier: Apache-2.0
//! What the host starts the OS with: files, and the first process.
//!
//! It is in RAM that the machine can only read. All numbers are little endian:
//!
//! | Offset | Size | Field                                                     |
//! |-------:|-----:|-----------------------------------------------------------|
//! |      0 |    8 | [`MAGIC`]                                                 |
//! |      8 |    8 | length of all of it                                       |
//! |     16 |    8 | [`QUIET`], or zero, and nothing else                      |
//! |     24 |    8 | rights of the first process                               |
//! |     32 |   32 | its [`Quota`]                                             |
//! |     64 |    4 | length of its path                                        |
//! |     68 |    4 | length of its arguments                                   |
//! |     72 |    8 | number of files                                           |
//! |     80 |      | path, arguments, and the files                            |
//!
//! Each file is the length of its path and of its contents, 32 bits each, and then both.
//!
//! Files in `/bin` and `/lib` are sealed: they are never copied to the disk, and nobody can
//! change them. So the tools that judge the work of a process are out of its reach. All
//! others are put on the disk when the file system is made, and never again.

use crate::abi::Quota;

pub const MAGIC: [u8; 8] = *b"IVMBOOT\x01";
const HEADER_LEN: usize = 80;
/// The kernel says nothing on the console, which then has nothing but what programs print.
pub const QUIET: u64 = 1;

#[derive(Clone, Copy)]
pub struct Archive<'a> {
    pub is_quiet: bool,
    pub rights: u64,
    pub quota: Quota,
    pub path: &'a [u8],
    pub args: &'a [u8],
    count: u64,
    files: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File<'a> {
    pub path: &'a [u8],
    pub contents: &'a [u8],
}

/// The length that an archive with this header has.
pub fn len_of(header: &[u8; 16]) -> Option<usize> {
    let (magic, len) = header.split_first_chunk::<8>()?;
    let len = u64::from_le_bytes(*len.first_chunk()?);
    (*magic == MAGIC).then_some(usize::try_from(len).ok()?)
}

pub fn is_sealed(path: &[u8]) -> bool {
    path.starts_with(b"/bin/") || path.starts_with(b"/lib/")
}

impl<'a> Archive<'a> {
    /// `None` unless all of it makes sense.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if len_of(bytes.first_chunk()?)? != bytes.len() {
            return None;
        }
        let word = |at: usize| Some(u64::from_le_bytes(*bytes.get(at..)?.first_chunk()?));
        // Whoever sets another one means something that this kernel would not do.
        let is_quiet = match word(16)? {
            0 => false,
            QUIET => true,
            _ => return None,
        };
        let lens = word(64)?;
        let rest = bytes.get(HEADER_LEN..)?;
        let (path, rest) = rest.split_at_checked(lens as u32 as usize)?;
        let (args, files) = rest.split_at_checked((lens >> 32) as usize)?;
        let archive = Self {
            is_quiet,
            rights: word(24)?,
            quota: Quota::decode(bytes.get(32..)?.first_chunk()?),
            path,
            args,
            count: word(72)?,
            files,
        };
        let mut found = 0;
        let mut files = archive.files();
        for _ in files.by_ref() {
            found += 1;
        }
        (found == archive.count && files.0.is_empty()).then_some(archive)
    }

    pub fn files(&self) -> Files<'a> {
        Files(self.files)
    }

    /// One of the sealed files.
    pub fn sealed(&self, path: &[u8]) -> Option<File<'a>> {
        self.files().find(|f| f.path == path && is_sealed(f.path))
    }
}

pub struct Files<'a>(&'a [u8]);

impl<'a> Iterator for Files<'a> {
    type Item = File<'a>;

    fn next(&mut self) -> Option<File<'a>> {
        let (path_len, rest) = self.0.split_first_chunk()?;
        let (len, rest) = rest.split_first_chunk()?;
        let (path, rest) = rest.split_at_checked(u32::from_le_bytes(*path_len) as usize)?;
        let (contents, rest) = rest.split_at_checked(u32::from_le_bytes(*len) as usize)?;
        self.0 = rest;
        Some(File { path, contents })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Without files.
    fn archive(flags: u64) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend((HEADER_LEN as u64 + 2).to_le_bytes());
        bytes.extend(flags.to_le_bytes());
        bytes.resize(64, 0);
        bytes.extend(2_u64.to_le_bytes());
        bytes.resize(HEADER_LEN, 0);
        bytes.extend(b"/a");
        bytes
    }

    #[test]
    fn a_flag_that_means_nothing_is_not_ignored() {
        // Control: those that there are.
        for (flags, is_quiet) in [(0, false), (QUIET, true)] {
            let bytes = archive(flags);
            let archive = Archive::parse(&bytes).unwrap();
            assert_eq!((archive.is_quiet, archive.path), (is_quiet, &b"/a"[..]));
        }
        for bit in 1..u64::BITS {
            for flags in [1 << bit, 1 << bit | QUIET] {
                assert!(Archive::parse(&archive(flags)).is_none(), "{flags:#x}");
            }
        }
    }
}
