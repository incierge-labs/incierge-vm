// SPDX-License-Identifier: Apache-2.0
//! Paths, of which the kernel takes only one spelling.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use ivm_guest_core::abi::MAX_PATH;

/// What is called `name` in `directory`. Only the root ends with a slash itself.
pub fn join(directory: &[u8], name: &str) -> Vec<u8> {
    let directory = directory.strip_suffix(b"/").unwrap_or(directory);
    [directory, b"/", name.as_bytes()].concat()
}

/// The directory that `path` is in, with a slash at the end.
fn directory_of(path: &[u8]) -> &[u8] {
    let end = path.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
    &path[..end]
}

/// What is called `name` next to `path`.
pub fn beside(path: &[u8], name: &str) -> Vec<u8> {
    [directory_of(path), name.as_bytes()].concat()
}

/// Whether both are in the same directory.
pub fn are_beside(one: &[u8], other: &[u8]) -> bool {
    directory_of(one) == directory_of(other)
}

/// The same as [`beside`], if the kernel takes a path that is `room` bytes longer than that.
/// Otherwise it is in the next directory above where that is so. This depends on nothing else,
/// so whoever asks for the same gets the same.
pub fn nearest(path: &[u8], name: &str, room: usize) -> Vec<u8> {
    let mut directory = directory_of(path);
    // What is too long to be counted does not fit, either.
    let len_in = |directory: &[u8]| {
        let len = directory.len().saturating_add(name.len());
        len.saturating_add(room)
    };
    while len_in(directory) > MAX_PATH {
        directory = directory_of(directory.strip_suffix(b"/").unwrap_or(directory));
        if directory.is_empty() {
            // There is none, and the kernel can say so itself.
            return beside(path, name);
        }
    }
    [directory, name.as_bytes()].concat()
}

/// How to call a directory that nobody else is to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Naming {
    /// So that it shows what it is, and whose.
    Usual,
    /// As short as possible, for where there is hardly any room.
    Short,
}

/// Attempt `n` of a process to find a name for a directory [near](nearest) `path`, in which
/// names can be `room` bytes long, with the slash. No two attempts have the same name.
pub fn private(path: &[u8], naming: Naming, process: u64, n: u64, room: usize) -> Vec<u8> {
    let name = match naming {
        Naming::Usual => format!(".new-{process}-{n}"),
        Naming::Short => short(n),
    };
    nearest(path, &name, room)
}

/// A number with 36 digits, of which one is enough most of the time.
fn short(mut n: u64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut name = String::new();
    loop {
        name.insert(0, char::from(DIGITS[(n % 36) as usize]));
        n /= 36;
        if n == 0 {
            return name;
        }
    }
}
