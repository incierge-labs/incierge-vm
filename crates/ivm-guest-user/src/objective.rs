// SPDX-License-Identifier: Apache-2.0
//! What the host asks for: a text with one instruction on each line, which is a key, a space
//! and a value.

/// The value of the first line with this key. `None` if there is none, or if it has a zero
/// byte: arguments of programs end with one, so what follows would be another argument.
pub fn value<'a>(text: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut lines = text.split(|&b| b == b'\n');
    let value = lines.find_map(|line| line.strip_prefix(key)?.strip_prefix(b" "))?;
    (!value.contains(&0)).then_some(value)
}
