// SPDX-License-Identifier: Apache-2.0
//! Reads the fields of `ivm_proto::wire`: little-endian numbers, and bytes that their
//! length in 32 bits precedes.

/// The name in a field of fixed size, whose first `len` bytes it is. `None` if it would be
/// longer than the field, or if it is no text: a part of a name is that of somebody else.
pub fn name(field: &[u8], len: u32) -> Option<&str> {
    str::from_utf8(field.get(..usize::try_from(len).ok()?)?).ok()
}

/// What is left to read. Every method returns `None` if that is too short.
#[derive(Debug, Clone)]
pub struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (array, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*array)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let (bytes, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(bytes)
    }

    pub fn text(&mut self) -> Option<&'a str> {
        str::from_utf8(self.bytes()?).ok()
    }

    /// Whether everything was read.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_is_longer_than_its_field_is_none() {
        let field = [b'x'; 128];
        assert_eq!(name(&field, 129), None);
        assert_eq!(name(&field, u32::MAX), None);
        // Control: one that needs all of it, and a shorter one.
        assert_eq!(name(&field, 128).map(str::len), Some(128));
        assert_eq!(name(b"exec-1\0\0", 6), Some("exec-1"));
        assert_eq!(name(&field, 0), Some(""));
        // Only what belongs to it has to be text.
        assert_eq!(name(b"ab\xff", 3), None);
        assert_eq!(name(b"ab\xff", 2), Some("ab"));
    }
}
