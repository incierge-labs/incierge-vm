// SPDX-License-Identifier: Apache-2.0
//! Reading and writing the binary records that cross trust boundaries.
//!
//! All integers are little-endian, and everything of variable length comes after its
//! length. There is one encoding for each value, so that digests of records can be
//! compared: [`Reader::finish`] refuses what is left over, and texts have to be UTF-8.

use crate::intent::InvalidFrame;
use crate::types::Sha256Digest;

type Result<T> = std::result::Result<T, InvalidFrame>;

/// Takes a record apart. Nothing is allocated before it is known to be there.
#[derive(Debug, Clone)]
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(InvalidFrame("the record is cut off"))?;
        self.0 = rest;
        Ok(taken)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("this many were taken"))
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_le_bytes)
    }

    pub fn digest(&mut self) -> Result<Sha256Digest> {
        self.array().map(Sha256Digest)
    }

    /// Bytes after their length in 32 bits, of which there may be at most `max`.
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(InvalidFrame("a field is too long"));
        }
        self.take(len)
    }

    pub fn text(&mut self, max: usize) -> Result<&'a str> {
        str::from_utf8(self.bytes(max)?).map_err(|_| InvalidFrame("a text is not UTF-8"))
    }

    pub fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(InvalidFrame("a flag is neither 0 nor 1")),
        }
    }

    /// What has not been read yet.
    pub fn rest(self) -> &'a [u8] {
        self.0
    }

    /// Check that nothing is left.
    pub fn finish(self) -> Result<()> {
        match self.0 {
            [] => Ok(()),
            _ => Err(InvalidFrame("there are bytes behind the record")),
        }
    }
}

/// Puts a record together.
#[derive(Debug, Clone, Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append these bytes as they are.
    #[must_use]
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub fn u8(self, value: u8) -> Self {
        self.raw(&[value])
    }

    #[must_use]
    pub fn u16(self, value: u16) -> Self {
        self.raw(&value.to_le_bytes())
    }

    #[must_use]
    pub fn u32(self, value: u32) -> Self {
        self.raw(&value.to_le_bytes())
    }

    #[must_use]
    pub fn u64(self, value: u64) -> Self {
        self.raw(&value.to_le_bytes())
    }

    #[must_use]
    pub fn digest(self, value: &Sha256Digest) -> Self {
        self.raw(&value.0)
    }

    /// # Panics
    /// If there are 4 GiB or more.
    #[must_use]
    pub fn bytes(self, bytes: &[u8]) -> Self {
        let len = u32::try_from(bytes.len()).expect("fields are shorter than 4 GiB");
        self.u32(len).raw(bytes)
    }

    #[must_use]
    pub fn text(self, text: &str) -> Self {
        self.bytes(text.as_bytes())
    }

    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_read_as_written_and_not_when_anything_is_missing_or_left() {
        let record = Writer::new()
            .u8(1)
            .u16(2)
            .u32(3)
            .u64(4)
            .digest(&Sha256Digest::of(b"x"))
            .bytes(b"\xff\0")
            .text("text")
            .finish();
        let read = |bytes: &[u8]| {
            let mut r = Reader::new(bytes);
            let numbers = (r.flag()?, r.u16()?, r.u32()?, r.u64()?);
            let fields = (r.digest()?, r.bytes(2)?.to_vec(), r.text(4)?.to_owned());
            r.finish()?;
            Ok::<_, InvalidFrame>((numbers, fields))
        };
        let (numbers, fields) = read(&record).unwrap();
        assert_eq!(numbers, (true, 2, 3, 4));
        assert_eq!(fields.0, Sha256Digest::of(b"x"));
        assert_eq!((&*fields.1, &*fields.2), (&b"\xff\0"[..], "text"));
        for len in 0..record.len() {
            assert!(read(&record[..len]).is_err(), "cut to {len}");
        }
        assert!(read(&[&record[..], b"x"].concat()).is_err());
    }

    #[test]
    fn lengths_are_checked_before_they_are_believed() {
        let huge = Writer::new().u32(u32::MAX).finish();
        assert!(Reader::new(&huge).bytes(usize::MAX).is_err());
        let long = Writer::new().bytes(b"123").finish();
        assert!(Reader::new(&long).bytes(2).is_err());
        assert!(Reader::new(&long).bytes(3).is_ok());
        assert!(Reader::new(&[2]).flag().is_err());
        assert!(Reader::new(b"\x01\0\0\0\xff").text(9).is_err());
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(16)]
fn bounded_field_roundtrip() {
    let body: [u8; 8] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= body.len());
    let field = Writer::new().bytes(&body[..n]).finish();
    assert_eq!(field.len(), n + 4);
    assert_eq!(&field[..4], &(n as u32).to_le_bytes());
    let mut reader = Reader::new(&field);
    assert_eq!(reader.bytes(n).unwrap(), &body[..n]);
    assert!(reader.finish().is_ok());

    let cut: usize = kani::any();
    kani::assume(cut < field.len());
    assert!(Reader::new(&field[..cut]).bytes(n).is_err());
    if n > 0 {
        assert!(Reader::new(&field).bytes(n - 1).is_err());
    }
    kani::cover!(n == 0 && cut == 3, "short prefix");
    kani::cover!(n == body.len() && cut == 11, "last payload byte missing");
}
