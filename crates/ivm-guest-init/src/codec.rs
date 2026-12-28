// SPDX-License-Identifier: Apache-2.0
//! The binary form of messages: numbers are big-endian, texts and lists have a 32-bit length
//! or count in front, and variants and options a byte. Each message has exactly one encoding.

use std::collections::BTreeMap;

/// Why some bytes are not a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    #[error("the message ends too early")]
    Truncated,
    #[error("{0} bytes follow the message")]
    Trailing(usize),
    #[error("unknown {0}")]
    Unknown(&'static str),
    #[error("a text is not UTF-8")]
    NotUtf8,
    #[error("the names are not sorted, or one is there twice")]
    Unsorted,
    #[error("the {0} contradicts itself")]
    Inconsistent(&'static str),
}

/// What can be the payload of a frame.
pub trait Encode {
    /// Append the message to `into`, and leave what is there already as it is: messages can
    /// be parts of others. [`write_frame`](crate::frame::write_frame) does not depend on that.
    fn encode(&self, into: &mut Vec<u8>);
}

/// A payload as it is.
impl Encode for [u8] {
    fn encode(&self, into: &mut Vec<u8>) {
        into.extend_from_slice(self);
    }
}

pub(crate) fn put_len(into: &mut Vec<u8>, len: usize) {
    // What has more than that does not fit into a frame anyway.
    into.extend(u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
}

pub(crate) fn put_bytes(into: &mut Vec<u8>, bytes: &[u8]) {
    put_len(into, bytes.len());
    into.extend_from_slice(bytes);
}

pub(crate) fn put_texts(into: &mut Vec<u8>, texts: &[String]) {
    put_len(into, texts.len());
    for text in texts {
        put_bytes(into, text.as_bytes());
    }
}

/// Takes a message apart. Nothing is allocated for a length before that much is there.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Have `decode` read all of `bytes`.
    pub fn all<T>(
        bytes: &'a [u8],
        decode: impl FnOnce(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<T, DecodeError> {
        let mut reader = Self(bytes);
        let message = decode(&mut reader)?;
        match reader.0.len() {
            0 => Ok(message),
            more => Err(DecodeError::Trailing(more)),
        }
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let (array, rest) = self.0.split_first_chunk().ok_or(DecodeError::Truncated)?;
        self.0 = rest;
        Ok(*array)
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        self.array().map(|[byte]| byte)
    }

    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        self.array().map(u32::from_be_bytes)
    }

    pub fn i32(&mut self) -> Result<i32, DecodeError> {
        self.array().map(i32::from_be_bytes)
    }

    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        self.array().map(u64::from_be_bytes)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.u32()? as usize;
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(DecodeError::Truncated)?;
        self.0 = rest;
        Ok(bytes)
    }

    pub fn text(&mut self) -> Result<String, DecodeError> {
        let text = str::from_utf8(self.bytes()?).map_err(|_| DecodeError::NotUtf8)?;
        Ok(text.to_owned())
    }

    pub fn texts(&mut self) -> Result<Vec<String>, DecodeError> {
        let count = self.u32()?;
        (0..count).map(|_| self.text()).collect()
    }

    /// Texts that are sorted, and of which none is there twice.
    pub fn names(&mut self) -> Result<Vec<String>, DecodeError> {
        let names = self.texts()?;
        if !names.is_sorted_by(|a, b| a < b) {
            return Err(DecodeError::Unsorted);
        }
        Ok(names)
    }

    pub fn variables(&mut self) -> Result<BTreeMap<String, String>, DecodeError> {
        let mut variables = BTreeMap::new();
        for _ in 0..self.u32()? {
            let (name, value) = (self.text()?, self.text()?);
            if variables
                .last_key_value()
                .is_some_and(|(last, _)| *last >= name)
            {
                return Err(DecodeError::Unsorted);
            }
            variables.insert(name, value);
        }
        Ok(variables)
    }

    pub fn option<T>(
        &mut self,
        decode: impl FnOnce(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Option<T>, DecodeError> {
        match self.u8()? {
            0 => Ok(None),
            1 => decode(self).map(Some),
            _ => Err(DecodeError::Unknown("option")),
        }
    }
}
