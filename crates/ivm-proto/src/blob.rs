// SPDX-License-Identifier: Apache-2.0
//! References to contents that are too large, or not text, for the control path.
//!
//! Frames, logs and rows only carry a [`TypedBlobRef`]. The contents themselves are in
//! a content-addressed store, or on pages of RAM that both sides can see.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::intent::InvalidFrame;
use crate::types::Sha256Digest;
use crate::wire::{Reader, Writer};

/// The longest media type, in bytes. RFC 6838 permits 127 for each half.
pub const MAX_MEDIA_TYPE: usize = 255;

/// What contents claim to be, such as `image/png`. There are no parameters, and
/// everything is in lower case, so equal types are equal texts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct MediaType(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid media type {0:?}")]
pub struct InvalidMediaType(pub String);

impl MediaType {
    pub const OCTETS: &str = "application/octet-stream";
    pub const TEXT: &str = "text/plain";

    pub fn new(name: impl Into<String>) -> Result<Self, InvalidMediaType> {
        let name = name.into();
        // The restricted names of RFC 6838, section 4.2, without capitals.
        let valid = |half: &str| {
            let first = half.bytes().next();
            half.len() <= 127
                && first.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && half.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$&-^_.+".contains(&b)
                })
        };
        match name.split_once('/') {
            Some((kind, subtype)) if valid(kind) && valid(subtype) => Ok(Self(name)),
            _ => Err(InvalidMediaType(name)),
        }
    }

    /// Bytes about which nothing else is known.
    pub fn octets() -> Self {
        Self(Self::OCTETS.into())
    }

    pub fn json() -> Self {
        Self("application/json".into())
    }

    pub fn text() -> Self {
        Self(Self::TEXT.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether contents of this type are meant to be read as text, so that looking for
    /// texts in them can find something. All others count as binary.
    pub fn is_text(&self) -> bool {
        self.0.starts_with("text/")
    }
}

impl TryFrom<String> for MediaType {
    type Error = InvalidMediaType;
    fn try_from(name: String) -> Result<Self, InvalidMediaType> {
        Self::new(name)
    }
}

impl From<MediaType> for String {
    fn from(media: MediaType) -> String {
        media.0
    }
}

impl fmt::Display for MediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Contents by their digest, with what one has to know before getting them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TypedBlobRef {
    pub sha256: Sha256Digest,
    pub size_bytes: u64,
    pub media_type: MediaType,
}

impl TypedBlobRef {
    pub fn of(contents: &[u8], media_type: MediaType) -> Self {
        Self {
            sha256: Sha256Digest::of(contents),
            size_bytes: contents.len() as u64,
            media_type,
        }
    }

    /// Whether these are the contents.
    pub fn matches(&self, contents: &[u8]) -> bool {
        self.size_bytes == contents.len() as u64 && self.sha256 == Sha256Digest::of(contents)
    }

    #[must_use]
    pub fn write(&self, to: Writer) -> Writer {
        to.digest(&self.sha256)
            .u64(self.size_bytes)
            .text(self.media_type.as_str())
    }

    pub fn read(from: &mut Reader<'_>) -> Result<Self, InvalidFrame> {
        Ok(Self {
            sha256: from.digest()?,
            size_bytes: from.u64()?,
            media_type: MediaType::new(from.text(MAX_MEDIA_TYPE)?)
                .map_err(|_| InvalidFrame("the media type is malformed"))?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        self.write(Writer::new()).finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut reader = Reader::new(bytes);
        let blob = Self::read(&mut reader)?;
        reader.finish()?;
        Ok(blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types_have_one_spelling() {
        for good in [
            "image/png",
            "video/mp4",
            "application/vnd.x+json",
            "text/plain",
        ] {
            assert_eq!(MediaType::new(good).unwrap().as_str(), good);
        }
        let long = format!("a/{}", "b".repeat(128));
        for bad in [
            "",
            "image",
            "/png",
            "image/",
            "Image/png",
            "a/b/c",
            "a/b; c=d",
            " a/b",
            "a/b\n",
            "a/é",
            "*/*",
            &long,
        ] {
            assert!(MediaType::new(bad).is_err(), "{bad:?}");
        }
        assert!(MediaType::text().is_text() && !MediaType::octets().is_text());
        // An SVG can be read as text, but is an image that may show anything.
        assert!(!MediaType::new("image/svg+xml").unwrap().is_text());
    }

    #[test]
    fn references_survive_both_encodings_and_bind_the_contents() {
        let png = b"\x89PNG\r\n\x1a\n\0\xff";
        let blob = TypedBlobRef::of(png, MediaType::new("image/png").unwrap());
        assert_eq!(TypedBlobRef::decode(&blob.encode()), Ok(blob.clone()));
        let json = serde_json::to_value(&blob).unwrap();
        assert_eq!(json["size_bytes"], 10);
        assert_eq!(serde_json::from_value::<TypedBlobRef>(json).unwrap(), blob);

        assert!(blob.matches(png));
        assert!(!blob.matches(&png[..9]) && !blob.matches(b"0123456789"));
        let mut other_size = blob.clone();
        other_size.size_bytes += 1;
        assert!(!other_size.matches(png));
        let bytes = blob.encode();
        for len in 0..bytes.len() {
            assert!(TypedBlobRef::decode(&bytes[..len]).is_err(), "cut to {len}");
        }
    }
}
