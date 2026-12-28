// SPDX-License-Identifier: Apache-2.0
//! What may leave the host, by what it is.
//!
//! Looking for credentials finds them in texts. In a picture or an archive it finds
//! nothing, whatever is in there. So contents that are not text do not leave at all,
//! unless the host has said that this type may, and how to inspect it. And contents that
//! claim to be text have to be text.
//!
//! The rule is the type that was permitted. That a text has no archive in it, written in
//! Base64, is only checked for well-known formats: whoever is allowed to send texts can
//! always find an encoding that nobody expects.

use std::collections::BTreeMap;
use std::sync::Arc;

use ivm_proto::MediaType;

use crate::secret::{Secret, is_exposed};

/// Finds out whether contents of a binary type may leave, or why not.
pub type Inspector = Arc<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>;

/// Decides on contents before they leave. By default, only texts may.
#[derive(Clone, Default)]
pub struct MediaPolicy {
    permitted: BTreeMap<MediaType, Inspector>,
}

/// How formats begin that others recognize whatever they are called.
const SIGNATURES: &[(usize, &[u8], &str)] = &[
    (0, b"\x89PNG\r\n\x1a\n", "image/png"),
    (0, b"\xff\xd8\xff", "image/jpeg"),
    (0, b"GIF87a", "image/gif"),
    (0, b"GIF89a", "image/gif"),
    (0, b"ID3", "audio/mpeg"),
    (0, b"OggS", "application/ogg"),
    (0, b"%PDF-", "application/pdf"),
    (0, b"PK\x03\x04", "application/zip"),
    (0, b"\x1f\x8b\x08", "application/gzip"),
    (0, b"\xfd7zXZ\0", "application/x-xz"),
    (0, b"\x28\xb5\x2f\xfd", "application/zstd"),
    (0, b"\x7fELF", "application/x-elf"),
    (0, b"\xcf\xfa\xed\xfe", "application/x-mach-binary"),
    (0, b"\xca\xfe\xba\xbe", "application/x-mach-binary"),
    (0, b"\0asm", "application/wasm"),
    (0, b"SQLite format 3\0", "application/vnd.sqlite3"),
];
/// Enough to recognize any of them.
const LONGEST_SIGNATURE: usize = 16;

/// What contents are, going by how they begin. `None` if that says nothing.
pub fn recognize(contents: &[u8]) -> Option<MediaType> {
    recognize_prefix(contents, contents.len())
}

// The Base64 check decodes only the header. Bound boxes by the full payload.
fn recognize_prefix(contents: &[u8], length: usize) -> Option<MediaType> {
    if contents.starts_with(b"RIFF") {
        let name = match contents.get(8..12)? {
            b"WEBP" => "image/webp",
            b"WAVE" => "audio/wav",
            _ => return None,
        };
        return MediaType::new(name).ok();
    }
    if contents.get(4..8) == Some(b"ftyp") {
        let length = length as u64;
        let (size, header) = match u32::from_be_bytes(*contents.first_chunk()?) {
            0 => (length, 8),
            1 => (u64::from_be_bytes(*contents[8..].first_chunk()?), 16),
            n => (u64::from(n), 8),
        };
        // Major brand, minor version, and zero or more four-byte brands.
        if size >= header + 8 && size <= length && size.is_multiple_of(4) {
            return MediaType::new("video/mp4").ok();
        }
    }
    let found = SIGNATURES
        .iter()
        .find(|(at, magic, _)| contents.get(*at..).is_some_and(|c| c.starts_with(magic)));
    found.map(|(_, _, name)| MediaType::new(*name).expect("the names are valid"))
}

/// What contents are of which nobody has said it.
pub fn guess(contents: &[u8]) -> MediaType {
    recognize(contents).unwrap_or_else(|| match check_text(contents) {
        Ok(()) => MediaType::text(),
        Err(_) => MediaType::octets(),
    })
}

impl MediaPolicy {
    /// Also permit `media`, if `inspect` has no objections.
    #[must_use]
    pub fn permit(
        mut self,
        media: MediaType,
        inspect: impl Fn(&[u8]) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        self.permitted.insert(media, Arc::new(inspect));
        self
    }

    /// Fails unless `contents` may leave as `media`. `secrets` are those that must not be
    /// in there.
    pub fn check<'a>(
        &self,
        media: &MediaType,
        contents: &[u8],
        secrets: impl Iterator<Item = &'a Secret>,
    ) -> Result<(), String> {
        if is_exposed(contents, secrets) {
            return Err("there is a credential in it".into());
        }
        if let Some(inspect) = self.permitted.get(media) {
            return match recognize(contents) {
                Some(real) if real != *media => Err(format!("it is not {media}, but {real}")),
                _ => inspect(contents),
            };
        }
        if !media.is_text() {
            return Err(format!("{media} is binary, and nobody has permitted it"));
        }
        check_text(contents).map_err(|why| format!("it is not {media}: {why}"))
    }
}

fn check_text(contents: &[u8]) -> Result<(), String> {
    if let Some(real) = recognize(contents) {
        return Err(format!("it is {real}"));
    }
    let text = str::from_utf8(contents).map_err(|e| e.to_string())?;
    if let Some(c) = text
        .chars()
        .find(|c| c.is_control() && !"\t\n\r".contains(*c))
    {
        return Err(format!(
            "it has the control character {:#04x}",
            u32::from(c)
        ));
    }
    let is_digit = |b: &u8| b.is_ascii_alphanumeric() || b"+/-_".contains(b);
    for run in contents.split(|b| !is_digit(b)) {
        // Fewer cannot be a file.
        if run.len() >= 32
            && let Some(real) = recognize_prefix(
                &from_base64(&run[..LONGEST_SIGNATURE.div_ceil(3) * 4]),
                run.len() / 4 * 3 + (run.len() % 4).saturating_sub(1),
            )
        {
            return Err(format!("it has {real} in it, in Base64"));
        }
    }
    Ok(())
}

/// `digits` must be a multiple of 4 digits, of either alphabet.
fn from_base64(digits: &[u8]) -> Vec<u8> {
    let value = |b: u8| match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' | b'-' => 62,
        _ => 63,
    };
    let decode = |four: &[u8; 4]| {
        let bits = four.iter().fold(0, |n, &b| n << 6 | u32::from(value(b)));
        let [_, a, b, c] = bits.to_be_bytes();
        [a, b, c]
    };
    digits.as_chunks().0.iter().flat_map(decode).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

    fn check(policy: &MediaPolicy, media: &str, contents: &[u8]) -> Result<(), String> {
        let secret = Secret::new("vm-host-key-0123").unwrap();
        let media = MediaType::new(media).unwrap();
        policy.check(&media, contents, std::iter::once(&secret))
    }

    #[test]
    fn interior_tags_require_a_container_header() {
        let policy = MediaPolicy::default();
        for text in ["we like WEBP", "we like WAVE", "the ftyp box"] {
            check(&policy, "text/plain", text.as_bytes()).unwrap();
            assert_eq!(guess(text.as_bytes()), MediaType::text());
        }
        for (bytes, name) in [
            (&b"RIFF\x04\0\0\0WEBP"[..], "image/webp"),
            (b"RIFF\x04\0\0\0WAVE", "audio/wav"),
            (b"\0\0\0\x10ftypisom\0\0\0\0", "video/mp4"),
            (b"\0\0\0\x01ftyp\0\0\0\0\0\0\0\x18isom\0\0\0\0", "video/mp4"),
        ] {
            assert_eq!(guess(bytes).as_str(), name);
            assert!(check(&policy, "text/plain", bytes).is_err());
        }
        for size in [8u32, 15, 17, 24] {
            let mut bytes = *b"\0\0\0\0ftypisom\0\0\0\0abcd";
            bytes[..4].copy_from_slice(&size.to_be_bytes());
            assert_eq!(recognize(&bytes), None);
        }
        assert!(check(&policy, "text/plain", b"AAAAGGZ0eXBpc29tAAAAAGlzb21tcDQy").is_err());
    }

    #[test]
    fn only_text_that_is_text_leaves_by_default() {
        let policy = MediaPolicy::default();
        for text in ["", "hello\tworld\r\n", "日本語", &"x".repeat(100_000)] {
            check(&policy, "text/plain", text.as_bytes()).unwrap();
        }
        for media in [
            "image/png",
            "application/octet-stream",
            "application/pdf",
            "application/json",
        ] {
            let why = check(&policy, media, b"harmless").unwrap_err();
            assert!(why.contains("nobody has permitted"), "{why}");
        }
        // Whatever it is called.
        for contents in [
            PNG,
            b"%PDF-1.7",
            b"PK\x03\x04",
            b"\xff\xfe",
            b"a\0b",
            b"a\x1b[0m",
        ] {
            assert!(check(&policy, "text/plain", contents).is_err());
        }
        // PNG and PDF, encoded by Python's `base64`.
        for encoded in [
            "see iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ",
            "data:application/pdf;base64,JVBERi0xLjcKJeLjz9MKMSAwIG9iago8PC9UeXBl",
        ] {
            let why = check(&policy, "text/plain", encoded.as_bytes()).unwrap_err();
            assert!(why.contains("Base64"), "{why}");
        }
    }

    #[test]
    fn a_permitted_type_is_inspected_and_has_to_be_what_it_says() {
        let policy = MediaPolicy::default().permit(MediaType::new("image/png").unwrap(), |png| {
            let has_header = png.get(12..16) == Some(b"IHDR");
            has_header.then_some(()).ok_or("there is no header".into())
        });
        check(&policy, "image/png", PNG).unwrap();
        assert!(check(&policy, "image/png", &PNG[..10]).is_err());
        assert!(check(&policy, "image/png", b"%PDF-1.7    IHDR").is_err());
        // That one type is permitted says nothing about others.
        assert!(check(&policy, "image/jpeg", b"\xff\xd8\xff").is_err());
        assert!(check(&policy, "text/plain", PNG).is_err());
    }

    #[test]
    fn credentials_do_not_leave_in_any_type() {
        let policy = MediaPolicy::default().permit(MediaType::octets(), |_| Ok(()));
        check(&policy, MediaType::OCTETS, b"\0\x01").unwrap();
        for contents in [
            "my key is vm-host-key-0123.",
            "766d2d686f73742d6b65792d30313233",
            "dm0taG9zdC1rZXktMDEyMw==",
        ] {
            for media in ["text/plain", MediaType::OCTETS] {
                let why = check(&policy, media, contents.as_bytes()).unwrap_err();
                assert!(why.contains("credential"), "{why}");
            }
        }
    }

    #[test]
    fn unnamed_contents_are_binary_unless_they_are_text() {
        assert_eq!(guess(b"hello"), MediaType::text());
        assert_eq!(guess(PNG).as_str(), "image/png");
        assert_eq!(guess(b"\x01\x02"), MediaType::octets());
    }
}
