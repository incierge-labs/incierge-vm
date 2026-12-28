// SPDX-License-Identifier: Apache-2.0
//! Credentials that stay on the host.

/// The length of the shortest [`Secret`], in bytes.
///
/// Anything shorter could occur in a response by chance. Worse, a guest that
/// gets a tool to echo its guesses could tell from what is redacted which of
/// them is right.
pub const MIN_SECRET_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a secret has at least {MIN_SECRET_LEN} bytes")]
pub struct SecretTooShort;

/// A credential of the host. It has no `Debug`, so that it cannot end up in a
/// log by accident.
#[derive(Clone)]
pub struct Secret {
    bytes: Vec<u8>,
    /// What to look for in data that is about to leave the host.
    forms: Vec<Vec<u8>>,
}

impl Secret {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, SecretTooShort> {
        let bytes = bytes.into();
        if bytes.len() < MIN_SECRET_LEN {
            return Err(SecretTooShort);
        }
        let hex = |digits: &[u8; 16]| {
            let digit = |n: u8| digits[usize::from(n)];
            bytes
                .iter()
                .flat_map(|b| [digit(b >> 4), digit(b & 15)])
                .collect()
        };
        let mut forms = vec![
            bytes.clone(),
            hex(b"0123456789abcdef"),
            hex(b"0123456789ABCDEF"),
        ];
        for last_two in [b"+/", b"-_"] {
            forms.extend((0..3).map(|before| base64_inside(&bytes, before, last_two)));
        }
        Ok(Self { bytes, forms })
    }

    /// How much at the end might still become a credential.
    pub(crate) fn pending(&self, data: &[u8]) -> usize {
        self.forms
            .iter()
            .map(|pattern| {
                (1..=data.len().min(pattern.len() - 1))
                    .rev()
                    .find(|&n| data.ends_with(&pattern[..n]))
                    .unwrap_or(0)
            })
            .max()
            .unwrap_or(0)
    }

    /// For the host's own use of it.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The characters that `bytes` alone determine in the Base64 encoding of a
/// longer text, in which `before` bytes (modulo 3) precede them.
fn base64_inside(bytes: &[u8], before: usize, last_two: &[u8; 2]) -> Vec<u8> {
    let mut text = vec![0; before];
    text.extend(bytes);
    let sextet = |n: usize| {
        let bit = 6 * n;
        let high = u16::from(text[bit / 8]) << 8;
        let low = text.get(bit / 8 + 1).copied().unwrap_or(0);
        ((high | u16::from(low)) >> (10 - bit % 8)) as u8 & 63
    };
    ((8 * before).div_ceil(6)..8 * text.len() / 6)
        .map(|n| match sextet(n) {
            n @ 0..=25 => b'A' + n,
            n @ 26..=51 => b'a' + n - 26,
            n @ 52..=61 => b'0' + n - 52,
            n => last_two[usize::from(n - 62)],
        })
        .collect()
}

/// Overwrite every occurrence of a secret in `data` with asterisks, be it
/// verbatim, in hexadecimal or as part of something in Base64.
///
/// This is for services that echo what they were sent. It finds neither parts
/// of a secret nor other encodings of it.
pub fn redact<'a>(data: &mut [u8], secrets: impl Iterator<Item = &'a Secret>) {
    let mut found = Vec::new();
    for form in secrets.flat_map(|s| &s.forms) {
        let matches = data.windows(form.len()).enumerate();
        found.extend(
            matches
                .filter(|(_, window)| window == form)
                .map(|(start, _)| start..start + form.len()),
        );
    }
    // Only now, as occurrences may overlap.
    for range in found {
        data[range].fill(b'*');
    }
}

/// Whether [`redact`] would find anything in `data`.
pub fn is_exposed<'a>(data: &[u8], mut secrets: impl Iterator<Item = &'a Secret>) -> bool {
    let is_in = |form: &Vec<u8>| data.windows(form.len()).any(|window| window == form);
    secrets.any(|secret| secret.forms.iter().any(is_in))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "vm-host-key-0123";

    fn redacted(text: &str, secrets: &[&str]) -> String {
        let secrets: Vec<_> = secrets.iter().map(|s| Secret::new(*s).unwrap()).collect();
        let mut data = text.as_bytes().to_vec();
        redact(&mut data, secrets.iter());
        String::from_utf8(data).unwrap()
    }

    #[test]
    fn secrets_are_redacted_in_every_supported_encoding() {
        // The encodings were made with Python's `base64`.
        let cases = [
            ("<vm-host-key-0123>", "<****************>"),
            (
                "<766d2d686f73742d6b65792d30313233>",
                "<********************************>",
            ),
            (
                "<766D2D686F73742D6B65792D30313233>",
                "<********************************>",
            ),
            // Of "vm-host-key-0123", ":vm-host-key-0123" and "u:vm-host-key-0123!".
            // Characters that also depend on what is next to it stay.
            ("dm0taG9zdC1rZXktMDEyMw==", "*********************w=="),
            ("OnZtLWhvc3Qta2V5LTAxMjM=", "On********************M="),
            (
                "dTp2bS1ob3N0LWtleS0wMTIzIQ==",
                "dTp*********************IQ==",
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(redacted(text, &[KEY]), expected);
        }
        // The two alphabets differ in how they write 62 and 63.
        let secret = Secret::new([0xfb, 0xff].repeat(9)).unwrap();
        for text in ["+//7//v/+//7//v/+//7//v/", "-__7__v_-__7__v_-__7__v_"] {
            let mut data = text.as_bytes().to_vec();
            redact(&mut data, std::iter::once(&secret));
            assert_eq!(data, [b'*'; 24], "{text}");
        }
    }

    #[test]
    fn redaction_covers_overlaps_and_spares_everything_else() {
        let periodic = "abcdabcdabcdabcd";
        assert_eq!(
            redacted("abcdabcdabcdabcdabcd.", &[periodic]),
            "********************."
        );
        assert_eq!(
            redacted(
                "0123456789abcdefghij",
                &["0123456789abcdef", "456789abcdefghij"]
            ),
            "********************"
        );
        for innocent in ["", "vm-host-key-012", "vm-host-key-0124", "m-host-key-0123"] {
            assert_eq!(redacted(innocent, &[KEY]), innocent);
        }
    }

    #[test]
    fn secrets_that_could_be_guessed_by_echo_are_refused() {
        assert!(Secret::new([7; MIN_SECRET_LEN]).is_ok());
        assert!(Secret::new([7; MIN_SECRET_LEN - 1]).is_err());
        assert!(Secret::new([]).is_err());
    }
}
