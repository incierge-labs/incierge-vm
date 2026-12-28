// SPDX-License-Identifier: Apache-2.0
//! Credentials in whatever leaves the host.

use ivm_devices::{MIN_SECRET_LEN, Secret, is_exposed, redact};

use crate::Input;

/// Base64 without padding, bit by bit.
fn base64(bytes: &[u8], last_two: [char; 2]) -> String {
    let letters: Vec<char> = ('A'..='Z').chain('a'..='z').chain('0'..='9').chain(last_two).collect();
    let bits: Vec<u8> = bytes.iter().flat_map(|b| (0..8).rev().map(move |n| b >> n & 1)).collect();
    let digit = |bits: &[u8]| (0..6).fold(0, |all, n| all * 2 + usize::from(bits.get(n).copied().unwrap_or(0)));
    bits.chunks(6).map(|six| letters[digit(six)]).collect()
}

/// `text` with asterisks wherever `secret` is, in any encoding.
fn without(text: &[u8], secret: &[u8]) -> Vec<u8> {
    let hex = secret.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut forms = vec![secret.to_vec(), hex.to_uppercase().into_bytes(), hex.into_bytes()];
    for last_two in [['+', '/'], ['-', '_']] {
        for before in 0..3 {
            // Without the digits at the ends that also depend on what is next to it.
            let digits = base64(&[&[0; 2][..before], secret].concat(), last_two);
            let inside = (8 * before).div_ceil(6)..8 * (before + secret.len()) / 6;
            forms.push(digits.as_bytes()[inside].to_vec());
        }
    }
    let mut clean = text.to_vec();
    for form in forms {
        for start in (0..text.len()).filter(|&n| text[n..].starts_with(&form)) {
            clean[start..start + form.len()].fill(b'*');
        }
    }
    clean
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let encoding = input.u8();
    let len = MIN_SECRET_LEN + usize::from(input.u8() % 48);
    let mut secret = input.bytes(len).to_vec();
    secret.resize(len, 7);
    if secret.contains(&b'*') {
        // Asterisks are what is put in its place.
        return;
    }
    let before_len = usize::from(input.u8() % 40);
    let before = input.bytes(before_len);
    let after = input.0;
    let known = Secret::new(secret.clone()).unwrap();
    let plain = [before, &secret, after].concat();
    let mut sent = match encoding % 5 {
        0 => plain.clone(),
        1 => plain.iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect(),
        2 => plain.iter().flat_map(|b| format!("{b:02X}").into_bytes()).collect(),
        3 => base64(&plain, ['+', '/']).into_bytes(),
        _ => base64(&plain, ['-', '_']).into_bytes(),
    };
    assert!(is_exposed(&sent, [&known].into_iter()), "it is in there");
    let original = sent.clone();
    redact(&mut sent, [&known].into_iter());
    assert!(!is_exposed(&sent, [&known].into_iter()), "it is gone");
    // Nothing else has changed, and not even the length.
    assert_eq!(sent.len(), original.len());
    assert_eq!(sent, without(&original, &secret), "it is gone, and the rest is still there");
    if !after.is_empty() && !is_exposed(after, [&known].into_iter()) {
        let mut innocent = after.to_vec();
        redact(&mut innocent, [&known].into_iter());
        assert_eq!(innocent, after);
    }
}
