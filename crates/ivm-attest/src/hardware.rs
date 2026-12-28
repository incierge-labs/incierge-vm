// SPDX-License-Identifier: Apache-2.0
//! What is expected of hardware that keeps keys to itself.

use p256::ecdsa::signature::Verifier as _;
use zeroize::Zeroizing;

/// Length of a P-256 public key: 0x04, X, Y.
pub const PUBLIC_KEY_LEN: usize = 65;
/// Length of an ECDSA signature with P-256: R, S.
pub const SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HardwareError {
    /// There is none, or this process may not use it.
    #[error("the hardware is not available: {0}")]
    Unavailable(String),
    /// It does not accept what it was given: that was altered, or is of another computer.
    #[error("the hardware has refused: {0}")]
    Rejected(String),
}

/// A pair of P-256 keys that only one piece of hardware can use: one for signing, and one
/// for encrypting secrets that are stored outside of it.
///
/// This is the boundary for other hosts. Implement it for hardware that is there, and not
/// for hardware that is not: software that behaves like this proves nothing.
pub trait HardwareSigner: Send + Sync {
    /// The public key of the one that signs.
    fn public_key(&self) -> [u8; PUBLIC_KEY_LEN];

    /// The public key of the one that opens what was sealed.
    fn sealing_key(&self) -> [u8; PUBLIC_KEY_LEN];

    /// What this hardware, and no other, finds its keys with.
    fn handles(&self) -> Result<[Vec<u8>; 2], HardwareError>;

    /// Sign the SHA-256 digest of `message`. [`verify_p256`] accepts the result.
    fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], HardwareError>;

    /// Encrypt `secret`, so that only [`Self::open`] with the same `context` returns it.
    fn seal(&self, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, HardwareError>;

    fn open(&self, sealed: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, HardwareError>;
}

/// Whether [`verify_p256`] could accept any signature with this key: it is a point on the curve.
pub(crate) fn is_p256_key(public_key: &[u8; PUBLIC_KEY_LEN]) -> bool {
    p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).is_ok()
}

/// Verify a signature without the hardware. Of the two values of S with which a signature
/// is valid, only the smaller one is accepted, so there is one form of each.
pub fn verify_p256(public_key: &[u8; PUBLIC_KEY_LEN], message: &[u8], signature: &[u8]) -> bool {
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key);
    let signature = p256::ecdsa::Signature::from_slice(signature);
    match (key, signature) {
        (Ok(key), Ok(s)) => s.normalize_s() == s && key.verify(message, &s).is_ok(),
        _ => false,
    }
}

/// The form of a signature that [`verify_p256`] accepts.
pub(crate) fn normalized(signature: &[u8; SIGNATURE_LEN]) -> Option<[u8; SIGNATURE_LEN]> {
    let signature = p256::ecdsa::Signature::from_slice(signature).ok()?;
    Some(signature.normalize_s().to_bytes().into())
}
