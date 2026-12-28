// SPDX-License-Identifier: Apache-2.0
//! `ml-dsa-65+ed25519`: two signatures of the same message, both of which must be right.
//!
//! The layout is that of `incierge-oss`, whose vectors the tests use. Keys and signatures
//! are concatenations of fixed length, with the part of ML-DSA-65 first. Both sign
//!
//! ```text
//! "INCIERGE-HYBRID-SIG-V1" 0x00 || u8(len(A)) || A || u32be(len(M)) || M
//! ```
//!
//! where `A` is [`ALGORITHM`] and `M` the message, and ML-DSA-65 has `A` as its context
//! string as well. So neither part is a valid signature of `M` on its own, or with any
//! other algorithm.

use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use zeroize::{Zeroize, Zeroizing};

pub const ALGORITHM: &str = "ml-dsa-65+ed25519";
const DOMAIN: &[u8] = b"INCIERGE-HYBRID-SIG-V1\0";

/// Lengths of the parts, from FIPS 204, table 2, and RFC 8032.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;

pub const PUBLIC_KEY_LEN: usize = ML_DSA_65_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN;
pub const SIGNATURE_LEN: usize = ML_DSA_65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN;
/// The seeds of both keys, that of ML-DSA-65 first.
pub const SEED_LEN: usize = 64;

/// Which parts of a signature are right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parts {
    pub ml_dsa_65: bool,
    pub ed25519: bool,
}

impl Parts {
    /// One part alone says nothing.
    pub fn all(self) -> bool {
        self.ml_dsa_65 && self.ed25519
    }
}

/// Both private keys. They are erased when this is dropped.
pub struct SigningKey {
    ml_dsa_65: ml_dsa::SigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
}

impl SigningKey {
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let (ml_dsa_65, ed25519) = seed.split_first_chunk::<32>().expect("64 bytes");
        let ed25519 = ed25519.try_into().expect("the other 32 bytes");
        let mut seed = ml_dsa::Seed::from(*ml_dsa_65);
        let key = Self {
            ml_dsa_65: ml_dsa::SigningKey::from_seed(&seed),
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed25519),
        };
        seed.zeroize();
        key
    }

    pub fn public_key(&self) -> PublicKey {
        let mut bytes = Vec::with_capacity(PUBLIC_KEY_LEN);
        bytes.extend(self.ml_dsa_65.expanded_key().verifying_key().encode());
        bytes.extend(self.ed25519.verifying_key().as_bytes());
        PublicKey::from_bytes(&bytes).expect("these are valid keys")
    }

    /// Fails if the system has no random numbers, which make it harder to learn something
    /// about the key by watching, and for messages of 4 GiB or more.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let message = framed(message).ok_or("the message is too long to be signed")?;
        let mut random = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *random).map_err(|e| format!("no random numbers: {e}"))?;
        // Algorithm 2 of FIPS 204: the context is part of what is signed.
        let context = [&[0, ALGORITHM.len() as u8], ALGORITHM.as_bytes()].concat();
        let key = self.ml_dsa_65.expanded_key();
        let hedged = key.sign_internal(&[&context, &message], &(*random).into());
        let mut signature = hedged.encode().to_vec();
        signature.extend(self.ed25519.sign(&message).to_bytes());
        Ok(signature)
    }
}

/// Both public keys.
#[derive(Clone)]
pub struct PublicKey {
    bytes: Vec<u8>,
    ml_dsa_65: ml_dsa::VerifyingKey<MlDsa65>,
    ed25519: ed25519_dalek::VerifyingKey,
}

impl PublicKey {
    /// `None` if this is not of the right length, or no point of the curve, or one with
    /// which signatures mean nothing.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (ml_dsa_65, ed25519) = split(bytes, ML_DSA_65_PUBLIC_KEY_LEN, PUBLIC_KEY_LEN)?;
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa_65).ok()?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(ed25519.try_into().ok()?).ok()?;
        (!ed25519.is_weak()).then(|| Self {
            bytes: bytes.to_vec(),
            ml_dsa_65: ml_dsa::VerifyingKey::decode(&encoded),
            ed25519,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Check both parts, also if the first one is wrong already.
    pub fn check(&self, message: &[u8], signature: &[u8]) -> Parts {
        let parts = split(signature, ML_DSA_65_SIGNATURE_LEN, SIGNATURE_LEN);
        let (Some((ml_dsa_65, ed25519)), Some(message)) = (parts, framed(message)) else {
            return Parts {
                ml_dsa_65: false,
                ed25519: false,
            };
        };
        Parts {
            ml_dsa_65: verify_ml_dsa_65(&self.ml_dsa_65, &message, ALGORITHM.as_bytes(), ml_dsa_65),
            ed25519: ed25519_dalek::Signature::from_slice(ed25519)
                .is_ok_and(|s| self.ed25519.verify_strict(&message, &s).is_ok()),
        }
    }
}

fn verify_ml_dsa_65(
    key: &ml_dsa::VerifyingKey<MlDsa65>,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    // Decoding checks the norm of z and the form of the hints.
    EncodedSignature::<MlDsa65>::try_from(signature)
        .ok()
        .and_then(|encoded| ml_dsa::Signature::<MlDsa65>::decode(&encoded))
        .is_some_and(|s| key.verify_with_context(message, context, &s))
}

fn split(bytes: &[u8], first: usize, total: usize) -> Option<(&[u8], &[u8])> {
    (bytes.len() == total).then(|| bytes.split_at(first))
}

/// `None` if the length has no representation. What is signed here are digests and other
/// short texts.
fn framed(message: &[u8]) -> Option<Vec<u8>> {
    let len = u32::try_from(message.len()).ok()?;
    let parts = [
        DOMAIN,
        &[ALGORITHM.len() as u8],
        ALGORITHM.as_bytes(),
        &len.to_be_bytes(),
        message,
    ];
    Some(parts.concat())
}

#[cfg(test)]
mod tests;
