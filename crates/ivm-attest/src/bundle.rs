// SPDX-License-Identifier: Apache-2.0
//! The keys of a host as a file. It has no secret that can be read.
//!
//! | Field                                      | Length        |
//! |--------------------------------------------|--------------:|
//! | `IVMK`                                     | 4             |
//! | version, 1                                 | 2             |
//! | public key of the enclave, for signatures  | 4 + 65        |
//! | public key of the enclave, for sealing     | 4 + 65        |
//! | handle of the first                        | 4 + variable  |
//! | handle of the second                       | 4 + variable  |
//! | hybrid public key                          | 4 + 1984      |
//! | seeds of the hybrid keys, sealed           | 4 + 157       |
//! | signature of all of this by the enclave    | 64            |
//!
//! The sealed seeds are bound to everything before them. So a bundle whose parts are of
//! different hosts, or that was changed in any way, does not open.

use ivm_proto::intent::InvalidFrame;
use ivm_proto::wire::{Reader, Writer};
use zeroize::Zeroizing;

use crate::attestor::PublicKeys;
use crate::hardware::{
    HardwareError, HardwareSigner, PUBLIC_KEY_LEN, SIGNATURE_LEN, is_p256_key, verify_p256,
};
use crate::hybrid::{self, SEED_LEN, SigningKey};

const MAGIC: [u8; 4] = *b"IVMK";
const VERSION: u16 = 1;
const MAX_FIELD: usize = 16 << 10;
/// Keeps the signature from being valid for anything else.
const DOMAIN: &[u8] = b"incierge-vm.key-bundle.v1\0";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    /// This is no bundle, or not as it was written.
    #[error("the key bundle was altered: {0}")]
    Altered(&'static str),
    /// It is intact, but its keys are in the hardware of another computer.
    #[error("the keys are not in the hardware of this computer: {0}")]
    Foreign(String),
    #[error(transparent)]
    Hardware(#[from] HardwareError),
    #[error("no random numbers: {0}")]
    Randomness(String),
    /// The hardware has returned more than a bundle can hold, so none was created.
    #[error("too long for a key bundle: {0}")]
    TooLong(&'static str),
}

impl From<InvalidFrame> for BundleError {
    fn from(e: InvalidFrame) -> Self {
        Self::Altered(e.0)
    }
}

/// The parts of a bundle whose signature is right.
pub(crate) struct Bundle<'a> {
    pub keys: PublicKeys,
    pub handles: [&'a [u8]; 2],
    sealing_key: [u8; PUBLIC_KEY_LEN],
    sealed: &'a [u8],
    /// What the seeds are bound to.
    context: &'a [u8],
}

/// Refuse what [`Bundle::parse`] would, before anything is made of it.
fn check_len(field: &[u8], what: &'static str) -> Result<(), BundleError> {
    if field.len() > MAX_FIELD {
        return Err(BundleError::TooLong(what));
    }
    Ok(())
}

/// Generate hybrid keys, and return them with the bundle that contains them.
pub(crate) fn create(hardware: &dyn HardwareSigner) -> Result<(SigningKey, Vec<u8>), BundleError> {
    let mut seed = Zeroizing::new([0; SEED_LEN]);
    getrandom::fill(&mut *seed).map_err(|e| BundleError::Randomness(e.to_string()))?;
    let key = SigningKey::from_seed(&seed);
    let [signing, opening] = hardware.handles()?;
    check_len(&signing, "the handle of the signing key")?;
    check_len(&opening, "the handle of the sealing key")?;
    let context = Writer::new()
        .raw(&MAGIC)
        .u16(VERSION)
        .bytes(&hardware.public_key())
        .bytes(&hardware.sealing_key())
        .bytes(&signing)
        .bytes(&opening)
        .bytes(key.public_key().as_bytes())
        .finish();
    let sealed = hardware.seal(&*seed, &context)?;
    check_len(&sealed, "the sealed seeds")?;
    let body = Writer::new().raw(&context).bytes(&sealed).finish();
    let signature = hardware.sign(&[DOMAIN, &body].concat())?;
    Ok((key, [&body[..], &signature].concat()))
}

impl<'a> Bundle<'a> {
    /// Check a bundle without its hardware.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, BundleError> {
        let (body, signature) = bytes
            .split_last_chunk::<SIGNATURE_LEN>()
            .ok_or(BundleError::Altered("it is cut off"))?;
        let mut from = Reader::new(body);
        if from.array()? != MAGIC {
            return Err(BundleError::Altered("this is no key bundle"));
        }
        if from.u16()? != VERSION {
            return Err(BundleError::Altered("the version is not supported"));
        }
        let mut field = || from.bytes(MAX_FIELD);
        let (enclave, sealing_key) = (field()?, field()?);
        let handles = [field()?, field()?];
        let hybrid = field()?;
        let context = &body[..body.len() - from.clone().rest().len()];
        let sealed = from.bytes(MAX_FIELD)?;
        from.finish()?;
        let p256 = |key: &[u8]| {
            <[u8; PUBLIC_KEY_LEN]>::try_from(key)
                .ok()
                .filter(is_p256_key)
        };
        let (Some(hybrid), Some(enclave), Some(sealing_key)) = (
            hybrid::PublicKey::from_bytes(hybrid),
            p256(enclave),
            p256(sealing_key),
        ) else {
            return Err(BundleError::Altered("the public keys are malformed"));
        };
        let keys = PublicKeys { hybrid, enclave };
        if !verify_p256(&keys.enclave, &[DOMAIN, body].concat(), signature) {
            return Err(BundleError::Altered("the signature is not that of its key"));
        }
        Ok(Self {
            keys,
            handles,
            sealing_key,
            sealed,
            context,
        })
    }

    /// Get the hybrid keys out, with `hardware`, which [`Self::handles`] have found.
    pub fn open(&self, hardware: &dyn HardwareSigner) -> Result<SigningKey, BundleError> {
        if hardware.public_key() != self.keys.enclave || hardware.sealing_key() != self.sealing_key
        {
            return Err(BundleError::Altered("the handles are those of other keys"));
        }
        let seed = hardware.open(self.sealed, self.context)?;
        let seed: &[u8; SEED_LEN] = seed
            .as_slice()
            .try_into()
            .map_err(|_| BundleError::Altered("the seeds have another length"))?;
        let key = SigningKey::from_seed(seed);
        if key.public_key().as_bytes() != self.keys.hybrid.as_bytes() {
            return Err(BundleError::Altered("the seeds are those of other keys"));
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Signer as _;

    use super::*;
    use crate::hardware::normalized;

    /// A bundle with this sealing key, whose signature is right.
    fn signed(sealing_key: &[u8]) -> Vec<u8> {
        let key = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let hybrid = SigningKey::from_seed(&[7; SEED_LEN]).public_key();
        let body = Writer::new()
            .raw(&MAGIC)
            .u16(VERSION)
            .bytes(key.verifying_key().to_sec1_point(false).as_bytes())
            .bytes(sealing_key)
            .bytes(b"signing")
            .bytes(b"opening")
            .bytes(hybrid.as_bytes())
            .bytes(b"sealed")
            .finish();
        let signature: p256::ecdsa::Signature = key.sign(&[DOMAIN, &body].concat());
        let signature = normalized(&signature.to_bytes().into()).unwrap();
        [&body[..], &signature].concat()
    }

    /// Returns fields of these lengths, and hides nothing.
    struct Lengths {
        handles: [usize; 2],
        sealed: usize,
    }

    impl Lengths {
        fn key() -> p256::ecdsa::SigningKey {
            p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap()
        }
    }

    impl HardwareSigner for Lengths {
        fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
            let point = Self::key().verifying_key().to_sec1_point(false);
            point.as_bytes().try_into().unwrap()
        }

        fn sealing_key(&self) -> [u8; PUBLIC_KEY_LEN] {
            self.public_key()
        }

        fn handles(&self) -> Result<[Vec<u8>; 2], HardwareError> {
            Ok(self.handles.map(|len| vec![0; len]))
        }

        fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], HardwareError> {
            let signature: p256::ecdsa::Signature = Self::key().sign(message);
            Ok(normalized(&signature.to_bytes().into()).unwrap())
        }

        fn seal(&self, secret: &[u8], _: &[u8]) -> Result<Vec<u8>, HardwareError> {
            let mut sealed = vec![0; self.sealed];
            sealed[..secret.len()].copy_from_slice(secret);
            Ok(sealed)
        }

        fn open(&self, sealed: &[u8], _: &[u8]) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
            Ok(Zeroizing::new(sealed[..SEED_LEN].to_vec()))
        }
    }

    #[test]
    fn fields_that_are_too_long_are_an_error_and_not_a_panic() {
        let lengths = |signing, opening, sealed| Lengths {
            handles: [signing, opening],
            sealed,
        };
        // Control: the longest fields that can be read can also be written.
        let longest = lengths(MAX_FIELD, MAX_FIELD, MAX_FIELD);
        let (key, bytes) = create(&longest).unwrap();
        let opened = Bundle::parse(&bytes).unwrap().open(&longest).unwrap();
        assert_eq!(opened.public_key().as_bytes(), key.public_key().as_bytes());

        // The pages of the longer ones are hardly touched, so they take no memory.
        for len in [MAX_FIELD + 1, 1 << 32] {
            for (hardware, what) in [
                (lengths(len, 1, SEED_LEN), "the handle of the signing key"),
                (lengths(1, len, SEED_LEN), "the handle of the sealing key"),
                (lengths(1, 1, len), "the sealed seeds"),
            ] {
                let error = create(&hardware).err();
                assert_eq!(error, Some(BundleError::TooLong(what)), "{len}");
            }
        }
    }

    #[test]
    fn a_malformed_sealing_key_is_refused_though_it_is_signed() {
        let other = p256::ecdsa::SigningKey::from_slice(&[2; 32]).unwrap();
        let point = other.verifying_key().to_sec1_point(false);
        let good = point.as_bytes();
        // Control: a point on the curve is a key.
        assert_eq!(Bundle::parse(&signed(good)).unwrap().sealing_key, *good);

        let mut off_curve = good.to_vec();
        off_curve[PUBLIC_KEY_LEN - 1] ^= 1;
        let too_long = [good, &[0]].concat();
        for bad in [&good[..0], &good[1..], &too_long, &off_curve] {
            let error = Bundle::parse(&signed(bad)).err();
            let expected = BundleError::Altered("the public keys are malformed");
            assert_eq!(error, Some(expected), "{bad:?}");
        }
    }
}
