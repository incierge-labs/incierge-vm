// SPDX-License-Identifier: Apache-2.0
//! Signing with everything there is.

use ivm_proto::{Seal, SealError, Sealer, Sha256Digest};

use crate::bundle::{self, Bundle, BundleError};
use crate::enclave::SecureEnclave;
use crate::hardware::{
    HardwareError, HardwareSigner, PUBLIC_KEY_LEN, SIGNATURE_LEN, is_p256_key, verify_p256,
};
use crate::hybrid::{self, SigningKey};

const VERSION: u8 = 1;
/// Length of a seal: version, hybrid signature, and that of the enclave.
pub const SEAL_LEN: usize = 1 + hybrid::SIGNATURE_LEN + SIGNATURE_LEN;

const HYBRID_DOMAIN: &[u8] = b"incierge-vm.seal.hybrid.v1\0";
const ENCLAVE_DOMAIN: &[u8] = b"incierge-vm.seal.enclave.v1\0";

/// What it takes to verify the seals of a host.
#[derive(Clone)]
pub struct PublicKeys {
    pub hybrid: hybrid::PublicKey,
    pub enclave: [u8; PUBLIC_KEY_LEN],
}

/// Which signatures of a seal are right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Check {
    pub ml_dsa_65: bool,
    pub ed25519: bool,
    pub enclave: bool,
}

impl Check {
    pub fn all(self) -> bool {
        self.ml_dsa_65 && self.ed25519 && self.enclave
    }
}

/// At least one signature is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("wrong signatures:{}{}{}",
    if .0.ml_dsa_65 { "" } else { " ML-DSA-65" },
    if .0.ed25519 { "" } else { " Ed25519" },
    if .0.enclave { "" } else { " Secure Enclave" })]
pub struct Broken(pub Check);

impl PublicKeys {
    pub const LEN: usize = hybrid::PUBLIC_KEY_LEN + PUBLIC_KEY_LEN;

    pub fn encode(&self) -> Vec<u8> {
        [self.hybrid.as_bytes(), &self.enclave].concat()
    }

    /// The inverse of [`Self::encode`]. `None` if any of the keys is malformed.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (hybrid, enclave) = bytes.split_last_chunk::<PUBLIC_KEY_LEN>()?;
        if !is_p256_key(enclave) {
            return None;
        }
        Some(Self {
            hybrid: hybrid::PublicKey::from_bytes(hybrid)?,
            enclave: *enclave,
        })
    }

    /// Identifies the keys.
    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::of(&self.encode())
    }

    /// Check all signatures, and say which are right.
    pub fn check(&self, domain: &[u8], digest: &Sha256Digest, seal: &[u8]) -> Check {
        let none = Check {
            ml_dsa_65: false,
            ed25519: false,
            enclave: false,
        };
        let Some((&VERSION, signatures)) = seal.split_first() else {
            return none;
        };
        if signatures.len() + 1 != SEAL_LEN {
            return none;
        }
        let (hybrid, enclave) = signatures.split_at(hybrid::SIGNATURE_LEN);
        let parts = self.hybrid.check(&message(domain, digest), hybrid);
        Check {
            ml_dsa_65: parts.ml_dsa_65,
            ed25519: parts.ed25519,
            enclave: verify_p256(&self.enclave, &cosigned(domain, digest, hybrid), enclave),
        }
    }

    /// Fails unless all signatures are right.
    pub fn verify(&self, domain: &[u8], digest: &Sha256Digest, seal: &[u8]) -> Result<(), Broken> {
        let check = self.check(domain, digest, seal);
        if check.all() {
            Ok(())
        } else {
            Err(Broken(check))
        }
    }
}

fn message(domain: &[u8], digest: &Sha256Digest) -> Vec<u8> {
    let len = (domain.len() as u64).to_le_bytes();
    [HYBRID_DOMAIN, &len, domain, &digest.0].concat()
}

/// The enclave also signs the other signature, so that none can be exchanged for another
/// valid one of the same digest.
fn cosigned(domain: &[u8], digest: &Sha256Digest, hybrid: &[u8]) -> Vec<u8> {
    let hybrid = Sha256Digest::of(hybrid);
    let len = (domain.len() as u64).to_le_bytes();
    [ENCLAVE_DOMAIN, &len, domain, &digest.0, &hybrid.0].concat()
}

/// The keys of a host, ready for use.
pub struct Attestor {
    key: SigningKey,
    hardware: Box<dyn HardwareSigner>,
    keys: PublicKeys,
}

impl std::fmt::Debug for Attestor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Attestor({})", self.keys.digest())
    }
}

impl Attestor {
    /// Generate keys. The bundle is what to store, and what [`Self::open`] takes.
    pub fn create() -> Result<(Self, Vec<u8>), BundleError> {
        Self::create_in(Box::new(SecureEnclave::generate()?))
    }

    /// The same, with the hardware of another kind of host. [`Self::open_in`] takes the bundle.
    pub fn create_in(hardware: Box<dyn HardwareSigner>) -> Result<(Self, Vec<u8>), BundleError> {
        let (key, bytes) = bundle::create(&*hardware)?;
        // Nobody should have to find out later that it does not work.
        let bundle = Bundle::parse(&bytes)?;
        bundle.open(&*hardware)?;
        let keys = bundle.keys;
        Ok((
            Self {
                key,
                hardware,
                keys,
            },
            bytes,
        ))
    }

    /// Fails if the bundle was altered, or if it is not of this computer.
    pub fn open(bundle: &[u8]) -> Result<Self, BundleError> {
        Self::open_in(bundle, |handles| {
            Ok(Box::new(SecureEnclave::load(handles)?))
        })
    }

    /// The same, for a bundle of [`Self::create_in`]. `load` finds the keys of that hardware
    /// again by their [handles](HardwareSigner::handles).
    pub fn open_in(
        bundle: &[u8],
        load: impl FnOnce([&[u8]; 2]) -> Result<Box<dyn HardwareSigner>, HardwareError>,
    ) -> Result<Self, BundleError> {
        let bundle = Bundle::parse(bundle)?;
        let hardware = load(bundle.handles).and_then(|hardware| {
            // Loading a handle does not show whether the hardware can use it.
            hardware.sign(b"incierge-vm.key-check.v1").map(|_| hardware)
        });
        let hardware = hardware.map_err(|e| match e {
            // The bundle is as its hardware has signed it, which is not this one.
            HardwareError::Rejected(why) => BundleError::Foreign(why),
            unavailable => unavailable.into(),
        })?;
        Ok(Self {
            key: bundle.open(&*hardware)?,
            hardware,
            keys: bundle.keys,
        })
    }

    /// The public keys in a bundle, which need not be of this computer.
    pub fn public_keys_of(bundle: &[u8]) -> Result<PublicKeys, BundleError> {
        Ok(Bundle::parse(bundle)?.keys)
    }

    pub fn public_keys(&self) -> &PublicKeys {
        &self.keys
    }

    fn sign(&self, domain: &[u8], digest: &Sha256Digest) -> Result<Vec<u8>, String> {
        let mut seal = vec![VERSION];
        seal.extend(self.key.sign(&message(domain, digest))?);
        let cosigned = cosigned(domain, digest, &seal[1..]);
        let enclave = self.hardware.sign(&cosigned).map_err(|e| e.to_string())?;
        seal.extend(enclave);
        Ok(seal)
    }
}

impl Sealer for Attestor {
    fn seal(&self, domain: &[u8], digest: &Sha256Digest) -> Result<Seal, SealError> {
        self.sign(domain, digest)
            .map(Seal)
            .map_err(SealError::Unavailable)
    }

    fn check(&self, domain: &[u8], digest: &Sha256Digest, seal: &Seal) -> Result<(), SealError> {
        self.keys
            .verify(domain, digest, &seal.0)
            .map_err(|broken| SealError::Broken(broken.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_keys_with_a_malformed_enclave_key_are_not_decoded() {
        let hybrid = SigningKey::from_seed(&[7; hybrid::SEED_LEN]).public_key();
        let signer = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let point = signer.verifying_key().to_sec1_point(false);
        let enclave: [u8; PUBLIC_KEY_LEN] = point.as_bytes().try_into().unwrap();
        let decode = |enclave: &[u8]| PublicKeys::decode(&[hybrid.as_bytes(), enclave].concat());
        // Control: a point on the curve is a key.
        assert_eq!(decode(&enclave).unwrap().enclave, enclave);

        let mut off_curve = enclave;
        off_curve[PUBLIC_KEY_LEN - 1] ^= 1;
        let mut wrong_tag = enclave;
        wrong_tag[0] = 2;
        for bad in [[0; PUBLIC_KEY_LEN], off_curve, wrong_tag] {
            assert!(decode(&bad).is_none(), "{bad:?}");
        }
    }
}
