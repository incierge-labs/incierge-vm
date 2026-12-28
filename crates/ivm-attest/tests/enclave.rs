// SPDX-License-Identifier: Apache-2.0
//! Keys and seals with the Secure Enclave of this computer.

use ivm_attest::hybrid::{self, ML_DSA_65_SIGNATURE_LEN};
use ivm_attest::{
    Attestor, BundleError, Check, HardwareError, HardwareSigner, PublicKeys, SEAL_LEN,
    SecureEnclave, verify_p256,
};
use ivm_proto::{SealError, Sealer, Sha256Digest};

const DOMAIN: &[u8] = b"incierge-vm.test.v1";

fn digest() -> Sha256Digest {
    Sha256Digest::of(b"what was decided")
}

#[test]
fn the_enclave_signs_and_only_its_own_key_verifies() {
    assert!(SecureEnclave::is_available());
    let (a, b) = (
        SecureEnclave::generate().unwrap(),
        SecureEnclave::generate().unwrap(),
    );
    let signature = a.sign(b"message").unwrap();
    assert!(verify_p256(&a.public_key(), b"message", &signature));
    assert!(!verify_p256(&a.public_key(), b"massage", &signature));
    assert!(!verify_p256(&b.public_key(), b"message", &signature));
    // Neither does the key that is there for sealing.
    assert!(!verify_p256(&a.sealing_key(), b"message", &signature));
    for at in 0..signature.len() {
        let mut bad = signature;
        bad[at] ^= 1;
        assert!(!verify_p256(&a.public_key(), b"message", &bad), "{at}");
    }
}

#[test]
fn a_sealed_secret_opens_only_with_the_same_keys_and_context() {
    let (a, b) = (
        SecureEnclave::generate().unwrap(),
        SecureEnclave::generate().unwrap(),
    );
    let sealed = a.seal(b"a secret", b"context").unwrap();
    assert!(!sealed.windows(8).any(|w| w == b"a secret"));
    assert_eq!(&**a.open(&sealed, b"context").unwrap(), b"a secret");
    let refused = |r: Result<_, HardwareError>| matches!(r, Err(HardwareError::Rejected(_)));
    assert!(refused(a.open(&sealed, b"contest")));
    assert!(refused(b.open(&sealed, b"context")));
    assert!(refused(a.open(&sealed[..20], b"context")));
    for at in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert!(refused(a.open(&bad, b"context")), "{at}");
    }

    // The handles are enough to go on after a restart.
    let [signing, opening] = a.handles().unwrap();
    let again = SecureEnclave::load([&signing, &opening]).unwrap();
    assert_eq!(again.public_key(), a.public_key());
    assert_eq!(&**again.open(&sealed, b"context").unwrap(), b"a secret");
}

#[test]
fn a_seal_needs_all_three_signatures() {
    let (attestor, _) = Attestor::create().unwrap();
    let keys = PublicKeys::decode(&attestor.public_keys().encode()).unwrap();
    let seal = attestor.seal(DOMAIN, &digest()).unwrap();
    assert_eq!(seal.0.len(), SEAL_LEN);
    assert!(keys.check(DOMAIN, &digest(), &seal.0).all());
    attestor.check(DOMAIN, &digest(), &seal).unwrap();

    let check = |ml_dsa_65, ed25519, enclave| Check {
        ml_dsa_65,
        ed25519,
        enclave,
    };
    let altered = |at: usize| {
        let mut bad = seal.clone();
        bad.0[at] ^= 1;
        assert!(matches!(
            attestor.check(DOMAIN, &digest(), &bad),
            Err(SealError::Broken(_))
        ));
        keys.check(DOMAIN, &digest(), &bad.0)
    };
    // The enclave has signed the others too, so it notices as well.
    assert_eq!(altered(1 + 100), check(false, true, false));
    let ed25519 = 1 + ML_DSA_65_SIGNATURE_LEN;
    assert_eq!(altered(ed25519 + 3), check(true, false, false));
    let enclave = 1 + hybrid::SIGNATURE_LEN;
    assert_eq!(altered(enclave + 3), check(true, true, false));
    assert_eq!(altered(0), check(false, false, false));

    // It is for one digest, one purpose, and one host.
    let wrong = check(false, false, false);
    let other = Sha256Digest::of(b"something else");
    assert_eq!(keys.check(DOMAIN, &other, &seal.0), wrong);
    assert_eq!(keys.check(b"another", &digest(), &seal.0), wrong);
    let (host, _) = Attestor::create().unwrap();
    assert!(host.check(DOMAIN, &digest(), &seal).is_err());

    // Signatures of two seals of the same are not interchangeable.
    let second = attestor.seal(DOMAIN, &digest()).unwrap();
    let mixed = [&seal.0[..enclave], &second.0[enclave..]].concat();
    assert_eq!(
        keys.check(DOMAIN, &digest(), &mixed),
        check(true, true, false)
    );
    assert!(!keys.check(DOMAIN, &digest(), &[]).all());
}

#[test]
fn a_bundle_opens_again_and_has_no_secret() {
    let (attestor, bundle) = Attestor::create().unwrap();
    let seal = attestor.seal(DOMAIN, &digest()).unwrap();
    let again = Attestor::open(&bundle).unwrap();
    again.check(DOMAIN, &digest(), &seal).unwrap();
    let keys = Attestor::public_keys_of(&bundle).unwrap();
    assert_eq!(keys.digest(), attestor.public_keys().digest());

    // Whoever reads 32 bytes anywhere in it does not have a key.
    let public = keys.hybrid.as_bytes();
    for seed in bundle.windows(hybrid::SEED_LEN) {
        let guess = hybrid::SigningKey::from_seed(seed.try_into().unwrap()).public_key();
        let ed25519 = hybrid::ML_DSA_65_PUBLIC_KEY_LEN;
        assert_ne!(guess.as_bytes()[..ed25519], public[..ed25519]);
        assert_ne!(guess.as_bytes()[ed25519..], public[ed25519..]);
    }
}

#[test]
fn a_bundle_that_was_altered_anywhere_does_not_open() {
    let (_, bundle) = Attestor::create().unwrap();
    for at in (0..bundle.len()).step_by(7).chain([bundle.len() - 1]) {
        let mut bad = bundle.clone();
        bad[at] ^= 0x10;
        let error = Attestor::open(&bad).unwrap_err();
        assert!(matches!(error, BundleError::Altered(_)), "{at}: {error}");
    }
    for len in [0, 4, 63, 64, 1000, bundle.len() - 1] {
        let error = Attestor::open(&bundle[..len]).unwrap_err();
        assert!(matches!(error, BundleError::Altered(_)), "{len}: {error}");
    }
}

/// The enclave of this computer, with a handle that it does not know. That is what one of
/// another computer is.
struct Elsewhere(SecureEnclave);

impl Elsewhere {
    /// Find keys again by handles of this format.
    fn load(handles: [&[u8]; 2]) -> Result<Self, HardwareError> {
        let [signing, opening] = handles.map(|handle| {
            let mut handle = handle.to_vec();
            let middle = handle.len() / 2;
            handle[middle] ^= 1;
            handle
        });
        SecureEnclave::load([&signing, &opening]).map(Self)
    }
}

impl HardwareSigner for Elsewhere {
    fn public_key(&self) -> [u8; 65] {
        self.0.public_key()
    }

    fn sealing_key(&self) -> [u8; 65] {
        self.0.sealing_key()
    }

    fn handles(&self) -> Result<[Vec<u8>; 2], HardwareError> {
        let mut handles = self.0.handles()?;
        for handle in &mut handles {
            let middle = handle.len() / 2;
            handle[middle] ^= 1;
        }
        Ok(handles)
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], HardwareError> {
        self.0.sign(message)
    }

    fn seal(&self, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, HardwareError> {
        self.0.seal(secret, context)
    }

    fn open(
        &self,
        sealed: &[u8],
        context: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, HardwareError> {
        self.0.open(sealed, context)
    }
}

#[test]
fn a_bundle_of_another_computer_is_told_from_an_altered_one() {
    let elsewhere = Elsewhere(SecureEnclave::generate().unwrap());
    let (attestor, bundle) = Attestor::create_in(Box::new(elsewhere)).unwrap();
    let error = Attestor::open(&bundle).unwrap_err();
    assert!(matches!(error, BundleError::Foreign(_)), "{error}");
    // What it has signed can still be verified, which is all that anybody else can do.
    let seal = attestor.seal(DOMAIN, &digest()).unwrap();
    let keys = Attestor::public_keys_of(&bundle).unwrap();
    assert!(keys.check(DOMAIN, &digest(), &seal.0).all());
}

#[test]
fn a_bundle_of_other_hardware_opens_again_with_that_hardware_only() {
    let hardware = Elsewhere(SecureEnclave::generate().unwrap());
    let (attestor, bundle) = Attestor::create_in(Box::new(hardware)).unwrap();
    let seal = attestor.seal(DOMAIN, &digest()).unwrap();
    drop(attestor);
    let again = Attestor::open_in(&bundle, |handles| Ok(Box::new(Elsewhere::load(handles)?)));
    let again = again.unwrap();
    again.check(DOMAIN, &digest(), &seal).unwrap();
    let second = again.seal(DOMAIN, &digest()).unwrap();
    let keys = Attestor::public_keys_of(&bundle).unwrap();
    assert!(keys.check(DOMAIN, &digest(), &second.0).all());

    // Handles of another format are refused, and so are keys that are not those of the bundle.
    let error = Attestor::open(&bundle).unwrap_err();
    assert!(matches!(error, BundleError::Foreign(_)), "{error}");
    let error = Attestor::open_in(&bundle, |_| Ok(Box::new(SecureEnclave::generate()?)));
    let error = error.unwrap_err();
    assert!(matches!(error, BundleError::Altered(_)), "{error}");
}
