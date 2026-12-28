// SPDX-License-Identifier: Apache-2.0
//! The Secure Enclave of Apple silicon.
#![allow(unsafe_code)]

mod sys;

use std::ffi::{CStr, c_char};
use std::ptr::{self, NonNull};

use zeroize::Zeroizing;

use crate::hardware::{HardwareError, HardwareSigner, PUBLIC_KEY_LEN, SIGNATURE_LEN, normalized};

/// How much longer something gets by sealing: public key, nonce and tag.
const SEAL_OVERHEAD: usize = PUBLIC_KEY_LEN + 12 + 16;
/// More than a handle has. They have 324 bytes in macOS 27.
const MAX_HANDLE: usize = 4096;

/// Two keys that were generated in the Secure Enclave and never leave it.
///
/// No entitlement is needed for this, and nothing is added to a keychain: the enclave
/// returns a handle, which are the keys as encrypted by itself, and forgets them.
pub struct SecureEnclave {
    keys: NonNull<sys::Keys>,
    public_key: [u8; PUBLIC_KEY_LEN],
    sealing_key: [u8; PUBLIC_KEY_LEN],
}

// SAFETY: the bridge permits calls from any thread, also at the same time. What the
// pointer refers to is immutable.
unsafe impl Send for SecureEnclave {}
// SAFETY: as above.
unsafe impl Sync for SecureEnclave {}

impl SecureEnclave {
    pub fn is_available() -> bool {
        sys::ivm_se_is_available()
    }

    pub fn generate() -> Result<Self, HardwareError> {
        // SAFETY: the bridge writes to `keys` and `error` only.
        Self::new(|keys, error| unsafe { sys::ivm_se_keys_create(keys, error) })
    }

    /// Find keys again by their [handles](HardwareSigner::handles).
    pub fn load([signing, opening]: [&[u8]; 2]) -> Result<Self, HardwareError> {
        let (signing, opening) = (borrowed(signing), borrowed(opening));
        // SAFETY: as above, and the handles are borrowed for the call.
        Self::new(|keys, error| unsafe { sys::ivm_se_keys_load(signing, opening, keys, error) })
    }

    fn new(
        make: impl FnOnce(*mut *mut sys::Keys, *mut *mut c_char) -> i32,
    ) -> Result<Self, HardwareError> {
        let mut keys = ptr::null_mut();
        check(|error| make(&raw mut keys, error))?;
        let mut loaded = Self {
            keys: NonNull::new(keys).expect("there are keys unless there is an error"),
            public_key: [0; _],
            sealing_key: [0; _],
        };
        let (signing, opening) = (
            loaded.public_key.as_mut_ptr(),
            loaded.sealing_key.as_mut_ptr(),
        );
        // SAFETY: both have the length that the bridge writes.
        check(|error| unsafe { sys::ivm_se_keys_public(keys, signing, opening, error) })?;
        Ok(loaded)
    }
}

impl HardwareSigner for SecureEnclave {
    fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public_key
    }

    fn sealing_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.sealing_key
    }

    fn handles(&self) -> Result<[Vec<u8>; 2], HardwareError> {
        let mut handles = [vec![0; MAX_HANDLE], vec![0; MAX_HANDLE]];
        let [mut signing, mut opening] = handles.each_mut().map(|h| buffer(h));
        check(|error| {
            let (signing, opening) = (&raw mut signing, &raw mut opening);
            // SAFETY: both buffers are borrowed mutably and as long as they say.
            unsafe { sys::ivm_se_keys_handles(self.keys.as_ptr(), signing, opening, error) }
        })?;
        handles[0].truncate(signing.len);
        handles[1].truncate(opening.len);
        Ok(handles)
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], HardwareError> {
        let mut signature = [0; SIGNATURE_LEN];
        let (message, to) = (borrowed(message), signature.as_mut_ptr());
        // SAFETY: `signature` has the length that the bridge writes.
        check(|error| unsafe { sys::ivm_se_sign(self.keys.as_ptr(), message, to, error) })?;
        normalized(&signature).ok_or_else(|| HardwareError::Rejected("this is no signature".into()))
    }

    fn seal(&self, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, HardwareError> {
        let mut sealed = vec![0; secret.len() + SEAL_OVERHEAD];
        let (secret, context) = (borrowed(secret), borrowed(context));
        let mut to = buffer(&mut sealed);
        check(|error| {
            // SAFETY: the buffer is borrowed mutably and as long as it says.
            unsafe { sys::ivm_se_seal(self.keys.as_ptr(), secret, context, &raw mut to, error) }
        })?;
        let len = to.len;
        sealed.truncate(len);
        Ok(sealed)
    }

    fn open(&self, sealed: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
        let mut secret = Zeroizing::new(vec![0; sealed.len()]);
        let (sealed, context) = (borrowed(sealed), borrowed(context));
        let mut to = buffer(&mut secret);
        check(|error| {
            // SAFETY: as in `seal`.
            unsafe { sys::ivm_se_open(self.keys.as_ptr(), sealed, context, &raw mut to, error) }
        })?;
        let len = to.len;
        secret.truncate(len);
        Ok(secret)
    }
}

impl Drop for SecureEnclave {
    fn drop(&mut self) {
        // SAFETY: this is the only owner.
        unsafe { sys::ivm_se_keys_destroy(self.keys.as_ptr()) };
    }
}

fn borrowed(bytes: &[u8]) -> sys::Bytes {
    sys::Bytes {
        bytes: bytes.as_ptr(),
        len: bytes.len(),
    }
}

fn buffer(bytes: &mut [u8]) -> sys::Buffer {
    sys::Buffer {
        bytes: bytes.as_mut_ptr(),
        len: bytes.len(),
    }
}

fn check(call: impl FnOnce(*mut *mut c_char) -> i32) -> Result<(), HardwareError> {
    let mut error = ptr::null_mut();
    let status = call(&raw mut error);
    let mut message = format!("status {status}");
    if !error.is_null() {
        // SAFETY: the bridge returns a C string that is to be freed like this.
        unsafe {
            message = CStr::from_ptr(error).to_string_lossy().into_owned();
            sys::ivm_se_string_free(error);
        }
    }
    match status {
        sys::OK => Ok(()),
        sys::UNAVAILABLE => Err(HardwareError::Unavailable(message)),
        _ => Err(HardwareError::Rejected(message)),
    }
}
