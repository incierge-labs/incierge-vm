// SPDX-License-Identifier: Apache-2.0
//! Declarations of `swift/enclave-bridge/include/enclave_bridge.h`, which documents them.

use std::ffi::c_char;
use std::marker::{PhantomData, PhantomPinned};

pub const OK: i32 = 0;
pub const UNAVAILABLE: i32 = 2;

#[repr(C)]
pub struct Buffer {
    pub bytes: *mut u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bytes {
    pub bytes: *const u8,
    pub len: usize,
}

#[repr(C)]
pub struct Keys {
    _opaque: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

unsafe extern "C" {
    pub safe fn ivm_se_is_available() -> bool;
    pub fn ivm_se_keys_create(keys: *mut *mut Keys, error: *mut *mut c_char) -> i32;
    pub fn ivm_se_keys_load(
        signing: Bytes,
        opening: Bytes,
        keys: *mut *mut Keys,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_se_keys_handles(
        keys: *mut Keys,
        signing: *mut Buffer,
        opening: *mut Buffer,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_se_keys_public(
        keys: *mut Keys,
        signing: *mut u8,
        opening: *mut u8,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_se_sign(
        keys: *mut Keys,
        message: Bytes,
        signature: *mut u8,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_se_seal(
        keys: *mut Keys,
        secret: Bytes,
        context: Bytes,
        sealed: *mut Buffer,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_se_open(
        keys: *mut Keys,
        sealed: Bytes,
        context: Bytes,
        secret: *mut Buffer,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_se_keys_destroy(keys: *mut Keys);
    pub fn ivm_se_string_free(string: *mut c_char);
}
