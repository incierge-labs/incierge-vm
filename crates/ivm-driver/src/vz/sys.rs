// SPDX-License-Identifier: Apache-2.0
//! Declarations of `swift/vz-bridge/include/vz_bridge.h`, which documents them.

use std::ffi::{c_char, c_int};
use std::marker::{PhantomData, PhantomPinned};

pub const OK: i32 = 0;
pub const INVALID_ARGUMENT: i32 = 1;
pub const INVALID_CONFIGURATION: i32 = 2;
pub const INVALID_STATE: i32 = 3;

pub const NOT_STOPPED: i32 = 0;
pub const STOPPED_BY_GUEST: i32 = 1;
pub const STOPPED_BY_HOST: i32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub min_vcpus: u32,
    pub max_vcpus: u32,
    pub min_memory_bytes: u64,
    pub max_memory_bytes: u64,
}

#[repr(C)]
pub struct Spec {
    pub kernel_path: *const c_char,
    pub initrd_path: *const c_char,
    pub command_line: *const c_char,
    pub disk_path: *const c_char,
    pub disk_read_only: bool,
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub serial_read_fd: c_int,
    pub serial_write_fd: c_int,
    pub identity_path: *const c_char,
}

#[repr(C)]
pub struct Machine {
    _opaque: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

unsafe extern "C" {
    pub safe fn ivm_vz_is_supported() -> bool;
    pub safe fn ivm_vz_get_limits() -> Limits;
    pub fn ivm_vz_machine_create(
        spec: *const Spec,
        machine: *mut *mut Machine,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_vz_machine_start(machine: *mut Machine, error: *mut *mut c_char) -> i32;
    pub fn ivm_vz_machine_pause(machine: *mut Machine, error: *mut *mut c_char) -> i32;
    pub fn ivm_vz_machine_resume(machine: *mut Machine, error: *mut *mut c_char) -> i32;
    pub fn ivm_vz_machine_stop(machine: *mut Machine, error: *mut *mut c_char) -> i32;
    pub fn ivm_vz_machine_save(
        machine: *mut Machine,
        path: *const c_char,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_vz_machine_restore(
        machine: *mut Machine,
        path: *const c_char,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_vz_machine_state(machine: *mut Machine) -> i32;
    pub fn ivm_vz_machine_wait(
        machine: *mut Machine,
        timeout_ms: u64,
        error: *mut *mut c_char,
    ) -> i32;
    pub fn ivm_vz_machine_destroy(machine: *mut Machine);
    pub fn ivm_vz_string_free(string: *mut c_char);
}
