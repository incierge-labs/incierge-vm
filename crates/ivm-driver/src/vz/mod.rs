// SPDX-License-Identifier: Apache-2.0
//! Virtual machines run by Apple's `Virtualization.framework`, through the
//! Swift library in `swift/vz-bridge`.
//!
//! The process needs the `com.apple.security.virtualization` entitlement;
//! without it every configuration is rejected.
#![allow(unsafe_code)]

mod sys;

use std::ffi::{CStr, CString, c_char};
use std::io::{self, PipeReader, PipeWriter};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VzError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The configuration was rejected; no machine exists.
    #[error("invalid configuration: {0}")]
    InvalidConfiguration(String),
    /// The machine's current state does not permit the operation.
    #[error("invalid state: {0}")]
    InvalidState(String),
    #[error("Virtualization.framework: {0}")]
    Framework(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// What the framework accepts on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VzLimits {
    pub min_vcpus: u32,
    pub max_vcpus: u32,
    pub min_memory_bytes: u64,
    pub max_memory_bytes: u64,
}

/// Whether this host can run virtual machines at all.
pub fn is_supported() -> bool {
    sys::ivm_vz_is_supported()
}

pub fn limits() -> VzLimits {
    let limits = sys::ivm_vz_get_limits();
    VzLimits {
        min_vcpus: limits.min_vcpus,
        max_vcpus: limits.max_vcpus,
        min_memory_bytes: limits.min_memory_bytes,
        max_memory_bytes: limits.max_memory_bytes,
    }
}

/// A machine that boots a Linux kernel image directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VzConfig {
    /// Uncompressed kernel image.
    pub kernel: PathBuf,
    pub initrd: Option<PathBuf>,
    pub command_line: String,
    pub disk: Option<VzDisk>,
    pub vcpus: u32,
    /// Must be a multiple of 1 MiB.
    pub memory_bytes: u64,
}

/// A raw disk image attached as a virtio block device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VzDisk {
    pub path: PathBuf,
    pub read_only: bool,
}

/// The host's ends of the pipes wired to the guest's virtio console.
#[derive(Debug)]
pub struct SerialPort {
    /// Bytes written here are received by the guest.
    pub input: PipeWriter,
    /// Bytes sent by the guest; ends once the machine has been dropped.
    pub output: PipeReader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VzState {
    Stopped,
    Running,
    Paused,
    Error,
    /// Between two of the other states, or one unknown to this crate.
    Transitional,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// The guest powered itself off.
    Guest,
    /// [`VzMachine::stop`] was called.
    Host,
    /// The machine failed to start or was terminated by an error.
    Error(String),
}

/// A virtual machine. Dropping it terminates the guest.
#[derive(Debug)]
pub struct VzMachine {
    raw: NonNull<sys::Machine>,
}

// SAFETY: the bridge allows calls from any thread, also concurrently.
unsafe impl Send for VzMachine {}
// SAFETY: as above.
unsafe impl Sync for VzMachine {}

impl VzMachine {
    /// Validate `config` and create a stopped machine whose virtio console is
    /// wired to the returned pipes.
    pub fn new(config: &VzConfig) -> Result<(Self, SerialPort), VzError> {
        let (guest_input, input) = io::pipe()?;
        let (output, guest_output) = io::pipe()?;
        let machine = Self::with_serial(config, &guest_input, &guest_output)?;
        // The machine has its own copies of the guest's ends, which are closed
        // here. This is what lets the host's ends notice that it is gone.
        Ok((machine, SerialPort { input, output }))
    }

    /// Like [`VzMachine::new`], with descriptors chosen by the caller. The guest
    /// receives what is readable from `input` and sends to `output`. Both are
    /// duplicated.
    pub fn with_serial(
        config: &VzConfig,
        input: &impl AsFd,
        output: &impl AsFd,
    ) -> Result<Self, VzError> {
        Self::create(config, None, input, output)
    }

    /// Like [`VzMachine::new`], for a machine that can be [saved](Self::save), and
    /// restored into another one with the same identity. That is in the file `identity`,
    /// which is created if it is not there.
    pub fn with_identity(
        config: &VzConfig,
        identity: &Path,
    ) -> Result<(Self, SerialPort), VzError> {
        let (guest_input, input) = io::pipe()?;
        let (output, guest_output) = io::pipe()?;
        let machine = Self::create(config, Some(identity), &guest_input, &guest_output)?;
        Ok((machine, SerialPort { input, output }))
    }

    fn create(
        config: &VzConfig,
        identity: Option<&Path>,
        input: &impl AsFd,
        output: &impl AsFd,
    ) -> Result<Self, VzError> {
        let kernel = c_path(&config.kernel)?;
        let initrd = config.initrd.as_deref().map(c_path).transpose()?;
        let command_line = c_string(config.command_line.as_bytes())?;
        let disk = config.disk.as_ref().map(|d| c_path(&d.path)).transpose()?;
        let identity = identity.map(c_path).transpose()?;
        let optional = |s: &Option<CString>| s.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        let spec = sys::Spec {
            kernel_path: kernel.as_ptr(),
            initrd_path: optional(&initrd),
            command_line: command_line.as_ptr(),
            disk_path: optional(&disk),
            disk_read_only: config.disk.as_ref().is_some_and(|d| d.read_only),
            vcpus: config.vcpus,
            memory_bytes: config.memory_bytes,
            serial_read_fd: input.as_fd().as_raw_fd(),
            serial_write_fd: output.as_fd().as_raw_fd(),
            identity_path: optional(&identity),
        };
        let mut raw = ptr::null_mut();
        // SAFETY: `spec` and everything it points to outlive the call, which
        // does not retain them, and the descriptors are open.
        check(|error| unsafe { sys::ivm_vz_machine_create(&spec, &mut raw, error) })?;
        let raw = NonNull::new(raw).expect("set on success");
        Ok(Self { raw })
    }

    /// Boot the guest. Returns once the machine is running.
    pub fn start(&self) -> Result<(), VzError> {
        // SAFETY: `raw` is valid until `self` is dropped. The same goes for the
        // other methods.
        check(|error| unsafe { sys::ivm_vz_machine_start(self.raw.as_ptr(), error) })
    }

    pub fn pause(&self) -> Result<(), VzError> {
        // SAFETY: see `start`.
        check(|error| unsafe { sys::ivm_vz_machine_pause(self.raw.as_ptr(), error) })
    }

    pub fn resume(&self) -> Result<(), VzError> {
        // SAFETY: see `start`.
        check(|error| unsafe { sys::ivm_vz_machine_resume(self.raw.as_ptr(), error) })
    }

    /// Terminate the guest without giving it a chance to shut down.
    pub fn stop(&self) -> Result<(), VzError> {
        // SAFETY: see `start`.
        check(|error| unsafe { sys::ivm_vz_machine_stop(self.raw.as_ptr(), error) })
    }

    /// Write the state of the machine, which must be paused, to a new file.
    pub fn save(&self, path: &Path) -> Result<(), VzError> {
        let path = c_path(path)?;
        // SAFETY: see `start`. The path is only read during the call.
        check(|error| unsafe { sys::ivm_vz_machine_save(self.raw.as_ptr(), path.as_ptr(), error) })
    }

    /// Instead of starting the machine, continue with a saved one of the same
    /// configuration and identity. It is paused.
    pub fn restore(&self, path: &Path) -> Result<(), VzError> {
        let path = c_path(path)?;
        // SAFETY: see `save`.
        check(|error| unsafe {
            sys::ivm_vz_machine_restore(self.raw.as_ptr(), path.as_ptr(), error)
        })
    }

    pub fn state(&self) -> VzState {
        // SAFETY: see `start`.
        match unsafe { sys::ivm_vz_machine_state(self.raw.as_ptr()) } {
            0 => VzState::Stopped,
            1 => VzState::Running,
            2 => VzState::Paused,
            3 => VzState::Error,
            _ => VzState::Transitional,
        }
    }

    /// Wait until the machine has stopped since it was last started. `None`
    /// means that it did not within `timeout`.
    pub fn wait(&self, timeout: Duration) -> Option<StopReason> {
        // Rounded up, as it is not to return early.
        let timeout_ms = timeout.as_nanos().div_ceil(1_000_000);
        let timeout_ms = u64::try_from(timeout_ms).unwrap_or(u64::MAX);
        let mut error = ptr::null_mut();
        // SAFETY: see `start`; `error` is a valid place for a pointer.
        let reason = unsafe { sys::ivm_vz_machine_wait(self.raw.as_ptr(), timeout_ms, &mut error) };
        let message = take_message(error);
        match reason {
            sys::NOT_STOPPED => None,
            sys::STOPPED_BY_GUEST => Some(StopReason::Guest),
            sys::STOPPED_BY_HOST => Some(StopReason::Host),
            _ => Some(StopReason::Error(message)),
        }
    }
}

impl Drop for VzMachine {
    fn drop(&mut self) {
        // SAFETY: `raw` came from `ivm_vz_machine_create`, and this is the last
        // use of it.
        unsafe { sys::ivm_vz_machine_destroy(self.raw.as_ptr()) }
    }
}

/// Call a bridge function and turn its status and message into a result.
fn check(call: impl FnOnce(*mut *mut c_char) -> i32) -> Result<(), VzError> {
    let mut error = ptr::null_mut();
    let status = call(&mut error);
    let message = take_message(error);
    Err(match status {
        sys::OK => return Ok(()),
        sys::INVALID_ARGUMENT => VzError::InvalidArgument(message),
        sys::INVALID_CONFIGURATION => VzError::InvalidConfiguration(message),
        sys::INVALID_STATE => VzError::InvalidState(message),
        _ => VzError::Framework(message),
    })
}

/// Copy and free a message set by the bridge; empty if there is none.
fn take_message(raw: *mut c_char) -> String {
    if raw.is_null() {
        return String::new();
    }
    // SAFETY: the bridge returns NUL-terminated strings owned by the caller,
    // and this function is the only one to receive them.
    let message = unsafe { CStr::from_ptr(raw) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: as above; not used afterwards.
    unsafe { sys::ivm_vz_string_free(raw) };
    message
}

fn c_path(path: &Path) -> Result<CString, VzError> {
    c_string(path.as_os_str().as_bytes())
}

fn c_string(bytes: &[u8]) -> Result<CString, VzError> {
    CString::new(bytes).map_err(|e| VzError::InvalidArgument(e.to_string()))
}
