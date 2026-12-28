// SPDX-License-Identifier: Apache-2.0
use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("{call}: {status}")]
    Hypervisor {
        call: &'static str,
        status: HvStatus,
    },
    #[error("invalid guest region at {base:#x}, {size:#x} bytes: {reason}")]
    InvalidRegion {
        base: u64,
        size: usize,
        reason: &'static str,
    },
    #[error("{len:#x} bytes at guest address {ipa:#x} are not inside one RAM region")]
    OutOfBounds { ipa: u64, len: usize },
    #[error(transparent)]
    InvalidImage(#[from] crate::image::InvalidImage),
    #[error(transparent)]
    InvalidBoot(#[from] crate::os::InvalidBoot),
    #[error("{0}")]
    InvalidLinux(&'static str),
    #[error("allocating guest RAM: {0}")]
    Allocation(#[source] std::io::Error),
    #[error("copying guest RAM: kern_return_t {0}")]
    Snapshot(i32),
    #[error("{call}: {} ({code:#x})", crate::mach::describe(*code))]
    Mach { call: &'static str, code: i32 },
    #[error("the CPU time of a completed entry could not be measured")]
    UnmeasuredCpu,
    #[error("vCPU deadline: {0}")]
    Deadline(#[source] std::io::Error),
    #[error("checkpoint file: {0}")]
    File(#[source] std::io::Error),
    /// It was changed, cut off, or made by something else.
    #[error("invalid checkpoint: {0}")]
    InvalidCheckpoint(String),
    /// The other process does not have this RAM, or not for this process.
    #[error("the RAM is not on offer")]
    NotOffered,
    #[error("the system has no random numbers: {0}")]
    Randomness(String),
    #[error("the guest has left too much input unread")]
    SerialFull,
    #[error("the machine was terminated: {0:?}")]
    Terminated(crate::vcpu::Stop),
    /// A machine cannot get the execution of its original, nor an epoch that is not later.
    #[error("the {0} has passed")]
    Superseded(&'static str),
    /// There would soon be no later ones, and none could be saved.
    #[error("epoch {0} is too late to be assigned or saved")]
    EpochTooLate(ivm_proto::Epoch),
    #[error("{0} does not let the host read the RAM of a guest")]
    PrivateRam(&'static str),
    #[error("the vCPU has live SME state, which checkpoints do not cover")]
    SmeActive,
    /// The RAM or the registers of one machine could not be taken away from another. No
    /// guest runs on this VM any more.
    #[error("the VM is in an unknown state after an earlier error")]
    Condemned,
}

/// A failure code of Hypervisor.framework (`<arm64/hv/hv_kern_types.h>`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HvStatus(pub u32);

impl HvStatus {
    pub const ERROR: Self = Self(0xfae9_4001);
    pub const BUSY: Self = Self(0xfae9_4002);
    pub const BAD_ARGUMENT: Self = Self(0xfae9_4003);
    pub const ILLEGAL_GUEST_STATE: Self = Self(0xfae9_4004);
    pub const NO_RESOURCES: Self = Self(0xfae9_4005);
    pub const NO_DEVICE: Self = Self(0xfae9_4006);
    pub const DENIED: Self = Self(0xfae9_4007);
    pub const EXISTS: Self = Self(0xfae9_4008);
    pub const UNSUPPORTED: Self = Self(0xfae9_400f);
}

impl fmt::Display for HvStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match *self {
            Self::ERROR => "error",
            Self::BUSY => "busy",
            Self::BAD_ARGUMENT => "bad argument",
            Self::ILLEGAL_GUEST_STATE => "illegal guest state",
            Self::NO_RESOURCES => "no resources",
            Self::NO_DEVICE => "no device",
            Self::DENIED => "denied (is the com.apple.security.hypervisor entitlement missing?)",
            Self::EXISTS => "already exists",
            Self::UNSUPPORTED => "unsupported",
            _ => "unknown status",
        };
        write!(f, "{text} ({:#x})", self.0)
    }
}

impl fmt::Debug for HvStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
