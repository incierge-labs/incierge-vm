// SPDX-License-Identifier: Apache-2.0
//! What is outside: services that the supervisor calls for workers, none of which it can
//! put back.

use ivm_devices::wag::Policy;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// It has certainly had no effect.
    #[error("refused: {0}")]
    Refused(String),
    /// It may or may not have had one, for instance because the response was lost.
    #[error("the outcome is unknown: {0}")]
    Unknown(String),
}

/// What a service says about an earlier call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// With its output, of any length, see [`ExternalService::perform`].
    Performed(Vec<u8>),
    /// It has not happened, and will not any more, even if the call is still on its way.
    NotPerformed,
    /// The service cannot tell.
    Unknown,
}

/// Something outside. Protocols are not known here: an adapter of Lv.1 implements this for
/// whatever there is.
///
/// Implementations have to limit the time that a call takes.
pub trait ExternalService: Send + Sync {
    /// Also the scope that a grant must include.
    fn name(&self) -> &str;

    fn policy(&self) -> Policy;

    /// `operation` is the same for each repetition of the same call. Services that can tell
    /// repetitions apart should be sent it.
    ///
    /// The output may be of any length, but not all of it is kept. A worker gets the first
    /// [`MAX_DATA`](ivm_proto::bus::MAX_DATA) bytes, and how long all of it is. The supervisor
    /// notes the first 448 KiB, and of what is longer than that also its length and digest, see
    /// [`Outcome::PerformedLong`](crate::canon::Outcome::PerformedLong).
    fn perform(&self, operation: &str, payload: &[u8]) -> Result<Vec<u8>, CallError>;

    /// Find out about an earlier call. Must not have an effect itself.
    fn lookup(&self, _operation: &str) -> Lookup {
        Lookup::Unknown
    }
}
