// SPDX-License-Identifier: Apache-2.0
//! What the answers of the host mean.

/// The number of the refusal in `ivm_proto` for what is about an earlier epoch.
pub const STALE_EPOCH: u64 = 14;
/// The number of the refusal in `ivm_proto` if something else was accepted already.
pub const ALREADY_COMMITTED: u64 = 22;

/// What the memory for an answer is filled with before a call. The kernel only writes what
/// there is, and says how long an answer is, but not how long the reason of a refusal is. A
/// reason is UTF-8, in which there is no such byte, not even if it was cut off. There can be
/// zeros in it, though.
pub const UNUSED: u8 = 0xff;

/// The length of the reason that is in the memory for an answer.
pub fn reason_len(answer: &[u8]) -> usize {
    let end = answer.iter().position(|&b| b == UNUSED);
    end.unwrap_or(answer.len())
}

/// The number of a verdict, and the reason for it. `None` if the answer is anything else, or
/// has more in it. The reason is still in the answer: whoever asks again and again must not
/// need more memory each time, so only one that is kept is worth a copy.
pub fn verdict(answer: &[u8]) -> Option<(u8, &[u8])> {
    let (&number, rest) = answer.split_first()?;
    let (len, reason) = rest.split_first_chunk()?;
    (u32::from_le_bytes(*len) as usize == reason.len()).then_some((number, reason))
}

/// An executable that somebody has asked the host to commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Submission {
    /// The epoch that it was submitted in.
    pub epoch: u64,
    /// The digest of the executable.
    pub artifact: [u8; 32],
}

/// Whether a submission is final, though to commit it seems to have failed with the refusal
/// `why`, or with none of the host: it can be that only the answer was lost. `None` if nobody
/// can tell.
///
/// `state` asks for the epoch, and for the executable that was accepted. That this is the same
/// one does not mean that the submission was accepted: another source can make the same
/// executable, and the host has accepted the claims about only one of them. But it knows the
/// submissions apart. If it is asked to commit the one again that it has accepted, which is
/// what `ask_again` does, it agrees, and changes nothing. It refuses all others.
pub fn is_committed<E>(
    own: &Submission,
    why: Option<u64>,
    state: impl FnOnce() -> Result<(u64, Option<[u8; 32]>), E>,
    ask_again: impl FnOnce() -> Result<(), Option<u64>>,
) -> Result<Option<bool>, E> {
    // The host has looked at this submission. If it were final, it would have agreed, and if it
    // is of another epoch, it was not before, as nobody has asked.
    if let Some(STALE_EPOCH | ALREADY_COMMITTED) = why {
        return Ok(Some(false));
    }
    let (epoch, accepted) = state()?;
    if accepted != Some(own.artifact) {
        // In another epoch, the purpose can be another one, and what was accepted for the last
        // one is not said any more.
        return Ok((epoch == own.epoch).then_some(false));
    }
    Ok(match ask_again() {
        Ok(()) => Some(true),
        Err(Some(ALREADY_COMMITTED)) => Some(false),
        // Also if the epoch is over: it can have been accepted before that.
        Err(_) => None,
    })
}
