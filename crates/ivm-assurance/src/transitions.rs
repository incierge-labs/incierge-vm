// SPDX-License-Identifier: Apache-2.0
//! All transitions of a candidate for the result of a task, in one table.
//!
//! What is not in [`TRANSITIONS`] is refused, and changes nothing. The table says nothing
//! about how the Done Gate and the ledger work, so it can be compared to them: the tests give
//! the same random inputs to both.

use std::collections::BTreeSet;

/// How far a candidate has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// It was made, and not handed in.
    Made,
    Submitted,
    /// Both the oracles of the host and the verifier say so.
    Passed,
    Failed,
    /// It was judged, and nobody knows: `UNMEASURABLE`.
    Unknown,
    Accepted,
    /// Of an epoch that has passed.
    Stale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Input {
    Submit,
    JudgedPass,
    JudgedFail,
    /// The verifier was stopped, has crashed or has said nothing, or the host cannot tell.
    NotJudged,
    Commit,
    /// Another purpose, or a new epoch for any other reason.
    NextEpoch,
}

impl Phase {
    pub const ALL: [Self; 7] = [
        Self::Made,
        Self::Submitted,
        Self::Passed,
        Self::Failed,
        Self::Unknown,
        Self::Accepted,
        Self::Stale,
    ];
}

impl Input {
    pub const ALL: [Self; 6] = [
        Self::Submit,
        Self::JudgedPass,
        Self::JudgedFail,
        Self::NotJudged,
        Self::Commit,
        Self::NextEpoch,
    ];
}

pub const TRANSITIONS: &[(Phase, Input, Phase)] = &[
    (Phase::Made, Input::Submit, Phase::Submitted),
    (Phase::Made, Input::NextEpoch, Phase::Stale),
    // Handing in the same again is answered, and is no second candidate.
    (Phase::Submitted, Input::Submit, Phase::Submitted),
    (Phase::Submitted, Input::JudgedPass, Phase::Passed),
    (Phase::Submitted, Input::JudgedFail, Phase::Failed),
    (Phase::Submitted, Input::NotJudged, Phase::Unknown),
    (Phase::Submitted, Input::NextEpoch, Phase::Stale),
    (Phase::Passed, Input::Submit, Phase::Passed),
    (Phase::Passed, Input::Commit, Phase::Accepted),
    (Phase::Passed, Input::NextEpoch, Phase::Stale),
    (Phase::Failed, Input::Submit, Phase::Failed),
    (Phase::Failed, Input::NextEpoch, Phase::Stale),
    // Only that nothing is known can be made up for.
    (Phase::Unknown, Input::Submit, Phase::Unknown),
    (Phase::Unknown, Input::JudgedPass, Phase::Passed),
    (Phase::Unknown, Input::JudgedFail, Phase::Failed),
    (Phase::Unknown, Input::NotJudged, Phase::Unknown),
    (Phase::Unknown, Input::NextEpoch, Phase::Stale),
    (Phase::Accepted, Input::Submit, Phase::Accepted),
    // The same receipt again.
    (Phase::Accepted, Input::Commit, Phase::Accepted),
    (Phase::Accepted, Input::NextEpoch, Phase::Stale),
    (Phase::Stale, Input::NextEpoch, Phase::Stale),
];

/// Where `input` leads to, or `None` if it is refused.
pub fn next(phase: Phase, input: Input) -> Option<Phase> {
    let mut found = TRANSITIONS.iter().filter(|t| (t.0, t.1) == (phase, input));
    found.next().map(|t| t.2)
}

/// All phases that `from` can lead to with inputs that satisfy `permitted`.
pub fn reachable(from: Phase, permitted: impl Fn(Input) -> bool) -> BTreeSet<Phase> {
    let mut found = BTreeSet::from([from]);
    loop {
        let steps = TRANSITIONS.iter();
        let steps = steps.filter(|t| found.contains(&t.0) && permitted(t.1));
        let more: BTreeSet<_> = steps.map(|t| t.2).collect();
        if more.is_subset(&found) {
            return found;
        }
        found.extend(more);
    }
}
