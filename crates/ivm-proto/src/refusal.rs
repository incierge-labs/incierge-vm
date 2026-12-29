// SPDX-License-Identifier: Apache-2.0
//! Refusals that a program can act on without reading prose.

use serde::{Deserialize, Deserializer, Serialize};

use crate::identity::Epoch;
use crate::intent::InvalidFrame;
use crate::wag::WagError;

/// Why something was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RefusalCode {
    /// The request itself makes no sense.
    InvalidRequest,
    NotFound,
    AlreadyExists,
    /// The kernel did not say who the peer is, or it is another user.
    PeerNotAdmitted,
    /// The peer is not the agent that this belongs to.
    IdentityMismatch,
    /// Policy withholds this operation even from its usual owner.
    PermissionDenied,
    /// Only the operator of the host may do this.
    OperatorRequired,
    BudgetExceeded,
    ScopeDenied,
    IrreversibleDenied,
    MonotonicityViolation,
    GrantExpired,
    GrantSettled,
    /// A limit other than money: tokens, VMs, or the capacity of the host.
    ResourceLimit,
    ResourceExhausted,
    /// The goal or the rights have changed since.
    StaleEpoch,
    /// A branch that nobody has accepted tried to commit or act irreversibly.
    UncommittedBranch,
    /// The effect is of a worse class than the caller has declared.
    EffectUnderstated,
    /// The number was used for another call.
    SequenceConflict,
    /// The same call is being made at this moment.
    InProgress,
    /// The execution waits for an event.
    Suspended,
    /// The state of the task does not permit this.
    WrongState,
    /// No verifier has accepted this artifact.
    NotVerified,
    /// Something else was accepted already.
    AlreadyCommitted,
    /// It may or may not have happened outside.
    OutcomeUnknown,
    /// The external service refused.
    ExternalFailure,
    KillSwitchEngaged,
    /// Contents of this type may not leave, or are not what they claim to be.
    MediaDenied,
    /// The device was disconnected, or the machine is not the one that has attached to
    /// it: it was restored or copied since.
    Disconnected,
    /// Machines in this role do not have such a device.
    NoDevice,
    /// What the decision depends on cannot be read or trusted.
    Unmeasurable,
    Internal,
}

/// What the caller can do about a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NextAction {
    /// Try the same again later.
    Wait,
    /// Correct the request; repeating it is of no use.
    FixRequest,
    /// Ask for less: a cheaper call, fewer scopes, a smaller task.
    ReduceScope,
    /// Continue with another model.
    SwitchModel,
    /// Get a grant that covers this.
    RequestGrant,
    /// Read the current state, and decide anew.
    Observe,
    /// Submit the result and have it verified.
    SubmitForVerification,
    /// Find out what has become of effects that were not confirmed.
    Reconcile,
    /// Resume the execution, or wait for the event that does.
    Resume,
    /// Leave the decision to a human.
    AskHuman,
}

/// A refusal, and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[error("{refusal_code:?}: {failed_invariant}")]
pub struct ActionableRefusal {
    pub refusal_code: RefusalCode,
    /// The epoch of the task in question. `None` if there is none.
    pub current_epoch: Option<Epoch>,
    /// What is left of the grant in question. `None` if there is none, or if it
    /// cannot be told, which does not mean that it is zero.
    pub remaining_budget_micro_usd: Option<u64>,
    /// The condition that did not hold.
    pub failed_invariant: String,
    /// Never empty. The first is the most promising.
    #[serde(deserialize_with = "at_least_one")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub allowed_next_actions: Vec<NextAction>,
}

fn at_least_one<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<NextAction>, D::Error> {
    let actions = Vec::deserialize(deserializer)?;
    if actions.is_empty() {
        return Err(serde::de::Error::custom("a refusal needs a next action"));
    }
    Ok(actions)
}

impl ActionableRefusal {
    pub fn new(code: RefusalCode, failed_invariant: impl Into<String>) -> Self {
        Self {
            refusal_code: code,
            current_epoch: None,
            remaining_budget_micro_usd: None,
            failed_invariant: failed_invariant.into(),
            allowed_next_actions: code.next_actions().to_vec(),
        }
    }

    #[must_use]
    pub fn at(mut self, epoch: Epoch) -> Self {
        self.current_epoch = Some(epoch);
        self
    }

    pub fn unmeasurable(detail: impl Into<String>) -> Self {
        Self::new(RefusalCode::Unmeasurable, detail)
    }
}

impl NextAction {
    const ALL: [Self; 10] = [
        Self::Wait,
        Self::FixRequest,
        Self::ReduceScope,
        Self::SwitchModel,
        Self::RequestGrant,
        Self::Observe,
        Self::SubmitForVerification,
        Self::Reconcile,
        Self::Resume,
        Self::AskHuman,
    ];

    /// One bit for each of `actions`, for binary replies. The order is lost.
    pub fn bits(actions: &[Self]) -> u32 {
        let bit = |a: &Self| Self::ALL.iter().position(|b| a == b).map_or(0, |n| 1 << n);
        actions.iter().map(bit).fold(0, |all, bit| all | bit)
    }

    pub fn from_bits(bits: u32) -> Vec<Self> {
        let set = |(n, _): &(usize, Self)| bits & 1 << n != 0;
        Self::ALL
            .into_iter()
            .enumerate()
            .filter(set)
            .map(|(_, a)| a)
            .collect()
    }
}

impl RefusalCode {
    /// In the order of their numbers in binary replies, which start with 1. New ones go
    /// to the end.
    const ALL: [Self; 32] = [
        Self::InvalidRequest,
        Self::NotFound,
        Self::AlreadyExists,
        Self::PeerNotAdmitted,
        Self::IdentityMismatch,
        Self::OperatorRequired,
        Self::BudgetExceeded,
        Self::ScopeDenied,
        Self::IrreversibleDenied,
        Self::MonotonicityViolation,
        Self::GrantExpired,
        Self::GrantSettled,
        Self::ResourceLimit,
        Self::StaleEpoch,
        Self::UncommittedBranch,
        Self::EffectUnderstated,
        Self::SequenceConflict,
        Self::InProgress,
        Self::Suspended,
        Self::WrongState,
        Self::NotVerified,
        Self::AlreadyCommitted,
        Self::OutcomeUnknown,
        Self::ExternalFailure,
        Self::KillSwitchEngaged,
        Self::MediaDenied,
        Self::Disconnected,
        Self::NoDevice,
        Self::Unmeasurable,
        Self::Internal,
        Self::ResourceExhausted,
        Self::PermissionDenied,
    ];

    /// Its number in binary replies. Never zero, which stands for success.
    pub fn code(self) -> u8 {
        let index = Self::ALL.iter().position(|&c| c == self);
        index.expect("ALL has every code") as u8 + 1
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.get(usize::from(code.checked_sub(1)?)).copied()
    }

    /// What generally helps.
    pub fn next_actions(self) -> &'static [NextAction] {
        use NextAction::*;
        match self {
            Self::InvalidRequest | Self::AlreadyExists | Self::SequenceConflict => &[FixRequest],
            Self::NotFound | Self::WrongState | Self::AlreadyCommitted => &[Observe, FixRequest],
            Self::PeerNotAdmitted | Self::IdentityMismatch | Self::PermissionDenied => {
                &[FixRequest, AskHuman]
            }
            Self::OperatorRequired | Self::KillSwitchEngaged => &[AskHuman],
            Self::BudgetExceeded => &[ReduceScope, SwitchModel, RequestGrant, AskHuman],
            Self::ScopeDenied | Self::IrreversibleDenied | Self::MonotonicityViolation => {
                &[ReduceScope, RequestGrant, AskHuman]
            }
            Self::GrantExpired | Self::GrantSettled => &[RequestGrant, AskHuman],
            Self::ResourceExhausted => &[ReduceScope, Reconcile, AskHuman],
            Self::ResourceLimit => &[Wait, SwitchModel, ReduceScope],
            Self::StaleEpoch => &[Observe],
            Self::UncommittedBranch | Self::NotVerified => &[SubmitForVerification],
            Self::EffectUnderstated => &[FixRequest, Observe],
            Self::InProgress => &[Wait],
            Self::Suspended => &[Resume, Wait],
            Self::OutcomeUnknown => &[Reconcile, AskHuman],
            Self::ExternalFailure => &[Observe, FixRequest, AskHuman],
            Self::MediaDenied => &[FixRequest, RequestGrant, AskHuman],
            Self::Disconnected => &[Resume, Wait],
            Self::NoDevice => &[AskHuman],
            Self::Unmeasurable | Self::Internal => &[AskHuman],
        }
    }
}

impl From<InvalidFrame> for ActionableRefusal {
    fn from(e: InvalidFrame) -> Self {
        let code = match e {
            InvalidFrame::UNDERSTATED => RefusalCode::EffectUnderstated,
            _ => RefusalCode::InvalidRequest,
        };
        Self::new(code, e.to_string())
    }
}

impl From<&WagError> for ActionableRefusal {
    fn from(error: &WagError) -> Self {
        let code = match error {
            WagError::BudgetExceeded { .. } => RefusalCode::BudgetExceeded,
            WagError::MonotonicityViolation { .. } => RefusalCode::MonotonicityViolation,
            WagError::Unmeasurable { .. } => RefusalCode::Unmeasurable,
            WagError::ScopeDenied { .. } => RefusalCode::ScopeDenied,
            WagError::IrreversibleDenied { .. } => RefusalCode::IrreversibleDenied,
            WagError::Expired { .. } => RefusalCode::GrantExpired,
            WagError::AlreadySettled { .. } => RefusalCode::GrantSettled,
            WagError::UnsettledChildren { .. } => RefusalCode::WrongState,
            WagError::DuplicateGrant { .. } => RefusalCode::AlreadyExists,
            WagError::InvalidGrant { .. } => RefusalCode::InvalidRequest,
        };
        let mut refusal = Self::new(code, error.to_string());
        if let WagError::BudgetExceeded { available, .. } = error {
            refusal.remaining_budget_micro_usd = Some(*available);
        }
        refusal
    }
}

impl From<WagError> for ActionableRefusal {
    fn from(error: WagError) -> Self {
        Self::from(&error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_has_exactly_the_documented_fields() {
        let refusal = ActionableRefusal::from(WagError::BudgetExceeded {
            requested: 5,
            available: 3,
        })
        .at(Epoch(2));
        assert_eq!(
            serde_json::to_value(&refusal).unwrap(),
            serde_json::json!({
                "refusal_code": "budget_exceeded",
                "current_epoch": 2,
                "remaining_budget_micro_usd": 3,
                "failed_invariant": "budget exceeded: requested 5 micro-USD, 3 available",
                "allowed_next_actions":
                    ["reduce_scope", "switch_model", "request_grant", "ask_human"],
            })
        );
    }

    #[test]
    fn a_refusal_without_a_next_action_is_not_deserialized() {
        let refusal = ActionableRefusal::new(RefusalCode::StaleEpoch, "the epoch is current");
        let mut value = serde_json::to_value(&refusal).unwrap();
        let parse = serde_json::from_value::<ActionableRefusal>;
        assert_eq!(parse(value.clone()).unwrap(), refusal);
        value["allowed_next_actions"] = serde_json::json!([]);
        let error = parse(value.clone()).unwrap_err().to_string();
        assert!(error.contains("next action"), "{error}");
        value
            .as_object_mut()
            .unwrap()
            .remove("allowed_next_actions");
        assert!(parse(value).is_err());
    }

    #[test]
    fn an_unreadable_ledger_is_not_an_empty_budget() {
        let unreadable = ActionableRefusal::from(WagError::unmeasurable("gone"));
        assert_eq!(unreadable.refusal_code, RefusalCode::Unmeasurable);
        assert_eq!(unreadable.remaining_budget_micro_usd, None);
        let empty = ActionableRefusal::from(WagError::BudgetExceeded {
            requested: 1,
            available: 0,
        });
        assert_eq!(empty.remaining_budget_micro_usd, Some(0));
        assert_ne!(unreadable.allowed_next_actions, empty.allowed_next_actions);
    }
}
