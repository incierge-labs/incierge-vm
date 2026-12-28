// SPDX-License-Identifier: Apache-2.0
//! WAG capability grants.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Whether an action's effects can be undone. As a grant field it is the most
/// permissive class of action the holder may perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    Reversible,
    Irreversible,
}

/// A bounded capability. A child grant may only narrow its parent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WagGrant {
    /// Unique grant id.
    pub jti: String,
    /// `None` for a root grant.
    pub parent_jti: Option<String>,
    pub tool_scopes: BTreeSet<String>,
    pub reversibility: Reversibility,
    /// The grant is expired once `now >= exp_unix`.
    pub exp_unix: u64,
    pub cost_cap_micro_usd: u64,
}

impl WagGrant {
    /// Check that `self` widens nothing relative to `parent`. Budget is checked
    /// by the ledger, since it depends on what the parent already committed.
    pub fn check_narrows(&self, parent: &WagGrant) -> Result<(), WagError> {
        let reason = if !self.tool_scopes.is_subset(&parent.tool_scopes) {
            MonotonicityReason::ToolScopes
        } else if self.exp_unix > parent.exp_unix {
            MonotonicityReason::Expiry
        } else if self.reversibility == Reversibility::Irreversible
            && parent.reversibility == Reversibility::Reversible
        {
            MonotonicityReason::Reversibility
        } else {
            return Ok(());
        };
        Err(WagError::MonotonicityViolation { reason })
    }

    /// Check that this grant covers an action. Expiry, settlement and budget
    /// are checked by the ledger, since they depend on its state.
    pub fn check_permits(&self, tool: &str, action: Reversibility) -> Result<(), WagError> {
        if !self.tool_scopes.contains(tool) {
            return Err(WagError::ScopeDenied {
                jti: self.jti.clone(),
                tool: tool.into(),
            });
        }
        if action == Reversibility::Irreversible && self.reversibility == Reversibility::Reversible
        {
            return Err(WagError::IrreversibleDenied {
                jti: self.jti.clone(),
            });
        }
        Ok(())
    }
}

/// The attribute a child grant tried to widen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MonotonicityReason {
    ToolScopes,
    Expiry,
    Reversibility,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "code", rename_all = "snake_case")]
#[non_exhaustive]
pub enum WagError {
    #[error("budget exceeded: requested {requested} micro-USD, {available} available")]
    BudgetExceeded { requested: u64, available: u64 },
    #[error("child grant widens its parent: {reason:?}")]
    MonotonicityViolation { reason: MonotonicityReason },
    /// The state needed to decide is missing or untrustworthy. This is not an
    /// ordinary denial: callers must stop rather than assume any budget.
    #[error("unmeasurable: {detail}")]
    Unmeasurable { detail: String },
    #[error("grant {jti} does not include tool scope {tool:?}")]
    ScopeDenied { jti: String, tool: String },
    #[error("grant {jti} only permits reversible actions")]
    IrreversibleDenied { jti: String },
    #[error("grant {jti} expired")]
    Expired { jti: String },
    #[error("grant {jti} is already settled")]
    AlreadySettled { jti: String },
    #[error("grant {jti} still has unsettled children")]
    UnsettledChildren { jti: String },
    #[error("grant {jti} already exists")]
    DuplicateGrant { jti: String },
    #[error("invalid grant: {detail}")]
    InvalidGrant { detail: String },
}

impl WagError {
    pub(crate) fn unmeasurable(detail: impl Into<String>) -> Self {
        Self::Unmeasurable {
            detail: detail.into(),
        }
    }
}
