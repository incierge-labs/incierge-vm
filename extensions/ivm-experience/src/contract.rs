// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use crate::{Result, policy::*};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::LazyLock};

pub const SCHEMA: &str = "ivm.experience_contract.v1";
// The publication scanner reserves short hyphenated and underscored task codes.
pub const TASK_FIELD: &str = concat!("task", "_id");

pub fn sha256(data: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(data))
}
pub(crate) fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?is)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|\z)",
        r"|[a-z][a-z0-9+.-]*://[^/\s]+@[^\s]*",
        r"|/(?:users|home)/[^/\s]+",
        r"|[\w.%+\-]+@[\w.-]+\.[\w-]+|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
        r#"|(?:\bsk-|ghp_|github_pat_|AKIA|AIza|eyJ|bearer\s+)[^\s"',;]+"#,
        r#"|(?:key|token|password|secret)\s*["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)"#
    ))
    .unwrap()
});

pub fn scrub_and_bound(s: &str, max: usize) -> String {
    PRIVATE
        .replace_all(s, "[redacted]")
        .chars()
        .take(max)
        .collect()
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RightsClass {
    MechanicalFact,
    ScrubbedDiffHunk,
    AnonymizedStructuralEdge,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum Provenance {
    #[default]
    Observed,
    Claimed,
    CourtVerified,
    Unmeasurable,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum AtomKind {
    #[default]
    PositiveReuse,
    NegativeConstraint,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReuseDisposition {
    ValidReuse,
    ReferenceOnly,
    Invalidated,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

pub(crate) const RECALLED: &str = "recalled memory re-extraction forbidden";

pub(crate) fn reject_recalled(v: &Value) -> Result<()> {
    match v {
        Value::Object(m) => {
            if m.get("is_recalled_context")
                .is_some_and(|flag| flag != false)
            {
                return Err(RECALLED.into());
            }
            m.values().try_for_each(reject_recalled)
        }
        Value::Array(items) => items.iter().try_for_each(reject_recalled),
        _ => Ok(()),
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Substrate {
    HostWorktree,
    IvmMicroVm,
    HistoricalReplay,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Unmeasurable,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreconditionSet {
    pub assumptions_digest: String,
    pub lockfile_digest: Option<String>,
    pub tree_digest: Option<String>,
    pub policy_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub court_policy_sha256: Option<String>,
    pub env_constraints: BTreeMap<String, String>,
}
pub type Delta = BTreeMap<String, [Option<String>; 2]>;
impl PreconditionSet {
    pub fn drift(&self, target: &Self) -> Delta {
        let mut delta = Delta::new();
        let mut compare = |key: &str, a: Option<&String>, b: Option<&String>| {
            if a != b {
                delta.insert(key.into(), [a.cloned(), b.cloned()]);
            }
        };
        compare(
            "assumptions_digest",
            Some(&self.assumptions_digest),
            Some(&target.assumptions_digest),
        );
        compare(
            "lockfile_digest",
            self.lockfile_digest.as_ref(),
            target.lockfile_digest.as_ref(),
        );
        compare(
            "tree_digest",
            self.tree_digest.as_ref(),
            target.tree_digest.as_ref(),
        );
        compare(
            "policy_version",
            Some(&self.policy_version),
            Some(&target.policy_version),
        );
        compare(
            "court_policy_sha256",
            self.court_policy_sha256.as_ref(),
            target.court_policy_sha256.as_ref(),
        );
        for k in self
            .env_constraints
            .keys()
            .chain(target.env_constraints.keys())
        {
            compare(
                &format!("env_constraints.{k}"),
                self.env_constraints.get(k),
                target.env_constraints.get(k),
            );
        }
        delta
    }
    pub(crate) fn check(&self) -> Result<()> {
        for digest in std::iter::once(&self.assumptions_digest)
            .chain(&self.lockfile_digest)
            .chain(&self.tree_digest)
            .chain(&self.court_policy_sha256)
        {
            if !hex(digest, 64) {
                return Err("invalid precondition digest".into());
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StateChange {
    pub before_digest: String,
    pub after_digest: String,
    pub delta_digest: String,
    pub files_changed: u32,
    pub changed_lines: u32,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionTelemetry {
    pub runner: String,
    pub model_family: String,
    pub epoch: u64,
    pub branch_id: String,
    pub duration_us: u64,
    pub cost_micro_usd: u64,
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub output_tokens: u64,
    pub retry_index: u32,
    pub reread_count: u32,
    pub handoff_from: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub verdict: Verdict,
    pub classification: Option<String>,
    pub failed_gate: Option<String>,
    pub violated_rules: Vec<String>,
    pub oracle_digest: String,
    pub evidence_digest: String,
    pub reason: String,
    pub scrubbed_hunks: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResolutionLink {
    pub subsequent_clean_commit_sha: String,
    pub clean_diff_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Value>,
}
impl ResolutionLink {
    pub(crate) fn check(&self) -> Result<()> {
        let commit = &self.subsequent_clean_commit_sha;
        if !(hex(commit, 40) || hex(commit, 64)) || !hex(&self.clean_diff_sha256, 64) {
            return Err("invalid clean commit or diff digest".into());
        }
        if let Some(src) = &self.source {
            reject_recalled(src)?;
            check_source(src)?;
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CausalLinks {
    pub unk0_edge_ids: Vec<String>,
    pub clean_resolution: Option<ResolutionLink>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reuse {
    pub eligible: bool,
    pub scope: String,
    pub invalidation_conditions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Fields {
    #[serde(skip)]
    inherited_owner: bool,
    #[serde(
        default,
        deserialize_with = "explicit_owner",
        skip_serializing_if = "String::is_empty"
    )]
    pub owner_id: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub actor: Actor,
    #[serde(default, skip_serializing_if = "is_default")]
    #[serde(alias = "stream_coordinates", alias = "stream")]
    pub coordinates: StreamCoordinates,
    #[serde(default, skip_serializing_if = "is_default")]
    pub lineage: BranchLineage,
    #[serde(default, skip_serializing_if = "is_default")]
    #[serde(alias = "visibility_plane")]
    pub visibility: VisibilityPlane,
    #[serde(default, skip_serializing_if = "is_default")]
    pub trust_tier: TrustTier,
    #[serde(default, skip_serializing_if = "is_default")]
    pub reuse_policy: ReusePolicy,
    #[serde(default, skip_serializing_if = "is_default")]
    pub training_policy: TrainingPolicy,
    #[serde(default, skip_serializing_if = "is_default")]
    pub historical: bool,

    pub schema: String,
    pub project_lane: String,
    pub rights_class: RightsClass,
    pub substrate: Substrate,
    #[serde(rename = "task\u{5f}id")]
    pub task: String,
    pub slice_id: Option<String>,
    // Omit defaults to preserve canonical v1 bytes and addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub provenance: Provenance,
    #[serde(default, skip_serializing_if = "is_default")]
    pub is_recalled_context: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_atom_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub atom_kind: AtomKind,
    pub parent_atom_id: Option<String>,
    pub purpose_digest: String,
    pub preconditions: PreconditionSet,
    pub state_change: StateChange,
    pub execution_telemetry: ExecutionTelemetry,
    pub verification: Verification,
    pub causal_links: CausalLinks,
    pub reuse: Reuse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Value>,
}

fn explicit_owner<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    let owner = String::deserialize(d)?;
    if owner.trim().is_empty() {
        return Err(serde::de::Error::custom("empty owner"));
    }
    Ok(owner)
}
// Preserve omission in historical records so replay reproduces v1 bytes and IDs.
// A changed custodian must always be encoded, even on a legacy-derived atom.
impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let mut f = Fields::deserialize(d)?;
        if f.owner_id.is_empty() {
            if f.has_extensions() {
                return Err(serde::de::Error::custom(
                    "explicit owner required for extended fields",
                ));
            }
            f.owner_id.clone_from(&f.project_lane);
            f.inherited_owner = true;
        }
        Ok(f)
    }
}
impl Serialize for Fields {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if self.inherited_owner && self.owner_id == self.project_lane {
            let mut wire = self.clone();
            wire.owner_id.clear();
            Fields::serialize(&wire, s)
        } else {
            Fields::serialize(self, s)
        }
    }
}
fn sensitive_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "password"
            | "token"
            | "secret"
            | "api_key"
            | "apikey"
            | "private_key"
            | "access_key"
    ) || ["_api_key", "_password", "_secret", "_token"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn check_source(v: &Value) -> Result<()> {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if matches!(
                    k.to_ascii_lowercase().as_str(),
                    "prompt"
                        | "completion"
                        | "prose"
                        | "model_output"
                        | "raw"
                        | "raw_model_prose"
                        | "model_prose"
                        | "raw_prose"
                        | "raw_output"
                        | "model_response"
                        | "raw_diff"
                        | "transcript"
                        | "messages"
                        | "response"
                        | "reasoning"
                        | "text"
                        | "content"
                        | "stdout"
                        | "stderr"
                ) && !(x["sha256"].as_str().is_some_and(|d| hex(d, 64))
                    && x.as_object().is_some_and(|m| {
                        m.keys().all(|n| {
                            matches!(
                                n.as_str(),
                                "sha256" | "size_bytes" | "media_type" | "redacted"
                            )
                        })
                    }))
                {
                    return Err("raw prose prohibited".into());
                }
                if sensitive_key(k) || PRIVATE.is_match(k) {
                    return Err("sensitive source key".into());
                }
                check_source(x)?;
            }
        }
        Value::Array(items) => {
            for x in items {
                check_source(x)?;
            }
        }
        Value::String(s) if PRIVATE.is_match(s) || s.chars().count() > 4096 => {
            return Err("unscrubbed source".into());
        }
        _ => (),
    }
    Ok(())
}

impl Fields {
    fn has_extensions(&self) -> bool {
        self.actor != Actor::default()
            || self.coordinates != StreamCoordinates::default()
            || self.lineage != BranchLineage::default()
            || self.reuse_policy != ReusePolicy::default()
            || self.training_policy != TrainingPolicy::default()
            || self.visibility != VisibilityPlane::WorkerVisible
            || self.trust_tier != TrustTier::RawInternal
            || self.historical
            || self.preconditions.court_policy_sha256.is_some()
    }
    pub fn new(project: &str, task: &str, substrate: Substrate) -> Self {
        let z = || "0".repeat(64);
        Self {
            schema: SCHEMA.into(),
            owner_id: project.into(),
            inherited_owner: false,
            actor: Default::default(),
            coordinates: Default::default(),
            lineage: Default::default(),
            visibility: Default::default(),
            trust_tier: Default::default(),
            reuse_policy: Default::default(),
            training_policy: Default::default(),
            historical: Default::default(),

            project_lane: project.into(),
            task: task.into(),
            substrate,
            rights_class: RightsClass::MechanicalFact,
            slice_id: None,
            touched_paths: Vec::new(),
            provenance: Provenance::Observed,
            is_recalled_context: false,
            supersedes_atom_id: None,
            atom_kind: AtomKind::PositiveReuse,
            parent_atom_id: None,
            purpose_digest: z(),
            preconditions: PreconditionSet {
                assumptions_digest: z(),
                lockfile_digest: None,
                tree_digest: None,
                policy_version: String::new(),
                court_policy_sha256: None,
                env_constraints: BTreeMap::new(),
            },
            state_change: StateChange {
                before_digest: z(),
                after_digest: z(),
                delta_digest: z(),
                files_changed: 0,
                changed_lines: 0,
            },
            execution_telemetry: ExecutionTelemetry::default(),
            verification: Verification {
                verdict: Verdict::Unmeasurable,
                classification: None,
                failed_gate: None,
                violated_rules: vec![],
                oracle_digest: z(),
                evidence_digest: z(),
                reason: String::new(),
                scrubbed_hunks: vec![],
            },
            causal_links: CausalLinks::default(),
            reuse: Reuse::default(),
            source: None,
        }
    }
    pub(crate) fn base_disposition(&self) -> ReuseDisposition {
        use ReuseDisposition::*;
        if self.lineage.disposition == BranchDisposition::UnmeasurableAbort {
            return Invalidated;
        }
        if self.historical
            && self.verification.verdict != Verdict::Unmeasurable
            && self.provenance != Provenance::Unmeasurable
        {
            return ReferenceOnly;
        }
        match (self.provenance, self.atom_kind, self.verification.verdict) {
            (Provenance::Unmeasurable, _, _) | (_, _, Verdict::Unmeasurable) => Invalidated,
            (Provenance::Observed | Provenance::Claimed, _, _) => ReferenceOnly,
            (Provenance::CourtVerified, AtomKind::PositiveReuse, Verdict::Pass)
            | (Provenance::CourtVerified, AtomKind::NegativeConstraint, Verdict::Fail)
                if self.reuse.eligible
                    && !(self.lineage.disposition == BranchDisposition::RolledBack
                        && self.verification.verdict == Verdict::Pass) =>
            {
                ValidReuse
            }
            _ => Invalidated,
        }
    }

    fn check_context(&self) -> Result<()> {
        let v = &self.verification;
        if self.provenance == Provenance::CourtVerified
            && [&v.oracle_digest, &v.evidence_digest]
                .iter()
                .any(|s| !hex(s, 64) || s.bytes().all(|b| b == b'0'))
        {
            return Err("CourtVerified requires nonzero oracle and evidence digests".into());
        }

        if self.is_recalled_context {
            return Err(RECALLED.into());
        }
        if let Some(src) = &self.source {
            reject_recalled(src)?;
        }
        Ok(())
    }

    fn id(&self) -> Result<String> {
        self.check_context()?;
        if self.rights_class == RightsClass::AnonymizedStructuralEdge {
            self.check_edge()?;
        } else if self.project_lane.contains(':') {
            return Err("reserved lane".into());
        }
        if let Some(id) = &self.supersedes_atom_id
            && !id.strip_prefix("EA-").is_some_and(|s| hex(s, 64))
        {
            return Err("invalid superseded atom address".into());
        }
        let v = &self.verification;
        let c = &self.coordinates;
        if self.trust_tier != TrustTier::RawInternal
            && (self.source.is_some()
                || !v.scrubbed_hunks.is_empty()
                || self.rights_class == RightsClass::ScrubbedDiffHunk
                || (self.rights_class != RightsClass::AnonymizedStructuralEdge
                    && !self.touched_paths.is_empty()))
        {
            return Err("structural trust excludes raw sources, paths and hunks".into());
        }
        if self.owner_id.trim().is_empty()
            || c.host_id.trim().is_empty()
            || c.stream_id.trim().is_empty()
            || c.prev_epoch_tail_sha256
                .as_ref()
                .is_some_and(|d| !hex(d, 64) || d.bytes().all(|b| b == b'0'))
            || self
                .lineage
                .parent_snapshot_id
                .as_ref()
                .is_some_and(|id| id.trim().is_empty())
            || self
                .reuse_policy
                .allowed_runners
                .iter()
                .any(|r| r.trim().is_empty())
            || (!self.actor.runner_id.is_empty()
                && !self.execution_telemetry.runner.is_empty()
                && self.actor.runner_id != self.execution_telemetry.runner)
        {
            return Err("invalid authority, runner or coordinates".into());
        }
        if self.schema != SCHEMA
            || self.project_lane.trim().is_empty()
            || self.task.trim().is_empty()
        {
            return Err("contract schema, project lane and task required".into());
        }
        if self.causal_links.clean_resolution.is_some() {
            return Err("append a separate Class A resolution".into());
        }
        if v.verdict != Verdict::Pass && v.reason.trim().is_empty() {
            return Err("non-pass requires reason".into());
        }
        if (v.verdict == Verdict::Unmeasurable || self.provenance == Provenance::Unmeasurable)
            && self.reuse.eligible
        {
            return Err("Unmeasurable cannot be reused".into());
        }
        if !matches!(
            v.classification.as_deref(),
            None | Some("Class A" | "Class B" | "Class C_unproved")
        ) {
            return Err("unknown classification".into());
        }
        if !v.scrubbed_hunks.is_empty() && self.rights_class != RightsClass::ScrubbedDiffHunk {
            return Err("diff hunk rights required".into());
        }
        self.preconditions.check()?;
        let state = &self.state_change;
        for digest in [
            &self.purpose_digest,
            &state.before_digest,
            &state.after_digest,
            &state.delta_digest,
            &v.oracle_digest,
            &v.evidence_digest,
        ] {
            if !hex(digest, 64) {
                return Err("expected lowercase SHA-256".into());
            }
        }
        if let Some(src) = &self.source {
            check_source(src)?;
            if src.get("schema").is_some() {
                crate::metrology::check_origin(self, src)?;
            } else if self.substrate == Substrate::IvmMicroVm {
                crate::spine::check_origin(src)?;
            } else {
                return Err("unknown source format".into());
            }
        }
        if self
            .preconditions
            .env_constraints
            .keys()
            .any(|k| sensitive_key(k))
        {
            return Err("sensitive environment constraint".into());
        }
        let t = &self.execution_telemetry;
        for s in [
            &self.owner_id,
            &self.actor.runner_id,
            &c.host_id,
            &c.stream_id,
            &self.lineage.branch_id,
            &self.training_policy.license_basis,
            &self.project_lane,
            &self.task,
            &self.preconditions.policy_version,
            &v.reason,
            &t.runner,
            &t.model_family,
            &t.branch_id,
            &self.reuse.scope,
        ]
        .into_iter()
        .chain(&self.actor.model_id)
        .chain(&self.reuse_policy.allowed_runners)
        .chain(&c.host_chip)
        .chain(&self.lineage.parent_snapshot_id)
        .chain(&self.slice_id)
        .chain(&self.touched_paths)
        .chain(&self.parent_atom_id)
        .chain(&t.handoff_from)
        .chain(&v.failed_gate)
        .chain(&v.violated_rules)
        .chain(&v.scrubbed_hunks)
        .chain(&self.causal_links.unk0_edge_ids)
        .chain(&self.reuse.invalidation_conditions)
        .chain(self.preconditions.env_constraints.keys())
        .chain(self.preconditions.env_constraints.values())
        {
            if s.chars().count() > 4096 || PRIVATE.is_match(s) {
                return Err("unscrubbed or overlong field".into());
            }
        }
        Ok(format!("EA-{}", sha256(serde_json::to_vec(self)?)))
    }
    pub fn seal(mut self) -> Result<Atom> {
        if self.inherited_owner && (self.owner_id != self.project_lane || self.has_extensions()) {
            self.inherited_owner = false;
        }
        let v = &mut self.verification;
        v.reason = scrub_and_bound(&v.reason, 4096);
        for h in &mut v.scrubbed_hunks {
            *h = scrub_and_bound(h, 4096);
        }
        if v.verdict == Verdict::Unmeasurable || self.provenance == Provenance::Unmeasurable {
            self.reuse.eligible = false;
        }
        Ok(Atom {
            atom_id: self.id()?,
            fields: self,
        })
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Atom {
    pub atom_id: String,
    #[serde(flatten)]
    pub fields: Fields,
}
impl std::ops::Deref for Atom {
    type Target = Fields;
    fn deref(&self) -> &Fields {
        &self.fields
    }
}
impl Atom {
    pub fn validate(&self) -> Result<()> {
        if self.atom_id != self.fields.id()? {
            return Err("atom_id mismatch".into());
        }
        Ok(())
    }
}
impl<'de> Deserialize<'de> for Atom {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            atom_id: String,
            #[serde(flatten)]
            fields: Fields,
        }
        let Wire { atom_id, fields } = Wire::deserialize(deserializer)?;
        let atom = Self { atom_id, fields };
        atom.validate().map_err(serde::de::Error::custom)?;
        Ok(atom)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeProjectionConfig {
    pub salt: String,
    #[serde(default)]
    pub allowed_lanes: Vec<String>,
    #[serde(default)]
    pub forbidden_terms: Vec<String>,
}

fn reason_code(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "gate_passed",
        Verdict::Fail => "gate_failed",
        Verdict::Unmeasurable => "unmeasurable",
    }
}

impl Fields {
    // Enforce structural rights even when a caller supplies fields directly.
    fn check_edge(&self) -> Result<()> {
        let token = |s: &str, prefix: &str| s.strip_prefix(prefix).is_some_and(|v| hex(v, 16));
        let slot = |s: &str| {
            s.rsplit_once(':')
                .is_some_and(|(id, ext)| token(id, "edge_slot:") && safe_extension(ext))
        };
        let t = &self.execution_telemetry;
        let v = &self.verification;
        if self.owner_id != self.project_lane
            || self.actor != Actor::default()
            || self.coordinates != StreamCoordinates::default()
            || self.lineage != BranchLineage::default()
            || !self.training_policy.license_basis.is_empty()
            || !self.reuse_policy.allowed_runners.is_empty()
            || !token(&self.project_lane, "edge_lane:")
            || !token(&self.task, "edge_task:")
            || self
                .slice_id
                .as_deref()
                .is_some_and(|s| !slot(s) || !s.ends_with(":slice"))
            || !self.touched_paths.iter().all(|s| slot(s))
            || self
                .parent_atom_id
                .as_deref()
                .is_some_and(|s| !token(s, "edge_atom:"))
            || !self
                .causal_links
                .unk0_edge_ids
                .iter()
                .all(|s| token(s, "edge_link:"))
            || self.supersedes_atom_id.is_some()
            || self.source.is_some()
            || !self.preconditions.env_constraints.is_empty()
            || !self.preconditions.policy_version.is_empty()
            || !t.runner.is_empty()
            || !t.model_family.is_empty()
            || !t.branch_id.is_empty()
            || t.handoff_from.is_some()
            || v.reason != reason_code(v.verdict)
            || v.failed_gate.is_some()
            || !v.violated_rules.is_empty()
            || !v.scrubbed_hunks.is_empty()
            || !self.reuse.scope.is_empty()
            || !self.reuse.invalidation_conditions.is_empty()
            || (self.reuse.eligible
                && !matches!(
                    self.reuse_policy.scope,
                    ReuseScope::CrossProjectStructural
                        | ReuseScope::CrossOwnerAnonymized
                        | ReuseScope::PublicAnonymized
                ))
        {
            return Err("invalid structural edge".into());
        }
        Ok(())
    }
}

fn safe_extension(ext: &str) -> bool {
    (1..=12).contains(&ext.len())
        && ext
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Build from an allowlist. Nothing is appended, even on success.
pub fn project_anonymized_structural_edge(
    input: &Fields,
    config: &EdgeProjectionConfig,
) -> Result<Atom> {
    input.check_context()?;
    if input.visibility == VisibilityPlane::CourtSecret {
        return Err("court-only material cannot be projected".into());
    }
    if config.salt.trim().is_empty()
        || input.project_lane.trim().is_empty()
        || input.task.trim().is_empty()
        || (!config.allowed_lanes.is_empty() && !config.allowed_lanes.contains(&input.project_lane))
    {
        return Err("missing salt, identifier or unauthorized lane".into());
    }
    let digest = |val: &str| sha256(format!("{}:{val}", config.salt));
    let token = |kind: &str, val: &str| format!("edge_{kind}:{}", &digest(val)[..16]);
    let mut f = Fields::new(
        &token("lane", &input.project_lane),
        &token("task", &input.task),
        input.substrate,
    );
    f.rights_class = RightsClass::AnonymizedStructuralEdge;
    f.trust_tier = TrustTier::AnonymizedStructural;
    f.provenance = input.provenance;
    f.atom_kind = input.atom_kind;
    f.slice_id = input
        .slice_id
        .as_ref()
        .map(|s| format!("{}:slice", token("slot", s)));
    f.touched_paths = input
        .touched_paths
        .iter()
        .map(|path| {
            let ext = std::path::Path::new(path)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let ext = if safe_extension(&ext) { &ext } else { "none" };
            format!("{}:{ext}", token("slot", path))
        })
        .collect();
    f.parent_atom_id = input.parent_atom_id.as_ref().map(|s| token("atom", s));
    f.causal_links.unk0_edge_ids = input
        .causal_links
        .unk0_edge_ids
        .iter()
        .map(|s| token("link", s))
        .collect();
    f.purpose_digest = digest(&input.purpose_digest);
    f.preconditions.assumptions_digest = digest(&serde_json::to_string(&input.preconditions)?);
    let state = &input.state_change;
    f.state_change = StateChange {
        before_digest: digest(&state.before_digest),
        after_digest: digest(&state.after_digest),
        delta_digest: digest(&state.delta_digest),
        files_changed: state.files_changed,
        changed_lines: state.changed_lines,
    };
    let t = &input.execution_telemetry;
    f.execution_telemetry = ExecutionTelemetry {
        epoch: t.epoch,
        duration_us: t.duration_us,
        cost_micro_usd: t.cost_micro_usd,
        input_tokens: t.input_tokens,
        cached_input_tokens: t.cached_input_tokens,
        output_tokens: t.output_tokens,
        retry_index: t.retry_index,
        reread_count: t.reread_count,
        ..Default::default()
    };
    let v = &input.verification;
    f.verification.verdict = v.verdict;
    f.verification.reason = reason_code(v.verdict).into();
    f.verification.classification.clone_from(&v.classification);
    f.verification.oracle_digest = digest(&v.oracle_digest);
    f.verification.evidence_digest = digest(&v.evidence_digest);
    let atom = f.seal()?;
    let json = serde_json::to_string(&atom)?.to_lowercase();
    if PRIVATE.is_match(&json)
        || config
            .forbidden_terms
            .iter()
            .any(|term| json.contains(&term.to_lowercase()))
    {
        return Err("structural edge denied".into());
    }
    Ok(atom)
}
