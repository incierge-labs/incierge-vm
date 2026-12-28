// SPDX-License-Identifier: Apache-2.0
//! The smallest unit of experience that can be kept, trusted and used again.
//!
//! An [`ExperienceAtom`] says what one branch started from, what it decided and under
//! which assumptions, what that cost, how it was judged by which oracle, and what the
//! result may be used for. Branches that failed, and those about which nothing could be
//! found out, are recorded in the same way as those that passed: that something does not
//! work is knowledge, too.
//!
//! Protection against changes cannot be added later. The [id](ExperienceAtom::id) of an
//! atom is the digest of everything else in it, and a [`Sealed`] atom comes with a
//! signature of that by the host, see [`Sealer`].

use serde::{Deserialize, Serialize};

use crate::identity::Epoch;
use crate::intent::{IntentOp, InvalidFrame, Verdict};
use crate::types::{AgentId, ExecutionId, Sha256Digest, TaskId};
use crate::wire::{Reader, Writer};

const MAGIC: [u8; 4] = *b"IVMX";
const VERSION: u16 = 1;
/// The longest reason, policy version, scope or condition, in bytes.
pub const MAX_TEXT: usize = 4096;
/// How many conditions one atom can have.
pub const MAX_CONDITIONS: usize = 64;
/// The domain that atoms are sealed in.
pub const SEAL_DOMAIN: &[u8] = b"incierge-vm.experience.v1";

/// What the machine and its files were like.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StateChange {
    pub before_digest: Sha256Digest,
    pub after_digest: Sha256Digest,
    /// Of the difference, which is what was submitted.
    pub delta_digest: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub intent_op: IntentOp,
    /// Of everything that was taken for granted.
    pub assumptions_digest: Sha256Digest,
    pub policy_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExecutionRecord {
    pub agent_id: AgentId,
    pub branch_id: ExecutionId,
    pub epoch: Epoch,
    pub duration_us: u64,
    pub cost_micro_usd: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Verification {
    /// Never [`Verdict::NotRun`]: without a judgment there is no experience.
    pub verdict: Verdict,
    pub oracle_digest: Sha256Digest,
    pub evidence_digest: Sha256Digest,
    pub reason: String,
}

/// What may be concluded from this later. For a branch that has failed, that is not to
/// try the same again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Reuse {
    pub eligible: bool,
    pub scope: String,
    /// Any of these ends the eligibility.
    pub invalidation_conditions: Vec<String>,
}

/// All of an [`ExperienceAtom`] but its id, which follows from this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Experience {
    /// The atom that this branch goes back to.
    pub parent_id: Option<Sha256Digest>,
    pub purpose_id: Sha256Digest,
    pub state: StateChange,
    pub decision: Decision,
    pub execution: ExecutionRecord,
    pub verification: Verification,
    pub reuse: Reuse,
}

/// An [`Experience`] and its digest. There is no way to get one whose id does not match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(try_from = "Unchecked", into = "Unchecked")]
pub struct ExperienceAtom {
    id: Sha256Digest,
    experience: Experience,
}

/// The form of an atom in JSON.
// The fields of `Experience` are repeated here because serde does not support refusing
// unknown fields together with `flatten`.
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct Unchecked {
    experience_id: Sha256Digest,
    /// The atom that this branch goes back to.
    parent_id: Option<Sha256Digest>,
    purpose_id: Sha256Digest,
    state: StateChange,
    decision: Decision,
    execution: ExecutionRecord,
    verification: Verification,
    reuse: Reuse,
}

impl From<ExperienceAtom> for Unchecked {
    fn from(atom: ExperienceAtom) -> Self {
        let Experience {
            parent_id,
            purpose_id,
            state,
            decision,
            execution,
            verification,
            reuse,
        } = atom.experience;
        Self {
            experience_id: atom.id,
            parent_id,
            purpose_id,
            state,
            decision,
            execution,
            verification,
            reuse,
        }
    }
}

impl TryFrom<Unchecked> for ExperienceAtom {
    type Error = InvalidFrame;
    fn try_from(unchecked: Unchecked) -> Result<Self, InvalidFrame> {
        let Unchecked {
            experience_id,
            parent_id,
            purpose_id,
            state,
            decision,
            execution,
            verification,
            reuse,
        } = unchecked;
        let atom = Self::new(Experience {
            parent_id,
            purpose_id,
            state,
            decision,
            execution,
            verification,
            reuse,
        })?;
        if atom.id != experience_id {
            return Err(InvalidFrame("the id is not that of the experience"));
        }
        Ok(atom)
    }
}

impl Experience {
    fn check(&self) -> Result<(), InvalidFrame> {
        let Verification {
            verdict, reason, ..
        } = &self.verification;
        if *verdict == Verdict::NotRun {
            return Err(InvalidFrame("nobody has judged this"));
        }
        if *verdict != Verdict::Pass && reason.is_empty() {
            return Err(InvalidFrame("a failure needs a reason"));
        }
        if *verdict == Verdict::Unmeasurable && self.reuse.eligible {
            return Err(InvalidFrame("nothing follows from what is not known"));
        }
        let conditions = &self.reuse.invalidation_conditions;
        let texts = [reason, &self.decision.policy_version, &self.reuse.scope];
        if texts
            .into_iter()
            .chain(conditions)
            .any(|t| t.len() > MAX_TEXT)
            || conditions.len() > MAX_CONDITIONS
        {
            return Err(InvalidFrame("a text is too long, or there are too many"));
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        let to = Writer::new().raw(&MAGIC).u16(VERSION);
        let to = match &self.parent_id {
            None => to.u8(0),
            Some(parent) => to.u8(1).digest(parent),
        };
        let to = to
            .digest(&self.purpose_id)
            .digest(&self.state.before_digest)
            .digest(&self.state.after_digest)
            .digest(&self.state.delta_digest)
            .u8(self.decision.intent_op as u8)
            .digest(&self.decision.assumptions_digest)
            .text(&self.decision.policy_version)
            .text(self.execution.agent_id.as_str())
            .text(self.execution.branch_id.as_str())
            .u64(self.execution.epoch.0)
            .u64(self.execution.duration_us)
            .u64(self.execution.cost_micro_usd)
            .u8(self.verification.verdict.code())
            .digest(&self.verification.oracle_digest)
            .digest(&self.verification.evidence_digest)
            .text(&self.verification.reason)
            .u8(self.reuse.eligible.into())
            .text(&self.reuse.scope);
        let conditions = &self.reuse.invalidation_conditions;
        let to = to.u16(conditions.len() as u16);
        conditions.iter().fold(to, |to, c| to.text(c)).finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        if from.array()? != MAGIC {
            return Err(InvalidFrame("this is no experience"));
        }
        if from.u16()? != VERSION {
            return Err(InvalidFrame("the version is not supported"));
        }
        let id = |_| InvalidFrame("an id is malformed");
        let experience = Self {
            parent_id: from.flag()?.then(|| from.digest()).transpose()?,
            purpose_id: from.digest()?,
            state: StateChange {
                before_digest: from.digest()?,
                after_digest: from.digest()?,
                delta_digest: from.digest()?,
            },
            decision: Decision {
                intent_op: IntentOp::from_code(from.u8()?)
                    .ok_or(InvalidFrame("there is no such operation"))?,
                assumptions_digest: from.digest()?,
                policy_version: from.text(MAX_TEXT)?.into(),
            },
            execution: ExecutionRecord {
                agent_id: AgentId::new(from.text(128)?).map_err(id)?,
                branch_id: ExecutionId::new(from.text(128)?).map_err(id)?,
                epoch: Epoch(from.u64()?),
                duration_us: from.u64()?,
                cost_micro_usd: from.u64()?,
            },
            verification: Verification {
                verdict: Verdict::from_code(from.u8()?)
                    .ok_or(InvalidFrame("there is no such verdict"))?,
                oracle_digest: from.digest()?,
                evidence_digest: from.digest()?,
                reason: from.text(MAX_TEXT)?.into(),
            },
            reuse: Reuse {
                eligible: from.flag()?,
                scope: from.text(MAX_TEXT)?.into(),
                invalidation_conditions: {
                    let count = from.u16()?;
                    if usize::from(count) > MAX_CONDITIONS {
                        return Err(InvalidFrame("there are too many conditions"));
                    }
                    (0..count)
                        .map(|_| Ok(from.text(MAX_TEXT)?.to_owned()))
                        .collect::<Result<_, InvalidFrame>>()?
                },
            },
        };
        from.finish()?;
        Ok(experience)
    }
}

impl ExperienceAtom {
    /// Fails if the experience contradicts itself.
    pub fn new(experience: Experience) -> Result<Self, InvalidFrame> {
        experience.check()?;
        Ok(Self {
            id: Sha256Digest::of(&experience.encode()),
            experience,
        })
    }

    pub fn id(&self) -> Sha256Digest {
        self.id
    }

    pub fn experience(&self) -> &Experience {
        &self.experience
    }

    pub fn verdict(&self) -> Verdict {
        self.experience.verification.verdict
    }

    /// The canonical bytes, whose digest is the id.
    pub fn encode(&self) -> Vec<u8> {
        self.experience.encode()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        Self::new(Experience::decode(bytes)?)
    }

    /// Sign this, whatever its verdict.
    pub fn seal(self, sealer: &dyn Sealer) -> Result<Sealed<Self>, SealError> {
        let seal = sealer.seal(SEAL_DOMAIN, &self.id)?;
        Ok(Sealed { value: self, seal })
    }
}

/// That one result was made final, and because of what. There is one for each task at
/// most.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub task: TaskId,
    pub branch: ExecutionId,
    pub epoch: Epoch,
    pub artifact: Sha256Digest,
    /// The atom with the verdict that permitted it.
    pub experience_id: Sha256Digest,
    pub at_unix_ms: u64,
}

const RECEIPT_MAGIC: [u8; 4] = *b"IVMA";
/// The domain that receipts are sealed in.
pub const RECEIPT_DOMAIN: &[u8] = b"incierge-vm.receipt.v1";

impl Receipt {
    pub fn id(&self) -> Sha256Digest {
        Sha256Digest::of(&self.encode())
    }

    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
            .raw(&RECEIPT_MAGIC)
            .u16(VERSION)
            .text(self.task.as_str())
            .text(self.branch.as_str())
            .u64(self.epoch.0)
            .digest(&self.artifact)
            .digest(&self.experience_id)
            .u64(self.at_unix_ms)
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let mut from = Reader::new(bytes);
        if from.array()? != RECEIPT_MAGIC || from.u16()? != VERSION {
            return Err(InvalidFrame("this is no receipt"));
        }
        let id = |_| InvalidFrame("an id is malformed");
        let receipt = Self {
            task: TaskId::new(from.text(128)?).map_err(id)?,
            branch: ExecutionId::new(from.text(128)?).map_err(id)?,
            epoch: Epoch(from.u64()?),
            artifact: from.digest()?,
            experience_id: from.digest()?,
            at_unix_ms: from.u64()?,
        };
        from.finish()?;
        Ok(receipt)
    }

    pub fn seal(self, sealer: &dyn Sealer) -> Result<Sealed<Self>, SealError> {
        let seal = sealer.seal(RECEIPT_DOMAIN, &self.id())?;
        Ok(Sealed { value: self, seal })
    }
}

impl Sealed<Receipt> {
    /// The receipt, if the host has signed it.
    pub fn verified(&self, sealer: &dyn Sealer) -> Result<&Receipt, SealError> {
        sealer.check(RECEIPT_DOMAIN, &self.value.id(), &self.seal)?;
        Ok(&self.value)
    }
}

/// Signs digests on behalf of the host, and checks such signatures. The keys belong to
/// the host: nothing that a guest can reach has them.
pub trait Sealer: Send + Sync {
    /// Sign `digest`. The signature is not valid in any other `domain`.
    fn seal(&self, domain: &[u8], digest: &Sha256Digest) -> Result<Seal, SealError>;

    /// Fails unless every part of `seal` is a signature of `digest` by this host.
    fn check(&self, domain: &[u8], digest: &Sha256Digest, seal: &Seal) -> Result<(), SealError>;
}

/// A signature. What is in it is up to the [`Sealer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct Seal(pub Vec<u8>);

impl From<Seal> for String {
    fn from(seal: Seal) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let digit = |n: u8| char::from(DIGITS[usize::from(n)]);
        let digits = seal.0.iter().flat_map(|&b| [digit(b >> 4), digit(b & 15)]);
        digits.collect()
    }
}

impl TryFrom<String> for Seal {
    type Error = InvalidFrame;
    fn try_from(text: String) -> Result<Self, InvalidFrame> {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(InvalidFrame("a seal is not in hexadecimal")),
        };
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        if !rest.is_empty() {
            return Err(InvalidFrame("a seal is cut off"));
        }
        let bytes = pairs.iter().map(|&[h, l]| Ok(nibble(h)? << 4 | nibble(l)?));
        Ok(Self(bytes.collect::<Result<_, _>>()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// At least one part of the signature is wrong, or there is none.
    #[error("the seal is broken: {0}")]
    Broken(String),
    /// The keys cannot be used, so nothing is known.
    #[error("cannot seal: {0}")]
    Unavailable(String),
}

/// Something with the signature of its digest. That has not been checked yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Sealed<T> {
    pub value: T,
    pub seal: Seal,
}

impl Sealed<ExperienceAtom> {
    /// The atom, if the host has signed it.
    pub fn verified(&self, sealer: &dyn Sealer) -> Result<&ExperienceAtom, SealError> {
        sealer.check(SEAL_DOMAIN, &self.value.id, &self.seal)?;
        Ok(&self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_has_one_form_and_its_id_covers_all_of_it() {
        let receipt = Receipt {
            task: TaskId::new("task-alpha").unwrap(),
            branch: ExecutionId::new("exec-1").unwrap(),
            epoch: Epoch(3),
            artifact: Sha256Digest([1; 32]),
            experience_id: Sha256Digest([2; 32]),
            at_unix_ms: 4,
        };
        let bytes = receipt.encode();
        assert_eq!(Receipt::decode(&bytes).unwrap(), receipt);
        for at in 0..bytes.len() {
            let mut other = bytes.clone();
            other[at] ^= 1;
            assert!(
                Receipt::decode(&other).is_ok_and(|r| r.id() != receipt.id())
                    || Receipt::decode(&other).is_err()
            );
            assert!(Receipt::decode(&bytes[..at]).is_err());
        }
    }

    fn experience(verdict: Verdict) -> Experience {
        let digest = |n: u8| Sha256Digest([n; 32]);
        Experience {
            parent_id: Some(digest(9)),
            purpose_id: digest(1),
            state: StateChange {
                before_digest: digest(2),
                after_digest: digest(3),
                delta_digest: digest(4),
            },
            decision: Decision {
                intent_op: IntentOp::Commit,
                assumptions_digest: digest(5),
                policy_version: "policy-1".into(),
            },
            execution: ExecutionRecord {
                agent_id: AgentId::new("agent").unwrap(),
                branch_id: ExecutionId::new("exec-1").unwrap(),
                epoch: Epoch(3),
                duration_us: 1234,
                cost_micro_usd: 56,
            },
            verification: Verification {
                verdict,
                oracle_digest: digest(6),
                evidence_digest: digest(7),
                reason: "because".into(),
            },
            reuse: Reuse {
                eligible: verdict != Verdict::Unmeasurable,
                scope: "this repository".into(),
                invalidation_conditions: vec!["lockfile changes".into(), "epoch".into()],
            },
        }
    }

    #[test]
    fn every_verdict_is_recorded_in_the_same_form() {
        for verdict in [Verdict::Pass, Verdict::Fail, Verdict::Unmeasurable] {
            let atom = ExperienceAtom::new(experience(verdict)).unwrap();
            assert_eq!(atom.verdict(), verdict);
            assert_eq!(atom.id(), Sha256Digest::of(&atom.encode()));
            assert_eq!(ExperienceAtom::decode(&atom.encode()), Ok(atom.clone()));
            let json = serde_json::to_value(&atom).unwrap();
            assert_eq!(json["experience_id"], atom.id().to_string());
            assert_eq!(json["verification"]["reason"], "because");
            assert_eq!(
                serde_json::from_value::<ExperienceAtom>(json).unwrap(),
                atom
            );
        }
        assert!(ExperienceAtom::new(experience(Verdict::NotRun)).is_err());
        let mut silent = experience(Verdict::Fail);
        silent.verification.reason.clear();
        assert!(ExperienceAtom::new(silent).is_err(), "it does not say why");
        let mut hopeful = experience(Verdict::Unmeasurable);
        hopeful.reuse.eligible = true;
        assert!(ExperienceAtom::new(hopeful).is_err());
    }

    #[test]
    fn every_field_is_covered_by_the_id() {
        let base = ExperienceAtom::new(experience(Verdict::Pass)).unwrap();
        let other = Sha256Digest([0xee; 32]);
        type Edit = Box<dyn Fn(&mut Experience)>;
        let edits: Vec<Edit> = vec![
            Box::new(|e| e.parent_id = None),
            Box::new(move |e| e.parent_id = Some(other)),
            Box::new(move |e| e.purpose_id = other),
            Box::new(move |e| e.state.before_digest = other),
            Box::new(move |e| e.state.after_digest = other),
            Box::new(move |e| e.state.delta_digest = other),
            Box::new(|e| e.decision.intent_op = IntentOp::Submit),
            Box::new(move |e| e.decision.assumptions_digest = other),
            Box::new(|e| e.decision.policy_version.push('x')),
            Box::new(|e| e.execution.agent_id = AgentId::new("other").unwrap()),
            Box::new(|e| e.execution.branch_id = ExecutionId::new("exec-2").unwrap()),
            Box::new(|e| e.execution.epoch = Epoch(4)),
            Box::new(|e| e.execution.duration_us += 1),
            Box::new(|e| e.execution.cost_micro_usd += 1),
            Box::new(|e| e.verification.verdict = Verdict::Fail),
            Box::new(move |e| e.verification.oracle_digest = other),
            Box::new(move |e| e.verification.evidence_digest = other),
            Box::new(|e| e.verification.reason.push('x')),
            Box::new(|e| e.reuse.eligible = false),
            Box::new(|e| e.reuse.scope.push('x')),
            Box::new(|e| drop(e.reuse.invalidation_conditions.pop())),
            // The same text, divided in another way.
            Box::new(|e| e.reuse.invalidation_conditions = vec!["lockfile changesepoch".into()]),
        ];
        let mut ids = std::collections::BTreeSet::from([base.id()]);
        for (n, edit) in edits.iter().enumerate() {
            let mut edited = experience(Verdict::Pass);
            edit(&mut edited);
            assert!(
                ids.insert(ExperienceAtom::new(edited).unwrap().id()),
                "edit {n}"
            );
        }

        // An id that does not match is not accepted from JSON either.
        let mut json = serde_json::to_value(&base).unwrap();
        json["execution"]["cost_micro_usd"] = 0.into();
        assert!(serde_json::from_value::<ExperienceAtom>(json).is_err());
    }

    #[test]
    fn unknown_fields_of_an_atom_are_refused_at_every_level() {
        let atom = ExperienceAtom::new(experience(Verdict::Pass)).unwrap();
        let good = serde_json::to_value(&atom).unwrap();
        // Control: without any, it is accepted.
        let read = serde_json::from_value::<ExperienceAtom>(good.clone());
        assert_eq!(read.unwrap(), atom);
        let nested = ["state", "decision", "execution", "verification", "reuse"];
        let nested = nested.map(|name| format!("/{name}"));
        for at in nested.iter().map(String::as_str).chain([""]) {
            let mut bad = good.clone();
            bad.pointer_mut(at).unwrap()["unknown"] = 1.into();
            let error = serde_json::from_value::<ExperienceAtom>(bad).unwrap_err();
            assert!(error.to_string().contains("unknown field"), "{at}: {error}");
        }
    }

    #[test]
    fn damaged_atoms_are_refused_or_are_other_atoms() {
        let atom = ExperienceAtom::new(experience(Verdict::Fail)).unwrap();
        let good = atom.encode();
        for len in 0..good.len() {
            assert!(
                ExperienceAtom::decode(&good[..len]).is_err(),
                "cut to {len}"
            );
        }
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            if let Ok(other) = ExperienceAtom::decode(&bad) {
                assert_ne!(other.id(), atom.id(), "byte {at}");
                // There is one encoding of everything that is accepted.
                assert_eq!(other.encode(), bad);
            }
        }
    }

    #[test]
    fn seals_are_written_in_one_way() {
        let seal = Seal(vec![0, 0x1f, 0xff]);
        let json = serde_json::to_string(&seal).unwrap();
        assert_eq!(json, "\"001fff\"");
        assert_eq!(serde_json::from_str::<Seal>(&json).unwrap(), seal);
        for bad in ["0", "0G", "1F", "é"] {
            assert!(Seal::try_from(bad.to_owned()).is_err(), "{bad}");
        }
    }
}
