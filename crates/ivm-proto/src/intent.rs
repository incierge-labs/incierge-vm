// SPDX-License-Identifier: Apache-2.0
//! What agents can ask of the host, independent of any protocol.
//!
//! There are 12 operations. A request is an [`IntentFrame`], and the answer an
//! [`IntentOutcome`] or an [`ActionableRefusal`](crate::ActionableRefusal).
//! External protocols come and go; adapters at the edge of the host translate
//! them to this, so that nothing below ever sees them.
//!
//! On the wire a frame is, with all integers little-endian:
//!
//! | Offset | Size | Field                                   |
//! |-------:|-----:|-----------------------------------------|
//! |      0 |    4 | [`MAGIC`]                               |
//! |      4 |    1 | [`VERSION`]                             |
//! |      5 |    1 | operation                               |
//! |      6 |    1 | class of effect                         |
//! |      7 |    1 | zero                                    |
//! |      8 |    8 | epoch                                   |
//! |     16 |    8 | number of the call                      |
//! |     24 |    2 | length of the execution id              |
//! |     26 |    2 | length of the capability id, or zero    |
//! |     28 |    4 | length of the payload                   |
//! |     32 |      | execution id, capability id, payload    |

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::identity::Epoch;
use crate::types::{CapabilityId, ExecutionId, Sha256Digest};
use crate::wag::Reversibility;

pub const MAGIC: [u8; 4] = *b"IVMI";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 32;
/// The longest payload, in bytes.
pub const MAX_PAYLOAD: usize = 1 << 20;

/// The operations. Their numbers are part of the wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum IntentOp {
    /// List the capabilities that the grant covers.
    Discover = 1,
    /// Use a capability. The payload is the request to it.
    Invoke = 2,
    /// Give work to another agent. The payload is the request to it. What comes
    /// back is an artifact that nobody has verified.
    Delegate = 3,
    /// Derive a narrower grant, see [`AuthorizePayload`].
    Authorize = 4,
    /// Read state, see [`ObservePayload`].
    Observe = 5,
    /// Stop until an event arrives, see [`SuspendPayload`].
    Suspend = 6,
    /// Go on without waiting for the event.
    Resume = 7,
    /// Give up, see [`CancelPayload`].
    Cancel = 8,
    /// Hand in a result. The payload is the artifact.
    Submit = 9,
    /// Have a submitted artifact judged, see [`ArtifactPayload`].
    Verify = 10,
    /// Make a verified artifact final and release the effects that were held
    /// for it, see [`ArtifactPayload`].
    Commit = 11,
    /// Find out what has become of effects that were not confirmed.
    Reconcile = 12,
}

impl IntentOp {
    pub const ALL: [Self; 12] = [
        Self::Discover,
        Self::Invoke,
        Self::Delegate,
        Self::Authorize,
        Self::Observe,
        Self::Suspend,
        Self::Resume,
        Self::Cancel,
        Self::Submit,
        Self::Verify,
        Self::Commit,
        Self::Reconcile,
    ];

    /// The name in JSON.
    pub fn name(self) -> &'static str {
        match self {
            Self::Discover => "discover",
            Self::Invoke => "invoke",
            Self::Delegate => "delegate",
            Self::Authorize => "authorize",
            Self::Observe => "observe",
            Self::Suspend => "suspend",
            Self::Resume => "resume",
            Self::Cancel => "cancel",
            Self::Submit => "submit",
            Self::Verify => "verify",
            Self::Commit => "commit",
            Self::Reconcile => "reconcile",
        }
    }

    /// The operation with this number on the wire.
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|&op| op as u8 == code)
    }

    /// Whether a frame must name a capability. Otherwise it must not.
    pub fn needs_capability(self) -> bool {
        matches!(self, Self::Invoke | Self::Delegate)
    }
}

/// What repeating an operation does to the world outside. Ordered from harmless
/// to not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum EffectClass {
    /// Changes nothing.
    Read = 0,
    /// Doing it twice is the same as doing it once.
    Idempotent = 1,
    /// Cannot be undone, and doing it twice is worse than doing it once.
    Irreversible = 2,
}

impl From<EffectClass> for Reversibility {
    fn from(class: EffectClass) -> Self {
        match class {
            EffectClass::Read | EffectClass::Idempotent => Self::Reversible,
            EffectClass::Irreversible => Self::Irreversible,
        }
    }
}

/// One request. Deserializing one includes [`check`](Self::check).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct IntentFrame {
    /// The epoch that the caller believes its task to be in.
    pub epoch_id: Epoch,
    pub execution_id: ExecutionId,
    /// Grows with each call of an execution. Repeating a call with the same
    /// number returns the first outcome, and does nothing.
    pub call_seq: u64,
    /// For `invoke` and `delegate` only.
    pub capability_id: Option<CapabilityId>,
    /// The worst that the caller expects of this. The host knows better, and
    /// refuses if this understates it.
    pub reversibility: EffectClass,
    pub intent_op: IntentOp,
    pub payload_bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for IntentFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The same fields, not checked yet.
        #[derive(Deserialize)]
        #[serde(rename = "IntentFrame", deny_unknown_fields)]
        struct Unchecked {
            epoch_id: Epoch,
            execution_id: ExecutionId,
            call_seq: u64,
            capability_id: Option<CapabilityId>,
            reversibility: EffectClass,
            intent_op: IntentOp,
            payload_bytes: Vec<u8>,
        }
        let fields = Unchecked::deserialize(deserializer)?;
        let frame = Self {
            epoch_id: fields.epoch_id,
            execution_id: fields.execution_id,
            call_seq: fields.call_seq,
            capability_id: fields.capability_id,
            reversibility: fields.reversibility,
            intent_op: fields.intent_op,
            payload_bytes: fields.payload_bytes,
        };
        frame.check().map_err(serde::de::Error::custom)?;
        Ok(frame)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid intent frame: {0}")]
pub struct InvalidFrame(pub &'static str);

impl InvalidFrame {
    /// The frame declares a class of effect that is less than that of what it asks for. As a
    /// refusal, this has a [code](crate::RefusalCode::EffectUnderstated) of its own.
    pub const UNDERSTATED: Self = Self("the effect is of a worse class than declared");
}

impl IntentFrame {
    /// Check what the types do not.
    pub fn check(&self) -> Result<(), InvalidFrame> {
        if self.payload_bytes.len() > MAX_PAYLOAD {
            return Err(InvalidFrame("the payload is too long"));
        }
        match (self.intent_op.needs_capability(), &self.capability_id) {
            (true, None) => Err(InvalidFrame("the operation needs a capability")),
            (false, Some(_)) => Err(InvalidFrame("the operation takes no capability")),
            _ => Ok(()),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, InvalidFrame> {
        self.check()?;
        let execution = self.execution_id.as_str().as_bytes();
        let capability = self.capability_id.as_ref().map_or("", |c| c.as_str());
        // Ids are at most 128 bytes, and the payload was checked.
        let mut bytes = Vec::with_capacity(HEADER_LEN + self.payload_bytes.len() + 256);
        bytes.extend(MAGIC);
        bytes.extend([VERSION, self.intent_op as u8, self.reversibility as u8, 0]);
        bytes.extend(self.epoch_id.0.to_le_bytes());
        bytes.extend(self.call_seq.to_le_bytes());
        bytes.extend((execution.len() as u16).to_le_bytes());
        bytes.extend((capability.len() as u16).to_le_bytes());
        bytes.extend((self.payload_bytes.len() as u32).to_le_bytes());
        bytes.extend(execution);
        bytes.extend(capability.as_bytes());
        bytes.extend(&self.payload_bytes);
        Ok(bytes)
    }

    /// The inverse of [`Self::encode`]. `bytes` must be exactly one frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidFrame> {
        let (header, body) = bytes
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(InvalidFrame("the header is incomplete"))?;
        let word = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().expect("8 bytes"));
        if header[..4] != MAGIC {
            return Err(InvalidFrame("this is no intent frame"));
        }
        if header[4] != VERSION {
            return Err(InvalidFrame("the version is not supported"));
        }
        let intent_op =
            IntentOp::from_code(header[5]).ok_or(InvalidFrame("there is no such operation"))?;
        let reversibility = match header[6] {
            0 => EffectClass::Read,
            1 => EffectClass::Idempotent,
            2 => EffectClass::Irreversible,
            _ => return Err(InvalidFrame("there is no such class of effect")),
        };
        if header[7] != 0 {
            return Err(InvalidFrame("the reserved byte is not zero"));
        }
        let execution_len = usize::from(u16::from_le_bytes([header[24], header[25]]));
        let capability_len = usize::from(u16::from_le_bytes([header[26], header[27]]));
        let payload_len = u32::from_le_bytes(header[28..].try_into().expect("4 bytes")) as usize;
        if payload_len > MAX_PAYLOAD {
            return Err(InvalidFrame("the payload is too long"));
        }
        if body.len() != execution_len + capability_len + payload_len {
            return Err(InvalidFrame("the lengths do not add up"));
        }
        let (execution, rest) = body.split_at(execution_len);
        let (capability, payload) = rest.split_at(capability_len);
        let text = |bytes: &[u8]| {
            String::from_utf8(bytes.to_vec()).map_err(|_| InvalidFrame("an id is malformed"))
        };
        let malformed = |_| InvalidFrame("an id is malformed");
        let frame = Self {
            epoch_id: Epoch(word(8)),
            execution_id: ExecutionId::new(text(execution)?).map_err(malformed)?,
            call_seq: word(16),
            capability_id: match capability {
                [] => None,
                id => Some(CapabilityId::new(text(id)?).map_err(malformed)?),
            },
            reversibility,
            intent_op,
            payload_bytes: payload.to_vec(),
        };
        frame.check()?;
        Ok(frame)
    }

    /// Tells whether two frames are the same request.
    pub fn digest(&self) -> Result<Sha256Digest, InvalidFrame> {
        Ok(Sha256Digest::of(&self.encode()?))
    }
}

/// Payload of [`IntentOp::Authorize`]. The grant is a child of the caller's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AuthorizePayload {
    pub tool_scopes: std::collections::BTreeSet<String>,
    pub reversibility: Reversibility,
    pub exp_unix: u64,
    pub cost_cap_micro_usd: u64,
}

/// Payload of [`IntentOp::Observe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "of", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservePayload {
    /// The execution itself.
    Execution,
    Task,
    /// One external operation, by its `op_id`.
    Operation {
        op_id: String,
    },
    /// Everything that was submitted for the task in this epoch.
    Submissions,
    /// The contents of an artifact that was submitted for the task.
    Artifact {
        artifact: Sha256Digest,
    },
}

/// Payload of [`IntentOp::Suspend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SuspendPayload {
    /// The `op_id` whose result ends the wait. `None` waits for a `resume`.
    pub wake_on: Option<String>,
    pub reason: String,
}

/// Payload of [`IntentOp::Cancel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CancelPayload {
    /// Cancel only this operation, if it has not been performed. `None` ends the
    /// whole execution.
    pub op_id: Option<String>,
    pub reason: String,
}

/// Payload of [`IntentOp::Verify`] and [`IntentOp::Commit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ArtifactPayload {
    /// The execution that has submitted, or was sent, the artifact.
    pub execution: ExecutionId,
    pub artifact: Sha256Digest,
}

/// The judgment of a verifier. Only `Pass` permits a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
    /// The verifier could not tell, for instance because it did not run to its
    /// end. This is never rounded to either of the others.
    Unmeasurable,
    /// Nobody has looked yet.
    NotRun,
}

impl Verdict {
    /// Its number in binary records.
    pub fn code(self) -> u8 {
        match self {
            Self::NotRun => 0,
            Self::Pass => 1,
            Self::Fail => 2,
            Self::Unmeasurable => 3,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        [Self::NotRun, Self::Pass, Self::Fail, Self::Unmeasurable]
            .into_iter()
            .find(|v| v.code() == code)
    }

    /// The verdict on something that has to stand up to both. A failure is certain,
    /// whatever else is not known.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Fail, _) | (_, Self::Fail) => Self::Fail,
            (Self::Pass, Self::Pass) => Self::Pass,
            (Self::NotRun, Self::NotRun) => Self::NotRun,
            _ => Self::Unmeasurable,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Unmeasurable => "UNMEASURABLE",
            Self::NotRun => "NOT RUN",
        })
    }
}

/// Something that the host can do, as [`IntentOp::Discover`] describes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CapabilityInfo {
    /// Also the scope that a grant must include.
    pub id: CapabilityId,
    pub description: String,
    pub reversibility: EffectClass,
    pub cost_micro_usd: u64,
    /// Whether this is an agent to [`Delegate`](IntentOp::Delegate) to, rather
    /// than something to [`Invoke`](IntentOp::Invoke).
    pub delegate: bool,
    /// JSON Schema of the payload.
    pub input_schema: Value,
}

/// What has become of irreversible effects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EffectReport {
    pub performed: Vec<String>,
    /// These have certainly not happened.
    pub failed: Vec<String>,
    /// Each of these may or may not have happened, or is yet to happen.
    pub unresolved: Vec<String>,
}

/// What came of an [`IntentFrame`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum IntentOutcome {
    Discovered {
        capabilities: Vec<CapabilityInfo>,
    },
    /// The capability was used, and has returned this.
    Completed {
        output: Vec<u8>,
    },
    /// The effect is irreversible, and held until the execution is accepted.
    Staged {
        op_id: String,
    },
    /// Another agent has the work. Its result will be an event for `op_id`.
    Delegated {
        op_id: String,
    },
    Authorized {
        grant_jti: String,
    },
    Observed {
        state: Value,
    },
    Suspended {
        wake_on: Option<String>,
    },
    Resumed,
    Canceled,
    Submitted {
        artifact: Sha256Digest,
    },
    Verified {
        artifact: Sha256Digest,
        verdict: Verdict,
        evidence: String,
    },
    /// The artifact is final. The effects that were held for it are listed by
    /// their `op_id`.
    Committed {
        artifact: Sha256Digest,
        #[serde(flatten)]
        effects: EffectReport,
    },
    Reconciled {
        #[serde(flatten)]
        effects: EffectReport,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(op: IntentOp) -> IntentFrame {
        let capability = CapabilityId::new("mail.send").unwrap();
        IntentFrame {
            epoch_id: Epoch(0x0102_0304_0506_0708),
            execution_id: ExecutionId::new("exec-1").unwrap(),
            call_seq: 9,
            capability_id: op.needs_capability().then_some(capability),
            reversibility: EffectClass::Irreversible,
            intent_op: op,
            payload_bytes: b"\0payload\xff".to_vec(),
        }
    }

    #[test]
    fn all_twelve_operations_survive_both_encodings() {
        let mut numbers = std::collections::BTreeSet::new();
        for op in IntentOp::ALL {
            let frame = frame(op);
            assert_eq!(
                IntentFrame::decode(&frame.encode().unwrap()),
                Ok(frame.clone())
            );
            let json = serde_json::to_value(&frame).unwrap();
            assert_eq!(json["intent_op"], op.name());
            assert_eq!(serde_json::from_value::<IntentFrame>(json).unwrap(), frame);
            numbers.insert(op as u8);
        }
        assert_eq!(numbers, (1..=12).collect());
    }

    #[test]
    fn wire_format_is_fixed() {
        let bytes = frame(IntentOp::Invoke).encode().unwrap();
        let mut expected = b"IVMI\x01\x02\x02\0\x08\x07\x06\x05\x04\x03\x02\x01".to_vec();
        expected.extend(b"\x09\0\0\0\0\0\0\0\x06\0\x09\0\x09\0\0\0");
        expected.extend(b"exec-1mail.send\0payload\xff");
        assert_eq!(bytes, expected);
    }

    #[test]
    fn damaged_frames_are_rejected() {
        let good = frame(IntentOp::Invoke).encode().unwrap();
        for len in 0..good.len() {
            assert!(IntentFrame::decode(&good[..len]).is_err(), "cut to {len}");
        }
        assert!(IntentFrame::decode(&[&good[..], b"x"].concat()).is_err());
        // Offset and value: magic, version, operation, class, reserved, the
        // lengths, and a slash in an id.
        for (at, value) in [
            (0, b'X'),
            (4, 2),
            (5, 0),
            (5, 13),
            (6, 3),
            (7, 1),
            (24, 7),
            (26, 0xff),
            (31, 0xff),
            (32, b'/'),
            (38, 0xff),
        ] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(IntentFrame::decode(&bad).is_err(), "byte {at} = {value}");
        }
    }

    #[test]
    fn capabilities_are_named_where_they_belong_and_only_there() {
        let mut nameless = frame(IntentOp::Delegate);
        nameless.capability_id = None;
        assert!(nameless.encode().is_err());
        let mut surplus = frame(IntentOp::Commit);
        surplus.capability_id = Some(CapabilityId::new("x").unwrap());
        assert!(surplus.encode().is_err());
        let mut long = frame(IntentOp::Submit);
        long.payload_bytes = vec![0; MAX_PAYLOAD];
        assert!(long.encode().is_ok());
        long.payload_bytes.push(0);
        assert!(long.encode().is_err());
    }

    fn through_json(frame: &IntentFrame) -> Result<IntentFrame, String> {
        let json = serde_json::to_string(frame).unwrap();
        serde_json::from_str(&json).map_err(|e| e.to_string())
    }

    #[test]
    fn deserialized_frames_are_checked_like_decoded_ones() {
        let parse = through_json;
        let mut nameless = frame(IntentOp::Invoke);
        assert_eq!(parse(&nameless), Ok(nameless.clone()));
        nameless.capability_id = None;
        assert!(parse(&nameless).unwrap_err().contains("needs a capability"));

        let mut surplus = frame(IntentOp::Submit);
        surplus.capability_id = Some(CapabilityId::new("x").unwrap());
        assert!(parse(&surplus).unwrap_err().contains("takes no capability"));

        let mut unknown = serde_json::to_value(frame(IntentOp::Submit)).unwrap();
        unknown["extra"] = 1.into();
        assert!(serde_json::from_value::<IntentFrame>(unknown).is_err());
    }

    /// Reads two million numbers, so `scripts/fuzz.sh` leaves it out of Miri.
    #[test]
    fn deserialized_payloads_are_as_long_as_decoded_ones() {
        let mut long = frame(IntentOp::Submit);
        long.payload_bytes = vec![0; MAX_PAYLOAD];
        assert!(through_json(&long).is_ok());
        long.payload_bytes.push(0);
        assert!(through_json(&long).unwrap_err().contains("too long"));
    }

    #[test]
    fn verdicts_add_up_to_a_pass_only_if_all_are_one() {
        use Verdict::*;
        let all = [Pass, Fail, Unmeasurable, NotRun];
        for a in all {
            assert_eq!(Verdict::from_code(a.code()), Some(a));
            for b in all {
                assert_eq!(a.and(b), b.and(a));
                assert_eq!(a.and(b) == Pass, (a, b) == (Pass, Pass), "{a} and {b}");
                assert_eq!(a.and(b) == Fail, a == Fail || b == Fail, "{a} and {b}");
            }
        }
        assert_eq!(Verdict::from_code(4), None);
    }

    #[test]
    fn digests_differ_in_every_field() {
        let base = frame(IntentOp::Invoke);
        let edits: [fn(&mut IntentFrame); 7] = [
            |f| f.epoch_id = Epoch(1),
            |f| f.execution_id = ExecutionId::new("exec-2").unwrap(),
            |f| f.call_seq += 1,
            |f| f.capability_id = Some(CapabilityId::new("mail.sent").unwrap()),
            |f| f.reversibility = EffectClass::Read,
            |f| f.intent_op = IntentOp::Delegate,
            |f| f.payload_bytes.push(0),
        ];
        // An error is not a digest, so it must not count as a different one.
        let digest = |frame: &IntentFrame, what: &str| {
            let digest = frame.digest();
            digest.unwrap_or_else(|e| panic!("{what} has no digest: {e}"))
        };
        let mut digests = vec![digest(&base, "the original")];
        assert_eq!(digests[0], digest(&base.clone(), "the copy"));
        for (i, edit) in edits.iter().enumerate() {
            let mut other = base.clone();
            edit(&mut other);
            let edited = digest(&other, &format!("edit {i}"));
            assert!(!digests.contains(&edited), "edit {i}");
            digests.push(edited);
        }
    }

    #[test]
    fn a_frame_that_cannot_be_encoded_has_no_digest() {
        let mut nameless = frame(IntentOp::Invoke);
        assert!(nameless.digest().is_ok());
        nameless.capability_id = None;
        assert_eq!(nameless.digest().err(), nameless.encode().err());
        assert!(nameless.digest().is_err());
    }
}
