// SPDX-License-Identifier: Apache-2.0
//! Plain data types exchanged between the layers.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::wag::Reversibility;

const MAX_ID_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid identifier {0:?}: expected 1-128 of [A-Za-z0-9._-], not starting with '.' or '-'")]
pub struct InvalidId(pub String);

/// Identifiers become path components in lower layers, so anything that could
/// traverse directories or be mistaken for a flag is rejected at construction.
fn validate_id(s: String) -> Result<String, InvalidId> {
    let ok = !s.is_empty()
        && s.len() <= MAX_ID_LEN
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok { Ok(s) } else { Err(InvalidId(s)) }
}

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(id: impl Into<String>) -> Result<Self, InvalidId> {
                validate_id(id.into()).map(Self)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidId;
            fn try_from(s: String) -> Result<Self, InvalidId> {
                Self::new(s)
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> String {
                id.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type!(
    /// Identifies one VM.
    VmId
);
id_type!(
    /// Identifies one immutable snapshot.
    SnapshotId
);
id_type!(
    /// Identifies who acts: an agent, whichever process it runs in.
    AgentId
);
id_type!(
    /// Identifies a piece of work, however many attempts it takes.
    TaskId
);
id_type!(
    /// Identifies one attempt at a task: one line of computation in one VM. A
    /// fork or a rewind starts another.
    ExecutionId
);
id_type!(
    /// Names something outside of the VMs that the host can do for an agent.
    CapabilityId
);

/// Encode 128 bits from the OS, returning an error if entropy is unavailable.
pub fn try_random_hex() -> std::io::Result<String> {
    random_hex_with(getrandom::fill)
}

fn random_hex_with(
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> std::io::Result<String> {
    let mut bytes = [0; 16];
    fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

/// 128 random bits in hexadecimal, for identifiers that must never repeat.
///
/// # Panics
/// If the OS cannot supply randomness. Fallible callers should use [`try_random_hex`].
pub fn random_hex() -> String {
    try_random_hex().expect("the system has a random number generator")
}

macro_rules! minted {
    ($($name:ident: $prefix:literal),*) => {$(
        impl $name {
            /// A new identifier that nothing had before.
            pub fn mint() -> Self {
                Self(format!(concat!($prefix, "-{}"), random_hex()))
            }
        }
    )*};
}

minted!(VmId: "vm", TaskId: "task");

const EXECUTION: &str = "exec-";

impl ExecutionId {
    /// A new identifier that nothing had before. It is later than all that this process has
    /// minted, see [`Minted`].
    pub fn mint() -> Self {
        Self(format!("{EXECUTION}{:016x}-{}", stamp(), random_hex()))
    }
}

/// Nanoseconds since 1970, or one more than the last time if the clock has not gone on.
fn stamp() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    stamp_after(&LAST, now.map_or(0, |t| t.as_nanos() as u64))
}

fn stamp_after(last: &AtomicU64, now: u64) -> u64 {
    let mut before = last.load(Ordering::Relaxed);
    loop {
        let next = now.max(before.saturating_add(1));
        match last.compare_exchange_weak(before, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(other) => before = other,
        }
    }
}

/// What [`ExecutionId::mint`] has put into an identifier. This is in the order in which one
/// process has minted them, and for several processes in that of their clocks. So whoever has
/// to know many of them can do with the latest, as long as it is right to take whatever is
/// earlier for one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "ExecutionId", into = "ExecutionId")]
pub struct Minted {
    stamp: u64,
    random: u128,
}

impl Minted {
    /// `None` if somebody has chosen the name of `id`, which then says nothing about when.
    pub fn of(id: &ExecutionId) -> Option<Self> {
        let (stamp, random) = id.0.strip_prefix(EXECUTION)?.split_once('-')?;
        let minted = Self {
            // `stamp` never returns zero, so nobody has minted that.
            stamp: u64::from_str_radix(stamp, 16).ok().filter(|&s| s != 0)?,
            random: u128::from_str_radix(random, 16).ok()?,
        };
        // There are other ways to write the same numbers, but those are other names.
        (ExecutionId::from(minted) == *id).then_some(minted)
    }
}

impl From<Minted> for ExecutionId {
    fn from(Minted { stamp, random }: Minted) -> Self {
        Self(format!("{EXECUTION}{stamp:016x}-{random:032x}"))
    }
}

impl TryFrom<ExecutionId> for Minted {
    type Error = InvalidId;
    fn try_from(id: ExecutionId) -> Result<Self, InvalidId> {
        Self::of(&id).ok_or(InvalidId(id.0))
    }
}

/// A SHA-256 digest, serialized as 64 lowercase hex characters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    pub const ZERO: Self = Self([0; 32]);

    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({self})")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("expected 64 lowercase hex characters")]
pub struct InvalidDigest;

impl FromStr for Sha256Digest {
    type Err = InvalidDigest;
    fn from_str(s: &str) -> Result<Self, InvalidDigest> {
        fn nibble(b: u8) -> Result<u8, InvalidDigest> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                _ => Err(InvalidDigest),
            }
        }
        if s.len() != 64 {
            return Err(InvalidDigest);
        }
        let mut out = [0; 32];
        for (byte, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
            *byte = nibble(pair[0])? << 4 | nibble(pair[1])?;
        }
        Ok(Self(out))
    }
}

impl TryFrom<String> for Sha256Digest {
    type Error = InvalidDigest;
    fn try_from(s: String) -> Result<Self, InvalidDigest> {
        s.parse()
    }
}

impl From<Sha256Digest> for String {
    fn from(d: Sha256Digest) -> String {
        d.to_string()
    }
}

/// What to create.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VmSpec {
    pub id: VmId,
    /// `jti` of the grant that pays for this VM.
    pub grant_jti: String,
    pub vcpus: u32,
    pub memory_bytes: u64,
    /// Workspace tree or disk image to seed the VM from; `None` starts empty.
    pub source: Option<PathBuf>,
    /// Independent Linux dependency tree, mounted read-only at /vendor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_source: Option<PathBuf>,
    /// Replace repository history in the private checkout with one root commit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strip_git_future_history: bool,
}

/// Branch a VM into an independent child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ForkRequest {
    pub parent: VmId,
    pub child: VmId,
    /// `jti` of the grant that pays for the child.
    pub grant_jti: String,
}

/// Run one command inside a VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExecRequest {
    pub vm: VmId,
    pub grant_jti: String,
    /// Scope that must be present in the grant's `tool_scopes`.
    pub tool: String,
    pub reversibility: Reversibility,
    pub argv: Vec<String>,
    /// The complete guest environment; nothing is inherited from the host.
    pub env: BTreeMap<String, String>,
    pub timeout_ms: u64,
    /// Amount charged to the grant for this call.
    pub cost_micro_usd: u64,
}

/// Outcome of an [`ExecRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExecReceipt {
    pub vm: VmId,
    /// `None` if the command was killed (by a signal or its timeout).
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_ms: u64,
    pub cost_micro_usd: u64,
    /// Head of the VM's tap chain once this execution was recorded.
    pub tap_head: Sha256Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TapEventKind {
    Lifecycle,
    Exec,
    Mutation,
    Egress,
    /// A tool call made by the host on behalf of a guest, under a grant.
    Wag,
    Denied,
    Tamper,
}

/// One entry of the host-owned, hash-chained execution log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TapEvent {
    pub vm: VmId,
    pub seq: u64,
    pub at_unix_ms: u64,
    pub kind: TapEventKind,
    pub payload: Vec<u8>,
    pub prev: Sha256Digest,
    pub hash: Sha256Digest,
}

/// One changed path, relative to the workspace root, with content digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum DiffEntry {
    Added {
        path: PathBuf,
        after: Sha256Digest,
    },
    Modified {
        path: PathBuf,
        before: Sha256Digest,
        after: Sha256Digest,
    },
    Deleted {
        path: PathBuf,
        before: Sha256Digest,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_names_are_fresh_lowercase_hex() {
        let names = [try_random_hex().unwrap(), random_hex()];
        assert_ne!(names[0], names[1]);
        for name in names {
            assert_eq!(name.len(), 32);
            assert!(name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        }
    }

    #[test]
    fn executions_are_in_the_order_in_which_they_were_minted() {
        let ids: Vec<_> = (0..100).map(|_| ExecutionId::mint()).collect();
        let minted: Vec<_> = ids.iter().map(|id| Minted::of(id).unwrap()).collect();
        assert!(minted.is_sorted_by(|a, b| a < b));
        for (id, &minted) in ids.iter().zip(&minted) {
            assert_eq!(ExecutionId::new(id.as_str()).as_ref(), Ok(id));
            let text = serde_json::to_string(&minted).unwrap();
            assert_eq!(text, serde_json::to_string(id).unwrap());
            assert_eq!(serde_json::from_str::<Minted>(&text).unwrap(), minted);
        }
        // Also if the clock stands still, or is put back.
        let last = AtomicU64::new(0);
        let stamps = [7, 7, 3, 9].map(|now| stamp_after(&last, now));
        assert_eq!(stamps, [7, 8, 9, 10]);
    }

    #[test]
    fn a_name_that_was_chosen_says_nothing_about_when() {
        let id = ExecutionId::mint();
        let name = id.as_str();
        for other in [
            "exec-1".into(),
            format!("exec-{}", random_hex()),
            name.to_uppercase(),
            name.replacen("exec-", "exec-0", 1),
            name.replacen("exec-", "vm-", 1),
            format!("{name}0"),
            name[..name.len() - 1].into(),
            format!("{name}-1"),
            // In the right form, but `mint` never gets to this stamp.
            format!("exec-{:016x}-{}", 0, random_hex()),
            format!("exec-{:016x}-{:032x}", 0, 0),
        ] {
            let other = ExecutionId::new(other).unwrap();
            assert_eq!(Minted::of(&other), None, "{other}");
            let text = serde_json::to_string(&other).unwrap();
            assert!(serde_json::from_str::<Minted>(&text).is_err());
        }
        // Control: the first stamp that there can be.
        assert_eq!(stamp_after(&AtomicU64::new(0), 0), 1);
        let first = ExecutionId::new(format!("exec-{:016x}-{:032x}", 1, 0)).unwrap();
        let minted = Minted::of(&first).unwrap();
        assert_eq!((minted.stamp, minted.random), (1, 0));
        let text = serde_json::to_string(&first).unwrap();
        assert_eq!(serde_json::from_str::<Minted>(&text).unwrap(), minted);
    }

    #[test]
    fn a_partial_fill_is_never_used_as_an_identifier() {
        let failed = random_hex_with(|bytes| {
            bytes[..8].fill(0xab);
            Err(getrandom::Error::UNEXPECTED)
        });
        let error = failed.unwrap_err();
        assert_eq!(
            error.get_ref().unwrap().downcast_ref::<getrandom::Error>(),
            Some(&getrandom::Error::UNEXPECTED)
        );
        let complete = random_hex_with(|bytes| {
            bytes.fill(0xab);
            Ok(())
        });
        assert_eq!(complete.unwrap(), "ab".repeat(16));
    }

    #[test]
    fn ids_reject_path_traversal_even_through_serde() {
        assert_eq!(VmId::new("vm-1.a_B").unwrap().as_str(), "vm-1.a_B");
        assert!(VmId::new("a".repeat(128)).is_ok());
        assert!(VmId::new("a".repeat(129)).is_err());
        for bad in ["", ".", "..", "../x", "a/b", "-rf", "a b", "a\0", "é"] {
            assert!(VmId::new(bad).is_err(), "{bad:?} accepted");
            let json = serde_json::to_string(bad).unwrap();
            assert!(
                serde_json::from_str::<SnapshotId>(&json).is_err(),
                "{bad:?} deserialized"
            );
        }
    }

    #[test]
    fn digest_matches_known_vector_and_rejects_malformed_hex() {
        // FIPS 180-2 test vector for "abc".
        let hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let digest = Sha256Digest::of(b"abc");
        assert_eq!(digest.to_string(), hex);
        assert_eq!(hex.parse(), Ok(digest));
        assert_eq!(hex[1..].parse::<Sha256Digest>(), Err(InvalidDigest));
        assert_eq!(
            hex.to_uppercase().parse::<Sha256Digest>(),
            Err(InvalidDigest)
        );
        assert_eq!("é".repeat(32).parse::<Sha256Digest>(), Err(InvalidDigest));
    }

    #[test]
    fn vm_spec_legacy_wire_and_opt_in_fields() {
        let legacy = serde_json::json!({"id":"dev","grant_jti":"grant","vcpus":1,"memory_bytes":42,"source":null});
        let mut spec: VmSpec = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(serde_json::to_value(&spec).unwrap(), legacy);
        spec.dependency_source = Some("/deps".into());
        spec.strip_git_future_history = true;
        let mut wire = serde_json::to_value(&spec).unwrap();
        assert_eq!(wire["dependency_source"], "/deps");
        assert_eq!(wire["strip_git_future_history"], true);
        assert_eq!(
            serde_json::from_value::<VmSpec>(wire.clone()).unwrap(),
            spec
        );
        wire["strip_git_future_history"] = 1.into();
        assert!(serde_json::from_value::<VmSpec>(wire).is_err());
    }

    #[test]
    fn diff_entry_wire_format_is_tagged() {
        let entry = DiffEntry::Deleted {
            path: "a/b".into(),
            before: Sha256Digest::ZERO,
        };
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"change": "deleted", "path": "a/b", "before": "0".repeat(64)})
        );
        assert_eq!(serde_json::from_value::<DiffEntry>(json).unwrap(), entry);
        // A modification without its "before" digest is not a valid record.
        let partial =
            serde_json::json!({"change": "modified", "path": "a", "after": "0".repeat(64)});
        assert!(serde_json::from_value::<DiffEntry>(partial).is_err());
    }
}
