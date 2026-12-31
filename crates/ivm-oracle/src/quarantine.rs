// SPDX-License-Identifier: Apache-2.0
//! Review a trusted exporter's complete change manifest before host handoff.
//! Each entry has a relative path and optional before/after nodes, for example
//! `[{"path":"src/lib.rs","after":{"file":"pub fn run() {}"}}]`. Missing nodes
//! denote absence. A link is represented by `{"symlink":"relative/path"}`.
//! Include regular link targets for both versions, even when unchanged.
//! Apply only reviewed bytes to a clean copy of the same base without
//! following links.

mod paths;
mod source;
#[cfg(test)]
mod tests;
mod unicode;

use std::collections::BTreeMap;

use ivm_attest::PublicKeys;
use ivm_proto::{IsolationTier, Seal, SealError, Sealer, Sha256Digest};
use serde::{Deserialize, Serialize};

/// Maximum size of either version of a changed file under default review.
pub const MAX_REVIEWED_FILE_BYTES: usize = 256 * 1024;

/// Stack of the thread that parses, visits and drops untrusted source.
const REVIEW_STACK_BYTES: usize = 256 * 1024 * 1024;

// The file size alone leaves 1 KiB for each byte, less than syn can need for a
// one-byte operator. Reserve 32 KiB for each step that can recurse instead.
const _: () = assert!(REVIEW_STACK_BYTES / source::MAX_PARSER_STEPS >= 32 * 1024);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DiffClass {
    ClassA,
    ClassBReject,
    ClassCRequiresReceipt,
}

/// An independent review of one exact manifest at a specific isolation tier.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassCReceipt {
    pub tier: IsolationTier,
    pub seal: Seal,
}

impl ClassCReceipt {
    const DOMAIN: &[u8] = b"incierge-vm.handoff.class-c.v1";

    fn digest(manifest: &[u8], tier: IsolationTier) -> Sha256Digest {
        let mut message = [0; 33];
        message[0] = tier.rank();
        message[1..].copy_from_slice(&Sha256Digest::of(manifest).0);
        Sha256Digest::of(&message)
    }

    pub fn issue(
        manifest: &[u8],
        tier: IsolationTier,
        reviewer: &dyn Sealer,
    ) -> Result<Self, SealError> {
        let seal = reviewer.seal(Self::DOMAIN, &Self::digest(manifest, tier))?;
        Ok(Self { tier, seal })
    }

    fn valid(&self, manifest: &[u8], required: IsolationTier, keys: &PublicKeys) -> bool {
        self.tier.satisfies(required)
            && keys
                .verify(Self::DOMAIN, &Self::digest(manifest, self.tier), &self.seal.0)
                .is_ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    path: String,
    before: Option<Node>,
    after: Option<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Node {
    File(String),
    Symlink(String),
}

/// Review links under the source name on both sides of the change. The
/// destination must be a declared regular file in the corresponding version.
fn contents<'a>(
    change: &'a Change,
    entries: &'a BTreeMap<String, Change>,
    reserved: &[&str],
    version: fn(&Change) -> &Option<Node>,
) -> Option<&'a str> {
    match version(change) {
        None => Some(""),
        Some(Node::File(text)) => Some(text),
        Some(Node::Symlink(target)) => {
            let path = paths::target_path(&change.path, target)?;
            let entry = entries.get(&paths::key_with_reserved(&path, reserved)?)?;
            // A folded match alone is ambiguous on case-sensitive volumes.
            if entry.path != path {
                return None;
            }
            let Some(Node::File(text)) = version(entry) else {
                return None;
            };
            Some(text)
        }
    }
}

pub struct TestTamperGate;

impl TestTamperGate {
    /// The portable name and host configuration rules also apply to unreviewed exports.
    pub fn path_key(path: &str) -> Option<String> {
        paths::key(path)
    }

    /// Additional reserved names must be single components and apply at every depth.
    pub fn path_key_with_reserved(path: &str, reserved: &[&str]) -> Option<String> {
        paths::key_with_reserved(path, reserved)
    }

    /// Classification alone does not authorize handoff. Missing evidence,
    /// ambiguous paths and unsupported inputs all close the gate.
    pub fn classify(manifest: &[u8]) -> DiffClass {
        Self::classify_with_reserved(manifest, &[])
    }

    pub fn classify_with_reserved(manifest: &[u8], reserved: &[&str]) -> DiffClass {
        // Parsing and dropping a tree both need stack before a visitor can
        // enforce its depth limit. Keep them off the caller's stack.
        let result = std::panic::catch_unwind(|| {
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .stack_size(REVIEW_STACK_BYTES)
                    .spawn_scoped(scope, || Self::inspect(manifest, reserved))
                    .ok()?
                    .join()
                    .ok()?
            })
        });
        result.ok().flatten().unwrap_or(DiffClass::ClassBReject)
    }

    fn inspect(manifest: &[u8], reserved: &[&str]) -> Option<DiffClass> {
        let changes: Vec<Change> = serde_json::from_slice(manifest).ok()?;
        if changes.is_empty() {
            return None;
        }
        let mut entries = BTreeMap::new();
        for change in changes {
            let key = paths::key_with_reserved(&change.path, reserved)?;
            if (change.before.is_none() && change.after.is_none())
                || entries.insert(key, change).is_some()
            {
                return None;
            }
        }

        let mut review = false;
        for (key, change) in &entries {
            for (i, _) in key.match_indices('/') {
                if entries.contains_key(&key[..i]) {
                    return None;
                }
            }
            let build = key.rsplit('/').next() == Some("build.rs");
            if build && matches!(change.after, Some(Node::Symlink(_))) {
                return None;
            }
            let before = contents(change, &entries, reserved, |entry| &entry.before)?;
            let after = contents(change, &entries, reserved, |entry| &entry.after)?;
            // Unchanged files may be present solely as link targets.
            let changed = before != after;
            if changed {
                if before.len() > MAX_REVIEWED_FILE_BYTES || after.len() > MAX_REVIEWED_FILE_BYTES {
                    return None;
                }
                if source::added_skip(key, before, after) {
                    return None;
                }
                if key.rsplit('/').next() == Some("cargo.toml") {
                    review |= source::disables_tests(after);
                }
                review |= source::removed_test(before, after, key.ends_with(".rs"))?;
            }
            if change.after.is_some()
                && (changed || !matches!(change.before, Some(Node::File(_))))
            {
                review |= build || source::build_input(key, before, after);
            }
        }
        Some(if review {
            DiffClass::ClassCRequiresReceipt
        } else {
            DiffClass::ClassA
        })
    }

    /// The caller supplies the required tier and reviewer keys independently
    /// of the candidate. Only Ok authorizes the exact manifest.
    pub fn check(
        manifest: &[u8],
        required: IsolationTier,
        approval: Option<(&ClassCReceipt, &PublicKeys)>,
    ) -> Result<DiffClass, DiffClass> {
        Self::check_with_reserved(manifest, &[], required, approval)
    }

    pub fn check_with_reserved(
        manifest: &[u8],
        reserved: &[&str],
        required: IsolationTier,
        approval: Option<(&ClassCReceipt, &PublicKeys)>,
    ) -> Result<DiffClass, DiffClass> {
        let class = Self::classify_with_reserved(manifest, reserved);
        match class {
            DiffClass::ClassA => Ok(class),
            DiffClass::ClassBReject => Err(class),
            DiffClass::ClassCRequiresReceipt => {
                let (receipt, keys) = approval.ok_or(DiffClass::ClassBReject)?;
                if receipt.valid(manifest, required, keys) {
                    Ok(class)
                } else {
                    Err(DiffClass::ClassBReject)
                }
            }
        }
    }
}
