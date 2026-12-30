// SPDX-License-Identifier: Apache-2.0
//! Rebuilt from signed rows at startup. Only pointers and distinct object
//! references are indexed, never historical tree bodies.
use super::{Blob, FlightRecord};
use crate::engine::model::stream;
use crate::spine::{Result, Unmeasurable};
use ivm_proto::{ExecutionId, Sha256Digest, TaskId, VmId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pruning {
    pub sequence: u64,
    pub at_unix_ms: u64,
    pub digests: Vec<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Latest {
    pub key: String,
    pub tree: Blob,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Reference {
    pub sequence: u64,
    pub at_ms: u64,
    pub permanent: bool,
    pub public_epoch: Option<ivm_proto::Epoch>,
}

pub(crate) const OMISSIONS: &str = "restored_binary_omissions";

/// An omission applies only to the verified prefix of the restored export.
/// A later reference to the same digest always requires a physical body.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct RestoredOmissions {
    pub through: u64,
    pub sizes: BTreeMap<Sha256Digest, u64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct FlightIndex {
    pub latest: HashMap<VmId, Latest>,
    /// Each execution inherits the root opening capture, including any gap.
    initial: HashMap<ExecutionId, Option<Sha256Digest>>,
    pub outcome: HashMap<VmId, String>,
    pub prompts: HashMap<TaskId, bool>,
    pub incomplete: HashSet<ExecutionId>,
    pub sources: HashMap<(ExecutionId, Sha256Digest, Option<Sha256Digest>), String>,
    pub references: BTreeMap<TaskId, BTreeMap<Sha256Digest, Reference>>,
    pub pruned: BTreeMap<Sha256Digest, u64>,
    pub last: u64,
    omissions: RestoredOmissions,
    invalid: bool,
}

impl FlightIndex {
    pub fn opening(&self, execution: &ExecutionId) -> Option<Sha256Digest> {
        self.initial.get(execution).copied().flatten()
    }

    pub fn checked(&self) -> Result<&Self> {
        if self.invalid {
            return Err(Unmeasurable("invalid flight or pruning row".into()));
        }
        Ok(self)
    }

    pub fn apply(&mut self, stream: &str, key: &str, value: &serde_json::Value) {
        if stream == stream::CONTROL && key == OMISSIONS {
            match RestoredOmissions::deserialize(value) {
                Ok(omissions) => self.omissions = omissions,
                Err(_) => self.invalid = true,
            }
            return;
        }
        if !matches!(stream, stream::FLIGHT | stream::PRUNING) {
            return;
        }
        let Some(seq) = key
            .get(..20)
            .and_then(|prefix| prefix.parse::<u64>().ok())
            .filter(|s| *s < u64::MAX)
        else {
            self.invalid = true;
            return;
        };
        self.last = self.last.max(seq);
        match stream {
            stream::FLIGHT => match FlightRecord::deserialize(value) {
                Ok(r) if r.sequence == seq => self.record(key, r),
                _ => self.invalid = true,
            },
            stream::PRUNING => match Pruning::deserialize(value) {
                Ok(p) if p.sequence == seq => {
                    for digest in p.digests {
                        let last = self.pruned.entry(digest).or_default();
                        *last = (*last).max(seq);
                    }
                }
                _ => self.invalid = true,
            },
            _ => {}
        }
    }

    fn record(&mut self, key: &str, r: FlightRecord) {
        if let Some(blob) = r.blobs.get("prompt") {
            self.prompts.insert(r.task.clone(), blob.redacted);
        }
        if let Some(vm) = &r.vm {
            if matches!(
                r.event.as_str(),
                "vm.create"
                    | "vm.fork"
                    | "vm.rollback"
                    | "task.resume"
                    | "task.handoff"
                    | "vm.exec"
                    | "vm.patch_lines"
                    | "vm.write_chunk"
                    | "vm.snapshot"
                    | "before_destroy"
                    | "vm.submit"
            ) && let Some(tree) = r.blobs.get("tree")
            {
                self.latest.insert(
                    vm.clone(),
                    Latest {
                        key: key.into(),
                        tree: tree.clone(),
                    },
                );
            }
            if matches!(r.event.as_str(), "before_destroy" | "vm.rollback")
                && !r.blobs.contains_key("tree")
            {
                self.latest.remove(vm);
            }
            if matches!(
                r.event.as_str(),
                "vm.exec" | "task.verify" | "vm.submit" | "vm.rollback"
            ) {
                self.outcome.insert(vm.clone(), r.state.clone());
            }
        }
        if let Some(id) = &r.execution {
            match r.event.as_str() {
                "vm.create" => {
                    let opening = r
                        .blobs
                        .get("tree")
                        .filter(|_| !r.blobs.contains_key("unmeasurable"))
                        .map(|tree| tree.body.sha256);
                    self.initial.entry(id.clone()).or_insert(opening);
                }
                "vm.fork" | "vm.rollback" | "task.resume" => {
                    let opening = r.parent.as_ref().and_then(|parent| self.opening(parent));
                    self.initial.entry(id.clone()).or_insert(opening);
                }
                _ => {}
            }
            if matches!(
                r.event.as_str(),
                "vm.exec" | "vm.patch_lines" | "vm.write_chunk" | "vm.rollback"
            ) && r.state == "unmeasurable"
            {
                self.incomplete.insert(id.clone());
            }
            if matches!(r.event.as_str(), "vm.submit" | "task.verify")
                && let Some(artifact) = r.artifact
            {
                self.sources
                    .insert((id.clone(), artifact, r.experience_id), key.into());
            }
        }
        let permanent = r.experience_id.is_some() || r.artifact.is_some();
        let refs = self.references.entry(r.task).or_default();
        for (name, b) in &r.blobs {
            let entry = refs.entry(b.body.sha256).or_default();
            entry.sequence = entry.sequence.max(r.sequence);
            entry.at_ms = entry.at_ms.max(r.at_unix_ms);
            entry.permanent |= permanent;
            if super::public_role(name) {
                entry.public_epoch = Some(entry.public_epoch.map_or(r.epoch, |e| e.max(r.epoch)));
            }
        }
    }

    pub fn retained(&self, id: &Sha256Digest, r: &Reference) -> bool {
        r.permanent || self.pruned.get(id).is_none_or(|seq| *seq < r.sequence)
    }

    pub fn omitted_size(&self, id: &Sha256Digest) -> Option<u64> {
        let size = self.omissions.sizes.get(id)?;
        self.references
            .values()
            .all(|refs| {
                refs.get(id)
                    .is_none_or(|r| r.sequence <= self.omissions.through)
            })
            .then_some(*size)
    }

    pub fn required(&self) -> impl Iterator<Item = Sha256Digest> + '_ {
        self.references
            .values()
            .flatten()
            .filter_map(|(id, r)| self.retained(id, r).then_some(*id))
    }
}

#[test]
fn descendants_never_replace_a_missing_or_unmeasurable_opening() {
    use ivm_proto::{MediaType, TypedBlobRef};
    use serde_json::json;

    let tree = |bytes| Blob {
        body: TypedBlobRef::of(bytes, MediaType::octets()),
        redacted: false,
    };
    let root = tree(b"opening");
    for (blobs, expected) in [
        (json!({"tree": root}), Some(root.body.sha256)),
        (json!({"tree": root, "unmeasurable": tree(b"gap")}), None),
        (json!({}), None),
    ] {
        let mut index = FlightIndex::default();
        let mut parent = None;
        for (n, event) in [
            "vm.create",
            "vm.rollback",
            "task.resume",
            "vm.fork",
            "vm.fork",
        ]
        .into_iter()
        .enumerate()
        {
            let id = ExecutionId::mint();
            let row = json!({
                "sequence": n, "at_unix_ms": 0, "task": "task", "epoch": 1,
                "vm": format!("vm{n}"), "execution": id, "parent": parent,
                "event": event, "state": "live",
                "blobs": if n == 0 { blobs.clone() } else { json!({"tree": tree(b"later")}) },
            });
            index.apply(stream::FLIGHT, &format!("{n:020}/0"), &row);
            assert_eq!(index.checked().unwrap().opening(&id), expected, "{event}");
            parent = Some(id);
        }
    }
}
