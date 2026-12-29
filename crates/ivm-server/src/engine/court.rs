// SPDX-License-Identifier: Apache-2.0
//! Judge a binary artifact against an operator-frozen byte range and a
//! previously failing example. A host command can veto, never authorize.
use super::{Engine, Refusable, experience::Judgment, invalid, model::Task, recorder::Tree};
use crate::cas::FlightRecord;
use ivm_attest::Attestor;
use ivm_devices::verifier::{Demand, Layer, Oracle, Rule};
use ivm_proto::{
    ExperienceAtom, MediaType, Seal, Sealed, Sha256Digest, TypedBlobRef, Verdict,
    intent::ArtifactPayload,
    wire::{Reader, Writer},
};
use std::collections::BTreeMap;
use std::{
    fs,
    io::{Read, Seek, Write},
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CourtPolicy {
    pub offset: u64,
    pub required: Vec<u8>,
    pub historical_failure: Vec<u8>,
    /// Relative names of mandatory regular files and the operator's SHA-256
    /// for each. Supplied by the host, never loaded from the worker tree.
    #[serde(default)]
    pub workspace_pins: BTreeMap<String, Sha256Digest>,
    /// Require the submitted bytes to be the contents of this regular file.
    #[serde(default)]
    pub artifact_path: Option<String>,
}

#[derive(Clone)]
pub struct CourtRunner {
    pub executable: PathBuf,
    pub policy: CourtPolicy,
}

/// The Court worker and the control plane must agree on the exact frozen rules.
pub fn frozen_oracle(pinned: bool) -> Oracle {
    Oracle::freeze(vec![
        Rule {
            id: 1,
            layer: Layer::Structure,
            relation: None,
            demand: Demand::Count(if pinned { 6 } else { 5 }),
        },
        Rule {
            id: 2,
            layer: Layer::Structure,
            relation: None,
            demand: Demand::Completed,
        },
        Rule {
            id: 3,
            layer: Layer::Structure,
            relation: None,
            demand: Demand::ExitCode(0),
        },
        Rule {
            id: 4,
            layer: Layer::Domain,
            relation: None,
            demand: Demand::SameAsBase,
        },
    ])
    .expect("static Court rules are valid")
}

impl CourtPolicy {
    pub(super) fn validate(&self) -> Refusable<()> {
        for name in self.workspace_pins.keys().chain(self.artifact_path.iter()) {
            if name.contains('\0') || name.split('/').any(|part| matches!(part, "" | "." | "..")) {
                return Err(invalid("invalid workspace contract path"));
            }
        }
        if self
            .artifact_path
            .as_ref()
            .is_some_and(|p| self.workspace_pins.contains_key(p))
        {
            return Err(invalid(
                "implementation must be separate from pinned acceptance files",
            ));
        }
        Ok(())
    }

    fn pinned(&self) -> bool {
        !self.workspace_pins.is_empty() || self.artifact_path.is_some()
    }

    // Keep the candidate out of the policy digest, including when a submitted
    // implementation is bound to an exact file in the signed workspace.
    fn specification(&self, host: Sha256Digest, binary: Sha256Digest) -> Vec<u8> {
        let mut spec = Writer::new()
            .digest(&host)
            .digest(&binary)
            .digest(&frozen_oracle(self.pinned()).digest())
            .u64(self.offset)
            .bytes(&self.required)
            .bytes(&self.historical_failure);
        if self.pinned() {
            spec = spec.text(self.artifact_path.as_deref().unwrap_or(""));
            for (name, id) in &self.workspace_pins {
                spec = spec.text(name).digest(id);
            }
        }
        spec.finish()
    }

    /// Encode the required and observed files separately. A missing file, a
    /// symlink or a redacted value cannot produce the required commitment.
    fn commitments(&self, artifact: Sha256Digest, tree: &Tree) -> (Vec<u8>, Vec<u8>) {
        if !self.pinned() {
            return (vec![], vec![]);
        }
        let mut expected = Writer::new();
        let mut observed = Writer::new();
        for (path, id) in self
            .workspace_pins
            .iter()
            .chain(self.artifact_path.iter().map(|path| (path, &artifact)))
        {
            expected = expected.text(path).u8(1).digest(id);
            observed = observed.text(path);
            observed = match tree
                .get(path)
                .filter(|entry| entry.kind == "file" && !entry.redacted)
                .and_then(|entry| entry.contents)
            {
                Some(actual) => observed.u8(1).digest(&actual),
                None => observed.u8(0),
            };
        }
        (
            Sha256Digest::of(&expected.finish()).0.to_vec(),
            Sha256Digest::of(&observed.finish()).0.to_vec(),
        )
    }
}

impl Engine {
    pub(super) fn reuse_oracle(&self, host: Sha256Digest) -> Option<Sha256Digest> {
        let runner = self.court.as_ref()?;
        let binary = Sha256Digest::of(&fs::read(&runner.executable).ok()?);
        Some(Sha256Digest::of(&runner.policy.specification(host, binary)))
    }

    pub(super) fn check_contract(&self, archive: &[u8]) -> Refusable<()> {
        let changed = || {
            ivm_proto::ActionableRefusal::new(
                ivm_proto::RefusalCode::NotVerified,
                "the Court contract has changed",
            )
        };
        let mut request = Reader::new(archive);
        let spec = request.bytes(archive.len()).map_err(|_| changed())?;
        let mut fields = Reader::new(spec);
        let host = fields.digest().map_err(|_| changed())?;
        if self.verifier.as_ref().and_then(|v| v.digest().ok()) != Some(host)
            || self.reuse_oracle(host) != Some(Sha256Digest::of(spec))
        {
            return Err(changed());
        }
        Ok(())
    }

    pub(super) fn corroborate(
        &self,
        task: &Task,
        wanted: &ArtifactPayload,
        artifact: &[u8],
        host: &Judgment,
        source: &FlightRecord,
    ) -> Result<(Judgment, Vec<u8>), Box<dyn std::error::Error>> {
        let runner = self.court.as_ref().ok_or("no Court configured")?;
        let policy = &runner.policy;
        let binary = Sha256Digest::of(&fs::read(&runner.executable)?);
        let mut tree = Tree::new();
        if policy.pinned() {
            let body = source.blobs.get("tree").ok_or("missing workspace")?;
            tree = serde_json::from_slice(&self.cas.get(body.body.sha256)?)?;
            if body.redacted && !tree.values().any(|entry| entry.redacted) {
                return Err("older redacted workspace lacks per-file provenance".into());
            }
        }
        let (expected, observed) = policy.commitments(wanted.artifact, &tree);
        let constraints = [policy.required.as_slice(), &expected].concat();
        let offset = policy
            .offset
            .checked_add(expected.len() as u64)
            .ok_or("invalid offset")?;
        let artifact = [observed.as_slice(), artifact].concat();
        let previous = [vec![0; expected.len()], policy.historical_failure.clone()].concat();
        let (key, bundle) = Attestor::create()?;
        let request = Writer::new()
            .text(task.id.as_str())
            .text(wanted.execution.as_str())
            .u64(task.epoch.0)
            .text(&task.objective)
            .u64(offset)
            .bytes(&policy.required)
            .bytes(&previous)
            .bytes(&artifact)
            .bytes(&expected)
            .finish();
        let mut input = tempfile::tempfile()?;
        input.write_all(&Writer::new().bytes(&bundle).raw(&request).finish())?;
        input.rewind()?;
        let mut output = tempfile::tempfile()?;
        let start = Instant::now();
        let mut child = Command::new(&runner.executable)
            .stdin(input)
            .stdout(output.try_clone()?)
            .spawn()?;
        loop {
            let status = child.try_wait()?;
            if start.elapsed() >= Duration::from_secs(20) {
                if status.is_none() {
                    let _ = child.kill();
                    child.wait()?;
                }
                return Err("Court deadline expired".into());
            }
            if let Some(status) = status {
                if !status.success() {
                    return Err("Court worker failed".into());
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        if output.metadata()?.len() > 8 << 20 {
            return Err("oversized Court response".into());
        }
        output.rewind()?;
        let mut bytes = Vec::new();
        output.take(8 << 20).read_to_end(&mut bytes)?;
        let mut r = Reader::new(&bytes);
        let signed = Sealed {
            value: ExperienceAtom::decode(r.bytes(1 << 20)?)?,
            seal: Seal(r.bytes(65536)?.into()),
        };
        let proof = r.bytes(6 << 20)?;
        r.finish()?;
        let atom = signed.verified(&key)?;
        let exp = atom.experience();
        let len = artifact.len().max(previous.len());
        let mut image = Writer::new()
            .u64(artifact.len() as u64)
            .raw(&artifact)
            .finish();
        image.resize(8 + len, 0);
        let purpose = ivm_devices::gate::Purpose {
            task: task.id.clone(),
            objective: TypedBlobRef::of(task.objective.as_bytes(), MediaType::text()),
            constraints: TypedBlobRef::of(&constraints, MediaType::octets()),
        };
        let mut baseline = Writer::new()
            .u64(previous.len() as u64)
            .raw(&previous)
            .finish();
        baseline.resize(8 + len, 0);
        if exp.purpose_id != purpose.id()
            || exp.verification.oracle_digest != frozen_oracle(policy.pinned()).digest()
            || (atom.verdict() == Verdict::Pass && expected != observed)
            || exp.state.before_digest != Sha256Digest::of(&baseline)
            || exp.execution.branch_id != wanted.execution
            || exp.execution.epoch != task.epoch
            || exp.state.after_digest != Sha256Digest::of(&image)
            || exp.verification.evidence_digest != Sha256Digest::of(proof)
            || Sha256Digest::of(&fs::read(&runner.executable)?) != binary
            || self.verifier.as_ref().ok_or("missing verifier")?.digest()? != host.oracle
        {
            return Err("Court evidence mismatch".into());
        }
        let verdict = match (host.verdict, atom.verdict()) {
            (Verdict::Pass, Verdict::Pass) => Verdict::Pass,
            (Verdict::Fail | Verdict::Pass, Verdict::Fail) | (Verdict::Fail, Verdict::Pass) => {
                Verdict::Fail
            }
            _ => Verdict::Unmeasurable,
        };
        let spec = policy.specification(host.oracle, binary);
        let archive = Writer::new()
            .bytes(&spec)
            .text(&self.cas.text(&host.evidence))
            .bytes(&request)
            .bytes(&key.public_keys().encode())
            .bytes(&bytes)
            .finish();
        let id = self.artifacts.put(&archive)?;
        Ok((
            Judgment {
                verdict,
                evidence: format!("court:{id}"),
                oracle: Sha256Digest::of(&spec),
            },
            bytes,
        ))
    }
}
