// SPDX-License-Identifier: Apache-2.0
//! Judge a binary artifact against an operator-frozen byte range and a
//! previously failing example. A host command can veto, never authorize.
use super::{Engine, experience::Judgment, model::Task};
use ivm_attest::Attestor;
use ivm_proto::{
    ExperienceAtom, MediaType, Seal, Sealed, Sha256Digest, TypedBlobRef, Verdict,
    intent::ArtifactPayload,
    wire::{Reader, Writer},
};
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
}

#[derive(Clone)]
pub struct CourtRunner {
    pub executable: PathBuf,
    pub policy: CourtPolicy,
}

impl Engine {
    pub(super) fn corroborate(
        &self,
        task: &Task,
        wanted: &ArtifactPayload,
        artifact: &[u8],
        host: &Judgment,
    ) -> Result<Judgment, Box<dyn std::error::Error>> {
        let runner = self.court.as_ref().ok_or("no Court configured")?;
        let policy = &runner.policy;
        let binary = Sha256Digest::of(&fs::read(&runner.executable)?);
        let (key, bundle) = Attestor::create()?;
        let request = Writer::new()
            .text(task.id.as_str())
            .text(wanted.execution.as_str())
            .u64(task.epoch.0)
            .text(&task.objective)
            .u64(policy.offset)
            .bytes(&policy.required)
            .bytes(&policy.historical_failure)
            .bytes(artifact)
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
        let len = artifact.len().max(policy.historical_failure.len());
        let mut image = Writer::new()
            .u64(artifact.len() as u64)
            .raw(artifact)
            .finish();
        image.resize(8 + len, 0);
        let purpose = ivm_devices::gate::Purpose {
            task: task.id.clone(),
            objective: TypedBlobRef::of(task.objective.as_bytes(), MediaType::text()),
            constraints: TypedBlobRef::of(&policy.required, MediaType::octets()),
        };
        let mut baseline = Writer::new()
            .u64(policy.historical_failure.len() as u64)
            .raw(&policy.historical_failure)
            .finish();
        baseline.resize(8 + len, 0);
        if exp.purpose_id != purpose.id()
            || exp.state.before_digest != Sha256Digest::of(&baseline)
            || exp.execution.branch_id != wanted.execution
            || exp.execution.epoch != task.epoch
            || exp.state.after_digest != Sha256Digest::of(&image)
            || exp.verification.evidence_digest != Sha256Digest::of(proof)
            || Sha256Digest::of(&fs::read(&runner.executable)?) != binary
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
        let spec = Writer::new()
            .digest(&host.oracle)
            .digest(&binary)
            .digest(&exp.verification.oracle_digest)
            .u64(policy.offset)
            .bytes(&policy.required)
            .bytes(&policy.historical_failure)
            .finish();
        let archive = Writer::new()
            .bytes(&spec)
            .text(&host.evidence)
            .bytes(&request)
            .bytes(&key.public_keys().encode())
            .bytes(&bytes)
            .finish();
        let id = self.artifacts.put(&archive)?;
        Ok(Judgment {
            verdict,
            evidence: format!("court:{id}"),
            oracle: Sha256Digest::of(&spec),
        })
    }
}
