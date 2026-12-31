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
    /// Require a net change outside Git metadata since the signed opening capture.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_nonempty_workspace_diff: bool,
    /// Minimum number of tests reported by the operator's verifier.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub min_executed_tests: u32,
}

fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

/// unittest includes skips and expected failures in testsRun. A verifier
/// may also emit just the single Ran line without a status breakdown.
fn unittest_passed(ran: u32, status: Option<&str>) -> Option<u32> {
    let Some(status) = status else {
        return Some(ran);
    };
    if status.starts_with("FAILED") {
        return None;
    }
    if status == "OK" || !status.starts_with("OK") {
        return Some(ran);
    }
    let details = status.strip_prefix("OK (")?.strip_suffix(')')?;
    let mut passed = ran;
    for field in details.split(", ") {
        let (label, value) = field.split_once('=')?;
        if !matches!(label, "skipped" | "expected failures")
            || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        passed = passed.checked_sub(value.parse().ok()?)?;
    }
    Some(passed)
}

/// A verifier-supplied total takes precedence over individual suite summaries.
/// Never count an exit code, collected tests or filtered tests as executions.
fn executed_tests(evidence: &str) -> Option<u32> {
    use std::sync::LazyLock;
    static SUMMARY: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"^(?:test result: ok\.\s+([0-9]+) passed;\s+0 failed;|",
            r"Ran ([0-9]+) tests? in [0-9]+(?:\.[0-9]+)?s$|",
            r"=+ (?:.*, )?([0-9]+) passed(?:, .*)? in [0-9]+(?:\.[0-9]+)?s",
            r"(?: \([0-9]+:[0-5][0-9]:[0-5][0-9]\))? =+$|",
            r"([0-9]+) passed(?:, [0-9]+ (?:skipped|deselected|warnings?|xfailed|xpassed))*",
            r" in [0-9]+(?:\.[0-9]+)?s(?: \([0-9]+:[0-5][0-9]:[0-5][0-9]\))?$)"
        ))
        .expect("fixed verifier summary pattern")
    });
    let mut total = None;
    let mut reported = None;
    let output = evidence
        .strip_prefix("exit status: 0; ")
        .unwrap_or(evidence);
    let mut lines = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .peekable();
    while let Some(line) = lines.next() {
        if line.contains("IVM_RAN_TESTS=") {
            let count = line.strip_prefix("IVM_RAN_TESTS=")?;
            if reported.is_some() || !count.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            reported = Some(count.parse().ok()?);
        } else if let Some(summary) = SUMMARY.captures(line) {
            let (_, [count]) = summary.extract();
            let mut count = count.parse().ok()?;
            if line.starts_with("Ran ") {
                count = unittest_passed(count, lines.peek().copied())?;
            }
            total = Some(total.unwrap_or(0u32).checked_add(count)?);
        }
    }
    reported.or(total)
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
        if self.require_nonempty_workspace_diff || self.min_executed_tests > 0 {
            // Outside the encoding of any valid trailing path. Disabled
            // gates preserve the exact bytes of the original specification.
            spec = spec
                .u32(u32::MAX)
                .u8(u8::from(self.require_nonempty_workspace_diff))
                .u32(self.min_executed_tests);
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

// Normalize only the decoded copies. Keep both signed captures intact.
fn workspace_entries(tree: Tree) -> impl Iterator<Item = (String, super::recorder::Entry)> {
    tree.into_iter()
        .filter(|(path, _)| {
            !path
                .split('/')
                .any(|part| part.eq_ignore_ascii_case(".git"))
        })
        .map(|(path, mut entry)| {
            // As in Manifest, a link's target matters. Its mode is assigned
            // by the host umask whenever a guest export recreates the link.
            if entry.kind == "symlink" {
                entry.mode = 0;
            }
            (path, entry)
        })
}

impl Engine {
    fn workspace_changed(&self, source: &FlightRecord, submitted: Tree) -> Refusable<bool> {
        let Some(execution) = &source.execution else {
            return Ok(false);
        };
        // The submit diff is relative to the last command. It can be empty
        // after a real edit, or nonempty after reverting to the initial tree.
        let opening = self
            .spine
            .transact(|tx| -> crate::spine::Result<_> { Ok(tx.flights()?.opening(execution)) })?;
        let Some(opening) = opening else {
            return Ok(false);
        };
        let initial: Tree = serde_json::from_slice(&self.cas.get(opening)?)
            .map_err(|e| ivm_proto::ActionableRefusal::unmeasurable(e.to_string()))?;
        Ok(workspace_entries(initial).ne(workspace_entries(submitted)))
    }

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
        if policy.pinned() || policy.require_nonempty_workspace_diff {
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
        let mut verdict = match (host.verdict, atom.verdict()) {
            (Verdict::Pass, Verdict::Pass) => Verdict::Pass,
            (Verdict::Fail | Verdict::Pass, Verdict::Fail) | (Verdict::Fail, Verdict::Pass) => {
                Verdict::Fail
            }
            _ => Verdict::Unmeasurable,
        };
        if verdict == Verdict::Pass
            && ((policy.require_nonempty_workspace_diff
                && !self.workspace_changed(source, tree)?)
                || (policy.min_executed_tests > 0
                    && executed_tests(&host.evidence).unwrap_or(0) < policy.min_executed_tests))
        {
            verdict = Verdict::Fail;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specification_preserves_legacy_bytes_and_binds_each_gate() {
        let legacy = serde_json::json!({
            "offset": 7, "required": b"yes", "historical_failure": b"no",
            "artifact_path": "src", "workspace_pins": {"tests": Sha256Digest::ZERO},
        });
        let mut policy: CourtPolicy = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(serde_json::to_value(&policy).unwrap(), legacy);
        let host = Sha256Digest::of(b"judge");
        let binary = Sha256Digest::of(b"court");
        let bytes = Writer::new()
            .digest(&host)
            .digest(&binary)
            .digest(&frozen_oracle(true).digest())
            .u64(7)
            .bytes(b"yes")
            .bytes(b"no")
            .text("src")
            .text("tests")
            .digest(&Sha256Digest::ZERO)
            .finish();
        assert_eq!(policy.specification(host, binary), bytes);
        let mut digests = std::collections::HashSet::new();
        for diff in [false, true] {
            for minimum in [0, 1, u32::MAX] {
                policy.require_nonempty_workspace_diff = diff;
                policy.min_executed_tests = minimum;
                let encoded = serde_json::to_vec(&policy).unwrap();
                let roundtrip: CourtPolicy = serde_json::from_slice(&encoded).unwrap();
                let spec = roundtrip.specification(host, binary);
                assert!(digests.insert(Sha256Digest::of(&spec)));
            }
        }

        // An offline export has to read back each layout that can be signed.
        let dir = tempfile::tempdir().unwrap();
        let cas = crate::cas::Cas::open(dir.path().join("cas"), 1 << 20, vec![]).unwrap();
        let check = |spec: &[u8]| crate::lifecycle::check_specification(&cas, spec);
        for artifact in [None, Some("src")] {
            for pins in [&[][..], &["tests"], &["build", "tests"]] {
                policy.artifact_path = artifact.map(str::to_owned);
                policy.workspace_pins = pins
                    .iter()
                    .map(|name| (name.to_string(), Sha256Digest::ZERO))
                    .collect();
                for (diff, minimum) in [(false, 0), (true, 0), (false, 1), (true, u32::MAX)] {
                    policy.require_nonempty_workspace_diff = diff;
                    policy.min_executed_tests = minimum;
                    let spec = policy.specification(host, binary);
                    let layout = format!("{artifact:?} {pins:?} {diff} {minimum}");
                    assert!(check(&spec).is_ok(), "{layout}");
                    assert!(check(&[&spec[..], &[0]].concat()).is_err(), "{layout}");
                    assert!(check(&spec[..spec.len() - 1]).is_err(), "{layout}");
                    if !diff && minimum == 0 {
                        for (flag, tests) in [(0, 0), (2, 1)] {
                            let trailer = Writer::new().u32(u32::MAX).u8(flag).u32(tests).finish();
                            let invalid = [&spec[..], &trailer].concat();
                            assert!(check(&invalid).is_err(), "{layout} {flag}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_counts_come_from_verifier_summaries_and_not_unrelated_numbers() {
        for (text, n) in [
            ("exit status: 0; IVM_RAN_TESTS=42", 42),
            ("Ran 1 test in 0.5s", 1),
            ("Ran 12 tests in 0.001s", 12),
            ("Ran 1 test in 0.1s\r\n\r\nOK (skipped=1)", 0),
            (
                "Ran 7 tests in 0.1s\n\nOK (skipped=3, expected failures=2)",
                2,
            ),
            (
                "Ran 3 tests in 0.1s\nOK (skipped=2)\nRan 1 test in 0.1s\nOK",
                2,
            ),
            ("Ran 3 tests in 0.1s\nOK (skipped=3)\nIVM_RAN_TESTS=4", 4),
            ("===== 5 passed, 9 skipped in 1.5s =====", 5),
            ("== 1 skipped, 7 passed in 1s ==", 7),
            ("===== 500 passed in 65.23s (0:01:05) =====", 500),
            ("500 passed, 2 skipped in 3665.23s (1:01:05)", 500),
            ("3 passed, 1 warning, 2 xfailed in 0.2s", 3),
            (
                "test result: ok. 2 passed; 0 failed;\ntest result: ok. 3 passed; 0 failed;",
                5,
            ),
            ("3 passed in 1s\nIVM_RAN_TESTS=0", 0),
            ("3 passed sanity checks\nRan 0 tests in 0.000s", 0),
        ] {
            assert_eq!(executed_tests(text), Some(n), "{text}");
        }
        for text in [
            "exit status: 0; Ran 0 tests",
            "Ran 12 tests",
            "Ran 1 test in 0.01s\n\nOK (skipped=2)",
            "Ran 1 test in 0.01s\nOK (skipped=bad)",
            "Ran 5 tests in 0.01s\nFAILED (failures=1)",
            "3 passed",
            "test result: ok. 3 passed; 1 failed;",
            "3 passed in 0.02s extra",
            "3 passed in 65.23s (0:01:05) extra",
            "=== 3 passed in 65.23s (0:61:05) ===",
            "100 tests collected",
            "IVM_RAN_TESTS=+1",
            "IVM_RAN_TESTS=1 ",
            "noise IVM_RAN_TESTS=1\nIVM_RAN_TESTS=2",
            "IVM_RAN_TESTS=9garbage",
            "IVM_RAN_TESTS=999999999999",
            "IVM_RAN_TESTS=12\nIVM_RAN_TESTS=0",
            "Ran -99 tests",
            "Ran 42 testcases",
            "4294967295 passed in 1s\n1 passed in 1s",
        ] {
            assert_eq!(executed_tests(text), None, "{text}");
        }
    }
}
