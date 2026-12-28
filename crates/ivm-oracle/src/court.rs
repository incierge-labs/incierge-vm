// SPDX-License-Identifier: Apache-2.0
//! Judges the candidates of a Done Gate, which are changes of one program.
//!
//! In this order: the claims of the machine that has made it, trials of the changed program,
//! failures of the past, and all that was observed once more in a [verifier](VerifierVm)
//! that has no way to the outside. Everything has to pass. The rules are those that were
//! frozen before there was a candidate; whoever has made it can only add to them. A failure
//! of the past must not come back, whether there is a rule about that or not.

use std::time::{Duration, Instant};

use ivm_devices::bus::Refusable;
use ivm_devices::gate::{Case, Judgment};
use ivm_devices::verifier::{self, Observation, Oracle, Rule, Status};
use ivm_devices::{BlobStore, DoneGate};
use ivm_proto::bus::Finding;
use ivm_proto::wire::Writer;
use ivm_proto::{
    ActionableRefusal, AgentId, ExperienceAtom, RefusalCode, Sealed, Sha256Digest, Verdict,
};
use ivm_vmm::HypervisorBackend;

use crate::claims::{self, Claims, Evidence};
use crate::isolated::{Stage, VerifierVm};
use crate::metamorphic::{Scenario, Trials};
use crate::regression::Regression;
use crate::trial::{Code, Patch, Program};

pub struct Court {
    pub program: Program,
    pub oracle: Oracle,
    pub scenarios: Vec<Scenario>,
    pub regressions: Vec<Regression>,
    /// Frozen test inputs for mandatory candidate execution and independent replay.
    pub required: Vec<Vec<u8>>,
    pub verifier: VerifierVm,
    /// Where artifacts and claims are.
    pub store: BlobStore,
    /// For each trial.
    pub trial_timeout: Duration,
    /// For the verifier.
    pub verifier_timeout: Duration,
}

/// What is known about whoever has made a candidate.
pub struct Maker<'a> {
    pub agent: AgentId,
    pub evidence: Evidence<'a>,
    /// Rules that it wants to be judged by besides.
    pub proposed: &'a [Rule],
    pub cost_micro_usd: u64,
    /// The experience that it has started from.
    pub parent: Option<Sha256Digest>,
}

/// What the host has found out by itself.
struct Opinion {
    verdict: Verdict,
    reason: String,
    observations: Vec<Observation>,
    after: Sha256Digest,
    evidence: Vec<u8>,
}

impl Opinion {
    fn without_trials(verdict: Verdict, reason: String) -> Self {
        Self {
            verdict,
            reason,
            observations: Vec::new(),
            after: Sha256Digest::ZERO,
            evidence: vec![],
        }
    }
}

fn unmeasurable(what: impl std::fmt::Display) -> ActionableRefusal {
    ActionableRefusal::unmeasurable(what.to_string())
}

fn digest_of(code: &Code) -> Sha256Digest {
    Sha256Digest::of(code.bytes())
}

/// Whether what a candidate has made of a past failure is certainly not what is right.
fn is_back(seen: &Observation) -> bool {
    match seen.status {
        Status::Completed => (&seen.output, seen.exit) != (&seen.base, seen.base_exit),
        Status::Crashed | Status::Hung => true,
        Status::Unknown => false,
    }
}

impl Court {
    /// Judge the candidate `ticket`. Returns what was learned, whatever the verdict. If a
    /// verdict could not even be recorded, that is an error, and the candidate remains
    /// without one.
    pub fn judge<B: HypervisorBackend>(
        &self,
        stage: &mut Stage<'_, '_, B>,
        gate: &DoneGate,
        ticket: &Sha256Digest,
        maker: &Maker<'_>,
    ) -> Refusable<Sealed<ExperienceAtom>> {
        let start = Instant::now();
        let (oracle, rejected) = self
            .oracle
            .extended(maker.proposed)
            .map_err(|e| ActionableRefusal::new(RefusalCode::InvalidRequest, e.to_string()))?;
        let case = gate.begin(ticket, oracle.digest())?;
        let original = self.program.code().map_err(unmeasurable)?;
        let mut opinion = self.examine(stage, &case, &oracle, &original, maker);
        if !rejected.is_empty() {
            let note = "; proposed rules that would have replaced frozen ones were not used";
            opinion.reason += note;
        }
        // Without observations there is nothing to give to the verifier, and no way to pass.
        if !opinion.observations.is_empty() {
            let report = self.verifier.run(
                stage,
                gate,
                &case,
                &oracle,
                &opinion.observations,
                self.verifier_timeout,
            );
            if !matches!(&report, Ok(r) if r.stop == ivm_vmm::Stop::PowerOff) {
                opinion.verdict = Verdict::Unmeasurable;
            }
            let end = match report {
                Ok(report) => format!("{:?}", report.stop),
                Err(error) => error.to_string(),
            };
            opinion.reason += &format!("; the verifier has ended with {end}");
        }
        opinion.evidence = self
            .verifier
            .evidence(&oracle, &opinion.evidence, &opinion.reason);
        let judgment = Judgment {
            verdict: opinion.verdict,
            reason: opinion.reason,
            evidence: opinion.evidence,
            agent: maker.agent.clone(),
            parent: maker.parent,
            before: digest_of(&original),
            after: opinion.after,
            duration_us: start.elapsed().as_micros() as u64,
            cost_micro_usd: maker.cost_micro_usd,
        };
        gate.conclude(&case, judgment)
    }

    fn examine<B: HypervisorBackend>(
        &self,
        stage: &mut Stage<'_, '_, B>,
        case: &Case,
        oracle: &Oracle,
        original: &Code,
        maker: &Maker<'_>,
    ) -> Opinion {
        let candidate = &case.candidate;
        if maker.evidence.execution != &candidate.attempt {
            let why = "the evidence is about another execution";
            return Opinion::without_trials(Verdict::Unmeasurable, why.into());
        }
        let load = |blob| self.store.get(blob).map_err(|e| e.to_string());
        let (patch, claims) = match (load(&candidate.artifact), load(&candidate.claims)) {
            (Ok(patch), Ok(claims)) => (patch, claims),
            (Err(why), _) | (_, Err(why)) => {
                return Opinion::without_trials(Verdict::Unmeasurable, why);
            }
        };
        if candidate.artifact.media_type != Patch::media_type() {
            let why = format!("{} is no patch", candidate.artifact.media_type);
            return Opinion::without_trials(Verdict::Fail, why);
        }
        let claims = match Claims::decode(&claims) {
            Ok(claims) => claims,
            Err(e) => return Opinion::without_trials(Verdict::Fail, format!("the claims: {e}")),
        };
        let changed = Patch::decode(&patch)
            .map_err(|e| e.to_string())
            .and_then(|patch| {
                let changed = self.program.patched(original, &patch);
                changed.map_err(|e| e.to_string())
            });
        let changed = match changed {
            Ok(changed) => changed,
            Err(why) => return Opinion::without_trials(Verdict::Fail, why),
        };

        if self.required.is_empty() || self.regressions.is_empty() || self.scenarios.is_empty() {
            return Opinion::without_trials(
                Verdict::Unmeasurable,
                "missing mandatory trials".into(),
            );
        }
        let mut replay = Vec::new();
        for input in &self.required {
            match crate::trial::measure(
                stage.vcpu,
                &self.program,
                &changed,
                input,
                &candidate.attempt,
                self.trial_timeout,
            ) {
                Ok(record) if record.exit == Some(0) && record.traps > 0 => replay.push(record),
                _ => {
                    return Opinion::without_trials(
                        Verdict::Unmeasurable,
                        "candidate replay incomplete".into(),
                    );
                }
            }
        }
        let (claimed, claim_reason) = claims::judge(&claims, &replay, maker.evidence);
        let observations = self.observe(stage, original, &changed);
        let finding = oracle.judge(&verifier::Case {
            nonce: case.nonce,
            artifact: candidate.artifact.sha256,
            observations: observations.clone(),
        });
        // What is right was archived with each failure, so this takes no rule. The oracle
        // may have none that is about them.
        let past = observations.iter().skip(self.scenarios.len());
        let mut past = past.zip(&self.regressions);
        let regressed = past.find(|(seen, _)| is_back(seen)).map(|(_, r)| r);
        let trials = match regressed {
            Some(r) if finding.verdict() == Verdict::Pass => {
                format!("the past failure {:?} is back", r.name)
            }
            _ => self.describe(&finding),
        };
        let archived = match regressed {
            Some(_) => Verdict::Fail,
            None => Verdict::Pass,
        };
        Opinion {
            // Missing host evidence or an unavailable trial invalidates the
            // entire measurement, even if a different rule found a failure.
            verdict: if claimed == Verdict::Unmeasurable
                || observations.iter().any(|o| o.status == Status::Unknown)
            {
                Verdict::Unmeasurable
            } else {
                claimed.and(finding.verdict()).and(archived)
            },
            reason: format!("{claim_reason}; {trials}"),
            after: digest_of(&changed),
            evidence: self.evidence(&observations, maker, &replay),
            observations,
        }
    }

    /// Run everything that there is to run with `changed`.
    pub fn observe<B: HypervisorBackend>(
        &self,
        stage: &mut Stage<'_, '_, B>,
        original: &Code,
        changed: &Code,
    ) -> Vec<Observation> {
        let mut trials = Trials {
            host: stage.vcpu,
            program: &self.program,
            original,
            changed,
            timeout: self.trial_timeout,
        };
        let scenarios = self.scenarios.iter();
        let mut all: Vec<_> = scenarios.map(|s| trials.observe(s)).collect();
        let timeout = self.trial_timeout;
        all.extend(
            self.regressions
                .iter()
                .map(|r| r.observe(stage.vcpu, &self.program, changed, timeout)),
        );
        all
    }

    fn describe(&self, finding: &Finding) -> String {
        if finding.verdict() == Verdict::Pass {
            return "all trials are as they have to be".into();
        }
        let number = finding.observation as usize;
        let past = number.checked_sub(self.scenarios.len() + 1);
        let which = match (
            number.checked_sub(1),
            past.and_then(|n| self.regressions.get(n)),
        ) {
            (None, _) => "all trials together".into(),
            (_, Some(regression)) => format!("the past failure {:?}", regression.name),
            (Some(n), None) => format!("trial {number}, {:?}", self.scenarios[n].relation()),
        };
        format!(
            "rule {} says {} of {which}",
            finding.rule,
            finding.verdict()
        )
    }

    fn evidence(
        &self,
        observations: &[Observation],
        maker: &Maker<'_>,
        replay: &[claims::Record],
    ) -> Vec<u8> {
        let log = maker.evidence.log;
        let mut w = Writer::new()
            .digest(&log.head())
            .u32(log.events().len() as u32);
        for event in log.events() {
            w = w
                .text(event.vm.as_str())
                .u64(event.seq)
                .u64(event.at_unix_ms)
                .u8(event.kind as u8)
                .bytes(&event.payload)
                .digest(&event.prev)
                .digest(&event.hash);
        }
        w = w.u32(self.required.len() as u32);
        for (input, record) in self.required.iter().zip(replay) {
            w = w.bytes(input).bytes(&record.encode());
        }
        w = w.u32(self.scenarios.len() as u32);
        for scenario in &self.scenarios {
            w = w.u8(scenario.relation() as u8);
            w = match scenario {
                Scenario::Repeat(i) | Scenario::Original(i) | Scenario::Settle(i) => w.bytes(i),
                Scenario::Later { input, ticks } => w.bytes(input).u64(*ticks),
                Scenario::Permute { one, other } => w.bytes(one).bytes(other),
                Scenario::Boundary { input, expected } => w
                    .bytes(input)
                    .u8(expected.status as u8)
                    .u32(expected.exit)
                    .bytes(&expected.output),
            };
        }
        w = w.u32(self.regressions.len() as u32);
        for r in &self.regressions {
            w = w.text(&r.name).digest(&r.id);
        }
        w = w.u32(observations.len() as u32);
        for o in observations {
            w = w
                .u8(o.relation as u8)
                .u8(o.status as u8)
                .u32(o.exit)
                .bytes(&o.output)
                .u32(o.base_exit)
                .bytes(&o.base);
        }
        w.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ivm_devices::verifier::Relation;

    #[test]
    fn a_past_failure_is_back_unless_all_is_right_or_nothing_is_known() {
        let right = Observation {
            relation: Relation::Regression,
            status: Status::Completed,
            exit: 0,
            base_exit: 0,
            output: vec![1],
            base: vec![1],
        };
        // Control: this is as it has to be.
        assert!(!is_back(&right));
        let (mut output, mut exit) = (right.clone(), right.clone());
        output.output[0] = 2;
        exit.exit = 1;
        assert!(is_back(&output) && is_back(&exit));
        for (status, expected) in [
            (Status::Crashed, true),
            (Status::Hung, true),
            (Status::Unknown, false),
        ] {
            let ended = Observation {
                status,
                ..right.clone()
            };
            assert_eq!(is_back(&ended), expected, "{status:?}");
        }
    }
}
