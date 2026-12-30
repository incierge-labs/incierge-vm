// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Workload driver. Timings use one locked snapshot and a warm SQLite handle.
use ivm_experience::*;
use serde_json::{Value, json};
use std::{path::Path, time::Instant};

fn sample(i: u64) -> Result<Atom> {
    let mut f = Fields::new("scale", &format!("job-{i}"), Substrate::HistoricalReplay);
    f.purpose_digest = sha256("same purpose");
    f.preconditions.assumptions_digest = sha256(if i < 10 || i % 2 == 0 {
        "exact"
    } else {
        "stale"
    });
    f.preconditions.policy_version = if i < 10 { "current" } else { "old" }.into();
    f.verification.verdict = Verdict::Pass;
    f.execution_telemetry.epoch = i;
    f.verification.oracle_digest = sha256("verification gate");
    f.verification.evidence_digest = sha256(format!("{}:{:?}", f.task, f.execution_telemetry));
    f.provenance = Provenance::CourtVerified;
    f.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
    f.reuse.eligible = true;
    f.seal()
}

pub fn run(dir: &Path, start: u64, end: u64) -> Result<Value> {
    if start >= end || end <= 10 {
        return Err("expected increasing tiers above ten".into());
    }
    let s = Store::open(dir)?;
    let begin = Instant::now();
    for lo in (start..end).step_by(4096) {
        let batch = (lo..end.min(lo + 4096))
            .map(sample)
            .collect::<Result<Vec<_>>>()?;
        if s.append_batch(&batch)? != batch.len() {
            return Err("duplicate benchmark event".into());
        }
    }
    let throughput = (end - start) as f64 / begin.elapsed().as_secs_f64();
    let target = sample(0)?;
    let caller = Caller::new("scale", "scale");
    s.read_snapshot(|s| {
        let mut reuse = Vec::new();
        let mut why = Vec::new();
        let mut correct = 0;
        let mut total = 0;
        for i in 0..100 {
            let now = Instant::now();
            let result = s.reuse(&caller, &target.purpose_digest, &target.preconditions, 10)?;
            reuse.push(now.elapsed().as_secs_f64() * 1000.);
            if result.valid.len() != 10
                || result.rejected.is_empty()
                || result
                    .rejected
                    .iter()
                    .any(|c| c.atom.execution_telemetry.epoch < 10 || c.delta.is_empty())
            {
                return Err("invalid reuse sample".into());
            }
            let mut seen = std::collections::BTreeSet::new();
            for c in result.valid {
                total += 1;
                if c.atom.execution_telemetry.epoch < 10
                    && c.atom.preconditions == target.preconditions
                    && seen.insert(c.atom.atom_id.clone())
                {
                    correct += 1;
                }
            }
            let task = format!("job-{}", (i * 7919) % end);
            let now = Instant::now();
            let rows = s.why(&caller, &task, 1)?;
            why.push(now.elapsed().as_secs_f64() * 1000.);
            if rows.len() != 1 || rows[0].atom.task != task {
                return Err("incorrect why lookup".into());
            }
        }
        let latency = |mut t: Vec<f64>| {
            t.sort_by(f64::total_cmp);
            json!({"p50":t[49],"p95":t[94]})
        };
        Ok(json!({
            "events":end,
            "appended":end-start,
            "append_throughput_ops_per_sec":throughput,
            "incremental_query_latency_ms":{"reuse":latency(reuse),"why":latency(why)},
            "valid_selection_precision":correct as f64/total as f64,
            "drifted_spurious_adoption_rate":(total-correct) as f64/total as f64
        }))
    })
}
