// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use ivm_experience::*;
use serde::Serialize;
use std::{
    fs::{self, File},
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
enum Op {
    Append,
    Duplicate,
    Resolve,
    Drift,
    Unknown,
    Crash,
    Rebuild,
    Reopen,
    Torn,
    Middle,
    Digest,
}

#[derive(Serialize)]
struct MinimalReproJson {
    seed: u64,
    original_len: usize,
    shrunk_ops: Vec<Op>,
    violated_invariant: String,
}

// Delta debugging followed by single deletions to a fixed point. Only a
// failure of the same oracle counts as reproducing the counterexample.
fn shrink_counterexample(
    seed: u64,
    ops: &[Op],
    predicate: impl Fn(&[Op]) -> Option<String>,
) -> MinimalReproJson {
    let violated_invariant = predicate(ops).expect("expected a failing trace");
    let mut shrunk_ops = ops.to_vec();
    let mut size = ops.len().div_ceil(2);
    while size > 0 {
        let mut i = 0;
        while i < shrunk_ops.len() {
            let mut trial = shrunk_ops.clone();
            trial.drain(i..(i + size).min(trial.len()));
            if predicate(&trial).as_ref() == Some(&violated_invariant) {
                shrunk_ops = trial;
                i = 0;
            } else {
                i += size;
            }
        }
        size /= 2;
    }
    MinimalReproJson {
        seed,
        original_len: ops.len(),
        shrunk_ops,
        violated_invariant,
    }
}
fn generate(mut seed: u64) -> Vec<Op> {
    use Op::*;
    let alphabet = [
        Append, Duplicate, Resolve, Drift, Unknown, Crash, Rebuild, Reopen, Torn, Middle, Digest,
    ];
    (0..50)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            alphabet[seed as usize % alphabet.len()]
        })
        .collect()
}

#[test]
fn planted_fault_shrinks_to_three_operations() {
    use Op::*;
    let seed = 73;
    let mut ops = generate(seed);
    ops[5] = Append;
    ops[28] = Crash;
    ops[47] = Reopen;
    // Planted state bug: a crash loses a previously durable write on restart.
    let fault = |trace: &[Op]| {
        let mut durable = false;
        let mut lost = false;
        for op in trace {
            match op {
                Append => durable = true,
                Crash if durable => lost = true,
                Reopen if lost => return Some("lost acknowledged append".to_string()),
                _ => (),
            }
        }
        None
    };
    let repro = shrink_counterexample(seed, &ops, fault);
    assert_eq!(repro.shrunk_ops, [Append, Crash, Reopen]);
    for i in 0..3 {
        let mut shorter = repro.shrunk_ops.clone();
        shorter.remove(i);
        assert!(fault(&shorter).is_none());
    }
    let json = serde_json::to_value(repro).unwrap();
    assert_eq!(json["original_len"], 50);
    assert_eq!(json["seed"], seed);
    assert_eq!(json["violated_invariant"], "lost acknowledged append");
    println!("{json}");
}

fn atom(lane: &str, epoch: u64, op: Op) -> Result<Atom> {
    let mut f = Fields::new(lane, "trial", Substrate::HostWorktree);
    f.execution_telemetry.epoch = epoch;
    f.verification.verdict = match op {
        Op::Unknown => Verdict::Unmeasurable,
        Op::Resolve => Verdict::Pass,
        _ => Verdict::Fail,
    };
    f.verification.reason = "gate".into();
    f.verification.classification = Some("Class A".into());
    if op == Op::Drift {
        f.preconditions
            .env_constraints
            .insert("arch".into(), "other".into());
    }
    f.verification.oracle_digest = sha256("verification gate");
    f.verification.evidence_digest = sha256(format!("{}:{:?}", f.task, f.execution_telemetry));
    f.provenance = Provenance::CourtVerified;
    if f.verification.verdict == Verdict::Fail {
        f.atom_kind = AtomKind::NegativeConstraint;
    }
    f.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
    f.reuse.eligible = true;
    f.seal()
}

fn resources(dir: &Path, #[cfg(unix)] descriptors: usize) -> Result<()> {
    let files = fs::read_dir(dir)?.count();
    // Windows keeps the rollback journal pinned and commits by truncation.
    #[cfg(windows)]
    if fs::metadata(dir.join("index.sqlite-journal"))?.len() != 0 {
        return Err("unfinalized SQLite journal".into());
    }
    let expected = if cfg!(windows) { 4 } else { 3 };
    if files != expected || !dir.join(".metadata_never_index").is_file() {
        return Err(format!("unexpected store contents ({files} entries)").into());
    }
    #[cfg(unix)]
    if fs::read_dir("/dev/fd")?.count() != descriptors {
        return Err("descriptor count changed".into());
    }
    File::open(dir.join("atoms.chain.jsonl"))?.try_lock()?;
    #[cfg(unix)]
    let children = child_processes()?;
    #[cfg(unix)]
    if !children.is_empty() {
        return Err(format!("unreaped children {children:?}").into());
    }
    Ok(())
}

// Filter by parent in the process enumerator itself. pgrep excludes its
// own PID, so it never needs to be subtracted from a system-wide count.
#[cfg(unix)]
fn child_processes() -> Result<Vec<u32>> {
    let output = std::process::Command::new("pgrep")
        .arg("-P")
        .arg(std::process::id().to_string())
        .output()?;
    match output.status.code() {
        Some(1) if output.stdout.is_empty() && output.stderr.is_empty() => Ok(Vec::new()),
        Some(0) => Ok(String::from_utf8(output.stdout)?
            .split_whitespace()
            .map(str::parse)
            .collect::<std::result::Result<Vec<_>, _>>()?),
        _ => Err(format!("cannot enumerate children: {output:?}").into()),
    }
}

fn run(trace: &[Op]) -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let index = dir.join("index.sqlite");
    let chain = dir.join("atoms.chain.jsonl");
    let mut store = Store::open(dir)?;
    let lanes = ["left".into()];
    let failed = atom("left", 1, Op::Append)?;
    let clean = atom("left", 2, Op::Resolve)?;
    let mut expected = vec![
        failed.clone(),
        clean.clone(),
        atom("left", 3, Op::Drift)?,
        atom("left", 4, Op::Unknown)?,
    ];
    store.append_batch(&expected)?;
    store.append(&atom("right", 1, Op::Append)?)?;
    let mut resolution = None;
    #[cfg(unix)]
    let descriptors = fs::read_dir("/dev/fd")?.count();
    for (i, &op) in trace.iter().enumerate() {
        let before = fs::read(&chain)?;
        match op {
            Op::Append | Op::Drift | Op::Unknown | Op::Crash => {
                let old_index = fs::read(&index)?;
                let next = atom("left", 5 + i as u64, op)?;
                if !store.append(&next)? {
                    return Err("missing append".into());
                }
                expected.push(next);
                if op == Op::Crash {
                    // Recreate exactly the durable log / pre-commit sidecar window.
                    fs::write(&index, old_index)?;
                }
            }
            Op::Duplicate => {
                if store.append(&failed)? {
                    return Err("duplicate append".into());
                }
            }
            Op::Resolve => {
                let commit = sha256(i.to_string());
                let result = store.resolve(&lanes, &failed.atom_id, &clean.atom_id, &commit);
                match (&resolution, result) {
                    (None, Ok(true)) => resolution = Some(commit),
                    (Some(_), Err(e)) if e.to_string() == "conflicting resolution link" => {}
                    _ => return Err("unexpected resolution result".into()),
                }
            }
            Op::Reopen => store = Store::open(dir)?,
            Op::Rebuild => fs::remove_file(&index)?,
            Op::Torn | Op::Middle | Op::Digest => {
                let mut broken = before.clone();
                let middle = before.iter().position(|b| *b == b'\n').unwrap() + 1;
                match op {
                    Op::Torn => broken.extend(b"{"),
                    Op::Middle => {
                        let pos = before[middle..]
                            .windows(4)
                            .position(|w| w == b"gate")
                            .unwrap();
                        broken[middle + pos] = b'G';
                    }
                    _ => {
                        let key = b"\"record_sha256\":\"";
                        let p =
                            before.windows(key.len()).position(|w| w == key).unwrap() + key.len();
                        broken[p] = if broken[p] == b'a' { b'b' } else { b'a' };
                    }
                }
                fs::write(&chain, broken)?;
                if store.verify().is_ok() || store.why(&lanes, "trial", 10).is_ok() {
                    return Err("accepted damaged chain".into());
                }
                // Check replay independently of the file metadata guard.
                fs::remove_file(&index)?;
                if Store::open(dir).is_ok() {
                    return Err("rebuilt corrupt index".into());
                }
                fs::write(&chain, &before)?;
            }
        }
        if !fs::read(&chain)?.starts_with(&before) {
            return Err("rewritten history".into());
        }
        if store.verify()? as usize != expected.len() + 1 + usize::from(resolution.is_some()) {
            return Err("chain count".into());
        }
        let all = store.why(&lanes, "trial", 100)?;
        if !all.iter().map(|c| &c.atom).eq(expected.iter().rev())
            || !store.why(&["absent".into()], "trial", 100)?.is_empty()
            || store.why(&[], "trial", 1).is_ok()
        {
            return Err("lane or epoch history".into());
        }
        if all
            .last()
            .unwrap()
            .causal_links
            .clean_resolution
            .as_ref()
            .map(|l| &l.subsequent_clean_commit_sha)
            != resolution.as_ref()
        {
            return Err("first resolution changed".into());
        }
        let selected = store.reuse(&lanes, &failed.purpose_digest, &failed.preconditions, 100)?;
        if selected.valid.is_empty()
            || selected.rejected.is_empty()
            || selected.valid.iter().any(|c| {
                c.atom.project_lane != "left"
                    || c.atom.preconditions != failed.preconditions
                    || !c.delta.is_empty()
            })
            || selected.rejected.iter().any(|c| {
                c.atom.project_lane != "left"
                    || c.disposition != Some(ReuseDisposition::Invalidated)
                    || (c.atom.verification.verdict != Verdict::Unmeasurable
                        && !c.delta.contains_key("env_constraints.arch"))
            })
            || all.iter().any(|c| {
                c.atom.verification.verdict == Verdict::Unmeasurable && c.atom.reuse.eligible
            })
            || selected.valid.len() + selected.rejected.len() != expected.len()
        {
            return Err("invalid reuse selection".into());
        }
        resources(dir, #[cfg(unix)] descriptors)?;
    }
    Ok(())
}

#[test]
fn state_machine() {
    #[cfg(unix)]
    check_child_observation();
    run_seeds();
}

#[cfg(unix)]
fn check_child_observation() {
    // A reader blocked on an open pipe remains observable until we send EOF.
    let mut reader = std::process::Command::new("cat")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let observed = child_processes();
    assert!(reader.wait().unwrap().success());
    assert_eq!(observed.unwrap(), [reader.id()]);
    assert!(child_processes().unwrap().is_empty());
}

fn run_seeds() {
    for seed in (0xace5..0xace5 + 19).chain([0x12345]) {
        let trace = generate(seed);
        if let Err(e) = run(&trace) {
            eprintln!("seed {seed} failed: {e:?}");
            let repro = shrink_counterexample(seed, &trace, |ops| {
                if ops == trace {
                    Some(e.to_string())
                } else {
                    run(ops).err().map(|e| e.to_string())
                }
            });
            panic!("{e}: {}", serde_json::to_string(&repro).unwrap());
        }
    }
}
