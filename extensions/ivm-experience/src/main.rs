// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
mod scale;
use ivm_experience::*;
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    path::Path,
};

const HELP: &str = "ivm-experience COMMAND [arguments]
  anonymize-edge                    read {config,fields} or {config,atom} from stdin
  seal                              read unsigned fields from stdin
  append STORE                      read a sealed atom from stdin
  merge-stream STORE                read a complete chain from stdin
  rollover-epoch STORE
  ask STORE PROJECT [TERMS...]
  structural-patterns STORE PROJECT
  export-training STORE PROJECT --owner OWNER --target internal|open-weights [--anonymize-salt SALT]
  add-dependency STORE              read Dependency JSON
  cascade-invalidate STORE UPSTREAM STATE
  add-causal-edge STORE             read CausalEdge JSON
  add-causal-alias STORE PROJECT    read CausalAlias JSON
  causal-check STORE PROJECT
  why-chain STORE PROJECT from|to NODE
  ack-topology STORE ATOM_ID REASON_CODE
  canon-check STORE PROJECT         read CanonSpec JSON
  record-run STORE SUBJECT RUN automatic|manual
  record-firing STORE RUN FIRING
  grade-firing STORE FIRING tp|fp [MIN_GRADED MIN_PRECISION]
  precision-report STORE PROJECT
  apply-precision-demotion STORE PROJECT MIN_GRADED MIN_PRECISION
  Project queries take --owner OWNER (default PROJECT), --runner RUNNER and --task TASK.
  verify STORE                      replay chain and compare full index
  why STORE PROJECT TASK [K]        most recent records (default 10)
  rule STORE PROJECT RULE [K]       violations (default 10)
  query STORE PROJECT PURPOSE [K]   exact failed artifacts for --runner and --task
  reuse STORE PROJECT PURPOSE [K]   read target preconditions from stdin
  resolve STORE PROJECT FAILED_ID CLEAN_ID COMMIT
  import-metrology STORE PROJECT    read ATOM/LINK JSONL from stdin
  export-metrology STORE PROJECT    emit must_block pairs
  import-spine STORE PROJECT LEDGER
  preflight DIR [--offline [--vendor DIR]]
  patch FILE hunks                  read a JSON array of old/new hunks
  patch FILE lines START END        read raw replacement text (1-based inclusive)
  patch FILE check                  compare stdin to original without writing
  scrub MAX_CHARS                   scrub stdin before truncation
  bench STORE START END             append scale workload and time lookups";

fn input() -> Result<String> {
    let mut s = String::new();
    io::stdin().read_to_string(&mut s)?;
    Ok(s)
}
fn run() -> Result<Value> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut words = Vec::new();
    let mut options = std::collections::BTreeMap::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(word) = args.next() {
        match word {
            "--owner" | "--runner" | "--task" | "--target" | "--anonymize-salt" => {
                let v = args
                    .next()
                    .filter(|v| !v.trim().is_empty() && !v.starts_with("--"))
                    .ok_or("missing flag value")?;
                if options.insert(word, v).is_some() {
                    return Err("duplicate option".into());
                }
            }
            "--" => {
                words.extend(args);
                break;
            }
            _ => words.push(word),
        }
    }
    let opt = |name: &str| options.get(name).copied();
    let command = *words.first().ok_or(HELP)?;
    for key in options.keys() {
        let allowed = match *key {
            "--owner" => matches!(
                command,
                "why"
                    | "reuse"
                    | "query"
                    | "rule"
                    | "ask"
                    | "structural-patterns"
                    | "resolve"
                    | "export-training"
                    | "add-causal-alias"
                    | "causal-check"
                    | "why-chain"
                    | "canon-check"
                    | "precision-report"
                    | "apply-precision-demotion"
            ),
            "--runner" | "--task" => matches!(
                command,
                "why"
                    | "rule"
                    | "reuse"
                    | "query"
                    | "ask"
                    | "structural-patterns"
                    | "causal-check"
                    | "why-chain"
            ),
            _ => command == "export-training",
        };
        if !allowed {
            return Err("unsupported option for command".into());
        }
    }
    let lane = words.get(2).copied().unwrap_or_default();
    let owner = opt("--owner").unwrap_or(lane);
    let caller = Caller {
        owner,
        lane,
        runner: opt("--runner"),
        task: opt("--task"),
    };
    if let [command, dir, ..] = words.as_slice()
        && matches!(
            *command,
            "verify"
                | "rule"
                | "why"
                | "reuse"
                | "query"
                | "resolve"
                | "export-metrology"
                | "ask"
                | "structural-patterns"
                | "export-training"
                | "rollover-epoch"
                | "precision-report"
                | "causal-check"
                | "why-chain"
                | "canon-check"
        )
        && !Path::new(dir).join("atoms.chain.jsonl").is_file()
    {
        return Err("missing experience ledger".into());
    }
    match words.as_slice() {
        ["bench", dir, start, end] => scale::run(Path::new(dir), start.parse()?, end.parse()?),
        ["anonymize-edge"] => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Request {
                config: EdgeProjectionConfig,
                fields: Option<Fields>,
                atom: Option<Atom>,
            }
            let request: Request =
                serde_json::from_str(&input()?).map_err(|_| "invalid edge request")?;
            let fields = match (request.fields, request.atom) {
                (Some(f), None) => f,
                (None, Some(a)) => a.fields,
                _ => return Err("expected one edge input".into()),
            };
            Ok(json!(project_anonymized_structural_edge(
                &fields,
                &request.config
            )?))
        }
        ["seal"] => Ok(json!(serde_json::from_str::<Fields>(&input()?)?.seal()?)),
        ["append", dir] => {
            Ok(json!({"appended":Store::open(dir)?.append(&serde_json::from_str(&input()?)?)?}))
        }
        ["verify", dir] => Ok(json!({"verified":Store::open(dir)?.verify()?})),
        ["merge-stream", dir] => Ok(json!({"appended":Store::open(dir)?.merge_stream(&input()?)?})),
        ["rollover-epoch", dir] => Ok(json!(Store::open(dir)?.rollover_epoch()?)),
        ["why", dir, _, task, k @ ..] if k.len() <= 1 => Ok(json!(Store::open(dir)?.why_as(
            &caller,
            task,
            k.first().unwrap_or(&"10").parse()?
        )?)),
        ["rule", dir, _, rule, k @ ..] if k.len() <= 1 => Ok(json!(Store::open(dir)?.by_rule_as(
            &caller,
            rule,
            k.first().unwrap_or(&"10").parse()?
        )?)),
        ["query", dir, _, purpose, k @ ..] if k.len() <= 1 => {
            let task = caller.task.ok_or("query requires --task")?;
            caller.runner.ok_or("query requires --runner")?;
            let target: PreconditionSet = serde_json::from_str(&input()?)?;
            let selection = Store::open(dir)?.reuse_as(
                &caller,
                purpose,
                &target,
                k.first().unwrap_or(&"10").parse()?,
            )?;
            // Constrain only an identical submission in the same task. No
            // evidence text, positive examples or recalled hints are actions.
            let blocked: std::collections::BTreeSet<_> = selection
                .valid
                .iter()
                .map(|candidate| &candidate.atom)
                .filter(|atom| {
                    atom.task == task
                        && atom.atom_kind == AtomKind::NegativeConstraint
                        && target.court_policy_sha256.as_ref()
                            == Some(&atom.verification.oracle_digest)
                        && atom.state_change.delta_digest.bytes().any(|b| b != b'0')
                })
                .map(|atom| &atom.state_change.delta_digest)
                .collect();
            Ok(json!({"blocked_artifacts":blocked}))
        }
        ["reuse", dir, _, purpose, k @ ..] if k.len() <= 1 => {
            Ok(json!(Store::open(dir)?.reuse_as(
                &caller,
                purpose,
                &serde_json::from_str(&input()?)?,
                k.first().unwrap_or(&"10").parse()?
            )?))
        }
        ["resolve", dir, _, failed, clean, commit] => {
            Ok(json!({"appended":Store::open(dir)?.resolve_for(&[caller],failed,clean,commit)?}))
        }
        ["ask", dir, _, terms @ ..] => Ok(json!(Store::open(dir)?.ask(
            &caller,
            &terms.iter().map(|s| s.to_string()).collect::<Vec<_>>()
        )?)),
        ["structural-patterns", dir, _] => {
            Ok(json!(Store::open(dir)?.structural_patterns(&caller)?))
        }
        ["export-training", dir, _] => {
            let target = match opt("--target") {
                Some("internal") => TrainingTarget::Internal,
                Some("open-weights") => TrainingTarget::OpenWeights,
                _ => return Err("training target required".into()),
            };
            Ok(json!(Store::open(dir)?.export_training_pairs(
                opt("--owner").ok_or("training owner required")?,
                lane,
                target,
                opt("--anonymize-salt")
            )?))
        }
        ["add-dependency", dir] => Ok(
            json!({"appended":Store::open(dir)?.add_dependency(&serde_json::from_str(&input()?)?)?}),
        ),
        ["add-dependency", dir, upstream, downstream, kind, pin @ ..] if pin.len() <= 1 => {
            let edge = Dependency {
                upstream: upstream.to_string(),
                downstream: downstream.to_string(),
                kind: serde_json::from_value(json!(kind))?,
                upstream_content_hash: pin.first().map(|s| s.to_string()),
            };
            Ok(json!({"appended":Store::open(dir)?.add_dependency(&edge)?}))
        }
        ["cascade-invalidate", dir, id, state] => Ok(json!(
            Store::open(dir)?.cascade_invalidate(id, serde_json::from_value(json!(state))?)?
        )),
        ["add-causal-edge", dir] => Ok(
            json!({"appended":Store::open(dir)?.add_causal_edge(&serde_json::from_str(&input()?)?)?}),
        ),
        ["add-causal-alias", dir, _] => Ok(
            json!({"appended":Store::open(dir)?.add_causal_alias(owner,lane,&serde_json::from_str(&input()?)?)?}),
        ),
        ["causal-check", dir, _] => Ok(json!(Store::open(dir)?.causal_check(&caller)?)),
        ["why-chain", dir, _, direction @ ("from" | "to"), node] => Ok(json!(
            Store::open(dir)?.why_chain(&caller, node, *direction == "to")?
        )),
        ["canon-check", dir, _] => Ok(json!(Store::open(dir)?.check_canon(
            owner,
            lane,
            &serde_json::from_str(&input()?)?
        )?)),
        ["ack-topology", dir, id, reason] => {
            Ok(json!({"appended":Store::open(dir)?.ack_topology(id,reason)?}))
        }
        ["record-run", dir, id, run, mode @ ("automatic" | "manual")] => {
            Ok(json!({"appended":Store::open(dir)?.record_run(id,run,*mode=="automatic")?}))
        }
        ["record-firing", dir, run, id] => {
            Ok(json!({"appended":Store::open(dir)?.record_firing(run,id)?}))
        }
        [
            "grade-firing",
            dir,
            id,
            grade @ ("tp" | "fp"),
            thresholds @ ..,
        ] => {
            let store = Store::open(dir)?;
            let added = match thresholds {
                [] => store.grade_firing(id, *grade == "tp")?,
                [samples, precision] => store.grade_firing_with_thresholds(
                    id,
                    *grade == "tp",
                    samples.parse()?,
                    precision.parse()?,
                )?,
                _ => return Err(HELP.into()),
            };
            Ok(json!({"appended":added}))
        }
        ["precision-report", dir, _] => Ok(json!(Store::open(dir)?.precision_report(owner, lane)?)),
        ["apply-precision-demotion", dir, _, samples, precision] => {
            Ok(json!(Store::open(dir)?.apply_precision_demotion(
                owner,
                lane,
                samples.parse()?,
                precision.parse()?
            )?))
        }
        ["import-metrology", dir, lane] => {
            Ok(json!({"appended":import_metrology_jsonl(&Store::open(dir)?,lane,&input()?)?}))
        }
        ["export-metrology", dir, lane] => Ok(json!(export_metrology_must_block(
            &Store::open(dir)?,
            &[lane.to_string()]
        )?)),
        ["import-spine" | "import-ivm-spine", dir, lane, ledger] => {
            Ok(json!({"appended":import_ivm_spine(&Store::open(dir)?,Path::new(ledger),lane)?}))
        }
        ["scrub", n] => Ok(json!(scrub_and_bound(&input()?, n.parse()?))),
        ["preflight", dir, options @ ..] => {
            let root = Path::new(dir);
            let report = match options {
                [] => WorkspacePreflight::inspect(root, false)?,
                ["--offline"] => WorkspacePreflight::inspect(root, true)?,
                ["--offline", "--vendor", vendor] => {
                    WorkspacePreflight::inspect_with_vendor(root, Path::new(vendor))?
                }
                _ => return Err(HELP.into()),
            };
            Ok(json!(report))
        }
        ["patch", path, action @ ..] => {
            let file = Path::new(path);
            match action {
                ["hunks"] => {
                    PatchApplier::apply_hunks(file, &serde_json::from_str::<Vec<Hunk>>(&input()?)?)?
                }
                ["lines", a, b] => {
                    PatchApplier::replace_lines(file, a.parse()?, b.parse()?, &input()?)?
                }
                ["check"] => PatchApplier::check(file, input()?.as_bytes())?,
                _ => return Err(HELP.into()),
            }
            Ok(json!({"ok":true}))
        }
        _ => Err(HELP.into()),
    }
}
fn main() {
    if matches!(
        std::env::args().nth(1).as_deref(),
        Some("--help" | "-h" | "help")
    ) {
        println!("{HELP}");
        return;
    }
    match run() {
        Ok(v) => {
            println!("{v}");
            if v["issues"].as_array().is_some_and(|a| !a.is_empty()) {
                std::process::exit(1)
            }
        }
        Err(e) => {
            eprintln!("ivm-experience: {e}");
            std::process::exit(1)
        }
    }
}
