# ivm-experience

Standalone Unix library and CLI for `ivm.experience_contract.v1`. Build from
this directory with Rust 1.89 or newer. SQLite is bundled. The root Cargo
workspace and the VM binaries are independent of this extension.

```sh
build=$(mktemp -d)
cargo test --locked --offline --target-dir "$build"
cargo build --locked --offline --release --target-dir "$build"
tool="$build/release/ivm-experience"
"$tool" --help
"$tool" import-spine "$build/store" example "$LEDGER"
"$tool" verify "$build/store"
"$tool" why "$build/store" example boundary
```

## Write and query

Create `Fields::new(project, task, substrate)`, populate the actual digests,
preconditions, execution counters and verdict, then call `seal()` and
`Store::append`. Constructors default to unknown evidence and no reuse.
The CLI equivalents are `seal < fields.json` and `append STORE < atom.json`.
The wire task key is the snake-case spelling of `taskId`. Atom IDs use
`EA-` followed by SHA-256 over compact Serde JSON of `Fields` in declaration
order, with sorted maps. Deserialization and append both check the address.
Reasons and permitted hunks are scrubbed before the 4,096-character limit.
Only submit mechanical facts and reviewed diff hunks. Pattern matching cannot
determine the rights to text or identify every secret.

The host authenticates the caller and supplies a trusted owner, project, runner
and task. The standalone CLI accepts these assertions for local use. Protect
the directory and restrict writer and administrative commands to trusted hosts.
Legacy Rust methods accepting `allowed_projects` use each lane as its owner.
Use `Caller::new(owner, lane).with_runner(runner).with_task(task)` with
`reuse_as`, `why_as`, `by_rule_as` and `ask` for explicit identities.
`reuse STORE PROJECT PURPOSE < preconditions.json` selects eligible exact
matches newest first. The three result arrays are `valid` (ValidReuse),
`reference_only` (ReferenceOnly) and `rejected` (Invalidated). Each has its
own limit. Only an eligible CourtVerified PositiveReuse pass or
NegativeConstraint failure qualifies. Matching Observed and Claimed rows
remain references. Legacy v1 rows default to Observed and PositiveReuse
without changing their addresses. Drift, unknown verdicts and later verified
supersession invalidate a match. A replacement names the older same-lane
address in `supersedes_atom_id` and cannot come from an earlier epoch.
Set `is_recalled_context` on retrieved input to prohibit re-extraction.

Treat seal and append as trusted producer interfaces. A content address
cannot authenticate a Court verdict. Grant write access only to the host
pipeline that validates the independent receipt before asserting CourtVerified.
Metrology imports cannot assert it. Separate index ranges sample drift with field-level
[source, target] differences, including missing environment keys. `why`
queries task history and `rule` queries violations. The default limit is ten.
A subsequent Class A pass for the same lane and task can resolve a failure
at the same or later epoch. The first link wins. Results keep the immutable
atom and expose folded `causal_links` beside it.

## Eight concepts and six axes

| Concept | Decision |
|---|---|
| Owner | `owner_id` identifies the custodian of data and grants. Only legacy fields with omitted ownership inherit the project. Empty ownership is invalid. |
| Project | `project_lane` identifies the work area. A lane can contain multiple custodians. |
| Task | The wire task key and `purpose_digest` bind the work and objective. |
| Runner | `actor` records role (Worker, Court, Orchestrator or HumanArbiter), runner ID and optional model. A change of runner does not transfer ownership. |
| Reuse policy | `reuse_policy.scope` limits worker access. A nonempty `allowed_runners` further restricts every grant. |
| Training policy | `training_policy` records a separate allowance, structural anonymization requirement and license basis. |
| Visibility | `visibility` separates WorkerVisible material from CourtSecret records. Worker queries and training exclude CourtSecret. |
| Trust | `trust_tier` distinguishes RawInternal, AnonymizedStructural and PublicShareable. The latter two exclude source objects, raw paths and hunks. |

The six independent axes are host, stream, epoch, sequence within the stream,
branch lineage and Court generation. The first four live in `coordinates`.
Host chip and RAM describe the machine. The unique database key is
`(owner_id, lane, host_id, stream_id, epoch_id, local_seq)`. A branch records
`parent_snapshot_id`, `branch_id` and disposition under `lineage`. A rollback
retains its failed evidence. `preconditions.court_policy_sha256` participates
in drift, including changes between absent and present. Query-time drift
rejects that match without destroying evidence from another generation.
CourtVerified requires two nonzero SHA-256 digests for oracle and evidence.
All extensions participate in the content address. Omitted legacy defaults
preserve original v1 bytes. Missing reuse and training policies mean Deny
and Forbidden respectively.

For explicit streams, supply a stable host and stream and number events from
one. The all-default coordinate represents unnumbered legacy input, assigned
the original record sequence in the local/default stream. `merge-stream DST
< SRC/atoms.chain.jsonl` validates and replays the complete source before
appending a destination batch. Independently recorded copies of a dependency,
edge, acknowledgment, canon flag or precision event count once. A remote
flag or explicit demotion leaves an inactive or acknowledged subject alone.
A conflicting edge body, acknowledgment reason or precision event rejects
the batch. A different atom at the same coordinate returns LedgerCorrupt.
The destination has its own global
chain sequence. `rollover-epoch STORE` appends an anchor and returns the next
`epoch_id` and `prev_epoch_tail_sha256`. Include both in subsequent explicit
local writes and restart the sequence. Offline source anchors are tracked
separately. Reopening an older index rebuilds it transactionally from the
verified chain and checks the previous indexed head.

### Permission checks

Pass `--owner OWNER` to select a custodian (default PROJECT), `--runner ID`
for runner checks and `--task NAME` for SameTaskCrossRunner. SameRunnerOnly
requires a matching identity. SameProjectCrossRunner permits a handoff
within the owner and lane. Missing caller attributes cannot satisfy a
restriction. The worker reads apply these checks before the result limit.
Only `structural-patterns STORE PROJECT` crosses projects. It returns
mechanical failure classes and change counts, excluding identifiers, prose
and paths. CrossProjectStructural stays with the same owner. Sharing with
another owner requires CrossOwnerAnonymized and structural trust, or
PublicAnonymized and PublicShareable trust.

`export-training STORE PROJECT --owner OWNER --target internal|open-weights
[--anonymize-salt SALT]` returns a JSON array of Trajectory and Contrastive
rows. Each arm must independently have a nonempty license basis, verified
outcome and exact target allowance (InternalModelTrainingAllowed or
OpenWeightsDistillationAllowed). Forbidden, EvaluationOnly and
SameFamilyDistillationOnly provide no grant for either target. The CLI has
no authenticated family information. A failed or rolled-back trial can
pair with a committed pass in the same task or from the same parent
snapshot within this owner and lane. Explicit salt requests a structural
projection for every row. Required anonymization and scrubbed hunks block
raw export. Use the Rust API to keep a sensitive salt out of process arguments.

### Five deterministic unk0 engines

| Engine | Commands and behavior |
|---|---|
| Cascade | `add-dependency STORE UPSTREAM DOWNSTREAM KIND [HASH]` adds a directed dependency. A pin is the upstream content digest without the address prefix. `cascade-invalidate STORE UPSTREAM STATE` reports lexically ordered evaluation, cycle witnesses and the converged dispositions. Revoke dominates Regenerate and Reindex. |
| Causal graph | `add-causal-edge STORE` and `add-causal-alias STORE PROJECT` read JSON from stdin. `causal-check STORE PROJECT` reports tiers, directed cycles, polarity contradictions and the approved constraint pack. `why-chain STORE PROJECT from CAUSE` or `to EFFECT` traverses exact declarations with evidence. |
| Canon | `canon-check STORE PROJECT < spec.json` checks paths, policy versions and structured rule IDs. `ack-topology STORE ATOM_ID REASON_CODE` records a prospective exemption. Acknowledgment cannot restore invalidated evidence. |
| Precision | `record-run STORE SUBJECT RUN manual or automatic`, `record-firing STORE RUN FIRING` and `grade-firing STORE FIRING tp or fp [MIN_GRADED MIN_PRECISION]` preserve history. `precision-report STORE PROJECT` distinguishes NeverExecuted, ManualOnly and Automatic. Zero grades give null precision. Three or more grades below 0.5 precision demote an active subject to ReferenceOnly by default. `apply-precision-demotion STORE PROJECT MIN_GRADED MIN_PRECISION` evaluates a new threshold. |
| Pull | `ask STORE PROJECT [TERMS...]` ranks exact substring matches case-insensitively by terms matched, occurrences and recency. It discloses the snapshot head, epoch and per-hit epoch lag. The serving shelf contains ValidReuse, stacks contain references and rejected matches contribute only to the invalidated count. Check preconditions with `reuse` before acting. |

Causal aliases are explicit and single-hop. A breaker or counterfactual is
necessary for testability. Evidence references support Declared. Two
independently verified opposing outcomes in the same owner and lane can
establish ObservedBothSides. Untestable and contradicted edges stay out of
the constraint pack. The journal stores declarations, acknowledgments, run
events, grades and demotions so losing the sidecar cannot restore a revoked
or noisy memory.

## Structural projection

Pipe one JSON request into `anonymize-edge` with a `config` object and either
unsigned `fields` or a sealed `atom`. Supply a private, high-entropy `salt`,
`allowed_lanes` (empty permits any lane) and `forbidden_terms` (case-insensitive
substrings). Keep salts off the command line. The result is one sealed
AnonymizedStructuralEdge with opaque identifiers, path slots from
`touched_paths`, structural verdict codes and counters. A slice uses the
`slice` suffix. An absent or unsupported file extension becomes `none`.
No input source or hunks cross this boundary. The command writes no store
and emits no stdout on rejection. Only append a successful projection.

## Import boundaries

- `import-metrology STORE PROJECT < rows.jsonl` accepts the v1
  `incierge.metrology.experience_atom` and `incierge.metrology.experience_atom_link`
  schemas with the `.v1` suffix. Supply the original atom ID and project.
  Re-importing identical content preserves the original atom ID and grants,
  including legacy defaults. Changed content under the same external ID fails.
  A LINK references that external ID and attests a subsequent clean commit
  and diff digest. An explicit contradictory class or verdict fails.
  `export-metrology STORE PROJECT` returns a JSON array of `must_block`
  controls grouped by project and task joined with a colon. Each pair
  carries the scrubbed source objects. Legacy negatives without assumptions
  remain controls only.
- `import-spine` expects a consistent offline ledger and adjacent control
  directory. It binds each task to its actual owner and objective before
  projecting associated flights and IVMX experiences, even when a transaction
  contains a flight before the task. A ledger can contain several owners.
  A signed objective update in a later task epoch establishes a new purpose.
  Handoffs advance `execution_telemetry.epoch`. New projections use the
  store's active epoch and previous tail, so handoffs do not age other tasks
  in `ask`. Re-importing a prior projection preserves its sealed coordinates.
  The importer maps the agent and execution to the runner and retains
  `handoff_from`. Signed, independently checked judgments require a matching
  flight, artifact, epoch, branch, purpose and evidence. An imported v1
  same-worker restriction remains `SameRunnerOnly`. The trusted owner can
  issue a separate atom at a fresh coordinate with an explicit wider policy.
  It checks the budget and cold segment chains,
  recomputes IVMX v1 addresses and rehashes CAS references. Missing or damaged
  evidence produces an ineligible Unmeasurable observation and quarantines
  earlier copies of that IVMX experience in the lane. Task and flight
  observations retain mechanical metadata only. The standalone JSON bridge
  checks IVMX identity without CAS access. Export of a changed or downgraded
  IVMX source fails. Signed segments require the trusted host binary
  (`IVM_BIN`, default `ivm` on PATH). Its `doctor --json` report must be
  healthy and authenticate the replayed head. Legacy traces without a schema
  or verifying key and with a one-byte zero marker remain observations.

## Durability and operations

The authoritative `atoms.chain.jsonl` is locked exclusively during updates.
Each record hashes the compact JSON tuple of sequence, previous digest and row.
A batch shares one log sync before the SQLite transaction commits. The sidecar
tracks sequence, head and byte offset. Opening replays a pending suffix and
refuses incomplete EOF lines as `TornTail`. Malformed committed rows and
broken chains return `LedgerCorrupt`. Neither path truncates evidence.
Opening installs `.metadata_never_index` and requests macOS backup exclusion
best-effort. Check `store_protection_present` on the actual volume. Keep a
separate verified backup. Lookups validate the selected records. Run `verify`
to replay all bytes and compare every table and the index schema. To rebuild
a lost sidecar, reopen the intact chain with all writers stopped. Preserve a
trusted external copy of the head to detect replacement of both files.

Use `preflight DIR --offline --vendor DIR_OUTSIDE_SYNC` to check sync limits,
direct registry requirements, locked versions and package checksum metadata.
Cargo still validates individual files. `patch FILE hunks` accepts an array of
unique old/new strings. `patch FILE lines START END` reads raw replacement text
for an inclusive one-based range. `patch FILE check` rejects empty and unchanged
submissions without writing. Edits require a regular file and use atomic rename.

## Measurements

From the repository root, run `python3 -B scripts/bench_experience_scale.py`.
The default tiers accumulate 1k, 10k, 100k and 1M events. Ten originals compete
with same-purpose decoys, half sharing the assumptions digest but differing
in policy. Each tier measures batches up to 4,096, worker peak RSS, logical
file bytes and 100 lookups per operation. Keep three latency regimes separate.
Historical measurements on a 16 GiB M1 provide context for the first two.

| Regime | Measurement |
|---|---|
| In-process warm SQLite handle | About 0.1–0.7 ms. `read_snapshot` holds a consistent lock and handle for the timed lookups. |
| New OS process, warm OS page cache | About 9.5 ms including startup. One reader used about 7 MiB RSS. Seven parallel readers summed to about 48.5 MiB. The script measures fresh readers and sums individual peak RSS values, which can double-count shared pages. |
| Cold disk, uncached I/O | Requires an independently controlled cold cache. The routine run reports null because reopening a process leaves OS pages cached. |

`python3 -B scripts/eval_three_arm_efficiency.py trials.json` consumes a JSON
array with matching `case_id` and optional `trial_id` sets per arm. Include
`arm`, boolean `independent_oracle_pass` and `uncommitted`, plus nonnegative
integer totals for `rework_count`, `tokens`, `wall_time_ms` and `cost_micro_usd`.
Count retries and overhead. Compare host A, VM B, viewer C and optional
validated reuse D. The final arm must match or improve all quality measures,
show an observed pass and save at least 10% on **each** resource against A.
A zero baseline cannot establish savings. Exit codes are 0 for success,
1 for a missed threshold and 2 for invalid input. Synthetic gate controls do
not measure savings on real tasks.

The evaluator also accepts `outcome` values `scored_pass`, `scored_fail`,
`inconclusive` and `unmeasurable`. Errors count as unmeasurable. Unscored
attempts stay in the denominator and block the gate. Supply `wall_time_s`
or milliseconds and optional `gpu_lock_wait_s` (default zero). Only pure
execution seconds enter the timing gate. Include per-trial `action_agreement`
and `refetched` booleans for complete CoACT reporting. Consumption is total
tokens, reduction is relative to A and completion is passes per trial.
Use `--self-test` for deterministic controls.

### Paired retry experiment

`query STORE PROJECT PURPOSE [K] --owner OWNER --runner ID --task NAME`
reads the target preconditions on stdin like `reuse`. It returns only the
distinct rejected artifact digests among the first K valid matches for the
same task with the same Court oracle. An empty list grants no approval.
Every retry goes through verification. Use `reuse` to audit the exclusions.

From the repository root on Apple Silicon, run
`python3 -B scripts/eval_h02_negative_constraints.py` for the paired
experiment and `python3 -B scripts/replay_historical_branches.py` for the
matched comparisons. Both use disposable structural fixtures and the
hardware Court. Results under `$CARGO_TARGET_DIR/step5_reports` describe
the scripted trials only. A completed replay can miss the efficiency gate.
