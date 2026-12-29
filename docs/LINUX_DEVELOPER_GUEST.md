# System C developer guest

On Apple Silicon with Hypervisor.framework, build and sign the server and Court helper. Run from the repository root with the Rust targets listed in the README. Use a new private APFS directory for the ledger and control state. The first launch below creates an empty ledger. Issue grants separately before registering work.

```sh
set -eu
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --locked -p ivm-server
bin="$CARGO_TARGET_DIR/debug"
for exe in ivm ivm-court; do
    codesign --force --sign - --entitlements entitlements.plist "$bin/$exe"
done
kernel=$(scripts/fetch_linux.sh)
archive=$(scripts/fetch_dev_rootfs.py --profile full)
run=$(mktemp -d "$CARGO_TARGET_DIR/dev.XXXXXXXX")
"$bin/ivm" ledger-init "$run/ledger"
"$bin/ivm" serve-linux "$run/socket" "$run/state" "$run/ledger" "$kernel" "$archive"
```

Append the operator's configuration file as the final argument to `serve-linux` to configure verification. For a restart, reuse the same state directory, ledger, kernel, initramfs and configuration. Skip ledger creation. Suspend the VM before stopping the daemon. Resume verifies the signed association between the VM, checkpoint, guest image and workspace. A changed suspended tree fails verification.

At startup the backend holds the state lock while it removes worker directories without a suspension record and clears snapshot trees whose RAM was process-local. It moves each invalid parked worker into `state/quarantine/` and reports the path and reason on standard error. Other valid workers remain available. Quarantined files occupy disk space until the operator reviews and removes them. During resume, the signed record and RAM remain on disk through clock synchronization and handoff activation. The backend retires this recovery point before the next operation that can change the VM.

## Images and resources

Both profiles use the SHA-256-pinned Alpine 3.21.3 aarch64 minirootfs, the pinned v3.21 main index, package control and payload digests, and whole APK hashes from `scripts/dev_rootfs.lock.json`. The builder assembles a sorted newc archive without extracting packages on the host. It cross-compiles PID 1 with rust-lld. Preserve the verified `$CARGO_TARGET_DIR/linux` cache for repeat builds when a mirror rotates its index. An index change requires reviewing the pins. Use the same Rust toolchain to compare archive digests.

* `minimal` includes Git, Python 3 and pytest.
* `full` adds rustc, Cargo, GCC and musl development files. Use local dependencies for offline builds.

Request one vCPU and 1610612736 bytes of RAM. The daemon boots Linux 6.1.155 once, then forks the ready checkpoint for each new VM. Each VM has an APFS workspace. The host imports its tree before execution and verifies the exported tree afterwards. The serial supervisor synchronizes wall time with the host before execution. The ARM virtual timer tracks guest monotonic time.

Set `max_total_ram_bytes` in the `serve-linux` JSON configuration to limit aggregate resident guest RAM. For example, 3221225472 bytes permits two resident workers. Omitting the field leaves this limit disabled. Each resident worker counts at its full configured size regardless of page sharing. Parked workers, snapshots, the boot template and host overhead are outside this budget. Creating, forking or restoring a worker beyond the limit returns `resource_exhausted`. Suspend or destroy a resident worker to free capacity.

The workspace exchange preserves file content and permissions. It does not preserve modification times. To keep Python from loading stale timestamp-based bytecode after same-size edits, the backend defaults to `PYTHONDONTWRITEBYTECODE=1` and `PYTHONPYCACHEPREFIX=/run/ivm-pyc`. Commands may override these variables.

Repeated UART drains have no cumulative byte limit. The board retains at most 1 MiB between drains. Each command captures up to 16 MiB per output stream. An over-limit stream returns its prefix. The tap retains the full length and guest digest, and the flight is unmeasurable for acceptance. Malformed receipts are rejected.

### Workspace export limits

The **entire workspace** must fit in one **64 MiB** serial frame on import and after every command. The limit includes 13 bytes of protocol fields, the 32-byte tree digest, names, metadata, link targets and file contents, including untracked files and `.git`. A single 64 MiB file already exceeds the limit. The tree can contain at most 100,000 entries and 128 directory levels below the root.

Only regular files, directories and symbolic links are supported. **FIFOs, Unix sockets and device nodes prevent export.** Keep runtime files and large build outputs outside `/workspace`, for example under `/tmp` with `cargo build --target-dir /tmp/build`. An unsupported entry or size overflow produces an error with the offending path and size. The backend restores the pre-command VM state, leaves the host workspace unchanged and retains charges for the operation.

## Reuse and transfer

Pass `--reuse-mode` after the JSON argument to `ivm call SOCKET task.register` or `ivm call SOCKET task.claim`. Every mode records the execution in CAS and Spine.

| Mode | Allowed input |
| --- | --- |
| `clean-room` | Fresh guest and declared workspace, with historical experience reads closed to the active worker |
| `resume` | Suspended execution in the same task lineage |
| `fork` | Isolated branches of a current workspace or snapshot |
| `experience-reuse` | Sealed verdict summaries matching the worker, owner, objective, constraints, input tree, environment, policy and oracle |

While a worker holds a clean-room claim, its VM commands and intents are confined to its active clean-room tasks. This policy follows the task through successive resumes. `vm.diff` accepts snapshots from the current task and epoch. `vm.tap_read` exposes the current execution's suffix of the VM log with original sequence numbers and hashes. Requests for withheld history return `permission_denied`. Operators retain the full audit view.

Use `task.get` or `reuse.list` with `{"task":"repair-sum"}` for selection reasons and drift. A verified run with selected atoms records positive transfer on pass and negative transfer on fail. A failure remains visible after a retry. These labels describe outcomes and do not establish a causal speedup.

With the sender's `IVM_AGENT` and `IVM_AGENT_TOKEN` set, transfer a single current execution with its actual task, epoch, execution and VM identifiers. The server can suspend it as part of the transfer. A snapshot identifier must still denote the current execution and log head.

```sh
ivm handoff "$socket" '{
  "task":"repair-sum","epoch":1,"execution":"execution-here",
  "to_agent":"codex","summary":"The initial pytest run failed",
  "completed_steps":["Initialized Git","Reproduced the failure"],
  "next_hypothesis":"Check the return value","snapshot_or_vm":"worker-here"
}'
```

The signed handoff ends the sender's authority. In the recipient's authenticated session, claim the named task and use the returned epoch and successor execution for further work.

```sh
ivm call "$socket" task.claim '{"task":"repair-sum"}' --reuse-mode resume
ivm call "$socket" task.get '{"task":"repair-sum"}'
```

## Operator configuration

Keep the configuration and verifier outside all worker workspaces. Within the existing `court` policy, set `workspace_pins` to a map from relative regular-file paths to lowercase SHA-256 hex strings from the approved tree. Set `artifact_path` to bind the submitted bytes to a file in that tree. A missing or changed pinned test fails acceptance even when the worker's command exits successfully. Keep private cases in the external verifier. The [contract tests](../crates/ivm-server/tests/workspace_contract.rs) show the full policy and receipt checks.

For a VirtioWag destination, `address` accepts a fixed socket address or a DNS object such as `{"host":"example.org","port":443,"ttl":{"secs":60,"nanos":0}}`. The host validates new answers after expiry. Local addresses require explicit `allow_local` on that DNS destination.

## Local installation and data ownership

Install the signed pair as `PREFIX/bin/ivm` and `PREFIX/bin/ivm-court`. Use
`ivm env-check --json STATE_DIR` before starting the service. A nonzero exit
lists missing prerequisites, including the permissions of the executable
actually invoked. The volume probe writes a temporary APFS clone and removes it.
The state directory need not exist yet.

Use `ivm upgrade SOCKET LEDGER BINARY` with the matching Court executable beside
the new binary. Check `ivm status SOCKET` for the successor run and version.
Stop the daemon and unload any launch agent before offline operations. Keep
the original redaction inputs available for inspection.

* `ivm export-data LEDGER DEST --scrub-verify` requires a new destination.
  Scrub verification is always enabled. The command checks the signed log,
  receipt links, configured secrets, recognized personal data and blob digests.
  The signed Spine retains SHA-256 digests of configured input files across
  rotation and backup. Supply each missing original with a separate
  `--redaction-input PATH`. A retained file must match the recorded bytes
  including any final newline. Never put the value itself on the command line.
  The verifier checks decompressed Git text and refuses unredacted content.
  It withholds opaque CAS bodies, including binary Git indexes and trees.
  Check `complete` and `omitted_uninspectable_blobs` in the result. The signed
  manifest lists the same digests and sizes in `omitted_binary_blobs`.
  Use `--require-complete` to refuse any omission. A partial restore retains
  the omission record and cannot recover the withheld contents.
  Keep the returned root digest separately and run `ivm verify-backup DEST ROOT` before restore.
  `ivm restore DEST ROOT NEW_LEDGER` rebuilds the index. The bundle contains
  research history and a device-bound signing bundle. It omits parked RAM,
  operator credentials and the disposable index. Treat it as private.
* `ivm uninstall PREFIX LEDGER --dry-run` lists the installed binaries, upgrade
  copies, sockets and managed plist under the prefix. The default launch agent
  path is `Library/LaunchAgents/jp.incierge.ivm.plist`. Use `--confirm` to
  apply the plan and keep research data. A live writer blocks removal.
* `ivm purge-data LEDGER --confirm` permanently removes the local ledger,
  control directory and identified parked state. The combined operation is
  `ivm uninstall PREFIX LEDGER --confirm --purge-data`. Exports stored separately
  survive. Review the combined dry run before choosing permanent deletion.
  Rerun the same purge command after interruption. A pending purge blocks
  daemon startup. If the signed local runtime record is missing, specify
  `--state-dir PATH` for a recognizable worker store or explicitly choose
  `--allow-missing-runtime` to leave any untracked runtime files in place.

## Step 3 verification

Run `python3 -B scripts/run_comparative_eval.py --repetitions 3` with the signed
debug pair. Each repetition rotates the starting arm and uses the same two
source files, input defect, edit script and acceptance bytes. The guest arms
also require Court corroboration. Inspect `target/comparative.json` for all
assignments, verdicts, input digests and nine measurements. The script uses
no model and performs no handoffs, so token counts are zero and transfer
burden is undefined. Timings include startup. A selected failure alone cannot
establish a benefit from reuse.

Run `python3 -B scripts/verify_tla_trace.py --trace LEDGER.control/spine/cold`
against a stopped service to include signatures, SQLite, WAG and retained blobs.
A detached JSONL file supports only the transaction checks. Set
`IVM_TLA2TOOLS_JAR` to include the bounded TLC model and all three negative
controls. The Studio gate also runs `scripts/run_formal_tier1.py --kani --mutants`.
A proof needs a successful result and witnesses for every declared cover.

In the maintainer release tree (where `state/v0_1_release_manifest.json` is present),
inspect proposed file and metric changes with
`python3 -B scripts/check_release_sync.py --propose`. Reconcile the reviewed
JSON in `state/v0_1_release_manifest.json` before running `--render`, then
`--self-test` (public OSS exports omit private release manifests and skip this local projection check automatically).
A clean local projection leaves the freeze and external publication gates in place.
