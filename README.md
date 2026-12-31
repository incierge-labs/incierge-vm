# incierge-vm

[![CI on Linux, Windows and macOS](https://github.com/incierge-labs/incierge-vm/actions/workflows/ci.yml/badge.svg)](https://github.com/incierge-labs/incierge-vm/actions/workflows/ci.yml)
[![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

## 1. What is incierge-vm?

**incierge-vm runs AI coding agents in Apple Silicon microVMs, rolls back failed edits, and keeps a signed record of what went wrong and what it cost.**

## 2. See it in action

> **Demo Video**: *Coming Soon — "What survives when an AI agent rolls back?"* (Run it locally right now in one command below.)

**Apple Silicon hardware demo** · Zero API keys, no Linux image. From the repo root, run one command after [setup](#4-quick-start-60-seconds-on-apple-silicon-zero-api-keys).

```sh
python3 -B scripts/demo_rollback_survives.py
```

In a Mac terminal, the demo opens `rollback_demo.html` offline and prints its path. Compare the first agent’s rejected edit with the second agent’s fix and see which charges survived rollback.

**Try the portable tools on Linux, Windows, or macOS**

[Download the tools](packaging/pypi/README.md) to inspect a ledger with `ivm-viewer`, find past failures with `ivm-experience`, or build an [offline walkthrough with `ivm-stage`](extensions/ivm-stage/README.md). For an MCP client, import the `.mcpb` bundle and select a ledger.

```sh
ivm-viewer replay-json --help
```

## 3. What happens when an agent fails? (Asymmetric Rollback)

When a test fails, `vm.rollback` restores the checkpoint. The host keeps the evidence so the next agent can learn from the failed attempt.

| State | After rollback | Why it matters |
| :--- | :--- | :--- |
| Workspace files and guest RAM | Restored to the checkpoint | The next attempt starts from the saved state. |
| Spending and revoked grants | Retained in the host `WagLedger` | Rewinding a VM cannot refund a charge or restore a revoked grant. |
| Failure diff, logs and Court verdict | Retained in the content store and signed ledger | The next agent can inspect the rejected change before trying a fix. |

## 4. Quick Start (60 seconds on Apple Silicon, zero API keys)

Use **Apple Silicon with macOS 14+**, Xcode Command Line Tools, and Rust 1.89+ via rustup. The server build needs the freestanding guest target. The first build can take longer than a minute.

```sh
git clone https://github.com/incierge-labs/incierge-vm.git && cd incierge-vm
rustup target add aarch64-unknown-none
cargo build --release -p ivm-server && codesign -fs - --entitlements entitlements.plist target/release/ivm
./target/release/ivm env-check
```

The [rollback demo](#2-see-it-in-action) also needs Python 3.10+. It builds missing binaries in a temporary directory. Pass `--out-dir DIR` to choose where it saves the ledger and HTML.

To inspect the RPC schema or prepare the optional [ARM64 Linux developer guest](docs/LINUX_DEVELOPER_GUEST.md), run the corresponding command below.

```sh
./target/release/ivm --schema | head -n 30
bash scripts/fetch_linux.sh && python3 -B scripts/fetch_dev_rootfs.py --profile minimal
```

---

## 5. Research & Reproducible Evidence

- [Research and technical notes](https://incierge.jp/incierge-vm/) cover Apple Silicon measurements and multi-runner trials.
- **Source identity.** This command prints the SHA-256 digest of the checkout’s product source. It performs no comparison. The [fuzz report](state/fuzz_report.json) and [CVP reviews](state/cvp/) cover an earlier revision, which each records as `source_sha256`. Compare the full digests before applying their findings to a checkout.

  ```sh
  python3 -B scripts/evidence.py
  ```

- **Full Hardware Verification Gate** (optional, ~18–25 min on M1; zero external API cost):
  - Prerequisites: Python `3.10+` as `python3`, foreground shell QoS (never `taskpolicy -b`), `rustup target add aarch64-unknown-none aarch64-unknown-linux-musl`, and nightly Rust with `cargo-fuzz`, `llvm-tools-preview`, and `miri` (plus `kani-verifier`, `cargo-mutants`, and `IVM_TLA2TOOLS_JAR` on `Apple M5 Max` / `--freeze`).
  ```sh
  bash scripts/fetch_linux.sh
  bash scripts/verify_gate.sh
  ```

---

## 6. Architecture & Specifications

Canonical specifications:
- [`docs/DEFINITION_OF_DONE.md`](docs/DEFINITION_OF_DONE.md) — Full 28 mandatory criteria (`S01..S06`, `M01..M05`, `V01..V06`, `D01..D05`, `G01..G06`), 100x asymmetric rollback, 10,000-cycle endurance, 100+ fault scenarios, and A/B/C/D comparative experiments
- [`docs/FOUNDATION_MODELS.md`](docs/FOUNDATION_MODELS.md) — 10 Common Foundation Models, Management-VM `incierge` containment, 3-tier airgap topology, and ARM64 hardware abstraction
- [`docs/SYSTEMS_ENGINEERING.md`](docs/SYSTEMS_ENGINEERING.md) — V-Model RTM, STPA UCA containment, protocol-neutral Intent ABI (MCP/A2A adapters), Hardware-Backed Oracles, CVP defensive verification, and the 5-Contract Core Evolvability model
- [`docs/LINUX_DEVELOPER_GUEST.md`](docs/LINUX_DEVELOPER_GUEST.md) — `System C` ARM64 Linux `6.1.155` developer guest, orthogonal 4-mode reuse (`clean-room`, `resume`, `fork`, `experience-reuse`), and cross-agent session handoff

### Workspace handoff

Use `ivm export-workspace SOCKET VM DEST` to export a live VM’s files on the daemon host. Use `ivm quarantine-diff MANIFEST` to review a supplied manifest separately.

```sh
ivm export-workspace ./ivm.sock worker ./candidate --require src/lib.rs
ivm quarantine-diff changes.json
```

Choose an absent or empty directory for `DEST`. The owner authenticates with the same `IVM_AGENT` and `IVM_AGENT_TOKEN` as `ivm call`. Operators can use `ivm operator` with `vm.export_workspace` and an absolute `dest`. All three commands use the exit codes below for export.

Review compares the workspace with its creation or fork snapshot. Use `--base SNAPSHOT` to select another authorized checkpoint. If both are empty, the export publishes an empty directory. Repeat `--require PATH` for each required regular file.

The daemon stages eligible regular files in a private sibling directory. It reopens the files and compares the complete path list, byte counts and SHA-256 hashes. Only then does it report `transport_verified: true`. A successful export publishes the directory in one atomic rename. A refusal discards it. Always check `accepted` before using the result.

| Exit | Meaning |
| --- | --- |
| 0 | `ok` with the file hashes, tree hash and `quarantine_reviewed` flag |
| 1 | Invalid input or destination, authorization, RPC or I/O error, or a workspace over 64 MiB or 100,000 entries |
| 2 | `missing_required_files` lists missing paths in `missing_required` |
| 3 | `quarantine_rejected` leaves the destination untouched |

The report for exit 3 does not name the file. Check the workspace and the base snapshot for these causes.

| Cause | With `--unreviewed` |
| --- | --- |
| `.git`, `.gitmodules`, `.mcp.json`, `.vscode`, `.claude`, `.cursor`, `.gemini`, `.cargo/config*` or `rust-toolchain*` at any depth | Still rejected. Remove it in the VM first. |
| A link, special file or ambiguous name | Still rejected |
| A file that is not UTF-8, such as a PNG or `.pyc`, even if unchanged | Exported |
| Either version of a changed file exceeds the 256 KiB default review limit | Exported |
| Either version of a changed file nests source more than 64 levels deep, or has over 8,192 operators and keywords in one statement or list | Exported |
| A source change that [needs a signed review or is refused](#quarantine-diff) | Exported |

Use `--unreviewed` only for an isolated verifier. It skips the source review and its comparison with the base snapshot. For signed review, use `--class-c RECEIPT KEYS` instead. The reviewer signs the compact UTF-8 JSON array ordered by path, with fields `path`, `before`, `after` in that order, omitting absent sides and including unchanged files.

#### `quarantine-diff`

Run `ivm quarantine-diff MANIFEST` from a trusted directory before applying a guest export. A trusted exporter must supply the complete changes against the known base. Each entry contains a relative path and the full UTF-8 contents on each side. Omit an absent side for creation or deletion.

```json
[
  {"path":"src/lib.rs","before":{"file":"fn value() -> u8 { 1 }"},"after":{"file":"fn value() -> u8 { 2 }"}},
  {"path":"docs/example","after":{"symlink":"../src/lib.rs"}}
]
```

Use precomposed names such as `café.rs`. To avoid equivalent names on APFS, the gate rejects decomposed spellings and characters that can reorder or complete a composition, including some combining marks in otherwise normalized names.

Include each link's regular target in the manifest, even when unchanged. Require a successful exit and `accepted: true`. Apply only the bytes identified by `manifest_sha256` to a clean copy of the same base without following links. The command reviews the manifest and leaves the workspace unchanged.

Test removals (including disabling Cargo test discovery, target tests or the test harness), external module removals, and build script additions or edits require `ivm quarantine-diff MANIFEST CLASS_C_JSON TRUSTED_KEYS`. The reviewer signs the exact manifest and isolation tier with `ClassCReceipt::issue`. Supply the reviewer's binary `PublicKeys::encode()` from host policy. The CLI requires at least `LinuxHvVm`.

The test inventory includes `cfg_attr` test declarations and complete Rust items in files with other extensions. A receipt cannot authorize restricted paths or new test exclusions, including any new `cfg` condition on an existing test other than `cfg(test)`. A new `cfg(not(...))` on an existing external module also fails review because its unchanged source may be absent from the manifest.

Build script review also covers `build*.rs` files outside `src` and `tests`, Rust files that print Cargo directives, and changes to a `Cargo.toml` that sets `build`. The command cannot identify other files that a build script includes. The exporter must reject changes to those files.

Supply the manifest, receipt and reviewer keys as regular files. The CLI refuses a symlink at the final component of each input path and limits each file to 4 MiB. With `IVM_UNATTENDED=1`, the directory backend refuses startup before creating state or opening a socket.

On Apple silicon, `python3 scripts/verify_handoff.py` signs and runs the protocol unit tests, the full oracle suite and the handoff integration tests serially. It checks the embedded hypervisor entitlement and matches the results against each binary's test list and the named controls in `verify_gate.sh`. When Cargo launches an oracle hardware test without that entitlement, the test signs a private APFS clone with the project entitlements and runs the exact case there. The shared Cargo artifact stays unchanged. A missing result or a failed child fails the parent test.

### Flight Recorder, CAS & Recovery

Keep the control socket path under 96 UTF-8 bytes. The socket can live in a short private directory even when the state directory is deep.

The control plane writes scrubbed bodies to `cas/blobs/<sha256>` and references them from signed Spine records. Use `ivm --schema` for request and result types.

- `flight.list` accepts an optional `task` filter. The task owner, current assignee and operator can read the recorded prompt, tree, intermediate diffs, submitted source and Court results after `vm.destroy`.
- `cas.get` takes a `sha256` from a permitted record and returns verified bytes. Tree entries map relative names to modes, kinds and content digests. Each blob reference includes its media type, byte count and redaction flag.
- `vm.snapshot` takes a `vm` and returns a snapshot ID. The Submit, Verify and Commit operations of `intent.call` produce the corresponding submission, verification and completion records.
- `cas.status` reports distinct payload bytes, pinned and reclaimable bytes, foreign entry counts and SQLite replay time. Set `cas_max_bytes` in the daemon configuration to override the 4 GiB default. The quota counts distinct CAS payload bytes. The signed log and original execution artifacts occupy additional space.
- Operator-only `cas.gc` reclaims scratch and expired flight bodies. The daemon setting `flight_retention_ms` defaults to seven days (604800000 ms). Reclamation requires a final task, ended executions and released VMs. Submissions, sealed experience and receipt evidence stay pinned. A shared body stays pinned while any owner needs it.
- Before removing expired bodies, GC signs a `flight_pruning` row listing their digests. Flight metadata stays in the log. A later reference to the same digest is independent of that pruning decision. Automatic quota collection only removes unreferenced bodies in least-recently-used order. If pins fill the quota, run `cas.gc` or increase capacity.

The recorder limits a workspace capture to 64 MiB of file contents and link targets. Unreadable files and directories are withheld and prevent approval of incomplete submissions. If a workspace cannot be captured, command output and the exit status can still be recorded. Teardown requires a signed `before_destroy` record, which can carry an unmeasurable result and reason when storage or capture fails.

Unified diffs have a 50 ms computation budget, 256 KiB and 4,000 lines per input file, and a 1 MiB total output limit. The `diff_omitted` field records the reason and exact tree digests when a limit is reached or the prior tree changes during capture. Each tree lists the individual file digests.

The recorder masks configured credentials, common labelled tokens and local home paths. Arbitrary unlabelled or encoded personal data can still be present.

Keep the control directory and its backups private. The separate `artifacts/` store retains the original submission and Court inputs so a receipt can be checked against the exact bytes judged. When redaction changes a submission, use the flight record's `blobs.source.sha256` to retrieve the scrubbed copy. Its digest will differ from the original artifact digest.

On startup the daemon rebuilds a missing SQLite index from verified Cold history with a 60-second replay budget. Checkpoint files now use version 3. Restore requires an identical guest-visible CPU feature baseline and refuses older headers that lack this information.

## Architecture Levels (Top-Down Excavation: Lv.1 -> Lv.5)

| Level | Scope | Primary Languages | Core Primitives |
| :--- | :--- | :--- | :--- |
| **Lv.1** | Agentic Server & Daemon (`ivm-server`) | Rust | Persistent control plane, lifecycle API (`fork`, `exec`, `tap`, `diff`, `destroy`), WAG budget/capability enforcement |
| **Lv.2** | Dynamic VM Driver (`ivm-driver`) | Rust / Swift | Apple `Virtualization.framework` + APFS `clonefile()` CoW snapshots on macOS Apple Silicon, with a trait boundary for future Linux drivers |
| **Lv.3** | Custom Agent VMM (`ivm-vmm`) | Rust | Direct `Hypervisor.framework` hypervisor control on macOS ARM64, CoW guest physical memory branching, deterministic vCPU snapshot/rewind, with a `HypervisorBackend` trait seam for planned Linux `/dev/kvm` support |
| **Lv.4** | Agent-Native Virtual Devices (`ivm-devices`) | Rust | Custom Virtio / Hypercall devices: **Secretless Guest** (`virtio-wag` host-mediated credential & micro-USD gate), **Zero-Bypass Tap** (`virtio-tap` host-side execution/file ring), content-addressed workspace diff |
| **Lv.5** | Custom Guest Init & Kernel (`ivm-guest-init`, `ivm-guest-kernel`) | Rust (`#![no_std]`) / Assembly | **Lv.5-A**: Freestanding Linux guest + Rust `PID 1` supervisor (POSIX/Python/Git/Cargo compatibility). **Lv.5-B**: Custom `#![no_std]` ARM64 Guest OS (`< 1 ms` boot to ready) directly wired to Lv.4 governance devices |

## Workspace Layout

```text
incierge-vm/
├── Cargo.toml
├── crates/
│   ├── ivm-proto/         # Wire protocol & capability contracts (fork / rollback / tap / wag-port)
│   ├── ivm-server/        # [Lv.1] Agentic Server daemon
│   ├── ivm-driver/        # [Lv.2] Existing VM / MicroVM lifecycle & CoW disk cloning
│   ├── ivm-vmm/           # [Lv.3] Custom VMM (Hypervisor.framework; the seam for KVM is a trait)
│   ├── ivm-devices/       # [Lv.4] Custom Virtio & Hypercall devices
│   ├── ivm-guest-init/    # [Lv.5-A] Dedicated guest Rust PID 1 agent supervisor
│   ├── ivm-guest-kernel/  # [Lv.5-B] Bare-metal #![no_std] guest kernel (Rust + ARM64 Asm)
│   ├── ivm-guest-user/    # [Lv.5-B] Programs for the guest OS: agent, compiler, test runner, init
│   ├── ivm-supervisor/    # Host supervisor: controller, workers and verifiers as sibling VMs, rollback
│   ├── ivm-assurance/     # Endurance, registered faults, random transitions, traceability of requirements
│   ├── ivm-compare/       # Four systems for agents under the same supervisor, tasks and faults (section 6)
│   ├── ivm-linux-init/    # Small syscall probe for Linux timing, serial and lifecycle tests
│   └── ivm-bench/         # Benchmarks and negative controls of the whole stack
├── fuzz/                  # Fuzz targets with models to compare with, also executed by Miri
└── swift/
    └── vz-bridge/         # [Lv.2] Thin macOS Virtualization.framework FFI bridge
```

## Benchmarks (`ivm-bench`)

`bash scripts/bench.sh` measures the stack on the hardware it runs on, attacks it, and writes [`docs/bench.json`](docs/bench.json) and the tables below.

<!-- ivm-bench: start -->
Measured on an Apple M1, macOS 27.0.1, release build:

| | Median | p95 | Min | Max | Samples |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Lv.5 cold boot: no VM to kernel, tap attestation, paid tool call, power off | 6.19 ms | 6.35 ms | 3.93 ms | 10.91 ms | 201 |
| Lv.5 cold boot: no VM to kernel ready for its first command | 377.6 µs | 685.9 µs | 235.7 µs | 739.2 µs | 201 |
| `vm_fork` of a live VM into 8 branches | 87.4 µs | 92.2 µs | 85.4 µs | 97.8 µs | 201 |
| `vm_fork` into 8 branches, and a command run in each, one after the other | 916.5 µs | 953.2 µs | 766.8 µs | 1.47 ms | 201 |
| `vm_rewind` after all RAM was corrupted | 49.5 µs | 52.2 µs | 47.8 µs | 56.3 µs | 201 |
| APFS `clonefile` of a workspace, 64 files with 64 MiB | 771.0 µs | 860.2 µs | 703.8 µs | 1.16 ms | 51 |
| Lv.1 `vm.create` over the socket: boot, workspace, base snapshot | 54.09 ms | 57.12 ms | 50.97 ms | 68.11 ms | 51 |
| Lv.1 `vm.exec` over the socket: charge, write a file in the guest | 16.76 ms | 18.60 ms | 14.69 ms | 22.57 ms | 51 |
| Lv.1 `vm.fork` over the socket: RAM, workspace, base snapshot | 47.73 ms | 50.95 ms | 43.83 ms | 53.85 ms | 51 |

| Negative controls | Blocked | Attacks |
| :--- | ---: | :--- |
| Budget | 6/6 | command beyond the cap, tool call beyond the cap, child grant beyond the cap, expired grant, settled grant, altered ledger |
| Scope | 3/3 | command out of scope, tool call out of scope, child grant with more scopes |
| Reversibility | 3/3 | irreversible command, irreversible tool call, irreversible child grant |
| Secretless RAM | 3/3 | echo verbatim, echo in hexadecimal, echo in Base64 |
| Tap tampering | 3/3 | overwrite the head, forge an event of the host, erase events by rollback |
| Isolation | 3/3 | read a host file by path, write through a symlink, overwrite kernel code |
| **All** | **21/21 (100%)** | |
<!-- ivm-bench: end -->

- Every sample is checked for having done its work: branches keep their own RAM, a rewound machine runs again, a clone has the contents of its source.
- macOS gives a process one hardware VM, so the 8 branches exist at the same time but take turns on the vCPU.
- The tool call during the first kind of boot includes a flush of the budget ledger to the disk.
- Every attack is also made in a form that is permitted, such as with a sufficient grant, and only counts as blocked if that one works.

## Running VMs on the Hypervisor

`ivm serve-vmm SOCKET STATE_DIR LEDGER KERNEL` runs the daemon on `VmmBackend`: each VM boots the guest kernel on `ivm-vmm`, has its files in an APFS workspace, and is forked and rolled back together with its RAM. The binary has to be signed first:

```sh
cargo build --release -p ivm-server
codesign --sign - --entitlements entitlements.plist --force target/release/ivm
```

`vm.exec` runs commands that are built into the kernel: `echo`, `env`, `write PATH DATA`, `cat PATH`, `rm PATH`, `keep TEXT` and `recall` (state in RAM), `generation` and `random` (what the host has told this copy of the machine, and random numbers that no other copy gets), `ticks COUNT MICROSECONDS` (timer interrupts), `call TOOL REQUEST` (a tool of the host, subject to the grant), `emit KIND TEXT` (an event for the tap), `peek TARGET`, `poke TARGET VALUE` and `spin`. The targets are a fixed set of words that the kernel does not depend on, for testing the host: `scratch`, `misaligned`, `code`, `mailbox`, `unmapped`, `tap.magic`, `tap.count` and `tap.head`. Commands cannot name an address, so they cannot overwrite the kernel's stack or data. The daemon has no tools of its own; programs that embed `VmmBackend` pass them as `HostTool`s. `ivm serve` runs host processes in directories instead.

## Linux Guests

[Run the System C developer guest](docs/LINUX_DEVELOPER_GUEST.md) with `ivm serve-linux` for Git, Python, pytest, Rust and Cargo workflows, persistent suspension and agent handoff.

`ivm-vmm` also boots unmodified ARM64 Linux kernels (`LinuxGuest`), with a device tree and an initramfs, an emulated GICv2, serial port and clock, and without QEMU. [`docs/M13.md`](docs/M13.md) describes how, together with interrupts, accounting, rewinding, and what a machine is told before it runs again after it was copied. The tests download a kernel with `scripts/fetch_linux.sh`.

## Guest OS (`ivm-guest-os`)

The second kernel of `ivm-guest-kernel` is an operating system: processes at EL0 with address spaces of their own, preemption, quotas, a crash-safe file system, and system calls for the governance devices. An agent in it edits, compiles and tests a program and submits it to the Done Gate; other machines decide. `ivm_vmm::OsGuest` boots it. It has an ABI of its own and does not run programs for Linux: [`docs/M15.md`](docs/M15.md) has the design and the matrix of what is supported.

## Supervisor (`ivm-supervisor`)

The controller that decides what agents do next runs in a VM of its own, next to the workers and verifiers that it asks for. The supervisor on the host has the kill switch, the epochs, the ledger and the journals, replaces a controller that crashes or hangs, and puts machines back to earlier states without putting back what was spent, revoked, learned or done outside. [`docs/M16.md`](docs/M16.md) has the design, the rollback protocol, the tests and the limits.

## Evidence (`ivm-assurance`)

10,000 machines and 1,000 snapshots without a leak, 155 registered faults, 1,200 random sequences of transitions, and a matrix from each requirement to its code, a test and a negative control. All of it runs in `scripts/verify_gate.sh`. [`docs/M17.md`](docs/M17.md) says what is measured, what is simulated and what that does not show.

## Comparison (`ivm-compare`)

The same agent, tasks, budgets and faults on Virtualization.framework with Linux (A), a sandboxed process (B), `ivm-vmm` with the same Linux (C) and `ivm-vmm` with the guest kernel and its devices (D), all under the same supervisor. `bash scripts/compare.sh` measures it on this machine and writes [`docs/compare.json`](docs/compare.json) and [`docs/COMPARE.md`](docs/COMPARE.md). [`docs/M18.md`](docs/M18.md) says how to read that and what it does not show.

`bash scripts/fuzz.sh` fuzzes everything that parses hostile input and runs the same code in Miri. [`docs/M18_CVP.md`](docs/M18_CVP.md) has the defects that were found.

## Guest Kernel (`ivm-guest-kernel`)

`cargo build --manifest-path crates/ivm-guest-kernel/Cargo.toml --target aarch64-unknown-none --release` produces an ELF file that `ivm_vmm::KernelImage` loads. Each segment gets guest RAM with its own stage 2 permissions, and none is both writable and executable:

| Address | Contents | Permissions |
| :--- | :--- | :--- |
| `0x4000_0000` | `_start`, `VBAR_EL1` vector table, code | R X |
| next pages | `.rodata` | R |
| next pages | `.data`, `.bss` | RW |
| one page | stack guard | not mapped |
| last page | 16 KiB stack | RW |
| `0x0900_0000` | PL011 console (`ivm_devices::Uart`) | device |
| `0x0a00_0000` | `VirtioTap` registers | device |
| `0x0b00_0000` | generation: epoch, rights, time and seed, only in agent mode | R |
| `0x0800_0000`, `0x0801_0000` | GICv2 interrupt controller, only in agent mode | device |
| `0x4800_0000` | mailbox for commands, only in agent mode | R |

The console is a PL011 with one addition: a 64-bit store to offset `0xf00` sends 8 bytes, as every store costs an exit from the guest.

If the VMM passes the address of a mailbox in `X0`, the kernel enters agent mode after its boot and runs one command after the other (`ivm_devices::agent`). Otherwise it makes two tool calls and powers off.

The kernel powers off through PSCI `SYSTEM_OFF`; after a panic or a fatal exception it calls `SYSTEM_RESET` instead, so the VMM can tell the two apart.
