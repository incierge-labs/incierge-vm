# incierge-vm Milestones & Verification Specification (Lv.1 -> Lv.5)

This document is the canonical engineering specification for autonomous implementation on the dedicated Apple Silicon M1 testbed (`kern.hv_support=1`, `rustc 1.101.0`, `aarch64-unknown-none`, `Swift 6.4`, `QEMU 11.2.0`, `LLD 23.1.8`).

## Verification Invariants (Mandatory at Every Milestone)

Every milestone commit MUST satisfy all 5 external checks before landing on `main`:

1. **Bare-Metal Lv.5 Compilation**:
   `cargo build --manifest-path crates/ivm-guest-kernel/Cargo.toml --target aarch64-unknown-none --release` exits `0`.
2. **Entitlement-Signed Hardware Test Execution**:
   Every workspace test executable built by `cargo test --workspace --no-run` is signed with `entitlements.plist` (`com.apple.security.hypervisor = true`, `com.apple.security.virtualization = true`) via `codesign --sign - --entitlements entitlements.plist --force <bin>` and executed on real hardware (`--test-threads=1`).
3. **Falsifiability & Monotonic Test Ratchet**:
   Every milestone adds both positive and negative/adversarial controls. Total executed passing test count strictly increases across milestones (zero test deletion or `#[ignore]` evasion).
4. **Cross-Family Blind Diff Check**:
   Code authored by `claude` is audited read-only against `git diff` + milestone acceptance criteria by `codex` (or vice versa), checking for tautological tests, FFI memory unsafety, or missing controls (capped at 2 fix rounds).
5. **Repository Hygiene**:
   Zero secrets, zero tracked files `> 5 MB`, zero raw disk images (`*.img`, `*.raw`, `target/`).

---

## Sequential Milestones (`M01` -> `M10`)

### `M01` — [Lv.1] Cargo Workspace, Core Contracts (`ivm-proto`), Bare-Metal Stub, & WAG Budget Spine
- [ ] Root `Cargo.toml` workspace containing `crates/ivm-proto`, `crates/ivm-server`, `crates/ivm-driver`, `crates/ivm-vmm`, `crates/ivm-devices`, `crates/ivm-guest-init`, and `exclude = ["crates/ivm-guest-kernel"]`, plus `entitlements.plist` and `scripts/verify_gate.sh`.
- [ ] `crates/ivm-guest-kernel`: Freestanding `#![no_std]` `#![no_main]` crate with ARM64 `_start` assembly entry stub, panic handler, and linker script compiling cleanly for `--target aarch64-unknown-none`.
- [ ] `crates/ivm-proto`: Core types (`VmId`, `SnapshotId`, `VmSpec`, `ForkRequest`, `ExecRequest`, `ExecReceipt`, `TapEvent`, `DiffEntry`, `Reversibility`, `WagGrant`) and `SandboxBackend` trait.
- [ ] Append-only file-locked WAG budget & state spine ledger in `ivm-proto`:
  - Child allocation + settled spend `> parent.cost_cap_micro_usd` -> `Err(WagError::BudgetExceeded)` (exact boundary `==` passes).
  - Child `tool_scopes` not subset of parent, `exp > parent.exp`, or `Irreversible` under `Reversible` parent -> `Err(WagError::MonotonicityViolation)`.
  - Unused budget settlement refunds parent idempotently (duplicate settlement for same `jti` does not double-refund).
  - Missing parent or unreadable ledger -> `Err(WagError::Unmeasurable)` (fail-closed, distinct from ordinary deny).

### `M02` — [Lv.1] Agentic Server Control-Plane Daemon & Client (`ivm-server`)
- [ ] Persistent Unix domain socket server (newline-delimited JSON-RPC) + client library/CLI in `crates/ivm-server`.
- [ ] Methods: `vm.create`, `vm.fork`, `vm.exec`, `vm.tap_read`, `vm.diff`, `vm.rollback`, `vm.destroy`, `wag.settle`.
- [ ] Deterministic process/directory reference backend enforcing `WagGrant` pre-checks and recording host-side `TapEvent` chains.
- [ ] Integration tests spawning a live Unix socket server on a temporary socket, verifying `create -> exec -> fork -> diverging edits -> diff -> rollback -> budget exhaustion rejection -> destroy`.

### `M03` — [Lv.2] macOS APFS Zero-Copy CoW Snapshot & Content-Addressed Diff Driver (`ivm-driver`)
- [ ] Direct macOS `clonefile(2)` FFI in `crates/ivm-driver` for O(1) Copy-on-Write cloning of VM workspaces and multi-megabyte raw disk images on APFS.
- [ ] Content-addressed SHA-256 tree snapshot & `diff` (`Added`, `Modified`, `Deleted` with byte digests) and O(1) `rollback` via APFS clone swap.
- [ ] Falsifiable tests proving: (a) distinct inodes after `clonefile(2)`, (b) mutating bytes inside a forked VM clone leaves parent snapshot SHA-256 100% untouched, (c) `rollback` restores modified files and deletes newly created files.

### `M04` — [Lv.3] Custom ARM64 Hardware Hypervisor VMM Core on `Hypervisor.framework` (`ivm-vmm`)
- [ ] Direct Rust FFI bindings in `crates/ivm-vmm` to macOS ARM64 `Hypervisor.framework` (`hv_vm_create`, `hv_vm_destroy`, `hv_vm_map`, `hv_vm_unmap`, `hv_vcpu_create`, `hv_vcpu_destroy`, `hv_vcpu_get_reg`, `hv_vcpu_set_reg`, `hv_vcpu_get_sys_reg`, `hv_vcpu_set_sys_reg`, `hv_vcpu_run`, `hv_vcpus_exit`).
- [ ] Page-aligned (`16 KiB` on Apple Silicon) guest physical RAM allocation & mapping, ARM64 `EL1h` boot state initialization, and deterministic decoding of `HV_EXIT_REASON_EXCEPTION` (`HVC` hypercalls + `DABT` MMIO read/write traps).
- [ ] Hardware execution tests (signed with `entitlements.plist`) running real ARM64 machine code inside an M1 hardware vCPU: arithmetic + `HVC` hypercall + MMIO write + clean PSCI exit, plus negative controls trapping unmapped memory fault and vCPU timeout/force-exit.

### `M05` — [Lv.3] Sub-Millisecond CoW Guest RAM Branching (`vm_fork`) & Time-Travel Rewind (`ivm-vmm`)
- [ ] Full architectural vCPU + EL1 system register checkpoint (`VmCheckpoint`) and fast page-level guest RAM snapshot/clone.
- [ ] `vm_fork()`: split a paused mid-execution hardware VM into `N` independent child VMs resuming from the exact `PC` with isolated guest RAM.
- [ ] `vm_rewind()`: rewind a live VM back to a prior `VmCheckpoint` in sub-millisecond time after simulated guest memory corruption.
- [ ] Hardware test: boot ARM64 payload -> advance state -> checkpoint -> fork 3 branches with distinct hypercall inputs -> verify independent outputs without cross-talk -> corrupt guest RAM -> rewind -> verify deterministic clean replay.

### `M06` — [Lv.4] Agent-Native Virtual Device: Zero-Bypass Host Execution Tap (`ivm-devices`)
- [ ] `VirtioTap` MMIO / `HVC` device in `crates/ivm-devices` wired into `ivm-vmm`.
- [ ] Guest execution/mutation/egress events append directly into a host-owned SHA-256 hash-chained ring buffer unmapped from guest physical address space.
- [ ] Adversarial hardware test: guest ARM64 payload emits events, then attempts to overwrite MMIO registers and scan/corrupt guest RAM to erase prior events; prove host hash chain remains 100% intact and logs the tamper attempt.

### `M07` — [Lv.4] Agent-Native Virtual Device: Secretless WAG Capability & Egress Gate (`ivm-devices`)
- [ ] `VirtioWag` secretless host-mediated capability port in `crates/ivm-devices`.
- [ ] Zero host API keys or signing secrets ever mapped into guest physical RAM (test scans 100% of guest RAM buffer asserting `0` bytes of host secret sentinel).
- [ ] Guest submits structured tool/egress requests via hypercall/shared-page descriptor; host VMM verifies `WagGrant` (`tool_scopes`, `reversibility`, `exp_unix`, and `cost_cap_micro_usd` deduction in `ivm-proto`) before invoking host handler and copying back sanitized response bytes.

### `M08` — [Lv.5-A] Apple `Virtualization.framework` Bridge & Guest Rust `PID 1` Supervisor (`swift/vz-bridge` & `ivm-guest-init`)
- [ ] `swift/vz-bridge`: Thin Swift library exposing C-ABI functions over Apple `Virtualization.framework` (`VZVirtualMachineConfiguration` validation, `VZVirtioConsoleDeviceSerialPortConfiguration` pipe wiring, lifecycle hooks), callable from `ivm-driver`.
- [ ] `crates/ivm-guest-init`: Freestanding Rust guest `PID 1` agent supervisor implementing length-prefixed JSON command framing over virtio-serial/pipe, environment sanitization, process timeout enforcement, and structured exit receipts.

### `M09` — [Lv.5-B] Bare-Metal `#![no_std]` ARM64 Guest Kernel Booting on Custom `ivm-vmm` (`ivm-guest-kernel`)
- [ ] Full freestanding ARM64 micro-kernel in `crates/ivm-guest-kernel` (`#![no_std]`, `#![no_main]`, custom linker script at guest physical load address).
- [ ] ARM64 assembly `_start` (`16 KiB` stack init, `.bss` zeroing, `2048`-byte aligned `VBAR_EL1` exception vector table handling EL1 sync/IRQ/FIQ/SError), MMIO UART console driver, and `HVC` client library speaking `VirtioTap` + `VirtioWag` + PSCI shutdown.
- [ ] End-to-end hardware boot test in `ivm-vmm`: load the compiled `aarch64-unknown-none` kernel image into M1 `Hypervisor.framework` guest RAM, boot to Rust `kernel_main`, verify UART banner + `VirtioTap` attestation + `VirtioWag` authorized & rejected calls + `< 5 ms` cold boot to clean PSCI poweroff.

### `M10` — [Lv.1-Lv.5] Full-Stack Integration & Quantitative Benchmark Suite (`ivm-bench`)
- [ ] Wire `ivm-server` (Lv.1) -> `VmmBackend` (`ivm-vmm` Lv.3 + `ivm-devices` Lv.4 + `ivm-guest-kernel` Lv.5-B + `ivm-driver` APFS CoW Lv.2).
- [ ] Build `ivm-bench` measuring on real Apple Silicon hardware:
  1. Bare-metal Lv.5 guest kernel cold-boot latency (`ms`)
  2. Live hardware `vm_fork` latency across 8 parallel branches (`ms`)
  3. `vm_rewind` recovery latency (`us` / `ms`)
  4. APFS `clonefile(2)` workspace fork latency (`ms`)
  5. `100%` block rate across all WAG budget, scope, reversibility, secretless-RAM, and tap-tamper negative controls.
- [ ] Emit machine-readable JSON benchmark report and document measured numbers in `README.md`.

---

## Wave 2: Full Zero-Compromise Systems Engineering & Complete DoD (`M11` -> `M18`)

See [`DEFINITION_OF_DONE.md`](DEFINITION_OF_DONE.md), [`FOUNDATION_MODELS.md`](FOUNDATION_MODELS.md), and [`SYSTEMS_ENGINEERING.md`](SYSTEMS_ENGINEERING.md) for the complete normative requirements.

- **`M11` — [Lv.1-Foundation]** 10 Foundation Models, `incierge-kernel` Reuse (`LOCAL_PEERTOKEN`, Cold JSONL + Hot SQLite Spine, `ActionableRefusal`), `PID 1` FD Hardening, Protocol-Neutral 12-Intent ABI & Pluggable MCP/A2A Adapters (`S01..S06`)
- **`M12` — [Lv.2]** Complete VM Lifecycle Manager: Warm Pool, Terrain-First Admission, Suspend/Resume Memory Reclamation, Migration, `Epoch` Fencing & 100-Job Mid-Crash Reconciliation (`M01..M05`)
- **`M13` — [Lv.3]** Dual-Guest Custom VMM: `HypervisorBackend` Trait, Virtual Interrupt Controller, Per-VM Accounting, Post-Restore `Epoch`/RNG/Clock Re-Init, and Direct Linux ARM64 + Custom Kernel Boot Without QEMU (`V01..V06`)
- **`M14` — [Lv.4]** Complete 8-Device Governance Bus, Versioned Wire Protocol, 3-Tier Airgap Topology & Hardware-Backed Oracle Engine (`D01..D05`)
- **`M15` — [Lv.5]** Full Custom ARM64 Guest OS: `PlatformHal`, 4-Level MMU, `EL0`/`EL1` Isolation, Preemptive Multi-Process Scheduler, `SVC` Syscalls, Crash-Safe FS & In-Guest Agent Compile/Test Execution (`G01..G06`)
- **`M16` — [Lv.1-Lv.5]** Management-VM `incierge` Containment (`L0-1..L0-5`) & 100-Iteration Asymmetric Rollback Protocol (§1.2 & §4)
- **`M17` — [Systems-Eng]** 10,000-Cycle Endurance, 1,000 Snapshot/Restore, `>= 100` Registered Fault-Injection Scenarios, Property-Based State Transitions & Complete V-Model RTM (`state/traceability_matrix.json`, §5)
- **`M18` — [Defense-Bench]** A/B/C/D 4-System Comparative Experiment (§6) & Dual-CVP Defensive Fuzzing (`cargo-fuzz`) / `Miri` / Hardware Boundary Campaign
