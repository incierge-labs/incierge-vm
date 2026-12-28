# incierge-vm Agent Engineering Doctrine

1. **Scope & Read-Only Asset Reuse**: All writes stay strictly within `incierge-vm` (Lv.1 through Lv.5 Agentic-Native VM stack). Never mutate anything outside `incierge-vm`.
2. **Zero Compromise**: Read and satisfy `docs/DEFINITION_OF_DONE.md` (all 28 mandatory items + asymmetric rollback + endurance + comparative experiments), `docs/FOUNDATION_MODELS.md` (10 Common Foundation Models + 3-tier isolation topology + hardware abstraction), and `docs/SYSTEMS_ENGINEERING.md` (V-Model RTM, STPA UCA containment, 12-operation protocol-neutral Intent ABI, Hardware-Backed Oracles, CVP defensive resilience). Never introduce shortcuts or "minimal" substitutes.
3. **No Mocks Where Hardware Exists**: On macOS ARM64 (`kern.hv_support=1`), use real APFS `clonefile(2)`, real `Virtualization.framework`, and real `Hypervisor.framework` (`hv_vm_create`, `hv_vcpu_create`, `hv_vcpu_run`), signing test/VMM binaries with `entitlements.plist`.
4. **Falsifiable Tests Only (No Tautologies)**:
   - Every capability must include a **positive control** (valid operation succeeds) AND a **negative/falsification control** (e.g., mutation in forked VM does not leak to parent snapshot; overspending WAG `cost_cap_micro_usd` returns `BudgetExceeded`; tampered guest memory cannot alter host `virtio-tap` log; unreadable ledger fails closed as `Unmeasurable`).
5. **Protocol-Neutral Core (`Lv.2 -> Lv.5`) & Pluggable `Lv.1` Adapters**:
   - Keep `Lv.2` through `Lv.5` completely free of external protocol dialects (no MCP/A2A wire schemas inside VMM, virtual devices, or Guest OS); terminate external protocols strictly in `Lv.1` `ProtocolAdapter` implementations.
6. **Zero Secrets & Clean Hygiene**:
   - Never commit large disk images (`*.img`, `*.raw`, `target/`) or secrets. Generate any test payloads deterministically in temporary directories during tests.
