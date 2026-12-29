#!/usr/bin/env python3
"""Render the local Phase 0 specification. No network or hardware required."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
from pathlib import Path
import re
import sys

from run_phase0_probe import (
    ALLOCATORS, BOUND, ROOT, TRIALS, WAKE_ARMS, summarize_cycles, summarize_wake,
)

DOC = ROOT / "docs/PHASE0_PREFLIGHT_AND_V0_1_SPEC.md"
SOURCES = {
    "contract": "v0_1_acceptance_contract.json",
    "external": "phase0_external_disposition.json",
    "study": "phase0_onboarding_and_pricing.json",
    "m1": "phase0_hardware_assumptions_m1.json",
    "m5max": "phase0_hardware_assumptions_m5max.json",
}
CHIPS = {"m1": "Apple M1", "m5max": "Apple M5 Max"}


def require(condition, why):
    if not condition:
        raise ValueError(why)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON field")
    return obj


def load():
    result = {}
    for key, name in SOURCES.items():
        path = ROOT / "state" / name
        result[key] = json.loads(path.read_bytes(), object_pairs_hook=unique)
    return result


def remaps(run):
    for name, matrix in run["q2"]["allocators"].items():
        for path in ("direct", "entry"):
            yield name, path, matrix[path], matrix[f"{path}_remap_cow_shared"]


def check_remaps(run):
    stages = ("before_alloc", "after_alloc", "after_host_write_16m", "after_hvf_map_and_guest_rw",
              "before_cow_remap", "after_cow_remap", "after_teardown")
    pids = set()
    for name, path, row, fact in remaps(run):
        require(row["allocator"] == name and row["page_count"] == 4096, "allocator geometry")
        require(type(row.get("deallocate_clean")) is bool, "missing or invalid release control")
        for stage in stages:
            require(row[stage]["system_compressor_bytes"] == row[stage]["compressor_page_count"] * 16384,
                    "system compressor units")
        require(row["remap_path"] == path and row["guest_copy_verified"] is True, "remap path")
        pid = row["pid"]
        require(type(pid) is int and pid > 0 and pid not in pids, "fresh allocator process required")
        pids.add(pid)
        if path == "direct":
            require(all(row[field] is None for field in (
                "memory_entry_status", "memory_entry_bytes", "memory_entry_map_status", "protect_status")),
                "direct remap must have no memory entry")
        else:
            exported = row["memory_entry_status"] == 0 and row["memory_entry_bytes"] == 64 << 20
            require((row["memory_entry_map_status"] is not None) == exported, "entry map sequence")
            require((row["remap_status"] is not None) == (row["memory_entry_map_status"] == 0),
                    "entry remap sequence")
            require((row["protect_status"] is not None) == (row["remap_status"] == 0),
                    "entry protection sequence")
        writable = row["remap_status"] == 0 and (path != "entry" or row["protect_status"] == 0)
        shared, isolated = row["shared_page_before_write"], row["private_write_isolated"]
        if writable:
            require(type(shared) is bool and type(isolated) is bool, "missing remap controls")
        else:
            require(shared is None and isolated is None, "unmeasured remap controls")
        require(fact is (writable and shared and isolated), "CoW evidence mismatch")


def rcu_reason(timer_ms, timeout):
    if timeout is None:
        return ("Guest sysfs lacks rcu_cpu_stall_timeout. The 50 ms window is shorter "
                "than the typical 21 s timeout.")
    if timer_ms < timeout * 1000:
        return (f"The 50 ms timer window ({timer_ms} ms elapsed) is shorter than "
                f"rcu_cpu_stall_timeout ({timeout} s).")
    return "The 50 ms timer checks clock progress only. It does not monitor RCU grace periods."


def check_run(key, run):
    require(re.fullmatch(r"[0-9a-f]{40}", run["host"]["git_head_sha"]), "invalid measurement HEAD")
    for field in ("source_sha256", "linux_sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", run[field]), f"invalid {field}")
    require(run["host"]["chip_brand"] == CHIPS[key], "mislabelled chip")
    require(run["epistemic_status"] == "Fact" and run["host"]["page_size"] == 16384, "host metadata")
    require(run["protocol"]["original_2mib_bound_bytes"] == BOUND, "bound changed")
    q1, q2, q3 = (run[q] for q in ("q1", "q2", "q3"))
    counters = q1["counters"]
    hz = counters["cntfrq_el0_hz"]
    require(hz > 0 and math.isclose(counters["counter_quantum_ns"], 1e9 / hz), "counter units")
    require(counters["cntpct_el0_access"] in ("direct", "EC_SYS64"), "unknown counter access")
    for name in ("cntvct", "cntpct"):
        start, end = counters[name + "_el0_ticks"]
        trapped = name == "cntpct" and counters["cntpct_el0_access"] == "EC_SYS64"
        if trapped:
            require(start is None and end is None, "trapped read with value")
        require(counters[name + "_delta_ticks"] == (None if trapped else end - start), "tick delta")
    rewind = q1["rewind"]
    require(rewind["cntfrq_el0_hz"] == hz, "different clock frequencies")
    for mode in ("vm_rewind_immediate", "vm_rewind_after_pause", "child_enter_before_pause", "child_pre_run"):
        sample = rewind[mode]
        ticks = sample["cntvct_el0_ticks"] - rewind["initial_cntvct_el0_ticks"]
        require(ticks == sample["cntvct_delta_ticks"] and
                math.isclose(ticks * 1000 / hz, sample["cntvct_delta_ms"]), "restore ticks")
    require(set(q1["wake"]) == set(WAKE_ARMS), "incomplete wake matrix")
    for arm, wake in q1["wake"].items():
        expected = summarize_wake(arm, wake["readings"])
        require(expected == wake, "incorrect wake statistics")
    require(set(q2["allocators"]) == set(ALLOCATORS), "allocator matrix")
    require(set(q3) == set(TRIALS), "libmalloc matrix")
    check_remaps(run)
    for name in ("sparse_save", "linear_read"):
        row = q2[name]
        require((row["ram_mib"], row["touched_mib"]) == (128, 4), "sparse geometry")
        require(row["phys_footprint_delta_bytes"] ==
                row["after_operation"]["phys_footprint"] - row["before_operation"]["phys_footprint"],
                "sparse footprint delta")
        require(row["resident_after_bytes"] - row["resident_before_bytes"] ==
                row["materialized_mib"] * (1 << 20), "sparse page delta")
    for name, trial in q3.items():
        require(trial["environment_delta"] == TRIALS[name][1], "allocator environment changed")
        require(summarize_cycles(trial) == trial, "incorrect cycle deltas or verdict")
    require(len(run["q4"]) == 3 and run["linux_version"] == "6.1.155", "Linux trials")
    for t in run["q4"]:
        require(t["post_restore_50ms_timer_ok"] is (50 <= t["post_resume_sleep_50_ms"] < 500),
                "timer verdict")
        timeout = t["rcu_cpu_stall_timeout"]
        require(timeout is None or (type(timeout) is int and timeout >= 0), "RCU timeout")
        require("rcu_stall_observed" not in t and t["rcu_stall_verdict"] == "Unmeasurable"
                and t["rcu_stall_reason"] == rcu_reason(t["post_resume_sleep_50_ms"], timeout),
                "RCU observation window")
        a, b = t["before"], t["after"]
        for field, delta in [("host_unix_ms", "host_delta_ms"), ("guest_realtime_ms", "realtime_delta_ms"),
                             ("guest_monotonic_ms", "monotonic_delta_ms")]:
            require(b[field] - a[field] == t[delta], "clock delta mismatch")
        for phase in ("before", "after"):
            reading = t[phase]
            require(reading["host_sample_span_ms"] >= 0 and
                    reading["host_unix_ms"] - reading["guest_realtime_ms"] == t[f"realtime_lag_{phase}_ms"],
                    "invalid host sampling interval or realtime offset")
        require(t["realtime_lag_growth_ms"] == t["host_delta_ms"] - t["realtime_delta_ms"],
                "lag mismatch")
        require(t["monotonic_non_decreasing"] == (t["monotonic_delta_ms"] >= 0), "monotonic verdict")
        rtc = all(s["host_unix_ms"] // 1000 <= s["guest_rtc0_since_epoch_s"] <=
                  (s["host_unix_ms"] + s["host_sample_span_ms"]) // 1000 for s in (a, b))
        require(t["rtc_matches_host"] == rtc, "RTC verdict")


ASSURANCE = ROOT / "docs/V0_1_SELF_HOSTING_AND_FORMAL_ASSURANCE.md"
HISTORY = ["causal_edges", "falsification_ledger", "decision_failure_ledgers", "revision_lineage"]
FINDINGS = ["OSV-01", "OSV-02"] + [f"EXT-{i:02d}" for i in range(1, 13)]
# Minimum documented steps and citations in the reviewed desk study.
PRODUCTS = {
    "ivm": (4, 4), "Amber": (3, 1), "SmolVM": (3, 3), "microsandbox": (3, 3),
    "OrbStack": (3, 2), "Apple container": (3, 1), "E2B": (3, 2), "Daytona": (3, 2),
}


def strings(*keys):
    return dict.fromkeys(keys, str)


# A dict specifies all and only the allowed keys. A list specifies each
# position, so deleting an array element cannot silently weaken the gate.
STAGE = strings("id", "name", "gate")
PUBLICATION = {"human_gated": True, "prerequisite": False}
CONTRACT = {
    "version": "ivm v0.1", "status": "locked_specification", "scope": str,
    "epistemic_status": "Fact", "cross_host_measured": True,
    "pipeline": [
        STAGE | {"id": "phase0"},
        STAGE | {"id": "step1", "portability": [str] * 8},
        STAGE | {"id": "step2", "pause_policy": str},
        STAGE | {"id": "step3", "scenarios": [str] * 8},
        STAGE | {"id": "freeze"},
        STAGE | {"id": "post_m18"},
    ],
    "overnight": {
        "requires": ["verified_frozen_manifest", "current_epoch_and_grant", "available_quota",
                     "independent_verifier"],
        "public_github_push": PUBLICATION, "production_site_deploy": PUBLICATION,
        "hold": str, "recovery": str,
    },
    "owner_supplements": {
        "dispositions": {
            "source": "state/" + SOURCES["external"], "historical_4_sources": HISTORY,
            "required_ids": FINDINGS, "gate": str,
        },
        "cas_spine_quota_gc": {
            "recording": str,
            "invariants": strings("retention", "mid_write_recovery", "gc_integrity",
                                  "cold_rebuild", "quota_enospc", "scrubbing"),
        },
        "reuse": {
            "write": "always_on", "modes": strings("clean-room", "resume", "fork", "experience-reuse"),
            "telemetry": ["referenced_atoms", "why_selected", "why_excluded",
                          "precondition_drift", "reuse_outcome"],
            "negative_transfer": str,
        },
        "evaluation": {
            "arms": strings("macos_direct", "ivm", "ivm_plus_experience"),
            "metrics": strings("goal_completion_rate", "independent_acceptance_pass_rate",
                               "time_to_verified_done", "tokens_and_compute_consumed", "rework_count",
                               "human_intervention_rate", "same_failure_recurrence_rate",
                               "handoff_burden", "failure_recovery_time"),
            "design": str, "retention": str,
        },
        "lifecycle": strings("fresh_install", "auto_env_preflight", "first_real_task",
                             "version_upgrade_preserving_spine", "clean_uninstall",
                             "experience_export_and_purge"),
        "sync": {
            "surfaces": ["private", "public", "incierge.jp"], "gate": str,
            "local_check": "python3 scripts/render_phase0_doc.py --check",
            "negative_control": "python3 scripts/render_phase0_doc.py --self-test",
            "external_status": str,
        },
    },
    "self_hosting_separation": {
        "execution_locus": ["inside_ivm_linux_guest", "macos_host_hvf", "macos_host_native"],
        **strings("tag_rule", "frozen_substrate", "development_vm", "experiment_vm", "airgapped_verifier_vm"),
    },
    "flagship": {
        **strings("name", "slug", "agent_surface", "human_surface", "acceptance"),
        "domains": strings("Execution", "Forking", "Rewind", "Court", "Experience", "Learning Effect",
                           "Resource Budget", "Honest Provenance"),
    },
    "inherited_gates": strings("traceability", "architecture", "rollback", "endurance", "comparison"),
}

PRODUCT = {
    **strings("name", "execution", "prerequisites", "measurement_status", "free_boundary", "paid_boundary"),
    "documented_steps": list, "sources": list, "elapsed_seconds": None,
}
ENTRY = {"status": str, "steps": [str] * 3, "gate": str}
ONBOARDING = {
    "study": str,
    "protocol": {
        **strings("review_date", "documented_steps", "unmeasured_external", "start", "finish",
                  "controls", "failure_rule"),
        "window_seconds": 300,
        "measured_local": {
            **strings("scope", "uname -m", "sw_vers -productVersion", "rustc --version", "python3 --version"),
            "sysctl -n kern.hv_support": 1, "rustup target list --installed": ["aarch64-apple-darwin", "aarch64-unknown-none"],
        },
        "record": ["release", "route", "elapsed_seconds", "manual_actions", "privilege_prompts",
                   "account_required", "download_bytes", "first_blocker", "verified_by_300s", "cleanup_result"],
    },
    "products": [PRODUCT] * len(PRODUCTS),
    "ivm_entry_points": dict.fromkeys(("try_quickstart", "build_from_source", "reproduce_research"), ENTRY),
    "pricing_hypotheses": {
        "free_local": strings("policy", "falsification"),
        "paid_candidates": [strings("offer", "hypothesis", "falsification")] * 3,
        "willingness_to_pay": "unverified_deferred_post_v0_1", "evaluation": str,
    },
}

GOVERNANCE = strings("id", "epistemic_status", "disposition", "rationale",
                     "verification_gate", "reevaluation_condition")
HISTORICAL = GOVERNANCE | strings("source", "historical_fact", "required_check", "invariant")
EXTERNAL = GOVERNANCE | strings("title", "source_evidence", "ivm_location")
COMPONENT = strings("title", "disposition", "epistemic_status", "reevaluation_condition")
IPA_RECEIPT = {
    "chip_brand": CHIPS["m1"], "buildVersion": str, "api": "hv_vm_config_get_default_ipa_size",
    "status": 0, "ipa_bits": 36,
}
M5MAX_IPA_RECEIPT = {
    "chip_brand": CHIPS["m5max"], "api": "hv_vm_config_get_max_ipa_size",
    "ipa_bits": 40, "source": str,
}
LEDGER = {
    "evidence_rule": str,
    "measurement_scope": {
        "probe_versions": {"m1": 2, "m5max": 2},
        **strings("m1", "m5max", "comparison", "wake_limit"), "epistemic_status": "Fact", "cross_host_measured": True,
    },
    "historical_4_sources": [HISTORICAL | {"id": name, "epistemic_status": "Fact"} for name in HISTORY],
    "external_findings_disposition": [
        EXTERNAL | {"id": name} | ({"components": [COMPONENT] * 3} if name in ("EXT-11", "EXT-12") else {})
        | ({"ipa_receipt": IPA_RECEIPT, "m5max_ipa_receipt": M5MAX_IPA_RECEIPT} if name == "EXT-12" else {})
        for name in FINDINGS
    ],
}


def validate_fields(value, schema, path):
    if isinstance(schema, dict):
        require(isinstance(value, dict), f"{path} requires an object")
        require(value.keys() == schema.keys(), f"{path} unexpected or missing keys {schema.keys() ^ value.keys()}")
        for key, child in schema.items():
            validate_fields(value[key], child, f"{path}.{key}")
    elif schema is list or isinstance(schema, list):
        require(isinstance(value, list) and value, f"{path} requires a nonempty array")
        if schema is list:
            schema = [str] * len(value)
        require(len(value) == len(schema), f"{path} incomplete array")
        for i, child in enumerate(schema):
            validate_fields(value[i], child, f"{path}[{i}]")
        if all(isinstance(item, str) for item in value):
            require(len(set(value)) == len(value), f"{path} duplicate entry")
    elif schema is str:
        require(isinstance(value, str) and value.strip(), f"{path} requires nonempty text")
    else:
        require(type(value) is type(schema) and value == schema, f"{path} requires {schema!r}")


def validate(data):
    require(data.keys() == SOURCES.keys(), "both hardware records and all specification inputs required")
    spec, ledger, study = (data[k] for k in ("contract", "external", "study"))
    validate_fields(spec, CONTRACT, "contract")
    validate_fields(ledger, LEDGER, "external")
    validate_fields(study, ONBOARDING, "study")
    adopted = {"adopted_step1", "adopted_step2", "adopted_step3"}
    for row in ledger["historical_4_sources"]:
        require(row["disposition"] in adopted, row["id"])
    for row in ledger["external_findings_disposition"]:
        for item in [row, *row.get("components", [])]:
            require(item["disposition"] in adopted | {"deferred", "rejected"}, "unexpected disposition")
            require(item["epistemic_status"] in {"Fact", "Inference", "Unverified"}, "evidence label")
    require({r["name"] for r in study["products"]} == PRODUCTS.keys(), "desk coverage")
    for product in study["products"]:
        steps, citations = PRODUCTS[product["name"]]
        require(len(product["documented_steps"]) >= steps and len(product["sources"]) >= citations,
                "incomplete desk evidence")
        status = "documented_steps" if product["name"] == "ivm" else "unmeasured_external"
        require(product["measurement_status"] == status, "desk study only")
    ipa = ledger["external_findings_disposition"][-1]
    receipt = ipa["ipa_receipt"]
    require(receipt["buildVersion"] == data["m1"]["host"]["buildVersion"], "IPA host build mismatch")
    bits = receipt["ipa_bits"]
    maximum = ipa["m5max_ipa_receipt"]["ipa_bits"]
    require(f"M5 Max maximum {maximum}-bit IPA spans {1 << (maximum - 40)} TiB" in ipa["source_evidence"],
            "M5 Max maximum IPA mismatch")
    span = 1 << (bits - 30)
    trigger = f"Single-VM RAM exceeds {span // 2} GiB or any mapped address exceeds the default IPA range."
    config = [c for c in ipa["components"] if "hv_vm_config_set_ipa_size" in c["title"]]
    require(len(config) == 1 and config[0]["reevaluation_condition"] == trigger, "IPA trigger")
    require(f"default {bits}-bit IPA spans {span} GiB" in ipa["source_evidence"]
            and f"> {span // 2} GiB" in ipa["rationale"], "IPA receipt or safety margin mismatch")
    scope = ledger["measurement_scope"]
    for key in CHIPS:
        require(data[key].get("probe_version") == scope["probe_versions"][key], "probe version mismatch")
        require(scope[key].startswith("[Fact]"), "measurement label")
        check_run(key, data[key])
    for field in ("source_sha256", "linux_sha256"):
        require(data["m1"][field] == data["m5max"][field], f"cross-host {field} mismatch")


def check_assurance(spec, text):
    step3, post = (spec["pipeline"][i]["gate"] for i in (3, 5))
    first = step3[step3.index("Tier 1 "):]
    wider = post[post.index("Tier 2/3 "):]
    require(all(word in first for word in (
        "mandatory in v0.1 Step 3 before the v0.1.0-rc1 freeze", "cargo-mutants",
        "Kani cover satisfaction", "reject zero satisfied", "deterministic lock-schedule enumeration",
        "touched concurrency paths")), "Tier 1 requirements")
    require(all(word in wider for word in (
        "Post-M18", "TLA+/TLC", "full-crate Loom/Shuttle", "DST", "Verus/Lean 4")), "Tier 2/3 rollout")
    path = "state/" + SOURCES["contract"]
    authority = f"[`{path}`](../{path}) is the machine-checked gate authority."
    section = text.partition("\n## 3. ")[2].partition("\n## 4. ")[0]
    _, start, rest = section.partition("### リリース別の必須ゲート\n")
    policy, end, _ = rest.partition("### 検証結果の利用と限界\n")
    expected = f"{authority}\n\n- {first}\n- {wider}"
    require(start and end and policy.strip() == expected and section.count(authority) == 1,
            "formal assurance gates differ from acceptance contract")


def cell(value):
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return " · ".join(map(cell, value))
    return str(value).replace("|", r"\|").replace("\n", " ")


def table(headers, rows):
    def line(values):
        return "| " + " | ".join(map(cell, values)) + " |"
    return "\n".join([line(headers), line(["---"] * len(headers)), *map(line, rows)])


def fields(obj):
    """Project nested contract fields without maintaining a second prose copy."""
    rows = []

    def visit(path, value):
        if isinstance(value, dict):
            for k, v in value.items():
                visit([*path, k], v)
        elif isinstance(value, list) and value and isinstance(value[0], dict):
            for i, v in enumerate(value, 1):
                visit([*path, str(i)], v)
        else:
            rows.append((" / ".join(path), value))

    visit([], obj)
    return table(["Field", "Specification"], rows)


def hardware(key, run, scope):
    h, q1, q2, q3 = (run[k] for k in ("host", "q1", "q2", "q3"))
    p, c, rewind = run["protocol"], q1["counters"], q1["rewind"]
    parts = [
        f"### {h['chip_brand']} · {h['core_count']} cores · {h['ram_bytes'] >> 30} GiB",
        scope[key],
        f"Probe version {run['probe_version']}.",
        f"[Fact] Recorded configuration · macOS {h['productVersion']} ({h['buildVersion']}) · {h['rustc']} · HEAD `{h['git_head_sha']}`",
        f"[Raw samples and source digest](../state/{SOURCES[key]})",
        "#### Q1 · Guest counters and host wake times", p["q1"],
        f"CNTFRQ_EL0 measured {c['cntfrq_el0_hz']:,} Hz ({c['counter_quantum_ns']:.2f} ns per tick). "
        f"Over {c['host_sleep_ms']:.3f} ms CNTVCT_EL0 advanced {c['cntvct_delta_ticks']:,} ticks. "
        f"CNTPCT_EL0 access was `{c['cntpct_el0_access']}` (tick delta {cell(c['cntpct_delta_ticks'])}).",
        table(["Offset timing", "Pause (ms)", "Virtual Δ (ticks)", "Virtual Δ (ms)"],
              [(k, f"{rewind[k]['host_sleep_ms']:.3f}", rewind[k]["cntvct_delta_ticks"],
                f"{rewind[k]['cntvct_delta_ms']:.3f}") for k in
               ("vm_rewind_immediate", "vm_rewind_after_pause", "child_enter_before_pause", "child_pre_run")]),
        table(["Wake policy", "pthread QoS", "Darwin-BG", "Median (ms)", "p95 (ms)", "Max (ms)", ">25 ms"],
              [(k,
                sorted({r["thread_qos_class"] for r in v["readings"]}),
                k == "taskpolicy_b", *(f"{v[name]:.3f}" for name in ("median_ms", "p95_ms", "max_ms")),
                v["exceeded_25ms_count"]) for k, v in q1["wake"].items()]),
        p["wake_interpretation"],
        f"[Fact] Median wake time with user-interactive QoS minus inherited QoS was "
        f"{q1['wake']['user_interactive']['median_ms'] - q1['wake']['inherited']['median_ms']:+.3f} ms. "
        f"Darwin-BG minus user-interactive was "
        f"{q1['wake']['taskpolicy_b']['median_ms'] - q1['wake']['user_interactive']['median_ms']:+.3f} ms.",
        scope["wake_limit"],
        "#### Q2 · Guest RAM and sparse saves", p["q2"],
        table(["Backing", "Path", "Allocated (B)", "Host write (B)", "Guest copy (B)", "Before remap (B)",
               "Remapped (B)", "Shared page", "Isolated write", "CoW shared", "Clean release"],
              [(k, path, *(v[s]["phys_footprint"] for s in ("after_alloc", "after_host_write_16m",
                                                           "after_hvf_map_and_guest_rw", "before_cow_remap",
                                                           "after_cow_remap")),
                v["shared_page_before_write"], v["private_write_isolated"], fact, v["deallocate_clean"])
               for k, path, v, fact in remaps(run)]),
        table(["Operation", "Footprint Δ (B)", "Backed RAM Δ (MiB)", "File allocation (B)"],
              [(v["method"], v["phys_footprint_delta_bytes"], v["materialized_mib"], v["file_allocated_bytes"])
               for v in (q2["sparse_save"], q2["linear_read"])]),
        f"After the control pre-read, the subsequent save added "
        f"{(q2['linear_read']['resident_after_save_bytes'] - q2['linear_read']['resident_after_bytes']) / (1 << 20):g} "
        "MiB of backed guest RAM.",
        "#### Q3 · Post-cycle memory", p["q3"],
        f"Δ uses {p['delta_metric']}. The original bound is {p['original_2mib_bound_bytes']:,} B.",
        table(["Trial", "Δ 0→100", "Δ 2→1000", "Δ 500→1000", "Peak footprint (B)", "Within bound"],
              [(k, v["warmup_delta_0_to_100_bytes"], v["delta_2_to_1000_bytes"],
                v["steady_state_delta_500_to_1000_bytes"], v["peak"]["phys_footprint"],
                v["pass_original_2mib_bound"]) for k, v in q3.items()]),
        table(["Trial", "FDs 2→1000", "Ports 2→1000", "System compressor pages 2→1000"],
              [(k, *(f"{v['samples'][1][field]} → {v['samples'][-1][field]}" for field in
                     ("open_fd_count", "mach_port_count", "compressor_page_count")))
               for k, v in q3.items()]),
        f"#### Q4 · System C on Linux {run['linux_version']}", p["q4"],
        table(["Trial", "Host Δ (ms)", "Realtime Δ (ms)", "Lag growth (ms)", "Monotonic Δ (ms)",
               "RTC matches", "50 ms timer (ms)", "[Fact] post_restore_50ms_timer_ok",
               "rcu_cpu_stall_timeout (s)", "RCU stall verdict", "Reason"],
              [(i, t["host_delta_ms"], t["realtime_delta_ms"], t["realtime_lag_growth_ms"],
                t["monotonic_delta_ms"], t["rtc_matches_host"], t["post_resume_sleep_50_ms"],
                t["post_restore_50ms_timer_ok"], t["rcu_cpu_stall_timeout"], t["rcu_stall_verdict"],
                t["rcu_stall_reason"]) for i, t in enumerate(run["q4"], 1)]),
    ]
    return parts


def reference(path):
    if path.startswith("https://"):
        return f"[{path.split('/')[2]}]({path})"
    return f"[{path}](../{path})"


FOOTER = "## Canonical inputs"


def split_projection(document):
    body, marker, digests = document.rpartition(f"\n\n{FOOTER}\n\n".encode())
    require(body and marker and digests, "missing canonical input footer")
    return body, digests


def render(data):
    validate(data)
    spec, ledger, study = (data[k] for k in ("contract", "external", "study"))
    parts = [
        f"# Phase 0 preflight and {spec['version']} acceptance specification",
        "Generated by `scripts/render_phase0_doc.py`. Edit the linked JSON sources and regenerate.",
        spec["scope"], ledger["evidence_rule"],
        "## Release sequence",
        table(["Stage", "Milestone", "Exit criteria"], [(r["id"], r["name"], r["gate"]) for r in spec["pipeline"]]),
        "## Hardware observations",
        f"[{spec['epistemic_status']}] Apple M1 and Apple M5 Max were measured on hardware "
        f"(`cross_host_measured: {json.dumps(spec['cross_host_measured'])}`).",
        ledger["measurement_scope"]["comparison"],
        "Run `python3 scripts/run_phase0_probe.py --out state/phase0_hardware_assumptions_m1.json` "
        "on M1 and use `state/phase0_hardware_assumptions_m5max.json` on M5 Max. "
        "A dash denotes an unavailable reading. The allocator columns show process footprint.",
    ]
    for key in CHIPS:
        parts.extend(hardware(key, data[key], ledger["measurement_scope"]))
    same_source = data["m1"]["source_sha256"] == data["m5max"]["source_sha256"]
    parts.append(f"Recorded probe source digests match · **{cell(same_source)}**")
    history = ledger["historical_4_sources"]
    parts += [
        "## Pre-work history",
        table(["Source", "Historical fact", "Required check", "Required invariant"], [
            (f"{r['id']} · {r['source']}", f"[{r['epistemic_status']}] {r['historical_fact']}",
             r["required_check"], r["invariant"]) for r in history]),
        table(["ID", "Disposition", "Rationale", "Verification gate", "Reevaluate when"], [
            (r["id"], r["disposition"], r["rationale"], r["verification_gate"],
             r["reevaluation_condition"]) for r in history]),
        "## External dispositions",
        table(["ID", "Finding", "Evidence status", "Disposition"], [
            (r["id"], r["title"], r["epistemic_status"], r["disposition"])
            for r in ledger["external_findings_disposition"]])]
    for r in ledger["external_findings_disposition"]:
        parts += [f"### {r['id']} · {r['title']}",
                  f"[{r['epistemic_status']}] {r['source_evidence']}",
                  f"`{r['ivm_location']}`", r["rationale"],
                  table(["Verification gate", "Reevaluate when"],
                        [(r["verification_gate"], r["reevaluation_condition"])])]
        if "ipa_receipt" in r:
            parts.append(fields(r["ipa_receipt"]))
            parts.append(fields(r["m5max_ipa_receipt"]))
        if "components" in r:
            parts.append(table(["Component", "Status", "Disposition", "Trigger"], [
                (x["title"], x["epistemic_status"], x["disposition"], x["reevaluation_condition"])
                for x in r["components"]]))
    parts += [f"## {study['study']}", fields(study["protocol"]),
              table(["Product", "Route and prerequisites", "Documented first task", "Measurement", "elapsed_seconds", "Sources"], [
                  (r["name"], f"{r['execution']}. {r['prerequisites']}", " ".join(r["documented_steps"]),
                   r["measurement_status"], json.dumps(r["elapsed_seconds"]), " · ".join(map(reference, r["sources"])))
                  for r in study["products"]]),
              table(["Product", "Free boundary", "Paid boundary"], [
                  (r["name"], r["free_boundary"], r["paid_boundary"]) for r in study["products"]]),
              "### ivm entry points", fields(study["ivm_entry_points"]),
              "### Pricing hypotheses", fields(study["pricing_hypotheses"]),
              "## Locked step requirements"]
    for stage in spec["pipeline"]:
        for name, value in stage.items():
            if name not in ("name", "id", "gate"):
                parts.append(f"### {stage['id']} · {name.replace('_', ' ')}")
                parts.append("\n".join(f"{i}. {v}" for i, v in enumerate(value, 1))
                             if isinstance(value, list) else value)
    parts.append("## Owner supplements")
    for name, values in spec["owner_supplements"].items():
        parts += [f"### {name.replace('_', ' ')}", fields(values)]
    for name, title in [("overnight", "Overnight operation"),
                        ("self_hosting_separation", "Self-hosting separation"),
                        ("flagship", spec["flagship"]["name"]), ("inherited_gates", "Inherited gates")]:
        parts += [f"## {title}", fields(spec[name])]
    # Cover every field, including measurements omitted from the compact tables.
    parts += [FOOTER,
              table(["JSON source", "SHA-256 of canonical JSON"], [
                  (reference("state/" + SOURCES[k]), "`" + hashlib.sha256(
                      json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
                  ).hexdigest() + "`") for k, v in data.items()])]
    return ("\n\n".join(parts) + "\n").encode()


def check(data, actual):
    expected = render(data)
    check_assurance(data["contract"], ASSURANCE.read_text())
    require(expected == actual, "Phase 0 Markdown drift. Run python3 scripts/render_phase0_doc.py")


def self_test(data, expected):
    check(data, expected)
    prose, digests = split_projection(expected)
    for corrupt in (b"drift\n" + expected, expected[:-1], expected.replace(digests, b"missing")):
        try:
            check(data, corrupt)
        except ValueError:
            continue
        raise ValueError("undetected Markdown drift")

    for key in data:
        changed = copy.deepcopy(data)
        if key in CHIPS:
            # Iteration 2 appears in the ports table. Iteration 0 does not.
            changed[key]["q3"]["default_standalone"]["samples"][1]["mach_port_count"] += 1
        elif key == "study":
            changed[key]["products"][1]["free_boundary"] += " changed"
        elif key == "external":
            changed[key]["external_findings_disposition"][0]["rationale"] += " changed"
        else:
            changed[key]["flagship"]["domains"]["Court"] += " changed"
        body, footer = split_projection(render(changed))
        require(body != prose, f"mutation missing from {key} prose")
        require(footer != digests, f"mutation missing from {key} digest")
    print(f"Phase 0 self-test passed for {len(data)} projections and their digests")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true")
    group.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    data = load()
    if args.check:
        check(data, DOC.read_bytes())
        print("Phase 0 projection matches JSON")
    elif args.self_test:
        self_test(data, DOC.read_bytes())
    else:
        DOC.write_bytes(render(data))
        print(f"Wrote {DOC.name}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, IndexError) as error:
        sys.exit(f"Phase 0 verification failed — {error}")
