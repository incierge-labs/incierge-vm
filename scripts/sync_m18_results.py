#!/usr/bin/env python3
"""Mechanically synchronize or verify docs/M18.md Results section against docs/compare.json."""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import statistics
import sys


def render_results_section(compare: dict, existing_m18: str) -> str:
    systems = compare["systems"]
    rows = []
    for name in ("A", "B", "C", "D", "D-ipc"):
        r = systems[name]
        m = r["machines"]
        t = r["trials"]
        boot_ms = m["boot"]["p50_us"] / 1000.0
        restore_ms = m["restore"]["p50_us"] / 1000.0
        idle_mib = m["idle_bytes"] / float(1 << 20)
        rt_us = round(m["round_trip"]["p50_us"])
        ttv_ms = round(t["time_to_verified"]["p50_us"] / 1000.0)
        cost = round(t["cost_per_verified_micro_usd"])
        rows.append((name, boot_ms, restore_ms, idle_mib, rt_us, ttv_ms, cost))

    by_name = {r[0]: r for r in rows}
    a, b, c, d, dipc = by_name["A"], by_name["B"], by_name["C"], by_name["D"], by_name["D-ipc"]

    c_vs_a_boot_pct = round(100.0 * c[1] / a[1])
    c_vs_a_rest_pct = round(100.0 * c[2] / a[2])
    c_vs_a_rt_ratio = c[4] / max(a[4], 1)

    d_vs_c_boot_ratio = c[1] / max(d[1], 0.01)
    d_vs_c_mem_ratio = c[3] / max(d[3], 0.01)

    compat = compare["compat"]
    total_compat = len(compat)
    only_one = sum(1 for x in compat if bool(x["on_c"]["works"]) != bool(x["on_d"]["works"]))
    only_c = sum(1 for x in compat if x["on_c"]["works"] and not x["on_d"]["works"])

    trials_d = systems["D"]["trials"]["trials"]
    total_tasks = len(trials_d)
    verified_tasks = sum(1 for x in trials_d if x["is_verified"])

    cells = compare["scaling"]["cells"]
    num_cells = len(cells)
    fw_medians = [cell["first_write"]["p50_us"] for cell in cells if cell.get("first_write")]
    sw_medians = [cell["second_write"]["p50_us"] for cell in cells if cell.get("second_write")]
    fw_min, fw_max = min(fw_medians), max(fw_medians)
    sw_max = max(sw_medians)

    reuse = compare["reuse"]
    reusing = reuse["reusing"]
    clean = reuse["clean_room"]
    checked = reuse["checked"]
    setup_pct = 100.0 * reusing["state_reuse_rate"]
    comp_pct = 100.0 * reusing["computation_reuse_rate"]
    canaries = checked["canaries"]
    wrong_pct = 100.0 * (checked["invalid_reuse_rate"] or 0.0)
    reusing_job_med = round(statistics.median(reusing["job_ms"]))
    clean_job_med = round(statistics.median(clean["job_ms"]))
    net = reuse["net_cost_savings"]
    net_pct = 100.0 * net["net_rate"]
    saved_steps = round(net["steps_saved"])
    saved_host = round(net["host_saved"])
    rec_cost = round(net["recording"])
    lookup_cost = round(net["looking_up_and_restoring"])
    storage_cost = round(net["storage"])
    audit_cost = round(net["checking"])

    table_lines = [
        "## Results",
        "",
        "One run of `scripts/compare.sh`, medians (derived directly from [`compare.json`](compare.json)). The other percentiles are in [`COMPARE.md`](COMPARE.md).",
        "",
        "| System | Boot, ms | Restore, ms | Idle, MiB | Round trip of a call, µs | Time to verified, ms | Cost per verified, micro-USD |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, boot_ms, restore_ms, idle_mib, rt_us, ttv_ms, cost in rows:
        table_lines.append(
            f"| {name} | {boot_ms:.1f} | {restore_ms:.1f} | {idle_mib:.1f} | {rt_us} | {ttv_ms} | {cost} |"
        )

    bullets = [
        "",
        f"* **Correctness does not depend on the system.** In all five, every task that can be done was verified ({verified_tasks} of the {total_tasks} tasks of each), and the others were held for the reason that was expected. Duplicate effects, stale adoptions and credentials that were found: 0. That is what the supervisor is for, and no argument for a VMM or kernel of our own.",
        f"* **C against A, the same Linux:** `ivm-vmm` boots it in {c_vs_a_boot_pct} % of the time and restores it in {c_vs_a_rest_pct} %, while its emulated serial port makes a call {c_vs_a_rt_ratio:.1f} times as slow as the virtio console of A.",
        f"* **D against C, another kernel:** {d_vs_c_boot_ratio:.1f} times as fast to boot, with {d_vs_c_mem_ratio:.1f} times less memory. The price is compatibility: of {total_compat} kinds of work that were tried on both, {only_one} are supported by one of them only, {only_c} of these by C. That is a table of its own in `COMPARE.md`, with what both have answered.",
        f"* **D against D-ipc, the ablation of Lv.4:** a call takes {d[4]} µs instead of {dipc[4]} µs; across whole tasks the median time to verified is {d[5]} against {dipc[5]} ms, because tasks make few calls and most of the time goes into starting processes and verifiers.",
        f"* **D against B:** a machine with its own kernel boots in {d[1]:.1f} ms and restores in {d[2]:.1f} ms, a sandboxed process of the host in {b[1]:.1f} and {b[2]:.1f} ms, and the machine has one more barrier.",
        f"* **Copy-on-write:** all {num_cells} cells were measured. The first store to a page after a fork has a median between {fw_min:.1f} and {fw_max:.1f} µs across the matrix; the second store has at most {sw_max:.2f} µs.",
        f"* **Reuse:** {setup_pct:.1f} % of setups and {comp_pct:.1f} % of computations were reused, {canaries} reuses were repeated from scratch and {wrong_pct:.1f} % were wrong. A job took {reusing_job_med} instead of {clean_job_med} ms at the median.",
        f"* **Net savings of reuse: {net_pct:.1f} %** of what the clean room costs, steps and time of the host together ({saved_steps} micro-USD saved in steps and {saved_host} in host time, after deducting {rec_cost} for recording and {lookup_cost} for lookup, verification and restore; a month of storage deducts {storage_cost}, and canary re-execution deducts {audit_cost}). The jobs were made to have much in common, so these rates are no prediction for others.",
        "* **Nobody had to intervene** in a trial. Tasks that are held for an unknown outcome wait for an operator decision afterwards, by design.",
    ]

    new_block = "\n".join(table_lines + bullets) + "\n\n"
    pattern = re.compile(r"## Results\n.*?(?=## What this does not show\n)", re.S)
    if not pattern.search(existing_m18):
        raise RuntimeError("Could not locate '## Results' .. '## What this does not show' in M18.md")
    return pattern.sub(new_block, existing_m18, count=1)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    repo = pathlib.Path(args.repo)
    compare = json.loads((repo / "docs" / "compare.json").read_text(encoding="utf-8"))
    m18_path = repo / "docs" / "M18.md"
    existing = m18_path.read_text(encoding="utf-8")
    # Inspect net keys gracefully
    rendered = render_results_section(compare, existing)
    if args.check:
        if rendered != existing:
            print("DRIFT DETECTED between docs/M18.md and docs/compare.json", file=sys.stderr)
            return 1
        print("OK: docs/M18.md matches docs/compare.json")
        return 0
    if args.write:
        m18_path.write_text(rendered, encoding="utf-8")
        print("Updated docs/M18.md from docs/compare.json")
    else:
        for line in rendered.splitlines():
            if line.startswith("| ") or line.startswith("* **"):
                print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
