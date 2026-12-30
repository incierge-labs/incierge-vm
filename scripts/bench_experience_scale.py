#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Separate warm-handle lookup, process startup and uncached disk latency.

Historical 16 GiB M1 figures are ~0.1–0.7 ms in process, ~9.5 ms for a
new reader with a warm OS page cache, ~7 MiB one-reader peak RSS and
~48.5 MiB summed across seven. Cold disk requires a separate cache-controlled
experiment. Reopening a file cannot establish uncached I/O.
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import statistics

ROOT = Path(__file__).resolve().parents[1]


def readers(binary, directory, count):
    # Start the whole cohort before waiting. Summing each reader's high water
    # mark is deliberately different from measuring simultaneous physical RSS.
    with ExitStack() as resources:
        children = []
        start = time.perf_counter_ns()
        for _ in range(count):
            out = resources.enter_context(tempfile.TemporaryFile())
            proc = resources.enter_context(subprocess.Popen(
                [binary, "why", directory, "scale", "job-0", "1"], stdout=out))
            children.append((proc, out))
        total = 0
        for proc, out in children:
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
            if proc.returncode:
                raise subprocess.CalledProcessError(proc.returncode, proc.args)
            total += usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
        elapsed = (time.perf_counter_ns() - start) / 1e6
        for _, out in children:
            out.seek(0)
            hit, = json.load(out)
            if hit["atom"]["task" + "_id"] != "job-0":
                raise ValueError("reader returned incorrect record")
    return elapsed, total


def measure(binary, directory, start, end):
    # wait4 reports this worker's peak, excluding Cargo and earlier tiers.
    with tempfile.TemporaryFile() as out:
        with subprocess.Popen([binary, "bench", directory, str(start), str(end)], stdout=out) as child:
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, child.args)
        out.seek(0)
        row = json.load(out)
    row["memory_rss_bytes"] = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    row["disk_bytes_per_record"] = sum(p.stat().st_size for p in directory.iterdir()) / end
    readers(binary, directory, 1)  # prime the specific query and executable
    latency, rss = zip(*(readers(binary, directory, 1) for _ in range(11)))
    wall, aggregate = readers(binary, directory, 7)
    row["latency_regimes"] = {
        "in_process_warm_handle_ms": row["incremental_query_latency_ms"],
        "new_process_warm_page_cache": {
            "samples": len(latency), "p50_ms": statistics.median(latency),
            "peak_rss_bytes": max(rss), "seven_reader_wall_ms": wall,
            "seven_reader_sum_peak_rss_bytes": aggregate},
        "cold_disk_uncached_ms": None,
    }
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tiers", default="1000,10000,100000,1000000")
    parser.add_argument("--binary", type=Path, help="prebuilt release ivm-experience")
    args = parser.parse_args()
    tiers = [int(n) for n in args.tiers.split(",")]
    if tiers != sorted(set(tiers)) or tiers[0] <= 10:
        parser.error("tiers must increase strictly from a size above ten")
    with tempfile.TemporaryDirectory(prefix="ivm-scale-") as tmp:
        root = Path(tmp)
        binary = args.binary
        if binary is None:
            subprocess.run(["cargo", "build", "--offline", "--locked", "--release",
                            "--target-dir", root / "build"],
                           cwd=ROOT / "extensions/ivm-experience", check=True)
            binary = root / "build/release/ivm-experience"
        rows = []
        start = 0
        for end in tiers:
            row = measure(binary.resolve(), root / "store", start, end)
            print(json.dumps(row), file=sys.stderr, flush=True)
            rows.append(row)
            start = end
    print(json.dumps(dict(tiers=rows, samples_per_lookup=100, max_batch_size=4096), indent=2))


if __name__ == "__main__":
    main()
