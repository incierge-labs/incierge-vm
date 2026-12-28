"""Make state/fuzz_report.json from the output of libFuzzer, Miri and the native tests.

A target counts as passed only if its output says that it ran to the end, and how much it
did. No output, other output, or no executions is a failure.
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from evidence import digest

MIRI = ["properties", "ivm-proto", "ivm-devices", "ivm-vmm"]


def read(path):
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def last_int(pattern, text):
    found = re.findall(pattern, text, re.M)
    return int(found[-1]) if found else None


def fuzz(text):
    done = re.search(r"^Done (\d+) runs in (\d+) second", text, re.M)
    status = last_int(r"^exit status (\d+)$", text)
    crash = re.findall(r"^SUMMARY: (.*)$|panicked at (.*)$", text, re.M)
    result = {
        "executions": last_int(r"^stat::number_of_executed_units:\s+(\d+)$", text),
        "seconds": int(done[2]) if done else None,
        "coverage_edges": last_int(r"\bcov: (\d+)", text),
        "features": last_int(r"\bft: (\d+)", text),
        "peak_rss_mb": last_int(r"^stat::peak_rss_mb:\s+(\d+)$", text),
        "exit_status": status,
        "crashes": [a or b for a, b in crash],
    }
    complete = done and all(result[k] for k in ("executions", "seconds", "coverage_edges"))
    if status == 0 and complete and not crash:
        result["result"] = "passed"
    else:
        result["result"] = "failed"
        result["reason"] = "a crash" if crash else "it did not run to the end, or the output is unknown"
    return result


def passed_names(text):
    """The names of the tests that have passed. A warning of Miri can come between the name of a
    test and its `ok`, which is then a line of its own. A test that never got one is not named."""
    names, running = [], None
    for line in text.splitlines():
        begun = re.fullmatch(r"test (\S+)(?: - should panic)? \.\.\. (.*)", line)
        if begun:
            running, line = begun[1], begun[2]
        elif line.startswith("test result: "):
            running = None
        if running and line == "ok":
            names.append(running)
        if line in ("ok", "FAILED") or line.startswith("ignored"):
            running = None
    return names


def tested(text):
    """What the output of one or more test binaries says. Each test has to be accounted for."""
    summaries = re.findall(r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored", text, re.M)
    status = last_int(r"^exit status (\d+)$", text)
    errors = re.findall(r"^error: (?:Undefined Behavior|unsupported operation).*$", text, re.M)
    passed = sum(int(s[1]) for s in summaries)
    names = passed_names(text)
    good = status == 0 and passed > 0 and not errors and all(s[0] == "ok" for s in summaries)
    return {
        "tests_passed": passed,
        "tests_failed": sum(int(s[2]) for s in summaries),
        "tests_ignored": sum(int(s[3]) for s in summaries),
        "tests": names,
        "exit_status": status,
        "errors": errors,
        "result": "passed" if good and len(names) == passed else "failed",
    }


def sanitizer(binaries):
    """Which sanitizer all of these were built with, by the symbols that they import. If that
    cannot be found out for each of them, there was none."""
    for binary in binaries:
        try:
            symbols = subprocess.run(["nm", "-u", str(binary)], capture_output=True, text=True)
        except OSError:
            return None
        if symbols.returncode != 0 or not re.search(r"\b_{2,3}asan_init$", symbols.stdout, re.M):
            return None
    return "address" if binaries else None


def version(*command):
    out = subprocess.run(command, capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 and out.stdout.strip() else None


def main():
    logs, report, source, seed, seconds, *targets = sys.argv[1:]
    logs = Path(logs)
    fuzzed = {t: fuzz(read(logs / f"{t}.fuzz")) for t in targets}
    checked = {n: tested(read(logs / f"{n}.miri")) for n in MIRI}
    native = tested(read(logs / "native_tests"))
    built_with = sanitizer([Path(os.environ["BIN"]) / t for t in targets]) if os.environ.get("BIN") else None
    tools = {
        "cargo-fuzz": version("cargo", "+nightly", "fuzz", "--version"),
        "rustc": version("rustc", "+nightly", "--version"),
        "miri": version("cargo", "+nightly", "miri", "--version"),
    }
    failures = [t for t, r in fuzzed.items() if r["result"] != "passed"]
    failures += [f"miri:{n}" for n, r in checked.items() if r["result"] != "passed"]
    failures += [f"version:{n}" for n, v in tools.items() if v is None]
    if native["result"] != "passed":
        failures.append("native tests")
    if built_with is None:
        failures.append("no sanitizer in a target")
    if digest() != source:
        failures.append("the source was changed meanwhile")
    body = {
        "source_sha256": source,
        "created_unix": int(time.time()),
        "tools": tools,
        "sanitizer": built_with,
        "seed": int(seed),
        "seconds_per_target": int(seconds),
        "targets": fuzzed,
        "total_executions": sum(r["executions"] or 0 for r in fuzzed.values()),
        "miri": checked,
        "native": native,
        "failures": failures,
        "result": "passed" if fuzzed and not failures else "failed",
    }
    Path(report).write_text(json.dumps(body, indent=2) + "\n")
    for name, r in fuzzed.items():
        print(f"{name:16} {r['result']} executions={r['executions']} cov={r['coverage_edges']} s={r['seconds']}")
    for name, r in checked.items():
        print(f"miri {name:11} {r['result']} passed={r['tests_passed']} errors={r['errors'][:2]}")
    print(f"native tests {native['result']} passed={native['tests_passed']}")
    print(f"[fuzz] {body['result'].upper()} {failures or ''}")
    return 0 if body["result"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
