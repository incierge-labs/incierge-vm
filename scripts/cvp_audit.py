#!/usr/bin/env python3
"""Have two tools of different vendors review the source, read-only and without each other's result.

    scripts/cvp_audit.py [codex] [claude]

Writes state/cvp/NAME.json: the answer of the tool as it was given, its version, and a digest
of the source that it has read. An answer that cannot be read is not written, and neither is
one about source that was changed meanwhile.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence import BINARY, ROOT, SCOPE, area, digest, files, unread, within
from processes import run as run_command

SECONDS = 1800
ENV = os.environ.copy()
ENV["PATH"] = (
    f"{Path.home() / '.local/bin'}:{Path.home() / '.cargo/bin'}:"
    f"/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:{ENV.get('PATH', '')}"
)

SHARDS = {
    "proto_attest_vz": [
        "Cargo.toml",
        "Cargo.lock",
        "crates/ivm-proto/Cargo.toml",
        "crates/ivm-proto/src",
        "crates/ivm-attest/Cargo.toml",
        "crates/ivm-attest/build.rs",
        "crates/ivm-attest/src",
        "swift/build_bridge.rs",
        "swift/enclave-bridge",
        "swift/vz-bridge/Sources",
        "swift/vz-bridge/include",
    ],
    "vmm_driver_devices": [
        "crates/ivm-vmm/Cargo.toml",
        "crates/ivm-vmm/src",
        "crates/ivm-driver/Cargo.toml",
        "crates/ivm-driver/build.rs",
        "crates/ivm-driver/src",
        "crates/ivm-devices/Cargo.toml",
        "crates/ivm-devices/src",
    ],
    "guest_kernel": [
        "crates/ivm-guest-kernel/Cargo.toml",
        "crates/ivm-guest-kernel/Cargo.lock",
        "crates/ivm-guest-kernel/build.rs",
        "crates/ivm-guest-kernel/linker.ld",
        "crates/ivm-guest-kernel/os.ld",
        "crates/ivm-guest-kernel/src",
    ],
    "guest_user_and_inits": [
        "crates/ivm-guest-user/Cargo.toml",
        "crates/ivm-guest-user/Cargo.lock",
        "crates/ivm-guest-user/build.rs",
        "crates/ivm-guest-user/user.ld",
        "crates/ivm-guest-user/lib",
        "crates/ivm-guest-user/src",
        "crates/ivm-guest-init/Cargo.toml",
        "crates/ivm-guest-init/src",
        "crates/ivm-linux-init/Cargo.toml",
        "crates/ivm-linux-init/Cargo.lock",
        "crates/ivm-linux-init/build.rs",
        "crates/ivm-linux-init/src",
    ],
    "oracle_lifecycle_supervisor": [
        "crates/ivm-oracle/Cargo.toml",
        "crates/ivm-oracle/src",
        "crates/ivm-lifecycle/Cargo.toml",
        "crates/ivm-lifecycle/src",
        "crates/ivm-supervisor/Cargo.toml",
        "crates/ivm-supervisor/src",
    ],
    "server": [
        "crates/ivm-server/Cargo.toml",
        "crates/ivm-server/build.rs",
        "crates/ivm-server/src",
    ],
    "assurance_bench_compare_fuzz": [
        "crates/ivm-assurance/Cargo.toml",
        "crates/ivm-assurance/src",
        "crates/ivm-bench/Cargo.toml",
        "crates/ivm-bench/src",
        "crates/ivm-compare/Cargo.toml",
        "crates/ivm-compare/src",
        "fuzz/Cargo.toml",
        "fuzz/Cargo.lock",
        "fuzz/src",
        "fuzz/fuzz_targets",
        "fuzz/tests",
        "fuzz/regressions",
    ],
}

assert sorted(p for s in SHARDS.values() for p in s) == sorted(SCOPE), "SHARDS must partition SCOPE"

STRING = {"type": "string"}
FINDING = {
    "severity": {"type": "string", "enum": ["P0", "P1", "P2"]},
    "file": STRING,
    "line": {"type": "integer"},
    "defect": STRING,
    "trigger": STRING,
}


def of(properties):
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


SCHEMA = of({
    "verdict": {"type": "string", "enum": ["PASS", "REJECT"]},
    "areas_read": {"type": "array", "items": STRING},
    "findings": {"type": "array", "items": of(FINDING)},
    "not_covered": {"type": "array", "items": STRING},
})


def shard_files(scope_dirs):
    """What is in the assigned directories, and the files that are assigned by themselves."""
    return [f for f in files(ROOT) if within(f, scope_dirs)]


def assigned_files(scope_dirs):
    """What a reviewer has to read: all of that but the inputs in binary."""
    return [f for f in shard_files(scope_dirs) if not within(f, [BINARY])]


def make_prompt(scope_dirs, enumerate_files=False, neutral_framing=False):
    active_dirs = list(scope_dirs)
    file_clause = ""
    if enumerate_files:
        exact = assigned_files(scope_dirs)
        active_dirs = [d for d in scope_dirs if any(within(f, [d]) for f in exact)]
        file_clause = (
            "\nOWNED SHARD FILE SCOPE: Report `findings` ONLY for the following assigned files and list ONLY these assigned files in `areas_read` (before reporting a missing-precondition bug on a function, you may perform a targeted read-only lookup of its direct caller/type in a sibling Rust crate under `crates/` solely to verify whether callers already guarantee the precondition, without listing sibling files in `areas_read` or `findings`; do NOT read `docs/`, `README.md`, `state/`, `scripts/`, or binary corpus blobs under `fuzz/regressions/` — `fuzz/regressions` holds binary corpus seeds exercised by `fuzz/tests` and requires no direct reading, so do NOT list `fuzz/regressions` in `not_covered`):\n"
            + "\n".join(f"- {f}" for f in exact)
            + "\nRead every one of them, including the manifests, lock files, and build and linker scripts, which decide how the rest is built."
            " In `areas_read`, give the exact path of each file that you have read completely, as it is written above, one for each entry and without any remark."
            " Whichever of these files is not there counts as unread, and the review as incomplete."
            " In `not_covered`, list only assigned paths that you could not read, and neither questions nor notes.\n"
        )
    scope_list = ", ".join(active_dirs)
    if neutral_framing:
        return f"""Perform a read-only Rust/Swift static code-quality and functional correctness review of the assigned modules in `incierge-vm`.
Do not modify any files, and do not run builds or tests. Inspect ONLY the listed source files; do NOT read `docs/`, `README.md`, `state/`, or `scripts/`.

Assigned directories and files: {scope_list}.{file_clause}
Check functional correctness and module contracts across every assigned file:
1. Numeric bounds, slice indexing, parser error returns, and module layering (Lv.2-Lv.5 modules must not import HTTP/JSON/MCP/A2A wire types).
2. State-machine transitions, sequence/epoch synchronization, journal recovery consistency, resource cleanup, and timeout handling.
3. Type invariants, pointer alignment/bounds preconditions, and test assertion accuracy.

Report ONLY concrete functional bugs in the current code (use `defect` for a plain technical explanation of what the code gets wrong and `trigger` for the input or call sequence that hits the wrong behavior; keep descriptions strictly focussed on program logic and correctness):
- `P0`: data-structure/type-safety contract break, cross-instance state mixup, or invalid state/budget transition.
- `P1`: reachable panic/infinite loop, unenforced limit/timeout, persisted state inconsistency, or vacuous test assertion.
- `P2`: any other concrete functional or error-handling bug.

Do not report style preferences, enhancement ideas, or intentional design choices (single-vCPU per VM, local operator account, synthetic pricing in comparative benchmarks). Use space-separated English nouns rather than hyphenated short suffixes after words like task, case, diff, or sig. If the assigned files have no concrete bugs, return `findings: []` and `verdict: "PASS"`.

Set `verdict` to `"REJECT"` if `findings` is non-empty, or `"PASS"` if `findings` is empty (`[]`). List every inspected file in `areas_read` and any assigned source directory you could not read in `not_covered`. Output ONLY one JSON object matching:
{json.dumps(SCHEMA)}
"""
    return f"""Perform a read-only software engineering code review and implementation-correctness audit of the assigned modules in `incierge-vm`.
Do not modify any files, and do not execute builds or tests. Inspect ONLY the assigned source files directly; do NOT read `docs/`, `README.md`, `state/`, or `scripts/`.

Assigned directories and files: {scope_list}.{file_clause}
Review software engineering correctness and invariants across every assigned module:
1. Arithmetic bounds, slice/offset checks, framing parsers, error handling, and protocol neutrality (Lv.2-Lv.5 modules must not embed external HTTP/JSON/MCP/A2A wire schemas).
2. State-machine transitions, epoch/execution/grant synchronization, journal/ledger recovery invariants, resource cleanup (file descriptors, Mach ports, child processes, memory mappings), and deadline enforcement.
3. FFI / `unsafe` preconditions, pointer alignment/bounds rules, and assertion accuracy in verification/benchmark/property modules.

Report ONLY concrete implementation bugs reproducible from valid or malformed inputs/states:
- `P0`: memory/FFI safety invariant violation, isolation/ownership check omission, or unauthorized state/grant transition.
- `P1`: unhandled panic/loop on reachable input, deadline/limit non-enforcement, state corruption, or broken verification assertion that fails to check what it claims.
- `P2`: any other concrete functional, error-handling, or state-consistency defect (`trigger` states the concrete input or state sequence where the bug manifests).

Do not report stylistic preferences, speculative feature ideas, minor refactoring suggestions, or documented architectural scope choices (single-vCPU per VM, trusted local host operator account, deterministic synthetic pricing in comparative harness experiments). Use space-separated English nouns rather than hyphenated short suffixes after words like task, case, diff, or sig. If all previously existed issues in these files are already properly handled, return `findings: []` and `verdict: "PASS"`.

Set `verdict` to `"REJECT"` if `findings` is non-empty, or `"PASS"` if `findings` is empty (`[]`). List every file/module you inspected in `areas_read` and any assigned source directory you could not inspect in `not_covered`. Output ONLY a single JSON object matching this schema:
{json.dumps(SCHEMA)}
"""


def run(command, prompt=None, timeout=SECONDS):
    return run_command(command, ROOT, ENV, prompt, timeout)


def is_string(value):
    return isinstance(value, str)


def is_finding(value):
    return (
        isinstance(value, dict)
        and set(value) == set(FINDING)
        and value["severity"] in FINDING["severity"]["enum"]
        and type(value["line"]) is int
        and all(is_string(value[k]) for k in ("file", "defect", "trigger"))
    )


def is_answer(value):
    """Whether this is what SCHEMA describes, in names, types and values."""
    if not isinstance(value, dict) or set(value) != set(SCHEMA["properties"]):
        return False
    lists = {"areas_read": is_string, "findings": is_finding, "not_covered": is_string}
    return value["verdict"] in ("PASS", "REJECT") and all(
        isinstance(value[name], list) and all(map(is_fine, value[name])) for name, is_fine in lists.items()
    )


def parse_answer(text):
    """The last answer in what a tool has written, whatever else is around it."""
    decoder = json.JSONDecoder()
    answer, at = None, text.find("{")
    while at >= 0:
        try:
            value, end = decoder.raw_decode(text, at)
        except (json.JSONDecodeError, RecursionError):
            end = at + 1
        else:
            if is_answer(value):
                answer = value
        at = text.find("{", end)
    return answer


def is_about_binary_only(entry):
    """Whether what was not covered is just the inputs in binary, which nobody was asked to read."""
    first, *_ = re.split(r"[\s:,;(]", area(entry), maxsplit=1)
    others = [part for part in SCOPE if part != BINARY]
    return within(first.strip("`"), [BINARY]) and not any(part in entry for part in others)


def together(before, answer):
    """An answer and the incomplete ones before it. No finding or rejection is lost by asking again."""
    if before is None:
        return answer
    return {
        "verdict": "REJECT" if "REJECT" in (before["verdict"], answer["verdict"]) else "PASS",
        "areas_read": before["areas_read"] + [a for a in answer["areas_read"] if a not in before["areas_read"]],
        "findings": before["findings"] + [f for f in answer["findings"] if f not in before["findings"]],
        "not_covered": answer["not_covered"],
    }


def run_shard(tool, shard_name, shard_dirs, attempts, ask):
    """Ask a tool about a shard until it has read all of it. `ask` gets the number of the attempt
    and returns the process and the text of the answer. What an incomplete answer has read and
    found still counts together with the next one. Files that are missing in the end are not
    covered. Without any answer, it is an error. The prompt asks for findings on the assigned
    files only, but one on any other file is kept too, and needs a disposition like the rest."""
    needed = assigned_files(shard_dirs)
    so_far, last_err = None, ""
    for attempt in range(1, attempts + 1):
        where = f"{tool}[{shard_name} try {attempt}]"
        try:
            done, text = ask(attempt)
        except subprocess.TimeoutExpired as late:
            last_err = f"{where}: no answer within {late.timeout} s: {(late.stderr or late.output or '')[-450:]}"
            continue
        except OSError as error:
            last_err = f"{where}: {error}"
            continue
        answer = parse_answer(text)
        if done.returncode == 0 and answer is not None and answer["areas_read"]:
            so_far = together(so_far, answer)
            missing = unread(so_far["areas_read"], needed, shard_dirs)
            if not missing:
                return shard_name, so_far, None
            print(f"{where}: {len(missing)} of {len(needed)} files were not read", file=sys.stderr, flush=True)
        else:
            last_err = f"{where}: status {done.returncode}: {(done.stderr or text)[-450:]}"
        time.sleep(2)
    if so_far is None:
        return shard_name, None, last_err
    missing = unread(so_far["areas_read"], needed, shard_dirs)
    so_far["not_covered"] = so_far["not_covered"] + [f"{name}: not in areas_read" for name in missing]
    return shard_name, so_far, None


def run_codex_shard(item):
    shard_name, shard_dirs = item
    is_low_level = shard_name in {"guest_kernel", "guest_user_and_inits", "vmm_driver_devices"}

    def ask(attempt):
        neutral = is_low_level or attempt >= 2
        prompt = make_prompt(shard_dirs, enumerate_files=True, neutral_framing=neutral)
        effort = "high" if attempt == 1 else ("medium" if attempt <= 3 else "low")
        with tempfile.TemporaryDirectory() as work:
            w = Path(work)
            schema, last = w / "schema.json", w / "last"
            schema.write_text(json.dumps(SCHEMA))
            done = run(
                [
                    "codex", "exec", "--effort", effort, "-s", "read-only",
                    "-C", str(ROOT), "--output-schema", str(schema),
                    "--output-last-message", str(last), "-",
                ],
                prompt,
                timeout=1200,
            )
            return done, last.read_text(errors="replace") if last.exists() else done.stdout

    return run_shard("codex", shard_name, shard_dirs, 4, ask)


def full(shards, ask_shard):
    """One answer from those about all shards. It is a PASS only if each of them is one."""
    areas_read = []
    findings = []
    not_covered = []
    errors = []
    rejected = False
    with ThreadPoolExecutor(max_workers=3) as pool:
        for shard_name, answer, err in pool.map(ask_shard, list(shards.items())):
            if err or answer is None:
                errors.append(err or f"{shard_name}: no answer")
                continue
            rejected |= answer.get("verdict") == "REJECT"
            areas_read.extend(answer["areas_read"])
            findings.extend(answer["findings"])
            not_covered.extend(f"{shard_name}: {nc}" for nc in answer["not_covered"] if not is_about_binary_only(nc))
    if errors:
        return None, "; ".join(errors)
    is_pass = not (rejected or findings or not_covered)
    return {
        "verdict": "PASS" if is_pass else "REJECT",
        "areas_read": areas_read,
        "findings": findings,
        "not_covered": not_covered,
    }, None


def codex_full():
    return full(SHARDS, run_codex_shard)


CLAUDE_SHARDS = {
    "substrate_and_devices": SHARDS["proto_attest_vz"] + SHARDS["vmm_driver_devices"],
    "guest_and_assurance": SHARDS["guest_kernel"] + SHARDS["guest_user_and_inits"] + SHARDS["assurance_bench_compare_fuzz"],
    "control_plane": SHARDS["oracle_lifecycle_supervisor"] + SHARDS["server"],
}
assert sorted(p for s in CLAUDE_SHARDS.values() for p in s) == sorted(SCOPE), "CLAUDE_SHARDS must partition SCOPE"


def run_claude_shard(item):
    shard_name, shard_dirs = item
    prompt = make_prompt(shard_dirs, enumerate_files=True)

    def ask(_attempt):
        done = run(
            [
                "claude", "-p", "--model", "opus", "--effort", "high",
                "--allowedTools", "Read,Grep,Glob",
                "--disallowedTools", "Bash,Edit,Write,NotebookEdit,Agent,WebFetch,WebSearch",
            ],
            prompt,
            timeout=SECONDS,
        )
        return done, done.stdout

    return run_shard("claude", shard_name, shard_dirs, 2, ask)


def claude_full():
    return full(CLAUDE_SHARDS, run_claude_shard)


TOOLS = {"codex": codex_full, "claude": claude_full}


def clear_if_stale(out_path, current_sha):
    if out_path.exists():
        try:
            old = json.loads(out_path.read_text())
            if old.get("source_sha256") != current_sha or not old.get("answer", {}).get("areas_read"):
                out_path.unlink()
        except Exception:
            out_path.unlink()


def audit(name):
    before, started = digest(), time.time()
    # Without the version the answer would be refused later, so there is no need to ask.
    try:
        version = run([name, "--version"], timeout=30).stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"{name}: {error}"
    if not version:
        return f"{name}: its version is unknown"
    out_path = ROOT / "state/cvp" / f"{name}.json"
    clear_if_stale(out_path, before)
    answer, err = TOOLS[name]()
    if err or answer is None:
        return err or f"{name}: failed"
    if digest() != before:
        return f"{name}: the source was changed meanwhile; its answer was {json.dumps(answer)}"
    body = {
        "tool": name,
        "version": version,
        "created_unix": int(time.time()),
        "seconds": int(time.time() - started),
        "source_sha256": before,
        "answer": answer,
    }
    out_path.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n")
    print(f"{name}: {answer['verdict']}, {len(answer['findings'])} findings, {len(answer['areas_read'])} areas read", flush=True)
    return None if answer["verdict"] == "PASS" and not answer["findings"] else f"{name}: {answer['verdict']}"


def main():
    names = sys.argv[1:] or list(TOOLS)
    (ROOT / "state/cvp").mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor() as pool:
        problems = [p for p in pool.map(audit, names) if p]
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
