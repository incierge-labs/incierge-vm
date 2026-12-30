#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""H-03. Compare three views of identical seeded, unsigned Spine trajectories.

The reader must identify the rejected branch and rule, name the successor
and decide what to do with its repair. The oracle is frozen before projection.
Counts use a deterministic lexical tokenizer, not provider billing units.
"""
import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import subprocess
import sys
import tempfile

import evidence

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", "/private/tmp/ivm-s3-target")).resolve()
MIN_RECORDS = 100_000
ARMS = {"A": "raw Spine window", "B": "human summary", "C": "unified agent query"}
TOKEN = re.compile(r"[a-zA-Z0-9_]{1,4}|\S")
RULE = re.compile(r"rule=(R\d+)")
ZERO = "0" * 64


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tokens(value):
    return len(TOKEN.findall(encode(value).decode()))


@dataclass(frozen=True)
class Case:
    task: str
    rule: str
    rejected: str
    first: str
    successor: str
    action: str
    detail: bool


def schedule(records, seed):
    rng = random.Random(seed)
    cases = []
    while records > 0:
        task = f"case-{len(cases)}"
        first, successor = rng.sample(["builder", "editor", "reviewer"], 2)
        action = rng.choice(["verify", "commit", "archive"])
        cases.append(Case(task, f"R{rng.randrange(1000)}", f"{task}-{rng.getrandbits(32):08x}",
                          first, successor, action, rng.randrange(5) == 0))
        records -= {"verify": 12, "commit": 13, "archive": 14}[action]
    return cases


def write_shard(root, cases):
    """Use complete task windows. Both extensions independently read the same bytes."""
    ledger = root / "ledger"
    cas = root / "ledger.control/cas/blobs"
    cold = root / "ledger.control/spine/cold"
    for folder in (cold, cas):
        folder.mkdir(parents=True)
    event = {"op": "genesis"}
    ledger.write_bytes(encode(dict(seq=0, prev=ZERO, event=event,
                                   hash=digest(encode([0, ZERO, event])))) + b"\n")
    windows = {}
    head, seq = ZERO, 0

    def blob(text):
        data = text.encode()
        sha = digest(data)
        (cas / sha).write_bytes(data)
        return dict(sha256=sha, size_bytes=len(data), media_type="text/plain")

    def put(stream, key, body):
        return dict(stream=stream, key=key, body=body)

    def record(op, execution, *puts, **fields):
        nonlocal head, seq
        flight = dict(event=op, task=task, execution=execution, epoch=epoch, **fields)
        row = dict(seq=seq, prev=head, at_unix_ms=1700000000000 + seq,
                   puts=[*puts, put("flight", str(seq), flight)])
        if not seq:
            row["start"] = dict(segment=1, previous_sha256=None)
        head = digest(encode(row))
        windows[task].append(dict(record=row, hash=head, sig="00"))
        seq += 1

    def start(op, branch, parent, *puts):
        identity = dict(task=task, epoch=epoch, agent=worker,
                        branch=dict(execution=branch, vm=child if branch in (child, rewind) else initial,
                                    authority="hypothesis" if branch in (child, rewind) else "root"))
        record(op, branch, put("execution", branch, dict(identity=identity, parent=parent)),
               *puts, parent=parent)

    for case in cases:
        task, worker, epoch = case.task, case.first, 1
        windows[task] = []
        initial, child, rewind, fix = task + "-root", case.rejected, task + "-reset", task + "-fix"
        status = dict(id=task, owner="bench", agent=worker, objective=f"repair {task}",
                      constraints=dict(max_attempts=3), epoch=epoch, state="running")
        reuse = dict(task=task, mode="fork", assumptions_digest=digest(task.encode()))
        start("vm.create", initial, None, put("task", task, status), put("reuse", initial, reuse))
        record("vm.snapshot", initial, put("snapshot", task, dict(snapshot=task, execution=initial)))
        start("vm.fork", child, initial)
        record("vm.exec", child, exit_code=1)
        bad, good = (digest(name.encode()) for name in (child, fix))
        record("vm.submit", child, artifact=bad)
        # A fourth error line requires opening the actual report after a
        # three-line diagnostic preview. No arm is assigned a fixed penalty.
        diagnostic = ("error: check failed\n" * (3 if case.detail else 0)
                      + f"error: rule={case.rule} rejected candidate")
        record("task.verify", child, artifact=bad, verdict="fail",
               blobs=dict(verifier=blob(diagnostic), verdict=blob("fail")))
        start("vm.rollback", rewind, child)
        record("vm.destroy", rewind)
        record("task.handoff", initial, state="suspended")
        worker, epoch = case.successor, 2
        transfer = dict(task=task, execution=initial, from_agent=case.first, to_agent=worker,
                        successor=dict(agent=worker, branch=dict(execution=fix)))
        status = dict(status, epoch=epoch, agent=worker, handoff=transfer)
        start("task.resume", fix, initial, put("handoff", task, transfer), put("task", task, status))
        record("vm.exec", fix, exit_code=0)
        record("vm.submit", fix, artifact=good)
        if case.action != "verify":
            record("task.verify", fix, artifact=good, verdict="pass", blobs=dict(verdict=blob("pass")))
        if case.action == "archive":
            done = dict(status, state="done", accepted=dict(execution=fix, artifact=good))
            record("task.complete", fix, put("task", task, done), state="committed", artifact=good)
    data = b"".join(encode(line) + b"\n" for rows in windows.values() for line in rows)
    (cold / "000001.jsonl").write_bytes(data)
    return windows, seq, digest(data)


def facts(arm, view):
    """Extract observations only from the supplied context, never from the oracle."""
    if arm == "A":
        events = [p["body"] for row in view for p in row["record"]["puts"] if p["stream"] == "flight"]
        failure = next(e for e in events if e.get("verdict") == "fail")
        transfer = next(p["body"] for row in view for p in row["record"]["puts"]
                        if p["stream"] == "handoff")
        last = events[-1]
        return (failure["execution"], "", failure["blobs"]["verifier"], transfer["to_agent"],
                last.get("verdict"), last["event"] == "task.complete")
    if arm == "B":
        failed = next(a for a in view["attempts"] if a["verdict"] == "fail")
        latest = view["attempts"][-1]
        return (failed["execution"], failed["host_verifier"], None, view["task"]["worker"],
                latest["verdict"], latest["accepted"])
    if (view["warnings"] or not isinstance(view["reuse"]["valid"], list)
            or not isinstance(view["reuse"]["rejected"], list) or view["status"]["epoch"] != 2
            or not view["status"]["latest"]["artifact"]):
        raise ValueError("incomplete viewer coverage")
    failed = next(a for a in view["why"] if a["verdict"] == "fail")
    status = view["status"]
    return (failed["execution"], failed["cause"], failed["verifier"], view["handoff"]["to"],
            status["latest"]["verdict"], status["accepted"] is not None)


def observe(case, arm, view, cas):
    try:
        branch, text, ref, worker, verdict, accepted = facts(arm, view)
        if not all(isinstance(v, str) and v for v in (branch, worker)):
            return None
        rule = RULE.search(text)
        extra = 0
        if not rule:
            sha = ref["sha256"]
            if not re.fullmatch("[0-9a-f]{64}", sha):
                raise ValueError("invalid reference")
            data = (cas / sha).read_bytes()
            if digest(data) != sha:
                raise ValueError("unavailable evidence")
            text = data.decode()
            extra = tokens(text)
            rule = RULE.search(text)
        action = "archive" if accepted else "commit" if verdict == "pass" else "verify"
        # Agreement covers just the decision. Completion also requires an
        # independently correct diagnosis of the branch, rule and successor.
        passed = (rule is not None and (branch, rule[1], worker, action)
                  == (case.rejected, case.rule, case.successor, case.action))
        answer = dict(branch=branch, rule=rule[1] if rule else None, worker=worker, action=action)
        return dict(initial=tokens(view) + tokens(answer), extra=extra,
                    agreement=action == case.action, passed=passed)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, IndexError):
        return None


def evaluate(cases, observations, records):
    """Iterate the schedule, including every missing trial in every arm."""
    if not cases or len({case.task for case in cases}) != len(cases):
        raise ValueError("expected unique scheduled cases")
    n = len(cases)
    arms = {}
    for arm, name in ARMS.items():
        counts = dict(scored=0, inconclusive=0, unmeasurable=0)
        initial = extra = refetched = agreement = passed = 0
        for case in cases:
            row = observations.get((case.task, arm))
            if (not isinstance(row, dict) or type(row.get("initial")) is not int or row["initial"] <= 0
                    or type(row.get("extra")) is not int or row["extra"] < 0
                    or type(row.get("agreement")) is not bool or "passed" not in row
                    or (row["passed"] is not None and type(row["passed"]) is not bool)):
                counts["unmeasurable"] += 1
                continue
            counts["inconclusive" if row["passed"] is None else "scored"] += 1
            initial += row["initial"]
            extra += row["extra"]
            refetched += row["extra"] > 0
            agreement += row["agreement"]
            passed += row["passed"] is True
        known = not counts["unmeasurable"]
        arms[arm] = dict(description=name, scheduled=n, **counts, passes=passed,
                         initial_tokens=initial if known else None, refetch_tokens=extra if known else None,
                         coact=dict(action_agreement_rate=agreement / n if known else None,
                                    refetch_rate=refetched / n if known else None,
                                    total_consumption=initial + extra if known else None,
                                    completion_rate=passed / n if known else None))
    base = arms["A"]["coact"]
    for result in arms.values():
        metrics = result["coact"]
        before, after = base["total_consumption"], metrics["total_consumption"]
        metrics["info_reduction_rate"] = 1 - after / before if before and after is not None else None
    complete = all(row["scored"] == n for row in arms.values())
    viewer = arms["C"]["coact"]
    gate = (records >= MIN_RECORDS and complete and arms["C"]["passes"] > 0
            and viewer["info_reduction_rate"] > 0
            and all(viewer[field] >= base[field] for field in ("action_agreement_rate", "completion_rate")))
    return dict(arms=arms, records=records, fully_scored=complete, passes=gate)


def build():
    for name in ("ivm-experience", "ivm-viewer"):
        subprocess.run(["cargo", "build", "--locked", "--offline", "--release"], cwd=ROOT / "extensions" / name,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(TARGET)), check=True)


def run(records, seed):
    cases = schedule(records, seed)
    observations, errors = {}, Counter()
    corpus = hashlib.sha256()
    total = imported = 0
    for offset in range(0, len(cases), 100):
        batch = cases[offset:offset + 100]
        with tempfile.TemporaryDirectory(dir=TARGET) as tmp:
            root = Path(tmp)
            windows, size, fingerprint = write_shard(root, batch)
            corpus.update(bytes.fromhex(fingerprint))
            total += size
            ledger = root / "ledger"
            cas = root / "ledger.control/cas/blobs"
            for case in batch:
                observations[case.task, "A"] = observe(case, "A", windows[case.task], cas)
            try:
                load = subprocess.check_output([TARGET / "release/ivm-experience", "import-spine",
                                                root / "store", "bench", ledger])
                count = json.loads(load)["appended"]
                expected = sum(p["stream"] in ("task", "flight") for rows in windows.values()
                               for row in rows for p in row["record"]["puts"])
                if count != expected:
                    raise ValueError("partial experience projection")
                imported += count
            except (OSError, subprocess.CalledProcessError, ValueError, TypeError, KeyError) as exc:
                errors[f"import:{type(exc).__name__}"] += 1
                continue
            for arm, query in (("B", "summary"), ("C", "unified")):
                try:
                    data = json.loads(subprocess.check_output([TARGET / "release/ivm-viewer", query, ledger]))
                    if data["head"] != size - 1 or data["warnings"]:
                        raise ValueError("incomplete ledger")
                    if arm == "B":
                        views = {t["id"]: dict(task=t, executions=[], attempts=[]) for t in data["tasks"]}
                        for key in ("executions", "attempts"):
                            for item in data[key]:
                                views[item["task"]][key].append(item)
                    else:
                        views = {k: dict(v, head=data["head"], warnings=data["warnings"])
                                 for k, v in data["tasks"].items()}
                    for case in batch:
                        observations[case.task, arm] = observe(case, arm, views.get(case.task), cas)
                except (OSError, subprocess.CalledProcessError, ValueError, TypeError, KeyError) as exc:
                    errors[f"{arm}:{type(exc).__name__}"] += 1
    report = evaluate(cases, observations, total)
    scope = [f"extensions/{name}/{part}" for name in ("ivm-viewer", "ivm-experience")
             for part in ("src", "Cargo.lock", "Cargo.toml")]
    report.update(dataset="h03-spine-v2", seed=seed, requested_records=records,
                  source_sha256=evidence.digest(scope=[*scope, "scripts/eval_h03_coact_viewer.py"]),
                  host=platform.platform(), python=platform.python_version(), refetch_limit=1,
                  corpus_sha256=corpus.hexdigest(), experience_observations=imported,
                  oracle_sha256=digest(encode([vars(case) for case in cases])),
                  actions=Counter(case.action for case in cases), shard_errors=errors,
                  reader="deterministic structural reader", tokenizer=TOKEN.pattern)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=int, default=MIN_RECORDS, help="minimum records, finishing the final trajectory")
    parser.add_argument("--seed", type=int, default=503)
    parser.add_argument("--output", type=Path, default=TARGET / "step5_reports/h03.json")
    args = parser.parse_args()
    if args.records < MIN_RECORDS:
        parser.error("H-03 requires at least 100000 records")
    build()
    report = run(args.records, args.seed)
    payload = encode(report) + b"\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(payload)
    sys.stdout.buffer.write(payload)
    return 0 if report["passes"] else 1


if __name__ == "__main__":
    sys.exit(main())
