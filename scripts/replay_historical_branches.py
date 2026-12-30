#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Replay anonymous failure/repair pairs on a Git worktree and three hardware VM arms.

Exit 0 means the replay and its controls completed. Each comparison's passes
field separately records the actual savings gate. No model or billing service
is involved. The resource proxy prices 1,000 lexical tokens or one elapsed
second at 1,000 micro-USD. Report recorded WAG charges separately.
"""
import argparse
import math
import os
from pathlib import Path
import random
import subprocess as sp
import sys
import tempfile
import time

import eval_three_arm_efficiency as efficiency
from step5_trials import (BASE, CASES, LOCK, REPORTS, TARGET, binaries, check, compact, metadata,
                          run_vm, save, sha, tokens)


def run_host(work, case, proposals):
    # Use only a temporary index, without creating a commit or opening a user repository.
    env = dict(PATH=os.environ["PATH"], HOME=str(work), GIT_CONFIG_NOSYSTEM="1")

    def git(*args):
        sp.run(["git", *args], cwd=work, check=True, env=env, timeout=30)

    git("init", "-q")
    (work / "rule").write_bytes(BASE)
    (work / "Cargo.lock").write_bytes(LOCK)
    git("add", "rule", "Cargo.lock")
    git("checkout-index", "--all", "--prefix=trial/")
    branch = work / "trial"
    history = []

    def attempt(root, value, epoch):
        (root / "rule").write_text(value)
        data = (root / "rule").read_bytes()
        result = sp.run(case.verifier, input=data, capture_output=True, timeout=30, cwd=root)
        check(result.returncode in (0, 1) and result.stdout.startswith(b"IVM_RAN_TESTS=3\n"),
              "Incomplete host verifier")
        passed = (result.returncode == 0 and data != BASE and data == case.repair.encode()
                  and (root / "Cargo.lock").read_bytes() == LOCK)
        record = dict(epoch=epoch, artifact=sha(data), verdict="pass" if passed else "fail",
                      output=result.stdout.decode())
        with (work / "history").open("a") as log:
            log.write(compact(record) + "\n")
            log.flush()
            os.fsync(log.fileno())
        history.append(record)
        return dict(artifact=record["artifact"], verdict=record["verdict"])

    initial = attempt(branch, case.rejected, 1)
    check(initial["verdict"] == "fail", "Host control accepted")
    git("checkout-index", "--force", "--all", "--prefix=trial/")
    check((branch / "rule").read_bytes() == (work / "rule").read_bytes() == BASE,
          "Host rollback or isolation failed")
    history.append(dict(event="handoff", to="repairer", epoch=2))
    messages = [case.name, case.rejected, proposals, history.copy()]
    retries = []
    for proposal in proposals:
        retry = attempt(work, proposal, 2)
        retries.append(retry)
        messages.extend([proposal, retry["verdict"]])
        if retry["verdict"] == "pass":
            git("add", "rule")
            check(sp.check_output(["git", "show", ":rule"], cwd=work, env=env) == case.repair.encode(),
                  "Accepted host result missing")
            break
    passed = retries[-1]["verdict"] == "pass"
    return dict(initial=initial, retries=retries, tokens=tokens(messages), uncommitted=not passed,
                outcome="scored_pass" if passed else "scored_fail", epoch=2, rework_count=len(retries))


def compare(rows, scheduled):
    result = {}
    for arms in ("ABCD", "ABC"):
        subset = rows if arms == "ABCD" else [row for row in rows if row["arm"] in arms]
        result[arms] = efficiency.evaluate(subset, scheduled=scheduled, required_arms=arms)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=504)
    parser.add_argument("--output", type=Path, default=REPORTS / "replay.json")
    args = parser.parse_args()
    rng = random.Random(args.seed)
    scheduled = [(c.name, "1") for c in CASES]
    rows = []
    with binaries(viewer=True) as ivm:
        report = metadata(ivm, args.seed)
        for case in CASES:
            proposals = [case.rejected, case.repair]
            binding = sha(compact([case.binding, proposals]).encode())
            for arm in rng.sample("ABCD", 4):
                row = dict(arm=arm, case_id=case.name, trial_id="1", binding_sha256=binding)
                rows.append(row)
                start = time.monotonic_ns()
                try:
                    with tempfile.TemporaryDirectory(dir=TARGET) as tmp:
                        if arm == "A":
                            result = run_host(Path(tmp), case, proposals)
                        else:
                            result = run_vm(ivm, Path(tmp), case, arm, proposals)
                        (Path(tmp) / "result").write_text(compact(result))
                    elapsed = (time.monotonic_ns() - start) / 1e9
                    row.update(result, wall_time_s=elapsed, gpu_lock_wait_s=0,
                               cost_micro_usd=result["tokens"] + math.ceil(elapsed * 1000))
                except (Exception, SystemExit) as exc:
                    print(case.name, arm, exc, file=sys.stderr)
                    row.update(outcome="unmeasurable", error=type(exc).__name__)
    comparisons = compare(rows, scheduled)
    efficiency.self_test()
    verified = all(r["outcome"] == "scored_pass" for r in rows)
    report.update(rows=rows, comparisons=comparisons, verified=verified,
                  cost_model="lexical tokens + ceil(wall seconds * 1000), modeled micro-USD",
                  measured_savings_gate={k: v["passes"] for k, v in comparisons.items()})
    save(args.output, report)
    print("Measured savings gates", report["measured_savings_gate"])
    return 0 if verified else 1


if __name__ == "__main__":
    sys.exit(main())
