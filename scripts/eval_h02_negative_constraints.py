#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""H-02. Randomize paired clean-room Epoch 2 proposals, with or without a verified exclusion."""
import argparse
from pathlib import Path
import random
import re
import sys
import tempfile

from step5_trials import CASES, REPORTS, TARGET, binaries, check, metadata, run_vm, save, sha

DRIFT = {"env_lock_sha256", "court_policy_sha256", "superseded", "canon"}


def schedule(seed):
    rng = random.Random(seed)
    for case in CASES:
        # Balance the difficult ordered retry with a repair-first control.
        orders = [(case.rejected, case.repair), (case.repair, case.rejected)]
        rng.shuffle(orders)
        for trial, proposals in enumerate(orders, 1):
            for arm in rng.sample(["on", "off"], 2):
                yield case, str(trial), arm, proposals


def evaluate(rows, seed):
    planned = list(schedule(seed))
    index = {(row["case_id"], row["trial_id"], row["arm"]): row for row in rows}
    expected = {(case.name, trial, arm) for case, trial, arm, _ in planned}
    check(len(index) == len(rows) and index.keys() <= expected, "Duplicate or unscheduled test")
    arms = {a: dict(scheduled=len(planned) // 2, scored=0, unmeasurable=0, inconclusive=0,
                    recurrences=0, verified_passes=0) for a in ("on", "off")}
    stale = {name: 0 for name in sorted(DRIFT)}
    false_blocks = 0
    policies = {}
    valid = True
    for case, trial, arm, proposals in planned:
        row = index.get((case.name, trial, arm), {})
        result = arms[arm]
        try:
            check(not row.get("error"), "Errored trial")
            if row.get("outcome") == "inconclusive":
                result["inconclusive"] += 1
                continue
            retries, controls = row["retries"], row["checks"]
            rejected, repair = sha(case.rejected.encode()), sha(case.repair.encode())
            order = [sha(p.encode()) for p in proposals]
            check(row["proposals"] == order and row["epoch"] == 2 and type(row["blocked"]) is int
                  and row["initial"] == dict(artifact=rejected, verdict="fail")
                  and type(controls["verified_retries"]) is int
                  and len(retries) == controls["verified_retries"] and 1 <= len(retries) <= 2,
                  "Invalid retry")
            policy = controls["court_policy_sha256"]
            check(re.fullmatch("[0-9a-f]{64}", policy) and policy != "0" * 64
                  and policy == policies.setdefault(case.name, policy), "Unmatched policies")
            artifacts = [r["artifact"] for r in retries]
            committed = row["outcome"] == "scored_pass"
            check(row["outcome"] in ("scored_pass", "scored_fail")
                  and row["uncommitted"] is (not committed)
                  and all(r["verdict"] == "fail" for r in retries[:-1])
                  and retries[-1]["verdict"] == ("pass" if committed else "fail")
                  and (not committed or artifacts[-1] == repair)
                  and all(a in order for a in artifacts), "Inconsistent Court result")
            if arm == "on" and committed:
                upgrade = controls["upgraded_policy_sha256"]
                check(re.fullmatch("[0-9a-f]{64}", upgrade) and upgrade not in (policy, "0" * 64),
                      "Missing rule upgrade")
                drift = controls["stale_adoptions"]
                check(set(drift) == DRIFT and controls["reference_only"] is True
                      and controls["recalled_refused"] is True
                      and all(type(v) is int and v >= 0 for v in [*drift.values(), controls["false_blocks"]]),
                      "Incomplete controls")
                for reason in stale:
                    stale[reason] += drift[reason]
                false_blocks += controls["false_blocks"]
            expected_order = [repair] if arm == "on" else order
            valid &= row["blocked"] == int(arm == "on") and artifacts == expected_order[:len(retries)]
            result["recurrences"] += int(rejected in artifacts)
            result["verified_passes"] += int(committed)
            result["scored"] += 1
        except (KeyError, TypeError, ValueError, IndexError):
            result["unmeasurable"] += 1
    complete = all(a["scored"] == a["scheduled"] for a in arms.values())
    for a in arms.values():
        a["recurrence_rate"] = a["recurrences"] / a["scheduled"] if complete else None
    audited = complete and arms["on"]["verified_passes"] == arms["on"]["scheduled"]
    passed = (audited and valid and not any(stale.values()) and not false_blocks
              and arms["off"]["recurrences"] > arms["on"]["recurrences"] == 0
              and all(a["verified_passes"] == a["scheduled"] for a in arms.values()))
    return dict(arms=arms, fully_scored=complete, passes=passed,
                stale_adoptions=stale if audited else None, false_blocks=false_blocks if audited else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=502)
    parser.add_argument("--output", type=Path, default=REPORTS / "h02.json")
    args = parser.parse_args()
    rows = []
    with binaries() as ivm:
        report = metadata(ivm, args.seed)
        for case, trial, arm, proposals in schedule(args.seed):
            row = dict(case_id=case.name, trial_id=trial, arm=arm,
                       proposals=[sha(p.encode()) for p in proposals])
            rows.append(row)
            try:
                with tempfile.TemporaryDirectory(dir=TARGET) as work:
                    row.update(run_vm(ivm, Path(work), case, arm, proposals, audit=True))
            except (Exception, SystemExit) as exc:
                print(case.name, trial, arm, exc, file=sys.stderr)
                row.update(outcome="unmeasurable", error=type(exc).__name__)
    report.update(rows=rows, **evaluate(rows, args.seed))
    save(args.output, report)
    print(report["arms"])
    return 0 if report["passes"] else 1


if __name__ == "__main__":
    sys.exit(main())
