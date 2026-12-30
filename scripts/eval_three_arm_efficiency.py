#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare matched trials from the host (A), ivm (B), viewer (C), and optional reuse (D).

Supply a JSON array with one row per (arm, case_id, trial_id). Include all
attempts, retries and recording overhead in each row's totals. Use the same
independent oracle and task inputs for every arm. trial_id defaults to "1".

Use outcome (alias status) scored_pass, scored_fail, inconclusive or unmeasurable, or the
legacy boolean independent_oracle_pass. Errors count as unmeasurable. Only
unscored rows may omit measurements. Any unscored trial blocks the gate.
Provide wall_time_s or integer wall_time_ms and optional gpu_lock_wait_s
(alias lock_wait_s, default 0). The gate uses pure execution time.
Optional action_agreement and refetched booleans describe each trial's
agreement with a fixed reference action and any extra context fetch.
Exit 0 for a passed gate, 1 for a missed gate, or 2 for invalid data.
"""
import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import sys

ARMS = {
    "A": "host worktree",
    "B": "ivm",
    "C": "ivm + viewer",
    "D": "ivm + viewer + validated reuse",
}
OUTCOMES = ("scored_pass", "scored_fail", "inconclusive", "unmeasurable")
RESOURCES = ("tokens", "pure_execution_s", "cost_micro_usd")
THRESHOLD_PCT = 10


def unique_fields(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate JSON field")
    return row


def classify(row):
    passed = row.get("independent_oracle_pass")
    if passed is not None and type(passed) is not bool:
        raise ValueError("independent_oracle_pass must be boolean")
    outcome = row.get("outcome", row.get("status"))
    if row.get("error") or any(row.get(k) in ("error", "errored") for k in ("outcome", "status")):
        return "unmeasurable"
    if "status" in row and row["status"] != outcome:
        raise ValueError("status conflicts with outcome")
    if outcome is None and "independent_oracle_pass" in row:
        if passed is None:
            return "unmeasurable"
        return "scored_pass" if passed else "scored_fail"
    if outcome not in OUTCOMES:
        raise ValueError("expected an outcome or independent_oracle_pass")
    if passed is not None and passed != (outcome == "scored_pass"):
        raise ValueError("outcome conflicts with independent_oracle_pass")
    return outcome


def seconds(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("durations must be finite nonnegative numbers")
    # Preserve decimal thresholds when subtracting a long queue wait.
    return Fraction(str(value))


def normalize(row):
    outcome = classify(row)
    scored = outcome in ("scored_pass", "scored_fail")
    for field in ("uncommitted", "action_agreement", "refetched"):
        if row.get(field) is None and (field != "uncommitted" or not scored):
            continue
        if type(row.get(field)) is not bool:
            raise ValueError(f"expected boolean {field}")
    for field in ("rework_count", "tokens", "cost_micro_usd", "wall_time_ms"):
        if row.get(field) is None and (field == "wall_time_ms" or not scored):
            continue
        if type(row.get(field)) is not int or row[field] < 0:
            raise ValueError(f"expected nonnegative integer {field}")

    wall = seconds(row["wall_time_s"]) if row.get("wall_time_s") is not None else None
    if row.get("wall_time_ms") is not None:
        millis = Fraction(row["wall_time_ms"], 1000)
        if wall is not None and wall != millis:
            raise ValueError("inconsistent wall times")
        wall = millis
    if scored and wall is None:
        raise ValueError("missing wall time")
    wait = seconds(row.get("gpu_lock_wait_s", row.get("lock_wait_s", 0)))
    if "lock_wait_s" in row and wait != seconds(row["lock_wait_s"]):
        raise ValueError("inconsistent lock waits")
    if wall is not None and wait > wall:
        raise ValueError("GPU lock wait exceeds wall time")
    return dict(row, outcome=outcome, wall_time_s=wall, gpu_lock_wait_s=wait,
                pure_execution_s=wall - wait if wall is not None else None)


def group(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected a nonempty JSON array of trial records")
    groups = {}
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict) or row.get("arm") not in tuple(ARMS):
            raise ValueError(f"row {i} requires arm A, B, C or D")
        key = row.get("case_id"), row.get("trial_id", "1")
        if any(not isinstance(k, str) or not k.strip() for k in key):
            raise ValueError(f"row {i} requires nonempty case_id and trial_id strings")
        arm = groups.setdefault(row["arm"], {})
        if key in arm:
            raise ValueError(f"row {i} repeats a trial in the same arm")
        try:
            arm[key] = normalize(row)
        except ValueError as exc:
            raise ValueError(f"row {i}: {exc}") from exc

    if not {"A", "B", "C"} <= groups.keys():
        raise ValueError("A, B and C trials are required")
    for name, trials in groups.items():
        if trials.keys() != groups["A"].keys():
            raise ValueError(f"arm {name} does not match the baseline case and trial IDs")
    for key in groups["A"]:
        bindings = [trials[key].get("binding_sha256") for trials in groups.values()]
        if any(value is not None for value in bindings):
            if not isinstance(bindings[0], str) or not bindings[0] or any(
                    value != bindings[0] for value in bindings):
                raise ValueError("unmatched input or verification contract")
    return groups


def ratio(numerator, denominator):
    return numerator / denominator if numerator is not None and denominator else None


def summarize(arm, trials):
    n = len(trials)
    rows = trials.values()

    def total(field):
        # Partial coverage cannot establish a lower total or a better rate.
        if any(row.get(field) is None for row in rows):
            return None
        return sum(row[field] for row in rows)

    counts = {key: sum(row["outcome"] == key for row in rows) for key in OUTCOMES}
    totals = {key: total(key) for key in ("rework_count", "wall_time_s", "gpu_lock_wait_s",
                                         *RESOURCES)}
    passed = counts["scored_pass"]
    uncommitted = total("uncommitted")
    return dict(description=ARMS[arm], trials=n, independent_oracle_passes=passed,
                independent_oracle_pass_rate=passed / n, uncommitted_count=uncommitted,
                uncommitted_rate=ratio(uncommitted, n), **counts, **totals,
                coact=dict(action_agreement_rate=ratio(total("action_agreement"), n),
                           refetch_rate=ratio(total("refetched"), n),
                           total_consumption=totals["tokens"], completion_rate=passed / n))


def fully_scored(arm):
    return arm["scored_pass"] + arm["scored_fail"] == arm["trials"]


def compare(base, candidate):
    quality = (fully_scored(base) and fully_scored(candidate)
               and candidate["independent_oracle_passes"] >= base["independent_oracle_passes"]
               and candidate["uncommitted_count"] <= base["uncommitted_count"]
               and candidate["rework_count"] <= base["rework_count"])
    reductions = {}
    meets = {}
    for field in RESOURCES:
        before, after = base[field], candidate[field]
        measurable = before is not None and before > 0 and after is not None
        reductions[field] = float(100 * (before - after) / before) if measurable else None
        meets[field] = measurable and 100 * (before - after) >= THRESHOLD_PCT * before
    observed_pass = candidate["independent_oracle_passes"] > 0
    return dict(quality_parity=quality, observed_pass=observed_pass,
                reduction_pct=reductions, meets_threshold=meets,
                passes=observed_pass and quality and all(meets.values()))


def evaluate(rows, *, scheduled=None, required_arms=None):
    """Scheduled replays must also detect loss of an entire pair or the optional D arm."""
    groups = group(rows)
    if required_arms is not None and set(groups) != set(required_arms):
        raise ValueError("comparison is missing a scheduled arm or has an extra arm")
    if scheduled is not None and groups["A"].keys() != set(scheduled):
        raise ValueError("comparison does not cover scheduled trials")
    arms = {name: summarize(name, groups[name]) for name in sorted(groups)}
    comparisons = {f"{candidate}_vs_{base}": compare(arms[base], arms[candidate])
                   for base in arms for candidate in arms if base < candidate}
    primary = "D_vs_A" if "D" in arms else "C_vs_A"
    baseline = arms["A"]["tokens"]
    for arm in arms.values():
        consumed = arm["tokens"]
        arm["coact"]["info_reduction_rate"] = (
            (baseline - consumed) / baseline if baseline and consumed is not None else None)
        wall = arm["wall_time_s"]
        arm["wall_time_ms"] = wall * 1000 if wall is not None else None
        for field, value in arm.items():
            if isinstance(value, Fraction):
                arm[field] = int(value) if value.denominator == 1 else float(value)
    complete = all(fully_scored(arm) for arm in arms.values())
    return dict(arms=arms, comparisons=comparisons, primary=primary, fully_scored=complete,
                minimum_reduction_pct=THRESHOLD_PCT,
                passes=complete and comparisons[primary]["passes"])


def self_test():
    def check(condition, message):
        if not condition:
            raise ValueError(f"self-test failed: {message}")

    rows = [dict(arm=arm, case_id="build", outcome="scored_pass", uncommitted=False,
                 rework_count=0, tokens=tokens, cost_micro_usd=tokens,
                 wall_time_s=tokens / 100 + wait, gpu_lock_wait_s=wait,
                 action_agreement=True, refetched=False)
            for arm, tokens, wait in zip("ABC", (100, 95, 90), (0, 2, 10))]
    result = evaluate(rows)
    viewer = result["arms"]["C"]
    check(result["passes"] and viewer["pure_execution_s"] == 0.9, "queue isolation")
    check(viewer["coact"] == dict(info_reduction_rate=0.1, action_agreement_rate=1,
                                  refetch_rate=0, total_consumption=90, completion_rate=1),
          "viewer metrics")
    for change in (dict(wall_time_s=10.901), dict(cost_micro_usd=91), dict(tokens=91),
                   dict(outcome="scored_fail")):
        check(not evaluate(rows[:2] + [dict(rows[2], **change)])["passes"], "gate")
    mixed = rows + [dict(row, trial_id=outcome, outcome=outcome)
                    for outcome in ("scored_fail", "inconclusive", "error") for row in rows]
    result = evaluate(mixed)
    viewer = result["arms"]["C"]
    check(not result["passes"] and viewer["independent_oracle_pass_rate"] == 0.25
          and all(viewer[key] == 1 for key in OUTCOMES), "fixed denominator")
    try:
        evaluate(rows[:2] + [dict(rows[2], gpu_lock_wait_s=11)])
    except ValueError:
        return
    raise ValueError("self-test accepted impossible lock wait")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("trials", nargs="?", help="JSON file or - for stdin")
    inputs.add_argument("--self-test", action="store_true", help="run synthetic controls")
    parser.add_argument("--arms", choices=("ABC", "ABCD"), help="require the declared arms")
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
            print(json.dumps({"self_test": "ok", "passes": True}))
            return 0
        raw = sys.stdin.buffer.read() if args.trials == "-" else Path(args.trials).read_bytes()
        report = evaluate(json.loads(raw, object_pairs_hook=unique_fields), required_arms=args.arms)
        report["input_sha256"] = hashlib.sha256(raw).hexdigest()
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    except (OSError, ValueError, OverflowError) as exc:
        parser.error(str(exc))
    return 0 if report["passes"] else 1


if __name__ == "__main__":
    sys.exit(main())
