# SPDX-License-Identifier: Apache-2.0
"""Schedule, recurrence and non-vacuity controls for the paired replays."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import eval_h02_negative_constraints as h02
import eval_three_arm_efficiency as efficiency
import replay_historical_branches as replay
from step5_trials import CASES, choose, sha


class NegativeConstraints(unittest.TestCase):
    def setUp(self):
        self.rows = []
        for case, trial, arm, proposals in h02.schedule(502):
            blocked = {sha(case.rejected.encode())} if arm == "on" else set()
            selected = choose(proposals, blocked)
            retries = [dict(artifact=sha(case.repair.encode()), verdict="pass")]
            if selected == case.rejected:
                retries.insert(0, dict(artifact=sha(selected.encode()), verdict="fail"))
            checks = dict(court_policy_sha256=case.binding["policy_sha256"],
                          upgraded_policy_sha256=sha(b"next"), verified_retries=len(retries), false_blocks=0,
                          reference_only=True, recalled_refused=True,
                          stale_adoptions=dict.fromkeys(h02.DRIFT, 0))
            self.rows.append(dict(arm=arm, case_id=case.name, trial_id=trial,
                                  initial=dict(artifact=sha(case.rejected.encode()), verdict="fail"),
                                  proposals=[sha(p.encode()) for p in proposals], blocked=len(blocked),
                                  epoch=2, retries=retries, outcome="scored_pass", uncommitted=False,
                                  checks=checks))

    def test_complete_pairs_and_missing_observations(self):
        report = h02.evaluate(self.rows, 502)
        self.assertTrue(report["passes"])
        self.assertEqual(report["arms"]["off"]["recurrence_rate"], .5)
        self.assertEqual(report["arms"]["on"]["recurrence_rate"], 0)
        missing = h02.evaluate(self.rows[2:], 502)
        self.assertFalse(missing["passes"])
        for arm in missing["arms"].values():
            self.assertIsNone(arm["recurrence_rate"])
            self.assertEqual(arm["unmeasurable"], 1)
        with self.assertRaises(ValueError):
            h02.evaluate(self.rows + self.rows[:1], 502)

    def test_bad_telemetry_never_counts_as_success(self):
        on = [r for r in self.rows if r["arm"] == "on"]
        on[0]["checks"]["false_blocks"] = -1
        on[1]["checks"]["false_blocks"] = 1
        self.assertFalse(h02.evaluate(self.rows, 502)["passes"])
        for r in on:
            r["checks"]["false_blocks"] = 0
        on[0]["error"] = "missing"
        self.assertFalse(h02.evaluate(self.rows, 502)["passes"])
        del on[0]["error"]
        on[0]["retries"][0]["artifact"] = on[0]["initial"]["artifact"]
        self.assertFalse(h02.evaluate(self.rows, 502)["passes"])
        on[0]["retries"][0]["verdict"] = "fail"
        on[0].update(outcome="scored_fail", uncommitted=True)
        failed = h02.evaluate(self.rows, 502)
        self.assertTrue(failed["fully_scored"])
        self.assertEqual(failed["arms"]["on"]["recurrences"], 1)
        self.assertFalse(failed["passes"])

    def test_recurrence_policy_drift_and_false_blocks(self):
        row = next(r for r in self.rows if r["arm"] == "on")
        for changes in (dict(false_blocks=1), dict(recalled_refused=False), dict(reference_only=False),
                        dict(court_policy_sha256="0" * 64), dict(verified_retries=0),
                        *(dict(stale_adoptions=dict.fromkeys(h02.DRIFT, 0) | {key: 1})
                          for key in h02.DRIFT)):
            with self.subTest(changes=changes):
                original = row["checks"]
                row["checks"] = dict(original, **changes)
                self.assertFalse(h02.evaluate(self.rows, 502)["passes"])
                row["checks"] = original
        row["retries"].insert(0, dict(artifact=sha(CASES[0].rejected.encode()), verdict="fail"))
        row["checks"]["verified_retries"] = 2
        self.assertFalse(h02.evaluate(self.rows, 502)["passes"])


class MatchedReplay(unittest.TestCase):
    def setUp(self):
        self.keys = [("case", "1"), ("case", "2")]
        self.rows = [dict(arm=arm, case_id=case, trial_id=trial, outcome="scored_pass",
                          tokens=n, wall_time_ms=n, cost_micro_usd=n, uncommitted=False,
                          rework_count=1, binding_sha256=sha(trial.encode()))
                     for case, trial in self.keys for arm, n in zip("ABCD", (100, 95, 90, 90))]

    def test_both_primaries_and_each_resource(self):
        result = replay.compare(self.rows, self.keys)
        for arms in result:
            self.assertTrue(result[arms]["passes"])
            self.assertEqual(result[arms]["primary"], arms[-1] + "_vs_A")
            for change in (dict(tokens=91), dict(wall_time_ms=91), dict(cost_micro_usd=91),
                           dict(rework_count=2), dict(uncommitted=True), dict(outcome="scored_fail")):
                rows = [dict(row, **change) if row["arm"] == arms[-1] else row for row in self.rows]
                self.assertFalse(replay.compare(rows, self.keys)[arms]["passes"])
        for change in (dict(tokens=0), dict(wall_time_ms=0), dict(cost_micro_usd=0),
                       dict(outcome="scored_fail")):
            self.assertFalse(efficiency.evaluate([dict(r, **change) for r in self.rows])["passes"])

    def test_one_bad_row_in_any_arm_blocks_the_gate(self):
        for i in range(4):
            for status in ("inconclusive", "unmeasurable", "error"):
                rows = self.rows.copy()
                rows[i] = dict(rows[i], outcome=status)
                result = replay.compare(rows, self.keys)
                self.assertFalse(result["ABCD"]["passes"])
                if i != 3:
                    self.assertFalse(result["ABC"]["passes"])
            with self.assertRaises(ValueError):
                replay.compare(self.rows[:i] + self.rows[i+1:], self.keys)
        for rows in (self.rows[4:], [r for r in self.rows if r["arm"] != "D"],
                     [dict(self.rows[0], binding_sha256=sha(b"changed")), *self.rows[1:]]):
            with self.assertRaises(ValueError):
                replay.compare(rows, self.keys)

    def test_host_worktree_rejects_then_repairs(self):
        for case in CASES:
            with tempfile.TemporaryDirectory() as tmp:
                run = replay.run_host(Path(tmp), case, [case.rejected, case.repair])
                self.assertEqual([r["verdict"] for r in run["retries"]], ["fail", "pass"])
                self.assertFalse(run["uncommitted"])
                self.assertEqual((Path(tmp) / "trial/rule").read_bytes(), replay.BASE)
