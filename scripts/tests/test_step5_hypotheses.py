#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage 2 Step 5 controls for the Viewer experiment."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import eval_h03_coact_viewer as h03  # noqa: E402


class CoactTests(unittest.TestCase):
    def setUp(self):
        self.cases = h03.schedule(40, 11)
        self.rows = {(case.task, arm): dict(initial=size, extra=0, agreement=True, passed=True)
                     for case in self.cases for arm, size in zip("ABC", (100, 85, 70))}
        self.viewer = self.rows[self.cases[0].task, "C"]

    def evaluate(self):
        return h03.evaluate(self.cases, self.rows, h03.MIN_RECORDS)

    def test_refetch_cost_can_reverse_the_result(self):
        count = len(self.cases)
        self.viewer["extra"] = 10 * count
        report = self.evaluate()
        self.assertTrue(report["passes"])
        metrics = report["arms"]["C"]["coact"]
        self.assertEqual(metrics["total_consumption"], 80 * count)
        self.assertAlmostEqual(metrics["info_reduction_rate"], .2)
        self.assertEqual(metrics["refetch_rate"], 1 / count)
        self.assertEqual(metrics["action_agreement_rate"], 1)
        self.assertEqual(metrics["completion_rate"], 1)
        self.viewer["extra"] = 30 * count
        self.assertFalse(self.evaluate()["passes"])

    def test_regression_or_small_corpus_cannot_pass(self):
        self.assertFalse(h03.evaluate(self.cases, self.rows, 99999)["passes"])
        self.viewer["agreement"] = False
        self.assertFalse(self.evaluate()["passes"])
        self.viewer.update(agreement=True, passed=False)
        report = self.evaluate()
        self.assertFalse(report["passes"])
        self.assertEqual(report["arms"]["C"]["scored"], len(self.cases))
        self.assertEqual(report["arms"]["C"]["coact"]["completion_rate"],
                         (len(self.cases) - 1) / len(self.cases))

    def test_unscored_and_absent_rows_preserve_denominator(self):
        self.viewer["passed"] = None
        del self.rows[self.cases[1].task, "C"]
        del self.rows[self.cases[2].task, "C"]["extra"]
        report = self.evaluate()
        self.assertFalse(report["passes"])
        c = report["arms"]["C"]
        self.assertEqual(c["inconclusive"], 1)
        self.assertEqual(c["unmeasurable"], 2)
        self.assertEqual(c["scored"] + c["inconclusive"] + c["unmeasurable"], len(self.cases))
        self.assertTrue(all(value is None for value in c["coact"].values()))

    def test_incomplete_summary_blocks_conclusion(self):
        self.rows[self.cases[0].task, "B"]["passed"] = None
        self.assertFalse(self.evaluate()["passes"])

    def test_real_readers_and_independent_diagnosis(self):
        h03.build()
        tiny = h03.run(240, 19)
        self.assertTrue(tiny["fully_scored"], tiny)
        self.assertGreater(tiny["experience_observations"], tiny["records"])
        self.assertGreater(tiny["arms"]["C"]["refetch_tokens"], 0)
        self.assertLess(tiny["arms"]["C"]["coact"]["total_consumption"],
                        tiny["arms"]["A"]["coact"]["total_consumption"])
        self.assertEqual(h03.schedule(40, 11), self.cases)
        self.assertNotEqual(h03.schedule(40, 12), self.cases)
        with tempfile.TemporaryDirectory(dir=h03.TARGET) as tmp:
            root = Path(tmp)
            h03.write_shard(root, self.cases)
            case = self.cases[0]
            view = json.loads(subprocess.check_output(
                [h03.TARGET / "release/ivm-viewer", "unified", root / "ledger", case.task]))
            cas = root / "ledger.control/cas/blobs"
            self.assertTrue(h03.observe(case, "C", view, cas)["passed"])
            failure = view["why"][0]
            failure["cause"] = "error: rule=R9999"
            row = h03.observe(case, "C", view, cas)
            self.assertTrue(row["agreement"])
            self.assertFalse(row["passed"])
            failure["cause"] = "error: omitted detail"
            (cas / failure["verifier"]["sha256"]).unlink()
            self.assertIsNone(h03.observe(case, "C", view, cas))


if __name__ == "__main__":
    unittest.main()
