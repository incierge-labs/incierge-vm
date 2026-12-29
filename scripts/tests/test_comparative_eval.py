#!/usr/bin/env python3
"""Controls for the repair, failure denominators and signed three-arm run."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_comparative_eval as bench


class Comparison(unittest.TestCase):
    def test_host_repair_and_independent_rejection(self):
        initial, wanted = bench.fixture()
        failed, fixed, drift = ({"steps": []} for _ in range(3))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bench.attempt(root, initial, wanted, None, None, 1, failed)
            self.assertEqual(set(failed["failure"]), set(bench.EDITS))
            self.assertFalse(failed["goal"])
            bench.attempt(root, initial, wanted, None, None, 2, fixed)
            self.assertTrue(fixed["goal"] and fixed["accepted"])
            changed = dict(initial)
            changed[bench.TEST] = b"print('ok')"
            bench.attempt(root, changed, wanted, None, None, 3, drift)
            self.assertTrue(drift["goal"])
            self.assertFalse(drift["accepted"])
            self.assertEqual(drift["external_acceptance"]["exit_codes"][bench.TEST], 1)
            with self.assertRaisesRegex(ValueError, "file set mismatch"):
                bench.external_acceptance(root, {}, wanted)

    def test_incomplete_and_repeated_failures(self):
        first = dict(failure=["file"], accepted=False, at_ms=3, candidate={})
        for attempts in [[], [first], [first, {"steps": []}]]:
            m = bench.metrics(attempts, 1.0)
            self.assertIsNone(m["time_to_verified_done_ms"])
            self.assertIsNone(m["failure_recovery_time_ms"])
            self.assertIsNone(m["same_failure_recurrence_rate"])
            self.assertEqual(m["independent_acceptance_pass_rate"], 0)
        m = bench.metrics([first, first], 1.0)
        self.assertEqual(m["same_failure_recurrence_rate"], 1)
        self.assertEqual(m["rework_count"], 1)
        m = bench.metrics([first, dict(accepted=True, at_ms=9, candidate={})], 1.0)
        self.assertEqual(m["failure_recovery_time_ms"], 6)
        self.assertEqual(m["same_failure_recurrence_rate"], 0)
        self.assertIsNone(m["handoff_burden"])

    def test_changed_inputs_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(bench.CHECK)
            pinned = {"artifact": bench.fingerprint(path)}
            bench.verify_substrate(pinned, {"artifact": bench.fingerprint(path)})
            path.write_bytes(bench.CHECK + b" ")
            with self.assertRaisesRegex(ValueError, "inputs changed"):
                bench.verify_substrate(pinned, {"artifact": bench.fingerprint(path)})

    def test_all_arms_on_hardware(self):
        import os
        import subprocess
        root = bench.ROOT
        (root / "target").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root / "target") as temp:
            directory = Path(temp)
            # Keep the signed pair stable across other Cargo invocations.
            binary = directory / "ivm"
            if not all((root / "target/debug" / name).exists() for name in ("ivm", "ivm-court")):
                subprocess.run(["cargo", "build", "-p", "ivm-server", "--bins"], cwd=root,
                               env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target")), check=True)
            for name in ("ivm", "ivm-court"):
                shutil.copy2(root / "target/debug" / name, directory / name)
                subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements",
                                root / "entitlements.plist", directory / name], check=True)
            output = root / "target/comparative-gate.json"
            subprocess.run([sys.executable, "-B", root / "scripts/run_comparative_eval.py",
                            "--ivm", binary, "--output", output], cwd=root, check=True)
            results = json.loads(output.read_bytes())
        self.assertEqual([r["arm"] for r in results["trials"]], list(bench.ARMS))
        self.assertEqual([r["execution_locus"] for r in results["trials"]],
                         ["macos_host_native", "inside_ivm_linux_guest", "inside_ivm_linux_guest"])
        for trial in results["trials"]:
            self.assertTrue(trial["substrate_verified"])
            bad, good = trial["attempts"]
            self.assertEqual(bad["candidate"], results["input_sha256"])
            self.assertFalse(bad["accepted"])
            self.assertEqual(good["candidate"], results["contract_sha256"])
            self.assertTrue(good["accepted"])
            self.assertEqual(bad["external_acceptance"], {
                "execution_locus": "macos_host_native",
                "exit_codes": {bench.PROBE: 1, bench.DOC: 1, bench.TEST: 0}})
            self.assertEqual(good["external_acceptance"], {
                "execution_locus": "macos_host_native",
                "exit_codes": {bench.PROBE: 0, bench.DOC: 0, bench.TEST: 0}})
            self.assertEqual(len(trial["metrics"]), 9)
            if trial["arm"] in bench.MODES:
                self.assertEqual(bad["verification"]["verdict"], "fail")
                self.assertEqual(good["verification"]["verdict"], "pass")
                self.assertEqual(len(good["reuse"]["selected"]),
                                 int(trial["arm"] == "ivm_experience_reuse"))


if __name__ == "__main__":
    unittest.main()
