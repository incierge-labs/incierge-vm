# SPDX-License-Identifier: Apache-2.0
"""The focused run must account for each hardware decision exactly once."""

import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("verify_handoff", ROOT / "scripts/verify_handoff.py")
handoff = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(handoff)


def report(names):
    rows = [f"test {name} ... ok" for name in names]
    rows.append(f"test result: ok. {len(names)} passed; 0 failed; 0 ignored; "
                "0 measured; 0 filtered out;")
    return "\n".join(rows)


class OracleResults(unittest.TestCase):
    def test_every_quarantine_case_is_required(self):
        folder = ROOT / "crates/ivm-oracle/src/quarantine"
        cases = []
        for filename, prefix in [("tests.rs", "tests"), ("paths.rs", "paths::tests")]:
            source = (folder / filename).read_text(encoding="utf-8")
            names = re.findall(r"^\s*#\[test\]\s+fn (\w+)\(", source, re.M)
            self.assertTrue(names)
            cases.extend(f"quarantine::{prefix}::{name}" for name in names)
        gate = (ROOT / "scripts/verify_gate.sh").read_text(encoding="utf-8")
        required = re.findall(r"^ivm-oracle ivm_oracle (quarantine::\S+)$", gate, re.M)
        self.assertCountEqual(required, cases)
        for missing in cases:
            with self.subTest(missing=missing), self.assertRaises(SystemExit):
                partial = report([name for name in cases if name != missing])
                handoff.check_results("ivm-oracle", "ivm_oracle", partial)

    def test_complete_and_partial_reports(self):
        for suite, minimum in [("decision", 11), ("os_agent", 8), ("trials", 21), ("transport", 1)]:
            source = (ROOT / f"crates/ivm-oracle/tests/{suite}.rs").read_text()
            names = re.findall(r"^#\[test\]\nfn (\w+)\(", source, re.M)
            self.assertGreaterEqual(len(names), minimum)
            handoff.check_results("ivm-oracle", suite, report(names))
            for name in names:
                with self.subTest(suite=suite, missing=name), self.assertRaises(SystemExit):
                    partial = report([n for n in names if n != name])
                    handoff.check_results("ivm-oracle", suite, partial)

    def test_binary_inventory_includes_additional_cases(self):
        listed = {"state_round_trip", "additional_case"}
        handoff.check_results("ivm-oracle", "transport", report(sorted(listed)), listed)
        with self.assertRaises(SystemExit):
            handoff.check_results("ivm-oracle", "transport", report(["state_round_trip"]), listed)

    def test_invalid_reports(self):
        source = (ROOT / "crates/ivm-oracle/tests/decision.rs").read_text()
        names = re.findall(r"^#\[test\]\nfn (\w+)\(", source, re.M)
        complete = report(names)
        for invalid in [
            report([]),
            report(names + names[:1]),
            complete.replace("... ok", "... FAILED", 1),
            complete.replace("0 ignored", "1 ignored"),
            complete + "\n" + complete,
        ]:
            with self.assertRaises(SystemExit):
                handoff.check_results("ivm-oracle", "decision", invalid)


if __name__ == "__main__":
    unittest.main()
