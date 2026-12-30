#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Contract 4. Exercise the standalone viewer and a hardware rollback end to end."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import evidence  # noqa: E402

EXT = ROOT / "extensions/ivm-viewer"
CORE = "b930993d239a4cc492d6a1eeb2afe0732f0e7e2e3126ed5a0f68517042324cfb"


class ViewerContract(unittest.TestCase):
    def test_extension(self):
        self.assertEqual(evidence.digest(), CORE)
        self.addCleanup(lambda: self.assertEqual(evidence.digest(), CORE))
        with tempfile.TemporaryDirectory(prefix="ivm-viewer-", dir="/tmp") as tmp:
            root = Path(tmp).resolve()
            build = Path(os.environ.get("CARGO_TARGET_DIR", root / "build")).resolve()
            subprocess.run(["cargo", "test", "--locked", "--target-dir", build],
                           cwd=EXT, check=True)
            binary = build / "debug/ivm-viewer"
            self.assertTrue(binary.is_file())
            if sys.platform == "darwin" and platform.machine() == "arm64":
                self.hardware_session(root, binary)
            else:
                print("Hardware demo requires Apple Silicon. Portable viewer tests ran.")

    def hardware_session(self, root, binary):
        out = root / "demo"
        demo = subprocess.run(
            [sys.executable, "-B", ROOT / "scripts/demo_rollback_survives.py", "--out-dir", out],
            cwd=ROOT, env=dict(os.environ, IVM_VIEWER_BIN=str(binary)),
            check=True, stdout=subprocess.PIPE, text=True)
        self.assertIn("0 residual bad edits", demo.stdout)
        ledger = out / "ledger"

        def cli(op, *args, code=0):
            r = subprocess.run([binary, op, ledger, *args], capture_output=True, timeout=30)
            self.assertEqual(r.returncode, code, r.stderr)
            return r.stdout

        status = json.loads(cli("verify", "--json"))
        self.assertTrue(status["ok"])
        self.assertGreater(status["anchors_checked"], 0)
        self.assertEqual(status["charged_micro_usd"], 16)
        self.assertEqual(json.loads(cli("changes", str(status["head"])))["changes"], [])
        failure, = json.loads(cli("why", "boundary", "--json"))["failures"]
        self.assertEqual(failure["verdict"], "fail")
        self.assertEqual(failure["court"], "fail")
        self.assertEqual(failure["basis"], "observed")
        self.assertIn("admit(10)", failure["cause"])
        self.assertEqual(json.loads(cli("why", str(failure["seq"])))["failures"], [failure])
        cut = cli("why", "boundary", "--budget", "400", "--json")
        self.assertLessEqual(len(cut), 400)
        self.assertTrue(json.loads(cut)["truncated"])
        self.assertEqual(json.loads(cut)["failures"][0].keys(), failure.keys())
        for role in ("source", "diff"):
            ref = failure[role]
            data = cli("blob", str(ref["seq"]), role, "--full")
            self.assertIn(b"seats <= 10", data)
            self.assertEqual(hashlib.sha256(data).hexdigest(), ref["sha256"])
            self.assertEqual(data, cli("blob", ref["sha256"], "--full"))
        graph = json.loads(cli("graph", "boundary", "--json"))
        self.assertEqual(graph["handoffs"][0]["to"], "repairer")
        events = {op for node in graph["nodes"] for _, op in node["events"]}
        self.assertTrue({"vm.fork", "vm.snapshot", "vm.rollback", "task.complete"} <= events)
        candidates = json.loads(cli("reuse", "--for", "same-question", "--full", "--json"))
        valid, = candidates["valid"]
        rejected, = candidates["rejected"]
        self.assertEqual(valid["verdict"], "fail")
        self.assertTrue(valid["selected"] and valid["authority_match"])
        self.assertEqual(rejected["inputs"], "match")
        self.assertEqual(rejected["delta"]["worker"], ["repairer", "builder"])
        self.assertFalse(rejected["authority_match"])
        page = root / "inspection.html"
        cli("snapshot-html", "--out", page)
        html = page.read_text()
        for phrase in ("connect-src 'none'", "From builder to repairer", "Committed",
                       "rewound", "seats &lt;= 10", "seats &lt; 10"):
            self.assertIn(phrase, html)
        self.assertTrue((out / "rollback_demo.html").is_file())
        cli("snapshot-html", "--out", ledger, code=1)
        self.assertEqual(json.loads(cli("verify", "--json")), status)

        # Deliberately damage a referenced file in this disposable session only.
        digest = failure["source"]["sha256"]
        blob = out / "ledger.control/cas/blobs" / digest
        canary = b"unexpected body must never be served"
        blob.write_bytes(canary)
        broken = json.loads(cli("verify", "--json", code=1))
        self.assertFalse(broken["ok"])
        self.assertGreater(broken["references"]["corrupted"], 0)
        self.assertTrue(broken["spine"]["intact"])
        self.assertEqual(cli("blob", digest, "--full", code=1), b"")
        self.assertIn(b"corrupted", cli("why", "boundary", "--json"))
        self.assertEqual(json.loads(cli("reuse"))["valid"], [])
        damaged = root / "damaged.html"
        cli("snapshot-html", "--out", damaged)
        self.assertNotIn(canary, damaged.read_bytes())
        self.assertIn("references unreliable", damaged.read_text())


if __name__ == "__main__":
    unittest.main()
