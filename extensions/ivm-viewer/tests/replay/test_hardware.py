# SPDX-License-Identifier: Apache-2.0
"""Real signed Spine, two sibling VMs and an independently damaged signature."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "scripts"))
import demo_rollback_survives as demo  # noqa: E402


@unittest.skipUnless(sys.platform == "darwin" and platform.machine() == "arm64",
                     "requires Apple Silicon and Hypervisor.framework")
class HardwareReplay(unittest.TestCase):
    def test_signed_history_and_live_checkpoint(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="ivm-replay-") as tmp:
            work = Path(tmp).resolve()
            ivm, kernel, viewer = demo.binaries(work)
            socket, ledger, source = work / "s", work / "ledger", work / "source"
            source.mkdir()
            (source / demo.FILE).write_bytes(demo.BASE)
            demo.invoke(ivm, "ledger-init", ledger)
            grant = dict(demo.GRANT, jti="root", parent_jti=None, cost_cap_micro_usd=100)
            demo.invoke(ivm, "grant", ledger, json.dumps(grant))
            daemon = subprocess.Popen(
                [ivm, "serve-vmm", socket, work / "state", ledger, kernel],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                env=dict(demo.CLEAN, IVM_SUCCESSOR="1"))
            try:
                deadline = time.monotonic() + 60
                while not socket.exists():
                    self.assertIsNone(daemon.poll())
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                worker = demo.Worker(ivm, socket, "builder")
                env = dict(worker.env, PATH=str(work) + os.pathsep + worker.env["PATH"])
                task = dict(id=demo.TASK, objective="Compare two branches",
                            constraints={"max_attempts": 3},
                            grant=dict(demo.GRANT, parent_jti="root", cost_cap_micro_usd=50))
                worker.grant = worker.call("task.register", task, "fork")["grant_jti"]
                worker.call("task.claim", {"task": demo.TASK}, "fork")
                worker.call("vm.create", dict(id="main", source=str(source), vcpus=1,
                            memory_bytes=1 << 20, task=demo.TASK, grant_jti=worker.grant))
                base = worker.call("vm.snapshot", {"vm": "main"})
                for child in ("left", "right"):
                    worker.call("vm.fork", dict(parent="main", child=child, snapshot=base,
                                                grant_jti=worker.grant))
                worker.run("left", "write", demo.FILE, demo.BAD.decode())
                flags = ["--socket", socket]
                data = demo.invoke(viewer, "replay-json", ledger, *flags, env=env)
                saved, = [r for r in data["timeline"] if r["event"] == "vm.snapshot"]
                self.assertEqual(saved["position"], "restorable_checkpoint")
                self.assertEqual(saved["checkpoint"]["snapshot_id"], base)
                self.assertEqual(len(data["sibling_branches"][0]["executions"]), 2)
                public = subprocess.check_output(
                    [viewer, "replay-html", ledger, *flags, "--public-mask"], env=env)
                self.assertNotIn(b"snapshot_id", public)
                self.assertNotIn(base.encode(), public)
                embedded = public.split(b'id="replay">', 1)[1].split(b"</script>", 1)[0]
                masked = json.loads(embedded)["timeline"]
                checkpoint, = [r for r in masked if r["event"] == "vm.snapshot"]
                self.assertEqual(checkpoint["position"], "restorable_checkpoint")
                self.assertEqual(checkpoint["checkpoint"]["label"], "ID withheld")
                self.assertEqual(worker.call("vm.diff", {"vm": "main", "base": base}), [])
                self.assertTrue(worker.call("vm.diff", {"vm": "left", "base": base}))
                worker.call("vm.rollback", dict(vm="main", to=base))
                for vm in ("left", "right", "main"):
                    worker.call("vm.destroy", {"vm": vm})
            finally:
                daemon.stdin.close()
                try:
                    daemon.wait(30)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()
            self.assertEqual(daemon.returncode, 0)
            for op in ("replay-json", "replay-html"):
                cmd = [viewer, op, ledger, "--public-mask"]
                original = subprocess.check_output(cmd, env=env)
                self.assertEqual(original, subprocess.check_output(cmd, env=env))
                self.assertIn(b"Reconstructed from signed flight ledger", original)
            # Change one referenced body without changing its length or the ledger.
            evidence = next(item for row in data["timeline"] for item in row["evidence"]
                            if item["bytes"] > 0)
            blob = work / "ledger.control/cas/blobs" / evidence["sha256"]
            original = blob.read_bytes()
            try:
                blob.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                for op in ("replay-json", "replay-html"):
                    bad = subprocess.run([viewer, op, ledger, "--public-mask"],
                                         env=env, capture_output=True)
                    self.assertNotEqual(bad.returncode, 0)
                    self.assertEqual(bad.stdout, b"")
            finally:
                blob.write_bytes(original)
            demo.invoke(viewer, "replay-json", ledger, env=env)
            # Preserve all record bytes and hashes. Only the signature field changes.
            segment = sorted((work / "ledger.control/spine/cold").glob("*.jsonl"))[-1]
            before = segment.read_bytes()
            marker = b'"sig":"'
            pos = before.rindex(marker) + len(marker)
            changed = bytearray(before)
            changed[pos] = ord("1") if before[pos] == ord("0") else ord("0")
            segment.write_bytes(changed)
            self.assertTrue(demo.invoke(viewer, "verify", ledger, "--json", env=env)["ok"])
            for op in ("replay-json", "replay-html"):
                bad = subprocess.run([viewer, op, ledger], env=env, capture_output=True)
                self.assertNotEqual(bad.returncode, 0)
                self.assertEqual(bad.stdout, b"")


if __name__ == "__main__":
    unittest.main()
