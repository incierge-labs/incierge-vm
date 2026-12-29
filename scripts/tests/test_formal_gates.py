#!/usr/bin/env python3
"""Non-vacuity, signed cold replay and independent projection controls."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_formal_tier1 import PROOFS, check_kani, check_proofs
import verify_tla_trace as trace


class KaniDiscovery(unittest.TestCase):
    def test_workspace_matches_required_harnesses_and_cover_counts(self):
        check_proofs(trace.ROOT, PROOFS)

    def test_unlisted_duplicate_missing_and_changed_harnesses_are_rejected(self):
        expected = (("example", "listed", 1),)
        source = """
            // #[kani::proof] fn example() {}
            #[kani::proof] #[kani::unwind(8)]
            fn listed() {
                /* /* nested */ kani::cover!(false); } */
                if true { kani::cover!(true, r#"} kani::cover!(false)"#); }
            }
            fn other() { kani::cover!(false); }
        """
        with tempfile.TemporaryDirectory(dir=trace.ROOT) as work:
            root = Path(work)
            crate = root / "crates/group/member"
            file = crate / "src/nested/proofs.rs"
            file.parent.mkdir(parents=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "example"\n')
            file.write_text(source)
            check_proofs(root, expected)
            with self.assertRaisesRegex(ValueError, "inventory mismatch"):
                check_proofs(root, (("member", "listed", 1),))
            for change, modified in {
                "unlisted": source + "#[kani::proof] fn extra() { kani::cover!(true); }",
                "duplicate": source + source,
                "missing": "",
                "fewer covers": source.replace("kani::cover!(true,", "assert!(true,"),
                "more covers": source.replace("if true", "kani::cover!(true); if true"),
                "invalid signature": source.replace("fn listed()", "fn listed(x: u8)"),
            }.items():
                file.write_text(modified)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    check_proofs(root, expected)


class FormalGates(unittest.TestCase):
    def test_all_witnesses_required_for_every_proof(self):
        success = "VERIFICATION:- SUCCESSFUL\n"
        covers = "** 2 of 2 cover properties satisfied\n"
        self.assertEqual(check_kani(success + covers, 2), 2)
        for bad in (success, covers, success + covers + covers, success + covers + success,
                    "VERIFICATION:- FAILED\n" + covers, success + covers.replace("2", "0"),
                    success + covers.replace("2", "1", 1), success + covers.replace("2", "3", 1),
                    success + covers.replace("satisfied", "unsatisfied")):
            with self.subTest(output=bad), self.assertRaises(ValueError):
                check_kani(bad)
        with self.assertRaises(ValueError):
            check_kani(success + covers, 3)

    def test_mutations_remove_three_distinct_guards(self):
        source = trace.MODEL.with_suffix(".tla").read_text()
        models = dict(trace.models(source))
        self.assertEqual(set(models), {None, trace.EPOCH, trace.CAS, trace.DONE})
        self.assertEqual(len(set(models.values())), 4)
        with self.assertRaises(ValueError):
            list(trace.models(models[trace.DONE]))

    def test_committed_task_needs_same_pass_and_current_branch(self):
        projection = trace.Projection()
        projection.holders[("t", 2)] = "recipient"
        projection.executions["b"] = {
            "task": "t", "epoch": 2, "agent": "recipient", "branch": {"authority": "root"}}
        projection.tasks["t"] = {"epoch": 2, "accepted": {"execution": "b", "artifact": "a"}}
        atom = {"verification": {"verdict": "pass"}, "state": {"delta_digest": "a"},
                "execution": {"epoch": 2, "branch_id": "b", "agent_id": "recipient"}}
        projection.atoms["id"] = ("t", atom)
        receipt = {"branch": "b", "epoch": 2, "artifact": "a", "experience_id": "id"}
        projection.done("t", receipt)
        for change in (lambda p: p.atoms.clear(),
                       lambda p: p.atoms["id"][1]["verification"].update(verdict="fail"),
                       lambda p: p.executions["b"]["branch"].update(authority="hypothesis"),
                       lambda p: p.holders.update({("t", 2): "sender"}),
                       lambda p: p.tasks["t"].update(epoch=3)):
            modified = copy.deepcopy(projection)
            change(modified)
            with self.assertRaises(ValueError):
                modified.done("t", receipt)

    def test_only_tombstones_discharge_nonpermanent_references(self):
        p = trace.Projection()
        name = trace.digest(b"body")
        row = {"epoch": 1, "task": "t", "event": "task.register",
               "blobs": {"prompt": {"sha256": name, "size_bytes": 4}}}
        p.tasks["t"] = {"epoch": 1, "state": "canceled", "accepted": None}
        p.flight(row, 1)
        prune = {"seq": 2, "at_unix_ms": 10, "puts": [{"stream": "flight_pruning",
                 "key": f"{2:020}", "body": {"sequence": 2, "digests": [name]}}]}
        pinned = copy.deepcopy(p)
        pinned.permanent.add(name)
        with self.assertRaisesRegex(ValueError, trace.CAS):
            pinned.apply(prune)
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            with self.assertRaisesRegex(ValueError, trace.CAS):
                p.check_blobs(directory)
            p.apply(prune)
            p.check_blobs(directory)
            p.flight(row, 3)
            with self.assertRaisesRegex(ValueError, trace.CAS):
                p.check_blobs(directory)
            (directory / name).write_bytes(b"body")
            p.check_blobs(directory)

    def test_only_an_aborted_implicit_creation_releases_its_task(self):
        task = dict(id="t", epoch=1, state="running", agent="worker",
                    owns_grant=False, accepted=None, executions=[])
        vm = dict(state="creating", execution=None, task="t")
        p = trace.Projection()
        p.apply(dict(seq=1, at_unix_ms=1, puts=[
            dict(stream="task", key="t", body=task),
            dict(stream="vm", key="v", body=vm)]))
        failure = dict(sequence=2, task="t", epoch=1, event="vm.create",
                       state="failed", execution=None, blobs={})
        release = dict(seq=2, at_unix_ms=2, puts=[
            dict(stream="vm", key="v", body=None),
            dict(stream="flight", key=f"{2:020}/{1:020}", body=failure),
            dict(stream="task_finalized_ms", key="t", body=2),
            dict(stream="task", key="t", body=None)])
        for change in (lambda state, puts: state.tasks["t"].update(owns_grant=True),
                       lambda state, puts: state.tasks["t"].update(state="done"),
                       lambda state, puts: state.tasks["t"].update(executions=["b"]),
                       lambda state, puts: puts[0].update(key="other"),
                       lambda state, puts: puts[1]["body"].update(state="live"),
                       lambda state, puts: puts.pop(2)):
            modified, record = copy.deepcopy((p, release))
            change(modified, record["puts"])
            with self.assertRaisesRegex(ValueError, trace.TWO_LOG):
                modified.apply(record)
        p.apply(release)
        self.assertNotIn("t", p.tasks)
        self.assertNotIn(("t", 1), p.holders)
        self.assertNotIn(("task", "t"), p.rows)
        self.assertIn(("task_finalized_ms", "t"), p.rows)
        self.assertIn(("flight", release["puts"][1]["key"]), p.rows)

    def test_late_exec_is_evidence_only_for_its_own_execution(self):
        task = dict(id="t", epoch=1, state="running", agent="worker", accepted=None)
        identity = dict(epoch=1, agent="worker", task="t", branch=dict(vm="v", execution="b"))
        flight = dict(event="vm.exec", task="t", vm="v", execution="b", epoch=1, blobs={})
        for state in ("canceled", "queued", "held"):
            p = trace.Projection()
            p.apply(dict(seq=1, at_unix_ms=1, puts=[
                dict(stream="task", key="t", body=task),
                dict(stream="execution", key="b", body=dict(identity=identity))]))
            p.flight(flight, 1)
            advanced = dict(task, state=state, epoch=2, agent=None)
            p.apply(dict(seq=2, at_unix_ms=2, puts=[dict(stream="task", key="t", body=advanced)]))
            p.flight(flight, 3)
            forged = dict(identity, branch=dict(vm="v", execution="backdated"))
            with self.assertRaisesRegex(ValueError, trace.EPOCH):
                copy.deepcopy(p).apply(dict(seq=3, at_unix_ms=3, puts=[
                    dict(stream="execution", key="backdated", body=dict(identity=forged))]))
            for change in (dict(epoch=2), dict(epoch=0), dict(execution="other"), dict(vm="other"),
                           dict(task="other"), dict(event="vm.submit"), dict(event="task.verify"),
                           dict(event="task.complete"), dict(artifact="a"), dict(verdict="pass")):
                with self.subTest(state=state, change=change), self.assertRaisesRegex(ValueError, trace.EPOCH):
                    p.flight(dict(flight, **change), 3)
            p.holders[("t", 1)] = "other"
            with self.assertRaisesRegex(ValueError, trace.EPOCH):
                p.flight(flight, 3)

    def test_real_spine_transactions_and_torn_or_changed_record(self):
        root = trace.ROOT
        binary = root / "target/debug/ivm"
        if not binary.exists():
            subprocess.run(["cargo", "build", "-p", "ivm-server", "--bin", "ivm"],
                           cwd=root, env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target")),
                           check=True)
        with tempfile.TemporaryDirectory(dir=root / "target") as work:
            work = Path(work)
            ivm = work / "ivm"
            shutil.copy2(binary, ivm)
            subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements",
                            root / "entitlements.plist", ivm], check=True)
            ledger, socket = work / "ledger", work / "socket"
            subprocess.run([ivm, "ledger-init", ledger], check=True, stdout=subprocess.PIPE)
            grant = dict(jti="root", parent_jti=None, tool_scopes=["build"], reversibility="reversible",
                         exp_unix=4102444800, cost_cap_micro_usd=10)
            subprocess.run([ivm, "grant", ledger, json.dumps(grant)], check=True, stdout=subprocess.PIPE)
            daemon = subprocess.Popen([ivm, "serve", socket, work / "state", ledger])
            try:
                deadline = time.monotonic() + 15
                while not socket.exists() and daemon.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(socket.exists())
                # Trigger the real release_task path after the implicit VM reservation.
                request = dict(id="aborted", vcpus=1, memory_bytes=64 << 20, grant_jti="root",
                               source=str(work / "missing-workspace"))
                result = subprocess.run([ivm, "call", socket, "vm.create", json.dumps(request)],
                                        capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                subprocess.run([ivm, "kill", socket, "trace test"], check=True, stdout=subprocess.PIPE)
            finally:
                daemon.terminate()
                daemon.wait(timeout=10)
            cold = work / "ledger.control/spine/cold"
            segment = cold / "000001.jsonl"
            raw = segment.read_bytes()
            self.assertTrue(any(put["stream"] == "task" and put["body"] is None
                                for line in raw.splitlines() for put in json.loads(line)["record"]["puts"]))
            result = trace.check_trace(cold)
            self.assertTrue(result["external_stores_and_signatures_checked"])
            self.assertGreater(result["transactions"], 1)
            lines = raw.splitlines(keepends=True)
            final = json.loads(lines[-1])
            sig = final["sig"].encode()
            changed = sig[:-1] + (b"a" if sig[-1:] != b"a" else b"b")
            for altered in (raw[:-1], raw.replace(sig, changed), b"".join(lines[:-1]),
                            raw.replace(b'"seq":0', b'"seq":8', 1)):
                self.assertNotEqual(altered, raw)
                segment.write_bytes(altered)
                with self.assertRaises(ValueError):
                    trace.check_trace(segment)
            segment.write_bytes(raw)
            self.assertEqual(trace.check_trace(segment), result)


if __name__ == "__main__":
    unittest.main()
