#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run both independent workspaces and the experience CLI against disposable data."""
import hashlib
import json
import os
import platform
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
CORE = "ce43b7a432e9879066c17d2c5abfa3e4ea8b50d2902da3c612401df8ea884517"


def compact(obj):
    return json.dumps(obj, separators=(",", ":"))


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class ExperienceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="ivm-experience-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        target = Path(os.environ.get("CARGO_TARGET_DIR", cls.root / "build")).resolve()
        for project in ("ivm-viewer", "ivm-experience"):
            subprocess.run(["cargo", "test", "--offline", "--locked", "--target-dir", target],
                           cwd=ROOT / "extensions" / project, check=True)
        cls.cli = target / "debug" / ("ivm-experience.exe" if os.name == "nt" else "ivm-experience")
        cls.target = target

    def invoke(self, *args, data="", status=0):
        result = subprocess.run(args, input=data, capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, status, result.stderr or result.stdout)
        return json.loads(result.stdout) if result.stdout else None

    def test_core(self):
        self.assertEqual(subprocess.check_output(
            [sys.executable, "-B", SCRIPTS / "evidence.py"], text=True).strip(), CORE)

    def test_metrology(self):
        store = self.root / "pairs"
        task = "task" + "_id"
        atom = {"schema": "incierge.metrology.experience_atom.v1", "project": "red",
                "atom_id": "original", task: "build", "classification": "Class B",
                "violated_rules": ["coverage"], "failed_gate": "lint", "reason": "lint failure",
                "scrubbed_hunks": ["-old", "+new"], "unk0_edge_ids": ["edge"],
                "cost_micro_usd": 8, "input_tokens": 30}
        link = {"schema": "incierge.metrology.experience_atom_link.v1", "project": "red",
                "atom_id": "original", task: "build", "classification": "Class A",
                "subsequent_clean_commit_sha": "a" * 40, "clean_diff_sha256": digest("clean")}
        rows = compact(atom) + "\n" + compact(link) + "\n"
        load = [self.cli, "import-metrology", store, "red"]
        self.assertEqual(self.invoke(*load, data=rows)["appended"], 2)
        self.assertEqual(self.invoke(*load, data=rows)["appended"], 0)
        self.invoke(*load, data=compact(dict(atom, project="blue")), status=1)
        self.invoke(*load, data=compact(dict(link, classification="Class B")), status=1)
        control, = self.invoke(self.cli, "export-metrology", store, "red")
        self.assertEqual((control["case_id"], control["label"]), ("red:build", "must_block"))
        self.assertEqual((control["atom"], control["link"]), (atom, link))
        self.assertEqual(self.invoke(self.cli, "export-metrology", store, "blue"), [])
        record, = self.invoke(self.cli, "why", store, "red", "build")
        self.assertEqual(record["atom"]["execution_telemetry"]["input_tokens"], 30)
        self.assertEqual(record["causal_links"]["clean_resolution"]["clean_diff_sha256"],
                         digest("clean"))
        self.assertEqual(self.invoke(self.cli, "verify", store)["verified"], 2)
        self.invoke(self.cli, "verify", self.root / "absent", status=1)

    def template(self, store):
        task = "task" + "_id"
        source = {"schema": "incierge.metrology.experience_atom.v1", "project": "red",
                  "atom_id": "original", task: "build", "verdict": "Fail", "reason": "lint"}
        self.invoke(self.cli, "import-metrology", store, "red", data=compact(source))
        row, = self.invoke(self.cli, "why", store, "red", "build")
        fields = row["atom"]
        del fields["atom_id"], fields["source"]
        fields["reuse"]["eligible"] = True
        fields["reuse_policy"] = dict(scope="SameProjectCrossRunner")
        fields["verification"].update(oracle_digest=digest("lint oracle"),
                                      evidence_digest=digest("lint receipt"))
        return fields

    def test_anonymize_edge(self):
        store = self.root / "edge"
        fields = self.template(store)
        fields.update(slice_id="stage", touched_paths=["src/alpha.rs", "bin/run"],
                      source={"raw": "free text"})
        fields["verification"].update(reason="free text", scrubbed_hunks=["+ free text"])
        config = dict(salt="example", allowed_lanes=["red"], forbidden_terms=["Free Text"])
        project = [self.cli, "anonymize-edge"]
        request = dict(config=config, fields=fields)
        atom = self.invoke(*project, data=compact(request))
        self.assertEqual(atom["rights_class"], "AnonymizedStructuralEdge")
        self.assertEqual(atom["project_lane"], "edge_lane:" + digest("example:red")[:16])
        self.assertEqual(atom["task" + "_id"], "edge_task:" + digest("example:build")[:16])
        self.assertEqual(atom["slice_id"], "edge_slot:" + digest("example:stage")[:16] + ":slice")
        self.assertEqual(atom["touched_paths"], [
            "edge_slot:" + digest("example:src/alpha.rs")[:16] + ":rs",
            "edge_slot:" + digest("example:bin/run")[:16] + ":none"])
        self.assertNotIn("source", atom)
        self.assertEqual(atom["verification"]["scrubbed_hunks"], [])
        self.assertRegex(atom["verification"]["reason"], "^[a-z0-9_]+$")
        self.assertTrue(self.invoke(self.cli, "append", store, data=compact(atom))["appended"])
        log = store / "atoms.chain.jsonl"
        before = log.read_bytes()
        for change in [dict(salt=""), dict(allowed_lanes=["blue"]),
                       dict(forbidden_terms=["EdGe_LaNe"])]:
            denied = dict(request, config=dict(config, **change))
            self.assertIsNone(self.invoke(*project, data=compact(denied), status=1))
        self.assertEqual(log.read_bytes(), before)

    def test_reuse_lifecycle(self):
        store = self.root / "lifecycle"
        f = self.template(store)
        f["verification"]["verdict"] = "Pass"

        def append(**changes):
            atom = self.invoke(self.cli, "seal", data=compact(dict(f, **changes)))
            self.assertTrue(self.invoke(self.cli, "append", store, data=compact(atom))["appended"])
            return atom["atom_id"]

        def query(**changes):
            return self.invoke(self.cli, "reuse", store, "red", f["purpose_digest"],
                               data=compact(dict(f["preconditions"], **changes)))

        observed = append()
        claimed = append(provenance="Claimed")
        verified = append(provenance="CourtVerified")
        result = query()
        self.assertEqual([r["atom"]["atom_id"] for r in result["valid"]], [verified])
        self.assertTrue({observed, claimed} <= {r["atom"]["atom_id"] for r in result["reference_only"]})
        self.assertTrue(all(r["disposition"] == "ReferenceOnly" for r in result["reference_only"]))
        f["verification"]["verdict"] = "Fail"
        negative = append(provenance="CourtVerified", atom_kind="NegativeConstraint",
                          supersedes_atom_id=verified)
        result = query()
        self.assertEqual([r["atom"]["atom_id"] for r in result["valid"]], [negative])
        self.assertEqual(result["valid"][0]["disposition"], "ValidReuse")
        self.assertEqual(result["rejected"][0]["atom"]["atom_id"], verified)
        self.assertEqual(result["rejected"][0]["disposition"], "Invalidated")
        drift = query(policy_version="new")
        self.assertEqual(len(drift["rejected"]), 5)
        self.assertFalse(drift["valid"] or drift["reference_only"])
        before = (store / "atoms.chain.jsonl").read_bytes()
        recalled = dict(f, is_recalled_context=True)
        for args, data in [(["seal"], recalled),
                           (["append", store], dict(result["valid"][0]["atom"], is_recalled_context=True)),
                           (["import-metrology", store, "red"],
                            dict(result["reference_only"][-1]["atom"]["source"], is_recalled_context=True))]:
            proc = subprocess.run([self.cli, *args], input=compact(data), text=True, capture_output=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("recalled memory re-extraction forbidden", proc.stderr)
        self.assertEqual((store / "atoms.chain.jsonl").read_bytes(), before)

    def verified_fields(self):
        f = self.template(self.root / (self._testMethodName + "_source"))
        f.update(owner_id="alpha", provenance="CourtVerified", actor=dict(runner_id="claude"),
                 lineage=dict(branch_id="main", disposition="Committed"))
        f["verification"]["verdict"] = "Pass"
        f["preconditions"]["court_policy_sha256"] = digest("first generation")
        return f

    def seal_append(self, store, fields):
        atom = self.invoke(self.cli, "seal", data=compact(fields))
        self.assertTrue(self.invoke(self.cli, "append", store, data=compact(atom))["appended"])
        return atom["atom_id"]

    def test_stream_merges_and_continuation(self):
        f = self.verified_fields()
        dst = self.root / "merged"
        merge = [self.cli, "merge-stream", dst]
        for host in ("node-a", "node-b", "node-c"):
            src = self.root / host
            for n in range(1, 6):
                f.update(coordinates=dict(host_id=host, local_seq=n, epoch_id=1))
                self.seal_append(src, f)
            chain = (src / "atoms.chain.jsonl").read_text()
            self.assertEqual(self.invoke(*merge, data=chain)["appended"], 5)
            self.assertEqual(self.invoke(*merge, data=chain)["appended"], 0)
        conflict = self.root / "conflict"
        self.seal_append(conflict, dict(f, actor=dict(runner_id="codex")))
        proc = subprocess.run(merge, input=(conflict / "atoms.chain.jsonl").read_bytes(),
                              capture_output=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"LedgerCorrupt", proc.stderr)
        ask = [self.cli, "ask", dst, "red", "--owner", "alpha", "build"]
        report = self.invoke(*ask)
        self.assertEqual(len(report["serving_shelf"]), 15)
        self.assertEqual(report["as_of"]["head_seq"], 15)
        anchor = self.invoke(self.cli, "rollover-epoch", dst)
        self.assertEqual(anchor["prev_epoch_tail_sha256"], report["as_of"]["head_sha256"])
        self.assertEqual(anchor["epoch_id"], 2)
        self.seal_append(dst, dict(f, coordinates=dict(anchor, host_id="node-c", local_seq=1)))
        self.assertEqual([r["epoch_lag"] for r in self.invoke(*ask)["serving_shelf"]], [0]+[1]*15)
        self.assertEqual(self.invoke(self.cli, "verify", dst)["verified"], 17)

    def test_bidirectional_graph_canon_and_precision_merge(self):
        fields = self.verified_fields()
        owner = ["red", "--owner", "alpha"]
        edge = dict(id="rule", owner_id="alpha", project_lane="red", cause="edit", effect="failure",
                    approved=True, polarity="Promotes", evidence_refs=[digest("receipt")],
                    reuse_policy=fields["reuse_policy"], breaker="revert")
        a, b = self.root / "replica-a", self.root / "replica-b"
        for store in (a, b):
            noisy = self.seal_append(store, fields)
            old = self.seal_append(store, dict(fields, touched_paths=["archive/file"]))
            # Diverge first so the shared events have different record hashes.
            self.invoke(self.cli, "record-run", store, noisy, store.name, "manual")
            self.invoke(self.cli, "add-dependency", store, noisy, old, "DependsOn")
            self.invoke(self.cli, "add-causal-edge", store, data=compact(edge))
            flag, = self.invoke(self.cli, "canon-check", store, *owner,
                                data=compact(dict(archived_roots=["archive"])))
            self.assertEqual(flag["atom_id"], old)
            self.invoke(self.cli, "ack-topology", store, old, "history")
            self.invoke(self.cli, "record-run", store, noisy, "shared", "automatic")
            self.invoke(self.cli, "record-firing", store, "shared", "sample")
            self.invoke(self.cli, "grade-firing", store, "sample", "fp")
            self.assertEqual(self.invoke(self.cli, "apply-precision-demotion", store,
                                         *owner, "1", "0.5"), [noisy])

        for src, dst in ((a, b), (b, a)):
            chain = (src / "atoms.chain.jsonl").read_text()
            merge = [self.cli, "merge-stream", dst]
            self.assertEqual(self.invoke(*merge, data=chain)["appended"], 1)
            (dst / "index.sqlite").unlink()
            self.assertEqual(self.invoke(self.cli, "verify", dst)["verified"], 12)
            self.assertEqual(self.invoke(*merge, data=chain)["appended"], 0)
            reports = self.invoke(self.cli, "precision-report", dst, *owner)
            row = next(r for r in reports if r["subject"] == noisy)
            self.assertEqual((row["runs_total"], row["firings"], row["fp"]), (3, 1, 1))
            self.assertEqual(row["disposition"], "ReferenceOnly")
            self.assertEqual(self.invoke(self.cli, "ask", dst, *owner)["invalidated_count"], 1)

        before = (a / "atoms.chain.jsonl").read_bytes()
        for kind in ("edge", "ack"):
            src = self.root / ("different-" + kind)
            self.seal_append(src, fields)
            self.seal_append(src, dict(fields, touched_paths=["archive/file"]))
            self.invoke(self.cli, "record-run", src, noisy, "rollback", "manual")
            if kind == "edge":
                self.invoke(self.cli, "add-causal-edge", src, data=compact(dict(edge, effect="delay")))
            else:
                self.invoke(self.cli, "ack-topology", src, old, "different")
            self.invoke(self.cli, "merge-stream", a,
                        data=(src / "atoms.chain.jsonl").read_text(), status=1)
            self.assertEqual((a / "atoms.chain.jsonl").read_bytes(), before)
            self.assertEqual(self.invoke(self.cli, "verify", a)["verified"], 12)

    def test_training_and_court_generations(self):
        store = self.root / "training"
        f = self.verified_fields()
        emit = [self.cli, "export-training", store, "red", "--owner", "alpha", "--target"]
        for key in ("oracle_digest", "evidence_digest"):
            bad = dict(f, verification=dict(f["verification"], **{key: "0"*64}))
            self.invoke(self.cli, "seal", data=compact(bad), status=1)
            self.invoke(self.cli, "anonymize-edge", status=1,
                        data=compact(dict(fields=bad, config=dict(salt="salt"))))
        self.seal_append(store, f)
        policy = dict(allowance="InternalModelTrainingAllowed", license_basis="reviewed")
        hunk = dict(f, rights_class="ScrubbedDiffHunk", touched_paths=["private/file.rs"],
                    verification=dict(f["verification"], scrubbed_hunks=["+ private detail"]),
                    training_policy=dict(policy, requires_structural_anonymization=True))
        self.seal_append(store, hunk)
        self.assertEqual(self.invoke(*emit, "internal"), [])
        scrubbed = self.invoke(*emit, "internal", "--anonymize-salt", "local-salt")
        self.assertEqual(len(scrubbed), 1)
        self.assertNotIn("private", compact(scrubbed))
        f.update(training_policy=policy)
        rejected = self.seal_append(store, dict(
            f, lineage=dict(branch_id="experiment", disposition="RolledBack"),
            verification=dict(f["verification"], verdict="Fail"), atom_kind="NegativeConstraint"))
        chosen = self.seal_append(store, f)
        pair, = [x for x in self.invoke(*emit, "internal") if x["kind"] == "Contrastive"]
        self.assertEqual((pair["rejected"]["atom_id"], pair["chosen"]["atom_id"]), (rejected, chosen))
        self.assertEqual(self.invoke(*emit, "open-weights"), [])
        changed = dict(f["preconditions"], court_policy_sha256=digest("new generation"))
        query = self.invoke(self.cli, "reuse", store, "red", f["purpose_digest"],
                            "--owner", "alpha", data=compact(changed))
        self.assertFalse(query["valid"])
        self.assertEqual(len(query["rejected"]), 4)
        self.assertTrue(all("court_policy_sha256" in r["delta"] for r in query["rejected"]))

    def test_graph_shelves_and_precision(self):
        store = self.root / "graph"
        f = self.verified_fields()
        failed = self.seal_append(store, dict(
            f, verification=dict(f["verification"], verdict="Fail"), atom_kind="NegativeConstraint",
            lineage=dict(branch_id="trial", disposition="RolledBack")))
        clean = self.seal_append(store, f)
        third = self.seal_append(store, dict(f, touched_paths=["archived/file"]))
        owner = ["red", "--owner", "alpha"]

        def edge(name, cause, effect, **kwargs):
            row = dict(id=name, owner_id="alpha", project_lane="red", cause=cause, effect=effect,
                       approved=True, polarity="Promotes", evidence_refs=[digest(name)],
                       reuse_policy=f["reuse_policy"], breaker="remove condition")
            self.invoke(self.cli, "add-causal-edge", store, data=compact(dict(row, **kwargs)))

        edge("root", "change", "fault", arm_with_cause=failed, arm_without_cause=clean)
        edge("next", "fault", "halt")
        edge("weak", "halt", "delay", breaker=None)
        report = self.invoke(self.cli, "causal-check", store, *owner)
        self.assertEqual(report["tiers"]["root"], "ObservedBothSides")
        self.assertEqual(report["tiers"]["weak"], "Untestable")
        self.assertEqual({x["id"] for x in report["constraint_pack"]}, {"root", "next"})
        path = self.invoke(self.cli, "why-chain", store, *owner, "to", "halt")
        self.assertEqual([x["evidence_refs"][0] for x in path], [digest("next"), digest("root")])
        alias = [self.cli, "add-causal-alias", store, *owner]
        self.invoke(*alias, data=compact(dict(canonical="change", aliases=["edit"])))
        self.invoke(*alias, data=compact(dict(canonical="other", aliases=["edit"])), status=1)
        edge("opposite", "edit", "fault", polarity="Prevents")
        report = self.invoke(self.cli, "causal-check", store, *owner)
        self.assertEqual(len(report["contradictions"]), 1)
        self.assertEqual([r["id"] for r in report["constraint_pack"]], ["next"])

        def precision():
            return next(r for r in self.invoke(self.cli, "precision-report", store, *owner)
                        if r["subject"] == clean)
        self.assertEqual(precision()["execution_status"], "NeverExecuted")
        self.invoke(self.cli, "record-run", store, clean, "review", "manual")
        self.assertEqual(precision()["execution_status"], "ManualOnly")
        self.invoke(self.cli, "record-run", store, clean, "batch", "automatic")
        self.assertIsNone(precision()["precision"])
        for n, grade in enumerate(["tp", "fp", "fp", "fp"]):
            self.invoke(self.cli, "record-firing", store, "batch", str(n))
            self.invoke(self.cli, "grade-firing", store, str(n), grade)
        self.assertEqual(precision()["precision"], 0.25)
        self.assertEqual(precision()["execution_status"], "Automatic")
        self.invoke(self.cli, "ack-topology", store, failed, "historical")
        flags = self.invoke(self.cli, "canon-check", store, *owner,
                            data=compact(dict(archived_roots=["archived"])))
        self.assertEqual([r["atom_id"] for r in flags], [third])
        ask = [self.cli, "ask", store, *owner]
        result = self.invoke(*ask)
        self.assertEqual(result["stacks"][0]["atom"]["atom_id"], clean)
        self.assertEqual(result["serving_shelf"][0]["atom"]["atom_id"], failed)
        self.assertEqual(result["invalidated_count"], 1)
        for a, b in [(failed, clean), (clean, third), (third, failed)]:
            self.invoke(self.cli, "add-dependency", store, a, b, "DependsOn")
        cascade = self.invoke(self.cli, "cascade-invalidate", store, failed, "Revoked")
        self.assertEqual(len(cascade["cycles"]), 1)
        self.assertEqual(set(cascade["dispositions"].values()), {"Revoke"})
        (store / "index.sqlite").unlink()
        self.assertEqual(self.invoke(*ask)["invalidated_count"], 3)
        self.invoke(self.cli, "verify", store)

    def test_store_protection_and_corruption(self):
        store = self.root / "guarded"
        f = self.template(store)
        marker = store / ".metadata_never_index"
        self.assertTrue(marker.is_file())
        marker.unlink()
        if sys.platform == "darwin":
            attr = "com.apple.metadata:com_apple_backup_excludeItem"
            self.assertEqual(subprocess.check_output(["/usr/bin/xattr", "-p", attr, store]).strip(), b"com.apple.backupd")
            subprocess.run(["/usr/bin/xattr", "-d", attr, store], check=True)
        self.assertFalse(marker.exists())
        for epoch in (1, 2):
            f["execution_telemetry"]["epoch"] = epoch
            atom = self.invoke(self.cli, "seal", data=compact(f))
            self.invoke(self.cli, "append", store, data=compact(atom))
        self.assertTrue(marker.is_file())
        if sys.platform == "darwin":
            self.assertEqual(subprocess.check_output(["/usr/bin/xattr", "-p", attr, store]).strip(), b"com.apple.backupd")
        self.assertEqual(self.invoke(self.cli, "verify", store)["verified"], 3)
        log = store / "atoms.chain.jsonl"
        original = log.read_bytes()
        first, middle, last = original.splitlines(keepends=True)
        for bad, error in [(first + b"{\n" + last, "LedgerCorrupt"),
                           (first + middle.replace(b"lint", b"lost") + last, "LedgerCorrupt"),
                           (original + b"{", "TornTail")]:
            (store / "index.sqlite").unlink()
            log.write_bytes(bad)
            proc = subprocess.run([self.cli, "verify", store], text=True, capture_output=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn(error, proc.stderr)
            self.assertEqual(log.read_bytes(), bad)

    def test_scrub_and_patch(self):
        raw = "π " + "sk-" + "x" * 200
        self.assertEqual(self.invoke(self.cli, "scrub", "8", data=raw), "π [redac")
        path = self.root / "example"
        path.write_text("one\nTODO\n")
        self.invoke(self.cli, "patch", path, "check", data=path.read_text(), status=1)
        self.invoke(self.cli, "patch", path, "lines", "2", "2", data='say("done")')
        self.assertEqual(path.read_text(), 'one\nsay("done")\n')
        folder = self.root / "workspace"
        folder.mkdir()
        self.assertFalse(self.invoke(self.cli, "preflight", folder)["issues"])
        (folder / "vendor").mkdir()
        self.assertTrue(self.invoke(self.cli, "preflight", folder, status=1)["issues"])

    def test_spine(self):
        ledger = self.root / "ledger"
        zero = "0" * 64
        event = {"op": "genesis"}
        ledger.write_text(compact(dict(seq=0, prev=zero, event=event,
                                       hash=digest(compact([0, zero, event])))) + "\n")
        cold = self.root / "ledger.control/spine/cold"
        cas = self.root / "ledger.control/cas/blobs"
        for directory in (cold, cas):
            directory.mkdir(parents=True)
        blob = cas / digest("pass")
        blob.write_text("pass")
        flight = dict(task="build", event="task.verify", verdict="pass",
                      blobs={"verdict": dict(sha256=blob.name, size_bytes=4)})
        record = dict(seq=0, prev=zero, start=dict(segment=1, previous_sha256=None),
                      puts=[dict(stream="flight", key="f", body=flight)])
        (cold / "000001.jsonl").write_text(compact(dict(
            record=record, hash=digest(compact(record)), sig="00")) + "\n")
        store = self.root / "projected"
        for verdict in ["Pass", "Unmeasurable"]:
            self.invoke(self.cli, "import-spine", store, "red", ledger)
            row, = self.invoke(self.cli, "why", store, "red", "build", "1")
            self.assertEqual(row["atom"]["verification"]["verdict"], verdict)
            self.assertFalse(row["atom"]["reuse"]["eligible"])
            blob.write_text("FAIL")
        self.assertEqual(self.invoke(self.cli, "verify", store)["verified"], 2)

    def test_spine_transaction_owner_binding(self):
        ledger = self.root / "owners"
        cold = self.root / "owners.control/spine/cold"
        cold.mkdir(parents=True)
        zero = "0" * 64
        event = dict(op="genesis")
        ledger.write_text(compact(dict(seq=0, prev=zero, event=event,
                                       hash=digest(compact([0, zero, event])))) + "\n")
        store = self.root / "owners-projection"
        seed = dict(self.verified_fields(), owner_id="gamma")
        self.seal_append(store, seed)
        anchor = self.invoke(self.cli, "rollover-epoch", store)
        self.seal_append(store, dict(seed, coordinates=dict(anchor, local_seq=1)))
        cmd = [self.cli, "import-spine", store, "red", ledger]
        puts = []
        for name, owner, epoch in [("build", "alpha", 99), ("test", "beta", 1)]:
            puts.append(dict(stream="flight", key=name, body=dict(task=name, epoch=epoch,
                                                                 event="task.register")))
            puts.append(dict(stream="task", key=name, body=dict(id=name, owner=owner,
                                                               objective="check", epoch=epoch)))

        def write(entries):
            record = dict(seq=0, prev=zero, start=dict(segment=1), puts=entries)
            (cold / "000001.jsonl").write_text(compact(dict(
                record=record, hash=digest(compact(record)), sig="00")) + "\n")

        write(puts)
        self.assertEqual(self.invoke(*cmd)["appended"], 4)
        self.assertEqual(self.invoke(*cmd)["appended"], 0)
        why = [self.cli, "why", store, "red", "build"]
        self.assertEqual(self.invoke(*why), [])
        self.assertEqual(self.invoke(*why, "--owner", "beta"), [])
        pair = self.invoke(*why, "--owner", "alpha")
        self.assertEqual([r["atom"]["owner_id"] for r in pair], ["alpha", "alpha"])
        for row in pair:
            self.assertEqual(row["atom"]["execution_telemetry"]["epoch"], 99)
            coordinates = row["atom"]["coordinates"]
            self.assertEqual({k: coordinates[k] for k in anchor}, anchor)
        result = self.invoke(self.cli, "ask", store, "red", "--owner", "gamma")
        self.assertEqual(result["as_of"]["current_epoch"], anchor["epoch_id"])
        self.assertEqual([hit["epoch_lag"] for hit in result["serving_shelf"]], [0, 1])
        self.assertEqual(pair[0]["atom"]["purpose_digest"], pair[1]["atom"]["purpose_digest"])
        other = self.invoke(self.cli, "why", store, "red", "test", "--owner", "beta")
        self.assertNotEqual(pair[0]["atom"]["purpose_digest"], other[0]["atom"]["purpose_digest"])
        prior = (store / "atoms.chain.jsonl").read_bytes()
        for change in (dict(owner="beta"), dict(owner=""), dict(objective="other")):
            write(puts + [dict(puts[1], body=dict(puts[1]["body"], **change))])
            self.invoke(*cmd, status=1)
            self.assertEqual((store / "atoms.chain.jsonl").read_bytes(), prior)

    @unittest.skipUnless(sys.platform == "darwin" and platform.machine() == "arm64",
                         "multi-owner signed Court handoff requires the hardware runtime")
    def test_spine_signed_multi_owner_handoff(self):
        from scripts import demo_rollback_survives as demo

        subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "ivm-server",
                        "--bin", "ivm", "--bin", "ivm-court", "--target-dir", self.target],
                       cwd=ROOT, check=True)
        subprocess.run(["cargo", "build", "--locked", "--offline", "--release",
                        "--target", "aarch64-unknown-none", "--bin", "ivm-guest-kernel",
                        "--target-dir", self.target], cwd=ROOT / "crates/ivm-guest-kernel", check=True)
        kernel = self.target / "aarch64-unknown-none/release/ivm-guest-kernel"
        ivm = self.root / "ivm"
        for binary in (ivm, ivm.with_name("ivm-court")):
            shutil.copy2(self.target / "debug" / binary.name, binary)
            subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements",
                            ROOT / "entitlements.plist", binary], check=True)
        ledger, socket = self.root / "multi", self.root / "m"
        source, policy = self.root / "source", self.root / "policy.json"
        source.mkdir()
        (source / demo.FILE).write_bytes(demo.BASE)
        policy.write_text(compact(dict(
            verifier=dict(argv=[sys.executable, "-I", "-B", "-c", demo.VERIFIER]),
            court=dict(artifact_path=demo.FILE, offset=0, required=list(demo.GOOD),
                       historical_failure=list(demo.BAD)))))
        policy.chmod(0o400)
        demo.invoke(ivm, "ledger-init", ledger)
        for owner in ("alpha", "beta"):
            demo.invoke(ivm, "grant", ledger, compact(dict(
                demo.GRANT, jti=owner, parent_jti=None, cost_cap_micro_usd=100)))
        daemon = subprocess.Popen(
            [ivm, "serve-vmm", socket, self.root / "vmm", ledger, kernel, policy],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, env=dict(demo.CLEAN, IVM_SUCCESSOR="1"))
        try:
            deadline = time.monotonic() + 60
            while not socket.exists() and daemon.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(socket.exists())
            for owner, name in (("beta", "test"), ("alpha", "build")):
                account = demo.Worker(ivm, socket, owner)
                registered = account.call("task.register", dict(
                    id=name, objective="Check " + name,
                    grant=dict(demo.GRANT, parent_jti=owner, cost_cap_micro_usd=30)), "fork")
            worker = demo.Worker(ivm, socket, "claude")
            worker.grant = registered["grant_jti"]
            epoch = worker.call("task.claim", {"task": "build"}, "fork")["epoch"]
            main = worker.call("vm.create", dict(source=str(source), vcpus=1, memory_bytes=1 << 20,
                                                  id="main", task="build", grant_jti=worker.grant))
            execution = main["identity"]["branch"]["execution"]
            child = worker.call("vm.fork", dict(parent="main", child="trial", grant_jti=worker.grant))
            worker.run("trial", "write", demo.FILE, demo.BAD.decode())
            worker.judge(epoch, child["identity"]["branch"]["execution"], "trial", demo.BAD)
            worker.call("vm.destroy", {"vm": "trial"})
            for recipient in ("codex", "local"):
                successor = demo.Worker(ivm, socket, recipient)
                packet = dict(task="build", epoch=epoch, execution=execution, to_agent=recipient,
                              snapshot_or_vm="main", summary="Check the strict bound",
                              completed_steps=["Trial rejected"], next_hypothesis="Use less than")
                demo.invoke(ivm, "handoff", socket, compact(packet), env=worker.env)
                claim = successor.call("task.claim", {"task": "build"}, "resume")
                self.assertEqual(claim["epoch"], epoch + 1)
                epoch, execution = claim["epoch"], claim["handoff"]["successor"]["branch"]["execution"]
                successor.grant = worker.grant
                worker = successor
            worker.run("main", "write", demo.FILE, demo.GOOD.decode())
            worker.judge(epoch, execution, "main", demo.GOOD)
            worker.call("vm.destroy", {"vm": "main"})
        finally:
            daemon.stdin.close()
            daemon.wait(timeout=30)
        self.assertEqual(daemon.returncode, 0)
        control = self.root / "multi.control"
        rows = [p for line in (control / "spine/cold/000001.jsonl").read_bytes().splitlines()
                for p in json.loads(line)["record"]["puts"] if p["stream"] == "flight"]
        beta, = [p["body"] for p in rows if p["body"]["task"] == "test"]
        (control / "cas/blobs" / beta["blobs"]["prompt"]["sha256"]).write_bytes(b"damaged")
        store = self.root / "corpus"
        cmd = [self.cli, "import-spine", store, "red", ledger]
        env = dict(os.environ, IVM_BIN=str(ivm))
        for repeat in (False, True):
            result = subprocess.run(cmd, env=env, check=True, capture_output=True)
            self.assertEqual(json.loads(result.stdout)["appended"] == 0, repeat)
        why = [self.cli, "why", store, "red"]
        other = self.invoke(*why, "test", "--owner", "beta")
        damaged, = [r["atom"] for r in other if r["atom"]["source"]["stream"] == "flight"]
        self.assertEqual(damaged["verification"]["verdict"], "Unmeasurable")
        self.assertEqual(damaged["provenance"], "Unmeasurable")
        self.assertIn("CAS", damaged["verification"]["reason"])
        self.assertFalse(damaged["reuse"]["eligible"])
        self.assertEqual(self.invoke(*why, "build", "--owner", "beta", "--runner", "claude"), [])
        history = self.invoke(*why, "build", "200", "--owner", "alpha", "--runner", "claude")
        atoms = [r["atom"] for r in history]
        self.assertEqual({a["owner_id"] for a in atoms}, {"alpha"})
        self.assertEqual(len({a["purpose_digest"] for a in atoms}), 1)
        self.assertTrue(all(a.get("visibility") != "CourtSecret" for a in atoms))
        for epoch, runner, previous in [(2, "codex", "claude"), (3, "local", "codex")]:
            self.assertTrue(any(a["execution_telemetry"]["epoch"] == epoch and
                                a["coordinates"]["epoch_id"] == 0 and
                                a["actor"]["runner_id"] == runner and
                                a["execution_telemetry"]["handoff_from"] == previous for a in atoms))
        failure, = [a for a in atoms if a.get("provenance") == "CourtVerified"]
        self.assertEqual(failure["verification"]["verdict"], "Fail")
        self.assertEqual(failure["reuse_policy"]["scope"], "SameRunnerOnly")
        self.assertEqual(failure["preconditions"]["court_policy_sha256"],
                         failure["verification"]["oracle_digest"])
        local = self.invoke(*why, "build", "200", "--owner", "alpha", "--runner", "local")
        success, = [r["atom"] for r in local if r["atom"].get("provenance") == "CourtVerified"]
        self.assertEqual(success["verification"]["verdict"], "Pass")
        self.assertEqual(success["execution_telemetry"]["handoff_from"], "codex")

        def reuse(owner, runner):
            return self.invoke(self.cli, "reuse", store, "red", failure["purpose_digest"],
                               "--owner", owner, "--runner", runner, data=compact(failure["preconditions"]))

        self.assertEqual(reuse("alpha", "claude")["valid"][0]["atom"], failure)
        self.assertEqual(reuse("alpha", "codex")["valid"], [])
        # A trusted owner issues a new grant without editing the signed source.
        grant = dict(failure, coordinates=dict(failure["coordinates"], stream_id="grants"),
                     reuse_policy=dict(scope="SameProjectCrossRunner"))
        del grant["atom_id"]
        shared = self.invoke(self.cli, "seal", data=compact(grant))
        self.invoke(self.cli, "append", store, data=compact(shared))
        self.assertEqual(reuse("alpha", "codex")["valid"][0]["atom"], shared)
        self.assertEqual(reuse("alpha", "local")["valid"][0]["atom"], shared)
        self.assertFalse(any(reuse("beta", "claude").values()))
        # Losing a linked proof must also invalidate the owner-authorized copy.
        proof = control / "cas/blobs" / failure["verification"]["evidence_digest"]
        original = proof.read_bytes()
        proof.write_bytes(bytes(len(original)))
        subprocess.run(cmd, env=env, check=True, capture_output=True)
        self.assertFalse(reuse("alpha", "codex")["valid"])
        proof.write_bytes(original)
        subprocess.run(cmd, env=env, check=True, capture_output=True)
        self.assertFalse(reuse("alpha", "claude")["valid"])
        self.assertGreater(self.invoke(self.cli, "verify", store)["verified"], len(history))

    def test_spine_middle_damage(self):
        ledger = self.root / "history"
        cold = self.root / "history.control/spine/cold"
        cold.mkdir(parents=True)
        zero = "0" * 64
        event = dict(op="genesis")
        ledger.write_text(compact(dict(seq=0, prev=zero, event=event,
                                       hash=digest(compact([0, zero, event])))) + "\n")
        lines = []
        head = zero
        for seq in range(3):
            record = dict(seq=seq, prev=head, puts=[dict(stream="task", key=str(seq),
                                                        body=dict(id=str(seq)))])
            if not seq:
                record["start"] = dict(segment=1, previous_sha256=None)
            head = digest(compact(record))
            lines.append(compact(dict(record=record, hash=head, sig="00")))
        path = cold / "000001.jsonl"
        store = self.root / "history-projection"
        cmd = [self.cli, "import-spine", store, "red", ledger]
        for bad in ("{", compact(dict(json.loads(lines[1]), hash=zero)),
                    compact(dict(json.loads(lines[1]), sig="xyz"))):
            damaged = "\n".join([lines[0], bad, lines[2], ""])
            path.write_text(damaged)
            proc = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("LedgerCorrupt", proc.stderr)
            self.assertEqual(path.read_text(), damaged)
            self.assertEqual((store / "atoms.chain.jsonl").read_bytes(), b"")
        path.write_text("\n".join(lines) + "\n")
        self.assertEqual(self.invoke(*cmd)["appended"], 3)

    @unittest.skipUnless(sys.platform == "darwin" and platform.machine() == "arm64",
                         "signed Spine needs the hardware runtime")
    def test_signed_spine_rejects_changed_middle_seal(self):
        subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "ivm-server",
                        "--bin", "ivm", "--target-dir", self.target], cwd=ROOT, check=True)
        ivm = self.root / "ivm"
        shutil.copy2(self.target / "debug/ivm", ivm)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements",
                        ROOT / "entitlements.plist", ivm], check=True)
        ledger, socket = self.root / "signed", self.root / "s"
        self.invoke(ivm, "ledger-init", ledger)
        daemon = subprocess.Popen([ivm, "serve", socket, self.root / "state", ledger])
        try:
            deadline = time.monotonic() + 15
            while not socket.exists() and daemon.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(socket.exists())
            for agent in ("first", "second"):
                self.invoke(ivm, "call", socket, "agent.register", compact(dict(agent=agent)))
            self.invoke(ivm, "kill", socket, "end trial")
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)
        path = self.root / "signed.control/spine/cold/000001.jsonl"
        lines = path.read_bytes().splitlines(keepends=True)
        self.assertGreaterEqual(len(lines), 3)
        store = self.root / "checked"
        command = [self.cli, "import-spine", store, "red", ledger]
        env = dict(os.environ, IVM_BIN=str(ivm))
        subprocess.run(command, env=env, check=True, capture_output=True)
        before = (store / "atoms.chain.jsonl").read_bytes()
        seal = json.loads(lines[1])["sig"].encode()
        altered = seal[:-1] + (b"a" if seal[-1:] != b"a" else b"b")
        lines[1] = lines[1].replace(seal, altered)
        path.write_bytes(b"".join(lines))
        result = subprocess.run(command, env=env, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"LedgerCorrupt", result.stderr)
        self.assertEqual(path.read_bytes(), b"".join(lines))
        self.assertEqual((store / "atoms.chain.jsonl").read_bytes(), before)

    def test_scaling(self):
        subprocess.run(["cargo", "build", "--release", "--locked", "--offline",
                        "--target-dir", self.target], cwd=ROOT / "extensions/ivm-experience",
                       check=True)
        report = self.invoke(sys.executable, "-B", SCRIPTS / "bench_experience_scale.py",
                             "--tiers", "1000,10000,100000", "--binary",
                             self.target / "release/ivm-experience")
        self.assertEqual([r["events"] for r in report["tiers"]], [1000, 10000, 100000])
        for row in report["tiers"]:
            self.assertEqual(row["valid_selection_precision"], 1)
            self.assertEqual(row["drifted_spurious_adoption_rate"], 0)
            regimes = row["latency_regimes"]
            self.assertIsNone(regimes["cold_disk_uncached_ms"])
            self.assertEqual(regimes["in_process_warm_handle_ms"], row["incremental_query_latency_ms"])
            process = regimes["new_process_warm_page_cache"]
            self.assertGreater(process["p50_ms"], 0)
            self.assertGreater(process["seven_reader_sum_peak_rss_bytes"], process["peak_rss_bytes"])
            for name in ("reuse", "why"):
                self.assertLess(row["incremental_query_latency_ms"][name]["p95"], 10)
            for field in ("append_throughput_ops_per_sec", "memory_rss_bytes", "disk_bytes_per_record"):
                self.assertGreater(row[field], 0)

    def test_efficiency_gate(self):
        command = [sys.executable, "-B", SCRIPTS / "eval_three_arm_efficiency.py", "-"]
        trials = [dict(arm=arm, case_id="red:build", independent_oracle_pass=True,
                       rework_count=0, uncommitted=False, tokens=n, cost_micro_usd=n,
                       wall_time_ms=n) for arm, n in zip("ABCD", [100, 95, 90, 80])]
        self.assertTrue(self.invoke(*command, data=compact(trials[:3]))["passes"])
        report = self.invoke(*command, data=compact(trials))
        self.assertEqual(report["primary"], "D_vs_A")
        for change in (dict(tokens=91), dict(independent_oracle_pass=False),
                       dict(rework_count=1), dict(uncommitted=True)):
            rows = trials[:3] + [dict(trials[-1], **change)]
            self.assertFalse(self.invoke(*command, data=compact(rows), status=1)["passes"])
        self.invoke(*command, data=compact(trials + trials[:1]), status=2)

    def test_fixed_denominator_and_viewer_metrics(self):
        command = [sys.executable, "-B", SCRIPTS / "eval_three_arm_efficiency.py"]
        self.assertTrue(self.invoke(*command, "--self-test")["passes"])
        trials = [dict(arm=arm, case_id="build", outcome="scored_pass", uncommitted=False,
                       tokens=n, cost_micro_usd=n, rework_count=0, action_agreement=True,
                       refetched=False, wall_time_s=n + wait, gpu_lock_wait_s=wait)
                  for arm, n, wait in zip("ABC", [100, 95, 90], [0, 10, 50])]
        report = self.invoke(*command, "-", data=compact(trials))
        c = report["arms"]["C"]
        self.assertEqual((c["pure_execution_s"], c["wall_time_s"]), (90, 140))
        self.assertEqual(c["coact"], dict(info_reduction_rate=0.1, action_agreement_rate=1,
                                         refetch_rate=0, total_consumption=90, completion_rate=1))
        mixed = trials + [dict(t, trial_id="failed", outcome="scored_fail") for t in trials]
        mixed += [dict(arm=a, case_id="build", trial_id=o, outcome=o)
                  for o in ("error", "inconclusive") for a in "ABC"]
        result = self.invoke(*command, "-", data=compact(mixed), status=1)
        for arm in result["arms"].values():
            self.assertEqual(arm["trials"], 4)
            self.assertEqual(arm["coact"]["completion_rate"], 0.25)
            self.assertIsNone(arm["coact"]["total_consumption"])
            for key in ("scored_pass", "scored_fail", "inconclusive", "unmeasurable"):
                self.assertEqual(arm[key], 1)
        trials[-1]["gpu_lock_wait_s"] = 141
        self.invoke(*command, "-", data=compact(trials), status=2)


if __name__ == "__main__":
    unittest.main()
