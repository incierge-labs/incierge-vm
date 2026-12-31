#!/usr/bin/env python3
"""Exercise the release checker on altered copies without touching evidence."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_release_sync as sync


class ReleaseSync(unittest.TestCase):
    def setUp(self):
        if not sync.has_private_inputs(sync.ROOT):
            raise unittest.SkipTest("Public OSS tree has no private release manifest")
        self.manifest = sync.load(sync.ROOT / sync.MANIFEST)
        self.names = sync.population(sync.ROOT)

    def candidate_directory(self):
        # The copied checker validates Git ancestry. Keep its fixture under the
        # worktree in an ignored directory, independent of Cargo's build path.
        scratch = sync.ROOT / ".build"
        if not scratch.exists():
            scratch.mkdir()
            self.addCleanup(scratch.rmdir)
        return tempfile.TemporaryDirectory(dir=scratch)

    def copy_candidate(self, root):
        for path in self.names:
            dest = root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sync.ROOT / path, dest)

    def test_candidate_and_projection(self):
        sync.validate(sync.ROOT, self.manifest, self.names)
        sync.compare(self.manifest, (sync.ROOT / sync.DOC).read_bytes())
        for name in self.manifest["incierge.jp"]:
            changed = copy.deepcopy(self.manifest)
            changed["incierge.jp"][name] += 1
            with self.subTest(metric=name), self.assertRaisesRegex(ValueError, "incierge.jp"):
                sync.validate(sync.ROOT, changed, self.names)

    def test_cli_rejects_edits_and_missing_evidence(self):
        with self.candidate_directory() as directory:
            root = Path(directory)
            # Copy the release files as plain bytes. All mutations below must
            # be refused before a forensic scan or any rendering takes place.
            self.copy_candidate(root)
            script = root / "scripts/check_release_sync.py"
            def reject(reason, option="--check"):
                result = subprocess.run([sys.executable, "-B", script, option],
                                        cwd=root, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
            manifest = root / sync.MANIFEST
            baseline = manifest.read_bytes()
            for key in ("incierge.jp", "evidence_sha256"):
                damaged = copy.deepcopy(self.manifest)
                damaged[key][next(iter(damaged[key]))] = -1
                manifest.write_text(json.dumps(damaged))
                reject(key + " drift")
                reject(key + " drift", "--render")
            manifest.write_bytes(baseline)
            for path in self.manifest["evidence_sha256"]:
                item = root / path
                raw = item.read_bytes()
                item.unlink()
                reject(path)
                item.write_bytes(raw + b" ")
                reject("evidence_sha256 drift")
                item.write_bytes(raw)
            (root / sync.DOC).write_text("locally edited")
            reject("Markdown drift")
            (root / sync.DOC).write_bytes((sync.ROOT / sync.DOC).read_bytes())
            (root / "README.md").write_text("locally edited")
            reject("public file manifest drift")

    def test_freeze_requires_pinned_current_receipts_and_human_publication(self):
        with self.candidate_directory() as directory:
            root = Path(directory)
            self.copy_candidate(root)
            receipts = root / sync.RECEIPT_DIR
            receipts.mkdir(exist_ok=True)
            names = list(self.names)
            data = sync.propose(root, self.manifest, names)
            freeze = data["freeze"]
            pins = {}
            freeze.update(status="held", receipt_sha256=pins, missing_receipts=list(sync.RECEIPTS.values()))
            sync.validate(root, data, names)
            self.assertIn(b"is on hold", sync.render(data))
            forged = copy.deepcopy(data)
            forged["freeze"].update(status="verified", missing_receipts=[])
            with self.assertRaisesRegex(ValueError, "freeze claim"):
                sync.validate(root, forged, names)
            private = data["private"]
            for name, label in sync.RECEIPTS.items():
                path = receipts / f"{name}.json"
                raw = sync.canonical(dict(receipt=name, release=sync.VERSION, status="verified",
                                          source_sha256=private["source_sha256"],
                                          contract_sha256=private["contract_sha256"]))
                path.write_bytes(raw)
                names.append(str(path.relative_to(root)))
                pins[name] = sync.sha(raw)
                freeze["missing_receipts"].remove(label)
                if not freeze["missing_receipts"]:
                    freeze["status"] = "verified"
                data["public"] = sync.inventory(root, names)
                sync.validate(root, data, names)
            self.assertIn(b"verified local freeze receipts", sync.render(data))
            for name in sync.RECEIPTS:
                path = receipts / f"{name}.json"
                raw = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(ValueError, "missing freeze receipt"):
                    sync.validate(root, data, names)
                stale = sync.canonical(dict(json.loads(raw), source_sha256="0" * 64))
                path.write_bytes(stale)
                with self.assertRaisesRegex(ValueError, "changed freeze receipt"):
                    sync.validate(root, data, names)
                pins[name] = sync.sha(stale)
                with self.assertRaisesRegex(ValueError, "stale freeze receipt"):
                    sync.validate(root, data, names)
                path.write_bytes(raw)
                pins[name] = sync.sha(raw)
            for gate in ("public_github_release", "production_deploy", "external_publication"):
                unauthorized = copy.deepcopy(data)
                unauthorized["freeze"][gate] = "automatic"
                with self.assertRaisesRegex(ValueError, "publication gate"):
                    sync.validate(root, unauthorized, names)

    def test_public_inventory_excludes_private_data(self):
        data = copy.deepcopy(self.manifest)
        files = data["public"]["files"]
        private = {n for n in self.names if n.startswith(("state/phase0_", "state/v0_1_"))}
        self.assertIn(sync.MANIFEST, private)
        self.assertIn("state/phase0_external_disposition.json", private)
        self.assertTrue(private.isdisjoint(files))
        self.assertTrue(private.issubset(data["public"]["excluded"]))
        self.assertEqual({n for n in files if n.startswith("state/")},
                         {n for n in self.names if n.startswith("state/")} - private)
        self.assertIn("state/traceability_matrix.json", files)
        self.assertIn("state/fuzz_report.json", files)
        self.assertIn("LICENSE", files)
        del files["state/cvp/claude.json"]
        with self.assertRaisesRegex(ValueError, "public file manifest"):
            sync.validate(sync.ROOT, data, self.names)

    def test_readme_links_resolve_in_the_public_tree(self):
        def missing(text):
            targets = re.findall(r"\]\((?!https?://)([^)#\s]+)", text)
            self.assertTrue(targets)
            files = self.manifest["public"]["files"]
            return [t for t in targets
                    if t not in files and not any(n.startswith(t.rstrip("/") + "/") for n in files)]

        readme = (sync.ROOT / "README.md").read_text(encoding="utf-8")
        self.assertEqual(missing(readme), [])
        self.assertEqual(missing(f"{readme}[private]({sync.MANIFEST})"), [sync.MANIFEST])

    def test_partial_private_inputs_require_private_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "state").mkdir()
            (root / "state/fuzz_report.json").touch()
            self.assertFalse(sync.has_private_inputs(root))
            for marker in ("state/phase0_partial", "state/v0_1_acceptance_contract.json",
                           sync.MANIFEST, "docs/PHASE0_PREFLIGHT_AND_V0_1_SPEC.md", sync.DOC):
                with self.subTest(marker=marker):
                    (root / marker).touch()
                    self.assertTrue(sync.has_private_inputs(root))
                    (root / marker).unlink()
            (root / sync.RECEIPT_DIR).mkdir()
            self.assertTrue(sync.has_private_inputs(root))

    def test_export_refuses_digest_drift_and_existing_content(self):
        with self.assertRaisesRegex(ValueError, "evidence scope"):
            sync.export_public(sync.ROOT, {}, sync.ROOT / "crates/ivm-proto/src")
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "public"
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                sync.export_public(sync.ROOT, {"README.md": "0" * 64}, dest)
            self.assertFalse(dest.exists())
            dest.mkdir()
            marker = dest / "keep"
            marker.write_bytes(b"original")
            with self.assertRaisesRegex(ValueError, "destination"):
                sync.export_public(sync.ROOT, self.manifest["public"]["files"], dest)
            self.assertEqual(marker.read_bytes(), b"original")

    def test_public_export_verifies_standalone(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "oss"
            subprocess.run([sys.executable, "-B", "scripts/check_release_sync.py", "--export", root],
                           cwd=sync.ROOT, check=True)
            files = self.manifest["public"]["files"]
            actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
            self.assertEqual(actual, set(files) | {"AGENTS.md"})
            self.assertFalse(any(n.startswith(("state/phase0_", "state/v0_1_")) for n in actual))
            self.assertFalse(list(root.rglob("HANDOFF_*")))
            self.assertFalse(sync.has_private_inputs(root))
            for name, digest in files.items():
                self.assertEqual(hashlib.sha256((root / name).read_bytes()).hexdigest(), digest, name)
            self.assertTrue(os.access(root / "scripts/verify_gate.sh", os.X_OK))
            agents = (root / "AGENTS.md").read_text()
            self.assertEqual([line[:2] for line in agents.splitlines() if line[:1].isdigit()],
                             ["1.", "2.", "3.", "4.", "5.", "6."])
            self.assertNotRegex(agents, r"Session Continuity|\bM5\b")
            paired = sync.load(sync.ROOT / sync.RECEIPT_DIR / "paired_acceptance.json")
            for host in paired["hosts"]:
                self.assertNotIn(host.split("(")[1].rstrip(")"), agents)
            target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
            env = dict(os.environ, CARGO_TARGET_DIR=str(target))
            subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "scripts/tests"],
                           cwd=root, check=True, env=env)
            for source, args in (
                ("fuzz_report", ["fuzz", "state/fuzz_report.json", "20"]),
                ("cvp/claude", ["audit", "claude"]),
                ("cvp/codex", ["audit", "codex"]),
            ):
                result = subprocess.run([sys.executable, "-B", "scripts/check_evidence.py", *args],
                                        cwd=root, capture_output=True, text=True, env=env)
                if self.manifest["measurement_sources"][source] == self.manifest["private"]["source_sha256"]:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    # An export on hold must reject measurements from an earlier revision.
                    self.assertEqual(self.manifest["freeze"]["status"], "held")
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("it is about other source", result.stderr)
            binding = sync.load(target / "comparative-gate.json")["substrate"]
            self.assertIsNone(binding["base_revision"])
            self.assertEqual(binding["source_sha256"], self.manifest["private"]["source_sha256"])
            for name in ("run_phase0_probe.py", "render_phase0_doc.py"):
                self.assertEqual(binding["files_sha256"][name], files["scripts/" + name])


if __name__ == "__main__":
    unittest.main()
