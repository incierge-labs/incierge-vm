#!/usr/bin/env python3
"""Run the real gate preflights without launching the long hardware campaigns."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def preflight(script, stop):
    prefix, marker, _ = (ROOT / "scripts" / script).read_text().partition(stop)
    if not marker:
        raise ValueError(f"cannot locate {script} preflight")
    return prefix


class Portability(unittest.TestCase):
    def test_assurance_checks_foreground_before_handling_records(self):
        script = preflight("assurance.sh", "SOURCE=") + "printenv MallocSpaceEfficient\n"
        command = ["bash", "-c", script, ROOT / "scripts" / "assurance.sh"]
        env = dict(os.environ, MallocSpaceEfficient="0")
        self.assertEqual(subprocess.check_output(command, env=env, text=True), "1\n")
        bg = subprocess.run(["taskpolicy", "-b", *command], env=env, text=True, capture_output=True)
        self.assertNotEqual(bg.returncode, 0)
        self.assertIn("Darwin-BG", bg.stderr)
        self.assertFalse(bg.stdout)

    def test_gate_requires_both_controls_and_run_count(self):
        gate = (ROOT / "scripts" / "verify_gate.sh").read_text()
        parser = gate.split('"$work/results" "$work/artifacts.names" <<\'PYTHON\'\n')[1].split("\nPYTHON")[0]
        controls = parser.split('required = """\n')[1].split('"""')[0].splitlines()
        omitted = "ivm-server socket_paths a_short_socket_serves_a_long_layout"
        self.assertIn(omitted, controls)
        # Exercise just the results parser with complete and incomplete fixtures.
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            results, names = Path(tmp) / "results", Path(tmp) / "names"
            tests = {}
            for control in controls:
                package, target, test = control.split()
                tests.setdefault((package, target), []).append(test)
            with names.open("w") as files, results.open("w") as output:
                for i, ((package, target), methods) in enumerate(tests.items()):
                    files.write(f"bin{i} {package} {target}\n")
                    output.write(f"binary {package}/bin{i}\n")
                    for method in methods:
                        output.write(f"test {method} ... ok\n")
            command = [sys.executable, "-B", "-c", parser, results, names]
            subprocess.run(command, check=True)
            complete = results.read_text()
            results.write_text(complete.replace("binary ivm-server/", "binary ivm-oracle/", 1))
            wrong_package = subprocess.run(command, text=True, capture_output=True)
            self.assertNotEqual(wrong_package.returncode, 0)
            results.write_text(complete.replace(omitted.split()[-1], "other_test"))
            missing = subprocess.run(command, text=True, capture_output=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn(omitted, missing.stderr)
        start = gate.index('if [ "$TOTAL_PASSED" -lt')
        floor = gate[start:gate.index("\nfi", start) + 3]
        for count, expected in [(1299, 1), (1300, 0)]:
            run = subprocess.run(["bash", "-c", floor], env=dict(os.environ, TOTAL_PASSED=str(count)),
                                 capture_output=True)
            self.assertEqual(run.returncode, expected)

    def test_foreground_and_background_gate(self):
        script = preflight("verify_gate.sh", 'echo "[verify_gate] 1.')
        script += 'printf "%s\\n" "$TMPDIR" "$MallocSpaceEfficient" "$CARGO_TARGET_DIR"\ntest -d "$TMPDIR"\n'
        command = ["bash", "-c", script]
        stdout = subprocess.check_output(command, cwd=ROOT, text=True)
        tmp, efficient, target = stdout.splitlines()
        self.assertEqual(Path(tmp).parent, Path("/tmp"))
        self.assertFalse(Path(tmp).exists())
        self.assertEqual(efficient, "1")
        self.assertEqual(Path(target), ROOT / "target")
        bg = subprocess.run(["taskpolicy", "-b", *command], cwd=ROOT, text=True, capture_output=True)
        self.assertNotEqual(bg.returncode, 0)
        self.assertIn("Darwin-BG", bg.stderr)
        self.assertFalse(bg.stdout)

    def test_temporary_cargo_project_does_not_join_the_workspace(self):
        target = ROOT / "target"
        target.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target) as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[package]\nname="probe"\nversion="1.0.0"\n[lib]\npath="lib.rs"\n')
            (root / "lib.rs").touch()
            metadata = subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=root)
            self.assertEqual(Path(json.loads(metadata)["workspace_root"]), root)

    def test_fuzz_ignores_ancestor_target(self):
        # Let Cargo resolve a real standalone package in an inherited build directory.
        with tempfile.TemporaryDirectory(dir=ROOT / "fuzz") as tmp:
            root = Path(tmp)
            scripts = root / "scripts"
            package = root / "fuzz"
            config = root / ".cargo"
            for directory in (scripts, package, config):
                directory.mkdir()
            (config / "config.toml").write_text('[build]\ntarget-dir = "elsewhere"\n')
            (package / "Cargo.toml").write_text(
                '[workspace]\n[package]\nname="probe"\nversion="1.0.0"\n[lib]\npath="lib.rs"\n')
            (package / "lib.rs").touch()
            metadata = "cargo metadata --no-deps --format-version 1"
            env = {k: v for k, v in os.environ.items() if k not in {"CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"}}
            control = subprocess.check_output(metadata.split(), cwd=package, env=env)
            self.assertEqual(Path(json.loads(control)["target_directory"]), root / "elsewhere")
            path = scripts / "fuzz.sh"
            path.write_text(preflight("fuzz.sh", "REPORT=") + metadata + "\n")
            env.update(CARGO_TARGET_DIR=str(root), CARGO_BUILD_TARGET_DIR=str(root))
            local = subprocess.check_output(["bash", path], cwd=root, env=env)
            self.assertEqual(Path(json.loads(local)["target_directory"]), package / "target")


if __name__ == "__main__":
    unittest.main()
