#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise a local release wheel and MCP bundle on their native runner."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]


class InstalledWheel(unittest.TestCase):
    def invoke(self, *args, stdin="", expected=0, command=None):
        result = subprocess.run([*(command or self.command), *args], input=stdin, capture_output=True,
                                text=True, timeout=120)
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout

    def test_portable_help(self):
        for tool, args, usage in (
            ("ivm-stage", ["--help"], "ivm-stage validate"),
            ("ivm-viewer", ["replay-json", "--help"], "ivm-viewer replay-json LEDGER"),
            ("ivm-viewer", ["replay-html", "--help"], "ivm-viewer replay-html LEDGER"),
        ):
            with self.subTest(tool=tool, args=args):
                output = self.invoke(*args, command=[*self.command[:-1], tool])
                self.assertIn(usage, output)

    def test_mcp(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = Path(folder) / "test ledger"
            self.invoke("viewer", "mcp", ledger, expected=1)
            ledger.touch()
            ledger.with_suffix(".control").mkdir()
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            ]
            stdin = "".join(json.dumps(r) + "\n" for r in requests)
            # Take the arguments from the registry entry, with the path as its only input.
            package, = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))["packages"]
            args = [arg.get("value", ledger) for arg in package["packageArguments"]]
            self.assertEqual(args.count(ledger), 1)
            self.check_listing(self.invoke(*args, stdin=stdin))

            # Launch the exact archived entry point with client-style substitution.
            root = Path(folder) / "installed bundle"
            entry = "bin/ivm-viewer" + (".exe" if os.name == "nt" else "")
            with zipfile.ZipFile(self.bundle) as archive:
                manifest = json.loads(archive.read("manifest.json"))
                self.assertEqual(manifest["manifest_version"], "0.3")
                self.assertEqual(manifest["server"]["entry_point"], entry)
                config = manifest["server"]["mcp_config"]
                self.assertEqual(config["command"], "${__dirname}/" + entry)
                self.assertEqual(config["args"], ["mcp", "${user_config.ledger}"])
                binary = Path(archive.extract(entry, root))
                binary.chmod((archive.getinfo(entry).external_attr >> 16) & 0o777)
            command = [config["command"].replace("${__dirname}", str(root))]
            command.extend(arg.replace("${user_config.ledger}", str(ledger)) for arg in config["args"])
            self.check_listing(self.invoke(command=command, stdin=stdin))

    def check_listing(self, output):
        hello, listing = map(json.loads, output.splitlines())
        self.assertEqual(hello["result"]["serverInfo"]["name"], "ivm-viewer")
        self.assertCountEqual([t["name"] for t in listing["result"]["tools"]],
                              ["unified", "brief", "why", "graph", "reuse", "changes",
                               "blob", "verify", "query"])

    def test_snapshot_csp(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = Path(folder) / "ledger"
            ledger.touch()
            ledger.with_suffix(".control").mkdir()
            snapshot = Path(folder) / "snapshot.html"
            self.invoke("viewer", "snapshot-html", ledger, "--out", snapshot)
            # Universal newlines reproduce HTML input preprocessing on every OS.
            html = snapshot.read_text(encoding="utf-8")
            policy = html.split('http-equiv="Content-Security-Policy" content="', 1)[1].split('"', 1)[0]
            for tag in ("style", "script"):
                body = html.split(f"<{tag}>", 1)[1].split(f"</{tag}>", 1)[0]
                digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
                self.assertIn(f"{tag}-src 'sha256-{digest}'", policy)

    def test_store(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Path(folder) / "store"
            report = json.loads(self.invoke("experience", "bench", store, "0", "1000"))
            self.assertEqual(report["appended"], 1000)
            self.assertEqual(report["valid_selection_precision"], 1)
            self.assertEqual(json.loads(self.invoke("experience", "verify", store))["verified"], 1000)
            with (store / "atoms.chain.jsonl").open("ab") as stream:
                stream.write(b"{")
            self.invoke("experience", "verify", store, expected=1)


if __name__ == "__main__":
    wheel, InstalledWheel.bundle = sys.argv[1:]
    InstalledWheel.command = ["uvx", "--offline", "--from", str(Path(wheel).resolve()), "incierge-vm"]
    unittest.main(argv=sys.argv[:1])
