#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the handoff controls and the complete oracle suite on Apple silicon."""

import json
import os
from pathlib import Path
import platform
import plistlib
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target"


def sign(binary):
    if not binary.resolve(strict=True).is_relative_to(TARGET.resolve()):
        sys.exit(f"Unexpected executable outside the local target directory: {binary}")
    codesign = "/usr/bin/codesign"
    subprocess.run([codesign, "--force", "--sign", "-", "--entitlements",
                    ROOT / "entitlements.plist", binary], check=True)
    subprocess.run([codesign, "--verify", "--strict", binary], check=True)
    embedded = subprocess.check_output([codesign, "-d", "--entitlements", "-", "--xml", binary])
    if plistlib.loads(embedded).get("com.apple.security.hypervisor") is not True:
        sys.exit(f"Missing hypervisor entitlement on {binary}")


def check_results(package, name, output, listed=None):
    """Require the named controls and every test listed by the signed binary."""
    gate = (ROOT / "scripts/verify_gate.sh").read_text()
    prefix = re.escape(f"{package} {name} ")
    required = set(re.findall(rf"^{prefix}(\S+)$", gate, re.M))
    cases = re.findall(r"^test (\S+)(?: - should panic)? \.\.\. ok$", output, re.M)
    summary = (r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; "
               r"0 measured; 0 filtered out;")
    counts = re.findall(summary, output, re.M)
    if counts != [str(len(cases))] or len(set(cases)) != len(cases):
        sys.exit(f"Incomplete result for {package}/{name}")
    if listed is not None and set(cases) != listed:
        sys.exit(f"Result differs from test inventory for {package}/{name}")
    missing = required.difference(cases)
    if not required or missing:
        sys.exit(f"Missing controls for {package}/{name} {sorted(missing)}")


def run_suite(package, required, *selection):
    build = subprocess.check_output(
        ["cargo", "test", "--locked", "--no-run", "--message-format=json-render-diagnostics",
         "-p", package, *selection], cwd=ROOT,
    )
    tests = {}
    for line in build.splitlines():
        record = json.loads(line)
        if record["reason"] != "compiler-artifact" or not record.get("executable"):
            continue
        binary = Path(record["executable"])
        name = record["target"]["name"]
        if record["profile"]["test"]:
            tests[name] = binary
        elif name == "ivm":
            sign(binary)
    missing = required - tests.keys()
    if missing:
        sys.exit(f"Missing test executables in {package}: {sorted(missing)}")
    for name, binary in sorted(tests.items()):
        print(f"Running {package}/{name}", file=sys.stderr)
        sign(binary)
        listing = subprocess.check_output([binary, "--list", "--color=never"], text=True)
        listed = set(re.findall(r"^(\S+): test$", listing, re.M))
        # Keep assertion details in the same stream as Cargo diagnostics.
        result = subprocess.run(
            [binary, "--test-threads=1", "--format=pretty", "--color=never"],
            cwd=ROOT / "crates" / package,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        sys.stderr.buffer.write(result.stdout)
        result.check_returncode()
        check_results(package, name, result.stdout.decode(), listed)


def main():
    if sys.platform != "darwin" or platform.machine() != "arm64":
        sys.exit("The hardware tests require Apple silicon and macOS")
    subprocess.run([sys.executable, "-B", ROOT / "scripts/check_foreground.py"], check=True)
    # Sign only this worktree's products, even when the caller shares a build cache.
    os.environ["CARGO_TARGET_DIR"] = str(TARGET)
    os.environ["CARGO_BUILD_BUILD_DIR"] = str(TARGET)
    run_suite("ivm-proto", {"ivm_proto"}, "--lib")
    run_suite("ivm-oracle", {"ivm_oracle", "decision", "os_agent", "transport", "trials"})
    run_suite("ivm-server", {"quarantine_and_tamper_gate"}, "--test", "quarantine_and_tamper_gate")


if __name__ == "__main__":
    main()
