#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run both H-04 arms in release mode and emit JSON."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NAME = "bench_h04_workspace_sync"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edits", type=int, default=10)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    if not 1 <= args.edits < 5000:
        parser.error("--edits must be between 1 and 4999")

    # Keep relative --output and CARGO_TARGET_DIR paths local to the caller.
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    os.environ["CARGO_TARGET_DIR"] = str(target)
    kernel = subprocess.check_output([ROOT / "scripts/fetch_linux.sh"], text=True).strip()
    guest = subprocess.check_output(
        [ROOT / "scripts/fetch_dev_rootfs.py", "--profile", "minimal"], text=True
    ).strip()
    subprocess.run(
        ["cargo", "build", "--locked", "--release", "-p", "ivm-server", "--example", NAME],
        cwd=ROOT,
        check=True,
    )
    binary = target / "release" / "examples" / NAME
    with tempfile.TemporaryDirectory(dir=target) as work:
        signed = Path(work) / NAME
        subprocess.run(["cp", binary, signed], check=True)
        subprocess.run(
            ["codesign", "--force", "--sign", "-", "--entitlements", ROOT / "entitlements.plist", signed],
            check=True,
        )
        proc = subprocess.run(
            [str(signed), kernel, guest, str(args.edits)],
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            check=False,
        )
        if args.output is not None and proc.stdout.strip():
            args.output.write_text(proc.stdout, encoding="utf-8")
        sys.stdout.write(proc.stdout)
        return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
