# SPDX-License-Identifier: Apache-2.0
"""Dispatch directly to a native tool shipped alongside this module."""
import os
from pathlib import Path
import subprocess
import sys


def _run(tool, args):
    name = tool + (".exe" if os.name == "nt" else "")
    binary = Path(__file__).resolve().parent / "bin" / name
    if not binary.is_file() or binary.is_symlink():
        print(f"Missing packaged executable: {name}", file=sys.stderr)
        return 127
    command = [str(binary), *args]
    if os.name == "nt":
        return subprocess.call(command)
    os.execv(command[0], command)


def viewer():
    return _run("ivm-viewer", sys.argv[1:])


def experience():
    return _run("ivm-experience", sys.argv[1:])


def stage():
    return _run("ivm-stage", sys.argv[1:])


def main():
    args = sys.argv[1:]
    usage = "usage: incierge-vm {viewer,experience,stage} [ARGS ...]"
    if not args or args[0] in ("-h", "--help"):
        print(usage)
        return 0
    tools = {"viewer": "ivm-viewer", "experience": "ivm-experience", "stage": "ivm-stage"}
    if args[0] not in tools:
        print(usage, file=sys.stderr)
        return 2
    return _run(tools[args[0]], args[1:])


if __name__ == "__main__":
    raise SystemExit(main())
