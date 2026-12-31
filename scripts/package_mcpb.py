#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Package a single target's native tools, MCP bundle and wheel."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging/pypi"))
from build_backend import PLATFORMS, add_zip, binaries, release_version, wheel  # noqa: E402


def manifest(target, version):
    platform = {"macos": "darwin", "windows": "win32", "linux": "linux"}[target.split("-")[0]]
    entry = "bin/ivm-viewer" + (".exe" if platform == "win32" else "")
    return {
        "manifest_version": "0.3",
        "name": "ivm-viewer",
        "version": version.replace("rc", "-rc"),
        "description": "Inspect one incierge-vm ledger over stdio.",
        "author": {"name": "Incierge Open Source Authors"},
        "license": "Apache-2.0",
        "compatibility": {"platforms": [platform]},
        "user_config": {"ledger": {
            "type": "file", "title": "Ledger", "required": True,
            "description": "Select the ledger beside its .control directory.",
        }},
        "server": {
            "type": "binary",
            "entry_point": entry,
            "mcp_config": {
                "command": "${__dirname}/" + entry,
                "args": ["mcp", "${user_config.ledger}"],
            },
        },
    }


def checksums(files):
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                   for name, data in sorted(files.items())).encode()


def package(target, version, bin_dir, output):
    version = release_version(version)
    files = binaries(bin_dir, target)
    if ".." in output.parts or output.is_symlink():
        raise ValueError("invalid output directory")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("use an empty output directory")
    base = f"incierge-vm-{version}-{target}"
    payload = {"bin/" + name: data for name, data in files.items()}
    for name in ("LICENSE", "NOTICE"):
        payload[name] = (ROOT / name).read_bytes()
    bundle = base + ".mcpb"
    with zipfile.ZipFile(output / bundle, "x") as archive:
        contents = dict(payload)
        contents["manifest.json"] = (json.dumps(manifest(target, version), indent=2) + "\n").encode()
        contents["SHA256SUMS"] = checksums(contents)
        for name, body in contents.items():
            add_zip(archive, name, body, 0o755 if name.startswith("bin/") else 0o644)
    native = base + ".tar.gz"
    with (output / native).open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as archive:
            for name, body in payload.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(body)
                entry.mode = 0o755 if name.startswith("bin/") else 0o644
                archive.addfile(entry, io.BytesIO(body))
    whl = wheel(output, target, version, files)
    (output / f"SHA256SUMS-{target}").write_bytes(
        checksums({name: (output / name).read_bytes() for name in (bundle, native, whl)})
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=PLATFORMS, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        package(args.target, args.version, args.bin_dir, args.out_dir)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
