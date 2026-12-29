#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the System C initramfs. No root, mounts, package scripts or host extraction."""
import argparse
import base64
import concurrent.futures
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://dl-cdn.alpinelinux.org/alpine/v3.21"
MINI = "releases/aarch64/alpine-minirootfs-3.21.3-aarch64.tar.gz"
MINI_SHA = "ead8a4b37867bd19e7417dd078748e2312c0aea364403d96758d63ea8ff261ea"
INDEX_SHA = "5c970a2541d93767aff1035490ef6917557d0c32dc09fea33fdb6b07cd9fec5e"
TARGET = "aarch64-unknown-linux-musl"


def verify(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("SHA-256 mismatch")


def member(data):
    gzip = zlib.decompressobj(31)
    raw = gzip.decompress(data)
    if not gzip.eof:
        raise ValueError("incomplete gzip member")
    return raw, gzip.unused_data


def verify_apk(data, checksum):
    # APK v2: optional signature, control archive (Q1), then payload. The
    # pinned index identifies compressed control, which pins compressed data.
    _, control = member(data)
    meta, payload = member(control)
    digest = hashlib.sha1(control[:len(control)-len(payload)]).digest()
    if checksum != "Q1" + base64.b64encode(digest).decode():
        raise ValueError("APKINDEX control digest mismatch")
    with tarfile.open(fileobj=io.BytesIO(meta), mode="r:") as archive:
        info = archive.extractfile(".PKGINFO").read()
    match = re.search(rb"^datahash = ([a-f0-9]{64})$", info, re.M)
    if not match:
        raise ValueError("missing APK datahash")
    verify(payload, match[1].decode())
    return payload


def fetch(cache, relative, check):
    path = cache / Path(relative).name
    if path.exists():
        data = path.read_bytes()
        check(data)
        return data
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as tmp:
        part = Path(tmp.name)
    try:
        subprocess.run(["curl", "-fsSL", "--retry", "3", "--max-time", "300",
                        "-o", part, f"{BASE}/{relative}"], check=True)
        data = part.read_bytes()
        check(data)
        part.replace(path)
        return data
    finally:
        part.unlink(missing_ok=True)


def packages(index, profile):
    with tarfile.open(fileobj=io.BytesIO(index), mode="r:gz") as archive:
        records = archive.extractfile("APKINDEX").read().decode().strip().split("\n\n")
    by_name, providers = {}, {}
    for record in records:
        p = dict(line.split(":", 1) for line in record.splitlines())
        by_name[p["P"]] = p
        for alias in p.get("p", "").split():
            providers.setdefault(alias.split("=")[0], p)
    todo = ["git", "python3", "py3-pytest"]
    if profile == "full":
        todo.extend(["rust", "cargo", "gcc", "musl-dev"])
    selected = {}
    while todo:
        dep = re.split("[<>=~]", todo.pop(), maxsplit=1)[0]
        p = by_name.get(dep) or providers[dep]
        if p["P"] not in selected:
            selected[p["P"]] = p
            todo.extend(p.get("D", "").split())
    return [selected[name] for name in sorted(selected)]


def inputs(cache, profile):
    mini = fetch(cache, MINI, lambda data: verify(data, MINI_SHA))
    index = fetch(cache, "main/aarch64/APKINDEX.tar.gz", lambda data: verify(data, INDEX_SHA))

    # Also bind the exact APK bytes (including the signature member), so
    # even changes outside the APK v2 control and data streams fail closed.
    lock = json.loads((ROOT / "scripts/dev_rootfs.lock.json").read_text())

    def download(p):
        name = f"{p['P']}-{p['V']}.apk"
        pin = lock[name]
        if pin["index"] != p["C"]:
            raise ValueError("APKINDEX differs from lock for " + name)
        return fetch(cache, "main/aarch64/" + name, lambda data: verify(data, pin["sha256"]))

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        chosen = packages(index, profile)
        print(f"{len(chosen)} packages", file=sys.stderr)
        yield mini
        for p, data in zip(chosen, pool.map(download, chosen)):
            yield verify_apk(data, p["C"])


def overlay(entries, data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as archive:
        for entry in archive:
            name = entry.name.removeprefix("./")
            if name in ("", "."):
                continue
            if name.startswith("/") or ".." in name.split("/"):
                raise ValueError("invalid archive path")
            if entry.isdir():
                value = stat.S_IFDIR, b""
            elif entry.isfile():
                value = stat.S_IFREG, archive.extractfile(entry).read()
            elif entry.issym():
                value = stat.S_IFLNK, entry.linkname.encode()
            elif entry.islnk():
                entries[name] = entries[entry.linkname.removeprefix("./")]
                continue
            else:
                raise ValueError("unsupported file type: " + name)
            kind, contents = value
            entries[name] = kind | entry.mode, contents


def write_cpio(output, entries):
    """Stable newc order, preserving hard links and creating parents first."""
    links = {}
    for name in sorted(entries):
        links.setdefault(id(entries[name]), []).append(name)
    numbers = {key: i for i, key in enumerate(links, 1)}
    for name in [*sorted(entries), "TRAILER!!!"]:
        major = minor = mode = inode = 0
        content = b""
        count = 1
        if name in entries:
            mode, content = entries[name]
            key = id(entries[name])
            inode = numbers[key]
            if stat.S_ISREG(mode):
                count = len(links[key])
                if name != links[key][-1]:
                    content = b""
            if name == "dev/console":
                major, minor = 5, 1
        path = name.encode() + b"\0"
        fields = (inode, mode, 0, 0, count, 0, len(content), 0, 1, major, minor, len(path), 0)
        output.write(b"070701" + "".join(f"{v:08x}" for v in fields).encode())
        output.write(path)
        output.write(bytes(-(110 + len(path)) % 4))
        output.write(content)
        output.write(bytes(-len(content) % 4))


def build(profile):
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    cache = target / "linux"
    cache.mkdir(parents=True, exist_ok=True)
    flags = "\x1f".join(f"--remap-path-prefix={path}={alias}" for path, alias in (
        (Path.home(), "/builder"), (ROOT, "/build/ivm"),
        (os.environ.get("CARGO_HOME", Path.home() / ".cargo"), "/cargo"),
    ))
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "ivm-guest-init",
                    "--target", TARGET, "--target-dir", target], cwd=ROOT, check=True,
                   env={**os.environ, "CARGO_ENCODED_RUSTFLAGS": flags,
                        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER": "rust-lld"})
    entries = {}
    for data in inputs(cache, profile):
        overlay(entries, data)
    entries["init"] = stat.S_IFREG | 0o755, (target / TARGET / "release/ivm-guest-init").read_bytes()
    entries["dev/console"] = stat.S_IFCHR | 0o600, b""
    entries["workspace"] = stat.S_IFDIR | 0o755, b""
    image = cache / f"dev-{profile}.cpio"
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as output:
        part = Path(output.name)
        try:
            write_cpio(output, entries)
            output.flush()
            part.replace(image)
        finally:
            part.unlink(missing_ok=True)
    with image.open("rb") as stream:
        digest = hashlib.sha256()
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    print(f"{digest.hexdigest()}  {image.name}", file=sys.stderr)
    return image


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=["minimal", "full"], default="full")
    print(build(parser.parse_args().profile))
