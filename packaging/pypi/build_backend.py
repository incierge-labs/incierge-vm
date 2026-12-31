# SPDX-License-Identifier: Apache-2.0
"""PEP 517 wheel builder for the three precompiled, Python-ABI-independent tools."""
import base64
import hashlib
import os
from pathlib import Path
import re
import stat
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parent
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
PLATFORMS = {
    "linux-x86_64": "manylinux_2_39_x86_64",
    "linux-aarch64": "manylinux_2_39_aarch64",
    "macos-arm64": "macosx_14_0_arm64",
    "macos-x86_64": "macosx_14_0_x86_64",
    "windows-x86_64": "win_amd64",
}


def release_version(value):
    match = re.fullmatch(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-?rc(0|[1-9][0-9]*))?", value)
    if not match:
        raise ValueError("expected X.Y.Z or X.Y.Z-rcN")
    major, minor, patch, rc = match.groups()
    return f"{major}.{minor}.{patch}" + (f"rc{rc}" if rc else "")


def binaries(directory, target):
    if target not in PLATFORMS or ".." in directory.parts or directory.is_symlink():
        raise ValueError("invalid target or binary directory")
    files = {}
    for tool in ("ivm-viewer", "ivm-experience", "ivm-stage"):
        name = tool + (".exe" if target == "windows-x86_64" else "")
        path = directory / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or not info.st_size or info.st_nlink != 1:
            raise ValueError(f"expected a nonempty, unshared regular binary: {name}")
        if os.name == "posix" and target != "windows-x86_64":
            if not info.st_mode & stat.S_IXUSR or info.st_mode & 0o7022:
                raise ValueError(f"unsafe executable permissions: {name}")
        files[name] = path.read_bytes()
    return files


def add_zip(archive, name, body, mode=0o644):
    entry = zipfile.ZipInfo(name)
    entry.create_system = 3
    entry.external_attr = (stat.S_IFREG | mode) << 16
    archive.writestr(entry, body, compress_type=zipfile.ZIP_DEFLATED)


def wheel(output, target, version, files):
    tag = "py3-none-" + PLATFORMS[target]
    dist = PROJECT["name"].replace("-", "_") + "-" + release_version(version)
    filename = f"{dist}-{tag}.whl"
    info = dist + ".dist-info/"
    records = []
    with zipfile.ZipFile(output / filename, "w") as archive:
        def put(name, body, mode=0o644):
            add_zip(archive, name, body, mode)
            digest = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b"=")
            records.append(f"{name},sha256={digest.decode()},{len(body)}\n")

        put("ivm_tools/__init__.py", (ROOT / "ivm_tools/__init__.py").read_bytes())
        for name, body in files.items():
            put("ivm_tools/bin/" + name, body, 0o755)
        put(info + "METADATA", (
            f"Metadata-Version: 2.4\nName: {PROJECT['name']}\nVersion: {release_version(version)}\n"
            f"Summary: {PROJECT['description']}\nRequires-Python: {PROJECT['requires-python']}\n"
            f"License-Expression: {PROJECT['license']}\nLicense-File: LICENSE\n"
            "Description-Content-Type: text/markdown\n\n"
            + (ROOT / PROJECT["readme"]).read_text(encoding="utf-8")
        ).encode())
        for name in ("LICENSE", "NOTICE"):
            put(info + "licenses/" + name, (ROOT.parents[1] / name).read_bytes())
        put(info + "WHEEL", (
            f"Wheel-Version: 1.0\nGenerator: ivm\nRoot-Is-Purelib: false\nTag: {tag}\n"
        ).encode())
        scripts = "".join(f"{k} = {v}\n" for k, v in PROJECT["scripts"].items())
        put(info + "entry_points.txt", ("[console_scripts]\n" + scripts).encode())
        add_zip(archive, info + "RECORD", ("".join(records) + info + "RECORD,,\n").encode())
    return filename


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    target = os.environ["IVM_TARGET"]
    files = binaries(Path(os.environ["IVM_BIN_DIR"]), target)
    version = PROJECT["version"]
    if release_version(os.environ.get("IVM_VERSION", version)) != version:
        raise ValueError("IVM_VERSION must match pyproject.toml")
    return wheel(Path(wheel_directory), target, version, files)
