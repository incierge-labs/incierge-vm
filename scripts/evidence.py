"""What the evidence of the defensive campaign is about: a digest of the audited source.

Evidence that was made from other source than what is there now says nothing, so whoever
checks it compares these.

    scripts/evidence.py               the digest of the audited source
    scripts/evidence.py campaign      of that and of all tests of the crates: what the
                                      records of the assurance tests are about
"""

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Holistic repository scope: all 16 workspace crates, both Swift bridges, and fuzz suite,
# with everything that decides how they are built. An entry is a directory or a single file.
SCOPE = [
    "Cargo.toml",
    "Cargo.lock",
    "crates/ivm-assurance/Cargo.toml",
    "crates/ivm-assurance/src",
    "crates/ivm-attest/Cargo.toml",
    "crates/ivm-attest/build.rs",
    "crates/ivm-attest/src",
    "crates/ivm-bench/Cargo.toml",
    "crates/ivm-bench/src",
    "crates/ivm-compare/Cargo.toml",
    "crates/ivm-compare/src",
    "crates/ivm-devices/Cargo.toml",
    "crates/ivm-devices/src",
    "crates/ivm-driver/Cargo.toml",
    "crates/ivm-driver/build.rs",
    "crates/ivm-driver/src",
    "crates/ivm-guest-init/Cargo.toml",
    "crates/ivm-guest-init/src",
    "crates/ivm-guest-kernel/Cargo.lock",
    "crates/ivm-guest-kernel/Cargo.toml",
    "crates/ivm-guest-kernel/build.rs",
    "crates/ivm-guest-kernel/linker.ld",
    "crates/ivm-guest-kernel/os.ld",
    "crates/ivm-guest-kernel/src",
    "crates/ivm-guest-user/Cargo.lock",
    "crates/ivm-guest-user/Cargo.toml",
    "crates/ivm-guest-user/build.rs",
    "crates/ivm-guest-user/lib",
    "crates/ivm-guest-user/src",
    "crates/ivm-guest-user/user.ld",
    "crates/ivm-lifecycle/Cargo.toml",
    "crates/ivm-lifecycle/src",
    "crates/ivm-linux-init/Cargo.lock",
    "crates/ivm-linux-init/Cargo.toml",
    "crates/ivm-linux-init/build.rs",
    "crates/ivm-linux-init/src",
    "crates/ivm-oracle/Cargo.toml",
    "crates/ivm-oracle/src",
    "crates/ivm-proto/Cargo.toml",
    "crates/ivm-proto/src",
    "crates/ivm-server/Cargo.toml",
    "crates/ivm-server/build.rs",
    "crates/ivm-server/src",
    "crates/ivm-supervisor/Cargo.toml",
    "crates/ivm-supervisor/src",
    "crates/ivm-vmm/Cargo.toml",
    "crates/ivm-vmm/src",
    "swift/build_bridge.rs",
    "swift/enclave-bridge",
    "swift/vz-bridge/Sources",
    "swift/vz-bridge/include",
    "fuzz/Cargo.lock",
    "fuzz/Cargo.toml",
    "fuzz/src",
    "fuzz/fuzz_targets",
    "fuzz/tests",
    "fuzz/regressions",
]
# Inputs in binary. They are part of the digest, and are executed, but nobody can review them.
BINARY = "fuzz/regressions"


def files(root=ROOT, scope=None):
    """All files of the scope. An entry that is not there is an error: otherwise the digest
    would silently be about less than it says."""
    found = set()
    for part in SCOPE if scope is None else scope:
        path = root / part
        if path.is_file():
            found.add(path)
        elif path.is_dir():
            found.update(p for p in path.rglob("*") if p.is_file() and p.name != ".DS_Store")
        else:
            raise FileNotFoundError(f"{part} is in the scope of the evidence, but not in {root}")
    return sorted(p.relative_to(root).as_posix() for p in found)


def digest(root=ROOT, scope=None):
    total = hashlib.sha256()
    for name in files(root, scope):
        body = hashlib.sha256((root / name).read_bytes()).hexdigest()
        total.update(f"{body}  {name}\n".encode())
    return total.hexdigest()


def campaign(root=ROOT):
    """The digest of what the assurance tests are compiled from and judged by."""
    tests = [p.relative_to(root).as_posix() for p in (root / "crates").glob("*/tests") if p.is_dir()]
    return digest(root, [*SCOPE, *tests, "state/fault_catalog.json"])


def within(name, scope):
    """Whether a file is one of the entries, or in one that is a directory."""
    return any(name == entry or name.startswith(entry + "/") for entry in scope)


def area(text, root=ROOT):
    """The path that a tool has named, relative to the repository."""
    path = str(text).strip().strip("`").removeprefix(f"{root}/").removeprefix("./")
    return path.rstrip("/")


def unread(areas, names, scope=None, root=ROOT):
    """The files among `names` that an audit does not say it has read. A directory stands for
    what is in it, but only one that was assigned or is within such a one. A path with any
    remark, such as a range of lines, is none: nobody knows whether all of the file was read."""
    scope = SCOPE if scope is None else scope
    said = {a for a in (area(text, root) for text in areas) if within(a, scope)}
    return [name for name in names if not within(name, [BINARY]) and not within(name, said)]


if __name__ == "__main__":
    match sys.argv[1:]:
        case []:
            print(digest())
        case ["campaign"]:
            print(campaign())
        case _:
            sys.exit(__doc__)
