#!/usr/bin/env python3
"""Run one Kani proof at a time and require witnesses for every cover goal."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROOFS = (
    ("ivm-vmm", "icfgr_trigger_policy", 2),
    ("ivm-vmm", "pending_byte_bounds", 2),
    ("ivm-proto", "bounded_field_roundtrip", 2),
    ("ivm-server", "quota_and_pins", 3),
)
# Include a specific relational change at both gate predicates, and all
# boolean mutations of the CAS eviction predicate. Scope to unit tests.
MUTATIONS = (
    ("ivm-devices", "gate.rs", r"replace != with == in .*check_commit\b", "gate::tests::"),
    ("ivm-vmm", "gic.rs", r"replace != with == in .*distributor_write\b", "gic::tests::"),
    ("ivm-server", "cas.rs", r"\bevictable\b", "cas::tests::"),
)


# Only inspect Rust code. Example attributes and macro calls in documentation
# or cover messages must neither add harnesses nor satisfy a witness count.
RUST_LITERAL = re.compile(
    r"""//[^\n]*|/\*|\b(?:b|c)?r(?P<hashes>#*)".*?"(?P=hashes)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])'""",
    re.S,
)
PROOF = re.compile(r"#\s*\[\s*kani\s*::\s*proof\s*\]")
FUNCTION = re.compile(r"(?:\s*#\s*\[[^\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?fn\s+(\w+)\s*\(\s*\)\s*\{")
COVER = re.compile(r"\bkani\s*::\s*cover\s*!")
BRACE = re.compile(r"[{}]")


def rust_code(source):
    start = 0
    while match := RUST_LITERAL.search(source, start):
        yield source[start:match.start()]
        yield " "
        start = match.end()
        if match[0] == "/*":
            depth = 1
            for delimiter in re.finditer(r"/\*|\*/", source[start:]):
                depth += 1 if delimiter[0] == "/*" else -1
                if not depth:
                    start += delimiter.end()
                    break
            else:
                raise ValueError("unterminated Rust block comment")
    yield source[start:]


def rust_sources(root):
    def unreadable(error):
        raise error

    for directory, _, files in os.walk(root / "crates", onerror=unreadable):
        folder = Path(directory)
        if "src" not in folder.relative_to(root / "crates").parts:
            continue
        for name in files:
            if name.endswith(".rs"):
                yield folder / name


def package_name(path):
    # Support the project's Python 3.10 floor without a TOML dependency.
    for parent in path.parents:
        manifest = parent.parent / "Cargo.toml"
        if parent.name == "src" and manifest.is_file():
            section = manifest.read_text(encoding="utf-8").partition("[package]")[2]
            section = re.split(r"(?m)^\s*\[", section, maxsplit=1)[0]
            match = re.search(r'''(?m)^\s*name\s*=\s*["']([^"']+)["']''', section)
            if match:
                return match[1]
            break
    raise ValueError(f"missing package name for {path}")


def discover_proofs(root):
    found = {}
    for path in rust_sources(root):
        source = path.read_text(encoding="utf-8")
        if "kani" not in source:
            continue
        code = "".join(rust_code(source))
        for proof in PROOF.finditer(code):
            signature = FUNCTION.match(code, proof.end())
            if not signature:
                raise ValueError(f"unrecognized Kani proof signature in {path}")
            key = (package_name(path), signature[1])
            if key in found:
                raise ValueError(f"duplicate Kani proof {key}")
            depth = 1
            for brace in BRACE.finditer(code, signature.end()):
                depth += 1 if brace[0] == "{" else -1
                if not depth:
                    found[key] = len(COVER.findall(code, signature.end(), brace.start()))
                    break
            else:
                raise ValueError(f"unterminated Kani proof {key}")
    return found


def check_proofs(root, proofs):
    found = discover_proofs(root)
    expected = {(package, name): covers for package, name, covers in proofs}
    if found != expected or len(expected) != len(proofs):
        raise ValueError(f"Kani proof inventory mismatch: found {found}, expected {proofs}")


def check_kani(output, expected=None):
    verdicts = [line.strip() for line in output.splitlines() if "VERIFICATION:-" in line]
    lines = [line.strip() for line in output.splitlines() if "cover properties" in line]
    if verdicts != ["VERIFICATION:- SUCCESSFUL"] or len(lines) != 1:
        raise ValueError("expected one successful proof and one cover summary")
    match = re.fullmatch(r"\*\* (\d+) of (\d+) cover properties satisfied\.?", lines[0])
    if not match:
        raise ValueError("unrecognized cover summary")
    satisfied, total = map(int, match.groups())
    if not total or satisfied != total or (expected is not None and total != expected):
        raise ValueError(f"incomplete witnesses ({satisfied}/{total}, expected {expected})")
    return total


def run(args, env):
    print("+", shlex.join(args), flush=True)
    result = subprocess.run(args, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    print(result.stdout, flush=True)
    result.check_returncode()
    return result.stdout


def mutants(env):
    # A fresh output directory for each package prevents a previous catch
    # from satisfying the current run. Sign each mutated test before entry.
    for package, file, pattern, tests in MUTATIONS:
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
            runner = Path(work) / "sign-and-run"
            runner.write_text('#!/bin/sh\nset -eu\n'
                              f'codesign --force --sign - --entitlements {shlex.quote(str(ROOT / "entitlements.plist"))} "$1"\n'
                              'exec "$@"\n')
            runner.chmod(0o700)
            local = dict(env, TMPDIR=work, CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER=str(runner))
            # cargo-mutants uses an isolated workspace and target per job.
            local.pop("CARGO_TARGET_DIR", None)
            path = f"crates/{package}/src/{file}"
            base = ["cargo", "mutants", "--timeout", "120", "--file", path, "--re", pattern, "--output", work]
            listed = run(base + ["--list"], local)
            names = {line.strip() for line in listed.splitlines() if line.startswith(path + ":")}
            if not names:
                raise ValueError(f"no mutations generated for {path} {pattern}")
            run(base + ["--", "--lib", "--", tests, "--test-threads=1"], local)
            caught = (Path(work) / "mutants.out" / "caught.txt").read_text()
            if set(caught.splitlines()) != names:
                raise ValueError(f"not every selected mutation was caught in {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kani", action="store_true")
    parser.add_argument("--mutants", action="store_true")
    args = parser.parse_args()
    if not (args.kani or args.mutants):
        parser.error("select --kani and/or --mutants")
    check_proofs(ROOT, PROOFS)
    (ROOT / "target").mkdir(exist_ok=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target"), CARGO_TERM_COLOR="never",
               NO_COLOR="1")
    if args.kani:
        kani_env = dict(env, CARGO_PROFILE_DEV_OPT_LEVEL="0")
        for package, proof, covers in PROOFS:
            out = run(["cargo", "kani", "-p", package, "--lib", "--harness", proof], kani_env)
            check_kani(out, covers)
    if args.mutants:
        mutants(env)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Tier 1 incomplete: {error}")
