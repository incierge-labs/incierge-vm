#!/usr/bin/env python3
"""Compare local release projections. This command never publishes or repairs evidence."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import evidence
import scan_forensic
from render_phase0_doc import require, table, unique

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "state/v0_1_release_manifest.json"
DOC = "docs/V0_1_RELEASE_SYNC_AND_LIMITATIONS.md"
REPORTS = ("fuzz_report", "endurance_report", "fault_report", "cvp/claude", "cvp/codex",
           "phase0_hardware_assumptions_m1", "phase0_hardware_assumptions_m5max")
LOCAL_ONLY_PATHS = ["docs/NEXT_VERSION_ENGINEERING_BLUEPRINT.md"]
PRIVATE = {*LOCAL_ONLY_PATHS, "AGENTS.md", "docs/HANDOFF_V0_1_SELF_HOSTING.md",
           "docs/V0_1_SELF_HOSTING_AND_FORMAL_ASSURANCE.md",
           "docs/PHASE0_PREFLIGHT_AND_V0_1_SPEC.md", MANIFEST, DOC}
PRIVATE_STATE = ("state/phase0_", "state/v0_1_")
VERSION = "v0.1.0-rc1"
RECEIPTS = {
    "paired_acceptance": "M1 and M5 Max paired acceptance",
    "tier1": "Tier 1",
    "campaign_and_cvp": "current campaign and CVP",
    "substrate_boot": "sealed substrate and independent boot",
}
RECEIPT_DIR = "state/v0_1_receipts"
HUMAN_GATES = dict.fromkeys(("external_publication", "public_github_release", "production_deploy"),
                           "human-gated")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def load(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def measure(root):
    records = {}
    hashes = {}
    for key in REPORTS:
        name = f"state/{key}.json"
        raw = (root / name).read_bytes()
        hashes[name] = sha(raw)
        records[key] = json.loads(raw, object_pairs_hook=unique)
    fuzz, cycles, faults = (records[k] for k in REPORTS[:3])
    require(fuzz["total_executions"] == sum(t["executions"] for t in fuzz["targets"].values()),
            "inconsistent fuzz total")
    require(faults["passed"] == sum(not r["failures"] and r["observed"] == r["expected"]
                                     for r in faults["records"]), "inconsistent fault total")
    metrics = {"fuzz_executions": fuzz["total_executions"], "fuzz_targets": len(fuzz["targets"]),
               "faults_passed": faults["passed"], "faults_attempted": len(faults["records"])}
    for group in ("machines", "snapshots"):
        trial = cycles[group]["report"]
        require(trial["attempts"] == trial["succeeded"] + trial["failed"], "endurance totals")
        for field in ("attempts", "succeeded", "p50_us", "p95_us"):
            metrics[f"{group}_{field}"] = trial[field]
    for chip in ("m1", "m5max"):
        report = records["phase0_hardware_assumptions_" + chip]
        metrics[chip + "_counter_hz"] = report["q1"]["counters"]["cntfrq_el0_hz"]
        samples = report["q3"]["default_standalone"]["samples"]
        require([samples[i]["iteration"] for i in (1, -1)] == [2, 1000], "Q3 sample range")
        for key in ("system_compressor_bytes", "phys_footprint"):
            metrics[chip + "_" + key + "_delta"] = samples[-1][key] - samples[1][key]
    sources = {key: records[key]["source_sha256"] for key in ("fuzz_report", "cvp/claude", "cvp/codex")}
    return {"evidence_sha256": hashes, "measurement_sources": sources, "incierge.jp": metrics}


def population(root):
    output = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others",
                                      "--exclude-standard"], cwd=root)
    if not output:
        return scan_forensic.all_paths(root)[0]
    return sorted(set(output.decode().strip("\0").split("\0")))


def has_private_inputs(root):
    """One remaining projection input is enough to require the full private checks."""
    for directory in ("state", "docs"):
        try:
            for path in (root / directory).iterdir():
                name = path.relative_to(root).as_posix()
                if name in PRIVATE or name.startswith(PRIVATE_STATE):
                    return True
        except FileNotFoundError:
            continue
    return False


def inventory(root, names):
    public, excluded = {}, []
    for name in names:
        if name in PRIVATE or name.startswith(PRIVATE_STATE):
            excluded.append(name)
            continue
        path = root / name
        require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 5 << 20,
                f"unpublishable file {name}")
        require(name != "config/literals.json" and not name.endswith((".raw", ".img")) and ".cpio" not in path.name
                and not path.name.startswith("vmlinux") and "target" not in Path(name).parts,
                f"private file in release {name}")
        public[name] = sha(path.read_bytes())
    require(public and all(p in public for p in ("Cargo.lock", "README.md", "LICENSE", "NOTICE")),
            "incomplete public inventory")
    return {"files": public, "excluded": sorted(set(excluded) | {MANIFEST, DOC})}


def propose(root, data, names):
    # Emit a review candidate only. Retain the operator's baseline, hold and
    # limitations. Neither rendering nor checking updates any measured value.
    private = dict(data["private"], source_sha256=evidence.digest(root),
                   contract_sha256=sha((root / "state/v0_1_acceptance_contract.json").read_bytes()))
    return dict(data, local_only_paths=LOCAL_ONLY_PATHS, private=private,
                public=inventory(root, names), **measure(root))


def validate_freeze(root, freeze, private):
    # The manifest can pin an independently issued receipt, never redefine
    # which receipts are required or designate an arbitrary evidence path.
    require(isinstance(freeze, dict) and isinstance(freeze.get("receipt_sha256"), dict),
            "missing freeze receipt inventory")
    pins = freeze["receipt_sha256"]
    require(pins.keys() <= RECEIPTS.keys(), "unknown freeze receipt")
    missing = [label for name, label in RECEIPTS.items() if name not in pins]
    expected = dict(HUMAN_GATES, status="held" if missing else "verified",
                    missing_receipts=missing, receipt_sha256=pins)
    require(freeze == expected, "unverified freeze claim or changed publication gate")
    directory = root / RECEIPT_DIR
    for name, pin in pins.items():
        path = directory / f"{name}.json"
        require(path.is_file() and not path.is_symlink() and path.resolve() == root.resolve() / RECEIPT_DIR / path.name,
                f"missing freeze receipt {name}")
        raw = path.read_bytes()
        require(sha(raw) == pin, f"changed freeze receipt {name}")
        receipt = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(receipt, dict) and receipt.get("receipt") == name
                and receipt.get("release") == VERSION and receipt.get("status") == "verified"
                and receipt.get("source_sha256") == private["source_sha256"]
                and receipt.get("contract_sha256") == private["contract_sha256"],
                f"invalid or stale freeze receipt {name}")


def validate(root, manifest, names, document=None):
    require(set(manifest) == {"release", "private", "public", "local_only_paths", "incierge.jp",
                              "evidence_sha256",
                              "measurement_sources", "known_limitations_and_unmet_items", "freeze"},
            "release schema drift")
    require(manifest["release"] == VERSION, "release version")
    require(manifest["local_only_paths"] == LOCAL_ONLY_PATHS
            and all(name in names and (root / name).is_file() and not (root / name).is_symlink()
                    for name in LOCAL_ONLY_PATHS), "local-only path drift")
    expected = measure(root)
    for key in expected:
        require(canonical(manifest[key]) == canonical(expected[key]), f"{key} drift")
    if document is not None:
        compare(manifest, document)
    require(manifest["public"] == inventory(root, names), "public file manifest drift")
    private = manifest["private"]
    require(set(private) == {"base_revision", "source_sha256", "contract_sha256"}
            and private["source_sha256"] == evidence.digest(root)
            and private["contract_sha256"] == sha((root / "state/v0_1_acceptance_contract.json").read_bytes()),
            "private source drift")
    require(re.fullmatch("[a-f0-9]{40}", private["base_revision"])
            and subprocess.run(["git", "merge-base", "--is-ancestor", private["base_revision"], "HEAD"],
                               cwd=root).returncode == 0, "revision is outside local lineage")
    limitations = manifest["known_limitations_and_unmet_items"]
    require(isinstance(limitations, list) and limitations
            and all(isinstance(item, str) and item.strip() for item in limitations), "missing limitations")
    validate_freeze(root, manifest["freeze"], private)


def render(data):
    public = data["public"]
    private = data["private"]
    freeze = data["freeze"]
    status = "is on hold" if freeze["status"] == "held" else "has verified local freeze receipts"
    lines = [f"# {data['release']} release sync and limitations",
             f"This local candidate {status}. Public GitHub release and production deployment "
             "each require human approval.",
             "## Private baseline",
             table(["Input", "Identity"], sorted(private.items())),
             "## Public candidate",
             f"The manifest lists {len(public['files'])} files by name and SHA-256. "
             f"The canonical file map hashes to `{sha(canonical(public['files']))}`. "
             "The export also generates a public `AGENTS.md` with rules 1 through 6.",
             "Excluded from the candidate\n\n" + "\n".join(f"- `{p}`" for p in public["excluded"]),
             "## incierge.jp measurement projection",
             "These are recorded baseline observations. The Q3 deltas cover iterations 2 to 1000. "
             "System compressor usage includes other processes. Physical footprint is process-local.",
             table(["Metric", "Recorded value"], sorted(data["incierge.jp"].items())),
             "## Evidence",
             table(["File", "SHA-256"], sorted(data["evidence_sha256"].items())),
             table(["Campaign", "Measured source SHA-256"], sorted(data["measurement_sources"].items())),
             "## Known limitations and unmet items",
             "\n".join(f"- {s}" for s in data["known_limitations_and_unmet_items"]),
             "## Freeze receipts",
             f"Each verified JSON receipt in `{RECEIPT_DIR}/` binds its file stem in `receipt`, "
             "the release, status, source SHA-256 and contract SHA-256. The manifest pins its file digest.",
             table(["Receipt", "Requirement", "SHA-256"], [
                 (name, label, freeze["receipt_sha256"].get(name, "Missing"))
                 for name, label in RECEIPTS.items()]),
             "The scanner uses the configured literal list when present. The example list provides "
             "a local check only. External comparison and publication require separate approval.",
             f"Canonical release JSON SHA-256 `{sha(canonical(data))}`"]
    return ("\n\n".join(lines) + "\n").encode()


def compare(data, actual):
    require(render(data) == actual, "release Markdown drift")


def self_test(root, data, names):
    for key in ("incierge.jp", "evidence_sha256", "measurement_sources", "public", "freeze",
                "local_only_paths"):
        bad = copy.deepcopy(data)
        if key == "local_only_paths":
            bad[key].append("README.md")
        else:
            bad[key].pop(next(iter(bad[key])))
        try:
            validate(root, bad, names)
        except ValueError:
            continue
        raise ValueError(f"accepted incomplete {key}")
    try:
        compare(data, render(data) + b"drift")
    except ValueError:
        return
    raise ValueError("accepted stale projection")


def scan(root, names):
    literals = root / "config/literals.json"
    if not literals.exists():
        literals = root / "config/literals.example.json"
    print("Forensic vocabulary", literals.name, flush=True)
    subprocess.run([sys.executable, "-B", root / "scripts/scan_forensic.py", "--root", root,
                    "--literals", literals, "--paths", *names], check=True)


def public_agents(root):
    path = root / "AGENTS.md"
    require(not path.is_symlink(), "invalid AGENTS.md")
    body = re.split(rb"(?m)^(?:## +)?7\.", path.read_bytes(), maxsplit=1)[0].rstrip() + b"\n"
    require(re.findall(rb"(?m)^(?:## +)?(\d+)\.", body) == [b"1", b"2", b"3", b"4", b"5", b"6"]
            and b"Session Continuity" not in body, "expected six public AGENTS.md rules")
    return body


def export_public(root, files, destination):
    """Stage and verify the complete export before making it visible at destination."""
    resolved = destination.resolve()
    require(not any(resolved.is_relative_to(root / entry) for entry in evidence.SCOPE),
            "cannot export into the evidence scope")
    require(not destination.is_symlink() and
            (not destination.exists() or (destination.is_dir() and not any(destination.iterdir()))),
            "export destination must be absent or an empty directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp)
        for name, digest in files.items():
            dest = stage / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(root / name, dest)
            require(sha(dest.read_bytes()) == digest, f"export digest mismatch for {name}")
        (stage / "AGENTS.md").write_bytes(public_agents(root))
        actual = {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()}
        require(actual == files.keys() | {"AGENTS.md"} and not has_private_inputs(stage),
                "unexpected or private files in export")
        stage.replace(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    for option in ("--check", "--render", "--self-test", "--propose"):
        group.add_argument(option, action="store_true")
    group.add_argument("--export", type=Path, metavar="DIR",
                       help="verify and export the public candidate to a new or empty directory")
    args = parser.parse_args()
    data = load(ROOT / MANIFEST)
    names = population(ROOT)
    if args.propose:
        print(json.dumps(propose(ROOT, data, names), indent=2, ensure_ascii=False))
        return
    path = ROOT / DOC
    validate(ROOT, data, names, None if args.render else path.read_bytes())
    if args.render:
        path.write_bytes(render(data))
    compare(data, path.read_bytes())
    if args.self_test:
        self_test(ROOT, data, names)
    scan(ROOT, sorted(set(names) | {DOC}))
    # The scan can take longer than a build. A passing result must still
    # refer to the same inputs when the command returns.
    require(canonical(load(ROOT / MANIFEST)) == canonical(data), "manifest changed during scan")
    validate(ROOT, data, population(ROOT), path.read_bytes())
    if args.export is not None:
        export_public(ROOT, data["public"]["files"], args.export)
        print(f"Public candidate exported to {args.export}")
    print(f"Local release sync verified. Freeze {data['freeze']['status']}.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError, IndexError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Release sync failed — {exc}")
