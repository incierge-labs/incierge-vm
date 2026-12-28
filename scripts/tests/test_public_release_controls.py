#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Falsifiable positive and negative controls for incierge-vm public release hygiene."""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "scripts"))
import scan_forensic as S  # noqa: E402

FAILED: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + (f" — {detail}" if not cond else ""))
    if not cond:
        FAILED.append(name)


def main() -> int:
    prereg_path = REPO / "docs/prereg.scan.md"
    lits_path = REPO / "config/literals.json"
    if not lits_path.exists():
        lits_path = REPO / "config/literals.example.json"

    prereg = S.load_prereg(prereg_path)
    lits = S.load_literals(lits_path)
    patterns, _empty = S.compile_patterns(prereg, lits)

    # 1. Positive controls from prereg + literals must fire (proves non-tautological scanner)
    controls = S.positive_controls(prereg, lits)
    check("C1 positive control set is non-empty", len(controls) >= 4, str(list(controls)))
    for cls, payload in sorted(controls.items()):
        got = S.scan_text(payload, patterns, "<control>")
        check(f"C2 positive control for {cls} fires", any(h["class"] == cls for h in got), cls)

    # 2. Negative control: ordinary technical prose must not fire
    clean_hits = S.scan_text("Hardware-isolated microVM execution on Apple Silicon.", patterns, "<clean>")
    check("C3 negative control clean prose produces zero hits", clean_hits == [], str(clean_hits[:2]))

    # 3. Binary fail-closed control: NUL-containing file must return rc=2 (undecidable/unscannable)
    with tempfile.TemporaryDirectory() as td:
        t = pathlib.Path(td)
        (t / "seed.bin").write_bytes(b"\x00\x48\xb8")
        rc_bin = S.main([
            "--root", str(t),
            "--prereg", str(prereg_path),
            "--literals", str(lits_path),
            "--paths", "seed.bin",
        ])
        check("C4 binary file is rejected fail-closed (rc=2)", rc_bin == 2, f"rc={rc_bin}")

    # 4. Full repository population scan must have 0 hits and 0 unscannable files
    files, population = S.all_paths(REPO)
    check("C5 repository population is non-empty", len(files) >= 400, f"{population}: {len(files)}")
    res = S.scan_paths(REPO, files, prereg, patterns)
    check("C6 repository has zero forensic hits", res["hits"] == [], str(res["hits"][:3]))
    check("C7 repository has zero unscannable files", res["unscannable"] == [], str(res["unscannable"][:3]))

    # 5. Hex-encoded fuzz regression seeds decode cleanly to non-empty byte sequences
    reg_files = sorted(p for p in (REPO / "fuzz/regressions").rglob("*") if p.is_file())
    check("C8 fuzz regression corpus has all 4 seed files", len(reg_files) == 4, str(len(reg_files)))
    for rf in reg_files:
        raw_txt = rf.read_text(encoding="utf-8").strip()
        decoded = bytes.fromhex(raw_txt)
        check(f"C9 regression seed {rf.name} decodes to bytes", len(decoded) > 0, rf.as_posix())

    # 6. Apache-2.0 licensing and cryptographic evidence self-tests pass
    check("C10 Apache-2.0 LICENSE and NOTICE exist", (REPO / "LICENSE").is_file() and (REPO / "NOTICE").is_file())
    for args in (
        ["fuzz", str(REPO / "state/fuzz_report.json"), "20"],
        ["self-test", str(REPO / "state/fuzz_report.json")],
        ["audit", "claude"],
        ["audit", "codex"],
    ):
        r = subprocess.run(
            [sys.executable, str(REPO / "scripts/check_evidence.py"), *args],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        check(f"C11 check_evidence {' '.join(args[:2])} passes", r.returncode == 0, r.stdout + r.stderr)

    print(f"\npublic-release-controls: FAIL {len(FAILED)}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
