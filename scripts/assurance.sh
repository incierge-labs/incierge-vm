#!/usr/bin/env bash
# Copy the records of the last run of the assurance tests (see scripts/verify_gate.sh) to
# state/, where they are kept. Nothing is copied unless all of it is there and complete, was
# written by one run of the gate, and is about the source that is there now.
set -euo pipefail

cd "$(dirname "$0")/.."
# Check PRIO_DARWIN_PROCESS and thread QoS before handling campaign records.
python3 -B scripts/check_foreground.py
export MallocSpaceEfficient=1
SOURCE=$(python3 -B scripts/evidence.py campaign)
python3 - target/assurance state "$SOURCE" <<'PYTHON'
import hashlib, json, math, pathlib, shutil, sys

source, state = map(pathlib.Path, sys.argv[1:3])
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()

def check(is_fine, what):
    if not is_fine:
        sys.exit(f"FAIL: {what}")

# The gate writes this after all tests have passed, so whatever was replaced or added since is
# of another run, and so is everything if it stopped before.
campaign_file = source / "campaign.json"
check(campaign_file.is_file(), f"there is no {campaign_file}: no run of scripts/verify_gate.sh has passed all tests")
campaign = json.loads(campaign_file.read_text())
check(campaign["source_sha256"] == sys.argv[3], "the records are about other source")
there = {p.name: digest(p) for p in source.iterdir() if p.is_file() and p != campaign_file}
of_others = sorted(name for name, _ in there.items() ^ campaign["files"].items())
check(not of_others, f"these are of another run: {sorted(set(of_others))}")

campaigns = {}
for name, planned in (("machines", 10_000), ("snapshots", 1_000)):
    summary = json.loads((source / f"{name}.json").read_text())
    log = source / f"{name}.csv"
    rows = log.read_text().splitlines()[1:]
    check(summary["log_sha256"].endswith(digest(log)), f"{log} is of another run")
    check([int(r.split(",", 1)[0]) for r in rows] == list(range(planned)), f"{log}: attempts are missing")
    check(all(r.endswith(",ok") for r in rows) and not summary["violations"], f"{name} has violations")
    held = source / f"{name}_held.csv"
    check(summary["held_sha256"].endswith(digest(held)), f"{held} is of another run")
    # Judged once more, by other code: weighed before the first attempt and after each, and in
    # the end there is no more of anything than there ever was.
    header, *lines = (line.split(",") for line in held.read_text().splitlines())
    weighed = [dict(zip(header, map(int, line))) for line in lines]
    check([w["attempts"] for w in weighed] == list(range(planned + 1)), f"{held}: it was not weighed each time")
    exact = ["descriptors", "ports", "regions", "mapped", "own blocks", "own bytes", "heap blocks", "heap bytes"]
    # A reading that was replaced while the process settled is only in the column with the least.
    columns = [c for k in exact for c in (k, f"least {k}")]
    check(all(c in w for w in weighed for c in columns), f"{held}: columns are missing")
    for field in ("system_compressor_bytes", "vm_compressor_mode"):
        check(all(w.get(field, -1) >= 0 for w in weighed), f"{held}: incomplete {field} telemetry")
        for key, sample in [("held_before", 0), ("held_halfway", len(weighed) // 2), ("held_after", -1)]:
            check(summary["report"][key].get(field) == weighed[sample][field], f"{held}: {key} {field} mismatch")
    least = {k: min(min(w[k], w.get(f"least {k}", w[k])) for w in weighed) for k in exact}
    leaked = [k for k in exact if weighed[-1][k] > least[k]]
    check(not leaked, f"{name} leaks {leaked}")
    above = [k for k in exact if any(w[f"least {k}"] > w[k] for w in weighed)]
    check(not above, f"{held}: the least is more than what there was of {above}")
    said = summary["report"]["held_least"]
    differs = [k for k in exact if said[k.replace(" ", "_")] != least[k]]
    check(not differs, f"{name}: the summary has another least of {differs}")
    campaigns[name] = summary

catalog_file = state / "fault_catalog.json"
catalog = json.loads(catalog_file.read_text())["scenarios"]
records = []
for family in dict.fromkeys(s["family"] for s in catalog):
    report = json.loads((source / f"faults-{family}.json").read_text())
    check(report["catalog"].endswith(digest(catalog_file)), f"{family} was run with another catalog")
    records += report["records"]
check([r["id"] for r in records] == [s["id"] for s in catalog], "scenarios are missing")

def counted(n):
    return type(n) is int and n > 0

# That a record names no failure is not enough. It has to say what makes it a success.
for r, s in zip(records, catalog):
    who = f"scenario {s['id']}"
    check(r["failures"] == [], f"{who} has failed: {r['failures']}")
    check(r["family"] == s["family"], f"{who} is recorded in another family")
    check(r["expected"] == s["expected_outcome"], f"{who} was run with another expectation")
    check(r["observed"] == r["expected"], f"{who}: observed {r['observed']}, not {r['expected']}")
    check(r["deadline_ms"] == s["recovery_deadline_ms"], f"{who} was run with another deadline")
    elapsed = r["elapsed_ms"]
    is_time = type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= 0
    check(is_time and elapsed <= r["deadline_ms"], f"{who} took {elapsed} ms")
    check(counted(r["controls"]), f"{who} has no control")
    check(counted(r["invariants"]), f"{who} has checked no invariant")
properties = json.loads((source / "properties.json").read_text())
check(properties["sequences"] >= 1000 and properties["violations"] == 0, "sequences are missing")

for name in campaigns:
    shutil.copyfile(source / f"{name}.csv", state / f"endurance_{name}.csv")
    shutil.copyfile(source / f"{name}_held.csv", state / f"endurance_{name}_held.csv")
def write(name, value):
    (state / name).write_text(json.dumps(value, indent=1) + "\n")
write("endurance_report.json", campaigns)
write("fault_report.json", {"catalog_sha256": digest(catalog_file), "passed": len(records), "records": records})
write("property_report.json", properties)
print(f"{len(records)} faults, {properties['sequences']} sequences, {len(campaigns)} campaigns")
PYTHON
