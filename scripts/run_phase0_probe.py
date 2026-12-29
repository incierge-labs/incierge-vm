#!/usr/bin/env python3
"""Build and sign the native probe, then measure each case in a fresh process."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target"
BINARY = TARGET / "debug/examples/phase0_probe"
ALLOCATORS = ("mmap_anonymous", "mach_vm_allocate", "hv_vm_allocate")
TRIALS = {
    "default_standalone": ("cycles", {}),
    "default_after_prior_activity": ("cycles-warm", {}),
    "malloc_max_magazines_1": ("cycles", {"MallocMaxMagazines": "1"}),
    "malloc_space_efficient_1": ("cycles", {"MallocSpaceEfficient": "1"}),
}
BOUND = 2_097_152


def output(*args, env=None, timeout=600):
    return subprocess.check_output(args, cwd=ROOT, text=True, env=env, timeout=timeout).strip()


def host_metadata():
    def sysctl(key):
        return output("sysctl", "-n", key)

    if (platform.system(), platform.machine()) != ("Darwin", "arm64") or sysctl("kern.hv_support") != "1":
        raise RuntimeError("Apple Silicon with Hypervisor.framework is required")
    if int(sysctl("hw.pagesize")) != 16384:
        raise RuntimeError("Q2 requires 16 KiB pages")
    return {
        "chip_brand": sysctl("machdep.cpu.brand_string"),
        "core_count": int(sysctl("hw.physicalcpu")),
        "ram_bytes": int(sysctl("hw.memsize")),
        "page_size": 16384,
        "productVersion": output("sw_vers", "-productVersion"),
        "buildVersion": output("sw_vers", "-buildVersion"),
        "rustc": output("rustc", "--version"),
        "git_head_sha": output("git", "rev-parse", "HEAD"),
    }


def source_digest(root=ROOT):
    """Include local probe edits, excluding Finder and AppleDouble metadata."""
    names = subprocess.check_output([
        "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
        "--", "Cargo.*", "crates", "scripts/fetch_linux.sh",
        "scripts/run_phase0_probe.py", "entitlements.plist",
    ], cwd=root)
    digest = hashlib.sha256()
    for raw in sorted(names.split(b"\0")):
        name = Path(os.fsdecode(raw))
        if not raw or name.name == ".DS_Store" or name.name.startswith("._"):
            continue
        digest.update(raw + b"\0" + hashlib.sha256((root / name).read_bytes()).digest())
    return digest.hexdigest()


def wake_summary(values):
    if len(values) != 20 or any(type(v) not in (float, int) or not math.isfinite(v) or v <= 0 for v in values):
        raise ValueError("incomplete wake trial")
    return {
        "raw_ms": values, "median_ms": statistics.median(values),
        "p95_ms": sorted(values)[18],  # nearest rank, ceil(0.95 * 20)
        "max_ms": max(values), "exceeded_25ms_count": sum(v > 25 for v in values),
    }


WAKE_ARMS = ("inherited", "user_interactive", "taskpolicy_b")
QOS_CLASSES = {"QOS_CLASS_" + name for name in (
    "USER_INTERACTIVE", "USER_INITIATED", "DEFAULT", "UTILITY", "BACKGROUND", "UNSPECIFIED"
)}


def wake_order(pair):
    # Mirror the inherited reference too. Removing it leaves AB BA x 10.
    return WAKE_ARMS if pair % 2 == 0 else WAKE_ARMS[::-1]


def summarize_wake(arm, readings):
    for pair, sample in enumerate(readings):
        if sample["pair"] != pair + 1 or sample["position"] != wake_order(pair).index(arm) + 1:
            raise ValueError("incorrect wake order")
        if sample["darwin_bg"] is not (arm == "taskpolicy_b"):
            raise ValueError("PRIO_DARWIN_PROCESS disagrees with requested wake policy")
        if sample["thread_qos_class"] not in QOS_CLASSES:
            raise ValueError("invalid pthread QoS")
        if arm == "user_interactive" and (sample["thread_qos_class"], sample["relative_priority"]) != (
                "QOS_CLASS_USER_INTERACTIVE", 0):
            raise ValueError("foreground pthread QoS readback failed")
    return {**wake_summary([r["elapsed_ms"] for r in readings]), "readings": readings}


def wake_trials(run):
    rows = {name: [] for name in WAKE_ARMS}
    for pair in range(20):
        for position, arm in enumerate(wake_order(pair), 1):
            mode = "wake-interactive" if arm == "user_interactive" else "wake"
            result = run(mode, background=arm == "taskpolicy_b")
            rows[arm].append(dict(result, pair=pair + 1, position=position))
    return {arm: summarize_wake(arm, samples) for arm, samples in rows.items()}


def allocator_trials(run, kind):
    result = {}
    for path in ("direct", "entry"):
        sample = run(f"alloc-{path}-{kind}")
        fact = f"{path}_remap_cow_shared"
        result[fact] = sample.pop(fact)
        result[path] = sample
    return result


def summarize_cycles(result):
    samples = result["samples"]
    if [s["iteration"] for s in samples] != [0, 2, 10, 100, 500, 1000]:
        raise ValueError("missing cycle observation")
    first, base, _, warm, steady, last = samples
    for s in samples + [result["peak"]]:
        if s["anonymous"] != s["internal"] + s["internal_compressed"]:
            raise ValueError("inconsistent anonymous ledger")
        if s["phys_footprint"] > result["peak"]["phys_footprint"]:
            raise ValueError("inconsistent peak")
    return {
        **result,
        "pass_original_2mib_bound": last["anonymous"] - base["anonymous"] <= BOUND,
        "delta_2_to_1000_bytes": last["anonymous"] - base["anonymous"],
        "warmup_delta_0_to_100_bytes": warm["anonymous"] - first["anonymous"],
        "steady_state_delta_500_to_1000_bytes": last["anonymous"] - steady["anonymous"],
        "internal_delta_2_to_1000_bytes": last["internal"] - base["internal"],
        "footprint_delta_2_to_1000_bytes": last["phys_footprint"] - base["phys_footprint"],
    }


def measure(env, binary):
    def run(mode, extra=None, background=False):
        args = ["taskpolicy", "-b"] if background else []
        return json.loads(output(*args, binary, "--submode", mode, env=env | (extra or {})))

    print("Q1 · EL1 clocks, restore timing and interleaved wake trials", flush=True)
    q1 = {"counters": run("counters"), "rewind": run("rewind"), "wake": wake_trials(run)}
    print("Q2 · matched RAM allocations, full save and isolated linear read", flush=True)
    q2 = {
        "allocators": {kind: allocator_trials(run, kind) for kind in ALLOCATORS},
        "sparse_save": run("sparse"), "linear_read": run("sparse-linear-read"),
    }
    q3 = {}
    for name, (mode, extra) in TRIALS.items():
        print(f"Q3 · {name}", flush=True)
        q3[name] = {"environment_delta": extra, **summarize_cycles(run(mode, extra))}
    print("Q4 · three independent Linux boots and 3000 ms pauses", flush=True)
    return {"q1": q1, "q2": q2, "q3": q3, "q4": [run("linux") for _ in range(3)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    path = parser.parse_args().out.resolve()
    host = host_metadata()
    for suffix, chip in (("m1", "Apple M1"), ("m5max", "Apple M5 Max")):
        if path.name == f"phase0_hardware_assumptions_{suffix}.json" and host["chip_brand"] != chip:
            sys.exit(f"Expected {chip} for this output name")
    if any(k.startswith("Malloc") for k in os.environ):
        sys.exit("Start from a default allocator environment without Malloc overrides")
    TARGET.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=TARGET) as tmp:
        env = dict(os.environ, TMPDIR=tmp, CARGO_TARGET_DIR=str(TARGET))
        env.pop("IVM_LINUX_KERNEL", None)
        source = source_digest()
        env["IVM_PHASE0_CLOCKS"] = str(Path(tmp) / "clocks")
        output("rustc", "--edition=2024", "--target=aarch64-unknown-none", "-O",
               "-Cpanic=abort", "-Clink-arg=--image-base=0x400000", "-Clink-arg=-zmax-page-size=0x4000",
               "-Clink-arg=--entry=_start", "-Dwarnings", "crates/ivm-vmm/examples/phase0/guest_clocks.rs",
               "-o", env["IVM_PHASE0_CLOCKS"], env=env)
        kernel = Path(output("scripts/fetch_linux.sh", env=env))
        output("cargo", "build", "--locked", "-p", "ivm-vmm", "--example", "phase0_probe", env=env)
        # A concurrent Cargo build cannot replace the signed executable.
        binary = Path(tmp) / "phase0_probe"
        shutil.copy(BINARY, binary)
        output("codesign", "--sign", "-", "--entitlements", "entitlements.plist", "--force", binary)
        output("codesign", "--verify", "--strict", binary)
        data = {
            "epistemic_status": "Fact", "probe_version": 2, "host": host, "source_sha256": source,
            "linux_version": "6.1.155", "linux_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
            "protocol": {
                "q1": "300 ms EL1 interval. Move the 200 ms pause across restore within each path. 20 pairs of 20 ms sleeps in ABBA order (A = QOS_CLASS_USER_INTERACTIVE, B = taskpolicy -b). Place an inherited reference before AB and after BA. Record PRIO_DARWIN_PROCESS and pthread_get_qos_class_np before sleep. The thread readback excludes transient overrides. Report nearest-rank p95.",
                "wake_interpretation": "[Inference] Non-interactive SSH can inherit a low scheduling tier even with Darwin-BG clear. Timer coalescing can stretch a 20 ms sleep to about 30 ms, exceeding 25 ms. The explicit user-interactive request and Darwin-BG control distinguish foreground and background policies. Step 1 checks process taskpolicy and thread QoS directly. The 25 ms count is descriptive only.",
                "q2": "Fresh processes per 64 MiB allocator and path. Direct mach_vm_remap uses no memory entry. The worker path exports a read-only mach_make_memory_entry_64 port, maps it locally and remaps that view. This tests mapping semantics only. Separate processes per 128 MiB trial. Compare full sparse save with a linear read control using the same 4 MiB chunks. Save hashes RAM before write_sparse, so its incremental cost is not isolated. Require matching sampled backing and isolated writes for each CoW result. System compressor includes unrelated work. Resident and footprint changes have different scopes.",
                "q3": "1000 save/load pairs per process. Only the bound is inherited from endurance, which uses two pairs per attempt and extra warmups. Compare each arm only to default_standalone. Prior churn joins 8 threads after 32 rounds of 512 allocations per thread. Peak is the highest footprint among all 1001 cycle boundaries.",
                "delta_metric": "anonymous = internal + internal_compressed, in bytes",
                "original_2mib_bound_bytes": BOUND,
                "q4": "Three new Linux guests. Measure before checkpoint and after a 3000 ms host pause and vm_fork(1). RTC is whole seconds. Read guest rcu_cpu_stall_timeout in seconds if present. Check timer progress separately over 50 ms. This cannot exclude RCU stalls.",
            },
            **measure(env, binary),
        }
        if source_digest() != source or output("git", "rev-parse", "HEAD") != host["git_head_sha"]:
            raise RuntimeError("sources changed during measurement")
        path.parent.mkdir(parents=True, exist_ok=True)
        # Publish only a completed run. Preserve a previous raw run by content.
        if path.is_file():
            old = path.read_bytes()
            (TARGET / f"phase0-{hashlib.sha256(old).hexdigest()}.json").write_bytes(old)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            f.write((json.dumps(data, indent=2, allow_nan=False) + "\n").encode())
        os.chmod(f.name, 0o644)
        os.replace(f.name, path)
        print(f"Wrote {path.name}")


if __name__ == "__main__":
    main()
