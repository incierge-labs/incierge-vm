#!/usr/bin/env python3
"""Run paired repairs of two ivm Phase 0 modules. Requires signed ivm and ivm-court."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess as sp
import sys
import tempfile
import time

import check_release_sync as sync
import evidence

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
ARMS = ("macos_direct", "ivm_clean_room", "ivm_experience_reuse")
MODES = {ARMS[1]: "clean-room", ARMS[2]: "experience-reuse"}
VERIFIER = "/usr/bin/cmp"
PROBE = "run_phase0_probe.py"
DOC = "render_phase0_doc.py"
TEST = "check.py"
GOAL = "Repair nearest-rank p95 and reject duplicate JSON keys in ivm Phase 0."
CHECK = b"""from run_phase0_probe import wake_summary
from render_phase0_doc import unique
import json
try:
    json.loads('{"id":1,"id":2}', object_pairs_hook=unique)
except ValueError:
    rejected = True
else:
    rejected = False
p95 = wake_summary(list(range(20,0,-1)))['p95_ms']
print('duplicate_rejected', rejected, 'p95', p95)
if not rejected or p95 != 19 or unique([('k', 1)]) != {'k':1}:
    raise SystemExit(1)
"""
EDITS = {PROBE: (b"sorted(values)[19]", b"sorted(values)[18]"),
         DOC: (b"len(obj) <= len(pairs)", b"len(obj) == len(pairs)")}
REPAIR = """from pathlib import Path
for name, (broken, fixed) in %r.items():
    path = Path(name)
    data = path.read_bytes()
    if data.count(broken) != 1:
        raise SystemExit(2)
    path.write_bytes(data.replace(broken, fixed))
""" % EDITS
GRANT = dict(tool_scopes=["build"], reversibility="reversible",
             exp_unix=4102444800, cost_cap_micro_usd=10)
TIMEOUT = 120
ENV = {k: v for k, v in os.environ.items() if k not in ("IVM_AGENT", "IVM_AGENT_TOKEN")}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while block := stream.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def substrate(ivm, images):
    kernel, rootfs = images
    private = sync.has_private_inputs(ROOT)
    # A source archive has no revision of its own. Never attribute it to a parent checkout.
    baseline = None
    if private or (ROOT / ".git").exists():
        baseline = sp.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    files = {"ivm": ivm, "ivm-court": ivm.with_name("ivm-court"),
             "kernel": kernel, "rootfs": rootfs, "verifier": VERIFIER,
             "runner": Path(__file__)}
    if private:
        files.update(contract=ROOT / "state/v0_1_acceptance_contract.json", release=ROOT / sync.MANIFEST)
    else:
        files.update({name: ROOT / "scripts" / name for name in EDITS})
    return dict(base_revision=baseline, source_sha256=evidence.digest(ROOT),
                schema_sha256=sha(sp.check_output([ivm, "--schema"])),
                files_sha256={k: fingerprint(v) for k, v in files.items()})


def verify_substrate(expected, actual):
    require(expected == actual, "comparison inputs changed during the campaign")


def fixture():
    wanted = {p: (ROOT / "scripts" / p).read_bytes() for p in EDITS}
    wanted[TEST] = CHECK
    initial = wanted.copy()
    for name, (broken, fixed) in EDITS.items():
        if wanted[name].count(fixed) != 1 or broken in wanted[name]:
            raise ValueError("fixture changed, review the repair contract")
        initial[name] = wanted[name].replace(fixed, broken)
    return initial, wanted


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def cli(ivm, *args):
    call = sp.run([ivm, *args], capture_output=True, timeout=TIMEOUT, env=ENV)
    if call.returncode:
        raise RuntimeError(f"{args[0]}: {call.stderr.decode(errors='replace')[:400]}")
    return json.loads(call.stdout) if call.stdout else None


@contextmanager
def service(work, ivm, images, initial, wanted):
    sock, ledger, config = (work / p for p in ("s", "wag", "policy.json"))
    reference = work / "reference"
    reference.write_bytes(wanted[PROBE])
    rule = EDITS[PROBE][1]
    policy = {"verifier": {"argv": [VERIFIER, "-s", str(reference), "-"]},
              "court": {"artifact_path": PROBE, "offset": wanted[PROBE].index(rule),
                        "required": list(rule), "historical_failure": list(initial[PROBE]),
                        "workspace_pins": {p: sha(wanted[p]) for p in (DOC, TEST)}}}
    config.write_text(json.dumps(policy))
    for file in (config, reference):
        file.chmod(0o400)
    cli(ivm, "ledger-init", ledger)
    cli(ivm, "grant", ledger, json.dumps(dict(GRANT, jti="root", parent_jti=None, cost_cap_micro_usd=30)))
    child = sp.Popen([ivm, "serve-linux", sock, work / "workers", ledger, *images, config],
                     stdin=sp.PIPE, stdout=sp.DEVNULL, env=dict(ENV, IVM_SUCCESSOR="1"))
    try:
        deadline = time.monotonic() + TIMEOUT
        while not sock.is_socket():
            require(child.poll() is None and time.monotonic() < deadline, "Linux startup failed")
            time.sleep(.05)

        def rpc(method, params, mode=None):
            options = ["--reuse-mode", mode] if mode else []
            return cli(ivm, "call", sock, method, json.dumps(params), *options)
        yield rpc
    finally:
        child.stdin.close()
        try:
            status = child.wait(timeout=30)
            if sys.exc_info()[0] is None:
                require(status == 0, "unclean daemon exit")
        except sp.TimeoutExpired:
            child.kill()
            child.wait()
            raise


def commands(repair):
    return ([["python3", "-B", "-c", REPAIR]] if repair else []) + [
        ["python3", "-B", TEST], ["cat", PROBE], ["cat", DOC], ["cat", TEST]]


def external_acceptance(work, candidate, wanted):
    """Check the exact submitted bytes off-worker for every arm, including failures."""
    require(candidate.keys() == wanted.keys(), "candidate file set mismatch")
    codes = {}
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for name, reference in wanted.items():
            path = Path(tmp) / name
            path.write_bytes(reference)
            path.chmod(0o400)
            check = sp.run([VERIFIER, "-s", path, "-"], input=candidate[name],
                           env=ENV, timeout=TIMEOUT, capture_output=True)
            require(check.returncode in (0, 1), "external verifier unavailable")
            codes[name] = check.returncode
    return codes


def attempt(work, initial, wanted, rpc, mode, number, record):
    task = f"repair-{number}"
    tree = work / task
    tree.mkdir()
    for path, data in initial.items():
        (tree / path).write_bytes(data)
    if rpc:
        grant = dict(GRANT, parent_jti="root")
        registered = rpc("task.register", dict(id=task, objective=GOAL, grant=grant), mode)
        claimed = rpc("task.claim", {"task": task}, mode)
        require(claimed["reuse_mode"] == mode, "claim changed policy")
        jti = registered["grant_jti"]
        created = rpc("vm.create", dict(task=task, id=task, vcpus=1, memory_bytes=1536 << 20,
                                        source=str(tree), grant_jti=jti))
        identity = created["identity"]
        execution = identity["branch"]["execution"]
        decision, = rpc("reuse.list", {"task": task})
        record["reuse"] = decision
        selected = decision["selected"]
        expected = number == 2 and mode == "experience-reuse"
        require(len(selected) == int(expected) and not decision["precondition_drift_detected"],
                "unexpected experience read set")
        if selected:
            require(selected[0]["verdict"] == "fail" and selected[0]["artifact"] == sha(initial[PROBE]),
                    "unmatched failure")
    output = []
    for argv in commands(number == 2):
        if rpc:
            result = rpc("vm.exec", dict(vm=task, grant_jti=jti, tool="build", reversibility="reversible",
                                         argv=argv, env={}, timeout_ms=TIMEOUT * 1000, cost_micro_usd=1))
            code, out, err = result["exit_code"], bytes(result["stdout"]), bytes(result["stderr"])
        else:
            result = sp.run(argv, cwd=tree, timeout=TIMEOUT, capture_output=True,
                            env={"PATH": ENV["PATH"], "HOME": str(work)})
            code, out, err = result.returncode, result.stdout, result.stderr
        check = argv[-1] == TEST and argv[0] == "python3"
        record["steps"].append(dict(command=argv[:2], exit_code=code, stdout_sha256=sha(out),
                                    stderr_sha256=sha(err), diagnostic=out.decode() if check else None))
        if check:
            require(code in (0, 1), "diagnostic unavailable")
            record["goal"] = code == 0
        else:
            require(code == 0, "edit or evidence collection failed")
        if argv[0] == "cat":
            output.append(out)
    candidate = dict(zip((PROBE, DOC, TEST), output, strict=True))
    record["candidate"] = {k: sha(v) for k, v in candidate.items()}
    codes = external_acceptance(work, candidate, wanted)
    record["external_acceptance"] = dict(execution_locus="macos_host_native", exit_codes=codes)
    accepted = all(code == 0 for code in codes.values())
    if rpc:
        def intent(seq, op, data):
            return rpc("intent.call", dict(epoch_id=identity["epoch"], execution_id=execution,
                       call_seq=seq, capability_id=None, reversibility="irreversible",
                       intent_op=op, payload_bytes=list(data)))
        artifact = intent(1, "submit", candidate[PROBE])["artifact"]
        require(artifact == sha(candidate[PROBE]), "submission mismatch")
        payload = json.dumps(dict(execution=execution, artifact=artifact)).encode()
        verdict = intent(2, "verify", payload)
        record["verification"] = verdict
        require(verdict["verdict"] == ("pass" if accepted else "fail"), "independent verdict mismatch")
        if accepted:
            commit = intent(3, "commit", payload)
            require(commit["outcome"] == "committed" and commit["artifact"] == artifact,
                    "missing commit")
            record["commit"] = commit
    record["accepted"] = accepted
    if not accepted:
        record["failure"] = sorted(k for k, code in codes.items() if code)


def cpu():
    return sum(r.ru_utime + r.ru_stime for r in
               (resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)))


def metrics(attempts, seconds):
    passed = next((r for r in attempts if r.get("accepted")), None)
    first_failure = next((r for r in attempts if r.get("failure")), None)
    done = passed["at_ms"] if passed else None
    pairs = [(a, b) for a, b in zip(attempts, attempts[1:])
             if a.get("failure") and "accepted" in b]
    return dict(goal_completion_rate=int(any(a.get("goal") for a in attempts)),
                independent_acceptance_pass_rate=int(passed is not None),
                time_to_verified_done_ms=done,
                tokens_and_compute_consumed=dict(input_tokens=0, output_tokens=0,
                    cpu_seconds=seconds, accelerator_seconds=0),
                rework_count=sum("candidate" in a for a in attempts[1:]),
                human_intervention_rate=0,
                same_failure_recurrence_rate=(sum(a["failure"] == b.get("failure") for a, b in pairs)
                                              / len(pairs) if pairs else None),
                handoff_burden=None,
                failure_recovery_time_ms=done - first_failure["at_ms"] if passed and first_failure else None)


def trial(row, ivm, images, initial, wanted):
    arm = row["arm"]
    start, used = time.monotonic_ns(), cpu()
    clock = lambda: (time.monotonic_ns() - start) / 1e6
    attempts = row["attempts"]
    row["status"] = "interrupted"
    try:
        with tempfile.TemporaryDirectory(dir=TARGET, prefix="pair-") as tmp:
            work = Path(tmp)
            runner = service(work, ivm, images, initial, wanted) if arm in MODES else nullcontext()
            with runner as rpc:
                for number in (1, 2):
                    entry = {"attempt": number, "steps": []}
                    attempts.append(entry)
                    attempt(work, initial, wanted, rpc, MODES.get(arm), number, entry)
                    entry["at_ms"] = clock()
                    if number == 1:
                        require(not entry["accepted"] and not entry["goal"], "broken control passed")
                        if rpc:
                            rpc("vm.destroy", {"vm": "repair-1"})
                            rpc("task.cancel", {"task": "repair-1", "reason": "rejected baseline"})
                if rpc:
                    rpc("vm.destroy", {"vm": "repair-2"})
        row["status"] = "complete"
    except (OSError, ValueError, RuntimeError, sp.SubprocessError, KeyError, TypeError) as exc:
        row["error"] = str(exc)[:500]
    finally:
        elapsed = clock()
        row["metrics"] = metrics(attempts, cpu() - used)
        row["censoring_ms"] = None if row["metrics"]["independent_acceptance_pass_rate"] else elapsed


def run(ivm, images, repetitions, output):
    initial, wanted = fixture()
    rows = [dict(arm=arm, repetition=i+1, attempts=[], status="assigned",
                 execution_locus="macos_host_native" if arm == ARMS[0] else "inside_ivm_linux_guest")
            for i in range(repetitions) for arm in ARMS[i % 3:] + ARMS[:i % 3]]
    binding = substrate(ivm, images)
    report = dict(goal=GOAL, substrate=binding, model="deterministic Python repair, no model or accelerator",
                  protocol="Two fresh workspaces. Reject the initial tree, then edit and resubmit. "
                           "The same host cmp process checks each submitted file in all arms. "
                           "CPU includes runner and reaped children. Timings include setup and exclude image builds. "
                           "No transfers or human steps. Undefined ratios and missing timings are null.",
                  grant=GRANT, timeout_per_command_seconds=TIMEOUT,
                  input_sha256={p: sha(d) for p, d in initial.items()},
                  contract_sha256={p: sha(d) for p, d in wanted.items()},
                  repair_sha256=sha(REPAIR.encode()), trials=rows)
    def save():
        temporary = output.with_suffix(".partial")
        temporary.write_text(json.dumps(report, indent=2) + "\n")
        temporary.replace(output)
    save()
    for row in rows:
        try:
            verify_substrate(binding, substrate(ivm, images))
            trial(row, ivm, images, initial, wanted)
            verify_substrate(binding, substrate(ivm, images))
            row["substrate_verified"] = True
        except (OSError, ValueError, sp.SubprocessError) as exc:
            row.update(status="interrupted", error=str(exc), substrate_verified=False)
            raise
        finally:
            save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ivm", type=Path, default=TARGET / "debug/ivm")
    parser.add_argument("--output", type=Path, default=TARGET / "comparative.json")
    parser.add_argument("--repetitions", type=int, default=1)
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("at least one repetition required")
    images = [sp.check_output([ROOT / "scripts" / script], text=True).strip()
              for script in ("fetch_linux.sh", "fetch_dev_rootfs.py")]
    report = run(args.ivm.resolve(), images, args.repetitions, args.output)
    print(args.output)
    for row in report["trials"]:
        print(row["arm"], row["status"], row.get("error", row.get("metrics")))
    return int(any(r["status"] != "complete" for r in report["trials"]))


if __name__ == "__main__":
    sys.exit(main())
