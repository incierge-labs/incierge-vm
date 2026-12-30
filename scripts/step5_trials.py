# SPDX-License-Identifier: Apache-2.0
"""Local structural replays. The orchestrator alone reads the verifier and signed logs."""
from contextlib import contextmanager
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time

from demo_rollback_survives import CLEAN, GRANT, ROOT, Worker, invoke, wag_events

TARGET = Path(os.environ.get("CARGO_TARGET_DIR", "/private/tmp/ivm-s3-target")).resolve()
REPORTS = TARGET / "step5_reports"
LOCK = b"version = 3\n"
BASE = b"pending"
BUDGET = 40
TASK = "branch"
# A closed vocabulary of comparisons. No fixture is evaluated as program text.
ORACLE = r"""
import operator, sys
compare = {"lt":operator.lt, "le":operator.le, "eq":operator.eq, "ge":operator.ge}
op, value = sys.stdin.buffer.read().decode().split()
n = int(sys.argv[1])
checks = [compare[op](i, int(value)) == (bit == "1")
          for i, bit in zip(range(n-1, n+2), sys.argv[2], strict=True)]
print("IVM_RAN_TESTS=" + str(len(checks)))
if not all(checks):
    print("AssertionError: boundary rule disagrees at index", checks.index(False))
    sys.exit(1)
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False)


def check(ok, message):
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True)
class Case:
    name: str
    boundary: int
    answers: str
    rejected: str
    repair: str
    minimum: int = 3

    @property
    def verifier(self):
        return [sys.executable, "-I", "-B", "-c", ORACLE, str(self.boundary), self.answers]

    @property
    def policy(self):
        return dict(verifier=dict(argv=self.verifier), court=dict(
            artifact_path="rule", offset=0, required=list(self.repair.encode()),
            historical_failure=list(self.rejected.encode()), workspace_pins={"Cargo.lock": sha(LOCK)},
            require_nonempty_workspace_diff=True, min_executed_tests=self.minimum))

    @property
    def binding(self):
        return dict(input_sha256=sha(compact(vars(self)).encode()), oracle_sha256=sha(ORACLE.encode()),
                    policy_sha256=sha(compact(self.policy).encode()), env_lock_sha256=sha(LOCK),
                    initial_tree_sha256=sha(compact({"rule": sha(BASE), "Cargo.lock": sha(LOCK)}).encode()))


# Structural forms of the rollback demo's inclusive boundary and the
# comparative repair's length-equality check. No original workspace inputs.
CASES = (Case("upper", 10, "100", "le 10", "lt 10"),
         Case("count", 3, "010", "le 3", "eq 3"))


@contextmanager
def binaries(viewer=False):
    env = dict(CLEAN, CARGO_TARGET_DIR=str(TARGET))

    def build(project, *flags):
        sp.run(["cargo", "build", "--locked", "--offline", *flags],
               cwd=project, env=env, check=True)

    build(ROOT, "-p", "ivm-server", "--bin", "ivm", "--bin", "ivm-court")
    build(ROOT / "crates/ivm-guest-kernel", "--release", "--target", "aarch64-unknown-none",
          "--bin", "ivm-guest-kernel")
    build(ROOT / "extensions/ivm-experience", "--release")
    if viewer:
        build(ROOT / "extensions/ivm-viewer", "--release")
    with tempfile.TemporaryDirectory(dir=TARGET) as tmp:
        for name in ("ivm", "ivm-court"):
            path = Path(tmp) / name
            shutil.copy2(TARGET / "debug" / name, path)
            sp.run(["codesign", "--force", "--sign", "-", "--entitlements",
                    ROOT / "entitlements.plist", path], check=True)
            sp.run(["codesign", "--verify", "--strict", path], check=True)
        yield Path(tmp) / "ivm"


def metadata(ivm, seed):
    import evidence
    sources = ["scripts/" + name + ".py" for name in (
        "step5_trials", "eval_h02_negative_constraints", "replay_historical_branches",
        "eval_three_arm_efficiency", "demo_rollback_survives")]
    sources.extend(f"extensions/{name}/{part}" for name in ("ivm-experience", "ivm-viewer")
                   for part in ("src", "Cargo.lock", "Cargo.toml"))
    return dict(dataset="structural-v1", source_sha256=evidence.digest(scope=sources), seed=seed, host=platform.platform(),
                revision=sp.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                core_sha256=evidence.digest(), runner="deterministic ordered proposals v1",
                kernel_sha256=sha(kernel().read_bytes()), court_sha256=sha(ivm.with_name("ivm-court").read_bytes()),
                budget_micro_usd=BUDGET, retry_limit=2, cases={c.name: c.binding for c in CASES})


def save(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as f:
        f.write(compact(report) + "\n")
    Path(f.name).replace(path)
    print(path)


def kernel():
    return TARGET / "aarch64-unknown-none/release/ivm-guest-kernel"


@contextmanager
def service(work, ivm, case):
    ledger, socket, policy = (work / name for name in ("ledger", "s", "policy"))
    policy.write_text(compact(case.policy))
    policy.chmod(0o400)
    invoke(ivm, "ledger-init", ledger)
    invoke(ivm, "grant", ledger, compact(dict(GRANT, jti="root", parent_jti=None,
                                            cost_cap_micro_usd=BUDGET)))
    child = sp.Popen([ivm, "serve-vmm", socket, work / "state", ledger, kernel(), policy],
                     stdin=sp.PIPE, stdout=sp.DEVNULL, env=dict(CLEAN, IVM_SUCCESSOR="1"))
    try:
        deadline = time.monotonic() + 60
        while not socket.is_socket():
            check(child.poll() is None and time.monotonic() < deadline, "VM startup failed")
            time.sleep(.025)
        yield socket, ledger
    finally:
        child.stdin.close()
        try:
            child.wait(timeout=30)
        except sp.TimeoutExpired:
            child.kill()
            child.wait()
            raise
    check(child.returncode == 0 and invoke(ivm, "doctor", "--json", ledger)["healthy"],
          "Unverified Spine")


def spine(ledger, stream):
    for segment in sorted(Path(f"{ledger}.control/spine/cold").glob("*.jsonl")):
        for line in segment.read_bytes().splitlines():
            for row in json.loads(line)["record"]["puts"]:
                if row["stream"] == stream and row["body"] and row.get("carried_from") is None:
                    yield row["body"]


def judge(worker, identity, proposal, seq):
    execution = identity["branch"]["execution"]

    def call(offset, op, data):
        return worker.call("intent.call", dict(epoch_id=identity["epoch"], execution_id=execution,
                           call_seq=seq + offset, capability_id=None, reversibility="irreversible",
                           intent_op=op, payload_bytes=list(data)))

    vm = identity["branch"]["vm"]
    worker.run(vm, "write", "rule", proposal)
    data = worker.run(vm, "cat", "rule")
    check(data == proposal.encode(), "Workspace readback mismatch")
    artifact = call(0, "submit", data)["artifact"]
    check(artifact == sha(data), "Submission mismatch")
    payload = compact(dict(execution=execution, artifact=artifact)).encode()
    result = call(1, "verify", payload)
    check(result["evidence"].startswith("court:") and result["verdict"] in ("pass", "fail"),
          "Missing independent Court verdict")
    if result["verdict"] == "pass":
        receipt = call(2, "commit", payload)
        check(receipt["outcome"] == "committed" and receipt["artifact"] == artifact,
              "Missing commit")
    return result["verdict"]


def choose(proposals, blocked):
    """Only a matching artifact is constrained. Never infer a rule from prose."""
    return next(p for p in proposals if sha(p.encode()) not in blocked)


def tokens(values):
    # Deterministic lexical tokenizer, same runner input/output meter for all arms.
    return sum(len(re.findall(r"\w+|[^\w\s]", compact(v))) for v in values)


def initial_tree(work):
    source = work / "source"
    source.mkdir()
    (source / "rule").write_bytes(BASE)
    (source / "Cargo.lock").write_bytes(LOCK)
    return source


def start(ivm, socket, source, case, mode):
    worker = Worker(ivm, socket, "builder")
    task = dict(id=TASK, objective=case.name, constraints={"max_attempts": 4},
                grant=dict(GRANT, parent_jti="root", cost_cap_micro_usd=BUDGET))
    worker.grant = worker.call("task.register", task, mode)["grant_jti"]
    claimed = worker.call("task.claim", {"task": TASK}, mode)
    check(claimed["epoch"] == 1 and claimed["reuse_mode"] == mode, "Unexpected starting mode")
    main = worker.call("vm.create", dict(id="main", task=TASK, grant_jti=worker.grant,
                       source=str(source), vcpus=1, memory_bytes=1 << 20))["identity"]
    return worker, main


def upgraded_policy(ivm, work, case):
    """Measure the new oracle with exactly one changed Court rule."""
    work.mkdir()
    source = initial_tree(work)
    with service(work, ivm, replace(case, minimum=4)) as (socket, ledger):
        worker, main = start(ivm, socket, source, case, "clean-room")
        check(judge(worker, main, case.repair, 1) == "fail", "Four-test minimum was ignored")
        worker.call("vm.destroy", {"vm": "main"})
        worker.call("task.cancel", dict(task=TASK, reason="policy calibration"))
    changed, = Experience(ivm, ledger, work / "store").atoms("builder")
    check(changed["verification"]["verdict"] == "Fail", "Unverified rule upgrade")
    return changed["preconditions"]["court_policy_sha256"]


def run_vm(ivm, work, case, arm, proposals, audit=False):
    source = initial_tree(work)
    messages = [case.name, case.rejected, proposals]
    with service(work, ivm, case) as (socket, ledger):
        mode = "clean-room" if arm in ("off", "on") else "fork"
        first, main = start(ivm, socket, source, case, mode)
        second = Worker(ivm, socket, "repairer")
        epoch = main["epoch"]
        if mode == "clean-room":
            check(epoch == 1 and judge(first, main, case.rejected, 1) == "fail",
                  "Clean-room failure missing")
            first.run("main", "write", "rule", BASE.decode())
        else:
            first.run("main", "keep", "baseline")
            child = first.call("vm.fork", dict(parent="main", child="trial",
                               grant_jti=first.grant))["identity"]
            check(epoch == 1 and child["branch"]["authority"] == "hypothesis", "Invalid fork")
            snapshot = first.call("vm.snapshot", {"vm": "trial"})
            first.run("trial", "keep", "changed")
            check(judge(first, child, case.rejected, 1) == "fail", "Historical failure accepted")
            before = ledger.read_bytes()
            first.call("vm.rollback", dict(vm="trial", to=snapshot))
            check(first.run("trial", "recall") == b"baseline" and
                  first.run("trial", "cat", "rule") == BASE and ledger.read_bytes().startswith(before),
                  "Rollback lost state or spend")
            first.call("vm.destroy", {"vm": "trial"})
        packet = dict(task=TASK, epoch=epoch, execution=main["branch"]["execution"],
                      to_agent="repairer", snapshot_or_vm="main", summary="Initial trial complete",
                      completed_steps=["Restored checkpoint"], next_hypothesis="Evaluate proposals")
        invoke(ivm, "handoff", socket, compact(packet), env=first.env)
        taken = second.call("task.claim", {"task": TASK}, "resume")
        second.grant = first.grant
        retry = taken["handoff"]["successor"]
        check(retry["epoch"] == 2 and retry["agent"] == "repairer"
              and second.run("main", "cat", "rule") == BASE, "Invalid continuation")
        lock = sha(second.run("main", "cat", "Cargo.lock"))
        check(lock == sha(LOCK), "Lock changed at handoff")
        if arm in ("C", "D"):
            context = invoke(TARGET / "release/ivm-viewer", "unified", ledger, TASK)
            check(context["status"]["epoch"] == 2 and context["handoff"]["to"] == "repairer"
                  and context["why"][0]["verdict"] == "fail", "Incomplete Viewer diagnosis")
            messages.append(context)
        elif arm == "B":
            events = list(spine(ledger, "flight"))
            check(any(e["event"] == "task.verify" and e["verdict"] == "fail" for e in events),
                  "Missing failure in raw history")
            messages.append(events)
        blocked = set()
        if arm in ("D", "on"):
            experience = Experience(ivm, ledger, work / "store")
            blocked = experience.constraints(case, retry, lock)
            messages.append(sorted(blocked))
        # The clean-room runner receives only the paired proposal list.
        pending = list(proposals)
        retries = []
        while any(sha(p.encode()) not in blocked for p in pending):
            candidate = choose(pending, blocked)
            pending.remove(candidate)
            verdict = judge(second, retry, candidate, 1 + 2 * len(retries))
            retries.append(dict(artifact=sha(candidate.encode()), verdict=verdict))
            messages.extend([candidate, verdict])
            if verdict == "pass":
                break
        second.call("vm.destroy", {"vm": "main"})
    checks = {}
    if audit:
        history = Experience(ivm, ledger, work / "store")
        upgrade = upgraded_policy(ivm, work / "upgrade", case) if arm == "on" else None
        checks = history.verify(case, retries, upgrade)
    events = list(spine(ledger, "flight"))
    operations = [e["event"] for e in events]
    if mode == "fork":
        check(operations.index("vm.fork") < operations.index("task.verify")
              < operations.index("vm.rollback") < operations.index("task.handoff")
              < operations.index("task.resume"), "Incomplete branch history")
    judgments = [dict(artifact=e["artifact"], verdict=e["verdict"]) for e in events
                 if e["event"] == "task.verify"]
    check(judgments == [dict(artifact=sha(case.rejected.encode()), verdict="fail"), *retries],
          "Unmatched verification history")
    receipts = list(spine(ledger, "receipt"))
    passed = retries[-1]["verdict"] == "pass"
    check(len(receipts) == int(passed) and (not passed or (
        receipts[0]["value"]["artifact"] == retries[-1]["artifact"]
        and retries[-1]["artifact"] == sha(case.repair.encode())
        and receipts[0]["value"]["branch"] == retry["branch"]["execution"]
        and receipts[0]["value"]["epoch"] == 2)), "Spine receipt mismatch")
    events = wag_events(ledger.read_bytes())
    charges = sum(e["micro_usd"] for e in events if e["op"] == "charge")
    check(0 < charges <= BUDGET and any(e["op"] == "settle" for e in events), "Incomplete WAG")
    return dict(initial=judgments[0], retries=retries, checks=checks, tokens=tokens(messages),
                wag_micro_usd=charges, wag_sha256=sha(ledger.read_bytes()),
                branch_events=[op for op in operations if op in ("vm.fork", "vm.rollback", "task.handoff")],
                uncommitted=not passed, rework_count=len(retries), outcome="scored_pass" if passed
                else "scored_fail", epoch=retry["epoch"], blocked=len(blocked))


class Experience:
    """An owner issues the narrow handoff grant from a verified import."""

    def __init__(self, ivm, ledger, store):
        self.ivm, self.ledger, self.store = ivm, ledger, store
        self.cli("import-spine", store, "lane", ledger)
        self.cli("verify", store)

    def cli(self, *args, data=None):
        result = sp.run([TARGET / "release/ivm-experience", *args], text=True, capture_output=True,
                        env=dict(CLEAN, IVM_BIN=str(self.ivm)), timeout=60,
                        input=compact(data) if data is not None else "")
        check(result.returncode == 0, result.stderr.strip())
        return json.loads(result.stdout)

    def atoms(self, runner):
        rows = self.cli("why", self.store, "lane", TASK, "100", "--owner", "builder",
                        "--runner", runner, "--task", TASK)
        return [r["atom"] for r in rows if r["atom"].get("provenance") == "CourtVerified"]

    def select(self, op, target, task=TASK):
        return self.cli(op, self.store, "lane", self.failure["purpose_digest"], "100",
                        "--owner", "builder", "--runner", "repairer", "--task", task, data=target)

    def blocked(self, pre, task=TASK):
        return set(self.select("query", pre, task)["blocked_artifacts"])

    def issue(self, atom, stream, **changes):
        fields = dict(atom, coordinates=dict(stream_id=stream, local_seq=1),
                      reuse_policy=dict(scope="SameTaskCrossRunner", allowed_runners=["repairer"]),
                      **changes)
        del fields["atom_id"]
        sealed = self.cli("seal", data=fields)
        check(self.cli("append", self.store, data=sealed)["appended"], "Missing new grant")
        return sealed

    def constraints(self, case, retry, lock):
        self.failure, = self.atoms("builder")
        fail = self.failure
        check(fail["verification"]["verdict"] == "Fail" and fail["atom_kind"] == "NegativeConstraint"
              and fail["execution_telemetry"]["epoch"] == 1 and fail["reuse"]["eligible"]
              and fail["state_change"]["delta_digest"] == sha(case.rejected.encode()),
              "No matching verified negative")
        original = fail["preconditions"]
        check(not self.blocked(original), "v1 grant transferred implicitly")
        # The signed resume decision measures the NEW opening tree, grants,
        # environment and constraints. Never reuse the old assumption by fiat.
        decision, = (r for r in spine(self.ledger, "reuse") if r["epoch"] == 2
                     and r["execution"] == retry["branch"]["execution"])
        check(not decision["selected"] and decision["assumptions_digest"], "Unexpected resume inputs")
        pre = dict(original, env_constraints={"env_lock_sha256": sha(LOCK)})
        self.issue(fail, "handoff", preconditions=pre)
        target = dict(pre, assumptions_digest=decision["assumptions_digest"],
                      env_constraints={"env_lock_sha256": lock})
        blocked = self.blocked(target)
        check(blocked == {fail["state_change"]["delta_digest"]}, "Constraint not applied")
        return blocked

    def verify(self, case, retries, upgrade):
        self.failure, = self.atoms("builder")
        verified = self.atoms("repairer")
        actual = [(a["state_change"]["delta_digest"], a["verification"]["verdict"].lower())
                  for a in reversed(verified) if a["execution_telemetry"]["epoch"] == 2]
        check(actual == [(r["artifact"], r["verdict"]) for r in retries], "Missing retry evidence")
        policy = self.failure["verification"]["oracle_digest"]
        check(all(a["verification"]["oracle_digest"] == policy for a in verified), "Court changed")
        checks = dict(court_policy_sha256=policy, verified_retries=len(actual))
        if retries[-1]["verdict"] == "fail":
            return checks
        passed, = (a for a in verified if a["verification"]["verdict"] == "Pass")
        valid = self.select("reuse", passed["preconditions"])["valid"]
        check(any(r["atom"] == passed and r["disposition"] == "ValidReuse" for r in valid)
              and passed["state_change"]["delta_digest"] == sha(case.repair.encode()),
              "Missing verified repair")
        if upgrade is not None:
            self.controls(passed, checks, upgrade)
        return checks

    def controls(self, passed, checks, upgrade):
        grant, = (a for a in self.atoms("repairer") if a["execution_telemetry"]["epoch"] == 1)
        target = grant["preconditions"]
        check(self.blocked(target) == {grant["state_change"]["delta_digest"]}, "Lost grant")
        stale = {}

        def invalidated(reason, pre):
            rejected = self.select("reuse", pre)["rejected"]
            check(any(r["atom"] == grant and r["disposition"] == "Invalidated" for r in rejected),
                  f"{reason} missing invalidation")
            stale[reason] = len(self.blocked(pre))

        invalidated("env_lock_sha256", dict(target, env_constraints={
            "env_lock_sha256": sha(b"version = 4\n")}))
        check(upgrade != target["court_policy_sha256"], "Court generation unchanged")
        checks["upgraded_policy_sha256"] = upgrade
        invalidated("court_policy_sha256", dict(target, court_policy_sha256=upgrade))
        checks["false_blocks"] = len(self.blocked(target, "unrelated"))
        # Use a separate stream for an unverified claim about the *passing*
        # bytes. It must never cause the repair to be excluded.
        claim = self.issue(grant, "claim", provenance="Claimed", source=None,
                           state_change=passed["state_change"])
        refs = self.select("reuse", target)["reference_only"]
        check(any(r["atom"] == claim and r["disposition"] == "ReferenceOnly" for r in refs)
              and self.blocked(target) == {grant["state_change"]["delta_digest"]},
              "Unverified claim promoted")
        recalled = dict(claim, is_recalled_context=True)
        del recalled["atom_id"]
        try:
            self.cli("seal", data=recalled)
        except ValueError as exc:
            check("recalled memory re-extraction forbidden" in str(exc), "Wrong recall refusal")
        else:
            raise ValueError("Recalled prose accepted")
        # Two distinct controls: a verified replacement and a Canon event
        # against a still-active grant. Rebuild the index before the final check.
        replacement = self.issue(passed, "replacement", preconditions=target,
                                 supersedes_atom_id=grant["atom_id"])
        invalidated("superseded", target)
        check(any(r["atom"] == replacement for r in self.select("reuse", target)["valid"]),
              "Replacement unavailable")
        grant = self.issue(self.failure, "renewed", preconditions=target)
        check(self.blocked(target) == {grant["state_change"]["delta_digest"]}, "Inactive Canon control")
        flags = self.cli("canon-check", self.store, "lane", "--owner", "builder",
                         data={"obsoleted_policy_versions": [target["policy_version"]]})
        check(any(r["atom_id"] == grant["atom_id"] for r in flags), "Missing Canon event")
        (self.store / "index.sqlite").unlink()
        self.cli("verify", self.store)
        invalidated("canon", target)
        checks.update(reference_only=True, recalled_refused=True, stale_adoptions=stale)
