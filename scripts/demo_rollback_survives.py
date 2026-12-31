#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What survives when an AI agent rolls back? Two scripted workers, real VMs and Court."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "extensions/ivm-viewer"
CLEAN = {k: v for k, v in os.environ.items() if not k.startswith("IVM_")}
TASK = "boundary"
FILE = "capacity.py"
BASE = b"def admit(seats):\n    return False\n"
BAD = b"def admit(seats):\n    return seats <= 10\n"
GOOD = b"def admit(seats):\n    return seats < 10\n"
GRANT = dict(tool_scopes=["kernel"], reversibility="reversible", exp_unix=4102444800)
EDIT_COST = 7

# Check the boundary independently, without running guest code on the host.
# Court also pins the accepted bytes to the file in the captured workspace.
VERIFIER = r"""
import operator, re, sys
rule = re.fullmatch(rb"def admit\(seats\):\n    return seats (<=?) ([0-9]{1,3})\n",
                    sys.stdin.buffer.read())
if not rule:
    print("Invalid admission rule")
    sys.exit(1)
compare = {b"<": operator.lt, b"<=": operator.le}[rule[1]]
for seats, expected in [(9, True), (10, False)]:
    actual = compare(seats, int(rule[2]))
    if actual != expected:
        print(f"AssertionError: admit({seats}) returned {actual}, expected {expected}")
        sys.exit(1)
print("Both boundary checks passed")
"""


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def wag_events(data):
    return [json.loads(line)["event"] for line in data.splitlines()]


def binaries(work):
    """Sign private copies even when the Cargo target directory is shared."""
    target = Path(CLEAN.get("CARGO_TARGET_DIR", work / "build")).resolve()

    def build(project, *args):
        sp.run(["cargo", "build", "--locked", "--release", *args], cwd=project,
               env=dict(CLEAN, CARGO_TARGET_DIR=str(target)), check=True)

    def locate(name, project, override):
        if override in os.environ:
            return Path(os.environ[override]).resolve(strict=True)
        local = Path(CLEAN.get("CARGO_TARGET_DIR", project / "target")) / "release" / name
        if local.is_file():
            return local
        found = shutil.which(name)
        return Path(found).resolve() if found else None

    ivm = locate("ivm", ROOT, "IVM_BIN")
    if not ivm or ("IVM_BIN" not in os.environ and not ivm.with_name("ivm-court").is_file()):
        build(ROOT, "-p", "ivm-server", "--bin", "ivm", "--bin", "ivm-court")
        ivm = target / "release/ivm"
    kernel = Path(os.environ.get("IVM_GUEST_KERNEL", ivm.parents[1] / "share/ivm-guest-kernel"))
    if not kernel.is_file():
        require("IVM_GUEST_KERNEL" not in os.environ, f"Missing kernel at {kernel}")
        build(ROOT / "crates/ivm-guest-kernel", "--target", "aarch64-unknown-none",
              "--bin", "ivm-guest-kernel")
        kernel = target / "aarch64-unknown-none/release/ivm-guest-kernel"

    # The daemon locates its independent verifier next to its own executable.
    for name in ("ivm", "ivm-court"):
        copy = work / name
        shutil.copyfile(ivm.with_name(name), copy)
        copy.chmod(0o700)
        signing = sp.run(["codesign", "-d", "--entitlements", "-", "--xml", copy],
                         capture_output=True)
        if b"com.apple.security.hypervisor" not in signing.stdout:
            sp.run(["codesign", "-fs", "-", "--entitlements", ROOT / "entitlements.plist",
                    copy], check=True)

    viewer = locate("ivm-viewer", EXT, "IVM_VIEWER_BIN")
    if not viewer:
        build(EXT)
        viewer = target / "release/ivm-viewer"
    return work / "ivm", kernel, viewer


def invoke(ivm, *args, env=CLEAN):
    response = sp.run([ivm, *args], env=env, stdout=sp.PIPE, check=True, timeout=60)
    if response.stdout.strip():
        return json.loads(response.stdout)


class Worker:
    def __init__(self, ivm, socket, name):
        self.ivm, self.socket = ivm, socket
        identity = invoke(ivm, "call", socket, "agent.register", json.dumps({"agent": name}))
        self.env = dict(CLEAN, IVM_AGENT=name, IVM_AGENT_TOKEN=identity["token"])

    def call(self, method, params, mode=None):
        flags = ["--reuse-mode", mode] if mode else []
        return invoke(self.ivm, "call", self.socket, method, json.dumps(params), *flags,
                      env=self.env)

    def run(self, vm, *args, cost=1):
        result = self.call("vm.exec", dict(vm=vm, grant_jti=self.grant, tool="kernel",
                           reversibility="reversible", argv=args, env={}, timeout_ms=10000,
                           cost_micro_usd=cost))
        require(result["exit_code"] == 0 and result["cost_micro_usd"] == cost,
                f"Guest command {args[0]} failed or was billed incorrectly")
        return bytes(result["stdout"])

    def judge(self, epoch, execution, vm, expected):
        def intent(seq, op, data):
            return self.call("intent.call", dict(epoch_id=epoch, execution_id=execution,
                             call_seq=seq, capability_id=None, reversibility="irreversible",
                             intent_op=op, payload_bytes=list(data)))

        data = self.run(vm, "cat", FILE)
        require(data == expected, "Guest source differs from the intended edit")
        artifact = intent(1, "submit", data)["artifact"]
        require(artifact == hashlib.sha256(data).hexdigest(), "Submission digest mismatch")
        payload = json.dumps(dict(execution=execution, artifact=artifact)).encode()
        result = intent(2, "verify", payload)
        verdict = "pass" if expected == GOOD else "fail"
        require(result["verdict"] == verdict and result["evidence"].startswith("court:"),
                f"Expected a measured Court {verdict}, got {result['verdict']}")
        if verdict == "pass":
            require(intent(3, "commit", payload)["outcome"] == "committed", "Commit failed")


def session(ivm, socket, source, ledger):
    first, next_worker = (Worker(ivm, socket, name) for name in ("builder", "repairer"))
    grant = dict(GRANT, parent_jti="root", cost_cap_micro_usd=30)
    task = dict(id=TASK, objective="Admit a guest only when fewer than ten seats are occupied.",
                grant=grant, constraints={"max_attempts": 3})
    first.grant = first.call("task.register", task, "fork")["grant_jti"]
    epoch = first.call("task.claim", {"task": TASK}, "fork")["epoch"]
    machine = dict(source=str(source), vcpus=1, memory_bytes=1 << 20)
    main = first.call("vm.create", dict(machine, id="main", task=TASK, grant_jti=first.grant))
    first.run("main", "keep", "baseline")
    baseline = first.call("vm.snapshot", {"vm": "main"})
    child = first.call("vm.fork", dict(parent="main", child="trial", grant_jti=first.grant))
    checkpoint = first.call("vm.snapshot", {"vm": "trial"})
    diff = dict(vm="trial", base=checkpoint)
    first.run("trial", "write", FILE, BAD.decode(), cost=EDIT_COST)
    first.run("trial", "keep", "bad")
    require(first.run("trial", "recall") == b"bad" and first.call("vm.diff", diff),
            "No change detected in guest RAM or workspace")
    require(first.call("vm.diff", dict(vm="main", base=baseline)) == [],
            "The fork's edit leaked into the main branch")
    first.judge(epoch, child["identity"]["branch"]["execution"], "trial", BAD)
    charged = ledger.read_bytes()
    require(any(e["op"] == "charge" and e["jti"] == first.grant and e["micro_usd"] == EDIT_COST
                for e in wag_events(charged)),
            "No recorded WAG charge before rollback")
    first.call("vm.rollback", dict(vm="trial", to=checkpoint))
    require(ledger.read_bytes().startswith(charged), "WAG history rewound")
    require(first.call("vm.diff", diff) == [] and first.run("trial", "cat", FILE) == BASE
            and first.run("trial", "recall") == b"baseline", "Rollback left a residual edit")
    first.call("vm.destroy", {"vm": "trial"})

    packet = dict(task=TASK, epoch=epoch, execution=main["identity"]["branch"]["execution"],
                  to_agent="repairer", snapshot_or_vm="main",
                  summary="At ten occupied seats the trial admitted an eleventh guest.",
                  completed_steps=["Court rejected the inclusive bound", "Rolled back the trial"],
                  next_hypothesis="Use a strict upper bound so the tenth seat is the last.")
    invoke(ivm, "handoff", socket, json.dumps(packet), env=first.env)
    taken = next_worker.call("task.claim", {"task": TASK}, "resume")
    require(taken["epoch"] > epoch, "Handoff did not advance the epoch")
    next_worker.grant = first.grant
    require(next_worker.run("main", "cat", FILE) == BASE, "Trial changed the parent workspace")
    next_worker.run("main", "write", FILE, GOOD.decode())
    execution = taken["handoff"]["successor"]["branch"]["execution"]
    next_worker.judge(taken["epoch"], execution, "main", GOOD)
    next_worker.call("vm.destroy", {"vm": "main"})

    # Ask the original worker what survived after both VMs were destroyed.
    # Its own rejected attempt can be reused. The repair belongs to another worker.
    again = "same-question"
    new = first.call("task.register", dict(task, id=again), "experience-reuse")
    first.call("task.claim", {"task": again}, "experience-reuse")
    first.call("vm.create", dict(machine, id=again, task=again, grant_jti=new["grant_jti"]))
    decision, = first.call("reuse.list", {"task": again})
    selected = decision["selected"]
    require(len(selected) == 1 and selected[0]["verdict"] == "fail"
            and selected[0]["artifact"] == hashlib.sha256(BAD).hexdigest(),
            "The original worker did not recover exactly its own failed attempt")
    first.call("vm.destroy", {"vm": again})
    first.call("task.cancel", {"task": again, "reason": "The repair is already committed."})
    return first.grant


def run(ivm, kernel, work, ledger):
    source, socket = work / "source", work / "s"
    source.mkdir()
    (source / FILE).write_bytes(BASE)
    policy = work / "policy.json"
    policy.write_text(json.dumps({
        "verifier": {"argv": [sys.executable, "-I", "-B", "-c", VERIFIER]},
        "court": dict(artifact_path=FILE, offset=0, required=list(GOOD),
                      historical_failure=list(BAD)),
    }))
    policy.chmod(0o400)
    invoke(ivm, "ledger-init", ledger)
    invoke(ivm, "grant", ledger, json.dumps(dict(GRANT, jti="root", parent_jti=None,
                                                cost_cap_micro_usd=100)))
    daemon = sp.Popen([ivm, "serve-vmm", socket, work / "state", ledger, kernel, policy],
                      stdin=sp.PIPE, stdout=sp.DEVNULL, env=dict(CLEAN, IVM_SUCCESSOR="1"))
    try:
        deadline = time.monotonic() + 60
        while not socket.exists():
            require(daemon.poll() is None and time.monotonic() < deadline,
                    "The hypervisor daemon could not start")
            time.sleep(0.05)
        grant = session(ivm, socket, source, ledger)
    finally:
        daemon.stdin.close()
        try:
            daemon.wait(30)
        except sp.TimeoutExpired:
            daemon.kill()
            daemon.wait()
    require(daemon.returncode == 0, "The daemon did not stop cleanly")
    require(invoke(ivm, "doctor", "--json", ledger)["healthy"], "Core verification failed")
    return grant


def evidence(ledger, grant):
    events = wag_events(ledger.read_bytes())
    charges = [e["micro_usd"] for e in events if e["op"] == "charge" and e["jti"] == grant]
    settled = any(e["op"] == "settle" and e["jti"] == grant for e in events)
    require(charges.count(EDIT_COST) == 1 and settled, "Missing charge or settlement")
    cold = Path(f"{ledger}.control/spine/cold")
    atoms, rejections = [], []
    for segment in sorted(cold.glob("*.jsonl")):
        for line in segment.read_bytes().splitlines():
            for row in json.loads(line)["record"]["puts"]:
                if row["stream"] == "experience":
                    atoms.append(row["body"]["value"])
                elif row["stream"] == "flight" and row["body"]["event"] == "task.verify":
                    if row["body"]["verdict"] == "fail":
                        rejections.append(row["body"])
    require([a["verification"]["verdict"] for a in atoms] == ["fail", "pass"]
            and len(rejections) == 1 and "court" in rejections[0]["blobs"]
            and rejections[0]["experience_id"] == atoms[0]["experience_id"]
            and rejections[0]["execution"] == atoms[0]["execution"]["branch_id"]
            and atoms[0]["execution"]["cost_micro_usd"] == EDIT_COST + 3  # keep, recall, cat
            and atoms[0]["state"]["delta_digest"] == hashlib.sha256(BAD).hexdigest()
            and atoms[1]["state"]["delta_digest"] == hashlib.sha256(GOOD).hexdigest()
            and atoms[0]["verification"]["reason"].startswith("court:"),
            "Missing rejection or repair provenance")
    return sum(charges), rejections[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    out = args.out_dir or Path(tempfile.mkdtemp(prefix="ivm-rollback-", dir="/tmp"))
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    ledger, page = out.resolve() / "ledger", out.resolve() / "rollback_demo.html"
    for path in (ledger, Path(f"{ledger}.control"), page):
        require(not os.path.lexists(path), f"Keeping existing {path}. Choose a fresh --out-dir.")
    print("What survives when an AI agent rolls back?", flush=True)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ivm-demo-") as tmp:
        work = Path(tmp).resolve()
        ivm, kernel, viewer = binaries(work)
        grant = run(ivm, kernel, work, ledger)
        report = invoke(viewer, "verify", ledger, "--json")
        spent, rejection = evidence(ledger, grant)
        require(report["ok"] and report["charged_micro_usd"] == spent,
                "Viewer integrity or WAG accounting disagrees with the ledger")
        sp.run([viewer, "snapshot-html", ledger, "--out", page], check=True)
    print("Rolled back — workspace source and guest RAM restored, 0 residual bad edits.")
    print(f"Survived — WAG charged {EDIT_COST} micro-USD for the bad edit, "
          f"{spent} total after settlement.")
    print(f"Failed attempt and Court rejection receipt at SEQ {rejection['sequence']}.")
    print(f"ExperienceAtom {rejection['experience_id']}")
    print(f"Spine SHA-256 chain through SEQ {report['head']} and CAS verified.")
    print("Handoff, Court pass and commit succeeded.")
    print("ivm offered the first worker its own failure for reuse on the same inputs.")
    print("The duplicate task 'same-question' was canceled after that check.")
    print(f"Ledger    {ledger}\nOpen      {page}")
    if sys.platform == "darwin" and sys.stdout.isatty():
        sp.run(["/usr/bin/open", page], check=False)


if __name__ == "__main__":
    main()
