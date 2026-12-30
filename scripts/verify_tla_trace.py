#!/usr/bin/env python3
"""Project signed Spine v2 transactions onto SpineTwoLogDoneGate safety invariants.

The Python replay checks the cold prefix and logical state. For a deployed
LEDGER.control/spine/cold it additionally checks every WAG anchor, physical CAS
objects and the hot index, and binds the replay head to ivm doctor's signature
verification. A detached JSONL projection alone cannot attest external stores.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
MODEL = ROOT / "specs/tla/SpineTwoLogDoneGate"
SCHEMA = "incierge-vm.spine.v2"
ZERO = "0" * 64
TWO_LOG = "TwoLogEquivalenceWhenMeasurable"
DONE = "DoneGateSoundness"
CAS = "CasPinAndTombstoneIntegrity"
EPOCH = "EpochAuthoritySafety"


def require(condition, invariant):
    if not condition:
        raise ValueError(invariant)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def sha(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "invalid digest")
    return value


def seal(value):
    # ivm-attest v1: tag + ML-DSA-65 + Ed25519 + P-256. Authentication is
    # performed against the local key lineage by doctor, never inferred here.
    require(re.fullmatch("01[0-9a-f]{6874}", value), "malformed seal")


def wag_hashes(path):
    hashes = []
    with path.open("rb") as ledger:
        for line in ledger:
            row = json.loads(line, object_pairs_hook=unique)
            require(line.endswith(b"\n") and row["seq"] == len(hashes)
                    and row["prev"] == (hashes[-1] if hashes else ZERO), TWO_LOG)
            encoded = json.dumps([row["seq"], row["prev"], row["event"]],
                                 ensure_ascii=False, separators=(",", ":")).encode()
            require(digest(encoded) == row["hash"], TWO_LOG)
            hashes.append(row["hash"])
    require(hashes, TWO_LOG)
    return hashes


class Projection:
    def __init__(self, wag=None):
        self.wag = wag
        self.anchor = None
        self.tasks = {}
        self.executions = {}
        self.holders = {}
        self.atoms = {}
        self.receipts = {}
        self.blobs = {}
        self.permanent = set()
        self.pruned = set()
        self.last_position = 0
        self.rows = {}
        self.hot = []

    def apply(self, record):
        seq = record["seq"]
        puts = record["puts"]
        require(isinstance(puts, list), TWO_LOG)
        if "start" in record:
            self.hot = []
            if seq:
                carried = {(p["stream"], p["key"]): (p["carried_from"], p["body"]) for p in puts}
                require(len(carried) == len(puts) and carried == self.rows, TWO_LOG)
        position = max(seq, self.last_position + 1)
        active = []
        aborted = set()
        new_executions = []
        for n, put in enumerate(puts):
            stream, key, body = put["stream"], put["key"], put["body"]
            origin = put.get("carried_from")
            self.hot.append((seq, n, record["at_unix_ms"], stream, key, body, origin))
            if origin is not None:
                require("start" in record, TWO_LOG)
                if seq:
                    continue
            row = stream, key
            if stream in {"experience", "receipt", "flight", "flight_pruning", "handoff"}:
                require(body is not None and row not in self.rows, f"immutable {stream}")
            if body is None:
                require(row != ("control", "ledger_anchor"), TWO_LOG)
                if stream == "vm" and row in self.rows:
                    vm = self.rows[row][1]
                    if vm["state"] == "creating" and vm["execution"] is None:
                        aborted.add(vm["task"])
                if stream == "task":
                    self.release_task(key, aborted, active)
                self.rows.pop(row, None)
                continue
            self.rows[row] = (seq if origin is None else origin, body)
            active.append((n, stream, key, body))
            if stream == "task":
                epoch = body["epoch"]
                old = self.tasks.get(key)
                require(body["id"] == key and type(epoch) is int and epoch >= 1, EPOCH)
                if old:
                    require(old["epoch"] <= epoch <= old["epoch"] + 1, EPOCH)
                    require(old["state"] != "done" or body["state"] == "done", DONE)
                if body["agent"] is not None:
                    holder = self.holders.setdefault((key, epoch), body["agent"])
                    require(holder == body["agent"], EPOCH)
                self.tasks[key] = body
            elif stream == "execution":
                identity = body["identity"]
                require(identity["branch"]["execution"] == key and type(identity["epoch"]) is int, EPOCH)
                if seq and key not in self.executions:
                    new_executions.append(identity)
                require(self.executions.setdefault(key, identity) == identity, EPOCH)
            elif row == ("control", "ledger_anchor"):
                index, value = body["seq"], sha(body["hash"])
                require(type(index) is int and index >= 0, TWO_LOG)
                if self.anchor:
                    require(index > self.anchor[0] or self.anchor == (index, value), TWO_LOG)
                if self.wag is not None:
                    require(index < len(self.wag) and self.wag[index] == value, TWO_LOG)
                self.anchor = (index, value)

        # One signed line commits atomically. A task or execution update in
        # this transaction can follow the flight or receipt it authorises.
        for identity in new_executions:
            # A late result must refer to an execution admitted while its
            # epoch was current. A new identity cannot be backdated.
            task = self.tasks.get(identity["task"])
            require(task and identity["epoch"] == task["epoch"], EPOCH)
        for n, stream, key, body in active:
            if stream == "handoff":
                successor = body["successor"]
                task = self.tasks[body["task"]]
                require(key == body["execution"] and successor["task"] == body["task"]
                        and successor["epoch"] == body["epoch"] + 1
                        and successor["agent"] == body["to_agent"]
                        and successor["branch"]["execution"] != key, EPOCH)
                if seq:
                    require(task["epoch"] == successor["epoch"] and task["handoff"] == body
                            and self.executions[key]["agent"] == body["from_agent"]
                            and self.executions[key]["epoch"] == body["epoch"], EPOCH)
                owner = self.holders.setdefault((body["task"], successor["epoch"]), body["to_agent"])
                require(owner == body["to_agent"], EPOCH)
            elif stream == "experience":
                seal(body["seal"])
                value, task = body["value"], body["task"]
                run = value["execution"]
                atom = sha(value["experience_id"])
                require(key == run["branch_id"] + "/" + atom and atom not in self.atoms, DONE)
                require(value["verification"]["verdict"] in ("pass", "fail", "unmeasurable"), DONE)
                if seq:
                    self.authority(task, run["branch_id"], run["epoch"], run["agent_id"])
                self.atoms[atom] = (task, value)
            elif stream == "receipt":
                seal(body["seal"])
                receipt = body["value"]
                require(key == receipt["task"] and key not in self.receipts, DONE)
                self.receipts[key] = receipt
            elif stream in ("flight", "flight_pruning"):
                number = body["sequence"]
                suffix = f"/{n:020}" if stream == "flight" else ""
                if seq:
                    require(number == position and key == f"{position:020}" + suffix, CAS)
                self.last_position = max(number, self.last_position)
                if stream == "flight":
                    self.flight(body, seq)
                else:
                    require(body["digests"], CAS)
                    for blob in body["digests"]:
                        require(blob in self.blobs and blob not in self.permanent
                                and blob not in self.pruned, CAS)
                        require(all(self.tasks[t]["state"] in ("done", "canceled")
                                    for t in self.blobs[blob][1] if t in self.tasks), CAS)
                        self.pruned.add(blob)
        for task, state in self.tasks.items():
            if state["state"] == "done" or state["accepted"] is not None:
                require(task in self.receipts, DONE)
        for task, receipt in self.receipts.items():
            self.done(task, receipt)

    def release_task(self, key, aborted, active):
        # Only release_task's aborted, implicit registration may vanish.
        # Its failed flight and retention origin stay in the signed history.
        task = self.tasks.get(key)
        require(task and key in aborted and task["owns_grant"] is False
                and task["state"] not in ("done", "canceled") and task["accepted"] is None
                and task["executions"] == [] and key not in self.receipts
                and not any(i["task"] == key for i in self.executions.values())
                and not any(s == "vm" and body["task"] == key
                            for (s, _), (_, body) in self.rows.items()), TWO_LOG)
        require(any(s == "task_finalized_ms" and k == key and type(b) is int and b >= 0
                    for _, s, k, b in active), TWO_LOG)
        require(any(s == "flight" and b["task"] == key and b["epoch"] == task["epoch"]
                    and b["event"] == "vm.create" and b["state"] == "failed"
                    and b["execution"] is None for _, s, _, b in active), TWO_LOG)
        del self.tasks[key]
        self.holders = {k: v for k, v in self.holders.items() if k[0] != key}

    def execution_identity(self, task, branch, epoch):
        identity = self.executions.get(branch)
        require(identity and task in self.tasks and type(epoch) is int
                and epoch == identity["epoch"] <= self.tasks[task]["epoch"]
                and identity["task"] == task and identity["agent"] is not None
                and identity["agent"] == self.holders.get((task, epoch)), EPOCH)
        return identity

    def authority(self, task, branch, epoch, agent=None):
        identity = self.execution_identity(task, branch, epoch)
        require(epoch == self.tasks[task]["epoch"]
                and (agent is None or identity["agent"] == agent), EPOCH)

    def done(self, task, receipt):
        atom = self.atoms.get(receipt["experience_id"])
        require(atom and atom[0] == task and atom[1]["verification"]["verdict"] == "pass", DONE)
        value = atom[1]
        run = value["execution"]
        state = self.tasks[task]
        require(run["branch_id"] == receipt["branch"]
                and run["epoch"] == receipt["epoch"] == state["epoch"]
                and value["state"]["delta_digest"] == receipt["artifact"]
                and state["accepted"] == {"execution": receipt["branch"],
                                          "artifact": receipt["artifact"]}, DONE)
        self.authority(task, receipt["branch"], receipt["epoch"], run["agent_id"])
        require(self.executions[receipt["branch"]]["branch"]["authority"] == "root", DONE)

    def flight(self, row, seq):
        if seq and row["event"] == "vm.exec":
            # Completion can race cancellation, failure or an objective change.
            # This evidence never authorises a submission, verdict or commit.
            identity = self.execution_identity(row["task"], row["execution"], row["epoch"])
            require(row["vm"] == identity["branch"]["vm"]
                    and all(row.get(k) is None for k in ("artifact", "experience_id", "verdict")), EPOCH)
        elif seq and row["event"] in ("vm.submit", "task.verify", "task.complete"):
            self.authority(row["task"], row["execution"], row["epoch"])
        for blob in row["blobs"].values():
            name, size = sha(blob["sha256"]), blob["size_bytes"]
            length, tasks = self.blobs.setdefault(name, (size, set()))
            require(length == size and type(size) is int and size >= 0, CAS)
            tasks.add(row["task"])
            if row.get("artifact") or row.get("experience_id"):
                self.permanent.add(name)
            self.pruned.discard(name)

    def check_blobs(self, directory):
        for name, (size, _) in self.blobs.items():
            path = directory / name
            if name in self.pruned and not path.exists():
                continue
            require(path.is_file() and not path.is_symlink() and path.stat().st_size == size, CAS)
            require(digest(path.read_bytes()) == name, CAS)

    def check_hot(self, path, head):
        require(path.is_file(), TWO_LOG)
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            db.execute("BEGIN")
            meta = dict(db.execute("SELECT key,value FROM meta"))
            require((int(meta["head_seq"]), meta["head_hash"]) == head, TWO_LOG)
            rows = db.execute("SELECT seq,n,at_unix_ms,stream,key,body,carried_from "
                              "FROM rows ORDER BY seq,n")
            actual = [(*row[:5], json.loads(row[5], object_pairs_hook=unique), row[6]) for row in rows]
            require(actual == self.hot, TWO_LOG)
        finally:
            db.close()


def check_trace(path):
    cold = path if path.is_dir() else path.parent
    files = sorted(cold.glob("*.jsonl")) if path.is_dir() else [path]
    require(files, "empty cold trace")
    spine = cold.parent
    control = spine.parent
    deployed = cold.name == "cold" and spine.name == "spine" and control.name.endswith(".control")
    ledger = control.with_name(control.name.removesuffix(".control")) if deployed else None
    state = Projection(wag_hashes(ledger) if deployed else None)
    seq, prev, previous = 0, ZERO, None
    for number, segment in enumerate(files, start=1):
        if path.is_dir():
            require(segment.name == f"{number:06}.jsonl", TWO_LOG)
        data = segment.read_bytes()
        require(data and data.endswith(b"\n"), "empty or torn segment")
        for n, line in enumerate(data.splitlines()):
            envelope = json.loads(line, object_pairs_hook=unique)
            require(list(envelope) == ["record", "hash", "sig"], TWO_LOG)
            record = envelope["record"]
            seal(envelope["sig"])
            raw = line.removeprefix(b'{"record":').rsplit(b',"hash":', 1)[0]
            require(digest(raw) == envelope["hash"] and record["seq"] == seq
                    and record["prev"] == prev, TWO_LOG)
            require(("start" in record) == (n == 0), TWO_LOG)
            if n == 0:
                start = record["start"]
                require(start["schema"] == SCHEMA and start["segment"] == number
                        and start["previous_sha256"] == previous
                        and re.fullmatch("[0-9a-f]{4098}", start["verifying_key"]), TWO_LOG)
            state.apply(record)
            seq, prev = seq + 1, envelope["hash"]
        previous = digest(data)
    require(seq > 1 and state.rows, "empty transaction history")
    if deployed:
        state.check_hot(spine / "hot.sqlite", (seq - 1, prev))
        state.check_blobs(control / "cas/blobs")
        binary = os.environ.get("IVM_BIN", TARGET / "debug/ivm")
        result = subprocess.run([binary, "doctor", ledger], capture_output=True, text=True)
        require(result.returncode == 0, "signed history verification failed")
        history = json.loads(result.stdout)["checks"]["log_from_the_beginning"]
        require(history["ok"] and history["found"] == {"seq": seq - 1, "hash": prev}, TWO_LOG)
    return {"transactions": seq, "head": prev, "atoms": len(state.atoms),
            "receipts": len(state.receipts), "pruned": len(state.pruned),
            "external_stores_and_signatures_checked": deployed}


MUTANTS = {
    EPOCH: r"/\ e = epoch               \* Epoch authority fence!",
    DONE: r'/\ <<e, b, "Pass">> \in cold_atoms' + "\n    /\\ b \\in cas_blobs",
    CAS: r"/\ b \in cold_pruned" + "\n    /\\ cas_blobs'",
}


def models(source):
    yield None, source
    for invariant, guard in MUTANTS.items():
        require(source.count(guard) == 1, "TLC mutation target missing: " + invariant)
        yield invariant, source.replace(guard, guard.replace(guard.splitlines()[0], r"/\ TRUE"))


def tlc(jar):
    require(jar and Path(jar).is_file() and shutil.which("java"), "missing TLC runtime or IVM_TLA2TOOLS_JAR")
    TARGET.mkdir(parents=True, exist_ok=True)
    for mutant, text in models(MODEL.with_suffix(".tla").read_text()):
        with tempfile.TemporaryDirectory(dir=TARGET) as work:
            path = Path(work) / MODEL.name
            path.with_suffix(".tla").write_text(text)
            shutil.copyfile(MODEL.with_suffix(".cfg"), path.with_suffix(".cfg"))
            result = subprocess.run(["java", "-XX:+UseParallelGC", "-Xmx1g", "-cp",
                                     str(Path(jar).resolve()), "tlc2.TLC", "-workers", "1",
                                     "-cleanup", MODEL.name], cwd=work,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if mutant:
                passed = result.returncode != 0 and f"Invariant {mutant} is violated" in result.stdout
            else:
                passed = (result.returncode == 0 and "No error has been found" in result.stdout
                          and re.search(r"[1-9][0-9,]* distinct states found", result.stdout))
            if not passed:
                raise ValueError(f"TLC {mutant or 'baseline'} failed\n{result.stdout[-4000:]}")
            print(f"TLC {mutant or 'baseline'}: expected result", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", type=Path)
    parser.add_argument("--tlc", action="store_true", help="require TLC even without --trace")
    args = parser.parse_args()
    if not args.trace and not args.tlc:
        parser.error("select --trace PATH or --tlc")
    result = check_trace(args.trace.resolve(strict=True)) if args.trace else {}
    jar = os.environ.get("IVM_TLA2TOOLS_JAR")
    if args.tlc or jar:
        tlc(jar)
        result["tlc"] = "baseline and three mutants checked"
    else:
        result["tlc"] = "unverified (jar not configured)"
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        sys.exit(f"Trace rejected: {error}")
