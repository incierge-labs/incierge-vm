#!/usr/bin/env python3
from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from processes import run as run_command

ROOT = Path(__file__).resolve().parent.parent
MILESTONES_PATH = ROOT / "state" / "milestones.json"
RUNS_LOG = ROOT / "state" / "autoloop_runs.jsonl"
STATUS_PATH = ROOT / "state" / "autoloop_status.json"
VERIFY_SCRIPT = ROOT / "scripts" / "verify_gate.sh"
# The gate runs all hardware tests, a fuzzing campaign and Miri, which takes some 15 minutes.
VERIFY_SECONDS = 3600
# What a reviewer is shown of a change. It is told if that is not all.
DIFF_CHARS = 200_000
# The tree without any files, which git knows in every repository.
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

ENV = os.environ.copy()
ENV["PATH"] = (
    f"{Path.home() / '.local/bin'}:{Path.home() / '.cargo/bin'}:"
    f"/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:{ENV.get('PATH', '')}"
)


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_event(event: str, **fields: object) -> None:
    rec = {"ts": now_iso(), "event": event, **fields}
    RUNS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with RUNS_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    STATUS_PATH.write_text(json.dumps(rec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[{rec['ts']}] {event}: {json.dumps(fields, ensure_ascii=False)}", flush=True)


def run_cmd(
    args: list[str], timeout: int = 900, input_text: str | None = None, env: dict[str, str] | None = None
) -> tuple[int, str, str]:
    """Exit status, output and errors of a command. After the timeout, which is status 124, nothing
    that it has started is left, so that it cannot get in the way of the next attempt."""
    try:
        proc = run_command(args, str(ROOT), env or ENV, input_text, timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        return 124, exc.stdout or "", f"TIMEOUT after {timeout}s\n{exc.stderr or ''}"
    except OSError as exc:
        return 127, "", f"{args[0]} cannot be started: {exc}"


def load_milestones() -> dict:
    return json.loads(MILESTONES_PATH.read_text(encoding="utf-8"))


def save_milestones(doc: dict) -> None:
    MILESTONES_PATH.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def update_milestone(mid: str, **fields: object) -> None:
    """Change fields of one milestone. Those that become None are removed."""
    doc = load_milestones()
    for item in doc["milestones"]:
        if item["id"] == mid:
            item.update(fields)
            for name in [k for k, v in fields.items() if v is None]:
                del item[name]
    save_milestones(doc)


def invoke_builder(prompt: str, preferred: str = "claude") -> tuple[str, int, str]:
    order = ["claude", "codex", "agy"] if preferred == "claude" else ["codex", "claude", "agy"]
    last_out = ""
    for runner in order:
        log_event("builder_start", runner=runner)
        if runner == "claude":
            rc, out, err = run_cmd(
                ["claude", "-p", "--dangerously-skip-permissions", prompt],
                timeout=2700,
                input_text="",
            )
        elif runner == "codex":
            rc, out, err = run_cmd(
                ["codex", "exec", "--dangerously-bypass-approvals-and-sandbox", "-C", str(ROOT), "-"],
                timeout=2700,
                input_text=prompt,
            )
        else:
            rc, out, err = run_cmd(["agy", "-p", prompt], timeout=2700, input_text="")

        combined = f"{out}\n{err}".strip()
        last_out = combined[-4000:]
        lowered = combined.lower()
        quota_hit = any(
            k in lowered
            for k in (
                "hit your limit",
                "rate_limit_error",
                "not logged in",
                "usage limit",
                "resource_exhausted",
                "insufficient_quota",
                "exceeded your current quota",
            )
        )
        if rc == 0 and not quota_hit:
            return runner, 0, last_out
        log_event("builder_fallback", runner=runner, rc=rc, quota_hit=quota_hit, tail=last_out[-600:])
    return order[-1], 1, last_out


def candidate_diff() -> tuple[str, str]:
    """The status and the whole difference to the last commit, with the contents of new files.
    Raises RuntimeError if git fails, since a change that nobody can see cannot be reviewed."""

    def git(*args: str, env: dict[str, str] | None = None) -> str:
        rc, out, err = run_cmd(["git", *args], timeout=120, env=env)
        if rc != 0:
            raise RuntimeError(f"git {args[0]}: status {rc}: {err[-300:]}")
        return out

    status = git("status", "--short", "--untracked-files=all")
    has_commit = run_cmd(["git", "rev-parse", "--verify", "--quiet", "HEAD"], timeout=30)[0] == 0
    base = "HEAD" if has_commit else EMPTY_TREE
    index = ROOT / git("rev-parse", "--git-path", "index").strip()
    with tempfile.TemporaryDirectory() as work:
        # New files are only part of a diff if the index knows of them. This is a copy of it.
        copy = Path(work) / "index"
        if index.exists():
            shutil.copyfile(index, copy)
        env = {**ENV, "GIT_INDEX_FILE": str(copy)}
        git("add", "--intent-to-add", "--", ".", env=env)
        # Records of the campaigns are long, so they come after all code.
        code = git("diff", "--no-ext-diff", base, "--", ".", ":(exclude)state", env=env)
        state = git("diff", "--no-ext-diff", base, "--", "state", env=env) if (ROOT / "state").is_dir() else ""
    return status, code + state


def parse_review(out: str) -> dict | None:
    """The last verdict in the output of a reviewer, or None if it is not a whole and valid one."""
    starts = [m.start() for m in re.finditer(r'\{\s*"(?:verdict|p0_findings)"\s*:', out)]
    if not starts:
        return None
    try:
        parsed, _ = json.JSONDecoder().raw_decode(out, starts[-1])
    except (json.JSONDecodeError, RecursionError):
        return None
    if set(parsed) != {"verdict", "p0_findings"} or parsed["verdict"] not in ("PASS", "REJECT"):
        return None
    findings = parsed["p0_findings"]
    if not isinstance(findings, list) or not all(isinstance(f, str) for f in findings):
        return None
    return parsed


def invoke_blind_reviewer(builder_runner: str, milestone: dict, verify_output: str) -> tuple[bool, str]:
    """Whether a tool of another vendor has reviewed the change and found nothing. Without an
    answer that says so nobody knows, and that is no pass."""
    reviewer = "codex" if builder_runner != "codex" else "claude"

    def unmeasurable(why: str, **fields: object) -> tuple[bool, str]:
        log_event("blind_review_unmeasurable", reviewer=reviewer, milestone=milestone["id"], why=why, **fields)
        return False, json.dumps({"verdict": "UNMEASURABLE", "reason": why}, ensure_ascii=False)

    try:
        diff_stat, diff_body = candidate_diff()
    except (RuntimeError, OSError) as exc:
        return unmeasurable(f"the change cannot be shown: {exc}")
    extent = "complete, with the contents of new files"
    if len(diff_body) > DIFF_CHARS:
        extent = (
            f"CUT OFF after {DIFF_CHARS} of {len(diff_body)} characters: read all other files "
            "in GIT STATUS yourself before you decide"
        )
    review_prompt = (
        "You are an adversarial read-only systems & defensive hypervisor reviewer auditing a candidate patch for incierge-vm.\n"
        "Do NOT modify any files. Read docs/DEFINITION_OF_DONE.md, docs/FOUNDATION_MODELS.md, and docs/SYSTEMS_ENGINEERING.md if needed, "
        "and inspect the milestone requirements, git status/diff, and verify_gate output.\n"
        "Flag ONLY concrete P0 defects:\n"
        "1. Missing required milestone deliverables, weakened acceptance oracles, or tautological/fake tests that cannot fail.\n"
        "2. Memory safety / FFI UB, shared-memory double-fetch (TOCTOU), unclosed handle/FD leaks, or privilege/isolation bypasses in Rust/Swift/Assembly.\n"
        "3. External protocol dialect leakage (MCP/A2A wire schemas) inside Lv.2-Lv.5 core layers.\n"
        "4. Secret leaks or >5MB binary artifacts.\n\n"
        f"MILESTONE:\n{json.dumps(milestone, indent=2, ensure_ascii=False)}\n\n"
        f"GIT STATUS:\n{diff_stat}\n\n"
        f"VERIFY_GATE_TAIL:\n{verify_output[-2500:]}\n\n"
        f"GIT DIFF ({extent}):\n{diff_body[:DIFF_CHARS]}\n\n"
        'Respond at the very end with a single JSON object: {"verdict":"PASS","p0_findings":[]} '
        'or {"verdict":"REJECT","p0_findings":["concrete defect"]}'
    )
    log_event("blind_review_start", reviewer=reviewer, milestone=milestone["id"])
    # The prompt is too long for an argument.
    command = ["codex", "exec", "-s", "read-only", "-C", str(ROOT), "-"] if reviewer == "codex" else ["claude", "-p"]
    rc, out, err = run_cmd(command, timeout=900, input_text=review_prompt)
    if rc != 0:
        return unmeasurable(f"the reviewer has failed with status {rc}", tail=f"{out}\n{err}".strip()[-500:])
    parsed = parse_review(out)
    if parsed is None:
        return unmeasurable("the reviewer has given no valid verdict", tail=out.strip()[-500:])
    findings = parsed["p0_findings"]
    passed = parsed["verdict"] == "PASS" and len(findings) == 0
    return passed, json.dumps(parsed, ensure_ascii=False)


def run_verify_gate() -> tuple[bool, int, str]:
    rc, out, err = run_cmd(["bash", str(VERIFY_SCRIPT)], timeout=VERIFY_SECONDS)
    combined = f"{out}\n{err}".strip()
    m = re.search(r"total_passed_tests=(\d+)", combined)
    passed_cnt = int(m.group(1)) if m else 0
    return rc == 0, passed_cnt, combined


def has_meaningful_changes() -> bool:
    _, out, _ = run_cmd(["git", "status", "--porcelain"], timeout=30)
    lines = [ln for ln in out.splitlines() if ln.strip() and "state/autoloop_" not in ln]
    return len(lines) > 0


def git_step(mid: str, *args: str, timeout: int = 60) -> bool:
    rc, out, err = run_cmd(["git", *args], timeout=timeout)
    if rc != 0:
        log_event("git_land_failed", milestone=mid, step=args[0], rc=rc, out=out[-500:], err=err[-500:])
    return rc == 0


def landing_message(milestone: dict, passed_tests: int) -> str:
    return f"feat({milestone['id'].lower()}): [{milestone['level']}] {milestone['title']} ({passed_tests} tests pass)"


def land_milestone(milestone: dict, passed_tests: int) -> bool:
    """Commit and push an accepted change. Until it is committed, the milestone is `landing`, which
    `resume_landing` can go on from. Only then is it `done`."""
    mid = milestone["id"]
    update_milestone(mid, status="landing", passed_tests=passed_tests)
    message = landing_message(milestone, passed_tests)
    if not (git_step(mid, "add", "-A") and git_step(mid, "commit", "-m", message)):
        reopen(milestone)
        return False
    return record_landing(milestone, passed_tests)


def reopen(milestone: dict) -> None:
    before = milestone.get("status")
    update_milestone(
        milestone["id"],
        status="pending" if before in (None, "landing", "done") else before,
        passed_tests=None,
    )


def record_landing(milestone: dict, passed_tests: int) -> bool:
    """The last commit is the change of this milestone: say so, and push both."""
    mid = milestone["id"]
    rc, rev, err = run_cmd(["git", "rev-parse", "HEAD"], timeout=15)
    if rc != 0:
        log_event("git_land_failed", milestone=mid, step="rev-parse", rc=rc, out="", err=err[-500:])
        return False
    rev = rev.strip()
    update_milestone(mid, status="done", completed_at=now_iso(), passed_tests=passed_tests, landed_rev=rev)
    if not (commit_state(mid) and push_landing(mid, rev)):
        return False
    log_event("milestone_landed", milestone=mid, level=milestone["level"], rev=rev[:7], passed_tests=passed_tests)
    return True


def commit_state(mid: str) -> bool:
    """Commit the state of the milestones, if it is not yet."""
    path = str(MILESTONES_PATH.relative_to(ROOT))
    rc, changed, _ = run_cmd(["git", "status", "--porcelain", "--", path], timeout=30)
    if rc == 0 and not changed.strip():
        return True
    return git_step(mid, "commit", "-m", f"chore({mid.lower()}): record that the milestone is done", "--", path)


def is_pushed(rev: str) -> bool:
    return run_cmd(["git", "merge-base", "--is-ancestor", rev, "origin/main"], timeout=30)[0] == 0


def push_landing(mid: str, rev: str) -> bool:
    rc, out, err = run_cmd(["git", "push", "origin", "main"], timeout=120)
    # On another branch, nothing would be pushed, and with success.
    if rc != 0 or not is_pushed(rev):
        log_event("git_push_failed", milestone=mid, rc=rc, out=out[-500:], err=err[-500:])
        return False
    return True


def resume_landing() -> bool:
    """Complete what an earlier run of this loop did not get to: a milestone whose change was
    committed and not recorded, or recorded and not pushed."""
    for ms in load_milestones()["milestones"]:
        if ms.get("status") == "landing":
            passed_tests = int(ms.get("passed_tests") or 0)
            rc, subject, _ = run_cmd(["git", "log", "-1", "--format=%s"], timeout=15)
            is_committed = rc == 0 and subject.strip() == landing_message(ms, passed_tests)
            log_event("landing_resumed", milestone=ms["id"], is_committed=is_committed)
            if not is_committed:
                reopen(ms)
            elif not record_landing(ms, passed_tests):
                return False
        elif ms.get("status") == "done" and ms.get("landed_rev") and not is_pushed(ms["landed_rev"]):
            log_event("push_resumed", milestone=ms["id"], rev=ms["landed_rev"][:7])
            if not (commit_state(ms["id"]) and push_landing(ms["id"], ms["landed_rev"])):
                return False
    return True


def main() -> int:
    os.chdir(ROOT)
    if not resume_landing():
        return 1
    doc0 = load_milestones()
    done_counts = [int(m.get("passed_tests") or 0) for m in doc0["milestones"] if m.get("status") == "done"]
    prev_test_floor = max([4] + [c + 2 for c in done_counts])
    log_event("autoloop_boot", root=str(ROOT), initial_test_floor=prev_test_floor)

    while True:
        doc = load_milestones()
        pending = [m for m in doc["milestones"] if m.get("status") != "done"]
        if not pending:
            log_event("autoloop_all_complete", total_milestones=len(doc["milestones"]))
            return 0

        ms = pending[0]
        mid = ms["id"]
        log_event("milestone_begin", milestone=mid, level=ms["level"], title=ms["title"], test_floor=prev_test_floor)

        feedback = ""
        builder_used = "claude"
        gate_ok = False
        passed_cnt = 0

        for attempt in range(1, 5):
            prompt = (
                f"You are working inside {ROOT} on `incierge-vm` (Apple Silicon M1 ARM64 macOS, kern.hv_support=1).\n"
                f"Read AGENTS.md, docs/DEFINITION_OF_DONE.md, docs/FOUNDATION_MODELS.md, docs/SYSTEMS_ENGINEERING.md, "
                f"docs/MILESTONES.md, and state/milestones.json first.\n"
                f"You may also inspect read-only reference clones ~/ref/incierge-ro and ~/ref/incierge-oss-ro (do NOT modify them).\n"
                f"Implement Milestone {mid} ({ms['level']}: {ms['title']}) without compromise.\n\n"
                f"Requirements:\n"
                + "\n".join(f"- {r}" for r in ms["requirements"])
                + "\n\nRules:\n"
                "- Do NOT modify state/milestones.json or scripts/autoloop.py.\n"
                "- Keep Lv.2-Lv.5 completely protocol-neutral (no MCP/A2A wire schemas inside VMM, virtual devices, or Guest OS).\n"
                "- If README.md exists with `<!-- ivm-bench: start -->`, do not corrupt the ivm-bench block unless re-running `bash scripts/bench.sh`.\n"
                "- Run `bash scripts/verify_gate.sh` yourself and fix ALL compiler errors and test failures until `verify_gate.sh` prints PASS.\n"
                f"- Total executed passing tests must be >= {prev_test_floor}.\n"
                "- Do NOT create git commits or push yourself; leave changes in the working tree for external verification & blind review.\n"
            )
            if feedback:
                prompt += f"\nPREVIOUS ATTEMPT FAILED GATE/REVIEW — FIX THESE EXACT ISSUES:\n{feedback}\n"

            builder_used, _, _ = invoke_builder(prompt, preferred="claude")

            if not has_meaningful_changes():
                feedback = "Working tree had zero code changes. Implement the milestone requirements."
                log_event("gate_empty_diff", milestone=mid, attempt=attempt)
                continue

            gate_ok, passed_cnt, verify_out = run_verify_gate()
            if not gate_ok:
                feedback = f"`bash scripts/verify_gate.sh` failed:\n{verify_out[-3500:]}"
                log_event("gate_verify_failed", milestone=mid, attempt=attempt, tail=verify_out[-900:])
                continue

            if passed_cnt < prev_test_floor:
                feedback = (
                    f"Test count regression: got {passed_cnt} passing tests, expected >= {prev_test_floor}. "
                    "Add real falsifiable positive + negative tests for the new milestone."
                )
                gate_ok = False
                log_event("gate_test_ratchet_failed", milestone=mid, attempt=attempt, passed=passed_cnt, floor=prev_test_floor)
                continue

            rev_ok, rev_detail = invoke_blind_reviewer(builder_used, ms, verify_out)
            if not rev_ok:
                feedback = f"Cross-family blind diff check did not pass:\n{rev_detail}"
                gate_ok = False
                log_event("blind_review_rejected", milestone=mid, attempt=attempt, detail=rev_detail)
                continue
            log_event("blind_review_passed", milestone=mid, attempt=attempt, detail=rev_detail)
            break

        if not gate_ok:
            log_event("milestone_halted", milestone=mid, reason="exhausted_4_attempts")
            return 1

        if not land_milestone(ms, passed_cnt):
            return 1
        prev_test_floor = max(prev_test_floor + 2, passed_cnt + 2)

        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
