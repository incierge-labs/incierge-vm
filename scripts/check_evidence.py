#!/usr/bin/env python3
"""Whether the evidence of the defensive campaign is there, complete, good, and about the
source that is there now. Anything that is missing or cannot be read is a failure.

    scripts/check_evidence.py fuzz REPORT SECONDS    a report of scripts/fuzz.sh
    scripts/check_evidence.py audit TOOL             state/cvp/TOOL.json (+ state/cvp_disposition.json under bounded-audit SHA-bound disposition)
    scripts/check_evidence.py self-test REPORT       that damaged reports are noticed
"""

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence import ROOT, digest, files, unread

# Tests that each part of the Miri campaign had when this was written, by name. There may be more.
MIRI = {
    "properties": {
        "archive",
        "bus_frame",
        "elf_images",
        "esr_exit",
        "fdt",
        "frames_paging",
        "heap::tests::a_heap_only_has_aligned_words",
        "init_frame",
        "mmio_devices",
        "secret_scan",
        "tap_ring",
        "the_heap_of_the_guest_stays_in_its_ram",
        "wag_ledger",
    },
    "ivm-proto": {
        "blob::tests::media_types_have_one_spelling",
        "blob::tests::references_survive_both_encodings_and_bind_the_contents",
        "bus::tests::a_call_carries_no_more_data_than_is_documented",
        "bus::tests::a_connection_is_irreversible_and_a_new_frame_for_a_tool_is_not_a_read",
        "bus::tests::a_frame_that_understates_its_effect_is_no_call",
        "bus::tests::a_function_of_another_device_is_never_taken_for_one_of_this",
        "bus::tests::every_function_has_a_number_of_its_own_and_survives_the_wire",
        "bus::tests::frames_that_contradict_themselves_are_refused",
        "bus::tests::replies_and_findings_survive_the_wire",
        "bus::tests::the_epoch_of_the_task_survives_the_wire",
        "bus::tests::the_order_of_the_next_actions_survives_the_wire",
        "bus::tests::whatever_is_encoded_can_be_decoded",
        "intent::tests::all_twelve_operations_survive_both_encodings",
        "intent::tests::capabilities_are_named_where_they_belong_and_only_there",
        "intent::tests::damaged_frames_are_rejected",
        "intent::tests::deserialized_frames_are_checked_like_decoded_ones",
        "intent::tests::digests_differ_in_every_field",
        "intent::tests::verdicts_add_up_to_a_pass_only_if_all_are_one",
        "intent::tests::wire_format_is_fixed",
        "tap::tests::any_edit_reorder_or_removal_is_detected",
        "tap::tests::intact_runs_verify_and_since_selects_by_seq",
        "wire::tests::lengths_are_checked_before_they_are_believed",
        "wire::tests::records_are_read_as_written_and_not_when_anything_is_missing_or_left",
    },
    "ivm-devices": {
        "ring::tests::chain_continues_across_drains",
        "ring::tests::flooding_neither_evicts_events_nor_hides_what_follows",
        "rtc::tests::it_shows_the_time_and_what_it_is",
        "serial::tests::a_saved_register_has_no_bits_that_a_store_cannot_set",
        "serial::tests::divisor_and_loopback_send_nothing",
        "serial::tests::input_is_bounded",
        "serial::tests::interrupts_say_why_and_end_when_served",
        "tap::tests::a_guest_knows_how_much_it_can_still_log",
        "tap::tests::doorbell_takes_a_descriptor_and_reports_the_result",
        "tap::tests::no_store_but_the_doorbell_changes_a_register",
        "tap::tests::observations_are_logged_as_the_text_that_they_are",
        "tap::tests::requests_at_the_limits_are_logged_and_those_beyond_denied",
        "tap::tests::window_has_exact_bounds",
        "uart::tests::bulk_store_sends_eight_bytes_in_order_within_the_same_limits",
        "uart::tests::output_is_bounded",
        "uart::tests::output_needs_the_uart_and_its_transmitter_enabled",
        "uart::tests::transmit_checks_the_whole_range_and_obeys_console_limits",
        "uart::tests::window_has_exact_bounds",
    },
    "ivm-vmm": {
        "exit::tests::a_wait_with_a_time_limit_is_told_from_one_without",
        "exit::tests::data_abort_syndrome_fields_decode",
        "exit::tests::data_aborts_that_cannot_be_emulated_have_no_transfer",
        "exit::tests::exit_reasons_other_than_exceptions_ignore_the_syndrome",
        "exit::tests::syndromes_decode_by_exception_class",
        "fdt::tests::a_reader_finds_what_was_put_in",
        "fdt::tests::no_length_is_cut_off",
        "fdt::tests::no_name_can_end_early",
        "gic::tests::a_level_is_pending_for_as_long_as_the_line_is_high",
        "gic::tests::a_state_that_contradicts_itself_is_not_deserialized",
        "gic::tests::an_edge_is_taken_once",
        "gic::tests::deactivation_can_be_separate",
        "gic::tests::interrupts_that_never_end_take_up_no_more_and_more_memory",
        "gic::tests::lines_that_do_not_exist_are_not_connected",
        "gic::tests::software_can_interrupt_its_own_cpu",
        "gic::tests::the_binary_point_decides_who_preempts",
        "gic::tests::urgent_ones_preempt_and_masked_ones_wait",
        "image::tests::a_kernel_can_be_linked_elsewhere_but_only_as_a_whole",
        "image::tests::every_truncated_file_is_rejected",
        "image::tests::malformed_files_are_rejected",
        "image::tests::segments_and_entry_are_those_of_the_file",
        "image::tests::segments_that_share_a_page_are_rejected",
        "image::tests::the_first_instruction_is_all_in_the_file",
    },
}
# A target that does less is stuck or does nothing: the slowest one does some 250 in a second.
EXECUTIONS_PER_SECOND = 25


def targets():
    return {p.stem for p in (ROOT / "fuzz/fuzz_targets").glob("*.rs")}


def finding_fingerprint(tool, f):
    payload = json.dumps(
        {
            "tool": tool,
            "severity": f.get("severity"),
            "file": f.get("file"),
            "line": f.get("line"),
            "defect": f.get("defect"),
            "trigger": f.get("trigger"),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def fuzz_problems(report, seconds, source):
    problems = []

    def need(is_so, what):
        if not is_so:
            problems.append(what)

    need(report.get("source_sha256") == source, "it is about other source")
    need(report.get("result") == "passed" and report.get("failures") == [], "it says that something failed")
    need(report.get("sanitizer") == "address", "there was no sanitizer")
    need(report.get("seconds_per_target", 0) >= seconds, "it was too short")
    tools = report.get("tools", {})
    need(all(tools.get(t) for t in ("cargo-fuzz", "rustc", "miri")), "a tool is unknown")
    fuzzed = report.get("targets", {})
    need(targets() and set(fuzzed) == targets(), f"targets differ: {sorted(targets() ^ set(fuzzed))}")
    for name, of in fuzzed.items():
        is_good = of.get("result") == "passed" and of.get("exit_status") == 0 and of.get("crashes") == []
        need(is_good, f"{name} has failed")
        need((of.get("seconds") or 0) >= seconds, f"{name} was too short")
        need((of.get("executions") or 0) >= seconds * EXECUTIONS_PER_SECOND, f"{name} did next to nothing")
        need((of.get("coverage_edges") or 0) > 1, f"{name} has reached nothing")
    checked = report.get("miri", {})
    need(set(checked) == set(MIRI), "parts of the Miri campaign are missing")
    for name, of in checked.items():
        is_good = (of.get("result") == "passed" and of.get("exit_status") == 0 and of.get("errors") == []
                   and of.get("tests_failed") == 0 and of.get("tests_ignored") == 0)
        need(is_good, f"Miri has failed for {name}")
        names = of.get("tests")
        names = names if isinstance(names, list) else []
        lost = sorted(MIRI.get(name, set()) - set(names))
        need(names and not lost, f"tests are missing in Miri for {name}: {lost}")
        is_complete = len(names) == len(set(names)) == of.get("tests_passed")
        need(is_complete, f"Miri has counted {of.get('tests_passed')} tests for {name}, but {len(set(names))} are named")
    return problems


def disposition_problems(audit, tool, source, disp):
    if not isinstance(disp, dict):
        return ["disposition ledger is missing or unreadable"]
    problems = []
    if disp.get("schema") != "ivm.cvp_disposition.v1":
        problems.append("disposition schema mismatch")
    if disp.get("policy_ref") != "bounded-audit-reversible-release" or disp.get("governance_ref") != "verification-condition-invariance":
        problems.append("disposition missing bounded-audit-reversible-release / verification-condition-invariance authority binding")
    if disp.get("source_sha256") != source:
        problems.append("disposition is about other source")
    entries = disp.get("entries")
    if not isinstance(entries, list):
        return problems + ["disposition entries missing"]
    mine = []
    for e in entries:
        if not isinstance(e, dict):
            problems.append("disposition entry is no object")
        elif e.get("tool") == tool:
            mine.append(e)
            if e.get("disposition") != "acknowledged_carry" or not e.get("backlog_target"):
                problems.append("disposition entry is not acknowledged_carry with backlog_target")
    for key in ("id", "defect_sha256"):
        values = [e.get(key) for e in mine]
        if not all(isinstance(v, str) and v for v in values) or len(set(values)) != len(values):
            problems.append(f"duplicate or missing {key} in disposition")
    findings = audit.get("answer", {}).get("findings")
    if not isinstance(findings, list) or not findings:
        problems.append("REJECT audit has no structured findings list to disposition")
        return problems
    # Each entry is for one finding and is used up by it, also if another one is the same.
    left = list(range(len(mine)))
    unacked = 0
    for f in findings:
        match = next((i for i in left if disposes_of(mine[i], tool, f)), None)
        if match is None:
            unacked += 1
        else:
            left.remove(match)
    if unacked:
        problems.append(f"{unacked} finding(s) lack exact SHA-bound acknowledged_carry disposition")
    if left:
        problems.append(f"{len(left)} disposition entries are for no finding of the raw audit")
    return problems


def disposes_of(entry, tool, finding):
    return (
        isinstance(finding, dict)
        and entry.get("defect_sha256") == finding_fingerprint(tool, finding)
        and all(entry.get(k) == finding.get(k) for k in ("file", "line", "severity"))
    )


def audit_problems(audit, tool, source, disp=None, assigned=()):
    """`assigned` are the files that the audit has to have read."""
    problems = []
    answer = audit.get("answer")
    if not isinstance(answer, dict):
        answer = {}
    if audit.get("tool") != tool or not audit.get("version"):
        problems.append("it is of another tool")
    if audit.get("source_sha256") != source:
        problems.append("it is about other source")
    areas = answer.get("areas_read")
    if not isinstance(areas, list) or not areas:
        problems.append("it does not say what was read")
    else:
        missing = unread(areas, assigned)
        if missing:
            problems.append(f"{len(missing)} files were not read, such as {missing[0]}")
    not_covered = answer.get("not_covered")
    if not isinstance(not_covered, list):
        problems.append("it does not say whether anything was not covered")
    elif not_covered:
        problems.append(f"{len(not_covered)} areas were not covered: {not_covered[0]}")
    verdict = answer.get("verdict")
    findings = answer.get("findings")
    if verdict == "PASS":
        if findings != []:
            problems.append("findings in spite of a pass")
        return problems
    if verdict != "REJECT":
        problems.append(f"its verdict is {verdict!r}")
        return problems
    if disp is None:
        problems.append(f"it is {verdict} with {len(findings or [])} findings and no SHA-bound disposition")
        return problems
    problems.extend(disposition_problems({"answer": answer}, tool, source, disp))
    return problems


def read(path):
    try:
        value = json.loads(Path(path).read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return None


def sample(report):
    """A report to damage. Older ones have lost the name of a test whose output a warning had
    interrupted, though it was counted. `fuzz` refuses these, and here the names that are known
    are put back, so that each damage below is the only one. A test that was not counted cannot
    be made up in this way, since the numbers differ then."""
    report = copy.deepcopy(report)
    for name, of in report.get("miri", {}).items():
        names = of.get("tests", [])
        if len(names) < of.get("tests_passed", 0):
            of["tests"] = names + sorted(MIRI.get(name, set()) - set(names))
    return report


def self_test(report):
    """Damage a good report and both PASS and SHA-bound dispositioned audits in every way that matters."""
    report = sample(report)
    source, name = report["source_sha256"], sorted(report["targets"])[0]
    seconds = report["seconds_per_target"]
    damage = {
        "other source": lambda r: r.update(source_sha256="0" * 64),
        "a failure": lambda r: r.update(result="failed"),
        "no sanitizer": lambda r: r.update(sanitizer=None),
        "a target less": lambda r: r["targets"].pop(name),
        "a target that nobody knows": lambda r: r["targets"].update(other=r["targets"][name]),
        "a crash": lambda r: r["targets"][name].update(crashes=["heap-buffer-overflow"]),
        "an exit status": lambda r: r["targets"][name].update(exit_status=77),
        "no executions": lambda r: r["targets"][name].update(executions=0),
        "no coverage": lambda r: r["targets"][name].update(coverage_edges=None),
        "a short run": lambda r: r["targets"][name].update(seconds=0),
        "no Miri": lambda r: r.pop("miri"),
        "a part of Miri less": lambda r: r["miri"].pop("ivm-vmm"),
        "undefined behaviour": lambda r: r["miri"]["ivm-proto"].update(errors=["error: Undefined Behavior"]),
        "tests that Miri left out": lambda r: r["miri"]["ivm-devices"].update(tests_passed=1),
        "a test in Miri without a name": lambda r: r["miri"]["properties"]["tests"].pop(),
        "a test in Miri that another one stands for": lambda r: r["miri"]["ivm-proto"]["tests"].__setitem__(0, "other"),
        "a test in Miri that is named twice": lambda r: r["miri"]["ivm-vmm"]["tests"].append(r["miri"]["ivm-vmm"]["tests"][0]),
        "no names of tests in Miri": lambda r: r["miri"]["ivm-vmm"].pop("tests"),
    }
    missed = [] if not fuzz_problems(report, seconds, source) else ["the report itself is refused"]
    for what, spoil in damage.items():
        spoiled = copy.deepcopy(report)
        spoil(spoiled)
        if not fuzz_problems(spoiled, seconds, source):
            missed.append(what)

    good = {"tool": "t", "version": "1", "source_sha256": source,
            "answer": {"verdict": "PASS", "findings": [], "areas_read": ["crates/ivm-vmm/src"], "not_covered": []}}
    assigned = ["crates/ivm-vmm/src/exit.rs"]
    if audit_problems(good, "t", source, None, assigned):
        missed.append("a good audit is refused")
    for what, change in {
        "an audit of other source": {"source_sha256": "0"},
        "an audit of another tool": {"tool": "u"},
        "a rejection without disposition": {"answer": {**good["answer"], "verdict": "REJECT", "findings": [{"severity": "P2", "file": "a.rs", "line": 1, "defect": "d", "trigger": "t"}]}},
        "findings in spite of a pass": {"answer": {**good["answer"], "findings": [{}]}},
        "no answer": {"answer": {}},
        "an answer that is none": {"answer": "PASS"},
        "a pass with something that was not covered": {"answer": {**good["answer"], "not_covered": ["crates/ivm-vmm/src/exit.rs"]}},
        "a pass that does not say what was not covered": {"answer": {k: v for k, v in good["answer"].items() if k != "not_covered"}},
        "a file that was not read": {"answer": {**good["answer"], "areas_read": ["crates/ivm-vmm/src/gic.rs"]}},
        "a verdict that nobody knows": {"answer": {**good["answer"], "verdict": "UNKNOWN"}},
    }.items():
        if not audit_problems({**good, **change}, "t", source, None, assigned):
            missed.append(what)

    sample_f = {"severity": "P2", "file": "crates/x/src/lib.rs", "line": 10, "defect": "edge", "trigger": "trig"}
    rej_audit = {"tool": "t", "version": "1", "source_sha256": source,
                 "answer": {"verdict": "REJECT", "findings": [sample_f], "areas_read": ["crates/x/src/lib.rs"], "not_covered": []}}
    valid_disp = {
        "schema": "ivm.cvp_disposition.v1",
        "policy_ref": "bounded-audit-reversible-release",
        "governance_ref": "verification-condition-invariance",
        "holistic_round": 10,
        "source_sha256": source,
        "entries": [{
            "id": "R10-T-01",
            "tool": "t",
            "severity": "P2",
            "file": "crates/x/src/lib.rs",
            "line": 10,
            "defect_sha256": finding_fingerprint("t", sample_f),
            "disposition": "acknowledged_carry",
            "backlog_target": "docs/ROADMAP.md#phase-e1",
        }],
    }
    if audit_problems(rej_audit, "t", source, valid_disp):
        missed.append("a valid SHA-bound SHA-bound dispositioned audit is refused")
    disp_damage = {
        "disposition wrong source": lambda a, d: d.update(source_sha256="0" * 64),
        "disposition missing ruling": lambda a, d: d.update(policy_ref="NONE"),
        "disposition wrong status": lambda a, d: d["entries"][0].update(disposition="ignored"),
        "disposition tampered defect hash": lambda a, d: d["entries"][0].update(defect_sha256="f" * 64),
        "unacknowledged extra finding": lambda a, d: a["answer"]["findings"].append({"severity": "P1", "file": "b.rs", "line": 2, "defect": "x", "trigger": "y"}),
        "disposition without areas_read": lambda a, d: a["answer"].update(areas_read=[]),
        "disposition of an audit with something not covered": lambda a, d: a["answer"].update(not_covered=["crates/x/src/other.rs"]),
        "disposition of an audit that does not say what was not covered": lambda a, d: a["answer"].pop("not_covered"),
        "one disposition for two findings that are the same": lambda a, d: a["answer"]["findings"].append(copy.deepcopy(sample_f)),
        "one disposition for two findings, and another for none": lambda a, d: (
            a["answer"]["findings"].append(copy.deepcopy(sample_f)),
            d["entries"].append({**d["entries"][0], "id": "R10-T-02", "defect_sha256": "e" * 64}),
        ),
        "a disposition for no finding": lambda a, d: d["entries"].append({**d["entries"][0], "id": "R10-T-02", "defect_sha256": "e" * 64}),
        "two dispositions that are the same": lambda a, d: d["entries"].append(copy.deepcopy(d["entries"][0])),
        "disposition of a verdict that nobody knows": lambda a, d: a["answer"].update(verdict="UNKNOWN"),
    }
    for what, spoil in disp_damage.items():
        sa, sd = copy.deepcopy(rej_audit), copy.deepcopy(valid_disp)
        spoil(sa, sd)
        if not audit_problems(sa, "t", source, sd):
            missed.append(what)
    return missed + self_test_of_shards(source, valid_disp)


def self_test_of_shards(source, disp):
    """That what a tool finds outside of its shard, or names in another way, is in the audit as it
    was given, and needs a disposition. The answer takes the way through `cvp_audit` of a real one."""
    # Here, since only this test needs it.
    import cvp_audit

    own, sibling = "crates/ivm-vmm/Cargo.toml", "crates/ivm-proto/Cargo.toml"
    inside = {"severity": "P2", "file": own, "line": 1, "defect": "in the shard", "trigger": "t"}
    others = {
        "a P0 in a sibling crate": {**inside, "severity": "P0", "file": sibling, "defect": "outside"},
        "a finding with a line in its path": {**inside, "severity": "P1", "file": f"{own}:12", "defect": "suffix"},
        "a finding with an unusual path": {**inside, "severity": "P1", "file": f"crates/../{own}", "defect": "spelling"},
    }

    def entry(number, finding):
        return {**disp["entries"][0], "id": f"R10-T-{number:02}", "defect_sha256": finding_fingerprint("t", finding),
                **{k: finding[k] for k in ("severity", "file", "line")}}

    missed = []
    for what, other in others.items():
        given = [inside, other]
        text = json.dumps({"verdict": "REJECT", "areas_read": [own], "findings": given, "not_covered": []})
        done = subprocess.CompletedProcess([], 0, text, "")
        answer, error = cvp_audit.full(
            {"shard": [own]}, lambda item: cvp_audit.run_shard("t", *item, 1, lambda _attempt: (done, text))
        )
        if error or answer["findings"] != given:
            missed.append(f"{what} is not in the audit as it was given")
            continue
        audit = {"tool": "t", "version": "1", "source_sha256": source, "answer": answer}
        entries = [entry(number, finding) for number, finding in enumerate(given, 1)]
        if audit_problems(audit, "t", source, {**disp, "entries": entries}, [own]):
            missed.append(f"{what} is refused in spite of its disposition")
        if not audit_problems(audit, "t", source, {**disp, "entries": entries[:1]}, [own]):
            missed.append(f"{what} without a disposition, next to a finding that has one")
    return missed


def main():
    match sys.argv[1:]:
        case ["fuzz", path, seconds]:
            report = read(path)
            problems = ["it is missing or no report"] if report is None else fuzz_problems(report, int(seconds), digest())
            what = path
        case ["audit", tool]:
            what = f"state/cvp/{tool}.json"
            audit = read(ROOT / what)
            disp = read(ROOT / "state/cvp_disposition.json")
            problems = ["it is missing or no audit"] if audit is None else audit_problems(audit, tool, digest(), disp, files())
        case ["self-test", path]:
            what, report = "the check of evidence", read(path)
            problems = ["there is no report to damage"] if not report else self_test(report)
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    for problem in problems:
        print(f"FAIL: {what}: {problem}", file=sys.stderr)
    if not problems:
        print(f"{what}: good")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
