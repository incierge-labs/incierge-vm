#!/usr/bin/env python3
"""Exercise the Phase 0 gate without rerunning time-sensitive measurements."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_release_sync as sync
import render_phase0_doc as doc
from run_phase0_probe import BOUND, source_digest, summarize_cycles, wake_summary


class Phase0(unittest.TestCase):
    def setUp(self):
        if not sync.has_private_inputs(doc.ROOT):
            raise unittest.SkipTest("Public OSS tree has no private Phase 0 inputs")
        self.data = doc.load()

    def test_projection_and_negative_controls(self):
        doc.check(self.data, doc.DOC.read_bytes())
        doc.self_test(self.data, doc.render(self.data))
        with self.assertRaises(ValueError):
            doc.unique([("id", 1), ("id", 2)])

    def test_regeneration_cannot_remove_a_gate(self):
        doc.validate(self.data)
        for change in (
            lambda d: d["external"]["external_findings_disposition"].pop(),
            lambda d: d["contract"]["overnight"]["production_site_deploy"].update(prerequisite=True),
            lambda d: d["m1"]["protocol"].update(original_2mib_bound_bytes=BOUND + 1),
            lambda d: d["m1"]["q4"][0].update(realtime_lag_growth_ms=-1),
            lambda d: d["m1"]["q3"]["default_standalone"]["samples"].pop(),
            lambda d: d["m1"]["q1"]["wake"]["inherited"].update(median_ms=-1),
        ):
            changed = copy.deepcopy(self.data)
            change(changed)
            with self.assertRaises(ValueError):
                doc.render(changed)

    def test_both_hardware_records_required(self):
        self.assertIn(b"cross_host_measured: true", doc.render(self.data))
        del self.data["m5max"]
        with self.assertRaises(ValueError):
            doc.render(self.data)
        self.data["m5max"] = self.data["m1"]
        with self.assertRaisesRegex(ValueError, "mislabelled"):
            doc.render(self.data)

    def test_every_required_field_rejects_deletion_blank_and_unknown_keys(self):
        def visit(obj, path):
            if isinstance(obj, dict):
                with self.subTest(path=path, change="extra"):
                    obj["unexpected"] = "extra"
                    with self.assertRaises(ValueError):
                        doc.validate(self.data)
                    del obj["unexpected"]
                items = list(obj.items())
            elif isinstance(obj, list):
                items = list(enumerate(obj))
            else:
                return
            for key, value in items:
                name = f"{path}.{key}"
                with self.subTest(path=name, change="delete"):
                    del obj[key]
                    try:
                        with self.assertRaises(ValueError):
                            doc.validate(self.data)
                    finally:
                        if isinstance(obj, list):
                            obj.insert(key, value)
                        else:
                            obj[key] = value
                with self.subTest(path=name, change="empty"):
                    obj[key] = [] if isinstance(value, list) else {} if isinstance(value, dict) else " \t"
                    try:
                        with self.assertRaises(ValueError):
                            doc.validate(self.data)
                    finally:
                        obj[key] = value
                visit(value, name)

        doc.validate(self.data)
        for root in ("contract", "study", "external"):
            visit(self.data[root], root)
        doc.validate(self.data)

    def test_semantic_constraints(self):
        for change in (
            lambda d: d["contract"].update(cross_host_measured=1),
            lambda d: d["m5max"].update(probe_version=1),
            lambda d: d["m1"].update(source_sha256=""),
            lambda d: d["m5max"].update(source_sha256="a" * 64),
            lambda d: d["m1"].update(linux_sha256="z" * 64),
            lambda d: d["m5max"].update(linux_sha256="b" * 64),
            lambda d: d["m1"]["host"].update(git_head_sha="a" * 39),
            lambda d: d["external"]["external_findings_disposition"][-1]["components"][1].update(
                reevaluation_condition="Single-VM RAM exceeds 64 GiB."),
            lambda d: d["external"]["measurement_scope"]["probe_versions"].update(m1=1),
            lambda d: d["external"]["external_findings_disposition"][-1]["ipa_receipt"].update(ipa_bits=35),
            lambda d: d["external"]["external_findings_disposition"][-1]["ipa_receipt"].update(status=1),
            lambda d: d["external"]["external_findings_disposition"][-1]["m5max_ipa_receipt"].update(ipa_bits=36),
            lambda d: d["external"]["external_findings_disposition"][-1]["m5max_ipa_receipt"].update(
                api="hv_vm_config_get_default_ipa_size"),
            lambda d: d["external"]["external_findings_disposition"][-1].update(source_evidence="37-bit IPA"),
            lambda d: d["contract"]["overnight"]["public_github_push"].update(human_gated=1),
            lambda d: d["external"]["measurement_scope"].update(m5max="[Unverified] awaiting run"),
            lambda d: d["external"]["historical_4_sources"][1].update(disposition="deferred"),
            lambda d: d["study"]["products"][0].update(elapsed_seconds=0),
            lambda d: d["study"]["products"][1].update(elapsed_seconds=123),
            lambda d: d["study"]["products"][2].update(measurement_status="measured"),
            lambda d: d["study"]["pricing_hypotheses"].update(willingness_to_pay="verified"),
        ):
            changed = copy.deepcopy(self.data)
            change(changed)
            with self.assertRaises(ValueError):
                doc.validate(changed)
        body, _ = doc.split_projection(doc.render(self.data))
        self.assertIn(b"| elapsed_seconds |", body)
        self.assertEqual(body.count(b"| null |"), len(self.data["study"]["products"]))

    def test_prose_projections_independent_of_digests(self):
        original, _ = doc.split_projection(doc.render(self.data))
        for root, path in (
            ("contract", ("self_hosting_separation", "experiment_vm")),
            ("external", ("historical_4_sources", 0, "historical_fact")),
            ("external", ("historical_4_sources", 1, "required_check")),
            ("external", ("historical_4_sources", 2, "verification_gate")),
            ("external", ("external_findings_disposition", 0, "rationale")),
            ("study", ("products", 2, "paid_boundary")),
            ("m1", ("q3", "default_standalone", "samples", 1, "mach_port_count")),
            ("m5max", ("q3", "default_standalone", "samples", 1, "mach_port_count")),
        ):
            with self.subTest(root=root, path=path):
                changed = copy.deepcopy(self.data)
                target = changed[root]
                for key in path[:-1]:
                    target = target[key]
                marker = 123456789 if root in doc.CHIPS else "changed prose"
                target[path[-1]] = marker
                body, _ = doc.split_projection(doc.render(changed))
                self.assertNotEqual(original, body)
                self.assertIn(str(marker).encode(), body)

    def test_digest_footer_covers_unprojected_data(self):
        actual = doc.render(self.data)
        original, footer = doc.split_projection(actual)
        for source in self.data.values():
            canonical = json.dumps(source, sort_keys=True, separators=(",", ":")).encode()
            self.assertIn(hashlib.sha256(canonical).hexdigest().encode(), footer)
        self.data["m1"]["q3"]["default_standalone"]["samples"][0]["mach_port_count"] += 1
        body, changed = doc.split_projection(doc.render(self.data))
        self.assertEqual(original, body)
        self.assertNotEqual(footer, changed)
        with self.assertRaises(ValueError):
            doc.check(self.data, actual)

    def test_assurance_sync(self):
        spec = self.data["contract"]
        text = doc.ASSURANCE.read_text()
        doc.check_assurance(spec, text)
        for word in ("machine-checked gate authority", "Step 3 before", "v0.1.0-rc1", "cargo-mutants",
                     "cover satisfaction", "lock-schedule", "Tier 2/3", "TLA+/TLC", "Loom/Shuttle",
                     "DST", "Verus/Lean 4"):
            with self.subTest(word=word), self.assertRaises(ValueError):
                doc.check_assurance(spec, text.replace(word, "changed"))
        with self.assertRaises(ValueError):
            doc.check_assurance(spec, text.replace("### 検証結果の利用と限界",
                "- DST is mandatory in Step 3.\n### 検証結果の利用と限界"))
        with self.assertRaises(ValueError):
            doc.check_assurance(spec, text.replace("Tier 2/3 widens coverage in Post-M18", "Tier 1 in Step 3"))
        for i in (3, 5):
            changed = copy.deepcopy(self.data)
            changed["contract"]["pipeline"][i]["gate"] += " Optional."
            with self.assertRaises(ValueError):
                doc.check(changed, doc.render(changed))

    def test_remap_and_timer_evidence(self):
        for key in doc.CHIPS:
            run = copy.deepcopy(self.data[key])
            row = next(doc.remaps(run))[2]
            for value in (True, False):
                row["deallocate_clean"] = value
                doc.check_remaps(run)
            for value in (None, 1, "yes"):
                row["deallocate_clean"] = value
                with self.assertRaisesRegex(ValueError, "release control"):
                    doc.check_remaps(run)
        for change in (
            lambda m: m["direct"].update(memory_entry_status=0),
            lambda m: m["entry"].update(pid=m["direct"]["pid"]),
            lambda m: m["entry"].update(memory_entry_map_status=None),
            lambda m: m.update(direct_remap_cow_shared=not m["direct_remap_cow_shared"]),
            lambda m: m.update(entry_remap_cow_shared=not m["entry_remap_cow_shared"]),
        ):
            changed = copy.deepcopy(self.data)
            change(changed["m1"]["q2"]["allocators"]["mmap_anonymous"])
            with self.assertRaises(ValueError):
                doc.validate(changed)
        # Establish a measured-timeout control even on a kernel that omits sysfs.
        trial = self.data["m1"]["q4"][0]
        trial.update(post_resume_sleep_50_ms=54, post_restore_50ms_timer_ok=True, rcu_cpu_stall_timeout=59,
                     rcu_stall_reason="The 50 ms timer window (54 ms elapsed) is shorter than rcu_cpu_stall_timeout (59 s).")
        doc.validate(self.data)
        for fields in ({"rcu_cpu_stall_timeout": -1}, {"rcu_cpu_stall_timeout": None},
                       {"rcu_cpu_stall_timeout": 0}, {"rcu_cpu_stall_timeout": 21},
                       {"rcu_stall_verdict": "Pass"},
                       {"rcu_stall_reason": " "}, {"post_restore_50ms_timer_ok": False},
                       {"rcu_stall_observed": False}):
            changed = copy.deepcopy(self.data)
            changed["m1"]["q4"][0].update(fields)
            with self.assertRaises(ValueError):
                doc.validate(changed)

    def test_absent_and_zero_timeout_remain_unmeasurable(self):
        trial = self.data["m1"]["q4"][0]
        for timeout, reason in (
            (None, "Guest sysfs lacks rcu_cpu_stall_timeout. The 50 ms window is shorter than the typical 21 s timeout."),
            (0, "The 50 ms timer checks clock progress only. It does not monitor RCU grace periods."),
        ):
            trial.update(rcu_cpu_stall_timeout=timeout, rcu_stall_reason=reason)
            doc.validate(self.data)
            self.assertEqual(trial["rcu_stall_verdict"], "Unmeasurable")

    def test_counterbalanced_policy_and_thread_readback(self):
        wake = self.data["m1"]["q1"]["wake"]
        order = sorted((r["pair"], r["position"], arm)
                       for arm, summary in wake.items() for r in summary["readings"])
        self.assertEqual([arm for _, _, arm in order],
                         ["inherited", "user_interactive", "taskpolicy_b",
                          "taskpolicy_b", "user_interactive", "inherited"] * 10)
        for fields in ({"position": 3}, {"darwin_bg": True}, {"thread_qos_class": "QOS_CLASS_DEFAULT"},
                       {"relative_priority": -1}, {"elapsed_ms": 0}):
            changed = copy.deepcopy(self.data)
            changed["m1"]["q1"]["wake"]["user_interactive"]["readings"][0].update(fields)
            with self.assertRaises(ValueError):
                doc.validate(changed)

    def test_source_digest_ignores_metadata_only(self):
        with tempfile.TemporaryDirectory(dir=doc.ROOT) as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            directory = root / "crates" / "probe"
            directory.mkdir(parents=True)
            source = directory / "probe.rs"
            source.write_text("first")
            before = source_digest(root)
            for name in (".DS_Store", "._probe.rs", "._test with space"):
                (directory / name).write_bytes(b"metadata")
            subprocess.run(["git", "add", "-f", "crates"], cwd=root, check=True)
            self.assertEqual(source_digest(root), before)
            source.write_text("second")
            self.assertNotEqual(source_digest(root), before)

    def test_original_bound_includes_compressed_pages(self):
        trial = self.data["m1"]["q3"]["default_standalone"]
        base = trial["samples"][1]["anonymous"]
        last = trial["samples"][-1]
        # Vary exactly one byte in compressed memory across the original limit.
        last["internal"] = base
        for extra in (0, 1):
            last["internal_compressed"] = BOUND + extra
            last["anonymous"] = base + BOUND + extra
            self.assertEqual(summarize_cycles(trial)["pass_original_2mib_bound"], extra == 0)

    def test_nearest_rank_and_strict_wake_threshold(self):
        values = [40, 26] + [25] * 18
        summary = wake_summary(values)
        self.assertEqual(summary["exceeded_25ms_count"], 2)
        self.assertEqual((summary["median_ms"], summary["p95_ms"], summary["max_ms"]), (25, 26, 40))
        with self.assertRaises(ValueError):
            wake_summary(values[:-1])


if __name__ == "__main__":
    unittest.main()
