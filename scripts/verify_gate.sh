#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# A copy of this script may be run from elsewhere, with the repository as the current directory.
# Whatever is found has to be this repository, before anything is written.
is_repository() { [ -f "$1/scripts/verify_gate.sh" ] && [ -f "$1/crates/ivm-guest-kernel/Cargo.toml" ]; }
is_repository "$ROOT" || ROOT="$(pwd -P)"
is_repository "$ROOT" || { echo "FAIL: neither $0 nor $ROOT is in the repository" >&2; exit 1; }
cd "$ROOT"

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:$PATH"
command -v python3 >/dev/null || { echo "FAIL: install Python 3.10+ as python3" >&2; exit 1; }
# Fail before compiling if PRIO_DARWIN_PROCESS or thread QoS indicates background work.
python3 -B "$ROOT/scripts/check_foreground.py"
for target in aarch64-apple-darwin aarch64-unknown-none aarch64-unknown-linux-musl; do
  libdir=$(rustc --print target-libdir --target "$target")
  if ! compgen -G "$libdir/libcore-*.rlib" >/dev/null; then
    echo "FAIL: install the missing Rust target with rustup target add $target" >&2
    exit 1
  fi
done

# This gate signs its artifacts in place. Never rewrite another worktree's
# binaries through an inherited Cargo target directory.
export CARGO_TARGET_DIR="$ROOT/target"
mkdir -p "$CARGO_TARGET_DIR"
# Keep retained allocator regions stable across core counts without changing endurance bounds.
export MallocSpaceEfficient=1
# First-run Miri setup creates a temporary Cargo project. Keep it outside this workspace.
work=$(mktemp -d /tmp/ivm-gate.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
export TMPDIR="$work/"

echo "[verify_gate] 1. Checking root Cargo.toml..."
if [ ! -f "$ROOT/Cargo.toml" ]; then
  echo "FAIL: Cargo.toml missing" >&2
  exit 1
fi

python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_portability.py"
python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_dev_rootfs.py"
python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_ivm_viewer_extension.py"
python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_ivm_experience_contract.py"

# Share the discovery tests' marker check. A partial private tree must fail validation.
private_inputs=$(python3 -B - <<'PYTHON'
import sys
sys.path.insert(0, "scripts")
import check_release_sync as sync
print(sync.has_private_inputs(sync.ROOT))
PYTHON
)
if [[ "$private_inputs" == False ]]; then
  if [[ "${1:-}" == "--freeze" ]]; then
    echo "FAIL: --freeze requires the maintainer release manifest (absent in exported public tree)" >&2
    exit 1
  fi
  echo "[verify_gate] Public OSS tree detected; skipping private release-projection self-tests"
else
  python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_phase0.py"
  python3 -B "$ROOT/scripts/render_phase0_doc.py" --check
  python3 -B "$ROOT/scripts/render_phase0_doc.py" --self-test
  python3 -B "$ROOT/scripts/check_release_sync.py" --self-test
  python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_release_sync.py"
fi

echo "[verify_gate] 2. Building Lv.5 bare-metal kernel (aarch64-unknown-none)..."
if [ -f "$ROOT/crates/ivm-guest-kernel/Cargo.toml" ]; then
  cargo build --manifest-path "$ROOT/crates/ivm-guest-kernel/Cargo.toml" --target aarch64-unknown-none --release
else
  echo "FAIL: crates/ivm-guest-kernel/Cargo.toml missing" >&2
  exit 1
fi

echo "[verify_gate] 3. Compiling workspace test binaries..."
# Cargo may have to bring the lock file up to date with the manifests, and it is source, too. If
# this does not succeed, the build does it, and then the source has changed.
cargo metadata --format-version 1 >/dev/null 2>&1 || true
CAMPAIGN=$(python3 -B "$ROOT/scripts/evidence.py" campaign)
# Wait for Cargo itself before examining any partial artifact stream.
cargo test --workspace --no-run --message-format=json-render-diagnostics >"$work/artifacts" || exit "$?"
python3 - "$work/artifacts" >"$work/bins" <<'PYTHON'
import json, os, sys
seen = set()
binaries = []
names = []
court = None
assurance = None
with open(sys.argv[1]) as artifacts:
    d = {}
    for line in artifacts:
        d = json.loads(line)
        if d["reason"] == "compiler-artifact" and d["target"]["name"] == "ivm-court" and d.get("executable") and not d["profile"]["test"]:
            court = d["executable"]
        if d["reason"] == "compiler-artifact" and d["target"]["name"] == "ivm-assurance" and d.get("executable") and not d["profile"]["test"]:
            assurance = d["executable"]
        if d["reason"] == "compiler-artifact" and d["profile"]["test"]:
            binary = d.get("executable")
            if binary and binary not in seen:
                seen.add(binary)
                package = os.path.basename(os.path.dirname(d["manifest_path"]))
                binaries.append((d["target"]["name"], binary, package))
                names.append((os.path.basename(binary), package, d["target"]["name"]))
# Keep latency measurements ahead of disk-intensive fleet runs regardless
# of Cargo's incremental build order. Run every binary exactly once.
priority = ("kernel", "hardware", "isolation", "persist", "bench")
order = {target: n for n, target in enumerate(priority)}
for _, binary, package in sorted(binaries, key=lambda item: (order.get(item[0], len(order)), item)):
    print(package, binary, sep="\t")
if not court:
    sys.exit("FAIL: missing hardware Court worker")
# What each binary is, by the name that its results are recorded under.
if len({name for name, _, _ in names}) != len(names):
    sys.exit("FAIL: two test binaries have the same name")
with open(sys.argv[1] + ".names", "w") as f:
    f.writelines(" ".join(name) + "\n" for name in names)
with open(sys.argv[1] + ".court", "w") as f:
    f.write(court)
if not assurance:
    sys.exit("FAIL: missing the verifier of the traceability matrix")
with open(sys.argv[1] + ".assurance", "w") as f:
    f.write(assurance)
if not seen or d["reason"] != "build-finished" or not d["success"]:
    sys.exit("FAIL: incomplete workspace build")
PYTHON
TEST_BINS=()
TEST_PACKAGES=()
while IFS=$'\t' read -r package bin; do
  test -x "$bin"
  TEST_BINS+=("$bin")
  TEST_PACKAGES+=("$package")
done < "$work/bins"
# The guest kernel is not in the workspace, and its own profile is for a machine without an OS.
# What does not touch hardware has unit tests for the host, which run with all others.
rustc --edition 2024 --test "$ROOT/crates/ivm-guest-kernel/src/core/lib.rs" -o "$work/ivm_guest_core"
test -x "$work/ivm_guest_core"
TEST_BINS+=("$work/ivm_guest_core")
TEST_PACKAGES+=("ivm-guest-kernel")
echo "ivm_guest_core ivm-guest-kernel ivm_guest_core" >>"$work/artifacts.names"

echo "[verify_gate] 4. Signing the hardware Court helper..."
sign_binary() {
  codesign --sign - --entitlements "$ROOT/entitlements.plist" --force "$1"
}
court=$(cat "$work/artifacts.court")
ivm="$CARGO_TARGET_DIR/debug/ivm"
python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_formal_gates.py"
python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_verify_handoff.py"
# Includes the signed scripts/run_comparative_eval.py pair and host control.
python3 -B -m unittest discover -s "$ROOT/scripts/tests" -p "test_comparative_eval.py"
for helper in "$ivm" "$court"; do
  sign_binary "$helper"
  codesign --verify --strict "$helper"
done
shasum -a 256 "$ivm" "$court" > "$work/helpers.sha256"

echo "[verify_gate] 5. Signing and running ${#TEST_BINS[@]} test binaries on hardware..."
# Records of an earlier run, which may have been of other tests or have stopped halfway, must
# not be taken for those of this one.
rm -rf "$ROOT/target/assurance" && mkdir -p "$ROOT/target/assurance"
TOTAL_PASSED=0
for i in "${!TEST_BINS[@]}"; do
  bin="${TEST_BINS[$i]}"
  # Avoid rewriting the entire suite immediately before measuring durable boot I/O.
  sign_binary "$bin"
  echo "  -> $(basename "$bin")"
  OUT="$("$bin" --test-threads=1 2>&1)" || {
    status=$?
    printf '%s\n' "$OUT" >&2
    exit "$status"
  }
  echo "$OUT"
  # The lifecycle and oracle packages both have a decision test binary.
  printf "binary %s/%s\n%s\n" "${TEST_PACKAGES[$i]}" "$(basename "$bin")" "$OUT" >>"$work/results"
  PASSED="$(printf '%s\n' "$OUT" | python3 -c 'import re,sys
s=sys.stdin.read()
summaries=re.findall(r"^test result: ok\.\s+(\d+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",s,re.M)
if len(summaries)!=1 or int(summaries[0])!=len(re.findall(r"^test \S+(?: - should panic)? \.\.\. ",s,re.M)):
    sys.exit("FAIL: incomplete test run")
print(summaries[0])')"
  TOTAL_PASSED=$((TOTAL_PASSED + PASSED))
done

# A concurrent Cargo build can replace the signed helper while tests run.
shasum -a 256 -c "$work/helpers.sha256"
python3 - "$work/results" "$work/artifacts.names" <<'PYTHON'
import re, sys
# Package, binary and full name of each: a test elsewhere that is called the same is another one.
required = """
ivm-proto ivm_proto isolation::tests::receipt_tiers_round_trip_without_a_default
ivm-proto ivm_proto isolation::tests::evidence_only_satisfies_its_own_or_lower_requirements
ivm-oracle ivm_oracle quarantine::paths::tests::workspace_names_have_one_portable_key
ivm-oracle ivm_oracle quarantine::paths::tests::link_targets_are_relative_to_the_containing_directory
ivm-oracle ivm_oracle quarantine::paths::tests::reservations_match_whole_components_and_require_single_names
ivm-oracle ivm_oracle quarantine::tests::source_and_test_additions_pass_without_review
ivm-oracle ivm_oracle quarantine::tests::help_checks_and_command_arguments_are_distinct
ivm-oracle ivm_oracle quarantine::tests::nested_test_conditions_retain_each_requirement
ivm-oracle ivm_oracle quarantine::tests::module_source_changes_require_review
ivm-oracle ivm_oracle quarantine::tests::cargo_test_disabling_requires_review
ivm-oracle ivm_oracle quarantine::tests::cargo_test_settings_and_comments_preserve_coverage
ivm-oracle ivm_oracle quarantine::tests::slash_comments_depend_on_the_source_language
ivm-oracle ivm_oracle quarantine::tests::canonical_path_aliases_are_refused
ivm-oracle ivm_oracle quarantine::tests::new_test_restrictions_always_take_precedence
ivm-oracle ivm_oracle quarantine::tests::missing_review_refuses_test_removal_or_build_changes
ivm-oracle ivm_oracle quarantine::tests::test_identity_follows_the_file_at_each_link_version
ivm-oracle ivm_oracle quarantine::tests::manifest_requires_unambiguous_names_and_known_link_targets
ivm-oracle ivm_oracle quarantine::tests::signed_review_binds_manifest_and_tier_and_cannot_override_class_b
ivm-oracle ivm_oracle quarantine::tests::only_standalone_doc_attributes_can_describe_skip
ivm-oracle ivm_oracle quarantine::tests::reservations_apply_to_manifest_entries_and_resolved_link_targets
ivm-server quarantine_and_tamper_gate source_changes_and_review_conditions_use_the_same_command
ivm-server quarantine_and_tamper_gate handoff_inputs_must_be_regular_files
ivm-server quarantine_and_tamper_gate signed_test_removal_requires_the_reviewed_manifest_and_tier
ivm-server quarantine_and_tamper_gate directory_evidence_does_not_meet_the_vm_requirement
ivm-server quarantine_and_tamper_gate directory_backend_checks_mode_before_claiming_state
ivm-server quarantine_and_tamper_gate unattended_serve_refuses_before_ledger_or_socket_setup
ivm-server v0_1_living_scenarios scenario_1_environment_preflight
ivm-server v0_1_living_scenarios scenario_2_multifile_repair
ivm-server v0_1_living_scenarios scenario_3_daemon_restart
ivm-server v0_1_living_scenarios scenario_4_checkpoint_handoff
ivm-server v0_1_living_scenarios scenario_5_experience_retry
ivm-server v0_1_living_scenarios scenario_6_clean_room
ivm-server v0_1_living_scenarios scenario_7_durable_evidence
ivm-server v0_1_living_scenarios scenario_8_quota_enforcement
ivm-server lifecycle_experience signed_install_preflight_and_schema
ivm-server lifecycle_experience sealed_export_rejects_drift_and_purge_requires_exclusive_confirmation
ivm-server lifecycle_experience upgrade_and_uninstall_keep_the_same_history_until_explicit_purge
ivm-server lifecycle_experience retained_inputs_follow_signed_history_through_restore_rotation_and_local_loss
ivm-server lifecycle_experience git_export_omits_only_opaque_objects_and_checks_compressed_content
ivm-server lifecycle_experience failed_startup_and_interrupted_purge_keep_an_exact_recovery_scope
ivm-server lifecycle_experience invalid_input_does_not_poison_a_later_valid_boot
ivm-server lifecycle_experience interrupted_control_removal_blocks_restart_and_resumes_without_the_spine_key
ivm-server ivm_server cas::scrub::tests::scrub_declaration_literals_but_preserve_types_and_references
ivm-server deterministic_schedules staged_publication_and_collection
ivm-server deterministic_schedules handoff_and_sender_actions
ivm-server deterministic_schedules stop_during_verification_and_commit
ivm-server spine_trace signed_court_trace_requires_pass_and_retained_blobs
ivm-server ivm_server cas::tests::pinned_and_publishing_objects_stay_while_scratch_can_be_collected
ivm-server ivm_server cas::scrub::tests::scrub_only_absolute_homes_and_email_domains
ivm-server flight_recorder_cas oversize_rewind_fences_old_execution_and_records_a_gap
ivm-guest-init developer rejected_read_only_tree_leaves_no_stage
ivm-guest-init ivm_guest_init protocol::tests::outputs_that_contradict_themselves_are_rejected
ivm-lifecycle ivm_lifecycle admission::tests::the_terrain_is_that_of_this_host
ivm-lifecycle fleet a_job_that_waits_uses_no_ram_and_goes_on_where_it_was
ivm-proto ivm_proto wire::tests::lengths_are_checked_before_they_are_believed
ivm-proto ivm_proto wire::tests::records_are_read_as_written_and_not_when_anything_is_missing_or_left
ivm-devices ivm_devices bus::tests::dns_ttl_rotates_real_connections_and_charges_once_each
ivm-devices ivm_devices io::network::dns::tests::dns_rebinding_cannot_reuse_stale_approval
ivm-devices ivm_devices io::network::dns::tests::a_stalled_lookup_observes_both_deadline_and_cancellation
ivm-devices ivm_devices io::network::tests::stalled_socket_honors_the_shared_transfer_deadline
ivm-oracle decision guest_timer_advances_while_resolution_and_peer_wait_on_hvf
ivm-server reuse_and_handoff all_modes_record_and_sealed_experience_is_scoped
ivm-server reuse_and_handoff checkpoint_handoff_fences_the_sender_and_commits_once
ivm-server reuse_and_handoff rollback_and_failed_reservation_preserve_recorder_provenance
ivm-vmm ivm_vmm board::tests::drained_uart_is_lossless_and_undrained_uart_is_bounded
ivm-vmm linux linux_serial_drains_multiple_mib_without_loss
ivm-vmm linux linux_wall_catches_up_but_monotonic_excludes_suspension
ivm-server linux_dev_guest linux_development_forks_streams_and_resumes_after_restart
ivm-server linux_handoff linux_checkpoint_handoff_survives_service_restart
ivm-server workspace_contract only_an_intact_contract_and_the_recorded_implementation_can_earn_a_receipt
ivm-guest-init developer workspace_round_trip_preserves_bytes_modes_links_and_deletions
ivm-guest-init developer corrupt_or_escaping_workspace_never_replaces_the_live_root
ivm-guest-init developer serial_flow_control_and_large_binary_receipts
ivm-guest-init developer clock_and_workspace_requests_are_exclusive_to_guest_pid_one
ivm-server flight_recorder_cas teardown_and_recovery_retain_each_outcome_and_intermediate_edits
ivm-server flight_recorder_cas abandoned_writes_are_removed_but_damaged_published_bodies_block_acceptance
ivm-server flight_recorder_cas gc_and_quota_preserve_sealed_sources_and_verification_bodies
ivm-server flight_recorder_cas missing_index_replays_signed_rows_and_refuses_corruption
ivm-server flight_recorder_cas scrubbing_precedes_both_persistent_stores_and_preserves_benign_content
ivm-server flight_recorder_cas apfs_enospc_keeps_the_last_published_body_and_permits_retry
ivm-server flight_recorder_cas the_signed_backup_includes_pins_and_omits_scratch
ivm-server flight_recorder_cas live_pins_are_private_and_a_partial_tree_cannot_earn_a_receipt
ivm-server flight_recorder_cas destroy_withholds_unreadable_files_and_survives_oversize
ivm-server flight_recorder_cas full_pinned_quota_still_allows_destroy
ivm-server flight_recorder_cas command_outputs_survive_workspace_failure
ivm-server flight_recorder_cas command_streams_have_priority_over_optional_exit_blob
ivm-server flight_recorder_cas large_diffs_preserve_tree_digests
ivm-server flight_recorder_cas foreign_entries_survive_gc_and_canonical_damage_is_refused
ivm-server flight_recorder_cas expired_flights_require_signed_pruning_and_sealed_bodies_survive
ivm-server flight_recorder_cas failed_snapshots_never_claim_capture_or_leak_storage
ivm-server flight_recorder_cas thousand_signed_flights_rebuild_within_five_seconds_and_retain_pins
ivm-server ivm_server spine::tests::over_budget_rebuild_requires_a_fresh_replay
ivm-server ivm_server spine::cold::carried_flights_survive_sequence_zero_and_republished_digests
ivm-server ivm_server engine::recorder::tests::diff_limits_include_cr_lines_and_exact_byte_boundary
ivm-server ivm_server engine::vms::tests::capture_publication_tracks_durable_ownership_and_concurrent_changes
ivm-server ivm_server dir_backend::tests::releasing_one_capture_preserves_another_owner_of_the_same_tree
ivm-server ivm_server vmm_backend::releasing_machine_checkpoints_removes_only_the_last_shared_tree
ivm-driver ivm_driver store::removing_a_tree_invalidates_the_cache_and_preserves_its_clones
ivm-server ivm_server cas::scrub::tests::scrub_sensitive_values_without_dropping_surrounding_bytes
ivm-server ivm_server cas::scrub::tests::scrub_preserves_source_identifiers_and_type_annotations
ivm-server socket_paths a_short_socket_serves_a_long_layout
ivm-server socket_paths invalid_socket_names_are_refused_before_connect_or_stale_socket_removal
ivm-supervisor process_info a_domain_can_measure_itself_but_not_its_supervisor
ivm-driver vz writable_attachments_use_host_caching_and_full_synchronization
ivm-vmm ivm_vmm gic::tests::private_lines_stay_level_triggered_while_shared_lines_can_change
ivm-vmm ivm_vmm gic::tests::pending_sgi_writes_use_only_the_addressed_bytes_and_cpu
ivm-vmm ivm_vmm checkpoint::tests::saved_sme_values_require_hardware_state_support
ivm-vmm ivm_vmm machine::tests::equal_tick_samples_charge_nothing_and_keep_the_fraction
ivm-vmm ivm_vmm memory::tests::file_data_survives_sparse_compaction_and_private_writes
ivm-vmm ivm_vmm memory::tests::unavailable_extents_do_not_imply_holes
ivm-vmm persist sparse_save_and_compaction_leave_untouched_ram_unallocated
ivm-vmm branching waiting_after_rewind_does_not_charge_virtual_time
ivm-vmm branching feature_baseline_matches_guest_and_is_checked_before_restore
ivm-assurance ivm_assurance resources::tests::compressor_occupancy_requires_a_complete_host_reading
ivm-assurance ivm_assurance resources::tests::compressor_mode_matches_sysctl_and_missing_readings_are_errors
ivm-assurance faults disk::a_full_disk_cannot_exhaust_the_next_scenario
ivm-devices ivm_devices workspace::tests::host_replacement_publishes_a_complete_new_file
ivm-bench ivm_bench report::tests::samples_within_one_counter_tick_remain_zero_and_finite
ivm-oracle os_agent an_agent_repairs_compiles_tests_and_is_accepted_by_others
ivm-oracle os_agent passing_the_same_number_of_different_visible_tests_is_insufficient
ivm-oracle os_agent an_agent_does_not_claim_what_it_cannot_do
ivm-oracle os_agent what_the_kernel_has_not_seen_or_the_source_does_not_make_is_refused
ivm-oracle os_agent a_false_claim_does_not_hide_that_the_source_cannot_be_read
ivm-oracle os_agent a_verdict_needs_the_verifier_and_the_current_epoch
ivm-oracle os_agent the_examiner_tells_all_ends_of_a_program_apart
ivm-oracle os_agent a_court_without_tests_is_none
ivm-vmm os processes_cannot_access_the_kernel
ivm-vmm os_core files_are_intact_after_a_power_failure_at_any_write
ivm-vmm os_compiler everything_in_the_language_means_the_same_as_in_c
ivm-bench bench suite_measures_everything_and_every_attack_is_blocked
ivm-devices ivm_devices bus::tests::reconnect_discards_the_old_socket_and_cached_reply
ivm-devices ivm_devices bus::tests::malformed_refusals_and_trailing_reply_bytes_are_rejected
ivm-oracle decision missing_tap_evidence_holds_even_a_failing_regression
ivm-oracle decision guest_ipc_capacity_and_blob_destinations_are_enforced_on_hvf
ivm-oracle decision management_guest_rechecks_grants_and_redacts_split_tcp_on_hvf
ivm-server engine every_verdict_leaves_a_sealed_atom_and_only_acceptance_a_receipt
ivm-server engine only_a_pass_of_the_verifier_permits_a_commit
ivm-devices ivm_devices topology::tests::a_verifier_has_the_done_gate_and_nothing_else
ivm-lifecycle decision a_hundred_jobs_survive_a_manager_that_is_killed_in_the_middle_of_them
ivm-oracle trials random_operations_neither_make_nor_lose_anything
ivm-oracle trials trials_tell_a_good_change_from_every_bad_one
ivm-oracle trials a_program_that_keeps_the_time_is_noticed_every_time
ivm-oracle trials an_exit_that_is_no_code_is_not_cut_down_to_one
ivm-oracle trials a_patch_changes_only_the_code_that_it_was_made_for
ivm-oracle trials a_layout_that_is_not_in_the_machine_is_an_error
ivm-oracle trials a_settled_result_stays_as_it_is
ivm-oracle trials a_result_that_nobody_has_seen_is_not_settled_by_an_empty_input
ivm-oracle trials failures_of_the_past_are_executed_again_with_the_new_code
ivm-oracle trials an_archive_that_does_not_show_the_failure_or_was_changed_says_nothing
ivm-oracle trials inputs_may_be_made_with_a_limit_of_zero
ivm-oracle trials a_machine_that_is_not_deterministic_is_noticed
ivm-oracle trials a_machine_that_fails_the_same_way_each_time_is_not_said_to_have_changed
ivm-oracle trials the_rules_find_what_the_trials_have_seen
ivm-oracle trials a_freeze_that_fails_leaves_the_archive_as_it_was
ivm-oracle transport state_round_trip
ivm-vmm kernel cold_boot_to_power_off_takes_less_than_5_ms
ivm-attest enclave the_enclave_signs_and_only_its_own_key_verifies
ivm-attest enclave a_bundle_that_was_altered_anywhere_does_not_open
ivm-attest ivm_attest hybrid::tests::ml_dsa_65_generates_the_keys_and_signatures_of_the_nist_vectors
ivm-devices ivm_devices bus::tests::encoded_credentials_are_blocked_across_multiple_sends
ivm-server ivm_server spine::cold::replacement_signed_only_by_the_new_key_has_no_authority
ivm-server engine missing_court_evidence_blocks_commit_and_backup
ivm-vmm kernel bus_replies_exclude_the_live_kernel_stack_and_data
ivm-oracle decision a_valid_tap_chain_with_a_different_trace_cannot_pass
ivm-server daemon command_success_alone_cannot_release_staged_effects
ivm-server ivm_server capability::tests::zero_deadline_never_accepts_a_success
ivm-server ivm_server capability::tests::verifier_resolution_is_restricted_to_child_path
ivm-devices ivm_devices bus::tests::frames_of_others_stale_ones_and_understated_ones_are_refused
ivm-devices ivm_devices gate::tests::the_gate_goes_on_after_a_crash_and_notices_any_change
ivm-lifecycle fleet a_job_is_done_verified_and_leaves_nothing_behind
ivm-lifecycle ivm_lifecycle model::tests::release_cannot_reset_a_running_attempt
ivm-lifecycle fleet a_job_is_tried_again_after_a_crash_but_not_forever
ivm-server vmm_backend management_and_worker_boot_with_separate_hardware_device_sets
ivm-server ivm_server vmm_backend::halt_during_checkpoint_prevents_guest_reentry
ivm-server daemon the_operator_has_the_daemon_run_jobs_which_obey_the_kill_switch
ivm-lifecycle fleet a_bound_worker_checks_job_execution_epoch_and_deadline
ivm-lifecycle ivm_lifecycle worker::binary_worker_rejects_bad_lengths_versions_and_truncations
ivm-lifecycle ivm_lifecycle worker::worker_request_rejects_trailing_data_and_wrong_direction
ivm-proto ivm_proto intent::tests::damaged_frames_are_rejected
ivm-devices ivm_devices bus::tests::unknown_versions_and_oversized_frames_are_refused_by_name
ivm-devices ivm_devices bus::tests::reply_header_mutations_and_all_truncations_are_rejected
ivm-devices ivm_devices bus::tests::descriptors_that_point_elsewhere_get_no_reply
ivm-devices ivm_devices bus::tests::contents_go_through_shared_pages_and_only_to_who_has_them
ivm-devices ivm_devices bus::tests::ipc_short_reply_preserves_message
ivm-devices ivm_devices bus::tests::ipc_messages_must_fit_the_guest_reply_page
ivm-devices ivm_devices bus::tests::reconnect_between_calls_expires_even_cached_attachment
ivm-oracle trials stale_signed_manifest_cannot_omit_a_regression
ivm-oracle trials complete_signed_archive_rollback_is_rejected
ivm-devices ivm_devices bus::tests::an_open_socket_loses_its_grant
ivm-devices ivm_devices bus::tests::tcp_checks_all_secret_splits
ivm-devices ivm_devices bus::tests::inbound_secrets_are_redacted_even_with_one_byte_reads
ivm-devices ivm_devices bus::tests::reconnect_drops_session_mailboxes
ivm-oracle decision successful_echo_and_another_patch_do_not_prove_execution
ivm-devices ivm_devices gate::tests::reports_before_abnormal_termination_remain_retryable
ivm-oracle decision verifier_write_fault_and_timeout_hold_until_a_fresh_verifier_passes
ivm-devices ivm_devices gate::tests::machines_submit_and_commit_over_the_bus_within_their_rights
ivm-oracle trials matching_crashes_are_not_determinism
ivm-oracle trials state_digest_includes_pc
ivm-oracle trials deleted_checkpoint_and_note_cannot_disappear_from_inventory
ivm-oracle trials loaded_ram_survives_source_truncation
ivm-vmm persist a_machine_goes_on_from_a_file_that_it_never_changes
ivm-oracle decision current_epoch_wins_once_and_survives_worker_destruction
ivm-oracle decision a_past_failure_that_no_rule_is_about_is_still_a_failure
ivm-oracle decision a_witness_passes_on_how_long_its_handler_may_wait
ivm-oracle decision fabricated_claim_and_reintroduced_race_are_signed_failures
ivm-server ivm_server spine::tests::internally_valid_foreign_backup_is_rejected_before_rotation
ivm-attest enclave a_seal_needs_all_three_signatures
ivm-attest ivm_attest hybrid::tests::ml_dsa_65_verifies_exactly_what_the_nist_vectors_say
ivm-supervisor containment the_controller_is_a_sibling_of_its_workers_and_gets_a_task_done
ivm-supervisor containment the_management_machine_can_order_but_neither_spend_nor_decide
ivm-supervisor containment orders_for_an_epoch_that_has_passed_are_refused
ivm-supervisor containment the_kill_switch_stops_all_machines_from_outside_and_stays_pulled
ivm-supervisor containment a_domain_that_was_taken_over_cannot_reach_the_books
ivm-supervisor recovery a_management_machine_that_crashes_is_replaced_and_its_task_goes_on
ivm-supervisor recovery a_management_machine_that_hangs_is_replaced_and_ignored_when_it_comes_back
ivm-supervisor recovery a_management_machine_that_was_replaced_has_no_rights_whatever_it_claims
ivm-supervisor recovery the_supervisor_gives_up_if_no_management_machine_ever_starts
ivm-supervisor recovery a_response_that_is_lost_is_looked_up_and_what_nobody_knows_is_held
ivm-supervisor recovery a_worker_that_is_put_back_in_the_same_epoch_repeats_nothing_outside
ivm-supervisor recovery a_crash_in_the_middle_of_a_call_leaves_a_question_and_no_second_call
ivm-supervisor recovery tasks_that_cannot_be_done_are_held_with_what_is_known
ivm-supervisor recovery books_that_were_changed_or_put_back_are_not_opened
ivm-supervisor controller no_situation_makes_the_controller_accept_or_repeat_what_nobody_knows
ivm-supervisor ivm_supervisor canon::tests::what_has_happened_or_may_have_is_never_made_again
ivm-supervisor rollback a_hundred_rollbacks_put_back_machines_and_nothing_else
ivm-supervisor rollback an_old_machine_that_comes_back_does_not_disturb_the_new_work
ivm-supervisor recovery a_saved_machine_gets_new_rights_only_for_what_is_still_wanted
ivm-supervisor recovery a_ledger_that_was_put_back_within_an_epoch_is_noticed
ivm-supervisor containment a_checkpoint_is_what_was_checked_whatever_the_domain_does_meanwhile
ivm-supervisor ivm_supervisor canon::tests::the_ledger_never_gets_shorter
ivm-supervisor containment a_machine_that_hangs_while_it_boots_is_in_reach_of_the_kill_switch
ivm-supervisor containment no_process_is_left_when_the_kill_switch_returns_whenever_it_is_pulled
ivm-supervisor recovery a_commit_is_either_complete_before_its_machine_is_replaced_or_refused
ivm-supervisor recovery a_lookup_that_ends_after_its_machine_was_replaced_changes_nothing
ivm-supervisor recovery what_nobody_knows_is_held_by_the_supervisor_and_no_order_gets_past_that
ivm-assurance endurance ten_thousand_machines_are_created_and_destroyed
ivm-assurance endurance a_thousand_snapshots_are_saved_and_restored
ivm-assurance endurance a_single_leak_in_any_attempt_is_noticed
ivm-assurance endurance failures_and_limits_that_are_exceeded_are_noticed
ivm-supervisor recovery a_worker_whose_checkpoint_is_damaged_goes_on_from_the_one_before
ivm-supervisor recovery a_damaged_checkpoint_is_not_replaced_by_one_of_another_worker_or_purpose
ivm-assurance faults agents_that_crash_or_loop_disturb_nobody
ivm-assurance faults work_goes_on_after_a_vmm_or_the_host_has_died
ivm-assurance faults management_machines_are_replaced_and_then_ignored
ivm-assurance faults lost_links_and_used_up_quotas_lead_to_no_endless_retries
ivm-assurance faults a_full_disk_or_memory_makes_nothing_come_true
ivm-assurance faults damaged_snapshots_are_refused_and_another_one_is_used
ivm-assurance faults without_a_verifier_nothing_is_accepted
ivm-assurance faults results_for_another_purpose_are_not_adopted
ivm-assurance faults rights_and_budgets_that_are_gone_permit_nothing
ivm-assurance faults duplicates_and_late_results_change_nothing
ivm-assurance faults effects_without_a_response_are_looked_up_or_held
ivm-assurance faults what_was_stopped_stays_so_whatever_is_restored
ivm-assurance faults at_least_a_hundred_different_faults_are_registered_and_each_has_an_injector
ivm-assurance faults the_harness_fails_whoever_does_not_do_what_was_registered
ivm-assurance properties random_transitions_keep_all_invariants
ivm-assurance properties sabotage_is_noticed_by_the_invariants
ivm-assurance properties the_table_permits_no_way_around_a_verdict
ivm-assurance trace every_requirement_has_code_a_test_and_a_control
ivm-assurance trace a_link_that_is_missing_or_leads_nowhere_is_a_defect
ivm-assurance trace a_test_that_was_not_executed_with_success_is_a_defect
ivm-compare compare linux_on_apples_vmm_works_under_the_supervisor
ivm-compare compare a_sandboxed_process_works_under_the_supervisor
ivm-compare compare the_same_linux_on_the_custom_vmm_works_under_the_supervisor
ivm-compare compare the_custom_kernel_works_with_and_without_its_devices
ivm-compare compare forks_repeat_no_call_on_any_system
ivm-compare compare lost_responses_and_killed_workers_repeat_no_call_on_any_system
ivm-compare compare what_nobody_knows_and_nobody_pays_for_is_held_on_every_system
ivm-compare compare results_for_an_earlier_purpose_are_adopted_on_no_system
ivm-compare compare without_the_books_copies_do_repeat_calls_on_every_system
ivm-compare compare agents_cannot_exceed_their_rights_on_any_system
ivm-compare compare native_code_in_a_domain_is_confined_and_works_outside_of_it
ivm-compare compare the_first_store_after_a_fork_copies_a_page_and_the_second_does_not
ivm-compare compare reuse_is_cheaper_and_never_differs_from_the_clean_room
ivm-compare compare the_published_results_are_complete_and_have_no_defects
ivm-compare compare a_report_with_anything_wrong_has_defects
ivm-compare compare the_time_of_the_host_is_part_of_the_cost
ivm-vmm hostile every_data_abort_moves_the_bytes_that_the_manual_says
ivm-vmm hostile every_exception_class_is_handled_as_itself_or_by_nobody
ivm-vmm hostile accesses_across_the_edges_of_devices_belong_to_where_they_start
ivm-vmm hostile every_immediate_of_hvc_returns_to_the_guest
ivm-devices double_fetch a_descriptor_that_another_thread_rewrites_cannot_get_around_the_checks
ivm-devices double_fetch control_the_same_race_catches_a_reader_that_fetches_twice
ivm-devices double_fetch the_bus_reads_a_descriptor_exactly_once
ivm-devices double_fetch what_is_logged_stays_as_it_was_hashed_while_the_guest_rewrites_it
ivm-server ivm_server adapter::transport::tests::lengths_of_others_neither_overflow_nor_have_a_sign
ivm-vmm os_core a_block_is_not_followed_as_if_it_were_a_table
ivm-vmm os_core frames_may_be_at_the_end_of_the_address_space
ivm-vmm ivm_vmm fdt::tests::no_name_can_end_early
ivm-vmm os_core only_files_can_be_written_to_or_truncated
ivm-compare compare work_that_only_one_kernel_supports_was_tried_on_both
ivm-compare compare costs_of_reuse_can_exceed_what_it_saves
ivm-compare compare what_failed_repeatedly_without_reuse_does_not_with_it
ivm-vmm rewind the_layout_shows_which_pages_are_in_which_layer
ivm-vmm ivm_vmm gic::tests::interrupts_that_never_end_take_up_no_more_and_more_memory
ivm-devices ivm_devices workspace::tests::a_guest_cannot_have_the_host_remember_ever_more_paths
ivm-server control_plane a_request_that_is_too_long_does_not_cost_the_connection
ivm-server ivm_server adapter::transport::tests::a_remote_cannot_have_its_token_shown_as_a_status
ivm-devices ivm_devices bus::tests::a_machine_cannot_fill_the_disk_with_checkpoints
ivm-devices ivm_devices bus::tests::an_event_of_the_bus_has_one_encoding
ivm-server vmm_backend checkpoints_of_a_guest_have_no_secrets_and_go_with_it
ivm-vmm os_core directories_end_with_a_whole_entry
ivm-devices ivm_devices bus::tests::in_another_epoch_a_machine_can_look_and_do_nothing_else
ivm-proto ivm_proto backend::tests::arc_forwards_create_management_and_control_device
ivm-server ivm_server spine::cold::reroot_with_new_keys_preserves_state_under_fresh_root
ivm-server ivm_server spine::tests::backup_named_spine_or_artifacts_verifies_and_restores
ivm-server engine another_agent_cannot_fill_the_disk_with_what_it_says
ivm-server ivm_server adapter::transport::tests::clients_that_say_nothing_keep_nobody_waiting
ivm-server ivm_server bridge::tests::a_daemon_that_was_restarted_is_found_again
ivm-server ivm_server spine::tests::whoever_waits_gets_past_a_record_that_only_carries_rows
ivm-vmm os a_message_that_does_not_fit_who_waits_for_it_is_not_lost
ivm-server ivm_server adapter::transport::tests::who_reads_slowly_or_not_at_all_cannot_get_around_the_timeout
ivm-server ivm_server adapter::mcp::tests::a_list_of_tools_that_never_ends_is_given_up
ivm-server engine what_another_agent_answers_at_once_is_not_kept_without_a_limit
ivm-vmm os_core an_agent_whose_store_is_unplugged_gives_up
ivm-guest-init supervisor a_command_that_leaves_its_group_does_not_outlive_its_timeout
ivm-devices ivm_devices gate::tests::a_torn_record_is_dropped_whatever_a_guest_has_put_in_it
ivm-server engine an_agent_that_wants_to_be_asked_and_does_not_answer_keeps_nobody_waiting
ivm-server ivm_server jobs::tests::a_switch_that_was_engaged_again_is_not_overtaken_by_its_release
ivm-vmm os_core a_disk_without_another_number_for_a_sync_keeps_what_it_has
ivm-server daemon limits_bind_whoever_has_claimed_a_task_and_held_ones_wait_for_the_operator
ivm-guest-kernel ivm_guest_core fs::tests::a_committed_journal_of_an_impossible_length_is_not_skipped
ivm-guest-kernel ivm_guest_core fs::tests::a_fenced_machine_settles_only_if_nothing_would_be_lost
ivm-guest-kernel ivm_guest_core fs::tests::nothing_is_read_from_memory_after_an_operation_has_failed_halfway
ivm-guest-kernel ivm_guest_core kernel::tests::a_kernel_with_processes_is_not_started_again
ivm-guest-kernel ivm_guest_core kernel::tests::the_host_stores_no_blob_of_a_file_that_can_still_be_lost
ivm-guest-kernel ivm_guest_core kernel::process::tests::only_a_wait_for_ever_has_no_deadline
ivm-guest-kernel ivm_guest_core line::tests::a_greeting_is_an_epoch_and_a_name_and_nothing_else
ivm-guest-kernel ivm_guest_core agent::tests::nothing_that_cannot_be_undone_is_done_without_a_checkpoint
ivm-guest-kernel ivm_guest_core elf::tests::a_note_has_to_be_there_as_a_whole
ivm-guest-kernel ivm_guest_core frames::tests::the_last_frame_of_the_address_space_can_be_used
ivm-guest-kernel ivm_guest_core controller::tests::strategies_without_a_bit_are_tried_before_a_task_is_exhausted
ivm-guest-kernel ivm_guest_core arm64::paging::tests::an_entry_that_stands_for_no_page_permits_nothing
"""
required = [tuple(line.split()) for line in required.split("\n") if line]
if any(len(control) != 3 for control in required) or len(set(required)) != len(required):
    sys.exit("FAIL: the list of controls is damaged")
with open(sys.argv[2]) as f:
    binaries = {f"{package}/{name}": (package, target) for name, package, target in map(str.split, f)}
executed, block = {}, None
with open(sys.argv[1]) as results:
    for line in results:
        # Any other line that begins like this was printed by a test.
        begun = re.fullmatch(r"binary (\S+)\n", line)
        if begun and begun[1] in binaries:
            if begun[1] in executed:
                sys.exit(f"FAIL: there are two results of {begun[1]}")
            block = executed[begun[1]] = []
        match = re.fullmatch(r"test (\S+) \.\.\. ok\n", line)
        if match:
            if block is None:
                sys.exit(f"FAIL: nobody knows which binary has executed {match[1]}")
            block.append(match[1])
if set(executed) != set(binaries):
    sys.exit(f"FAIL: there are no results of {sorted(set(binaries) - set(executed))}")
passed = {}
for name, tests in executed.items():
    for test in tests:
        passed.setdefault((*binaries[name], test), []).append(name)
missing = [" ".join(control) for control in required if control not in passed]
if missing:
    sys.exit(f"FAIL: missing M14–M18 or Step 1–3 controls {missing}")
ambiguous = [" ".join(control) for control in required if len(passed[control]) != 1]
if ambiguous:
    sys.exit(f"FAIL: more than one result of the controls {ambiguous}")
PYTHON

# Each requirement must be linked to code and to tests that were executed just now.
"$(cat "$work/artifacts.assurance")" trace verify "$work/results"

if [ "$TOTAL_PASSED" -lt 1300 ]; then
  echo "FAIL: insufficient executed tests ($TOTAL_PASSED < 1300)" >&2
  exit 1
fi

# Only now are the records in target/assurance those of a complete run. This says which files
# they are and what source they are about, and scripts/assurance.sh publishes nothing else.
if [ "$(python3 -B "$ROOT/scripts/evidence.py" campaign)" != "$CAMPAIGN" ]; then
  echo "FAIL: the source was changed while it was tested" >&2
  exit 1
fi
python3 - "$ROOT/target/assurance" "$CAMPAIGN" "$TOTAL_PASSED" <<'PYTHON'
import hashlib, json, pathlib, sys
records, source, passed = pathlib.Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(records.iterdir()) if p.is_file()}
campaign = {"source_sha256": source, "tests_passed": passed, "files": files}
(records / "campaign.json").write_text(json.dumps(campaign, indent=1) + "\n")
PYTHON

echo "[verify_gate] 6. Checking repo hygiene (>5MB files)..."
# At any depth, but for what is built. The name `target` is only ever that of such a directory.
LARGE="$(cd "$ROOT" && find . -type d \( -name target -o -name .git \) -prune -o -type f -size +5M -print)"
if [ -n "$LARGE" ]; then
  echo "FAIL: large file (>5MB) detected:" >&2
  printf '%s\n' "$LARGE" >&2
  exit 1
fi

# Studio runs the mandatory Tier 1 campaign. A canary never certifies a freeze.
if [[ "${1:-}" == "--freeze" || "$(sysctl -n machdep.cpu.brand_string)" == "Apple M5 Max" ]]; then
  python3 -B "$ROOT/scripts/run_formal_tier1.py" --kani --mutants
  python3 -B "$ROOT/scripts/verify_tla_trace.py" --tlc
else
  echo "[verify_gate] M1 canary only. Tier 1 and freeze remain unverified."
fi
LITERALS="$ROOT/config/literals.json"
[ -f "$LITERALS" ] || LITERALS="$ROOT/config/literals.example.json"
python3 -B "$ROOT/scripts/scan_forensic.py" --all --literals "$LITERALS"

echo "[verify_gate] 7. Fuzzing with ASan, then Miri, and the evidence of both..."
# What is published has to be about this very source, and complete. That damaged reports are
# noticed is tested with the same report.
python3 "$ROOT/scripts/check_evidence.py" fuzz "$ROOT/state/fuzz_report.json" 20
python3 "$ROOT/scripts/check_evidence.py" self-test "$ROOT/state/fuzz_report.json"
# Nor is it believed: a shorter campaign runs here and now.
FUZZ_REPORT="$work/fuzz.json" bash "$ROOT/scripts/fuzz.sh" 5
python3 "$ROOT/scripts/check_evidence.py" fuzz "$work/fuzz.json" 5

echo "[verify_gate] 8. Audits by the tools of two vendors..."
# Last, so that everything else has been checked if one is missing. See docs/M18_CVP.md.
AUDITS=0
for tool in claude codex; do
  python3 "$ROOT/scripts/check_evidence.py" audit "$tool" || AUDITS=1
done
if [ "$AUDITS" -ne 0 ]; then
  echo "FAIL: the audits are UNMEASURABLE or have findings ($TOTAL_PASSED tests have passed)." >&2
  echo "      scripts/cvp_audit.py makes them, and needs access to both tools." >&2
  exit 1
fi

if [[ "${1:-}" == "--freeze" ]]; then
  python3 -B - <<'PYTHON'
import json
from pathlib import Path
freeze = json.loads(Path("state/v0_1_release_manifest.json").read_bytes())["freeze"]
if freeze["status"] != "verified" or freeze["missing_receipts"]:
    raise SystemExit("Freeze held. Missing receipts include " + ", ".join(freeze["missing_receipts"]))
PYTHON
fi

echo "[verify_gate] PASS (total_passed_tests=$TOTAL_PASSED)"
