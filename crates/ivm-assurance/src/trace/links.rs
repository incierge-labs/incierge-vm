// SPDX-License-Identifier: Apache-2.0
//! The links themselves. Paths are relative to `crates/`.

type Places = &'static [(&'static str, &'static str)];

pub struct Link {
    pub id: &'static str,
    pub implementation: Places,
    pub positive: Places,
    pub negative: Places,
}

/// What a requirement asks for and its links do not show.
pub fn not_shown(id: &str) -> &'static str {
    match id {
        "G06" => {
            "The tools with a pinned ABI that complete the sequence on the custom guest (agent, \
             cc, testrun, init) were written for it. No agent, incierge executor or development \
             tool that existed before does, so there is no evidence of compatibility with those."
        }
        _ => "",
    }
}

pub const LINKS: &[Link] = &[
    Link {
        id: "S01",
        implementation: &[
            ("ivm-server/src/peer.rs", "identify"),
            ("ivm-server/src/upgrade.rs", "launchd_plist"),
            ("ivm-server/src/engine/tasks.rs", "Engine::put_schedule"),
            ("ivm-server/src/engine/tasks.rs", "Engine::cancel_task"),
        ],
        positive: &[
            (
                "ivm-server/tests/engine.rs",
                "schedules_and_deadlines_take_effect_by_themselves",
            ),
            (
                "ivm-server/tests/daemon.rs",
                "the_program_describes_itself_and_how_to_keep_it_running",
            ),
            (
                "ivm-server/src/peer.rs",
                "peers_are_who_the_kernel_says_they_are",
            ),
        ],
        negative: &[
            (
                "ivm-server/tests/daemon.rs",
                "other_processes_cannot_pass_for_an_agent_without_its_token",
            ),
            (
                "ivm-server/src/peer.rs",
                "other_users_and_unidentified_peers_are_not_admitted",
            ),
        ],
    },
    Link {
        id: "S02",
        implementation: &[
            ("ivm-server/src/spine.rs", "Spine::transact"),
            ("ivm-server/src/engine/views.rs", "Engine::status"),
        ],
        positive: &[
            (
                "ivm-server/src/spine/tests.rs",
                "state_survives_reopening_and_the_index_agrees",
            ),
            (
                "ivm-server/tests/engine.rs",
                "outcomes_survive_a_restart_of_the_daemon",
            ),
        ],
        negative: &[
            (
                "ivm-server/src/spine/tests.rs",
                "any_alteration_of_the_log_is_unmeasurable",
            ),
            (
                "ivm-server/src/spine/tests.rs",
                "failed_transactions_leave_no_trace",
            ),
        ],
    },
    Link {
        id: "S03",
        implementation: &[
            ("ivm-server/src/engine/tasks.rs", "Engine::claim_task"),
            ("ivm-server/src/engine/tasks.rs", "Engine::reserve_tokens"),
            ("ivm-server/src/engine/tasks.rs", "Engine::switch_model"),
            ("ivm-proto/src/ledger.rs", "WagLedger::allocate_child"),
        ],
        positive: &[
            (
                "ivm-server/tests/engine.rs",
                "tasks_are_claimed_by_priority_within_budgets_and_attempts",
            ),
            (
                "ivm-lifecycle/tests/fleet.rs",
                "budgets_are_reserved_before_a_job_starts_and_never_exceeded",
            ),
        ],
        negative: &[
            (
                "ivm-server/tests/engine.rs",
                "a_full_token_window_cannot_wrap_or_be_reconfigured_with_invalid_limits",
            ),
            (
                "ivm-proto/src/ledger/tests.rs",
                "concurrent_processes_cannot_overspend",
            ),
            (
                "ivm-assurance/tests/faults/main.rs",
                "rights_and_budgets_that_are_gone_permit_nothing",
            ),
        ],
    },
    Link {
        id: "S04",
        implementation: &[
            ("ivm-server/src/engine/recovery.rs", "Engine::start"),
            ("ivm-server/src/engine/tasks.rs", "Engine::resolve_task"),
        ],
        positive: &[
            (
                "ivm-server/tests/engine.rs",
                "the_operator_decides_what_no_service_can_tell",
            ),
            (
                "ivm-supervisor/tests/recovery.rs",
                "a_response_that_is_lost_is_looked_up_and_what_nobody_knows_is_held",
            ),
        ],
        negative: &[
            (
                "ivm-lifecycle/tests/fleet.rs",
                "a_job_is_tried_again_after_a_crash_but_not_forever",
            ),
            (
                "ivm-supervisor/tests/recovery.rs",
                "tasks_that_cannot_be_done_are_held_with_what_is_known",
            ),
        ],
    },
    Link {
        id: "S05",
        implementation: &[
            ("ivm-server/src/engine.rs", "Engine::engage_kill_switch"),
            ("ivm-server/src/vmm_backend.rs", "VmmBackend::set_halted"),
        ],
        positive: &[(
            "ivm-server/tests/daemon.rs",
            "the_operator_has_the_daemon_run_jobs_which_obey_the_kill_switch",
        )],
        negative: &[
            (
                "ivm-server/tests/engine.rs",
                "kill_switch_stops_everything_and_only_the_operator_releases_it",
            ),
            (
                "ivm-server/tests/vmm_backend.rs",
                "kill_switch_interrupts_a_guest_that_does_not_cooperate",
            ),
            (
                "ivm-assurance/tests/faults/main.rs",
                "what_was_stopped_stays_so_whatever_is_restored",
            ),
        ],
    },
    Link {
        id: "S06",
        implementation: &[
            ("ivm-server/src/upgrade.rs", "prepare"),
            ("ivm-server/src/engine/recovery.rs", "Engine::backup"),
            ("ivm-server/src/engine/recovery.rs", "restore"),
        ],
        positive: &[
            (
                "ivm-server/tests/daemon.rs",
                "an_upgrade_keeps_the_state_and_a_bad_one_changes_nothing",
            ),
            (
                "ivm-server/tests/daemon.rs",
                "backups_are_made_verified_and_restored_from_the_command_line",
            ),
        ],
        negative: &[
            (
                "ivm-server/tests/engine.rs",
                "a_restored_backup_knows_what_it_does_not_know",
            ),
            (
                "ivm-server/src/spine/tests.rs",
                "internally_valid_foreign_backup_is_rejected_before_rotation",
            ),
        ],
    },
    Link {
        id: "M01",
        implementation: &[
            ("ivm-lifecycle/src/admission.rs", "admit"),
            ("ivm-lifecycle/src/pool.rs", "WarmPool::take"),
            ("ivm-lifecycle/src/routing.rs", "route"),
        ],
        positive: &[
            (
                "ivm-lifecycle/tests/fleet.rs",
                "jobs_run_together_only_as_far_as_there_is_room",
            ),
            (
                "ivm-lifecycle/tests/fleet.rs",
                "workers_of_the_pool_save_the_start_and_are_used_once",
            ),
        ],
        negative: &[
            (
                "ivm-lifecycle/src/admission.rs",
                "exactly_what_is_there_can_be_promised_and_no_more",
            ),
            (
                "ivm-assurance/tests/faults/main.rs",
                "a_full_disk_or_memory_makes_nothing_come_true",
            ),
        ],
    },
    Link {
        id: "M02",
        implementation: &[
            ("ivm-lifecycle/src/drive.rs", "Run::suspend"),
            ("ivm-lifecycle/src/drive.rs", "Run::restore"),
            ("ivm-lifecycle/src/migration.rs", "Fleet::import"),
        ],
        positive: &[
            (
                "ivm-lifecycle/tests/fleet.rs",
                "a_job_that_waits_uses_no_ram_and_goes_on_where_it_was",
            ),
            (
                "ivm-lifecycle/tests/fleet.rs",
                "a_suspended_job_moves_to_another_host_and_runs_there_only",
            ),
        ],
        negative: &[
            (
                "ivm-lifecycle/tests/fleet.rs",
                "a_machine_does_not_run_on_a_host_with_another_kernel",
            ),
            (
                "ivm-lifecycle/tests/fleet.rs",
                "a_kept_machine_does_not_run_in_less_ram_than_it_has",
            ),
        ],
    },
    Link {
        id: "M03",
        implementation: &[
            ("ivm-lifecycle/src/drive.rs", "Run::fork"),
            ("ivm-lifecycle/src/drive.rs", "Run::verify"),
        ],
        positive: &[
            (
                "ivm-lifecycle/tests/fleet.rs",
                "branches_share_the_ram_of_the_root_and_not_what_they_change",
            ),
            (
                "ivm-lifecycle/tests/reuse.rs",
                "what_has_failed_before_helps_whoever_tries_next",
            ),
        ],
        negative: &[
            (
                "ivm-lifecycle/tests/fleet.rs",
                "a_job_is_done_verified_and_leaves_nothing_behind",
            ),
            (
                "ivm-lifecycle/tests/reuse.rs",
                "canaries_find_wrong_results_and_end_their_use",
            ),
        ],
    },
    Link {
        id: "M04",
        implementation: &[
            ("ivm-lifecycle/src/model.rs", "State::check"),
            ("ivm-lifecycle/src/store.rs", "Sink::publish"),
        ],
        positive: &[
            (
                "ivm-lifecycle/src/model.rs",
                "only_the_current_root_can_get_a_result_accepted",
            ),
            (
                "ivm-lifecycle/src/store.rs",
                "a_job_has_one_result_whoever_tries_and_however_often",
            ),
        ],
        negative: &[
            (
                "ivm-lifecycle/tests/fleet.rs",
                "a_worker_that_hangs_loses_its_lease_and_whatever_it_does_later",
            ),
            (
                "ivm-lifecycle/tests/fleet.rs",
                "a_bound_worker_checks_job_execution_epoch_and_deadline",
            ),
            (
                "ivm-lifecycle/src/store.rs",
                "results_of_an_epoch_that_has_passed_are_refused",
            ),
        ],
    },
    Link {
        id: "M05",
        implementation: &[
            ("ivm-lifecycle/src/fleet.rs", "Shared::reconcile"),
            ("ivm-lifecycle/src/journal.rs", "Journal::open"),
        ],
        positive: &[
            (
                "ivm-lifecycle/tests/decision.rs",
                "a_hundred_jobs_survive_a_manager_that_is_killed_in_the_middle_of_them",
            ),
            (
                "ivm-lifecycle/tests/fleet.rs",
                "there_is_one_manager_and_the_next_goes_on_with_what_is_there",
            ),
        ],
        negative: &[
            (
                "ivm-lifecycle/tests/fleet.rs",
                "restart_requires_the_original_journal_and_committed_artifact",
            ),
            (
                "ivm-lifecycle/src/journal.rs",
                "a_torn_record_is_dropped_and_any_other_damage_is_unmeasurable",
            ),
        ],
    },
    Link {
        id: "V01",
        implementation: &[
            ("ivm-vmm/src/vcpu.rs", "Vcpu::run"),
            ("ivm-vmm/src/vm.rs", "Vm::map_ram"),
            ("ivm-vmm/src/exit.rs", "Exit"),
            ("ivm-vmm/src/gic.rs", "Gic"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/hardware.rs",
                "guest_computes_and_reports_through_hvc_and_mmio_then_powers_off",
            ),
            (
                "ivm-vmm/tests/isolation.rs",
                "the_guest_kernel_sleeps_until_its_timer_interrupts_it",
            ),
            (
                "ivm-assurance/tests/endurance.rs",
                "ten_thousand_machines_are_created_and_destroyed",
            ),
        ],
        negative: &[
            (
                "ivm-vmm/tests/hardware.rs",
                "access_to_unmapped_memory_faults_before_taking_effect",
            ),
            (
                "ivm-vmm/tests/isolation.rs",
                "interrupts_need_a_source_and_permission",
            ),
            (
                "ivm-assurance/tests/endurance.rs",
                "a_single_leak_in_any_attempt_is_noticed",
            ),
        ],
    },
    Link {
        id: "V02",
        implementation: &[
            ("ivm-vmm/src/linux.rs", "LinuxGuest"),
            ("ivm-vmm/src/image.rs", "KernelImage::load"),
        ],
        positive: &[(
            "ivm-vmm/tests/linux.rs",
            "the_same_vmm_boots_linux_and_the_guest_kernel",
        )],
        negative: &[(
            "ivm-vmm/tests/linux.rs",
            "what_is_no_bootable_kernel_is_refused",
        )],
    },
    Link {
        id: "V03",
        implementation: &[
            ("ivm-vmm/src/schedule.rs", "run_siblings"),
            ("ivm-vmm/src/usage.rs", "Usage"),
            ("ivm-vmm/src/checkpoint.rs", "ChildVm::terminate"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/isolation.rs",
                "cpu_time_ram_and_files_are_measured_for_each_machine",
            ),
            (
                "ivm-vmm/tests/isolation.rs",
                "every_access_is_on_the_account_of_the_machine_that_made_it",
            ),
        ],
        negative: &[
            (
                "ivm-vmm/tests/isolation.rs",
                "only_the_machines_that_fail_are_stopped",
            ),
            (
                "ivm-vmm/tests/branching.rs",
                "branches_that_take_turns_do_not_see_each_other",
            ),
            (
                "ivm-assurance/tests/faults/main.rs",
                "agents_that_crash_or_loop_disturb_nobody",
            ),
        ],
    },
    Link {
        id: "V04",
        implementation: &[
            ("ivm-vmm/src/file.rs", "VmCheckpoint::save"),
            ("ivm-vmm/src/file.rs", "CheckpointFile::load"),
            ("ivm-supervisor/src/work.rs", "Core::load_verified"),
            ("ivm-supervisor/src/supervisor.rs", "Core::earlier"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/generation.rs",
                "decision_test_work_continues_equally_after_saving_and_after_restoring",
            ),
            (
                "ivm-assurance/tests/endurance.rs",
                "a_thousand_snapshots_are_saved_and_restored",
            ),
            (
                "ivm-supervisor/tests/recovery.rs",
                "a_worker_whose_checkpoint_is_damaged_goes_on_from_the_one_before",
            ),
        ],
        negative: &[
            (
                "ivm-vmm/tests/persist.rs",
                "files_that_were_changed_are_refused",
            ),
            (
                "ivm-supervisor/tests/recovery.rs",
                "a_damaged_checkpoint_is_not_replaced_by_one_of_another_worker_or_purpose",
            ),
            (
                "ivm-assurance/tests/faults/main.rs",
                "damaged_snapshots_are_refused_and_another_one_is_used",
            ),
        ],
    },
    Link {
        id: "V05",
        implementation: &[
            ("ivm-vmm/src/checkpoint.rs", "VmCheckpoint::vm_fork"),
            ("ivm-vmm/src/vm.rs", "Ram::snapshot"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/branching.rs",
                "three_branches_diverge_then_corruption_is_rewound_and_replayed",
            ),
            (
                "ivm-vmm/tests/linux.rs",
                "branches_of_linux_are_independent_and_know_that_they_are_copies",
            ),
        ],
        negative: &[
            (
                "ivm-vmm/tests/branching.rs",
                "live_writes_do_not_reach_a_checkpoint",
            ),
            (
                "ivm-vmm/tests/branching.rs",
                "address_translations_do_not_leak_between_branches",
            ),
        ],
    },
    Link {
        id: "V06",
        implementation: &[
            ("ivm-vmm/src/machine.rs", "Machine::announcement"),
            ("ivm-vmm/src/mandate.rs", "epoch_after"),
            ("ivm-vmm/src/mandate.rs", "Mandate::take"),
        ],
        positive: &[(
            "ivm-vmm/tests/generation.rs",
            "the_first_instruction_of_every_copy_sees_a_new_generation",
        )],
        negative: &[
            (
                "ivm-vmm/tests/generation.rs",
                "rewinding_restores_neither_the_epoch_nor_the_random_numbers",
            ),
            (
                "ivm-vmm/tests/generation.rs",
                "the_rights_of_a_vm_are_those_of_one_machine_at_a_time",
            ),
        ],
    },
    Link {
        id: "D01",
        implementation: &[
            ("ivm-devices/src/io/disk.rs", "Disk"),
            ("ivm-devices/src/io/network.rs", "Network"),
            ("ivm-devices/src/io.rs", "Clock"),
            ("ivm-devices/src/io.rs", "Rng"),
            ("ivm-devices/src/io.rs", "Console"),
            ("ivm-devices/src/io.rs", "Ipc"),
        ],
        positive: &[
            (
                "ivm-devices/src/bus/tests.rs",
                "every_device_answers_over_the_bus",
            ),
            (
                "ivm-devices/src/bus/tests.rs",
                "a_disk_keeps_its_contents_its_limits_and_its_snapshots",
            ),
        ],
        negative: &[
            (
                "ivm-devices/src/bus/tests.rs",
                "a_device_has_to_be_attached_again_after_a_disconnect_and_in_a_copy",
            ),
            (
                "ivm-devices/src/bus/tests.rs",
                "the_network_goes_only_where_the_host_and_the_grant_permit",
            ),
        ],
    },
    Link {
        id: "D02",
        implementation: &[
            ("ivm-proto/src/bus.rs", "Function"),
            ("ivm-proto/src/intent.rs", "IntentFrame"),
            ("ivm-devices/src/gate/devices.rs", "GatePort"),
        ],
        positive: &[
            (
                "ivm-proto/src/bus.rs",
                "every_function_has_a_number_of_its_own_and_survives_the_wire",
            ),
            (
                "ivm-devices/src/gate/tests.rs",
                "machines_submit_and_commit_over_the_bus_within_their_rights",
            ),
        ],
        negative: &[
            (
                "ivm-proto/src/bus.rs",
                "frames_that_contradict_themselves_are_refused",
            ),
            (
                "ivm-devices/src/bus/tests.rs",
                "unknown_versions_and_oversized_frames_are_refused_by_name",
            ),
        ],
    },
    Link {
        id: "D03",
        implementation: &[
            ("ivm-devices/src/bus.rs", "Bus::hypercall"),
            ("ivm-devices/src/topology.rs", "VmRole"),
        ],
        positive: &[(
            "ivm-devices/src/bus/tests.rs",
            "a_repeated_frame_has_one_effect_and_numbers_do_not_go_back",
        )],
        negative: &[
            (
                "ivm-devices/src/bus/tests.rs",
                "no_frame_however_malformed_does_harm_or_goes_unanswered",
            ),
            (
                "ivm-devices/src/bus/tests.rs",
                "frames_of_others_stale_ones_and_understated_ones_are_refused",
            ),
            (
                "ivm-devices/src/bus/tests.rs",
                "a_machine_that_asks_too_much_is_stopped_from_that",
            ),
        ],
    },
    Link {
        id: "D04",
        implementation: &[
            ("ivm-devices/src/gate.rs", "DoneGate::submit"),
            ("ivm-devices/src/gate.rs", "DoneGate::commit"),
            ("ivm-devices/src/gate.rs", "Candidate"),
        ],
        positive: &[
            (
                "ivm-devices/src/gate/tests.rs",
                "a_verified_result_is_accepted_once_whatever_arrives_after_it",
            ),
            (
                "ivm-assurance/tests/properties.rs",
                "random_transitions_keep_all_invariants",
            ),
        ],
        negative: &[
            (
                "ivm-devices/src/gate/tests.rs",
                "an_artifact_that_was_exchanged_after_its_verdict_is_not_accepted",
            ),
            (
                "ivm-assurance/tests/faults/main.rs",
                "duplicates_and_late_results_change_nothing",
            ),
        ],
    },
    Link {
        id: "D05",
        implementation: &[
            ("ivm-devices/src/gate.rs", "DoneGate::conclude"),
            ("ivm-attest/src/attestor.rs", "Attestor"),
        ],
        positive: &[(
            "ivm-oracle/tests/decision.rs",
            "current_epoch_wins_once_and_survives_worker_destruction",
        )],
        negative: &[
            (
                "ivm-devices/src/gate/tests.rs",
                "without_a_finding_nothing_passes_and_it_can_be_made_up_for",
            ),
            (
                "ivm-devices/src/gate/tests.rs",
                "a_delayed_result_of_an_earlier_epoch_is_never_accepted",
            ),
            (
                "ivm-assurance/tests/faults/main.rs",
                "without_a_verifier_nothing_is_accepted",
            ),
        ],
    },
    Link {
        id: "G01",
        implementation: &[
            ("ivm-guest-kernel/src/os/main.rs", "os_main"),
            ("ivm-guest-kernel/src/exception.rs", "handle_exception"),
            ("ivm-guest-kernel/src/os/board.rs", "set_timer"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/os.rs",
                "the_kernel_has_tables_of_its_own_and_logs_what_it_runs",
            ),
            (
                "ivm-vmm/tests/kernel.rs",
                "interrupts_are_taken_and_resumed_from",
            ),
        ],
        negative: &[
            (
                "ivm-vmm/tests/kernel.rs",
                "undefined_instruction_resets_the_machine",
            ),
            (
                "ivm-vmm/tests/os_core.rs",
                "only_an_svc_with_number_zero_is_a_call",
            ),
        ],
    },
    Link {
        id: "G02",
        implementation: &[
            ("ivm-guest-kernel/src/core/frames.rs", "Frames"),
            (
                "ivm-guest-kernel/src/core/arm64/paging.rs",
                "user_protection",
            ),
            ("ivm-guest-kernel/src/core/abi.rs", "MEM_PROTECT"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/os.rs",
                "a_live_parent_page_is_private_across_load_store_and_remap",
            ),
            (
                "ivm-vmm/tests/os_core.rs",
                "tables_have_four_levels_and_nothing_is_mapped_twice",
            ),
        ],
        negative: &[
            ("ivm-vmm/tests/os.rs", "processes_cannot_access_the_kernel"),
            (
                "ivm-vmm/tests/os.rs",
                "a_process_cannot_read_what_another_one_has_in_memory",
            ),
            (
                "ivm-vmm/tests/os.rs",
                "nothing_can_be_written_to_and_executed",
            ),
        ],
    },
    Link {
        id: "G03",
        implementation: &[
            ("ivm-guest-kernel/src/core/kernel/calls.rs", "spawn"),
            ("ivm-guest-kernel/src/core/kernel/mod.rs", "switch"),
            ("ivm-guest-kernel/src/core/kernel/mod.rs", "enforce"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/os.rs",
                "processes_that_never_ask_for_anything_share_the_cpu",
            ),
            ("ivm-vmm/tests/os.rs", "messages_get_to_relatives"),
        ],
        negative: &[
            (
                "ivm-vmm/tests/os.rs",
                "crashes_and_endless_loops_end_one_process_and_no_other",
            ),
            (
                "ivm-vmm/tests/os.rs",
                "quotas_hold_and_what_is_shared_does_not_run_out_for_others",
            ),
        ],
    },
    Link {
        id: "G04",
        implementation: &[
            ("ivm-guest-kernel/src/core/fs/journal.rs", "recover"),
            ("ivm-guest-kernel/src/core/kernel/files.rs", "fsync"),
            ("ivm-guest-kernel/src/core/kernel/host.rs", "device_call"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/os.rs",
                "files_work_and_are_there_after_a_reboot",
            ),
            (
                "ivm-vmm/tests/os.rs",
                "tools_work_as_far_as_the_grant_permits",
            ),
        ],
        negative: &[
            (
                "ivm-vmm/tests/os_core.rs",
                "files_are_intact_after_a_power_failure_at_any_write",
            ),
            (
                "ivm-vmm/tests/os.rs",
                "a_process_does_not_get_out_of_its_workspace",
            ),
        ],
    },
    Link {
        id: "G05",
        implementation: &[
            ("ivm-guest-user/src/bin/agent.rs", "attempt"),
            ("ivm-guest-user/src/cc/mod.rs", "compile"),
        ],
        positive: &[(
            "ivm-oracle/tests/os_agent.rs",
            "an_agent_repairs_compiles_tests_and_is_accepted_by_others",
        )],
        negative: &[
            (
                "ivm-oracle/tests/os_agent.rs",
                "an_agent_does_not_claim_what_it_cannot_do",
            ),
            (
                "ivm-oracle/tests/os_agent.rs",
                "what_the_kernel_has_not_seen_or_the_source_does_not_make_is_refused",
            ),
        ],
    },
    Link {
        id: "G06",
        implementation: &[
            ("ivm-guest-kernel/src/core/elf.rs", "is_for_us"),
            ("ivm-guest-kernel/src/core/abi.rs", "VERSION"),
            ("ivm-guest-user/src/cc/elf.rs", "write"),
        ],
        positive: &[
            (
                "ivm-vmm/tests/os_compiler.rs",
                "everything_in_the_language_means_the_same_as_in_c",
            ),
            (
                "ivm-oracle/tests/os_agent.rs",
                "an_agent_repairs_compiles_tests_and_is_accepted_by_others",
            ),
        ],
        negative: &[
            (
                "ivm-vmm/tests/os.rs",
                "programs_for_other_systems_are_not_started",
            ),
            (
                "ivm-vmm/tests/os_compiler.rs",
                "what_is_not_supported_is_an_error_that_says_where",
            ),
        ],
    },
    Link {
        id: "L0-1",
        implementation: &[
            ("ivm-supervisor/src/supervisor.rs", "Supervisor::kill"),
            ("ivm-supervisor/src/domain.rs", "Killer::kill"),
        ],
        positive: &[(
            "ivm-supervisor/tests/containment.rs",
            "the_controller_is_a_sibling_of_its_workers_and_gets_a_task_done",
        )],
        negative: &[
            (
                "ivm-supervisor/tests/containment.rs",
                "the_kill_switch_stops_all_machines_from_outside_and_stays_pulled",
            ),
            (
                "ivm-supervisor/tests/containment.rs",
                "a_machine_that_hangs_while_it_boots_is_in_reach_of_the_kill_switch",
            ),
        ],
    },
    Link {
        id: "L0-2",
        implementation: &[
            (
                "ivm-supervisor/src/supervisor.rs",
                "Supervisor::advance_epoch",
            ),
            ("ivm-devices/src/gate.rs", "State::check_epoch"),
        ],
        positive: &[(
            "ivm-supervisor/tests/recovery.rs",
            "a_saved_machine_gets_new_rights_only_for_what_is_still_wanted",
        )],
        negative: &[
            (
                "ivm-supervisor/tests/containment.rs",
                "orders_for_an_epoch_that_has_passed_are_refused",
            ),
            (
                "ivm-supervisor/tests/rollback.rs",
                "a_hundred_rollbacks_put_back_machines_and_nothing_else",
            ),
        ],
    },
    Link {
        id: "L0-3",
        implementation: &[
            ("ivm-supervisor/src/canon.rs", "Canon::write"),
            ("ivm-supervisor/src/sandbox.rs", "command"),
        ],
        positive: &[(
            "ivm-supervisor/src/canon.rs",
            "records_survive_the_journal_and_others_are_refused",
        )],
        negative: &[
            (
                "ivm-supervisor/tests/containment.rs",
                "a_domain_that_was_taken_over_cannot_reach_the_books",
            ),
            (
                "ivm-supervisor/tests/recovery.rs",
                "books_that_were_changed_or_put_back_are_not_opened",
            ),
        ],
    },
    Link {
        id: "L0-4",
        implementation: &[
            (
                "ivm-supervisor/src/management.rs",
                "Supervisor::start_management",
            ),
            (
                "ivm-supervisor/src/management.rs",
                "Supervisor::replace_management",
            ),
        ],
        positive: &[(
            "ivm-supervisor/tests/recovery.rs",
            "a_management_machine_that_crashes_is_replaced_and_its_task_goes_on",
        )],
        negative: &[
            (
                "ivm-supervisor/tests/recovery.rs",
                "the_supervisor_gives_up_if_no_management_machine_ever_starts",
            ),
            (
                "ivm-assurance/tests/faults/main.rs",
                "management_machines_are_replaced_and_then_ignored",
            ),
        ],
    },
    Link {
        id: "L0-5",
        implementation: &[
            ("ivm-supervisor/src/ports.rs", "ControlPort"),
            ("ivm-supervisor/src/management.rs", "Console::instance"),
        ],
        positive: &[(
            "ivm-supervisor/tests/recovery.rs",
            "a_commit_is_either_complete_before_its_machine_is_replaced_or_refused",
        )],
        negative: &[
            (
                "ivm-supervisor/tests/recovery.rs",
                "a_management_machine_that_was_replaced_has_no_rights_whatever_it_claims",
            ),
            (
                "ivm-supervisor/tests/recovery.rs",
                "a_management_machine_that_hangs_is_replaced_and_ignored_when_it_comes_back",
            ),
        ],
    },
];
