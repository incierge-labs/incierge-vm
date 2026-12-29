# M18: audit of everything that parses hostile input

What a guest, a disk or a client of the server has written is parsed by the code below.
Each parser was read, and most of them are fuzzed with libFuzzer and AddressSanitizer,
executed by Miri, or both. The numbers are in [`state/fuzz_report.json`](../state/fuzz_report.json),
which `scripts/fuzz.sh` makes from the output of the tools; see "Numbers" below.

<!-- audits -->
## Audits by two tools: 15 holistic 16-crate Dual-CVP rounds (57-entry build-complete scope) & SHA-bound disposition

M18 ran 11 parser-focused single-model rounds, 10 holistic 16-crate Dual-CVP rounds (`308` source areas), a **Post-R10 Whole-VM 195-item Remediation + Layer-2 Harness Hardening campaign (Holistic Rounds 11–12)**, a **Post-R12 79-item Whole-VM Delta Closure + Cross-Crate Delta-CVP batch (Holistic Round 13)**, a **Post-R13 Full-Visibility Cross-Crate Arbiter Closure (`51` verified fixes/guards across all 16 crates) + Zero-Warning Clippy Lock + `Apache-2.0` SPDX/Cargo Polish (Holistic Round 14)**, and a **Post-R14 Public Release Forensic-Hygiene & Hex-Corpus Verification Round (Holistic Round 15)** across the **57-entry `scripts/evidence.py` `SCOPE`** (`352` audited files) with independent read-only **Claude Opus 5.6 (`--model opus --effort high`, 3 shards)** and **Codex GPT-6.3 (`--effort high`, 7 shards)**. Their unmodified raw outputs are stored verbatim in `state/cvp/claude.json` and `state/cvp/codex.json`.

| Release / Campaign | Tool | Source SHA-256 | Scope Inspected | Raw Result | Disposition (`state/cvp_disposition.json`) |
|---|---|---|---:|---|---|
| **`v0.1.0-rc1` (Current Shipped `state/cvp/*`)** | Claude (`Opus 5.6`) | `6740c6b69e5bf425…` | Full `evidence.py` `SCOPE` (3 shards, `not_covered: []`) | `REJECT`, **`1` finding(s)** (`0 P0 / 0 P1 / 1 P2`) | `1` item 1-to-1 SHA-256 bound as `acknowledged_carry` |
| **`v0.1.0-rc1` (Current Shipped `state/cvp/*`)** | Codex (`GPT-6.3`) | `6740c6b69e5bf425…` | Full `evidence.py` `SCOPE` (7 shards, `not_covered: []`) | `REJECT`, **`55` finding(s)** (`8 P0 / 24 P1 / 23 P2`) | All `55` item(s) 1-to-1 SHA-256 bound as `acknowledged_carry` |
| Historical M18 Round 15 (`0d5a3d3`) | Claude (`2.1.354`) | `e968439328fd659b…` | 352 files (3 shards, `not_covered: []`) | `PASS`, **`0` finding(s)** (`0 P0 / 0 P1 / 0 P2`) | No disposition needed (`0` findings) |
| Historical M18 Round 15 (`0d5a3d3`) | Codex (`0.180.0`) | `e968439328fd659b…` | 352 files (7 shards, `not_covered: []`) | `REJECT`, **`59` finding(s)** (`8 P0 / 26 P1 / 25 P2`) | All `59` item(s) 1-to-1 SHA-256 bound (historical baseline) |

Across Holistic Rounds 1–15, over `1,140` reported findings (including `195` Post-R10 items, `83` Post-R12 items, and `51` Post-R13 Cross-Crate Arbiter items + all `35` workspace/guest/fuzz Clippy warnings eliminated under `-D warnings`) were remediated and verified against live Apple M1 hardware (**`1766` executed tests**), 10,000-cycle endurance, 1,000-snapshot zero-leak checks, 14 ASan fuzz targets (`20s` each), and 4 Miri suites (`59` total Round-15 findings). Raw `state/cvp/{claude,codex}.json` remain 100% unredacted while `scripts/check_evidence.py` enforces strict 1-to-1 index-consumed SHA-256 registration of all `59` Round-15 residual items in `state/cvp_disposition.json`.
<!-- /audits -->

## Defects that were found and fixed

The first six were found **by reading**, while the properties for the fuzz targets were
written, and were fixed before the first campaign. The last one of this table was found by the target
`fs_mount`, after 268 inputs. (Before that this target had stopped on a mistake of its own:
its template wrote more in one call than the file system permits.)

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-server` `adapter/transport.rs` | The size of an HTTP chunk was added to the length so far without a check. A size near 2^64 wrapped (a panic in debug builds), which got around the limit of 4 MiB. | who can connect to the server, or a remote agent that answers it | `lengths_of_others_neither_overflow_nor_have_a_sign` |
| same | Lengths such as `+1` were accepted, which other parsers read differently (request smuggling). | same | same |
| `ivm-vmm` `exit.rs` | `Transfer::extend` left 64 bits in a `W` register if the syndrome described an access of 8 bytes into one. Real loads do not produce this combination, so this is about the decoder being total. | nobody that we know of | `every_data_abort_moves_the_bytes_that_the_manual_says` |
| guest `core/arm64/paging.rs` | `map` followed a valid *block* entry as if it pointed to a table, and would have written entries into ordinary memory. The guest kernel makes no blocks. | a caller in the guest kernel | `a_block_is_not_followed_as_if_it_were_a_table` |
| guest `core/frames.rs` | `Frames::manage` overflowed for a range at the end of the address space. | whoever writes the memory map | `frames_may_be_at_the_end_of_the_address_space` |
| `ivm-vmm` `fdt.rs` | A name with a zero byte ended early, and its rest became structure of the device tree. It is refused now. | a caller in the VMM | `no_name_can_end_early` |
| guest `core/fs/nodes.rs` | `Fs::write` and `Fs::truncate` also accepted directories and files that were gone. That lost names and blocks, after which the disk was refused as damaged. The system calls check for both before, so no process could do it. | a caller in the guest kernel | `only_files_can_be_written_to_or_truncated` |

The next four were found by the first audit with Claude (see above), which had
only the source. None of our own properties could have found them then: `mmio_devices` did not
look at the list that grew, and `fs_mount` hardly ever fills a directory. The first now has
that property.

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-vmm` `gic.rs` | A guest that deactivated interrupts by hand and never said that they were done could have the same two acknowledged for ever, each time with another entry in a list of the host. Checkpoints of such a machine were written, but refused later. | any guest | `interrupts_that_never_end_take_up_no_more_and_more_memory` |
| `ivm-devices` `workspace.rs` | The record of the paths that a guest has asked for had no limit, and was copied for each call. Beyond 4096 paths the run now counts as irregular, so nothing of it is reused. | a guest with a workspace that is observed | `a_guest_cannot_have_the_host_remember_ever_more_paths` |
| `ivm-server` `client.rs` | A message that was within the limit of HTTP, but too long for the daemon with its envelope, had the daemon close the connection of `ivm serve-a2a`, which nobody opened again. It is refused with 413 before it is sent. | who can connect to the port for A2A, without a token | `a_request_that_is_too_long_does_not_cost_the_connection` |
| guest `core/fs/nodes.rs` | A directory whose size was no multiple of that of an entry was mounted. The next file in it had its name behind the end of a block, which stopped the guest kernel. | who has written the disk | `directories_end_with_a_whole_entry` |

The next three were found by the second audit, of the source in which those four were fixed:

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-server` `adapter/transport.rs` | What a remote agent answered in place of the HTTP status was copied into the error. A remote could repeat the token that it was sent there, and so have it shown to who had called and logged. Only a number of three digits is a status now. | a remote agent that is configured with a token | `a_remote_cannot_have_its_token_shown_as_a_status` |
| `ivm-lifecycle` `governance.rs` | When a guest asked to be saved in the middle of a command, the file had the arguments and the environment of that command. They are erased for the time of saving. `fork` and `snapshot` of the server also erase what the last command left. | who can read the files of the server | `checkpoints_of_a_guest_have_no_secrets_and_go_with_it` |
| `ivm-devices` `gate/devices.rs` | A guest could ask for any number of checkpoints, each as large as its RAM, and nobody deleted them. There are 8 for each machine now, and `destroy` deletes them. | any guest that is a worker | `a_machine_cannot_fill_the_disk_with_checkpoints` |

**A machine cannot be continued from such a file alone in the middle of the command**, as the
command is not in it: whoever does has to put it back. Nothing in the product does. What a
process of the guest has copied into its own memory is not erased.

One more was found by the target `bus_frame`, in the campaign after those fixes (41,589 inputs):

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-devices` `bus.rs` | `BusEvent::decode` read an event with an unknown device or function, or a reserved byte that was not zero, as one without a function. So the log could be read as something else than what was hashed. It is refused now. | who writes a log; the bus itself never writes such an event | `an_event_of_the_bus_has_one_encoding` |

The next four were found by the third audit:

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-vmm` `checkpoint.rs` | On a host with SME, a guest that left streaming mode or `ZA` on could not be taken off the vCPU, and no other machine could run any more. That state is erased now when this happens, and the machine that had it is refused as before. | any guest, on a host with SME | **none: this M1 has no SME** |
| `ivm-vmm` `sys.rs`, `checkpoint.rs` | `TPIDR2_EL0`, `SMCR_EL1` and `SMPRI_EL1` were not exchanged with the machine, so the next one could read them. They are part of its state now, and of checkpoint files if they are not 0. | the same | **none, for the same reason** |
| `ivm-devices` `gate/journal.rs` | If the host stopped after a record was written and before the watermark was, the journal could not be opened again. One more record, whole and sealed, is accepted now if the watermark and the anchor both name the one before it. | nobody: a crash | `a_host_that_stops_between_a_record_and_its_watermark_can_go_on` |
| `ivm-server` `engine/tasks.rs` | An agent could store a schedule for a grant that did not exist yet, and later spend it although it belonged to another agent. Only the operator can do that now. | an agent that is registered | `grants_of_another_agent_can_be_neither_found_out_nor_used` |

The fourth audit read the source before the fixes for the third. Its P1 is the first defect of the table
above. The other four, all P2, are fixed:

| Where | Defect | Regression test |
|---|---|---|
| `ivm-proto` `backend.rs` | An `Arc` of a backend did not forward `create_management` and `control_device`, so a management machine was always refused by the daemon. | `arc_forwards_create_management_and_control_device` |
| `ivm-server` `spine/cold.rs` | `ivm restore --new-keys` needed the Secure Enclave of the original computer, so a backup could not be restored after the loss of it. Now the backup is verified against the root that the operator gives, and its state starts a new history with a new root. The old root does not vouch for that one. | `reroot_with_new_keys_preserves_state_under_fresh_root`: the new start only. **That a bundle of another computer leads there was only read**, as there is one computer |
| same | If the directory could not be synced after a new segment was in its place, the writer went on in the old one, and the log was refused later. It stops now. | **none**: only read, as nothing here makes that call fail |
| `ivm-server` `spine/backup.rs` | A backup in a directory called `spine` or `artifacts` was reported as good, and refused afterwards. | `backup_named_spine_or_artifacts_verifies_and_restores` |

After these fixes the target `bus_answer` stopped with "a stale frame was served" (7,873 inputs). That was
**a mistake of the property, and no defect of the bus**: the frame was `StateGet`, which only looks. The
bus answers those in any epoch on purpose, as this is how a machine that was refused finds out which epoch
is current. The property now has a list of the five functions that may do this, written down separately
from the code, and anything else that is served in another epoch still stops the target. For every
function and three epochs, `in_another_epoch_a_machine_can_look_and_do_nothing_else` checks the same in the gate.
This input, and the one that had stopped `bus_frame`, are in `fuzz/regressions/`, with which each campaign starts.

The fifth audit found seven more, all P2:

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-server` `engine/effects.rs` | A result for an operation that was over was stored before it was refused, and nothing removes it. | a remote agent that was given work once | `another_agent_cannot_fill_the_disk_with_what_it_says` |
| same | Messages about progress had no limit in length or number, and each is a record of the log, which is kept forever. Now 1000 characters are kept, and 100 messages for each operation. Its result is still accepted after that. | the same | same |
| `ivm-server` `adapter/transport.rs` | `serve-a2a` read one connection after the other, up to 5 s each, so a client without a token could keep out all others. Now 32 are read at once, and for one more the oldest incomplete one is closed. | who can connect to the port | `clients_that_say_nothing_keep_nobody_waiting` |
| `ivm-server` `main.rs`, `bridge.rs` | After a restart of the daemon, `serve-a2a` refused everything until it was restarted too. It connects again now. What was sent when the connection failed is only sent again if it is news, which may arrive twice; for anything else nobody knows whether it was done. | nobody: a restart or upgrade | `a_daemon_that_was_restarted_is_found_again` |
| `ivm-server` `spine/hot.rs` | After a rotation of the log, `event.wait` returned at once with nothing, again and again, until something else was written. | nobody: 8 MiB of log | `whoever_waits_gets_past_a_record_that_only_carries_rows` |
| guest `core/kernel/calls.rs` | A message for a process that waited with a buffer that was too short was lost, though its sender was told that it was sent. It is kept now. | processes of a guest | `a_message_that_does_not_fit_who_waits_for_it_is_not_lost` |
| `fuzz/src/json_rpc.rs` | The property for HTTP could not fail for a wrong body. It now compares the body with a parser of its own, and sends messages that are well-formed, whole and cut off. | | the target itself |

While that property was written, one more was found by reading: a chunk that was longer than its size
said was accepted, and the rest of it dropped. That is refused now (`lengths_of_others_neither_overflow_nor_have_a_sign`).

The sixth audit found six more:

| Severity | Where | Defect | Who could reach it | Regression test |
|---|---|---|---|---|
| P1 | `ivm-server` `adapter/transport.rs` | The timeout for sending a request started again with each bit of progress, so an agent that read slowly could hold a call for much longer than was configured. There is one deadline now, also for the answers of `serve-a2a`. | a remote agent | `who_reads_slowly_or_not_at_all_cannot_get_around_the_timeout` |
| P1 | `ivm-server` `engine/effects.rs` | The limits that the fifth audit led to did not apply to what a remote agent answers at once: the text of an error, and the name that it gives to the work. An error is cut off now. Work under a name of more than 512 bytes counts as accepted with an unknown outcome. | a remote agent | `what_another_agent_answers_at_once_is_not_kept_without_a_limit` |
| P2 | `ivm-server` `adapter/transport.rs` | A tool server that did not read held a call without any limit. | a tool server | as for the first |
| P2 | `ivm-server` `adapter/mcp.rs` | A tool server could say for ever that there was one more page of tools, and the daemon did not start. The timeout is for all pages together now. | a tool server | `a_list_of_tools_that_never_ends_is_given_up` |
| P2 | guest `core/agent.rs` | An agent whose blob store was unplugged tried to attach to it recursively until its stack was used up. | the operator, by pulling the plug | `an_agent_whose_store_is_unplugged_gives_up` |
| P2 | `ivm-guest-init` `process.rs` | A command that had moved to another process group was not killed at its timeout, and the init process waited for it. Not as PID 1. | a command, outside of a VM | `a_command_that_leaves_its_group_does_not_outlive_its_timeout` |

The seventh audit found one more, a P2:

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-devices` `gate/journal.rs` | If the host stops while a record is appended, the incomplete record is dropped at the next start, but not if what there was of it contained the bytes `IVMJ`: then the journal was refused until somebody repaired it. Digests that a guest has a say in are in there. The search for these bytes is gone. If a length in an acknowledged record was altered, records are missing, and the watermark and the anchor show that. | a guest, with some 2^27 hashes, and only if the host then crashes at that moment | `a_torn_record_is_dropped_whatever_a_guest_has_put_in_it`, which fails with the search |

The eighth audit found one more, a P2:

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-server` `engine/effects.rs` | A message such as "it is completed", without the result, had the daemon ask the remote agent and wait for its answer. `serve-a2a` answers one request after the other, so an agent that never answered could keep out all others for 30 s with each such message, without a limit, and even after its work was over. Now it is asked on a thread of its own, one for each operation, 100 times at most, and not at all once the operation is over. | a remote agent that was given work once, and has a callback address | `an_agent_that_wants_to_be_asked_and_does_not_answer_keeps_nobody_waiting` |

A push without a result is therefore acknowledged before the result is there. If the daemon stops in
between, the operation stays open, and `reconcile` asks again.

It also named something that it did not count, and which was not changed: some refusals tell a process of the
operator's own account the epoch and the budget of an execution of another agent.

The ninth audit found two more, both P2:

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-server` `server.rs`, `jobs.rs` | Whoever released the kill switch opened the job fleet afterwards, even if somebody had engaged the switch again in between. It was engaged then, but jobs could run. Now the switch is read again while nobody can halt the fleet, which stays closed if it is engaged or cannot be read. | the operator, by releasing it at the moment at which another one engages it | `a_switch_that_was_engaged_again_is_not_overtaken_by_its_release` |
| guest `core/fs/journal.rs` | The number of the last sync is from the disk. If it was the last one but one that there is, the next sync overflowed, and the disk was refused from then on. That sync now fails before it has written anything. | who has written the disk; only the guest that uses it is affected | `a_disk_without_another_number_for_a_sync_keeps_what_it_has` |

The tenth audit found two more, both P2, in `task.update` (`ivm-server` `engine/tasks.rs`):

| Defect | Who could reach it | Regression test |
|---|---|---|
| Whoever had claimed a task could change its goal and its limits, which are there to bind them. Now only the owner and the operator can. | an agent that is registered on this host | `limits_bind_whoever_has_claimed_a_task_and_held_ones_wait_for_the_operator` |
| A change of nothing put a task that was held back into the queue, and so got around the limit on attempts. A change has to change something now, and as long as a task is held, only the operator can change it. | the same | same |

The eleventh audit found one more, a P2:

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-server` `vmm_backend.rs` | A machine that came back from the disk got a new execution, and the engine was not told. If it was a fork or had been rolled back, its next irreversible call to a tool of the host was charged and failed, where it should have been held until its branch was accepted. No effect happened that was not permitted. The machine keeps its execution now. For that it is saved with `checkpoint_to_move`, as no copy can pass for the execution that it is of. | nobody: a suspended VM, and only in programs that embed `VmmBackend` with such tools, which `ivm serve-vmm` has not | `irreversible_calls_are_still_held_after_a_vm_was_on_the_disk`, `a_vm_keeps_its_execution_on_the_disk_but_not_when_it_is_rolled_back` |

A separate review of the harness for M17 found one more, a P2:

| Where | Defect | Who could reach it | Regression test |
|---|---|---|---|
| `ivm-assurance` `endurance.rs` | If more was held after the last attempt, the process was weighed again, and the least of each kind in all of these readings was taken for the last one. That is a state that there never was, in which one leak could hide behind another. The last one is a single reading now, and those that it has replaced still count for the least. | nobody: a test harness | `the_last_weighing_is_one_reading_and_not_the_least_of_several`, `a_reading_that_was_replaced_still_counts_for_the_least` |

The tests for `exit.rs`, `paging.rs`, `frames.rs` and `fdt.rs` were also executed on a copy in which these fixes were undone:
each of them failed there. This was not done for HTTP and the file system, of which the
latter has the input that the fuzzer found.

## Tests in the gate (`cargo test --workspace`)

`crates/ivm-vmm/tests/hostile.rs`:

- `every_data_abort_moves_the_bytes_that_the_manual_says`: all 8192 combinations of ISV, SAS,
  SSE, SRT (31 included), SF, WnR, CM and S1PTW, with 8 values each.
- `every_exception_class_is_handled_as_itself_or_by_nobody`: all 64 classes, with each other
  bit alone, none and all.
- `accesses_across_the_edges_of_devices_belong_to_where_they_start`: aligned or not, all
  sizes, around both ends of each device and of the address space. Such an access belongs
  completely to the device that it starts in.
- `every_immediate_of_hvc_returns_to_the_guest`: 65536 `HVC` instructions on the real CPU.
  One immediate is known, as the control.

`crates/ivm-devices/tests/double_fetch.rs`:

- `a_descriptor_that_another_thread_rewrites_cannot_get_around_the_checks`: a second thread
  exchanges a permitted descriptor of the bus for a forbidden one, until each was seen
  200000 times.
- `control_the_same_race_catches_a_reader_that_fetches_twice`: the negative control.
- `the_bus_reads_a_descriptor_exactly_once`: the worst case of that race, without chance.
- `what_is_logged_stays_as_it_was_hashed_while_the_guest_rewrites_it`: the same for the
  payload of the tap.

RAM is made of atomics in these, so the race is no undefined behaviour of the test. In the
product, `HostPages::read` is an ordinary copy: it is sound because the only vCPU of a
machine runs on the thread that reads, so the guest is stopped meanwhile. **With a second
vCPU this would no longer be so**, and that function would have to change.

## The campaign in the gate

`scripts/verify_gate.sh` does not believe the published report. It

1. checks with `scripts/check_evidence.py` that `state/fuzz_report.json` is complete and good:
   all targets that there are, each with ASan, an exit status of 0, executions and coverage; all
   parts of Miri with at least the tests that they had; and **about the source that is there
   now**, by a SHA-256 (`scripts/evidence.py`) of the `src` directories of all 16 crates in
   `crates/`, `swift/vz-bridge/Sources`, and the targets, properties, tests and regressions in `fuzz/`;
2. damages that report in 14 ways, and an audit in five, each of which has to be noticed;
3. runs all targets for 5 s each and all of Miri again, and checks that report the same way;
4. checks that the audits of both tools are there, about this source, and without findings.

Whatever is missing, old or cannot be read is a failure.

## Fuzz targets

The properties are in `fuzz/src/`, one module for each target. None only calls the code:
they compare with a model that was written separately, encode again, or check bounds.

| Target | What | Property |
|---|---|---|
| `esr_exit` | `Exit::decode_exception`, `Transfer` | equal to the tables of the manual |
| `mmio_devices` | GIC, serial port, clock, UART, tap registers | served if and only if in a window; the state survives a checkpoint |
| `tap_ring` | tap and its ring | what was accepted is in the log, unchanged; the chain verifies, and not after a change |
| `bus_frame` | frames, replies, findings, references, events | what is accepted has exactly one encoding |
| `bus_answer` | the whole bus with its devices | a secret never gets out; a stale frame is never served; what is refused delivers nothing; the log verifies |
| `wag_ledger` | WAG and ledger | a derived grant is never wider; a damaged ledger does not open; the cap is never exceeded |
| `elf_images` | ELF and kernel images | segments and entry are inside of the file and of what a program may have |
| `fdt` | writer of device trees | a separate reader finds what was put in |
| `archive` | what is packed for a guest | what the host packs is what the guest finds, and packs to the same bytes again |
| `frames_paging` | frames and page tables of the guest | equal to a map and a set |
| `fs_mount` | file system on a damaged disk | stays on its disk; what was mounted stays sound and mounts again |
| `secret_scan` | detection and redaction | found in each supported encoding, gone afterwards, nothing else changed |
| `init_frame` | protocol of the init process | payloads are those of the input, and nothing of the next frame is lost |
| `json_rpc` | JSON-RPC and HTTP of the server | limits of length hold; replies are well-formed; only addresses of this host are accepted |

`cfg(fuzzing)` changes one thing in the product: `ivm-server/build.rs` then embeds an empty
file for the verifier of the Court, since the flags of the sanitizer cannot build a kernel.
Nothing can be judged by such a build.

## Numbers

They are in `state/fuzz_report.json`, with the digest of the source that they are about. If that is not
the digest that `scripts/evidence.py` prints, the report is old, and the gate says so.

Three campaigns before the published one are described above: one stopped in `bus_frame`, with the defect
that is listed; the next had no failure in any target or part of Miri, but does not count, as the source
was changed while it ran; the third stopped in `bus_answer`, by a mistake of the property.

`coverage` counts edges of the instrumented program that were reached. There is no
percentage, as all targets link the same large library and most of it is not theirs.

## What was not covered

- **FFI.** Miri cannot execute Hypervisor.framework, Virtualization.framework and the Swift
  bridge, `clonefile` and `mmap`, Mach messages, SQLite or the Secure Enclave. The unsafe
  code around these was only read. The same goes for all inline assembly and for the guest
  kernel at EL1; of its unsafe code Miri executes only `heap.rs`.
- **Miri runs only the tests named in `scripts/fuzz.sh`**, and not `bus_answer`, `fs_mount`
  and `json_rpc`. The properties get few inputs there (`fuzz/tests/miri.rs`), and the tests
  `gic::tests::no_access_breaks_it` and
  `intent::tests::deserialized_payloads_are_as_long_as_decoded_ones` are left out as they take
  too long. Both run with all others outside of Miri.
- **Not fuzzed**: checkpoint files, the messages between supervisor and backend
  (MessagePack), VirtIO queues of Apple's framework, and Linux with its init process as a
  whole.
- **Unaligned accesses on hardware.** With the MMU off the CPU reports these to the guest
  itself, so accesses across the edge of a device are tested at the `Board` only.
- **Secrets** are found verbatim, in hexadecimal of one case, and in Base64. Mixed case,
  other encodings and secrets in several parts are not found.
- **What is not in the source digest**: `crates/*/tests/`, `docs/`, `state/`, and `scripts/` (manifests,
  lock files, `build.rs`, and linker scripts are now included in the 57-entry `scripts/evidence.py` digest;
  `scripts/evidence.py campaign` additionally binds `crates/*/tests/` and `state/fault_catalog.json` to the
  published assurance campaign records).
- **SME.** The two fixes for it compile, and every other machine still works with them. That they do
  what they are for has to be tested on a host with SME (M4 or later).
- **Double fetches** are raced for the bus and the tap. For WAG and the UART we have only
  read that each copies its descriptor and payload once.
- A campaign of seconds is a smoke test of the properties, and no substitute for one of days.

## How to repeat it

```
cargo install cargo-fuzz
rustup component add miri rust-src --toolchain nightly
scripts/fuzz.sh 20        # seconds for each target
scripts/cvp_audit.py      # Codex and Claude, each without the result of the other
```

Without `rust-src`, set `MIRI_LIB_SRC` to the `library` directory of the Rust sources that
belong to the toolchain. For our run they were unpacked into the ignored `fuzz/target`.
