// SPDX-License-Identifier: Apache-2.0
//! Edits of single files in the workspace of a VM, by the host.
//!
//! They take the same rights as a command, are charged before the first byte changes, and go
//! on record with the whole workspace like what a command has done. The answer to an edit says
//! at once whether the file can still be parsed, and by default one that cannot is put back.
//! Whatever else goes wrong after the file was written puts it back as well.

mod files;
mod syntax;
mod text;

use std::collections::BTreeMap;
use std::sync::{Arc, MutexGuard, PoisonError};

use ivm_proto::{
    ActionableRefusal, BackendError, ExecRequest, ExecutionId, RefusalCode, Reversibility,
    Sha256Digest, VmId, WagError,
};

use super::tasks::check_deadline;
use super::vms::{PUT_BACK, VmError};
use super::{Caller, Change, Engine, Refusable, invalid, not_found};
use crate::cas::{Batch, FlightRecord};
use crate::rpc::{PatchLinesParams, PatchLinesReceipt, WriteChunkParams, WriteChunkReceipt};
use crate::state::now_unix;
use files::{Original, Slot};
use syntax::{Checker, Syntax};

type Result<T> = std::result::Result<T, VmError>;

const MAX_CONTEXT: usize = 32;
/// Around the changes that a written file has made.
const CHUNK_CONTEXT: usize = 4;
const MAX_CHUNKS: u32 = 256;
/// Files that one VM can have in the making. Each one can take up [`text::MAX_BYTES`].
const MAX_OPEN: usize = 4;
const MAX_DIAGNOSTICS: usize = 16 << 10;
const CHECK_TIMEOUT_MS: u64 = 20_000;

/// The files that a VM has in the making.
pub(super) struct Assemblies {
    /// Nothing is carried over to another one.
    execution: ExecutionId,
    files: BTreeMap<String, Assembly>,
}

/// The first chunks of a file.
#[derive(Default)]
struct Assembly {
    total: u32,
    next: u32,
    text: String,
}

/// Who wants to edit what, and how.
struct Edit<'a> {
    event: &'static str,
    caller: &'a Caller,
    vm: &'a VmId,
    grant_jti: &'a str,
    tool: &'a str,
    cost_micro_usd: u64,
    syntax_check: bool,
    rollback_on_syntax_error: bool,
}

/// An edit that the control plane permits.
struct Admitted {
    execution: ExecutionId,
    lineage: Vec<String>,
    /// Of the task.
    deadline: Option<u64>,
}

/// What has become of an edit that was carried out.
struct Outcome {
    /// Otherwise the file was put back because of a syntax error.
    applied: bool,
    syntax: Syntax,
}

impl Engine {
    /// Change a part of a file.
    pub fn patch_lines(&self, caller: &Caller, p: &PatchLinesParams) -> Result<PatchLinesReceipt> {
        files::components(&p.path)?;
        if p.hunks.is_empty() == p.line_range.is_none() {
            return Err(invalid("give either `hunks` or `line_range`").into());
        }
        let edit = Edit {
            event: "vm.patch_lines",
            caller,
            vm: &p.vm,
            grant_jti: &p.grant_jti,
            tool: &p.tool,
            cost_micro_usd: p.cost_micro_usd,
            syntax_check: p.syntax_check,
            rollback_on_syntax_error: p.rollback_on_syntax_error,
        };
        self.with_vm(&p.vm, || {
            let admitted = self.admit_edit(&edit)?;
            let slot = self.slot(&p.vm, &p.path)?;
            let before = slot
                .read()?
                .ok_or_else(|| not_found(format!("there is no file {}", p.path)))?;
            let refuse = |why: String| invalid(format!("{}: {why}", p.path));
            let old = std::str::from_utf8(&before.bytes)
                .map_err(|_| refuse("it is not UTF-8 text".into()))?;
            let new = match &p.line_range {
                Some(range) => text::replace_lines(old, range),
                None => text::apply_hunks(old, &p.hunks),
            }
            .map_err(refuse)?;
            if new == old {
                return Err(refuse("the edit changes nothing".into()).into());
            }
            self.charge_edit(&edit, &admitted)?;
            let done = self.carry_out(&edit, &admitted, &slot, Some(&before), &new)?;

            let (old_lines, new_lines) = (text::lines(old), text::lines(&new));
            let (old_sites, new_sites) = text::changes(&old_lines, &new_lines);
            // Whoever goes on from here needs the file as it is.
            let (now, lines, sites) = match done.applied {
                true => (new.as_str(), &new_lines, &new_sites),
                false => (old, &old_lines, &old_sites),
            };
            Ok(PatchLinesReceipt {
                vm: p.vm.clone(),
                path: p.path.clone(),
                applied: done.applied,
                rolled_back: !done.applied,
                before_sha256: Sha256Digest::of(&before.bytes),
                after_sha256: Sha256Digest::of(now.as_bytes()),
                lines_before: old_lines.len(),
                lines_after: lines.len(),
                syntax_checked: done.syntax.checked,
                syntax_ok: done.syntax.ok,
                syntax_diagnostics: done.syntax.diagnostics,
                numbered_excerpt: text::excerpt(lines, sites, p.context_lines.min(MAX_CONTEXT)),
            })
        })
    }

    /// Take a part of a file, and write the file once it is complete.
    pub fn write_chunk(&self, caller: &Caller, p: &WriteChunkParams) -> Result<WriteChunkReceipt> {
        files::components(&p.path)?;
        if !(1..=MAX_CHUNKS).contains(&p.total_chunks) || p.chunk_index >= p.total_chunks {
            let why = format!(
                "chunk {} of {} is not one of 1 to {MAX_CHUNKS}, counted from 0",
                p.chunk_index, p.total_chunks
            );
            return Err(invalid(why).into());
        }
        let edit = Edit {
            event: "vm.write_chunk",
            caller,
            vm: &p.vm,
            grant_jti: &p.grant_jti,
            tool: &p.tool,
            cost_micro_usd: p.cost_micro_usd,
            syntax_check: p.syntax_check,
            rollback_on_syntax_error: p.rollback_on_syntax_error,
        };
        self.with_vm(&p.vm, || {
            let admitted = self.admit_edit(&edit)?;
            let slot = self.slot(&p.vm, &p.path)?;
            slot.check()?;
            let mut receipt = WriteChunkReceipt {
                vm: p.vm.clone(),
                path: p.path.clone(),
                finalized: false,
                applied: false,
                rolled_back: false,
                next_chunk_index: Some(p.chunk_index + 1),
                received_bytes: 0,
                before_sha256: None,
                after_sha256: None,
                lines_after: 0,
                syntax_checked: false,
                syntax_ok: None,
                syntax_diagnostics: String::new(),
                numbered_excerpt: String::new(),
            };
            let new = match self.assemble(&admitted.execution, p)? {
                Assembled::Partly(received) => {
                    receipt.received_bytes = received;
                    return Ok(receipt);
                }
                Assembled::Complete(new) => new,
            };
            let before = slot.read()?;
            self.charge_edit(&edit, &admitted)?;
            // Until here, the last chunk can be sent again.
            self.forget_file(&p.vm, &p.path);
            let done = self.carry_out(&edit, &admitted, &slot, before.as_ref(), &new)?;

            let old = before.as_ref().map(|b| String::from_utf8_lossy(&b.bytes));
            let old_lines = old.as_deref().map(text::lines).unwrap_or_default();
            let new_lines = text::lines(&new);
            // The sender has the whole file. This shows whether it has arrived as intended.
            let sites: Vec<_> = match done.syntax.line {
                Some(line) if done.syntax.ok == Some(false) => {
                    // An error at the end can be reported for the line after it.
                    let at = line.min(new_lines.len()).saturating_sub(1);
                    std::iter::once(at..at + 1).collect()
                }
                _ => {
                    let (_, sites) = text::changes(&old_lines, &new_lines);
                    let first = sites.first().map(|s| s.start..s.start);
                    let last = sites.last().map(|s| s.end..s.end);
                    first.into_iter().chain(last).collect()
                }
            };
            let before_sha256 = before.as_ref().map(|b| Sha256Digest::of(&b.bytes));
            Ok(WriteChunkReceipt {
                finalized: true,
                applied: done.applied,
                rolled_back: !done.applied,
                next_chunk_index: None,
                received_bytes: new.len(),
                before_sha256,
                after_sha256: match done.applied {
                    true => Some(Sha256Digest::of(new.as_bytes())),
                    false => before_sha256,
                },
                lines_after: match done.applied {
                    true => new_lines.len(),
                    false => old_lines.len(),
                },
                syntax_checked: done.syntax.checked,
                syntax_ok: done.syntax.ok,
                syntax_diagnostics: done.syntax.diagnostics,
                numbered_excerpt: text::excerpt(&new_lines, &sites, CHUNK_CONTEXT),
                ..receipt
            })
        })
    }

    fn slot(&self, vm: &VmId, path: &str) -> Result<Slot> {
        Ok(Slot::new(self.backend.workspace_root(vm)?, path)?)
    }

    // What may be done, and at whose expense.

    /// Check whether an edit is permitted, without charging for it.
    fn admit_edit(&self, edit: &Edit<'_>) -> Result<Admitted> {
        self.live_vm(edit.caller, edit.vm)?;
        // It may have been put back without that being recorded.
        self.follow_vm(edit.vm, PUT_BACK)?;
        let Some(execution) = self.live_vm(edit.caller, edit.vm)?.execution else {
            return Err(BackendError::VmNotFound(edit.vm.clone()).into());
        };
        let lineage = self.lineage(edit.grant_jti).map_err(BackendError::from)?;
        let mut admitted = Admitted {
            execution,
            lineage,
            deadline: None,
        };
        admitted.deadline = self.change(|c| self.check_edit(c, edit, &admitted))?;
        // Only now, as what is left of a grant is not for others to know.
        let status = self
            .ledger
            .status(edit.grant_jti)
            .map_err(BackendError::from)?;
        let (requested, available) = (edit.cost_micro_usd, status.available_micro_usd());
        status
            .check_usable(now_unix())
            .and_then(|()| {
                status
                    .grant
                    .check_permits(edit.tool, Reversibility::Reversible)
            })
            .and(match requested > available {
                true => Err(WagError::BudgetExceeded {
                    requested,
                    available,
                }),
                false => Ok(()),
            })
            .map_err(BackendError::from)?;
        Ok(admitted)
    }

    /// Returns the deadline of the task.
    fn check_edit(
        &self,
        c: &mut Change<'_, '_>,
        edit: &Edit<'_>,
        admitted: &Admitted,
    ) -> Refusable<Option<u64>> {
        c.check_running()?;
        // Or it would permit once more what was paid with it already.
        self.check_anchor(c)?;
        let (_, task) = c.check_acting_for(edit.caller, &admitted.execution)?;
        check_deadline(&task, c.now)?;
        self.check_grant_of(c, edit.caller, &task, &admitted.lineage)?;
        Ok(task.constraints.deadline_unix)
    }

    /// Charge for an edit that is about to be carried out. Everything is asked again, together
    /// with the charge: no stop, handoff or cancellation can come in between.
    fn charge_edit(&self, edit: &Edit<'_>, admitted: &Admitted) -> Result<()> {
        // This can fail, so it comes before the charge.
        self.backend.edit_workspace(edit.vm)?;
        self.change(|c| {
            self.check_edit(c, edit, admitted)?;
            self.ledger.authorize(
                edit.grant_jti,
                edit.tool,
                Reversibility::Reversible,
                edit.cost_micro_usd,
                now_unix(),
            )?;
            c.add_cost(&admitted.execution, edit.cost_micro_usd)?;
            self.note_ledger(c)
        })?;
        Ok(())
    }

    // Doing it.

    /// Write the file, check it, and record what has become of it.
    fn carry_out(
        &self,
        edit: &Edit<'_>,
        admitted: &Admitted,
        slot: &Slot,
        before: Option<&Original>,
        new: &str,
    ) -> Result<Outcome> {
        let undo = slot.write(before, new.as_bytes()).map_err(|error| {
            self.record_failed_edit(edit, admitted, error.into(), Batch::default())
        })?;
        let checked = match edit.syntax_check {
            true => self.check_syntax(edit, admitted, slot.path(), new),
            false => Ok(Syntax::default()),
        };
        let mut evidence = Batch::default();
        let result = checked.map(|syntax| {
            let is_wrong = syntax.ok == Some(false);
            let applied = !(is_wrong && edit.rollback_on_syntax_error);
            if is_wrong {
                let why = syntax.diagnostics.as_bytes();
                self.cas.capture(&mut evidence, "syntax_diagnostics", why);
            }
            if !applied {
                self.cas.capture(&mut evidence, "rejected", new.as_bytes());
            }
            Outcome { applied, syntax }
        });
        // Record a rejection only after the file and all new parents are restored.
        let (result, pending) = if result.as_ref().is_ok_and(|done| done.applied) {
            (result, Some(undo))
        } else {
            let restored = slot.restore(new.as_bytes(), undo).map_err(VmError::from);
            (restored.and(result), None)
        };
        let outcome = match result {
            Ok(done) => done,
            Err(error) => {
                let error = self.record_failed_edit(edit, admitted, error, evidence);
                // The backend may have put the machine back during the check.
                if let Err(follow) = self.follow_vm(edit.vm, PUT_BACK) {
                    return Err(ActionableRefusal::unmeasurable(format!(
                        "{error}. VM reconciliation also failed ({follow})"
                    ))
                    .into());
                }
                return Err(error);
            }
        };
        let state = if outcome.applied {
            "applied"
        } else {
            "rejected_syntax"
        };
        let (is_durable, recorded) = self.record_edit(edit, admitted, state, None, evidence);
        if let Some(undo) = pending {
            if is_durable {
                undo.finish()?;
            } else if let Err(error) = slot.restore(new.as_bytes(), undo) {
                return Err(self.record_failed_edit(
                    edit,
                    admitted,
                    error.into(),
                    Batch::default(),
                ));
            }
        }
        recorded?;
        Ok(outcome)
    }

    fn record_failed_edit(
        &self,
        edit: &Edit<'_>,
        admitted: &Admitted,
        error: VmError,
        evidence: Batch,
    ) -> VmError {
        // The flight index excludes an execution with uncertain workspace state
        // from acceptance, even when the remaining files can still be captured.
        let state = match &error {
            VmError::Refused(e) if e.refusal_code == RefusalCode::Unmeasurable => "unmeasurable",
            _ => "failed",
        };
        let (_, recorded) =
            self.record_edit(edit, admitted, state, Some(error.to_string()), evidence);
        match recorded {
            Ok(()) => error,
            Err(record) => ActionableRefusal::unmeasurable(format!(
                "{error}. Recording the failed edit also failed ({record})"
            ))
            .into(),
        }
    }

    /// Ask whether the file, which is `text` now, can be parsed. Fails if whoever has to tell
    /// was not permitted to look, or did not come to an end.
    fn check_syntax(
        &self,
        edit: &Edit<'_>,
        admitted: &Admitted,
        path: &str,
        text: &str,
    ) -> Result<Syntax> {
        let mut syntax = match syntax::checker(path, text) {
            None => return Ok(Syntax::default()),
            Some(Checker::Done(syntax)) => syntax,
            Some(Checker::Guest(check)) => {
                let request = ExecRequest {
                    vm: edit.vm.clone(),
                    grant_jti: edit.grant_jti.into(),
                    tool: edit.tool.into(),
                    reversibility: Reversibility::Reversible,
                    argv: check.argv.clone(),
                    env: [("PATH".into(), syntax::PATH.into())].into(),
                    timeout_ms: CHECK_TIMEOUT_MS,
                    // The edit is paid for.
                    cost_micro_usd: 0,
                };
                let watcher = Arc::new(self.watcher(edit.vm));
                let (result, refused) = self.run_command(
                    edit.caller,
                    &admitted.execution,
                    admitted.lineage.clone(),
                    admitted.deadline,
                    &request,
                    &watcher,
                );
                if let Some(refusal) = refused {
                    return Err(refusal.into());
                }
                let receipt = result?;
                let Some(exit_code) = receipt.exit_code else {
                    let why = format!("the syntax check of {path} did not come to an end");
                    return Err(ActionableRefusal::unmeasurable(why).into());
                };
                let output = [receipt.stderr, receipt.stdout].concat();
                check.judge(exit_code, &String::from_utf8_lossy(&output))
            }
        };
        syntax.diagnostics = text::clip(&self.cas.text(&syntax.diagnostics), MAX_DIAGNOSTICS);
        Ok(syntax)
    }

    /// Record an edit, and what the workspace contains now. Also returns whether there is a
    /// record, as an error can come after it was written.
    fn record_edit(
        &self,
        edit: &Edit<'_>,
        admitted: &Admitted,
        state: &str,
        why: Option<String>,
        evidence: Batch,
    ) -> (bool, Refusable<()>) {
        let tree = self.prepare_tree(edit.vm).map(|mut tree| {
            tree.batch.refs.extend(evidence.refs);
            tree.batch.bodies.extend(evidence.bodies);
            tree
        });
        let mut is_durable = false;
        let recorded = self.change_with_recovery(
            |c| {
                let execution = c.execution(&admitted.execution)?;
                let task = c.task(&execution.identity.task)?;
                let mut record = FlightRecord::new(&task, edit.event, state).branch(&execution);
                record.reason = why.map(|why| self.cas.text(&why));
                match tree.and_then(|tree| self.stage_tree(c, record.clone(), tree)) {
                    Ok(complete) => complete.append(c),
                    Err(e) => {
                        // As for a command: a gap that is on record, and that keeps the
                        // result of this execution from being accepted.
                        record.state = "unmeasurable".into();
                        record.reason = Some(self.cas.text(&e.to_string()));
                        record.append(c)
                    }
                }
            },
            |()| is_durable = true,
        );
        (is_durable || recorded.is_ok(), recorded)
    }

    // Files in the making.

    fn assemblies(&self) -> MutexGuard<'_, BTreeMap<VmId, Assemblies>> {
        self.chunks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drop all files that a VM has in the making.
    pub(super) fn forget_chunks(&self, vm: &VmId) {
        self.assemblies().remove(vm);
    }

    fn forget_file(&self, vm: &VmId, path: &str) {
        let mut all = self.assemblies();
        if let Some(open) = all.get_mut(vm) {
            open.files.remove(path);
            if open.files.is_empty() {
                all.remove(vm);
            }
        }
    }

    /// Add a chunk to those before it. One that does not follow them drops the file. The last
    /// one is not kept, so that it can be sent again if the file cannot be written yet.
    fn assemble(&self, execution: &ExecutionId, p: &WriteChunkParams) -> Refusable<Assembled> {
        let mut all = self.assemblies();
        let open = all.entry(p.vm.clone()).or_insert_with(|| Assemblies {
            execution: execution.clone(),
            files: BTreeMap::new(),
        });
        if open.execution != *execution {
            open.execution = execution.clone();
            open.files.clear();
        }
        let known = open.files.remove(&p.path).filter(|_| p.chunk_index != 0);
        let mut file = known.unwrap_or_else(|| Assembly {
            total: p.total_chunks,
            ..Assembly::default()
        });
        if (file.next, file.total) != (p.chunk_index, p.total_chunks) {
            return Err(invalid(format!(
                "expected chunk {} of {}, not {} of {}. Start again with chunk 0",
                file.next, file.total, p.chunk_index, p.total_chunks
            )));
        }
        let received = file.text.len() + p.content.len();
        if received > text::MAX_BYTES {
            let why = format!("{} would exceed {} bytes", p.path, text::MAX_BYTES);
            return Err(invalid(why));
        }
        if p.chunk_index + 1 == p.total_chunks {
            let complete = [file.text.as_str(), &p.content].concat();
            if p.chunk_index != 0 {
                open.files.insert(p.path.clone(), file);
            }
            return Ok(Assembled::Complete(complete));
        }
        if open.files.len() >= MAX_OPEN {
            let why = format!("VM {} has {MAX_OPEN} other files in the making", p.vm);
            return Err(ActionableRefusal::new(RefusalCode::ResourceLimit, why));
        }
        file.text.push_str(&p.content);
        file.next += 1;
        open.files.insert(p.path.clone(), file);
        Ok(Assembled::Partly(received))
    }
}

enum Assembled {
    /// So many bytes are there.
    Partly(usize),
    Complete(String),
}
