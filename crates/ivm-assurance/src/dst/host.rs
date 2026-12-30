// SPDX-License-Identifier: Apache-2.0
//! The reference state keeps only what changes the outcome. The host under
//! test owns the actual snapshots, grants, failure records and CAS roots.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use ivm_proto::{
    AgentId, EffectClass, Epoch, ExecRequest, ForkRequest, IntentFrame, IntentOp, IntentOutcome,
    LedgerHead, Receipt, RefusalCode, Reversibility, Sealed, Sha256Digest, SnapshotId, Verdict,
    VmId, VmSpec, WagError, WagGrant, WagLedger, intent::ArtifactPayload,
};
use ivm_server::{
    VmmBackend,
    capability::CommandVerifier,
    engine::{
        Caller, Config, CourtPolicy, CourtRunner, Engine, Layout,
        model::{Execution, TaskState, stream},
    },
    spine::verify_history,
};

use super::{DstMode, Host, Op, Outcome, RECOVERY_BOUND, Report};

const CAP: u64 = 255;
const ROOT: &str = "root";
const RESULT: &[u8] = b"ready";
type Check<T = ()> = Result<T, &'static str>;

fn require(condition: bool, invariant: &'static str) -> Check {
    condition.then_some(()).ok_or(invariant)
}

fn descriptors() -> Check<usize> {
    entries(Path::new("/dev/fd"))
}

fn entries(path: &Path) -> Check<usize> {
    fs::read_dir(path)
        .map_err(|_| "directory census")?
        .try_fold(0, |n, entry| entry.map(|_| n + 1))
        .map_err(|_| "directory census")
}

pub(super) fn run(
    host: &Host<'_>,
    mode: DstMode,
    ops: &[Op],
    inject: &impl Fn(Op, &Path),
) -> Check<Report> {
    let dir = tempfile::tempdir().map_err(|_| "temporary directory")?;
    let path = dir.path().to_owned();
    let initial = descriptors()?;
    let mut world = World::new(host, &path)?;
    // Warm the overlapping SQLite writer connections. SQLite keeps a
    // descriptor until all POSIX locks on the database have been released.
    world.reload()?;
    let held = descriptors()?;
    let baseline = entries(&path.join("worker"))?;
    for (i, &op) in ops.iter().enumerate() {
        world.apply(op, i)?;
        inject(op, &world.workspace);
        world.check()?;
        world.stale_commit()?;
        require(
            entries(&path.join("worker"))? == baseline,
            "worker directories",
        )?;
        require(
            entries(&path.join("worker/vms"))? == 1,
            "fork workspace cleanup",
        )?;
        require(
            entries(&world.engine.layout().cas())? == 1,
            "staging cleanup",
        )?;
        require(descriptors()? == held, "descriptor leak")?;
    }
    let (outcome, recovery_steps) = match mode {
        DstMode::Safety => (Outcome::Safe, 0),
        DstMode::Liveness => world.recover()?,
    };
    world.check()?;
    let report = Report {
        outcome,
        recovery_steps,
        spent_micro_usd: world.spent,
        failures: world.failures,
        stale_commits_rejected: world.rejected,
        workspace: world.digest()?,
    };
    drop(world);
    require(descriptors()? == initial, "descriptors after host shutdown")?;
    dir.close().map_err(|_| "temporary directory cleanup")?;
    require(
        !path.try_exists().map_err(|_| "cleanup census")?,
        "temporary directory leak",
    )?;
    Ok(report)
}

struct World {
    engine: Arc<Engine>,
    caller: Caller,
    vm: VmId,
    workspace: PathBuf,
    expected: BTreeMap<String, String>,
    saved: (SnapshotId, BTreeMap<String, String>),
    anchor: LedgerHead,
    spent: u64,
    failures: usize,
    rejected: usize,
}

impl World {
    fn new(host: &Host<'_>, root: &Path) -> Check<Self> {
        let ledger = WagLedger::create(root.join("wag")).map_err(|_| "create ledger")?;
        let grant = WagGrant {
            jti: ROOT.into(),
            parent_jti: None,
            tool_scopes: ["kernel".into()].into(),
            reversibility: Reversibility::Reversible,
            exp_unix: u64::MAX,
            cost_cap_micro_usd: CAP,
        };
        ledger.issue_root(grant, 0).map_err(|_| "issue grant")?;
        let anchor = ledger.head().map_err(|_| "read grant")?;
        let backend = VmmBackend::new(root.join("worker"), ledger.clone(), host.kernel, vec![])
            .map_err(|_| "start hardware worker")?;
        let config = Config {
            court: Some(CourtRunner {
                executable: host.court.into(),
                policy: CourtPolicy {
                    offset: 0,
                    required: RESULT.to_vec(),
                    historical_failure: b"wrong".to_vec(),
                    artifact_path: Some("result".into()),
                    workspace_pins: BTreeMap::new(),
                    require_nonempty_workspace_diff: true,
                    min_executed_tests: 0,
                },
            }),
            verifier: Some(Arc::new(CommandVerifier {
                argv: ["/usr/bin/grep", "-qx", "ready"].map(String::from).into(),
                timeout: Duration::from_secs(5),
            })),
            ..Config::default()
        };
        let engine = Engine::open(
            Layout::beside(ledger.path()),
            Arc::new(backend),
            ledger,
            config,
        )
        .map_err(|_| "open host")?;
        let caller = Caller {
            agent: AgentId::new("dst").map_err(|_| "agent id")?,
            operator: true,
        };
        let vm = VmId::new("parent").map_err(|_| "vm id")?;
        let spec = VmSpec {
            id: vm.clone(),
            grant_jti: ROOT.into(),
            vcpus: 1,
            memory_bytes: 1 << 20,
            source: None,
            dependency_source: None,
            strip_git_future_history: false,
        };
        let made = engine
            .create_vm(&caller, &spec, None)
            .map_err(|_| "create worker")?;
        let workspace = engine
            .backend()
            .workspace_root(&vm)
            .map_err(|_| "worker workspace")?;
        Ok(Self {
            engine,
            caller,
            vm,
            workspace,
            expected: BTreeMap::new(),
            saved: (made.snapshot, BTreeMap::new()),
            anchor,
            spent: 0,
            failures: 0,
            rejected: 0,
        })
    }

    fn command(&self, args: &[&str], code: i32) -> Check {
        let request = ExecRequest {
            vm: self.vm.clone(),
            grant_jti: ROOT.into(),
            tool: "kernel".into(),
            reversibility: Reversibility::Reversible,
            argv: args.iter().map(|s| s.to_string()).collect(),
            env: BTreeMap::new(),
            timeout_ms: 5000,
            cost_micro_usd: 0,
        };
        let receipt = self
            .engine
            .exec(&self.caller, &request)
            .map_err(|_| "guest command")?;
        require(receipt.exit_code == Some(code), "guest exit status")
    }

    fn apply(&mut self, op: Op, index: usize) -> Check {
        let engine = &self.engine;
        let spine = engine.spine();
        let ledger = engine.ledger();
        match op {
            Op::Write(n) => {
                let name = format!("f{}", n % 4);
                let content = n.to_string();
                self.command(&["write", &name, &content], 0)?;
                self.expected.insert(name, content);
            }
            Op::Save => {
                let id = engine
                    .snapshot(&self.caller, &self.vm)
                    .map_err(|_| "save")?;
                self.saved = (id, self.expected.clone());
            }
            Op::Restore => {
                engine
                    .rollback(&self.caller, &self.vm, &self.saved.0)
                    .map_err(|_| "rollback")?;
                self.expected.clone_from(&self.saved.1);
            }
            Op::Fork => self.fork(index)?,
            Op::Spend(n) => {
                let amount = u64::from(n) + 1;
                match ledger.charge(ROOT, amount, index as u64) {
                    Ok(()) if self.spent + amount <= CAP => self.spent += amount,
                    Err(WagError::BudgetExceeded { .. }) if self.spent + amount > CAP => {}
                    _ => return Err("charge boundary"),
                }
            }
            Op::Collect => {
                let body = format!("scratch-{index}");
                let blob = engine
                    .cas_put(&self.caller, body.as_bytes())
                    .map_err(|_| "scratch publish")?;
                let collected = engine.cas_gc(&self.caller).map_err(|_| "collect")?;
                require(
                    collected.removed.contains(&blob.body.sha256),
                    "scratch reclamation",
                )?;
            }
            Op::Reload => self.reload()?,
            Op::FailedCommand => {
                self.command(&["write", "missing-content"], 2)?;
                self.failures += 1;
            }
            Op::AbortUpload(n) => {
                let data = format!("partial-{n}");
                let pending = engine
                    .stage_scratch(&self.caller, data.as_bytes())
                    .map_err(|_| "stage")?;
                drop(pending);
                require(
                    engine
                        .cas_get(&self.caller, Sha256Digest::of(data.as_bytes()))
                        .is_err(),
                    "aborted upload visible",
                )?;
            }
            Op::DamageLedger => {
                flip(ledger.path(), || {
                    matches!(
                        ledger.charge(ROOT, 1, 0),
                        Err(WagError::Unmeasurable { .. })
                    )
                })?;
            }
            Op::DamageSpine => {
                let path = spine.dir().join("cold/000001.jsonl");
                flip(&path, || {
                    spine.reload().is_err()
                        && spine.transact(|tx| tx.put("dst", "held", &1)).is_err()
                })?;
                self.reload()?;
            }
            Op::DamageBlob => {
                let blob = engine
                    .cas_put(&self.caller, b"damage")
                    .map_err(|_| "publish")?;
                let id = blob.body.sha256;
                let path = engine.layout().cas().join("blobs").join(id.to_string());
                flip(&path, || {
                    engine
                        .cas_get(&self.caller, id)
                        .is_err_and(|r| r.refusal_code == RefusalCode::Unmeasurable)
                })?;
            }
        }
        Ok(())
    }

    fn fork(&mut self, index: usize) -> Check {
        let child = VmId::new(format!("child-{index}")).map_err(|_| "child id")?;
        let request = ForkRequest {
            parent: self.vm.clone(),
            child: child.clone(),
            grant_jti: ROOT.into(),
        };
        self.engine
            .fork_vm(&self.caller, &request)
            .map_err(|_| "fork")?;
        let dir = self
            .engine
            .backend()
            .workspace_root(&child)
            .map_err(|_| "fork workspace")?;
        require(tree(&dir)? == self.expected, "fork state")?;
        fs::write(dir.join("child"), b"only").map_err(|_| "fork mutation")?;

        // Leave exactly one unit. Both branches request the last unit at
        // the same logical instant. Only the multiset of results matters.
        let ledger = self.engine.ledger();
        if self.spent < CAP - 1 {
            ledger
                .charge(ROOT, CAP - 1 - self.spent, index as u64)
                .map_err(|_| "reserve last unit")?;
            self.spent = CAP - 1;
        }
        let parent_grant = self.execution(&self.vm)?.grant_jti;
        let child_grant = self.execution(&child)?.grant_jti;
        require(parent_grant == child_grant, "shared fork grant")?;
        let ready = Barrier::new(2);
        let charge = |grant: &str| {
            ready.wait();
            ledger.authorize(grant, "kernel", Reversibility::Reversible, 1, index as u64)
        };
        let results = std::thread::scope(|scope| {
            let other = scope.spawn(|| charge(&child_grant));
            Ok::<_, &'static str>([
                charge(&parent_grant),
                other.join().map_err(|_| "fork worker")?,
            ])
        })?;
        for result in results {
            match result {
                Ok(()) => self.spent += 1,
                Err(WagError::BudgetExceeded { .. }) => {}
                _ => return Err("parallel grant"),
            }
        }
        require(self.spent == CAP, "one micro-USD boundary")?;
        self.engine
            .destroy(&self.caller, &child)
            .map_err(|_| "fork cleanup")
    }

    fn reload(&self) -> Check {
        let spine = self.engine.spine();
        let before = spine.state_digest();
        let head = spine.head();
        require(
            spine.reload() == Ok(head) && spine.state_digest() == before,
            "signed replay",
        )
    }

    fn digest(&self) -> Check<Sha256Digest> {
        let actual = tree(&self.workspace)?;
        require(actual == self.expected, "workspace rollback")?;
        Ok(Sha256Digest::of(
            &serde_json::to_vec(&actual).map_err(|_| "workspace digest")?,
        ))
    }

    fn check(&mut self) -> Check {
        self.digest()?;
        let engine = &self.engine;
        let spine = engine.spine();
        require(
            verify_history(spine.dir()) == Ok(spine.head()),
            "signed ledger integrity",
        )?;
        engine.cas_status().map_err(|_| "CAS integrity")?;
        let ledger = engine.ledger();
        ledger
            .verify_extends(&self.anchor)
            .map_err(|_| "ledger continuity")?;
        self.anchor = ledger.head().map_err(|_| "ledger integrity")?;
        let status = ledger.status(ROOT).map_err(|_| "grant status")?;
        require(
            status.spent_micro_usd == self.spent && self.spent + status.reserved_micro_usd <= CAP,
            "budget conservation",
        )?;
        let flights = engine
            .flights(&self.caller, None)
            .map_err(|_| "flight history")?;
        let failures = flights
            .iter()
            .filter(|r| r.event == "vm.exec" && r.state == "failed" && r.exit_code == Some(2));
        require(
            failures.count() == self.failures,
            "failure history survived rollback",
        )
    }

    fn execution(&self, vm: &VmId) -> Check<Execution> {
        self.engine
            .vm(&self.caller, vm)
            .map_err(|_| "execution read")?
            .and_then(|(_, e)| e)
            .ok_or("active execution")
    }

    fn frame(&self, op: IntentOp, seq: u64) -> Check<IntentFrame> {
        let execution = self.execution(&self.vm)?;
        let id = execution.identity.branch.execution().clone();
        let payload = ArtifactPayload {
            execution: id.clone(),
            artifact: Sha256Digest::of(RESULT),
        };
        Ok(IntentFrame {
            epoch_id: execution.identity.epoch,
            execution_id: id,
            call_seq: seq,
            capability_id: None,
            reversibility: EffectClass::Irreversible,
            intent_op: op,
            payload_bytes: if op == IntentOp::Submit {
                RESULT.into()
            } else {
                serde_json::to_vec(&payload).map_err(|_| "artifact payload")?
            },
        })
    }

    fn stale_commit(&mut self) -> Check {
        let mut frame = self.frame(IntentOp::Commit, 3)?;
        let epoch = frame.epoch_id;
        frame.epoch_id = Epoch(epoch.0.checked_sub(1).ok_or("epoch floor")?);
        self.check_fence(&frame, epoch)
    }

    fn check_fence(&mut self, frame: &IntentFrame, epoch: Epoch) -> Check {
        let result = self.engine.call(&self.caller, frame);
        require(
            result.is_err_and(|e| {
                e.refusal_code == RefusalCode::StaleEpoch && e.current_epoch == Some(epoch)
            }),
            "epoch fencing",
        )?;
        self.rejected += 1;
        Ok(())
    }

    // One bounded recovery attempt. A refusal for lack of budget is an
    // explicit Hold; any other unexpected transition is a counterexample.
    fn recover(&mut self) -> Check<(Outcome, usize)> {
        let mut steps = 1;
        self.reload()?;
        match self.engine.ledger().charge(ROOT, 1, MAX_LOGICAL_TIME) {
            Err(WagError::BudgetExceeded { .. }) if self.spent == CAP => {
                let stale = self.frame(IntentOp::Commit, 3)?;
                let id = self.execution(&self.vm)?.identity;
                let reason = "recovery budget exhausted";
                self.engine
                    .fail_task(&self.caller, &id.task, id.epoch, reason)
                    .map_err(|_| "persist hold")?;
                self.reload()?;
                let held = self
                    .engine
                    .read_task(&self.caller, &id.task)
                    .map_err(|_| "held task")?;
                require(
                    held.state == TaskState::Held
                        && held.reason.contains(reason)
                        && held.accepted.is_none()
                        && held.epoch > id.epoch,
                    "replayed hold",
                )?;
                self.check_fence(&stale, held.epoch)?;
                let receipts: Vec<Sealed<Receipt>> = self
                    .engine
                    .spine()
                    .list(stream::RECEIPT)
                    .map_err(|_| "held receipts")?;
                require(receipts.is_empty(), "receipt on hold")?;
                return Ok((Outcome::Hold, steps));
            }
            Ok(()) if self.spent < CAP => self.spent += 1,
            _ => return Err("recovery budget"),
        }
        self.command(&["write", "result", "ready"], 0)?;
        self.expected.insert("result".into(), "ready".into());
        self.check()?;
        let artifact = Sha256Digest::of(RESULT);
        for (seq, op) in [
            (1, IntentOp::Submit),
            (2, IntentOp::Verify),
            (3, IntentOp::Commit),
        ] {
            steps += 1;
            require(steps <= RECOVERY_BOUND, "recovery bound")?;
            let outcome = self
                .engine
                .call(&self.caller, &self.frame(op, seq)?)
                .map_err(|_| "recovery intent")?;
            match (op, outcome) {
                (IntentOp::Submit, IntentOutcome::Submitted { artifact: id })
                | (
                    IntentOp::Verify,
                    IntentOutcome::Verified {
                        artifact: id,
                        verdict: Verdict::Pass,
                        ..
                    },
                )
                | (IntentOp::Commit, IntentOutcome::Committed { artifact: id, .. })
                    if id == artifact => {}
                _ => return Err("verified completion"),
            }
            self.check()?;
        }
        let spine = self.engine.spine();
        let receipts: Vec<Sealed<Receipt>> =
            spine.list(stream::RECEIPT).map_err(|_| "receipt read")?;
        require(
            receipts.len() == 1
                && receipts[0]
                    .verified(&*spine.sealer())
                    .is_ok_and(|r| r.artifact == artifact),
            "unique sealed completion",
        )?;
        Ok((Outcome::Verified, steps))
    }
}

const MAX_LOGICAL_TIME: u64 = super::MAX_OPS as u64;

fn tree(path: &Path) -> Check<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    for item in fs::read_dir(path).map_err(|_| "workspace listing")? {
        let item = item.map_err(|_| "workspace entry")?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| "workspace name")?;
        files.insert(
            name,
            fs::read_to_string(item.path()).map_err(|_| "workspace body")?,
        );
    }
    Ok(files)
}

fn flip(path: &Path, refused: impl FnOnce() -> bool) -> Check {
    let good = fs::read(path).map_err(|_| "fault source")?;
    let mut damaged = good.clone();
    let middle = damaged.len() / 2;
    *damaged.get_mut(middle).ok_or("empty fault source")? ^= 1;
    fs::write(path, &damaged).map_err(|_| "fault injection")?;
    let held = refused() && fs::read(path).is_ok_and(|bytes| bytes == damaged);
    fs::write(path, good).map_err(|_| "recover original bytes")?;
    require(held, "corruption refused without truncation")
}
