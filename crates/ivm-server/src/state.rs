// SPDX-License-Identifier: Apache-2.0
//! What the backends share: the state directory, checks and the clock.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::LocalKey;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ivm_proto::{AgentId, BackendError, Epoch, ExecRequest, TaskId};

mod history;
pub(crate) use history::strip_git_future_history;

/// Make `root` a new state directory with the subdirectories `dirs`. It is
/// created if missing and must be empty. Returns its resolved path.
pub(crate) fn claim(root: &Path, dirs: &[&str]) -> io::Result<PathBuf> {
    fs::create_dir_all(root)?;
    let root = root.canonicalize()?;
    if fs::read_dir(&root)?.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::DirectoryNotEmpty,
            format!("state directory {} is not empty", root.display()),
        ));
    }
    for dir in dirs {
        fs::create_dir(root.join(dir))?;
    }
    Ok(root)
}

/// Check components before canonicalizing (which also normalizes case on APFS).
pub(crate) fn source_directory(source: &Path) -> io::Result<PathBuf> {
    if !source.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not an absolute path",
        ));
    }
    ivm_guest_init::workspace::checked_directory(source)?.canonicalize()
}

/// Check the directory that a client wants to seed a VM from. Returns its
/// resolved path.
pub(crate) fn check_source(root: &Path, source: &Path) -> Result<PathBuf, BackendError> {
    let invalid =
        |why: &str| BackendError::InvalidRequest(format!("source {}: {why}", source.display()));
    let source = source_directory(source).map_err(|e| invalid(&e.to_string()))?;
    if source.starts_with(root) || root.starts_with(&source) {
        return Err(invalid("overlaps the state directory"));
    }
    Ok(source)
}

/// The destination has already been resolved relative to a checked host directory.
pub(crate) fn check_export(root: &Path, dest: &Path) -> Result<(), BackendError> {
    if dest.starts_with(root) || root.starts_with(dest) {
        return Err(BackendError::InvalidRequest(
            "export overlaps the state directory".into(),
        ));
    }
    Ok(())
}

/// Reject malformed requests before anything is charged.
pub(crate) fn check_exec(req: &ExecRequest) -> Result<(), BackendError> {
    check_arguments(req, false)
}

/// The bare-metal mailbox is length-prefixed. The bus payload may contain
/// zero bytes, which are not representable in a host process argument.
pub(crate) fn check_guest_exec(req: &ExecRequest) -> Result<(), BackendError> {
    check_arguments(req, req.argv.first().is_some_and(|a| a == "bus"))
}
fn check_arguments(req: &ExecRequest, bus: bool) -> Result<(), BackendError> {
    let problem = if req.argv.first().is_none_or(String::is_empty) {
        "argv must name a program"
    } else if req.timeout_ms == 0 {
        "timeout_ms must be positive"
    } else if req
        .argv
        .iter()
        .enumerate()
        .any(|(i, a)| (!bus || i != 4) && a.contains('\0'))
        || !valid_env(&req.env)
    {
        "argv or env contains a NUL byte or a malformed variable name"
    } else {
        return Ok(());
    };
    Err(BackendError::InvalidRequest(problem.into()))
}

fn valid_env(env: &BTreeMap<String, String>) -> bool {
    env.iter()
        .all(|(k, v)| !k.is_empty() && !k.contains(['=', '\0']) && !v.contains('\0'))
}

pub(crate) fn since_epoch() -> Duration {
    since_epoch_at(SystemTime::now())
}

fn since_epoch_at(now: SystemTime) -> Duration {
    // A clock before 1970 is unusable. Reporting the far future instead makes every grant
    // count as expired, also one that expires in the last second that there is.
    now.duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(u64::MAX))
}

pub(crate) fn now_unix() -> u64 {
    since_epoch().as_secs()
}

/// How long a command may take that starts at `now_ms`, so that it ends with its task. The
/// deadline is in seconds, and has not passed.
pub(crate) fn within_deadline(timeout_ms: u64, deadline_unix: u64, now_ms: u64) -> u64 {
    let left = deadline_unix.saturating_mul(1000).saturating_sub(now_ms);
    timeout_ms.min(left.max(1))
}

/// Says whether a command that has waited for its turn may still start.
pub(crate) type StartCheck = Arc<dyn Fn() -> Result<(), BackendError> + Send + Sync>;

thread_local! {
    static DEADLINE: Cell<Option<u64>> = const { Cell::new(None) };
    static START_CHECK: RefCell<Option<StartCheck>> = const { RefCell::new(None) };
    static WATCHER: RefCell<Option<Arc<Watcher>>> = const { RefCell::new(None) };
    static ASSIGNMENT: RefCell<Option<Assignment>> = const { RefCell::new(None) };
}

/// Call `f` while `slot` has `value`, and put back what was there before.
fn with<V: 'static, T>(
    slot: &'static LocalKey<RefCell<Option<V>>>,
    value: V,
    f: impl FnOnce() -> T,
) -> T {
    struct Restore<V: 'static>(&'static LocalKey<RefCell<Option<V>>>, Option<V>);
    impl<V: 'static> Drop for Restore<V> {
        fn drop(&mut self) {
            self.0.set(self.1.take());
        }
    }
    let _restore = Restore(slot, slot.replace(Some(value)));
    f()
}

/// Hears from a backend what a receipt does not say, or what cannot wait for it.
pub(crate) struct Watcher {
    /// Host files that must remain outside a directory worker.
    pub(crate) protected_files: Vec<PathBuf>,
    pub(crate) output_gap: OnceLock<String>,
    charged: OnceLock<u64>,
    of_tools: AtomicU64,
    before_rewind: Box<dyn Fn() -> Result<(), BackendError> + Send + Sync>,
}

impl Watcher {
    /// `before_rewind` has to return before the backend puts the machine back by itself. If it
    /// fails, the machine must stay what it is.
    pub(crate) fn new(
        before_rewind: impl Fn() -> Result<(), BackendError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            protected_files: Vec::new(),
            charged: OnceLock::new(),
            output_gap: OnceLock::new(),
            of_tools: AtomicU64::new(0),
            before_rewind: Box::new(before_rewind),
        }
    }

    /// The ledger has charged this for the command, whatever becomes of that.
    pub(crate) fn note_charge(&self, micro_usd: u64) {
        // There is one charge for each command.
        let _ = self.charged.set(micro_usd);
    }

    /// `None` if the ledger was not asked, or has refused.
    pub(crate) fn charged(&self) -> Option<u64> {
        self.charged.get().copied()
    }

    /// The ledger has charged this for calls that the guest has made, on top of the command.
    /// Those that are held do not belong to it, as the outbox records what they cost.
    pub(crate) fn note_tool_charges(&self, micro_usd: u64) {
        self.of_tools.store(micro_usd, Ordering::SeqCst);
    }

    pub(crate) fn tool_charges(&self) -> u64 {
        self.of_tools.load(Ordering::SeqCst)
    }

    pub(crate) fn before_rewind(&self) -> Result<(), BackendError> {
        (self.before_rewind)()
    }
}

/// Have a backend tell `watcher` about the command that `exec` has it run. Goes beside the
/// request like [`checked`], and the backend gets it with [`watcher`].
pub(crate) fn watched<T>(watcher: Arc<Watcher>, exec: impl FnOnce() -> T) -> T {
    with(&WATCHER, watcher, exec)
}

/// Only of use on the thread that the backend was called on.
pub(crate) fn watcher() -> Option<Arc<Watcher>> {
    WATCHER.with_borrow(Clone::clone)
}

/// Whom a new VM belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Assignment {
    pub(crate) task: TaskId,
    pub(crate) agent: AgentId,
    /// Of the task. The machine and its devices work in the same one, whatever becomes of
    /// their executions.
    pub(crate) epoch: Epoch,
}

/// Have a backend make a VM, by calling `make` on this thread, that belongs to `assignment`.
/// Neither a [`VmSpec`](ivm_proto::VmSpec) nor a request for a fork says that.
pub(crate) fn assigned<T>(assignment: Assignment, make: impl FnOnce() -> T) -> T {
    with(&ASSIGNMENT, assignment, make)
}

/// `None` if whoever uses the backend knows of no tasks. Only of use on the thread that the
/// backend was called on.
pub(crate) fn assignment() -> Option<Assignment> {
    ASSIGNMENT.with_borrow(Clone::clone)
}

/// Have a backend call `check` right before it charges for the command that `exec` has it
/// run, on whatever thread that is. Goes beside the request for the same reason as [`until`],
/// and the backend gets it with [`start_check`].
pub(crate) fn checked<T>(check: StartCheck, exec: impl FnOnce() -> T) -> T {
    with(&START_CHECK, check, exec)
}

/// What to ask before the command of this thread starts. Like [`deadline`], only of use on the
/// thread that the backend was called on.
pub(crate) fn start_check() -> Option<StartCheck> {
    START_CHECK.with_borrow(Clone::clone)
}

/// Have a backend run a command, by calling `exec` on this thread, for a task that ends at
/// `deadline_unix`. A command can wait for others in the backend, and an [`ExecRequest`] only
/// says how long it may run once it has started. So this goes beside it, and the backend gets
/// it with [`deadline`].
pub(crate) fn until<T>(deadline_unix: Option<u64>, exec: impl FnOnce() -> T) -> T {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEADLINE.set(self.0);
        }
    }
    let _restore = Restore(DEADLINE.replace(deadline_unix));
    exec()
}

/// When the task ends that this thread runs a command for. Only of use on the thread that
/// the backend was called on.
pub(crate) fn deadline() -> Option<u64> {
    DEADLINE.get()
}

/// How long the command may take if it starts now. Zero if its task is over.
pub(crate) fn time_left(req: &ExecRequest, deadline_unix: Option<u64>) -> Duration {
    let timeout = Duration::from_millis(req.timeout_ms);
    match deadline_unix {
        Some(deadline) => timeout.min(Duration::from_secs(deadline).saturating_sub(since_epoch())),
        None => timeout,
    }
}

/// Refuse a command whose task is over by the time that it could start.
pub(crate) fn check_time_left(
    req: &ExecRequest,
    deadline_unix: Option<u64>,
) -> Result<(), BackendError> {
    if time_left(req, deadline_unix).is_zero() {
        let why = "the deadline of the task has passed before the command could start";
        return Err(BackendError::InvalidRequest(why.into()));
    }
    Ok(())
}

/// Refuse a command whose turn has come, but which may not start any more.
pub(crate) fn check_start(
    req: &ExecRequest,
    deadline_unix: Option<u64>,
    check: Option<&StartCheck>,
) -> Result<(), BackendError> {
    check_time_left(req, deadline_unix)?;
    if let Some(check) = check {
        check()?;
        // It may have had to wait itself.
        check_time_left(req, deadline_unix)?;
    }
    Ok(())
}

/// A panic while holding a lock leaves the VM in an unknown state, so later
/// users of that lock panic too.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("lock poisoned by an earlier panic")
}

/// How long a halted operation may take to stop.
const HALT_TIMEOUT: Duration = Duration::from_secs(5);

/// Lets operations in, unless the backend is halted, and knows whether any is
/// still running.
#[derive(Default)]
pub(crate) struct Gate {
    halted: AtomicBool,
    running: Mutex<usize>,
    idle: Condvar,
}

impl Gate {
    fn running(&self) -> MutexGuard<'_, usize> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn enter(self: &Arc<Self>) -> Result<Running, BackendError> {
        let mut running = self.running();
        if self.halted.load(Ordering::SeqCst) {
            return Err(BackendError::Halted);
        }
        *running += 1;
        Ok(Running(Some(Arc::clone(self))))
    }

    /// For operations that were let in, before they do what cannot be undone.
    pub(crate) fn check_open(&self) -> Result<(), BackendError> {
        match self.is_halted() {
            true => Err(BackendError::Halted),
            false => Ok(()),
        }
    }

    /// For operations to look at while they run.
    pub(crate) fn is_halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    pub(crate) fn open(&self) {
        let _running = self.running();
        self.halted.store(false, Ordering::SeqCst);
    }

    /// Let nothing in any more, call `interrupt` if something is running, and
    /// wait for that to stop.
    pub(crate) fn halt(
        &self,
        interrupt: impl FnOnce() -> Result<(), BackendError>,
    ) -> Result<(), BackendError> {
        let running = self.running();
        self.halted.store(true, Ordering::SeqCst);
        if *running == 0 {
            return Ok(());
        }
        interrupt()?;
        let (running, _) = self
            .idle
            .wait_timeout_while(running, HALT_TIMEOUT, |running| *running > 0)
            .unwrap_or_else(PoisonError::into_inner);
        if *running > 0 {
            let error = io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{running} operations are still running, but none can start"),
            );
            return Err(error.into());
        }
        Ok(())
    }
}

/// An operation that [`Gate::halt`] waits for. The gate is gone once it ended.
pub(crate) struct Running(Option<Arc<Gate>>);

impl Running {
    /// End the operation, calling `last` when no interrupt can arrive any more.
    pub(crate) fn finish(mut self, last: impl FnOnce()) {
        self.end(last);
    }

    fn end(&mut self, last: impl FnOnce()) {
        if let Some(gate) = self.0.take() {
            let mut running = gate.running();
            last();
            *running -= 1;
            gate.idle.notify_all();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.end(|| ());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_before_1970_reports_the_end_of_time() {
        let before = since_epoch_at(UNIX_EPOCH - Duration::from_secs(1));
        assert_eq!(before.as_secs(), u64::MAX);
        // Control: a usable clock is reported as it is.
        let after = since_epoch_at(UNIX_EPOCH + Duration::from_secs(5));
        assert_eq!(after, Duration::from_secs(5));
    }

    #[test]
    fn a_deadline_holds_for_one_command_and_leaves_no_time_once_it_has_passed() {
        let request = ExecRequest {
            vm: ivm_proto::VmId::mint(),
            grant_jti: "g".into(),
            tool: "t".into(),
            reversibility: ivm_proto::Reversibility::Reversible,
            argv: vec!["true".into()],
            env: BTreeMap::new(),
            timeout_ms: 60_000,
            cost_micro_usd: 0,
        };
        let full = Duration::from_secs(60);
        let now = now_unix();
        until(Some(now + 10), || {
            let left = time_left(&request, deadline());
            assert!(
                !left.is_zero() && left <= Duration::from_secs(10),
                "{left:?}"
            );
            check_time_left(&request, deadline()).unwrap();
            until(None, || assert_eq!(time_left(&request, deadline()), full));
            assert_eq!(deadline(), Some(now + 10));
        });
        assert_eq!(deadline(), None);
        assert_eq!(time_left(&request, Some(now)), Duration::ZERO);
        assert!(check_time_left(&request, Some(now)).is_err());
        // Controls: one that is far away does not matter, nor does the lack of one.
        assert_eq!(time_left(&request, Some(u64::MAX)), full);
        check_time_left(&request, None).unwrap();

        // The same goes for what is to be asked before the start.
        let refuse: StartCheck = Arc::new(|| Err(BackendError::Halted));
        checked(refuse, || {
            let refused = check_start(&request, None, start_check().as_ref());
            assert!(matches!(refused, Err(BackendError::Halted)));
            checked(Arc::new(|| Ok(())), || {
                check_start(&request, None, start_check().as_ref()).unwrap();
                assert!(check_start(&request, Some(now), start_check().as_ref()).is_err());
            });
        });
        assert!(start_check().is_none());
        check_start(&request, None, None).unwrap();

        // The time can be over once that has an answer.
        let deadline = now_unix() + 2;
        let slow: StartCheck = Arc::new(move || {
            while now_unix() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        });
        check_time_left(&request, Some(deadline)).unwrap();
        assert!(check_start(&request, Some(deadline), Some(&slow)).is_err());
        // Control: if it is not, the command may start.
        check_start(&request, Some(deadline + 60), Some(&slow)).unwrap();
    }
}
