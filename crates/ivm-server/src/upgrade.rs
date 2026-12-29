// SPDX-License-Identifier: Apache-2.0
//! Replacing the daemon without losing state.
//!
//! The running daemon does all that can fail while it still serves: it makes a
//! verified backup, installs the new program next to it, and has the new program
//! read a copy of that backup. Only if the new program finds the same state, the
//! daemon stops, and starts it. If it does not get to listen, the old program
//! goes on.

use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use ivm_proto::{ActionableRefusal, LedgerHead, RefusalCode, Sha256Digest, WagLedger};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::engine::{Engine, Layout, Refusable, check_rows};
use crate::peer;
use crate::rpc::UpgradeParams;
use crate::spine::{Spine, backup, sync_dir};
use crate::state::since_epoch;

const CHECK_TIMEOUT: Duration = Duration::from_secs(60);
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// How much a program may say about what it finds in a backup, in bytes.
const MAX_SELF_CHECK: u64 = 1 << 20;
/// The longest line with which a program says where it listens.
const MAX_LINE: u64 = 4096;
/// Set for a program that was started by the one it replaces. Its standard input
/// ends when that one dies.
pub const SUCCESSOR: &str = "IVM_SUCCESSOR";
const CURRENT: &str = "current";
const COURT: &str = "ivm-court";

/// What a program finds in a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SelfCheck {
    pub version: String,
    pub spine_head: LedgerHead,
    pub ledger_head: LedgerHead,
    pub state_sha256: Sha256Digest,
}

/// An upgrade that is about to happen, or was reverted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpgradeReport {
    pub at_unix_ms: u64,
    pub from_version: String,
    pub to_version: String,
    pub binary: PathBuf,
    pub binary_sha256: Sha256Digest,
    pub backup: PathBuf,
    pub state_sha256: Sha256Digest,
    /// Why the old program goes on, if it does.
    pub reverted: Option<String>,
}

fn failed(path: &Path, e: impl std::fmt::Display) -> ActionableRefusal {
    ActionableRefusal::new(RefusalCode::Internal, format!("{}: {e}", path.display()))
}

/// Read a copy of the backup in `dir` as a daemon would.
pub fn self_check(dir: &Path, root: Sha256Digest) -> Refusable<SelfCheck> {
    let copy = tempfile::tempdir().map_err(|e| failed(dir, e))?;
    let path = |name: &str| copy.path().join(name);
    let ledger = path("wag.jsonl");
    backup::copy_out(
        dir,
        root,
        backup::Keys::Same,
        &path("spine"),
        &path("artifacts"),
        &ledger,
    )?;
    let spine = Spine::open(path("spine"))?;
    let found = SelfCheck {
        version: env!("CARGO_PKG_VERSION").into(),
        spine_head: spine.head(),
        ledger_head: WagLedger::open(ledger)?.head()?,
        state_sha256: spine.state_digest(),
    };
    check_rows(&spine)?;
    Ok(found)
}

/// Do everything that can be done while the daemon runs.
pub(crate) fn prepare(engine: &Engine, params: &UpgradeParams) -> Refusable<UpgradeReport> {
    let refuse = |code, why: String| Err(ActionableRefusal::new(code, why));
    let vms = engine.live_vms()?;
    if !vms.is_empty() && !params.interrupt_vms {
        let why = format!("{} VMs would be lost", vms.len());
        return refuse(RefusalCode::WrongState, why);
    }
    let program = fs::read(&params.binary).map_err(|e| failed(&params.binary, e))?;
    let digest = Sha256Digest::of(&program);
    if digest != params.sha256 {
        let why = format!("{} has the digest {digest}", params.binary.display());
        return refuse(RefusalCode::InvalidRequest, why);
    }
    let at_unix_ms = since_epoch().as_millis() as u64;
    let dir = engine.layout().upgrades();
    // The program judges artifacts with the help of this one, and looks for it beside itself.
    let court = court_for(&params.binary).map_err(|e| failed(&params.binary, e))?;
    let binary = install(&dir, &program, &digest, court.as_deref()).map_err(|e| failed(&dir, e))?;
    if court.is_some() {
        let court = binary.with_file_name(COURT);
        starts(&court).map_err(|e| failed(&court, e))?;
    }
    let backup = dir.join(format!("backup-{at_unix_ms}"));
    let manifest = engine.backup(&backup)?;

    let checked =
        run_self_check(&binary, &backup, manifest.root).map_err(|e| failed(&binary, e))?;
    let expected = SelfCheck {
        version: checked.version.clone(),
        spine_head: manifest.spine_head,
        ledger_head: manifest.ledger_head,
        state_sha256: manifest.state_sha256,
    };
    if checked != expected {
        let why = "the new program finds another state in the backup than this one";
        return refuse(RefusalCode::Unmeasurable, why.into());
    }
    let report = UpgradeReport {
        at_unix_ms,
        from_version: env!("CARGO_PKG_VERSION").into(),
        to_version: checked.version,
        binary,
        binary_sha256: digest,
        backup,
        state_sha256: manifest.state_sha256,
        reverted: None,
    };
    engine.record_upgrade(&report)?;
    Ok(report)
}

/// The worker of the Court that comes with `binary` or, if there is none, that of this program.
fn court_for(binary: &Path) -> io::Result<Option<Vec<u8>>> {
    for path in [binary.with_file_name(COURT), crate::adapter::own_court()?] {
        match fs::read(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            found => return found.map(Some),
        }
    }
    Ok(None)
}

/// Store a program, and the worker of its Court, under their digest. Running programs are
/// never overwritten.
fn install(
    dir: &Path,
    program: &[u8],
    digest: &Sha256Digest,
    court: Option<&[u8]>,
) -> io::Result<PathBuf> {
    let name = match court {
        Some(court) => Sha256Digest::of(format!("{digest}{}", Sha256Digest::of(court)).as_bytes()),
        None => *digest,
    };
    let dir = dir.join(name.to_string());
    if let Some(court) = court {
        store(&dir, COURT, court)?;
    }
    store(&dir, "ivm", program)
}

fn store(dir: &Path, name: &str, program: &[u8]) -> io::Result<PathBuf> {
    let path = dir.join(name);
    if fs::read(&path).is_ok_and(|found| found == program) {
        sync_dir(dir)?;
        return Ok(path);
    }
    fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    io::Write::write_all(&mut file, program)?;
    file.as_file()
        .set_permissions(Permissions::from_mode(0o700))?;
    file.as_file().sync_all()?;
    file.persist(&path)?;
    sync_dir(dir)?;
    Ok(path)
}

/// Whether the worker of the Court can be executed here at all. Without a request, it only
/// refuses, but one that is damaged, or signed for nobody, does not get that far.
fn starts(court: &Path) -> io::Result<()> {
    let child = Command::new(court)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    match wait(child, CHECK_TIMEOUT)?.code() {
        Some(_) => Ok(()),
        None => Err(io::Error::other("it does not start")),
    }
}

struct Supervised(Child);

impl Drop for Supervised {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait(child: Child, timeout: Duration) -> io::Result<ExitStatus> {
    let mut guard = Supervised(child);
    let child = &mut guard.0;
    let start = Instant::now();
    loop {
        let status = child.try_wait()?;
        // Also if it has ended by now, as nobody knows whether that was in time.
        if start.elapsed() >= timeout {
            return Err(io::Error::other("its self-check takes too long"));
        }
        if let Some(status) = status {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn run_self_check(binary: &Path, backup: &Path, root: Sha256Digest) -> io::Result<SelfCheck> {
    let mut output = tempfile::tempfile()?;
    let child = Command::new(binary)
        .arg("selfcheck")
        .arg(backup)
        .arg(root.to_string())
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(Stdio::null())
        .spawn()?;
    let status = wait(child, CHECK_TIMEOUT)?;
    if !status.success() {
        return Err(io::Error::other(format!("its self-check failed: {status}")));
    }
    io::Seek::rewind(&mut output)?;
    let mut text = Vec::new();
    output.take(MAX_SELF_CHECK + 1).read_to_end(&mut text)?;
    if text.len() as u64 > MAX_SELF_CHECK {
        // What was not read could be anything.
        let why = format!("its self-check says more than {MAX_SELF_CHECK} bytes");
        return Err(io::Error::new(io::ErrorKind::InvalidData, why));
    }
    Ok(serde_json::from_slice(&text)?)
}

/// Point to the program that a service manager should start.
pub fn set_current(layout: &Layout, binary: &Path) -> io::Result<PathBuf> {
    let dir = layout.upgrades();
    fs::create_dir_all(&dir)?;
    let next = dir.join(format!(".{CURRENT}-{}", std::process::id()));
    let _ = fs::remove_file(&next);
    // A relative one would be looked up from the directory of the link.
    symlink(std::path::absolute(binary)?, &next)?;
    let current = dir.join(CURRENT);
    fs::rename(&next, &current)?;
    sync_dir(&dir)?;
    Ok(current)
}

/// Keeps a successor running, for as long as whoever has started this program does the same
/// for it. Each program of a chain passes the end on to the next one.
#[derive(Clone, Default)]
pub struct Lifeline(Arc<Mutex<Line>>);

#[derive(Default)]
struct Line {
    is_over: bool,
    /// Closed when it goes away, which the successor notices.
    pipe: Option<ChildStdin>,
}

impl Lifeline {
    /// Whoever has started this program is gone.
    pub fn end(&self) {
        let mut line = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        line.is_over = true;
        line.pipe = None;
    }

    /// Keep `pipe` open until then, which may have been already.
    fn hold(&self, pipe: Option<ChildStdin>) {
        let mut line = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        line.pipe = pipe.filter(|_| !line.is_over);
    }
}

/// Start the new program with the arguments `args`, now that this one does not
/// serve any more, and wait for it to end. Fails if it does not get to serve on
/// `socket`, where the clients of this one look for it, in which case it is gone. The new one
/// is told to stop once `lifeline` ends.
pub fn hand_over(
    report: &UpgradeReport,
    args: &[&str],
    socket: &Path,
    layout: &Layout,
    lifeline: &Lifeline,
) -> Result<ExitStatus, String> {
    let mut guard = Supervised(
        Command::new(&report.binary)
            .args(args)
            .env(SUCCESSOR, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?,
    );
    let child = &mut guard.0;
    listens(child, socket)?;
    // If this fails, a service manager starts the old program next time, which
    // finds a state that it understands.
    if let Err(e) = set_current(layout, &report.binary) {
        eprintln!("ivm: cannot make the upgrade permanent: {e}");
    }
    // Not `wait`, which would close the pipe that keeps it running.
    lifeline.hold(child.stdin.take());
    child.wait().map_err(|e| e.to_string())
}

#[cfg(test)]
thread_local! {
    static FAIL_HELPER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What `f` returns, unless that takes until `deadline`. Then its thread is left to itself.
fn by<T: Send + 'static>(
    deadline: Instant,
    f: impl FnOnce() -> T + Send + 'static,
) -> io::Result<Option<T>> {
    #[cfg(test)]
    if FAIL_HELPER.with(|count| count.replace(count.get().saturating_sub(1))) == 1 {
        return Err(io::Error::other("readiness worker unavailable"));
    }
    let (sender, result) = mpsc::channel();
    std::thread::Builder::new().spawn(move || {
        let _ = sender.send(f());
    })?;
    let left = deadline.saturating_duration_since(Instant::now());
    Ok(result.recv_timeout(left).ok())
}

/// Wait until the program serves on the socket `expected`, which takes more than that it says
/// so.
fn listens(child: &mut Child, expected: &Path) -> Result<(), String> {
    // For all of it, as nobody is served meanwhile.
    let deadline = Instant::now() + START_TIMEOUT;
    let stdout = child.stdout.take().ok_or("it has no output")?;
    let first_line = by(deadline, move || {
        let mut line = String::new();
        let read = BufReader::new(stdout.take(MAX_LINE)).read_line(&mut line);
        read.map(|_| line)
    })
    .map_err(|e| format!("cannot start announcement reader: {e}"))?;
    let line = first_line
        .ok_or("it takes too long to start")?
        .map_err(|e| format!("it does not listen, and cannot be understood: {e}"))?;
    let socket = line.strip_suffix('\n');
    let socket = socket.and_then(|line| line.strip_prefix("listening on "));
    let socket = socket.ok_or_else(|| format!("it does not listen, but says {line:?}"))?;
    // It has the same working directory, so this is the same file for both.
    let absolute = |path: &Path| std::path::absolute(path).map_err(|e| e.to_string());
    let path = PathBuf::from(socket);
    if absolute(&path)? != absolute(expected)? {
        let expected = expected.display();
        return Err(format!("it does not listen on {expected}, but on {socket}"));
    }
    // This can wait for as long as the other side accepts nobody. Once that is gone, it ends.
    by(deadline, move || crate::server::connect_socket(&path))
        .map_err(|e| format!("cannot start socket check: {e}"))?
        .ok_or_else(|| "it takes too long to accept a connection".to_owned())
        .and_then(|connected| connected.map_err(|e| e.to_string()))
        .and_then(|stream| {
            let left = deadline.saturating_duration_since(Instant::now());
            serves(&stream, child.id(), left)
        })
        .map_err(|e| format!("it does not listen on {socket}: {e}"))?;
    match child.try_wait() {
        Ok(None) => Ok(()),
        Ok(Some(status)) => Err(format!("it does not listen any more: {status}")),
        Err(e) => Err(format!("it does not listen, as far as can be told: {e}")),
    }
}

/// Reads until a point in time, however little arrives at once.
struct Until<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let left = Timespec::try_from(left).map_err(io::Error::other)?;
            match poll(&mut [PollFd::new(self.stream, PollFlags::IN)], Some(&left)) {
                Ok(0) | Err(Errno::INTR) => {}
                Ok(_) => return (&mut &*self.stream).read(buf),
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// Check that it is the process `successor` that has the other end of `stream`, going by the
/// kernel, and that it answers requests. That may take as long as `timeout` altogether.
fn serves(mut stream: &UnixStream, successor: u32, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let peer = peer::identify(stream).map_err(|refusal| refusal.to_string())?;
    if u32::try_from(peer.pid) != Ok(successor) {
        return Err(format!("process {} does, and not {successor}", peer.pid));
    }
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "agent.whoami"});
    let mut ask = || -> io::Result<String> {
        // It fits into the buffer of the socket, so this is a single wait at most.
        stream.set_write_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        stream.write_all(format!("{request}\n").as_bytes())?;
        let mut line = String::new();
        BufReader::new(Until { stream, deadline }.take(MAX_LINE)).read_line(&mut line)?;
        Ok(line)
    };
    let line = ask().map_err(|e| format!("it does not answer: {e}"))?;
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
    let is_success = reply["jsonrpc"] == "2.0"
        && reply["id"] == 1
        && reply["result"].is_object()
        && reply.get("error").is_none();
    // Without its end, it may have been about to say more.
    if !line.ends_with('\n') || !is_success {
        return Err(format!("it does not answer, but says {line:?}"));
    }
    Ok(())
}

/// The property list with which `launchd` keeps a daemon running.
pub fn launchd_plist(label: &str, program: &Path, args: &[&str]) -> String {
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let arguments: String = std::iter::once(program.to_string_lossy().as_ref())
        .chain(args.iter().copied())
        .map(|a| format!("    <string>{}</string>\n", escape(a)))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{}</string>
  <key>ProgramArguments</key>
  <array>
{arguments}  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
"#,
        escape(label)
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn either_readiness_worker_can_fail_and_the_successor_is_reaped() {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        for (i, name) in [(1, "announcement reader"), (2, "socket check")] {
            let mut guard = Supervised(
                Command::new("/bin/sh")
                    .args(["-c", "echo 'listening on s'; exec /bin/sleep 60"])
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let pid = Pid::from_raw(guard.0.id() as i32).unwrap();
            FAIL_HELPER.with(|count| count.set(i));
            let error = listens(&mut guard.0, Path::new("s")).unwrap_err();
            assert!(
                error.contains(name) && error.contains("worker unavailable"),
                "{error}"
            );
            drop(guard);
            let flags = WaitIdOptions::EXITED | WaitIdOptions::NOHANG;
            assert!(matches!(waitid(WaitId::Pid(pid), flags), Err(Errno::CHILD)));
        }
    }

    #[test]
    fn a_program_that_only_says_that_it_listens_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        // Of another process than the ones that say that it is theirs.
        let _listener = UnixListener::bind(&socket).unwrap();
        let try_out_on = |expected: &Path, script: &str| {
            let mut child = Command::new("/bin/sh")
                .args(["-c", script])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let result = listens(&mut child, expected);
            let _ = child.kill();
            child.wait().unwrap();
            result
        };
        let try_out = |script: &str| try_out_on(&socket, script);
        let elsewhere = dir.path().join("s-2");
        let socket = socket.display();
        let foreign = try_out(&format!("echo 'listening on {socket}'; exec sleep 30"));
        let why = foreign.unwrap_err();
        assert!(
            why.contains(&format!("process {} does", std::process::id())),
            "{why}"
        );
        for bad in [
            "exit 1".to_owned(),
            "echo 'something else'; exec sleep 30".into(),
            // Cut off in the middle.
            format!("printf 'listening on {socket}'"),
            // Not where the clients are.
            format!("echo 'listening on {socket}-2'; exec sleep 30"),
            "printf 'listening on \\377\\n'; exec sleep 30".into(),
        ] {
            let why = try_out(&bad).unwrap_err();
            assert!(why.contains("does not listen"), "{bad}: {why}");
        }
        let announce = |socket: String| format!("echo 'listening on {socket}'; exec sleep 30");
        let why = try_out(&announce(format!("{socket}-2"))).unwrap_err();
        assert!(why.contains(&format!("but on {socket}-2")), "{why}");
        // Control: if it should be there, that is where it is looked for, and nobody is.
        let why = try_out_on(&elsewhere, &announce(format!("{socket}-2"))).unwrap_err();
        assert!(
            why.contains("does not listen") && !why.contains("but on"),
            "{why}"
        );
    }

    #[test]
    fn a_successor_ends_with_whoever_has_started_the_first_program() {
        // Ends with its input, as a daemon does.
        let successor = || {
            let mut child = Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let pipe = child.stdin.take();
            (child, pipe)
        };
        for is_late in [false, true] {
            let lifeline = Lifeline::default();
            let (mut child, pipe) = successor();
            if is_late {
                // It ends while the successor is still being started.
                lifeline.end();
            }
            lifeline.hold(pipe);
            if !is_late {
                // Control: until then, it stays.
                std::thread::sleep(Duration::from_millis(100));
                assert!(child.try_wait().unwrap().is_none());
                lifeline.clone().end();
            }
            assert!(wait(child, CHECK_TIMEOUT).unwrap().success(), "{is_late}");
        }
    }

    #[test]
    fn a_self_check_counts_only_as_a_whole() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("program");
        fs::write(&program, "#!/bin/sh\nexec /bin/cat \"$0.says\"\n").unwrap();
        fs::set_permissions(&program, Permissions::from_mode(0o700)).unwrap();
        let head = LedgerHead {
            seq: 3,
            hash: Sha256Digest::ZERO,
        };
        let found = SelfCheck {
            version: "1".into(),
            spine_head: head,
            ledger_head: head,
            state_sha256: Sha256Digest::ZERO,
        };
        let check = |len: u64, more: &str| {
            let mut says = serde_json::to_vec(&found).unwrap();
            says.resize(len as usize, b' ');
            says.extend(more.as_bytes());
            fs::write(dir.path().join("program.says"), says).unwrap();
            run_self_check(&program, dir.path(), Sha256Digest::ZERO)
        };
        // Control: it may say as much as this.
        assert_eq!(check(MAX_SELF_CHECK, "").unwrap(), found);
        // Whatever comes after that, not all of it was read.
        for more in ["garbage", "{}", " "] {
            let error = check(MAX_SELF_CHECK, more).unwrap_err();
            assert!(error.to_string().contains("more than"), "{more}: {error}");
        }
        // Control: if it was, it is refused for what it is.
        let error = check(1 << 10, "garbage").unwrap_err();
        assert!(!error.to_string().contains("more than"), "{error}");
    }

    #[test]
    fn a_check_that_ends_too_late_does_not_count() {
        let ended = || {
            let mut child = Command::new("/usr/bin/true").spawn().unwrap();
            child.wait().unwrap();
            child
        };
        let late = wait(ended(), Duration::ZERO).unwrap_err();
        assert!(late.to_string().contains("too long"), "{late}");
        // Control: in time, it does.
        assert!(wait(ended(), CHECK_TIMEOUT).unwrap().success());
    }

    #[test]
    fn nobody_waits_beyond_the_deadline_for_what_does_not_return() {
        let start = Instant::now();
        // Until the end of the test, which drops the other side.
        let (_sender, never) = mpsc::channel::<()>();
        let result = by(start + Duration::from_millis(50), move || never.recv()).unwrap();
        assert!(result.is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
        // Control: what returns in time is passed on.
        assert_eq!(
            by(Instant::now() + Duration::from_secs(20), || 7).unwrap(),
            Some(7)
        );
    }

    /// That a daemon passes is for the test of a whole upgrade to show.
    #[test]
    fn only_the_successor_itself_serves_and_only_if_it_answers() {
        let own = std::process::id();
        let ask = |reply: &'static str, successor: u32| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("s");
            let listener = UnixListener::bind(&path).unwrap();
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    let (stream, _) = listener.accept().unwrap();
                    let mut request = String::new();
                    // Ends without a request if the other side has seen enough.
                    let _ = BufReader::new(&stream).read_line(&mut request);
                    let _ = (&stream).write_all(reply.as_bytes());
                });
                let stream = UnixStream::connect(&path).unwrap();
                let result = serves(&stream, successor, Duration::from_secs(10));
                drop(stream);
                result
            })
        };
        let good = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n";
        ask(good, own).unwrap();
        assert!(ask(good, own + 1).unwrap_err().contains("and not"));
        for bad in [
            "",
            "hello\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{}}\n",
            // It contradicts itself, is of another version, or is cut off.
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{},\"error\":{\"code\":-32603}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{},\"error\":null}\n",
            "{\"jsonrpc\":\"1.0\",\"id\":1,\"result\":{}}\n",
            "{\"id\":1,\"result\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}",
        ] {
            let why = ask(bad, own).unwrap_err();
            assert!(why.contains("does not answer"), "{bad}: {why}");
        }
    }

    #[test]
    fn a_successor_that_answers_bit_by_bit_does_not_get_more_time() {
        let own = std::process::id();
        let ask = |pause: Duration, timeout: Duration| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    for byte in b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n" {
                        std::thread::sleep(pause);
                        // Fails once the other side has given up.
                        if (&theirs).write_all(&[*byte]).is_err() {
                            return;
                        }
                    }
                });
                let start = Instant::now();
                let result = serves(&ours, own, timeout);
                drop(ours);
                (result, start.elapsed())
            })
        };
        // Each byte comes in time, but not all of them.
        let (late, elapsed) = ask(Duration::from_millis(100), Duration::from_millis(500));
        assert!(late.unwrap_err().contains("does not answer"));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        // Control: with enough time, it is understood.
        ask(Duration::from_millis(1), Duration::from_secs(20))
            .0
            .unwrap();
    }

    #[test]
    fn the_court_is_installed_too_and_the_link_leads_to_both_from_anywhere() {
        // Relative to the package, where tests run.
        let work = tempfile::tempdir_in(".").unwrap();
        let relative = Path::new(work.path().file_name().unwrap());
        assert!(relative.is_relative() && relative.exists());
        let layout = Layout::beside(&relative.join("ledger"));
        let digest = Sha256Digest::of(b"program");
        let install = |court| install(&layout.upgrades(), b"program", &digest, court).unwrap();
        let binary = install(Some(b"court"));
        let current = set_current(&layout, &binary).unwrap();
        assert_eq!(fs::read(&current).unwrap(), b"program");
        let court = current.canonicalize().unwrap().with_file_name(COURT);
        assert_eq!(fs::read(court).unwrap(), b"court");
        // The one that is there may be in use, so another one goes elsewhere.
        assert_ne!(install(Some(b"other")), binary);
        assert_ne!(install(None), binary);
        assert_eq!(fs::read(binary.with_file_name(COURT)).unwrap(), b"court");

        // What comes with the new program has precedence.
        let new = work.path().join("ivm-new");
        fs::write(work.path().join(COURT), "new").unwrap();
        assert_eq!(court_for(&new).unwrap().unwrap(), b"new");
        assert!(starts(Path::new("/usr/bin/false")).is_ok());
        assert!(starts(&work.path().join(COURT)).is_err());
    }
}
