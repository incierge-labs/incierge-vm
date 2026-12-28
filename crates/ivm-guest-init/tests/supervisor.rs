// SPDX-License-Identifier: Apache-2.0
//! Tests of the real `ivm-guest-init` executable over pipes and a terminal.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::rc::Rc;
use std::sync::mpsc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use ivm_guest_init::client::ClientError;
use ivm_guest_init::frame::{MAX_FRAME_LEN, read_frame, write_frame};
use ivm_guest_init::process::OUTPUT_LIMIT;
use ivm_guest_init::protocol::ErrorCode;
use ivm_guest_init::{Client, ExecCommand, Exit, ExitReceipt, Request, Response};
use ivm_proto::Sha256Digest;
use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_setfd};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

const INIT: &str = env!("CARGO_BIN_EXE_ivm-guest-init");
/// In the supervisor's own environment, as from a kernel command line.
const INHERITED: &str = "IVM_TEST_INHERITED";

/// Everything the guest was sent, byte for byte.
type Wire = Rc<RefCell<Vec<u8>>>;

/// The pipe to the guest, with a record of what went into it.
struct Tapped {
    pipe: ChildStdin,
    wire: Wire,
}

impl Write for Tapped {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = self.pipe.write(buf)?;
        self.wire.borrow_mut().extend_from_slice(&buf[..len]);
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.pipe.flush()
    }
}

struct Guest {
    process: Child,
    client: Client<ChildStdout, Tapped>,
    wire: Wire,
}

fn spawn_init() -> Child {
    let mut child = Command::new(INIT)
        .arg("-")
        .env(INHERITED, "leaked")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Its complaints belong to the output of this test, which shows them only if it fails. An
    // inherited stderr would put them into the middle of what the test harness reports.
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    thread::spawn(move || {
        let mut line = Vec::new();
        while stderr.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            eprint!("{}", String::from_utf8_lossy(&line));
            line.clear();
        }
    });
    child
}

impl Guest {
    fn boot() -> Self {
        let mut process = spawn_init();
        let reader = process.stdout.take().unwrap();
        let wire = Wire::default();
        let writer = Tapped {
            pipe: process.stdin.take().unwrap(),
            wire: Rc::clone(&wire),
        };
        Self {
            process,
            client: Client::connect(reader, writer).unwrap(),
            wire,
        }
    }

    fn sh(&mut self, script: &str) -> ExitReceipt {
        self.client.exec(sh(script)).unwrap()
    }

    fn error_code(&mut self, command: ExecCommand) -> ErrorCode {
        match self.client.exec(command) {
            Err(ClientError::Guest { code, .. }) => code,
            other => panic!("expected an error from the guest, got {other:?}"),
        }
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn sh(script: &str) -> ExecCommand {
    ExecCommand {
        argv: ["/bin/sh", "-c", script].map(String::from).into(),
        env: BTreeMap::new(),
        cwd: None,
        timeout_ms: 20_000,
    }
}

fn env(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|&(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

fn is_alive(pid: &str) -> bool {
    Command::new("/bin/kill")
        .args(["-0", pid.trim()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// Whether the process dies soon. Orphans take a moment to be reaped.
fn dies(pid: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while is_alive(pid) {
        if Instant::now() > deadline {
            return false;
        }
        sleep(Duration::from_millis(5));
    }
    true
}

#[test]
fn receipt_reports_code_and_separate_streams() {
    let mut guest = Guest::boot();
    let receipt = guest.sh("printf out; printf err >&2; exit 7");
    assert_eq!(receipt.exit, Exit::Exited { code: 7 });
    assert_eq!(receipt.stdout.bytes, b"out");
    assert_eq!(receipt.stdout.total_len, 3);
    assert_eq!(receipt.stdout.sha256, Sha256Digest::of(b"out"));
    assert_eq!(receipt.stderr.bytes, b"err");
    assert_eq!(receipt.stderr.sha256, Sha256Digest::of(b"err"));
    assert!(receipt.scrubbed_env.is_empty());
    assert_eq!(guest.sh(":").exit, Exit::Exited { code: 0 });
}

#[test]
fn death_by_signal_is_not_reported_as_exit_or_timeout() {
    let mut guest = Guest::boot();
    assert_eq!(guest.sh("kill -9 $$").exit, Exit::Signaled { signal: 9 });
    // What a shell would make of the same thing.
    assert_eq!(guest.sh("exit 137").exit, Exit::Exited { code: 137 });
}

#[test]
fn environment_is_exactly_the_base_and_the_permitted_request() {
    let mut guest = Guest::boot();
    let mut command = sh("");
    command.argv = vec!["/usr/bin/env".into()];
    command.env = env(&[
        ("GREETING", "hello world"),
        ("TZ", "Asia/Tokyo"),
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib"),
        ("OPENAI_API_KEY", "sentinel-secret"),
    ]);
    let receipt = guest.client.exec(command.clone()).unwrap();
    let stdout = String::from_utf8(receipt.stdout.bytes.clone()).unwrap();
    let mut lines: Vec<&str> = stdout.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "GREETING=hello world",
            "HOME=/",
            "LANG=C",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "TZ=Asia/Tokyo",
        ]
    );
    assert_eq!(
        receipt.scrubbed_env,
        ["DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "OPENAI_API_KEY"]
    );
    // Deterministic: the same request gives the same bytes.
    let again = guest.client.exec(command).unwrap();
    assert_eq!(again.stdout, receipt.stdout);

    // Positive control: an unsupervised child does inherit the variable.
    let inherited = Command::new("/usr/bin/env")
        .env(INHERITED, "leaked")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&inherited.stdout).contains(INHERITED));
}

#[test]
fn withheld_variables_never_reach_the_guest() {
    let mut guest = Guest::boot();
    let withheld = [
        ("AWS_ACCESS_KEY_ID", "sentinel-id"),
        ("LD_PRELOAD", "sentinel-library"),
        ("OPENAI_API_KEY", "sentinel-secret"),
    ];
    let mut command = sh("echo $GREETING");
    command.env = env(&withheld);
    command.env.insert("GREETING".into(), "hello".into());

    // Positive control: unscrubbed, all of it would be found on the wire.
    let mut unscrubbed = Vec::new();
    let request = Request::Exec {
        id: 1,
        command: command.clone(),
    };
    write_frame(&mut unscrubbed, &request).unwrap();

    let receipt = guest.client.exec(command).unwrap();
    assert_eq!(receipt.stdout.bytes, b"hello\n");
    // The host is still told.
    assert_eq!(receipt.scrubbed_env, withheld.map(|(name, _)| name));

    let wire = guest.wire.borrow();
    assert!(contains(&wire, "GREETING\0\0\0\x05hello"));
    for text in withheld.iter().flat_map(|&(name, value)| [name, value]) {
        assert!(contains(&unscrubbed, text), "{text} would not be noticed");
        assert!(!contains(&wire, text), "{text} was sent to the guest");
    }
}

#[test]
fn supervisor_scrubs_what_another_client_sends() {
    let mut input = Vec::new();
    let mut command = sh("echo ${OPENAI_API_KEY-unset} $GREETING");
    command.env = env(&[("GREETING", "hello"), ("OPENAI_API_KEY", "sentinel-secret")]);
    // Not through `Client::exec`, which would not send it.
    write_frame(&mut input, &Request::Exec { id: 1, command }).unwrap();
    assert!(contains(&input, "sentinel-secret"));
    let (responses, _) = raw_session(&input);
    let Response::Exit { receipt, .. } = &responses[1] else {
        panic!("{responses:?}");
    };
    assert_eq!(receipt.stdout.bytes, b"unset hello\n");
    assert_eq!(receipt.scrubbed_env, ["OPENAI_API_KEY"]);
}

#[test]
fn timeout_kills_the_whole_process_group() {
    let mut guest = Guest::boot();
    // Ignores polite signals, and has a child that does too.
    let script = "trap '' TERM INT HUP; sleep 60 & echo $!; echo $$; wait";
    let start = Instant::now();
    let receipt = guest
        .client
        .exec(ExecCommand {
            timeout_ms: 500,
            ..sh(script)
        })
        .unwrap();
    assert_eq!(receipt.exit, Exit::TimedOut);
    assert!(receipt.duration_ms >= 500, "{}", receipt.duration_ms);
    assert!(start.elapsed() < Duration::from_secs(4));
    // Output from before the timeout is kept.
    let stdout = String::from_utf8(receipt.stdout.bytes).unwrap();
    let pids: Vec<&str> = stdout.lines().collect();
    assert_eq!(pids.len(), 2);
    for pid in pids {
        assert!(dies(pid), "{pid} survived");
    }
    // The supervisor is unharmed, and a command within its time is not killed.
    assert_eq!(guest.sh("sleep 0.6").exit, Exit::Exited { code: 0 });
}

#[test]
fn a_command_that_leaves_its_group_does_not_outlive_its_timeout() {
    let mut guest = Guest::boot();
    // It moves into the group of its child, so that nobody is left in its own.
    let script = "$| = 1; $child = fork; if (!$child) { setpgrp(0, 0); sleep 3; exit } \
                  select undef, undef, undef, 0.2; setpgrp(0, $child) or die; \
                  print getpgrp() == $child ? $$ : 0; sleep 8";
    let start = Instant::now();
    let receipt = guest
        .client
        .exec(ExecCommand {
            argv: vec!["/usr/bin/perl".into(), "-e".into(), script.into()],
            timeout_ms: 600,
            ..sh("")
        })
        .unwrap();
    assert_eq!(receipt.exit, Exit::TimedOut);
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "{:?}",
        start.elapsed()
    );
    // Control: it really has left.
    let pid = String::from_utf8(receipt.stdout.bytes).unwrap();
    assert_ne!(pid, "0");
    assert!(!pid.is_empty() && dies(&pid), "{pid} survived");
}

#[test]
fn endless_output_cannot_defeat_the_timeout() {
    let mut guest = Guest::boot();
    let receipt = guest
        .client
        .exec(ExecCommand {
            timeout_ms: 300,
            ..sh("exec yes")
        })
        .unwrap();
    assert_eq!(receipt.exit, Exit::TimedOut);
    assert!(receipt.duration_ms < 4_000, "{}", receipt.duration_ms);
    assert_eq!(receipt.stdout.bytes.len(), OUTPUT_LIMIT);
    assert!(receipt.stdout.total_len > OUTPUT_LIMIT as u64);
}

#[test]
fn background_processes_do_not_outlive_or_delay_their_command() {
    let mut guest = Guest::boot();
    let receipt = guest.sh("sleep 60 & echo $!");
    assert_eq!(receipt.exit, Exit::Exited { code: 0 });
    assert!(receipt.duration_ms < 15_000);
    let pid = String::from_utf8(receipt.stdout.bytes).unwrap();
    assert!(dies(&pid));
}

#[test]
fn escaped_process_holding_the_pipes_does_not_block_the_receipt() {
    let mut guest = Guest::boot();
    // In a session of its own it is out of reach of a group kill; only as PID 1
    // can the supervisor get at it. The first process waits for that.
    let script = "/usr/bin/perl -MPOSIX -e \
        'pipe(R, W); if (fork) { close W; <R>; exit 0 } \
         setsid; $| = 1; print $$; close W; sleep 60'";
    let receipt = guest.sh(script);
    assert_eq!(receipt.exit, Exit::Exited { code: 0 });
    assert!(receipt.duration_ms < 15_000);
    let pid = String::from_utf8(receipt.stdout.bytes).unwrap();
    assert!(is_alive(&pid), "did not escape, so this shows nothing");
    Command::new("/bin/kill")
        .args(["-9", &pid])
        .status()
        .unwrap();
}

#[test]
fn long_output_is_cut_but_fully_measured() {
    let mut guest = Guest::boot();
    let len = 3 * OUTPUT_LIMIT + 1;
    // Not UTF-8. Both streams at once.
    let receipt = guest.sh(&format!(
        "head -c {len} /dev/zero | LC_ALL=C tr '\\0' '\\377' | tee /dev/stderr"
    ));
    assert_eq!(receipt.exit, Exit::Exited { code: 0 });
    let expected = vec![0xff; len];
    for output in [&receipt.stdout, &receipt.stderr] {
        assert_eq!(output.bytes, expected[..OUTPUT_LIMIT]);
        assert_eq!(output.total_len, len as u64);
        assert_eq!(output.sha256, Sha256Digest::of(&expected));
        assert_ne!(output.sha256, Sha256Digest::of(&output.bytes));
    }
}

#[test]
fn commands_have_no_access_to_the_control_channel() {
    let mut guest = Guest::boot();
    // Lists the open descriptors other than the standard ones.
    let probe = "for n in 3 4 5 6 7 8 9; do (eval \": <&$n\") 2>/dev/null && echo $n; done; :";
    // Input is empty rather than the host's next requests.
    let receipt = guest.sh(&format!("cat; echo end; {probe}"));
    assert_eq!(receipt.stdout.bytes, b"end\n");
    // Positive control: the probe does notice an open descriptor.
    let receipt = guest.sh(&format!("exec 5</dev/null; {probe}"));
    assert_eq!(receipt.stdout.bytes, b"5\n");
    guest.client.ping().unwrap();
}

#[test]
fn unusable_commands_are_errors_and_the_session_continues() {
    let mut guest = Guest::boot();
    let argv = |argv: &[&str]| ExecCommand {
        argv: argv.iter().map(|&arg| arg.to_owned()).collect(),
        ..sh("")
    };
    assert_eq!(guest.error_code(argv(&[])), ErrorCode::InvalidCommand);
    assert_eq!(
        guest.error_code(ExecCommand {
            timeout_ms: 0,
            ..sh("true")
        }),
        ErrorCode::InvalidCommand
    );
    for bad in [
        argv(&["/nonexistent/program"]),
        argv(&["/bin/echo", "a\0b"]),
        ExecCommand {
            cwd: Some("/nonexistent".into()),
            ..sh("true")
        },
    ] {
        assert_eq!(guest.error_code(bad), ErrorCode::SpawnFailed);
    }
    assert_eq!(guest.sh("true").exit, Exit::Exited { code: 0 });
}

#[test]
fn command_runs_in_the_requested_directory() {
    let mut guest = Guest::boot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap();
    let receipt = guest
        .client
        .exec(ExecCommand {
            cwd: Some(path.clone()),
            ..sh("pwd -P; echo x > made")
        })
        .unwrap();
    let mut expected = path.as_os_str().as_bytes().to_vec();
    expected.push(b'\n');
    assert_eq!(receipt.stdout.bytes, expected);
    assert_eq!(fs::read(path.join("made")).unwrap(), b"x\n");
    assert_eq!(guest.sh("pwd").stdout.bytes, b"/\n");
}

#[test]
fn response_that_does_not_fit_is_replaced_by_an_error() {
    // Withheld names are repeated in the receipt, next to the output. The client
    // would not send this one.
    let name = format!("LD_{}", "x".repeat(MAX_FRAME_LEN - 4096));
    let command = ExecCommand {
        env: env(&[(&name, "")]),
        ..sh("head -c 65536 /dev/zero | tr '\\0' z")
    };
    let mut input = Vec::new();
    write_frame(&mut input, &Request::Exec { id: 1, command }).unwrap();
    write_frame(&mut input, &Request::Ping { id: 2 }).unwrap();
    let (responses, _) = raw_session(&input);
    assert!(
        matches!(
            responses[1..],
            [
                Response::Error {
                    id: Some(1),
                    code: ErrorCode::ResponseTooLong,
                    ..
                },
                Response::Pong { id: 2 }
            ]
        ),
        "{:?}",
        &responses[1..]
    );
}

/// Speak to the supervisor without the client, which only sends valid requests.
fn raw_session(input: &[u8]) -> (Vec<Response>, ExitStatus) {
    let mut process = spawn_init();
    process.stdin.take().unwrap().write_all(input).unwrap();
    let mut stdout = process.stdout.take().unwrap();
    let mut responses = Vec::new();
    while let Some(payload) = read_frame(&mut stdout).unwrap() {
        responses.push(Response::decode(&payload).unwrap());
    }
    (responses, process.wait().unwrap())
}

#[test]
fn malformed_requests_are_answered_and_the_next_one_is_served() {
    let mut input = b"\0\0\0\x03{\"x".to_vec();
    // There is no such request.
    write_frame(&mut input, &b"\xf0\0\0\0\0\0\0\0\x05"[..]).unwrap();
    write_frame(&mut input, &Request::Ping { id: 6 }).unwrap();
    let (responses, status) = raw_session(&input);
    assert_eq!(responses.len(), 4, "{responses:?}");
    assert!(matches!(responses[0], Response::Ready { .. }));
    for (response, expected_id) in [(&responses[1], None), (&responses[2], Some(5))] {
        assert!(
            matches!(response, Response::Error { id, code: ErrorCode::Malformed, .. } if *id == expected_id),
            "{response:?}"
        );
    }
    assert_eq!(responses[3], Response::Pong { id: 6 });
    // The host closing the connection between frames is a regular end.
    assert!(status.success());
}

#[test]
fn broken_framing_ends_the_session_without_running_anything_more() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("marker");
    let touch = Request::Exec {
        id: 1,
        command: ExecCommand {
            argv: vec!["/usr/bin/touch".into(), marker.to_str().unwrap().into()],
            ..sh("")
        },
    };
    let mut valid = Vec::new();
    write_frame(&mut valid, &touch).unwrap();

    let mut oversized = u32::MAX.to_be_bytes().to_vec();
    oversized.extend(&valid);
    let truncated = &valid[..valid.len() - 1];
    for input in [oversized.as_slice(), truncated] {
        let (responses, status) = raw_session(input);
        assert!(
            matches!(
                responses[..],
                [
                    Response::Ready { .. },
                    Response::Error {
                        id: None,
                        code: ErrorCode::Desynchronized,
                        ..
                    }
                ]
            ),
            "{responses:?}"
        );
        assert!(!status.success());
        assert!(!marker.exists());
    }
    // Positive control: intact, the same request does run.
    let (responses, status) = raw_session(&valid);
    assert!(matches!(responses[1], Response::Exit { id: 1, .. }));
    assert!(status.success());
    assert!(marker.exists());
}

#[test]
fn shutdown_is_acknowledged_and_ends_the_supervisor() {
    let mut process = spawn_init();
    let mut reader = process.stdout.take().unwrap();
    let mut writer = process.stdin.take().unwrap();
    let ping = Request::Ping { id: 1 };
    for request in [&ping, &Request::Shutdown { id: 1 }, &ping] {
        write_frame(&mut writer, request).unwrap();
    }
    // `writer` stays open, so only the request can be the reason to stop.
    let mut responses = Vec::new();
    while let Some(payload) = read_frame(&mut reader).unwrap() {
        responses.push(Response::decode(&payload).unwrap());
    }
    assert_eq!(
        responses[1..],
        [Response::Pong { id: 1 }, Response::ShuttingDown { id: 1 }]
    );
    assert!(process.wait().unwrap().success());
}

#[test]
fn serial_device_carries_control_characters_unchanged() {
    // A terminal, like the guest's /dev/hvc0. Unless it is switched to raw mode
    // it echoes requests and mangles the frame lengths used below.
    let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&controller).unwrap();
    unlockpt(&controller).unwrap();
    let name = ptsname(&controller, Vec::new()).unwrap();
    let device = Path::new(OsStr::from_bytes(name.to_bytes()));
    let mut process = Command::new(INIT)
        .arg(device)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();

    let controller = File::from(controller);
    let (tx, rx) = mpsc::channel();
    // On another thread, because mangled frames can make both sides wait.
    let session = thread::spawn(move || {
        let mut client = Client::connect(controller.try_clone().unwrap(), controller).unwrap();
        // Every value of the low byte of the length, which includes ^C, ^D, ^Z,
        // CR, LF and XOFF.
        for len in 0..=255 {
            let argument = "x".repeat(len);
            let receipt = client
                .exec(ExecCommand {
                    argv: vec!["/bin/echo".into(), argument.clone()],
                    ..sh("")
                })
                .unwrap();
            assert_eq!(receipt.stdout.bytes, format!("{argument}\n").as_bytes());
        }
        client.shutdown().unwrap();
        tx.send(()).unwrap();
    });
    let finished = rx.recv_timeout(Duration::from_secs(20));
    if finished.is_err() {
        process.kill().unwrap();
    }
    let status = process.wait().unwrap();
    finished.expect("the session failed or got stuck");
    session.join().unwrap();
    assert!(status.success());
}

#[test]
fn unusable_device_is_an_error() {
    let mut process = Command::new(INIT)
        .arg("/nonexistent/device")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = String::new();
    process
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(!process.wait().unwrap().success());
    assert!(stderr.contains("/nonexistent/device"), "{stderr}");
}

/// Open `path` as a descriptor of at least `min` that children inherit, as a
/// careless parent shell does with `exec 3<file`.
fn inheritable(path: &Path, min: i32) -> OwnedFd {
    let file = File::open(path).unwrap();
    let fd = fcntl_dupfd_cloexec(&file, min).unwrap();
    fcntl_setfd(&fd, FdFlags::empty()).unwrap();
    fd
}

#[test]
fn commands_do_not_inherit_what_the_parent_of_the_supervisor_had_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret");
    fs::write(&path, "sentinel-of-the-parent").unwrap();
    // One where shells put them, and one far beyond.
    let leaked = [inheritable(&path, 3), inheritable(&path, 200)];
    let mut guest = Guest::boot();
    for fd in &leaked {
        let read = format!("cat /dev/fd/{}", fd.as_raw_fd());
        // Positive control: other children of this process do inherit it.
        let output = Command::new("/bin/sh").args(["-c", &read]).output();
        assert_eq!(output.unwrap().stdout, b"sentinel-of-the-parent");
        // Reading has moved the offset, which all of them share.
        rustix::fs::seek(fd, rustix::fs::SeekFrom::Start(0)).unwrap();

        let receipt = guest.sh(&read);
        assert_ne!(receipt.exit, Exit::Exited { code: 0 }, "{read} worked");
        assert_eq!(receipt.stdout.bytes, b"");
    }

    // A command has its three streams, and whatever `ls` opens itself.
    let open = guest.sh("ls /dev/fd").stdout.bytes;
    let open: Vec<i32> = String::from_utf8(open)
        .unwrap()
        .lines()
        .map(|fd| fd.parse().unwrap())
        .collect();
    assert!(open.starts_with(&[0, 1, 2]), "{open:?}");
    assert!(open.iter().all(|&fd| fd <= 4), "{open:?}");
    // The supervisor kept its own connection, or none of this would have worked.
    guest.client.ping().unwrap();
}
