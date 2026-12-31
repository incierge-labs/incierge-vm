// SPDX-License-Identifier: Apache-2.0
//! Tests that run guests on the real `Virtualization.framework`. Each worker
//! runs from a private copy signed with the repository's `entitlements.plist`.

use std::ffi::{CStr, CString, c_void};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::mpsc;
use std::sync::{Barrier, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use ivm_driver::vz::{self, SerialPort, StopReason, VzConfig, VzDisk, VzError, VzMachine, VzState};
use tempfile::TempDir;

// Exercise the C contract directly, using the same declarations as the safe driver.
#[allow(dead_code)]
#[path = "../src/vz/sys.rs"]
mod sys;

const MIB: u64 = 1 << 20;
const IMAGE_SIZE: usize = 0x10000;
/// Far more than anything here takes.
const LONG: Duration = Duration::from_secs(20);
/// Long enough for something that should not happen to happen.
const SHORT: Duration = Duration::from_millis(300);

std::arch::global_asm!(include_str!("vz_guests/echo.s"));

/// The guest in `vz_guests/echo.s`.
fn echo_guest() -> Vec<u8> {
    #[allow(improper_ctypes)]
    unsafe extern "C" {
        static vz_echo_start: [u8; 0];
        static vz_echo_end: [u8; 0];
    }
    // SAFETY: the symbols delimit the assembled guest, which is never written.
    let code = unsafe {
        let start = vz_echo_start.as_ptr();
        let len = vz_echo_end.as_ptr().offset_from(start);
        std::slice::from_raw_parts(start, len.try_into().unwrap())
    };
    let mut image = code.to_vec();
    assert!(image.len() < 0x1000, "code overlaps its queues");
    image.resize(IMAGE_SIZE, 0);
    image
}

/// A guest that does nothing, forever: the echo guest with its first
/// instruction replaced by a branch to itself.
fn idle_guest() -> Vec<u8> {
    let mut image = echo_guest();
    image[..4].copy_from_slice(&0x1400_0000_u32.to_le_bytes());
    image
}

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::write(&path, content).unwrap();
        path
    }

    fn config(&self, kernel: &[u8]) -> VzConfig {
        VzConfig {
            kernel: self.file("kernel", kernel),
            initrd: None,
            command_line: String::new(),
            disk: None,
            vcpus: 1,
            memory_bytes: 128 * MIB,
        }
    }
}

/// Run a blocking read on another thread so that a failure is not a hang.
fn within<T: Send + 'static>(
    timeout: Duration,
    read: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || tx.send(read()));
    rx.recv_timeout(timeout).ok()
}

fn read_exact(port: &SerialPort, len: usize) -> Vec<u8> {
    let mut output = port.output.try_clone().unwrap();
    within(LONG, move || {
        let mut bytes = vec![0; len];
        output.read_exact(&mut bytes).unwrap();
        bytes
    })
    .expect("no output from the guest")
}

/// Everything still in the pipe, once the machine has been dropped.
fn read_rest(mut port: SerialPort) -> Vec<u8> {
    within(LONG, move || {
        let mut bytes = Vec::new();
        port.output.read_to_end(&mut bytes).unwrap();
        bytes
    })
    .expect("the guest's end of the pipe is still open")
}

fn rejected(config: &VzConfig) -> String {
    match VzMachine::new(config) {
        Err(VzError::InvalidConfiguration(message)) => message,
        other => panic!("expected a rejected configuration, got {other:?}"),
    }
}

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
}

fn sign(exe: &Path) {
    let plist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../entitlements.plist");
    run(Command::new("/usr/bin/codesign")
        .args(["--sign", "-", "--force", "--entitlements"])
        .arg(plist)
        .arg(exe));
    run(Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(exe));
}

/// Keep descriptor allocation and process limits independent of the test runner.
fn isolated(name: &str, limit_files: bool, test: impl FnOnce()) {
    const CHILD: &str = "IVM_VZ_ISOLATED_TEST";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        test();
        // Distinguish running the control from a filter matching no tests.
        std::process::exit(42);
    }
    // Serialize in the parent. A per-child mutex cannot limit concurrent VMs.
    static LOCK: Mutex<()> = Mutex::new(());
    let _serial = LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    // Cargo can launch an unentitled binary from a shared target directory.
    // Sign only a fresh inode, before exec and before lowering the fd limit.
    let dir = TempDir::new().unwrap();
    let exe = dir.path().join("vz");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    sign(&exe);
    let mut command = if limit_files {
        let mut shell = Command::new("/bin/sh");
        shell
            .args(["-c", r#"ulimit -S -n 128 && exec "$@""#, "vz-limit"])
            .arg(exe);
        shell
    } else {
        Command::new(exe)
    };
    let mut child = command
        .args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env(CHILD, name)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(42), "{name}: {status}");
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().unwrap();
            panic!("{name} timed out");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Debug)]
struct RawMachine(*mut sys::Machine);

impl RawMachine {
    fn create(config: &VzConfig, input: RawFd, output: RawFd) -> Result<Self, (i32, String)> {
        let kernel = CString::new(config.kernel.as_os_str().as_bytes()).unwrap();
        let spec = sys::Spec {
            kernel_path: kernel.as_ptr(),
            initrd_path: ptr::null(),
            command_line: c"".as_ptr(),
            disk_path: ptr::null(),
            disk_read_only: false,
            vcpus: config.vcpus,
            memory_bytes: config.memory_bytes,
            serial_read_fd: input,
            serial_write_fd: output,
            identity_path: ptr::null(),
        };
        let mut machine = ptr::null_mut();
        let mut error = ptr::null_mut();
        // SAFETY: all pointers remain valid for this synchronous call. The C bridge
        // accepts integer descriptors and reports invalid ones as argument errors.
        let status = unsafe { sys::ivm_vz_machine_create(&spec, &mut machine, &mut error) };
        if status == sys::OK {
            assert!(!machine.is_null() && error.is_null());
            return Ok(Self(machine));
        }
        assert!(machine.is_null() && !error.is_null());
        // SAFETY: the bridge transfers this terminated string to the caller on failure.
        let message = unsafe {
            let message = CStr::from_ptr(error).to_string_lossy().into_owned();
            sys::ivm_vz_string_free(error);
            message
        };
        Err((status, message))
    }
}

impl Drop for RawMachine {
    fn drop(&mut self) {
        // SAFETY: this is the only owner and all synchronous operations have finished.
        unsafe { sys::ivm_vz_machine_destroy(self.0) }
    }
}

// Keep the libtest name and the child's exact filter in sync.
macro_rules! vz_test {
    ($name:ident, $body:block) => {
        #[test]
        fn $name() {
            isolated(stringify!($name), false, || $body);
        }
    };
}

vz_test!(guest_exchanges_bytes_with_the_host_over_the_wired_pipes, {
    let fixture = Fixture::new();
    let (machine, mut port) = VzMachine::new(&fixture.config(&echo_guest())).unwrap();
    machine.start().unwrap();

    port.input.write_all(b"Hello").unwrap();
    // Changed by the guest, so not looped back by the host.
    assert_eq!(read_exact(&port, 5), b"hELLO");
    port.input.write_all(b"again").unwrap();
    assert_eq!(read_exact(&port, 5), b"AGAIN");
    assert_eq!(machine.wait(Duration::ZERO), None);

    port.input.write_all(b"x\0").unwrap();
    assert_eq!(machine.wait(LONG), Some(StopReason::Guest));
    assert_eq!(machine.state(), VzState::Stopped);
    drop(machine);
    assert_eq!(read_rest(port), b"X ");
});

vz_test!(guests_do_not_share_a_serial_port, {
    let fixture = Fixture::new();
    let config = fixture.config(&echo_guest());
    let (a, mut a_port) = VzMachine::new(&config).unwrap();
    let (b, mut b_port) = VzMachine::new(&config).unwrap();
    a.start().unwrap();
    b.start().unwrap();
    a_port.input.write_all(b"a\0").unwrap();
    assert_eq!(a.wait(LONG), Some(StopReason::Guest));
    assert_eq!(b.wait(SHORT), None);
    b_port.input.write_all(b"b\0").unwrap();
    assert_eq!(b.wait(LONG), Some(StopReason::Guest));
    drop((a, b));
    let outputs = [a_port, b_port].map(read_rest);
    assert_eq!(outputs, [b"A ", b"B "]);
});

vz_test!(paused_guest_makes_no_progress_until_resumed, {
    let fixture = Fixture::new();
    let (machine, mut port) = VzMachine::new(&fixture.config(&echo_guest())).unwrap();
    machine.start().unwrap();
    port.input.write_all(b"up").unwrap();
    assert_eq!(read_exact(&port, 2), b"UP");

    machine.pause().unwrap();
    assert_eq!(machine.state(), VzState::Paused);
    port.input.write_all(b"\0").unwrap();
    assert_eq!(machine.wait(SHORT), None);
    machine.resume().unwrap();
    assert_eq!(machine.wait(LONG), Some(StopReason::Guest));
});

vz_test!(host_stops_a_guest_that_never_exits, {
    let fixture = Fixture::new();
    let (machine, _port) = VzMachine::new(&fixture.config(&idle_guest())).unwrap();
    machine.start().unwrap();
    assert_eq!(machine.wait(SHORT), None);
    assert_eq!(machine.state(), VzState::Running);
    machine.stop().unwrap();
    assert_eq!(machine.wait(LONG), Some(StopReason::Host));
    assert_eq!(machine.state(), VzState::Stopped);
});

vz_test!(operations_invalid_in_the_current_state_are_errors, {
    let fixture = Fixture::new();
    let (machine, _port) = VzMachine::new(&fixture.config(&idle_guest())).unwrap();
    let invalid = |result| matches!(result, Err(VzError::InvalidState(_)));
    assert!(invalid(machine.stop()));
    assert!(invalid(machine.pause()));
    machine.start().unwrap();
    assert!(invalid(machine.start()));
    assert!(invalid(machine.resume()));
    // None of that disturbed the machine.
    assert_eq!(machine.state(), VzState::Running);
});

vz_test!(dropping_a_running_machine_closes_the_guest_ends_of_the_pipes, {
    let fixture = Fixture::new();
    let (machine, mut port) = VzMachine::new(&fixture.config(&idle_guest())).unwrap();
    machine.start().unwrap();

    let mut output = port.output.try_clone().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || tx.send(output.read(&mut [0; 1]).unwrap()));
    // While the machine exists the pipes are open: a read blocks.
    assert!(rx.recv_timeout(SHORT).is_err());
    port.input.write_all(b"ignored").unwrap();

    drop(machine);
    assert_eq!(rx.recv_timeout(LONG), Ok(0));
    let error = port.input.write_all(b"x").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
});

vz_test!(validation_enforces_the_limits_of_the_framework, {
    let fixture = Fixture::new();
    assert!(vz::is_supported());
    let limits = vz::limits();
    let valid = fixture.config(&idle_guest());
    let with = |vcpus, memory_bytes| VzConfig {
        vcpus,
        memory_bytes,
        ..valid.clone()
    };

    for (vcpus, memory) in [
        (limits.min_vcpus, limits.min_memory_bytes),
        (limits.max_vcpus, limits.max_memory_bytes),
    ] {
        VzMachine::new(&with(vcpus, memory)).unwrap();
    }
    for (vcpus, memory) in [
        (limits.min_vcpus - 1, valid.memory_bytes),
        (limits.max_vcpus + 1, valid.memory_bytes),
        (1, limits.min_memory_bytes - MIB),
        (1, limits.max_memory_bytes + MIB),
        (1, valid.memory_bytes + 1),
    ] {
        rejected(&with(vcpus, memory));
    }
});

#[test]
fn writable_attachments_use_host_caching_and_full_synchronization() {
    let fixture = Fixture::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let check = fixture.dir.path().canonicalize().unwrap().join("check");
    run(Command::new("/usr/bin/xcrun")
        .current_dir(root.join("swift/vz-bridge"))
        .args([
            "swiftc",
            "-swift-version",
            "6",
            "-warnings-as-errors",
            "-I",
            "include",
            "Sources/Configuration.swift",
            "Tests/main.swift",
            "-o",
        ])
        .arg(&check));
    sign(&check);
    run(Command::new(&check)
        .arg(fixture.dir.path().join("disk"))
        .arg(fixture.file("kernel", &idle_guest())));
}

vz_test!(boot_files_and_disks_must_be_usable, {
    let fixture = Fixture::new();
    let valid = fixture.config(&idle_guest());
    let disk = |path: &Path| VzConfig {
        disk: Some(VzDisk {
            path: path.to_owned(),
            read_only: false,
        }),
        ..valid.clone()
    };

    let image = fixture.file("disk", &[]);
    File::options()
        .write(true)
        .open(&image)
        .unwrap()
        .set_len(MIB)
        .unwrap();
    let (machine, _port) = VzMachine::new(&disk(&image)).unwrap();
    machine.start().unwrap();
    drop(machine);

    let missing = fixture.dir.path().join("missing");
    rejected(&disk(&missing));
    assert!(
        rejected(&VzConfig {
            kernel: missing.clone(),
            ..valid.clone()
        })
        .contains("No such file")
    );
    rejected(&VzConfig {
        initrd: Some(missing),
        ..valid.clone()
    });
});

vz_test!(a_file_that_is_not_a_kernel_does_not_boot, {
    let fixture = Fixture::new();
    let (machine, _port) = VzMachine::new(&fixture.config(&[0; IMAGE_SIZE])).unwrap();
    assert!(matches!(machine.start(), Err(VzError::Framework(_))));
    assert_eq!(machine.state(), VzState::Error);
    assert!(matches!(machine.wait(LONG), Some(StopReason::Error(m)) if !m.is_empty()));
});

vz_test!(swapped_pipe_ends_are_rejected, {
    let fixture = Fixture::new();
    let config = fixture.config(&idle_guest());
    let (reader, writer) = io::pipe().unwrap();
    VzMachine::with_serial(&config, &reader, &writer).unwrap();
    for result in [
        VzMachine::with_serial(&config, &writer, &writer),
        VzMachine::with_serial(&config, &reader, &reader),
    ] {
        assert!(matches!(result, Err(VzError::InvalidArgument(_))));
    }
});

/// The copy of the first descriptor gets the lowest number that is unused.
#[test]
fn a_descriptor_that_is_not_open_is_not_mistaken_for_a_copy() {
    isolated(
        "a_descriptor_that_is_not_open_is_not_mistaken_for_a_copy",
        false,
        || {
            let fixture = Fixture::new();
            let config = fixture.config(&idle_guest());
            let (socket, _peer) = UnixStream::pair().unwrap();
            VzMachine::with_serial(&config, &socket, &socket).unwrap();
            let open = socket.as_raw_fd();
            for (input_closed, name) in [(false, "serial_write_fd"), (true, "serial_read_fd")] {
                let copy = socket.try_clone().unwrap();
                let unused = copy.as_raw_fd();
                drop(copy);
                let (input, output) = if input_closed {
                    (unused, open)
                } else {
                    (open, unused)
                };
                let (status, message) = RawMachine::create(&config, input, output).unwrap_err();
                assert_eq!(status, sys::INVALID_ARGUMENT);
                const EBADF: i32 = 9; // Darwin <sys/errno.h>
                assert!(
                    message.starts_with(&format!("{name}: F_GETFL (errno {EBADF})")),
                    "{message}"
                );
                let reopened = socket.try_clone().unwrap();
                assert_eq!(reopened.as_raw_fd(), unused);
                RawMachine::create(&config, input, output).unwrap();
            }
        },
    );
}

vz_test!(a_wait_is_never_shorter_than_it_was_asked_to_be, {
    let fixture = Fixture::new();
    let (machine, _port) = VzMachine::new(&fixture.config(&idle_guest())).unwrap();
    machine.start().unwrap();
    for timeout in [Duration::from_micros(900), Duration::from_micros(20_100)] {
        let start = Instant::now();
        assert_eq!(machine.wait(timeout), None);
        assert!(start.elapsed() >= timeout);
    }
    // A wait that has no end is not one that has ended.
    thread::scope(|scope| {
        let machine = &machine;
        let waiting = [Duration::MAX, LONG].map(|t| scope.spawn(move || machine.wait(t)));
        thread::sleep(SHORT);
        machine.stop().unwrap();
        for thread in waiting {
            assert_eq!(thread.join().unwrap(), Some(StopReason::Host));
        }
    });
});

vz_test!(a_waiter_learns_of_a_stop_even_if_the_machine_is_started_again_at_once, {
    let fixture = Fixture::new();
    let (machine, _port) = VzMachine::new(&fixture.config(&idle_guest())).unwrap();
    machine.start().unwrap();
    for _ in 0..5 {
        thread::scope(|scope| {
            let waiting: Vec<_> = (0..8).map(|_| scope.spawn(|| machine.wait(LONG))).collect();
            thread::sleep(SHORT);
            machine.stop().unwrap();
            machine.start().unwrap();
            for thread in waiting {
                assert_eq!(thread.join().unwrap(), Some(StopReason::Host));
            }
        });
        // Control: the execution that has begun since has not ended.
        assert_eq!(machine.wait(Duration::ZERO), None);
    }
});

#[test]
fn a_wait_counts_time_before_registration_for_current_and_future_stops() {
    unsafe extern "C" {
        fn ivm_vz_machine_wait_observed(
            machine: *mut sys::Machine,
            timeout_ms: u64,
            before_lock: unsafe extern "C" fn(*mut c_void),
            registered: unsafe extern "C" fn(*mut c_void),
            context: *mut c_void,
            error: *mut *mut std::ffi::c_char,
        ) -> i32;
    }

    struct Control {
        machine: *mut sys::Machine,
        stop_before_lock: bool,
        registered: bool,
        stopped: bool,
    }

    impl Control {
        fn stop(&mut self) {
            // SAFETY: the owner keeps the machine alive through both callbacks.
            self.stopped =
                unsafe { sys::ivm_vz_machine_stop(self.machine, ptr::null_mut()) } == sys::OK;
        }
    }

    unsafe extern "C" fn before_lock(context: *mut c_void) {
        // SAFETY: both callbacks borrow the control in turn on the calling thread.
        let control = unsafe { &mut *context.cast::<Control>() };
        // Hold the waiter between sampling the clock and acquiring the lock.
        thread::sleep(SHORT);
        if control.stop_before_lock {
            control.stop();
        }
    }

    unsafe extern "C" fn registered(context: *mut c_void) {
        // SAFETY: as in before_lock.
        let control = unsafe { &mut *context.cast::<Control>() };
        control.registered = true;
        control.stop();
    }

    // A callback invoked under the machine lock would deadlock when stopping it.
    isolated(
        "a_wait_counts_time_before_registration_for_current_and_future_stops",
        false,
        || {
            let fixture = Fixture::new();
            let config = fixture.config(&idle_guest());
            let (reader, _input) = io::pipe().unwrap();
            let (_output, writer) = io::pipe().unwrap();
            let machine =
                RawMachine::create(&config, reader.as_raw_fd(), writer.as_raw_fd()).unwrap();
            let wait = |timeout, stop_before_lock| {
                let mut control = Control {
                    machine: machine.0,
                    stop_before_lock,
                    registered: false,
                    stopped: false,
                };
                // SAFETY: the machine and exclusive context outlive the synchronous wait.
                let reason = unsafe {
                    ivm_vz_machine_wait_observed(
                        machine.0,
                        timeout,
                        before_lock,
                        registered,
                        ptr::from_mut(&mut control).cast(),
                        ptr::null_mut(),
                    )
                };
                (reason, control.registered, control.stopped)
            };
            for stop_before_lock in [true, false] {
                for (timeout, expected) in [(100, sys::NOT_STOPPED), (20_000, sys::STOPPED_BY_HOST)]
                {
                    // SAFETY: the machine is owned here and error output is optional.
                    let status = unsafe { sys::ivm_vz_machine_start(machine.0, ptr::null_mut()) };
                    assert_eq!(status, sys::OK);
                    assert_eq!(
                        wait(timeout, stop_before_lock),
                        (expected, !stop_before_lock, true)
                    );
                    // A fresh poll sees this stop even when it takes the lock well after its deadline.
                    assert_eq!(wait(0, false), (sys::STOPPED_BY_HOST, false, false));
                }
            }
        },
    );
}

#[test]
fn a_delayed_waiter_keeps_the_first_stop_across_more_than_64_restarts() {
    unsafe extern "C" {
        fn ivm_vz_machine_wait_registered(
            machine: *mut sys::Machine,
            timeout_ms: u64,
            registered: unsafe extern "C" fn(*mut c_void),
            context: *mut c_void,
            error: *mut *mut std::ffi::c_char,
        ) -> i32;
    }

    const TIMEOUT_MS: u64 = 2_000;
    const RESTARTS: usize = 65;
    struct Control {
        machine: *mut sys::Machine,
        input: io::PipeWriter,
        cycles: usize,
        late_stop: bool,
    }

    // The same thread is held here after admission and before its semaphore wait.
    // Record progress for assertions on the Rust side of the C boundary.
    unsafe extern "C" fn delay(context: *mut c_void) {
        // SAFETY: the caller lends this control exclusively for the synchronous callback
        // and owns the machine until the enclosing wait returns. Error outputs are optional.
        unsafe {
            let control = &mut *context.cast::<Control>();
            let vm = control.machine;
            if control.cycles == RESTARTS {
                // The second wait has a zero deadline. A later stop cannot satisfy it.
                thread::sleep(Duration::from_millis(1));
                control.late_stop = sys::ivm_vz_machine_stop(vm, ptr::null_mut()) == sys::OK;
                return;
            }
            if control.input.write_all(b"\0").is_err()
                || sys::ivm_vz_machine_wait(vm, TIMEOUT_MS, ptr::null_mut())
                    != sys::STOPPED_BY_GUEST
            {
                return;
            }
            // Every later stop is by the host, strictly past the original deadline.
            thread::sleep(Duration::from_millis(TIMEOUT_MS));
            for _ in 0..RESTARTS {
                if sys::ivm_vz_machine_start(vm, ptr::null_mut()) != sys::OK
                    || sys::ivm_vz_machine_stop(vm, ptr::null_mut()) != sys::OK
                {
                    return;
                }
                control.cycles += 1;
            }
        }
    }

    isolated(
        "a_delayed_waiter_keeps_the_first_stop_across_more_than_64_restarts",
        false,
        || {
            let fixture = Fixture::new();
            let config = fixture.config(&echo_guest());
            let (reader, input) = io::pipe().unwrap();
            let (_output, writer) = io::pipe().unwrap();
            let machine =
                RawMachine::create(&config, reader.as_raw_fd(), writer.as_raw_fd()).unwrap();
            let mut control = Control {
                machine: machine.0,
                input,
                cycles: 0,
                late_stop: false,
            };
            let wait = |control: &mut Control, timeout| {
                // SAFETY: machine and context outlive both the wait and its synchronous callback.
                unsafe {
                    assert_eq!(
                        sys::ivm_vz_machine_start(machine.0, ptr::null_mut()),
                        sys::OK
                    );
                    ivm_vz_machine_wait_registered(
                        machine.0,
                        timeout,
                        delay,
                        ptr::from_mut(control).cast(),
                        ptr::null_mut(),
                    )
                }
            };
            assert_eq!(wait(&mut control, TIMEOUT_MS), sys::STOPPED_BY_GUEST);
            assert_eq!(control.cycles, RESTARTS);
            assert_eq!(wait(&mut control, 0), sys::NOT_STOPPED);
            assert!(control.late_stop);
            // SAFETY: machine is still owned here, and there is no error output.
            let current = unsafe { sys::ivm_vz_machine_wait(machine.0, 0, ptr::null_mut()) };
            assert_eq!(current, sys::STOPPED_BY_HOST);
        },
    );
}

vz_test!(machines_that_create_an_identity_together_have_the_same_one, {
    let fixture = Fixture::new();
    let config = fixture.config(&idle_guest());
    let path = |name: String| fixture.dir.path().join(name);
    let create = |identity: &Path| VzMachine::with_identity(&config, identity).unwrap();
    for n in 0..4 {
        let identity = path(format!("identity {n}"));
        let start = Barrier::new(2);
        let [a, b] = thread::scope(|scope| {
            [(); 2]
                .map(|()| {
                    scope.spawn(|| {
                        start.wait();
                        create(&identity)
                    })
                })
                .map(|thread| thread.join().unwrap())
        });
        let saved = path(format!("saved {n}"));
        a.0.start().unwrap();
        a.0.pause().unwrap();
        a.0.save(&saved).unwrap();
        a.0.stop().unwrap();
        b.0.restore(&saved).unwrap();
        assert_eq!(b.0.state(), VzState::Paused);
        assert_eq!(b.0.wait(Duration::ZERO), None);
        // Control: another identity is noticed.
        let other = create(&path(format!("other {n}")));
        other.0.restore(&saved).unwrap_err();
    }
    let left = fs::read_dir(fixture.dir.path()).unwrap();
    let names = left.map(|e| e.unwrap().file_name().into_string().unwrap());
    assert_eq!(names.filter(|name| name.starts_with('.')).count(), 0);
});

vz_test!(a_machine_that_was_not_restored_is_still_stopped, {
    let fixture = Fixture::new();
    let config = fixture.config(&idle_guest());
    let identity = fixture.dir.path().join("identity");
    let (machine, _port) = VzMachine::with_identity(&config, &identity).unwrap();
    machine.start().unwrap();
    machine.stop().unwrap();
    let invalid = fixture.file("saved", b"nothing that was saved");
    machine.restore(&invalid).unwrap_err();
    assert_eq!(machine.wait(Duration::ZERO), Some(StopReason::Host));
});

vz_test!(strings_with_interior_nul_are_rejected_not_truncated, {
    let fixture = Fixture::new();
    let config = VzConfig {
        command_line: "quiet\0init=/evil".into(),
        ..fixture.config(&idle_guest())
    };
    assert!(matches!(
        VzMachine::new(&config),
        Err(VzError::InvalidArgument(_))
    ));
});

vz_test!(neither_success_nor_failure_leaks_descriptors, {
    let fixture = Fixture::new();
    let open_fds = || fs::read_dir("/dev/fd").unwrap().count();
    let valid = fixture.config(&idle_guest());
    let invalid = VzConfig {
        vcpus: 0,
        ..valid.clone()
    };
    let (reader, _writer) = io::pipe().unwrap();
    let round = || {
        drop(VzMachine::new(&valid).unwrap());
        rejected(&invalid);
        // Both directions are checked before acquiring either copy.
        let error = VzMachine::with_serial(&valid, &reader, &reader).unwrap_err();
        assert!(matches!(error, VzError::InvalidArgument(_)));
    };
    // Whatever the framework opens once and keeps.
    round();
    let before = open_fds();
    // Positive control: the count notices descriptors that stay open.
    let held = VzMachine::new(&valid).unwrap();
    assert!(open_fds() >= before + 4);
    drop(held);
    for _ in 0..20 {
        round();
    }
    assert_eq!(open_fds(), before);
});

#[test]
fn failure_to_duplicate_the_output_releases_the_input_copy() {
    isolated(
        "failure_to_duplicate_the_output_releases_the_input_copy",
        true,
        || {
            const EMFILE: i32 = 24; // Darwin <sys/errno.h>
            let fixture = Fixture::new();
            let config = fixture.config(&idle_guest());
            let (reader, writer) = io::pipe().unwrap();
            let create = || VzMachine::with_serial(&config, &reader, &writer);
            let count = || fs::read_dir("/dev/fd").unwrap().count();
            drop(create().unwrap());
            let baseline = count();
            for _ in 0..20 {
                let mut held = Vec::new();
                loop {
                    match reader.try_clone() {
                        Ok(copy) => held.push(copy),
                        Err(e) => {
                            assert_eq!(e.raw_os_error(), Some(EMFILE));
                            break;
                        }
                    }
                }
                // Leave exactly one slot for the bridge's first F_DUPFD_CLOEXEC.
                let free = held.pop().unwrap();
                let slot = free.as_raw_fd();
                drop(free);
                let failure = create();
                let recovered = reader.try_clone();
                drop(held);
                let VzError::InvalidArgument(message) = failure.unwrap_err() else {
                    panic!("expected a descriptor error");
                };
                let expected = format!("serial_write_fd: F_DUPFD_CLOEXEC (errno {EMFILE})");
                assert!(message.starts_with(&expected), "{message}");
                assert_eq!(recovered.unwrap().as_raw_fd(), slot);
                assert_eq!(count(), baseline);
            }
            drop(create().unwrap());
            assert_eq!(count(), baseline);
        },
    );
}
