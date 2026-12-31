// SPDX-License-Identifier: Apache-2.0
//! Cargo can launch an oracle test directly from a shared build directory.
//! Keep that artifact unchanged. An already entitled test runs in place.

use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};

const CODESIGN: &str = "/usr/bin/codesign";
const ENTITLEMENTS: &[u8] = include_bytes!("../../../../entitlements.plist");
const CHILD: &str = "IVM_ORACLE_SIGNED_TEST";

fn entitled(executable: &Path) -> bool {
    let display = Command::new(CODESIGN)
        .args(["--display", "--entitlements", "-", "--xml"])
        .arg(executable)
        .output()
        .expect("read test entitlements");
    let xml: String = String::from_utf8_lossy(&display.stdout)
        .split_whitespace()
        .collect();
    display.status.success() && xml.contains("<key>com.apple.security.hypervisor</key><true/>")
}

fn codesign(command: &mut Command) {
    let result = command.output().expect("run codesign");
    assert!(result.status.success(), "{result:?}");
}

fn passed_once(name: &str, stdout: &str) -> bool {
    let expected = format!("test {name} ... ok");
    let mut cases = stdout.lines().filter(|line| line.starts_with("test "));
    let Some(case) = cases.next() else {
        return false;
    };
    let Some(summary) = cases.next() else {
        return false;
    };
    case == expected
        && summary.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; ")
        && cases.next().is_none()
}

/// Return true only after libtest has executed this exact case successfully.
/// The child must have the entitlement itself, even if its parent did not.
pub(super) fn run_signed_copy(name: &str) -> bool {
    static ENTITLED: OnceLock<bool> = OnceLock::new();
    static SERIAL: Mutex<()> = Mutex::new(());
    let source = std::env::current_exe().unwrap();
    if *ENTITLED.get_or_init(|| entitled(&source)) {
        return false;
    }
    assert!(std::env::var_os(CHILD).is_none(), "missing HVF entitlement");

    // The ordinary in-process VM lock does not serialize separate processes.
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("oracle-test");
    let plist = dir.path().join("entitlements.plist");
    ivm_driver::clone_file(&source, &binary).expect("clone the oracle test on APFS");
    std::fs::write(&plist, ENTITLEMENTS).unwrap();
    codesign(
        Command::new(CODESIGN)
            .args(["--force", "--sign", "-", "--entitlements"])
            .arg(plist)
            .arg(&binary),
    );
    codesign(
        Command::new(CODESIGN)
            .args(["--verify", "--strict"])
            .arg(&binary),
    );
    let output = Command::new(&binary)
        .env(CHILD, name)
        .args(["--exact", name, "--test-threads=1"])
        .args(["--format=pretty", "--color=never"])
        .output()
        .expect("run the signed oracle test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && passed_once(name, &stdout),
        "{name} returned {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

// Derive the libtest name from the enclosing function, independently of the
// test thread name and of Cargo's original selection or concurrency options.
macro_rules! require_hvf {
    () => {{
        fn marker() {}
        let path = std::any::type_name_of_val(&marker);
        let (_, qualified) = path.split_once("::").unwrap();
        let name = qualified.strip_suffix("::marker").unwrap();
        if $crate::hardware::run_signed_copy(name) {
            return;
        }
    }};
}

pub(super) use require_hvf;
