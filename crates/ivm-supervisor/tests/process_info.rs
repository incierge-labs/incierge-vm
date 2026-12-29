// SPDX-License-Identifier: Apache-2.0
//! Exercise the same libSystem operations in a domain and an unrestricted child.

use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;
use std::process::{self, Command};

use ivm_supervisor::sandbox::Sandbox;

fn task_info(pid: u32) -> io::Result<()> {
    let mut info = MaybeUninit::<libc::proc_taskinfo>::uninit();
    let size = size_of_val(&info) as libc::c_int;
    // SAFETY: the output buffer is the type and size required by PROC_PIDTASKINFO.
    let len = unsafe {
        libc::proc_pidinfo(
            pid as libc::pid_t,
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    assert_eq!(len, size);
    Ok(())
}

fn lookup(name: &CStr) -> i32 {
    unsafe extern "C" {
        static bootstrap_port: libc::mach_port_t;
        fn bootstrap_look_up(
            port: libc::mach_port_t,
            name: *const libc::c_char,
            service: *mut libc::mach_port_t,
        ) -> libc::kern_return_t;
    }
    let mut service = 0;
    // SAFETY: libSystem initializes the bootstrap port, the name is terminated
    // and the output port is writable. This child exits after the lookups.
    unsafe { bootstrap_look_up(bootstrap_port, name.as_ptr(), &mut service) }
}

#[test]
fn a_domain_can_measure_itself_but_not_its_supervisor() {
    const PARENT: &str = "IVM_TEST_PARENT_PID";
    const BOOTSTRAP_NOT_PRIVILEGED: i32 = 1100;
    if let Ok(pid) = std::env::var(PARENT) {
        let parent = pid.parse().unwrap();
        assert_ne!(parent, process::id());
        task_info(process::id()).unwrap();
        let confined = std::env::var_os("IVM_TEST_CONFINED").is_some();
        if confined {
            let error = task_info(parent).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        } else {
            task_info(parent).unwrap();
        }
        // Even the directory helper required by VZ is unavailable in a regular domain.
        for name in [c"com.apple.system.logger", c"com.apple.bsd.dirhelper"] {
            let expected = if confined {
                BOOTSTRAP_NOT_PRIVILEGED
            } else {
                0
            };
            assert_eq!(lookup(name), expected, "{name:?}");
        }
        process::exit(42);
    }
    let dir = tempfile::tempdir().unwrap();
    let scratch = dir.path().join("scratch");
    std::fs::create_dir(&scratch).unwrap();
    let sandbox = Sandbox {
        root: dir.path().into(),
        scratch,
        readable: Vec::new(),
    };
    let program = std::env::current_exe().unwrap();
    let mut confined = sandbox.command(&program, &[]).unwrap();
    confined.env("IVM_TEST_CONFINED", "1");
    let mut control = Command::new(&program);
    control.env_clear();
    for mut child in [control, confined] {
        let output = child
            .args([
                "--exact",
                "a_domain_can_measure_itself_but_not_its_supervisor",
                "--nocapture",
            ])
            .env(PARENT, process::id().to_string())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(42), "{output:?}");
    }
}
