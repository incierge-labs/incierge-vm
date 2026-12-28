// SPDX-License-Identifier: Apache-2.0
//! A domain: a process with one machine. Only the supervisor starts it.

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [role, kernel] = &args[..] else {
        eprintln!("usage: ivm-domain (management|worker|verifier) KERNEL");
        return ExitCode::from(2);
    };
    match ivm_supervisor::machine::serve(role, Path::new(kernel)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ivm-domain: {error}");
            ExitCode::FAILURE
        }
    }
}
