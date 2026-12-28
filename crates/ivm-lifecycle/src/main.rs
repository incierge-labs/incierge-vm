// SPDX-License-Identifier: Apache-2.0
//! `ivm-fleet`: a lifecycle manager in a process of its own, and its workers.
#![forbid(unsafe_code)]

use std::error::Error;
use std::io;
use std::process::ExitCode;

use ivm_lifecycle::{host, worker};

const USAGE: &str = "\
usage: ivm-fleet run
       ivm-fleet worker KERNEL HEAP REGISTRY

`run` is for a supervisor, which gives it orders on its standard input and gets reports
on its standard output, both in binary frames, see `ivm_lifecycle::host`. It goes on
where the last one has stopped, and ends when no job can go on by itself. `worker` is
for the manager only. Operators submit jobs to `ivm-server`.

Needs entitlements.plist.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["run"] => run(),
        ["worker", kernel, heap, registry] => heap
            .parse()
            .map_err(Into::into)
            .and_then(|heap| Ok(worker::serve(kernel.as_ref(), heap, registry.as_ref())?)),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ivm-fleet: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let worker = vec![std::env::current_exe()?, "worker".into()];
    host::serve(io::stdin(), &mut io::stdout().lock(), worker)
}
