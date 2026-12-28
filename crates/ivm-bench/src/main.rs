// SPDX-License-Identifier: Apache-2.0
//! `ivm-bench`: measure and attack the stack. See `scripts/bench.sh`.
#![forbid(unsafe_code)]

use std::fs;
use std::process::ExitCode;

use ivm_bench::{Result, Samples};

const USAGE: &str = "\
usage: ivm-bench KERNEL [--json FILE] [--readme FILE]
  KERNEL         ELF file of ivm-guest-kernel
  --json FILE    write the results there; without this, they are printed
  --readme FILE  update the results in FILE

Needs entitlements.plist. Exits with an error if any attack is not blocked.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("ivm-bench: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Returns whether all attacks were blocked.
fn run(args: &[String]) -> Result<bool> {
    let [kernel, options @ ..] = args else {
        return Err(USAGE.into());
    };
    let (mut json, mut readme) = (None, None);
    let (pairs, rest) = options.as_chunks();
    for [option, file] in pairs {
        match option.as_str() {
            "--json" => json = Some(file),
            "--readme" => readme = Some(file),
            _ => return Err(USAGE.into()),
        }
    }
    if !rest.is_empty() {
        return Err(USAGE.into());
    }

    let report = ivm_bench::run(&fs::read(kernel)?, Samples::FULL)?;
    let text = serde_json::to_string_pretty(&report)? + "\n";
    match json {
        Some(file) => fs::write(file, text)?,
        None => print!("{text}"),
    }
    if let Some(file) = readme {
        let updated = report.update(&fs::read_to_string(file)?);
        fs::write(file, updated.ok_or("the README has no place for results")?)?;
    }
    eprintln!("{}", report.markdown());
    for control in report.controls.iter().filter(|c| !c.passed()) {
        eprintln!("NOT BLOCKED: {}: {}", control.name, control.evidence);
    }
    Ok(report.controls.iter().all(|c| c.passed()))
}
