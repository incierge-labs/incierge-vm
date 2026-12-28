// SPDX-License-Identifier: Apache-2.0
//! `ivm-compare run` compares the systems. The other commands are for the harness, which
//! starts this program as the processes that it needs: the substrates of the agents, a tool
//! server, an agent that is called, and a worker of the fleet.

use std::path::PathBuf;
use std::process::ExitCode;

use ivm_compare::{Result, outside, report, substrate};

const USAGE: &str =
    "usage: ivm-compare run [--quick] KERNEL LINUX INITRAMFS INIT OS PROBE JSON MARKDOWN
       ivm-compare initramfs INIT ARCHIVE";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ivm-compare: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[&str]) -> Result<()> {
    match args {
        ["run", "--quick", rest @ ..] => compare(rest, true),
        ["run", rest @ ..] => compare(rest, false),
        ["initramfs", init, archive] => {
            let init = std::fs::read(init)?;
            Ok(std::fs::write(archive, ivm_compare::initramfs(&init))?)
        }
        ["mcp", book] => Ok(outside::serve_mcp(book.as_ref())?),
        ["a2a", book] => Ok(outside::serve_a2a(book.as_ref())?),
        ["probe", rest @ ..] => {
            for line in ivm_compare::boundary::probe(rest) {
                println!("{line}");
            }
            Ok(())
        }
        // One of a fleet has three arguments, and one of a supervisor has one.
        ["worker", kernel, heap, registry] => Ok(ivm_lifecycle::worker::serve(
            kernel.as_ref(),
            heap.parse()?,
            registry.as_ref(),
        )?),
        [role @ ("management" | "worker" | "verifier"), kernel] => {
            Ok(ivm_supervisor::machine::serve(role, kernel.as_ref())?)
        }
        ["process" | "vz" | "linux" | "serial", ..] => Ok(substrate::serve(args)?),
        _ => Err(USAGE.into()),
    }
}

fn compare(files: &[&str], is_quick: bool) -> Result<()> {
    let [kernel, linux, initramfs, init, os, probe, json, markdown] = files else {
        return Err(USAGE.into());
    };
    let parts = ivm_compare::Parts {
        program: std::env::current_exe()?,
        kernel: std::fs::canonicalize(kernel)?,
        linux: std::fs::canonicalize(linux)?,
        initramfs: std::fs::canonicalize(initramfs)?,
        init: std::fs::canonicalize(init)?,
        os: std::fs::canonicalize(os)?,
        probe: std::fs::canonicalize(probe)?,
    };
    let report = report::measure(&parts, is_quick)?;
    let mut text = serde_json::to_string_pretty(&report)?;
    text.push('\n');
    std::fs::write(PathBuf::from(json), text)?;
    std::fs::write(PathBuf::from(markdown), report.markdown())?;
    let defects = report.defects();
    if !defects.is_empty() {
        return Err(format!("requirements are violated:\n{}", defects.join("\n")).into());
    }
    Ok(())
}
