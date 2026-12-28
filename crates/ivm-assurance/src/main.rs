// SPDX-License-Identifier: Apache-2.0
//! `ivm-assurance trace generate|verify [RESULTS]` keeps the traceability matrix.
//!
//! The other commands are for the harness, which starts this program as something to kill: a
//! worker of the fleet, a machine of the supervisor, or a process that writes until it dies.

use std::collections::BTreeMap;
use std::error::Error;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ivm_assurance::trace::Matrix;
use ivm_lifecycle::journal::Journal;
use ivm_lifecycle::store::Sink;
use ivm_proto::{Epoch, TaskId, WagLedger};
use ivm_vmm::{Exit, PAGE_SIZE, Perms, Reg, Vcpu, Vm};

const USAGE: &str = "usage: ivm-assurance trace (generate | verify [RESULTS])";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["trace", "generate"] => generate(),
        ["trace", "verify"] => verify(None),
        ["trace", "verify", results] => verify(Some(results.as_ref())),
        ["worker", kernel, heap, registry] => worker(kernel, heap, registry),
        ["until-killed", what, path] => until_killed(what, path.as_ref()),
        [role @ ("management" | "worker" | "verifier"), kernel] => {
            ivm_supervisor::machine::serve(role, kernel.as_ref()).map_err(Into::into)
        }
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ivm-assurance: {e}");
            ExitCode::FAILURE
        }
    }
}

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn generate() -> Result {
    let root = ivm_assurance::repository();
    let matrix = Matrix::generate(&root)?;
    std::fs::write(Matrix::path(&root), matrix.encode())?;
    Ok(())
}

/// The gate records the executable basename in each header and its package and
/// target in a sibling file. Resolve the full basename before dropping the hash.
fn test_results(path: &Path) -> Result<String> {
    let results = std::fs::read_to_string(path)?;
    let names = match std::fs::read_to_string(path.with_file_name("artifacts.names")) {
        Ok(names) => names,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(results),
        Err(e) => return Err(e.into()),
    };
    let mut packages = BTreeMap::new();
    for line in names.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let &[name, package, target] = fields.as_slice() else {
            return Err(format!("invalid test artifact: {line}").into());
        };
        let binary = name.rsplit_once('-').map_or(name, |(binary, _)| binary);
        if (binary != target && binary != target.replace('-', "_"))
            || packages.insert(name, package).is_some()
        {
            return Err(format!("inconsistent test artifact: {line}").into());
        }
    }
    let mut qualified = String::with_capacity(results.len());
    for line in results.lines() {
        if let Some(name) = line.strip_prefix("binary ") {
            let (claimed, name) = match name.split_once('/') {
                Some((package, name)) => (Some(package), name),
                None => (None, name),
            };
            let package = packages
                .remove(name)
                .ok_or_else(|| format!("unknown or repeated test binary: {name}"))?;
            if claimed.is_some_and(|p| p != package) {
                return Err(format!("wrong package for {name}").into());
            }
            qualified.push_str(&format!("binary {package}/{name}"));
        } else {
            qualified.push_str(line);
        }
        qualified.push('\n');
    }
    Ok(qualified)
}

/// Fails unless every link of the matrix leads somewhere and, if there are `results` of a run
/// of all tests, every linked test was executed and has passed.
fn verify(results: Option<&Path>) -> Result {
    let root = ivm_assurance::repository();
    let matrix = Matrix::load(&root)?;
    let mut defects = matrix.defects(&root);
    if let Some(results) = results {
        defects.extend(matrix.not_executed(&test_results(results)?));
    }
    if !defects.is_empty() {
        return Err(format!("the matrix has defects:\n{}", defects.join("\n")).into());
    }
    println!(
        "{} requirements, {} links, 0 missing",
        matrix.requirements.len(),
        matrix.links()
    );
    // Links that lead somewhere do not make a requirement met. Say what they leave open.
    for r in matrix
        .requirements
        .iter()
        .filter(|r| !r.not_shown.is_empty())
    {
        println!("{} is only partly shown: {}", r.id, r.not_shown);
    }
    Ok(())
}

fn worker(kernel: &str, heap: &str, registry: &str) -> Result {
    let heap = heap.parse()?;
    Ok(ivm_lifecycle::worker::serve(
        kernel.as_ref(),
        heap,
        registry.as_ref(),
    )?)
}

/// Write to `path` for as long as this lives, and say after each time that it is done.
fn until_killed(what: &str, path: &Path) -> Result {
    let say = |n: u64| -> io::Result<()> {
        let mut out = io::stdout().lock();
        writeln!(out, "{n}")?;
        out.flush()
    };
    match what {
        "charge" => {
            let ledger = WagLedger::open(path)?;
            for n in 1.. {
                ledger.charge("root", 1, 0)?;
                say(n)?;
            }
        }
        "append" => {
            let journal = Journal::open::<u64>(path)?.journal;
            for n in 1.. {
                journal.wait(journal.enqueue(&n)?)?;
                say(n)?;
            }
        }
        "publish" => {
            let sink = Sink::open(path.into())?;
            for n in 1.. {
                sink.publish(&TaskId::new(format!("job-{n}"))?, Epoch::FIRST, &[7; 4096])?;
                say(n)?;
            }
        }
        "save" => return save_until_killed(path, say),
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// A machine that counts in its RAM, and is saved after each step as `path/N`.
fn save_until_killed(path: &Path, say: impl Fn(u64) -> io::Result<()>) -> Result {
    const RAM: u64 = 0x4000_0000;
    // add x1, x1, #1; str x1, [x2]; hvc #1; b .-12
    let code = [0x9100_0421u32, 0xf900_0041, 0xd400_0022, 0x17ff_fffd];
    let code: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut vm = Vm::new()?;
    vm.map_ram(RAM, 512 * PAGE_SIZE, Perms::RWX)?;
    vm.write(RAM, &code)?;
    // Enough to be interrupted while it is written.
    vm.write(RAM + 2 * PAGE_SIZE as u64, &vec![0x5a; 400 * PAGE_SIZE])?;
    let mut vcpu = Vcpu::new(&vm, RAM, RAM + PAGE_SIZE as u64)?;
    vcpu.set_reg(Reg::x(2), RAM + PAGE_SIZE as u64)?;
    for n in 1.. {
        // Only at this call has it counted and stored that. Anywhere else, there is no step to
        // save, and none to acknowledge.
        let exit = vcpu.run_once()?;
        let counted = vcpu.reg(Reg::x(1))?;
        if exit != (Exit::Hvc { imm: 1 }) || counted != n {
            return Err(format!("step {n} ended with {exit:?} at a count of {counted}").into());
        }
        let file: PathBuf = path.join(n.to_string());
        vcpu.checkpoint()?.save(&file)?;
        say(n)?;
    }
    Ok(())
}
