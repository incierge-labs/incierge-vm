// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use ivm_viewer::page::Mode;
use ivm_viewer::serve::{render, serve};
use ivm_viewer::store::Store;
use ivm_viewer::{model::Model, query::Query};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "\
ivm-viewer: see what happened in an ivm ledger, and what is yours to decide

  ivm-viewer serve LEDGER [--bind 127.0.0.1:PORT]
      show LEDGER in a browser and follow it while it grows (default 127.0.0.1:7878)
  ivm-viewer snapshot-html LEDGER --out FILE
      write the same pages to one HTML file that needs no server
  ivm-viewer replay-json LEDGER [--public-mask] [--socket SOCKET] [--out FILE]
  ivm-viewer replay-html LEDGER [--public-mask] [--socket SOCKET] [--out FILE]
      authenticate with ivm doctor and reconstruct flight history (default stdout)
      --socket checks snapshot availability via read-only vm.diff at export
  ivm-viewer brief LEDGER  (alias query LEDGER now)
  ivm-viewer summary LEDGER
  ivm-viewer unified LEDGER [TASK]
  ivm-viewer why LEDGER [TASK_OR_SEQ]
  ivm-viewer reuse LEDGER [--for TASK] [--full]
  ivm-viewer graph LEDGER [TASK]
  ivm-viewer changes LEDGER AFTER_SEQ
  ivm-viewer verify LEDGER  (alias audit)
  ivm-viewer blob LEDGER SHA_OR_SEQ [ROLE] [--full]
  ivm-viewer mcp LEDGER
  Queries accept --budget BYTES and --json. blob --full writes exact bytes
  unless --json is given. Treat quoted output as data.
  ivm-viewer --help
  ivm-viewer --version

LEDGER is the budget ledger that ivm was started with. LEDGER.control is read beside it.

It answers five questions: where things stand, what has been tried, why it failed, what
can be used again, and how far the evidence can be trusted. Every body is hashed again
when it is read. What is missing, pruned or corrupted is shown as that, never as zero.

It only reads. It opens neither the operator's token nor the sealed keys, and listens
on loopback addresses only. Signatures are checked by `ivm doctor LEDGER`, not here.

While serving:
  /                  the pages
  /api/ledger.json   the same readings as JSON
  /api/agent/query?op=brief  agent queries
  /events            tells when the ledger has changed (server-sent events)
  /blob/SHA256       one body that the log names, if it is intact
";

fn open(ledger: &str) -> Result<Store, String> {
    let store = Store::beside(Path::new(ledger));
    if !store.ledger.is_file() {
        return Err(format!("{ledger} is not a ledger file"));
    }
    if !store.control.is_dir() {
        return Err(format!(
            "{} is missing. It holds the execution log of this ledger",
            store.control.display()
        ));
    }
    Ok(store)
}

/// Whether writing to `out` would touch the ledger or its control directory.
fn is_part_of(store: &Store, out: &Path) -> bool {
    let real = |p: &Path| p.canonicalize().ok();
    let folder = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let control = real(&store.control);
    let inside = |p: Option<std::path::PathBuf>| {
        p.zip(control.clone())
            .is_some_and(|(p, c)| p.starts_with(c))
    };
    inside(real(folder))
        || inside(real(out))
        || real(out).is_some_and(|p| Some(p) == real(&store.ledger))
}

fn export(store: &Store, out: &str, data: &str) -> Result<(), String> {
    if is_part_of(store, Path::new(out)) {
        return Err("destination belongs to the ledger, which is never written to".into());
    }
    let mut file = std::fs::File::options();
    file.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    file.open(out)
        .and_then(|mut f| f.write_all(data.as_bytes()))
        .map_err(|e| format!("cannot write output: {e}"))
}

fn replay(html: bool, mut args: &[&str]) -> Result<(), String> {
    let (mut ledger, mut out, mut socket, mut public) = (None, None, None, false);
    while let [arg, rest @ ..] = args {
        args = rest;
        match *arg {
            "--public-mask" if !public => public = true,
            "--out" | "--socket" => {
                let slot = if *arg == "--out" { &mut out } else { &mut socket };
                let [value, rest @ ..] = args else {
                    return Err("missing replay option value".into());
                };
                if value.starts_with('-') || slot.replace(*value).is_some() {
                    return Err("invalid or duplicate replay option".into());
                }
                args = rest;
            }
            name if !name.starts_with('-') && ledger.is_none() => ledger = Some(name),
            _ => return Err("invalid replay arguments. See --help".into()),
        }
    }
    let name = ledger.ok_or("replay requires LEDGER")?;
    let store = open(name).map_err(|_| "cannot open ledger or its control directory")?;
    let data = ivm_viewer::replay::render(&store, html, public, socket)?;
    match out {
        Some(path) => export(&store, path, &data),
        None => std::io::stdout()
            .lock()
            .write_all(data.as_bytes())
            .map_err(|e| e.to_string()),
    }
}

fn run(args: &[&str]) -> Result<(), String> {
    match args {
        ["--help" | "-h" | "help"] | ["replay-json" | "replay-html", "--help" | "-h"] => {
            print!("{HELP}")
        }
        ["--version" | "-V"] => println!("ivm-viewer {}", env!("CARGO_PKG_VERSION")),
        ["serve", ledger, rest @ ..] => {
            let bind = match rest {
                [] => "127.0.0.1:7878",
                ["--bind", bind] => bind,
                _ => return Err("serve takes LEDGER and --bind 127.0.0.1:PORT".into()),
            };
            let bind = bind
                .parse()
                .map_err(|_| format!("{bind} is not an address such as 127.0.0.1:7878"))?;
            serve(open(ledger)?, bind).map_err(|e| format!("cannot serve on {bind}: {e}"))?;
        }
        ["snapshot-html", ledger, "--out", out] | ["snapshot-html", "--out", out, ledger] => {
            let store = open(ledger)?;
            let html = render(&store, Mode::Snapshot);
            export(&store, out, &html)?;
            println!("Wrote {} bytes to {out}", html.len());
        }
        ["replay-json", args @ ..] => replay(false, args)?,
        ["replay-html", args @ ..] => replay(true, args)?,
        ["mcp" | "--mcp", ledger] => {
            ivm_viewer::protocol::mcp(open(ledger)?).map_err(|e| e.to_string())?
        }
        ["query", ledger, name, rest @ ..] | [name, ledger, rest @ ..] => {
            let store = open(ledger)?;
            let q = Query::parse(name, rest)?;
            if *name == "blob" && q.full && !rest.contains(&"--json") {
                if q.budget.is_some() {
                    return Err("raw bytes require an unlimited budget".into());
                }
                let (info, bytes) = q.blob(&Model::read(&store))?;
                let data = bytes.ok_or_else(|| info.to_string())?;
                std::io::stdout()
                    .lock()
                    .write_all(&data)
                    .map_err(|e| e.to_string())?;
            } else {
                let value = q.run(&store)?;
                println!("{value}");
                if value["ok"] == false {
                    return Err("integrity check failed".into());
                }
            }
        }
        [] => return Err("say what to do, for example `serve LEDGER`. See --help".into()),
        _ => return Err("this is not understood. See --help".into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("ivm-viewer: {why}");
            ExitCode::FAILURE
        }
    }
}
