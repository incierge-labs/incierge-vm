// SPDX-License-Identifier: Apache-2.0
//! `cc <output> <source>...`: compiles sources in the workspace, together with the runtime
//! `/lib/rt.c`. See [`ivm_guest_user::cc`] for the language.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;

use ivm_guest_user::cc::compile;
use ivm_guest_user::sys::{self, Args};
use ivm_guest_user::{main, println};

const RUNTIME: &[u8] = b"/lib/rt.c";

main!(run);

fn run(args: Args) -> u64 {
    let mut args = args.iter();
    let output = args.next().unwrap_or_default();
    let mut paths = alloc::vec![RUNTIME];
    paths.extend(args);
    if paths.len() < 2 {
        println!("usage: cc <output> <source>...");
        return 2;
    }
    let mut files = Vec::new();
    for path in &paths {
        match sys::read(path) {
            Ok(file) => files.push(file),
            Err(error) => {
                println!("cc: {}: {error:?}", path.escape_ascii());
                return 2;
            }
        }
    }
    let files: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let program = match compile(&files) {
        Ok(program) => program,
        Err(error) => {
            println!("{}:{error}", paths[error.file].escape_ascii());
            return 1;
        }
    };
    if let Err(error) = sys::replace(output, &program) {
        println!("cc: {}: {error:?}", output.escape_ascii());
        return 2;
    }
    0
}
