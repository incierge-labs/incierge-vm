// SPDX-License-Identifier: Apache-2.0
//! A compiler for a small language that is a part of C, which makes executables for the
//! guest OS. It runs there, as a process, and needs nothing but memory.
//!
//! What is supported means the same as in C with `long` of 64 bits and an unsigned `char`:
//!
//! * the types `long`, `char`, `void`, pointers and arrays;
//! * functions with up to 8 parameters, prototypes, variables in and outside of functions,
//!   with initializers, and `enum` for constants. Outside of functions, these can also be the
//!   addresses of strings and of other variables there, and what is an offset away from them;
//! * `if`, `while`, `do`, `for`, `break`, `continue`, `return`, and blocks;
//! * all operators but `.` and `->`, `sizeof`, casts, strings and character constants.
//!
//! What is `const` cannot be assigned to. As compilers do for C, a pointer to it still
//! converts to one that is not.
//!
//! Everything is computed with 64 bits: numbers are `long`, and a `char` becomes one. There
//! are no `int`, `struct`, `switch`, `goto`, function pointers, or preprocessor. Whatever is
//! not supported is an error that says so.
//!
//! `syscall(number, ...)` is built in, and calls the kernel. A division by zero is a
//! breakpoint, which ends the process.
//!
//! All files of a program share one scope, as if they were one. The output depends on
//! nothing but the sources: the same ones always make the same bytes.

mod elf;
mod emit;
pub mod lex;
mod parse;
mod tree;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// What is wrong, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub file: usize,
    pub line: u32,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: error: {}", self.line, self.message)
    }
}

/// Compile files into an executable. It starts with the function
/// `start(char *args, long len)`, which must be in one of them.
pub fn compile(files: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let mut parser = parse::Parser::new();
    for (n, file) in files.iter().enumerate() {
        parser.file(n, file)?;
    }
    let program = parser.finish()?;
    let code = emit::emit(&program)?;
    Ok(elf::write(&code))
}
