// SPDX-License-Identifier: Apache-2.0
//! What a program has to do, as a file that people and programs can read.
//!
//! Each line is a test with four parts between bars: a name, arguments between spaces, the
//! exit code, and what is printed, where `\n`, `\p` and `\\` stand for a new line, a bar
//! and a backslash. Lines that are empty or start with `#` are skipped.
//!
//! ```text
//! two numbers|7 3|0|3 7\n
//! ```

use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Test<'a> {
    pub name: &'a [u8],
    /// Each with a zero at the end, as programs get them.
    pub args: Vec<u8>,
    pub exit: u64,
    pub output: Vec<u8>,
}

/// All tests in a file. Fails with the number of the first line that is none, and if there
/// are no tests at all: that nothing was tested must not look like a success.
pub fn parse(file: &[u8]) -> Result<Vec<Test<'_>>, usize> {
    let mut tests = Vec::new();
    let mut last = 0;
    for (n, line) in file.split(|&b| b == b'\n').enumerate() {
        last = n + 1;
        if !line.is_empty() && !line.starts_with(b"#") {
            tests.push(test(line).ok_or(last)?);
        }
    }
    if tests.is_empty() {
        return Err(last);
    }
    Ok(tests)
}

/// Whether `read` returns exactly this, in however many pieces, and then nothing more.
pub fn is_output<E>(
    expected: &[u8],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, E>,
) -> Result<bool, E> {
    // With one byte more than there should be, whatever follows is found, too.
    let mut printed = alloc::vec![0; expected.len() + 1];
    let mut len = 0;
    while len < printed.len() {
        match read(&mut printed[len..])? {
            0 => break,
            // If this is more than there was room for, it is not what was expected, either.
            more => len = len.saturating_add(more).min(printed.len()),
        }
    }
    Ok(printed[..len] == *expected)
}

fn test(line: &[u8]) -> Option<Test<'_>> {
    let mut parts = line.split(|&b| b == b'|');
    let (name, words, exit, output) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if name.is_empty() || parts.next().is_some() {
        return None;
    }
    // It would end an argument early, and what follows would be another one.
    if words.contains(&0) {
        return None;
    }
    let mut args = Vec::new();
    for word in words.split(|&b| b == b' ').filter(|w| !w.is_empty()) {
        args.extend(word);
        args.push(0);
    }
    let exit = str::from_utf8(exit).ok()?.parse().ok()?;
    let mut bytes = output.iter();
    let mut output = Vec::new();
    while let Some(&byte) = bytes.next() {
        output.push(match byte {
            b'\\' => match bytes.next()? {
                b'n' => b'\n',
                b'p' => b'|',
                b'\\' => b'\\',
                _ => return None,
            },
            byte => byte,
        });
    }
    Some(Test {
        name,
        args,
        exit,
        output,
    })
}
