// SPDX-License-Identifier: Apache-2.0
//! Lines, paths and copying, without system calls. `crates/ivm-guest-init/tests/lines.rs`
//! tests this file on the host.

/// What the console has said.
#[derive(Debug, PartialEq, Eq)]
pub enum Input<'a> {
    /// Without the newline.
    Line(&'a [u8]),
    /// All of a line that is longer than the buffer has been dropped.
    TooLong,
    /// There will be no more. What was not ended by a newline is not a line.
    Closed,
}

/// Puts lines together, however they arrive.
pub struct Lines<const N: usize> {
    bytes: [u8; N],
    len: usize,
    /// So much at the start was returned the last time.
    taken: usize,
    /// The start of the current line was dropped. Kept here, as reading the rest can fail.
    is_too_long: bool,
    /// [`read`](Self::read) has returned the start of the current line, but not its end.
    is_inside: bool,
}

impl<const N: usize> Lines<N> {
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
            taken: 0,
            is_too_long: false,
            is_inside: false,
        }
    }

    /// The next line. `read` is only called if none is there already. If somebody else has
    /// begun to [read](Self::read) a line and has not come to its end, the rest of it is
    /// skipped: that is no line.
    pub fn next<E>(
        &mut self,
        mut read: impl FnMut(&mut [u8]) -> Result<usize, E>,
    ) -> Result<Input<'_>, E> {
        self.bytes.copy_within(self.taken..self.len, 0);
        self.len -= self.taken;
        self.taken = 0;
        loop {
            if let Some(end) = self.bytes[..self.len].iter().position(|&b| b == b'\n') {
                if core::mem::take(&mut self.is_inside) {
                    self.bytes.copy_within(end + 1..self.len, 0);
                    self.len -= end + 1;
                    continue;
                }
                self.taken = end + 1;
                return Ok(match core::mem::take(&mut self.is_too_long) {
                    true => Input::TooLong,
                    false => Input::Line(&self.bytes[..end]),
                });
            }
            if self.is_inside {
                self.len = 0;
            } else if self.len == N {
                self.is_too_long = true;
                self.len = 0;
            }
            match read(&mut self.bytes[self.len..])? {
                0 => return Ok(Input::Closed),
                len => self.len += len,
            }
        }
    }

    /// What follows the last line, for whoever else reads the same input. This is never more
    /// than one line, with its newline: whoever gets more would have to keep it, and what they
    /// do not need would be lost. The rest is there for the next call of this or of
    /// [`next`](Self::next). `read` is only called if nothing is there already.
    pub fn read<E>(
        &mut self,
        into: &mut [u8],
        read: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<usize, E> {
        if self.taken == self.len {
            (self.taken, self.len) = (0, 0);
            self.len = read(&mut self.bytes)?;
        }
        let rest = &self.bytes[self.taken..self.len];
        let line = rest.iter().position(|&b| b == b'\n');
        let len = line.map_or(rest.len(), |end| end + 1).min(into.len());
        into[..len].copy_from_slice(&rest[..len]);
        self.taken += len;
        if let Some(last) = into[..len].last() {
            self.is_inside = *last != b'\n';
        }
        Ok(len)
    }
}

/// A line without the carriage return that some terminals put before the newline. Whatever
/// else is at its end can belong to a text, so it stays.
pub fn without_return(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// The first word, and what follows the one blank after it, to the byte. Blanks before the
/// word do not matter.
pub fn word(text: &[u8]) -> (&[u8], &[u8]) {
    let is_blank = |b: &u8| matches!(b, b' ' | b'\t');
    let start = text.iter().position(|b| !is_blank(b));
    let text = &text[start.unwrap_or(text.len())..];
    match text.iter().position(is_blank) {
        Some(end) => (&text[..end], &text[end + 1..]),
        None => (text, b""),
    }
}

/// `path` with a zero at its end. `None` if it has one elsewhere, where the kernel would
/// take it to end, or is too long.
pub fn terminated(path: &[u8]) -> Option<[u8; 256]> {
    let mut buffer = [0; 256];
    // The last byte remains zero.
    let start = buffer[..255].get_mut(..path.len())?;
    start.copy_from_slice(path);
    (!path.contains(&0)).then_some(buffer)
}

/// The numbers between blanks, however many of those, and zeros up to `N`. `b` stands for
/// `buffer`. `None` if one of them is no number, or there are more, or none at all.
pub fn values<const N: usize>(text: &[u8], buffer: usize) -> Option<[usize; N]> {
    let words = text.split(|b| matches!(b, b' ' | b'\t'));
    let mut words = words.filter(|word| !word.is_empty()).peekable();
    words.peek()?;
    let mut values = [0; N];
    for (n, word) in words.enumerate() {
        *values.get_mut(n)? = match word {
            b"b" => buffer,
            _ => str::from_utf8(word).ok()?.parse().ok()?,
        };
    }
    Some(values)
}

/// Fill all of `buffer`, in however many pieces `read` returns that. If it returns nothing, the
/// rest would never come, and this fails with `nothing`.
pub fn fill<E>(
    mut buffer: &mut [u8],
    nothing: E,
    mut read: impl FnMut(&mut [u8]) -> Result<usize, E>,
) -> Result<(), E> {
    while !buffer.is_empty() {
        match read(buffer)? {
            0 => return Err(nothing),
            len => buffer = &mut buffer[len..],
        }
    }
    Ok(())
}

/// Pass on everything that `read` returns, until that is nothing or something fails.
pub fn copy<E>(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, E>,
    mut write: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E> {
    let mut buffer = [0; 1024];
    loop {
        match read(&mut buffer)? {
            0 => return Ok(()),
            len => write(&buffer[..len])?,
        }
    }
}
