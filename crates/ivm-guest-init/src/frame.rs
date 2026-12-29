// SPDX-License-Identifier: Apache-2.0
//! Framing: a 32-bit big-endian length, then that many bytes of a message.

use std::io::{self, ErrorKind, Read, Write};

use crate::codec::Encode;

/// Upper bound on the payload of one frame, checked before allocating for it.
pub const MAX_FRAME_LEN: usize = 1 << 20;

/// A dedicated allowance for the developer guest. Keep the limit of the
/// original transports unchanged.
pub const MAX_SERIAL_FRAME_LEN: usize = 64 << 20;

/// After any of these the position in the stream is unknown or useless, so the
/// connection cannot continue. A malformed message inside an intact frame is not
/// among them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    #[error("invalid frame length of {0} bytes")]
    BadLength(usize),
    #[error("stream ended inside a frame")]
    Truncated,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Read one frame's payload. `None` means that the stream ended between frames.
pub fn read_frame(reader: &mut impl Read) -> Result<Option<Vec<u8>>, FrameError> {
    read_limited(reader, MAX_FRAME_LEN, None)
}

/// Read the response of the developer guest. Only the request direction is paced.
pub fn read_serial_frame(reader: &mut impl Read) -> Result<Option<Vec<u8>>, FrameError> {
    read_limited(reader, MAX_SERIAL_FRAME_LEN, None)
}

pub(crate) fn read_limited(
    reader: &mut impl Read,
    limit: usize,
    mut ack: Option<&mut dyn Write>,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = [0; 4];
    let first = loop {
        match reader.read(&mut header) {
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            result => break result?,
        }
    };
    if first == 0 {
        return Ok(None);
    }
    read_all(reader, &mut header[first..])?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > limit {
        return Err(FrameError::BadLength(len));
    }
    let mut payload = vec![0; len];
    if let Some(writer) = &mut ack {
        use crate::supervisor::{SERIAL_ACK, SERIAL_CHUNK};
        // Count the length prefix too. A request whose last chunk is full
        // gets just the response after that chunk.
        let mut left = &mut payload[..];
        let mut allowance = SERIAL_CHUNK - header.len();
        while left.len() > allowance {
            let (chunk, rest) = left.split_at_mut(allowance);
            read_all(reader, chunk)?;
            writer.write_all(&[SERIAL_ACK])?;
            writer.flush()?;
            left = rest;
            allowance = SERIAL_CHUNK;
        }
        read_all(reader, left)?;
    } else {
        read_all(reader, &mut payload)?;
    }
    Ok(Some(payload))
}

/// Write `message` as one frame. Nothing is written if it is too long, or empty.
pub fn write_frame(
    writer: &mut impl Write,
    message: &(impl Encode + ?Sized),
) -> Result<(), FrameError> {
    write_limited(writer, message, MAX_FRAME_LEN)
}

/// Encode a developer-guest frame. Deliver requests to the UART in
/// [chunks](crate::supervisor::SERIAL_CHUNK), with an acknowledgment between them.
pub fn write_serial_frame(
    writer: &mut impl Write,
    message: &(impl Encode + ?Sized),
) -> Result<(), FrameError> {
    write_limited(writer, message, MAX_SERIAL_FRAME_LEN)
}

pub(crate) fn write_limited(
    writer: &mut impl Write,
    message: &(impl Encode + ?Sized),
    limit: usize,
) -> Result<(), FrameError> {
    // Anybody can implement `Encode`, and do anything to what it is given. So the header is
    // not in there, and the payload is whatever is left in the end.
    let mut payload = Vec::new();
    message.encode(&mut payload);
    let len = payload.len();
    if len == 0 || len > limit {
        return Err(FrameError::BadLength(len));
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend((len as u32).to_be_bytes());
    frame.append(&mut payload);
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

fn read_all(reader: &mut impl Read, buf: &mut [u8]) -> Result<(), FrameError> {
    reader.read_exact(buf).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => FrameError::Truncated,
        _ => e.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns one byte per call, as a slow serial line would.
    struct Trickle<'a>(&'a [u8]);

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(1);
            self.0.read(&mut buf[..len])
        }
    }

    #[test]
    fn wire_format_is_big_endian_length_then_payload() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &b"hi"[..]).unwrap();
        assert_eq!(wire, b"\0\0\0\x02hi");
    }

    /// Does not append, but replaces everything that is there.
    struct Replacing(Vec<u8>);

    impl Encode for Replacing {
        fn encode(&self, into: &mut Vec<u8>) {
            into.clear();
            into.extend_from_slice(&self.0);
        }
    }

    #[test]
    fn a_message_that_does_not_append_cannot_damage_the_header() {
        // Shorter than the header, as long, and longer.
        for len in [1, 3, 4, 5, 64] {
            let contents: Vec<u8> = (1..=len).collect();
            let (mut replaced, mut appended) = (Vec::new(), Vec::new());
            write_frame(&mut replaced, &Replacing(contents.clone())).unwrap();
            // Control: the same as from one that appends.
            write_frame(&mut appended, &contents[..]).unwrap();
            assert_eq!(replaced, appended, "{len}");
            let payload = read_frame(&mut replaced.as_slice()).unwrap().unwrap();
            assert_eq!(payload, contents);
        }
        for bad in [0, MAX_FRAME_LEN + 1] {
            let mut wire = Vec::new();
            let result = write_frame(&mut wire, &Replacing(vec![7; bad]));
            assert!(matches!(result, Err(FrameError::BadLength(len)) if len == bad));
            assert!(wire.is_empty());
        }
    }

    #[test]
    fn frames_survive_arbitrary_fragmentation() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &b"one"[..]).unwrap();
        write_frame(&mut wire, &b"2"[..]).unwrap();
        let mut reader = Trickle(&wire);
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), b"one");
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), b"2");
        assert!(read_frame(&mut reader).unwrap().is_none());
    }

    #[test]
    fn every_truncation_is_an_error_not_an_end_of_stream() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &b"abc"[..]).unwrap();
        for len in 1..wire.len() {
            assert!(
                matches!(read_frame(&mut &wire[..len]), Err(FrameError::Truncated)),
                "cut at {len}"
            );
        }
        assert!(read_frame(&mut &wire[..0]).unwrap().is_none());
    }

    #[test]
    fn length_limit_is_exact_in_both_directions() {
        let longest = vec![b'x'; MAX_FRAME_LEN + 1];
        let mut wire = Vec::new();
        write_frame(&mut wire, &longest[1..]).unwrap();
        let payload = read_frame(&mut wire.as_slice()).unwrap().unwrap();
        assert_eq!(payload.len(), MAX_FRAME_LEN);

        for bad in [&longest[..], &[]] {
            let mut wire = Vec::new();
            let result = write_frame(&mut wire, bad);
            assert!(matches!(result, Err(FrameError::BadLength(_))));
            assert!(wire.is_empty());
        }

        for len in [0, MAX_FRAME_LEN as u32 + 1, u32::MAX] {
            // Enough data follows that only the length can be the problem.
            let wire = len.to_be_bytes().into_iter().chain([b'1'; 64]);
            let wire: Vec<u8> = wire.collect();
            assert!(
                matches!(read_frame(&mut wire.as_slice()), Err(FrameError::BadLength(l)) if l == len as usize)
            );
        }
    }
}
