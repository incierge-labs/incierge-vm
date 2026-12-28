// SPDX-License-Identifier: Apache-2.0
//! What the first process of the plain Linux guest does with its input. It is built for
//! `aarch64-unknown-none` and cannot be tested there, but this part needs no system.

#[path = "../../ivm-linux-init/src/text.rs"]
mod text;

use ivm_guest_core::agent::Port;
use ivm_guest_core::line::{Line, Wire};
use text::{Input, Lines, copy, fill, terminated, values, without_return, word};

/// Returns at most `most` bytes at a time.
fn in_pieces(mut text: &[u8], most: usize) -> impl FnMut(&mut [u8]) -> Result<usize, ()> {
    move |into| {
        let len = most.min(into.len()).min(text.len());
        into[..len].copy_from_slice(&text[..len]);
        text = &text[len..];
        Ok(len)
    }
}

#[test]
fn a_line_is_one_command_however_it_arrives() {
    let long = [&[b'x'; 40][..], b"\nkeep b\n\nno end"].concat();
    let text = [b"keep a\n".as_slice(), &[b'y'; 15], b"\n", &long].concat();
    for most in 1..=text.len() {
        let mut lines = Lines::<16>::new();
        let mut read = in_pieces(&text, most);
        for expected in [
            Input::Line(b"keep a"),
            Input::Line(&[b'y'; 15]),
            Input::TooLong,
            Input::Line(b"keep b"),
            Input::Line(b""),
            Input::Closed,
        ] {
            assert_eq!(lines.next(&mut read), Ok(expected), "{most} at a time");
        }
    }
}

#[test]
fn a_failed_read_does_not_turn_the_rest_of_a_long_line_into_a_command() {
    let mut lines = Lines::<4>::new();
    let reads: [Result<&[u8], &str>; 4] = [Ok(b"yyyy"), Err("lost"), Ok(b"x\n"), Ok(b"ok\n")];
    let mut reads = reads.into_iter();
    let mut read = |into: &mut [u8]| {
        let bytes = reads.next().unwrap()?;
        into[..bytes.len()].copy_from_slice(bytes);
        Ok(bytes.len())
    };
    assert_eq!(lines.next(&mut read), Err("lost"));
    assert_eq!(lines.next(&mut read), Ok(Input::TooLong));
    // The next line is not affected.
    assert_eq!(lines.next(&mut read), Ok(Input::Line(b"ok")));
}

#[test]
fn what_was_read_together_with_a_command_is_there_for_who_reads_next() {
    let text = b"agent task 1\n=1 name reply\nrecall\n";
    for most in 1..=text.len() {
        let mut lines = Lines::<64>::new();
        let mut read = in_pieces(text, most);
        assert_eq!(lines.next(&mut read), Ok(Input::Line(b"agent task 1")));
        // The agent takes one line, a few bytes at a time.
        let mut reply = Vec::new();
        while !reply.ends_with(b"\n") {
            let mut into = [0; 1];
            assert_eq!(lines.read(&mut into, &mut read), Ok(1), "{most} at a time");
            reply.extend(into);
        }
        assert_eq!(reply, b"=1 name reply\n");
        // Nothing of that is a command, and what follows is one.
        assert_eq!(lines.next(&mut read), Ok(Input::Line(b"recall")));
        assert_eq!(lines.next(&mut read), Ok(Input::Closed));
    }
    // With nothing there, it is up to `read`.
    let mut lines = Lines::<4>::new();
    assert_eq!(lines.read(&mut [0; 4], |_| Err("lost")), Err("lost"));
}

#[test]
fn whoever_reads_next_gets_one_line_and_leaves_the_rest() {
    let text = b"agent task 1\n=1 name reply\nrecall\nkeep a\n";
    for most in 1..=text.len() {
        let mut lines = Lines::<64>::new();
        let mut read = in_pieces(text, most);
        assert_eq!(lines.next(&mut read), Ok(Input::Line(b"agent task 1")));
        // There is room for everything, but it only gets what is up to the newline.
        let mut reply = Vec::new();
        while !reply.ends_with(b"\n") {
            let mut into = [0; 256];
            let len = lines.read(&mut into, &mut read).unwrap();
            assert!(len > 0);
            reply.extend(&into[..len]);
        }
        assert_eq!(reply, b"=1 name reply\n", "{most} at a time");
        for command in [&b"recall"[..], b"keep a"] {
            let next = lines.next(&mut read);
            assert_eq!(next, Ok(Input::Line(command)), "{most} at a time");
        }
        assert_eq!(lines.next(&mut read), Ok(Input::Closed));
    }
}

#[test]
fn the_rest_of_a_line_that_somebody_has_begun_to_read_is_no_command() {
    let text = b"agent\n=1 name off\nrecall\n";
    for most in 1..=text.len() {
        for begun in 1..=b"=1 name off\n".len() {
            let mut lines = Lines::<16>::new();
            let mut read = in_pieces(text, most);
            assert_eq!(lines.next(&mut read), Ok(Input::Line(b"agent")));
            for _ in 0..begun {
                assert_eq!(lines.read(&mut [0; 1], &mut read), Ok(1));
            }
            let next = lines.next(&mut read);
            assert_eq!(
                next,
                Ok(Input::Line(b"recall")),
                "{begun}, {most} at a time"
            );
        }
    }
}

/// The console of the guest, with everything that is sent to it.
struct Terminal<'a, R>(&'a mut Lines<1024>, R);

impl<R: FnMut(&mut [u8]) -> Result<usize, ()>> Wire for Terminal<'_, R> {
    fn send(&mut self, _: &[u8]) -> Result<(), i64> {
        Ok(())
    }

    fn receive(&mut self, into: &mut [u8]) -> Result<usize, i64> {
        self.0.read(into, &mut self.1).map_err(|()| -1)
    }
}

#[test]
fn a_command_that_comes_together_with_the_last_answer_is_not_lost_with_the_agent() {
    for (answer, is_good) in [("=7 worker", true), ("=7 work/er", false), ("what?", false)] {
        let text = format!("agent task 1\n{answer}\nkeep a  \nrecall\n");
        for most in 1..=text.len() {
            let mut lines = Lines::<1024>::new();
            let mut read = in_pieces(text.as_bytes(), most);
            assert_eq!(lines.next(&mut read), Ok(Input::Line(b"agent task 1")));
            {
                // It has a buffer of its own, which is gone with it.
                let mut line = Line::new(Terminal(&mut lines, &mut read));
                assert_eq!(line.open().is_ok(), is_good, "{answer}");
                let (epoch, len) = line.identity(&mut [0; 128]).unwrap();
                assert_eq!((epoch, len), if is_good { (7, 6) } else { (0, 0) });
                line.close(0).unwrap();
            }
            for command in [&b"keep a  "[..], b"recall"] {
                let next = lines.next(&mut read);
                assert_eq!(next, Ok(Input::Line(command)), "{answer}, {most} at a time");
            }
            assert_eq!(lines.next(&mut read), Ok(Input::Closed));
        }
    }
}

#[test]
fn a_text_is_kept_to_the_byte_and_other_blanks_do_not_matter() {
    for (line, command, rest) in [
        (&b"keep abc  "[..], &b"keep"[..], &b"abc  "[..]),
        (b"keep  abc\t", b"keep", b" abc\t"),
        (b" \t keep a b ", b"keep", b"a b "),
        (b"keep ", b"keep", b""),
        (b"recall", b"recall", b""),
        (b"write /file  two  words ", b"write", b"/file  two  words "),
        (b"   ", b"", b""),
        (b"", b"", b""),
    ] {
        assert_eq!(word(line), (command, rest), "{}", line.escape_ascii());
    }
    // The text of `write` comes after the path.
    let (_, rest) = word(b"write   /file  two  words ");
    assert_eq!(word(rest), (&b"/file"[..], &b" two  words "[..]));

    // Only what a terminal has put there is taken away, and only once.
    assert_eq!(without_return(b"keep abc  \r"), b"keep abc  ");
    assert_eq!(without_return(b"keep abc\r\r"), b"keep abc\r");
    assert_eq!(without_return(b"keep abc  "), b"keep abc  ");
    assert_eq!(without_return(b""), b"");
}

#[test]
fn a_path_with_a_zero_in_it_is_no_path() {
    assert!(terminated(b"/tmp/a").unwrap().starts_with(b"/tmp/a\0"));
    assert_eq!(terminated(b"/tmp/a\0b"), None);
    assert_eq!(terminated(b"/tmp/a\0"), None);
    assert_eq!(terminated(&[b'a'; 255]).unwrap()[255], 0);
    assert_eq!(terminated(&[b'a'; 256]), None);
}

#[test]
fn a_system_call_has_no_more_arguments_than_registers() {
    assert_eq!(values(b"172", 9), Some([172, 0, 0, 0, 0, 0, 0]));
    assert_eq!(values(b"59 b 0", 9), Some([59, 9, 0, 0, 0, 0, 0]));
    assert_eq!(values(b"172 1 2 3 4 5 6", 9), Some([172, 1, 2, 3, 4, 5, 6]));
    // Blanks around them do not matter.
    for blanks in ["172  7", "172\t7", " \t172 \t 7\t "] {
        let expected = Some([172, 7, 0, 0, 0, 0, 0]);
        assert_eq!(values(blanks.as_bytes(), 9), expected, "{blanks:?}");
    }
    let most = b"172  1\t2 \t3  4  5  6  ";
    assert_eq!(values(most, 9), Some([172, 1, 2, 3, 4, 5, 6]));
    for bad in [
        "172 1 2 3 4 5 6 7",
        "172 1 2 3 4 5 6 invalid",
        "172 invalid",
        "172 18446744073709551616",
        "172  1  2  3  4  5  6  7",
        "172\t1\t2\t3\t4\t5\t6\t7",
        "172  invalid",
        "",
        "  ",
        " \t ",
    ] {
        assert_eq!(values::<7>(bad.as_bytes(), 9), None, "{bad:?}");
    }
}

#[test]
fn a_buffer_is_filled_to_the_end_or_that_is_an_error() {
    let bytes: Vec<u8> = (1..=200).collect();
    for most in 1..=bytes.len() {
        let mut buffer = [0; 200];
        let filled = fill(&mut buffer, (), in_pieces(&bytes, most));
        assert_eq!(filled, Ok(()), "{most} at a time");
        assert_eq!(buffer[..], bytes, "{most} at a time");
    }
    // One byte is missing, which nobody may take for a success.
    let filled = fill(&mut [0; 201], (), in_pieces(&bytes, 150));
    assert_eq!(filled, Err(()));
    // An error after a part of it is one, too, and nothing is read after that.
    let mut reads = 0;
    let read = |_: &mut [u8]| {
        reads += 1;
        if reads == 1 { Ok(3) } else { Err("lost") }
    };
    assert_eq!(fill(&mut [0; 8], "nothing", read), Err("lost"));
    assert_eq!(reads, 2);
    // Nothing has to be read for nothing.
    assert_eq!(fill(&mut [], "nothing", |_| Err("lost")), Ok(()));
}

#[test]
fn output_that_cannot_be_written_is_an_error() {
    let mut sent = Vec::new();
    let write = |bytes: &[u8]| {
        sent.extend_from_slice(bytes);
        Ok(())
    };
    assert_eq!(copy(in_pieces(&[7; 5000], 999), write), Ok(()));
    assert_eq!(sent, [7; 5000]);

    let mut reads = 0;
    let read = |_: &mut [u8]| {
        reads += 1;
        Ok(1)
    };
    assert_eq!(copy(read, |_| Err("full")), Err("full"));
    assert_eq!(reads, 1, "it went on after the error");
}
