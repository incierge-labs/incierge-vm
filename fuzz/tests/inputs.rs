// SPDX-License-Identifier: Apache-2.0
//! Inputs that the properties once did not cover, or took for defects.

use ivm_fuzz::{bus_answer, elf_images, frames_paging, init_frame, mmio_devices, secret_scan};

fn unhex(hex: &str) -> Vec<u8> {
    let h = hex.trim().as_bytes();
    assert_eq!(h.len() % 2, 0);
    h.chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn complete_frames_are_all_read() {
    let ping = [&[0, 0, 0, 9, 1][..], &[7; 8]].concat();
    init_frame::check(&[&ping[..], &ping].concat());
    for bad in [&[][..], &[0, 0, 0, 0], &[0xff; 9], &ping[..7], &ping[..3]] {
        init_frame::check(&[&ping[..], bad].concat());
    }
}

#[test]
fn a_serial_port_takes_any_amount_of_input_that_is_read() {
    // Each loads a register of the serial port, and then a byte is sent to the guest.
    let sends = |register: u8| [8, register, 0, 0x80].repeat((64 << 10) + 8);
    // The data, so that at most one byte waits.
    mmio_devices::check(&sends(0));
    // The status, which leaves the data where it is, until there is no more room.
    mmio_devices::check(&sends(5));
    // Then it is discarded by a store to the third register, and there is room again.
    let discard = [&[8, 2, 0, 1][..], &2_u64.to_le_bytes()].concat();
    mmio_devices::check(&[sends(5), discard, sends(0)].concat());
}

#[test]
fn what_a_guest_has_said_itself_is_no_secret() {
    // A call whose media type is no media type, so that its refusal says what it is.
    let call = |media: &[u8]| {
        let len = 9 + media.len() as u8;
        [&[0x11, 28, 0, len - 5, 1, media.len() as u8, 0, 0, 0][..], media].concat()
    };
    let once_the_secret = call(b"vm-of-the-host-0123");
    assert_eq!(once_the_secret[..9], [0x11, 28, 0, 23, 1, 19, 0, 0, 0]);
    bus_answer::check(&once_the_secret);
    bus_answer::check(&call(b"text"));
}

#[test]
fn what_is_next_to_a_secret_stays() {
    for encoding in 0..5 {
        for before in 0..4 {
            // The secret has 16 bytes, and text on both sides.
            let input = [&[encoding, 0][..], b"0123456789abcdef", &[before], b"left", b" and right"].concat();
            secret_scan::check(&input);
        }
    }
}

#[test]
fn files_may_be_longer_or_shorter_than_they_are_said_to_be() {
    for claimed in [0, 1, 500, 1 << 20, u64::MAX] {
        elf_images::check(&[&[0x40][..], &claimed.to_le_bytes()].concat());
    }
}

#[test]
fn kernels_may_be_placed_at_instructions_only() {
    elf_images::check(&unhex(include_str!("../regressions/elf_images/offset_inside_an_instruction")));
    for offset in 0..=8 {
        // A Linux image with one byte at 8 overwritten.
        elf_images::check(&[2, 3, 8, 0, 0, offset]);
    }
}

#[test]
fn memory_may_end_with_the_last_address() {
    frames_paging::check(&unhex(include_str!("../regressions/frames_paging/ends_with_the_last_address")));
    // From 23 frames before the end, with a byte less than there is, all, and one more.
    for more in 0..=2 {
        frames_paging::check(&[0, 0, 184, 1, 23, 0, more, 1, 0, 1, 1, 0, 5]);
    }
}

#[cfg(feature = "server")]
#[test]
fn chunks_end_with_an_empty_line_and_bodies_have_a_limit() {
    use ivm_fuzz::json_rpc::check;
    // Chunked with an empty body and with two chunks, then with a length.
    check(&[0x40, 0, 0, 0]);
    check(&[0x40, 0, 40, 0, 1, b'a', b'b', 0, b'c']);
    for len in [0, 3, 4 << 20, (4 << 20) + 1] {
        check(&[&[0x40, 1, 0, 0][..], &vec![b'x'; len]].concat());
    }
}
