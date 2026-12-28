// SPDX-License-Identifier: Apache-2.0
//! A clock that is always right: an Arm PL031 (DDI 0224) that shows the time of the
//! host. It has no state, so a machine that was restored reads the current time from
//! it, whatever its own clock says. It cannot be set, and has no alarm.

/// Guest physical address of the registers.
pub const BASE: u64 = 0x0902_0000;
/// Size of the window that belongs to the device.
pub const SIZE: u64 = 0x1000;

/// Identifies the device to the bus driver: part 031, designed by Arm.
const IDS: [u8; 8] = [0x31, 0x10, 0x04, 0x00, 0x0d, 0xf0, 0x05, 0xb1];

/// Offset of `ipa` in the window of the device, if it is there.
pub fn offset(ipa: u64) -> Option<u64> {
    ipa.checked_sub(BASE).filter(|&offset| offset < SIZE)
}

/// Serve a load, at `unix_seconds`.
pub fn mmio_read(offset: u64, unix_seconds: u64) -> u32 {
    match offset {
        0 => unix_seconds as u32,
        // It is running.
        0xc => 1,
        0xfe0..=0xffc if offset.is_multiple_of(4) => IDS[(offset as usize - 0xfe0) / 4].into(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_shows_the_time_and_what_it_is() {
        assert_eq!(mmio_read(0, 1_800_000_000), 1_800_000_000);
        assert_eq!(mmio_read(4, 1_800_000_000), 0);
        let id = |first: u64| {
            (0..4)
                .rev()
                .fold(0, |id, n| id << 8 | mmio_read(first + 4 * n, 0))
        };
        assert_eq!(id(0xfe0), 0x0004_1031);
        assert_eq!(id(0xff0), 0xb105_f00d);
    }
}
