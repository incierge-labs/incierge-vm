// SPDX-License-Identifier: Apache-2.0
//! What the host says about a disk, and how much of that the file system can use.

use crate::fs::BLOCK;

/// Of the disk, in bytes. There is no support for others.
pub const SECTOR: u32 = 512;
/// How many sectors a block of the file system has.
pub const PER_BLOCK: u32 = BLOCK as u32 / SECTOR;
/// The length of the description: how many sectors there are, how many bytes one has, and
/// whether they can only be read.
pub const INFO_LEN: usize = 13;

/// How many blocks a disk with this description has. `None` if it cannot be used. It has to
/// be asked for again whenever the disk may be another one: what is on two blank disks is the
/// same, whatever their sizes are.
pub fn usable_blocks(info: &[u8; INFO_LEN]) -> Option<u32> {
    let sectors = u64::from_le_bytes(*info.first_chunk()?);
    let sector_size = u32::from_le_bytes(*info[8..].first_chunk()?);
    let is_read_only = info[12] != 0;
    if sector_size != SECTOR || is_read_only {
        return None;
    }
    u32::try_from(sectors / u64::from(PER_BLOCK)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(sectors: u64, sector_size: u32, read_only: u8) -> [u8; INFO_LEN] {
        let mut info = [0; INFO_LEN];
        info[..8].copy_from_slice(&sectors.to_le_bytes());
        info[8..12].copy_from_slice(&sector_size.to_le_bytes());
        info[12] = read_only;
        info
    }

    #[test]
    fn disks_of_different_sizes_are_told_apart_by_their_description() {
        let blocks = |sectors| usable_blocks(&info(sectors, SECTOR, 0));
        assert_eq!(blocks(8 * 200), Some(200));
        // Control: a block more or less is another size, also of a blank disk.
        assert_eq!(blocks(8 * 201), Some(201));
        assert_eq!(blocks(8 * 199), Some(199));
        // A part of a block at the end is never used.
        assert_eq!(blocks(8 * 200 + 7), Some(200));
        // A size that cannot be counted is not taken for another one.
        assert_eq!(blocks(8 * u64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(blocks(8 * (u64::from(u32::MAX) + 1)), None);
        assert_eq!(blocks(u64::MAX), None);
    }

    #[test]
    fn a_disk_that_cannot_be_written_to_or_has_other_sectors_is_not_used() {
        assert_eq!(usable_blocks(&info(1600, 512, 0)), Some(200));
        for (sector_size, read_only) in [(512, 1), (512, 2), (4096, 0), (0, 0), (513, 0)] {
            let found = usable_blocks(&info(1600, sector_size, read_only));
            assert_eq!(found, None, "{sector_size} {read_only}");
        }
    }
}
