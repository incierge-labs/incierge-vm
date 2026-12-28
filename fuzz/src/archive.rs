// SPDX-License-Identifier: Apache-2.0
//! What the host boots the guest OS with.

use ivm_guest_core::archive::{Archive, is_sealed};
use ivm_vmm::OsBoot;

use crate::Input;

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let kind = input.u8();
    let mut bytes = Vec::new();
    if kind & 1 == 0 {
        // Whatever the host packs, the guest finds, and only that.
        let mut boot = OsBoot::new("/bin/a", &["x", ""]);
        let mut expected = Vec::new();
        for n in 0..kind >> 5 {
            let len = usize::from(input.u8());
            let (path, contents) = (format!("/{}/{n}", ["bin", "lib", "work"][usize::from(n % 3)]), input.bytes(len));
            boot = boot.file(&path, contents);
            expected.push((path.into_bytes(), contents.to_vec()));
        }
        bytes = boot.encode().unwrap();
        let archive = Archive::parse(&bytes).unwrap();
        let found: Vec<_> = archive.files().map(|f| (f.path.to_vec(), f.contents.to_vec())).collect();
        assert_eq!(found, expected);
        input.mutate(&mut bytes);
        // The length counts first of all. Repair it now and then.
        if kind & 2 != 0 && bytes.len() >= 16 {
            let len = bytes.len() as u64;
            bytes[8..16].copy_from_slice(&len.to_le_bytes());
        }
    } else {
        bytes.extend(input.0);
    }
    let Some(archive) = Archive::parse(&bytes) else {
        return;
    };
    // Every byte is accounted for.
    let files: usize = archive.files().map(|f| 8 + f.path.len() + f.contents.len()).sum();
    assert_eq!(80 + archive.path.len() + archive.args.len() + files, bytes.len());
    let mut again = bytes[..80].to_vec();
    again.extend(archive.path);
    again.extend(archive.args);
    for file in archive.files() {
        again.extend((file.path.len() as u32).to_le_bytes());
        again.extend((file.contents.len() as u32).to_le_bytes());
        again.extend(file.path);
        again.extend(file.contents);
        assert_eq!(archive.sealed(file.path).is_some(), is_sealed(file.path));
    }
    assert_eq!(again, bytes);
}
