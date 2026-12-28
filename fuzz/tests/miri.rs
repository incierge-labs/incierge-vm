// SPDX-License-Identifier: Apache-2.0
//! The properties of all targets, for Miri: on fewer inputs, but with every access checked.
//!
//! `cargo +nightly miri test --no-default-features`

/// `count` inputs of up to `max` bytes, always the same ones.
fn on_inputs(count: usize, max: usize, check: fn(&[u8])) {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    check(&[]);
    for n in 0..count {
        let len = 1 + next() as usize % max;
        let mut input: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        // Each kind of input that a target tells apart by its first byte.
        input[0] = n as u8;
        check(&input);
    }
}

macro_rules! properties {
    ($($name:ident: $count:literal, $max:literal;)*) => {$(
        #[test]
        fn $name() {
            on_inputs($count, $max, ivm_fuzz::$name::check);
        }
    )*};
}

properties! {
    esr_exit: 300, 32;
    mmio_devices: 3, 100;
    tap_ring: 4, 120;
    bus_frame: 48, 100;
    elf_images: 10, 60;
    fdt: 6, 120;
    archive: 10, 100;
    frames_paging: 2, 60;
    secret_scan: 1, 60;
    init_frame: 20, 100;
    wag_ledger: 1, 40;
}

/// The one module of the guest kernel that computes pointers itself and needs no ARM64.
#[path = "../../crates/ivm-guest-kernel/src/heap.rs"]
mod heap;

#[test]
fn the_heap_of_the_guest_stays_in_its_ram() {
    // One page more than it is told of: neighbours, which must not change.
    let mut ram = vec![0x5a5a_u64; ((4 * 16) << 10) / 8];
    let base = ram.as_mut_ptr().expose_provenance() as u64;
    let page = 16_u64 << 10;
    // SAFETY: this is inside of `ram`, which nobody uses until the heap has gone.
    let mut heap = unsafe { heap::Heap::new(base + page, 2 * page + 100) };
    assert!(heap.fill(2, 7));
    assert_eq!(heap.mismatches(2, 7), Some(0));
    assert_eq!(heap.mismatches(2, 8), Some(16));
    // There is no third page, only a part of one.
    assert!(!heap.fill(3, 7) && !heap.fill(u64::MAX, 7));
    assert_eq!(heap.mismatches(3, 7), None);
    let words = (page / 8) as usize;
    assert!(ram[..words].iter().chain(&ram[3 * words..]).all(|&w| w == 0x5a5a));
}
