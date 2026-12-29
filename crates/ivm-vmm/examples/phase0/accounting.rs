// SPDX-License-Identifier: Apache-2.0
//! Darwin sampling for the probe. Use the ledger layout in ivm-assurance's
//! resources.rs without walking malloc zones or holding allocator locks.
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::OnceLock;

unsafe extern "C" {
    safe static mach_task_self_: u32;
    fn ledger(command: i32, a: *mut c_void, b: *mut c_void, c: *mut c_void) -> i32;
    fn mach_port_names(
        task: u32,
        names: *mut *mut u32,
        name_count: *mut u32,
        types: *mut *mut u32,
        type_count: *mut u32,
    ) -> i32;
    fn mach_vm_deallocate(task: u32, address: u64, size: u64) -> i32;
}

pub fn balances() -> [u64; 4] {
    const CAP: usize = 256;
    static SLOTS: OnceLock<[usize; 4]> = OnceLock::new();
    let slots = SLOTS.get_or_init(|| {
        // ledger_template_info contains name, group and units.
        let mut templates = [[[0u8; 32]; 3]; CAP];
        let mut count = CAP as i64;
        // SAFETY: LEDGER_TEMPLATE_INFO receives the capacity in records.
        let status = unsafe {
            ledger(
                2,
                (&raw mut templates).cast(),
                (&raw mut count).cast(),
                null_mut(),
            )
        };
        assert_eq!(status, 0);
        [
            "phys_footprint",
            "page_table",
            "internal",
            "internal_compressed",
        ]
        .map(|key| {
            templates[..count as usize]
                .iter()
                .position(|t| t[0].split(|&b| b == 0).next() == Some(key.as_bytes()))
                .expect("required ledger balance unavailable")
        })
    });
    // ledger_entry_info starts with the signed balance.
    let mut entries = [[0i64; 6]; CAP];
    let mut count = CAP as i64;
    let pid = std::process::id() as usize as *mut c_void;
    // SAFETY: LEDGER_ENTRY_INFO takes a PID by value and CAP entries.
    let status = unsafe { ledger(1, pid, (&raw mut entries).cast(), (&raw mut count).cast()) };
    assert_eq!(status, 0);
    let returned = &entries[..count as usize];
    slots.map(|slot| u64::try_from(returned[slot][0]).expect("negative ledger reading"))
}

pub fn ports() -> u64 {
    let (mut names, mut types) = (null_mut(), null_mut());
    let (mut n, mut t) = (0, 0);
    // SAFETY: mach_port_names returns two independently allocated arrays
    // in our address space. Each must be returned with its reported length.
    unsafe {
        let task = mach_task_self_;
        assert_eq!(
            mach_port_names(task, &mut names, &mut n, &mut types, &mut t),
            0
        );
        let released = [(names, n), (types, t)].map(|(ptr, count)| {
            count == 0 || mach_vm_deallocate(task, ptr as u64, u64::from(count) * 4) == 0
        });
        assert_eq!(released, [true; 2]);
    }
    n.into()
}
