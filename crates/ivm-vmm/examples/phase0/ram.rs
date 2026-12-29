// SPDX-License-Identifier: Apache-2.0
//! Q2. Each call runs once, in a dedicated process.
use std::ffi::c_void;
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::ptr;

use ivm_vmm::{
    CheckpointFile, Exit, Hvf, HypervisorBackend, PAGE_SIZE, Perms, Reg, SysReg, Vcpu, VcpuBackend,
    Vm,
};
use rustix::mm::{MapFlags, ProtFlags, mmap_anonymous, munmap};
use serde_json::{Value, json};

use super::sample;

const MIB: usize = 1 << 20;
const SIZE: usize = 64 * MIB;
const COPY: usize = 16 * MIB;
const IPA: u64 = 0x4000_0000;
const ANYWHERE: i32 = 1;
const INHERIT_COPY: u32 = 1;
const INHERIT_NONE: u32 = 2;
const VM_PROT_COPY: i32 = 0x10;
const HV_ALLOCATE_DEFAULT: u64 = 0;

// SDK <Hypervisor/hv_vm_allocate.h>, <mach/mach_vm.h>, <mach/vm_region.h>.
unsafe extern "C" {
    safe static mach_task_self_: u32;
    fn hv_vm_allocate(addr: *mut *mut c_void, len: usize, flags: u64) -> i32;
    fn hv_vm_deallocate(addr: *mut c_void, len: usize) -> i32;
    fn sys_icache_invalidate(ptr: *mut c_void, len: usize);
    fn mach_vm_allocate(task: u32, addr: *mut u64, len: u64, flags: i32) -> i32;
    fn mach_vm_deallocate(task: u32, addr: u64, len: u64) -> i32;
    fn mach_port_deallocate(task: u32, name: u32) -> i32;
    fn mach_make_memory_entry_64(
        task: u32,
        len: *mut u64,
        addr: u64,
        prot: i32,
        entry: *mut u32,
        parent: u32,
    ) -> i32;
    fn mach_vm_map(
        task: u32,
        dst: *mut u64,
        len: u64,
        mask: u64,
        flags: i32,
        object: u32,
        offset: u64,
        copy: u32,
        current: i32,
        maximum: i32,
        inherit: u32,
    ) -> i32;
    fn mach_vm_protect(task: u32, address: u64, len: u64, set_maximum: u32, new: i32) -> i32;
    fn mach_vm_remap(
        task: u32,
        dst: *mut u64,
        len: u64,
        mask: u64,
        flags: i32,
        source: u32,
        src: u64,
        copy: u32,
        current: *mut i32,
        maximum: *mut i32,
        inherit: u32,
    ) -> i32;
    fn mach_vm_page_info(
        task: u32,
        address: u64,
        flavor: i32,
        info: *mut c_void,
        words: *mut u32,
    ) -> i32;
}

#[repr(C)]
#[derive(Default)]
struct PageInfo {
    disposition: i32,
    references: i32,
    object: u64,
    offset: u64,
    depth: i32,
    pad: i32,
}

fn backing(address: u64) -> (u64, u64) {
    let mut info = PageInfo::default();
    let mut words = (size_of::<PageInfo>() / 4) as u32;
    // SAFETY: VM_PAGE_INFO_BASIC writes a vm_page_info_basic, bounded by words.
    let status = unsafe {
        mach_vm_page_info(
            mach_task_self_,
            address,
            1,
            (&raw mut info).cast(),
            &mut words,
        )
    };
    assert_eq!(status, 0);
    (info.object, info.offset)
}

fn allocate(kind: &str) -> *mut c_void {
    // SAFETY: all three calls request a fresh mapping at a kernel-selected
    // address. Every mapping has the same size and read/write permissions.
    unsafe {
        match kind {
            "mmap_anonymous" => mmap_anonymous(
                ptr::null_mut(),
                SIZE,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
            .unwrap(),
            "mach_vm_allocate" => {
                let mut addr = 0;
                assert_eq!(
                    mach_vm_allocate(mach_task_self_, &mut addr, SIZE as u64, ANYWHERE),
                    0
                );
                addr as *mut c_void
            }
            "hv_vm_allocate" => {
                let mut ptr = ptr::null_mut();
                assert_eq!(hv_vm_allocate(&mut ptr, SIZE, HV_ALLOCATE_DEFAULT), 0);
                ptr
            }
            _ => panic!("unknown allocator"),
        }
    }
}

fn copy_in_guest(hv: &Hvf) {
    let mut cpu = hv.create_vcpu().unwrap();
    // As in Vcpu::new, start in EL1h, interrupts masked, MMU off.
    cpu.set_reg(Reg::CPSR, 0x3c5).unwrap();
    cpu.set_sys_reg(SysReg::SCTLR_EL1, 0x30d0_0800).unwrap();
    cpu.set_reg(Reg::PC, IPA).unwrap();
    cpu.set_reg(Reg::x(0), IPA).unwrap();
    cpu.set_reg(Reg::x(1), IPA + COPY as u64).unwrap();
    cpu.set_reg(Reg::x(2), (COPY / 8) as u64).unwrap();
    assert_eq!(cpu.enter().unwrap(), Exit::Hvc { imm: 1 });
    assert_eq!(cpu.reg(Reg::x(0)).unwrap(), IPA + COPY as u64);
    assert_eq!(cpu.reg(Reg::x(1)).unwrap(), IPA + 2 * COPY as u64);
    assert_eq!(cpu.reg(Reg::x(2)).unwrap(), 0);
}

pub fn alloc(kind: &str, path: &str) -> Value {
    let via_entry = match path {
        "direct" => false,
        "entry" => true,
        _ => panic!("unknown remap path"),
    };
    let mut hv = Hvf::create_vm().unwrap();
    let before_alloc = sample();
    let ram = allocate(kind);
    assert!(!ram.is_null() && (ram as usize).is_multiple_of(PAGE_SIZE));
    let after_alloc = sample();

    // Embed the instructions in the source to keep the host write to exactly
    // 1024 pages. The destination is still untouched when the guest starts.
    let code = guest!(
        "10:",
        "ldr x3, [x0], #8",
        "str x3, [x1], #8",
        "subs x2, x2, #1",
        "b.ne 10b",
        "hvc #1",
    );
    // SAFETY: this process exclusively owns the full writable allocation.
    unsafe {
        ram.cast::<u8>().write_bytes(0xa5, COPY);
        ptr::copy_nonoverlapping(code.as_ptr(), ram.cast(), code.len());
        sys_icache_invalidate(ram, code.len());
    }
    let after_host_write_16m = sample();
    // SAFETY: the mapping stays live without references until hv.unmap.
    unsafe { hv.map(ram, IPA, SIZE, Perms::RWX) }.unwrap();
    copy_in_guest(&hv);
    let after_hvf_map_and_guest_rw = sample();
    hv.unmap(IPA, SIZE).unwrap();
    // SAFETY: both 16 MiB ranges are in the mapping, with the vCPU gone.
    let guest_copy_verified = unsafe {
        libc::memcmp(ram, ram.byte_add(COPY), COPY) == 0
            && ram.cast::<u8>().add(COPY - 1).read_volatile() == 0xa5
    };
    assert!(guest_copy_verified);
    let before_cow_remap = sample();

    let task = mach_task_self_;
    let len = SIZE as u64;
    let (mut entry, mut entry_len, mut view) = (0, len, 0);
    let (mut entry_status, mut map_status) = (None, None);
    let source = if via_entry {
        // Mirror MemoryEntry::new and map_copy locally. The worker remaps
        // the read-only view imported from the port, never the allocation.
        // SAFETY: the live, aligned allocation remains immutable during export.
        entry_status = Some(unsafe {
            mach_make_memory_entry_64(
                task,
                &mut entry_len,
                ram as u64,
                libc::PROT_READ,
                &mut entry,
                0,
            )
        });
        if entry_status == Some(0) && entry_len == len {
            // SAFETY: map the entire exported object at a new address.
            map_status = Some(unsafe {
                mach_vm_map(
                    task,
                    &mut view,
                    len,
                    0,
                    ANYWHERE,
                    entry,
                    0,
                    0,
                    libc::PROT_READ,
                    libc::PROT_READ,
                    INHERIT_NONE,
                )
            });
        }
        (map_status == Some(0)).then_some(view)
    } else {
        // HostPages::snapshot passes the allocation directly to clone_pages.
        Some(ram as u64)
    };
    let (mut dst, mut current, mut maximum) = (0, 0, 0);
    let remap_status = source.map(|src| {
        // SAFETY: src is a full-sized, live mapping. Request a private copy.
        unsafe {
            mach_vm_remap(
                task,
                &mut dst,
                len,
                0,
                ANYWHERE,
                task,
                src,
                1,
                &mut current,
                &mut maximum,
                INHERIT_COPY,
            )
        }
    });
    let mut clean = true;
    if map_status == Some(0) {
        // SAFETY: the copy is independent of the temporary view.
        clean &= unsafe { mach_vm_deallocate(task, view, len) } == 0;
    }
    let rw = libc::PROT_READ | libc::PROT_WRITE;
    let protect_status = (via_entry && remap_status == Some(0)).then(|| {
        // SAFETY: only the newly remapped copy gains write permission.
        unsafe { mach_vm_protect(task, dst, len, 0, rw | VM_PROT_COPY) }
    });
    let after_cow_remap = sample();
    let mut shared = None;
    let mut isolated = None;
    if remap_status == Some(0) {
        let writable = if via_entry {
            protect_status == Some(0)
        } else {
            current & rw == rw
        };
        if writable {
            let offset = PAGE_SIZE as u64;
            let origin = backing(ram as u64 + offset);
            shared = Some(origin.0 != 0 && origin == backing(dst + offset));
            // SAFETY: remap returned a new writable region. Read back both
            // mappings after the mutation to detect write-through aliases.
            unsafe {
                let parent = ram.cast::<u8>().add(PAGE_SIZE);
                let child = (dst as *mut u8).add(PAGE_SIZE);
                let copied = child.read_volatile() == 0xa5;
                child.write_volatile(0x5a);
                isolated =
                    Some(copied && child.read_volatile() == 0x5a && parent.read_volatile() == 0xa5);
            }
        }
        // SAFETY: all use of the copy has ended.
        clean &= unsafe { mach_vm_deallocate(task, dst, len) } == 0;
    }
    if entry_status == Some(0) {
        // SAFETY: release the single send right obtained above.
        clean &= unsafe { mach_port_deallocate(task, entry) } == 0;
    }
    // SAFETY: guest mapping removed, vCPU destroyed, no outstanding references.
    clean &= unsafe {
        match kind {
            "mmap_anonymous" => munmap(ram, SIZE).is_ok(),
            "mach_vm_allocate" => mach_vm_deallocate(task, ram as u64, len) == 0,
            "hv_vm_allocate" => hv_vm_deallocate(ram, SIZE) == 0,
            _ => unreachable!(),
        }
    };
    hv.destroy().unwrap();
    json!({
        "allocator": kind, "ram_mib": SIZE / MIB, "page_count": SIZE / PAGE_SIZE,
        "before_alloc": before_alloc, "after_alloc": after_alloc,
        "after_host_write_16m": after_host_write_16m,
        "after_hvf_map_and_guest_rw": after_hvf_map_and_guest_rw,
        "before_cow_remap": before_cow_remap,
        "after_cow_remap": after_cow_remap, "after_teardown": sample(),
        "guest_copy_verified": guest_copy_verified,
        "remap_path": path, "pid": std::process::id(),
        "memory_entry_status": entry_status,
        "memory_entry_bytes": (entry_status == Some(0)).then_some(entry_len),
        "memory_entry_map_status": map_status, "protect_status": protect_status,
        "remap_status": remap_status, "shared_page_before_write": shared,
        "private_write_isolated": isolated,
        (format!("{path}_remap_cow_shared")): shared == Some(true) && isolated == Some(true),
        "deallocate_clean": clean,
    })
}

pub fn sparse(linear_read: bool) -> Value {
    const TOTAL: usize = 128 * MIB;
    const TOUCHED: usize = 4 * MIB;
    let dir = tempfile::tempdir_in("target").unwrap();
    let path = dir.path().join("sparse");
    let mut vm = Vm::new().unwrap();
    vm.map_ram(IPA, TOTAL, Perms::RWX).unwrap();
    for offset in (0..TOUCHED).step_by(PAGE_SIZE) {
        vm.write(IPA + offset as u64, &[0xa5; PAGE_SIZE]).unwrap();
    }
    let cpu = Vcpu::new(&vm, IPA, IPA + TOTAL as u64).unwrap();
    let checkpoint = cpu.checkpoint().unwrap();
    // Count backed pages via a transient CoW view at both boundaries.
    // No data is read by resident_bytes. The depth stays below CHAIN_LIMIT.
    let resident = || checkpoint.vm_fork(1).unwrap()[0].resident_bytes().unwrap() as u64;
    let resident_before = resident();
    assert_eq!(resident_before, TOUCHED as u64);
    let before = sample();
    if linear_read {
        // Isolate the 4 MiB linear reads used by write_sparse. A normal
        // save also hashes the entire region before reaching that writer.
        let mut chunk = vec![0; 4 * MIB];
        for offset in (0..TOTAL).step_by(chunk.len()) {
            checkpoint.read(IPA + offset as u64, &mut chunk).unwrap();
            let expected = if offset < TOUCHED { 0xa5 } else { 0 };
            assert!(chunk.iter().all(|&b| b == expected));
        }
    } else {
        checkpoint.save(&path).unwrap();
    }
    let after = sample();
    let resident_after = resident();
    // Verify the complete file in both cases outside the sampling window.
    let after_pre_read_save = if linear_read {
        checkpoint.save(&path).unwrap();
        Some((sample(), resident()))
    } else {
        None
    };
    let file = File::open(&path).unwrap();
    let meta = file.metadata().unwrap();
    let base = meta.len() - TOTAL as u64;
    CheckpointFile::open(&path).unwrap().verify().unwrap();
    // Positive and negative controls for content, outside the measurement.
    let mut page = [0; PAGE_SIZE];
    for offset in (0..TOTAL).step_by(PAGE_SIZE) {
        file.read_exact_at(&mut page, base + offset as u64).unwrap();
        let expected = if offset < TOUCHED { 0xa5 } else { 0 };
        assert!(page.iter().all(|&x| x == expected));
    }
    json!({
        "method": if linear_read { "VmCheckpoint::read linear control" } else { "VmCheckpoint::save" },
        "ram_mib": TOTAL / MIB, "touched_mib": TOUCHED / MIB,
        "before_save": if linear_read { &after } else { &before },
        "after_save": after_pre_read_save.as_ref().map_or(&after, |(reading, _)| reading),
        "before_operation": before, "after_operation": after,
        "resident_after_save_bytes": after_pre_read_save.as_ref().map_or(resident_after, |(_, bytes)| *bytes),
        "phys_footprint_delta_bytes": after["phys_footprint"].as_i64().unwrap()
            - before["phys_footprint"].as_i64().unwrap(),
        "resident_before_bytes": resident_before,
        "resident_after_bytes": resident_after,
        "materialized_mib": (resident_after as f64 - resident_before as f64) / MIB as f64,
        "file_allocated_bytes": meta.blocks() * 512,
        "file_logical_bytes": meta.len(),
    })
}
