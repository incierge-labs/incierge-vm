// SPDX-License-Identifier: Apache-2.0
//! Client side of the hypercalls: `VirtioTap`, `VirtioWag`, `Workspace` and PSCI. Those of
//! the [`bus`](crate::bus) are elsewhere.
//!
//! The constants are those of `ivm_devices::tap`, `ivm_devices::wag`,
//! `ivm_devices::workspace` and `ivm_vmm::psci`, which document the interfaces.
//! The host expects guest physical addresses, which [`crate::physical`] makes of pointers.

use core::arch::asm;

/// `HVC #IMM` with arguments in `X0` to `X3`. The result is in `X0`.
///
/// # Safety
/// Memory that the arguments refer to must be valid for whatever the host does
/// with it.
pub unsafe fn hvc<const IMM: u16>(args: [u64; 4]) -> u64 {
    let [x0, x1, x2, x3] = args;
    let result;
    // SAFETY: the host preserves all registers but `X0`. It may access memory,
    // as the caller knows and the compiler assumes.
    unsafe {
        asm!(
            "hvc #{imm}",
            imm = const IMM,
            inlateout("x0") x0 => result,
            in("x1") x1,
            in("x2") x2,
            in("x3") x3,
            options(nostack),
        );
    }
    result
}

/// Results are negative if the call failed.
pub fn check(result: u64) -> Result<u64, i64> {
    match result.cast_signed() {
        error @ ..0 => Err(error),
        _ => Ok(result),
    }
}

/// The host's execution log.
pub mod tap {
    use super::{check, hvc};

    const HVC_IMM: u16 = 0x7a9;
    const EMIT: u64 = 1;

    pub const BASE: usize = crate::LINEAR_OFFSET + 0x0a00_0000;
    pub const MAGIC: usize = 0x00;
    pub const COUNT: usize = 0x18;
    pub const HEAD: usize = 0x20;
    #[allow(dead_code, reason = "only the OS shares the log between programs")]
    pub const ROOM: usize = 0x40;
    const MAGIC_VALUE: u32 = u32::from_le_bytes(*b"ITAP");

    #[derive(Clone, Copy)]
    #[repr(u64)]
    pub enum Kind {
        Exec = 1,
        Egress = 3,
    }

    /// Whether the device is there.
    pub fn present() -> bool {
        // SAFETY: this register can be read without side effects.
        unsafe { ((BASE + MAGIC) as *const u32).read_volatile() == MAGIC_VALUE }
    }

    /// Append an event. Returns its sequence number.
    pub fn emit(kind: Kind, payload: &[u8]) -> Result<u64, i64> {
        emit_raw(kind as u64, payload)
    }

    /// Like [`emit`], but of any kind, also those that the host refuses.
    pub fn emit_raw(kind: u64, payload: &[u8]) -> Result<u64, i64> {
        let address = crate::physical(payload.as_ptr().addr());
        // SAFETY: the host only reads the payload.
        check(unsafe { hvc::<HVC_IMM>([EMIT, kind, address, payload.len() as u64]) })
    }

    /// How many events can be appended until the host has to take some.
    #[allow(dead_code, reason = "as above")]
    pub fn room() -> u64 {
        // SAFETY: as in `present`.
        unsafe { ((BASE + ROOM) as *const u64).read_volatile() }
    }

    /// The hash of the last event in the log.
    pub fn head() -> [u8; 32] {
        let mut head = [0; 32];
        for (n, bytes) in head.as_chunks_mut().0.iter_mut().enumerate() {
            // SAFETY: as in `present`.
            let word = unsafe { ((BASE + HEAD + 8 * n) as *const u64).read_volatile() };
            *bytes = word.to_le_bytes();
        }
        head
    }
}

/// Tools that the host runs for the guest, if its grant permits.
pub mod wag {
    use super::{check, hvc};

    const HVC_IMM: u16 = 0x3a9;
    const CALL: u64 = 1;

    /// Addresses and lengths.
    #[repr(C)]
    struct Descriptor {
        tool: u64,
        tool_len: u64,
        request: u64,
        request_len: u64,
        response: u64,
        response_len: u64,
    }

    /// Call `tool`. Returns the response, cut off if `buffer` is too short.
    pub fn call<'a>(tool: &[u8], request: &[u8], buffer: &'a mut [u8]) -> Result<&'a [u8], i64> {
        let descriptor = Descriptor {
            tool: crate::physical(tool.as_ptr().addr()),
            tool_len: tool.len() as u64,
            request: crate::physical(request.as_ptr().addr()),
            request_len: request.len() as u64,
            response: crate::physical(buffer.as_mut_ptr().expose_provenance()),
            response_len: buffer.len() as u64,
        };
        let address = crate::physical((&raw const descriptor).expose_provenance());
        // SAFETY: the host writes at most `response_len` bytes to `buffer`,
        // which is borrowed mutably, and only reads the rest.
        let len = check(unsafe { hvc::<HVC_IMM>([CALL, address, 0, 0]) })?;
        let len = buffer.len().min(len as usize);
        Ok(&buffer[..len])
    }
}

/// The files that the host keeps for the guest.
pub mod workspace {
    use super::{check, hvc};

    const HVC_IMM: u16 = 0xf5e;
    const READ: u64 = 1;
    const WRITE: u64 = 2;
    const REMOVE: u64 = 3;

    /// Addresses, lengths and the offset in the file.
    #[repr(C)]
    struct Descriptor {
        path: u64,
        path_len: u64,
        data: u64,
        data_len: u64,
        offset: u64,
    }

    /// # Safety
    /// For [`READ`], the host writes up to `data_len` bytes to `data`.
    unsafe fn request(
        function: u64,
        path: &[u8],
        data: u64,
        data_len: usize,
        offset: u64,
    ) -> Result<u64, i64> {
        let descriptor = Descriptor {
            path: crate::physical(path.as_ptr().addr()),
            path_len: path.len() as u64,
            data,
            data_len: data_len as u64,
            offset,
        };
        let address = crate::physical((&raw const descriptor).expose_provenance());
        // SAFETY: up to the caller for `data`; the host only reads the rest.
        check(unsafe { hvc::<HVC_IMM>([function, address, 0, 0]) })
    }

    /// Read from `offset` on. Returns nothing at the end of the file.
    pub fn read<'a>(path: &[u8], offset: u64, buffer: &'a mut [u8]) -> Result<&'a [u8], i64> {
        let data = crate::physical(buffer.as_mut_ptr().expose_provenance());
        // SAFETY: `buffer` is borrowed mutably and has this length.
        let len = unsafe { request(READ, path, data, buffer.len(), offset) }?;
        let len = buffer.len().min(len as usize);
        Ok(&buffer[..len])
    }

    /// Create the file or replace its contents.
    pub fn write(path: &[u8], data: &[u8]) -> Result<(), i64> {
        let address = crate::physical(data.as_ptr().addr());
        // SAFETY: for this function, the host only reads `data`.
        unsafe { request(WRITE, path, address, data.len(), 0) }.map(drop)
    }

    pub fn remove(path: &[u8]) -> Result<(), i64> {
        // SAFETY: there is no data.
        unsafe { request(REMOVE, path, 0, 0, 0) }.map(drop)
    }
}

/// Power control.
pub mod psci {
    use super::hvc;
    use core::arch::asm;

    const SYSTEM_OFF: u64 = 0x8400_0008;
    const SYSTEM_RESET: u64 = 0x8400_0009;

    /// The kernel is done.
    pub fn system_off() -> ! {
        // SAFETY: this accesses no memory.
        unsafe { hvc::<0>([SYSTEM_OFF, 0, 0, 0]) };
        park()
    }

    /// The kernel cannot go on. The VMM can tell this from [`system_off`].
    pub fn system_reset() -> ! {
        // SAFETY: this accesses no memory.
        unsafe { hvc::<0>([SYSTEM_RESET, 0, 0, 0]) };
        park()
    }

    fn park() -> ! {
        loop {
            // SAFETY: `wfe` only pauses the core.
            unsafe { asm!("wfe", options(nomem, nostack, preserves_flags)) };
        }
    }
}
