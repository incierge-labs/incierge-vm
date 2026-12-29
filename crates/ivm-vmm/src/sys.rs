// SPDX-License-Identifier: Apache-2.0
//! Hypervisor.framework bindings, transcribed from the macOS SDK headers
//! `<Hypervisor/hv_vm.h>`, `<Hypervisor/hv_vcpu.h>` and
//! `<Hypervisor/hv_vcpu_types.h>`.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::OnceLock;

use crate::error::{Error, HvStatus, Result};

pub const HV_MEMORY_READ: u64 = 1 << 0;
pub const HV_MEMORY_WRITE: u64 = 1 << 1;
pub const HV_MEMORY_EXEC: u64 = 1 << 2;

pub const HV_EXIT_REASON_CANCELED: u32 = 0;
pub const HV_EXIT_REASON_EXCEPTION: u32 = 1;
pub const HV_EXIT_REASON_VTIMER_ACTIVATED: u32 = 2;

pub const HV_INTERRUPT_TYPE_IRQ: u32 = 0;
pub const HV_INTERRUPT_TYPE_FIQ: u32 = 1;

/// `hv_vcpu_exit_t`, with `hv_vcpu_exit_exception_t` nested in it.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct VcpuExit {
    pub reason: u32,
    pub exception: ExitException,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ExitException {
    pub syndrome: u64,
    pub virtual_address: u64,
    pub physical_address: u64,
}

/// A general-purpose or special register (`hv_reg_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Reg(u32);

impl Reg {
    pub(crate) const COUNT: usize = 35;

    /// Every `hv_reg_t`: `X0` to `X30`, `PC`, `FPCR`, `FPSR` and `CPSR`.
    pub(crate) fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT as u32).map(Self)
    }

    pub(crate) fn index(self) -> usize {
        self.0 as usize
    }

    pub const PC: Self = Self(31);
    pub const FPCR: Self = Self(32);
    pub const FPSR: Self = Self(33);
    pub const CPSR: Self = Self(34);

    /// `X0` to `X30`.
    ///
    /// # Panics
    /// If `n > 30`: register 31 is the zero register or the stack pointer,
    /// depending on the instruction, and neither is an `hv_reg_t`.
    pub const fn x(n: u8) -> Self {
        assert!(n <= 30, "general-purpose registers are X0 to X30");
        Self(n as u32)
    }
}

macro_rules! sys_regs {
    ($($name:ident = $id:literal,)+) => {
        /// An EL1 or EL0 system register (`hv_sys_reg_t`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[allow(non_camel_case_types)]
        #[repr(u16)]
        pub enum SysReg {
            $($name = $id,)+
        }

        impl SysReg {
            /// Every system register a guest can change but [`SME_REGS`], and `MIDR_EL1` and
            /// `MPIDR_EL1`, which the host can.
            pub const ALL: &[Self] = &[$(Self::$name,)+];
        }
    };
}

sys_regs! {
    MDCCINT_EL1 = 0x8010,
    MDSCR_EL1 = 0x8012,
    MIDR_EL1 = 0xc000,
    MPIDR_EL1 = 0xc005,
    SCTLR_EL1 = 0xc080,
    ACTLR_EL1 = 0xc081,
    CPACR_EL1 = 0xc082,
    TTBR0_EL1 = 0xc100,
    TTBR1_EL1 = 0xc101,
    TCR_EL1 = 0xc102,
    APIAKEYLO_EL1 = 0xc108,
    APIAKEYHI_EL1 = 0xc109,
    APIBKEYLO_EL1 = 0xc10a,
    APIBKEYHI_EL1 = 0xc10b,
    APDAKEYLO_EL1 = 0xc110,
    APDAKEYHI_EL1 = 0xc111,
    APDBKEYLO_EL1 = 0xc112,
    APDBKEYHI_EL1 = 0xc113,
    APGAKEYLO_EL1 = 0xc118,
    APGAKEYHI_EL1 = 0xc119,
    SPSR_EL1 = 0xc200,
    ELR_EL1 = 0xc201,
    SP_EL0 = 0xc208,
    AFSR0_EL1 = 0xc288,
    AFSR1_EL1 = 0xc289,
    ESR_EL1 = 0xc290,
    FAR_EL1 = 0xc300,
    PAR_EL1 = 0xc3a0,
    MAIR_EL1 = 0xc510,
    AMAIR_EL1 = 0xc518,
    VBAR_EL1 = 0xc600,
    CONTEXTIDR_EL1 = 0xc681,
    TPIDR_EL1 = 0xc684,
    CNTKCTL_EL1 = 0xc708,
    CSSELR_EL1 = 0xd000,
    TPIDR_EL0 = 0xde82,
    TPIDRRO_EL0 = 0xde83,
    CNTV_CTL_EL0 = 0xdf19,
    CNTV_CVAL_EL0 = 0xdf1a,
    SP_EL1 = 0xe208,

    // Hardware breakpoints and watchpoints.
    DBGBVR0_EL1 = 0x8004, DBGBCR0_EL1 = 0x8005, DBGWVR0_EL1 = 0x8006, DBGWCR0_EL1 = 0x8007,
    DBGBVR1_EL1 = 0x800c, DBGBCR1_EL1 = 0x800d, DBGWVR1_EL1 = 0x800e, DBGWCR1_EL1 = 0x800f,
    DBGBVR2_EL1 = 0x8014, DBGBCR2_EL1 = 0x8015, DBGWVR2_EL1 = 0x8016, DBGWCR2_EL1 = 0x8017,
    DBGBVR3_EL1 = 0x801c, DBGBCR3_EL1 = 0x801d, DBGWVR3_EL1 = 0x801e, DBGWCR3_EL1 = 0x801f,
    DBGBVR4_EL1 = 0x8024, DBGBCR4_EL1 = 0x8025, DBGWVR4_EL1 = 0x8026, DBGWCR4_EL1 = 0x8027,
    DBGBVR5_EL1 = 0x802c, DBGBCR5_EL1 = 0x802d, DBGWVR5_EL1 = 0x802e, DBGWCR5_EL1 = 0x802f,
    DBGBVR6_EL1 = 0x8034, DBGBCR6_EL1 = 0x8035, DBGWVR6_EL1 = 0x8036, DBGWCR6_EL1 = 0x8037,
    DBGBVR7_EL1 = 0x803c, DBGBCR7_EL1 = 0x803d, DBGWVR7_EL1 = 0x803e, DBGWCR7_EL1 = 0x803f,
    DBGBVR8_EL1 = 0x8044, DBGBCR8_EL1 = 0x8045, DBGWVR8_EL1 = 0x8046, DBGWCR8_EL1 = 0x8047,
    DBGBVR9_EL1 = 0x804c, DBGBCR9_EL1 = 0x804d, DBGWVR9_EL1 = 0x804e, DBGWCR9_EL1 = 0x804f,
    DBGBVR10_EL1 = 0x8054, DBGBCR10_EL1 = 0x8055, DBGWVR10_EL1 = 0x8056, DBGWCR10_EL1 = 0x8057,
    DBGBVR11_EL1 = 0x805c, DBGBCR11_EL1 = 0x805d, DBGWVR11_EL1 = 0x805e, DBGWCR11_EL1 = 0x805f,
    DBGBVR12_EL1 = 0x8064, DBGBCR12_EL1 = 0x8065, DBGWVR12_EL1 = 0x8066, DBGWCR12_EL1 = 0x8067,
    DBGBVR13_EL1 = 0x806c, DBGBCR13_EL1 = 0x806d, DBGWVR13_EL1 = 0x806e, DBGWCR13_EL1 = 0x806f,
    DBGBVR14_EL1 = 0x8074, DBGBCR14_EL1 = 0x8075, DBGWVR14_EL1 = 0x8076, DBGWCR14_EL1 = 0x8077,
    DBGBVR15_EL1 = 0x807c, DBGBCR15_EL1 = 0x807d, DBGWVR15_EL1 = 0x807e, DBGWCR15_EL1 = 0x807f,
}

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    pub fn hv_vm_create(config: *mut c_void) -> i32;
    pub fn hv_vm_destroy() -> i32;
    pub fn hv_vm_map(addr: *mut c_void, ipa: u64, size: usize, flags: u64) -> i32;
    pub fn hv_vm_unmap(ipa: u64, size: usize) -> i32;
    pub fn hv_vm_protect(ipa: u64, size: usize, flags: u64) -> i32;

    pub fn hv_vcpu_create(vcpu: *mut u64, exit: *mut *mut VcpuExit, config: *mut c_void) -> i32;
    pub fn hv_vcpu_destroy(vcpu: u64) -> i32;
    pub fn hv_vcpu_get_reg(vcpu: u64, reg: Reg, value: *mut u64) -> i32;
    pub fn hv_vcpu_set_reg(vcpu: u64, reg: Reg, value: u64) -> i32;
    pub fn hv_vcpu_get_sys_reg(vcpu: u64, reg: u16, value: *mut u64) -> i32;
    pub fn hv_vcpu_set_sys_reg(vcpu: u64, reg: u16, value: u64) -> i32;
    pub fn hv_vcpu_get_simd_fp_reg(vcpu: u64, reg: u32, value: *mut u128) -> i32;
    /// The real signature has a third parameter, passed in `V0`, that stable
    /// Rust cannot express. Only [`set_simd_fp_reg`] may call this.
    fn hv_vcpu_set_simd_fp_reg();
    pub fn hv_vcpu_get_sme_state(vcpu: u64, state: *mut SmeState) -> i32;
    pub fn hv_vcpu_set_sme_state(vcpu: u64, state: *const SmeState) -> i32;
    pub fn hv_vcpu_get_vtimer_mask(vcpu: u64, masked: *mut bool) -> i32;
    pub fn hv_vcpu_set_vtimer_mask(vcpu: u64, masked: bool) -> i32;
    pub fn hv_vcpu_get_vtimer_offset(vcpu: u64, offset: *mut u64) -> i32;
    pub fn hv_vcpu_set_vtimer_offset(vcpu: u64, offset: u64) -> i32;
    pub fn hv_vcpu_set_pending_interrupt(vcpu: u64, kind: u32, pending: bool) -> i32;
    pub fn hv_vcpu_run(vcpu: u64) -> i32;
    pub fn hv_vcpu_get_exec_time(vcpu: u64, time: *mut u64) -> i32;
    pub fn hv_vcpus_exit(vcpus: *mut u64, vcpu_count: u32) -> i32;
}

unsafe extern "C" {
    /// `<libkern/OSCacheControl.h>`, part of libSystem.
    pub fn sys_icache_invalidate(start: *mut c_void, len: usize);

    /// `<mach/mach_time.h>`
    safe fn mach_absolute_time() -> u64;
    /// The argument is a `mach_timebase_info_t`: numerator and denominator.
    fn mach_timebase_info(info: *mut [u32; 2]) -> i32;

    /// `<mach/mach_init.h>`: what the `mach_task_self()` macro reads.
    safe static mach_task_self_: u32;

    /// `<mach/mach_vm.h>`
    fn mach_vm_remap(
        target_task: u32,
        target_address: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        src_task: u32,
        src_address: u64,
        copy: u32,
        cur_protection: *mut i32,
        max_protection: *mut i32,
        inheritance: u32,
    ) -> i32;
}

/// Arm before entering HVF. Ordinary background timers can be coalesced
/// for longer than the entire CPU quota. Closing the writer cancels the wait.
pub fn deadline(
    limit: std::time::Duration,
) -> std::io::Result<(
    std::io::PipeWriter,
    impl FnOnce() -> std::io::Result<bool> + Send,
)> {
    use std::io::{Error, ErrorKind};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let (reader, writer) = std::io::pipe()?;
    // SAFETY: kqueue takes no pointers and returns a fresh descriptor on success.
    let fd = unsafe { libc::kqueue() };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: sole owner of the checked descriptor.
    let queue = unsafe { OwnedFd::from_raw_fd(fd) };
    let timer = libc::kevent {
        ident: 1,
        filter: libc::EVFILT_TIMER,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_NSECONDS | libc::NOTE_CRITICAL,
        data: limit.as_nanos().clamp(1, isize::MAX as u128) as isize,
        udata: std::ptr::null_mut(),
    };
    let cancel = libc::kevent {
        ident: reader.as_raw_fd() as usize,
        filter: libc::EVFILT_READ,
        fflags: 0,
        data: 0,
        ..timer
    };
    let changes = [timer, cancel];
    // SAFETY: two live change records, no output buffer. Both descriptors remain open.
    if unsafe {
        libc::kevent(
            fd,
            changes.as_ptr(),
            2,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(Error::last_os_error());
    }
    Ok((writer, move || {
        let _reader = reader;
        loop {
            let mut event = std::mem::MaybeUninit::<libc::kevent>::uninit();
            // SAFETY: no changes, space for one result, blocking wait.
            let n = unsafe {
                libc::kevent(
                    queue.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    event.as_mut_ptr(),
                    1,
                    std::ptr::null(),
                )
            };
            if n == 1 {
                // SAFETY: kevent returned one initialized record.
                let event = unsafe { event.assume_init() };
                if event.flags & libc::EV_ERROR != 0 {
                    return Err(Error::from_raw_os_error(event.data as i32));
                }
                return Ok(event.filter == libc::EVFILT_TIMER);
            }
            if n < 0 {
                let error = Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }))
}

const VM_FLAGS_ANYWHERE: i32 = 1;
const VM_FLAGS_OVERWRITE: i32 = 0x4000;
const VM_INHERIT_COPY: u32 = 1;

/// The host time that the guest's virtual counter is relative to.
pub fn host_time() -> u64 {
    mach_absolute_time()
}

/// What to multiply [`host_time`] by, and divide it by, to get nanoseconds.
pub fn timebase() -> (u32, u32) {
    static TIMEBASE: OnceLock<(u32, u32)> = OnceLock::new();
    *TIMEBASE.get_or_init(|| {
        let mut info = [1, 1];
        // SAFETY: `info` has the layout of the structure. This never fails.
        unsafe { mach_timebase_info(&mut info) };
        (info[0], info[1])
    })
}

/// Map a copy-on-write copy of `len` bytes at `src` at an address the kernel
/// picks. Fails with a `kern_return_t`.
///
/// # Safety
/// `src` must be page-aligned, and the `len` bytes there mapped.
pub unsafe fn clone_pages(src: *const c_void, len: usize) -> std::result::Result<*mut u8, i32> {
    // SAFETY: the kernel only reads the source, which the caller vouches for,
    // and places the copy where nothing else is mapped.
    unsafe { remap(0, src, len, VM_FLAGS_ANYWHERE, true) }.map(|address| address as *mut u8)
}

/// Map the memory at `src` a second time, at an address the kernel picks. Fails with a
/// `kern_return_t`.
///
/// # Safety
/// `src` must be page-aligned, and the `len` bytes there mapped.
pub unsafe fn alias_pages(src: *const c_void, len: usize) -> std::result::Result<*mut u8, i32> {
    // SAFETY: as in `clone_pages`.
    unsafe { remap(0, src, len, VM_FLAGS_ANYWHERE, false) }.map(|address| address as *mut u8)
}

/// Replace what is mapped at `dst` by a copy-on-write copy of `len` bytes at `src`.
/// Fails with a `kern_return_t`.
///
/// # Safety
/// Both must be page-aligned, the `len` bytes there mapped, and not overlap. There must
/// be no references to those at `dst`.
pub unsafe fn replace_pages(
    dst: *mut c_void,
    src: *const c_void,
    len: usize,
) -> std::result::Result<(), i32> {
    // SAFETY: up to the caller.
    unsafe { remap(dst as u64, src, len, VM_FLAGS_OVERWRITE, true) }.map(drop)
}

/// # Safety
/// As for [`clone_pages`] or, with `VM_FLAGS_OVERWRITE`, [`replace_pages`].
unsafe fn remap(
    mut address: u64,
    src: *const c_void,
    len: usize,
    flags: i32,
    copy: bool,
) -> std::result::Result<u64, i32> {
    let (mut current, mut maximum) = (0, 0);
    // SAFETY: up to the caller.
    let status = unsafe {
        mach_vm_remap(
            mach_task_self_,
            &mut address,
            len as u64,
            0,
            flags,
            mach_task_self_,
            src as u64,
            copy.into(),
            &mut current,
            &mut maximum,
            VM_INHERIT_COPY,
        )
    };
    match status {
        0 => Ok(address),
        code => Err(code),
    }
}

/// Guest-visible identification registers, distinct from writable execution state.
pub const ID_AA64PFR1_EL1: u16 = 0xc021;
pub const PFR1_SME: u64 = 0xf << 24;

/// The feature baseline is fixed for the lifetime of the hardware vCPU.
/// None denotes registers missing from the host API, distinct from a zero value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuFeatures {
    pub id_aa64pfr0_el1: u64,
    pub id_aa64pfr1_el1: u64,
    pub id_aa64pfr2_el1: Option<u64>,
    pub id_aa64isar: [Option<u64>; 3],
    pub id_aa64mmfr: [Option<u64>; 5],
    pub id_aa64dfr: [Option<u64>; 2],
    pub id_aa64smfr0_el1: Option<u64>,
    pub id_aa64zfr0_el1: Option<u64>,
    pub sme_state: bool,
}

/// `SMPRI_EL1`, `SMCR_EL1` and `TPIDR2_EL0`, which only a host with SME has.
pub const SME_REGS: [u16; 3] = [0xc094, 0xc096, 0xde85];

/// `hv_vcpu_sme_state_t`
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SmeState {
    pub streaming: bool,
    pub za_enabled: bool,
}

/// Set `Q0` to `Q31`.
///
/// # Safety
/// `vcpu` must be a live vCPU owned by this thread.
pub unsafe fn set_simd_fp_reg(vcpu: u64, reg: u32, value: u128) -> i32 {
    let status: u64;
    // SAFETY: this is an ordinary C call, in accordance with AAPCS64, of
    // `hv_return_t (hv_vcpu_t, hv_simd_fp_reg_t, hv_simd_fp_uchar16_t)`.
    unsafe {
        std::arch::asm!(
            "ldr q0, [{value}]",
            "bl {function}",
            value = in(reg) &raw const value,
            function = sym hv_vcpu_set_simd_fp_reg,
            inlateout("x0") vcpu => status,
            in("w1") reg,
            clobber_abi("C"),
        );
    }
    // The upper half of `X0` is unspecified.
    status as i32
}

/// Turn the `hv_return_t` of `call` into a `Result`.
pub fn check(call: &'static str, status: i32) -> Result<()> {
    match status {
        0 => Ok(()),
        code => Err(Error::Hypervisor {
            call,
            status: HvStatus(code.cast_unsigned()),
        }),
    }
}
