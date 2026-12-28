// SPDX-License-Identifier: Apache-2.0
//! Decoding of vCPU exits.
//!
//! Field positions are those of `ESR_EL2` in the Arm Architecture Reference
//! Manual (DDI 0487).

use crate::sys::{self, VcpuExit};

/// Why the vCPU returned control to the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exit {
    /// [`CancelHandle::cancel`](crate::CancelHandle::cancel) was called.
    Canceled,
    /// The time limit of [`Vcpu::run`](crate::Vcpu::run) passed.
    TimedOut,
    /// The virtual timer fired. It is now masked.
    VtimerActivated,
    /// `HVC #imm`. The PC is already at the next instruction.
    Hvc { imm: u16 },
    /// `WFE`. The PC is still at the instruction.
    WaitForEvent,
    /// `WFI`. The PC is still at the instruction.
    WaitForInterrupt,
    /// `WFIT`: the same until the virtual counter has got to the value in a register at the
    /// latest. `reg` is its number, where 31 is the zero register, or `None` if the hardware
    /// does not say. The PC is still at the instruction.
    WaitForInterruptUntil { reg: Option<u8> },
    /// `MRS` or `MSR` of a system register that is not there. The PC is still at the
    /// instruction.
    SystemRegister(SystemAccess),
    /// A load or store that stage 2 translation did not permit. The PC is still
    /// at the instruction.
    DataAbort(DataAbort),
    /// An instruction fetch that stage 2 translation did not permit.
    InstructionAbort { ipa: u64 },
    /// Any other exception taken to the hypervisor.
    Exception { syndrome: u64 },
    /// An exit reason this VMM does not know.
    Unknown { reason: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataAbort {
    pub ipa: u64,
    pub write: bool,
    /// What a device must do to complete the access. `None` if the hardware
    /// does not describe it, as for pairs, SIMD registers and writeback
    /// addressing, or if it is not an ordinary load or store.
    pub transfer: Option<Transfer>,
}

/// A trapped access to a system register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemAccess {
    /// The encoding of the register, as in [`SysReg`](crate::SysReg).
    pub register: u16,
    pub write: bool,
    /// The general-purpose register; 31 is the zero register.
    pub reg: u8,
}

/// The register side of a trapped load or store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// Access size in bytes: 1, 2, 4 or 8.
    pub size: u8,
    /// Register number; 31 is the zero register.
    pub reg: u8,
    /// Whether a load sign-extends the value.
    pub sign_extend: bool,
    /// Whether the register is an `X` rather than a `W` register.
    pub wide: bool,
}

impl Transfer {
    /// The low `size` bytes of `value`, or zero for an unsupported width.
    pub fn truncate(&self, value: u64) -> u64 {
        self.unused_bits()
            .map_or(0, |shift| value & (u64::MAX >> shift))
    }

    /// The register contents after a load that read `value`. A load into a `W` register
    /// clears the upper half, whatever the size of the access is said to be.
    pub fn extend(&self, value: u64) -> u64 {
        let Some(shift) = self.unused_bits() else {
            return 0;
        };
        let extended = if self.sign_extend {
            ((value << shift).cast_signed() >> shift).cast_unsigned()
        } else {
            value & (u64::MAX >> shift)
        };
        if self.wide {
            extended
        } else {
            extended & u64::from(u32::MAX)
        }
    }

    fn unused_bits(&self) -> Option<u32> {
        match self.size {
            1 | 2 | 4 | 8 => Some(64 - 8 * u32::from(self.size)),
            _ => None,
        }
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.reg <= 31 && self.unused_bits().is_some()
    }
}

const EC_WFX: u64 = 0x01;
const EC_HVC64: u64 = 0x16;
const EC_SYSTEM_REGISTER: u64 = 0x18;
const EC_INSTRUCTION_ABORT_LOWER_EL: u64 = 0x20;
const EC_DATA_ABORT_LOWER_EL: u64 = 0x24;

impl Exit {
    pub(crate) fn decode(raw: &VcpuExit) -> Self {
        match raw.reason {
            sys::HV_EXIT_REASON_CANCELED => Self::Canceled,
            sys::HV_EXIT_REASON_EXCEPTION => {
                let syndrome = raw.exception.syndrome;
                match Self::decode_exception(syndrome, raw.exception.physical_address) {
                    // Bit 0 of the instruction field is 0, bit 1 says that there is a time
                    // limit, and bit 2 that the number of its register is valid.
                    Self::WaitForInterrupt if bit(syndrome, 1) => Self::WaitForInterruptUntil {
                        reg: bit(syndrome, 2).then(|| bits(syndrome, 5, 5) as u8),
                    },
                    exit => exit,
                }
            }
            sys::HV_EXIT_REASON_VTIMER_ACTIVATED => Self::VtimerActivated,
            reason => Self::Unknown { reason },
        }
    }

    /// What an exception that was taken to the hypervisor means, by `ESR_EL2` and the guest
    /// physical address that it is about. Every value has a meaning, if only that nobody
    /// handles it. This only tells classes apart: a `WFIT` is a [`Self::WaitForInterrupt`]
    /// here, and what the vCPU returns is a [`Self::WaitForInterruptUntil`].
    pub fn decode_exception(syndrome: u64, ipa: u64) -> Self {
        match bits(syndrome, 26, 6) {
            EC_WFX if bit(syndrome, 0) => Self::WaitForEvent,
            EC_WFX => Self::WaitForInterrupt,
            EC_SYSTEM_REGISTER => Self::SystemRegister(SystemAccess {
                register: (bits(syndrome, 20, 2) << 14
                    | bits(syndrome, 14, 3) << 11
                    | bits(syndrome, 10, 4) << 7
                    | bits(syndrome, 1, 4) << 3
                    | bits(syndrome, 17, 3)) as u16,
                write: !bit(syndrome, 0),
                reg: bits(syndrome, 5, 5) as u8,
            }),
            EC_HVC64 => Self::Hvc {
                imm: bits(syndrome, 0, 16) as u16,
            },
            EC_INSTRUCTION_ABORT_LOWER_EL => Self::InstructionAbort { ipa },
            EC_DATA_ABORT_LOWER_EL => {
                let valid = bit(syndrome, 24);
                let cache_maintenance = bit(syndrome, 8);
                let page_table_walk = bit(syndrome, 7);
                Self::DataAbort(DataAbort {
                    ipa,
                    write: bit(syndrome, 6),
                    transfer: (valid && !cache_maintenance && !page_table_walk).then(|| Transfer {
                        size: 1 << bits(syndrome, 22, 2),
                        reg: bits(syndrome, 16, 5) as u8,
                        sign_extend: bit(syndrome, 21),
                        wide: bit(syndrome, 15),
                    }),
                })
            }
            _ => Self::Exception { syndrome },
        }
    }
}

fn bits(value: u64, low: u32, count: u32) -> u64 {
    (value >> low) & ((1 << count) - 1)
}

fn bit(value: u64, index: u32) -> bool {
    bits(value, index, 1) == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::ExitException;

    const IPA: u64 = 0x0900_0000;

    fn exception(syndrome: u64) -> Exit {
        Exit::decode(&VcpuExit {
            reason: sys::HV_EXIT_REASON_EXCEPTION,
            exception: ExitException {
                syndrome,
                virtual_address: 0,
                physical_address: IPA,
            },
        })
    }

    #[test]
    fn every_public_transfer_width_has_a_defined_result() {
        for size in 0..=u8::MAX {
            for sign_extend in [false, true] {
                let t = Transfer {
                    size,
                    reg: 0,
                    sign_extend,
                    wide: true,
                };
                let mask = match size {
                    1 => 0xff,
                    2 => 0xffff,
                    4 => 0xffff_ffff,
                    8 => u64::MAX,
                    _ => 0,
                };
                assert_eq!(t.truncate(u64::MAX), mask);
                assert_eq!(
                    t.extend(u64::MAX),
                    if sign_extend && mask != 0 {
                        u64::MAX
                    } else {
                        mask
                    }
                );
            }
        }
    }

    #[test]
    fn syndromes_decode_by_exception_class() {
        assert_eq!(exception(0x5a00_beef), Exit::Hvc { imm: 0xbeef });
        assert_eq!(exception(0x0600_0000), Exit::WaitForInterrupt);
        assert_eq!(exception(0x0600_0001), Exit::WaitForEvent);
        // MSR OSLAR_EL1, X5, whose encoding is 2, 0, 1, 0, 4.
        assert_eq!(
            exception(0x6200_0000 | 2 << 20 | 4 << 17 | 1 << 10 | 5 << 5),
            Exit::SystemRegister(SystemAccess {
                register: 0x8084,
                write: true,
                reg: 5,
            })
        );
        assert_eq!(exception(0x8200_0006), Exit::InstructionAbort { ipa: IPA });
        // An SMC, whose class is next to that of HVC.
        assert_eq!(
            exception(0x5e00_beef),
            Exit::Exception {
                syndrome: 0x5e00_beef
            }
        );
    }

    #[test]
    fn data_abort_syndrome_fields_decode() {
        // STRB W3: ISV, SAS=0, SRT=3, WnR, level 2 translation fault.
        assert_eq!(
            exception(0x9303_0046),
            Exit::DataAbort(DataAbort {
                ipa: IPA,
                write: true,
                transfer: Some(Transfer {
                    size: 1,
                    reg: 3,
                    sign_extend: false,
                    wide: false,
                }),
            })
        );
        // LDRSW X30: ISV, SAS=2, SSE, SRT=30, SF.
        assert_eq!(
            exception(0x93be_8006),
            Exit::DataAbort(DataAbort {
                ipa: IPA,
                write: false,
                transfer: Some(Transfer {
                    size: 4,
                    reg: 30,
                    sign_extend: true,
                    wide: true,
                }),
            })
        );
    }

    #[test]
    fn data_aborts_that_cannot_be_emulated_have_no_transfer() {
        let isv_clear = 0x9203_0046;
        let cache_maintenance = 0x9303_0146;
        let page_table_walk = 0x9303_00c6;
        for syndrome in [isv_clear, cache_maintenance, page_table_walk] {
            assert_eq!(
                exception(syndrome),
                Exit::DataAbort(DataAbort {
                    ipa: IPA,
                    write: true,
                    transfer: None,
                }),
                "{syndrome:#x}"
            );
        }
    }

    #[test]
    fn exit_reasons_other_than_exceptions_ignore_the_syndrome() {
        let decode = |reason| {
            Exit::decode(&VcpuExit {
                reason,
                exception: ExitException {
                    syndrome: 0x5a00_0000,
                    virtual_address: 0,
                    physical_address: 0,
                },
            })
        };
        assert_eq!(decode(0), Exit::Canceled);
        assert_eq!(decode(2), Exit::VtimerActivated);
        assert_eq!(decode(3), Exit::Unknown { reason: 3 });
    }

    #[test]
    fn a_wait_with_a_time_limit_is_told_from_one_without() {
        let until = |reg| Exit::WaitForInterruptUntil { reg };
        // WFIT X9, and the same with the zero register.
        assert_eq!(exception(0x0600_0006 | 9 << 5), until(Some(9)));
        assert_eq!(exception(0x0600_0006 | 31 << 5), until(Some(31)));
        // The number is not valid.
        assert_eq!(exception(0x0600_0002 | 9 << 5), until(None));
        // Control: WFET is an event, and WFI has no limit whatever the other fields say.
        assert_eq!(exception(0x0600_0007 | 9 << 5), Exit::WaitForEvent);
        assert_eq!(exception(0x0600_0004 | 9 << 5), Exit::WaitForInterrupt);
    }
}
