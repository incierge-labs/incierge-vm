// SPDX-License-Identifier: Apache-2.0
//! Everything a guest can make the CPU report, not only what a compiler emits. `Vcpu` takes
//! its actions from these values. The fuzz target `esr_exit` does the same with random ones.

#[macro_use]
mod common;

use std::collections::BTreeSet;

use ivm_vmm::{Board, Exit, Handler, NOT_SUPPORTED, PAGE_SIZE, Perms, Reg, Stop, Vm, gic};

use common::{PLENTY, RAM, STACK_TOP, boot, exclusive, power_off};

const DATA_ABORT: u64 = 0x24;
const IPA: u64 = 0x0900_0ff9;

/// All combinations of the fields of a data abort: ISV, SAS, SSE, SRT, SF, WnR, CM, S1PTW.
fn data_aborts() -> impl Iterator<Item = [u64; 8]> {
    (0..1_u64 << 13).map(|n| {
        let field = |low: u32, len: u32| n >> low & ((1 << len) - 1);
        [
            field(0, 1),
            field(1, 2),
            field(3, 1),
            field(4, 5),
            field(9, 1),
            field(10, 1),
            field(11, 1),
            field(12, 1),
        ]
    })
}

#[test]
fn every_data_abort_moves_the_bytes_that_the_manual_says() {
    let values = [
        0,
        0x7f,
        0x80,
        0x7fff,
        0x8000,
        0x8000_0000,
        0x89ab_cdef_8765_4321,
        u64::MAX,
    ];
    let (mut described, mut zero_register) = (0, 0);
    for [isv, sas, sse, srt, sf, wnr, cm, s1ptw] in data_aborts() {
        let esr = DATA_ABORT << 26
            | 1 << 25
            | isv << 24
            | sas << 22
            | sse << 21
            | srt << 16
            | sf << 15
            | cm << 8
            | s1ptw << 7
            | wnr << 6
            | 0b000110;
        let Exit::DataAbort(abort) = Exit::decode_exception(esr, IPA) else {
            panic!("{esr:#x} is a data abort");
        };
        assert_eq!((abort.ipa, abort.write), (IPA, wnr == 1), "{esr:#x}");
        let Some(transfer) = abort.transfer else {
            assert!(isv == 0 || cm == 1 || s1ptw == 1, "{esr:#x}");
            continue;
        };
        assert_eq!((isv, cm, s1ptw), (1, 0, 0), "{esr:#x}");
        described += 1;
        // 31 is the zero register here and never the stack pointer, which is none of these.
        assert!(transfer.reg <= 31);
        zero_register += usize::from(transfer.reg == 31);
        assert_eq!(u64::from(transfer.reg), srt);
        let size = 1_u32 << sas;
        assert_eq!(u32::from(transfer.size), size);
        for value in values {
            let (stored, loaded) = (transfer.truncate(value), transfer.extend(value));
            let memory = value as u128 % (1 << (8 * size));
            assert_eq!(u128::from(stored), memory, "{esr:#x}");
            let is_negative = sse == 1 && memory >> (8 * size - 1) == 1;
            let sign = if is_negative {
                u128::MAX << (8 * size)
            } else {
                0
            };
            let register = if sf == 1 { 64 } else { 32 };
            // Also if an access of 8 bytes is said to be into a W register: that left the
            // upper half in it, which was found by the audit for docs/M18_CVP.md.
            assert_eq!(
                u128::from(loaded),
                (memory | sign) % (1 << register),
                "{esr:#x} {value:#x}"
            );
        }
    }
    // Of 2^13, those with one certain value of three bits.
    assert_eq!((described, zero_register), (1 << 10, 1 << 5));
}

#[test]
fn every_exception_class_is_handled_as_itself_or_by_nobody() {
    let mut handled = BTreeSet::new();
    for class in 0..64_u64 {
        // Each bit of the rest alone, none, and all, including the reserved upper half.
        let rest = (0..64)
            .map(|n| 1 << n)
            .chain([0, u64::MAX, 0xaaaa_aaaa_aaaa_aaaa]);
        for rest in rest {
            let esr = rest & !(0x3f << 26) | class << 26;
            let ok = match Exit::decode_exception(esr, IPA) {
                Exit::WaitForEvent | Exit::WaitForInterrupt => class == 0x01,
                Exit::Hvc { imm } => class == 0x16 && imm == esr as u16,
                Exit::SystemRegister(access) => class == 0x18 && access.reg < 32,
                Exit::InstructionAbort { ipa } => class == 0x20 && ipa == IPA,
                Exit::DataAbort(abort) => class == DATA_ABORT && abort.ipa == IPA,
                Exit::Exception { syndrome } => {
                    assert!(!handled.contains(&class));
                    assert_eq!(syndrome, esr);
                    continue;
                }
                other => panic!("{esr:#x} became {other:?}"),
            };
            assert!(ok, "{esr:#x}");
            handled.insert(class);
        }
    }
    assert_eq!(
        handled,
        BTreeSet::from([0x01, 0x16, 0x18, 0x20, DATA_ABORT])
    );
}

#[test]
fn accesses_across_the_edges_of_devices_belong_to_where_they_start() {
    // GICD, GICR, the serial port and the clock.
    let windows = [
        (gic::DISTRIBUTOR, 0x1_0000),
        (0x0801_0000, 0x1_0000),
        (0x0901_0000, 0x1000),
        (0x0902_0000, 0x1000),
    ];
    let is_there = |ipa: u64| {
        windows
            .iter()
            .any(|&(at, len)| (at..at + len).contains(&ipa))
    };
    let (mut served, mut refused) = (0, 0);
    let edges = windows.iter().flat_map(|&(at, len)| [at, at + len]);
    for edge in edges.chain([8, u64::MAX - 15]) {
        for ipa in edge - 8..edge + 8 {
            for size in [1, 2, 4, 8] {
                let mut board = Board::default();
                let value = board.mmio_read(ipa, size);
                assert_eq!(value.is_some(), is_there(ipa), "{ipa:#x}");
                let done = board.mmio_write(ipa, size, u64::MAX, |_| ());
                assert_eq!(done.is_some(), is_there(ipa), "{ipa:#x}");
                if is_there(ipa) {
                    served += 1;
                } else {
                    refused += 1;
                }
            }
        }
    }
    assert!(served > 0 && refused > 0);
}

/// Answers one immediate only, and notes all that it was asked for.
#[derive(Default)]
struct Picky(Vec<u16>);

const KNOWN: u16 = 0x1234;

impl Handler for Picky {
    fn hypercall(&mut self, imm: u16, args: &[u64; 8]) -> u64 {
        self.0.push(imm);
        if imm == KNOWN {
            args[0] + 1
        } else {
            NOT_SUPPORTED
        }
    }
}

/// `HVC` with each of its 65536 immediates, on the CPU. The guest counts what was refused.
#[test]
fn every_immediate_of_hvc_returns_to_the_guest() {
    let _guard = exclusive();
    // mov x0, #5; hvc #imm; cmn x0, #1; cinc x2, x2, eq
    let [mov, hvc, cmn, cinc] = [0xd280_00a0_u32, 0xd400_0002, 0xb100_041f, 0x9a82_1442];
    let mut code: Vec<u8> = (0..=u16::MAX)
        .flat_map(|imm| [mov, hvc | u32::from(imm) << 5, cmn, cinc])
        .flat_map(u32::to_le_bytes)
        .collect();
    code.extend(guest!("mov x1, x2"));
    code.extend(power_off());
    let mut vm = Vm::new().unwrap();
    let size = code.len().next_multiple_of(PAGE_SIZE);
    assert!(RAM + (size as u64) > STACK_TOP, "the stack is not used");
    vm.map_ram(RAM, size, Perms::RWX).unwrap();
    vm.write(RAM, &code).unwrap();
    let mut vcpu = boot(&vm);
    let mut host = Picky::default();
    assert_eq!(vcpu.run(&mut host, PLENTY).unwrap(), Stop::PowerOff);
    assert!(host.0.iter().copied().eq(0..=u16::MAX));
    // Control: the one that is known was answered, so the guest can tell the difference.
    assert_eq!(vcpu.reg(Reg::x(1)).unwrap(), 0xffff);
}
