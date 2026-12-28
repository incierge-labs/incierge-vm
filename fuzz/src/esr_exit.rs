// SPDX-License-Identifier: Apache-2.0
//! `ESR_EL2` and what is made of it, compared with the tables of the manual (DDI 0487, D24).

use ivm_vmm::{Exit, Transfer};

use crate::Input;

/// Bits `high` to `low`, as the manual writes them.
fn field(esr: u64, high: u32, low: u32) -> u64 {
    esr << (63 - high) >> (63 - high + low)
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let (mut esr, ipa, value) = (input.u64(), input.u64(), input.u64());
    // Most of the classes that there are mean the same, so pick one that does not.
    let class = input.u8();
    if class & 0x80 != 0 {
        let known = [0x01, 0x16, 0x18, 0x20, 0x24, 0x24, 0x24, 0x25];
        esr = esr & !(0x3f << 26) | known[usize::from(class & 7)] << 26;
    }
    one(esr, ipa, value);
}

pub fn one(esr: u64, ipa: u64, value: u64) {
    match (field(esr, 31, 26), Exit::decode_exception(esr, ipa)) {
        (0x01, Exit::WaitForInterrupt) => assert_eq!(field(esr, 0, 0), 0),
        (0x01, Exit::WaitForEvent) => assert_eq!(field(esr, 0, 0), 1),
        (0x16, Exit::Hvc { imm }) => assert_eq!(u64::from(imm), field(esr, 15, 0)),
        (0x18, Exit::SystemRegister(access)) => {
            assert_eq!(access.write, field(esr, 0, 0) == 0);
            assert_eq!(u64::from(access.reg), field(esr, 9, 5));
            // op0, op1, CRn, CRm, op2, as in `MSR`.
            let parts = [(21, 20, 2), (16, 14, 3), (13, 10, 4), (4, 1, 4), (19, 17, 3)];
            let encoding = parts
                .into_iter()
                .fold(0, |all, (high, low, len)| all << len | field(esr, high, low));
            assert_eq!(u64::from(access.register), encoding);
        }
        (0x20, Exit::InstructionAbort { ipa: at }) => assert_eq!(at, ipa),
        (0x24, Exit::DataAbort(abort)) => {
            assert_eq!((abort.ipa, abort.write), (ipa, field(esr, 6, 6) == 1));
            let is_described = field(esr, 24, 24) == 1;
            let is_ordinary = field(esr, 8, 7) == 0;
            assert_eq!(abort.transfer.is_some(), is_described && is_ordinary);
            if let Some(transfer) = abort.transfer {
                assert_eq!(u64::from(transfer.size), [1, 2, 4, 8][field(esr, 23, 22) as usize]);
                assert_eq!(u64::from(transfer.reg), field(esr, 20, 16));
                assert_eq!(transfer.sign_extend, field(esr, 21, 21) == 1);
                assert_eq!(transfer.wide, field(esr, 15, 15) == 1);
                registers(transfer, value);
            }
        }
        (class, Exit::Exception { syndrome }) => {
            assert!(![0x01, 0x16, 0x18, 0x20, 0x24].contains(&class));
            assert_eq!(syndrome, esr);
        }
        (class, exit) => panic!("class {class:#x} became {exit:?}"),
    }
}

/// What a store sends and a load leaves in the register, one byte after the other.
fn registers(transfer: Transfer, value: u64) {
    let size = usize::from(transfer.size);
    let mut stored = value.to_le_bytes();
    stored[size..].fill(0);
    assert_eq!(transfer.truncate(value), u64::from_le_bytes(stored));

    let mut loaded = stored;
    if transfer.sign_extend && loaded[size - 1] >= 0x80 {
        loaded[size..].fill(0xff);
    }
    if !transfer.wide {
        loaded[4..].fill(0);
    }
    assert_eq!(transfer.extend(value), u64::from_le_bytes(loaded));
}
