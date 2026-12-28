// SPDX-License-Identifier: Apache-2.0
//! The records that cross the bus: there is one encoding for each value, and nothing else
//! is accepted.

use ivm_devices::bus::BusEvent;
use ivm_devices::gate::Candidate;
use ivm_devices::wag::ToolReturn;
use ivm_proto::bus::{Call, Finding, Reply};
use ivm_proto::{IntentFrame, TypedBlobRef};

use crate::Input;

/// Valid records, which the input then changes.
fn template(which: u8) -> Vec<u8> {
    use ivm_proto::bus::{Device, Function, frame};
    use ivm_proto::{ActionableRefusal, Epoch, ExecutionId, MediaType, RefusalCode, Sha256Digest, Verdict};
    let digest = Sha256Digest::of(b"x");
    match which % 7 {
        0 | 1 => {
            let id = (ExecutionId::new("run").unwrap(), Epoch(1));
            let body = b"\x04\0\0\0body";
            frame(id, 1, Device::State, Function::StateGet, None, body).encode().unwrap()
        }
        2 => Reply { epoch: Epoch(1), call_seq: 1, is_repeated: false, result: Ok(b"yes".into()) }.encode(),
        3 => {
            let refusal = ActionableRefusal::new(RefusalCode::NotFound, "no");
            Reply { epoch: Epoch(1), call_seq: 1, is_repeated: true, result: Err(refusal) }.encode()
        }
        4 => Finding {
            nonce: [1; 16], artifact: digest, oracle: digest,
            structure: Verdict::Pass, domain: Verdict::Fail, rule: 1, observation: 2,
        }.encode(),
        5 => ToolReturn { name: "tool", len: 2, copied: 1, digest }.encode(),
        _ => TypedBlobRef::of(b"abc", MediaType::text()).encode(),
    }
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let kind = input.u8();
    let mut bytes = Vec::new();
    if kind & 0x80 == 0 {
        bytes = template(kind);
        input.mutate(&mut bytes);
    } else {
        bytes.extend(input.0);
    }
    let bytes = &bytes[..];
    if let Ok(frame) = IntentFrame::decode(bytes) {
        assert_eq!(frame.encode().unwrap(), bytes);
        if let Ok(call) = Call::of(&frame) {
            assert_eq!(call.function.op(), frame.intent_op);
            assert!(frame.payload_bytes.ends_with(call.body));
        }
    }
    if let Ok(reply) = Reply::decode(bytes) {
        assert_eq!(reply.encode(), bytes);
    }
    if let Ok(finding) = Finding::decode(bytes) {
        assert_eq!(finding.encode(), bytes);
    }
    if let Some(returned) = ToolReturn::decode(bytes) {
        assert!(returned.copied <= returned.len);
        assert_eq!(returned.encode(), bytes);
    }
    if let Ok(blob) = TypedBlobRef::decode(bytes) {
        assert_eq!(blob.encode(), bytes);
    }
    if let Ok(event) = BusEvent::decode(bytes) {
        assert_eq!(event.encode(), bytes);
    }
    if let Ok(candidate) = Candidate::decode(bytes) {
        assert_eq!(candidate.encode(), bytes);
    }
}
