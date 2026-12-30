// SPDX-License-Identifier: Apache-2.0
//! Frames between the host and the first process of a Linux guest, and the messages in them.

use ivm_guest_init::codec::Encode;
use ivm_guest_init::frame::{FrameError, MAX_FRAME_LEN, read_frame, write_frame};
use ivm_guest_init::{ExecCommand, Request, Response};

use crate::Input;

pub fn check(data: &[u8]) {
    let mut rest = data;
    let mut at = 0;
    let end = loop {
        let payload = match read_frame(&mut rest) {
            Ok(Some(payload)) => payload,
            end => break end,
        };
        let len = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        assert!((1..=MAX_FRAME_LEN).contains(&len));
        assert_eq!(payload, data[at + 4..at + 4 + len]);
        at += 4 + len;
        assert_eq!(rest.len(), data.len() - at, "nothing of the next one is gone");
        message(&payload);
    };
    // It ends where there is no complete frame, and says why.
    let len = data[at..].first_chunk().map(|len| u32::from_be_bytes(*len) as usize);
    match (end, len) {
        (Ok(None), _) => assert_eq!(at, data.len(), "there is more"),
        (Err(FrameError::BadLength(bad)), Some(len)) => {
            assert!(bad == len && !(1..=MAX_FRAME_LEN).contains(&len));
        }
        (Err(FrameError::Truncated), len) => {
            assert!(at < data.len());
            assert!(len.is_none_or(|len| (1..=MAX_FRAME_LEN).contains(&len) && data.len() - at - 4 < len));
        }
        (end, _) => panic!("{end:?}"),
    }
    message(data);

    let mut input = Input(data);
    let mut text = || {
        let len = input.u8().into();
        String::from_utf8_lossy(input.bytes(len)).into_owned()
    };
    let request = Request::Exec {
        id: data.len() as u64,
        command: ExecCommand {
            argv: vec![text(), text()],
            env: [(text(), text()), (text(), text())].into(),
            cwd: data.len().is_multiple_of(2).then(|| text().into()),
            timeout_ms: u64::MAX,
        },
    };
    let mut wire = Vec::new();
    write_frame(&mut wire, &request).unwrap();
    let payload = read_frame(&mut &wire[..]).unwrap().unwrap();
    assert_eq!(Request::decode(&payload), Ok(request));
}

/// Whatever is a message is so in one way only.
fn message(payload: &[u8]) {
    let again = |message: &dyn Encode| {
        let mut bytes = Vec::new();
        message.encode(&mut bytes);
        assert_eq!(bytes, payload);
    };
    if let Ok(request) = Request::decode(payload) {
        assert_eq!(
            Request::id_of(payload),
            Some(match request {
                Request::Ping { id }
                | Request::Shutdown { id }
                | Request::Exec { id, .. }
                | Request::Import { id, .. }
                | Request::Export { id }
                | Request::SeedReadOnly { id, .. }
                | Request::ImportDelta { id, .. }
                | Request::ExportDelta { id }
                | Request::SyncClock { id, .. } => id,
            })
        );
        again(&request);
    }
    if let Ok(response) = Response::decode(payload) {
        again(&response);
    }
}
