// SPDX-License-Identifier: Apache-2.0
//! Stop on exact UART boundaries. Limit each drain, even within one frame.
use super::{Result, fault};
use crate::state;
use ivm_guest_init::{
    Request, Response,
    frame::{MAX_SERIAL_FRAME_LEN, write_serial_frame},
    protocol::PROTOCOL_VERSION,
    supervisor::{SERIAL_ACK, SERIAL_CHUNK, SERIAL_READY},
};
use ivm_vmm::{CancelHandle, Handler, Stop, Vcpu};
use std::time::{Duration, Instant};

struct Boundary<F>(CancelHandle, F);
impl<F: Fn(&[u8]) -> bool> Handler for Boundary<F> {
    fn sent(&mut self, out: &[u8]) {
        if (self.1)(out) {
            let _ = self.0.cancel();
        }
    }
}

pub(super) struct Serial<'a, 'vm> {
    pub cpu: &'a mut Vcpu<'vm>,
    pub until: Instant,
    pub gate: &'a state::Gate,
}

impl Serial<'_, '_> {
    fn receive(&mut self, stop: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>> {
        self.gate.check_open()?;
        let mut boundary = Boundary(self.cpu.cancel_handle(), stop);
        let reason = self
            .cpu
            .run(
                &mut boundary,
                self.until.saturating_duration_since(Instant::now()),
            )
            .map_err(fault)?;
        self.gate.check_open()?;
        let bytes = self
            .cpu
            .board_mut()
            .ok_or_else(|| fault("missing UART"))?
            .drain_output();
        if reason != Stop::Canceled || !(boundary.1)(&bytes) {
            return Err(fault(format!(
                "Linux serial stopped at {reason:?} after {} bytes",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    fn response(&mut self) -> Result<Response> {
        let header = self.receive(|bytes| bytes.len() == 4)?;
        let length = u32::from_be_bytes(
            header
                .try_into()
                .map_err(|_| fault("invalid Linux response header"))?,
        ) as usize;
        if !(1..=MAX_SERIAL_FRAME_LEN).contains(&length) {
            return Err(fault("invalid Linux response length"));
        }
        let mut payload = Vec::with_capacity(length);
        while payload.len() < length {
            let n = (length - payload.len()).min(256 << 10);
            payload.extend(self.receive(|bytes| bytes.len() == n)?);
        }
        match Response::decode_serial(&payload).map_err(fault)? {
            Response::Error { code, message, .. } => {
                Err(fault(format!("guest {code:?}: {message}")))
            }
            reply => Ok(reply),
        }
    }

    pub fn ready(&mut self) -> Result<()> {
        self.receive(|bytes| bytes.ends_with(SERIAL_READY) || bytes.len() == 1 << 20)?;
        if self.response()?
            != (Response::Ready {
                protocol: PROTOCOL_VERSION,
            })
        {
            return Err(fault("incompatible Linux supervisor"));
        }
        Ok(())
    }

    pub fn request(&mut self, request: Request) -> Result<Response> {
        let mut frame = Vec::new();
        write_serial_frame(&mut frame, &request).map_err(fault)?;
        let mut chunks = frame.chunks(SERIAL_CHUNK).peekable();
        while let Some(chunk) = chunks.next() {
            self.cpu
                .board_mut()
                .ok_or_else(|| fault("missing UART"))?
                .send(chunk)
                .map_err(fault)?;
            if chunks.peek().is_some() && self.receive(|bytes| bytes.len() == 1)? != [SERIAL_ACK] {
                return Err(fault("invalid serial acknowledgement"));
            }
        }
        self.response()
    }

    pub fn synchronize(&mut self) -> Result<()> {
        let unix_ns = state::since_epoch().as_nanos().try_into().map_err(fault)?;
        let Response::Clock {
            id: 1, realtime_ns, ..
        } = self.request(Request::SyncClock { id: 1, unix_ns })?
        else {
            return Err(fault("missing guest clock sample"));
        };
        if state::since_epoch().abs_diff(Duration::from_nanos(realtime_ns)) > Duration::from_secs(2)
        {
            return Err(fault("guest wall time outside tolerance"));
        }
        Ok(())
    }
}
