// SPDX-License-Identifier: Apache-2.0
//! A blocking client for the control-plane daemon.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use ivm_proto::{
    ActionableRefusal, DiffEntry, ExecReceipt, ExecRequest, ForkRequest, IntentFrame,
    IntentOutcome, SettlementReceipt, SnapshotId, TapEvent, VmId, VmSpec, WagError,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::rpc::{self, RpcError, VmCreated};
use crate::server::{MAX_REQUEST_BYTES, connect_socket};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The daemon answered with an error.
    #[error(transparent)]
    Rpc(#[from] RpcError),
    /// The connection failed. The request may or may not have been executed.
    #[error("connection: {0}")]
    Io(#[from] io::Error),
    #[error("malformed response: {0}")]
    Protocol(String),
    /// The daemon would not read it, and close the connection. It was not sent.
    #[error("a request of {0} bytes is too long")]
    TooLong(usize),
}

impl ClientError {
    /// Why the daemon has refused, if it has.
    pub fn refusal(&self) -> Option<ActionableRefusal> {
        match self {
            Self::Rpc(e) => e.refusal(),
            _ => None,
        }
    }

    /// The WAG denial behind this error, if there is one.
    pub fn wag(&self) -> Option<WagError> {
        match self {
            Self::Rpc(e) => e.wag(),
            _ => None,
        }
    }
}

/// One persistent connection. After an error other than [`ClientError::Rpc`] and
/// [`ClientError::TooLong`], drop it and connect again.
pub struct Client {
    stream: BufReader<UnixStream>,
    next_id: u64,
}

impl Client {
    /// Open a control socket using a path of 1–95 UTF-8 bytes.
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self {
            stream: BufReader::new(connect_socket(path.as_ref())?),
            next_id: 0,
        })
    }

    /// Call any method with untyped params.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut line = request.to_string();
        line.push('\n');
        if line.len() as u64 > MAX_REQUEST_BYTES {
            return Err(ClientError::TooLong(line.len()));
        }
        self.stream.get_mut().write_all(line.as_bytes())?;

        line.clear();
        self.stream.read_line(&mut line)?;
        if !line.ends_with('\n') {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let malformed = |why: String| ClientError::Protocol(why);
        let mut reply: Value = serde_json::from_str(&line).map_err(|e| malformed(e.to_string()))?;
        if reply.get("jsonrpc") != Some(&json!("2.0")) {
            return Err(malformed("not a response of JSON-RPC 2.0".into()));
        }
        // An error without an id is about a request whose id could not be read, and there is
        // only this one.
        let is_ours = match reply.get("id") {
            Some(Value::Null) | None => reply.get("error").is_some(),
            Some(found) => *found == json!(id),
        };
        if !is_ours {
            return Err(malformed(format!("expected a response to request {id}")));
        }
        if reply.get("error").is_some() && reply.get("result").is_some() {
            // It says nothing about what was done, so it is no refusal either.
            return Err(malformed("both result and error".into()));
        }
        if let Some(error) = reply.get_mut("error") {
            let error: RpcError =
                serde_json::from_value(error.take()).map_err(|e| malformed(e.to_string()))?;
            return Err(error.into());
        }
        match reply.get_mut("result") {
            Some(result) => Ok(result.take()),
            None => Err(malformed("neither result nor error".into())),
        }
    }

    /// Call any method whose types are in [`rpc`].
    pub fn typed<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: impl Serialize,
    ) -> Result<T, ClientError> {
        let malformed = |e: serde_json::Error| ClientError::Protocol(e.to_string());
        let params = serde_json::to_value(params)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        serde_json::from_value(self.call(method, params)?).map_err(malformed)
    }

    pub fn rollover_epoch(
        &mut self,
        operator_token: &str,
    ) -> Result<crate::spine::EpochReceipt, ClientError> {
        self.typed(
            "spine.rollover_epoch",
            json!({ "operator_token": operator_token }),
        )
    }

    pub fn restore_drill(
        &mut self,
        operator_token: &str,
    ) -> Result<crate::spine::RestoreDrillReceipt, ClientError> {
        self.typed(
            "spine.restore_drill",
            json!({ "operator_token": operator_token }),
        )
    }

    pub fn create(&mut self, spec: &VmSpec) -> Result<VmCreated, ClientError> {
        self.typed("vm.create", spec)
    }

    pub fn fork(&mut self, req: &ForkRequest) -> Result<VmCreated, ClientError> {
        self.typed("vm.fork", req)
    }

    pub fn exec(&mut self, req: &ExecRequest) -> Result<ExecReceipt, ClientError> {
        self.typed("vm.exec", req)
    }

    /// Edit a file of a VM, and hear at once whether it can still be parsed.
    pub fn patch_lines(
        &mut self,
        params: &rpc::PatchLinesParams,
    ) -> Result<rpc::PatchLinesReceipt, ClientError> {
        self.typed("vm.patch_lines", params)
    }

    /// Hand over a part of a file. The last part writes it.
    pub fn write_chunk(
        &mut self,
        params: &rpc::WriteChunkParams,
    ) -> Result<rpc::WriteChunkReceipt, ClientError> {
        self.typed("vm.write_chunk", params)
    }

    /// See [`verify_tap_events`](ivm_proto::verify_tap_events) to check the result.
    pub fn tap_read(&mut self, vm: &VmId, from_seq: u64) -> Result<Vec<TapEvent>, ClientError> {
        let vm = vm.clone();
        self.typed("vm.tap_read", rpc::TapReadParams { vm, from_seq })
    }

    pub fn diff(&mut self, vm: &VmId, base: &SnapshotId) -> Result<Vec<DiffEntry>, ClientError> {
        let (vm, base) = (vm.clone(), base.clone());
        self.typed("vm.diff", rpc::DiffParams { vm, base })
    }

    pub fn snapshot(&mut self, vm: &VmId) -> Result<SnapshotId, ClientError> {
        self.typed("vm.snapshot", rpc::VmParams { vm: vm.clone() })
    }

    pub fn rollback(&mut self, vm: &VmId, to: &SnapshotId) -> Result<(), ClientError> {
        let (vm, to) = (vm.clone(), to.clone());
        self.typed::<Value>("vm.rollback", rpc::RollbackParams { vm, to })?;
        Ok(())
    }

    pub fn destroy(&mut self, vm: &VmId) -> Result<(), ClientError> {
        let vm = vm.clone();
        self.typed::<Value>("vm.destroy", rpc::VmParams { vm })?;
        Ok(())
    }

    /// Do one of the 12 operations.
    pub fn intent(&mut self, frame: &IntentFrame) -> Result<IntentOutcome, ClientError> {
        self.typed("intent.call", frame)
    }

    pub fn settle(&mut self, jti: &str) -> Result<SettlementReceipt, ClientError> {
        let jti = jti.into();
        self.typed("wag.settle", rpc::SettleParams { jti })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_that_contradicts_itself_is_no_refusal() {
        let answer = |fields: &str| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let mut client = Client {
                stream: BufReader::new(ours),
                next_id: 0,
            };
            writeln!(&theirs, r#"{{"jsonrpc":"2.0","id":0,{fields}}}"#).unwrap();
            client.call("m", json!({}))
        };
        let error = r#""error":{"code":-32000,"message":"no"}"#;
        for result in ["1", "null"] {
            let both = answer(&format!(r#"{error},"result":{result}"#));
            assert!(matches!(both, Err(ClientError::Protocol(_))), "{both:?}");
        }
        // Controls.
        assert!(matches!(answer(error), Err(ClientError::Rpc(_))));
        assert_eq!(answer(r#""result":1"#).unwrap(), 1);
    }

    #[test]
    fn a_response_of_another_version_is_none() {
        let answer = |version: &str| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let mut client = Client {
                stream: BufReader::new(ours),
                next_id: 0,
            };
            writeln!(&theirs, r#"{{{version}"id":0,"result":42}}"#).unwrap();
            client.call("m", json!({}))
        };
        for other in [
            "",
            r#""jsonrpc":"1.0","#,
            r#""jsonrpc":2.0,"#,
            r#""jsonrpc":null,"#,
        ] {
            let result = answer(other);
            assert!(
                matches!(result, Err(ClientError::Protocol(_))),
                "{other}: {result:?}"
            );
        }
        // Control.
        assert_eq!(answer(r#""jsonrpc":"2.0","#).unwrap(), 42);
    }
}
