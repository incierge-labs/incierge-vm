// SPDX-License-Identifier: Apache-2.0
//! Compare the same IVMI state lookup over a Unix socket and HVF.
mod common;
#[path = "common/hardware.rs"]
mod hardware;
use common::*;
use ivm_devices::{Bus, VirtioTap, VmRole, gate::StateView};
use ivm_proto::{
    IntentFrame, VmId,
    bus::{Function, Reply, payload},
};
use std::{os::unix::net::UnixDatagram, time::Instant};

const BATCH: u64 = 128;
const SAMPLES: u64 = 40;

#[test]
fn state_round_trip() {
    hardware::require_hvf!();
    session(|stage, _, task, machine| {
        let mut worker = Worker::new(machine, task);
        let mut bus = Bus::new(
            VmRole::Worker,
            identity_of(&worker.machine),
            task.gate.clone(),
        );
        bus.insert(StateView(task.gate.clone())).unwrap();
        let mut tap = VirtioTap::new(VmId::mint(), 64);
        let f = Function::StateGet;
        let body = payload(f.device(), f, &[]);
        let op = (f.op() as u8).to_string();
        let class = (f.class() as u8).to_string();
        let count = BATCH.to_string();
        let argv: [&[u8]; 7] = [
            b"bus",
            op.as_bytes(),
            class.as_bytes(),
            b"",
            &body,
            b"",
            count.as_bytes(),
        ];
        let mut frame = IntentFrame {
            epoch_id: task.gate.state().epoch,
            execution_id: worker.execution(),
            call_seq: 0,
            capability_id: None,
            reversibility: f.class(),
            intent_op: f.op(),
            payload_bytes: body.clone(),
        };
        let (client, server) = UnixDatagram::pair().unwrap();
        for socket in [&client, &server] {
            socket.set_read_timeout(Some(PLENTY)).unwrap();
        }
        let mut ipc = Vec::new();
        let mut device = Vec::new();
        let mut buffer = [0; 512];
        for round in 0..=SAMPLES {
            let (elapsed, last) = std::thread::scope(|scope| {
                let peer = scope.spawn(|| {
                    let mut reply = [0; 512];
                    let start = Instant::now();
                    let mut last = Vec::new();
                    for _ in 0..BATCH {
                        frame.call_seq += 1;
                        client.send(&frame.encode().unwrap()).unwrap();
                        let n = client.recv(&mut reply).unwrap();
                        let answer = Reply::decode(&reply[..n]).unwrap();
                        assert_eq!(answer.call_seq, frame.call_seq);
                        last = answer.result.unwrap();
                    }
                    (start.elapsed().as_nanos(), last)
                });
                for _ in 0..BATCH {
                    let n = server.recv(&mut buffer).unwrap();
                    let answer = bus.serve(stage.vm, &mut tap, None, &buffer[..n]);
                    server.send(&answer.encode()).unwrap();
                }
                peer.join().unwrap()
            });
            let start = Instant::now();
            let (exit, output) = worker.exec(stage, &argv);
            let runtime = start.elapsed().as_nanos();
            assert_eq!(exit, Some(0));
            let reply = Reply::decode(&output).unwrap();
            assert_eq!(reply.call_seq, (round + 1) * BATCH);
            assert_eq!(reply.result.unwrap(), last);
            if round > 0 {
                ipc.push(elapsed / u128::from(BATCH));
                device.push(runtime / u128::from(BATCH));
            }
        }
        ipc.sort_unstable();
        device.sort_unstable();
        for index in [19, 37, 39] {
            println!(
                "n={SAMPLES} batch={BATCH} rank={} IPC={} ns/op HVF={} ns/op delta={} ns/op",
                index + 1,
                ipc[index],
                device[index],
                device[index] as i128 - ipc[index] as i128
            );
        }
    });
}
