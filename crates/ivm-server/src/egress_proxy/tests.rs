// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::DirBackend;
use crate::engine::model::stream;
use crate::engine::{Caller, Config, Engine, Layout};
use ivm_proto::{IntentFrame, IntentOp, IntentOutcome, VmSpec, WagGrant};
use std::net::{Ipv4Addr, TcpListener};

const TOKEN: &str = "ivm-test-token-01234567";

fn rule(port: u16) -> EndpointRule {
    EndpointRule {
        host: "127.0.0.1".into(),
        port,
        path: "/events".into(),
        header: AuthHeader::Bearer,
        credential_file: "unused".into(),
        cost_micro_usd: 7,
    }
}

#[test]
fn daemon_startup_redacts_egress_credentials_and_rejects_rotation() {
    for rotate in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
        let credential = dir.path().join("credential");
        std::fs::write(&credential, format!("{TOKEN}\n")).unwrap();
        let mut endpoint = rule(443);
        endpoint.credential_file = credential.clone();
        let config = crate::adapter::HostConfig {
            egress: BTreeMap::from([("events".into(), endpoint)]),
            ..Default::default()
        };
        let startup = crate::lifecycle::prepare(
            &Layout::beside(ledger.path()),
            ledger.clone(),
            &dir.path().join("socket"),
            &state,
            false,
            &config,
        )
        .unwrap();
        let backend = Box::new(DirBackend::new(state, ledger).unwrap());
        if rotate {
            std::fs::write(credential, "ivm-test-token-76543210\n").unwrap();
            assert!(matches!(startup.start(backend, &config),
                Err(e) if e.to_string() == "redaction input changed during startup"));
        } else {
            let service = startup.start(backend, &config).unwrap();
            let caller = Caller {
                agent: AgentId::new("operator").unwrap(),
                operator: true,
            };
            let blob = service.engine().cas_put(&caller, TOKEN.as_bytes()).unwrap();
            assert!(blob.redacted);
            assert_ne!(
                blob.body.sha256,
                ivm_proto::Sha256Digest::of(TOKEN.as_bytes())
            );
        }
    }
}

#[test]
fn offline_by_default_and_no_verifier_attachment_or_local_addresses() {
    let mut proxy = Config::default().egress;
    assert_eq!(proxy.capabilities().count(), 0);
    let dir = tempfile::tempdir().unwrap();
    let mut valid = rule(443);
    valid.credential_file = dir.path().join("credential");
    std::fs::write(&valid.credential_file, TOKEN).unwrap();
    let token = Secret::new(std::fs::read_to_string(&valid.credential_file).unwrap()).unwrap();
    for role in [VmRole::Verifier, VmRole::Management] {
        assert_eq!(
            proxy
                .attach(role, "events", valid.clone(), token.clone())
                .unwrap_err()
                .refusal_code,
            RefusalCode::PermissionDenied
        );
    }
    assert!(proxy.bindings.is_empty());
    let end = Instant::now() + TIMEOUT;
    for host in [
        "127.0.0.1",
        "127.255.255.254",
        "localhost",
        "169.254.169.254",
        "::1",
        "::",
        "0.1.2.3",
        &Ipv4Addr::new(10, 1, 2, 3).to_string(),
        &Ipv4Addr::new(192, 168, 1, 2).to_string(),
        &Ipv4Addr::new(172, 16, 0, 1).to_string(),
        "100.64.0.1",
        "100.127.255.254",
        "fc00::1",
        "fd00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:1.1.1.1",
    ] {
        let mut endpoint = rule(443);
        endpoint.host = host.into();
        assert!(proxy.address(&endpoint, end).is_err(), "{host}");
    }
    let mut public = rule(443);
    public.host = "1.1.1.1".into();
    assert_eq!(
        proxy.address(&public, end).unwrap(),
        "1.1.1.1:443".parse().unwrap()
    );
    proxy.allow_test_loopback = true;
    let mut metadata = rule(80);
    metadata.host = "169.254.169.254".into();
    assert!(proxy.address(&metadata, end).is_err());
    for path in ["//other", "/ok\r\nHost: another"] {
        let mut bad = valid.clone();
        bad.path = path.into();
        assert_eq!(
            proxy
                .attach(VmRole::Worker, "events", bad, token.clone())
                .unwrap_err()
                .refusal_code,
            RefusalCode::InvalidRequest
        );
    }
    assert_eq!(
        proxy
            .attach(
                VmRole::Worker,
                "events",
                valid.clone(),
                Secret::new(format!("{TOKEN}\r\n")).unwrap()
            )
            .unwrap_err()
            .refusal_code,
        RefusalCode::InvalidRequest
    );
    proxy
        .attach(VmRole::Worker, "events", valid, token)
        .unwrap();
}

#[test]
fn rejects_ambiguous_or_incomplete_responses_and_never_follows_redirects() {
    let response = |s: &str| read_response(&mut s.as_bytes());
    for raw in [
        "HTTP/1.1 302 Found\r\nLocation: https://other/\r\nContent-Length: 0\r\nContent-Type: text/plain\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 99\r\n\r\nshort",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 18446744073709551615\r\n\r\n",
    ] {
        assert!(matches!(response(raw), Err(PerformError::Unknown(_))));
    }
    assert_eq!(response("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n").unwrap(), b"ok");
}

#[test]
fn host_charges_released_request_before_connect_and_scrubs_reflections() {
    for header in [AuthHeader::Bearer, AuthHeader::ApiKey] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut rule = rule(port);
        rule.header = header;
        let dir = tempfile::tempdir().unwrap();
        let host_files = dir.path().join("host-only");
        std::fs::create_dir(&host_files).unwrap();
        let host_files = host_files.canonicalize().unwrap();
        let credential = host_files.join("credential");
        rule.credential_file = credential.clone();
        std::fs::write(&credential, TOKEN).unwrap();
        let mut config = crate::adapter::HostConfig {
            egress: BTreeMap::from([("events".to_owned(), rule)]),
            ..Default::default()
        }
        .connect()
        .unwrap();
        assert!(!config.egress.allow_test_loopback);
        config.egress.allow_test_loopback = true;
        let proxy = config.egress.clone();
        let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
        ledger
            .issue_root(
                WagGrant {
                    jti: "root".into(),
                    parent_jti: None,
                    tool_scopes: ["net.events".into(), "shell".into()].into(),
                    reversibility: Reversibility::Irreversible,
                    exp_unix: u64::MAX,
                    cost_cap_micro_usd: 7,
                },
                0,
            )
            .unwrap();
        let backend = DirBackend::new(dir.path().join("state"), ledger.clone()).unwrap();
        let engine = Engine::open(
            Layout::beside(ledger.path()),
            Arc::new(backend),
            ledger.clone(),
            config,
        )
        .unwrap();
        let caller = Caller {
            agent: AgentId::new("worker").unwrap(),
            operator: false,
        };
        let spec: VmSpec = serde_json::from_value(
            json!({"id":"vm","grant_jti":"root","vcpus":1,"memory_bytes":1<<20,"source":null}),
        )
        .unwrap();
        for dependency in [false, true] {
            let mut bad = spec.clone();
            if dependency {
                bad.dependency_source = Some(host_files.clone());
            } else {
                bad.source = Some(host_files.clone());
            }
            assert!(
                matches!(engine.create_vm(&caller,&bad,None), Err(crate::engine::VmError::Refused(r)) if r.refusal_code == RefusalCode::PermissionDenied)
            );
        }
        let identity = engine.create_vm(&caller, &spec, None).unwrap().identity;
        let run = |path: &Path| {
            engine
                .exec(
                    &caller,
                    &ivm_proto::ExecRequest {
                        vm: spec.id.clone(),
                        grant_jti: "root".into(),
                        tool: "shell".into(),
                        reversibility: Reversibility::Reversible,
                        argv: vec!["/bin/cat".into(), path.to_str().unwrap().into()],
                        env: Default::default(),
                        timeout_ms: 5_000,
                        cost_micro_usd: 0,
                    },
                )
                .unwrap()
        };
        let public = host_files.join("public");
        std::fs::write(&public, "hello").unwrap();
        assert_eq!(run(&public).stdout, b"hello");
        let blocked = run(&credential);
        assert_ne!(blocked.exit_code, Some(0));
        assert!(blocked.stdout.is_empty());
        let mut frame = IntentFrame {
            epoch_id: identity.epoch,
            execution_id: identity.branch.execution().clone(),
            call_seq: 1,
            capability_id: Some(CapabilityId::new("net.events").unwrap()),
            reversibility: EffectClass::Irreversible,
            intent_op: IntentOp::Invoke,
            payload_bytes: br#"{"body":"hello"}"#.to_vec(),
        };
        let court = Caller {
            agent: AgentId::new("ivm-court").unwrap(),
            operator: true,
        };
        assert_eq!(
            engine.call(&court, &frame).unwrap_err().refusal_code,
            RefusalCode::PermissionDenied
        );
        for extra in [
            json!({"host":"other"}),
            json!({"port":port.saturating_sub(1)}),
            json!({"headers":{}}),
        ] {
            let mut bad = frame.clone();
            let mut request = extra;
            request["body"] = json!("hello");
            bad.payload_bytes = serde_json::to_vec(&request).unwrap();
            assert!(engine.call(&caller, &bad).is_err());
        }
        let mut other = frame.clone();
        other.capability_id = Some(CapabilityId::new("net.other").unwrap());
        assert!(engine.call(&caller, &other).is_err());
        let IntentOutcome::Staged { op_id } = engine.call(&caller, &frame).unwrap() else {
            panic!("not staged")
        };
        let load = || {
            engine
                .spine()
                .get::<Operation>(stream::OPERATION, &op_id)
                .unwrap()
                .unwrap()
        };
        let mut op = load();
        assert_eq!(op.state, OperationState::Staged);
        assert_eq!(ledger.status(&op_id).unwrap().spent_micro_usd, 0);
        frame.call_seq += 1;
        assert_eq!(
            engine.call(&caller, &frame).unwrap_err().refusal_code,
            RefusalCode::BudgetExceeded
        );
        op.state = OperationState::Firing;
        assert!(
            proxy
                .dispatch(
                    &identity,
                    &op,
                    &frame.payload_bytes,
                    &ledger,
                    &CallPermit::direct()
                )
                .is_err()
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Start from a durable release, the same state a restart would replay.
        // The commit and Court gates are exercised separately in control_plane.
        op.state = OperationState::Released;
        engine
            .spine()
            .transact(|tx| tx.put(stream::OPERATION, &op_id, &op))
            .unwrap();
        let paid = ledger.clone();
        let upstream_id = op_id.clone();
        let upstream = std::thread::spawn(move || {
            let end = Instant::now() + TIMEOUT;
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                        std::thread::sleep(Duration::from_millis(1))
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            };
            assert_eq!(paid.status(&upstream_id).unwrap().spent_micro_usd, 7);
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            let header = match header {
                AuthHeader::Bearer => "Authorization: Bearer ",
                AuthHeader::ApiKey => "X-API-Key: ",
            };
            let expected = format!(
                "POST /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 5\r\n{header}{TOKEN}\r\n\r\nhello"
            );
            let mut request = vec![0; expected.len()];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(request, expected.as_bytes());
            let body = format!(r#"{{"text":"ok {TOKEN} \u0069{}"}}"#, &TOKEN[1..]);
            let reply = format!(
                "HTTP/1.1 200 OK\r\nX-Echo: {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            for chunk in reply.as_bytes().chunks(7) {
                stream.write_all(chunk).unwrap();
            }
        });
        frame.call_seq += 1;
        frame.intent_op = IntentOp::Reconcile;
        frame.capability_id = None;
        frame.payload_bytes.clear();
        let result = engine.call(&caller, &frame).unwrap();
        upstream.join().unwrap();
        let completed = load();
        assert_eq!(completed.state, OperationState::Performed, "{result:?}");
        let mask = "*".repeat(TOKEN.len());
        let stored = std::fs::read(
            engine
                .layout()
                .artifacts()
                .join(completed.result.unwrap().to_string()),
        )
        .unwrap();
        assert_eq!(
            stored,
            format!(r#"{{"text":"ok {mask} {mask}"}}"#).as_bytes()
        );
        frame.call_seq += 1;
        frame.intent_op = IntentOp::Observe;
        frame.payload_bytes = serde_json::to_vec(&ivm_proto::intent::ObservePayload::Operation {
            op_id: op_id.clone(),
        })
        .unwrap();
        let IntentOutcome::Observed { state } = engine.call(&caller, &frame).unwrap() else {
            panic!("no response")
        };
        assert_eq!(state["output"].as_str().unwrap().as_bytes(), stored);
        assert_eq!(ledger.status("root").unwrap().spent_micro_usd, 7);
        assert!(!is_exposed(
            &serde_json::to_vec(&completed).unwrap(),
            proxy.secrets()
        ));
    }
}
