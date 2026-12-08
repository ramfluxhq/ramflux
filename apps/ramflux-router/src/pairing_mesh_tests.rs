// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Production `enable_custody` attach and `handle_mesh_request_value` pairing hook.
use crate::handlers::handle_mesh_request_value;
use crate::router_runtime::RouterHandle;
use ramflux_node_core::pairing_relay::{
    PAIRING_CLAIM_PATH, PAIRING_CLOSE_PATH, PAIRING_POLL_PATH, PAIRING_SEND_PATH,
    PairingMeshForward, PairingMeshReply, encode_pairing_mesh_body,
};
use ramflux_protocol::custody::DeviceRef;
use ramflux_protocol::custody::pairing::PairingWire;
use ramflux_protocol::custody::pairing::native::{Create, CreateSpec, Created, Issued};
use ramflux_protocol::custody::pairing::relay::{
    Claim, Claimed, Close, Closed, Poll, Polled, RelayFrame, Send, Sent,
};
use ramflux_protocol::encode_base64url;

use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = anyhow::Result<()>;

struct PairingEnv {
    _guard: MutexGuard<'static, ()>,
    previous: Vec<(String, Option<String>)>,
}

fn pairing_env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn env_keys() -> &'static [&'static str] {
    &[
        "RAMFLUX_DEVICE_PAIRING_ENABLED",
        "RAMFLUX_CUSTODY_NODE_RECORD_FILE",
        "RAMFLUX_CUSTODY_NODE_PUBLIC_KEY",
        "RAMFLUX_FEDERATION_PUBLIC_ORIGIN",
        crate::pairing_key::PAIRING_KEY_FILE_ENV,
    ]
}

const TEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// Runs the whole scenario (setup included) on a worker thread and fails the test when it is
/// still pending at the deadline; the pending worker is abandoned, never waited on.
fn with_deadline<T: std::marker::Send + 'static>(
    what: &'static str,
    scenario: impl FnOnce() -> anyhow::Result<T> + std::marker::Send + 'static,
) -> anyhow::Result<T> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::Builder::new().name(what.into()).spawn(move || {
        let _ = sender.send(scenario());
    })?;
    // On timeout the worker stays detached. CI runs nextest with one process per test, so when
    // this test returns Err its process exits and the worker dies with it; nothing leaks
    // across tests.
    match receiver.recv_timeout(TEST_DEADLINE) {
        Ok(result) => {
            let _ = worker.join();
            result
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            anyhow::bail!("test: {what} still pending at its {TEST_DEADLINE:?} deadline")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match worker.join() {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(()) => anyhow::bail!("test: {what} worker ended without a result"),
        },
    }
}

fn write_key_file(path: &std::path::Path, contents: &[u8], mode: u32) -> anyhow::Result<String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(path.to_str().ok_or_else(|| anyhow::anyhow!("key path"))?.to_owned())
}

fn key_text(seed: [u8; 32]) -> Vec<u8> {
    format!("{}\n", encode_base64url(seed)).into_bytes()
}

#[allow(unsafe_code)]
fn pairing_env(values: &[(&str, &str)]) -> PairingEnv {
    let guard = pairing_env_lock().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let previous =
        env_keys().iter().map(|key| ((*key).to_owned(), std::env::var(key).ok())).collect();
    // SAFETY: `guard` is held for the whole set/restore window.
    unsafe {
        for (key, value) in values {
            std::env::set_var(key, value);
        }
    }
    PairingEnv { _guard: guard, previous }
}

#[allow(unsafe_code)]
fn set_pairing_enabled(enabled: bool) {
    // SAFETY: The caller holds PairingEnv and its process-wide environment lock.
    unsafe {
        std::env::set_var("RAMFLUX_DEVICE_PAIRING_ENABLED", if enabled { "1" } else { "0" });
    }
}

#[allow(unsafe_code)]
impl Drop for PairingEnv {
    fn drop(&mut self) {
        // SAFETY: `self._guard` is held until this drop returns.
        unsafe {
            for (key, value) in &self.previous {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

fn id(tag: u8) -> String {
    let mut bytes = [0_u8; 32];
    bytes[0] = tag;
    bytes[31] = 1;
    encode_base64url(bytes)
}

fn wall() -> anyhow::Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn spec(account: u8, wall: u64) -> CreateSpec {
    let account_anchor = id(account);
    CreateSpec {
        schema: "ramflux.pairing.CreateSpec.v2".into(),
        version: 2,
        account_anchor: account_anchor.clone(),
        primary_ref: DeviceRef {
            account_anchor,
            device_id: format!("device-{account}"),
            device_epoch: 1,
        },
        base_record_hash: id(2),
        base_epoch: 1,
        purpose: "enroll".into(),
        recipient_mode: "new".into(),
        destination_ref: None,
        capabilities: vec!["message".into()],
        lease_not_before: wall,
        lease_expires_at: wall + 86_400,
        data_selection: vec![],
        ttl_seconds: 300,
    }
}

fn node_config(node_id: &str) -> anyhow::Result<ramflux_node_core::NodeServiceConfig> {
    let config: ramflux_node_core::NodeServiceConfig = serde_json::from_value(serde_json::json!({
        "node_id": node_id,
        "service_id": "ramflux-router",
        "redb_path": "unused.redb",
        "mesh": {
            "listen_addr": "127.0.0.1:0",
            "ca_cert": "unused.pem",
            "service_cert": "unused.pem",
            "service_key": "unused.key",
            "allowed_service_ids": [],
            "endpoints": {}
        }
    }))?;
    Ok(config)
}

fn write_node_record(path: &std::path::Path, node_id: &str, now: u64) -> anyhow::Result<String> {
    let key = ramflux_crypto::fixture_signing_key();
    let public = ramflux_crypto::fixture_public_key_base64url();
    let body = ramflux_protocol::custody::NodeIdentityRecord {
        schema: ramflux_protocol::domain::CUSTODY_NODE_RECORD.into(),
        version: 1,
        node_id: node_id.into(),
        node_signing_public_key: public.clone(),
        client_tls_certificate_sha256: Some(encode_base64url([29; 32])),
        epoch: 1,
        previous_record_hash: None,
        issued_at: now,
        receipt_keys: vec![],
        revoked_receipt_key_ids: vec![],
        proxy_keys: vec![],
        revoked_proxy_key_ids: vec![],
        channel_binding_modes: vec![ramflux_protocol::custody::BindingMode::DirectExporter],
    };
    let record = ramflux_crypto::custody::sign_node_identity_record(&key, body)?;
    std::fs::write(path, ramflux_protocol::canonical_json_bytes(&record)?)?;
    Ok(public)
}

fn mesh(
    handle: &RouterHandle,
    peer: &str,
    path: &str,
    body: &[u8],
) -> anyhow::Result<crate::handlers::MeshResponse> {
    let forward = serde_json::to_vec(&PairingMeshForward {
        body: encode_pairing_mesh_body(body),
        source: "203.0.113.10".into(),
    })?;
    handle_mesh_request_value(
        ramflux_transport::MeshHttpRequest {
            method: "POST".into(),
            path: path.into(),
            body: forward,
        },
        handle,
        peer,
    )
}

fn inner_reply(response: &crate::handlers::MeshResponse) -> anyhow::Result<PairingMeshReply> {
    Ok(serde_json::from_slice(&response.body)?)
}

fn decode_ok<T: PairingWire>(response: &crate::handlers::MeshResponse) -> anyhow::Result<T> {
    anyhow::ensure!(response.status == "200 OK", "outer {}", response.status);
    let reply = inner_reply(response)?;
    anyhow::ensure!(reply.status == "200 OK", "inner {}", reply.status);
    let body = ramflux_protocol::decode_base64url(&reply.body)
        .map_err(|_| anyhow::anyhow!("mesh body"))?;
    T::from_wire_bytes(&body).map_err(|error| anyhow::anyhow!("{error}"))
}

fn native_create(handle: &RouterHandle, account: u8) -> anyhow::Result<(Created, String)> {
    let store = handle.pairing_relay().ok_or_else(|| anyhow::anyhow!("pairing store missing"))?;
    let wall = wall()?;
    let mut store = store.lock().map_err(|_| anyhow::anyhow!("pairing lock"))?;
    let issued: Issued = store.issue(spec(account, wall))?;
    let node_key = issued.ticket.body.node_key.clone();
    let ticket_bytes =
        ramflux_protocol::custody::pairing::native::ticket_signing_bytes(&issued.ticket.body)?;
    ramflux_protocol::verify_canonical_signature(
        &ticket_bytes,
        &issued.ticket.signature,
        &node_key,
    )
    .map_err(|error| anyhow::anyhow!("ticket signature: {error}"))?;
    let created = store.create(Create {
        schema: "ramflux.pairing.Create.v2".into(),
        version: 2,
        ticket: issued.ticket,
        spec: spec(account, wall),
    })?;
    Ok((created, node_key))
}

fn wire_bytes<T: PairingWire>(value: &T) -> anyhow::Result<Vec<u8>> {
    value.to_wire_bytes().map_err(|error| anyhow::anyhow!("{error}"))
}

fn relay_cycle(handle: &RouterHandle, created: &Created) -> TestResult {
    let _: Claimed = decode_ok(&mesh(
        handle,
        "ramflux-federation",
        PAIRING_CLAIM_PATH,
        &wire_bytes(&Claim {
            schema: "ramflux.pairing.Claim.v2".into(),
            version: 2,
            invitation_id: created.invitation.body.invitation_id.clone(),
            issuer_seq: created.invitation.body.issuer_seq,
            recipient_token: created.recipient_token.clone(),
            claim_nonce: id(9),
        })?,
    )?)?;
    let _: Sent = decode_ok(&mesh(
        handle,
        "ramflux-federation",
        PAIRING_SEND_PATH,
        &wire_bytes(&Send {
            schema: "ramflux.pairing.Send.v2".into(),
            version: 2,
            invitation_id: created.invitation.body.invitation_id.clone(),
            issuer_seq: created.invitation.body.issuer_seq,
            role: "responder".into(),
            token: created.recipient_token.clone(),
            seq: 0,
            frame: RelayFrame::Confirm {
                role: "responder".into(),
                transcript_hash: encode_base64url([1; 32]),
                mac: encode_base64url([2; 32]),
            },
        })?,
    )?)?;
    let _: Polled = decode_ok(&mesh(
        handle,
        "ramflux-federation",
        PAIRING_POLL_PATH,
        &wire_bytes(&Poll {
            schema: "ramflux.pairing.Poll.v2".into(),
            version: 2,
            invitation_id: created.invitation.body.invitation_id.clone(),
            issuer_seq: created.invitation.body.issuer_seq,
            role: "initiator".into(),
            token: created.primary_token.clone(),
            after_seq: None,
        })?,
    )?)?;
    let _: Closed = decode_ok(&mesh(
        handle,
        "ramflux-federation",
        PAIRING_CLOSE_PATH,
        &wire_bytes(&Close {
            schema: "ramflux.pairing.Close.v2".into(),
            version: 2,
            invitation_id: created.invitation.body.invitation_id.clone(),
            issuer_seq: created.invitation.body.issuer_seq,
            role: "initiator".into(),
            token: created.primary_token.clone(),
            reason: "done".into(),
        })?,
    )?)?;
    Ok(())
}

fn wired_handle(
    name: &str,
) -> anyhow::Result<(
    ramflux_test_support::TestPath,
    ramflux_test_support::TestPath,
    RouterHandle,
    PairingEnv,
    String,
)> {
    let (redb, state, store) = crate::router_runtime::tests::test_router(name)?;
    let record = redb.with_extension("node-record.json");
    let now = wall()?;
    let public = write_node_record(&record, "node", now)?;
    let key = write_key_file(
        &redb.with_extension("pairing.key"),
        &key_text(ramflux_crypto::FIXTURE_SIGNING_KEY_BYTES),
        0o640,
    )?;
    let env = pairing_env(&[
        ("RAMFLUX_DEVICE_PAIRING_ENABLED", "1"),
        (
            "RAMFLUX_CUSTODY_NODE_RECORD_FILE",
            record.to_str().ok_or_else(|| anyhow::anyhow!("record"))?,
        ),
        ("RAMFLUX_CUSTODY_NODE_PUBLIC_KEY", &public),
        ("RAMFLUX_FEDERATION_PUBLIC_ORIGIN", "https://relay.example:443"),
        (crate::pairing_key::PAIRING_KEY_FILE_ENV, &key),
    ]);
    let handle = RouterHandle::tokio(state, store, None);
    handle.enable_custody(&node_config("node")?)?;
    Ok((redb, record, handle, env, public))
}

#[test]
fn pairing_mesh_requires_federation_peer() -> TestResult {
    let (_path, state, store) = crate::router_runtime::tests::test_router("pairing-mesh-peer")?;
    let handle = RouterHandle::tokio(state, store, None);
    let response = mesh(&handle, "ramflux-gateway", PAIRING_CLAIM_PATH, b"{}")?;
    assert_eq!(response.status, "403 Forbidden");
    Ok(())
}

/// Starts custody with pairing on and the given key-file contents; `None` leaves the setting unset.
fn start_with_key(
    name: &'static str,
    key: Option<(Vec<u8>, u32)>,
) -> anyhow::Result<Result<(), crate::pairing_key::PairingKeyError>> {
    with_deadline(name, move || start_with_key_inner(name, key))
}

fn start_with_key_inner(
    name: &str,
    key: Option<(Vec<u8>, u32)>,
) -> anyhow::Result<Result<(), crate::pairing_key::PairingKeyError>> {
    let (redb, state, store) = crate::router_runtime::tests::test_router(name)?;
    let record = redb.with_extension("node-record.json");
    let public = write_node_record(&record, "node", wall()?)?;
    let record = record.to_str().ok_or_else(|| anyhow::anyhow!("record"))?.to_owned();
    let mut values = vec![
        ("RAMFLUX_DEVICE_PAIRING_ENABLED", "1"),
        ("RAMFLUX_CUSTODY_NODE_RECORD_FILE", record.as_str()),
        ("RAMFLUX_CUSTODY_NODE_PUBLIC_KEY", public.as_str()),
        ("RAMFLUX_FEDERATION_PUBLIC_ORIGIN", "https://relay.example:443"),
    ];
    let key_path;
    if let Some((contents, mode)) = key {
        key_path = write_key_file(&redb.with_extension("pairing.key"), &contents, mode)?;
        values.push((crate::pairing_key::PAIRING_KEY_FILE_ENV, key_path.as_str()));
    }
    let env = pairing_env(&values);
    let handle = RouterHandle::tokio(state, store, None);
    let result = handle.enable_custody(&node_config("node")?);
    drop(env);
    Ok(match result {
        Ok(()) => Ok(()),
        Err(error) => Err(*error
            .downcast_ref::<crate::pairing_key::PairingKeyError>()
            .ok_or_else(|| anyhow::anyhow!("untyped startup error: {error}"))?),
    })
}

#[test]
fn enable_custody_refuses_mismatched_pairing_key() -> TestResult {
    let result = start_with_key("pairing-key-mismatch", Some((key_text([9; 32]), 0o640)))?;
    assert_eq!(
        result,
        Err(crate::pairing_key::PairingKeyError::Mismatch),
        "test: a key that is not the node identity attached"
    );
    Ok(())
}

#[test]
fn enable_custody_refuses_missing_pairing_key() -> TestResult {
    let result = start_with_key("pairing-key-missing", None)?;
    assert_eq!(
        result,
        Err(crate::pairing_key::PairingKeyError::Missing),
        "test: pairing started without the node identity key file"
    );
    Ok(())
}

#[test]
fn enable_custody_refuses_malformed_pairing_key() -> TestResult {
    let good = key_text(ramflux_crypto::FIXTURE_SIGNING_KEY_BYTES);
    let short = format!("{}\n", encode_base64url([7_u8; 16])).into_bytes();
    let cases: [(&'static str, Vec<u8>, u32); 5] = [
        ("pairing-key-bad-garbage", b"not a key!!".to_vec(), 0o640),
        ("pairing-key-bad-short", short, 0o640),
        ("pairing-key-bad-oversized", vec![b'A'; 4096], 0o640),
        ("pairing-key-bad-empty", Vec::new(), 0o640),
        ("pairing-key-bad-world-readable", good, 0o644),
    ];
    for (label, contents, mode) in cases {
        let result = start_with_key(label, Some((contents, mode)))?;
        assert_eq!(
            result,
            Err(crate::pairing_key::PairingKeyError::Malformed),
            "test: {label} key file attached"
        );
    }
    Ok(())
}

#[test]
fn enable_custody_ignores_service_signing_seed_for_pairing() -> TestResult {
    with_deadline("no-seed-fallback", || {
        let (redb, state, store) =
            crate::router_runtime::tests::test_router("pairing-key-no-seed")?;
        let record = redb.with_extension("node-record.json");
        let public = write_node_record(&record, "node", wall()?)?;
        let env = pairing_env(&[
            ("RAMFLUX_DEVICE_PAIRING_ENABLED", "1"),
            (
                "RAMFLUX_CUSTODY_NODE_RECORD_FILE",
                record.to_str().ok_or_else(|| anyhow::anyhow!("record"))?,
            ),
            ("RAMFLUX_CUSTODY_NODE_PUBLIC_KEY", &public),
            ("RAMFLUX_FEDERATION_PUBLIC_ORIGIN", "https://relay.example:443"),
        ]);
        let mut config = node_config("node")?;
        config.node_service_signing_seed_b64url = Some(ramflux_node_core::RedactedString::new(
            encode_base64url(ramflux_crypto::FIXTURE_SIGNING_KEY_BYTES),
        ));
        let handle = RouterHandle::tokio(state, store, None);
        let Err(error) = handle.enable_custody(&config) else {
            anyhow::bail!("service seed was accepted as the pairing key");
        };
        assert_eq!(
            error.downcast_ref::<crate::pairing_key::PairingKeyError>(),
            Some(&crate::pairing_key::PairingKeyError::Missing),
            "test: service seed fallback must not exist"
        );
        drop(env);
        Ok(())
    })
}

#[test]
fn enable_custody_wires_pairing_mesh_through_router_entry() -> TestResult {
    with_deadline("pairing-mesh-wiring", || {
        let (_redb, _record, handle, env, public) = wired_handle("pairing-mesh-wiring")?;
        let (created, node_key) = native_create(&handle, 1)?;
        assert_eq!(node_key, public);
        assert_eq!(created.invitation.body.node_key, public, "test: invitation not bound to node");
        let invitation_bytes =
            ramflux_protocol::custody::pairing::native::invitation_signing_bytes(
                &created.invitation.body,
            )?;
        ramflux_protocol::verify_canonical_signature(
            &invitation_bytes,
            &created.invitation.signature,
            &public,
        )
        .map_err(|error| anyhow::anyhow!("invitation signature: {error}"))?;
        relay_cycle(&handle, &created)?;
        let forbidden = mesh(&handle, "ramflux-gateway", PAIRING_CLAIM_PATH, b"{}")?;
        assert_eq!(forbidden.status, "403 Forbidden");
        set_pairing_enabled(false);
        let absent = mesh(&handle, "ramflux-federation", PAIRING_CLAIM_PATH, b"{}")?;
        assert_eq!(absent.status, "200 OK");
        assert_eq!(inner_reply(&absent)?.status, "404 Not Found");
        drop(env);
        Ok(())
    })
}

#[test]
fn pairing_mesh_full_unknown_token_is_refused_before_bulk_read_and_redacted() -> TestResult {
    let (_redb, _record, handle, _env, _) = wired_handle("pairing-mesh-full-prebody")?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let socket = std::net::TcpStream::connect(listener.local_addr()?)?;
    let (_remote, _) = listener.accept()?;
    let peer = ramflux_node_core::parse_mesh_spiffe_uri("spiffe://node/ramflux-federation")?;
    let ctx = crate::pairing_full::ReadContext {
        router: &handle,
        peer: &peer,
        socket: &socket,
        accepted: std::time::Instant::now(),
    };
    let token = id(73);
    let auth = format!("Authorization: PairingFull {}.{}.initiator.{token}\r\n", id(71), id(72));
    let route = "/pairing/v1/full/send";
    let operands = format!(
        "X-Ramflux-Pairing-Arm: send\r\nX-Ramflux-Pairing-Nonce: {}\r\nX-Ramflux-Pairing-Permit: {}\r\n",
        id(74),
        id(75)
    );
    for authorization in [String::new(), auth.clone(), format!("{auth}{auth}")] {
        let raw = format!(
            "POST {route} HTTP/1.1\r\nContent-Type: application/octet-stream\r\nContent-Length: 524288\r\n{operands}{authorization}\r\n"
        );
        let mut header_only = std::io::Cursor::new(raw.as_bytes());
        let result = ramflux_transport::read_bounded_mesh_http_request_with_admission(
            &mut header_only,
            &crate::pairing_full::cap,
            |_, method, path, headers, bytes| {
                crate::pairing_full::admit(&ctx, method, path, headers, bytes)
            },
        );
        let Err(error) = result else { anyhow::bail!("unowned bulk body admitted") };
        assert_eq!(
            error.to_string(),
            "HTTP error: full pairing mesh refused",
            "test: pre-body refusal lost its redacted error class"
        );
        assert!(
            !error.to_string().contains(&token),
            "test: unknown DATA token reached diagnostics"
        );
        assert!(
            !error.to_string().contains("PairingFull"),
            "test: DATA authorization reached diagnostics"
        );
        assert_eq!(
            header_only.position(),
            u64::try_from(raw.len())?,
            "test: unowned body bytes were read before native admission"
        );
        assert_eq!(
            handle
                .pairing_relay()
                .ok_or_else(|| anyhow::anyhow!("relay"))?
                .lock()
                .map_err(|_| anyhow::anyhow!("lock"))?
                .stats()
                .full,
            0
        );
    }
    Ok(())
}

#[path = "pairing_mesh_full_tests.rs"]
mod full;
