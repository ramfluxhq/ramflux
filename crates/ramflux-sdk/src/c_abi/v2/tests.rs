// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::runtime::{Client, Command};
use super::state::{self, MAX_FRAME_BYTES, MAX_OPERATIONS, Operation};
use super::*;
use crate::c_abi::{RamfluxBuffer, RamfluxErrorCode};
use crate::{LocalBusConfig, LocalBusFrame};
use serde_json::Value;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) fn take_buffer(ptr: *mut RamfluxBuffer) -> Value {
    assert!(!ptr.is_null(), "successful bridge call must allocate its output");
    // SAFETY: the bridge returned a live uniquely owned buffer; read before releasing it.
    let buffer = unsafe { &*ptr };
    // SAFETY: bridge buffer contains exactly len readable bytes until released below.
    let bytes = unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) };
    let value = serde_json::from_slice(bytes).expect("test: valid bridge JSON");
    ramflux_v2_buffer_free(ptr);
    value
}

pub(super) struct Fixture {
    root: tempfile::TempDir,
    pub(super) handle: u64,
}
impl Fixture {
    pub(super) fn open() -> Self {
        Self::configured(false)
    }
    pub(super) fn configured(with_node: bool) -> Self {
        Self::configured_exports(with_node, false)
    }
    pub(super) fn configured_exports(with_node: bool, allow: bool) -> Self {
        let root = private_tempdir();
        if with_node {
            seed_node(root.path());
        }
        let mut config = json!({"data_root":root.path()});
        if allow {
            config["allow_secret_exports"] = json!(true);
        }
        let config = serde_json::to_vec(&config).expect("test: config");
        let mut handle = 0;
        assert_eq!(
            ramflux_v2_client_open(config.as_ptr(), config.len(), &raw mut handle),
            0,
            "real in-process supervisor must start"
        );
        Self { root, handle }
    }
    pub(super) fn submit(&self, method: &str, deadline: u64) -> u64 {
        self.submit_body(method, &json!({}), deadline)
    }
    pub(super) fn submit_body(&self, method: &str, body: &Value, deadline: u64) -> u64 {
        let request = serde_json::to_vec(&json!({
            "sdk_api":"account","method":method,"body":body,"deadline_ms":deadline
        }))
        .expect("test: request");
        let mut operation = 0;
        assert_eq!(
            ramflux_v2_execute(self.handle, request.as_ptr(), request.len(), &raw mut operation),
            0,
            "request admission should succeed"
        );
        operation
    }
    pub(super) fn result(&self, operation: u64) -> Value {
        wait_result(self.handle, operation)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let outcome = ramflux_v2_client_close(self.handle);
        if !std::thread::panicking() {
            assert_eq!(outcome, 0, "supervisor must drain and release its writer");
        }
    }
}
pub(super) fn deadline() -> u64 {
    u64::try_from(super::super::current_millis())
        .expect("test: epoch millis")
        .saturating_add(30_000)
}

#[test]
fn negotiation_preserves_v1_and_publishes_supervisor_inventory() {
    assert_eq!(super::super::ramflux_sdk_abi_version_major(), 1, "v1 consumers retain their ABI");
    let mut buffer = std::ptr::null_mut();
    assert_eq!(ramflux_v2_negotiate(2, 0, &raw mut buffer), 0, "ABI v2 negotiation");
    let metadata = take_buffer(buffer);
    #[cfg(feature = "card-runtime")]
    assert_eq!(
        metadata["card_runtime"]["abi_major"],
        ramflux_card::HOST_ABI,
        "linked renderer must advertise its independent ABI"
    );
    #[cfg(not(feature = "card-runtime"))]
    assert!(metadata["card_runtime"].is_null(), "ordinary C ABI builds must omit the renderer");
    assert_eq!(
        metadata["message_schema_generation"],
        ramflux_protocol::schema_profile::ACTIVE_STORAGE_GENERATION
    );
    let methods = metadata["methods"].as_array().expect("test: method inventory");
    for method in [
        "account.create.begin",
        "account.create.show_once",
        "account.list",
        "message.submit",
        "call.invite",
        "device.pair.begin",
        "grant.approve",
        "surface.action",
        "account.config.set",
        "conversation.edit",
        "conversation.react",
        "conversation.reply",
        "conversation.delete",
    ] {
        assert!(methods.contains(&json!(method)), "missing shared supervisor method {method}");
    }
    assert_eq!(ramflux_v2_negotiate(3, 0, &raw mut buffer), 3, "major mismatch is typed");
    assert!(buffer.is_null(), "failure must clear output");
}

#[test]
fn executes_real_supervisor_and_releases_writer_on_close() {
    let fixture = Fixture::open();
    let id = fixture.submit("account.list", deadline());
    let result = fixture.result(id);
    assert_eq!(result["code"], 0, "account index read must use real supervisor");
    assert_eq!(result["response"]["method"], "account.list", "correlation must be retained");
    assert_eq!(ramflux_v2_operation_release(fixture.handle, id), 0, "terminal handle released");
    let config =
        serde_json::to_vec(&json!({"data_root":fixture.root.path()})).expect("test: config");
    let mut duplicate = 0;
    assert_eq!(
        ramflux_v2_client_open(config.as_ptr(), config.len(), &raw mut duplicate),
        18,
        "second ABI client must not acquire the same data-root writer"
    );
    assert_eq!(ramflux_v2_client_close(fixture.handle), 0, "first writer closes");
    assert_eq!(
        ramflux_v2_client_open(config.as_ptr(), config.len(), &raw mut duplicate),
        0,
        "close must release all database and root-lock owners"
    );
    assert_eq!(ramflux_v2_client_close(duplicate), 0, "replacement closes cleanly");
}

#[test]
fn expired_requests_have_no_effects_and_real_custody_is_reachable() {
    // This test intentionally exercises a key-export ceremony after host opt-in.
    let fixture = Fixture::configured_exports(false, true);
    let expired = fixture.submit("account.list", 1);
    let result = fixture.result(expired);
    assert_eq!(result["code"], 10, "expired request must return typed Timeout");
    assert_eq!(result["effects"], "none", "pre-admission expiry cannot have effects");
    assert_eq!(ramflux_v2_operation_release(fixture.handle, expired), 0, "release expiry");
    let custody = fixture.submit("account.create.show_once", deadline());
    let result = fixture.result(custody);
    assert_ne!(result["code"], 0, "no ceremony cannot disclose a phrase");
    assert_eq!(
        result["response"]["method"], "account.create.show_once",
        "custody uses shared connection handling"
    );
}

#[test]
fn duplicate_json_and_oversized_inputs_are_rejected_before_admission() {
    let fixture = Fixture::open();
    let request = br#"{"sdk_api":"account","method":"account.list","body":{},"deadline_ms":1,"deadline_ms":2}"#;
    let mut id = 99;
    assert_eq!(
        ramflux_v2_execute(fixture.handle, request.as_ptr(), request.len(), &raw mut id),
        1,
        "duplicate I-JSON keys must fail"
    );
    assert_eq!(id, 0, "failure cannot publish an operation handle");
    assert_eq!(
        ramflux_v2_execute(fixture.handle, request.as_ptr(), MAX_FRAME_BYTES + 1, &raw mut id),
        1,
        "oversized input must be rejected without dereferencing it"
    );
}

#[test]
fn event_overflow_is_explicit_and_cannot_consume_completion_credit() {
    let shared = state::Shared::default();
    shared.operations.lock().expect("test: operations").insert(1, Arc::new(Operation::default()));
    shared.activate_generation(1, None);
    for _ in 0..=state::MAX_EVENTS {
        shared.push_event(b"{}".to_vec(), 1);
    }
    shared.complete(1, json!({"code":0}));
    let events = shared.events.lock().expect("test: events");
    assert!(events.resync, "overflow must require projection resync");
    assert!(events.queue.is_empty(), "stale events must not be presented as a continuous journal");
    let operations = shared.operations.lock().expect("test: operations");
    assert!(
        operations
            .get(&1)
            .expect("test: retained operation")
            .state
            .lock()
            .expect("test: operation")
            .result
            .is_some(),
        "event overflow cannot discard terminal completion"
    );
}

#[test]
fn preadmission_cancel_never_reaches_the_supervisor() {
    let root = private_tempdir();
    seed_node(root.path());
    let client =
        Client::start(LocalBusConfig::new("", root.path())).expect("test: start supervisor");
    let operation = Arc::new(Operation::default());
    operation.state.lock().expect("test: operation").cancelled = true;
    client.shared.operations.lock().expect("test: operation map").insert(1, Arc::clone(&operation));
    let frame = LocalBusFrame::request("1", None, "node", "node.remove", json!({"node_id":"test"}));
    let bytes = crate::bus::inprocess::encode_request(frame).expect("test: encoded mutation");
    client
        .commands
        .try_send(Command::carrier(1, zeroize::Zeroizing::new(bytes), Arc::clone(&operation), None))
        .map_err(|_| "send failed")
        .expect("test: queue cancelled operation");
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let state = operation.state.lock().expect("test: operation");
        if let Some(result) = &state.result {
            let result: Value = serde_json::from_slice(result).expect("test: result");
            assert_eq!(result["code"], 25, "cancelled queued work must not dispatch");
            assert_eq!(result["effects"], "none", "no-effect guarantee applies before admission");
            assert!(!state.admitted, "cancel must win the admission transition");
            break;
        }
        drop(state);
        assert!(Instant::now() < until, "cancel terminal exceeded deadline");
        std::thread::yield_now();
    }
    assert_eq!(
        client.close().expect("test: close supervisor"),
        super::runtime::CloseResult::Done,
        "successful close must confirm real writer release"
    );
    assert!(
        crate::node::NodeStore::load(root.path(), &[])
            .expect("test: durable nodes")
            .profiles
            .contains_key("test"),
        "a cancelled pre-admission node removal must leave its durable node intact"
    );
}

#[test]
fn admitted_cancellation_preserves_the_supervisor_terminal_response() {
    let fixture = Fixture::configured(true);
    let id = fixture.submit_body("node.remove", &json!({"node_id":"test"}), deadline());
    let before = fixture.result(id);
    assert_eq!(before["code"], 0, "the admitted mutation must finish successfully");
    assert!(
        !crate::node::NodeStore::load(fixture.root.path(), &[])
            .expect("test: durable nodes")
            .profiles
            .contains_key("test"),
        "successful node removal must have real durable effects before cancellation"
    );
    assert_eq!(ramflux_v2_operation_cancel(fixture.handle, id), 0, "cancel an admitted waiter");
    let after = fixture.result(id);
    assert_eq!(
        before, after,
        "cancellation cannot turn an executed request into a no-effect result"
    );
    assert_eq!(ramflux_v2_operation_release(fixture.handle, id), 0, "release retained terminal");
}

#[test]
fn completed_operations_retain_credit_until_explicit_release() {
    let fixture = Fixture::open();
    let mut ids = Vec::new();
    for _ in 0..MAX_OPERATIONS {
        let id = fixture.submit("account.list", deadline());
        assert_eq!(fixture.result(id)["code"], 0, "real request completes while retaining credit");
        ids.push(id);
    }
    let request = serde_json::to_vec(&json!({"sdk_api":"account","method":"account.list",
        "body":{},"deadline_ms":deadline()}))
    .expect("test: request");
    let mut extra = 999;
    assert_eq!(
        ramflux_v2_execute(fixture.handle, request.as_ptr(), request.len(), &raw mut extra),
        15,
        "a full terminal map must reject admission with RateLimited"
    );
    assert_eq!(extra, 0, "rejection cannot publish a cancel handle");
    let first = ids.first().copied().expect("test: terminal handles");
    assert_eq!(
        ramflux_v2_operation_release(fixture.handle, first),
        0,
        "explicit release restores one credit"
    );
    let replacement = fixture.submit("account.list", deadline());
    assert_eq!(fixture.result(replacement)["code"], 0, "new request reuses released capacity");
}

#[test]
fn subscription_cancel_is_dispatched_and_allows_replacement() {
    let fixture = Fixture::open();
    let request = serde_json::to_vec(&json!({"sdk_api":"backup","method":"bus.subscribe",
        "body":{"topics":["account.backup.job.changed"],"attended_frontend":true},"deadline_ms":deadline()}))
    .expect("test: backup subscription");
    let mut subscription = 0;
    assert_eq!(
        ramflux_v2_execute(fixture.handle, request.as_ptr(), request.len(), &raw mut subscription),
        0,
        "real daemon-scoped subscription must be admitted"
    );
    assert_eq!(
        fixture.result(subscription)["response"]["body"]["subscribed"],
        true,
        "the shared backup stream must acknowledge subscription"
    );
    assert_eq!(
        ramflux_v2_operation_cancel(fixture.handle, subscription),
        0,
        "subscription token must also be its cancellation handle"
    );
    let barrier = fixture.submit("subscription.close", deadline());
    assert_eq!(
        fixture.result(barrier)["response"]["body"]["subscribed"],
        false,
        "explicit close acknowledgement must follow the queued cancellation control"
    );
    assert_eq!(
        ramflux_v2_operation_release(fixture.handle, subscription),
        0,
        "subscription terminal is independently released"
    );
    let mut replacement = 0;
    assert_eq!(
        ramflux_v2_execute(fixture.handle, request.as_ptr(), request.len(), &raw mut replacement),
        0,
        "cancelled subscription cannot retain subscription credit"
    );
    assert_eq!(
        fixture.result(replacement)["code"],
        0,
        "replacement subscription uses the real stream"
    );
}

fn seed_node(root: &std::path::Path) {
    let profile: crate::NodeProfile = serde_json::from_value(json!({
        "node_id":"test","node_public_key":ramflux_crypto::public_key_base64url_from_seed(&[7;32]),
        "pin_source":"tofu","ca_cert_pem":"test-only CA",
        "gateway":{"quic_addr":"node.example.invalid:443","tcp_addr":"node.example.invalid:443","server_name":"node.example.invalid"},
        "relay":{"quic_addr":"node.example.invalid:443","server_name":"node.example.invalid"},
        "key_package_http_url":"https://node.example.invalid","discovered_at":1,"expires_at":2,
        "enabled":true,"builtin":false
    })).expect("test: bounded local node fixture");
    let mut store = crate::node::NodeStore::default();
    store.profiles.insert("test".to_owned(), profile);
    store.save(root).expect("test: seed isolated durable node store");
}

#[test]
fn compatibility_custody_envelopes_do_not_disconnect_the_bridge() {
    let fixture = Fixture::open();
    let id = fixture.submit("account.custody.cancel", deadline());
    let response = fixture.result(id);
    assert_eq!(response["code"], 0, "compatibility cancellation is a real SDK operation");
    assert_eq!(
        response["response"]["protocol"], "ramflux.local_bus.custody.v1",
        "compatibility response must preserve its original typed envelope"
    );
    let next = fixture.submit("account.list", deadline());
    assert_eq!(fixture.result(next)["code"], 0, "compatibility envelopes cannot close the carrier");
}

#[test]
fn confirm_reasons_survive_native_error_projection() {
    use crate::{CustodyConfirmReason, SdkError};
    let rows = [
        (
            SdkError::CustodyConfirmRejected(CustodyConfirmReason::PassphraseEmpty),
            "CustodySetupInvalid",
            "passphrase_empty",
            1,
        ),
        (
            SdkError::CustodyConfirmRejected(CustodyConfirmReason::PassphraseTooLong),
            "CustodySetupInvalid",
            "passphrase_too_long",
            1,
        ),
        (
            SdkError::CustodyConfirmRejected(CustodyConfirmReason::PassphraseNotUtf8),
            "CustodySetupInvalid",
            "passphrase_not_utf8",
            1,
        ),
        (
            SdkError::CustodyConfirmRejected(CustodyConfirmReason::PassphraseNotSixDigits),
            "CustodySetupInvalid",
            "not_six_digits",
            1,
        ),
        (
            SdkError::CustodyConfirmRejected(CustodyConfirmReason::DisplayName),
            "CustodySetupInvalid",
            "display_name",
            1,
        ),
        (
            SdkError::CustodyConfirmRejected(CustodyConfirmReason::OperationId),
            "CustodySetupInvalid",
            "operation_id",
            1,
        ),
        (
            SdkError::CustodyConfirmRejected(CustodyConfirmReason::WordMismatch { position: 8 }),
            "CustodyConfirmationFailed",
            "word_8",
            5,
        ),
        (SdkError::CustodyExpired, "CustodyExpired", "deadline", 16),
    ];
    for (error, code, reason, number) in rows {
        let body = crate::bus::io::local_bus_error_body(&error);
        assert_eq!(body.code, code, "{reason}");
        assert_eq!(body.reason_code.as_deref(), Some(reason), "{reason}");
        assert!(!body.message.contains(reason), "{reason} message echoes the token");
        let mut value = json!({
            "code": error_code(&body.code),
            "response": {"kind":"error","error": body},
        });
        super::native_error::completion(&mut value);
        assert_eq!(value["code"], number, "{reason}");
        assert_eq!(value["response"]["error"]["code"], code, "{reason}");
        assert_eq!(value["response"]["error"]["reason_code"], reason, "{reason}");
        assert!(value["response"]["error"].get("message").is_none(), "{reason}");
    }
}

#[test]
fn shared_error_classes_keep_the_binding_numeric_contract() {
    for (error, expected) in [
        (crate::SdkError::DataRootInUse, 18),
        (crate::SdkError::NoNodeSelected, 9),
        (crate::SdkError::Transport(ramflux_transport::TransportError::NotAuthenticated), 5),
        (crate::SdkError::CustodyPublicationFailed, 1),
        (crate::SdkError::OperationReconciliationRequired("lifecycle-key".into()), 1),
        (
            crate::SdkError::Storage(
                ramflux_storage::StorageError::OperationReconciliationRequired {
                    key: "mutation-key".into(),
                },
            ),
            1,
        ),
    ] {
        let name = crate::bus::io::local_bus_error_code(&error);
        assert_eq!(
            error_code(name),
            expected,
            "shared SDK classification {name} lost its binding code"
        );
    }
    let error = crate::SdkError::OperationReconciliationRequired("lifecycle-key".into());
    let body = crate::bus::io::local_bus_error_body(&error);
    let mut value = json!({
        "code": error_code(&body.code),
        "effects": "unknown",
        "response": {"kind":"error","error": body},
    });
    super::native_error::completion(&mut value);
    assert_eq!(value["code"], 1);
    assert_eq!(value["reason_code"], "OperationReconciliationRequired");
    assert_eq!(value["effects"], "unknown");
    assert_eq!(value["response"]["error"]["reason_code"], "OperationReconciliationRequired");

    // Pre-claim queue residence backpressure (`account_command_backpressure`) never claims or
    // executes the actor command, so C-ABI v2 MUST report `effects == "none"` both on LocalBus
    // error responses and on direct `Shared::failed` completions.
    let bp_request = LocalBusFrame::request(
        "bp-1",
        Some("alice".into()),
        "conversation",
        "conversation.send",
        json!({}),
    );
    let bp_frame =
        crate::bus::io::local_bus_error(&bp_request, &crate::SdkError::AccountCommandBackpressure);
    let bp_name = bp_frame.error.as_ref().expect("test: bus error").code.clone();
    let mut bp_completion = json!({
        "code": error_code(&bp_name),
        "response": serde_json::to_value(&bp_frame).expect("test: frame"),
    });
    super::native_error::completion(&mut bp_completion);
    assert_eq!(bp_completion["code"], 15);
    assert_eq!(bp_completion["reason_code"], "account_command_backpressure");
    assert_eq!(
        bp_completion["effects"], "none",
        "zero-side-effect pre-claim account_command_backpressure must report effects='none'"
    );

    let shared = super::state::Shared::default();
    let op = std::sync::Arc::new(super::state::Operation::default());
    shared.operations.lock().expect("test: ops").insert(42, std::sync::Arc::clone(&op));
    shared.failed(42, &crate::SdkError::AccountCommandBackpressure);
    let direct_bytes = op
        .state
        .lock()
        .expect("test: op state")
        .result
        .clone()
        .expect("test: failed completion bytes");
    let direct_json: serde_json::Value =
        serde_json::from_slice(&direct_bytes).expect("test: valid json");
    assert_eq!(direct_json["code"], 15);
    assert_eq!(direct_json["effects"], "none");

    // Negative control: post-claim timeouts (`unavailable("account command deadline expired")`
    // or `NetworkingPending`) may have committed partial/full side effects and MUST preserve
    // `effects == "unknown"` across `Shared::failed`.
    for (op_id, post_claim_err) in [
        (43_u64, crate::bus::command_admission::unavailable("account command deadline expired")),
        (44_u64, crate::SdkError::NetworkingPending),
    ] {
        let post_op = std::sync::Arc::new(super::state::Operation::default());
        shared.operations.lock().expect("test: ops").insert(op_id, std::sync::Arc::clone(&post_op));
        shared.failed(op_id, &post_claim_err);
        let post_bytes = post_op
            .state
            .lock()
            .expect("test: op state")
            .result
            .clone()
            .expect("test: post-claim failed bytes");
        let post_json: serde_json::Value =
            serde_json::from_slice(&post_bytes).expect("test: valid json");
        assert_eq!(
            post_json["effects"], "unknown",
            "negative control: post-claim failure {post_claim_err} must keep effects='unknown'"
        );
    }
}

#[test]
fn edit_conflict_crosses_the_c_abi_with_generated_code_and_revisions() {
    let wrapped = crate::SdkError::from(crate::bindings::AdapterError::from_sdk(
        &crate::SdkError::EditConflict { target: "m".into(), expected: 2, received: 1 },
    ));
    let request = LocalBusFrame::request(
        "7",
        Some("alice".into()),
        "conversation",
        "conversation.edit",
        json!({}),
    );
    let frame = crate::bus::io::local_bus_error(&request, &wrapped);
    let name = frame.error.as_ref().expect("test: bus error").code.clone();
    let mut completion = json!({
        "code": error_code(&name),
        "response": serde_json::to_value(&frame).expect("test: frame"),
    });
    super::native_error::completion(&mut completion);
    assert_eq!(
        completion["response"]["body"]["code"], 7,
        "the C completion keeps generated code 7"
    );
    assert_eq!(completion["response"]["body"]["name"], "edit_conflict");
    assert_eq!(completion["response"]["error"]["details"]["target"], "m");
    assert_eq!(completion["response"]["error"]["details"]["expected"], 2);
    assert_eq!(completion["response"]["error"]["details"]["received"], 1);
    assert!(
        completion["response"]["error"].get("message").is_none(),
        "conflict diagnostics stay inside the daemon"
    );
}

#[test]
fn every_operation_has_explicit_policy_and_generated_manifest_matches() {
    let policies = super::method_policy::METHOD_POLICIES;
    let classified =
        policies.iter().map(|policy| policy.name).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        classified.len(),
        policies.len(),
        "duplicate classifications cannot hide an operation"
    );
    let supported = crate::bus::inprocess::method_names()
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        supported, classified,
        "every new SDK operation needs an explicit capability and secret policy"
    );
    for policy in policies {
        assert!(!policy.capability.is_empty(), "{} has no capability classification", policy.name);
        assert!(
            !policy.show_once || policy.secret_output,
            "{} cannot disclose a one-time value through an ordinary output",
            policy.name
        );
    }
    let checked: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/include/ramflux_sdk_methods.json"
    )))
    .expect("test: generated method policy JSON");
    assert_eq!(
        checked,
        super::method_policy::manifest(),
        "regenerate the checked method policy from SDK source"
    );
    for name in ["account.create.show_once", "account.custody.show_once"] {
        let policy = policies
            .iter()
            .find(|policy| policy.name == name)
            .expect("test: one-time disclosure policy");
        assert!(
            policy.show_once && policy.secret_output,
            "{name} must remain a one-time secret disclosure"
        );
    }
}

#[test]
fn close_timeout_retains_handle_until_real_supervisor_releases_writer() {
    struct ReleaseOnDrop(Arc<tokio::sync::Notify>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }
    let root = private_tempdir();
    let (entered, entered_rx) = std::sync::mpsc::sync_channel(1);
    let release = ReleaseOnDrop(Arc::new(tokio::sync::Notify::new()));
    let client = Client::start_delayed(
        LocalBusConfig::new("", root.path()),
        super::runtime::ShutdownGate { entered, release: Arc::clone(&release.0) },
    )
    .expect("test: real supervisor with shutdown barrier");
    let handle = super::exports::register_test_client(Arc::clone(&client));
    let request = serde_json::to_vec(&json!({"sdk_api":"account","method":"account.list",
        "body":{},"deadline_ms":deadline()}))
    .expect("test: real indexed read");
    let mut operation = 0;
    assert_eq!(
        ramflux_v2_execute(handle, request.as_ptr(), request.len(), &raw mut operation),
        0,
        "real supervisor operation must be admitted before shutdown"
    );
    let completed = wait_result(handle, operation);
    assert_eq!(
        ramflux_v2_client_close(handle),
        10,
        "bounded initial wait must time out while the real supervisor holds its lease"
    );
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("test: real shutdown reached barrier");
    assert_eq!(
        ramflux_v2_client_close(handle),
        24,
        "retry must remain pending rather than inventing successful close"
    );
    assert_eq!(
        wait_result(handle, operation),
        completed,
        "pending close must retain the operation's completed response"
    );
    assert_eq!(ramflux_v2_client_release(handle), 24, "a pending shutdown cannot be discarded");
    let (sent, received) = std::sync::mpsc::sync_channel(1);
    let (result, waiter) = client.test_holding_close_lock(|| {
        let waiter = std::thread::spawn(move || {
            let result = (ramflux_v2_client_close(handle), ramflux_v2_client_release(handle));
            let _ = sent.send(result);
        });
        (received.recv_timeout(Duration::from_secs(5)), waiter)
    });
    waiter.join().expect("test: poll worker");
    assert_eq!(
        result.expect("test: polling must not wait for the held mutex"),
        (24, 24),
        "both retry and release are nonblocking while another close owns completion state"
    );

    let config =
        serde_json::to_vec(&json!({"data_root":root.path()})).expect("test: replacement config");
    let mut replacement = 0;
    assert_eq!(
        ramflux_v2_client_open(config.as_ptr(), config.len(), &raw mut replacement),
        18,
        "the actual data-root lock must refuse replacement while shutdown is pending"
    );
    assert!(
        matches!(
            crate::bus::data_root_lock::DataRootLock::acquire(root.path()),
            Err(crate::SdkError::DataRootInUse)
        ),
        "the real supervisor must still own its OS data-root lease at the shutdown barrier"
    );
    release.0.notify_one();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match ramflux_v2_client_close(handle) {
            0 => break,
            24 => assert!(
                Instant::now() < until,
                "supervisor failed to confirm release before test deadline"
            ),
            code => panic!("unexpected shutdown outcome {code}"),
        }
        std::thread::yield_now();
    }
    assert_eq!(
        ramflux_v2_client_open(config.as_ptr(), config.len(), &raw mut replacement),
        0,
        "only confirmed shutdown permits replacement writer ownership"
    );
    assert_eq!(ramflux_v2_client_close(replacement), 0, "replacement must close normally");
}

pub(super) fn wait_result(handle: u64, operation: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut buffer = std::ptr::null_mut();
        let code = ramflux_v2_operation_poll(handle, operation, &raw mut buffer);
        if code == 0 {
            return take_buffer(buffer);
        }
        assert_eq!(code, RamfluxV2Status::Pending as i32, "poll must preserve its operation");
        assert!(Instant::now() < deadline, "real supervisor request exceeded test deadline");
        std::thread::yield_now();
    }
}

#[test]
fn daemon_stop_is_refused_before_supervisor_admission() {
    let fixture = Fixture::open();
    let request = serde_json::to_vec(
        &json!({"sdk_api":"daemon","method":"daemon.stop","body":{},"deadline_ms":deadline()}),
    )
    .expect("test: stop request");
    let mut id = 9;
    assert_eq!(
        ramflux_v2_execute(fixture.handle, request.as_ptr(), request.len(), &raw mut id),
        12,
        "native hosts close the supervisor with client_close"
    );
    assert_eq!(id, 0, "denied method allocates no operation");
    assert_eq!(
        fixture.result(fixture.submit("account.list", deadline()))["code"],
        0,
        "denied stop leaves the supervisor running"
    );
}

#[test]
fn stale_event_reset_cannot_clear_a_replacement_subscription() {
    let fixture = Fixture::open();
    let body = json!({"topics":["account.backup.job.changed"],"attended_frontend":true});
    let first = fixture.submit_body("subscription.open", &body, deadline());
    let first_reply = fixture.result(first);
    let first_generation = first_reply["subscription_generation"]
        .as_str()
        .expect("test: exact generation")
        .parse::<u64>()
        .expect("test: generation integer");
    assert_eq!(ramflux_v2_operation_cancel(fixture.handle, first), 0, "cancel old stream");
    let barrier = fixture.submit("subscription.close", deadline());
    assert_eq!(fixture.result(barrier)["code"], 0, "real close barrier");
    assert_eq!(
        ramflux_v2_event_reset(fixture.handle, first_generation),
        0,
        "matching closed-generation reset"
    );
    let second = fixture.submit_body("subscription.open", &body, deadline());
    let second_reply = fixture.result(second);
    let second_generation = second_reply["subscription_generation"]
        .as_str()
        .expect("test: replacement generation")
        .parse::<u64>()
        .expect("test: generation integer");
    assert!(
        second_generation > first_generation,
        "real dispatcher must advance the account generation"
    );
    assert_eq!(
        ramflux_v2_event_reset(fixture.handle, first_generation),
        1,
        "stale reset cannot mutate the replacement queue"
    );
    assert_eq!(
        ramflux_v2_event_reset(fixture.handle, second_generation),
        0,
        "current-generation reset remains valid"
    );
}

#[test]
fn shared_directory_projection_preserves_order_visibility_and_totals() {
    let input = json!({"visible":true,"limit":"1","rows":[
        {"id":"b","title":"Recent","latest_ms":"10","unread":2,"attention":1},
        {"id":"p","title":"Pinned","pinned":true,"unread":3,"attention":0}
    ]});
    let encoded = serde_json::to_vec(&input).expect("test: authoritative row facts");
    let mut buffer = std::ptr::null_mut();
    assert_eq!(
        ramflux_v2_conversation_project(encoded.as_ptr(), encoded.len(), &raw mut buffer),
        0,
        "shared projection must run without a client or I/O"
    );
    let projected = take_buffer(buffer);
    assert_eq!(projected["rows"][0]["id"], "p", "the shared model orders pins before activity");
    assert_eq!(projected["next_offset"], 1, "shared pagination retains the snapshot offset");
    assert_eq!(
        projected["totals"]["unread"], "5",
        "navigation totals cover the entire visible snapshot"
    );
    let hidden = serde_json::to_vec(
        &json!({"visible":false,"rows":[{"id":"secret","title":"Secret","unread":4}]}),
    )
    .expect("test: locked snapshot");
    assert_eq!(
        ramflux_v2_conversation_project(hidden.as_ptr(), hidden.len(), &raw mut buffer),
        0,
        "locked projection is a successful empty presentation"
    );
    let projected = take_buffer(buffer);
    assert_eq!(projected["rows"], json!([]), "locked snapshots cannot expose cached rows");
    assert_eq!(projected["totals"]["unread"], "0", "locked snapshots cannot expose cached counts");
}

#[test]
fn shared_receipt_projection_never_invents_delivery_or_retry_permission() {
    let input = serde_json::to_vec(
        &json!({"outgoing":true,"receipt":{"state":"sent"},"now_ms":u64::MAX.to_string()}),
    )
    .expect("test: accepted receipt");
    let mut buffer = std::ptr::null_mut();
    assert_eq!(
        ramflux_v2_receipt_present(input.as_ptr(), input.len(), &raw mut buffer),
        0,
        "full-range clocks must cross the exact integer binding"
    );
    let projected = take_buffer(buffer);
    assert_eq!(
        projected["receipt"]["state"], "sent",
        "elapsed time cannot upgrade acceptance into delivery"
    );
    assert_eq!(
        projected["manual_retry"], false,
        "accepted operations cannot be manually duplicated"
    );
    let input =
        serde_json::to_vec(&json!({"outgoing":false,"receipt":{"state":"read"},"now_ms":"0"}))
            .expect("test: incoming receipt");
    assert_eq!(
        ramflux_v2_receipt_present(input.as_ptr(), input.len(), &raw mut buffer),
        0,
        "incoming receipt projection succeeds"
    );
    assert_eq!(
        take_buffer(buffer),
        Value::Null,
        "incoming messages have no outgoing receipt presentation"
    );
}

#[test]
fn native_clients_cannot_submit_raw_routing_without_explicit_capability() {
    let fixture = Fixture::open();
    let request = serde_json::to_vec(&json!({"sdk_api":"message","method":"message.submit",
        "body":{},"deadline_ms":deadline()}))
    .expect("test: raw request");
    let mut operation = 99;
    assert_eq!(
        ramflux_v2_execute(fixture.handle, request.as_ptr(), request.len(), &raw mut operation),
        12,
        "raw message routing must be refused before carrier admission"
    );
    assert_eq!(operation, 0, "refused raw routing cannot allocate an operation");
}

#[test]
fn typing_submit_is_admitted_without_the_raw_message_capability() {
    let fixture = Fixture::open();
    let admit = |body: Value| {
        let request = serde_json::to_vec(&json!({
            "sdk_api": "message",
            "method": "message.submit",
            "body": body,
            "deadline_ms": deadline(),
        }))
        .expect("test: request");
        let mut operation = 99;
        let code =
            ramflux_v2_execute(fixture.handle, request.as_ptr(), request.len(), &raw mut operation);
        (code, operation)
    };
    let typing = json!({
        "requestId": "op",
        "accountId": "acct",
        "send": {
            "conversationId": "dm",
            "operationId": "op",
            "content": {"typing": {"active": true}}
        }
    });
    let (code, operation) = admit(typing);
    assert_eq!(code, 0, "typing is not a raw plaintext submit");
    assert_ne!(operation, 0, "an admitted typing submit owns an operation");
    assert_eq!(ramflux_v2_operation_cancel(fixture.handle, operation), 0, "cancel the waiter");
    let mixed = json!({
        "send": {"content": {"typing": {"active": true}, "message": {"text": "hidden"}}}
    });
    let (code, operation) = admit(mixed);
    assert_eq!(code, 12, "a message beside typing stays a raw submit");
    assert_eq!(operation, 0, "a mixed submit cannot allocate an operation");
    let disguised = json!({
        "typing": true,
        "send": {"content": {"message": {"text": "hidden"}}}
    });
    let (code, operation) = admit(disguised);
    assert_eq!(code, 12, "a top-level typing flag cannot carry plaintext");
    assert_eq!(operation, 0);
    let rooted = private_tempdir();
    let config = serde_json::to_vec(&json!({
        "data_root": rooted.path(),
        "allow_raw_messages": true,
    }))
    .expect("test: config");
    let mut handle = 0;
    assert_eq!(ramflux_v2_client_open(config.as_ptr(), config.len(), &raw mut handle), 0);
    let raw = serde_json::to_vec(&json!({
        "sdk_api": "message",
        "method": "message.submit",
        "body": {},
        "deadline_ms": deadline(),
    }))
    .expect("test: raw request");
    let mut operation = 0;
    assert_eq!(
        ramflux_v2_execute(handle, raw.as_ptr(), raw.len(), &raw mut operation),
        0,
        "the explicit capability still admits a raw submit"
    );
    assert_ne!(operation, 0);
    assert_eq!(ramflux_v2_operation_cancel(handle, operation), 0);
    assert_eq!(ramflux_v2_client_close(handle), 0);
}

#[cfg(feature = "card-runtime")]
#[test]
fn bundled_card_trust_verifies_and_renders_all_components() -> Result<(), Box<dyn std::error::Error>>
{
    let mut buffer = std::ptr::null_mut();
    assert_eq!(ramflux_v2_card_trust_package(&raw mut buffer), 0);
    let index = take_buffer(buffer);
    assert_eq!(index["card_abi_major"], 5);
    assert_eq!(index["release"]["app_id"], "ramflux.native");
    let decode = |name: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(ramflux_protocol::decode_base64url(
            index.get(name).and_then(Value::as_str).ok_or("binary field")?,
        )?)
    };
    let bytecode = decode("bytecode_base64url")?;
    let signature: [u8; 64] =
        decode("signature_base64url")?.try_into().map_err(|_| "signature length")?;
    let key: [u8; 32] = decode("trusted_key_base64url")?.try_into().map_err(|_| "key length")?;
    let descriptor = index["descriptor"].as_str().ok_or("descriptor")?.as_bytes();
    let policy: ramflux_card::AcceptancePolicy = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/include/card/policy.json"
    )))?;
    assert_eq!(policy.app_id, "ramflux.native");
    assert_eq!(policy.package_id, "ramflux.card.library");
    let package =
        ramflux_card::SignedPackage::verify(&bytecode, descriptor, &signature, &key, &policy)?;
    let fixtures: &[&[u8]] = &[
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ramflux-card/fixtures/complete_form.json"
        )),
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../ramflux-card/fixtures/task.json")),
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../ramflux-card/fixtures/chart.json")),
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ramflux-card/fixtures/approval.json"
        )),
    ];
    for input in fixtures {
        assert!(input.len() <= 8192, "bounded card fixture");
        let spec = ramflux_card::CardSpec::parse(input)?;
        let (_session, batch) = ramflux_card::CardSession::open(spec, package.clone())?;
        batch.mutations.first().ok_or("signed SDK library produced no semantic mutations")?;
    }
    for presentation in index["presentations"].as_object().ok_or("presentations")?.values() {
        ramflux_card::Presentation::parse(&serde_json::to_vec(presentation)?)?;
    }
    for (epoch, version) in
        [(policy.minimum_epoch + 1, 1), (policy.minimum_epoch, policy.minimum_version + 1)]
    {
        let stricter = ramflux_card::AcceptancePolicy {
            minimum_epoch: epoch,
            minimum_version: version,
            ..policy.clone()
        };
        assert!(
            ramflux_card::SignedPackage::verify(&bytecode, descriptor, &signature, &key, &stricter)
                .is_err(),
            "authentic lower epoch/version must fail the host release floor"
        );
    }
    let wrong_digest = ramflux_card::AcceptancePolicy {
        exact_descriptor_sha256: Some("00".repeat(32)),
        ..policy.clone()
    };
    assert!(
        ramflux_card::SignedPackage::verify(&bytecode, descriptor, &signature, &key, &wrong_digest)
            .is_err(),
        "authentic package must match the exact pinned descriptor"
    );
    let mut tampered = bytecode;
    let first = tampered.first_mut().ok_or("bytecode")?;
    *first ^= 1;
    assert!(
        ramflux_card::SignedPackage::verify(&tampered, descriptor, &signature, &key, &policy)
            .is_err()
    );
    assert!(
        ramflux_card::SignedPackage::verify(
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/include/card/library.qjb")),
            descriptor,
            &signature,
            &[0; 32],
            &policy
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn local_search_is_refused_before_native_supervisor_admission() {
    let fixture = Fixture::open();
    let denied_req = serde_json::to_vec(&json!({
        "sdk_api":"account", "method":"daemon.stop", "body":{}, "deadline_ms":deadline()
    }))
    .expect("test: bounded denied request");
    let mut denied_op = 9;
    assert_eq!(
        ramflux_v2_execute(
            fixture.handle,
            denied_req.as_ptr(),
            denied_req.len(),
            &raw mut denied_op,
        ),
        12,
        "daemon.stop must remain unavailable over C-ABI v2"
    );
    assert_eq!(denied_op, 0, "denied method must allocate no native operation");

    let search_req = serde_json::to_vec(&json!({
        "sdk_api":"account",
        "account_id":"missing-locked-account",
        "method":"search.query",
        "body":{"request_id":"req-1","query":"notepad"},
        "deadline_ms":deadline()
    }))
    .expect("test: bounded search request");
    let mut search_op = 0;
    assert_eq!(
        ramflux_v2_execute(
            fixture.handle,
            search_req.as_ptr(),
            search_req.len(),
            &raw mut search_op,
        ),
        0,
        "search.query must be admitted across C-ABI v2"
    );
    assert_ne!(search_op, 0);
    let search_reply = fixture.result(search_op);
    assert_ne!(search_reply["code"], 0, "unopened account search must fail closed");
    assert_eq!(
        fixture.result(fixture.submit("account.list", deadline()))["code"],
        0,
        "refused search on locked account must leave the real supervisor usable"
    );
}

#[test]
fn network_changed_c_abi_advances_generation_and_validates_inputs() {
    use crate::{ConnectionRace, NetworkChangeKind, NetworkKey};
    assert_eq!(ConnectionRace::default(), ConnectionRace::Raced, "Auto must default to Raced");
    let mut negotiated_buf = std::ptr::null_mut();
    assert_eq!(ramflux_v2_negotiate(2, 3, &raw mut negotiated_buf), 0, "negotiate minor 3");
    let negotiated = take_buffer(negotiated_buf);
    assert_eq!(negotiated["abi_minor"], 3);
    assert!(
        negotiated["methods"]
            .as_array()
            .expect("test: methods")
            .iter()
            .any(|name| name == "network.changed"),
        "network.changed must be advertised in v2 inventory"
    );

    let fixture = Fixture::open();
    let monitor = super::exports::test_network_monitor(fixture.handle);
    assert_eq!(monitor.snapshot().generation, 0);

    let empty: &[u8] = &[];
    for (expected_gen, kind, label, expected) in [
        (
            1_u64,
            RAMFLUX_V2_NETWORK_CHANGED,
            b"wifi:home".as_slice(),
            NetworkChangeKind::Changed(NetworkKey::from_host_label(b"wifi:home")),
        ),
        (2, RAMFLUX_V2_NETWORK_LOST, empty, NetworkChangeKind::Lost),
        (
            3,
            RAMFLUX_V2_NETWORK_AVAILABLE,
            empty,
            NetworkChangeKind::Available(NetworkKey::unknown()),
        ),
    ] {
        let ptr = if label.is_empty() { std::ptr::null() } else { label.as_ptr() };
        assert_eq!(ramflux_v2_network_changed(fixture.handle, kind, ptr, label.len()), 0);
        let snap = monitor.snapshot();
        assert_eq!(snap.generation, expected_gen);
        assert_eq!(snap.kind, expected);
    }

    let oversized = vec![b'x'; RAMFLUX_V2_NETWORK_MAX_LABEL_BYTES + 1];
    for (handle, kind, ptr, len) in [
        (fixture.handle, 99, std::ptr::null(), 0),
        (fixture.handle, RAMFLUX_V2_NETWORK_AVAILABLE, oversized.as_ptr(), oversized.len()),
        (fixture.handle, RAMFLUX_V2_NETWORK_AVAILABLE, std::ptr::null(), 3),
        (u64::MAX, RAMFLUX_V2_NETWORK_LOST, std::ptr::null(), 0),
    ] {
        assert_eq!(
            ramflux_v2_network_changed(handle, kind, ptr, len),
            RamfluxErrorCode::InvalidArgument as i32
        );
    }
    assert_eq!(monitor.snapshot().generation, 3, "invalid calls cannot advance generation");

    assert_eq!(ramflux_v2_client_suspend(fixture.handle), 0);
    let resumed = b"wifi:resumed";
    let status = ramflux_v2_network_changed(
        fixture.handle,
        RAMFLUX_V2_NETWORK_AVAILABLE,
        resumed.as_ptr(),
        resumed.len(),
    );
    assert_eq!(status, 0, "network_changed stays valid while suspended");
    assert_eq!(monitor.snapshot().generation, 4);
    assert_eq!(ramflux_v2_client_resume(fixture.handle), 0);

    let shared = super::exports::test_shared(fixture.handle);
    shared.closed.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(
        ramflux_v2_network_changed(fixture.handle, RAMFLUX_V2_NETWORK_LOST, std::ptr::null(), 0),
        RamfluxV2Status::Closed as i32
    );
    shared.closed.store(false, std::sync::atomic::Ordering::Release);
}

#[test]
fn network_changed_local_bus_advances_generation_and_rejects_malformed_bodies() {
    use crate::{NetworkChangeKind, NetworkKey};
    let fixture = Fixture::open();
    let monitor = super::exports::test_network_monitor(fixture.handle);
    assert_eq!(monitor.snapshot().generation, 0);

    let changed = fixture.result(fixture.submit_body(
        "network.changed",
        &json!({"kind": "changed", "network_label": "cell:lte"}),
        deadline(),
    ));
    assert_eq!(changed["code"], 0);
    assert_eq!(changed["response"]["body"]["generation"], 1);
    assert_eq!(
        monitor.snapshot().kind,
        NetworkChangeKind::Changed(NetworkKey::from_host_label(b"cell:lte"))
    );

    let camel = fixture.result(fixture.submit_body(
        "network.changed",
        &json!({"kind": "available", "networkLabel": "wifi:work"}),
        deadline(),
    ));
    assert_eq!(camel["code"], 0);
    assert_eq!(camel["response"]["body"]["generation"], 2);
    assert_eq!(
        monitor.snapshot().kind,
        NetworkChangeKind::Available(NetworkKey::from_host_label(b"wifi:work"))
    );

    let lost = fixture.result(fixture.submit_body(
        "network.changed",
        &json!({"kind": "lost"}),
        deadline(),
    ));
    assert_eq!(lost["code"], 0);
    assert_eq!(lost["response"]["body"]["generation"], 3);
    assert_eq!(monitor.snapshot().kind, NetworkChangeKind::Lost);

    for bad_body in [
        json!({"kind": "bogus"}),
        json!({"kind": "lost", "extra": 1}),
        json!({"kind": "available", "network_label": "a".repeat(257)}),
        json!({"kind": "available", "network_label": 42}),
        json!(["available"]),
    ] {
        let refused = fixture.result(fixture.submit_body("network.changed", &bad_body, deadline()));
        assert_ne!(refused["code"], 0, "invalid network.changed body must fail: {bad_body}");
    }
    assert_eq!(monitor.snapshot().generation, 3, "rejected bus requests leave generation intact");
}

#[test]
fn device_limit_reached_projects_to_pairing_refused_across_bus_and_c_abi() {
    let error = crate::SdkError::PairingCode("DeviceLimitReached");
    assert_eq!(
        super::super::sdk_error_code(&error),
        crate::c_abi::RamfluxErrorCode::PairingRefused
    );
    let body = crate::bus::io::local_bus_error_body(&error);
    assert_eq!(body.code, "DeviceLimitReached");
    assert_eq!(body.reason_code.as_deref(), Some("DeviceLimitReached"));
    assert_eq!(body.details.as_deref(), Some(&json!({"pairing": "DeviceLimitReached"})));

    let mut completion = json!({
        "code": error_code(&body.code),
        "response": {"kind": "error", "error": body},
    });
    super::native_error::completion(&mut completion);
    assert_eq!(completion["code"], crate::c_abi::RamfluxErrorCode::PairingRefused as i32);
    assert_eq!(completion["name"], "DeviceLimitReached");
    assert_eq!(completion["reason"], "DeviceLimitReached");
    assert_eq!(completion["reason_code"], "DeviceLimitReached");
    assert_eq!(completion["response"]["error"]["code"], "DeviceLimitReached");
    assert_eq!(completion["response"]["error"]["reason_code"], "DeviceLimitReached");
    assert_eq!(completion["response"]["error"]["details"]["pairing"], "DeviceLimitReached");
}

#[test]
fn resync_event_overflow_and_event_reset_release_subscription_credit_and_map_domain_refusals() {
    let fixture = Fixture::open();
    let body = json!({"topics": ["account.backup.job.changed"], "attended_frontend": true});
    let first = fixture.submit_body("bus.subscribe", &body, deadline());
    let first_reply = fixture.result(first);
    assert_eq!(first_reply["code"], 0, "initial bus.subscribe must succeed");
    let gen1 = first_reply["subscription_generation"]
        .as_str()
        .expect("test: gen1 string")
        .parse::<u64>()
        .expect("test: gen1 u64");

    // Negative control: while gen1 is healthy and active, a second bus.subscribe is RateLimited.
    let dup_request = serde_json::to_vec(&json!({
        "sdk_api": "backup",
        "method": "bus.subscribe",
        "body": body,
        "deadline_ms": deadline(),
    }))
    .expect("test: encode duplicate subscribe");
    let mut dup_op = 0;
    assert_eq!(
        ramflux_v2_execute(
            fixture.handle,
            dup_request.as_ptr(),
            dup_request.len(),
            &raw mut dup_op
        ),
        crate::c_abi::RamfluxErrorCode::RateLimited as i32,
        "negative control: healthy active subscription must reject duplicate bus.subscribe"
    );

    // Overflow MAX_EVENTS (64) so push_event latches events.resync = true.
    let shared = super::exports::test_shared(fixture.handle);
    for idx in 0..=super::state::MAX_EVENTS {
        shared.push_event(format!(r#"{{"seq":{idx}}}"#).into_bytes(), gen1);
    }
    let mut out = std::ptr::null_mut();
    assert_eq!(
        ramflux_v2_event_poll(fixture.handle, &raw mut out),
        RamfluxV2Status::ResyncRequired as i32,
        "overflowed queue must signal ResyncRequired=27"
    );
    assert_eq!(take_buffer(out)["method"], "stream.lagged");

    // Host follows documented recovery: ramflux_v2_event_reset(gen1) -> immediate bus.subscribe!
    assert_eq!(
        ramflux_v2_event_reset(fixture.handle, gen1),
        0,
        "event_reset for gen1 must succeed"
    );
    let mut reopened = 0;
    assert_eq!(
        ramflux_v2_execute(
            fixture.handle,
            dup_request.as_ptr(),
            dup_request.len(),
            &raw mut reopened,
        ),
        0,
        "bus.subscribe after resync + event_reset must not wedge with RateLimited"
    );
    let second_reply = fixture.result(reopened);
    assert_eq!(second_reply["code"], 0, "reopened bus.subscribe must complete ok");
    let gen2 = second_reply["subscription_generation"]
        .as_str()
        .expect("test: gen2 string")
        .parse::<u64>()
        .expect("test: gen2 u64");
    assert!(gen2 > gen1, "reopened stream must advance generation ({gen1} -> {gen2})");

    // Verify domain refusal code mappings & nested /details/retry_after_ms extraction.
    assert_eq!(
        error_code("agent_turn_stop_refused"),
        crate::c_abi::RamfluxErrorCode::PermissionDenied as i32
    );
    assert_eq!(
        error_code("InboundPending"),
        crate::c_abi::RamfluxErrorCode::TransportUnavailable as i32
    );
    assert_eq!(error_code("queued"), crate::c_abi::RamfluxErrorCode::RateLimited as i32);
    assert_eq!(
        error_code("TaskVersionConflict"),
        crate::c_abi::RamfluxErrorCode::InvalidArgument as i32
    );
    let mut nested_retry = json!({
        "code": error_code("queued"),
        "response": {
            "kind": "error",
            "error": {
                "code": "queued",
                "reason_code": "queued",
                "details": {"retry_after_ms": 2500}
            }
        }
    });
    super::native_error::completion(&mut nested_retry);
    assert_eq!(nested_retry["retry_after_ms"], 2500, "nested details.retry_after_ms must surface");
    assert_eq!(
        nested_retry["response"]["error"]["retry_after_ms"], 2500,
        "projected response.error.retry_after_ms must surface"
    );
}

/// Test data roots must be private (0700) whatever the runner's umask; the
/// C ABI refuses group/other-accessible roots (`data_root.rs`).
pub(super) fn private_tempdir() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("test: isolated data root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))
            .expect("test: private data root");
    }
    root
}
