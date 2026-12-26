// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Real account storage and mutation-boundary regressions for public rows and secret media replies.
use super::*;
use crate::client::call;
pub(crate) async fn fixture(
    name: &str,
) -> Result<(ramflux_test_support::TestPath, LocalBusDaemonState, String), SdkError> {
    let root = crate::bus::runtime_tests::root(name);
    let mut account = crate::client::native_test_support::watchdog::within(
        crate::bus::runtime_tests::born_account(
            &root,
            "alice",
            "alice",
            "device-alice",
            b"actor-test-secret",
            "target",
        ),
    )
    .await
    .map_err(|_| invalid("test: native call fixture exceeded its watchdog"))??
    .state;
    let local = account.client.call_local_endpoint()?;
    let peer = CallEndpoint {
        principal_id: "bob".into(),
        device_id: "bob-device".into(),
        root_public_key: ramflux_crypto::public_key_base64url_from_seed(&[9; 32]),
    };
    let id = ramflux_protocol::encode_base64url([7; 16]);
    let mut call = LiveCall::outgoing(
        id.clone(),
        "thread".into(),
        local,
        vec![peer],
        false,
        now_unix_timestamp(),
    )?;
    // These receipt/key-reuse fixtures begin with an already-authorized active call.
    assert!(call.media_held, "new calls must start held before this fixture's authorization");
    call.allow_media();
    call.row.state = "active".into();
    call.row.answered_at = Some(now_unix_timestamp());
    call.pending.clear();
    account.client.persist_call_row(&call.row)?;
    account.client.voice_calls.insert(id.clone(), call);
    let state = LocalBusDaemonState {
        account_index: None,
        nodes: crate::node::NodeStore::default(),
        config: LocalBusConfig::new(root.join("bus.sock"), &root),
        accounts: BTreeMap::from([("alice".into(), account)]),
        active_account_id: None,
        attended_accounts: BTreeSet::new(),
        subscribers: BTreeMap::new(),
    };
    Ok((root, state, id))
}
fn request(method: &str, id: &str) -> LocalBusFrame {
    LocalBusFrame::request("call-test", Some("alice".into()), "test", method, json!({"call_id":id}))
}
#[tokio::test]
async fn daemon_restart_ends_unrecoverable_calls_and_retains_a_public_timeline_record()
-> Result<(), SdkError> {
    let (_root, mut state, id) = fixture("call-restart").await?;
    let account = local_bus_account_mut(&mut state, "alice")?;
    account.client.voice_calls.clear();
    recover(account)?;
    let listed = list(&account.client)?;
    assert_eq!(listed["calls"][0]["state"], "ended");
    assert_eq!(listed["calls"][0]["end_reason"], "failed");
    assert_eq!(listed["calls"][0]["failure_reason"], "daemon_restarted");
    assert_eq!(listed["calls"][0]["call_id"], id);
    let page = crate::bus::readers::read(
        &account.client,
        &LocalBusFrame::request(
            "timeline",
            Some("alice".into()),
            "test",
            "message.read",
            json!({"conversation_id":"thread"}),
        ),
    )?;
    assert_eq!(
        page["messages"].as_array().map(Vec::len),
        Some(1),
        "restart records one call summary and does not leave the page empty"
    );
    assert!(account.client.voice_calls.is_empty(), "a restarted call does not ring");
    assert!(crate::bus::readers::is_reader_request("call.list"));
    assert_eq!(crate::bus::readers::read(&account.client, &request("call.list", &id))?, listed);
    drop(state);
    Ok(())
}

#[tokio::test]
async fn committed_call_cache_refresh_is_idempotent_and_cannot_revive_a_restarted_call()
-> Result<(), SdkError> {
    let (_root, mut state, _) = fixture("call-control-cache").await?;
    let account = local_bus_account_mut(&mut state, "alice")?;
    account.client.voice_calls.clear();
    recover(account)?;
    let local = account.client.call_local_endpoint()?;
    let remote = CallEndpoint {
        principal_id: "bob".into(),
        device_id: "bob-device".into(),
        root_public_key: ramflux_crypto::public_key_base64url_from_seed(&[9; 32]),
    };
    let caller = LiveCall::outgoing(
        ramflux_protocol::encode_base64url([8; 16]),
        "thread".into(),
        remote,
        vec![local.clone()],
        false,
        now_unix_timestamp(),
    )?;
    let mut control =
        caller.pending.first().cloned().ok_or_else(|| invalid("test: outgoing call Start"))?;
    control.signature =
        ramflux_crypto::sign_canonical_bytes_with_seed(&call::signing_bytes(&control)?, [9; 32]);
    let body = call::bytes(&control)?;
    let incoming = LiveCall::incoming(&control, local, now_unix_timestamp())?;
    account.client.persist_call_row(&incoming.row)?;
    account
        .client
        .voice_transition
        .replace(Some((call::transition_key(&body), Box::new(incoming))));
    assert!(account.client.refresh_call_control(&body)?);
    let before = account.client.voice_calls[&control.call_id].clone();
    assert!(account.client.refresh_call_control(&body)?);
    let after = &account.client.voice_calls[&control.call_id];
    assert_eq!(after.row, before.row);
    assert_eq!(after.pending.len(), before.pending.len());
    account.client.voice_calls.clear();
    recover(account)?;
    assert!(account.client.refresh_call_control(&body)?);
    assert_eq!(account.client.voice_calls.len(), 0);
    assert_eq!(
        account
            .client
            .account_db()?
            .load_actor_state::<ramflux_protocol::CallRow>(&format!(
                "voice/public/{}",
                control.call_id
            ))?
            .map(|r| r.end_reason),
        Some(Some("failed".into()))
    );
    drop(state);
    Ok(())
}

#[test]
fn generated_call_ids_are_full_length_and_never_look_like_cli_flags() -> Result<(), SdkError> {
    for _ in 0..512 {
        let id = super::new_call_id()?;
        assert!(!id.starts_with('-'));
        assert_eq!(
            ramflux_protocol::decode_base64url(&id)
                .map_err(|_| super::invalid("call ID encoding"))?
                .len(),
            16
        );
    }
    Ok(())
}

#[path = "call_bus_sframe_tests.rs"]
mod bus_sframe_tests;
