// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! 8-device `Mode::Event` active-peer priority, partial-delivery `EventForwardJob` backfill,
//! and pre-`TaskProposal` drawer `Deny` convergence tests with adversarial negative controls.

use super::*;
use ramflux_transport::{GatewaySessionFrameSink, GatewaySessionFrameSource, TransportError};
use serde_json::json;
use std::future::Future;
use std::pin::Pin;

type FrameFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

async fn native_with_device(
    id: &str,
    device_id: &str,
    principal: &str,
) -> Result<Fixture, SdkError> {
    let mut fixture = Box::pin(crate::client::native_test_support::Fixture::with_principal(
        id, device_id, principal,
    ))
    .await
    .map_err(|error| invalid(&format!("native_with_device failed: {error}")))?;
    let client = std::mem::take(&mut fixture.client);
    Ok(Fixture {
        root: fixture.root.0.clone(),
        client,
        id: id.to_owned(),
        native: Some(Box::new(fixture)),
    })
}

async fn enroll_routed_sibling(
    primary: &mut Fixture,
    account_label: &str,
    device_id: &str,
) -> Result<Fixture, SdkError> {
    let Some(native) = primary.native.as_mut() else {
        return Err(invalid("primary native fixture missing"));
    };
    std::mem::swap(&mut primary.client, &mut native.client);
    let result = Box::pin(native.enroll_sibling(account_label, device_id)).await;
    std::mem::swap(&mut primary.client, &mut native.client);
    let mut sibling_native =
        result.map_err(|error| invalid(&format!("enroll_sibling failed: {error}")))?;
    let sibling_client = std::mem::take(&mut sibling_native.client);
    Ok(Fixture {
        root: sibling_native.root.0.clone(),
        client: sibling_client,
        id: account_label.to_owned(),
        native: Some(Box::new(sibling_native)),
    })
}

fn mint_presence_proof(
    state: &mut LocalBusDaemonState,
    who: &str,
    reference: &str,
) -> Result<String, SdkError> {
    let minted = crate::bus::dispatch::notification_class::dispatch(
        &super::request(
            who,
            "account.presence.note",
            json!({
                "reference": reference,
                "decision": "approved"
            }),
        ),
        state,
    )?
    .response_body;
    minted["presence_proof"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("missing presence_proof"))
}

struct FirstMailboxOnlyGateway {
    captured: std::sync::Arc<std::sync::Mutex<Vec<ramflux_protocol::Envelope>>>,
    records: std::sync::Arc<std::sync::Mutex<Vec<crate::prekey::SdkDeviceManifestResponse>>>,
    allowed_target: String,
    responses: std::collections::VecDeque<GatewayServerFrame>,
}

impl FirstMailboxOnlyGateway {
    fn prekey_response(&self, device_id: &str) -> Result<GatewayServerFrame, TransportError> {
        let address = ramflux_protocol::parse_qualified_device_id(device_id)
            .map_err(|error| TransportError::Quic(error.to_string()))?;
        let raw = address.as_ref().map_or(device_id, |(_, raw)| raw.as_str());
        let records =
            self.records.lock().map_err(|_| TransportError::Quic("directory mutex".into()))?;
        let entry = records
            .iter()
            .filter(|m| address.as_ref().is_none_or(|(root, _)| *root == m.principal_commitment))
            .flat_map(|m| m.devices.iter())
            .find(|d| d.device_id == raw)
            .ok_or_else(|| TransportError::Quic("prekey fixture missing".into()))?;
        Ok(GatewayServerFrame::Prekey {
            response: crate::prekey::SdkPrekeyResponse {
                device_id: raw.into(),
                principal_commitment: entry.principal_commitment.clone(),
                bundle: Some(entry.prekey_bundle.clone()),
                target_delivery_id: Some(entry.target_delivery_id.clone()),
            },
        })
    }
}

impl GatewaySessionFrameSink for FirstMailboxOnlyGateway {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
        Box::pin(async move {
            let parsed: GatewayClientFrame = serde_json::from_slice(frame)
                .map_err(|error| TransportError::Quic(error.to_string()))?;
            let reply = match parsed {
                GatewayClientFrame::Heartbeat { now } => GatewayServerFrame::Heartbeat { now },
                GatewayClientFrame::PrekeyFetch { device_id } => {
                    self.prekey_response(&device_id)?
                }
                GatewayClientFrame::Submit { submit } => {
                    if submit.envelope.target_delivery_id == self.allowed_target {
                        if let Ok(mut captured) = self.captured.lock() {
                            captured.push(submit.envelope.clone());
                        }
                        GatewayServerFrame::Deliver {
                            entry: GatewayInboxEntry {
                                forwarded: false,
                                inbox_seq: 1,
                                target_delivery_id: submit.envelope.target_delivery_id.clone(),
                                envelope: submit.envelope,
                            },
                        }
                    } else {
                        GatewayServerFrame::Nack { reason: "target_offline".into() }
                    }
                }
                other => {
                    return Err(TransportError::Quic(format!(
                        "unexpected frame in FirstMailboxOnlyGateway: {other:?}"
                    )));
                }
            };
            self.responses.push_back(reply);
            Ok(())
        })
    }

    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}

impl GatewaySessionFrameSource for FirstMailboxOnlyGateway {
    fn recv_idle_frame(&mut self) -> ramflux_transport::GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(std::future::pending())
    }

    fn recv_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
        let next = self.responses.pop_front();
        Box::pin(async move {
            let frame = next.ok_or_else(|| TransportError::Quic("empty response".into()))?;
            serde_json::to_vec(&frame).map_err(|error| TransportError::Quic(error.to_string()))
        })
    }
}

#[tokio::test]
async fn eight_device_mode_event_prioritizes_active_online_peer_and_queues_partial_backfill()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(eight_device_mode_event_body()))
        .await
        .map_err(|_| invalid("test: eight-device Mode::Event closeout exceeded watchdog"))?
}

#[allow(clippy::too_many_lines)]
async fn eight_device_mode_event_body() -> Result<(), SdkError> {
    // Cryptographically signed 8-device Born-PQ requester account `alice`:
    // `devices[0..7]` are 7 lexicographically earlier offline historical devices
    // (`00_offline_prefix_1..=7`), and `devices[7]` is the active online Desktop
    // (`zz_online_desktop_8`) — ZERO post-signature manifest mutation!
    let mut alice_primary = native_with_device("alice", "00_offline_prefix_1", "alice").await?;
    let mut offline_siblings = Vec::new();
    for idx in 2..=7 {
        offline_siblings.push(
            enroll_routed_sibling(
                &mut alice_primary,
                &format!("alice_off_{idx}"),
                &format!("00_offline_prefix_{idx}"),
            )
            .await?,
        );
    }
    let mut alice_online =
        enroll_routed_sibling(&mut alice_primary, "alice", "zz_online_desktop_8").await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 223)).await?;

    let alice_manifest = alice_online.manifest()?;
    let bob_manifest = bob.manifest()?;
    assert_eq!(alice_manifest.devices.len(), 8, "expected 8 signed devices on alice");
    assert_eq!(
        alice_manifest.devices.first().map(|d| d.device_id.as_str()),
        Some("00_offline_prefix_1"),
        "precondition: 7 offline siblings must occupy manifest.devices[0..7]"
    );
    assert_eq!(
        alice_manifest.devices.get(7).map(|d| d.device_id.as_str()),
        Some("zz_online_desktop_8"),
        "precondition: active online Desktop must sit at manifest.devices[7]"
    );
    let offline_1_target_delivery = alice_manifest
        .devices
        .first()
        .map(|d| d.target_delivery_id.clone())
        .ok_or_else(|| invalid("offline 1 target"))?;

    let directory = Directory::new(&alice_online, &bob).await?;
    let human_root = alice_manifest.principal_commitment.clone();
    let agent_root = bob_manifest.principal_commitment.clone();
    let dm = ramflux_protocol::message::dm_scope::derive(&human_root, &agent_root)
        .map_err(|error| invalid(&error.to_string()))?;

    // Persist verified directories, accepted friend links, identity rows, and MLS 8-device cohort
    // BEFORE `super::state(...)` so `ensure_dm_cohort` installs the 8-device DM group first and
    // `super::state`'s `ensure_dm` reuses that live cohort group.
    for client in std::iter::once(&alice_primary.client)
        .chain(offline_siblings.iter().map(|s| &s.client))
        .chain(std::iter::once(&alice_online.client))
    {
        client.persist_observed_identity_directory_now(&alice_manifest)?;
        client.persist_observed_identity_directory_now(&bob_manifest)?;
        client.establish_friend_link("link:alice-bob", &human_root, &agent_root)?;
        client.account_db()?.persist_client_record(
            "identity",
            "bob",
            &json!({
                "principal_id": "bob",
                "contact_identity_commitment": agent_root,
                "kind": "headless_ai"
            }),
        )?;
        client.account_db()?.persist_client_record(
            "conversation",
            &dm,
            &json!({
                "id": dm,
                "kind": "direct",
                "group_id": null,
                "participants": ["alice", "bob"],
                "participant_roots": [human_root, agent_root],
            }),
        )?;
    }
    {
        let bob_client = &bob.client;
        bob_client.persist_observed_identity_directory_now(&alice_manifest)?;
        bob_client.persist_observed_identity_directory_now(&bob_manifest)?;
        bob_client.establish_friend_link("link:alice-bob", &agent_root, &human_root)?;
        bob_client.account_db()?.persist_client_record(
            "identity",
            "alice",
            &json!({
                "principal_id": "alice",
                "contact_identity_commitment": human_root,
                "kind": "human"
            }),
        )?;
        bob_client.account_db()?.persist_client_record(
            "conversation",
            &dm,
            &json!({
                "id": dm,
                "kind": "direct",
                "group_id": null,
                "participants": ["bob", "alice"],
                "participant_roots": [agent_root, human_root],
            }),
        )?;
    }
    {
        let mut cohort_peers = Vec::with_capacity(8);
        cohort_peers.push(&alice_primary.client);
        for sib in &offline_siblings {
            cohort_peers.push(&sib.client);
        }
        cohort_peers.push(&alice_online.client);
        crate::client::native_test_support::mls::ensure_dm_cohort(&bob.client, &cohort_peers)?;
    }
    let mut state = super::state(&mut alice_online, &mut bob, &directory)?;

    // 1. Alice sends 1 inbound DM prompt from her online Desktop (`zz_online_desktop_8`) -> Bob.
    directory.reinstall_session(&mut state, "alice")?;
    super::message(&mut state, "run-r13b-shell-prompt").await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    let alice_online_target = state.accounts["alice"].gateway_config.target_delivery_id.clone();

    // 2. Positive Proof A: Bob sends `TaskProposal(v1)` (`Mode::Event`). Despite 7 ASCII-earlier
    // offline siblings (`00_offline_prefix_1..=7`) in the signed manifest, slot 0 MUST target
    // Alice's active online Desktop (`zz_online_desktop_8`)!
    directory.reinstall_session(&mut state, "bob")?;
    let task_id = "prx-r13b-8dev-closeout";
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prx-r13b-prop-v1",
                "assignee": "bob",
                "title": "shell",
                "steps": [{"id": "approval", "title": "shell", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    let proposal_frames = super::frames(&directory)?;
    assert!(!proposal_frames.is_empty(), "active online peer device must be sealed inline");
    assert_eq!(
        proposal_frames[0].target_delivery_id, alice_online_target,
        "Mode::Event TaskProposal(v1) must place active online peer device at slot 0 ahead of 7 offline prefix siblings"
    );
    if proposal_frames.len() < 8 {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        let v1_keys =
            bob_account.client.account_db()?.actor_state_key_page("task/forward/event/", 10)?;
        assert_eq!(v1_keys.len(), 1, "deferred v1 tail siblings must queue EventForwardJob");
        let v1_drafts = crate::bus::dispatch::task_transport::test_prepare_courier_drafts(
            bob_account,
            &v1_keys[0],
            now_unix_timestamp(),
            vec![bob_manifest.clone(), alice_manifest.clone()],
        )?
        .ok_or_else(|| invalid("v1 EventForwardJob plan"))?;
        assert_eq!(
            proposal_frames.len() + v1_drafts.len(),
            8,
            "inline + background backfill must cover all 8 enrolled peer devices without duplication"
        );
    }
    super::deliver(&mut state, "alice", &proposal_frames[0]).await?;
    assert_eq!(super::account(&state, "alice")?.task_get(Some(&dm), task_id)?["version"], json!(1));

    // 3. Alice accepts (`v2`) from `zz_online_desktop_8` -> Bob transitions `v3 Running` -> slot 0
    // again targets `zz_online_desktop_8`!
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.accept",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "alice-r13b-accept-v2",
                "version": 2
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }

    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.update",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prx-r13b-run-v3",
                "version": 3,
                "state": "running",
                "steps": [{"id": "approval", "title": "shell", "state": "running"}]
            }),
        ),
        &mut state,
    )
    .await?;
    let running_frames = super::frames(&directory)?;
    assert_eq!(
        running_frames[0].target_delivery_id, alice_online_target,
        "Mode::Event TaskUpdate(Running) must prioritize task_history acceptor device at slot 0"
    );
    super::deliver(&mut state, "alice", &running_frames[0]).await?;
    while !state.accounts["bob"]
        .client
        .account_db()?
        .actor_state_key_page("task/forward/event/", 10)?
        .is_empty()
    {
        directory.reinstall_session(&mut state, "bob")?;
        let _ = crate::bus::dispatch::task_transport::drain_confirmations_at(
            state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
            now_unix_timestamp(),
        )
        .await?;
    }
    let _ = super::frames(&directory)?;

    // 4. Install partial-delivery gateway on Bob: ONLY `00_offline_prefix_1` mailbox succeeds
    // (`submitted = 1 < 8`), while `zz_online_desktop_8` + 6 other siblings return `"target_offline"`!
    {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        bob_account.install_test_session(GatewaySessionEngine::with_test_transport(
            bob_account.gateway_config.clone(),
            Box::new(FirstMailboxOnlyGateway {
                captured: std::sync::Arc::clone(&directory.captured),
                records: std::sync::Arc::clone(&directory.records),
                allowed_target: offline_1_target_delivery.clone(),
                responses: std::collections::VecDeque::new(),
            }),
        ));
    }
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.update",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prx-r13b-done-v4",
                "version": 4,
                "state": "done",
                "steps": [{"id": "approval", "title": "shell", "state": "done"}],
                "result_summary": "ok"
            }),
        ),
        &mut state,
    )
    .await?;
    let partial_frames = super::frames(&directory)?;
    assert_eq!(partial_frames.len(), 1);
    assert_eq!(partial_frames[0].target_delivery_id, offline_1_target_delivery);

    // 5. Positive Proof B (Real production `JobRow::EventForward` courier pipeline):
    // Verify `task/forward/event/*` + `DeliveredTargets`, and run real `task_courier_queue::item` +
    // `task_courier_apply::background::prepare` to prove:
    // - already-delivered `:00_offline_prefix_1` is filtered out (`7` remaining drafts, not `8`)!
    // - `zz_online_desktop_8` is placed at `drafts[0]`!
    let event_key = {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        let forward_keys =
            bob_account.client.account_db()?.actor_state_key_page("task/forward/event/", 10)?;
        assert_eq!(
            forward_keys.len(),
            1,
            "partial peer delivery (1/8) must enqueue EventForwardJob under task/forward/event/"
        );
        let key = forward_keys[0].clone();
        let drafts = crate::bus::dispatch::task_transport::test_prepare_courier_drafts(
            bob_account,
            &key,
            now_unix_timestamp(),
            vec![bob_manifest.clone(), alice_manifest.clone()],
        )?
        .ok_or_else(|| invalid("EventForwardJob courier plan missing"))?;
        assert_eq!(
            drafts.len(),
            7,
            "DeliveredTargets must exclude already-delivered 00_offline_prefix_1 (7 remaining of 8)"
        );
        assert!(
            !drafts.iter().any(|d| d.target.device == "00_offline_prefix_1"),
            "already-delivered 00_offline_prefix_1 must not be re-drafted"
        );
        assert_eq!(
            drafts.first().map(|d| d.target.device.as_str()),
            Some("zz_online_desktop_8"),
            "production JobRow::EventForward courier preparation must place active online device at drafts[0]"
        );

        // Negative Control B1: Undecodable EventForwardJob carrier is quarantined and cleans up delivered_key.
        let bad_key = "task/forward/event/bad_carrier_test";
        let bad_delivered_key = crate::bus::dispatch::task_transport::test_delivered_key(bad_key);
        bob_account.client.account_db()?.persist_actor_state(
            bad_key,
            &crate::client::task::control::EventForwardJob {
                carrier_base64: "!!!not_base64!!!".into(),
                attempts: 0,
                next_at: 0,
                created_at: now_unix_timestamp(),
            },
        )?;
        bob_account.client.account_db()?.persist_actor_state(
            &bad_delivered_key,
            &json!({"payload_digest": "d", "targets": ["x"]}),
        )?;
        let quarantined = crate::bus::dispatch::task_transport::test_prepare_courier_drafts(
            bob_account,
            bad_key,
            now_unix_timestamp(),
            vec![bob_manifest.clone(), alice_manifest.clone()],
        )?;
        assert!(quarantined.is_none(), "undecodable EventForwardJob must be quarantined");
        assert!(!bob_account.client.account_db()?.actor_state_exists(bad_key)?);
        assert!(
            !bob_account.client.account_db()?.actor_state_exists(&bad_delivered_key)?,
            "quarantining undecodable EventForwardJob must delete its delivered_key"
        );

        // Negative Control B2: Expired EventForwardJob (`attempts >= 8`) purges both key and delivered_key.
        let exp_key = "task/forward/event/expired_attempts_test";
        let exp_delivered_key = crate::bus::dispatch::task_transport::test_delivered_key(exp_key);
        let saved_job: crate::client::task::control::EventForwardJob = bob_account
            .client
            .account_db()?
            .load_actor_state(&key)?
            .ok_or_else(|| invalid("saved EventForwardJob"))?;
        bob_account.client.account_db()?.persist_actor_state(
            exp_key,
            &crate::client::task::control::EventForwardJob { attempts: 8, ..saved_job },
        )?;
        bob_account.client.account_db()?.persist_actor_state(
            &exp_delivered_key,
            &json!({"payload_digest": "d", "targets": ["x"]}),
        )?;
        let expired_plan = crate::bus::dispatch::task_transport::test_prepare_courier_drafts(
            bob_account,
            exp_key,
            now_unix_timestamp(),
            vec![bob_manifest.clone(), alice_manifest.clone()],
        )?;
        assert!(expired_plan.is_none(), "8-attempt EventForwardJob must expire cleanly");
        assert!(!bob_account.client.account_db()?.actor_state_exists(exp_key)?);
        assert!(
            !bob_account.client.account_db()?.actor_state_exists(&exp_delivered_key)?,
            "expiring EventForwardJob must delete its delivered_key"
        );
        key
    };

    // Drain backfill to Alice's online Desktop -> Alice converges to `version == 4, state == "done"`,
    // and courier completion removes both `event_key` and its `delivered_key`!
    directory.reinstall_session(&mut state, "bob")?;
    let forwarded = crate::bus::dispatch::task_transport::drain_confirmations_at(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
        now_unix_timestamp(),
    )
    .await?;
    assert!(
        forwarded >= 1,
        "drain_confirmations_at must drain EventForwardJob (and any pending own-sync ForwardJob)"
    );
    {
        let bob_db = super::account(&state, "bob")?.account_db()?;
        assert!(!bob_db.actor_state_exists(&event_key)?);
        assert!(!bob_db.actor_state_exists(
            &crate::bus::dispatch::task_transport::test_delivered_key(&event_key)
        )?);
    }
    let backfill_frames = super::frames(&directory)?;
    assert_eq!(backfill_frames[0].target_delivery_id, alice_online_target);
    super::deliver(&mut state, "alice", &backfill_frames[0]).await?;
    let alice_final = super::account(&state, "alice")?.task_get(Some(&dm), task_id)?;
    assert_eq!(alice_final["version"], json!(4));
    assert_eq!(
        alice_final["state"],
        json!("done"),
        "online requester device must converge to version 4 / done via background EventForwardJob"
    );
    drop(alice_primary);
    drop(offline_siblings);
    Ok(())
}

#[tokio::test]
async fn drawer_deny_before_task_proposal_lands_succeeds_and_auto_declines_late_proposal_while_rejecting_cross_account_tamper()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        drawer_deny_before_proposal_body(),
    ))
    .await
    .map_err(|_| invalid("test: pre-proposal drawer Deny closeout exceeded watchdog"))?
}

#[allow(clippy::too_many_lines)]
async fn drawer_deny_before_proposal_body() -> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 231)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 241)).await?;
    let mut mallory = Box::pin(Fixture::native_named("mallory", 251)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = super::state(&mut alice, &mut bob, &directory)?;
    {
        let mut mallory_native =
            mallory.native.take().ok_or_else(|| invalid("mallory native missing"))?;
        std::mem::swap(&mut mallory.client, &mut mallory_native.client);
        state.accounts.insert("mallory".into(), (*mallory_native).into_bus());
    }
    let _entry = super::pending(&mut state, &directory).await?;
    super::contact(&mut state, "bob", "contact.accept", json!({"principal_id": "alice"})).await?;
    directory.reinstall_session(&mut state, "bob")?;
    super::flush(&mut state, "bob").await?;
    directory.reinstall_session(&mut state, "alice")?;
    directory.reinstall_session(&mut state, "bob")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "alice")?;
    directory.reinstall_session(&mut state, "bob")?;
    let dm = super::direct_thread(&state)?;
    let human_root = super::r2::root(&state, "alice")?;
    let agent_root = super::r2::root(&state, "bob")?;
    let mallory_root = super::r2::root(&state, "mallory")?;
    for (who, peer, own_root, peer_root) in
        [("alice", "bob", &human_root, &agent_root), ("bob", "alice", &agent_root, &human_root)]
    {
        super::account(&state, who)?.account_db()?.persist_client_record(
            "conversation",
            &dm,
            &json!({
                "id": dm,
                "kind": "direct",
                "group_id": null,
                "participants": [who, peer],
                "participant_roots": [own_root, peer_root],
            }),
        )?;
    }
    for who in ["alice", "bob"] {
        if let Some(mut bob_id) =
            super::account(&state, who)?.account_db()?.client_record("identity", "bob")?
        {
            bob_id["kind"] = json!("headless_ai");
            super::account(&state, who)?
                .account_db()?
                .persist_client_record("identity", "bob", &bob_id)?;
        }
    }

    let (outbound, _rx) = tokio::sync::mpsc::channel(16);
    let mut conn = crate::bus::state::LocalBusConnectionState::new(1, outbound);
    let approval_id = "dec-r13b-late-prop-1";
    let task_hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.v1",
        &ramflux_protocol::canonical_json_bytes(&(&dm, approval_id))?,
    );
    let task_id = format!("prx-{task_hash}");
    let args_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Bob registers real PRX MCP bridge tool + starts tool approval + proposes task (v1) +
    // publishes pending bridge card, while we hold back delivering `TaskProposal(v1)` to Alice!
    crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.server.add",
            json!({
                "server_id": "ramflux-prx-bridge",
                "command": "prx-http-approval-bridge",
                "tool_name": "prx_pending_approval",
                "capability": "external_tool_invoke",
                "tool_scope": "prx_pending_approval",
                "risk_level": "high"
            }),
        ),
        &mut state,
        &mut conn,
    )?;
    let started = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.tool.started",
            json!({
                "server_id": "ramflux-prx-bridge",
                "tool_name": "prx_pending_approval",
                "arguments": {
                    "decision_id": approval_id,
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-r13b-1",
                        "turn_id": "turn-r13b-1",
                        "approval_id": approval_id,
                        "pending_tool": "shell.exec",
                        "arguments_summary": {"cmd": "rm -rf /tmp/test"},
                        "args_hash": args_hash,
                        "risk": "high",
                        "deadline_ms": null
                    },
                    "effect": "high",
                    "call_digest": args_hash,
                    "deadline_ms": null
                },
                "operation_origin": "ai_mcp"
            }),
        ),
        &mut state,
        &mut conn,
    )?
    .response_body;
    let native_approval_id = started["approval"]["approval_id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("missing native approval_id"))?;

    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prx-late-prop-msg-1",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    let held_proposal_frames = super::frames(&directory)?;
    let card = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "bob",
            "agent.approval.publish",
            json!({
                "approval_id": approval_id,
                "conversation_id": dm,
                "session": dm,
                "source": "prx",
                "status": "pending",
                "tool": "shell.exec",
                "preview": "shell.exec",
                "bridge_binding": {
                    "native_approval_id": native_approval_id,
                    "task_id": task_id,
                    "step_id": "approval"
                }
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(
        card["bridge_binding"]["account_id"],
        json!("bob"),
        "real owner-projected bridge card keeps publishing agent account_id ('bob') immutable"
    );
    super::account(&state, "alice")?
        .account_db()?
        .persist_actor_state(&format!("agent-approval/{approval_id}"), &card)?;
    assert!(
        super::account(&state, "alice")?.task_get(Some(&dm), &task_id)?.is_null(),
        "precondition: TaskProposal(v1) has NOT yet arrived on alice when drawer card appears"
    );

    // Negative Control 1A (Self-decision by publishing HeadlessAi agent): Bob cannot decide its own bridge card!
    let bob_self_decide = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "bob",
            "agent.approval.decide",
            json!({"approval_id": approval_id, "approved": false}),
        ),
        &mut state,
    )
    .await;
    assert!(
        bob_self_decide.is_err(),
        "negative control: publishing agent bob must not decide its own bridge card"
    );

    // Negative Control 1B (Cross-account tamper, even WITH forged conversation + identity rows):
    // Mallory copies Alice's untouched card AND forges a conversation record under `dm` claiming
    // `["mallory", "bob"]` -> cryptographic `dm_scope::validate_direct` MUST fail closed!
    super::account(&state, "mallory")?
        .account_db()?
        .persist_actor_state(&format!("agent-approval/{approval_id}"), &card)?;
    super::account(&state, "mallory")?.account_db()?.persist_client_record(
        "conversation",
        &dm,
        &json!({
            "id": dm,
            "kind": "direct",
            "group_id": null,
            "participants": ["mallory", "bob"],
            "participant_roots": [mallory_root, agent_root],
        }),
    )?;
    let mallory_decide = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "mallory",
            "agent.approval.decide",
            json!({"approval_id": approval_id, "approved": false}),
        ),
        &mut state,
    )
    .await;
    assert!(
        mallory_decide.is_err(),
        "negative control: cross-account decide with forged conversation row must fail closed on dm_scope mismatch"
    );
    super::account(&state, "mallory")?.account_db()?.persist_actor_state(
        &format!("agent-approval-preapproved/{approval_id}"),
        &json!({
            "decider_account_id": "mallory",
            "binding": card["bridge_binding"],
            "approved": false
        }),
    )?;
    crate::bus::dispatch::agent_approval::settle_preapproved(&mut state, "mallory").await?;
    assert!(
        !super::account(&state, "mallory")?
            .account_db()?
            .actor_state_exists(&format!("agent-approval-preapproved/{approval_id}"))?,
        "negative control: tampered cross-account predecision row must be purged without executing"
    );

    // Negative Control 1C (Malformed predecision row must be purged without blocking valid rows):
    super::account(&state, "alice")?.account_db()?.persist_actor_state(
        "agent-approval-preapproved/00_corrupt_legacy_shape",
        &json!({"decider_account_id": "alice"}),
    )?;

    // Positive Proof: Alice clicks Deny in rail-approvals BEFORE TaskProposal(v1) lands!
    directory.reinstall_session(&mut state, "alice")?;
    let pre_denied = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({"approval_id": approval_id, "approved": false}),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(pre_denied["decision"], json!("denied"));
    assert_eq!(pre_denied["status"], json!("pending"));
    assert!(
        super::account(&state, "alice")?
            .account_db()?
            .actor_state_exists(&format!("agent-approval-preapproved/{approval_id}"))?,
        "pre-proposal Deny must persist account-bound predecision row"
    );

    // Negative Control 2: Flipping Deny -> Approve after pre-denial MUST fail closed with approval_already_decided!
    let flip_proof = mint_presence_proof(&mut state, "alice", approval_id)?;
    let flip_approve = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({
                "approval_id": approval_id,
                "approved": true,
                "presence_proof": flip_proof
            }),
        ),
        &mut state,
    )
    .await
    .err();
    assert!(
        matches!(flip_approve, Some(SdkError::LocalBusRefused { ref code, .. }) if code == "approval_already_decided"),
        "negative control: conflicting Approve after pre-Deny must return approval_already_decided, got {flip_approve:?}"
    );

    // Late `TaskProposal(v1)` finally lands on Alice -> `message.receive` auto-triggers
    // `settle_preapproved`, purges the malformed `00_corrupt_legacy_shape` row without head-of-line
    // blocking, and converges the real task to `"declined"` (`version == 2`)!
    for frame in &held_proposal_frames {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::message::dispatch_message_bus_request(
        &super::request("alice", "message.receive", json!({"limit": 10})),
        &mut state,
        &conn,
    )
    .await?;
    assert!(
        !super::account(&state, "alice")?
            .account_db()?
            .actor_state_exists("agent-approval-preapproved/00_corrupt_legacy_shape")?,
        "negative control: malformed predecision row must be purged by settle_preapproved"
    );
    let alice_task = super::account(&state, "alice")?.task_get(Some(&dm), &task_id)?;
    assert_eq!(
        alice_task["state"],
        json!("cancelled"),
        "late TaskProposal(v1) must auto-converge to cancelled (TaskEventBody::Decline) via pre-denied drawer decision"
    );
    assert_eq!(alice_task["version"], json!(2));
    assert!(
        !super::account(&state, "alice")?
            .account_db()?
            .actor_state_exists(&format!("agent-approval-preapproved/{approval_id}"))?,
        "settled pre-denied row must be cleaned up after task.decline"
    );

    // Deliver Alice's auto-authored `task.decline` frame to Bob -> Bob also converges to `cancelled`!
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    assert_eq!(
        super::account(&state, "bob")?.task_get(Some(&dm), &task_id)?["state"],
        json!("cancelled"),
        "agent bob must receive auto-authored task.decline and converge to cancelled"
    );
    Ok(())
}

#[tokio::test]
async fn preapproved_bridge_gates_resolve_on_decision_submitted_and_applies_inbound_decision_on_receive()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        preapproved_bridge_resolve_gate_body(),
    ))
    .await
    .map_err(|_| invalid("test: preapproved bridge resolve-gate test exceeded watchdog"))?
}

#[allow(clippy::too_many_lines)]
async fn preapproved_bridge_resolve_gate_body() -> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 161)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 171)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = super::state(&mut alice, &mut bob, &directory)?;
    let _entry = super::pending(&mut state, &directory).await?;
    super::contact(&mut state, "bob", "contact.accept", json!({"principal_id": "alice"})).await?;
    directory.reinstall_session(&mut state, "bob")?;
    super::flush(&mut state, "bob").await?;
    directory.reinstall_session(&mut state, "alice")?;
    directory.reinstall_session(&mut state, "bob")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "alice")?;
    directory.reinstall_session(&mut state, "bob")?;
    let dm = super::direct_thread(&state)?;
    let human_root = super::r2::root(&state, "alice")?;
    let agent_root = super::r2::root(&state, "bob")?;
    for (who, peer, own_root, peer_root) in
        [("alice", "bob", &human_root, &agent_root), ("bob", "alice", &agent_root, &human_root)]
    {
        super::account(&state, who)?.account_db()?.persist_client_record(
            "conversation",
            &dm,
            &json!({
                "id": dm,
                "kind": "direct",
                "group_id": null,
                "participants": [who, peer],
                "participant_roots": [own_root, peer_root],
            }),
        )?;
    }
    for who in ["alice", "bob"] {
        if let Some(mut bob_id) =
            super::account(&state, who)?.account_db()?.client_record("identity", "bob")?
        {
            bob_id["kind"] = json!("headless_ai");
            super::account(&state, who)?
                .account_db()?
                .persist_client_record("identity", "bob", &bob_id)?;
        }
    }

    let (outbound, _rx) = tokio::sync::mpsc::channel(16);
    let mut conn = crate::bus::state::LocalBusConnectionState::new(1, outbound);
    let approval_id = "dec-r13b-suite3c-1";
    let task_hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.v1",
        &ramflux_protocol::canonical_json_bytes(&(&dm, approval_id))?,
    );
    let task_id = format!("prx-{task_hash}");
    let args_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.server.add",
            json!({
                "server_id": "ramflux-prx-bridge",
                "command": "prx-http-approval-bridge",
                "tool_name": "prx_pending_approval",
                "capability": "external_tool_invoke",
                "tool_scope": "prx_pending_approval",
                "risk_level": "high"
            }),
        ),
        &mut state,
        &mut conn,
    )?;
    let started = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.tool.started",
            json!({
                "server_id": "ramflux-prx-bridge",
                "tool_name": "prx_pending_approval",
                "arguments": {
                    "decision_id": approval_id,
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-suite3c-1",
                        "turn_id": "turn-suite3c-1",
                        "approval_id": approval_id,
                        "pending_tool": "shell.exec",
                        "arguments_summary": {"cmd": "uname -a"},
                        "args_hash": args_hash,
                        "risk": "high",
                        "deadline_ms": null
                    },
                    "effect": "high",
                    "call_digest": args_hash,
                    "deadline_ms": null
                },
                "operation_origin": "ai_mcp"
            }),
        ),
        &mut state,
        &mut conn,
    )?
    .response_body;
    let native_approval_id = started["approval"]["approval_id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("missing native approval_id"))?;
    let grant_id = started["approval"]["details"]["requested_grant_id"]
        .as_str()
        .map_or_else(|| format!("grant_{native_approval_id}"), str::to_owned);

    // 1. Bob proposes task (v1) + publishes bridge card -> Alice clicks drawer Approve while Proposed!
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prx-suite3c-prop-1",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    let card = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "bob",
            "agent.approval.publish",
            json!({
                "approval_id": approval_id,
                "conversation_id": dm,
                "session": dm,
                "source": "prx",
                "status": "pending",
                "tool": "shell.exec",
                "preview": "shell.exec",
                "bridge_binding": {
                    "native_approval_id": native_approval_id,
                    "task_id": task_id,
                    "step_id": "approval"
                }
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    super::account(&state, "alice")?
        .account_db()?
        .persist_actor_state(&format!("agent-approval/{approval_id}"), &card)?;
    directory.reinstall_session(&mut state, "alice")?;
    let approve_proof = mint_presence_proof(&mut state, "alice", approval_id)?;
    crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({
                "approval_id": approval_id,
                "approved": true,
                "presence_proof": approve_proof
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }

    // 2. Bob transitions task to `v3 needs_me` and sends `TaskApprovalRequest` to Alice.
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.update",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prx-suite3c-needs-me-3",
                "version": 3,
                "state": "needs_me",
                "steps": [{
                    "id": "approval",
                    "title": "shell.exec",
                    "state": "needs_me",
                    "needs_me": {"kind": "approval", "grant_id": grant_id}
                }]
            }),
        ),
        &mut state,
    )
    .await?;
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }

    // 3. Simulate async AccountRuntime actor mode (`alice.engine = None`): `settle_preapproved`
    // MUST sign `TaskApprovalDecision` (`DeliveryState::Pending`) and HOLD `task.resolve` +
    // keep `PreapprovedBridge` until `task_courier` delivers `TaskApprovalDecision` (`Submitted`)!
    state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?.engine = None;
    crate::bus::dispatch::agent_approval::settle_preapproved(&mut state, "alice").await?;
    assert_eq!(
        super::frames(&directory)?.len(),
        0,
        "negative control: settle_preapproved must NOT send task.resolve before TaskApprovalDecision is Submitted"
    );
    assert!(
        super::account(&state, "alice")?
            .account_db()?
            .actor_state_exists(&format!("agent-approval-preapproved/{approval_id}"))?,
        "PreapprovedBridge row must remain queued while TaskApprovalDecision is still Pending"
    );

    // 4. `task_courier` delivers `TaskApprovalDecision` to Bob (`Submitted`), Bob runs
    // `message.receive` (WITHOUT manual `task_approval::drive`), and Bob immediately applies the
    // grant in 0ms; then `settle_preapproved` sends `task.resolve` and removes `PreapprovedBridge`!
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::message::dispatch_message_bus_request(
        &super::request("bob", "message.receive", json!({"limit": 10})),
        &mut state,
        &conn,
    )
    .await?;
    assert!(
        state.accounts["bob"].mcp_grants.contains_key(&grant_id),
        "bob message.receive must immediately apply inbound TaskApprovalDecision grant without waiting 1s for courier tick"
    );

    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::agent_approval::settle_preapproved(&mut state, "alice").await?;
    assert!(
        !super::account(&state, "alice")?
            .account_db()?
            .actor_state_exists(&format!("agent-approval-preapproved/{approval_id}"))?,
        "PreapprovedBridge row must be removed once TaskApprovalDecision is Submitted and task.resolve is sent"
    );
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    let bob_resumed = super::account(&state, "bob")?.task_get(Some(&dm), &task_id)?;
    assert_eq!(bob_resumed["state"], json!("running"));
    assert_eq!(bob_resumed["version"], json!(4));
    Ok(())
}
