// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Eight-device synchronous decision-ack ordering, per-target seal timeout isolation without
//! session `CallTimeout`, and out-of-order post-decision task update holdback + replay tests.

use super::*;
use crate::bus::connection_manager::{ConnectionEvent, DisconnectReason, NetworkingState};
use crate::client::identity_authority::HeadUse;
use prost::Message as _;
use ramflux_transport::{GatewaySessionFrameSink, GatewaySessionFrameSource, TransportError};
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type FrameFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

pub(super) async fn native_with_device(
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

pub(super) async fn enroll_routed_sibling(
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

pub(super) fn mint_presence_proof(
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

pub(super) struct AbortOnDrop(pub(super) tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) fn purge_prior_event_forwards(db: &AccountDb) -> Result<(), SdkError> {
    for key in db.actor_state_key_page("task/forward/event/", 32)? {
        let delivered = crate::bus::dispatch::task_transport::test_delivered_key(&key);
        db.delete_task_state(&delivered)?;
        db.delete_task_state(&key)?;
    }
    Ok(())
}

fn queued_event_forward_versions(db: &AccountDb) -> Result<BTreeSet<u64>, SdkError> {
    let mut versions = BTreeSet::new();
    for key in db.actor_state_key_page("task/forward/event/", 32)? {
        if let Some(job) =
            db.load_actor_state::<crate::client::task::control::EventForwardJob>(&key)?
        {
            versions.insert(job.original()?.event()?.event().version());
        }
    }
    Ok(versions)
}

pub(super) enum ScheduledReply {
    Immediate(GatewayServerFrame),
    Held(Arc<tokio::sync::Notify>, GatewayServerFrame),
}

/// Simulates a live gateway session where the active online requester device responds
/// immediately, while offline sibling prekey/submit exchanges stall until `release_slow`
/// fires after the 750 ms per-target seal slice expires (remaining within the 10 s session
/// call budget so `CallClass::Priority` drains the reply with 0 `CallTimeout` disconnects).
pub(super) struct DelayedOfflineSiblingGateway {
    pub(super) captured_online: Arc<Mutex<Vec<GatewayInboxEntry>>>,
    pub(super) stalled_submits: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) records: Vec<crate::prekey::SdkDeviceManifestResponse>,
    pub(super) online_target: String,
    pub(super) slow_devices: BTreeSet<String>,
    pub(super) slow_targets: BTreeSet<String>,
    pub(super) hold_slow_submits: bool,
    pub(super) release_slow: Arc<tokio::sync::Notify>,
    pub(super) next_seq: u64,
    pub(super) responses: VecDeque<ScheduledReply>,
}

impl DelayedOfflineSiblingGateway {
    fn prekey_response(
        &self,
        device_id: &str,
    ) -> Result<(bool, GatewayServerFrame), TransportError> {
        let address = ramflux_protocol::parse_qualified_device_id(device_id)
            .map_err(|error| TransportError::Quic(error.to_string()))?;
        let raw = address.as_ref().map_or(device_id, |(_, raw)| raw.as_str());
        let entry = self
            .records
            .iter()
            .filter(|m| address.as_ref().is_none_or(|(root, _)| *root == m.principal_commitment))
            .flat_map(|m| m.devices.iter())
            .find(|d| d.device_id == raw)
            .ok_or_else(|| TransportError::Quic(format!("prekey fixture missing for {raw}")))?;
        let slow = self.slow_devices.contains(raw);
        Ok((
            slow,
            GatewayServerFrame::Prekey {
                response: crate::prekey::SdkPrekeyResponse {
                    device_id: raw.into(),
                    principal_commitment: entry.principal_commitment.clone(),
                    bundle: Some(entry.prekey_bundle.clone()),
                    target_delivery_id: Some(entry.target_delivery_id.clone()),
                },
            },
        ))
    }

    fn handle_submit(&mut self, envelope: ramflux_protocol::Envelope) {
        let target = envelope.target_delivery_id.clone();
        self.next_seq = self.next_seq.saturating_add(1);
        let entry = GatewayInboxEntry {
            forwarded: false,
            inbox_seq: self.next_seq,
            target_delivery_id: target.clone(),
            envelope,
        };
        if target == self.online_target
            && let Ok(mut captured) = self.captured_online.lock()
        {
            captured.push(entry.clone());
        }
        let slow = self.slow_targets.contains(&target);
        let reply = if slow {
            GatewayServerFrame::Nack { reason: "target_offline".into() }
        } else {
            GatewayServerFrame::Deliver { entry }
        };
        if slow && self.hold_slow_submits {
            self.stalled_submits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.responses.push_back(ScheduledReply::Held(Arc::clone(&self.release_slow), reply));
        } else {
            self.responses.push_back(ScheduledReply::Immediate(reply));
        }
    }
}

impl GatewaySessionFrameSink for DelayedOfflineSiblingGateway {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
        Box::pin(async move {
            let parsed: GatewayClientFrame = serde_json::from_slice(frame)
                .map_err(|error| TransportError::Quic(error.to_string()))?;
            match parsed {
                GatewayClientFrame::Heartbeat { now } => {
                    self.responses.push_back(ScheduledReply::Immediate(
                        GatewayServerFrame::Heartbeat { now },
                    ));
                }
                GatewayClientFrame::PrincipalManifestFetch { principal_id } => {
                    let manifest = self
                        .records
                        .iter()
                        .find(|m| m.principal_id == principal_id)
                        .map(serde_json::to_value)
                        .transpose()
                        .map_err(|error| TransportError::Quic(error.to_string()))?;
                    self.responses.push_back(ScheduledReply::Immediate(
                        GatewayServerFrame::PrincipalManifest {
                            response: ramflux_protocol::PrincipalLookupResponse {
                                manifest,
                                reason_code: None,
                            },
                        },
                    ));
                }
                GatewayClientFrame::Resume { .. } => {
                    self.responses.push_back(ScheduledReply::Immediate(
                        GatewayServerFrame::Resume { entries: Vec::new() },
                    ));
                }
                GatewayClientFrame::Cursor { .. } => {
                    self.responses.push_back(ScheduledReply::Immediate(
                        GatewayServerFrame::Cursor { cursor: None },
                    ));
                }
                GatewayClientFrame::Ack { ack } => {
                    let cursor = crate::GatewayCursor {
                        target_delivery_id: "bob".into(),
                        inbox_seq: 0,
                        last_envelope_id: Some(ack.envelope_id.clone()),
                        acked_envelope_ids: vec![ack.envelope_id],
                        nacked_envelope_ids: std::collections::BTreeMap::new(),
                    };
                    self.responses.push_back(ScheduledReply::Immediate(GatewayServerFrame::Ack {
                        cursor: cursor.clone(),
                    }));
                    self.responses.push_back(ScheduledReply::Immediate(
                        GatewayServerFrame::Cursor { cursor: Some(cursor) },
                    ));
                }
                GatewayClientFrame::DmOrder { .. } => {
                    self.responses.push_back(ScheduledReply::Immediate(GatewayServerFrame::Nack {
                        reason: crate::mls::order::UNSUPPORTED_NACK.into(),
                    }));
                }
                GatewayClientFrame::PrekeyFetch { device_id } => {
                    let (slow, reply) = self.prekey_response(&device_id)?;
                    if slow {
                        self.responses
                            .push_back(ScheduledReply::Held(Arc::clone(&self.release_slow), reply));
                    } else {
                        self.responses.push_back(ScheduledReply::Immediate(reply));
                    }
                }
                GatewayClientFrame::Submit { submit } => {
                    self.handle_submit(submit.envelope);
                }
                other => {
                    return Err(TransportError::Quic(format!(
                        "unexpected frame in DelayedOfflineSiblingGateway: {other:?}"
                    )));
                }
            }
            Ok(())
        })
    }

    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}

impl GatewaySessionFrameSource for DelayedOfflineSiblingGateway {
    fn recv_idle_frame(&mut self) -> ramflux_transport::GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(std::future::pending())
    }

    fn recv_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
        let next = self.responses.pop_front();
        Box::pin(async move {
            match next {
                Some(ScheduledReply::Immediate(frame)) => {
                    serde_json::to_vec(&frame).map_err(|e| TransportError::Quic(e.to_string()))
                }
                Some(ScheduledReply::Held(release, frame)) => {
                    release.notified().await;
                    serde_json::to_vec(&frame).map_err(|e| TransportError::Quic(e.to_string()))
                }
                None => Err(TransportError::Quic("empty response".into())),
            }
        })
    }
}

#[tokio::test]
async fn eight_device_stalling_siblings_flush_ack_before_done_without_calltimeout_and_replay_out_of_order()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        eight_device_ack_and_seal_closeout_body(),
    ))
    .await
    .map_err(|_| invalid("test: eight-device ack and seal closeout exceeded wall-clock watchdog"))?
}

#[allow(clippy::too_many_lines)]
async fn eight_device_ack_and_seal_closeout_body() -> Result<(), SdkError> {
    // 1. Build cryptographically signed 8-device Born-PQ human account `alice`
    // (`00_offline_prefix_1..=7` + active online Desktop `zz_online_desktop_8`) and agent `bob`.
    let mut alice_primary = native_with_device("alice", "00_offline_prefix_1", "alice").await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 226)).await?;
    let bob_manifest = bob.manifest()?;
    let mut offline_siblings = Vec::new();
    offline_siblings.push(
        enroll_routed_sibling(&mut alice_primary, "alice_off_2", "00_offline_prefix_2").await?,
    );
    let alice_epoch2_manifest = offline_siblings[0].manifest()?;

    // Establish initial epoch-2 DM group while `alice_primary` and `offline_siblings[0]`
    // (`00_offline_prefix_2`) are genuinely at custody epoch 2 (before `zz_online_desktop_8`
    // exists), then enroll devices 3..=8 and add them monotonically via `add_dm_cohort`!
    for client in [&alice_primary.client, &offline_siblings[0].client] {
        client.persist_observed_identity_directory_now(&alice_epoch2_manifest)?;
        client.persist_observed_identity_directory_now(&bob_manifest)?;
    }
    bob.client.persist_observed_identity_directory_now(&alice_epoch2_manifest)?;
    bob.client.persist_observed_identity_directory_now(&bob_manifest)?;
    crate::client::native_test_support::mls::ensure_dm_cohort(
        &bob.client,
        &[&alice_primary.client, &offline_siblings[0].client],
    )?;

    for idx in 3..=7 {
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
    let alice_manifest = alice_online.manifest()?;
    assert_eq!(alice_manifest.devices.len(), 8, "alice must have 8 signed devices");

    let directory = Directory::new(&alice_online, &bob).await?;
    let human_root = alice_manifest.principal_commitment.clone();
    let agent_root = bob_manifest.principal_commitment.clone();
    let dm = ramflux_protocol::message::dm_scope::derive(&human_root, &agent_root)
        .map_err(|error| invalid(&error.to_string()))?;

    for (idx, client) in std::iter::once(&alice_primary.client)
        .chain(offline_siblings.iter().map(|s| &s.client))
        .chain(std::iter::once(&alice_online.client))
        .enumerate()
    {
        if idx != 1 {
            client.persist_observed_identity_directory_now(&alice_manifest)?;
        }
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
        let mut late_joiners = Vec::with_capacity(6);
        for sib in &offline_siblings[1..] {
            late_joiners.push(&sib.client);
        }
        late_joiners.push(&alice_online.client);
        crate::client::native_test_support::mls::add_dm_cohort(
            &alice_primary.client,
            &[&bob.client],
            &late_joiners,
        )?;
    }

    let mut state = super::state(&mut alice_online, &mut bob, &directory)?;
    let alice_online_target = state.accounts["alice"].gateway_config.target_delivery_id.clone();
    let bob_target = state.accounts["bob"].gateway_config.target_delivery_id.clone();

    directory.reinstall_session(&mut state, "alice")?;
    super::message(&mut state, "run-8dev-ack-sync-prompt").await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == bob_target {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }

    // 2. Drive task to v3 (NeedsMe) + MCP bridge approval card on both `bob` and `alice`.
    let decision_id = "dec-8dev-ack-sync-1";
    let task_hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.v1",
        &ramflux_protocol::canonical_json_bytes(&(&dm, decision_id))?,
    );
    let task_id = format!("prx-{task_hash}");
    let args_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let (outbound, _outbound_rx) = tokio::sync::mpsc::channel(16);
    let mut conn = crate::bus::state::LocalBusConnectionState::new(1, outbound);
    let _ = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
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
                    "decision_id": decision_id,
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-8dev-1",
                        "turn_id": "turn-8dev-1",
                        "approval_id": decision_id,
                        "pending_tool": "shell.exec",
                        "arguments_summary": {"cmd": "ls -la"},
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
        .ok_or_else(|| invalid("approval_id"))?
        .to_owned();
    let grant_id = started["approval"]["details"]["requested_grant_id"]
        .as_str()
        .map_or_else(|| format!("grant_{native_approval_id}"), str::to_owned);

    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prop-8dev-v1",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    let published = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "bob",
            "agent.approval.publish",
            json!({
                "approval_id": decision_id,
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
        .persist_actor_state(&format!("agent-approval/{decision_id}"), &published)?;

    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == alice_online_target {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }

    directory.reinstall_session(&mut state, "alice")?;
    let accept_proof = mint_presence_proof(&mut state, "alice", &task_id)?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.accept",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "version": 2,
                "presence_proof": accept_proof
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == bob_target {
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
                "message_id": "needs-me-8dev-v3",
                "version": 3,
                "state": "needs_me",
                "steps": [{
                    "id": "approval",
                    "title": "shell.exec",
                    "state": "needs_me",
                    "needs_me": {
                        "kind": "approval",
                        "grant_id": grant_id
                    }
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
    directory.reinstall_session(&mut state, "alice")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == alice_online_target {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }

    // 3. Alice approves on `zz_online_desktop_8` -> sends `Control::Intent(TaskResolve)` to Bob.
    directory.reinstall_session(&mut state, "alice")?;
    let decide_proof = mint_presence_proof(&mut state, "alice", decision_id)?;
    crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({
                "approval_id": decision_id,
                "approved": true,
                "presence_proof": decide_proof
            }),
        ),
        &mut state,
    )
    .await?;
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?,
    )
    .await?;
    directory.reinstall_session(&mut state, "bob")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == bob_target {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;

    // Verify exact pre-race state:
    // - Bob is at version 4 (`running`) with `v4` `Control::Ack` queued in async `task/ack/`.
    // - Alice (`zz_online_desktop_8`) is STILL at version 3 (`needs_me`), waiting in
    //   `task/local_pending/` for Bob's `Control::Ack`.
    assert_eq!(super::account(&state, "bob")?.task_get(Some(&dm), &task_id)?["version"], json!(4));
    assert_eq!(
        super::account(&state, "bob")?.account_db()?.task_state_usage("task/ack/")?.0,
        1,
        "precondition: v4 Control::Ack must still sit in Bob's async task/ack/ queue"
    );
    {
        let bob_client = super::account(&state, "bob")?;
        let ack_rows =
            bob_client.account_db()?.task_record_page::<crate::client::task::control::AckJob>(
                "task/ack/",
                "task/ack/",
                8,
            )?;
        assert_eq!(ack_rows.len(), 1);
        let queued_ack = &ack_rows[0].1.ack;
        assert!(
            queued_ack.manifests.is_empty(),
            "8-device Born-PQ NeedsMe::Approval Control::Ack must omit redundant >448 KiB manifest bundle"
        );
        let queued_bytes =
            crate::client::task::control::Control::Ack(Box::new(queued_ack.clone())).bytes()?;
        assert!(
            queued_bytes.len() <= crate::client::task::MAX_DELIVERY_BYTES,
            "queued 8-device Born-PQ Control::Ack ({}) must fit <= {}",
            queued_bytes.len(),
            crate::client::task::MAX_DELIVERY_BYTES
        );

        // Counterexample & legacy pre-upgrade self-healing check:
        // Re-attaching the 8-device Born-PQ manifest exceeds 448 KiB (`MAX_DELIVERY_BYTES`),
        // `fit_task_ack_delivery_budget` compacts + re-signs it back under budget, mismatched
        // signer fails closed atomically without mutating `manifests`, and tampering 1 signature
        // byte fails closed (`VerifyFailed`).
        let mut wrong_signer = queued_ack.clone();
        wrong_signer.signer_device = "foreign-device".into();
        wrong_signer.manifests = vec![alice_manifest.clone()];
        assert!(matches!(
            bob_client.fit_task_ack_delivery_budget(&mut wrong_signer),
            Err(SdkError::TaskDeliveryTooLarge { .. })
        ));
        assert_eq!(
            wrong_signer.manifests.len(),
            1,
            "failed fit_task_ack_delivery_budget must leave Ack untouched"
        );
        let mut huge_post_compact = queued_ack.clone();
        huge_post_compact.manifests = vec![alice_manifest.clone()];
        huge_post_compact.certificate.signature =
            "A".repeat(crate::client::task::MAX_DELIVERY_BYTES + 1024);
        assert!(matches!(
            bob_client.fit_task_ack_delivery_budget(&mut huge_post_compact),
            Err(SdkError::TaskDeliveryTooLarge { .. })
        ));
        assert_eq!(
            huge_post_compact.manifests.len(),
            1,
            "oversized post-compaction Ack must fail closed without mutating original Ack"
        );

        let mut bloated = queued_ack.clone();
        bloated.manifests = vec![alice_manifest.clone()];
        let bloated_len =
            crate::client::task::control::Control::Ack(Box::new(bloated.clone())).bytes()?.len();
        assert!(
            bloated_len > crate::client::task::MAX_DELIVERY_BYTES,
            "uncompacted 8-device Born-PQ NeedsMe::Approval Ack must reproduce >448 KiB overflow (got {bloated_len})"
        );
        assert!(bob_client.fit_task_ack_delivery_budget(&mut bloated)?);
        let healed_control =
            crate::client::task::control::Control::Ack(Box::new(bloated.clone())).to_generated()?;
        bob_client.decode_generated_task_control(
            &healed_control.encode_to_vec(),
            &dm,
            &bloated.signer_principal,
            &bloated.signer_device,
        )?;
        let mut tampered = bloated;
        let replacement = if tampered.signature.starts_with("AAAA") { "BBBB" } else { "AAAA" };
        tampered.signature.replace_range(0..4, replacement);
        let tampered_wire =
            crate::client::task::control::Control::Ack(Box::new(tampered)).to_generated()?;
        assert!(
            bob_client
                .decode_generated_task_control(
                    &tampered_wire.encode_to_vec(),
                    &dm,
                    &queued_ack.signer_principal,
                    &queued_ack.signer_device,
                )
                .is_err(),
            "negative control: tampered re-signed Control::Ack signature must fail closed"
        );

        // Lagging Born-PQ sibling missing-authority deferral + revocation negative control:
        // `offline_siblings[0]` (`00_offline_prefix_2`) is still at custody epoch 2 (before
        // `zz_online_desktop_8` was enrolled). Receiving `Control::Ack` (`manifests: []`) MUST
        // defer transiently with `FreshHeadRequired` (`deterministic == None`), and fail closed
        // deterministically if `zz_online_desktop_8` is locally fenced/revoked!
        let synthetic_bob_entry = GatewayInboxEntry {
            forwarded: false,
            inbox_seq: 77,
            target_delivery_id: "00_offline_prefix_2".into(),
            envelope: ramflux_protocol::Envelope {
                schema: "ramflux.envelope.v2".into(),
                version: 2,
                domain: "ramflux.envelope.v2".into(),
                ext: ramflux_protocol::Ext::default(),
                signed: crate::prelude::sdk_device_signed_fields(&queued_ack.signer_device, ""),
                envelope_id: "ack-lagging-check".into(),
                source_principal_id: queued_ack.signer_principal.clone(),
                source_device_id: queued_ack.signer_device.clone(),
                target_delivery_id: "00_offline_prefix_2".into(),
                routing_set_id: None,
                delivery_class: ramflux_protocol::DeliveryClass::Message,
                priority: ramflux_protocol::Priority::Normal,
                ttl: 600,
                created_at: crate::time::now_unix_timestamp(),
                encrypted_payload: String::new(),
                payload_hash: String::new(),
                delivery_mode: Some("durable".into()),
                collapse_tag: Some("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI".into()),
                report_commitment: Some("MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM".into()),
            },
        };
        let lagging_err = offline_siblings[0]
            .client
            .receive_task_control(&synthetic_bob_entry, &dm, &queued_bytes)
            .err()
            .ok_or_else(|| invalid("lagging sibling without epoch-8 manifest must defer"))?;
        assert!(
            matches!(&lagging_err, SdkError::FreshHeadRequired { root } if root == &human_root),
            "lagging Born-PQ sibling must emit FreshHeadRequired for own root, got {lagging_err:?}"
        );
        assert!(
            crate::client::inbox_failure::deterministic(&lagging_err).is_none(),
            "lagging sibling missing authority must NEVER be classified as deterministic dead-letter"
        );
        assert_eq!(crate::bus::sync_driver::inbound_failure_kind(&lagging_err), "InboundPending");

        offline_siblings[0].client.persist_observed_identity_directory_now(&alice_manifest)?;
        let fenced_ref = offline_siblings[1]
            .client
            .device_identity_for_root(&human_root, "zz_online_desktop_8")?;
        let fence_key = RamfluxClient::device_revocation_key(&fenced_ref);
        offline_siblings[1].client.account_db()?.persist_actor_state(&fence_key, &true)?;
        let fenced_err = offline_siblings[1]
            .client
            .receive_task_control(&synthetic_bob_entry, &dm, &queued_bytes)
            .err()
            .ok_or_else(|| invalid("fenced device must be rejected"))?;
        assert!(
            matches!(&fenced_err, SdkError::InboundRejected(reason) if reason.contains("fenced")),
            "expected local revocation fence rejection, got {fenced_err:?}"
        );
        assert_eq!(
            crate::client::inbox_failure::deterministic(&fenced_err),
            Some("routing_rejected"),
            "negative control: locally fenced/revoked signer device must fail closed deterministically"
        );
        offline_siblings[1].client.account_db()?.persist_actor_state(&fence_key, &false)?;
    }
    assert_eq!(
        super::account(&state, "alice")?.task_get(Some(&dm), &task_id)?["version"],
        json!(3),
        "precondition: Alice stays at v3 needs_me until Control::Ack arrives"
    );
    assert_eq!(
        super::account(&state, "alice")?.account_db()?.task_state_usage("task/local_pending/")?.0,
        1,
        "precondition: Alice holds local_pending resolution awaiting Control::Ack"
    );

    // 4. Arm realistic 8-device offline-sibling seal/submit stall on Bob:
    //    - Add a pending outbound `contact_request` row on Bob where ONLY `zz_online_desktop_8`
    //      is already marked delivered, so `seal()` -> `ensure_contact_request_before_direct`
    //      performs a live session `PrekeyFetch` / `Submit` on `00_offline_prefix_1..=7`!
    //    - Offline sibling exchanges are held until `release_slow` fires after the per-target
    //      seal slice expires, proving per-target timeout isolation and 0 `CallTimeout` disconnects!
    let slow_devices: BTreeSet<String> =
        (1..=7).map(|i| format!("00_offline_prefix_{i}")).collect();
    let slow_targets: BTreeSet<String> = alice_manifest
        .devices
        .iter()
        .filter(|d| slow_devices.contains(&d.device_id))
        .map(|d| d.target_delivery_id.clone())
        .collect();

    let captured_online = Arc::new(Mutex::new(Vec::new()));
    let release_slow = Arc::new(tokio::sync::Notify::new());
    let (mut session_events, _drain_bridge) = {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        bob_account.install_test_session(GatewaySessionEngine::with_test_transport(
            bob_account.gateway_config.clone(),
            Box::new(DelayedOfflineSiblingGateway {
                captured_online: Arc::clone(&captured_online),
                stalled_submits: Arc::default(),
                records: vec![alice_manifest.clone(), bob_manifest.clone()],
                online_target: alice_online_target.clone(),
                slow_devices,
                slow_targets,
                hold_slow_submits: false,
                release_slow: Arc::clone(&release_slow),
                next_seq: 100,
                responses: VecDeque::new(),
            }),
        ));
        bob_account.ensure_gateway_live().await?;
        let handle =
            bob_account.connection.as_ref().ok_or_else(|| invalid("bob connection handle"))?;
        let draining = handle.test_best_effort_draining();
        let relay = Arc::clone(&release_slow);
        let bridge = AbortOnDrop(tokio::spawn(async move {
            loop {
                draining.notified().await;
                relay.notify_one();
            }
        }));
        (handle.events(), bridge)
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    {
        let bob_client = &state.accounts["bob"].client;
        let now = crate::time::now_unix_timestamp();
        let req_id = "req-bob-to-alice-siblings";
        bob_client.account_db()?.persist_contact_request(
            &ramflux_storage::ContactRequestRecord {
                contact_identity_commitment: human_root.clone(),
                direction: "outbound".into(),
                request_id: req_id.into(),
                principal_id: "alice".into(),
                link_id: "link:alice-bob".into(),
                state: "pending".into(),
                request_json: serde_json::to_vec(&json!({
                    "note": "",
                    "issued_at": now,
                    "nonce": "nonce-8dev-1"
                }))
                .map_err(|e| invalid(&e.to_string()))?,
                expires_at: now + 3600,
                updated_at: now,
            },
        )?;
        let online_ref = bob_client.device_identity_for_root(&human_root, "zz_online_desktop_8")?;
        let record = bob_client.trusted_device(HeadUse::NewAuthorization, &online_ref)?;
        let material = ramflux_protocol::hash_base64url(
            "ramflux.contact_request.recipient_material.v1",
            &ramflux_protocol::canonical_json_bytes(&(
                &record["device_epoch"],
                &record["signing_public_key"],
                &record["x25519_identity_public"],
            ))?,
        );
        bob_client.account_db()?.mark_contact_request_delivered(
            req_id,
            &online_ref,
            &material,
            now,
        )?;
    }
    let initial_generation = state.accounts["bob"]
        .connection
        .as_ref()
        .ok_or_else(|| invalid("bob connection"))?
        .generation();

    // 5. Execute intermediate `task.update(Running, v5)` followed immediately (< 1s) by terminal
    //    `task.update(Done, v6)` under a tight `COMMAND_CONTEXT` BEFORE `task_courier` drains `task/ack/`!
    //    - `v5` synchronously flushes `Control::Ack(v4)` to `zz_online_desktop_8` while keeping
    //      `task/ack/` queued (`DeliveredTargets = {zz_online_desktop_8}`) for the 7 offline siblings!
    //    - `v6` runs while `task/ack/` STILL holds the 7 offline siblings (whose prekeys are
    //      cached while `Submit` Nacks `"target_offline"`), proving `flush_pending_task_acks`
    //      never fails closed or blocks once the active requester peer already received `Ack(v4)`!
    purge_prior_event_forwards(state.accounts["bob"].client.account_db()?)?;
    let send_started = tokio::time::Instant::now();
    let near_expired_command_deadline = send_started + Duration::from_millis(2_200);
    crate::bus::command_admission::COMMAND_CONTEXT
        .scope(near_expired_command_deadline, async {
            crate::bus::dispatch::task::dispatch_task(
                &super::request(
                    "bob",
                    "task.update",
                    json!({
                        "conversation_id": dm,
                        "task_id": task_id,
                        "message_id": "progress-8dev-v5",
                        "version": 5,
                        "state": "running",
                        "steps": [{"id": "approval", "title": "shell.exec", "state": "running"}]
                    }),
                ),
                &mut state,
            )
            .await
        })
        .await?;
    let send_elapsed = send_started.elapsed();
    assert!(
        send_elapsed < Duration::from_secs(5),
        "interactive Ack(v4) + Update(v5) across 7 stalling siblings must stay bounded (< 5s Actor SLA), got {send_elapsed:?}"
    );
    assert_eq!(
        super::account(&state, "bob")?.account_db()?.task_state_usage("task/ack_sent/")?.0,
        0,
        "incomplete partial-delivery AckJob must not prematurely stamp task/ack_sent/ before all siblings finish"
    );

    let _ = state.accounts["bob"].client.account_db()?.decide_contact_request(
        &human_root,
        "outbound",
        "req-bob-to-alice-siblings",
        "accepted",
        crate::time::now_unix_timestamp(),
    );

    let v6_deadline = tokio::time::Instant::now() + Duration::from_millis(2_200);
    crate::bus::command_admission::COMMAND_CONTEXT
        .scope(v6_deadline, async {
            crate::bus::dispatch::task::dispatch_task(
                &super::request(
                    "bob",
                    "task.update",
                    json!({
                        "conversation_id": dm,
                        "task_id": task_id,
                        "message_id": "done-8dev-v6",
                        "version": 6,
                        "state": "done",
                        "result_summary": "completed cleanly",
                        "steps": [{"id": "approval", "title": "shell.exec", "state": "done"}]
                    }),
                ),
                &mut state,
            )
            .await
        })
        .await?;

    let bob_conn =
        state.accounts["bob"].connection.as_ref().ok_or_else(|| invalid("bob connection"))?;
    assert_eq!(
        bob_conn.snapshot().state,
        NetworkingState::Live,
        "shared SessionClient must stay Live instead of disconnecting on offline sibling seal timeout"
    );
    assert_eq!(
        bob_conn.generation(),
        initial_generation,
        "shared SessionClient generation must not churn"
    );
    let mut call_timeouts = 0usize;
    while let Ok(ev) = session_events.try_recv() {
        if matches!(
            ev,
            ConnectionEvent::Disconnected {
                reason: DisconnectReason::CallTimeout | DisconnectReason::CallerCancelled,
                ..
            }
        ) {
            call_timeouts += 1;
        }
    }
    assert_eq!(
        call_timeouts, 0,
        "offline sibling seal timeout must produce 0 CallTimeout / CallerCancelled disconnects"
    );

    // 6. Verify strict wire order to `zz_online_desktop_8`:
    //    `entries[0]` == `Control::Ack` (v4), `entries[1]` == `Carrier` (v5 Running), `entries[2]` == `Carrier` (v6 Done)!
    let entries = captured_online.lock().map_err(|_| invalid("captured_online mutex"))?.clone();
    assert_eq!(
        entries.len(),
        3,
        "active requester device must receive Control::Ack(v4), TaskUpdate(v5), and TaskUpdate(v6) in strict wire order"
    );
    assert_eq!(
        super::account(&state, "bob")?.account_db()?.task_state_usage("task/ack/")?.0,
        1,
        "task/ack/ must stay queued for background courier backfill of the 7 offline siblings"
    );
    assert_eq!(
        super::account(&state, "bob")?.account_db()?.task_state_usage("task/forward/event/")?.0,
        2,
        "task/forward/event/ must queue partial-delivery backfill for both v5 and v6"
    );
    assert_eq!(
        queued_event_forward_versions(super::account(&state, "bob")?.account_db()?)?,
        BTreeSet::from([5, 6]),
        "queued EventForwardJob rows must match partial-delivery revisions v5 and v6"
    );

    // 7. Adversarial Out-of-Order Multi-Step Proof + Negative Control on Alice (`zz_online_desktop_8`):
    //    Deliver `entries[2]` (`v6` Done) FIRST, then `entries[1]` (`v5` Running), BEFORE `entries[0]` (`v4` Control::Ack)!
    super::deliver(&mut state, "alice", &entries[2]).await?;
    super::deliver(&mut state, "alice", &entries[1]).await?;
    let before_ack = super::account(&state, "alice")?.task_get(Some(&dm), &task_id)?;
    assert_eq!(
        before_ack["version"],
        json!(3),
        "negative control: out-of-order v6 and v5 Updates must never apply before v4 Control::Ack"
    );
    assert_eq!(
        before_ack["state"],
        json!("needs_me"),
        "negative control: task must remain in needs_me until v4 Control::Ack is verified"
    );
    assert_eq!(
        super::account(&state, "alice")?.account_db()?.task_state_usage("task/rejected/")?.0,
        0,
        "out-of-order v5/v6 Updates must never be written to permanent task/rejected/"
    );
    assert_eq!(
        super::account(&state, "alice")?.account_db()?.task_state_usage("task/pending/")?.0,
        2,
        "both out-of-order v5 and v6 Updates must be durably held in task/pending/"
    );

    super::deliver(&mut state, "alice", &entries[0]).await?;
    let after_ack = super::account(&state, "alice")?.task_get(Some(&dm), &task_id)?;
    assert_eq!(
        after_ack["version"],
        json!(6),
        "Control::Ack(v4) arrival must immediately replay held v5 then v6 Updates to version 6"
    );
    assert_eq!(
        after_ack["state"],
        json!("done"),
        "requester must converge 100% to terminal state 'done'"
    );
    assert_eq!(
        after_ack["result_summary"],
        json!("completed cleanly"),
        "replayed v6 Update payload must be intact"
    );
    assert_eq!(
        super::account(&state, "alice")?.account_db()?.task_state_usage("task/pending/")?.0,
        0,
        "held task/pending/ rows must be drained immediately on replay"
    );
    assert_eq!(
        super::account(&state, "alice")?.account_db()?.task_state_usage("task/local_pending/")?.0,
        0,
        "local_pending resolution must be cleared upon Control::Ack"
    );

    // 8. Negative Control (Zero-Peer Delivery Must Fail Closed):
    let all_targets: BTreeSet<String> =
        alice_manifest.devices.iter().map(|d| d.target_delivery_id.clone()).collect();
    {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        if let Some(old_conn) = bob_account.connection.take() {
            old_conn.stop().await;
        }
        bob_account.install_test_session(GatewaySessionEngine::with_test_transport(
            bob_account.gateway_config.clone(),
            Box::new(DelayedOfflineSiblingGateway {
                captured_online: Arc::new(Mutex::new(Vec::new())),
                stalled_submits: Arc::default(),
                records: vec![alice_manifest.clone(), bob_manifest.clone()],
                online_target: String::new(),
                slow_devices: BTreeSet::new(),
                slow_targets: all_targets,
                hold_slow_submits: false,
                release_slow: Arc::new(tokio::sync::Notify::new()),
                next_seq: 900,
                responses: VecDeque::new(),
            }),
        ));
        bob_account.ensure_gateway_live().await?;
    }
    let zero_peer_outcome = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": "zero-peer-fail-closed-check",
                "message_id": "zero-peer-prop-v1",
                "assignee": "bob",
                "title": "must-fail",
                "steps": [{"id": "s1", "title": "must-fail", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await;
    assert!(
        zero_peer_outcome.is_err(),
        "negative control: zero delivered peer targets across all 8 devices must fail closed"
    );

    state.accounts["bob"].connection.as_ref().ok_or_else(|| invalid("bob conn"))?.stop().await;
    Ok(())
}

#[tokio::test]
async fn eight_device_job_row_approval_isolates_offline_sibling_timeouts_without_calltimeout_disconnect()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        eight_device_approval_courier_closeout_body(),
    ))
    .await
    .map_err(|_| invalid("test: eight-device approval courier closeout exceeded watchdog"))?
}

#[allow(clippy::too_many_lines)]
async fn eight_device_approval_courier_closeout_body() -> Result<(), SdkError> {
    use crate::bus::connection_manager::{AccountWork, ConnectionEvent};

    let mut alice_primary = native_with_device("alice", "00_offline_prefix_1", "alice").await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 227)).await?;
    let bob_manifest = bob.manifest()?;
    let mut offline_siblings = Vec::new();
    offline_siblings.push(
        enroll_routed_sibling(&mut alice_primary, "alice_off_2", "00_offline_prefix_2").await?,
    );
    let alice_epoch2_manifest = offline_siblings[0].manifest()?;
    for client in [&alice_primary.client, &offline_siblings[0].client] {
        client.persist_observed_identity_directory_now(&alice_epoch2_manifest)?;
        client.persist_observed_identity_directory_now(&bob_manifest)?;
    }
    bob.client.persist_observed_identity_directory_now(&alice_epoch2_manifest)?;
    bob.client.persist_observed_identity_directory_now(&bob_manifest)?;
    crate::client::native_test_support::mls::ensure_dm_cohort(
        &bob.client,
        &[&alice_primary.client, &offline_siblings[0].client],
    )?;
    for idx in 3..=7 {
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
    let alice_manifest = alice_online.manifest()?;
    assert_eq!(alice_manifest.devices.len(), 8, "alice must have 8 signed devices");

    let directory = Directory::new(&alice_online, &bob).await?;
    let human_root = alice_manifest.principal_commitment.clone();
    let agent_root = bob_manifest.principal_commitment.clone();
    let dm = ramflux_protocol::message::dm_scope::derive(&human_root, &agent_root)
        .map_err(|error| invalid(&error.to_string()))?;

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
        let mut late_joiners = Vec::with_capacity(6);
        for sib in &offline_siblings[1..] {
            late_joiners.push(&sib.client);
        }
        late_joiners.push(&alice_online.client);
        crate::client::native_test_support::mls::add_dm_cohort(
            &alice_primary.client,
            &[&bob.client],
            &late_joiners,
        )?;
    }

    let mut state = super::state(&mut alice_online, &mut bob, &directory)?;
    let alice_online_target = state.accounts["alice"].gateway_config.target_delivery_id.clone();
    let bob_target = state.accounts["bob"].gateway_config.target_delivery_id.clone();

    directory.reinstall_session(&mut state, "alice")?;
    super::message(&mut state, "run-8dev-approval-courier-prompt").await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == bob_target {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }

    let decision_id = "dec-8dev-approval-courier-1";
    let task_hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.v1",
        &ramflux_protocol::canonical_json_bytes(&(&dm, decision_id))?,
    );
    let task_id = format!("prx-{task_hash}");
    let args_hash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let (outbound, _outbound_rx) = tokio::sync::mpsc::channel(16);
    let mut conn = crate::bus::state::LocalBusConnectionState::new(1, outbound);
    let _ = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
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
                    "decision_id": decision_id,
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-8dev-appr-1",
                        "turn_id": "turn-8dev-appr-1",
                        "approval_id": decision_id,
                        "pending_tool": "shell.exec",
                        "arguments_summary": {"cmd": "pwd"},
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
        .ok_or_else(|| invalid("approval_id"))?
        .to_owned();
    let grant_id = started["approval"]["details"]["requested_grant_id"]
        .as_str()
        .map_or_else(|| format!("grant_{native_approval_id}"), str::to_owned);

    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prop-appr-8dev-v1",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == alice_online_target {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "alice")?;
    let accept_proof = mint_presence_proof(&mut state, "alice", &task_id)?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.accept",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "version": 2,
                "presence_proof": accept_proof
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == bob_target {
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
                "message_id": "needs-me-appr-8dev-v3",
                "version": 3,
                "state": "needs_me",
                "steps": [{
                    "id": "approval",
                    "title": "shell.exec",
                    "state": "needs_me",
                    "needs_me": {
                        "kind": "approval",
                        "grant_id": grant_id
                    }
                }]
            }),
        ),
        &mut state,
    )
    .await?;
    directory.reinstall_session(&mut state, "alice")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == alice_online_target {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    assert_eq!(
        super::account(&state, "alice")?.task_get(Some(&dm), &task_id)?["version"],
        json!(3),
        "Alice must observe v3 needs_me before JobRow::Approval arrives"
    );
    {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        purge_prior_event_forwards(bob_account.client.account_db()?)?;
        crate::bus::dispatch::task_approval::prepare_queue(bob_account);
    }

    let approval_keys =
        state.accounts["bob"].client.account_db()?.actor_state_key_page("task/approval_out/", 8)?;
    assert_eq!(approval_keys.len(), 1, "one JobRow::Approval must be queued in task/approval_out/");
    let approval_key = approval_keys[0].clone();

    // 1. Active-peer priority proof: `zz_online_desktop_8` (which sent `task.accept` v2) must be
    //    ranked at `drafts[0]` ahead of all 7 `00_offline_prefix_1..=7` siblings!
    let now_unix = crate::time::now_unix_timestamp();
    {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        let drafts = crate::bus::task_courier_apply::background::test_prepare_item_drafts(
            bob_account,
            &approval_key,
            now_unix,
            vec![alice_manifest.clone(), bob_manifest.clone()],
        )?
        .ok_or_else(|| invalid("expected JobRow::Approval drafts"))?;
        assert!(drafts.len() >= 8, "expected >= 8 approval fanout drafts, got {}", drafts.len());
        assert_eq!(
            drafts[0].target.device, "zz_online_desktop_8",
            "active online peer device must be prioritized at drafts[0] for JobRow::Approval"
        );
    }

    // 2. Pass 1: 7 offline siblings stall on `Submit` past `timeouts.task_approval` (`250ms`
    //    per-target budget, 7 * 250ms = 1.75s >> 250ms!). Verify `submit_sealed_targets` +
    //    `seal_reachable_drafts` delivers to `zz_online_desktop_8`, persists partial delivery,
    //    and triggers ZERO `CallTimeout` or `CallerCancelled` disconnects on `SessionClient`!
    let slow_devices: BTreeSet<String> =
        (1..=7).map(|i| format!("00_offline_prefix_{i}")).collect();
    let slow_targets: BTreeSet<String> = alice_manifest
        .devices
        .iter()
        .filter(|d| slow_devices.contains(&d.device_id))
        .map(|d| d.target_delivery_id.clone())
        .collect();
    let captured_online = Arc::new(Mutex::new(Vec::new()));
    let stalled_submits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let release_slow = Arc::new(tokio::sync::Notify::new());
    let (handle, mut session_events, _drain_bridge, initial_gen) = {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        if let Some(old) = bob_account.connection.take() {
            old.stop().await;
        }
        bob_account.timeouts.task_approval = Duration::from_millis(250);
        bob_account.install_test_session(GatewaySessionEngine::with_test_transport(
            bob_account.gateway_config.clone(),
            Box::new(DelayedOfflineSiblingGateway {
                captured_online: Arc::clone(&captured_online),
                stalled_submits: Arc::clone(&stalled_submits),
                records: vec![alice_manifest.clone(), bob_manifest.clone()],
                online_target: alice_online_target.clone(),
                slow_devices: BTreeSet::new(),
                slow_targets,
                hold_slow_submits: true,
                release_slow: Arc::clone(&release_slow),
                next_seq: 500,
                responses: VecDeque::new(),
            }),
        ));
        bob_account.ensure_gateway_live().await?;
        let handle = bob_account
            .connection
            .as_ref()
            .ok_or_else(|| invalid("bob connection handle"))?
            .clone();
        let gen0 = handle.generation();
        let draining = handle.test_best_effort_draining();
        let relay = Arc::clone(&release_slow);
        let bridge = AbortOnDrop(tokio::spawn(async move {
            loop {
                draining.notified().await;
                relay.notify_one();
            }
        }));
        (handle.clone(), handle.events(), bridge, gen0)
    };
    while session_events.try_recv().is_ok() {}

    {
        let item =
            crate::bus::task_courier_queue::item(&state.accounts["bob"], &approval_key, now_unix)?
                .ok_or_else(|| invalid("queued JobRow::Approval item"))?;
        let (work_tx, mut work_rx) = tokio::sync::mpsc::channel(16);
        let context = handle.test_context_with_work(work_tx.clone());
        let writer = crate::bus::couriers::writer::Writer::new(work_tx, context.generation);
        let manifests = vec![alice_manifest.clone(), bob_manifest.clone()];
        let pass_fut = async {
            let res = crate::bus::task_courier_apply::background::test_run_single_pass(
                &context,
                &writer,
                item,
                crate::bus::task_courier::Preparation::Ready {
                    manifests,
                    fetched_after: std::time::Instant::now(),
                },
            )
            .await;
            drop(writer);
            drop(context);
            res
        };
        let writer_fut = async {
            let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
            while let Some(work) = work_rx.recv().await {
                match work {
                    AccountWork::Courier(step) => step.apply(bob_account),
                    AccountWork::EnsureDm { class, reply, .. } => {
                        assert!(
                            class == crate::bus::connection_manager::CallClass::Priority,
                            "JobRow::Approval material fetch must run in CallClass::Priority"
                        );
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
            Ok::<_, SdkError>(())
        };
        let (pass_res, writer_res) = tokio::join!(pass_fut, writer_fut);
        writer_res?;
        assert!(
            !pass_res?,
            "partial 1/8 approval delivery must charge retry for 7 stalling offline siblings"
        );
    }

    while let Ok(ev) = session_events.try_recv() {
        assert!(
            !matches!(ev, ConnectionEvent::Disconnected { .. }),
            "offline sibling JobRow::Approval timeouts must NEVER trigger SessionClient CallTimeout disconnect, saw {ev:?}"
        );
    }
    assert_eq!(
        handle.generation(),
        initial_gen,
        "shared SessionClient generation must remain unbroken across 7 stalling offline siblings"
    );

    assert_eq!(
        stalled_submits.load(std::sync::atomic::Ordering::SeqCst),
        7,
        "all 7 offline siblings must actually stall and be isolated per-target on Pass 1"
    );
    assert!(
        super::account(&state, "alice")?.task_remote_approvals()?.is_empty(),
        "negative control: Alice must have 0 remote approvals before Pass 1 envelope is delivered"
    );
    let pass1_online =
        captured_online.lock().map_err(|_| invalid("captured_online poisoned"))?.clone();
    assert_eq!(
        pass1_online.len(),
        1,
        "active online peer zz_online_desktop_8 must receive JobRow::Approval on Pass 1"
    );
    super::deliver(&mut state, "alice", &pass1_online[0]).await?;
    let remote_approvals = super::account(&state, "alice")?.task_remote_approvals()?;
    assert_eq!(
        remote_approvals.len(),
        1,
        "zz_online_desktop_8 must surface the verified task_approval_<id> row immediately"
    );
    let approval_delivered_key =
        crate::bus::dispatch::task_transport::test_delivered_key(&approval_key);
    assert!(
        state.accounts["bob"].client.account_db()?.actor_state_exists(&approval_delivered_key)?,
        "DeliveredTargets key for JobRow::Approval must persist zz_online_desktop_8 after Pass 1"
    );
    assert_eq!(
        state.accounts["bob"]
            .client
            .account_db()?
            .actor_state_key_page("task/courier_delivered/", 8)?
            .len(),
        1,
        "DeliveredTargets must persist zz_online_desktop_8 after partial approval delivery"
    );

    // 3. Pass 2 (Background Backfill): offline siblings come online; verify remaining 7 siblings
    //    backfill cleanly with 0 duplicate re-delivery to `zz_online_desktop_8` and 0 remaining queue rows!
    let handle2 = {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        if let Some(old) = bob_account.connection.take() {
            old.stop().await;
        }
        bob_account.install_test_session(GatewaySessionEngine::with_test_transport(
            bob_account.gateway_config.clone(),
            Box::new(DelayedOfflineSiblingGateway {
                captured_online: Arc::clone(&captured_online),
                stalled_submits: Arc::default(),
                records: vec![alice_manifest.clone(), bob_manifest.clone()],
                online_target: alice_online_target.clone(),
                slow_devices: BTreeSet::new(),
                slow_targets: BTreeSet::new(),
                hold_slow_submits: false,
                release_slow: Arc::new(tokio::sync::Notify::new()),
                next_seq: 600,
                responses: VecDeque::new(),
            }),
        ));
        bob_account.ensure_gateway_live().await?;
        bob_account.connection.as_ref().ok_or_else(|| invalid("bob connection handle 2"))?.clone()
    };
    {
        let db = state.accounts["bob"].client.account_db()?;
        let mut row = db
            .load_actor_state::<serde_json::Value>(&approval_key)?
            .ok_or_else(|| invalid("persisted approval job after Pass 1"))?;
        assert_eq!(row["attempts"], json!(1), "Pass 1 partial failure must charge attempts = 1");
        assert!(
            row["next_at"].as_i64().unwrap_or(0) >= now_unix + 2,
            "Pass 1 partial failure must schedule exponential retry backoff"
        );
        row["next_at"] = json!(0);
        db.persist_actor_state(&approval_key, &row)?;
    }
    {
        let item2 =
            crate::bus::task_courier_queue::item(&state.accounts["bob"], &approval_key, now_unix)?
                .ok_or_else(|| invalid("queued JobRow::Approval item for pass 2"))?;
        let (work_tx, mut work_rx) = tokio::sync::mpsc::channel(16);
        let context = handle2.test_context_with_work(work_tx.clone());
        let writer = crate::bus::couriers::writer::Writer::new(work_tx, context.generation);
        let manifests = vec![alice_manifest, bob_manifest];
        let pass_fut = async {
            let res = crate::bus::task_courier_apply::background::test_run_single_pass(
                &context,
                &writer,
                item2,
                crate::bus::task_courier::Preparation::Ready {
                    manifests,
                    fetched_after: std::time::Instant::now(),
                },
            )
            .await;
            drop(writer);
            drop(context);
            res
        };
        let writer_fut = async {
            let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
            while let Some(work) = work_rx.recv().await {
                match work {
                    AccountWork::Courier(step) => step.apply(bob_account),
                    AccountWork::EnsureDm { class, reply, .. } => {
                        assert!(
                            class == crate::bus::connection_manager::CallClass::Priority,
                            "JobRow::Approval material fetch must run in CallClass::Priority"
                        );
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
            Ok::<_, SdkError>(())
        };
        let (pass_res, writer_res) = tokio::join!(pass_fut, writer_fut);
        writer_res?;
        assert!(pass_res?, "Pass 2 backfill of remaining 7 siblings must complete cleanly");
    }
    let pass2_online_count =
        captured_online.lock().map_err(|_| invalid("captured_online poisoned"))?.len();
    assert_eq!(
        pass2_online_count, 1,
        "Pass 2 background backfill must NOT re-send duplicate approval envelope to zz_online_desktop_8"
    );
    assert_eq!(
        state.accounts["bob"]
            .client
            .account_db()?
            .actor_state_key_page("task/approval_out/", 8)?
            .len(),
        0,
        "completed JobRow::Approval must be removed from task/approval_out/"
    );
    assert!(
        !state.accounts["bob"].client.account_db()?.actor_state_exists(&approval_delivered_key)?,
        "completed JobRow::Approval must remove its DeliveredTargets key"
    );
    assert_eq!(
        state.accounts["bob"]
            .client
            .account_db()?
            .actor_state_key_page("task/courier_delivered/", 8)?
            .len(),
        0,
        "completed JobRow::Approval must clean up auxiliary task/courier_delivered/ state"
    );

    handle2.stop().await;
    Ok(())
}
