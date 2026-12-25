// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Complete verified task fan-out, sealed once and submitted through the ordinary gateway delivery paths.
use crate::bus::task_delivery::{Delivery as SealedDelivery, Destination};
use crate::client::task::{Delivery, carrier::Carrier, invalid};
use crate::prelude::*;
use prost::Message as _;
use ramflux_protocol::message as g;
use serde_json::{Value, json};
#[cfg(test)]
use std::future::Future;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicUsize, Ordering},
};

// Preparation refreshes verified own and peer directories before sealing. Each
// started courier item gets the same charged ceiling, independently of sync.
const TASK_PREPARATION_TIMEOUT: Duration = Duration::from_secs(5);
const PREPARE_ALLOWANCE: Duration = Duration::from_secs(10);
const INTERACTIVE_ACTOR_HANDOFF_BUDGET: Duration = Duration::from_millis(1_500);
#[cfg(test)]
const DRAIN_TURN_BUDGET: Duration = Duration::from_millis(1_500);

pub(super) async fn priority_task_session_client(
    account: &mut LocalBusAccountState,
) -> Result<crate::bus::connection_manager::SessionClient, SdkError> {
    let call_budget = tokio::time::Instant::now() + account.timeouts.call;
    Ok(account
        .session_client()
        .await?
        .with_class(crate::bus::connection_manager::CallClass::Priority)
        .with_deadline(call_budget))
}

#[cfg(test)]
pub(super) fn rotate_to_cursor<T>(rows: &mut [(String, T)], cursor: usize) {
    if !rows.is_empty() {
        let offset = cursor % rows.len();
        rows.rotate_left(offset);
    }
}

#[derive(Debug, Eq, PartialEq)]
#[cfg(test)]
pub(in crate::bus) enum Preparation<T> {
    Ready(T),
    Deferred,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum AckQuarantineReason {
    UndecodableCarrier,
}

#[cfg(test)]
pub(super) async fn await_preparation<T>(
    future: impl Future<Output = Result<T, SdkError>>,
    deferred: &'static str,
) -> Result<Preparation<T>, SdkError> {
    match tokio::time::timeout(TASK_PREPARATION_TIMEOUT, future).await {
        Ok(Ok(value)) => Ok(Preparation::Ready(value)),
        Ok(Err(SdkError::TaskManifestWorkerCapacity)) => {
            tracing::debug!(deferred, "task courier preparation deferred without retry charge");
            Ok(Preparation::Deferred)
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Err(SdkError::InboundPending(deferred.to_owned())),
    }
}

#[cfg(test)]
pub(super) async fn forced_preparation(
    thread: &Value,
    deferred: &'static str,
) -> Option<Result<Preparation<()>, SdkError>> {
    match thread["test_preparation_outcome"].as_str()? {
        "ready" => Some(Ok(Preparation::Ready(()))),
        "timeout" => Some(Err(SdkError::InboundPending(deferred.to_owned()))),
        "worker_capacity" => Some(
            await_preparation(
                async { Err::<(), _>(SdkError::TaskManifestWorkerCapacity) },
                deferred,
            )
            .await,
        ),
        _ => None,
    }
}

#[derive(Clone)]
pub(crate) struct Target {
    pub device: String,
    pub identity: ramflux_crypto::RootQualifiedDeviceRef,
    pub delivery: String,
    pub federation: Option<LocalBusFederationRoute>,
    pub own: bool,
}
pub(crate) async fn send(
    account: &mut LocalBusAccountState,
    c: &Carrier,
) -> Result<Value, SdkError> {
    crate::client::task::check_delivery_size(c.bytes()?.len())?;
    if let Some(outcome) = account.client.task_delivery_receipt(c)?
        && !outcome.accepted
    {
        return Err(crate::task_refusal::refused(
            outcome.reason_code.unwrap_or(crate::TaskRefusalCode::InvalidEvent),
            outcome.reject.unwrap_or_else(|| "task rejected".into()),
        ));
    }
    let thread = account
        .client
        .account_db()?
        .client_record("conversation", &c.conversation_id)?
        .ok_or_else(|| invalid("task conversation missing"))?;
    let turn_started = tokio::time::Instant::now();
    let mut timed_out_targets = BTreeSet::new();
    let event_body = c.event()?;
    if !matches!(
        event_body.event(),
        ramflux_protocol::TaskEventBody::Start(_)
            | ramflux_protocol::TaskEventBody::Proposal(_)
            | ramflux_protocol::TaskEventBody::Resolve(_)
    ) {
        Box::pin(flush_pending_task_acks(
            account,
            &c.conversation_id,
            event_body.event().task_id(),
            &thread,
            turn_started,
            &mut timed_out_targets,
        ))
        .await?;
    }
    let mut engine = priority_task_session_client(account).await?;
    let empty_delivered = BTreeSet::new();
    let result = Box::pin(prepare_tracked_with_policy(
        account,
        &mut engine,
        c,
        &thread,
        Mode::Event,
        PreparePolicy {
            already_delivered: &empty_delivered,
            interactive_timeouts: Some(&mut timed_out_targets),
            turn_started: Some(turn_started),
        },
    ))
    .await;
    account.apply_session_metadata(engine);
    let prepared = result?;
    let response = project_local_task_send(account, c)?;
    let outcome = match Box::pin(super::super::task_delivery::submit_interactive_tracked(
        account,
        prepared.deliveries,
        &mut timed_out_targets,
    ))
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            account.client.set_task_delivery_state(
                &c.conversation_id,
                c.event()?.event().task_id(),
                "failed",
                Some("task_transport_error"),
            )?;
            return Err(error);
        }
    };
    let fully_delivered: BTreeSet<String> = prepared
        .expected_counts
        .iter()
        .filter(|(key, expected)| {
            **expected > 0 && outcome.delivered_counts.get(*key) == Some(*expected)
        })
        .map(|(key, _)| key.clone())
        .collect();
    if !matches!(c.event()?.event(), ramflux_protocol::TaskEventBody::Resolve(_))
        && fully_delivered.len() < prepared.expected_counts.len()
    {
        queue_partial_event_forward(account, c, &fully_delivered)?;
    }
    account.client.set_task_delivery_state(
        &c.conversation_id,
        c.event()?.event().task_id(),
        "submitted",
        None,
    )?;
    Ok(response)
}

fn project_local_task_send(account: &LocalBusAccountState, c: &Carrier) -> Result<Value, SdkError> {
    account.client.account_db()?.write_transaction(|| {
        let local = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let mut authored = GatewayDirectMessage {
            conversation_id: c.conversation_id.clone(),
            message_id: c.message_id.clone(),
            envelope_id: crate::new_surface_message_id()?,
            source_principal_id: local.principal_id.clone(),
            sender_id: local.device_id.clone(),
            recipient_device_id: Some(local.device_id.clone()),
            recipient_principal_commitment: Some(account.client.own_account_anchor()?),
            target_delivery_id: account.target_delivery_id.clone(),
            encrypted_body: Vec::new(),
            created_at: now_unix_timestamp(),
            ttl: account.client.content_ttl()?,
        };
        let exact = prepare_task_inner(&account.client, &mut authored, &c.bytes()?)?;
        let timeline = &authored.message_id;
        let outcome = account
            .client
            .project_task_message(
                &Delivery {
                    conversation: &c.conversation_id,
                    message: timeline,
                    principal: &c.principal_id,
                    device: &c.device_id,
                    at: authored.created_at,
                },
                &c.bytes()?,
            )?
            .ok_or_else(|| invalid("task projection absent"))?;
        if !outcome.accepted && !outcome.pending {
            return Err(crate::task_refusal::refused(
                outcome.reason_code.unwrap_or(crate::TaskRefusalCode::InvalidEvent),
                outcome.reject.unwrap_or_else(|| "task rejected".into()),
            ));
        }
        account.client.project_authored_message(&authored, &exact, &[])?;
        account.client.set_task_delivery_state(
            &c.conversation_id,
            c.event()?.event().task_id(),
            "sending",
            None,
        )?;
        Ok(json!({
            "accepted": outcome.accepted,
            "pending": outcome.pending,
            "task_id": c.event()?.event().task_id(),
            "message_id": authored.message_id,
            "delivery_state": "submitted",
            "actor_kind": crate::client::task::carrier_actor_kind(&account.client, c),
            "actor_kind_verified": crate::client::task::carrier_kind_verified(&account.client, c),
        }))
    })
}

async fn flush_pending_task_acks(
    account: &mut LocalBusAccountState,
    conversation_id: &str,
    task_id: &str,
    thread: &Value,
    turn_started: tokio::time::Instant,
    timed_out_targets: &mut BTreeSet<String>,
) -> Result<(), SdkError> {
    use crate::client::task::control::AckJob;
    let rows =
        account.client.account_db()?.task_record_page::<AckJob>("task/ack/", "task/ack/", 65)?;
    let mut matching = Vec::new();
    for (key, job) in rows {
        let Ok(ack_carrier) = job.ack.original() else {
            continue;
        };
        if ack_carrier.conversation_id != conversation_id {
            continue;
        }
        let Ok(ev) = ack_carrier.event() else {
            continue;
        };
        if ev.event().task_id() == task_id {
            matching.push((ev.event().version(), job.created_at, key, job, ack_carrier));
        }
    }
    if matching.is_empty() {
        return Ok(());
    }
    matching.sort_by(|left, right| {
        left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)).then_with(|| left.2.cmp(&right.2))
    });
    let peer_root = direct_target_input(account, thread).ok().map(|input| input.root);
    for (_, _, key, mut job, ack_carrier) in matching {
        if account.client.fit_task_ack_delivery_budget(&mut job.ack)? {
            account.client.account_db()?.persist_actor_state(&key, &job)?;
        }
        let ack_hash = crate::client::task::certificate::carrier_hash(&ack_carrier)?;
        let payload_digest =
            crate::bus::task_courier_apply::background::payload_digest_bytes(ack_hash.as_bytes());
        let already_delivered = crate::bus::task_courier_apply::background::load_delivered_targets(
            account,
            &key,
            &payload_digest,
        )?;
        // Once the originating requester device already received `Control::Ack`, causal ordering
        // ahead of subsequent `Mode::Event` updates is satisfied; leave remaining offline siblings
        // to the off-actor background task courier instead of blocking or failing closed here.
        if let Some(ref root) = peer_root {
            let origin_peer_key = format!("{root}:{}", ack_carrier.device_id);
            if already_delivered.contains(&origin_peer_key) {
                account.signal_task_courier();
                continue;
            }
        }
        let mut engine = priority_task_session_client(account).await?;
        let prepared = Box::pin(prepare_tracked_with_policy(
            account,
            &mut engine,
            &ack_carrier,
            thread,
            Mode::Ack(&job.ack),
            PreparePolicy {
                already_delivered: &already_delivered,
                interactive_timeouts: Some(timed_out_targets),
                turn_started: Some(turn_started),
            },
        ))
        .await;
        account.apply_session_metadata(engine);
        let prepared = prepared?;
        let prior_peer_satisfied = peer_root.as_ref().is_some_and(|root| {
            let prefix = format!("{root}:");
            already_delivered.iter().any(|k| k.starts_with(&prefix))
        });
        let prior = super::super::task_delivery::PriorDelivery {
            peer_expected_total: prepared.peer_expected,
            peer_satisfied: prior_peer_satisfied,
            any_satisfied: !already_delivered.is_empty(),
        };
        let mut cumulative = already_delivered;
        if !prepared.deliveries.is_empty() {
            let outcome =
                Box::pin(super::super::task_delivery::submit_interactive_tracked_with_prior(
                    account,
                    prepared.deliveries,
                    prior,
                    timed_out_targets,
                ))
                .await?;
            for (target_key, expected) in &prepared.expected_counts {
                if *expected > 0 && outcome.delivered_counts.get(target_key) == Some(expected) {
                    cumulative.insert(target_key.clone());
                }
            }
        }
        let all_done = prepared.expected_counts.keys().all(|k| cumulative.contains(k));
        commit_flushed_task_ack(account, &key, &ack_hash, &payload_digest, &cumulative, all_done)?;
    }
    Ok(())
}

fn commit_flushed_task_ack(
    account: &LocalBusAccountState,
    key: &str,
    ack_hash: &str,
    payload_digest: &str,
    cumulative: &BTreeSet<String>,
    all_done: bool,
) -> Result<(), SdkError> {
    let now = now_unix_timestamp();
    let d_key = crate::bus::task_courier_apply::background::delivered_key(key);
    let db = account.client.account_db()?;
    db.write_transaction(|| {
        if all_done {
            db.persist_actor_state(
                &crate::client::task::key("ack_sent", ack_hash),
                &json!({ "start": now }),
            )?;
            db.prune_task_diagnostics("task/ack_sent/", 1024)?;
            db.delete_task_state(&d_key)?;
            db.delete_task_state(key)?;
        } else if !cumulative.is_empty() {
            db.persist_actor_state(
                &d_key,
                &crate::bus::task_courier_apply::background::DeliveredTargets {
                    payload_digest: payload_digest.to_owned(),
                    targets: cumulative.clone(),
                },
            )?;
            db.prune_task_diagnostics("task/courier_delivered/", 256)?;
        }
        Ok::<_, SdkError>(())
    })?;
    if !all_done {
        account.signal_task_courier();
    }
    Ok(())
}

fn queue_partial_event_forward(
    account: &LocalBusAccountState,
    carrier: &Carrier,
    delivered_targets: &BTreeSet<String>,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    let hash = crate::client::task::certificate::carrier_hash(carrier)?;
    let item_key = format!("task/forward/event/{hash}");
    let bytes = carrier.bytes()?;
    let payload_digest = crate::bus::task_courier_apply::background::payload_digest_bytes(&bytes);
    if !db.actor_state_exists(&item_key)? {
        let (count, used_bytes) = db.task_state_usage("task/forward/")?;
        let add_bytes = u64::try_from(bytes.len().saturating_mul(2)).unwrap_or(u64::MAX);
        if count >= 64 || used_bytes.saturating_add(add_bytes) > 8 * 1024 * 1024 {
            tracing::debug!(
                conversation_id = %carrier.conversation_id,
                "task partial-delivery forward skipped: forward queue at capacity"
            );
            return Ok(());
        }
    }
    let mut cumulative = crate::bus::task_courier_apply::background::load_delivered_targets(
        account,
        &item_key,
        &payload_digest,
    )?;
    cumulative.extend(delivered_targets.iter().cloned());
    let job = crate::client::task::control::EventForwardJob {
        carrier_base64: ramflux_protocol::encode_base64url(&bytes),
        attempts: 0,
        next_at: 0,
        created_at: now_unix_timestamp(),
    };
    db.write_transaction(|| {
        db.persist_actor_state(
            &crate::bus::task_courier_apply::background::delivered_key(&item_key),
            &crate::bus::task_courier_apply::background::DeliveredTargets {
                payload_digest,
                targets: cumulative,
            },
        )?;
        db.prune_task_diagnostics("task/courier_delivered/", 256)?;
        db.persist_actor_state(&item_key, &job)?;
        Ok::<_, SdkError>(())
    })?;
    account.signal_task_courier();
    Ok(())
}
#[derive(Clone, Copy)]
pub(crate) enum Mode<'a> {
    Event,
    Ack(&'a crate::client::task::control::Ack),
    Own,
}

fn push_preferred_device(preferred: &mut Vec<String>, candidate: &str, local_device: Option<&str>) {
    if candidate.is_empty() || Some(candidate) == local_device {
        return;
    }
    if !preferred.iter().any(|existing| existing == candidate) {
        preferred.push(candidate.to_owned());
    }
}

fn collect_history_peer_devices(
    client: &RamfluxClient,
    conversation_id: &str,
    task_id: &str,
    local_principal: Option<&str>,
    local_device: Option<&str>,
    preferred: &mut Vec<String>,
) {
    let Ok(history) = client.task_history(conversation_id, task_id) else {
        return;
    };
    for accepted in history.events.iter().rev() {
        if Some(accepted.carrier.principal_id.as_str()) == local_principal {
            continue;
        }
        if accepted.carrier.event().is_ok_and(|ev| {
            matches!(
                ev.event(),
                ramflux_protocol::TaskEventBody::Accept(_)
                    | ramflux_protocol::TaskEventBody::Resolve(_)
                    | ramflux_protocol::TaskEventBody::Start(_)
            )
        }) {
            push_preferred_device(preferred, &accepted.carrier.device_id, local_device);
        }
    }
    for accepted in history.events.iter().rev() {
        if Some(accepted.carrier.principal_id.as_str()) != local_principal {
            push_preferred_device(preferred, &accepted.carrier.device_id, local_device);
        }
    }
    if let Some(ref cp) = history.checkpoint {
        for (device, _, _) in cp.openings.values() {
            push_preferred_device(preferred, device, local_device);
        }
    }
}

pub(in crate::bus) fn prioritize_active_event_peers(
    client: &RamfluxClient,
    carrier: &Carrier,
    peers: &mut [Target],
) {
    let task_id = carrier.event().ok().map(|event| event.event().task_id().to_owned());
    prioritize_active_task_peers(client, &carrier.conversation_id, task_id.as_deref(), peers);
}

pub(in crate::bus) fn prioritize_active_task_peers(
    client: &RamfluxClient,
    conversation_id: &str,
    task_id: Option<&str>,
    peers: &mut [Target],
) {
    if peers.len() <= 1 {
        return;
    }
    let local_principal = client.device_branch.as_ref().map(|d| d.principal_id.as_str());
    let local_device = client.device_branch.as_ref().map(|d| d.device_id.as_str());
    let mut preferred = Vec::new();
    if let Some(tid) = task_id {
        collect_history_peer_devices(
            client,
            conversation_id,
            tid,
            local_principal,
            local_device,
            &mut preferred,
        );
    }
    if let Ok(db) = client.account_db()
        && let Ok(mut identities) = db.generated_message_identities(conversation_id)
    {
        identities.sort_by(|(left_id, left_seq), (right_id, right_seq)| {
            right_seq.cmp(left_seq).then_with(|| right_id.hlc.cmp(&left_id.hlc))
        });
        for (identity, _) in &identities {
            if let Some(author) = identity.author.as_ref()
                && peers.iter().any(|peer| {
                    peer.device == author.device_id
                        && peer.identity.root_commitment() == author.account_anchor
                })
            {
                push_preferred_device(&mut preferred, &author.device_id, local_device);
                if preferred.len() >= 8 {
                    break;
                }
            }
        }
    }
    if preferred.is_empty()
        && let Ok(list) = client.task_list(conversation_id, None, "", 4)
    {
        for row in list.get("tasks").and_then(Value::as_array).into_iter().flatten() {
            if let Some(tid) = row.get("task_id").and_then(Value::as_str) {
                collect_history_peer_devices(
                    client,
                    conversation_id,
                    tid,
                    local_principal,
                    local_device,
                    &mut preferred,
                );
            }
        }
    }
    if preferred.is_empty()
        && let Ok(db) = client.account_db()
        && let Ok(proj) = db.conversation_projection(conversation_id, None)
    {
        if let Some(last_id) = proj.last_message_id.as_deref()
            && let Some(origin) = client.message_origin(conversation_id, last_id).ok().flatten()
            && origin.get("direction").and_then(Value::as_str) != Some("outgoing")
            && let Some(dev) = origin.get("sender_device_id").and_then(Value::as_str)
        {
            push_preferred_device(&mut preferred, dev, local_device);
        }
        if preferred.is_empty()
            && proj.message_count <= 64
            && let Ok(messages) = client.direct_messages(conversation_id)
        {
            for msg in messages.iter().rev().filter(|m| !m.is_own && !m.deleted).take(16) {
                if let Some(origin) =
                    client.message_origin(conversation_id, &msg.message_id).ok().flatten()
                    && origin.get("direction").and_then(Value::as_str) != Some("outgoing")
                    && let Some(dev) = origin.get("sender_device_id").and_then(Value::as_str)
                {
                    push_preferred_device(&mut preferred, dev, local_device);
                }
                if peers.iter().any(|peer| peer.device == msg.sender_id) {
                    push_preferred_device(&mut preferred, &msg.sender_id, local_device);
                }
            }
        }
    }
    if !preferred.is_empty() {
        peers.sort_by_key(|target| {
            preferred.iter().position(|dev| dev == &target.device).unwrap_or(usize::MAX)
        });
    }
}

async fn mode_peers(
    account: &LocalBusAccountState,
    config: &GatewaySessionConfig,
    thread: &Value,
    c: &Carrier,
    mode: Mode<'_>,
) -> Result<Vec<Target>, SdkError> {
    if matches!(mode, Mode::Own) {
        return Ok(Vec::new());
    }
    let mut peers = task_direct_targets(account, config, thread).await?;
    match mode {
        Mode::Ack(_) => peers.sort_by_key(|target| target.device != c.device_id),
        Mode::Event => prioritize_active_event_peers(&account.client, c, &mut peers),
        Mode::Own => {}
    }
    Ok(peers)
}

struct PreparedDeliveries {
    deliveries: Vec<(String, SealedDelivery)>,
    expected_counts: BTreeMap<String, usize>,
    peer_expected: usize,
}

fn target_storage_key(target: &Target) -> String {
    format!("{}:{}", target.identity.root_commitment(), target.device)
}

fn retain_resolve_executor(
    client: &RamfluxClient,
    local_device: &str,
    c: &Carrier,
    peers: &mut Vec<Target>,
) -> Result<(), SdkError> {
    let state = client.task_history(&c.conversation_id, c.event()?.event().task_id())?.state()?;
    let task = state.task().ok_or_else(|| invalid("task not found"))?;
    let ramflux_protocol::TaskEventBody::Resolve(resolution) = c.event()?.event().clone() else {
        return Err(invalid("task resolve expected"));
    };
    let (executor, _) = client
        .task_history(&c.conversation_id, &task.task_id)?
        .intervention_source(&resolution.step_id, &resolution.target)?;
    peers.retain(|target| target.device == executor);
    if peers.is_empty() && executor != local_device {
        return Err(invalid("task executor has no active delivery route"));
    }
    Ok(())
}

struct PreparePolicy<'a> {
    already_delivered: &'a BTreeSet<String>,
    interactive_timeouts: Option<&'a mut BTreeSet<String>>,
    turn_started: Option<tokio::time::Instant>,
}

struct SealLoopState<'a> {
    started: tokio::time::Instant,
    overall_deadline: tokio::time::Instant,
    total_targets: usize,
    peer_expected: usize,
    control: bool,
    original_own_event: bool,
    already_delivered: &'a BTreeSet<String>,
    interactive_timeouts: Option<&'a mut BTreeSet<String>>,
    deliveries: Vec<(String, SealedDelivery)>,
    expected_counts: BTreeMap<String, usize>,
    peer_sealed: usize,
    own_sealed: usize,
    saw_target_timeout: bool,
    first_peer_error: Option<SdkError>,
}

impl SealLoopState<'_> {
    fn defer_interactive_sibling(&self, key: &str, primary_ready: bool) -> bool {
        let Some(ref timed_out) = self.interactive_timeouts else {
            return false;
        };
        primary_ready
            && (timed_out.contains(key)
                || self.saw_target_timeout
                || self.started.elapsed() >= INTERACTIVE_ACTOR_HANDOFF_BUDGET)
    }

    fn note_timeout(&mut self, key: String) {
        self.saw_target_timeout = true;
        if let Some(ref mut timed_out) = self.interactive_timeouts {
            timed_out.insert(key);
        }
    }
}

async fn prepare_tracked_with_policy(
    account: &LocalBusAccountState,
    engine: &mut impl GatewaySessionAccess,
    c: &Carrier,
    thread: &Value,
    mode: Mode<'_>,
    policy: PreparePolicy<'_>,
) -> Result<PreparedDeliveries, SdkError> {
    let now = tokio::time::Instant::now();
    let started = policy.turn_started.unwrap_or(now);
    let prior_timeout = policy.interactive_timeouts.as_deref().is_some_and(|t| !t.is_empty());
    let overall_deadline = now
        + if policy.interactive_timeouts.is_some() {
            Duration::from_secs(3)
        } else {
            PREPARE_ALLOWANCE
        };
    let client = &account.client;
    let local = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let mut own_targets =
        tokio::time::timeout(TASK_PREPARATION_TIMEOUT, own_targets(account, engine.config()))
            .await
            .map_err(|_| {
                SdkError::InboundPending("task own manifest preparation timed out".into())
            })??;
    require_direct(thread)?;
    let mut peers = tokio::time::timeout(
        TASK_PREPARATION_TIMEOUT,
        mode_peers(account, engine.config(), thread, c, mode),
    )
    .await
    .map_err(|_| SdkError::InboundPending("task peer manifest preparation timed out".into()))??;
    let intent = matches!(mode, Mode::Event)
        && matches!(c.event()?.event(), ramflux_protocol::TaskEventBody::Resolve(_));
    if intent {
        own_targets.clear();
    }
    let task_body = match &mode {
        Mode::Ack(ack) => {
            crate::client::task::control::Control::Ack(Box::new((*ack).clone())).bytes()?
        }
        Mode::Event if intent => crate::client::task::control::Control::Intent {
            carrier_base64: ramflux_protocol::encode_base64url(c.bytes()?),
        }
        .bytes()?,
        _ => c.bytes()?,
    };
    let control = intent || matches!(mode, Mode::Ack(_));
    if control && intent {
        retain_resolve_executor(client, &local.device_id, c, &mut peers)?;
    }
    let (own_packet, original_own_event) = if own_targets.is_empty() {
        (None, false)
    } else {
        let (pages, original) = own_payloads(client, c, &task_body, &mode)?;
        (Some(pages), original)
    };
    crate::client::task::check_delivery_size(task_body.len())?;
    check_preparation_budget(
        own_packet.as_deref(),
        own_targets.len(),
        peers.len(),
        task_body.len(),
    )?;
    let peer_expected = peers.len();
    let total_targets = peers.len().saturating_add(own_targets.len()).max(1);
    let mut loop_state = SealLoopState {
        started,
        overall_deadline,
        total_targets,
        peer_expected,
        control,
        original_own_event,
        already_delivered: policy.already_delivered,
        interactive_timeouts: policy.interactive_timeouts,
        deliveries: Vec::new(),
        expected_counts: BTreeMap::new(),
        peer_sealed: 0,
        own_sealed: 0,
        saw_target_timeout: prior_timeout,
        first_peer_error: None,
    };
    seal_peer_targets(account, engine, &c.conversation_id, &task_body, peers, &mut loop_state)
        .await;
    if let Some(pages) = own_packet.as_deref() {
        seal_own_targets(account, engine, &c.conversation_id, pages, own_targets, &mut loop_state)
            .await;
    }
    if loop_state.peer_expected > 0
        && loop_state.peer_sealed == 0
        && let Some(error) = loop_state.first_peer_error
    {
        return Err(error);
    }
    Ok(PreparedDeliveries {
        deliveries: loop_state.deliveries,
        expected_counts: loop_state.expected_counts,
        peer_expected: loop_state.peer_expected,
    })
}

async fn seal_peer_targets(
    account: &LocalBusAccountState,
    engine: &mut impl GatewaySessionAccess,
    conversation_id: &str,
    task_body: &[u8],
    peers: Vec<Target>,
    state: &mut SealLoopState<'_>,
) {
    for (idx, target) in peers.into_iter().enumerate() {
        let key = target_storage_key(&target);
        state.expected_counts.insert(key.clone(), 1);
        if state.already_delivered.contains(&key) {
            state.peer_sealed += 1;
            continue;
        }
        let now = tokio::time::Instant::now();
        if idx > 0 && now >= state.overall_deadline {
            state.first_peer_error.get_or_insert_with(|| {
                SdkError::InboundPending("task fanout seal budget exhausted".into())
            });
            continue;
        }
        if state.defer_interactive_sibling(&key, state.peer_sealed > 0) {
            tracing::debug!(
                device = %target.device,
                "deferring peer sibling task seal to background courier"
            );
            continue;
        }
        let route = delivery_route(&target, state.control, state.original_own_event);
        let target_deadline = crate::bus::task_delivery::per_target_deadline(
            now,
            state.overall_deadline,
            state.total_targets.saturating_sub(idx).max(1),
        );
        match tokio::time::timeout_at(
            target_deadline,
            seal(account, engine, &target, conversation_id, task_body, route),
        )
        .await
        {
            Ok(Ok(delivery)) => {
                state.peer_sealed += 1;
                state.deliveries.push((key, delivery));
            }
            Ok(Err(error)) => {
                tracing::debug!(
                    device = %target.device,
                    %error,
                    "task fanout skipped unreachable peer sibling target"
                );
                state.first_peer_error.get_or_insert(error);
            }
            Err(_) => {
                state.note_timeout(key);
                let error = SdkError::InboundPending("task peer target seal timed out".into());
                tracing::debug!(
                    device = %target.device,
                    "task fanout isolated slow peer target seal timeout"
                );
                state.first_peer_error.get_or_insert(error);
            }
        }
    }
}

async fn seal_own_targets(
    account: &LocalBusAccountState,
    engine: &mut impl GatewaySessionAccess,
    conversation_id: &str,
    pages: &[Vec<u8>],
    own_targets: Vec<Target>,
    state: &mut SealLoopState<'_>,
) {
    for (own_idx, target) in own_targets.into_iter().enumerate() {
        let key = target_storage_key(&target);
        if !pages.is_empty() {
            state.expected_counts.insert(key.clone(), pages.len());
        }
        if pages.is_empty() || state.already_delivered.contains(&key) {
            state.own_sealed += 1;
            continue;
        }
        let now = tokio::time::Instant::now();
        if (state.peer_expected > 0 || own_idx > 0) && now >= state.overall_deadline {
            continue;
        }
        let primary_ready =
            if state.peer_expected > 0 { state.peer_sealed > 0 } else { state.own_sealed > 0 };
        if state.defer_interactive_sibling(&key, primary_ready) {
            tracing::debug!(
                device = %target.device,
                "deferring own sibling task seal to background courier"
            );
            continue;
        }
        let route = delivery_route(&target, state.control, state.original_own_event);
        let remaining =
            state.total_targets.saturating_sub(state.peer_expected.saturating_add(own_idx)).max(1);
        let mut target_deliveries = Vec::with_capacity(pages.len());
        let mut target_complete = true;
        for page in pages {
            let target_deadline = crate::bus::task_delivery::per_target_deadline(
                tokio::time::Instant::now(),
                state.overall_deadline,
                remaining,
            );
            match tokio::time::timeout_at(
                target_deadline,
                seal(account, engine, &target, conversation_id, page, route.clone()),
            )
            .await
            {
                Ok(Ok(delivery)) => target_deliveries.push((key.clone(), delivery)),
                Ok(Err(error)) => {
                    target_complete = false;
                    tracing::debug!(
                        device = %target.device,
                        %error,
                        "task fanout skipped unreachable own sibling target"
                    );
                    break;
                }
                Err(_) => {
                    target_complete = false;
                    state.note_timeout(key.clone());
                    tracing::debug!(
                        device = %target.device,
                        "task fanout isolated slow own sibling target seal timeout"
                    );
                    break;
                }
            }
        }
        if target_complete {
            state.own_sealed += 1;
            state.deliveries.extend(target_deliveries);
        }
    }
}
pub(crate) fn check_preparation_budget(
    own: Option<&[Vec<u8>]>,
    own_targets: usize,
    peers: usize,
    body: usize,
) -> Result<(), SdkError> {
    const OUTER_FRAME_OVERHEAD: usize = ramflux_protocol::message::outer::MAX_OUTER_METADATA_BYTES;
    let own_per_target = own.map_or(0, |pages| {
        pages.iter().fold(0usize, |acc, page| {
            acc.saturating_add(page.len().saturating_mul(2).saturating_add(OUTER_FRAME_OVERHEAD))
        })
    });
    let peer_per_target = body.saturating_mul(2).saturating_add(OUTER_FRAME_OVERHEAD);
    // Sealed CompactCryptobox + base64url inner ciphertext (< 2x plaintext) plus unencoded
    // outer envelope metadata (MAX_OUTER_METADATA_BYTES = 256 KiB) per prepared frame.
    let budget = own_per_target
        .saturating_mul(own_targets)
        .saturating_add(peer_per_target.saturating_mul(peers));
    if budget > 32 * 1024 * 1024 {
        return Err(invalid("task fanout preparation byte budget exceeded"));
    }
    Ok(())
}
fn delivery_route(target: &Target, control: bool, original: bool) -> crate::client::routed::Route {
    let _ = (control, original);
    if target.own {
        return crate::client::routed::Route::control();
    }
    crate::client::routed::Route::direct()
}

/// Group threads have no task transport until the MLS group track.
pub(in crate::bus) fn require_direct(thread: &Value) -> Result<(), SdkError> {
    if thread["group_id"].as_str().is_some() {
        return Err(invalid("group conversations are unavailable until the MLS group track"));
    }
    Ok(())
}
// A compacted local checkpoint is never sent as signed history. An original local
// event still travels to existing siblings through ordinary authenticated ingress.
fn own_payloads(
    client: &RamfluxClient,
    c: &Carrier,
    body: &[u8],
    mode: &Mode<'_>,
) -> Result<(Vec<Vec<u8>>, bool), SdkError> {
    let pages = client.task_own_packets(c)?;
    if !pages.is_empty() || matches!(mode, Mode::Own) {
        return Ok((pages, false));
    }
    let original = matches!(mode, Mode::Event);
    if original
        && client
            .device_branch
            .as_ref()
            .is_none_or(|d| d.principal_id != c.principal_id || d.device_id != c.device_id)
    {
        return Err(invalid("compacted original task sender differs from local device"));
    }
    Ok((vec![body.to_vec()], original))
}
/// Optional envelope id for a call-intent retry. Other callers leave it empty.
pub(in crate::bus) struct AssignedSeal<'a> {
    pub conversation: &'a str,
    pub body: &'a [u8],
    pub kind: crate::client::routed::Route,
    pub envelope_id: Option<&'a str>,
    /// Original start time. `None` stamps the envelope with the current clock.
    pub created_at: Option<i64>,
}

pub(in crate::bus) async fn seal(
    account: &LocalBusAccountState,
    engine: &mut impl GatewaySessionAccess,
    target: &Target,
    conversation: &str,
    body: &[u8],
    kind: crate::client::routed::Route,
) -> Result<SealedDelivery, SdkError> {
    seal_assigned(
        account,
        engine,
        target,
        AssignedSeal { conversation, body, kind, envelope_id: None, created_at: None },
    )
    .await
}

pub(in crate::bus) async fn seal_assigned(
    account: &LocalBusAccountState,
    engine: &mut impl GatewaySessionAccess,
    target: &Target,
    assigned: AssignedSeal<'_>,
) -> Result<SealedDelivery, SdkError> {
    let id = match assigned.envelope_id {
        Some(id) => id.to_owned(),
        None => crate::new_surface_message_id()?,
    };
    let conversation = assigned.conversation;
    let body = assigned.body;
    let kind = assigned.kind;
    let mut message = GatewayDirectMessage {
        conversation_id: conversation.into(),
        message_id: id.clone(),
        envelope_id: id,
        source_principal_id: account
            .client
            .device_branch
            .as_ref()
            .ok_or(SdkError::IdentityRootMissing)?
            .principal_id
            .clone(),
        sender_id: account
            .client
            .device_branch
            .as_ref()
            .ok_or(SdkError::IdentityRootMissing)?
            .device_id
            .clone(),
        recipient_device_id: Some(target.device.clone()),
        recipient_principal_commitment: Some(target.identity.root_commitment().into()),
        target_delivery_id: target.delivery.clone(),
        encrypted_body: Vec::new(),
        created_at: assigned.created_at.unwrap_or_else(now_unix_timestamp),
        ttl: account.client.content_ttl()?,
    };
    let prepared = prepare_task_inner(&account.client, &mut message, body)?;
    let body = prepared.as_slice();
    let sealed = crate::client::recipient_home::seal_member(
        &account.client,
        engine,
        crate::client::recipient_home::MemberSeal {
            message: &message,
            body,
            commitment: target.identity.root_commitment(),
            federation: target.federation.as_ref(),
            route: kind,
        },
    )
    .await?;
    let route = crate::client::recipient_home::submit_copy(
        &account.client,
        target.identity.root_commitment(),
        target.federation.clone(),
    )?;
    let envelope = crate::dm::gateway_envelope_from_sealed(
        &account.client,
        &engine.sealing_config()?,
        &mut message,
        sealed,
        None,
    )?;
    Ok(SealedDelivery {
        envelope,
        federation: route.map(|route| Destination {
            recipient_root: target.identity.root_commitment().into(),
            route,
            device_id: target.device.clone(),
        }),
        own: target.own,
    })
}

/// Confirmation and same-root forwarding are bounded independently of inbound processing.
#[cfg(test)]
pub(crate) async fn drain_confirmations_at(
    account: &mut LocalBusAccountState,
    now: i64,
) -> Result<usize, SdkError> {
    let forward_first = account.task_forward_first;
    account.task_forward_first = !forward_first;
    if forward_first {
        let forwards = Box::pin(drain_forwards(account, now)).await?;
        let acknowledgements = Box::pin(drain_acknowledgements(account, now)).await?;
        Ok(forwards + acknowledgements)
    } else {
        let acknowledgements = Box::pin(drain_acknowledgements(account, now)).await?;
        let forwards = Box::pin(drain_forwards(account, now)).await?;
        Ok(acknowledgements + forwards)
    }
}

#[cfg(test)]
async fn drain_acknowledgements(
    account: &mut LocalBusAccountState,
    now: i64,
) -> Result<usize, SdkError> {
    use crate::client::task::control::AckJob;
    let turn_started = tokio::time::Instant::now();
    let mut sent = 0;
    let mut jobs =
        account.client.account_db()?.task_record_page::<AckJob>("task/ack/", "task/ack/", 65)?;
    jobs.sort_by(|left, right| left.0.cmp(&right.0));
    rotate_to_cursor(&mut jobs, account.task_ack_cursor);
    for (idx, (key, mut job)) in
        jobs.into_iter().filter(|(_, j)| j.next_at <= now).take(2).enumerate()
    {
        if idx > 0 && turn_started.elapsed() >= DRAIN_TURN_BUDGET {
            break;
        }
        if job.attempts >= 8 || now.saturating_sub(job.created_at) > 600 {
            account.client.account_db()?.delete_task_state(&key)?;
            continue;
        }
        let c = match job.ack.original() {
            Ok(carrier) => carrier,
            Err(error) => {
                let quarantine = key.replacen("task/ack/", "task/ack_quarantine/", 1);
                account.client.account_db()?.write_transaction(|| {
                    account.client.account_db()?.persist_actor_state(
                        &quarantine,
                        &json!({"reason_code":AckQuarantineReason::UndecodableCarrier,"quarantined_at":now}),
                    )?;
                    account.client.account_db()?.delete_task_state(&key)?;
                    account
                        .client
                        .account_db()?
                        .prune_task_diagnostics("task/ack_quarantine/", 128)?;
                    Ok::<_, SdkError>(())
                })?;
                account.task_ack_cursor = account.task_ack_cursor.wrapping_add(1);
                tracing::warn!(%error, job = %key, "undecodable task acknowledgement quarantined");
                tokio::task::yield_now().await;
                continue;
            }
        };
        if account.client.fit_task_ack_delivery_budget(&mut job.ack)? {
            account.client.account_db()?.persist_actor_state(&key, &job)?;
        }
        let result = send_control(account, &c, Mode::Ack(&job.ack)).await;
        account.task_ack_cursor = account.task_ack_cursor.wrapping_add(1);
        if matches!(&result, Ok(Preparation::Ready(()))) {
            let hash = crate::client::task::certificate::carrier_hash(&c)?;
            account.client.account_db()?.persist_actor_state(
                &crate::client::task::key("ack_sent", &hash),
                &json!({"start":now}),
            )?;
            account.client.account_db()?.prune_task_diagnostics("task/ack_sent/", 1024)?;
            account.client.account_db()?.delete_task_state(&key)?;
            sent += 1;
        } else if !matches!(&result, Ok(Preparation::Deferred)) {
            job.attempts += 1;
            job.next_at = now.saturating_add(2_i64.pow(job.attempts.min(6)));
            account.client.account_db()?.persist_actor_state(&key, &job)?;
        }
        tokio::task::yield_now().await;
    }
    Ok(sent)
}

#[cfg(test)]
pub(crate) fn test_delivered_key(item_key: &str) -> String {
    crate::bus::task_courier_apply::background::delivered_key(item_key)
}

#[cfg(test)]
pub(crate) fn test_prepare_courier_drafts(
    account: &mut LocalBusAccountState,
    key: &str,
    now: i64,
    manifests: Vec<SdkDeviceManifestResponse>,
) -> Result<Option<Vec<prepared::Draft>>, SdkError> {
    crate::bus::task_courier_apply::background::test_prepare_item_drafts(
        account, key, now, manifests,
    )
}

#[cfg(test)]
async fn drain_forwards(account: &mut LocalBusAccountState, now: i64) -> Result<usize, SdkError> {
    use crate::client::task::control::{EventForwardJob, ForwardJob};
    let turn_started = tokio::time::Instant::now();
    let mut sent = 0;
    let mut keys = account.client.account_db()?.actor_state_key_page("task/forward/", 65)?;
    keys.sort();
    if !keys.is_empty() {
        let offset = account.task_forward_cursor % keys.len();
        keys.rotate_left(offset);
    }
    let mut selected = 0usize;
    for key in keys {
        if selected > 0 && turn_started.elapsed() >= DRAIN_TURN_BUDGET {
            break;
        }
        if key.starts_with("task/forward/event/") {
            let d_key = crate::bus::task_courier_apply::background::delivered_key(&key);
            let Some(mut job) =
                account.client.account_db()?.load_actor_state::<EventForwardJob>(&key)?
            else {
                continue;
            };
            if job.next_at > now {
                continue;
            }
            selected += 1;
            if job.attempts >= 8 || now.saturating_sub(job.created_at) > 600 {
                account.client.account_db()?.delete_task_state(&d_key)?;
                account.client.account_db()?.delete_task_state(&key)?;
                if selected >= 2 {
                    break;
                }
                continue;
            }
            let Ok(carrier) = job.original() else {
                account.client.account_db()?.delete_task_state(&d_key)?;
                account.client.account_db()?.delete_task_state(&key)?;
                if selected >= 2 {
                    break;
                }
                continue;
            };
            let result = send_control(account, &carrier, Mode::Event).await;
            account.task_forward_cursor = account.task_forward_cursor.wrapping_add(1);
            if matches!(&result, Ok(Preparation::Ready(()))) {
                account.client.account_db()?.delete_task_state(&d_key)?;
                account.client.account_db()?.delete_task_state(&key)?;
                sent += 1;
            } else if !matches!(&result, Ok(Preparation::Deferred)) {
                job.attempts += 1;
                job.next_at = now.saturating_add(2_i64.pow(job.attempts.min(6)));
                account.client.account_db()?.persist_actor_state(&key, &job)?;
            }
        } else {
            let Some(mut job) =
                account.client.account_db()?.load_actor_state::<ForwardJob>(&key)?
            else {
                continue;
            };
            if job.next_at > now {
                continue;
            }
            selected += 1;
            if job.attempts >= 8 || now.saturating_sub(job.created_at) > 600 {
                account.client.account_db()?.delete_task_state(&key)?;
                if selected >= 2 {
                    break;
                }
                continue;
            }
            let history = account.client.task_history(&job.conversation_id, &job.task_id)?;
            if let Some(last) = history.events.last() {
                let result = send_control(account, &last.carrier, Mode::Own).await;
                account.task_forward_cursor = account.task_forward_cursor.wrapping_add(1);
                if matches!(&result, Ok(Preparation::Ready(()))) {
                    account.client.account_db()?.delete_task_state(&key)?;
                    sent += 1;
                } else if !matches!(&result, Ok(Preparation::Deferred)) {
                    job.attempts += 1;
                    job.next_at = now.saturating_add(2_i64.pow(job.attempts.min(6)));
                    account.client.account_db()?.persist_actor_state(&key, &job)?;
                }
            } else {
                account.client.account_db()?.delete_task_state(&key)?;
            }
        }
        tokio::task::yield_now().await;
        if selected >= 2 {
            break;
        }
    }
    Ok(sent)
}
#[cfg(test)]
pub(in crate::bus) async fn send_control(
    account: &mut LocalBusAccountState,
    c: &Carrier,
    mode: Mode<'_>,
) -> Result<Preparation<()>, SdkError> {
    let thread = account
        .client
        .account_db()?
        .client_record("conversation", &c.conversation_id)?
        .ok_or_else(|| invalid("task conversation missing"))?;
    #[cfg(test)]
    if let Some(result) =
        forced_preparation(&thread, "task confirmation preparation deferred").await
    {
        return result;
    }
    let mut engine = priority_task_session_client(account).await?;
    let empty_delivered = BTreeSet::new();
    let mut timed_out_targets = BTreeSet::new();
    let result = await_preparation(
        Box::pin(async {
            prepare_tracked_with_policy(
                account,
                &mut engine,
                c,
                &thread,
                mode,
                PreparePolicy {
                    already_delivered: &empty_delivered,
                    interactive_timeouts: Some(&mut timed_out_targets),
                    turn_started: None,
                },
            )
            .await
            .map(|prepared| prepared.deliveries.into_iter().map(|(_, d)| d).collect::<Vec<_>>())
        }),
        "task confirmation preparation deferred",
    )
    .await;
    account.apply_session_metadata(engine);
    let Preparation::Ready(deliveries) = result? else {
        return Ok(Preparation::Deferred);
    };
    super::super::task_delivery::submit_until(
        account,
        deliveries,
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await?;
    Ok(Preparation::Ready(()))
}

pub(super) async fn direct_targets(
    account: &LocalBusAccountState,
    gateway: &GatewaySessionConfig,
    thread: &Value,
) -> Result<Vec<Target>, SdkError> {
    direct_targets_with_policy(account, gateway, thread, false).await
}

pub(super) async fn task_direct_targets(
    account: &LocalBusAccountState,
    gateway: &GatewaySessionConfig,
    thread: &Value,
) -> Result<Vec<Target>, SdkError> {
    direct_targets_with_policy(account, gateway, thread, true).await
}

async fn direct_targets_with_policy(
    account: &LocalBusAccountState,
    gateway: &GatewaySessionConfig,
    thread: &Value,
    bounded_manifest_worker: bool,
) -> Result<Vec<Target>, SdkError> {
    let client = &account.client;
    let input = direct_target_input(account, thread)?;
    let commitment = input.root.as_str();
    let federation = input.federation;
    let manifest = if let Some(prepared) = account.task_prepared_manifests.get(commitment) {
        prepared.clone()
    } else if account.task_prepared_only {
        return Err(SdkError::TaskManifestWorkerCapacity);
    } else {
        let caller = federation.as_ref().map(|route| route.target_node_id.as_str());
        let foreign = crate::client::recipient_home::foreign_target(client, commitment)?;
        if (foreign.is_some() || caller.is_some())
            && let Some(base) =
                crate::client::recipient_home::directory_base(client, commitment, caller, true)
                    .await?
        {
            let manifest = if bounded_manifest_worker {
                fetch_federated_manifest(&base, commitment).await?
            } else {
                client.peer_device_manifest(gateway, commitment).await?
            };
            client.persist_fetched_identity_directory(&manifest)?;
            manifest
        } else {
            client.cache_verified_device_manifest(gateway, commitment, "task_peer").await?
        }
    };
    direct_targets_from_manifest(account, thread, manifest)
}
pub(in crate::bus) struct DirectTargetInput {
    pub root: String,
    pub peer: String,
    pub federation: Option<LocalBusFederationRoute>,
}
pub(in crate::bus) fn direct_target_input(
    account: &LocalBusAccountState,
    thread: &Value,
) -> Result<DirectTargetInput, SdkError> {
    let client = &account.client;
    let local = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let ids = thread["participants"]
        .as_array()
        .ok_or_else(|| invalid("task direct participants missing"))?;
    let peers_ids = ids
        .iter()
        .filter_map(Value::as_str)
        .filter(|p| *p != local.principal_id)
        .collect::<Vec<_>>();
    if thread["kind"] != "direct"
        || peers_ids.len() != 1
        || !ids.iter().any(|p| p == &local.principal_id)
    {
        return Err(invalid("task direct conversation membership mismatch"));
    }
    let identity = client
        .account_db()?
        .client_record("identity", peers_ids[0])?
        .ok_or_else(|| invalid("task peer identity unavailable"))?;
    let commitment = identity["contact_identity_commitment"]
        .as_str()
        .ok_or_else(|| invalid("task peer root unavailable"))?;
    client.require_accepted_friend_link_for_dm_send(
        &local.principal_id,
        &account.principal_commitment,
        Some(peers_ids[0]),
        commitment,
    )?;
    let federation: Option<LocalBusFederationRoute> = thread["direct_route"]["federation"]
        .as_object()
        .map(|_| serde_json::from_value(thread["direct_route"]["federation"].clone()))
        .transpose()?;
    Ok(DirectTargetInput { root: commitment.to_owned(), peer: peers_ids[0].to_owned(), federation })
}
pub(in crate::bus) fn direct_targets_from_manifest(
    account: &LocalBusAccountState,
    thread: &Value,
    manifest: SdkDeviceManifestResponse,
) -> Result<Vec<Target>, SdkError> {
    let input = direct_target_input(account, thread)?;
    let client = &account.client;
    if manifest.principal_commitment != input.root {
        return Err(invalid("task peer root changed"));
    }
    if manifest.principal_id != input.peer {
        return Err(invalid("task peer principal changed"));
    }
    manifest
        .devices
        .into_iter()
        .map(|d| {
            Ok(Target {
                identity: client.device_identity_for_root(&d.principal_commitment, &d.device_id)?,
                device: d.device_id,
                delivery: d.target_delivery_id,
                federation: input.federation.clone(),
                own: false,
            })
        })
        .collect::<Result<_, SdkError>>()
}

pub(in crate::bus) async fn fetch_federated_manifest(
    url: &str,
    commitment: &str,
) -> Result<SdkDeviceManifestResponse, SdkError> {
    let url = url.to_owned();
    let commitment = commitment.to_owned();
    let flight_key = format!("{}/mvp1/device-manifest/{commitment}", url.trim_end_matches('/'));
    let guard = loop {
        match reserve_manifest_flight(&flight_key)? {
            ManifestReservation::Wait(flight) => {
                let notified = flight.complete.notified();
                if !flight.finished.load(Ordering::Acquire) {
                    notified.await;
                }
            }
            ManifestReservation::Start(guard) => break guard,
        }
    };
    // The platform resolver may keep this blocking worker alive after the
    // five-second caller deadline. Its flight guard remains owned by the
    // worker, and the global cap bounds those lingering DNS calls to four.
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        crate::client::contact::fetch_verified_device_manifest_from_url_bounded(
            &url,
            &commitment,
            TASK_PREPARATION_TIMEOUT,
        )
    })
    .await
    .map_err(|error| SdkError::LocalBus(format!("federated manifest worker failed: {error}")))?
}

pub(in crate::bus) async fn fetch_gateway_manifest(
    gateway: &GatewaySessionConfig,
    commitment: &str,
) -> Result<SdkDeviceManifestResponse, SdkError> {
    let base = gateway
        .prekey_http_url
        .clone()
        .unwrap_or_else(|| format!("gateway://{}", gateway.gateway_addr));
    let flight_key = format!("{}/mvp1/device-manifest/{commitment}", base.trim_end_matches('/'));
    let guard = loop {
        match reserve_manifest_flight(&flight_key)? {
            ManifestReservation::Wait(flight) => {
                let notified = flight.complete.notified();
                if !flight.finished.load(Ordering::Acquire) {
                    notified.await;
                }
            }
            ManifestReservation::Start(guard) => break guard,
        }
    };
    let result = crate::client::contact::fetch_verified_device_manifest(gateway, commitment).await;
    drop(guard);
    result
}

const MAX_MANIFEST_WORKERS: usize = 4;

struct ManifestFlight {
    complete: tokio::sync::Notify,
    finished: std::sync::atomic::AtomicBool,
}

enum ManifestReservation {
    Start(ManifestFlightGuard),
    Wait(Arc<ManifestFlight>),
}

struct ManifestFlightGuard {
    key: String,
    flight: Arc<ManifestFlight>,
}

impl Drop for ManifestFlightGuard {
    fn drop(&mut self) {
        finish_manifest_flight(&self.key, &self.flight);
    }
}

fn manifest_flights() -> &'static Mutex<std::collections::HashMap<String, Arc<ManifestFlight>>> {
    static FLIGHTS: OnceLock<Mutex<std::collections::HashMap<String, Arc<ManifestFlight>>>> =
        OnceLock::new();
    FLIGHTS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn manifest_worker_count() -> &'static AtomicUsize {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    &COUNT
}

fn reserve_manifest_flight(url: &str) -> Result<ManifestReservation, SdkError> {
    let mut flights = manifest_flights().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(flight) = flights.get(url) {
        return Ok(ManifestReservation::Wait(Arc::clone(flight)));
    }
    manifest_worker_count()
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < MAX_MANIFEST_WORKERS).then_some(count + 1)
        })
        .map_err(|_| SdkError::TaskManifestWorkerCapacity)?;
    let flight = Arc::new(ManifestFlight {
        complete: tokio::sync::Notify::new(),
        finished: std::sync::atomic::AtomicBool::new(false),
    });
    flights.insert(url.to_owned(), Arc::clone(&flight));
    Ok(ManifestReservation::Start(ManifestFlightGuard { key: url.to_owned(), flight }))
}

fn finish_manifest_flight(url: &str, flight: &Arc<ManifestFlight>) {
    let mut flights = manifest_flights().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if flights.get(url).is_some_and(|current| Arc::ptr_eq(current, flight)) {
        flights.remove(url);
        manifest_worker_count().fetch_sub(1, Ordering::AcqRel);
    }
    flight.finished.store(true, Ordering::Release);
    flight.complete.notify_waiters();
}

pub(super) async fn own_targets(
    account: &LocalBusAccountState,
    gateway: &GatewaySessionConfig,
) -> Result<Vec<Target>, SdkError> {
    let client = &account.client;
    let own = if let Some(prepared) =
        account.task_prepared_manifests.get(&account.principal_commitment)
    {
        prepared.clone()
    } else if account.task_prepared_only {
        return Err(SdkError::TaskManifestWorkerCapacity);
    } else {
        client
            .cache_verified_device_manifest(gateway, &account.principal_commitment, "task_own")
            .await?
    };
    own_targets_from_manifest(account, own)
}
fn own_targets_from_manifest(
    account: &LocalBusAccountState,
    own: SdkDeviceManifestResponse,
) -> Result<Vec<Target>, SdkError> {
    let client = &account.client;
    let local = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    if !own.devices.iter().any(|d| d.device_id == local.device_id) {
        return Err(invalid("task source device is not in the active manifest"));
    }
    own.devices
        .into_iter()
        .filter(|d| d.device_id != local.device_id)
        .map(|d| {
            Ok(Target {
                identity: client.device_identity_for_root(&d.principal_commitment, &d.device_id)?,
                device: d.device_id,
                delivery: d.target_delivery_id,
                federation: None,
                own: true,
            })
        })
        .collect::<Result<_, SdkError>>()
}

#[cfg(test)]
#[path = "task_transport_tests.rs"]
mod tests;

#[cfg(test)]
pub(in crate::bus) fn manifest_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub(crate) mod prepared;

pub(in crate::bus) fn prepare_task_inner(
    client: &RamfluxClient,
    message: &mut GatewayDirectMessage,
    body: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
    g::validation::scan_message("Task", body, g::registry::COMPILED_LAYER)
        .map_err(|_| invalid("typed Task required"))?;
    let task = g::Task::decode(body).map_err(|_| invalid("typed Task malformed"))?;
    message.message_id =
        format!("task/{}", ramflux_protocol::hash_base64url("ramflux.message.typed.Task.v1", body));
    let prepared = client.prepare_authored_content(
        message,
        &g::Content { value: Some(g::content::Value::Task(task)) },
    )?;
    Ok(zeroize::Zeroizing::new(prepared.wire.clone()))
}
