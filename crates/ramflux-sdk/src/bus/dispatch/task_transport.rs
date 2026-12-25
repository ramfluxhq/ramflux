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
    let mut engine = account.session_client().await?;
    let result = Box::pin(prepare(account, &mut engine, c, &thread, Mode::Event)).await;
    account.apply_session_metadata(engine);
    let deliveries = result?;
    let response = account.client.account_db()?.write_transaction(|| {
        let local = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let mut authored = GatewayDirectMessage {
            conversation_id: c.conversation_id.clone(), message_id: c.message_id.clone(),
            envelope_id: crate::new_surface_message_id()?, source_principal_id: local.principal_id.clone(),
            sender_id: local.device_id.clone(), recipient_device_id: Some(local.device_id.clone()),
            recipient_principal_commitment: Some(account.client.own_account_anchor()?),
            target_delivery_id: account.target_delivery_id.clone(), encrypted_body: Vec::new(),
            created_at: now_unix_timestamp(), ttl: account.client.content_ttl()?,
        };
        let exact = prepare_task_inner(&account.client, &mut authored, &c.bytes()?)?;
        let timeline = &authored.message_id;
        let outcome = account.client.project_task_message(&Delivery {
            conversation: &c.conversation_id,
            message: timeline,
            principal: &c.principal_id,
            device: &c.device_id,
            at: authored.created_at,
        }, &c.bytes()?)?.ok_or_else(|| invalid("task projection absent"))?;
        if !outcome.accepted && !outcome.pending {
            return Err(crate::task_refusal::refused(outcome.reason_code.unwrap_or(crate::TaskRefusalCode::InvalidEvent),outcome.reject.unwrap_or_else(|| "task rejected".into())));
        }
        account.client.project_authored_message(&authored, &exact, &[])?;
        account.client.set_task_delivery_state(&c.conversation_id,c.event()?.event().task_id(),"sending",None)?;
        Ok(json!({"accepted":outcome.accepted,"pending":outcome.pending,"task_id":c.event()?.event().task_id(),"message_id":authored.message_id,"delivery_state":"submitted","actor_kind":crate::client::task::carrier_actor_kind(&account.client, c),"actor_kind_verified":crate::client::task::carrier_kind_verified(&account.client, c)}))
    })?;
    if let Err(error) = Box::pin(super::super::task_delivery::submit_all(account, deliveries)).await
    {
        account.client.set_task_delivery_state(
            &c.conversation_id,
            c.event()?.event().task_id(),
            "failed",
            Some("task_transport_error"),
        )?;
        return Err(error);
    }
    account.client.set_task_delivery_state(
        &c.conversation_id,
        c.event()?.event().task_id(),
        "submitted",
        None,
    )?;
    Ok(response)
}
#[derive(Clone, Copy)]
pub(crate) enum Mode<'a> {
    Event,
    Ack(&'a crate::client::task::control::Ack),
    Own,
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
    if matches!(mode, Mode::Ack(_)) {
        peers.sort_by_key(|target| target.device != c.device_id);
    }
    Ok(peers)
}

pub(super) async fn prepare(
    account: &LocalBusAccountState,
    engine: &mut impl GatewaySessionAccess,
    c: &Carrier,
    thread: &Value,
    mode: Mode<'_>,
) -> Result<Vec<SealedDelivery>, SdkError> {
    let client = &account.client;
    let local = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let mut own_targets = own_targets(account, engine.config()).await?;
    require_direct(thread)?;
    let mut peers = mode_peers(account, engine.config(), thread, c, mode).await?;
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
        let state =
            client.task_history(&c.conversation_id, c.event()?.event().task_id())?.state()?;
        let task = state.task().ok_or_else(|| invalid("task not found"))?;
        let ramflux_protocol::TaskEventBody::Resolve(resolution) = c.event()?.event().clone()
        else {
            return Err(invalid("task resolve expected"));
        };
        let (executor, _) = client
            .task_history(&c.conversation_id, &task.task_id)?
            .intervention_source(&resolution.step_id, &resolution.target)?;
        peers.retain(|target| target.device == executor);
        if peers.is_empty() && executor != local.device_id {
            return Err(invalid("task executor has no active delivery route"));
        }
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
    let mut deliveries = Vec::new();
    let peer_expected = peers.len();
    let mut peer_sealed = 0usize;
    let mut first_peer_error = None;
    for target in own_targets {
        let route = delivery_route(&target, control, original_own_event);
        for page in own_packet.as_ref().ok_or_else(|| invalid("own task pages missing"))? {
            match seal(account, engine, &target, &c.conversation_id, page, route.clone()).await {
                Ok(delivery) => deliveries.push(delivery),
                Err(error) => {
                    tracing::debug!(
                        device = %target.device,
                        %error,
                        "task fanout skipped unreachable own sibling target"
                    );
                }
            }
        }
    }
    for target in peers {
        let route = delivery_route(&target, control, original_own_event);
        match seal(account, engine, &target, &c.conversation_id, &task_body, route).await {
            Ok(delivery) => {
                peer_sealed += 1;
                deliveries.push(delivery);
            }
            Err(error) => {
                tracing::debug!(
                    device = %target.device,
                    %error,
                    "task fanout skipped unreachable peer sibling target"
                );
                first_peer_error.get_or_insert(error);
            }
        }
    }
    if peer_expected > 0
        && peer_sealed == 0
        && let Some(error) = first_peer_error
    {
        return Err(error);
    }
    Ok(deliveries)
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
    let mut sent = 0;
    let mut jobs =
        account.client.account_db()?.task_record_page::<AckJob>("task/ack/", "task/ack/", 65)?;
    jobs.sort_by(|left, right| left.0.cmp(&right.0));
    rotate_to_cursor(&mut jobs, account.task_ack_cursor);
    for (key, mut job) in jobs.into_iter().filter(|(_, j)| j.next_at <= now).take(2) {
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
async fn drain_forwards(account: &mut LocalBusAccountState, now: i64) -> Result<usize, SdkError> {
    use crate::client::task::control::ForwardJob;
    let mut sent = 0;
    let mut jobs = account.client.account_db()?.task_record_page::<ForwardJob>(
        "task/forward/",
        "task/forward/",
        65,
    )?;
    jobs.sort_by(|left, right| left.0.cmp(&right.0));
    rotate_to_cursor(&mut jobs, account.task_forward_cursor);
    for (key, mut job) in jobs.into_iter().filter(|(_, j)| j.next_at <= now).take(2) {
        if job.attempts >= 8 || now.saturating_sub(job.created_at) > 600 {
            account.client.account_db()?.delete_task_state(&key)?;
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
        tokio::task::yield_now().await;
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
    let mut engine = account.session_client().await?;
    let result = await_preparation(
        Box::pin(prepare(account, &mut engine, c, &thread, mode)),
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
