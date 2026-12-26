// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ordered own-copy network work with local ratchet and unchanged-row checkpoints.

use super::{
    GeneratedCopy, Target, Work, copy_id, finish_attempt, has_stage_headroom, is_capacity_exceeded,
    message_owner, pending_ordered, persist_work, sealed, state,
};
use crate::bus::connection_manager::{AccountWork, SessionContext};
use crate::client::{
    own_device_copy::{OwnCopyDraft, OwnMessageInput},
    routed::{SendMaterial, SendMaterialRequest},
};
use crate::prelude::{LocalBusAccountState, now_unix_timestamp};
use crate::{SdkDeviceManifestResponse, SdkError};
use ramflux_protocol::Envelope;
use tokio::sync::oneshot;
use zeroize::Zeroize;

pub(crate) struct Plan {
    key: String,
    work: Work,
    fingerprint: serde_json::Value,
    config: crate::SealingConfig,
    root: String,
    owner_trace: Option<(String, String)>,
    manifest: Option<SdkDeviceManifestResponse>,
    cached_manifest: bool,
}
pub(crate) struct DraftPlan {
    plan: Plan,
    draft: OwnCopyDraft,
    requests: Vec<SendMaterialRequest>,
}
pub(crate) struct SendPlan {
    plan: Plan,
    generated: Vec<(String, Envelope)>,
}
pub(crate) enum Prepared {
    Draft(Box<DraftPlan>),
    Send(Box<SendPlan>),
}
pub(crate) enum DraftOutcome {
    Ready(Prepared),
    Skipped,
    WaitingForSibling,
}
pub(crate) enum OwnCopyWork {
    Prepare {
        generation: u64,
        reply: oneshot::Sender<Result<Option<Plan>, SdkError>>,
    },
    Draft {
        generation: u64,
        plan: Box<Plan>,
        manifest: Box<Result<Option<SdkDeviceManifestResponse>, SdkError>>,
        reply: oneshot::Sender<Result<DraftOutcome, SdkError>>,
    },
    Seal {
        generation: u64,
        draft: Box<DraftPlan>,
        materials: Result<Vec<SendMaterial>, SdkError>,
        reply: oneshot::Sender<Result<Option<SendPlan>, SdkError>>,
    },
    Complete {
        generation: u64,
        plan: Box<SendPlan>,
        outcome: Result<Vec<String>, SdkError>,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
}
impl OwnCopyWork {
    pub(crate) fn generation(&self) -> u64 {
        match self {
            Self::Prepare { generation, .. }
            | Self::Draft { generation, .. }
            | Self::Seal { generation, .. }
            | Self::Complete { generation, .. } => *generation,
        }
    }
}
pub(crate) async fn run(
    context: SessionContext,
    writer: crate::bus::connection_manager::WorkSender,
) {
    let mut cancel = context.cancel.clone();
    let mut stopping = context.stopping_receiver();
    loop {
        if context.is_stopping() {
            break;
        }
        let result = pass(&context, &writer).await;
        if context.is_stopping() {
            break;
        }
        let failed = result.is_err();
        let active = match result {
            Ok(active) => active,
            Err(
                SdkError::NetworkingPending
                | SdkError::InboundPending(_)
                | SdkError::Transport(ramflux_transport::TransportError::ShutdownDraining),
            ) => {
                tracing::debug!("own-device message copy awaiting live self channel");
                false
            }
            Err(error) => {
                tracing::warn!(
                    error_code = crate::bus::io::local_bus_error_code(&error),
                    reason = error.diag_reason(),
                    %error,
                    "own-device message copy deferred"
                );
                false
            }
        };
        let delay =
            if active { std::time::Duration::from_millis(10) } else { context.network_wait() };
        tokio::select! {
            biased;
            _ = cancel.changed() => break,
            _ = stopping.changed() => break,
            () = tokio::time::sleep(delay) => {},
            () = context.courier_wake("own-device-copy"), if !failed => {},
        }
    }
}
async fn pass(
    context: &SessionContext,
    writer: &crate::bus::connection_manager::WorkSender,
) -> Result<bool, SdkError> {
    let generation = context.generation;
    let (reply, response) = oneshot::channel();
    send(writer, OwnCopyWork::Prepare { generation, reply }).await?;
    let Some(plan) = response.await.map_err(|_| stopped())?? else { return Ok(false) };
    deliver_plan(context, writer, plan).await
}
async fn deliver_plan(
    context: &SessionContext,
    writer: &crate::bus::connection_manager::WorkSender,
    mut plan: Plan,
) -> Result<bool, SdkError> {
    let generation = context.generation;
    let manifest = if sealed(&plan.work) {
        Ok(None)
    } else if let Some(manifest) = plan.manifest.take() {
        Ok(Some(manifest))
    } else {
        if context.is_stopping() {
            return Err(stopped());
        }
        let mut cancel = context.cancel.clone();
        let mut stopping = context.stopping_receiver();
        let path = format!("/mvp1/device-manifest/{}", plan.root);
        let started = std::time::Instant::now();
        let fetch = crate::prekey::sdk_gateway_get_json::<Option<SdkDeviceManifestResponse>>(
            &plan.config,
            &path,
        );
        let fetched = tokio::select! {
            biased;
            _ = cancel.changed() => return Err(stopped()),
            _ = stopping.changed() => return Err(stopped()),
            fetched = tokio::time::timeout(context.network_wait(), fetch) => {
                fetched.map_err(|_| stopped())?
            }
        };
        fetched
            .and_then(|manifest| {
                manifest
                    .ok_or_else(|| {
                        SdkError::InboundPending("own-device manifest unavailable".into())
                    })
                    .map(|manifest| manifest.fetched_from(started))
            })
            .map(Some)
    };
    // A retained packet needs no manifest refresh; the actor still rechecks its row.
    let (reply, response) = oneshot::channel();
    send(
        writer,
        OwnCopyWork::Draft {
            generation,
            plan: Box::new(plan),
            manifest: Box::new(manifest),
            reply,
        },
    )
    .await?;
    let prepared = match response.await.map_err(|_| stopped())?? {
        DraftOutcome::Ready(prepared) => prepared,
        DraftOutcome::Skipped => return Ok(true),
        DraftOutcome::WaitingForSibling => return Ok(false),
    };
    let plan = match prepared {
        Prepared::Send(plan) => *plan,
        Prepared::Draft(mut draft) => {
            let materials = fetch_draft_materials(context, &mut draft).await;
            let (reply, response) = oneshot::channel();
            send(writer, OwnCopyWork::Seal { generation, draft, materials, reply }).await?;
            let Some(plan) = response.await.map_err(|_| stopped())?? else { return Ok(true) };
            plan
        }
    };
    trace_owner_plan(&plan.plan, "submit");
    let outcome = fanout(context, &plan).await;
    trace_owner_plan(
        &plan.plan,
        if outcome.is_ok() { "submit_accepted" } else { "submit_deferred" },
    );
    let (reply, response) = oneshot::channel();
    send(writer, OwnCopyWork::Complete { generation, plan: Box::new(plan), outcome, reply })
        .await?;
    response.await.map_err(|_| stopped())??;
    Ok(true)
}

async fn fetch_draft_materials(
    context: &SessionContext,
    draft: &mut DraftPlan,
) -> Result<Vec<SendMaterial>, SdkError> {
    let mut cancel = context.cancel.clone();
    let mut stopping = context.stopping_receiver();
    let mut materials = Vec::new();
    let mut kept_indices = Vec::new();
    let mut failure = None;
    let broadcast = draft.plan.work.audience.is_none();
    for (index, request) in std::mem::take(&mut draft.requests).into_iter().enumerate() {
        if context.is_stopping() {
            return Err(stopped());
        }
        let shared_dm = request.dm.is_some();
        let fetched = tokio::select! {
            biased;
            _ = cancel.changed() => return Err(stopped()),
            _ = stopping.changed() => return Err(stopped()),
            fetched = tokio::time::timeout(
                context.network_wait(),
                crate::bus::couriers::pair_material::fetch(
                    context,
                    &draft.plan.config,
                    request,
                    crate::bus::connection_manager::CallClass::Bulk,
                ),
            ) => fetched.unwrap_or_else(|_| Err(stopped())),
        };
        match fetched {
            Ok(material) => {
                kept_indices.push(index);
                materials.push(material);
            }
            Err(error)
                if broadcast
                    && !shared_dm
                    && !matches!(
                        error,
                        SdkError::Transport(ramflux_transport::TransportError::ShutdownDraining)
                    ) =>
            {
                tracing::debug!(
                    target_index = index,
                    %error,
                    "skipping unreachable own-device sibling during broadcast material fetch"
                );
                if failure.is_none() {
                    failure = Some(error);
                }
            }
            Err(error) => {
                failure = Some(error);
                materials.clear();
                break;
            }
        }
    }
    if !materials.is_empty()
        && crate::RamfluxClient::retain_own_copy_targets(&mut draft.draft, &kept_indices)
    {
        failure = None;
    }
    if materials.is_empty() {
        Err(failure.unwrap_or(SdkError::NetworkingPending))
    } else {
        failure.map_or(Ok(materials), Err)
    }
}
async fn send(
    writer: &crate::bus::connection_manager::WorkSender,
    work: OwnCopyWork,
) -> Result<(), SdkError> {
    writer.send(AccountWork::OwnCopy(Box::new(work))).await.map_err(|_| stopped())
}
fn stopped() -> SdkError {
    ramflux_transport::TransportError::ShutdownDraining.into()
}

pub(crate) fn apply(account: &LocalBusAccountState, work: OwnCopyWork) {
    match work {
        OwnCopyWork::Prepare { reply, .. } => {
            if !reply.is_closed() {
                let _ = reply.send(prepare(account));
            }
        }
        OwnCopyWork::Draft { plan, manifest, reply, .. } => {
            if !reply.is_closed() {
                let _ = reply.send(draft(account, *plan, *manifest));
            }
        }
        OwnCopyWork::Seal { draft, materials, reply, .. } => {
            if !reply.is_closed() {
                let _ = reply.send(seal(account, *draft, materials));
            }
        }
        OwnCopyWork::Complete { plan, outcome, reply, .. } => {
            if !reply.is_closed() {
                let _ = reply.send(complete(account, &plan, outcome));
            }
        }
    }
}
fn finish(
    account: &LocalBusAccountState,
    key: &str,
    work: &Work,
    status: &str,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    db.write_transaction(|| {
        db.remove_actor_state(key)?;
        state(&account.client, work, status, false)
    })
}
fn reap_terminal_pending(
    account: &LocalBusAccountState,
    now: i64,
) -> Result<Vec<(String, Work)>, SdkError> {
    let mut live = Vec::new();
    for (key, work) in pending_ordered(&account.client, now)? {
        if work.intent.expiry() <= now
            || (!sealed(&work) && work.attempts >= 10)
            || copy_id(&account.client, &work.intent.id)? != work.intent.copy_id
        {
            finish(account, &key, &work, "failed")?;
            continue;
        }
        if !work.held
            && let Some(message) = message_owner(&work)
            && account.client.account_db()?.message_is_deleted(message)?
        {
            finish(account, &key, &work, "failed")?;
            continue;
        }
        if !work.held && !work.targets.is_empty() && work.targets.iter().all(Target::finished) {
            let status =
                if work.targets.iter().all(Target::acknowledged) { "submitted" } else { "failed" };
            finish(account, &key, &work, status)?;
            continue;
        }
        if !work.held
            && !sealed(&work)
            && work.local_manifest
            && work.audience.is_none()
            && !account.client.own_sent_has_siblings()?
        {
            finish(account, &key, &work, "not_needed")?;
            continue;
        }
        live.push((key, work));
    }
    Ok(live)
}

fn flush_deferred_under_headroom(account: &LocalBusAccountState, now: i64) -> Result<(), SdkError> {
    if has_stage_headroom(&account.client)? {
        crate::mls::group::flush_deferred_read_sync(&account.client)?;
    }
    if has_stage_headroom(&account.client)? {
        crate::client::voice_played::flush_deferred(&account.client)?;
    }
    if has_stage_headroom(&account.client)? {
        account.client.flush_deferred_read_through()?;
    }
    if has_stage_headroom(&account.client)? {
        account.client.flush_deferred_block_sync(now)?;
    }
    if has_stage_headroom(&account.client)? {
        account.client.flush_deferred_home_pins()?;
    }
    if has_stage_headroom(&account.client)? {
        account.client.flush_deferred_own_contacts(now)?;
    }
    if has_stage_headroom(&account.client)? {
        crate::client::agent_activity::flush_deferred(&account.client)?;
    }
    if has_stage_headroom(&account.client)?
        && let Err(error) = account.client.ensure_fanout_background()
    {
        if is_capacity_exceeded(&error) {
            tracing::debug!(
                %error,
                "background device label fanout deferred while own-device queue is full"
            );
        } else {
            return Err(error);
        }
    }
    Ok(())
}

fn prepare(account: &LocalBusAccountState) -> Result<Option<Plan>, SdkError> {
    let now = now_unix_timestamp();
    let mut live = reap_terminal_pending(account, now)?;
    let before_rows = account.client.account_db()?.own_copy_actor_usage(super::PREFIX)?.0;
    flush_deferred_under_headroom(account, now)?;
    let after_rows = account.client.account_db()?.own_copy_actor_usage(super::PREFIX)?.0;
    if live.is_empty() || after_rows > before_rows {
        live = pending_ordered(&account.client, now)?;
    }
    for (key, mut work) in live {
        if work.intent.expiry() <= now
            || (!sealed(&work) && work.attempts >= 10)
            || copy_id(&account.client, &work.intent.id)? != work.intent.copy_id
        {
            finish(account, &key, &work, "failed")?;
            continue;
        }
        if work.held {
            continue;
        }
        if let Some(message) = message_owner(&work)
            && account.client.account_db()?.message_is_deleted(message)?
        {
            finish(account, &key, &work, "failed")?;
            continue;
        }
        if !work.targets.is_empty() {
            if work.targets.iter().all(Target::finished) {
                let status = if work.targets.iter().all(Target::acknowledged) {
                    "submitted"
                } else {
                    "failed"
                };
                finish(account, &key, &work, status)?;
                continue;
            }
            if work.next_at > now || !work.targets.iter().any(|target| target.due(now)) {
                continue;
            }
        }
        if work.next_at > now {
            continue;
        }
        if sealed(&work) {
            work.next_at = now.saturating_add(2);
        } else {
            work.attempts += 1;
            work.next_at = now.saturating_add((1_i64 << work.attempts.min(6)).min(60));
        }
        account.client.account_db()?.persist_actor_state(&key, &work)?;
        // An explicit audience is one named sibling. An empty scan is the directory lagging
        // that sibling, not proof that the copy has nowhere to go. The attempt cap above
        // still ends the row.
        if !sealed(&work)
            && work.local_manifest
            && work.audience.is_none()
            && !account.client.own_sent_has_siblings()?
        {
            finish(account, &key, &work, "not_needed")?;
            continue;
        }
        // The cached own manifest is tried once; a retry fetches the node's current one.
        let manifest = if !sealed(&work) && work.local_manifest && work.attempts <= 1 {
            account.client.prepare_own_copy_manifest_refresh()?
        } else {
            None
        };
        let owner_trace = owner_trace(&work);
        return Ok(Some(Plan {
            fingerprint: serde_json::to_value(&work)?,
            work,
            key,
            root: account.client.surface_local_root_commitment()?,
            owner_trace,
            config: account.sealing_config()?,
            cached_manifest: manifest.is_some(),
            manifest,
        }));
    }
    Ok(None)
}
fn current(account: &LocalBusAccountState, plan: &Plan) -> Result<bool, SdkError> {
    let db = account.client.account_db()?;
    Ok(db.load_actor_state::<serde_json::Value>(&plan.key)?.as_ref() == Some(&plan.fingerprint)
        && !message_owner(&plan.work)
            .map(|id| db.message_is_deleted(id))
            .transpose()?
            .unwrap_or(false))
}
fn draft(
    account: &LocalBusAccountState,
    plan: Plan,
    manifest: Result<Option<SdkDeviceManifestResponse>, SdkError>,
) -> Result<DraftOutcome, SdkError> {
    if !current(account, &plan)? {
        return Ok(DraftOutcome::Skipped);
    }
    let Some(plan) = refresh_planned_block_broadcast(account, plan)? else {
        return Ok(DraftOutcome::Skipped);
    };
    if let Some(generated) = plan.work.generated.clone() {
        return Ok(match resume_generated(account, plan, generated)? {
            Some(plan) => DraftOutcome::Ready(Prepared::Send(Box::new(plan))),
            None => DraftOutcome::Skipped,
        });
    }
    let manifest = manifest?
        .ok_or_else(|| SdkError::InboundPending("own-device manifest unavailable".into()))?;
    let manifest = if plan.cached_manifest {
        let current = account.client.local_own_copy_manifest()?;
        if serde_json::to_value(&current)? != serde_json::to_value(&manifest)? {
            return Err(SdkError::InboundPending(
                "own-device local manifest changed during preparation".into(),
            ));
        }
        current
    } else {
        accept_own_copy_manifest(account, manifest, &plan.root)?
    };
    if let Some(target) = plan.work.audience.as_ref()
        && account.client.own_sibling_is_revoked(&plan.root, &target.device_id)?
    {
        finish(account, &plan.key, &plan.work, "failed")?;
        return Ok(DraftOutcome::Skipped);
    }
    let body = zeroize::Zeroizing::new(
        ramflux_protocol::decode_base64url(&plan.work.intent.body)
            .map_err(|_| SdkError::LocalBus("own-device intent encoding".into()))?,
    );
    let intent = &plan.work.intent;
    let prepared = account.client.prepare_own_copy_draft_for(
        &plan.config,
        OwnMessageInput {
            payload_kind: intent.payload_kind,
            id: &intent.id,
            created_at: intent.created_at,
            conversation: &intent.conversation,
            body: &body,
        },
        manifest,
        intent.expiry(),
        plan.work.audience.as_ref(),
    );
    let prepared = match prepared {
        Err(SdkError::InboundRejected(reason))
            if reason == crate::client::own_device_copy::TOO_LARGE =>
        {
            finish(account, &plan.key, &plan.work, "failed")?;
            return Ok(DraftOutcome::Skipped);
        }
        Err(SdkError::LocalBusRefused { ref code, .. }) if code == "PeerUpgradeRequired" => {
            tracing::debug!(
                key = %plan.key,
                "own-device copy awaiting sibling verified message layer"
            );
            return Ok(DraftOutcome::WaitingForSibling);
        }
        Err(SdkError::Crypto(ramflux_crypto::CryptoError::IdentityAuthority(ref detail)))
            if plan.work.audience.is_some() =>
        {
            tracing::debug!(
                key = %plan.key,
                %detail,
                "targeted own-device copy awaiting offline sibling lease renewal"
            );
            return Ok(DraftOutcome::WaitingForSibling);
        }
        result => result?,
    };
    let Some(mut draft) = prepared else {
        // A cached manifest can predate a sibling, and a native manifest omits a sync
        // sibling until that sibling publishes a prekey. Finishing not_needed is terminal.
        // An audience stays on the same retry. The attempt cap stops a sibling that never publishes.
        if plan.work.audience.is_some() || account.client.own_sent_has_siblings()? {
            return Ok(DraftOutcome::WaitingForSibling);
        }
        finish(account, &plan.key, &plan.work, "not_needed")?;
        return Ok(DraftOutcome::Skipped);
    };
    if let Some(target) = plan.work.audience.as_ref() {
        crate::RamfluxClient::restrict_own_copy_target(&mut draft, target)?;
    }
    let requests = account.client.own_copy_material_requests(&plan.config, &draft)?;
    Ok(DraftOutcome::Ready(Prepared::Draft(Box::new(DraftPlan { plan, draft, requests }))))
}
fn refresh_planned_block_broadcast(
    account: &LocalBusAccountState,
    plan: Plan,
) -> Result<Option<Plan>, SdkError> {
    if plan.work.generated.is_some() || plan.work.audience.is_some() {
        return Ok(Some(plan));
    }
    let refreshed = account
        .client
        .refresh_block_broadcast_for_seal(&plan.work.intent.conversation, now_unix_timestamp())?;
    if refreshed && !current(account, &plan)? {
        return Ok(None);
    }
    Ok(Some(plan))
}

pub(crate) fn accept_own_copy_manifest(
    account: &LocalBusAccountState,
    manifest: SdkDeviceManifestResponse,
    root: &str,
) -> Result<SdkDeviceManifestResponse, SdkError> {
    match account.client.accept_fetched_device_manifest(manifest, root, "own_device_message") {
        Ok(accepted) => Ok(accepted),
        Err(SdkError::Crypto(ramflux_crypto::CryptoError::IdentityAuthority(detail)))
            if (detail.contains("custody head is stale") || detail.contains("epoch rollback"))
                && matches!(account.client.own_account_anchor(), Ok(ref own) if own == root)
                && matches!(
                    crate::custody::network_now()
                        .and_then(|now| account.client.current_custody_authority(root, now)),
                    Ok(Some(_))
                ) =>
        {
            Err(SdkError::InboundPending("own-device manifest lagged local authority".into()))
        }
        Err(error) => Err(error),
    }
}
fn seal(
    account: &LocalBusAccountState,
    draft: DraftPlan,
    materials: Result<Vec<SendMaterial>, SdkError>,
) -> Result<Option<SendPlan>, SdkError> {
    let DraftPlan { plan, draft, .. } = draft;
    if !current(account, &plan)? {
        return Ok(None);
    }

    seal_generated(account, plan, draft, materials)
}

fn seal_generated(
    account: &LocalBusAccountState,
    mut plan: Plan,
    mut draft: crate::client::own_device_copy::OwnCopyDraft,
    materials: Result<Vec<SendMaterial>, SdkError>,
) -> Result<Option<SendPlan>, SdkError> {
    let result = account.client.seal_own_copy_generated_mut(&plan.config, &mut draft, materials?);
    let context_delivery = draft.packet.context_delivery.clone();
    let generated = match result {
        Err(SdkError::InboundRejected(reason))
            if reason == crate::client::own_device_copy::TOO_LARGE =>
        {
            finish(account, &plan.key, &plan.work, "failed")?;
            return Ok(None);
        }
        Err(SdkError::LocalBusRefused { ref code, .. }) if code == "PeerUpgradeRequired" => {
            tracing::debug!(
                key = %plan.key,
                "own-device seal deferred until sibling publishes required verified message layer"
            );
            return Err(SdkError::InboundPending(
                "own-device sibling layer declaration pending".into(),
            ));
        }
        result => result?,
    };
    trace_owner_plan(&plan, "seal");
    plan.work.context_delivery = context_delivery;
    plan.work.targets = generated
        .iter()
        .map(|(device, _)| Target::new(device.clone(), 0, now_unix_timestamp()))
        .collect();
    plan.work.generated = Some(
        generated
            .iter()
            .map(|(device, envelope)| GeneratedCopy {
                device: device.clone(),
                envelope: envelope.clone(),
            })
            .collect(),
    );
    plan.work.intent.body.zeroize();
    if !persist_work(&account.client, &plan.key, &plan.work)? {
        finish(account, &plan.key, &plan.work, "failed")?;
        return Ok(None);
    }
    plan.fingerprint = serde_json::to_value(&plan.work)?;
    persist_generated(account, plan, generated)
}

fn resume_generated(
    account: &LocalBusAccountState,
    mut plan: Plan,
    generated: Vec<GeneratedCopy>,
) -> Result<Option<SendPlan>, SdkError> {
    let now = now_unix_timestamp();
    if plan.work.targets.is_empty() {
        plan.work.targets = generated
            .iter()
            .map(|copy| Target::new(copy.device.clone(), plan.work.attempts, 0))
            .collect();
    }
    if plan.work.targets.iter().all(Target::finished) {
        let status =
            if plan.work.targets.iter().all(Target::acknowledged) { "submitted" } else { "failed" };
        finish(account, &plan.key, &plan.work, status)?;
        return Ok(None);
    }
    if !plan.work.targets.iter().any(|target| target.due(now)) {
        return Ok(None);
    }
    persist_generated(
        account,
        plan,
        generated.into_iter().map(|copy| (copy.device, copy.envelope)).collect(),
    )
}

fn persist_generated(
    account: &LocalBusAccountState,
    mut plan: Plan,
    generated: Vec<(String, Envelope)>,
) -> Result<Option<SendPlan>, SdkError> {
    let now = now_unix_timestamp();
    let due: Vec<String> = plan
        .work
        .targets
        .iter()
        .filter(|target| target.due(now))
        .map(|target| target.device().to_owned())
        .collect();
    for target in &mut plan.work.targets {
        target.charge(now);
    }
    if !persist_work(&account.client, &plan.key, &plan.work)? {
        finish(account, &plan.key, &plan.work, "failed")?;
        return Ok(None);
    }
    plan.fingerprint = serde_json::to_value(&plan.work)?;
    Ok(Some(SendPlan {
        plan,
        generated: generated
            .into_iter()
            .filter(|(device, _)| due.iter().any(|id| id == device))
            .collect(),
    }))
}

fn owner_trace(work: &Work) -> Option<(String, String)> {
    use prost::Message as _;
    use ramflux_protocol::message as g;
    if std::env::var_os("RAMFLUX_OWNER_CONTROL_TRACE").as_deref() != Some(std::ffi::OsStr::new("1"))
    {
        return None;
    }
    if work.intent.conversation != "own-group-control" {
        return None;
    }
    let bytes =
        zeroize::Zeroizing::new(ramflux_protocol::decode_base64url(&work.intent.body).ok()?);
    let control = g::Control::decode(bytes.as_slice()).ok()?;
    let Some(g::control::Payload::OwnGroup(control)) = control.payload else { return None };
    let request = match control.packet? {
        g::own_group_control::Packet::Request(request) => request,
        g::own_group_control::Packet::Reply(reply) => reply.request?,
        _ => return None,
    };
    Some((
        blake3::hash(request.operation_id.as_bytes()).to_hex().chars().take(12).collect(),
        blake3::hash(&request.group_id).to_hex().chars().take(12).collect(),
    ))
}

fn trace_owner_plan(plan: &Plan, stage: &'static str) {
    if let Some((operation, group)) = &plan.owner_trace {
        tracing::debug!(target: "ramflux_sdk::owner_control", operation, group, stage, "owner control transport");
    }
}

fn complete(
    account: &LocalBusAccountState,
    plan: &SendPlan,
    outcome: Result<Vec<String>, SdkError>,
) -> Result<(), SdkError> {
    if !current(account, &plan.plan)? {
        return Ok(());
    }
    let mut work = plan.plan.work.clone();
    finish_attempt(
        &account.client,
        &plan.plan.key,
        &mut work,
        outcome.as_ref().ok().map(Vec::as_slice),
        now_unix_timestamp(),
    )?;
    outcome.map(|_| ())
}

#[cfg(test)]
pub(crate) async fn drive_once(account: &mut LocalBusAccountState) -> Result<bool, SdkError> {
    let Some(plan) = prepare(account)? else {
        return Ok(false);
    };
    let client = account.session_client().await?;
    account.apply_session_metadata(client);
    let (writer, mut work) = crate::bus::connection_manager::WorkSender::channel(2);
    let context = account
        .connection
        .as_ref()
        .ok_or(SdkError::GatewaySessionNotEstablished)?
        .test_context_with_work(writer.clone());
    let pass = deliver_plan(&context, &writer, plan);
    tokio::pin!(pass);
    loop {
        tokio::select! {
            result=&mut pass=>return result,
            work=work.recv()=>{match work {
                Some(AccountWork::OwnCopy(work)) if work.generation()==context.generation=>apply(account,*work),
                Some(work)=>crate::bus::connection_manager::test_work::apply(account,work).await?,
                None=>return Err(stopped()),
            }
            }
        }
    }
}

async fn fanout(context: &SessionContext, plan: &SendPlan) -> Result<Vec<String>, SdkError> {
    fanout_generated(context, plan).await
}

async fn fanout_generated(
    context: &SessionContext,
    plan: &SendPlan,
) -> Result<Vec<String>, SdkError> {
    let mut cancel = context.cancel.clone();
    let mut stopping = context.stopping_receiver();
    let mut delivered = Vec::new();
    let mut failure = None;
    for (device, envelope) in &plan.generated {
        if context.is_stopping() {
            failure = failure.or_else(|| Some(stopped()));
            break;
        }
        let envelope = envelope.clone();
        let device = device.clone();
        let submitted = tokio::select! {
            biased;
            _ = cancel.changed() => {
                failure = failure.or_else(|| Some(stopped()));
                break;
            }
            _ = stopping.changed() => {
                failure = failure.or_else(|| Some(stopped()));
                break;
            }
            submitted = context.call(
                move |engine| {
                    Box::pin(async move {
                        engine.submit_envelope(envelope).await?;
                        Ok(device)
                    })
                },
                context.call_deadline(),
            ) => submitted,
        };
        match submitted {
            Ok(device) => delivered.push(device),
            Err(error) => {
                // The target stays unconfirmed, so the existing per-target retry parks it.
                tracing::warn!(%error, "own-device target copy deferred");
                let abort_remaining = context.is_stopping()
                    || matches!(
                        error,
                        SdkError::Transport(ramflux_transport::TransportError::ShutdownDraining)
                    );
                failure = failure.or(Some(error));
                if abort_remaining {
                    break;
                }
            }
        }
    }
    match failure {
        Some(error) if delivered.is_empty() => Err(error),
        _ => Ok(delivered),
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn own_copy_prepare_does_not_double_charge_target_budget() -> Result<(), SdkError> {
        use crate::client::native_test_support::{Fixture as Native, bus as native_bus};
        // A native account with one enrolled sibling: the own copy has a real target.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (account, sibling) = runtime
            .block_on(async {
                let mut account = Native::with_device("sender", "phone").await?.into_bus();
                let sibling =
                    Box::pin(native_bus::sibling(&mut account, "sender-laptop", "laptop")).await?;
                Ok::<_, Box<dyn std::error::Error>>((account, sibling))
            })
            .map_err(|error| SdkError::LocalBus(error.to_string()))?;
        super::super::stage(
            &account.client,
            OwnMessageInput {
                payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                id: "copy",
                created_at: now_unix_timestamp(),
                conversation: "thread",
                body: b"body",
            },
            None,
        )?;
        let plan =
            prepare(&account)?.ok_or_else(|| SdkError::LocalBus("missing own-copy plan".into()))?;
        assert_eq!(plan.work.attempts, 1, "preparation has its own budget");
        let mut target = Target::new("sibling".into(), 0, 0);
        for attempt in 0..10 {
            assert!(!target.finished());
            target.charge(attempt * 60);
        }
        assert!(target.finished());
        assert_eq!(serde_json::to_value(&target)?["attempts"], 10);
        let key = plan.key;
        for attempts in 2..=10 {
            let mut work: Work =
                account.client.account_db()?.load_actor_state(&key)?.ok_or_else(stopped)?;
            work.next_at = 0;
            account.client.account_db()?.persist_actor_state(&key, &work)?;
            let plan = prepare(&account)?.ok_or_else(stopped)?;
            assert_eq!(plan.work.attempts, attempts);
            assert!(
                plan.work.next_at
                    >= now_unix_timestamp().saturating_add((1_i64 << attempts.min(6)).min(60) - 1)
            );
        }
        assert!(prepare(&account)?.is_none());
        assert!(!account.client.account_db()?.actor_state_exists(&key)?);
        drop(sibling);
        drop(account);
        Ok(())
    }

    fn sample_own_copy_envelope(tag: &str, payload_len: usize) -> Envelope {
        use ramflux_protocol::{DeliveryClass, Ext, Priority, SignatureAlg, SignedFields};
        Envelope {
            schema: "ramflux.envelope".to_owned(),
            version: 1,
            domain: "ramflux.message.v1".to_owned(),
            ext: Ext::default(),
            signed: SignedFields {
                signing_key_id: "dev-0#1".to_owned(),
                signature_alg: SignatureAlg::Ed25519,
                signature: "sig".to_owned(),
            },
            envelope_id: format!("env-{tag}"),
            source_principal_id: "sender-pq".to_owned(),
            source_device_id: "dev-0".to_owned(),
            target_delivery_id: format!("dev-{tag}"),
            routing_set_id: None,
            delivery_class: DeliveryClass::Message,
            priority: Priority::Normal,
            ttl: 3600,
            created_at: 1_700_000_000,
            encrypted_payload: "x".repeat(payload_len),
            payload_hash: "hash".to_owned(),
            delivery_mode: None,
            collapse_tag: None,
            report_commitment: None,
        }
    }

    fn populate_seven_sibling_generated(
        plan: &mut Plan,
        payload_len: usize,
    ) -> Vec<(String, Envelope)> {
        let envelopes: Vec<(String, Envelope)> = (1..=7)
            .map(|idx| {
                (format!("sib-{idx}"), sample_own_copy_envelope(&idx.to_string(), payload_len))
            })
            .collect();
        plan.work.targets =
            envelopes.iter().map(|(dev, _)| Target::new(dev.clone(), 0, 0)).collect();
        plan.work.generated = Some(
            envelopes
                .iter()
                .map(|(dev, env)| GeneratedCopy { device: dev.clone(), envelope: env.clone() })
                .collect(),
        );
        envelopes
    }

    #[test]
    fn own_copy_persist_generated_accepts_born_pq_8dev_burst_and_retires_over_budget_row()
    -> Result<(), SdkError> {
        use crate::client::native_test_support::{Fixture as Native, bus as native_bus};

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (account, sibling) = runtime
            .block_on(async {
                let mut account = Native::with_device("sender-pq", "phone").await?.into_bus();
                let sibling =
                    Box::pin(native_bus::sibling(&mut account, "sender-pq-laptop", "laptop"))
                        .await?;
                Ok::<_, Box<dyn std::error::Error>>((account, sibling))
            })
            .map_err(|error| SdkError::LocalBus(error.to_string()))?;

        // Positive proof: ~10.5 MiB 7-sibling Born-PQ row (> old 8 MiB, <= 64 MiB) fits.
        super::super::stage(
            &account.client,
            OwnMessageInput {
                payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                id: "copy-pq-burst",
                created_at: now_unix_timestamp(),
                conversation: "thread-pq",
                body: b"born-pq-body",
            },
            Some(("message", "msg-pq-burst")),
        )?;
        let mut burst_plan = prepare(&account)?
            .ok_or_else(|| SdkError::LocalBus("missing burst own-copy plan".into()))?;
        let burst_key = burst_plan.key.clone();
        let seven_envelopes = populate_seven_sibling_generated(&mut burst_plan, 1_500_000);
        assert!(persist_work(&account.client, &burst_key, &burst_plan.work)?);
        let send_plan = persist_generated(&account, burst_plan, seven_envelopes)?
            .ok_or_else(|| SdkError::LocalBus("expected SendPlan under 64 MiB budget".into()))?;
        assert_eq!(send_plan.generated.len(), 7);
        account.client.account_db()?.remove_actor_state(&burst_key)?;

        // Negative control: > 64 MiB generated row retires as "failed" without wedging tail.
        for (id, body, msg, offset) in [
            ("copy-over-budget", &b"over-budget"[..], "msg-over-budget", 0),
            ("copy-healthy-tail", &b"tail-ok"[..], "msg-healthy-tail", 1),
        ] {
            super::super::stage(
                &account.client,
                OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                    id,
                    created_at: now_unix_timestamp().saturating_add(offset),
                    conversation: "thread-pq",
                    body,
                },
                Some(("message", msg)),
            )?;
        }
        let mut over_plan = prepare(&account)?
            .ok_or_else(|| SdkError::LocalBus("missing over-budget own-copy plan".into()))?;
        let over_key = over_plan.key.clone();
        let huge_envelopes = populate_seven_sibling_generated(&mut over_plan, 10_000_000);
        assert!(persist_generated(&account, over_plan, huge_envelopes)?.is_none());
        assert!(!account.client.account_db()?.actor_state_exists(&over_key)?);
        let owner_record = account
            .client
            .account_db()?
            .client_record("message", "msg-over-budget")?
            .ok_or_else(|| SdkError::LocalBus("missing message owner record".into()))?;
        assert_eq!(owner_record["own_device_copy_state"], serde_json::json!("failed"));
        let tail_plan = prepare(&account)?
            .ok_or_else(|| SdkError::LocalBus("healthy tail row wedged".into()))?;
        assert_eq!(tail_plan.work.intent.id, "copy-healthy-tail");
        drop(sibling);
        drop(account);
        Ok(())
    }

    type FrameFuture<'a, T> = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<T, ramflux_transport::TransportError>>
                + Send
                + 'a,
        >,
    >;

    struct CancelOnSecondGateway {
        last: Option<crate::gateway::GatewayClientFrame>,
        submitted: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        entered_second: std::sync::Arc<tokio::sync::Notify>,
    }

    impl ramflux_transport::GatewaySessionFrameSink for CancelOnSecondGateway {
        fn send_frame<'a>(&'a mut self, bytes: &'a [u8]) -> FrameFuture<'a, ()> {
            Box::pin(async move {
                let frame: crate::gateway::GatewayClientFrame = serde_json::from_slice(bytes)
                    .map_err(|err| ramflux_transport::TransportError::Quic(err.to_string()))?;
                if let crate::gateway::GatewayClientFrame::Submit { submit } = &frame {
                    self.submitted
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(submit.envelope.target_delivery_id.clone());
                }
                self.last = Some(frame);
                Ok(())
            })
        }

        fn finish(&mut self) -> Result<(), ramflux_transport::TransportError> {
            Ok(())
        }
    }

    impl ramflux_transport::GatewaySessionFrameSource for CancelOnSecondGateway {
        fn recv_idle_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
            Box::pin(std::future::pending())
        }

        fn recv_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
            Box::pin(async move {
                let Some(crate::gateway::GatewayClientFrame::Submit { submit }) = self.last.take()
                else {
                    return Err(ramflux_transport::TransportError::Quic(
                        "test: unexpected client frame".into(),
                    ));
                };
                let count =
                    self.submitted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len();
                if count >= 2 {
                    self.entered_second.notify_one();
                    return std::future::pending().await;
                }
                serde_json::to_vec(&crate::gateway::GatewayServerFrame::Deliver {
                    entry: crate::gateway::GatewayInboxEntry {
                        forwarded: false,
                        inbox_seq: 1,
                        target_delivery_id: submit.envelope.target_delivery_id.clone(),
                        envelope: submit.envelope,
                    },
                })
                .map_err(|err| ramflux_transport::TransportError::Quic(err.to_string()))
            })
        }
    }

    fn seed_three_sibling_generated_row(
        account: &LocalBusAccountState,
    ) -> Result<String, SdkError> {
        super::super::stage(
            &account.client,
            OwnMessageInput {
                payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                id: "copy-cancel-mid",
                created_at: now_unix_timestamp(),
                conversation: "thread-cancel",
                body: b"mid-fanout",
            },
            Some(("message", "msg-cancel-mid")),
        )?;
        let key =
            format!("{}{}", super::super::PREFIX, copy_id(&account.client, "copy-cancel-mid")?);
        let mut seeded: Work = account
            .client
            .account_db()?
            .load_actor_state(&key)?
            .ok_or_else(|| SdkError::LocalBus("missing staged work".into()))?;
        let envelopes: Vec<(String, Envelope)> = (1..=3)
            .map(|idx| (format!("sib-{idx}"), sample_own_copy_envelope(&idx.to_string(), 64)))
            .collect();
        seeded.targets = envelopes.iter().map(|(dev, _)| Target::new(dev.clone(), 0, 0)).collect();
        seeded.generated = Some(
            envelopes
                .into_iter()
                .map(|(device, envelope)| GeneratedCopy { device, envelope })
                .collect(),
        );
        account.client.account_db()?.persist_actor_state(&key, &seeded)?;
        Ok(key)
    }

    #[tokio::test(start_paused = true)]
    async fn run_background_mid_fanout_cancellation_persists_delivered_sibling_and_aborts_rest()
    -> Result<(), SdkError> {
        use crate::client::native_test_support::{Fixture as Native, bus as native_bus};

        let mut account = Native::with_device("sender-cancel", "phone")
            .await
            .map_err(|err| SdkError::LocalBus(err.to_string()))?
            .into_bus();
        let sibling = Box::pin(native_bus::sibling(&mut account, "sender-cancel-laptop", "laptop"))
            .await
            .map_err(|err| SdkError::LocalBus(err.to_string()))?;

        let submitted = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let entered_second = std::sync::Arc::new(tokio::sync::Notify::new());
        let gateway = CancelOnSecondGateway {
            last: None,
            submitted: std::sync::Arc::clone(&submitted),
            entered_second: std::sync::Arc::clone(&entered_second),
        };
        account.install_test_session(crate::GatewaySessionEngine::with_test_transport(
            account.gateway_config.clone(),
            Box::new(gateway),
        ));
        let client = account.session_client().await?;
        account.apply_session_metadata(client);
        let key = seed_three_sibling_generated_row(&account)?;

        let (writer, mut work_rx) = crate::bus::connection_manager::WorkSender::channel(4);
        let mut context = account
            .connection
            .as_ref()
            .ok_or(SdkError::GatewaySessionNotEstablished)?
            .test_context_with_work(writer.clone());
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        context.cancel = cancel_rx;

        let runner = run(context.clone(), writer);
        tokio::pin!(runner);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut cancel_armed = true;
            loop {
                tokio::select! {
                    () = &mut runner => break,
                    () = entered_second.notified(), if cancel_armed => {
                        cancel_armed = false;
                        cancel_tx.send_replace(true);
                    }
                    item = work_rx.recv() => match item {
                        Some(AccountWork::OwnCopy(work)) if work.generation() == context.generation => {
                            apply(&account, *work);
                        }
                        Some(other) => {
                            crate::bus::connection_manager::test_work::apply(&mut account, other).await?;
                        }
                        None => return Err(stopped()),
                    },
                }
            }
            Ok::<_, SdkError>(())
        })
        .await
        .map_err(|_| SdkError::LocalBus("test: mid-fanout cancellation timed out".into()))??;

        let attempted = submitted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        assert_eq!(attempted, vec!["dev-1".to_owned(), "dev-2".to_owned()]);
        let persisted: Work =
            account.client.account_db()?.load_actor_state(&key)?.ok_or_else(|| {
                SdkError::LocalBus("partial fanout row must stay persisted".into())
            })?;
        assert!(persisted.targets[0].acknowledged());
        assert!(!persisted.targets[1].acknowledged() && !persisted.targets[2].acknowledged());
        drop(sibling);
        drop(account);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn prepare_breaks_full_256_queue_deadlock_prunes_expired_rows_and_stages_pending_device_label()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::device_label::pairing_declaration;
        use crate::client::native_test_support::{Fixture as Native, bus as native_bus};

        let mut account = Native::with_device("deadlock-owner", "phone").await?.into_bus();
        let sibling =
            Box::pin(native_bus::sibling(&mut account, "deadlock-laptop", "laptop")).await?;
        let now = now_unix_timestamp();

        // Install a signed device label, then remove its initial send row & status so it is
        // unstaged ("unknown") and waiting for background ensure_fanout when headroom opens.
        let root = account.client.account_index()?.root().to_path_buf();
        let local_account_id = account.client.account_db()?.local_account_id.clone();
        let decl = pairing_declaration(
            "device.pair.begin",
            &serde_json::json!({"device_label": "Owner Mac", "platform": "macos"}),
        )?
        .ok_or("declaration parsed")?;
        decl.persist(&root, &local_account_id)?;
        account.client.accept_pairing_declaration(&root, &local_account_id, None)?;
        let db = account.client.account_db()?;
        let label_keys = db.actor_state_keys(super::super::PREFIX)?;
        assert_eq!(label_keys.len(), 1, "initial label staged 1 row");
        for key in label_keys {
            if let Some(cid) = key.strip_prefix(super::super::PREFIX) {
                db.remove_actor_state(&format!("own-device/status/{cid}"))?;
            }
            db.remove_actor_state(&key)?;
        }
        assert_eq!(db.own_copy_actor_usage(super::super::PREFIX)?.0, 0);

        // Fill own-device/send/ to MAX_PENDING (256): 8 expired rows + 248 live due rows.
        let ttl = i64::from(account.client.content_ttl()?);
        for slot in 0..8_u32 {
            super::super::stage(
                &account.client,
                OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                    id: &format!("expired-{slot}"),
                    created_at: now.saturating_sub(ttl).saturating_sub(60),
                    conversation: "dm:deadlock-expired",
                    body: b"expired-payload",
                },
                None,
            )?;
        }
        for slot in 8..super::super::MAX_PENDING {
            super::super::stage(
                &account.client,
                OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                    id: &format!("live-{slot}"),
                    created_at: now,
                    conversation: "dm:deadlock-live",
                    body: b"live-payload",
                },
                None,
            )?;
        }
        assert_eq!(
            db.own_copy_actor_usage(super::super::PREFIX)?.0,
            u64::from(super::super::MAX_PENDING)
        );

        // Negative control: queue cap itself remains strictly enforced at 256.
        let overflow = super::super::stage(
            &account.client,
            OwnMessageInput {
                payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                id: "overflow-257",
                created_at: now,
                conversation: "dm:deadlock-live",
                body: b"overflow",
            },
            None,
        );
        assert!(
            overflow.as_ref().is_err_and(super::super::is_capacity_exceeded),
            "257th stage must still fail with capacity exceeded"
        );

        // Positive control: OwnCopyWork::Prepare reaps the 8 expired rows (256 -> 248),
        // best-effort stages the pending device_label (248 -> 249 < 256), and plans a live row
        // without failing with `own-device retry capacity exceeded`.
        let (reply_tx, reply_rx) = oneshot::channel();
        apply(&account, OwnCopyWork::Prepare { generation: 1, reply: reply_tx });
        let planned = reply_rx.await??;
        assert!(planned.is_some(), "prepare must return a live delivery plan");
        let remaining_rows = db.own_copy_actor_usage(super::super::PREFIX)?.0;
        assert_eq!(
            remaining_rows, 249,
            "8 expired rows reaped + 1 pending device label staged must bring queue to 249 (< 256)"
        );
        assert!(remaining_rows < u64::from(super::super::MAX_PENDING));

        drop(sibling);
        drop(account);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn exhausted_failed_device_label_is_not_requeued_by_periodic_background_prepare_ticks()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::device_label::pairing_declaration;
        use crate::client::native_test_support::{Fixture as Native, bus as native_bus};

        let mut account = Native::with_device("label-exhaust-owner", "phone").await?.into_bus();
        let sibling =
            Box::pin(native_bus::sibling(&mut account, "label-exhaust-laptop", "laptop")).await?;

        let root = account.client.account_index()?.root().to_path_buf();
        let local_account_id = account.client.account_db()?.local_account_id.clone();
        let decl = pairing_declaration(
            "device.pair.begin",
            &serde_json::json!({"device_label": "Primary Phone", "platform": "ios"}),
        )?
        .ok_or("declaration parsed")?;
        decl.persist(&root, &local_account_id)?;
        account.client.accept_pairing_declaration(&root, &local_account_id, None)?;

        let db = account.client.account_db()?;
        let keys = db.actor_state_keys(super::super::PREFIX)?;
        assert_eq!(keys.len(), 1);
        let label_key = keys.first().ok_or("label send key")?.clone();
        let mut work: Work = db.load_actor_state(&label_key)?.ok_or("label work")?;
        let label_intent_id = work.intent.id.clone();
        work.attempts = 10;
        work.next_at = 0;
        db.persist_actor_state(&label_key, &work)?;

        // Tick 1: 10-attempt exhausted unsealed label transitions to terminal "failed" and leaves send/.
        let plan_1 = prepare(&account)?;
        assert!(plan_1.is_none());
        assert_eq!(db.own_copy_actor_usage(super::super::PREFIX)?.0, 0);
        assert_eq!(super::super::status(&account.client, &label_intent_id)?, "failed");

        // Ticks 2..=4 (simulating repeated 6s background courier passes while sibling stays offline):
        // must NOT clear "failed" or re-stuff the exhausted label back into own-device/send/.
        for _ in 0..3_u8 {
            let tick_plan = prepare(&account)?;
            assert!(tick_plan.is_none(), "exhausted offline-sibling label must not re-plan");
            assert_eq!(
                db.own_copy_actor_usage(super::super::PREFIX)?.0,
                0,
                "periodic background prepare must never re-flood failed device_label rows"
            );
            assert_eq!(super::super::status(&account.client, &label_intent_id)?, "failed");
        }

        // Recovery control: an explicit user rename signs a fresh record and stages cleanly.
        let local_device = account.client.owned_device_identity()?.device_id().to_owned();
        account.client.rename_device(&local_device, "Renamed Phone")?;
        assert_eq!(
            db.own_copy_actor_usage(super::super::PREFIX)?.0,
            1,
            "explicit rename_device must stage the new signed label signature"
        );

        drop(sibling);
        drop(account);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_block_and_contact_removal_flush_once_full_own_device_queue_opens_headroom()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::native_test_support::{Fixture as Native, bus as native_bus};
        use crate::client::own_device_copy::OwnMessageInput;

        let mut account = Native::with_device("contact-defer-owner", "phone").await?.into_bus();
        let sibling =
            Box::pin(native_bus::sibling(&mut account, "contact-defer-laptop", "laptop")).await?;
        let blocked_peer = Native::with_device("contact-defer-peer", "peer-phone").await?;
        let removed_peer = Native::with_device("contact-defer-peer2", "peer2-phone").await?;
        let own_root = account.client.own_account_anchor()?;
        let blocked_root = blocked_peer.client.own_account_anchor()?;
        let removed_root = removed_peer.client.own_account_anchor()?;
        account.client.establish_friend_link("link-block", &own_root, &blocked_root)?;
        account.client.establish_friend_link("link-remove", &own_root, &removed_root)?;

        let now = now_unix_timestamp();
        let ttl = i64::from(account.client.content_ttl()?);
        for slot in 0..4_u32 {
            super::super::stage(
                &account.client,
                OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                    id: &format!("exp-contact-{slot}"),
                    created_at: now.saturating_sub(ttl).saturating_sub(60),
                    conversation: "dm:exp-contact",
                    body: b"expired",
                },
                None,
            )?;
        }
        for slot in 4..super::super::MAX_PENDING {
            super::super::stage_held(
                &account.client,
                OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                    id: &format!("held-contact-{slot}"),
                    created_at: now,
                    conversation: "dm:held-contact",
                    body: b"held",
                },
                &format!("held-msg-{slot}"),
            )?;
        }
        let db = account.client.account_db()?;
        assert_eq!(
            db.own_copy_actor_usage(super::super::PREFIX)?.0,
            u64::from(super::super::MAX_PENDING)
        );

        let blocked = account.client.block_friend_link("link-block")?;
        assert!(blocked.blocked);
        let removed = account.client.remove_friend_link("link-remove", "both")?;
        assert_eq!(removed.state, "removed");
        assert_eq!(db.load_actor_state::<bool>("own-device/deferred-block-sync")?, Some(true));
        assert_eq!(db.load_actor_state::<bool>("own-device/deferred-contact-sync")?, Some(true));

        // Prepare reaps 4 expired rows, flushes both deferred block-sync and contact tombstones,
        // reloads `live` despite the remaining 252 rows being `held`, and plans a newly flushed row!
        let planned = prepare(&account)?;
        assert!(
            planned.is_some(),
            "prepare must reload live and plan newly flushed deferred sync rows even when existing live rows are held"
        );
        assert!(db.load_actor_state::<bool>("own-device/deferred-block-sync")?.is_none());
        assert!(db.load_actor_state::<bool>("own-device/deferred-contact-sync")?.is_none());

        drop(removed_peer);
        drop(blocked_peer);
        drop(sibling);
        drop(account);
        Ok(())
    }
}
