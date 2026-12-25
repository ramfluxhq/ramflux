// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded independent task sends after manifest preparation; every commit returns to the writer.

use super::{
    Failure, Item, JobRow, Preparation, charge, conflict_terminal, manifest_request_keys, queue,
    stop_class,
};
use crate::bus::dispatch::task_transport::prepared::Draft;
use crate::bus::{
    connection_manager::SessionContext,
    couriers::{federation, writer::Writer},
    dispatch::{task_approval, task_approval_transport, task_transport},
};
use crate::gateway::session_push::SubmitRefusal;
use crate::prelude::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

const QUEUED: usize = 8;
const RUNNING: usize = 4;

type Pending = Arc<Mutex<BTreeSet<String>>>;
struct Ticket {
    key: String,
    pending: Pending,
}
impl Drop for Ticket {
    fn drop(&mut self) {
        self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&self.key);
    }
}
pub(crate) struct Work {
    item: Item,
    preparation: Preparation,
    generation: u64,
    ticket: Ticket,
}
#[derive(Clone)]
pub(crate) struct Queue {
    sender: mpsc::Sender<Work>,
    pending: Pending,
}
impl Queue {
    pub(crate) fn new() -> (Self, mpsc::Receiver<Work>) {
        let (sender, receive) = mpsc::channel(QUEUED);
        (Self { sender, pending: Arc::default() }, receive)
    }
    pub(in crate::bus) fn enqueue(&self, item: Item, preparation: Preparation, generation: u64) {
        if !self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(item.key.clone())
        {
            return;
        }
        let ticket = Ticket { key: item.key.clone(), pending: Arc::clone(&self.pending) };
        let _ = self.sender.try_send(Work { item, preparation, generation, ticket });
    }
}
struct Plan {
    item: Item,
    payload_digest: String,
    routing: serde_json::Value,
    conversation: String,
    drafts: Vec<Draft>,
    config: GatewaySessionConfig,
    approval: bool,
}

pub(crate) async fn run(
    context: SessionContext,
    writer: crate::bus::connection_manager::WorkSender,
    queue: Arc<tokio::sync::Mutex<mpsc::Receiver<Work>>>,
) {
    let mut cancel = context.cancel.clone();
    let writer = Writer::new(writer, context.generation);
    let mut jobs = tokio::task::JoinSet::new();
    let mut tick = tokio::time::interval(context.network_wait());
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {biased;
            _=cancel.changed()=>break,
            _=tick.tick()=>{let _=writer.apply(|account|{account.signal_task_courier();Ok(())}).await;},
            result=jobs.join_next(),if !jobs.is_empty()=>{if let Some(Err(error))=result {tracing::warn!(%error,"task delivery worker stopped");}},
            work=async {queue.lock().await.recv().await},if jobs.len()<RUNNING=>{
                let Some(work)=work else{break};let context=context.clone();let writer=writer.clone();
                jobs.spawn(async move {
                    let again=if work.generation==context.generation {
                        match pass(&context,&writer,work.item,work.preparation).await {
                            Ok(again)=>again,
                            Err(error)=>{tracing::warn!(%error,"task delivery deferred");if stop_class(&error){writer.fatal(error).await;}false},
                        }
                    }else{false};
                    drop(work.ticket);
                    if again {let _=writer.apply(|account|{account.signal_task_courier();Ok(())}).await;}
                });
            }
        }
    }
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
}
async fn pass(
    context: &SessionContext,
    writer: &Writer,
    item: Item,
    preparation: Preparation,
) -> Result<bool, SdkError> {
    let failure_item = item.clone();
    let plan = match writer.apply(move |account| prepare(account, item, preparation)).await {
        Ok(Some(plan)) => plan,
        Ok(None) => return Ok(false),
        Err(error) if stop_class(&error) => return Err(error),
        Err(_) => {
            return writer
                .apply(move |account| charge(account, &failure_item, Failure::Application))
                .await
                .map(|()| false);
        }
    };
    let result = send(context, writer, plan).await;
    if matches!(result, Ok(Sent::Conflict)) {
        // A conflict is certain: the item takes its terminal transition, not a retry.
        return writer
            .apply(move |account| conflict_terminal(account, &failure_item))
            .await
            .map(|()| false);
    }
    writer
        .apply(move |account| {
            let applied = super::apply_result(account, &failure_item, result.map(|_| true));
            #[cfg(test)]
            if applied.is_ok()
                && let Some(completed) = &account.test_task_deliveries_applied
            {
                let _ = completed.try_send(failure_item.key.clone());
            }
            applied
        })
        .await
}
#[derive(Clone, Default, serde::Deserialize, serde::Serialize)]
pub(in crate::bus) struct DeliveredTargets {
    pub(in crate::bus) payload_digest: String,
    pub(in crate::bus) targets: BTreeSet<String>,
}

pub(in crate::bus) fn delivered_key(item_key: &str) -> String {
    format!(
        "task/courier_delivered/{}",
        ramflux_protocol::hash_base64url("ramflux.task.courier.delivered.v1", item_key.as_bytes())
    )
}

pub(in crate::bus) fn payload_digest_bytes(bytes: &[u8]) -> String {
    ramflux_protocol::hash_base64url("ramflux.task.courier.payload.v1", bytes)
}

fn target_key(target: &crate::bus::dispatch::task_transport::Target) -> String {
    format!("{}:{}", target.identity.root_commitment(), target.device)
}

pub(in crate::bus) fn load_delivered_targets(
    account: &LocalBusAccountState,
    item_key: &str,
    payload_digest: &str,
) -> Result<BTreeSet<String>, SdkError> {
    let Some(stored) = account
        .client
        .account_db()?
        .load_actor_state::<DeliveredTargets>(&delivered_key(item_key))?
    else {
        return Ok(BTreeSet::new());
    };
    if stored.payload_digest == payload_digest { Ok(stored.targets) } else { Ok(BTreeSet::new()) }
}

/// How the sends of one plan ended, apart from errors.
enum Sent {
    Done,
    /// The gateway refused an envelope id as a conflict; the rest of the plan is not sent.
    Conflict,
}
fn valid(
    account: &LocalBusAccountState,
    item: &Item,
    conversation: &str,
    routing: &serde_json::Value,
) -> Result<bool, SdkError> {
    let Some(live) = queue::item(account, &item.key, now_unix_timestamp())? else {
        return Ok(false);
    };
    Ok(live.revision == item.revision
        && manifest_request_keys(&live.requests) == manifest_request_keys(&item.requests)
        && routing_fingerprint(account, conversation)? == *routing)
}
fn routing_fingerprint(
    account: &LocalBusAccountState,
    conversation: &str,
) -> Result<serde_json::Value, SdkError> {
    let db = account.client.account_db()?;
    let thread = db.client_record("conversation", conversation)?;
    Ok(json!({"thread":thread}))
}
fn prepare(
    account: &mut LocalBusAccountState,
    item: Item,
    preparation: Preparation,
) -> Result<Option<Plan>, SdkError> {
    let Some(live) = queue::item(account, &item.key, now_unix_timestamp())? else {
        return Ok(None);
    };
    if live.revision != item.revision
        || manifest_request_keys(&live.requests) != manifest_request_keys(&item.requests)
    {
        account.signal_task_courier();
        return Ok(None);
    }
    let (manifests, fetched_after) = match preparation {
        Preparation::Deferred => return Ok(None),
        Preparation::Charged(reason) => {
            charge(account, &item, reason)?;
            #[cfg(test)]
            if let Some(completed) = &account.test_task_deliveries_applied {
                let _ = completed.try_send(item.key.clone());
            }
            return Ok(None);
        }
        Preparation::Ready { manifests, fetched_after } => (manifests, fetched_after),
    };
    account.task_prepared_only = true;
    let result = (|| {
        for manifest in manifests {
            account.client.persist_fetched_identity_directory_at(&manifest, fetched_after)?;
            account.task_prepared_manifests.insert(manifest.principal_commitment.clone(), manifest);
        }
        let Some((job, _)) = queue::load(account, &item.key)? else { return Ok(None) };
        let attempts = usize::try_from(job.attempts()).unwrap_or(0);
        let Some(JobDrafts { conversation, drafts, approval, payload_digest }) =
            build_job_drafts(account, &item.key, job)?
        else {
            return Ok(None);
        };
        let routing = routing_fingerprint(account, &conversation)?;
        let already_delivered = load_delivered_targets(account, &item.key, &payload_digest)?;
        let mut remaining_drafts = drafts;
        if !already_delivered.is_empty() {
            remaining_drafts
                .retain(|draft| !already_delivered.contains(&target_key(&draft.target)));
        }
        let remaining_drafts =
            rotate_drafts_by_key(remaining_drafts, attempts, |draft| target_key(&draft.target));
        let plan = Plan {
            payload_digest,
            routing,
            conversation,
            item,
            config: account.gateway_config.clone(),
            drafts: remaining_drafts,
            approval,
        };
        if plan.drafts.is_empty() {
            complete(account, &plan)?;
            return Ok(None);
        }
        Ok(Some(plan))
    })();
    account.task_prepared_manifests.clear();
    account.task_prepared_only = false;
    result
}

struct JobDrafts {
    conversation: String,
    drafts: Vec<Draft>,
    approval: bool,
    payload_digest: String,
}

fn build_job_drafts(
    account: &mut LocalBusAccountState,
    item_key: &str,
    job: JobRow,
) -> Result<Option<JobDrafts>, SdkError> {
    match job {
        JobRow::Approval(job) => {
            let binding = &job.packet.request().binding;
            let conversation = binding.conversation_id.clone();
            let bytes = job.packet.bytes()?;
            let payload_digest = payload_digest_bytes(&bytes);
            let drafts = task_approval_transport::prepared_drafts_for_task(
                account,
                &conversation,
                Some(&binding.task_id),
                job.packet.recipient(),
                &bytes,
            )?;
            Ok(Some(JobDrafts { conversation, drafts, approval: true, payload_digest }))
        }
        JobRow::Ack(mut job) => {
            if account.client.fit_task_ack_delivery_budget(&mut job.ack)? {
                account.client.account_db()?.persist_actor_state(item_key, &job)?;
            }
            let carrier = job.ack.original()?;
            let payload_digest = payload_digest_bytes(
                crate::client::task::certificate::carrier_hash(&carrier)?.as_bytes(),
            );
            let thread = account
                .client
                .account_db()?
                .client_record("conversation", &carrier.conversation_id)?
                .ok_or_else(|| SdkError::InboundRejected("task conversation missing".into()))?;
            let drafts = task_transport::prepared::controls(
                account,
                &carrier,
                &thread,
                task_transport::Mode::Ack(&job.ack),
            )?;
            Ok(Some(JobDrafts {
                conversation: carrier.conversation_id,
                drafts,
                approval: false,
                payload_digest,
            }))
        }
        JobRow::Forward(job) => {
            let history = account.client.task_history(&job.conversation_id, &job.task_id)?;
            let Some(last) = history.events.last() else {
                let db = account.client.account_db()?;
                db.delete_task_state(&delivered_key(item_key))?;
                db.delete_task_state(item_key)?;
                return Ok(None);
            };
            let payload_digest = payload_digest_bytes(&last.carrier.bytes()?);
            let thread = account
                .client
                .account_db()?
                .client_record("conversation", &job.conversation_id)?
                .ok_or_else(|| SdkError::InboundRejected("task conversation missing".into()))?;
            let drafts = task_transport::prepared::controls(
                account,
                &last.carrier,
                &thread,
                task_transport::Mode::Own,
            )?;
            Ok(Some(JobDrafts {
                conversation: job.conversation_id,
                drafts,
                approval: false,
                payload_digest,
            }))
        }
        JobRow::EventForward(job) => {
            let carrier = job.original()?;
            let payload_digest = payload_digest_bytes(&carrier.bytes()?);
            let thread = account
                .client
                .account_db()?
                .client_record("conversation", &carrier.conversation_id)?
                .ok_or_else(|| SdkError::InboundRejected("task conversation missing".into()))?;
            let drafts = task_transport::prepared::controls(
                account,
                &carrier,
                &thread,
                task_transport::Mode::Event,
            )?;
            Ok(Some(JobDrafts {
                conversation: carrier.conversation_id,
                drafts,
                approval: false,
                payload_digest,
            }))
        }
    }
}

struct SealedTarget {
    target_id: String,
    target_is_peer: bool,
    envelope: ramflux_protocol::Envelope,
    route: Option<LocalBusFederationRoute>,
    commitment: String,
}

async fn send(context: &SessionContext, writer: &Writer, mut plan: Plan) -> Result<Sent, SdkError> {
    let drafts = std::mem::take(&mut plan.drafts);
    let mut first_deferred: Option<SdkError> = None;
    let Some(sealed) =
        seal_reachable_drafts(context, writer, &plan, drafts, &mut first_deferred).await?
    else {
        return Ok(Sent::Done);
    };
    let (outcome, delivered_now, delivered_peer) =
        submit_sealed_targets(context, writer, &plan, sealed, &mut first_deferred).await?;
    if matches!(outcome, Sent::Conflict) {
        return Ok(Sent::Conflict);
    }
    if let Some(deferred) = first_deferred {
        if !delivered_now.is_empty() {
            writer
                .apply(move |account| {
                    record_partial_delivery(account, &plan, &delivered_now, delivered_peer)
                })
                .await?;
        }
        return Err(deferred);
    }
    writer.apply(move |account| complete(account, &plan)).await?;
    Ok(Sent::Done)
}

async fn seal_reachable_drafts(
    context: &SessionContext,
    writer: &Writer,
    plan: &Plan,
    drafts: Vec<Draft>,
    first_deferred: &mut Option<SdkError>,
) -> Result<Option<Vec<SealedTarget>>, SdkError> {
    let total_budget = context.network_wait();
    let started_all = tokio::time::Instant::now();
    let mut sealed = Vec::new();
    let total_targets = drafts.len().max(1);
    for (idx, mut draft) in drafts.into_iter().enumerate() {
        let remaining_total = total_budget.saturating_sub(started_all.elapsed());
        if remaining_total.is_zero() {
            first_deferred.get_or_insert_with(|| {
                SdkError::InboundPending("task courier preparation deferred".into())
            });
            break;
        }
        let left = u32::try_from(total_targets.saturating_sub(idx).max(1)).unwrap_or(1);
        let fair_slice = (remaining_total / left)
            .clamp(Duration::from_millis(750), Duration::from_secs(3))
            .min(remaining_total);
        let target_id = target_key(&draft.target);
        let target_is_peer = !draft.target.own;
        let request = std::mem::replace(
            &mut draft.request,
            crate::client::routed::SendMaterialRequest { root: None, prekey: None, dm: None },
        );
        let route = draft.target.federation.clone();
        let commitment = draft.target.identity.root_commitment().to_owned();
        let material = match tokio::time::timeout(
            fair_slice,
            federation::material_for_route(
                context,
                &plan.config,
                request,
                crate::bus::connection_manager::CallClass::Priority,
                federation::HomeLookup { writer, commitment: &commitment, route: route.as_ref() },
            ),
        )
        .await
        {
            Ok(Ok(material)) => material,
            Ok(Err(error)) if stop_class(&error) => return Err(error),
            Ok(Err(error)) => {
                tracing::debug!(target = %target_id, %error, "task courier skipped unreachable target");
                first_deferred.get_or_insert(error);
                continue;
            }
            Err(_) => {
                tracing::debug!(target = %target_id, "task courier target preparation timed out");
                first_deferred.get_or_insert_with(|| {
                    SdkError::InboundPending("task courier preparation deferred".into())
                });
                continue;
            }
        };
        let item = plan.item.clone();
        let conversation = plan.conversation.clone();
        let routing = plan.routing.clone();
        match writer
            .apply(move |account| {
                if !valid(account, &item, &conversation, &routing)? {
                    return Ok(None);
                }
                draft.seal(account, material).map(Some)
            })
            .await
        {
            Ok(Some(envelope)) => {
                sealed.push(SealedTarget {
                    target_id,
                    target_is_peer,
                    envelope,
                    route,
                    commitment,
                });
            }
            Ok(None) => return Ok(None),
            Err(error) if stop_class(&error) => return Err(error),
            Err(error) => {
                tracing::debug!(target = %target_id, %error, "task courier skipped target during seal");
                first_deferred.get_or_insert(error);
            }
        }
    }
    Ok(Some(sealed))
}

async fn submit_sealed_targets(
    context: &SessionContext,
    writer: &Writer,
    plan: &Plan,
    sealed: Vec<SealedTarget>,
    first_deferred: &mut Option<SdkError>,
) -> Result<(Sent, BTreeSet<String>, bool), SdkError> {
    let overall_deadline = context.task_deadline(false);
    let total_targets = sealed.len().max(1);
    let approval_target_slice = context
        .task_approval_target_timeout()
        .clamp(Duration::from_millis(200), Duration::from_secs(3));
    let mut delivered_now = BTreeSet::new();
    let mut delivered_peer = false;
    for (idx, target) in sealed.into_iter().enumerate() {
        let now = tokio::time::Instant::now();
        if now >= overall_deadline {
            first_deferred.get_or_insert(SdkError::TaskDeliveryTimeout);
            break;
        }
        let route =
            match federation::pinned_submit_route(writer, &target.commitment, target.route).await {
                Ok(route) => route,
                Err(error) if stop_class(&error) => return Err(error),
                Err(error) => {
                    first_deferred.get_or_insert(error);
                    continue;
                }
            };
        let now = tokio::time::Instant::now();
        let remaining_overall = overall_deadline.saturating_duration_since(now);
        if remaining_overall.is_zero() {
            first_deferred.get_or_insert(SdkError::TaskDeliveryTimeout);
            break;
        }
        let target_deadline = if plan.approval {
            now + approval_target_slice.min(remaining_overall)
        } else {
            crate::bus::task_delivery::per_target_deadline(
                now,
                overall_deadline,
                total_targets.saturating_sub(idx).max(1),
            )
        };
        let backstop = target_deadline + Duration::from_millis(250);
        let outcome = match tokio::time::timeout_at(
            backstop,
            federation::submit_task_classified_until(
                context,
                target.envelope,
                route,
                target_deadline,
            ),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => Err(SdkError::TaskDeliveryTimeout),
        };
        match outcome {
            Ok(Ok(())) => {
                delivered_now.insert(target.target_id);
                delivered_peer |= target.target_is_peer;
            }
            Ok(Err(SubmitRefusal::Conflict)) => {
                return Ok((Sent::Conflict, delivered_now, delivered_peer));
            }
            Ok(Err(refusal)) => {
                tracing::debug!(
                    target = %target.target_id,
                    reason = refusal.reason(),
                    "task courier target refused submit; continuing remaining targets"
                );
                first_deferred.get_or_insert_with(|| {
                    SdkError::GatewaySessionRejected(refusal.reason().to_owned())
                });
            }
            Err(error) if stop_class(&error) => return Err(error),
            Err(error) => {
                tracing::debug!(
                    target = %target.target_id,
                    %error,
                    "task courier target submit deferred; continuing remaining targets"
                );
                first_deferred.get_or_insert(error);
            }
        }
    }
    Ok((Sent::Done, delivered_now, delivered_peer))
}
fn record_partial_delivery(
    account: &LocalBusAccountState,
    plan: &Plan,
    delivered_now: &BTreeSet<String>,
    delivered_peer: bool,
) -> Result<(), SdkError> {
    if !valid(account, &plan.item, &plan.conversation, &plan.routing)? {
        return Ok(());
    }
    let db = account.client.account_db()?;
    let mut cumulative = load_delivered_targets(account, &plan.item.key, &plan.payload_digest)?;
    cumulative.extend(delivered_now.iter().cloned());
    db.persist_actor_state(
        &delivered_key(&plan.item.key),
        &DeliveredTargets { payload_digest: plan.payload_digest.clone(), targets: cumulative },
    )?;
    db.prune_task_diagnostics("task/courier_delivered/", 256)?;
    if delivered_peer
        && let Some((JobRow::Approval(job), _)) = queue::load(account, &plan.item.key)?
        && matches!(job.packet.payload, crate::client::task::approval::Payload::Decision { .. })
    {
        let already_applied =
            account.client.task_approval_receipt(&job.packet.id()?)?.is_some_and(|receipt| {
                receipt.delivery_state
                    == crate::client::task::approval_retention::DeliveryState::Applied
            });
        if !already_applied {
            account.client.record_task_approval_delivery(
                &job.packet,
                crate::client::task::approval_retention::DeliveryState::Submitted,
                None,
            )?;
        }
    }
    Ok(())
}
fn complete(account: &LocalBusAccountState, plan: &Plan) -> Result<(), SdkError> {
    if !valid(account, &plan.item, &plan.conversation, &plan.routing)? {
        return Ok(());
    }
    let Some((mut job, _)) = queue::load(account, &plan.item.key)? else {
        account.client.account_db()?.delete_task_state(&delivered_key(&plan.item.key))?;
        return Ok(());
    };
    let now = now_unix_timestamp();
    let db = account.client.account_db()?;
    db.delete_task_state(&delivered_key(&plan.item.key))?;
    match &mut job {
        JobRow::Approval(job) => {
            task_approval::record_delivery(account, &plan.item.key, job, true, now)
        }
        JobRow::Ack(job) => {
            let hash = crate::client::task::certificate::carrier_hash(&job.ack.original()?)?;
            db.write_transaction(|| {
                db.persist_actor_state(
                    &crate::client::task::key("ack_sent", &hash),
                    &json!({"start":now}),
                )?;
                db.prune_task_diagnostics("task/ack_sent/", 1024)?;
                db.delete_task_state(&plan.item.key)?;
                Ok::<_, SdkError>(())
            })
        }
        JobRow::Forward(_) | JobRow::EventForward(_) => {
            db.delete_task_state(&plan.item.key)?;
            Ok(())
        }
    }
}

#[cfg(test)]
pub(crate) fn test_prepare_item_drafts(
    account: &mut LocalBusAccountState,
    key: &str,
    now: i64,
    manifests: Vec<crate::prekey::SdkDeviceManifestResponse>,
) -> Result<Option<Vec<Draft>>, SdkError> {
    let Some(item) = queue::item(account, key, now)? else {
        return Ok(None);
    };
    let plan = prepare(
        account,
        item,
        Preparation::Ready { manifests, fetched_after: std::time::Instant::now() },
    )?;
    Ok(plan.map(|p| p.drafts))
}

#[cfg(test)]
pub(crate) async fn test_run_single_pass(
    context: &SessionContext,
    writer: &Writer,
    item: Item,
    preparation: Preparation,
) -> Result<bool, SdkError> {
    pass(context, writer, item, preparation).await
}

fn rotate_drafts_by_key<T>(
    items: Vec<T>,
    attempts: usize,
    mut key_of: impl FnMut(&T) -> String,
) -> Vec<T> {
    if items.len() <= 1 || attempts == 0 {
        return items;
    }
    let mut groups: Vec<(String, Vec<T>)> = Vec::new();
    for item in items {
        let key = key_of(&item);
        if let Some((_, bucket)) = groups.iter_mut().find(|(existing, _)| *existing == key) {
            bucket.push(item);
        } else {
            groups.push((key, vec![item]));
        }
    }
    if groups.len() > 1 {
        let offset = attempts % groups.len();
        groups.rotate_left(offset);
    }
    groups.into_iter().flat_map(|(_, bucket)| bucket).collect()
}

#[cfg(test)]
mod rotation_tests {
    use super::rotate_drafts_by_key;

    #[test]
    fn rotate_drafts_by_key_prevents_offline_prefix_starvation_and_preserves_multipage_order() {
        let mut drafts = Vec::new();
        for idx in 1..=7 {
            drafts.push((format!("root:00-offline-{idx}"), 0_u8));
        }
        drafts.push(("root:a-online-requester".to_owned(), 0_u8));
        drafts.push(("own:sibling-multi".to_owned(), 0_u8));
        drafts.push(("own:sibling-multi".to_owned(), 1_u8));

        // Attempt 0 preserves priority ordering (`idx = 0` untouched).
        let attempt0 = rotate_drafts_by_key(drafts.clone(), 0, |(k, _)| k.clone());
        assert_eq!(attempt0, drafts);

        // Across attempts 0..9 (9 distinct targets), every target reaches the head slot at least once,
        // and the 2-page `own:sibling-multi` target never has its pages split or reordered.
        let mut seen_heads = std::collections::BTreeSet::new();
        for attempt in 0..9 {
            let rotated = rotate_drafts_by_key(drafts.clone(), attempt, |(k, _)| k.clone());
            seen_heads.insert(rotated[0].0.clone());
            let multi_pages: Vec<u8> = rotated
                .iter()
                .filter(|(k, _)| k == "own:sibling-multi")
                .map(|(_, page)| *page)
                .collect();
            assert_eq!(
                multi_pages,
                vec![0, 1],
                "negative control: multi-page target must preserve contiguous page order"
            );
        }
        assert!(
            seen_heads.contains("root:a-online-requester"),
            "8th online device after 7 offline prefix siblings must reach head slot without starvation"
        );
        assert_eq!(
            seen_heads.len(),
            9,
            "every distinct target must rotate to head across 9 attempts"
        );
    }
}
