// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Actor-owned, failure-isolated submission and durable per-item retry bookkeeping.

use super::dispatch::task_approval;
use super::task_courier::{Failure, Item};
use super::task_courier::{Preparation, manifest_request_keys};
use super::task_courier_queue::stop_class;
use super::task_courier_queue::{self as queue, JobRow};
use crate::prelude::*;
use serde_json::json;

/// The per-item diagnostic both `charge` and `conflict_terminal` write, pruned to 128.
fn diagnose(
    db: &AccountDb,
    item: &Item,
    reason: Failure,
    attempts: u32,
    now: i64,
) -> Result<(), SdkError> {
    let id =
        ramflux_protocol::hash_base64url("ramflux.task.courier.failure.v1", item.key.as_bytes());
    db.persist_actor_state(
        &format!("task/courier_failure/{id}"),
        &json!({"id":item.key,"reason":reason,"attempts":attempts,"start":now}),
    )?;
    db.prune_task_diagnostics("task/courier_failure/", 128)?;
    Ok(())
}

/// A gateway idempotency conflict on a sent envelope: the item takes its terminal transition
/// at once and is never resubmitted. Ack, Forward and Approval Request rows go to the existing
/// quarantine. An Approval Decision keeps its signed packet under the same key, made
/// ineligible (`attempts = 8`, the existing exhaustion), and its receipt becomes
/// `failed / submit_conflict`, so an explicit `grant.approve` can still re-enqueue it once.
pub(in crate::bus) fn conflict_terminal(
    account: &LocalBusAccountState,
    item: &Item,
) -> Result<(), SdkError> {
    use crate::client::task::approval::Payload;
    use crate::client::task::approval_retention::{DeliveryReason, DeliveryState};
    let Some((mut job, revision)) = queue::load(account, &item.key)? else {
        return Ok(());
    };
    if revision != item.revision {
        return Ok(());
    }
    match &mut job {
        JobRow::Approval(job) if matches!(job.packet.payload, Payload::Decision { .. }) => {
            let now = now_unix_timestamp();
            let db = account.client.account_db()?;
            db.write_transaction(|| {
                match account
                    .client
                    .task_approval_receipt(&job.packet.id()?)?
                    .map(|receipt| receipt.delivery_state)
                {
                    Some(DeliveryState::Applied) => {
                        db.delete_task_state(&background::delivered_key(&item.key))?;
                        db.delete_task_state(&item.key)?;
                        return Ok(());
                    }
                    Some(DeliveryState::Submitted) => {
                        db.delete_task_state(&background::delivered_key(&item.key))?;
                        account.client.retire_task_approval(
                            &job.packet,
                            DeliveryState::Submitted,
                            None,
                        )?;
                        return Ok(());
                    }
                    _ => {}
                }
                job.attempts = 8;
                db.persist_actor_state(&item.key, &**job)?;
                db.delete_task_state(&background::delivered_key(&item.key))?;
                account.client.record_task_approval_delivery(
                    &job.packet,
                    DeliveryState::Failed,
                    Some(DeliveryReason::SubmitConflict),
                )?;
                diagnose(db, item, Failure::SubmitConflict, 8, now)
            })?;
            tracing::warn!(item_id = item.key, "task courier decision retired on conflict");
            Ok(())
        }
        _ => queue::quarantine(account, &item.key, Failure::SubmitConflict),
    }
}

fn charge(account: &LocalBusAccountState, item: &Item, reason: Failure) -> Result<(), SdkError> {
    let Some((mut job, revision)) = queue::load(account, &item.key)? else {
        return Ok(());
    };
    if revision != item.revision {
        return Ok(());
    }
    let now = now_unix_timestamp();
    let attempts = job.attempts().saturating_add(1);
    let next_at = now.saturating_add(2_i64.pow(attempts.min(6)));
    let db = account.client.account_db()?;
    db.write_transaction(|| {
        if attempts >= 8 {
            db.delete_task_state(&background::delivered_key(&item.key))?;
        }
        match &mut job {
            JobRow::Approval(job) => {
                task_approval::record_delivery(account, &item.key, job, false, now)?;
            }
            JobRow::Ack(job) => {
                job.attempts = attempts;
                job.next_at = next_at;
                db.persist_actor_state(&item.key, job)?;
            }
            JobRow::Forward(job) => {
                job.attempts = attempts;
                job.next_at = next_at;
                db.persist_actor_state(&item.key, job)?;
            }
            JobRow::EventForward(job) => {
                job.attempts = attempts;
                job.next_at = next_at;
                db.persist_actor_state(&item.key, job)?;
            }
        }
        diagnose(db, item, reason, attempts, now)?;
        Ok::<_, SdkError>(())
    })?;
    tracing::warn!(item_id = item.key, "task courier item charged");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::task::control::ForwardJob;
    use std::sync::{Arc, atomic::AtomicBool};

    #[tokio::test]
    async fn post_seal_worker_capacity_refusal_records_a_bounded_application_retry()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = crate::bus::runtime_tests::root("post-seal-capacity-retry");
        let account = crate::bus::runtime_tests::account(
            &root,
            "sender",
            None,
            Arc::new(AtomicBool::new(false)),
        )?;
        let db = account.client.account_db()?;
        let key = "task/forward/capacity";
        let now = now_unix_timestamp();
        db.persist_actor_state(
            key,
            &ForwardJob {
                conversation_id: "thread".into(),
                task_id: "task".into(),
                attempts: 0,
                next_at: 0,
                created_at: now,
            },
        )?;
        let (_, revision) = queue::load(&account, key)?.ok_or("job")?;
        let item = Item { key: key.into(), revision, requests: Vec::new(), failure: None };
        assert!(!apply_result(&account, &item, Err(SdkError::TaskForwardWorkerCapacity))?);
        tokio::task::yield_now().await;
        let saved = db.load_actor_state::<ForwardJob>(key)?.ok_or("saved job")?;
        assert_eq!(
            saved.attempts, 1,
            "post-seal refusal must not enable an unbounded free resealing loop"
        );
        assert!(saved.next_at >= now + 2);
        let failure = db
            .actor_state_key_page("task/courier_failure/", 1)?
            .into_iter()
            .next()
            .ok_or("failure record")?;
        let record =
            db.load_actor_state::<serde_json::Value>(&failure)?.ok_or("failure metadata")?;
        assert_eq!(record["reason"], "application");
        assert_eq!(record["attempts"], 1);
        Ok(())
    }

    #[tokio::test]
    async fn partial_device_delivery_persists_online_targets_and_marks_decision_submitted()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = crate::bus::runtime_tests::root("partial-device-task-courier");
        let account = crate::bus::runtime_tests::account(
            &root,
            "sender",
            None,
            Arc::new(AtomicBool::new(false)),
        )?;
        let db = account.client.account_db()?;
        let item_key = "task/forward/shared-task";
        let d_key = background::delivered_key(item_key);
        let e1_digest = background::payload_digest_bytes(b"event-v1");
        let e2_digest = background::payload_digest_bytes(b"event-v2");

        // Positive proof: online device recorded on partial pass is persisted and deduplicated
        // for E1, yet rotating to E2 under the same item_key resets target deduplication so online
        // siblings never miss newer task events.
        let mut first_wave = BTreeSet::new();
        first_wave.insert("root-human:online-desktop".to_owned());
        db.persist_actor_state(
            &d_key,
            &background::DeliveredTargets {
                payload_digest: e1_digest.clone(),
                targets: first_wave.clone(),
            },
        )?;
        let loaded_e1 = background::load_delivered_targets(&account, item_key, &e1_digest)?;
        assert!(loaded_e1.contains("root-human:online-desktop"));
        assert!(!loaded_e1.contains("root-human:offline-historical-1"));
        let loaded_e2 = background::load_delivered_targets(&account, item_key, &e2_digest)?;
        assert!(
            loaded_e2.is_empty(),
            "newer task event E2 under the same forward key must not inherit E1 target suppression"
        );

        // Negative control: all-offline attempt (0 delivered) leaves delivered set empty and charges retry.
        let all_offline_key = "task/forward/all-offline";
        let now = now_unix_timestamp();
        db.persist_actor_state(
            all_offline_key,
            &ForwardJob {
                conversation_id: "thread".into(),
                task_id: "task-offline".into(),
                attempts: 0,
                next_at: 0,
                created_at: now,
            },
        )?;
        let (_, revision) = queue::load(&account, all_offline_key)?.ok_or("offline job")?;
        let offline_item =
            Item { key: all_offline_key.into(), revision, requests: Vec::new(), failure: None };
        assert!(!apply_result(
            &account,
            &offline_item,
            Err(SdkError::InboundPending("task courier preparation deferred".into()))
        )?);
        assert!(
            db.load_actor_state::<background::DeliveredTargets>(&background::delivered_key(
                all_offline_key
            ))?
            .is_none(),
            "negative control: all-offline pass must not record delivered targets"
        );
        let saved = db.load_actor_state::<ForwardJob>(all_offline_key)?.ok_or("saved offline")?;
        assert_eq!(saved.attempts, 1);

        // Exhausting attempts (reaching 8) purges the auxiliary delivered-targets state cleanly.
        db.persist_actor_state(
            all_offline_key,
            &ForwardJob {
                conversation_id: "thread".into(),
                task_id: "task-offline".into(),
                attempts: 7,
                next_at: 0,
                created_at: now,
            },
        )?;
        db.persist_actor_state(
            &background::delivered_key(all_offline_key),
            &background::DeliveredTargets { payload_digest: e1_digest, targets: first_wave },
        )?;
        let (_, rev7) = queue::load(&account, all_offline_key)?.ok_or("offline job 7")?;
        let item7 = Item {
            key: all_offline_key.into(),
            revision: rev7,
            requests: Vec::new(),
            failure: None,
        };
        charge(&account, &item7, Failure::Application)?;
        assert!(
            !db.actor_state_exists(&background::delivered_key(all_offline_key))?,
            "exhausting 8 attempts must clean up auxiliary delivered-target set"
        );
        Ok(())
    }
}
fn apply_result(
    account: &LocalBusAccountState,
    item: &Item,
    result: Result<bool, SdkError>,
) -> Result<bool, SdkError> {
    match result {
        Ok(sent) => Ok(sent),
        Err(error) if stop_class(&error) => Err(error),
        Err(_) => {
            tracing::warn!(item_id = item.key, "task courier item application failed");
            match charge(account, item, Failure::Application) {
                Err(error) if stop_class(&error) => Err(error),
                _ => Ok(false),
            }
        }
    }
}

pub(crate) mod background;
