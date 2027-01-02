// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable cleanup of fenced group operations; uncertain acceptance never reauthorizes.

use super::codes::{CODE_CANCELLED, CODE_LAYOUT_INVALID, Refusal};
use super::group_journal::PostRecord;
use super::group_publish::{self, Job};
use crate::{SdkError, bus::state::LocalBusAccountState};
use std::sync::Arc;

pub(crate) async fn sweep(account: &LocalBusAccountState) -> Result<(), SdkError> {
    let _held = group_publish::metadata_budget()?;
    let db = account.client.account_db()?;
    let records = super::group_journal::cleanup_page(db)?;
    if records.is_empty() {
        return Ok(());
    }
    let job = Arc::new(Job::capture_cleanup(account, &db.local_account_id)?);
    for mut record in records {
        if !record.is_fenced() {
            return Err(SdkError::ReplayMismatch);
        }
        if expired(&record, super::unix_now()?)? {
            finish(&mut record, db, &job.store)?;
            continue;
        }
        // A lost host receipt can describe an already published post. Keep its
        // grants and encrypted intent until reconciliation or signed grant expiry,
        // even if a concurrent cancel/delete request set `delete_requested`.
        if record.submitted && record.log_seq.is_none() {
            continue;
        }
        let rows = record.rows(&job.store)?;
        if rows.len() != record.grants.len() && !record.grants.is_empty() {
            return Err(layout().into());
        }
        for (index, row) in rows.iter().enumerate().take(record.grants.len()) {
            let grant = record.grants.get(index).ok_or_else(layout)?;
            if grant.capability.is_some() || grant.expired(super::unix_now()?)? {
                continue;
            }
            let (worker, row, grant) = (Arc::clone(&job), row.clone(), grant.clone());
            let capability =
                blocking(move || group_publish::register(&worker.input()?, &row, &grant)).await?;
            record.grants.get_mut(index).ok_or_else(layout)?.capability = Some(capability);
            record.save(db)?;
        }
        if record.grants.is_empty() {
            for row in &rows {
                let (worker, row) = (Arc::clone(&job), row.clone());
                blocking(move || group_publish::abandon_upload(&worker, &row)).await?;
            }
        } else {
            group_publish::bind_before_post(
                account,
                &job.pin,
                &record.message_id(),
                &rows,
                &record.grants,
            )?;
            if !group_publish::retire_attempt(
                account,
                &job.pin,
                Arc::clone(&job.plane),
                &record.message_id(),
            )
            .await?
            {
                continue;
            }
        }
        if let Some(id) = &record.metadata_prepare {
            let row = job.store.load(id)?;
            if let Some(grant) = record.metadata_grant.as_ref() {
                if grant.capability.is_none() && grant.expired(super::unix_now()?)? {
                    finish(&mut record, db, &job.store)?;
                    continue;
                }
                if grant.capability.is_none() {
                    let (worker, row, grant) = (Arc::clone(&job), row.clone(), grant.clone());
                    let capability =
                        blocking(move || group_publish::register(&worker.input()?, &row, &grant))
                            .await?;
                    record.metadata_grant.as_mut().ok_or_else(layout)?.capability =
                        Some(capability);
                    record.save(db)?;
                }
                group_publish::bind_before_post(
                    account,
                    &job.pin,
                    &record.metadata_message_id(),
                    std::slice::from_ref(&row),
                    std::slice::from_ref(record.metadata_grant.as_ref().ok_or_else(layout)?),
                )?;
                if !group_publish::retire_attempt(
                    account,
                    &job.pin,
                    Arc::clone(&job.plane),
                    &record.metadata_message_id(),
                )
                .await?
                {
                    continue;
                }
            } else {
                let worker = Arc::clone(&job);
                blocking(move || group_publish::abandon_metadata(&worker, &row)).await?;
            }
        }
        finish(&mut record, db, &job.store)?;
    }
    Ok(())
}

fn expired(record: &PostRecord, now: u64) -> Result<bool, Refusal> {
    if record.grants.is_empty() && record.metadata_grant.is_none() {
        return Ok(false);
    }
    for grant in record.grants.iter().chain(record.metadata_grant.iter()) {
        let signed = ramflux_protocol::large_attachment::ScopedAttachmentGrant::decode_signed(
            &grant.signed_grant,
        )
        .map_err(|_| layout())?;
        if now < signed.grant().expires_at.saturating_add(5) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn finish(
    record: &mut PostRecord,
    db: &ramflux_storage::AccountDb,
    store: &super::Store,
) -> Result<(), SdkError> {
    let now = super::unix_now()?;
    for row in record.rows(store)? {
        if record.grants.is_empty() || now >= row.hard_deadline {
            store.retire_and_wipe(&row.prepare_id)?;
        }
    }
    if let Some(id) = &record.metadata_prepare {
        store.retire_and_wipe(id)?;
    }
    record.settle();
    record.read_seed.fill(0);
    record.locator = None;
    record.grants.clear();
    record.metadata_grant = None;
    record.save(db)
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Refusal> + Send + 'static,
) -> Result<T, SdkError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Refusal::new(CODE_CANCELLED))?
        .map_err(SdkError::from)
}
fn layout() -> Refusal {
    Refusal::new(CODE_LAYOUT_INVALID)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::{TestResult, activation_send::tests::media_pair};

    #[tokio::test(flavor = "current_thread")]
    async fn submitted_uncertain_group_record_waits_for_reconciliation_even_when_delete_requested()
    -> TestResult {
        let (mut source, target, _) = Box::pin(media_pair()).await?;
        let (engine, _) = crate::client::native_test_support::peer_control_send::engine_capture(
            &source, &target, false,
        )?;
        let own = source.client.own_account_anchor()?;
        let mut account =
            LocalBusAccountState::new(std::mem::take(&mut source.client), engine, own);
        let root = tempfile::tempdir()?;
        let branch = account.client.device_branch.as_ref().ok_or("test: source branch")?;
        let owner = ramflux_protocol::large_attachment::QualifiedOwner {
            account_anchor: account.client.own_account_anchor()?,
            device_id: branch.device_id.clone(),
            device_epoch: branch.device_epoch,
            signing_public_key: branch.signing_key.verifying_key().to_bytes(),
            home_node_id: "node-a".into(),
        };
        let plane = Arc::new(crate::attachment_send::listener::Listener::open_at(
            root.path(),
            owner,
            crate::attachment_send::unix_now()?,
        )?);
        account.client.attachment_plane = Some(plane);
        let db = account.client.account_db()?;
        db.persist_client_record(
            crate::attachment_send::CONFIG_DIRECTORY,
            crate::attachment_send::CONFIG_ID,
            &serde_json::json!({
                "enabled": true,
                "source": "node-a",
                "authority_generation": 4,
                "authority_public_key": "11".repeat(32),
                "home_node_id": "node-a",
            }),
        )?;

        let mut in_flight = PostRecord::existing(db, "none")?.unwrap_or_else(|| {
            serde_json::from_value(serde_json::json!({
                "group_id": ramflux_protocol::encode_base64url([9_u8; 32]),
                "operation_id": "op-inflight-group-del",
                "fingerprint": ([1_u8; 32]),
                "post_id": ([2_u8; 16]),
                "post_epoch": 1,
                "base_seq": 0,
                "read_seed": ([7_u8; 32]),
                "prepares": [],
                "grants": [],
                "metadata_prepare": null,
                "metadata_grant": null,
                "locator": null,
                "attempt": 1,
                "submitted": true,
                "log_seq": null,
                "cleanup": "pending",
                "delete_requested": true,
                "failure": null,
            }))
            .expect("test: valid PostRecord")
        });
        in_flight.fence();
        in_flight.save(db)?;

        let mut unsubmitted = in_flight.clone();
        unsubmitted.operation_id = "op-unsubmitted-group-del".to_owned();
        unsubmitted.post_id = [3_u8; 16];
        unsubmitted.submitted = false;
        unsubmitted.fence();
        unsubmitted.save(db)?;

        sweep(&account).await?;

        let kept = PostRecord::existing(db, "op-inflight-group-del")?
            .ok_or("test: in-flight record missing")?;
        assert_eq!(
            kept.read_seed, [7_u8; 32],
            "submitted record without log_seq must retain read_seed/intent even when delete_requested"
        );
        let settled = PostRecord::existing(db, "op-unsubmitted-group-del")?
            .ok_or("test: unsubmitted record missing")?;
        assert_eq!(
            settled.read_seed, [0_u8; 32],
            "negative control: unsubmitted fenced record must settle and zero read_seed"
        );
        Ok(())
    }
}
