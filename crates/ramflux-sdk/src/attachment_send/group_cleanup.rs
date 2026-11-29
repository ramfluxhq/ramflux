// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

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
        if !record.fenced {
            return Err(SdkError::ReplayMismatch);
        }
        if expired(&record, super::unix_now()?)? {
            finish(&mut record, db, &job.store)?;
            continue;
        }
        // A lost host receipt can describe an already published post. Keep its
        // grants and encrypted intent until reconciliation or signed grant expiry.
        if record.submitted && record.log_seq.is_none() && !record.delete_requested {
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
        if !record.grants.is_empty() {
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
        } else {
            for row in &rows {
                let (worker, row) = (Arc::clone(&job), row.clone());
                blocking(move || group_publish::abandon_upload(&worker, &row)).await?;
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
    record.cleaned = true;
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
