// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-key history erase retries in the existing account operation journal.

use super::{stable_key, write_json};
use crate::{RamfluxClient, SdkError};
use ramflux_prx_client::{ApiCode, PrxClient, PrxError};
use ramflux_storage::AccountDb;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

#[path = "history_plan.rs"]
mod plan;
use plan::Plan;
#[path = "history_events.rs"]
mod events;
use events::journal_events;

const KIND: &str = "prx.history.erase";
const MAX_ATTEMPTS: u8 = 8;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    conversation_id: String,
    cycle: u64,
    pending: bool,
    attempts: u8,
    next_at: i64,
    plan: Option<Plan>,
    receipt: Option<Value>,
}

fn identity(conversation: &str) -> (String, String) {
    let key = format!("prx-history-erase/{}", stable_key("rf-hist-", conversation));
    let fingerprint = ramflux_crypto::blake3_256_base64url(KIND, conversation.as_bytes());
    (key, fingerprint)
}

fn decode_record(value: Value) -> Result<Progress, SdkError> {
    let record: Progress = serde_json::from_value(value)?;
    if record.conversation_id.is_empty()
        || record.conversation_id.len() > 512
        || record.cycle == 0
        || record.attempts > MAX_ATTEMPTS
        || record.receipt.as_ref().is_some_and(|receipt| !receipt.is_array())
        || (record.plan.is_some() && record.receipt.is_some())
    {
        return Err(SdkError::PrxCall("prx_rejected"));
    }
    Ok(record)
}

fn save(db: &AccountDb, key: &str, record: &Progress) -> Result<(), SdkError> {
    let value = serde_json::to_value(record)?;
    if serde_json::to_vec(&value)?.len() > 1 << 20 {
        return Err(SdkError::PrxCall("prx_rejected"));
    }
    db.join_write(|| {
        db.complete_operation(key, &value)?;
        journal_events(db, key, record)
    })?;
    crate::bus::retain_events(db)
}

fn enqueue(db: &AccountDb, conversation: &str) -> Result<(String, Progress), SdkError> {
    if conversation.is_empty() || conversation.len() > 512 {
        return Err(SdkError::PrxCall("prx_rejected"));
    }
    let (key, fingerprint) = identity(conversation);
    db.join_write(|| {
        if let Some(value) = db.reserve_operation(&key, &fingerprint, KIND)? {
            let mut record = decode_record(value)?;
            if record.conversation_id != conversation {
                return Err(SdkError::PrxCall("prx_rejected"));
            }
            if record.pending || record.receipt.is_some() {
                return Ok((key, record));
            }
            // A later explicit delete may try again after a prior best-effort refusal.
            // A daemon restart never resets a pending job's attempt budget.
            record.cycle = record.cycle.checked_add(1).ok_or(SdkError::PrxCall("prx_rejected"))?;
            record.pending = true;
            record.attempts = 0;
            record.next_at = crate::time::now_unix_timestamp();
            save(db, &key, &record)?;
            return Ok((key, record));
        }
        let record = Progress {
            conversation_id: conversation.into(),
            cycle: 1,
            pending: true,
            attempts: 0,
            next_at: crate::time::now_unix_timestamp(),
            plan: None,
            receipt: None,
        };
        save(db, &key, &record)?;
        Ok((key, record))
    })
}

/// A local delete remains committed even when PRX or the journal is unavailable.
pub(crate) async fn erase_if_configured(
    prx: Option<&PrxClient>,
    owner: &RamfluxClient,
    root: &Path,
    conversation: &str,
) {
    let (Some(prx), Ok(db)) = (prx, owner.account_db()) else { return };
    let Ok((key, mut record)) = enqueue(db, conversation) else { return };
    let _ = attempt(prx, db, root, &key, &mut record).await;
}

/// Drives at most one journaled erase per maintenance pass, including after reopening.
/// `true` keeps ordinary maintenance scheduled while a retry is waiting for its due time.
///
/// # Errors
/// Returns a journal access, progress decoding or fingerprint-binding error.
pub(crate) async fn resume_history_erases(
    prx: Option<&PrxClient>,
    owner: &RamfluxClient,
    root: &Path,
) -> Result<bool, SdkError> {
    let (Some(prx), Ok(db)) = (prx, owner.account_db()) else { return Ok(false) };
    let Some((key, value)) = db.pending_operation_responses(KIND, 1)?.into_iter().next() else {
        return Ok(false);
    };
    let mut record = decode_record(value)?;
    let (expected, fingerprint) = identity(&record.conversation_id);
    if key != expected
        || !matches!(
            db.lookup_operation(&key, &fingerprint)?,
            ramflux_storage::OperationLookup::Completed(_)
        )
    {
        return Err(SdkError::PrxCall("prx_rejected"));
    }
    attempt(prx, db, root, &key, &mut record).await?;
    Ok(record.pending)
}

fn delay(attempts: u8) -> i64 {
    1_i64 << u32::from(attempts.saturating_sub(1).min(3))
}

async fn attempt(
    prx: &PrxClient,
    db: &AccountDb,
    root: &Path,
    key: &str,
    record: &mut Progress,
) -> Result<(), SdkError> {
    if !record.pending {
        return Ok(());
    }
    if let Some(receipt) = record.plan.as_ref().and_then(Plan::receipt) {
        save(db, key, record)?;
        record.receipt = Some(receipt);
        record.plan = None;
        save(db, key, record)?;
    }
    if record.receipt.is_some() {
        return finish_receipt(db, root, key, record);
    }
    if record.next_at > crate::time::now_unix_timestamp() {
        return Ok(());
    }
    if record.attempts >= MAX_ATTEMPTS {
        record.pending = false;
        return save(db, key, record);
    }
    record.attempts = record.attempts.saturating_add(1);
    record.next_at = crate::time::now_unix_timestamp().saturating_add(delay(record.attempts));
    // Persist before sending: interruption or restart reuses the key and remaining budget.
    save(db, key, record)?;
    let result = tokio::time::timeout(REQUEST_TIMEOUT, erase_session(prx, db, key, record)).await;
    match result {
        Ok(Ok(receipt)) => {
            record.receipt = Some(receipt);
            record.plan = None;
            save(db, key, record)?;
            return finish_receipt(db, root, key, record);
        }
        Ok(Err(EraseFailure::Remote(PrxError::Api {
            status: 503,
            code: ApiCode::HistoryPending,
            ..
        }))) => {
            record.pending = record.attempts < MAX_ATTEMPTS;
            record.next_at =
                crate::time::now_unix_timestamp().saturating_add(delay(record.attempts));
        }
        Ok(Err(EraseFailure::Local(error))) => return Err(error),
        // No retries for timeouts, transport failures, rate limiting or other PRX errors.
        _ => record.pending = false,
    }
    save(db, key, record)
}

fn finish_receipt(
    db: &AccountDb,
    root: &Path,
    key: &str,
    record: &mut Progress,
) -> Result<(), SdkError> {
    if let Some(receipt) = &record.receipt {
        let _ = write_json(root, "history", &record.conversation_id, receipt);
    }
    record.pending = false;
    save(db, key, record)
}

enum EraseFailure {
    Remote(PrxError),
    Local(SdkError),
}

async fn erase_session(
    prx: &PrxClient,
    db: &AccountDb,
    key: &str,
    record: &mut Progress,
) -> Result<Value, EraseFailure> {
    let caps = prx.capabilities().await.map_err(EraseFailure::Remote)?;
    plan::require_capabilities(&caps).map_err(EraseFailure::Remote)?;
    if record.plan.is_none() {
        record.plan = Some(
            Plan::create(prx, &caps, &record.conversation_id)
                .await
                .map_err(EraseFailure::Remote)?,
        );
        save(db, key, record).map_err(EraseFailure::Local)?;
    }
    let prefix = stable_key("rf-hist-", &record.conversation_id);
    loop {
        let plan = record
            .plan
            .as_mut()
            .ok_or_else(|| EraseFailure::Local(SdkError::PrxCall("prx_rejected")))?;
        if !plan
            .advance(prx, &caps, &record.conversation_id, &prefix)
            .await
            .map_err(EraseFailure::Remote)?
        {
            return plan
                .receipt()
                .ok_or_else(|| EraseFailure::Local(SdkError::PrxCall("prx_rejected")));
        }
        // Pin every incarnation before DELETE, and every receipt before the next scope.
        save(db, key, record).map_err(EraseFailure::Local)?;
    }
}
