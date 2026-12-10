// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable record of one `conversation.send` operation that carries prepared attachments.
//!
//! The record lives at `conversation-send/<operation-hash>` (the namespace retention and
//! capacity already bound). It carries the phase so a send parked off the account actor can
//! be resumed or reported after a restart. A send that names prepares also keeps the
//! fingerprinted request body here, inside the encrypted account database. That body is
//! removed on completion, when every prepare is retired, and when the record expires.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Where the operation stands. Transitions only move forward, except a retryable failure,
/// which leaves the record Pending in its last durable phase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SendPhase {
    /// Admitted and fingerprinted; no prepare has been claimed yet.
    #[default]
    Reserved,
    /// Prepares are claimed and the roster is planned.
    Preparing,
    /// The upload worker owns the sealed ciphertext; the actor is free meanwhile.
    Uploading,
    /// Grants are being wrapped for the planned targets.
    Wrapping,
    /// The final content is frozen and delivery has started.
    Delivering,
    /// Delivered and completed; the stored result replays.
    Sent,
}

/// The durable send receipt. Completion is set only after delivery is recorded.
#[derive(Serialize, Deserialize)]
pub(crate) struct SendRecord {
    pub(crate) fingerprint: String,
    pub(crate) expires_at: i64,
    #[serde(default)]
    pub(crate) completed: bool,
    #[serde(default)]
    pub(crate) completed_at: Option<i64>,
    #[serde(default)]
    pub(crate) phase: SendPhase,
    /// Lock or suspend hold. Cleared when that lifecycle ends, so the same operation runs again.
    /// An owner pause is a separate `UserPause` row and is not cleared here.
    #[serde(default)]
    pub(crate) paused: bool,
    /// The caller's operation id, kept only while the private intent is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) operation_id: Option<String>,
    /// Canonical request body that was fingerprinted. Present only for an unfinished prepare send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) intent: Option<StoredIntent>,
    #[serde(default)]
    pub(crate) client_message_id: String,
    #[serde(default)]
    pub(crate) conversation_id: String,
    #[serde(default)]
    pub(crate) prepare_ids: Vec<String>,
    #[serde(default)]
    pub(crate) message_id: Option<String>,
    #[serde(default)]
    pub(crate) deliveries: Vec<SendDelivery>,
    #[serde(default)]
    pub(crate) cancelled: bool,
    #[serde(default)]
    pub(crate) response: Option<serde_json::Value>,
}

/// The fingerprinted `conversation.send` body. The text is wiped when this value is dropped.
#[derive(Serialize, Deserialize)]
pub(crate) struct StoredIntent {
    pub(crate) body: String,
}

impl Drop for StoredIntent {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

/// A target's last durable submission attempt. Failed attempts may have remote effects.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SendDelivery {
    pub(crate) target: String,
    pub(crate) recipient_principal_commitment: Option<String>,
    pub(crate) state: String,
    pub(crate) error_code: Option<String>,
}

impl SendRecord {
    /// A newly admitted record, before any prepare is claimed.
    pub(crate) fn admitted(fingerprint: String, expires_at: i64) -> Self {
        Self {
            fingerprint,
            expires_at,
            completed: false,
            completed_at: None,
            phase: SendPhase::Reserved,
            paused: false,
            operation_id: None,
            intent: None,
            client_message_id: String::new(),
            conversation_id: String::new(),
            prepare_ids: Vec::new(),
            message_id: None,
            deliveries: Vec::new(),
            cancelled: false,
            response: None,
        }
    }
}

impl SendPhase {
    /// Wire name for an unfinished send. A completed send is not listed.
    #[must_use]
    pub(crate) fn pending_name(self) -> Option<&'static str> {
        match self {
            Self::Reserved => Some("reserved"),
            Self::Preparing => Some("preparing"),
            Self::Uploading => Some("uploading"),
            Self::Wrapping => Some("wrapping"),
            Self::Delivering => Some("delivering"),
            Self::Sent => None,
        }
    }
}

/// The prepare hard limit, in seconds. A stored prepare intent is not expired before this.
pub(crate) fn prepare_hard_secs() -> i64 {
    i64::try_from(super::meta::HARD).unwrap_or(86_400)
}

/// Drops the private body. The fingerprint receipt stays so a same-key replay still matches.
pub(crate) fn wipe_intent(record: &mut SendRecord) {
    record.intent.take();
    record.operation_id.take();
}

/// Prepare ids named by a stored body. A body that is not the send shape contributes none.
pub(crate) fn prepare_ids(body: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(rows) = value.get("prepares").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|row| row.get("prepare_id").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// Removes the private intent once every named prepare is retired. An empty prepare list is
/// already finished and is removed as well.
///
/// # Errors
/// Returns the caller's retirement check or a storage error.
pub(crate) fn retire_intent(
    client: &crate::RamfluxClient,
    operation: &str,
    mut retired: impl FnMut(&str) -> Result<bool, crate::SdkError>,
) -> Result<(), crate::SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let key = key(operation);
        let Some(mut record) = db.load_actor_state::<SendRecord>(&key)? else {
            return Ok(());
        };
        let Some(intent) = record.intent.as_ref() else {
            return Ok(());
        };
        let ids = prepare_ids(&intent.body);
        for id in &ids {
            if !retired(id)? {
                return Ok(());
            }
        }
        wipe_intent(&mut record);
        db.persist_actor_state(&key, &record)?;
        Ok(())
    })
}

/// Durable owner pause for one prepare. Separate from [`SendRecord::paused`].
#[derive(Serialize, Deserialize)]
pub(crate) struct UserPause {
    pub(crate) paused: bool,
}

/// Actor-state key for one prepare's owner pause.
pub(crate) fn user_pause_key(prepare: &str) -> String {
    format!(
        "transfer-user-pause/{}",
        ramflux_crypto::blake3_256_base64url("ramflux.transfer.user_pause.v1", prepare.as_bytes())
    )
}

/// Moves the record to `next` if that is forward progress. A replay that re-runs an earlier
/// stage never rewinds the record.
pub(crate) fn advance(record: &mut SendRecord, next: SendPhase) {
    if next > record.phase {
        record.phase = next;
    }
}

/// Actor-state key for one operation: the operation id is hashed so the key is bounded.
pub(crate) fn key(operation: &str) -> String {
    format!(
        "conversation-send/{}",
        ramflux_crypto::blake3_256_base64url(
            "ramflux.conversation.send.operation.v1",
            operation.as_bytes()
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_pause_key_is_not_the_send_record() {
        let send = key("operation-1");
        let pause = user_pause_key("prepare-1");
        assert!(send.starts_with("conversation-send/"), "the send receipt keeps its namespace");
        assert!(pause.starts_with("transfer-user-pause/"), "an owner pause is its own row");
        assert_ne!(send, pause);
        assert_eq!(pause, user_pause_key("prepare-1"), "the pause key is stable");
        let record = SendRecord::admitted("fp".into(), 1);
        assert!(!record.paused, "a new receipt is not a lifecycle hold");
    }
}
