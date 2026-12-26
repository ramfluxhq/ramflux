// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Read-only operation replay before any network gate or durable reservation.

use std::collections::BTreeSet;
use std::sync::Mutex;

use crate::{LocalBusFrame, SdkError};
use ramflux_storage::{AccountDb, OperationLookup, StorageError};
use serde_json::Value;

/// Keyed operations executing in this process, as `account NUL key`. An entry exists from the
/// moment a keyed command is admitted until its result is returned, on every exit path.
static LIVE: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Holds one live entry; dropping it releases the operation for a later resume.
pub(crate) struct Live(String);

impl Drop for Live {
    fn drop(&mut self) {
        if let Ok(mut live) = LIVE.lock() {
            live.remove(&self.0);
        }
    }
}

pub(crate) struct MutationIntent<'a> {
    pub key: Option<&'a str>,
    fingerprint: Option<String>,
    method: &'a str,
    body: &'a Value,
    identity_operation: Option<&'a str>,
    pub(crate) resumes: bool,
}

impl<'a> MutationIntent<'a> {
    pub(crate) fn new(request: &'a LocalBusFrame) -> Result<Self, SdkError> {
        let key = request
            .operation_id
            .as_deref()
            .or_else(|| request.body.get("idempotency_key").and_then(Value::as_str));
        if key.is_some_and(|key| key.is_empty() || key.len() > 256) {
            return Err(SdkError::LocalBus("operation_id must contain 1 to 256 bytes".into()));
        }
        let key = key
            .filter(|_| !crate::search::capability::is_method(&request.method))
            .filter(|_| !matches!(request.method.as_str(), "object.fetch" | "call.media.session"));
        let fingerprint = key
            .map(|_| {
                ramflux_protocol::canonical_json_bytes(&(&request.method, &request.body)).map(
                    |intent| ramflux_crypto::blake3_256_base64url("ramflux.operation.v1", &intent),
                )
            })
            .transpose()?;
        Ok(Self {
            key,
            fingerprint,
            method: request.method.as_str(),
            body: &request.body,
            identity_operation: match request.method.as_str() {
                "call.invite" => {
                    Some(request.operation_id.as_deref().unwrap_or(request.request_id.as_str()))
                }
                "conversation.send" => request.operation_id.as_deref(),
                _ => None,
            },
            resumes: matches!(
                request.method.as_str(),
                "conversation.send"
                    | "group.send"
                    | "group.message.edit"
                    | "group.message.react"
                    | "group.message.delete"
                    | "agent.approval.publish"
            ) || (matches!(
                request.method.as_str(),
                "task.start"
                    | "task.propose"
                    | "task.accept"
                    | "task.decline"
                    | "task.update"
                    | "task.cancel"
                    | "task.resolve"
            ) && request
                .body
                .get("message_id")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.is_empty()))
                || super::publication_wait::carries_group_media(request),
        })
    }
    /// Claims the operation for this process. A key already live here is refused, never resumed.
    /// # Errors
    /// Returns `OperationReconciliationRequired` when the key is already executing.
    pub(crate) fn enter(&self, account_id: &str) -> Result<Option<Live>, SdkError> {
        let Some(key) = self.key else { return Ok(None) };
        let id = format!("{account_id}\u{0}{key}");
        let mut live = LIVE
            .lock()
            .map_err(|_| SdkError::LocalBus("operation registry unavailable".to_owned()))?;
        if !live.insert(id.clone()) {
            return Err(
                StorageError::OperationReconciliationRequired { key: key.to_owned() }.into()
            );
        }
        Ok(Some(Live(id)))
    }

    /// Only explicitly receipt-backed commands resume a matched operation. The live guard
    /// still serializes each key; their durable SDK state reconciles effects before resubmission.
    fn resumable(&self) -> bool {
        self.resumes || self.group_receipt() || self.method == "attachment.import.begin"
    }
    fn group_receipt(&self) -> bool {
        matches!(
            self.method,
            "group.join"
                | "group.join.cancel"
                | "group.requests.decline"
                | "group.role.set"
                | "group.owner.transfer"
                | "group.dissolve"
        )
    }
    fn progressive(&self, body: &Value) -> bool {
        // Import admission owns the durable binding and the volatile handle. Even a completed
        // begin receipt must reconcile that handle, or a restart replays an unusable ID.
        (self.method == "attachment.import.begin"
            && body.get("object_erased").and_then(Value::as_bool) != Some(true))
            || (matches!(self.method, "group.join" | "group.join.cancel")
                && body.get("state").and_then(Value::as_str) == Some("pending"))
    }

    fn held_send_response(&self, body: &Value) -> bool {
        self.method == "conversation.send"
            && body.get("delivery_state").and_then(Value::as_str) == Some("pending")
            && body.get("message_id").is_some_and(Value::is_null)
            && body.get("deliveries").and_then(Value::as_array).is_some_and(Vec::is_empty)
            && matches!(
                body.get("reason").and_then(Value::as_str),
                Some(
                    "creating" | "orderer_unreachable" | "awaiting_welcome" | "awaiting_device_add"
                )
            )
    }

    fn replay_identity(&self, db: &AccountDb) -> Result<(), SdkError> {
        if let Some(operation) = self.identity_operation {
            if self.method == "conversation.send" {
                super::dispatch::conversation_send::replay_identity_refusal(
                    db, operation, self.body,
                )?;
            } else {
                crate::client::trust_pins::replay_terminal(db, operation)?;
            }
        }
        Ok(())
    }

    pub(crate) fn lookup(&self, db: &AccountDb) -> Result<Option<Value>, SdkError> {
        let (Some(key), Some(fingerprint)) = (self.key, self.fingerprint.as_deref()) else {
            self.replay_identity(db)?;
            return Ok(None);
        };
        let receipt = db.lookup_operation(key, fingerprint)?;
        // A saved identity refusal supersedes a pending reservation or an MLS
        // establishment hold. Final responses and mismatched inputs keep their
        // existing precedence. A hold with no refusal still returns its cached
        // response; its background drain owns any actual retry.
        let replay_identity = match &receipt {
            OperationLookup::Absent | OperationLookup::Pending => true,
            OperationLookup::Completed(body) => self.held_send_response(body),
            OperationLookup::Mismatch => false,
        };
        if replay_identity {
            self.replay_identity(db)?;
        }
        match receipt {
            OperationLookup::Absent => Ok(None),
            OperationLookup::Completed(body)
                if body.get("object_erased").and_then(Value::as_bool) == Some(true) =>
            {
                Err(SdkError::ObjectErased)
            }
            OperationLookup::Completed(body) if self.progressive(&body) => Ok(None),
            OperationLookup::Completed(body) => Ok(Some(body)),
            OperationLookup::Pending if self.resumable() => Ok(None),
            OperationLookup::Pending => {
                Err(StorageError::OperationReconciliationRequired { key: key.to_owned() }.into())
            }
            OperationLookup::Mismatch if self.group_receipt() => Err(SdkError::LocalBusRefused {
                code: "operation_conflict".to_owned(),
                message: "operation_id reused with different input".to_owned(),
                body: Box::new(
                    serde_json::json!({"reason_code":"operation_conflict","details":{}}),
                ),
            }),
            OperationLookup::Mismatch => Err(StorageError::EventIdConflict(key.to_owned()).into()),
        }
    }
    pub(crate) fn reserve(&self, db: &AccountDb) -> Result<Option<Value>, SdkError> {
        let (Some(key), Some(fingerprint)) = (self.key, self.fingerprint.as_deref()) else {
            return Ok(None);
        };
        if self.resumable() {
            match db.lookup_operation(key, fingerprint)? {
                OperationLookup::Pending => return Ok(None),
                OperationLookup::Completed(body) if self.progressive(&body) => return Ok(None),
                _ => {}
            }
        }
        db.reserve_operation(key, fingerprint, self.method).map_err(SdkError::from)
    }
}
