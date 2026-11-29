// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bridge existing account operation receipts to the durable join request identity.
use super::{
    GroupEngine, JoinOutcome, host, join, join_result,
    store::{PendingRow, Store},
};
use crate::{RamfluxClient, SdkError};
use serde_json::{Value, json};
pub(super) const OPERATIONS: &str = "rf/lg/join-operation-request";
const INTENTS: &str = "rf/lg/join-operation-intents";
fn link_key(link: &str) -> [u8; 32] {
    *blake3::hash(link.as_bytes()).as_bytes()
}
fn op_key(op: &str) -> [u8; 32] {
    *blake3::hash(op.as_bytes()).as_bytes()
}

pub(super) fn attach(store: &Store, row: &mut PendingRow, link: &str) -> Result<(), SdkError> {
    let operations: Vec<String> = store.read(INTENTS, &link_key(link))?.unwrap_or_default();
    for operation in operations {
        if !row.join_operations.contains(&operation) {
            if row.join_operations.len() >= 32 {
                return Err(host::fail("rate_limited", "join operation aliases"));
            }
            row.join_operations.push(operation);
        }
    }
    Ok(())
}
pub(super) fn bind_pending(store: &Store, row: &PendingRow) -> Result<(), SdkError> {
    for operation in &row.join_operations {
        store.write(OPERATIONS, &op_key(operation), &row.request_id)?;
    }
    Ok(())
}
pub(super) fn value(outcome: &JoinOutcome) -> Value {
    match outcome {
        JoinOutcome::Joined { group_id } => {
            json!({"state":"joined","group_id":host::b64(group_id)})
        }
        JoinOutcome::Pending { request_id, reason, expires_at } => {
            json!({"state":"pending","request_id":request_id,"reason":reason,"expires_at":expires_at})
        }
        JoinOutcome::Refused { reason, params } => {
            json!({"state":"refused","reason":reason,"params":params})
        }
    }
}
/// Caller holds the same account write transaction that commits the terminal projection/MLS.
pub(super) fn complete(
    client: &RamfluxClient,
    store: &Store,
    row: &PendingRow,
    outcome: &JoinOutcome,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    if !db.in_transaction()? {
        return Err(host::fail(
            "internal",
            "terminal join completion requires account transaction",
        ));
    }
    db.join_write(|| {
        let joined = value(outcome);
        let cancel = join_result::cancel_value(&row.request_id, outcome, &row.group_id);
        for operation in &row.join_operations {
            db.complete_operation(operation, &joined)?;
        }
        for operation in &row.cancel_operations {
            db.complete_operation(operation, &cancel)?;
        }
        if !row.link.is_empty() {
            store.remove(INTENTS, &link_key(&row.link))?;
        }
        Ok(())
    })
}
impl GroupEngine<'_> {
    pub(crate) async fn join_invite_keyed(
        &self,
        link: &str,
        operation: &str,
        deadline: u64,
        now: u64,
    ) -> Result<JoinOutcome, SdkError> {
        if operation.is_empty() || operation.len() > 256 {
            return Err(host::fail("bad_request", "operation_id"));
        }
        let store = self.store_handle()?;
        let key = op_key(operation);
        if let Some(request_id) = store.read::<String>(OPERATIONS, &key)? {
            if let Some(identity) =
                store.read::<[u8; 32]>("rf/lg/join-terminal-request", request_id.as_bytes())?
                && let Some(done) =
                    store.read::<join_result::Terminal>(join_result::TERMINAL, &identity)?
            {
                return Ok(done.outcome);
            }
            let row = store
                .pending()?
                .into_iter()
                .find(|r| r.request_id == request_id)
                .ok_or_else(|| {
                    host::fail("join_outcome_unavailable", "retained request outcome unavailable")
                })?;
            return self.welcome_poll(&row.group_id, now).await;
        }
        let current = crate::push_keyset::unix_millis_now()
            .ok_or_else(|| host::fail("internal", "join clock"))?;
        if deadline <= current || deadline > current.saturating_add(30_000) {
            return Err(host::fail("bad_request", "join deadline"));
        }
        if host::parse_invite_link(link).is_err() {
            return Ok(join::refused("link_invalid", Value::Null));
        }
        let link_key = link_key(link);
        let mut operations: Vec<String> = store.read(INTENTS, &link_key)?.unwrap_or_default();
        if !operations.iter().any(|id| id == operation) {
            if operations.len() >= 32 {
                return Err(host::fail("rate_limited", "join operation aliases"));
            }
            operations.push(operation.to_owned());
            store.write(INTENTS, &link_key, &operations)?;
        }
        let outcome = match tokio::time::timeout(
            std::time::Duration::from_millis(deadline - current),
            self.join_invite(link, now),
        )
        .await
        {
            Ok(outcome) => outcome?,
            Err(_) => {
                let row =
                    store.pending()?.into_iter().find(|r| r.link == link).ok_or_else(|| {
                        host::fail(
                            "operation_pending",
                            "join submission interrupted; retry same operation",
                        )
                    })?;
                join::pending_outcome(&row)
            }
        };
        if !matches!(outcome, JoinOutcome::Pending { .. }) {
            store.remove(INTENTS, &link_key)?;
        }
        Ok(outcome)
    }
}
