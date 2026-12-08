// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account runtime persistence facade.

mod acknowledgements;
mod actor_backoff;
mod config;
mod control;
pub(super) mod message_origin;
mod operations;
pub use operations::OperationLookup;
mod outbox;
mod own_copy;
mod ratchet_metadata;
mod ratchet_retirement;
mod receipt_retention;
mod recovery;
mod retention;
mod schema;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct AccountOutboxEntry {
    pub sequence: i64,
    pub table_name: String,
    pub change_kind: String,
    pub row_id: i64,
    #[serde(default)]
    pub keys: serde_json::Value,
}
