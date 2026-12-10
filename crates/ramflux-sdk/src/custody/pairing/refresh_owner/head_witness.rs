// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded exact journal witnesses; immutable candidate bytes stay in the one real head row.
use crate::SdkError;
use ramflux_storage::{AccountDb, HeadRow};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeadWitness {
    pub account_id: String,
    pub operation_id: String,
    pub kind: String,
    pub base_record_hash: String,
    pub base_epoch: u64,
    pub candidate_hash: String,
    pub state: String,
    pub ack: Option<Vec<u8>>,
    binding: String,
}
impl HeadWitness {
    pub(super) fn capture(row: &HeadRow) -> Result<Self, SdkError> {
        // The digest binds every real journal field, including exact candidate bytes, without
        // persisting several JSON number arrays of the same up-to-five-MiB candidate.
        let candidate =
            ramflux_protocol::hash_base64url("ramflux.local.refresh_candidate.v1", &row.candidate);
        let binding = ramflux_protocol::custody::framed_hash(
            "ramflux.local.refresh_head.v1",
            &(
                &row.account_id,
                &row.operation_id,
                &row.invitation_id,
                row.generation,
                &row.kind,
                &row.base_record_hash,
                row.base_epoch,
                &row.publisher_ref,
                candidate,
                &row.candidate_hash,
                &row.state,
                &row.ack,
                &row.recipient_ref,
                &row.revoked_ref,
                row.created_at,
            ),
        )?;
        Ok(Self {
            account_id: row.account_id.clone(),
            operation_id: row.operation_id.clone(),
            kind: row.kind.clone(),
            base_record_hash: row.base_record_hash.clone(),
            base_epoch: row.base_epoch,
            candidate_hash: row.candidate_hash.clone(),
            state: row.state.clone(),
            ack: row.ack.clone(),
            binding,
        })
    }
}
pub(super) fn actual(db: &AccountDb) -> Result<Option<HeadWitness>, SdkError> {
    db.pairing_head()?.as_ref().map(HeadWitness::capture).transpose()
}
pub(super) fn exact(
    db: &AccountDb,
    expected: Option<&HeadWitness>,
) -> Result<Option<HeadRow>, SdkError> {
    let row = db.pairing_head()?;
    if row.as_ref().map(HeadWitness::capture).transpose()?.as_ref() != expected {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    Ok(row)
}
