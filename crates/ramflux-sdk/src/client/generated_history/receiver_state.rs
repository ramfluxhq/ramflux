// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Durable receiver receipts, prerequisite observations and suspension-safe refusal counts.
use super::page::{RETIRED_CAPACITY, Transfer};
use super::producer::{MAX_TARGETS, TRANSFER_LIFETIME, WINDOW, refused};
use super::{RamfluxClient, SdkError, g};
use crate::client::identity_authority::HeadUse;
use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
use prost::Message as _;
use ramflux_crypto::RootQualifiedDeviceRef;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;

pub(super) const INCOMING: &str = "routed/history-transfer/";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Pending {
    pub(super) ack: g::HistoryPageAck,
    pub(super) first_seen: i64,
    pub(super) expires_at: i64,
}

struct Observation {
    envelope: String,
    source: RootQualifiedDeviceRef,
    pending: Pending,
}

// A synchronous receive attempt can roll back W1 before its failure is retained. Only this
// content-free, already authenticated observation crosses that boundary; the failure handler
// checks the exact envelope before committing it. One observation per account-writer thread.
thread_local! {
    static OBSERVED: RefCell<Option<Observation>> = const { RefCell::new(None) };
}

pub(super) fn transfer_key(source: &str) -> String {
    format!("{INCOMING}{source}")
}

pub(super) fn observe(
    entry: &crate::GatewayInboxEntry,
    source: &RootQualifiedDeviceRef,
    page: &g::HistoryPage,
) {
    let Ok(ack) = ack_for(page, 0, false) else { return };
    let first_seen = crate::time::now_unix_timestamp();
    let expires_at = first_seen
        .saturating_add(TRANSFER_LIFETIME)
        .min(entry.envelope.created_at.saturating_add(i64::from(entry.envelope.ttl)));
    OBSERVED.with(|cell| {
        *cell.borrow_mut() = Some(Observation {
            envelope: entry.envelope.envelope_id.clone(),
            source: source.clone(),
            pending: Pending { ack, first_seen, expires_at },
        });
    });
}

pub(super) fn ack_for(
    page: &g::HistoryPage,
    refused_items: usize,
    refused_page: bool,
) -> Result<g::HistoryPageAck, SdkError> {
    Ok(g::HistoryPageAck {
        transfer_id: page.transfer_id.clone(),
        page: page.page,
        page_digest: page.page_digest.clone(),
        item_count: u32::try_from(page.items.len())
            .map_err(|_| refused("history item count overflow"))?,
        refused_items: u32::try_from(refused_items)
            .map_err(|_| refused("history refusal count overflow"))?,
        refused: refused_page,
        refused_prefix_items: 0,
        contiguous: false,
    })
}

impl RamfluxClient {
    pub(super) fn load_history_receiver(&self, key: &str) -> Result<Transfer, SdkError> {
        let db = self.account_db()?;
        if let Some(state) = db.load_actor_state::<Transfer>(key)? {
            return Ok(state);
        }
        if db.actor_state_usage(INCOMING)?.0 >= MAX_TARGETS {
            return Err(refused("history source row capacity reached"));
        }
        Ok(Transfer::default())
    }

    pub(super) fn stage_history_ack(
        &self,
        source: &RootQualifiedDeviceRef,
        ack: &g::HistoryPageAck,
    ) -> Result<(), SdkError> {
        self.authorize_history_ack_source(source)?;
        let control = crate::client::generated_control::control_from_payload(
            g::control::Payload::OwnHistoryAck(ack.clone()),
        )?;
        let bytes = control.encode_to_vec();
        let id = ramflux_protocol::hash_base64url("ramflux.history.page-ack.v1", &bytes);
        let conversation = format!("own-history:{}", self.own_account_anchor()?);
        crate::bus::own_device_copy::stage_to(
            self,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::Control,
                id: &id,
                created_at: crate::time::now_unix_timestamp(),
                conversation: &conversation,
                body: &bytes,
            },
            source,
        )
    }

    pub(super) fn begin_history_progress(state: &mut Transfer, transfer: &[u8]) {
        if state.progress_id != transfer {
            state.progress_id = transfer.to_vec();
            state.received_pages = 0;
            state.received_items = 0;
            state.refused_pages = 0;
            state.refused_items = 0;
        }
    }

    pub(super) fn record_history_receipt(state: &mut Transfer, ack: &mut g::HistoryPageAck) {
        ack.contiguous = !ack.refused && state.id == ack.transfer_id && state.last_page == ack.page;
        if ack.contiguous {
            state.prefix_refused_items =
                state.prefix_refused_items.saturating_add(u64::from(ack.refused_items));
            ack.refused_prefix_items = state.prefix_refused_items;
        }
        if ack.refused {
            Self::record_history_item_refusal(
                state,
                &ack.transfer_id,
                ack.page,
                usize::MAX,
                crate::error::GeneratedRefusalCode::Content,
            );
        }
        state.pending.retain(|pending| {
            pending.ack.transfer_id != ack.transfer_id || pending.ack.page != ack.page
        });
        if state.progress_id == ack.transfer_id {
            state.received_pages = state.received_pages.saturating_add(1);
            state.received_items = state
                .received_items
                .saturating_add(u64::from(ack.item_count.saturating_sub(ack.refused_items)));
            state.refused_items = state.refused_items.saturating_add(u64::from(ack.refused_items));
            state.refused_pages = state.refused_pages.saturating_add(u64::from(ack.refused));
        }
        state.receipts.insert(super::page::receipt_key(&ack.transfer_id, ack.page), ack.clone());
        while state.receipts.len() > RETIRED_CAPACITY {
            state.receipts.pop_first();
        }
    }

    /// Called only after the failed receive transaction rolled back and policy admission ended.
    pub(crate) fn note_generated_history_pending(
        &self,
        entry: &crate::GatewayInboxEntry,
        retained: bool,
    ) -> Result<(), SdkError> {
        let observed = OBSERVED.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.as_ref().is_some_and(|value| value.envelope == entry.envelope.envelope_id) {
                slot.take()
            } else {
                None
            }
        });
        let Some(observed) = observed else { return Ok(()) };
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if observed.source != source {
            return Err(refused("history pending observation source mismatch"));
        }
        self.authorize_history_ack_source(&source)?;
        let db = self.account_db()?;
        let key = transfer_key(source.storage_key());
        db.write_transaction(|| {
            let mut state = self.load_history_receiver(&key)?;
            let ack = &observed.pending.ack;
            if state.receipt(&ack.transfer_id, ack.page).is_some() {
                return Ok(());
            }
            if state
                .pending
                .iter()
                .any(|old| old.ack.transfer_id == ack.transfer_id && old.ack.page == ack.page)
            {
                return Ok(());
            }
            Self::begin_history_progress(&mut state, &ack.transfer_id);
            if !retained || state.pending.len() >= WINDOW {
                let mut ack = ack.clone();
                ack.refused = true;
                ack.refused_items = ack.item_count;
                Self::record_history_receipt(&mut state, &mut ack);
                self.stage_history_ack(&source, &ack)?;
            } else {
                let mut pending = observed.pending;
                let start = if state.id == pending.ack.transfer_id {
                    state.started_at
                } else {
                    state
                        .pending
                        .iter()
                        .filter(|old| old.ack.transfer_id == pending.ack.transfer_id)
                        .map(|old| old.first_seen)
                        .min()
                        .unwrap_or(pending.first_seen)
                };
                pending.expires_at =
                    pending.expires_at.min(start.saturating_add(TRANSFER_LIFETIME));
                state.pending.push(pending);
            }
            db.persist_actor_state(&key, &state)?;
            Ok(())
        })
    }

    pub(super) fn expire_received_history(&self, now: i64) -> Result<(), SdkError> {
        let db = self.account_db()?;
        for key in db.actor_state_key_page(INCOMING, 64)? {
            let Some(mut state) = db.load_actor_state::<Transfer>(&key).unwrap_or_else(|error| {
                tracing::warn!(%error, "history receiver row unreadable; skipped");
                None
            }) else {
                continue;
            };
            let expired = state
                .pending
                .iter()
                .filter(|pending| pending.expires_at <= now)
                .cloned()
                .collect::<Vec<_>>();
            if expired.is_empty() {
                continue;
            }
            let source = key.strip_prefix(INCOMING).and_then(|id| self.device_identity(id).ok());
            let settled = db.write_transaction(|| {
                for pending in &expired {
                    let mut ack = pending.ack.clone();
                    ack.refused = true;
                    ack.refused_items = ack.item_count;
                    Self::record_history_receipt(&mut state, &mut ack);
                    if let Some(source) = &source {
                        // An expired/revoked source cannot send; its durable refusal still stands.
                        if let Err(SdkError::Storage(error)) = self.stage_history_ack(source, &ack)
                        {
                            return Err(SdkError::Storage(error));
                        }
                    }
                }
                db.persist_actor_state(&key, &state)?;
                Ok(())
            });
            if let Err(error) = settled {
                tracing::warn!(%error, "history receipt expiry failed; retrying later");
            }
        }
        Ok(())
    }
}
