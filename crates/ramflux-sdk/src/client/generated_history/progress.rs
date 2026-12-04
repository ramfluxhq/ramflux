// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Content-free durable history views shared by the read API and account journal.
use super::page::Transfer;
use super::producer::{Outgoing, TRANSFER};
use super::receiver_state::INCOMING;
use super::{RamfluxClient, SdkError};
use serde_json::{Value, json};

impl RamfluxClient {
    /// Read persisted own-device history progress and incomplete counts.
    /// # Errors
    /// Returns account-lock and storage errors.
    pub fn generated_history_status(&self) -> Result<Value, SdkError> {
        let db = self.account_db()?;
        let mut transfers = Vec::new();
        for prefix in [TRANSFER, INCOMING] {
            for key in db.actor_state_key_page(prefix, 64)? {
                if let Some(view) = self.generated_history_progress_row(&key)? {
                    transfers.push(view);
                }
            }
        }
        // The receiver has no authenticated terminal notice. Its own enrollment clock
        // supplies a conservative bound; receiving visible pages cannot prove there is no tail.
        let receiver_deadline =
            db.load_actor_state::<u64>("history/enrollment-received")?.map(|at| {
                at.saturating_add(ramflux_storage::PAIRING_HISTORY_LIFETIME_SECONDS)
                    .saturating_add(crate::custody::pairing::readiness::DECLARATION_MARGIN_SECONDS)
            });
        let now = crate::custody::network_now()?;
        let receiver_expired = receiver_deadline.is_some_and(|deadline| now >= deadline);
        let incomplete = receiver_expired
            || db.pairing_history_incomplete()?
            || transfers.iter().any(|view| view["history_incomplete"] == true);
        let active = receiver_deadline.is_some_and(|deadline| now < deadline)
            || transfers
                .iter()
                .any(|view| view["state"] == "transferring" || view["state"] == "waiting");
        let state = if incomplete {
            "incomplete"
        } else if active {
            "transferring"
        } else if transfers.is_empty() {
            "idle"
        } else {
            "complete"
        };
        let incomplete_count = transfers.iter().fold(0_u64, |count, view| {
            count.saturating_add(view["incomplete_count"].as_u64().unwrap_or(0))
        });
        Ok(json!({"state":state,"transfers":transfers,
                "history_incomplete":incomplete,"incomplete_count":incomplete_count}))
    }

    pub(crate) fn generated_history_progress_row(
        &self,
        key: &str,
    ) -> Result<Option<Value>, SdkError> {
        let db = self.account_db()?;
        if let Some(target) = key.strip_prefix(TRANSFER) {
            let Some(row) = db.load_actor_state::<Outgoing>(key)? else { return Ok(None) };
            let incomplete = row.failure.is_some()
                || row.refused_items > 0
                || row.refused_pages > 0
                || row.skipped > 0;
            // "complete" only means every page was settled: refused or skipped items can remain,
            // so consumers must read `history_incomplete` before reporting full history.
            return Ok(Some(json!({
                "direction":"outgoing", "device":target,
                "transfer_id":ramflux_protocol::encode_base64url(&row.transfer_id),
                "state":if row.failure.is_some() {"incomplete"} else if row.done {"complete"} else {"transferring"},
                "accepted_pages":row.acknowledged_pages.saturating_sub(row.refused_pages),"acknowledged_pages":row.acknowledged_pages,"accepted_items":row.exported,
                "submitted_pages":row.next_page,"pending_pages":row.awaiting.len() + usize::from(row.in_flight.is_some()),
                "pending_items":row.awaiting.iter().map(|p| u64::try_from(p.flight.owners.len()).unwrap_or(u64::MAX)).sum::<u64>().saturating_add(row.in_flight.as_ref().map_or(0, |flight| u64::try_from(flight.owners.len()).unwrap_or(u64::MAX))),
                "refused_pages":row.refused_pages,"refused_items":row.refused_items,"skipped_items":row.skipped,
                "history_incomplete":incomplete,"incomplete_count":row.refused_items.saturating_add(row.skipped),
                "failure":row.failure,"unknown_tail":row.failure.is_some() && !row.scan_done,
                "deadline":row.deadline,
            })));
        }
        if let Some(source) = key.strip_prefix(INCOMING) {
            let Some(row) = db.load_actor_state::<Transfer>(key)? else { return Ok(None) };
            return Ok(Some(json!({
                "direction":"incoming", "device":source,
                "transfer_id":ramflux_protocol::encode_base64url(&row.progress_id),
                "state":if row.refused_items > 0 || row.refused_pages > 0 {"incomplete"} else if row.pending.iter().any(|p| p.ack.transfer_id == row.progress_id) {"waiting"} else {"applied"},
                "accepted_pages":row.received_pages.saturating_sub(row.refused_pages),"received_pages":row.received_pages,"accepted_items":row.received_items,
                "pending_pages":row.pending.iter().filter(|p| p.ack.transfer_id == row.progress_id).count(),"pending_items":row.pending.iter().filter(|p| p.ack.transfer_id == row.progress_id).map(|p| u64::from(p.ack.item_count)).sum::<u64>(),"refused_pages":row.refused_pages,"refused_items":row.refused_items,
                "history_incomplete":row.refused_items > 0 || row.refused_pages > 0,
                "incomplete_count":row.refused_items,
            })));
        }
        Ok(None)
    }
}
