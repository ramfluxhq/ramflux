// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Content-free durable history views shared by the read API and account journal.
use super::page::Transfer;
use super::producer::{Outgoing, TRANSFER, TRANSFER_LIFETIME};
use super::receiver_state::INCOMING;
use super::{RamfluxClient, SdkError};
use serde_json::{Value, json};

impl RamfluxClient {
    /// Read persisted own-device history progress and incomplete counts.
    /// # Errors
    /// Returns account-lock, authority and storage errors.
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
        let incomplete_count = transfers.iter().fold(0_u64, |count, view| {
            count.saturating_add(view["incomplete_count"].as_u64().unwrap_or(0))
        });
        Ok(
            json!({"transfers":transfers,"history_incomplete":transfers.iter().any(|view| view["history_incomplete"] == true),"incomplete_count":incomplete_count}),
        )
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
            return Ok(Some(json!({
                "direction":"outgoing", "device":target,
                "transfer_id":ramflux_protocol::encode_base64url(&row.transfer_id),
                "state":if row.failure.is_some() {"incomplete"} else if row.done {"complete"} else {"transferring"},
                "acknowledged_pages":row.acknowledged_pages,"accepted_items":row.exported,
                "submitted_pages":row.next_page,"pending_pages":row.awaiting.len() + usize::from(row.in_flight.is_some()),
                "refused_pages":row.refused_pages,"refused_items":row.refused_items,"skipped_items":row.skipped,
                "history_incomplete":incomplete,"incomplete_count":row.refused_items.saturating_add(row.skipped),
                "failure":row.failure,"unknown_tail":row.failure.is_some() && !row.scan_done,
                "deadline":row.started_at.saturating_add(TRANSFER_LIFETIME),
            })));
        }
        if let Some(source) = key.strip_prefix(INCOMING) {
            let Some(row) = db.load_actor_state::<Transfer>(key)? else { return Ok(None) };
            return Ok(Some(json!({
                "direction":"incoming", "device":source,
                "transfer_id":ramflux_protocol::encode_base64url(&row.id),
                "state":if row.pending.is_empty() {"applied"} else {"waiting"},
                "received_pages":row.received_pages,"accepted_items":row.received_items,
                "pending_pages":row.pending.len(),"refused_pages":row.refused_pages,"refused_items":row.refused_items,
                "history_incomplete":row.refused_items > 0 || row.refused_pages > 0,
                "incomplete_count":row.refused_items,"cumulative":true,
            })));
        }
        Ok(None)
    }
}
