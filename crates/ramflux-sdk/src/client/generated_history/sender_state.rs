// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Credit, receipt matching and retirement of the durable outgoing history window.
use super::delivery::{ACK_RETRY_SECS, Cached, MAX_PAGE_ATTEMPTS, backoff};
use super::producer::{
    Awaiting, InFlight, Outgoing, TRANSFER, TRANSFER_LIFETIME, WINDOW, page_key, refused,
};
use super::{RamfluxClient, SdkError, g};
use crate::client::identity_authority::{HeadUse, NativeOperation};
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::Envelope;

pub(super) struct SelectedPage {
    pub(super) retry_page: Option<u64>,
    pub(super) envelope: Option<Envelope>,
}

pub(super) fn waiting_key(target: &str, page: u64) -> String {
    page_key(&format!("{target}/{page}"))
}

impl RamfluxClient {
    pub(super) fn live_history_target(
        &self,
        key: &str,
        row: &mut Outgoing,
    ) -> Result<Option<RootQualifiedDeviceRef>, SdkError> {
        let Ok(target) = self.device_identity(&row.target) else {
            self.fail_history_transfer(key, row, "target_removed")?;
            return Ok(None);
        };
        match self.history_target_epoch(&target) {
            Ok(Some(epoch)) if epoch == row.target_epoch => Ok(Some(target)),
            Ok(_) => {
                self.fail_history_transfer(key, row, "target_removed")?;
                Ok(None)
            }
            Err(SdkError::InboundPending(_) | SdkError::DirectoryAuthorityUnavailable { .. }) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// `Some((page, bytes))` reserves a due retry or a free slot for a new page.
    pub(super) fn select_history_page(
        &self,
        key: &str,
        row: &mut Outgoing,
        now: i64,
    ) -> Result<Option<SelectedPage>, SdkError> {
        let db = self.account_db()?;
        if let Some(index) = row.awaiting.iter().position(|entry| entry.retry_at <= now) {
            let Some(waiting) = row.awaiting.get_mut(index) else { return Ok(None) };
            if waiting.attempts >= MAX_PAGE_ATTEMPTS {
                self.fail_history_transfer(key, row, "ack_retry_exhausted")?;
                return Ok(None);
            }
            waiting.attempts = waiting.attempts.saturating_add(1);
            waiting.retry_at = now.saturating_add(backoff(waiting.attempts));
            let flight = waiting.flight.clone();
            if !self.retained_history_flight(row, &flight, true)? {
                self.fail_history_transfer(key, row, "history_evidence_retired")?;
                return Ok(None);
            }
            let cached = db.load_actor_state::<Cached>(&waiting_key(&row.target, flight.page))?;
            db.persist_actor_state(key, row)?;
            return Ok(cached.map(|cached| SelectedPage {
                retry_page: Some(flight.page),
                envelope: Some(cached.envelope),
            }));
        }
        if row.next_at > now || row.scan_done || row.awaiting.len() >= WINDOW {
            return Ok(None);
        }
        if row.attempts >= MAX_PAGE_ATTEMPTS {
            self.fail_history_transfer(key, row, "page_retry_exhausted")?;
            return Ok(None);
        }
        let envelope = if let Some(flight) = row.in_flight.as_ref() {
            if !self.retained_history_flight(row, flight, false)? {
                self.fail_history_transfer(key, row, "history_evidence_retired")?;
                return Ok(None);
            }
            db.load_actor_state::<Cached>(&page_key(&row.target))?.map(|cached| cached.envelope)
        } else {
            None
        };
        row.attempts = row.attempts.saturating_add(1);
        row.next_at = now.saturating_add(backoff(row.attempts));
        db.persist_actor_state(key, row)?;
        Ok(Some(SelectedPage { retry_page: None, envelope }))
    }

    pub(super) fn retained_history_flight(
        &self,
        row: &Outgoing,
        flight: &InFlight,
        waiting: bool,
    ) -> Result<bool, SdkError> {
        let key =
            if waiting { waiting_key(&row.target, flight.page) } else { page_key(&row.target) };
        let Some(cached) = self.account_db()?.load_actor_state::<Cached>(&key)? else {
            return Ok(false);
        };
        Ok(cached.transfer_id == row.transfer_id
            && cached.page == flight.page
            && cached.envelope.envelope_id == flight.envelope_id
            && cached.envelope.payload_hash == flight.payload_hash
            && cached.envelope.created_at.saturating_add(i64::from(cached.envelope.ttl))
                > crate::time::now_unix_timestamp())
    }

    pub(super) fn history_page_submitted(&self, row: &mut Outgoing) -> Result<(), SdkError> {
        let Some(flight) = row.in_flight.take() else { return Ok(()) };
        if row.awaiting.len() >= WINDOW {
            return Err(refused("history credit exhausted"));
        }
        let db = self.account_db()?;
        let current = page_key(&row.target);
        let cached = db
            .load_actor_state::<Cached>(&current)?
            .ok_or_else(|| refused("history cached page missing"))?;
        let key = waiting_key(&row.target, flight.page);
        db.persist_actor_state(&key, &cached)?;
        for owner in &flight.owners {
            db.bind_message_container_reference(owner, &key)?;
        }
        db.retire_history_page_container(&current)?;
        row.next_page =
            flight.page.checked_add(1).ok_or_else(|| refused("history page overflow"))?;
        row.last_digest.clone_from(&flight.digest);
        row.cursor = Some(flight.after.clone());
        row.skipped = row.skipped.saturating_add(flight.skipped);
        row.last_submit_at = crate::time::now_unix_timestamp();
        row.next_at = row.last_submit_at.saturating_add(1);
        row.attempts = 0;
        row.awaiting.push(Awaiting {
            flight,
            retry_at: row.last_submit_at.saturating_add(ACK_RETRY_SECS),
            attempts: 1,
        });
        Ok(())
    }

    pub(super) fn fail_history_transfer(
        &self,
        key: &str,
        row: &mut Outgoing,
        reason: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        db.write_transaction(|| {
            db.retire_history_page_container(&page_key(&row.target))?;
            for pending in &row.awaiting {
                db.retire_history_page_container(&waiting_key(&row.target, pending.flight.page))?;
            }
            row.failure = Some(reason.into());
            // Keep only content-free counts after retirement; no owner identifiers/cursors remain.
            row.refused_pages = row
                .refused_pages
                .saturating_add(u64::try_from(row.awaiting.len()).unwrap_or(u64::MAX));
            row.refused_items = row.refused_items.saturating_add(
                row.awaiting
                    .iter()
                    .map(|p| u64::try_from(p.flight.owners.len()).unwrap_or(u64::MAX))
                    .sum::<u64>(),
            );
            if let Some(flight) = row.in_flight.take() {
                row.refused_pages = row.refused_pages.saturating_add(1);
                row.refused_items = row
                    .refused_items
                    .saturating_add(u64::try_from(flight.owners.len()).unwrap_or(u64::MAX));
            }
            row.awaiting.clear();
            row.cursor = None;
            db.persist_actor_state(key, row)?;
            Ok(())
        })
    }

    pub(crate) fn receive_generated_history_ack(
        &self,
        entry: &crate::GatewayInboxEntry,
        ack: &g::HistoryPageAck,
    ) -> Result<(), SdkError> {
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        self.authorize_history_ack_source(&source)?;
        validate_ack(ack)?;
        let db = self.account_db()?;
        let key = super::producer::transfer_key(&source);
        db.write_transaction(|| {
            let Some(mut row) = db.load_actor_state::<Outgoing>(&key)? else { return Ok(()) };
            if row.done
                || row.failure.is_some()
                || row.transfer_id != ack.transfer_id
                || self.history_target_epoch(&source)? != Some(row.target_epoch)
            {
                return Ok(());
            }
            if crate::time::now_unix_timestamp() >= row.started_at.saturating_add(TRANSFER_LIFETIME)
            {
                return self.fail_history_transfer(&key, &mut row, "deadline");
            }
            self.settle_history_ack(&mut row, ack)?;
            db.persist_actor_state(&key, &row)?;
            Ok(())
        })
    }

    fn settle_history_ack(
        &self,
        row: &mut Outgoing,
        ack: &g::HistoryPageAck,
    ) -> Result<(), SdkError> {
        if let Some(flight) = row.in_flight.as_ref().filter(|flight| flight.page == ack.page) {
            match_ack(flight, ack)?;
            self.history_page_submitted(row)?;
        }
        let Some(pending) = row.awaiting.iter().find(|pending| pending.flight.page == ack.page)
        else {
            return Ok(());
        };
        match_ack(&pending.flight, ack)?;
        let covered = row
            .awaiting
            .iter()
            .filter(|pending| {
                if ack.contiguous {
                    pending.flight.page <= ack.page
                } else {
                    pending.flight.page == ack.page
                }
            })
            .map(|pending| pending.flight.clone())
            .collect::<Vec<_>>();
        let items = covered
            .iter()
            .map(|flight| u64::try_from(flight.owners.len()).unwrap_or(u64::MAX))
            .sum::<u64>();
        let refused_items = if ack.contiguous {
            ack.refused_prefix_items
                .checked_sub(row.prefix_refused_items)
                .ok_or_else(|| refused("history ACK refusal prefix regressed"))?
        } else {
            u64::from(ack.refused_items)
        };
        if refused_items > items {
            return Err(refused("history ACK refusal prefix exceeds the retained window"));
        }
        let db = self.account_db()?;
        for flight in &covered {
            db.retire_history_page_container(&waiting_key(&row.target, flight.page))?;
        }
        row.awaiting.retain(|pending| {
            if ack.contiguous {
                pending.flight.page > ack.page
            } else {
                pending.flight.page != ack.page
            }
        });
        row.acknowledged_pages =
            row.acknowledged_pages.saturating_add(u64::try_from(covered.len()).unwrap_or(u64::MAX));
        row.exported = row.exported.saturating_add(items.saturating_sub(refused_items));
        row.refused_items = row.refused_items.saturating_add(refused_items);
        row.refused_pages = row.refused_pages.saturating_add(u64::from(ack.refused));
        if ack.contiguous {
            row.prefix_refused_items = ack.refused_prefix_items;
        }
        row.done = row.scan_done && row.awaiting.is_empty() && row.in_flight.is_none();
        row.next_at = crate::time::now_unix_timestamp();
        Ok(())
    }

    pub(crate) fn authorize_history_ack_source(
        &self,
        source: &RootQualifiedDeviceRef,
    ) -> Result<(), SdkError> {
        let local = self.owned_device_identity()?;
        if source == &local || source.root_commitment() != local.root_commitment() {
            return Err(refused("history ACK requires an own-root sibling"));
        }
        self.require_native_operation(source, NativeOperation::Sync)?;
        self.require_native_operation(&local, NativeOperation::Sync)
    }

    pub(crate) fn maintain_generated_history(&self) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let now = crate::time::now_unix_timestamp();
        for key in db.actor_state_key_page(TRANSFER, 64)? {
            // An unreadable row is skipped for this pass; it never blocks the others.
            let Some(mut row) = db.load_actor_state::<Outgoing>(&key).unwrap_or_else(|error| {
                tracing::warn!(%error, "history transfer row unreadable; skipped");
                None
            }) else {
                continue;
            };
            if row.done || row.failure.is_some() {
                continue;
            }
            // One row's error never blocks the others or the receive pass; the row is
            // untouched (not advanced) and retried on the next pass.
            let result = if now >= row.started_at.saturating_add(TRANSFER_LIFETIME) {
                self.fail_history_transfer(&key, &mut row, "deadline")
            } else {
                self.live_history_target(&key, &mut row).map(|_| ())
            };
            if let Err(error) = result {
                tracing::warn!(%error, "history transfer maintenance failed; retrying later");
            }
        }
        self.expire_received_history(now)
    }
}

pub(crate) fn validate_ack(ack: &g::HistoryPageAck) -> Result<(), SdkError> {
    if ack.transfer_id.len() != 32
        || ack.page_digest.len() != 32
        || ack.item_count > 32
        || ack.refused_items > ack.item_count
        || (ack.refused && (ack.contiguous || ack.refused_items != ack.item_count))
        || (!ack.refused && !ack.contiguous)
        || (ack.contiguous
            && (ack.refused_prefix_items < u64::from(ack.refused_items)
                || ack.refused_prefix_items > ack.page.saturating_add(1).saturating_mul(32)))
    {
        return Err(refused("invalid history ACK"));
    }
    Ok(())
}

fn match_ack(flight: &InFlight, ack: &g::HistoryPageAck) -> Result<(), SdkError> {
    if flight.digest != ack.page_digest
        || usize::try_from(ack.item_count).ok() != Some(flight.owners.len())
    {
        return Err(refused("history ACK differs from retained page"));
    }
    Ok(())
}
