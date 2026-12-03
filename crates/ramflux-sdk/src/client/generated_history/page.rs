// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Native own-root history transport, exact-item digest chain and atomic item imports.
use crate::client::identity_authority::{HeadUse, NativeOperation};
use crate::{GatewayInboxEntry, RamfluxClient, SdkError};
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Default, Deserialize, Serialize)]
pub(super) struct Transfer {
    pub(super) id: Vec<u8>,
    pub(super) progress_id: Vec<u8>,
    pub(super) last_page: u64,
    pub(super) last_digest: Vec<u8>,
    pub(super) accepted_at: i64,
    pub(super) started_at: i64,
    pub(super) pages: BTreeMap<u64, Vec<u8>>,
    #[serde(default)]
    pub(super) retired: Vec<Retired>,
    #[serde(default)]
    pub(super) refusals: VecDeque<ItemRefusal>,
    #[serde(default)]
    pub(super) first_seq: u64,
    // Keyed by `receipt_key(transfer, page)`: a refusal of another transfer never overwrites it.
    pub(super) receipts: BTreeMap<String, g::HistoryPageAck>,
    pub(super) pending: Vec<super::receiver_state::Pending>,
    pub(super) received_pages: u64,
    pub(super) received_items: u64,
    pub(super) refused_items: u64,
    pub(super) prefix_refused_items: u64,
    pub(super) refused_pages: u64,
    pub(super) broken: Option<u64>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct ItemRefusal {
    transfer: Vec<u8>,
    page: u64,
    item: usize,
    code: crate::error::GeneratedRefusalCode,
}

// Retired ids fence replay for the wire TTL (u32 seconds). At capacity the oldest id is
// evicted; the inbox-sequence ordering in `advance` keeps an evicted id from returning.
pub(super) const RETIRED_CAPACITY: usize = 256;
#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Retired {
    id: Vec<u8>,
    until: i64,
}

fn refused(reason: &str) -> SdkError {
    SdkError::GeneratedRefused {
        code: crate::error::GeneratedRefusalCode::Content,
        reason: reason.into(),
    }
}

// A page whose predecessor has not been accepted yet is held (InboundPending) only while it is
// fewer than this many pages from the next expected one; the expected page itself counts, so at
// most this many pages of the source are held. Each held page is a retained inbox row (at most
// 1 MiB) and the inbox policy admits 8 other rows per trusted source and 64 retry rows per
// account; 5 leaves room for the source's other deliveries (an edit or reaction that waits for
// its target). A page at or beyond the window is refused and recorded (warn): the sender has
// ACK channel and keeps at most five unsettled pages; a refusal also releases credit and
// increments the durable incomplete counters.
const HOLD_WINDOW: u64 = 5;
// Age bound of a not-ready hold, from the retained row's first_seen. A phone can be suspended for
// hours after pairing. At the bound an unready item is recorded as a refusal and the page
// advances; a page that still lacks its predecessor or start is refused and recorded.
const HOLD_MAX_AGE_SECS: i64 = 6 * 3600;
// The inbox policy holds a not-ready history page up to the envelope's own expiry (see
// apply_w1.rs), so this age check is the only bound and the first receive pass after a long
// suspend refuses visibly instead of the policy dropping the row silently.
// The envelope's own expiry also ends a hold; act a minute before it.
const WIRE_MARGIN_SECS: i64 = 60;
const CHAIN_MISMATCH: &str = "history page chain mismatch";
const BEYOND_WINDOW: &str = "history page beyond the hold window";
// A same-source replacement of the active transfer waits for this much quiet time. It stays
// below the sender's 120 s restart idle; the held page is retried on every receive pass.
const QUIET_SECS: i64 = 30;

/// Reason prefix of the typed "prerequisite not here yet" error for history pages. The receive
/// path keys its longer hold (bounded by the transfer's own expiry) on this prefix only.
pub(crate) const HISTORY_NOT_READY: &str = "history not ready: ";

pub(crate) fn history_not_ready(reason: &str) -> SdkError {
    SdkError::InboundPending(format!("{HISTORY_NOT_READY}{reason}"))
}

pub(crate) fn is_history_not_ready(error: &SdkError) -> bool {
    matches!(error, SdkError::InboundPending(reason) if reason.starts_with(HISTORY_NOT_READY))
}

fn refusal_reason_is(error: &SdkError, wanted: &str) -> bool {
    matches!(error, SdkError::GeneratedRefused { reason, .. } if reason == wanted)
}

/// Receipt map key: page first (so oldest-page eviction keeps its meaning), then the full
/// transfer id, so receipts of different transfers never share a slot.
pub(super) fn receipt_key(transfer: &[u8], page: u64) -> String {
    use std::fmt::Write as _;
    let mut key = format!("{page:020}:");
    for byte in transfer {
        let _ = write!(key, "{byte:02x}");
    }
    key
}

impl Transfer {
    pub(super) fn receipt(&self, transfer: &[u8], page: u64) -> Option<&g::HistoryPageAck> {
        self.receipts.get(&receipt_key(transfer, page))
    }

    // Only a newly accepted page refreshes the inactivity deadline. Retransmits cannot
    // hold the source's single transfer open forever or switch its active transfer id.
    // `seq` is the gateway inbox sequence of the carrying entry (0 = unknown); it is the only
    // ordering an authenticated transfer carries, because transfer ids are random.
    fn advance(&mut self, page: &g::HistoryPage, now: i64, seq: u64) -> Result<bool, SdkError> {
        self.retired.retain(|row| row.until > now);
        if self.retired.iter().any(|row| row.id == page.transfer_id) {
            return Err(refused("retired history transfer"));
        }
        let fresh_start = page.page == 0 && page.previous_page_digest == [0; 32];
        if !self.id.is_empty() && self.id != page.transfer_id {
            // The state is keyed by the authenticated source, so another source never
            // reaches this branch.
            if !fresh_start {
                // Its page zero (or an earlier page) is still in flight behind the active chain.
                return if page.page < HOLD_WINDOW {
                    Err(history_not_ready("page awaits its transfer start"))
                } else {
                    Err(refused(BEYOND_WINDOW))
                };
            }
            if seq != 0 && self.first_seq != 0 && seq < self.first_seq {
                return Err(refused("older history transfer"));
            }
            if now.saturating_sub(self.accepted_at) < QUIET_SECS {
                return Err(history_not_ready("transfer replacement waits for quiet"));
            }
            // Oldest-first eviction cannot reopen a still-deliverable id: any envelope of an
            // evicted transfer carries a smaller inbox sequence than the active chain start,
            // which the check above refuses.
            if self.retired.len() >= RETIRED_CAPACITY {
                self.retired.remove(0);
            }
            self.retired.push(Retired {
                id: self.id.clone(),
                until: now.saturating_add(i64::from(u32::MAX)),
            });
            self.started_at = 0;
            self.pages.clear();
            // The retired transfer's pending pages and receipts go in the same state row write;
            // receipts and pending pages of other (not yet active) transfers stay.
            let old = std::mem::take(&mut self.id);
            self.pending.retain(|pending| pending.ack.transfer_id != old);
            self.receipts.retain(|_, ack| ack.transfer_id != old);
            self.broken = None;
            self.prefix_refused_items = 0;
        }
        if self.id.is_empty() {
            if !fresh_start {
                return if page.page == 0 {
                    Err(refused("history transfer must start at page zero"))
                } else if page.page < HOLD_WINDOW {
                    Err(history_not_ready("page awaits its transfer start"))
                } else {
                    Err(refused(BEYOND_WINDOW))
                };
            }
            self.started_at = self
                .pending
                .iter()
                .filter(|pending| pending.ack.transfer_id == page.transfer_id)
                .map(|pending| pending.first_seen)
                .min()
                .unwrap_or(now);
            self.id.clone_from(&page.transfer_id);
            self.first_seq = seq;
        } else {
            if let Some(digest) = self.pages.get(&page.page) {
                return if digest == &page.page_digest {
                    Ok(false)
                } else {
                    Err(SdkError::ReplayMismatch)
                };
            }
            let expected = self.last_page.saturating_add(1);
            if page.page > expected && page.page - expected < HOLD_WINDOW {
                // The predecessor is not accepted yet; a genuine mismatch is judged when it is.
                return Err(history_not_ready("page awaits its predecessor"));
            }
            if page.page > expected {
                return Err(refused(BEYOND_WINDOW));
            }
            if page.page < expected {
                return Err(refused("history page chain gap"));
            }
            if self.last_digest != page.previous_page_digest {
                return Err(refused(CHAIN_MISMATCH));
            }
        }
        self.last_page = page.page;
        self.last_digest.clone_from(&page.page_digest);
        self.accepted_at = now;
        self.pages.insert(page.page, page.page_digest.clone());
        while self.pages.len() > RETIRED_CAPACITY {
            self.pages.pop_first();
        }
        Ok(true)
    }
}

fn edited(item: &g::HistoryItem) -> Result<bool, SdkError> {
    let inner = g::validation::scan_inner(&item.exact_inner)
        .map_err(|_| refused("history item Inner malformed"))?;
    Ok(inner.kind == 3
        || item.original_metadata_evidence.is_some()
        || !item.exact_original_identity.is_empty())
}

fn item_refusal(error: SdkError) -> Result<crate::error::GeneratedRefusalCode, SdkError> {
    use crate::error::GeneratedRefusalCode as Code;
    use g::original_header::EvidenceError;
    match error {
        SdkError::GeneratedRefused { code, .. } => Ok(code),
        SdkError::HistoryEvidence(EvidenceError::OriginEvidenceMissing) => {
            Ok(Code::OriginEvidenceMissing)
        }
        SdkError::HistoryEvidence(_) => Ok(Code::OriginCommitmentMismatch),
        SdkError::InboundRejected(_) | SdkError::ReplayMismatch => Ok(Code::Content),
        // Storage and transient authority failures propagate to the enclosing transaction.
        error => Err(error),
    }
}

fn short(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().take(4).fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Names the failing check without logging ids or content.
fn staged<T>(stage: &'static str, result: Result<T, SdkError>) -> Result<T, SdkError> {
    result.inspect_err(|error| {
        tracing::debug!(stage, %error, "own history item check failed");
    })
}

impl RamfluxClient {
    fn import_history_page_item(
        &self,
        entry: &GatewayInboxEntry,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        item: &g::HistoryItem,
    ) -> Result<(), SdkError> {
        if crate::client::contact_verification_cas::history_item_carries_safety_grant(
            &item.exact_inner,
        ) {
            return Ok(());
        }
        if let Some((identity, _)) =
            crate::client::call::history::open_summary_history(&item.exact_inner)?
        {
            // The message verifier requires kind 1 and a sender envelope. A summary has neither.
            staged("summary_scope", self.authorize_history_message_scope(&identity))?;
            staged("summary_import", self.import_generated_history_message(source, item))?;
            return Ok(());
        }
        let identity = if edited(item)? {
            staged("edited_origin", self.verify_generated_edited_history_item(item))?
        } else {
            staged("origin", Self::verify_history_message_origin(item))?.0
        };
        staged("scope", self.authorize_history_message_scope(&identity))?;
        if edited(item)? {
            staged("edit_apply", self.apply_generated_history_edit(entry, item))?;
        } else {
            staged("import", self.import_generated_history_message(source, item))?;
        }
        Ok(())
    }

    pub(crate) fn authorize_generated_history_page(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        entry: &GatewayInboxEntry,
        exact_control: &[u8],
    ) -> Result<g::HistoryPage, SdkError> {
        let local = self.owned_device_identity()?;
        if source == &local || source.root_commitment() != local.root_commitment() {
            return Err(refused("history transport requires an own-root sibling"));
        }
        self.require_native_operation(source, NativeOperation::Sync)?;
        self.require_native_operation(&local, NativeOperation::Sync)?;
        // Hash the exact wire items before decoding/authorizing any nested item.
        let page = g::history_chain::verify_control(exact_control)
            .map_err(|_| refused("history page exact-item digest mismatch"))?;
        super::receiver_state::observe(entry, source, &page);
        let key = format!("routed/history-transfer/{}", source.storage_key());
        let mut state = self.load_history_receiver(&key)?;
        if state.id == page.transfer_id && state.broken.is_some_and(|broken| page.page > broken) {
            return Ok(page);
        }
        if let Some(ack) = state.receipt(&page.transfer_id, page.page) {
            if ack.page_digest != page.page_digest {
                return Err(SdkError::ReplayMismatch);
            }
            return Ok(page);
        }
        match state.advance(&page, crate::time::now_unix_timestamp(), entry.inbox_seq) {
            Ok(_) => Ok(page),
            Err(error) => {
                // A page past the hold window, or one still not ready at the age bound, is not
                // an authorization failure: the receive step records it in the transfer state.
                if self.recordable_page_refusal(entry, &error)? {
                    return Ok(page);
                }
                Err(error)
            }
        }
    }

    /// A page-level refusal that is written to the persisted refusal record (as items are)
    /// instead of ending in a silent dead letter: beyond the hold window, or not ready at the
    /// age bound.
    fn recordable_page_refusal(
        &self,
        entry: &GatewayInboxEntry,
        error: &SdkError,
    ) -> Result<bool, SdkError> {
        Ok(refusal_reason_is(error, BEYOND_WINDOW)
            || refusal_reason_is(error, CHAIN_MISMATCH)
            || (is_history_not_ready(error) && self.history_hold_aged(entry)?))
    }

    /// Whether a not-ready hold reached its age bound (`first_seen` of the retained row) or is
    /// about to reach the envelope's own expiry.
    fn history_hold_aged(&self, entry: &GatewayInboxEntry) -> Result<bool, SdkError> {
        let now = crate::time::now_unix_timestamp();
        let key = self.inbox_admission_key(entry)?;
        let first_seen = self.account_db()?.inbox_hold_first_seen(&key, entry.inbox_seq)?;
        let wire_expiry = entry.envelope.created_at.saturating_add(i64::from(entry.envelope.ttl));
        Ok(first_seen.is_some_and(|first| now.saturating_sub(first) >= HOLD_MAX_AGE_SECS)
            || now.saturating_add(WIRE_MARGIN_SECS) >= wire_expiry)
    }

    pub(crate) fn receive_generated_history_page(
        &self,
        entry: &GatewayInboxEntry,
        exact_control: &[u8],
    ) -> Result<(), SdkError> {
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let page = self.authorize_generated_history_page(&source, entry, exact_control)?;
        super::receiver_state::observe(entry, &source, &page);
        let db = self.account_db()?;
        db.write_transaction(|| {
            let key = super::receiver_state::transfer_key(source.storage_key());
            let mut state = self.load_history_receiver(&key)?;
            if let Some(ack) = state.receipt(&page.transfer_id, page.page) {
                if ack.page_digest != page.page_digest { return Err(SdkError::ReplayMismatch); }
                return self.stage_history_ack(&source, ack);
            }
            Self::begin_history_progress(&mut state, &page.transfer_id);
            let chain_broken = state.id == page.transfer_id && state.broken.is_some_and(|broken| page.page > broken);
            let refused_page = match state.advance(&page, crate::time::now_unix_timestamp(), entry.inbox_seq) {
                _ if chain_broken => true,
                Ok(true) => false,
                Ok(false) => return Ok(()),
                Err(error) if self.recordable_page_refusal(entry, &error)? => {
                    state.broken = Some(page.page);
                    true
                }
                Err(error) => return Err(error),
            };
            let mut refused_items = if refused_page { page.items.len() } else { 0 };
            if !refused_page {
                for (index, item) in page.items.iter().enumerate() {
                    let imported = db.write_transaction(|| self.import_history_page_item(entry, &source, item));
                    let code = match imported {
                        Ok(()) => continue,
                        Err(error) if is_history_not_ready(&error) => {
                            if !self.history_hold_aged(entry)? { return Err(error); }
                            crate::error::GeneratedRefusalCode::OriginCommitmentMismatch
                        }
                        Err(error) => item_refusal(error)?,
                    };
                    refused_items = refused_items.saturating_add(1);
                    Self::record_history_item_refusal(&mut state, &page.transfer_id, page.page, index, code);
                }
            }
            let mut ack = super::receiver_state::ack_for(&page, refused_items, refused_page)?;
            Self::record_history_receipt(&mut state, &mut ack);
            db.persist_actor_state(&key, &state)?;
            self.stage_history_ack(&source, &ack)?;
            tracing::debug!(transfer = %short(&page.transfer_id), page = page.page, items = page.items.len(), refused_items, "own history page durably settled");
            Ok(())
        })
    }

    pub(super) fn record_history_item_refusal(
        state: &mut Transfer,
        transfer: &[u8],
        page: u64,
        item: usize,
        code: crate::error::GeneratedRefusalCode,
    ) {
        tracing::warn!(transfer = %short(transfer), page, item, ?code, "own history refusal recorded");
        if state.refusals.len() >= RETIRED_CAPACITY {
            state.refusals.pop_front();
        }
        state.refusals.push_back(ItemRefusal { transfer: transfer.to_vec(), page, item, code });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn outgoing_history_requires_a_native_bound_peer_scope()
    -> crate::client::native_test_support::TestResult {
        let own =
            crate::client::native_test_support::Fixture::new("outgoing-history-scope").await?;
        let peer =
            crate::client::native_test_support::Fixture::new("outgoing-history-peer").await?;
        let own_root = own.client.own_account_anchor()?;
        let peer_root = peer.client.own_account_anchor()?;
        let conversation = g::dm_scope::derive(&own_root, &peer_root)?;
        let identity = own.client.allocate_generated_identity(&conversation, 1000, false)?;
        assert!(
            own.client.authorize_history_message_scope(&identity).is_err(),
            "an outgoing history item cannot establish its own peer relationship"
        );
        let db = own.client.account_db()?;
        db.persist_client_record(
            "conversation",
            &conversation,
            &serde_json::json!({
                "kind":"direct", "group_id":null, "participant_roots":[own_root,peer_root],
            }),
        )?;
        own.client.authorize_history_message_scope(&identity)?;
        db.persist_client_record(
            "conversation",
            &conversation,
            &serde_json::json!({
                "kind":"direct", "group_id":null, "participant_roots":[own_root,own_root],
            }),
        )?;
        assert!(own.client.authorize_history_message_scope(&identity).is_err());
        assert!(
            own.client.friend_links()?.is_empty(),
            "history scope checks grant no contact authority"
        );
        Ok(())
    }

    #[test]
    fn history_retired_transfer_fences_evict_the_oldest_at_capacity_and_replacements_wait_for_quiet()
    -> Result<(), SdkError> {
        let first = g::HistoryPage {
            transfer_id: vec![1; 32],
            previous_page_digest: vec![0; 32],
            page_digest: vec![2; 32],
            ..Default::default()
        };
        let mut state = Transfer::default();
        assert!(state.advance(&first, 100, 1_000)?);
        state.retired = (0..RETIRED_CAPACITY)
            .map(|index| Retired { id: index.to_be_bytes().to_vec(), until: 1_000 })
            .collect();
        let replacement = g::HistoryPage { transfer_id: vec![3; 32], ..first.clone() };
        assert!(
            matches!(state.advance(&replacement, 120, 1_000), Err(SdkError::InboundPending(_))),
            "a replacement inside the quiet window is retried, not refused"
        );
        assert_eq!(state.id, first.transfer_id);
        assert!(
            matches!(state.advance(&replacement, 160, 999), Err(SdkError::GeneratedRefused { .. })),
            "an older transfer cannot displace the active one"
        );
        assert!(state.advance(&replacement, 160, 1_000)?);
        assert_eq!(state.retired.len(), RETIRED_CAPACITY);
        assert!(state.retired.iter().all(|row| row.id != 0usize.to_be_bytes().to_vec()));
        assert!(
            state.advance(&first, 1_060, 1_000).is_err(),
            "a retired id never replaces the current chain"
        );
        Ok(())
    }

    #[test]
    fn history_chain_replays_do_not_refresh_and_gaps_forks_interleaving_refuse()
    -> Result<(), SdkError> {
        let mut state = Transfer::default();
        let mut first = g::HistoryPage {
            transfer_id: vec![1; 32],
            previous_page_digest: vec![0; 32],
            page_digest: vec![2; 32],
            ..Default::default()
        };
        assert!(state.advance(&first, 100, 1_000)?);
        assert!(!state.advance(&first, 120, 1_000)?);
        assert_eq!(state.accepted_at, 100);
        first.page_digest[0] ^= 1;
        assert!(matches!(state.advance(&first, 121, 1_000), Err(SdkError::ReplayMismatch)));
        first.page_digest[0] ^= 1;
        let mut second = g::HistoryPage {
            page: 1,
            previous_page_digest: first.page_digest.clone(),
            page_digest: vec![3; 32],
            ..first.clone()
        };
        second.transfer_id[0] ^= 1;
        assert!(state.advance(&second, 122, 1_000).is_err());
        second.transfer_id[0] ^= 1;
        second.page = 2;
        assert!(state.advance(&second, 123, 1_000).is_err());
        second.page = 1;
        second.previous_page_digest[0] ^= 1;
        assert!(state.advance(&second, 124, 1_000).is_err());
        second.previous_page_digest[0] ^= 1;
        assert!(state.advance(&second, 125, 1_000)?);
        assert!(!state.advance(&first, 130, 1_000)?, "an earlier exact replay settles");
        assert_eq!(state.accepted_at, 125);
        assert!(!state.advance(&second, 185, 1_000)?, "idle exact replay still settles");
        let third = g::HistoryPage {
            page: 2,
            previous_page_digest: second.page_digest.clone(),
            page_digest: vec![4; 32],
            ..second.clone()
        };
        assert!(
            state.advance(&third, 186, 1_000)?,
            "delayed continuation retains the active chain"
        );
        first.transfer_id[0] ^= 1;
        assert!(state.advance(&first, 246, 1_000)?);
        assert!(
            state.advance(&second, 247, 1_000).is_err(),
            "retired id cannot replace the new chain"
        );
        Ok(())
    }
}
