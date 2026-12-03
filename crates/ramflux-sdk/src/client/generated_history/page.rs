// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Native own-root history transport, exact-item digest chain and atomic item imports.
use crate::client::identity_authority::{HeadUse, NativeOperation};
use crate::{GatewayInboxEntry, RamfluxClient, SdkError};
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Default, Deserialize, Serialize)]
struct Transfer {
    id: Vec<u8>,
    last_page: u64,
    last_digest: Vec<u8>,
    accepted_at: i64,
    pages: BTreeMap<u64, Vec<u8>>,
    #[serde(default)]
    retired: Vec<Retired>,
    #[serde(default)]
    refusals: VecDeque<ItemRefusal>,
    #[serde(default)]
    first_seq: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct ItemRefusal {
    transfer: Vec<u8>,
    page: u64,
    item: usize,
    code: crate::error::GeneratedRefusalCode,
}

// Retired ids fence replay for the wire TTL (u32 seconds). At capacity the oldest id is
// evicted; the inbox-sequence ordering in `advance` keeps an evicted id from returning.
const RETIRED_CAPACITY: usize = 256;
#[derive(Clone, Deserialize, Serialize)]
struct Retired {
    id: Vec<u8>,
    until: i64,
}

fn refused(reason: &str) -> SdkError {
    SdkError::GeneratedRefused {
        code: crate::error::GeneratedRefusalCode::Content,
        reason: reason.into(),
    }
}

// A page whose predecessor has not been accepted yet is held (InboundPending) only while it
// is within this many pages of the next expected one. Each held page is a retained inbox row
// (at most 1 MiB, at most 64 rows for the whole account), so the held bytes per source stay
// below 16 MiB. Beyond the window, or after the inbox retry bound, the page is refused.
const HOLD_WINDOW: u64 = 16;
// A same-source replacement of the active transfer waits for this much quiet time. It stays
// below the sender's 120 s restart idle, and the retry backoff (2, 4, 8, 16 s) covers it.
const QUIET_SECS: i64 = 30;
// Not-ready deliveries of one page before its unready items are recorded as refusals. The
// inbox policy retries a trusted source with backoff 2, 4, 8, 16, 32, 64, 64 s and dead-letters
// the entry on the ninth failure (about 254 s). The eighth failure, about 190 s after the
// first, is the last one that can still act: it covers the 150 s pairing window of the end-to-end
// flow with margin and leaves the successors of the page their own retries. A longer wait would
// need the inbox policy itself, or a wake on contact arrival (its redrive only knows the
// manifest and message_target classes, so there is no small hook).
const UNREADY_LIMIT: u32 = 8;

fn not_ready(reason: &str) -> SdkError {
    SdkError::InboundPending(reason.into())
}

impl Transfer {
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
                return if page.page <= HOLD_WINDOW {
                    Err(not_ready("history page awaits its transfer start"))
                } else {
                    Err(refused("interleaved history transfer"))
                };
            }
            if seq != 0 && self.first_seq != 0 && seq < self.first_seq {
                return Err(refused("older history transfer"));
            }
            if now.saturating_sub(self.accepted_at) < QUIET_SECS {
                return Err(not_ready("history transfer replacement waits for quiet"));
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
            self.id.clear();
            self.pages.clear();
        }
        if self.id.is_empty() {
            if !fresh_start {
                return if page.page != 0 && page.page <= HOLD_WINDOW {
                    Err(not_ready("history page awaits its transfer start"))
                } else {
                    Err(refused("history transfer must start at page zero"))
                };
            }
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
                return Err(not_ready("history page awaits its predecessor"));
            }
            if page.page != expected || self.last_digest != page.previous_page_digest {
                return Err(refused("history page chain gap or mismatch"));
            }
        }
        self.last_page = page.page;
        self.last_digest.clone_from(&page.page_digest);
        self.accepted_at = now;
        self.pages.insert(page.page, page.page_digest.clone());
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
        let key = format!("routed/history-transfer/{}", source.storage_key());
        let mut state = self.account_db()?.load_actor_state::<Transfer>(&key)?.unwrap_or_default();
        state.advance(&page, crate::time::now_unix_timestamp(), entry.inbox_seq)?;
        Ok(page)
    }

    pub(crate) fn receive_generated_history_page(
        &self,
        entry: &GatewayInboxEntry,
        exact_control: &[u8],
    ) -> Result<(), SdkError> {
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let db = self.account_db()?;
        let page = self.authorize_generated_history_page(&source, entry, exact_control)?;
        let key = format!("routed/history-transfer/{}", source.storage_key());
        // The not-ready counter lives outside the page transaction, which a pending item rolls
        // back. Rows only exist for a page that is still waiting and are removed when it lands.
        let tries_key = format!(
            "routed/history-unready/{}/{}/{}",
            source.storage_key(),
            ramflux_protocol::encode_base64url(&page.transfer_id),
            page.page
        );
        let tries = db.load_actor_state::<u32>(&tries_key)?.unwrap_or(0);
        // At the bound the unready items become recorded refusals and the page advances, so one
        // permanently unready item never costs the page (or, through the chain, its successors).
        let give_up = tries.saturating_add(1) >= UNREADY_LIMIT;
        let unready = std::cell::Cell::new(false);
        let outcome = db.write_transaction(|| {
            let mut state = db.load_actor_state::<Transfer>(&key)?.unwrap_or_default();
            let seq = entry.inbox_seq;
            if !state.advance(&page, crate::time::now_unix_timestamp(), seq)? {
                return Ok(());
            }
            for (index, item) in page.items.iter().enumerate() {
                // Each item carries its own origin proofs. Target equality is not a dependency,
                // and an unverified claim must not deny a later independently valid item.
                let imported =
                    db.write_transaction(|| self.import_history_page_item(entry, &source, item));
                let code = match imported {
                    Ok(()) => continue,
                    Err(SdkError::InboundPending(reason)) if give_up => {
                        tracing::warn!(
                            transfer = %short(&page.transfer_id), page = page.page, item = index,
                            tries, %reason, "own history item still not ready at the bound; recorded as refused"
                        );
                        crate::error::GeneratedRefusalCode::OriginCommitmentMismatch
                    }
                    Err(error @ SdkError::InboundPending(_)) => {
                        unready.set(true);
                        return Err(error);
                    }
                    Err(error) => {
                        let code = item_refusal(error)?;
                        tracing::warn!(
                            transfer = %short(&page.transfer_id), page = page.page, item = index,
                            code = ?code, "own history item refused; page still advances"
                        );
                        code
                    }
                };
                if state.refusals.len() >= RETIRED_CAPACITY {
                    state.refusals.pop_front();
                }
                state.refusals.push_back(ItemRefusal {
                    transfer: page.transfer_id.clone(),
                    page: page.page,
                    item: index,
                    code,
                });
            }
            tracing::debug!(
                transfer = %short(&page.transfer_id), page = page.page, items = page.items.len(),
                "own history page accepted"
            );
            db.remove_actor_state(&tries_key)?;
            db.persist_actor_state(&key, &state)?;
            Ok(())
        });
        if let Err(error) = &outcome
            && unready.get()
        {
            tracing::debug!(
                transfer = %short(&page.transfer_id), page = page.page, tries = tries + 1,
                %error, "own history page not ready; the inbound retry applies"
            );
            db.write_transaction(|| db.persist_actor_state(&tries_key, &tries.saturating_add(1)))?;
        }
        outcome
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
