// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Outgoing own-root history producer: durable transfer rows and exact-byte page chains.
//! A page carries only first-hand retained evidence; nothing is re-signed or fabricated.
use super::{RamfluxClient, SdkError, g};
use crate::client::identity_authority::NativeOperation;
use prost::Message as _;
use ramflux_crypto::RootQualifiedDeviceRef;
use serde::{Deserialize, Serialize};

/// Durable per-target transfer row. It never holds message content.
pub(super) const TRANSFER: &str = "history-out/transfer/";
/// Sealed in-flight page; bound to every item owner so any erasure invalidates the whole page.
pub(super) const PAGE: &str = "history/page/out/";
/// The receiver's chain bound; see `history_chain::transcript`.
pub(crate) const MAX_PAGE_ITEMS: usize = 32;
/// Local soft budget for exact item bytes, below the Inner wire bound, leaving room for the
/// page header, Control framing and the event identity.
pub(crate) const MAX_PAGE_ITEM_BYTES: usize = g::validation::MAX_INNER_BYTES - 16 * 1024;
/// Absolute lifetime and bounded credit for one durable transfer.
pub(super) const TRANSFER_LIFETIME: i64 =
    ramflux_storage::PAIRING_HISTORY_LIFETIME_SECONDS.cast_signed();
pub(super) const WINDOW: usize = 5;
pub(super) const MAX_TARGETS: u64 = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct Cursor {
    pub(crate) conversation: String,
    pub(crate) created_at: i64,
    pub(crate) message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InFlight {
    pub(crate) page: u64,
    pub(crate) previous: Vec<u8>,
    pub(crate) digest: Vec<u8>,
    pub(crate) after: Cursor,
    /// Authenticated references: the exact owners whose retained evidence the page carries.
    pub(crate) owners: Vec<String>,
    pub(crate) skipped: u64,
    /// Binds the cached sealed envelope to this record across restarts.
    pub(crate) envelope_id: String,
    pub(crate) payload_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Awaiting {
    pub(crate) flight: InFlight,
    pub(crate) retry_at: i64,
    pub(crate) attempts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Outgoing {
    pub(crate) transfer_id: Vec<u8>,
    pub(crate) target: String,
    pub(crate) target_epoch: u64,
    pub(crate) next_page: u64,
    pub(crate) last_digest: Vec<u8>,
    pub(crate) cursor: Option<Cursor>,
    pub(crate) in_flight: Option<InFlight>,
    pub(crate) last_submit_at: i64,
    pub(crate) next_at: i64,
    pub(crate) attempts: u32,
    pub(crate) exported: u64,
    pub(crate) skipped: u64,
    pub(crate) done: bool,
    pub(crate) awaiting: Vec<Awaiting>,
    pub(crate) started_at: i64,
    /// Absolute expiry; enrollment uses the ledger deadline, ordinary exports use start + lifetime.
    pub(crate) deadline: i64,
    pub(crate) scan_done: bool,
    pub(crate) acknowledged_pages: u64,
    pub(crate) refused_items: u64,
    pub(crate) prefix_refused_items: u64,
    pub(crate) refused_pages: u64,
    pub(crate) failure: Option<String>,
}

/// One page built from the local store, before sealing.
pub(crate) struct BuiltPage {
    pub(crate) conversation: String,
    pub(crate) page: g::HistoryPage,
    pub(crate) owners: Vec<String>,
    pub(crate) after: Cursor,
    pub(crate) skipped: u64,
}

pub(super) fn refused(reason: &str) -> SdkError {
    SdkError::GeneratedRefused {
        code: crate::error::GeneratedRefusalCode::Content,
        reason: reason.into(),
    }
}

fn random_transfer_id() -> Result<Vec<u8>, SdkError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| SdkError::CustodyRandomUnavailable)?;
    Ok(bytes.to_vec())
}

pub(super) fn transfer_key(target: &RootQualifiedDeviceRef) -> String {
    format!("{TRANSFER}{}", target.storage_key())
}

pub(super) fn page_key(target: &str) -> String {
    format!("{PAGE}{target}")
}

impl Outgoing {
    pub(super) fn new(
        target: &RootQualifiedDeviceRef,
        target_epoch: u64,
    ) -> Result<Self, SdkError> {
        let started_at = crate::time::now_unix_timestamp();
        Ok(Self {
            transfer_id: random_transfer_id()?,
            target: target.storage_key().into(),
            target_epoch,
            next_page: 0,
            last_digest: vec![0; 32],
            cursor: None,
            in_flight: None,
            last_submit_at: 0,
            next_at: 0,
            attempts: 0,
            exported: 0,
            skipped: 0,
            done: false,
            awaiting: Vec::new(),
            started_at,
            deadline: started_at.saturating_add(TRANSFER_LIFETIME),
            scan_done: false,
            acknowledged_pages: 0,
            refused_items: 0,
            prefix_refused_items: 0,
            refused_pages: 0,
            failure: None,
        })
    }
}

impl RamfluxClient {
    /// Stage received history once for each certified own-device incarnation after
    /// its directory material is available. A completed transfer is not restarted
    /// by every background backfill pass.
    pub(crate) fn stage_native_history_bootstrap(&self) -> Result<(), SdkError> {
        let local = self.owned_device_identity()?;
        let now = crate::custody::network_now()?;
        let Some(authority) = self.current_custody_authority(local.root_commitment(), now)? else {
            return Ok(());
        };
        let local_epoch = authority
            .envelope()
            .body
            .devices
            .iter()
            .find(|entry| entry.device_id == local.device_id())
            .ok_or_else(|| refused("history bootstrap local authority missing"))?
            .device_epoch;
        if authority
            .authorize(
                &ramflux_protocol::custody::DeviceRef {
                    account_anchor: local.root_commitment().into(),
                    device_id: local.device_id().into(),
                    device_epoch: local_epoch,
                },
                "sync",
                now,
            )
            .is_err()
        {
            return Ok(());
        }
        match self.require_native_operation(&local, NativeOperation::Sync) {
            Ok(()) => {}
            Err(SdkError::FreshHeadRequired { .. }) => return Ok(()),
            Err(error) => return Err(error),
        }
        let db = self.account_db()?;
        db.write_transaction(|| {
            for entry in &authority.envelope().body.devices {
                if entry.device_id == local.device_id() {
                    continue;
                }
                let target =
                    RootQualifiedDeviceRef::from_custody_record(&authority, &entry.device_id)?;
                if db.client_device_record(&target)?.is_none()
                    || self.history_target_epoch(&target)?.is_none()
                {
                    continue;
                }
                let marker = format!(
                    "history-out/bootstrap/{}/{}",
                    local.storage_key(),
                    target.storage_key()
                );
                let epochs = (local_epoch, entry.device_epoch);
                if db.load_actor_state::<(u64, u64)>(&marker)? == Some(epochs) {
                    continue;
                }
                match db.enrollment_history_deadline(target.device_id(), entry.device_epoch)? {
                    Some(deadline) => {
                        self.stage_enrollment_history_transfer(&target, deadline)?;
                    }
                    None => {
                        self.stage_generated_history_transfer(&target)?;
                    }
                }
                db.persist_actor_state(&marker, &epochs)?;
            }
            Ok(())
        })
    }

    /// Current sync epoch of an own-root sibling, or `None` when it is not admitted.
    pub(super) fn history_target_epoch(
        &self,
        target: &RootQualifiedDeviceRef,
    ) -> Result<Option<u64>, SdkError> {
        let local = self.owned_device_identity()?;
        if target == &local || target.root_commitment() != local.root_commitment() {
            return Ok(None);
        }
        let now = crate::custody::network_now()?;
        let Some(authority) = self.current_custody_authority(target.root_commitment(), now)? else {
            return Err(SdkError::InboundPending("history target authority unavailable".into()));
        };
        Ok(authority
            .envelope()
            .body
            .devices
            .iter()
            .find(|entry| entry.device_id == target.device_id())
            .filter(|entry| {
                authority
                    .authorize(
                        &ramflux_protocol::custody::DeviceRef {
                            account_anchor: target.root_commitment().into(),
                            device_id: target.device_id().into(),
                            device_epoch: entry.device_epoch,
                        },
                        "sync",
                        now,
                    )
                    .is_ok()
            })
            .map(|entry| entry.device_epoch))
    }

    /// Durably start one history transfer to an admitted own-root sibling (the importing
    /// device). Returns `false` while an unfinished transfer to that target already exists:
    /// the receiver admits a single chain per source.
    /// # Errors
    /// Refuses the local device, a foreign root and a target without native Sync authority.
    pub(crate) fn stage_generated_history_transfer(
        &self,
        target: &RootQualifiedDeviceRef,
    ) -> Result<bool, SdkError> {
        self.stage_history_transfer_with_deadline(target, None)
    }

    pub(crate) fn stage_enrollment_history_transfer(
        &self,
        target: &RootQualifiedDeviceRef,
        deadline: u64,
    ) -> Result<bool, SdkError> {
        let deadline = i64::try_from(deadline).map_err(|_| refused("history deadline overflow"))?;
        self.stage_history_transfer_with_deadline(target, Some(deadline))
    }

    fn stage_history_transfer_with_deadline(
        &self,
        target: &RootQualifiedDeviceRef,
        deadline: Option<i64>,
    ) -> Result<bool, SdkError> {
        self.require_native_operation(&self.owned_device_identity()?, NativeOperation::Sync)?;
        let epoch = self
            .history_target_epoch(target)?
            .ok_or_else(|| refused("history transport requires an admitted own-root sibling"))?;
        self.require_native_operation(target, NativeOperation::Sync)?;
        let db = self.account_db()?;
        let key = transfer_key(target);
        db.write_transaction(|| {
            if let Some(mut previous) = db.load_actor_state::<Outgoing>(&key)? {
                if !previous.done && previous.failure.is_none() && previous.target_epoch == epoch {
                    // A producer recheck must not rewrite an unchanged transfer deadline.
                    if let Some(deadline) =
                        deadline.filter(|deadline| *deadline < previous.deadline)
                    {
                        previous.deadline = deadline;
                        db.persist_actor_state(&key, &previous)?;
                    }
                    return Ok(false);
                }
                self.fail_history_transfer(&key, &mut previous, "replaced")?;
            }
            db.retire_history_page_container(&page_key(target.storage_key()))?;
            if !db.actor_state_exists(&key)? && db.actor_state_usage(TRANSFER)?.0 >= MAX_TARGETS {
                return Err(refused("history target row capacity reached"));
            }
            let mut row = Outgoing::new(target, epoch)?;
            if let Some(deadline) = deadline {
                row.deadline = deadline;
            }
            db.persist_actor_state(&key, &row)?;
            if row.deadline <= crate::time::now_unix_timestamp() {
                self.fail_history_transfer(&key, &mut row, "deadline")?;
                return Ok(false);
            }
            self.stage_native_application_history(target)?;
            Ok(true)
        })
    }

    /// `Some(done)` for the durable transfer row of this target, `None` when none exists.
    /// # Errors
    /// Returns storage errors.
    pub(crate) fn generated_history_transfer_done(
        &self,
        target: &RootQualifiedDeviceRef,
    ) -> Result<Option<bool>, SdkError> {
        Ok(self
            .account_db()?
            .load_actor_state::<Outgoing>(&transfer_key(target))?
            .map(|row| row.done))
    }

    /// The recorded failure reason of this target's durable transfer row, if it failed.
    /// # Errors
    /// Returns storage errors.
    pub(crate) fn generated_history_transfer_failure(
        &self,
        target: &RootQualifiedDeviceRef,
    ) -> Result<Option<String>, SdkError> {
        Ok(self
            .account_db()?
            .load_actor_state::<Outgoing>(&transfer_key(target))?
            .and_then(|row| row.failure))
    }

    /// Start the native history transfer to one named own device (the importing device).
    /// The account's history courier then delivers the pages; progress is durable.
    /// # Errors
    /// Refuses an unknown device, the local device and a device without Sync authority.
    pub fn start_generated_history_transfer(
        &self,
        target_device_id: &str,
    ) -> Result<bool, SdkError> {
        let root = self.own_account_anchor()?;
        let target = self.device_identity_for_root(&root, target_device_id)?;
        self.stage_generated_history_transfer(&target)
    }

    /// Start a transfer to every admitted own-root sibling. Returns the number started.
    /// # Errors
    /// Returns authority and storage errors; an account without siblings starts nothing.
    pub fn start_generated_history_transfers(&self) -> Result<usize, SdkError> {
        let local = self.owned_device_identity()?;
        let now = crate::custody::network_now()?;
        let Some(authority) = self.current_custody_authority(local.root_commitment(), now)? else {
            return Ok(0);
        };
        let mut started = 0;
        for entry in &authority.envelope().body.devices {
            if entry.device_id == local.device_id() {
                continue;
            }
            let target =
                self.device_identity_for_root(local.root_commitment(), &entry.device_id)?;
            if self.history_target_epoch(&target)?.is_some()
                && self.stage_generated_history_transfer(&target)?
            {
                started += 1;
            }
        }
        Ok(started)
    }

    /// Build the next page strictly after `cursor`. Pages are homogeneous per conversation,
    /// hold at most 32 items and stay inside the exact-item byte budget. Rows without
    /// exportable first-hand evidence (retired, missing or oversized) are skipped and
    /// counted. Deliberately erased rows only advance the cursor.
    /// # Errors
    /// Returns storage errors and digest/encoding failures; evidence failures only skip a row.
    pub(crate) fn build_generated_history_page(
        &self,
        transfer_id: &[u8],
        page: u64,
        previous: &[u8],
        cursor: Option<&Cursor>,
    ) -> Result<Option<BuiltPage>, SdkError> {
        let db = self.account_db()?;
        let rows = db.history_message_positions(cursor.map(|cursor| {
            (cursor.conversation.as_str(), cursor.created_at, cursor.message.as_str())
        }))?;
        let mut items = Vec::new();
        let mut owners = Vec::new();
        let mut exact = Vec::<Vec<u8>>::new();
        let (mut bytes, mut skipped) = (0_usize, 0_u64);
        let mut after = None;
        let mut conversation = None::<String>;
        for row in rows {
            let deleted = row.deleted;
            let position = Cursor {
                conversation: row.conversation,
                created_at: row.created_at,
                message: row.message,
            };
            if conversation.as_ref().is_some_and(|current| current != &position.conversation)
                || items.len() == MAX_PAGE_ITEMS
            {
                break;
            }
            if deleted {
                // Deliberate erasure is not an incomplete-history failure.
                after = Some(position);
                continue;
            }
            let item = self.exportable_history_item(&position)?;
            let Some(item) = item else {
                skipped += 1;
                after = Some(position);
                continue;
            };
            let encoded = item.encode_to_vec();
            if encoded.len() > MAX_PAGE_ITEM_BYTES {
                skipped += 1;
                after = Some(position);
                continue;
            }
            if bytes + encoded.len() > MAX_PAGE_ITEM_BYTES {
                break;
            }
            bytes += encoded.len();
            conversation = Some(position.conversation.clone());
            owners.push(position.message.clone());
            items.push(item);
            exact.push(encoded);
            after = Some(position);
        }
        let Some(after) = after else { return Ok(None) };
        let Some(conversation) = conversation else {
            // Only skipped rows remained; the caller still advances its durable cursor.
            return Ok(Some(BuiltPage {
                conversation: String::new(),
                page: g::HistoryPage::default(),
                owners,
                after,
                skipped,
            }));
        };
        let exact = exact.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let digest = g::history_chain::digest(transfer_id, page, previous, &exact)
            .map_err(|_| refused("history page transcript out of bounds"))?;
        Ok(Some(BuiltPage {
            conversation,
            page: g::HistoryPage {
                transfer_id: transfer_id.to_vec(),
                page,
                previous_page_digest: previous.to_vec(),
                items,
                page_digest: digest.to_vec(),
            },
            owners,
            after,
            skipped,
        }))
    }

    fn exportable_history_item(&self, row: &Cursor) -> Result<Option<g::HistoryItem>, SdkError> {
        let Ok(id) = ramflux_protocol::decode_base64url(&row.message) else { return Ok(None) };
        if id.len() != 32 {
            return Ok(None);
        }
        match self.export_generated_history_item(&id) {
            Ok(item) => {
                let inner = g::Inner::decode(item.exact_inner.as_slice())
                    .map_err(|_| refused("stored history Inner malformed"))?;
                // The exported item must still belong to the row's conversation.
                Ok(inner
                    .identity
                    .is_some_and(|identity| identity.conversation_id == row.conversation)
                    .then_some(item))
            }
            Err(SdkError::HistoryEvidence(_) | SdkError::GeneratedRefused { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Encode a built page as the exact own-history Control Inner and prove that the
    /// receiver's exact-byte verifier accepts those bytes before anything is sealed.
    /// # Errors
    /// Refuses a page whose encoded bytes do not verify to the same page.
    pub(crate) fn encode_generated_history_page(
        &self,
        built: &BuiltPage,
    ) -> Result<(g::EventIdentity, Vec<u8>), SdkError> {
        let identity = self.allocate_generated_identity(
            &built.conversation,
            crate::client::generated_identity::now_ms(),
            true,
        )?;
        let control = crate::client::generated_control::control_from_payload(
            g::control::Payload::OwnHistory(built.page.clone()),
        )?;
        let inner = Self::encode_generated_inner(
            identity.clone(),
            &g::Content { value: Some(g::content::Value::Control(control)) },
        )?;
        let scanned = g::validation::scan_inner(&inner)
            .map_err(|_| refused("history Control Inner malformed"))?;
        let verified = g::history_chain::verify_control(scanned.body)
            .map_err(|_| refused("history page exact-item digest mismatch"))?;
        if verified != built.page {
            return Err(refused("history page does not survive exact encoding"));
        }
        Ok((identity, inner))
    }
}
