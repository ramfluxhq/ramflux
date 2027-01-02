// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Accepted root relationships replicated only inside authenticated own-device packets.
use crate::prekey::SdkDeviceManifestResponse;
use crate::{RamfluxClient, SdkError};
use serde::{Deserialize, Serialize};
mod backfill_retry;
#[cfg(test)]
#[path = "own_contact/cas_tests.rs"]
mod cas_tests;
mod generated;
mod home_pin;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
#[path = "own_contact/retry_tests.rs"]
mod retry_tests;
mod tombstone;
pub(crate) use home_pin::SIGNED_CONTACT_HOME_PIN_SCHEMA;
pub(crate) use tombstone::is_restricted as contact_link_restricted;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contact {
    manifest: SdkDeviceManifestResponse,
    link: ramflux_storage::FriendLinkRecord,
}
#[derive(Default, Serialize, Deserialize)]
struct Backfill {
    #[serde(default)]
    schema_version: u32,
    epoch: u64,
    #[serde(default)]
    roster_tag: String,
    #[serde(default)]
    directory_generation: u64,
    #[serde(default)]
    has_parked: bool,
    #[serde(default)]
    retry_at: i64,
    cursor: String,
    complete: bool,
    #[serde(default)]
    restrictions_done: bool,
    #[serde(default)]
    missing: Option<MissingManifest>,
}
#[derive(Serialize, Deserialize)]
struct MissingManifest {
    link: String,
    attempts: u32,
    next_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OwnContactReceiveOutcome {
    #[cfg(test)]
    NotPacket,
    Restored,
    TombstoneApplied,
    AlreadyPresent,
}

const DEFERRED_CONTACT_SYNC_KEY: &str = "own-device/deferred-contact-sync";

impl RamfluxClient {
    pub(crate) fn stage_own_contact(
        &self,
        manifest: &SdkDeviceManifestResponse,
        link: &str,
    ) -> Result<(), SdkError> {
        if self.own_contact_roster()?.is_none_or(|(_, active, _)| active < 2) {
            return Ok(());
        }
        let link = self.account_db()?.friend_link(link)?;
        if link.state == "accepted"
            && self.defer_own_contact_until_rekey(&manifest.principal_commitment, &link.link_id)?
        {
            return Ok(());
        }
        let body = Contact { manifest: manifest.clone(), link }.bytes()?;
        self.stage_own_contact_body(&body)?;
        self.stage_own_contact_home_pin_for_root(&manifest.principal_commitment)
    }

    pub(crate) fn stage_own_contact_or_defer(
        &self,
        manifest: &SdkDeviceManifestResponse,
        link: &str,
    ) -> Result<(), SdkError> {
        match self.stage_own_contact(manifest, link) {
            Ok(()) => Ok(()),
            Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
                self.mark_own_contact_backfill_dirty()?;
                tracing::warn!(
                    %error,
                    "local contact committed; sibling own-contact sync durably deferred under full own-device queue"
                );
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn mark_own_contact_backfill_dirty(&self) -> Result<(), SdkError> {
        let db = self.account_db()?;
        self.steady_backfill_stamps.borrow_mut().own_contact_backfill_complete = None;
        let mut progress =
            db.load_actor_state::<Backfill>("own-contact/backfill")?.unwrap_or_default();
        progress.complete = false;
        progress.restrictions_done = false;
        progress.cursor.clear();
        db.persist_actor_state("own-contact/backfill", &progress)?;
        db.persist_actor_state(DEFERRED_CONTACT_SYNC_KEY, &true)?;
        Ok(())
    }

    pub(crate) fn flush_deferred_own_contacts(&self, now: i64) -> Result<(), SdkError> {
        let db = self.account_db()?;
        if !db.load_actor_state::<bool>(DEFERRED_CONTACT_SYNC_KEY)?.unwrap_or(false) {
            return Ok(());
        }
        for _ in 0..2 {
            if !crate::bus::own_device_copy::has_stage_headroom(self)? {
                break;
            }
            let _ = self.stage_contact_backfill_batch_at(now)?;
            if self.contact_backfill_complete()? || self.pending_contact_backfill_root()?.is_some()
            {
                break;
            }
        }
        if self.contact_backfill_complete()? {
            db.remove_actor_state(DEFERRED_CONTACT_SYNC_KEY)?;
        }
        Ok(())
    }
    pub(crate) fn stage_exact_own_contact_inner(&self, body: &[u8]) -> Result<bool, SdkError> {
        let Some((_, active, _)) = self.own_contact_roster()? else {
            return Ok(false);
        };
        if active < 2 {
            return Ok(false);
        }
        self.stage_own_contact_payload(
            body,
            crate::client::own_device_copy::OwnPayloadKind::ContactInner,
        )?;
        Ok(true)
    }
    pub(crate) fn stage_own_contact_removal(
        &self,
        link: &ramflux_storage::FriendLinkRecord,
    ) -> Result<(), SdkError> {
        if self.own_contact_roster()?.is_none_or(|(_, active, _)| active < 2) {
            return Ok(());
        }
        self.stage_own_contact_body(&tombstone::encode(self, link)?)
    }

    fn stage_own_contact_body(&self, body: &[u8]) -> Result<(), SdkError> {
        self.stage_own_contact_payload(
            body,
            crate::client::own_device_copy::OwnPayloadKind::Control,
        )
    }
    fn stage_own_contact_payload(
        &self,
        body: &[u8],
        payload_kind: crate::client::own_device_copy::OwnPayloadKind,
    ) -> Result<(), SdkError> {
        let Some((_, _, authority_tag)) = self.own_contact_roster()? else {
            return Ok(());
        };
        let id = ramflux_protocol::hash_base64url(
            "ramflux.sdk.own_contact.copy.v3",
            &ramflux_protocol::canonical_json_bytes(&(body, authority_tag))?,
        );
        crate::bus::own_device_copy::stage(
            self,
            crate::client::own_device_copy::OwnMessageInput {
                payload_kind,
                id: &id,
                created_at: crate::prelude::now_unix_timestamp(),
                conversation: "own-contact",
                body,
            },
            None,
        )
    }
    fn own_contact_roster_and_unreachable(&self) -> Result<super::OwnContactRosterPair, SdkError> {
        let own = self.read_device_identity()?.ok_or(SdkError::IdentityRootMissing)?;
        let now = crate::custody::network_now()?;
        let (authority, authority_hash) = self
            .current_custody_authority_with_hash(own.root_commitment(), now)?
            .ok_or(SdkError::IdentityRootMissing)?;
        let writer_stamp = self.account_db()?.exclusive_writer_stamp();
        if let Some(stamp) = writer_stamp
            && let Some((s, key, sig, roster, unreachable)) =
                self.steady_backfill_stamps.borrow().own_contact_roster_snapshot.as_ref()
            && *s == stamp
            && key == own.storage_key()
            && sig == &authority.envelope().signature
        {
            return Ok((roster.clone(), *unreachable));
        }
        let principal = authority.envelope().body.principal_id.as_str();
        let computed = match self.custody_message_roster(own.root_commitment(), principal)? {
            None => (None, None),
            Some(roster) => {
                // The tag also names the siblings the stored own manifest can address. A sibling
                // is in the custody record as soon as it is approved, but the own-device copy
                // reaches it only once its directory material is published; a copy drafted
                // before that goes to the older siblings alone. A new tag restarts the backfill
                // with new copy ids, so the late sibling still receives every contact.
                let reachable = self.own_copy_reachable_siblings(&own, &roster.devices)?;
                let roster_authority_hash =
                    if roster.authority.envelope().signature == authority.envelope().signature {
                        authority_hash
                    } else {
                        ramflux_protocol::custody::object_hash(roster.authority.envelope())?
                    };
                let epoch = roster.authority.envelope().body.device_set_epoch;
                let active = roster.devices.len();
                let unreachable =
                    (active >= 2 && reachable.len().saturating_add(1) < active).then_some(epoch);
                let tag = ramflux_protocol::hash_base64url(
                    "ramflux.sdk.own_contact.roster.v1",
                    &ramflux_protocol::canonical_json_bytes(&(roster_authority_hash, reachable))?,
                );
                (Some((epoch, active, tag)), unreachable)
            }
        };
        if let Some(stamp) = writer_stamp {
            self.steady_backfill_stamps.borrow_mut().own_contact_roster_snapshot = Some((
                stamp,
                own.storage_key().to_owned(),
                authority.envelope().signature.clone(),
                computed.0.clone(),
                computed.1,
            ));
        }
        Ok(computed)
    }

    fn own_contact_roster(&self) -> Result<Option<(u64, usize, String)>, SdkError> {
        Ok(self.own_contact_roster_and_unreachable()?.0)
    }

    /// True when local custody authority already lists an active message-capable sibling that is
    /// missing from the stored own manifest (`identity/manifest-root/<own>`).
    #[cfg(test)]
    pub(crate) fn own_contact_has_unreachable_sibling(&self) -> Result<bool, SdkError> {
        Ok(self.own_contact_unreachable_sibling_epoch()?.is_some())
    }

    /// Returns `Some(device_set_epoch)` when local custody authority lists an active
    /// message-capable sibling missing from the stored own manifest (`identity/manifest-root/<own>`).
    pub(crate) fn own_contact_unreachable_sibling_epoch(&self) -> Result<Option<u64>, SdkError> {
        if self.read_device_identity()?.is_none() {
            return Ok(None);
        }
        let Some(own) = self.read_device_identity()? else {
            return Ok(None);
        };
        if self
            .current_custody_authority(own.root_commitment(), crate::custody::network_now()?)?
            .is_none()
        {
            return Ok(None);
        }
        Ok(self.own_contact_roster_and_unreachable()?.1)
    }

    /// Message-capable siblings that the stored own manifest lists, sorted.
    fn own_copy_reachable_siblings(
        &self,
        own: &ramflux_crypto::RootQualifiedDeviceRef,
        roster: &std::collections::BTreeSet<String>,
    ) -> Result<Vec<String>, SdkError> {
        let Some(manifest) = self.account_db()?.load_actor_state::<SdkDeviceManifestResponse>(
            &format!("identity/manifest-root/{}", own.root_commitment()),
        )?
        else {
            return Ok(Vec::new());
        };
        let mut reachable = manifest
            .devices
            .into_iter()
            .map(|device| device.device_id)
            .filter(|id| id != own.device_id() && roster.contains(id))
            .collect::<Vec<_>>();
        reachable.sort();
        reachable.dedup();
        Ok(reachable)
    }

    #[cfg(test)]
    pub(super) fn own_history_contacts(&self) -> Result<Vec<String>, SdkError> {
        let own = self.owned_device_identity()?;
        let db = self.account_db()?;
        let mut result = Vec::new();
        // Restrictions precede acceptances both in history and in the ordered own-device queue.
        for restrictions in [true, false] {
            let mut after = String::new();
            loop {
                let page = db.friend_link_backfill_page(&after, 64, restrictions)?;
                for link in &page {
                    after.clone_from(&link.link_id);
                    let Some(peer) = contact_peer(link, own.root_commitment()) else {
                        continue;
                    };
                    if tombstone::is_restricted(link) != restrictions {
                        continue;
                    }
                    let body = if restrictions {
                        tombstone::encode(self, link)?
                    } else if link.state == "accepted" {
                        let Some(manifest) = db.load_actor_state::<SdkDeviceManifestResponse>(
                            &format!("identity/manifest-root/{peer}"),
                        )?
                        else {
                            continue;
                        };
                        Contact { manifest, link: link.clone() }.bytes()?
                    } else {
                        continue;
                    };
                    let encoded = ramflux_protocol::encode_base64url(body);
                    result.push(encoded);
                }
                if page.len() < 64 {
                    break;
                }
            }
        }
        Ok(result)
    }
    pub(crate) fn stage_contact_backfill_batch(&self) -> Result<usize, SdkError> {
        self.stage_block_decision_bootstrap()?;
        self.stage_native_self_sync_bootstrap()?;
        self.stage_native_history_bootstrap()?;
        self.stage_contact_backfill_batch_at(crate::time::now_unix_timestamp())
    }
    pub(crate) fn contact_backfill_complete(&self) -> Result<bool, SdkError> {
        let Some((epoch, active, roster_tag)) = self.own_contact_roster()? else {
            return Ok(true);
        };
        if active < 2 {
            return Ok(true);
        }
        let db = self.account_db()?;
        if let (Some(stamp), Ok(Some(own))) =
            (db.exclusive_writer_stamp(), self.read_device_identity())
            && self
                .steady_backfill_stamps
                .borrow()
                .own_contact_backfill_complete
                .as_ref()
                .is_some_and(|(s, key, tag)| {
                    *s == stamp && key == own.storage_key() && tag == &roster_tag
                })
        {
            return Ok(true);
        }
        let complete =
            db.load_actor_state::<Backfill>("own-contact/backfill")?.is_some_and(|progress| {
                progress.schema_version == 2
                    && progress.epoch == epoch
                    && progress.roster_tag == roster_tag
                    && progress.complete
                    && !progress.has_parked
            });
        if complete
            && let (Some(stamp), Ok(Some(own))) =
                (db.exclusive_writer_stamp(), self.read_device_identity())
        {
            self.steady_backfill_stamps.borrow_mut().own_contact_backfill_complete =
                Some((stamp, own.storage_key().to_owned(), roster_tag));
        }
        Ok(complete)
    }
    pub(crate) fn contact_backfill_local_work_ready(&self, now: i64) -> Result<bool, SdkError> {
        let Some((epoch, active, roster_tag)) = self.own_contact_roster()? else {
            return Ok(false);
        };
        if active < 2 {
            return Ok(false);
        }
        let db = self.account_db()?;
        let progress = db.load_actor_state::<Backfill>("own-contact/backfill")?.unwrap_or_default();
        let generation =
            db.load_actor_state::<u64>("own-contact/directory-generation")?.unwrap_or(0);
        let reset_due = progress.epoch != epoch
            || progress.schema_version != 2
            || progress.roster_tag != roster_tag
            || (progress.complete
                && progress.has_parked
                && (now >= progress.retry_at || progress.directory_generation != generation));
        if reset_due {
            return Ok(true);
        }
        if progress.complete {
            return Ok(false);
        }
        if self.pending_contact_backfill_root()?.is_none() {
            return Ok(true);
        }
        Ok(progress.missing.as_ref().is_none_or(|missing| missing.attempts >= 5))
    }
    fn is_own_contact_backfill_stamped(
        &self,
        own: &ramflux_crypto::RootQualifiedDeviceRef,
        roster_tag: &str,
    ) -> Result<bool, SdkError> {
        let Some(stamp) = self.account_db()?.exclusive_writer_stamp() else {
            return Ok(false);
        };
        Ok(self.steady_backfill_stamps.borrow().own_contact_backfill_complete.as_ref().is_some_and(
            |(s, key, tag)| *s == stamp && key == own.storage_key() && tag == roster_tag,
        ))
    }

    fn stage_contact_backfill_batch_at(&self, now: i64) -> Result<usize, SdkError> {
        let own = self.owned_device_identity()?;
        let Some((epoch, active, roster_tag)) = self.own_contact_roster()? else {
            return Ok(0);
        };
        if active < 2 || self.is_own_contact_backfill_stamped(&own, &roster_tag)? {
            return Ok(0);
        }
        let db = self.account_db()?;
        let mut progress =
            db.load_actor_state::<Backfill>("own-contact/backfill")?.unwrap_or_default();
        let generation =
            db.load_actor_state::<u64>("own-contact/directory-generation")?.unwrap_or(0);
        if progress.epoch != epoch
            || progress.schema_version != 2
            || progress.roster_tag != roster_tag
            || (progress.complete
                && progress.has_parked
                && (now >= progress.retry_at || progress.directory_generation != generation))
        {
            progress = Backfill {
                schema_version: 2,
                epoch,
                roster_tag,
                directory_generation: generation,
                ..Backfill::default()
            };
        }
        if progress.complete {
            if !progress.has_parked
                && let Some(stamp) = db.exclusive_writer_stamp()
            {
                self.steady_backfill_stamps.borrow_mut().own_contact_backfill_complete =
                    Some((stamp, own.storage_key().to_owned(), progress.roster_tag));
            }
            return Ok(0);
        }
        let links =
            db.friend_link_backfill_page(&progress.cursor, 4, !progress.restrictions_done)?;
        let mut count = 0;
        for link in &links {
            if let Some(peer) = contact_peer(link, own.root_commitment()) {
                if !progress.restrictions_done && tombstone::is_restricted(link) {
                    match self.stage_own_contact_body(&tombstone::encode(self, link)?) {
                        Ok(()) => count += 1,
                        Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
                            return Ok(count);
                        }
                        Err(error) => return Err(error),
                    }
                } else if progress.restrictions_done
                    && link.state == "accepted"
                    && !tombstone::is_restricted(link)
                {
                    let Some(manifest) = db.load_actor_state::<SdkDeviceManifestResponse>(
                        &format!("identity/manifest-root/{peer}"),
                    )?
                    else {
                        if Self::park_or_track_missing_backfill_manifest(
                            db,
                            &mut progress,
                            &link.link_id,
                            peer,
                            now,
                        )? {
                            continue;
                        }
                        return Ok(count);
                    };
                    match self.stage_own_contact(&manifest, &link.link_id).and_then(|()| {
                        super::contact_verification_cas::stage_stored_origin(self, peer)
                    }) {
                        Ok(()) => {
                            progress.missing = None;
                            count += 1;
                        }
                        Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
                            return Ok(count);
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            db.remove_actor_state(&backfill_retry::parked_key(&link.link_id))?;
            progress.cursor.clone_from(&link.link_id);
            db.persist_actor_state("own-contact/backfill", &progress)?;
        }
        if links.len() < 4 {
            if progress.restrictions_done {
                progress.complete = true;
                progress.retry_at = now.saturating_add(backfill_retry::PARKED_RETRY_SECS);
            } else {
                progress.restrictions_done = true;
                progress.cursor.clear();
            }
            db.persist_actor_state("own-contact/backfill", &progress)?;
        }
        Ok(count)
    }

    fn park_or_track_missing_backfill_manifest(
        db: &ramflux_storage::AccountDb,
        progress: &mut Backfill,
        link_id: &str,
        peer: &str,
        now: i64,
    ) -> Result<bool, SdkError> {
        if progress.missing.as_ref().is_some_and(|m| m.link == link_id && m.attempts >= 5) {
            db.persist_actor_state(
                &backfill_retry::parked_key(link_id),
                &serde_json::json!({
                    "link_id": link_id,
                    "peer_root": peer,
                    "reason": "manifest_retry_exhausted",
                    "attempts": 5,
                    "parked_at": now,
                }),
            )?;
            progress.has_parked = true;
            tracing::warn!(
                attempts = 5,
                retry_after_secs = backfill_retry::PARKED_RETRY_SECS,
                "contact backfill parked: manifest retry exhausted"
            );
            progress.missing = None;
            link_id.clone_into(&mut progress.cursor);
            db.persist_actor_state("own-contact/backfill", progress)?;
            return Ok(true);
        }
        if progress.missing.as_ref().is_none_or(|m| m.link != link_id) {
            progress.missing =
                Some(MissingManifest { link: link_id.to_owned(), attempts: 0, next_at: now });
        }
        db.persist_actor_state("own-contact/backfill", progress)?;
        Ok(false)
    }
    pub(crate) fn pending_contact_backfill_root(&self) -> Result<Option<String>, SdkError> {
        let db = self.account_db()?;
        let progress = db.load_actor_state::<Backfill>("own-contact/backfill")?.unwrap_or_default();
        if !progress.restrictions_done || progress.complete {
            return Ok(None);
        }
        let own = self.owned_device_identity()?;
        let links =
            db.friend_link_backfill_page(&progress.cursor, 4, !progress.restrictions_done)?;
        for link in links {
            if link.state == "accepted"
                && !tombstone::is_restricted(&link)
                && let Some(peer) = contact_peer(&link, own.root_commitment())
                && !db.actor_state_exists(&format!("identity/manifest-root/{peer}"))?
            {
                return Ok(Some(peer.into()));
            }
        }
        Ok(None)
    }
    pub(crate) fn claim_contact_backfill_refresh(
        &self,
        now: i64,
    ) -> Result<Option<String>, SdkError> {
        let Some(root) = self.pending_contact_backfill_root()? else {
            return Ok(None);
        };
        let db = self.account_db()?;
        let mut progress =
            db.load_actor_state::<Backfill>("own-contact/backfill")?.unwrap_or_default();
        let Some(missing) = &mut progress.missing else {
            return Ok(None);
        };
        if missing.attempts >= 5 || missing.next_at > now {
            return Ok(None);
        }
        missing.attempts += 1;
        missing.next_at = now.saturating_add(5 * (1_i64 << missing.attempts.saturating_sub(1)));
        db.persist_actor_state("own-contact/backfill", &progress)?;
        Ok(Some(root))
    }
    /// The caller must authenticate the containing owned-root payload first: either an active
    /// sibling packet or the account backup AEAD. This decoder never establishes that authority.
    #[cfg(test)]
    pub(super) fn receive_own_contact(&self, body: &[u8]) -> Result<bool, SdkError> {
        Ok(self.receive_own_contact_outcome(body)? != OwnContactReceiveOutcome::NotPacket)
    }
    #[cfg(test)]
    pub(super) fn receive_own_contact_outcome(
        &self,
        body: &[u8],
    ) -> Result<OwnContactReceiveOutcome, SdkError> {
        if let Some(outcome) = self.receive_own_contact_tombstone(body)? {
            return Ok(outcome);
        }
        let Some(contact) = Contact::decode(body)? else {
            return Ok(OwnContactReceiveOutcome::NotPacket);
        };
        self.apply_own_contact(&contact)
    }

    fn validate_own_contact(
        &self,
        contact: &Contact,
    ) -> Result<Option<ramflux_storage::FriendLinkRecord>, SdkError> {
        let own = self.owned_device_identity()?;
        let peer = &contact.manifest.principal_commitment;
        let link = &contact.link;
        if peer == own.root_commitment()
            || link.state != "accepted"
            || link.blocked
            || link.capability_revoked_at.is_some()
            || !((link.requester_id == own.root_commitment() && link.target_id == *peer)
                || (link.target_id == own.root_commitment() && link.requester_id == *peer))
        {
            return Err(SdkError::InboundRejected("own contact relationship root mismatch".into()));
        }
        let link_by_id = self.account_db()?.find_friend_link(&link.link_id)?;
        if link_by_id.as_ref().is_some_and(|existing| {
            existing.requester_id != link.requester_id || existing.target_id != link.target_id
        }) {
            return Err(SdkError::InboundRejected(
                "own contact link id belongs to another relationship".into(),
            ));
        }
        crate::client::contact::verify_device_manifest(&contact.manifest, peer)?;
        Ok(link_by_id)
    }

    fn apply_own_contact(&self, contact: &Contact) -> Result<OwnContactReceiveOutcome, SdkError> {
        let link_by_id = self.validate_own_contact(contact)?;
        let peer = &contact.manifest.principal_commitment;
        let link = &contact.link;
        let existing = self
            .account_db()?
            .friend_link_for_peer(peer)?
            .or(self.account_db()?.friend_link_for_peer(&contact.manifest.principal_id)?)
            .filter(|old| {
                !(old.state == "removed"
                    && old.capability_revoked_at.is_some()
                    && !old.blocked
                    && old.link_id != link.link_id)
            });
        let pending = self.account_db()?.contact_request(peer, "inbound")?.filter(|request| {
            request.state == "pending" && request.expires_at > crate::prelude::now_unix_timestamp()
        });
        if existing.is_some_and(|link| {
            (link.state != "accepted" && !(link.state == "pending" && pending.is_some()))
                || link.blocked
                || link.capability_revoked_at.is_some()
        }) {
            return Ok(OwnContactReceiveOutcome::AlreadyPresent);
        }
        if !self.directory_snapshot_is_obsolete(&contact.manifest)? {
            self.persist_identity_directory(&contact.manifest)?;
        }
        self.hydrate_contact_from_stored_source(peer, &contact.manifest.principal_id)?;
        if link_by_id.as_ref().is_some_and(|link| link.state == "accepted") {
            self.settle_replicated_outbound_acceptance(peer, &contact.manifest.principal_id, link)?;
            return Ok(OwnContactReceiveOutcome::AlreadyPresent);
        }
        // Exact old ids and peer-wide blocks still win over delayed sibling copies.
        if link_by_id.as_ref().is_some_and(super::own_contact::contact_link_restricted) {
            return Ok(OwnContactReceiveOutcome::AlreadyPresent);
        }
        if self.contact_request_rejection_reason(&contact.manifest.principal_id)?.is_none() {
            self.establish_friend_link(&link.link_id, &link.requester_id, &link.target_id)?;
            self.adopt_contact_rekey(peer)?;
            if let Some(request) = pending {
                self.decide_inbound_contact(&request, "accepted")?;
            }
            self.settle_replicated_outbound_acceptance(peer, &contact.manifest.principal_id, link)?;
            return Ok(OwnContactReceiveOutcome::Restored);
        }
        Ok(OwnContactReceiveOutcome::AlreadyPresent)
    }

    fn settle_replicated_outbound_acceptance(
        &self,
        peer: &str,
        principal_id: &str,
        link: &ramflux_storage::FriendLinkRecord,
    ) -> Result<(), SdkError> {
        if link.state != "accepted" || link.blocked || link.capability_revoked_at.is_some() {
            return Ok(());
        }
        if !self.friend_link_peer_is_accepted(peer)? {
            return Ok(());
        }
        let own_root = self.own_account_anchor()?;
        let net_now = crate::custody::network_now()?;
        let db = self.account_db()?;
        let primary_consented = self.verified_custodian_or_own_agent(peer, net_now)?
            || (link.requester_id == *peer && link.target_id == own_root)
            || db.contact_request(peer, "inbound")?.is_some_and(|row| row.state == "accepted");
        if !primary_consented {
            return Ok(());
        }
        let now = crate::prelude::now_unix_timestamp();
        if let Some(row) = db.contact_request(peer, "outbound")?
            && row.state == "pending"
        {
            db.decide_contact_request(peer, "outbound", &row.request_id, "accepted", now)?;
            self.record_outbound_contact_state(peer, "accepted", now)?;
        }
        self.ensure_direct_conversation(peer, principal_id)?;
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn is_tombstone_packet(body: &[u8]) -> bool {
    tombstone::is_packet(body)
}

pub(crate) fn contact_peer<'a>(
    link: &'a ramflux_storage::FriendLinkRecord,
    own: &str,
) -> Option<&'a str> {
    if link.requester_id == own {
        Some(&link.target_id)
    } else if link.target_id == own {
        Some(&link.requester_id)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestResult = Result<(), Box<dyn std::error::Error>>;
    use crate::client::native_test_support::Fixture;
    #[tokio::test(flavor = "current_thread")]
    async fn sibling_acceptance_supplies_the_pinned_root_but_never_replaces_a_pin_or_local_block()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let own_fixture = Fixture::named("bob", "bob", "primary").await?;
            let own = &own_fixture.client;
            let peer_fixture = Fixture::named("alice", "alice", "shared").await?;
            let impostor_fixture = Fixture::named("impostor", "alice", "shared").await?;
            let manifest = peer_fixture.manifest.clone();
            let own_root = own.owned_device_identity()?.root_commitment().to_owned();
            own.establish_friend_link("accepted", &own_root, &manifest.principal_commitment)?;
            let link = own.account_db()?.friend_link("accepted")?;
            let packet = |manifest: SdkDeviceManifestResponse,
                          link: ramflux_storage::FriendLinkRecord|
             -> Result<Vec<u8>, SdkError> {
                Contact { manifest, link }.bytes()
            };
            assert!(own.account_db()?.client_record("identity", "alice")?.is_none());
            assert!(own.receive_own_contact(&packet(manifest.clone(), link.clone())?)?);
            assert_eq!(own.trusted_recipient_root("shared")?, manifest.principal_commitment);
            assert!(own.inbound_relationship_names_root("alice", &manifest.principal_commitment)?);
            let forged_manifest = impostor_fixture.manifest.clone();
            let mut forged_link = link.clone();
            forged_link.target_id.clone_from(&forged_manifest.principal_commitment);
            assert!(own.receive_own_contact(&packet(forged_manifest, forged_link)?).is_err());
            assert_eq!(own.trusted_recipient_root("shared")?, manifest.principal_commitment);
            own.block_friend_link("accepted")?;
            own.receive_own_contact(&packet(manifest, link)?)?;
            assert!(own.account_db()?.friend_link("accepted")?.blocked);
            Ok(())
        })
        .await?
    }
    #[tokio::test(flavor = "current_thread")]
    async fn sibling_link_id_collision_cannot_replace_a_different_blocked_relationship()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let own_fixture = Fixture::named("bob", "bob", "primary").await?;
            let own = &own_fixture.client;
            let peer_fixture = Fixture::named("alice", "alice", "shared").await?;
            let other_fixture = Fixture::named("carol", "carol", "shared").await?;
            let manifest = peer_fixture.manifest.clone();
            let other_manifest = other_fixture.manifest.clone();
            let own_root = own.owned_device_identity()?.root_commitment().to_owned();
            own.establish_friend_link(
                "collision",
                &own_root,
                &other_manifest.principal_commitment,
            )?;
            own.block_friend_link("collision")?;
            let before = own.account_db()?.friend_link("collision")?;
            let mut link = before.clone();
            link.target_id.clone_from(&manifest.principal_commitment);
            link.blocked = false;
            link.state = "accepted".into();
            link.capability_revoked_at = None;
            let packet = Contact { manifest, link }.bytes()?;
            assert!(own.receive_own_contact(&packet).is_err());
            assert_eq!(own.account_db()?.friend_link("collision")?, before);
            Ok(())
        })
        .await?
    }
    #[tokio::test(flavor = "current_thread")]
    async fn contacts_accepted_before_activation_are_backfilled_once_per_own_set() -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let mut own_fixture = Fixture::named("bob", "bob", "primary").await?;
            let own = &own_fixture.client;
            let peer_fixture = Fixture::named("alice", "alice", "shared").await?;
            let manifest = peer_fixture.manifest.clone();
            let set = own_fixture.manifest.clone();
            own.persist_identity_directory(&set)?;
            own.persist_identity_directory(&manifest)?;
            let own_root = own.owned_device_identity()?.root_commitment().to_owned();
            own.establish_friend_link(
                "before-activation",
                &own_root,
                &manifest.principal_commitment,
            )?;
            own.stage_own_contact(&manifest, "before-activation")?;
            assert_eq!(own.account_db()?.actor_state_usage("own-device/send/")?.0, 0);
            // Enrollment advances the real custody roster after contact acceptance.
            let _sibling_fixture = own_fixture.enroll_sibling("backfill-sibling", "second").await?;
            let own = &own_fixture.client;
            assert_eq!(own.stage_contact_backfill_batch()?, 0); // Restriction pass precedes acceptances.
            assert_eq!(own.stage_contact_backfill_batch()?, 1);
            assert_eq!(own.stage_contact_backfill_batch()?, 0);
            let contact_jobs = own
                .account_db()?
                .list_actor_states::<serde_json::Value>("own-device/send/")?
                .into_iter()
                .filter(|job| job["intent"]["conversation"] == "own-contact")
                .count();
            assert_eq!(contact_jobs, 1, "contact backfill must stage exactly one contact job");
            Ok(())
        })
        .await?
    }
    #[tokio::test(flavor = "current_thread")]
    async fn unreachable_sibling_is_detected_until_own_manifest_lists_it() -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let mut primary =
                Fixture::named("own-reach-owner", "own-reach-owner", "primary").await?;
            let stale_manifest = primary.manifest.clone();
            primary.client.persist_identity_directory(&stale_manifest)?;
            assert!(
                !primary.client.own_contact_has_unreachable_sibling()?,
                "single-device account has no unreachable sibling"
            );
            let _sibling = primary.enroll_sibling("own-reach-desktop", "desktop").await?;
            // Overwrite stored own manifest with pre-enrollment snapshot to model stale node fetch.
            primary.client.account_db()?.persist_actor_state(
                &format!("identity/manifest-root/{}", primary.manifest.principal_commitment),
                &stale_manifest,
            )?;
            assert!(
                primary.client.own_contact_has_unreachable_sibling()?,
                "approved sibling absent from stored own manifest must trigger refresh"
            );
            primary.client.persist_identity_directory(&primary.manifest)?;
            assert!(
                !primary.client.own_contact_has_unreachable_sibling()?,
                "once stored own manifest lists sibling, refresh trigger clears"
            );
            Ok(())
        })
        .await?
    }

    #[tokio::test(flavor = "current_thread")]
    async fn backfill_completion_and_local_readiness_track_roster_tag_and_parked_bounds()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let mut primary =
                Fixture::named("own-ready-owner", "own-ready-owner", "primary").await?;
            let peer = Fixture::named("own-ready-peer", "own-ready-peer", "peer").await?;
            let missing_peer =
                Fixture::named("own-ready-missing", "own-ready-missing", "peer").await?;
            let stale_manifest = primary.manifest.clone();
            primary.client.persist_identity_directory(&stale_manifest)?;
            primary.client.persist_identity_directory(&peer.manifest)?;
            let own_root = primary.manifest.principal_commitment.clone();
            primary.client.establish_friend_link(
                "ready-accepted",
                &own_root,
                &peer.manifest.principal_commitment,
            )?;

            let _sibling = primary.enroll_sibling("own-ready-desktop", "desktop").await?;
            // Simulate backfill completing while the stored own manifest still lacks desktop.
            primary.client.account_db()?.persist_actor_state(
                &format!("identity/manifest-root/{own_root}"),
                &stale_manifest,
            )?;
            assert_eq!(primary.client.stage_contact_backfill_batch_at(100)?, 0);
            assert_eq!(primary.client.stage_contact_backfill_batch_at(100)?, 1);
            assert!(primary.client.contact_backfill_complete()?);
            assert!(!primary.client.contact_backfill_local_work_ready(100)?);

            // Once the stored own manifest lists desktop, stale completion must clear immediately.
            primary.client.persist_identity_directory(&primary.manifest)?;
            assert!(
                !primary.client.contact_backfill_complete()?,
                "stale roster_tag completion must not hide a newly reachable sibling"
            );
            assert!(
                primary.client.contact_backfill_local_work_ready(100)?,
                "roster_tag reset must be ready for immediate local staging"
            );

            // Pass 1 advances restrictions_done and leaves accepted links ready locally for Pass 2.
            assert_eq!(primary.client.stage_contact_backfill_batch_at(100)?, 0);
            assert!(primary.client.contact_backfill_local_work_ready(100)?);
            // Pass 2 stages the accepted contact and finishes locally (no spin).
            assert_eq!(primary.client.stage_contact_backfill_batch_at(100)?, 1);
            assert!(primary.client.contact_backfill_complete()?);
            assert!(!primary.client.contact_backfill_local_work_ready(100)?);

            // Negative controls: missing manifest fetch wait and parked retry delay must not spin.
            primary.client.establish_friend_link(
                "ready-missing",
                &own_root,
                &missing_peer.manifest.principal_commitment,
            )?;
            let _third = primary.enroll_sibling("own-ready-tablet", "tablet").await?;
            assert_eq!(primary.client.stage_contact_backfill_batch_at(200)?, 0);
            assert_eq!(primary.client.stage_contact_backfill_batch_at(200)?, 1);
            assert!(
                !primary.client.contact_backfill_local_work_ready(200)?,
                "waiting on a missing peer manifest fetch must not report local work ready"
            );
            for at in [200, 205, 215, 235, 275] {
                assert_eq!(
                    primary.client.claim_contact_backfill_refresh(at)?,
                    Some(missing_peer.manifest.principal_commitment.clone())
                );
            }
            assert!(
                primary.client.contact_backfill_local_work_ready(275)?,
                "exhausted missing manifest is ready to be parked locally"
            );
            assert_eq!(primary.client.stage_contact_backfill_batch_at(275)?, 0);
            assert!(!primary.client.contact_backfill_complete()?);
            assert!(
                !primary.client.contact_backfill_local_work_ready(574)?,
                "parked retry window must not spin before retry_at"
            );
            assert!(
                primary.client.contact_backfill_local_work_ready(575)?,
                "parked retry becomes locally ready once retry_at arrives"
            );
            Ok(())
        })
        .await?
    }
}

#[cfg(test)]
#[path = "own_contact/review_r9_tests.rs"]
mod review_r9_tests;
