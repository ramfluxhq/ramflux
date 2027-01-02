// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! New contact consent never revives an old link or its MLS business epochs.
use crate::{GatewayInboxEntry, RamfluxClient, SdkError};
use ramflux_storage::FriendLinkRecord;

fn group_key(group: &[u8]) -> String {
    format!("contact/revoked-mls/{}", ramflux_protocol::encode_base64url(group))
}

impl RamfluxClient {
    /// A block fences the peer; removal only revokes the retired relationship.
    pub(crate) fn contact_request_rejection_reason(
        &self,
        peer: &str,
    ) -> Result<Option<String>, SdkError> {
        self.friend_rejection_reason_inner(peer, true)
    }

    /// Choose a new local id instead of replacing an immutable revoked link.
    pub(crate) fn fresh_contact_link_id(&self, requested: &str) -> Result<String, SdkError> {
        if self
            .account_db()?
            .find_friend_link(requested)?
            .is_some_and(|link| link.blocked || link.capability_revoked_at.is_some())
        {
            return Ok(format!(
                "contact:{}",
                ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
            ));
        }
        Ok(requested.to_owned())
    }

    /// Preserve the old epoch denial while allowing authenticated contact controls through.
    /// The next sender rotates its own leaf with the existing ordered MLS Update.
    pub(crate) fn revoke_contact_channel(&self, link: &FriendLinkRecord) -> Result<(), SdkError> {
        if self.born_v3_account.is_none() {
            return Ok(());
        }
        let own = self.own_account_anchor()?;
        let peer = if link.requester_id == own {
            &link.target_id
        } else if link.target_id == own {
            &link.requester_id
        } else {
            return Ok(());
        };
        let db = self.account_db()?;
        // A delayed tombstone for an older link must not revoke newer live consent.
        if db.friend_link_for_peer(peer)?.is_some_and(|current| {
            current.link_id != link.link_id
                && current.state == "accepted"
                && !current.blocked
                && current.capability_revoked_at.is_none()
        }) {
            return Ok(());
        }
        let scope = crate::mls::order::Scope::dm(&own, peer)?;
        let runtime = crate::mls::MlsRuntime::open_for(self, &[])?;
        let store = crate::mls::order::ConvStore::new(runtime.mls().kv());
        if let Some(state) = store.get(&scope.conversation_id)? {
            for group in
                std::iter::once(&state.group_id).chain(state.old.iter().map(|old| &old.group_id))
            {
                match runtime.mls().status(group) {
                    Ok(status) => self.revoke_contact_epochs(group, status.epoch)?,
                    Err(ramflux_mls::MlsError::NotFound(_)) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        // A later Welcome may replace the group while this peer is still removed.
        db.persist_actor_state(&rekey_key(peer), &true)?;
        db.discard_contact_messages(peer)?;
        Ok(())
    }

    fn revoke_contact_epochs(&self, group: &[u8], epoch: u64) -> Result<(), SdkError> {
        let key = group_key(group);
        let old = self.account_db()?.load_actor_state::<u64>(&key)?;
        self.account_db()?.persist_actor_state(&key, &old.map_or(epoch, |old| old.max(epoch)))?;
        Ok(())
    }

    /// Install a fresh consent's boundary once; replayed controls must not discard later traffic.
    pub(crate) fn observe_contact_epoch(
        &self,
        entry: &GatewayInboxEntry,
        control: &super::contact_requests::Control,
    ) -> Result<(), SdkError> {
        use super::contact_requests::Decision;
        let direction = match control.body.kind {
            Decision::Request => "inbound",
            Decision::Accept => "outbound",
            Decision::Decline => return Ok(()),
        };
        let peer = &control.body.actor_root;
        let db = self.account_db()?;
        let admitted = db.contact_request(peer, direction)?.is_some_and(|request| {
            request.request_id == control.body.request_id
                && matches!(request.state.as_str(), "pending" | "accepted")
        });
        let key = format!("contact/consent-epoch/{peer}/{direction}");
        if !admitted
            || !db.has_removed_friend_link_for_peer(peer)?
            || db.load_actor_state::<String>(&key)?.as_deref()
                == Some(control.body.request_id.as_str())
        {
            return Ok(());
        }
        let packet = super::routed::decode(&entry.envelope)?;
        let header = crate::mls::channel::outer_header(&packet.ciphertext.ciphertext)?;
        if let Some(epoch) = header.epoch.checked_sub(1) {
            self.revoke_contact_epochs(&header.group_id, epoch)?;
        }
        db.persist_actor_state(&key, &control.body.request_id)?;
        Ok(())
    }

    pub(crate) fn contact_entry_group_revoked(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        let packet = super::routed::decode(&entry.envelope)?;
        let header = crate::mls::channel::outer_header(&packet.ciphertext.ciphertext)?;
        let db = self.account_db()?;
        let peer = packet
            .source_principal_commitment
            .as_deref()
            .ok_or_else(|| SdkError::InboundRejected("contact entry has no source root".into()))?;
        Ok(db.load_actor_state::<bool>(&rekey_key(peer))?.unwrap_or(false)
            || db
                .load_actor_state::<u64>(&group_key(&header.group_id))?
                .is_some_and(|floor| header.epoch <= floor))
    }

    /// Wait for the accepted relationship's pending rotation without consuming its frame.
    pub(crate) fn defer_contact_rekey(
        &self,
        entry: &GatewayInboxEntry,
        body: &[u8],
    ) -> Result<(), SdkError> {
        if Self::native_contact_root(body)?.is_some() {
            return Ok(());
        }
        let packet = super::routed::decode(&entry.envelope)?;
        let Some(peer) = packet.source_principal_commitment.as_deref() else {
            return Ok(());
        };
        if self.account_db()?.load_actor_state::<bool>(&rekey_key(peer))?.unwrap_or(false)
            && self.friend_link_peer_is_accepted(peer)?
        {
            return Err(SdkError::InboundPending(
                "accepted contact awaits its ordered rekey".into(),
            ));
        }
        Ok(())
    }

    /// Own-device acceptance copies are published only after the deciding device's rotation.
    pub(crate) fn adopt_contact_rekey(&self, peer: &str) -> Result<(), SdkError> {
        self.account_db()?.remove_actor_state(&rekey_key(peer))?;
        Ok(())
    }

    pub(crate) fn defer_own_contact_until_rekey(
        &self,
        peer: &str,
        link: &str,
    ) -> Result<bool, SdkError> {
        if !self.account_db()?.load_actor_state::<bool>(&rekey_key(peer))?.unwrap_or(false) {
            return Ok(false);
        }
        self.account_db()?
            .persist_actor_state(&format!("contact/publish-after-rekey/{peer}"), &link)?;
        Ok(true)
    }

    fn publish_rekeyed_contact(&self, peer: &str) -> Result<(), SdkError> {
        let key = format!("contact/publish-after-rekey/{peer}");
        let Some(link) = self.account_db()?.load_actor_state::<String>(&key)? else {
            return Ok(());
        };
        let manifest: crate::prekey::SdkDeviceManifestResponse = self
            .account_db()?
            .load_actor_state(&format!("identity/manifest-root/{peer}"))?
            .ok_or(SdkError::NetworkingPending)?;
        match self.stage_own_contact(&manifest, &link) {
            Ok(()) => {
                self.account_db()?.remove_actor_state(&key)?;
                Ok(())
            }
            Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
                tracing::warn!(
                    %error,
                    "rekeyed own-contact publish deferred under full own-device queue"
                );
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn rotate_revoked_contact_channel(
        &self,
        engine: &mut impl crate::gateway::access::GatewaySessionAccess,
        scope: &crate::mls::order::Scope,
    ) -> Result<(), SdkError> {
        let own = self.own_account_anchor()?;
        let Some(peer) = scope.anchors.iter().find(|anchor| anchor.as_str() != own.as_str()) else {
            return Ok(());
        };
        let key = rekey_key(peer);
        if !self.account_db()?.load_actor_state::<bool>(&key)?.unwrap_or(false) {
            return self.publish_rekeyed_contact(peer);
        }
        let kv = crate::mls::SqlMlsKv::new(self.account_db()?.mls_kv());
        let store = crate::mls::order::ConvStore::new(&kv);
        let Some(state) = store.get(&scope.conversation_id)? else { return Ok(()) };
        let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
        let runtime = crate::mls::MlsRuntime::open_for(self, &peers)?;
        let outcome = crate::mls::lifecycle::update_own_leaf(
            engine,
            runtime.mls(),
            &store,
            scope,
            crate::custody::network_now()?,
        )
        .await?;
        if matches!(outcome, crate::mls::order::CommitOutcome::Accepted { .. }) {
            let epoch = runtime.mls().status(&state.group_id)?.epoch;
            if let Some(floor) = epoch.checked_sub(1) {
                self.revoke_contact_epochs(&state.group_id, floor)?;
            }
            self.account_db()?.remove_actor_state(&key)?;
            self.publish_rekeyed_contact(peer)?;
            return Ok(());
        }
        Err(SdkError::NetworkingPending)
    }
}

fn rekey_key(peer: &str) -> String {
    format!("contact/rekey-peer/{peer}")
}
