// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Limited stranger authentication for the request-only encrypted envelope.
use super::invalid;
use crate::client::identity_authority::HeadUse;
use crate::prelude::*;
impl RamfluxClient {
    /// The fixed outer frame exposes no contact discriminator. Only an untrusted,
    /// unrelated root or closed request enters bounded bootstrap. Decrypted
    /// Control/Contact authority is checked before requester cache or effects commit.
    pub(crate) fn contact_bootstrap_required(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        let reference = self.inbound_device_reference(entry)?;
        let (root, _) = ramflux_protocol::parse_qualified_device_id(&reference)?
            .ok_or_else(|| invalid("sender root address required"))?;
        // Consent can arrive through own-device sync before the sender's device directory.
        // A cold device cache needs normal authenticated refresh, not request-body decoding.
        if self.peer_has_effective_consent(&root)? {
            return Ok(false);
        }
        let cached = self.device_identity(&reference).and_then(|identity| {
            self.require_cached_root_authority(HeadUse::NewAuthorization, &identity)
        });
        match cached {
            Ok(()) => {
                let db = self.account_db()?;
                let closed = db.contact_request(&root, "inbound")?.is_some_and(|row| {
                    matches!(row.state.as_str(), "declined" | "blocked" | "expired")
                });
                let outbound = self.signs_contact_consent_locally()?
                    && db.contact_request(&root, "outbound")?.is_some_and(|row| {
                        matches!(row.state.as_str(), "pending" | "accepted")
                            && row.expires_at > now_unix_timestamp()
                    });
                if !closed || outbound || self.peer_has_effective_consent(&root)? {
                    return Ok(false);
                }
                // A closed direct relationship must not steal independently
                // authorized group traffic. Inspect the authenticated typed body
                // in the existing rollback-only decrypt preview.
                let local = self.owned_device_identity()?;
                let preview = match self.preview_inbound_route(entry, local.device_id()) {
                    // No local group opens it (block/decline deleted the scope): it is not
                    // group traffic, so it takes the closed-request refusal below. Every other
                    // open failure keeps its own classification.
                    Err(SdkError::Mls { code: "no_group" | "not_found", .. }) => {
                        return Ok(true);
                    }
                    preview => preview?,
                };
                let Some((route, body)) = preview else {
                    return Ok(false);
                };
                if route.kind != crate::client::routed::Kind::Control {
                    return Ok(false);
                }
                return Ok(super::generated::decode(&body)?.is_some_and(|consent| {
                    consent.body.kind == ramflux_protocol::custody::ContactDecision::Request
                }));
            }
            Err(error @ SdkError::Storage(_)) => return Err(error),
            Err(_) => {}
        }
        Ok(!self.inbound_relationship_names_root(&entry.envelope.source_principal_id, &root)?)
    }

    pub(crate) async fn contact_request_candidate(
        &self,
        gateway: &GatewaySessionConfig,
        entry: &GatewayInboxEntry,
    ) -> Result<crate::prekey::SdkDeviceManifestResponse, SdkError> {
        let root = self.contact_candidate_manifest_request(entry)?;
        let origin = self.sender_manifest_origin(&entry.envelope, &root)?;
        let manifest =
            crate::client::foreign_manifest::fetch_sender_manifest(gateway, origin, &root).await?;
        let conversation =
            ramflux_protocol::message::dm_scope::derive(&self.own_account_anchor()?, &root)
                .map_err(|_| invalid("contact requester root matches local root"))?;
        let own = if self.open_direct_allowed(&root, &conversation)? {
            self.confirm_contact_candidate_manifest(entry, &manifest)?;
            self.own_account_anchor()?
        } else {
            self.accept_contact_candidate_manifest(entry, &manifest)?
        };
        self.cache_verified_device_manifest(gateway, &own, "contact-request-self").await?;
        Ok(manifest)
    }

    pub(crate) fn contact_candidate_manifest_request(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<String, SdkError> {
        let root = self.contact_candidate_root(entry)?;
        let conversation =
            ramflux_protocol::message::dm_scope::derive(&self.own_account_anchor()?, &root)
                .map_err(|_| invalid("contact requester root matches local root"))?;
        if self.open_direct_allowed(&root, &conversation)? {
            return Ok(root);
        }
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        for (bucket, limit) in [(format!("bootstrap:{root}"), 32), (format!("inbound:{root}"), 64)]
        {
            if !db.contact_request_budget_available(&bucket, limit, now)? {
                return Err(invalid("contact requester rate limit exceeded"));
            }
        }
        Ok(root)
    }

    fn contact_candidate_root(&self, entry: &GatewayInboxEntry) -> Result<String, SdkError> {
        self.maintain_contact_requests()?;
        if entry.envelope.encrypted_payload.len()
            > ramflux_protocol::send_cost::SEND_COST_MAX_ENVELOPE_BYTES
        {
            return Err(SdkError::PayloadTooLarge);
        }
        let packet = crate::client::routed::decode(&entry.envelope)?;
        let root = packet
            .source_principal_commitment
            .ok_or_else(|| invalid("contact requester root is missing"))?;
        if ramflux_protocol::decode_base64url(&root).map_or(true, |bytes| {
            bytes.len() != 32 || ramflux_protocol::encode_base64url(bytes) != root
        }) {
            return Err(invalid("contact requester root is malformed"));
        }
        let conversation =
            ramflux_protocol::message::dm_scope::derive(&self.own_account_anchor()?, &root)
                .map_err(|_| invalid("contact requester root matches local root"))?;
        let open = self.open_direct_allowed(&root, &conversation)?;
        if !open && entry.envelope.encrypted_payload.len() > 262_144 {
            return Err(invalid("contact envelope exceeds its byte budget"));
        }
        let db = self.account_db()?;
        // A restored device refuses strangers until a sibling has sent the block set (or the
        // bounded window ended): a stale archive must not admit a blocked requester.
        if db.block_sync_pending(now_unix_timestamp())? {
            return Err(SdkError::InboundPending("block_sync".into()));
        }
        if db
            .contact_request_fence(&root, now_unix_timestamp())?
            .is_some_and(|(state, _)| state == "blocked" || !open)
            || db.contact_request(&root, "inbound")?.is_some_and(|record| record.state == "blocked")
        {
            return Err(invalid("contact requests from this root are closed"));
        }
        Ok(root)
    }

    pub(crate) fn accept_contact_candidate_manifest(
        &self,
        entry: &GatewayInboxEntry,
        manifest: &crate::prekey::SdkDeviceManifestResponse,
    ) -> Result<String, SdkError> {
        let root = self.contact_candidate_manifest_request(entry)?;
        self.confirm_contact_candidate_manifest(entry, manifest)?;
        let conversation =
            ramflux_protocol::message::dm_scope::derive(&self.own_account_anchor()?, &root)
                .map_err(|_| invalid("contact requester root matches local root"))?;
        if self.open_direct_allowed(&root, &conversation)? {
            return self.own_account_anchor();
        }
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        // Global and account pressure defer before any charge, so redriving a held request never
        // spends the requester's own quota.
        if !self.contact_admission_capacity(Some(&root), now)? {
            if db.contact_request_authority_floor_usage(now)?.0 >= 4096
                && db.contact_request_authority_floor(&root, now)?.is_none()
            {
                return Err(SdkError::ContactRequestCapacity(
                    "contact_authority_floors_exhausted".into(),
                ));
            }
            return Err(SdkError::ContactRequestCapacity(
                "contact admission capacity exhausted".into(),
            ));
        }
        if !db.charge_contact_request(&format!("bootstrap:{root}"), 32, 3600, now)? {
            if db.contact_request_budget_available(&format!("bootstrap:{root}"), 32, now)? {
                return Err(SdkError::ContactRequestCapacity(
                    "contact rate bucket capacity exhausted".into(),
                ));
            }
            return Err(invalid("contact requester rate limit exceeded"));
        }
        if !db.charge_contact_request("bootstrap-attempts", 120, 3600, now)? {
            return Err(SdkError::ContactRequestCapacity(
                "contact authentication budget exhausted".into(),
            ));
        }
        Ok(self.owned_device_identity()?.root_commitment().to_owned())
    }
    /// Revalidate the candidate after its network phases without charging bootstrap twice.
    pub(crate) fn confirm_contact_candidate_manifest(
        &self,
        entry: &GatewayInboxEntry,
        manifest: &crate::prekey::SdkDeviceManifestResponse,
    ) -> Result<(), SdkError> {
        let root = self.contact_candidate_root(entry)?;
        if manifest.principal_commitment != root {
            return Err(invalid("contact requester manifest root mismatch"));
        }
        let sender = manifest
            .devices
            .iter()
            .find(|device| device.device_id == entry.envelope.source_device_id)
            .ok_or_else(|| invalid("contact requester device is not current"))?;
        self.verify_sender_record_cached(
            entry,
            &serde_json::json!({
            "principal_id":manifest.principal_id,"signing_public_key":sender.branch_public_key}),
        )?;
        Ok(())
    }
    /// Read-only global and account-wide admission capacity. `root` adds the requester's own
    /// bucket and floor rows to the table-capacity estimate once it is authenticated.
    pub(crate) fn contact_admission_capacity(
        &self,
        root: Option<&str>,
        now: i64,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        if !db.contact_request_budget_available("bootstrap-attempts", 120, now)?
            || !db.contact_request_budget_available("inbound-account", 64, now)?
        {
            return Ok(false);
        }
        let mut buckets = vec!["bootstrap-attempts".to_owned(), "inbound-account".to_owned()];
        if let Some(root) = root {
            buckets.extend([format!("bootstrap:{root}"), format!("inbound:{root}")]);
        }
        Ok(db.contact_request_inbound_capacity(&buckets, root, now)?)
    }
    /// Whether a stranger's DM Welcome may install its group now, before any consent.
    ///
    /// A contact request travels inside the sender's MLS group, so the device that decides
    /// consent has to hold that group to read the request at all. Membership grants nothing:
    /// direct traffic from an unconsented root stays deferred and every request is still
    /// admitted or refused by the contact rules. Only the account's primary device joins early
    /// (siblings wait for the primary's consent), a fenced, blocked or declined root never
    /// does, and the join is charged against bounded per-root and per-account buckets.
    ///
    /// # Errors
    /// Returns an error when the account state cannot be read or the bucket cannot be charged.
    pub(crate) fn admit_stranger_welcome(&self, peer: &str) -> Result<bool, SdkError> {
        if !self.stranger_welcome_admissible(peer)? {
            return Ok(false);
        }
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        Ok(db.charge_contact_request(&format!("welcome:{peer}"), 64, 3600, now)?
            && db.charge_contact_request("welcome-account", 64, 3600, now)?)
    }

    /// Read-only half of [`Self::admit_stranger_welcome`]: whether a join would be admitted now
    /// (active authorized device of this account, no fence or blocked request, capacity and both
    /// buckets available). Online secondary devices join `before_consent` so pending inbound
    /// friend requests remain visible while the primary phone is offline; direct traffic stays
    /// held until consent is signed and accepted.
    ///
    /// # Errors
    /// Returns an error when the account state cannot be read.
    pub(crate) fn stranger_welcome_admissible(&self, peer: &str) -> Result<bool, SdkError> {
        let Some(born) = self.born_v3_account.as_deref() else { return Ok(false) };
        let local_id = born.local_device_id()?;
        if !born.record().body.devices.iter().any(|entry| {
            entry.device_id == local_id
                && entry.status != ramflux_protocol::DeviceSetStatus::Revoked
        }) {
            return Ok(false);
        }
        if self.contact_request_rejection_reason(peer)?.is_some() {
            return Ok(false);
        }
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        if db.contact_request_fence(peer, now)?.is_some()
            || db.contact_request(peer, "inbound")?.is_some_and(|row| row.state == "blocked")
            || !self.contact_admission_capacity(Some(peer), now)?
        {
            return Ok(false);
        }
        Ok(db.contact_request_budget_available(&format!("welcome:{peer}"), 64, now)?
            && db.contact_request_budget_available("welcome-account", 64, now)?)
    }

    /// Whether an undecryptable `no_group` ciphertext from `root` belongs to a permanently blocked
    /// or actively fenced sender (settle immediately) rather than a sender whose fresh Welcome may
    /// arrive out of order (park).
    pub(crate) fn stranger_sender_permanently_closed(&self, root: &str) -> Result<bool, SdkError> {
        if self.friend_rejection_reason(root)?.is_some() {
            return Ok(true);
        }
        if self.friend_link_peer_is_accepted(root)? || root == self.own_account_anchor()? {
            return Ok(false);
        }
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        Ok(db.contact_request_fence(root, now)?.is_some()
            || db.contact_request(root, "inbound")?.is_some_and(|row| row.state == "blocked"))
    }

    pub(crate) fn contact_route_gate(
        &self,
        entry: &GatewayInboxEntry,
        route: &crate::client::routed::Routing,
        body: &[u8],
    ) -> Result<(), SdkError> {
        use crate::client::routed::Kind;
        if !matches!(route.kind, Kind::Direct | Kind::Control) {
            return Ok(());
        }
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if route.kind == Kind::Direct
            && self.open_direct_allowed(source.root_commitment(), &route.conversation_id)?
        {
            let (_, content) = Self::decode_generated_inner(body)?;
            if matches!(content.value, Some(ramflux_protocol::message::content::Value::Message(_)))
            {
                return Ok(());
            }
        }
        if let Err(rejection) = self.contact_request_admission(entry) {
            // A decline still fences every payload except the authenticated response to our
            // independent, live outbound intent. A block is never bypassed.
            let control = self.verify_contact_control(entry, route, body)?;
            let db = self.account_db()?;
            let root = &control.body.actor_root;
            let pending_accept = control.body.kind == super::Decision::Accept
                && db.contact_request(root, "outbound")?.is_some_and(|request| {
                    request.state == "pending"
                        && request.expires_at > now_unix_timestamp()
                        && request.request_id == control.body.request_id
                })
                && db
                    .contact_request_fence(root, now_unix_timestamp())?
                    .is_some_and(|(state, _)| state == "declined")
                && self.friend_rejection_reason(root)?.is_none();
            if !pending_accept {
                return Err(rejection);
            }
        }
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if self.pending_contact_root(source.root_commitment())?
            && !self.friend_link_peer_is_accepted(source.root_commitment())?
            && route.kind != Kind::Direct
        {
            // A sibling may not have received the primary's consent yet. A non-consent control
            // from this root is held for the receive retry instead of being dead-lettered; once
            // own-device sync lands the accepted link the retry passes the gate.
            if super::native::decode(body)?.is_none() {
                return Err(SdkError::InboundPending(
                    "contact consent has not reached this device".into(),
                ));
            }
            self.verify_contact_control(entry, route, body)?;
        }
        // A stranger that holds our MLS group (joined before consent) may deliver nothing but
        // its contact request: any other Control from an unconsented root with no pending
        // inbound request is refused, not held.
        let root = source.root_commitment();
        if route.kind == Kind::Control
            && root != self.own_account_anchor()?
            && !self.friend_link_peer_is_accepted(root)?
            && !self.pending_contact_root(root)?
            && super::native::decode(body)?.is_none()
        {
            return Err(invalid("control from an unconsented root without a contact request"));
        }

        Ok(())
    }
}
