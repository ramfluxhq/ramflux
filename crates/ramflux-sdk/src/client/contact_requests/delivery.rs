// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded contact-control delivery through the ordinary authenticated device-pair transport.
use super::{ContactRequestRecord, Decision, TTL, conversation, invalid};
use crate::client::identity_authority::HeadUse;
use crate::prelude::*;
use serde::{Deserialize, Serialize};
const PREFIX: &str = "contact-request/send/";
const REFUSED_PREFIX: &str = "contact-control-refused/";
fn refused_key(kind: Decision, peer_root: &str) -> String {
    let label = match kind {
        Decision::Request => "request",
        Decision::Accept => "accept",
        Decision::Decline => "decline",
    };
    format!("{REFUSED_PREFIX}{label}/{peer_root}")
}
fn clear_refused(db: &AccountDb, peer_root: &str) -> Result<(), SdkError> {
    for kind in [Decision::Request, Decision::Accept, Decision::Decline] {
        db.remove_actor_state(&refused_key(kind, peer_root))?;
    }
    Ok(())
}
#[derive(Clone, Deserialize, Serialize)]
pub(in crate::client) struct Intent {
    pub(super) kind: Decision,
    pub(super) request_id: String,
    pub(super) requester_root: String,
    pub(super) target_root: String,
    pub(super) peer_root: String,
    pub(super) note: Option<String>,
    pub(super) expires_at: i64,
    #[serde(default)]
    pub(super) issued_at: i64,
    #[serde(default)]
    pub(super) nonce: String,
    pub(super) attempts: u8,
    pub(super) next_at: i64,
    pub(super) delivered: BTreeSet<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) native_approval: Option<super::native_delivery::Approved>,
}
pub(super) fn key(intent: &Intent) -> String {
    format!(
        "{PREFIX}{}",
        ramflux_protocol::hash_base64url(
            "ramflux.contact_request.delivery.v1",
            format!("{}:{}:{:?}", intent.peer_root, intent.request_id, intent.kind).as_bytes()
        )
    )
}
fn queue(client: &RamfluxClient) -> Result<Vec<Intent>, SdkError> {
    let db = client.account_db()?;
    let now = now_unix_timestamp();
    let signer = client.signs_contact_consent_locally()?;
    let native_non_signer = client.born_v3_account.is_some() && !signer;
    let mut retained = Vec::new();
    for intent in db.list_actor_states::<Intent>(PREFIX)? {
        if (intent.kind != Decision::Request && !signer)
            || (native_non_signer && intent.native_approval.is_none())
        {
            // A sibling cannot sign consent (PrimaryRequired); the primary sends it.
            tracing::debug!(
                peer_root = %intent.peer_root,
                "dropping queued unsigned contact consent control on a non-signing device"
            );
            db.remove_actor_state(&key(&intent))?;
            if intent.kind == Decision::Request
                && client.secondary_outbound_has_primary_consent(&intent.peer_root)?
            {
                client.settle_secondary_outbound_request(&intent.peer_root, now)?;
            }
            continue;
        }
        let closed = if intent.kind == Decision::Request {
            db.contact_request(&intent.peer_root, "outbound")?
                .is_none_or(|row| row.request_id != intent.request_id || row.state != "pending")
        } else {
            db.contact_request(&intent.peer_root, "inbound")?.is_none_or(|row| {
                row.request_id != intent.request_id
                    || row.state
                        != if intent.kind == Decision::Accept { "accepted" } else { "declined" }
            })
        };
        if intent.expires_at <= now || closed {
            db.remove_actor_state(&key(&intent))?;
        } else {
            retained.push(intent);
        }
    }
    Ok(retained)
}
/// Whether the decline of `peer`'s current inbound request still waits to be sent (queued with
/// attempts left, or deferred for capacity). The stranger scope it is sealed in stays until then.
pub(crate) fn decline_reply_queued(client: &RamfluxClient, peer: &str) -> Result<bool, SdkError> {
    let db = client.account_db()?;
    let Some(request) = db.contact_request(peer, "inbound")? else { return Ok(false) };
    if request.state != "declined" {
        return Ok(false);
    }
    if super::Metadata::read(&request)?.needs_reply == Some(Decision::Decline) {
        return Ok(true);
    }
    let now = now_unix_timestamp();
    Ok(db.list_actor_states::<Intent>(PREFIX)?.iter().any(|intent| {
        intent.kind == Decision::Decline
            && intent.peer_root == peer
            && intent.request_id == request.request_id
            && intent.attempts < 8
            && intent.expires_at > now
    }))
}
fn claim_send_attempt(intent: &mut Intent, now: i64) {
    if intent.attempts < 8 {
        intent.attempts = intent.attempts.saturating_add(1).min(8);
    }
    intent.next_at = now.saturating_add((1_i64 << intent.attempts).min(60));
}
fn enqueue(client: &RamfluxClient, intent: &Intent) -> Result<(), SdkError> {
    let db = client.account_db()?;
    clear_refused(db, &intent.peer_root)?;
    let pending = queue(client)?;
    let id = key(intent);
    if db.actor_state_exists(&id)? {
        return Ok(());
    }
    if pending.len() >= 128
        || pending.iter().filter(|row| row.peer_root == intent.peer_root).count() >= 4
    {
        return Err(SdkError::InboundPending("contact delivery capacity exhausted".into()));
    }
    db.persist_actor_state(&id, intent)?;
    Ok(())
}
fn material_hash(
    client: &RamfluxClient,
    recipient: &ramflux_crypto::RootQualifiedDeviceRef,
) -> Result<String, SdkError> {
    let record = client.trusted_device(HeadUse::NewAuthorization, recipient)?;
    Ok(ramflux_protocol::hash_base64url(
        "ramflux.contact_request.recipient_material.v1",
        &ramflux_protocol::canonical_json_bytes(&(
            &record["device_epoch"],
            &record["signing_public_key"],
            &record["x25519_identity_public"],
        ))?,
    ))
}
impl RamfluxClient {
    pub(crate) async fn ensure_contact_request_before_direct(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: &GatewayDirectMessage,
    ) -> Result<(), SdkError> {
        let reference = Self::qualified_recipient(message)?;
        let (root, raw) = ramflux_protocol::parse_qualified_device_id(&reference)?
            .ok_or_else(|| invalid("recipient root required"))?;
        let Some(request) = self.account_db()?.contact_request(&root, "outbound")? else {
            if self
                .account_db()?
                .client_record("contact_request_status", &root)?
                .is_some_and(|row| row["state"] != "accepted")
            {
                return Err(SdkError::InboundPending(
                    "contact request must be explicitly retried".into(),
                ));
            }
            return Ok(());
        };
        // An obsolete request cannot gate a separately accepted new relationship, nor can an
        // unsendable secondary-human request row block a primary-consented relationship.
        if self.secondary_outbound_has_primary_consent(&root)? {
            self.settle_secondary_outbound_request(&root, now_unix_timestamp())?;
            return Ok(());
        }
        let superseded = self.friend_link_peer_is_accepted(&root)?
            && self
                .account_db()?
                .find_friend_link(&request.link_id)?
                .is_some_and(|link| link.capability_revoked_at.is_some());
        if request.state == "accepted" || superseded {
            return Ok(());
        }
        if request.state != "pending" || request.expires_at <= now_unix_timestamp() {
            return Err(SdkError::InboundPending("contact request is closed or expired".into()));
        }
        // Resolve current key material before loading the ordinary send ratchet. Sending the
        // request below advances that pair, so no caller may retain a stale pre-request session.
        self.cache_verified_device_manifest(
            engine.config(),
            &root,
            "contact-request-before-message",
        )
        .await?;
        let recipient = self.device_identity_for_root(&root, &raw)?;
        let material = material_hash(self, &recipient)?;
        if self.account_db()?.contact_request_delivered(
            &request.request_id,
            &recipient,
            &material,
        )? {
            return Ok(());
        }
        let metadata = super::Metadata::read(&request)?;
        let selector = Intent {
            kind: Decision::Request,
            request_id: request.request_id.clone(),
            requester_root: self.owned_device_identity()?.root_commitment().into(),
            target_root: root.clone(),
            peer_root: root.clone(),
            note: metadata.note,
            issued_at: metadata.issued_at,
            nonce: metadata.nonce,
            expires_at: request.expires_at,
            attempts: 0,
            next_at: now_unix_timestamp(),
            delivered: BTreeSet::new(),
            native_approval: None,
        };
        let id = key(&selector);
        let stored = self.account_db()?.load_actor_state::<Intent>(&id)?;
        if stored.is_none() {
            enqueue(self, &selector)?;
        }
        let mut intent = stored.unwrap_or(selector);
        let now = now_unix_timestamp();
        // The background actor sets `next_at` before its attempt finishes, and a
        // conflict pins `attempts` at 8. Neither is a reason to refuse this send:
        // the message submits the pending request inside the command bound.
        claim_send_attempt(&mut intent, now);
        self.account_db()?.persist_actor_state(&id, &intent)?;
        match deliver(self, engine, &mut intent).await {
            Ok((_, true)) => {
                self.account_db()?.remove_actor_state(&id)?;
            }
            Ok(_) => {}
            Err(error) => tracing::debug!(%error,"first-message contact request deferred"),
        }
        if !self.account_db()?.contact_request_delivered(
            &request.request_id,
            &recipient,
            &material,
        )? && !self.any_verified_peer_device_received_request(&root, &request.request_id)?
        {
            return Err(SdkError::InboundPending(
                "contact request must be submitted before its first message".into(),
            ));
        }
        Ok(())
    }
    fn any_verified_peer_device_received_request(
        &self,
        peer_root: &str,
        request_id: &str,
    ) -> Result<bool, SdkError> {
        let Some(roster) = self.cached_roster(peer_root)? else {
            return Ok(false);
        };
        let now = crate::custody::network_now()?;
        for media_dev in roster.media_devices(now) {
            let Ok(identity) = self.device_identity_for_root(peer_root, &media_dev.device_id)
            else {
                continue;
            };
            let Ok(material) = material_hash(self, &identity) else {
                continue;
            };
            if self.account_db()?.contact_request_delivered(request_id, &identity, &material)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(crate) fn stage_contact_request(
        &self,
        peer: &crate::prekey::SdkDeviceManifestResponse,
        link_id: &str,
        note: Option<&str>,
    ) -> Result<(), SdkError> {
        self.account_db()?
            .write_transaction(|| self.stage_contact_request_inner(peer, link_id, note))
    }
    fn stage_contact_request_inner(
        &self,
        peer: &crate::prekey::SdkDeviceManifestResponse,
        link_id: &str,
        note: Option<&str>,
    ) -> Result<(), SdkError> {
        if note.is_some_and(|n| {
            n.chars().count() > 140 || !ramflux_protocol::text_safety::single_line_is_safe(n)
        }) {
            return Err(crate::ContactReason::InvalidRequestNote.into());
        }
        let db = self.account_db()?;
        db.expire_contact_request(&peer.principal_commitment, "outbound", now_unix_timestamp())?;
        let old = db.contact_request(&peer.principal_commitment, "outbound")?;
        if let Some(old) = &old {
            if old.state == "accepted" {
                return Ok(());
            }
            if !matches!(old.state.as_str(), "expired" | "pending" | "declined") {
                return Err(invalid("contact request is closed"));
            }
        }
        let now = now_unix_timestamp();
        if !db.charge_contact_request("outbound-account", 4096, 3600, now)? {
            return Err(crate::ContactReason::LookupRateLimited.into());
        }
        let own = self.owned_device_identity()?;
        let previous = old
            .as_ref()
            .filter(|row| row.state == "pending")
            .map(super::Metadata::read)
            .transpose()?;
        let issued_at = old
            .as_ref()
            .filter(|row| row.state == "declined")
            .map_or(now, |row| now.max(row.updated_at.saturating_add(1)));
        let metadata = if let Some(previous) = previous.filter(|m| !m.nonce.is_empty()) {
            previous
        } else {
            super::Metadata {
                nonce: ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
                issued_at,
                note: note.map(str::to_owned),
                needs_reply: None,
            }
        };
        let id = super::wire::request_id(own.root_commitment(), &metadata.nonce)?;
        if let Some(old) = &old
            && old.state == "pending"
            && old.request_id != id
        {
            db.decide_contact_request(
                &peer.principal_commitment,
                "outbound",
                &old.request_id,
                "expired",
                now,
            )?;
        }
        self.restart_contact_request_pair(peer, old.as_ref(), &id)?;
        let intent = Intent {
            kind: Decision::Request,
            request_id: id.clone(),
            requester_root: own.root_commitment().into(),
            target_root: peer.principal_commitment.clone(),
            peer_root: peer.principal_commitment.clone(),
            note: metadata.note.clone(),
            expires_at: metadata.issued_at.saturating_add(TTL),
            issued_at: metadata.issued_at,
            nonce: metadata.nonce.clone(),
            attempts: 0,
            next_at: now,
            delivered: BTreeSet::new(),
            native_approval: None,
        };
        let record = ContactRequestRecord {
            contact_identity_commitment: peer.principal_commitment.clone(),
            direction: "outbound".into(),
            request_id: id,
            principal_id: peer.principal_id.clone(),
            link_id: link_id.into(),
            state: "pending".into(),
            request_json: metadata.bytes()?,
            expires_at: intent.expires_at,
            updated_at: now,
        };
        db.persist_contact_request(&record).map_err(request_storage_error)?;
        self.record_outbound_contact_state(&peer.principal_commitment, "pending", now)?;
        db.remove_actor_state(&key(&intent))?;
        enqueue(self, &intent)?;
        // A successful local re-add restores decline consent; blocks still require local unblock.
        db.clear_contact_request_fence(&peer.principal_commitment, Some("declined"))?;
        Ok(())
    }
    fn restart_contact_request_pair(
        &self,
        peer: &crate::prekey::SdkDeviceManifestResponse,
        old: Option<&ContactRequestRecord>,
        id: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let retained_status =
            db.client_record("contact_request_status", &peer.principal_commitment)?;
        let fresh_pair = old.is_some_and(|row| row.request_id != id)
            || retained_status
                .as_ref()
                .is_some_and(|row| matches!(row["state"].as_str(), Some("expired" | "declined")));
        if fresh_pair {
            for device in &peer.devices {
                let identity =
                    self.device_identity_for_root(&peer.principal_commitment, &device.device_id)?;
                self.remove_device_pair(&identity, "contact_request_restarted")?;
            }
            crate::bus::dispatch::conversation_security::on_outbound_contact_closed(
                self,
                &peer.principal_commitment,
            )?;
        }
        Ok(())
    }
    pub(super) fn stage_contact_response(
        &self,
        request: &ContactRequestRecord,
        kind: Decision,
    ) -> Result<(), SdkError> {
        if !self.signs_contact_consent_locally()? {
            // Only the primary signs consent. A sibling learns the decision through own-device
            // sync (`replicate_contact_acceptance` / `apply_own_contact`) and the primary sends
            // the control, so a sibling queues nothing and clears any deferred reply marker.
            let mut metadata = super::Metadata::read(request)?;
            if metadata.needs_reply.take().is_some() {
                self.account_db()?.update_contact_request_metadata(
                    &request.contact_identity_commitment,
                    "inbound",
                    &request.request_id,
                    &metadata.bytes()?,
                )?;
            }
            tracing::debug!("contact response not queued: this device is not the consent signer");
            return Ok(());
        }
        let own = self.owned_device_identity()?;
        let metadata = super::Metadata::read(request)?;
        let issued_at = now_unix_timestamp();
        let mut deferred = super::Metadata::read(request)?;
        deferred.needs_reply = Some(kind);
        self.account_db()?.update_contact_request_metadata(
            &request.contact_identity_commitment,
            "inbound",
            &request.request_id,
            &deferred.bytes()?,
        )?;
        let queued = enqueue(
            self,
            &Intent {
                kind,
                request_id: request.request_id.clone(),
                requester_root: request.contact_identity_commitment.clone(),
                target_root: own.root_commitment().into(),
                peer_root: request.contact_identity_commitment.clone(),
                note: None,
                expires_at: issued_at.saturating_add(TTL),
                issued_at,
                nonce: metadata.nonce,
                attempts: 0,
                next_at: now_unix_timestamp(),
                delivered: BTreeSet::new(),
                native_approval: None,
            },
        );
        match queued {
            Ok(()) => {
                deferred.needs_reply = None;
                self.account_db()?.update_contact_request_metadata(
                    &request.contact_identity_commitment,
                    "inbound",
                    &request.request_id,
                    &deferred.bytes()?,
                )?;
                Ok(())
            }
            Err(SdkError::InboundPending(reason)) => {
                tracing::debug!(%reason,"contact reply waits for delivery capacity");
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}
/// The decline is out: the stranger scope it travelled in can go now. A failed cleanup is
/// logged and left to the next contact-closed pass.
fn close_declined_scope(client: &RamfluxClient, peer_root: &str) {
    if let Err(error) =
        crate::bus::dispatch::conversation_security::on_contact_closed(client, peer_root)
    {
        tracing::warn!(%error, "stranger MLS scope cleanup after a sent decline deferred");
    }
}
pub(crate) async fn flush(account: &mut LocalBusAccountState) -> Result<usize, SdkError> {
    account.client.maintain_contact_requests()?;
    let db = account.client.account_db()?;
    for request in db.deferred_contact_replies(now_unix_timestamp())? {
        if let Some(kind) = super::Metadata::read(&request)?.needs_reply {
            account.client.stage_contact_response(&request, kind)?;
        }
    }
    let now = now_unix_timestamp();
    db.expire_contact_requests(now)?;
    for key in db.actor_state_key_page(REFUSED_PREFIX, 64)? {
        if db.load_actor_state::<i64>(&key)?.is_some_and(|expires_at| expires_at <= now) {
            db.remove_actor_state(&key)?;
        }
    }
    let pending = queue(&account.client)?;
    let mut sent = 0;
    let mut attempted = 0;
    for mut intent in pending {
        let now = now_unix_timestamp();
        let id = key(&intent);
        if intent.kind == Decision::Request
            && account
                .client
                .account_db()?
                .contact_request(&intent.peer_root, "outbound")?
                .is_none_or(|row| row.state != "pending" || row.request_id != intent.request_id)
        {
            account.client.account_db()?.remove_actor_state(&id)?;
            continue;
        }
        if intent.kind != Decision::Request
            && account
                .client
                .account_db()?
                .contact_request(&intent.peer_root, "inbound")?
                .is_none_or(|row| {
                    row.request_id != intent.request_id
                        || row.state
                            != if intent.kind == Decision::Accept { "accepted" } else { "declined" }
                })
        {
            account.client.account_db()?.remove_actor_state(&id)?;
            continue;
        }
        if intent.expires_at <= now {
            account.client.account_db()?.remove_actor_state(&id)?;
            continue;
        }
        if intent.next_at > now {
            continue;
        }
        if attempted >= 4 {
            continue;
        }
        attempted += 1;
        intent.attempts = intent.attempts.saturating_add(1).min(8);
        intent.next_at = now.saturating_add((1_i64 << intent.attempts).min(60));
        account.client.account_db()?.persist_actor_state(&id, &intent)?;
        let mut engine = account.session_client().await?;
        let outcome = deliver(&account.client, &mut engine, &mut intent).await;
        account.apply_session_metadata(engine);
        match outcome {
            Ok((count, complete)) => {
                sent += count;
                if complete {
                    let db = account.client.account_db()?;
                    db.remove_actor_state(&id)?;
                    clear_refused(db, &intent.peer_root)?;
                    if intent.kind == Decision::Decline {
                        close_declined_scope(&account.client, &intent.peer_root);
                    }
                }
            }
            Err(error) => {
                handle_delivery_error(&account.client, &intent, &id, &error)?;
            }
        }
    }
    Ok(sent)
}

fn handle_delivery_error(
    client: &RamfluxClient,
    intent: &Intent,
    id: &str,
    error: &SdkError,
) -> Result<(), SdkError> {
    if is_unapprovable_secondary_human_intent(client, intent, error) {
        client.account_db()?.remove_actor_state(id)?;
        if client.secondary_outbound_has_primary_consent(&intent.peer_root)? {
            client.settle_secondary_outbound_request(&intent.peer_root, now_unix_timestamp())?;
        }
        tracing::debug!(
            peer_root = %intent.peer_root,
            "dropped unsigned contact intent on secondary human device without primary signing key"
        );
        return Ok(());
    }
    if is_terminal_control_refusal(error) {
        let db = client.account_db()?;
        db.persist_actor_state(&refused_key(intent.kind, &intent.peer_root), &intent.expires_at)?;
        db.remove_actor_state(id)?;
        return Ok(());
    }
    let reason_code = if crate::client::recipient_home::pinned_fingerprint_required(error) {
        crate::client::recipient_home::PINNED_FINGERPRINT_CODE
    } else {
        "contact_delivery_deferred"
    };
    if matches!(error, SdkError::NetworkingPending | SdkError::InboundPending(_)) {
        tracing::debug!(reason_code, %error, "contact control delivery awaiting MLS readiness");
    } else {
        tracing::warn!(reason_code, %error, "contact control delivery deferred; retry later");
    }
    Ok(())
}
pub(in crate::client) async fn deliver(
    client: &RamfluxClient,
    engine: &mut impl GatewaySessionAccess,
    intent: &mut Intent,
) -> Result<(usize, bool), SdkError> {
    let own = client.owned_device_identity()?;
    let own_manifest = crate::client::contact::fetch_verified_device_manifest(
        engine.config(),
        own.root_commitment(),
    )
    .await?;
    let home = crate::client::recipient_home::foreign_target(client, &intent.peer_root)?;
    let peer = client.peer_device_manifest(engine.config(), &intent.peer_root).await?;
    client.persist_fetched_identity_directory(&own_manifest)?;
    client.persist_fetched_identity_directory(&peer)?;
    if own_manifest.custody.is_none() {
        return Err(SdkError::GeneratedRefused {
            code: crate::GeneratedRefusalCode::Authority,
            reason: "native custody consent authority required".into(),
        });
    }
    let bytes =
        super::native_delivery::approve(client, engine.config(), intent, &own_manifest).await?;
    if peer.devices.len() > 64 {
        return Err(invalid("contact request device fanout exceeds budget"));
    }
    if peer.devices.is_empty() {
        // The request stays queued (never reported complete) and is retried with backoff.
        tracing::warn!(
            principal_id = %intent.peer_root,
            count = intent.attempts,
            "contact control not delivered: peer manifest lists no recipient devices; retry later"
        );
    }
    let mut sent = 0;
    let mut complete = !peer.devices.is_empty();
    let mut undelivered_active_devices = 0usize;
    let mut needs_open_cost = false;
    let net_now = crate::custody::network_now().ok();
    let verified_roster = client.cached_roster(&intent.peer_root).ok().flatten();
    for device in &peer.devices {
        let recipient = (intent.peer_root.clone(), device.device_id.clone());
        if intent.delivered.contains(&recipient) {
            if intent.kind != Decision::Request {
                continue;
            }
            let identity = client.device_identity_for_root(&intent.peer_root, &device.device_id)?;
            if client.account_db()?.contact_request_delivered(
                &intent.request_id,
                &identity,
                &material_hash(client, &identity)?,
            )? {
                continue;
            }
            intent.delivered.remove(&recipient);
        }
        let result = send_one(client, engine, intent, device, &bytes, home.as_deref()).await;
        if let Err(error) = result {
            if device_has_active_message_lease(verified_roster.as_ref(), net_now, &device.device_id)
            {
                complete = false;
                undelivered_active_devices += 1;
            }
            if requires_open_cost(&error) {
                needs_open_cost = true;
            } else if is_terminal_control_refusal(&error) {
                return Err(error);
            }
            log_recipient_delivery_deferral(&intent.peer_root, &error);
        } else {
            if intent.kind == Decision::Request {
                let identity =
                    client.device_identity_for_root(&intent.peer_root, &device.device_id)?;
                client.account_db()?.mark_contact_request_delivered(
                    &intent.request_id,
                    &identity,
                    &material_hash(client, &identity)?,
                    now_unix_timestamp(),
                )?;
            }
            intent.delivered.insert(recipient);
            client.account_db()?.persist_actor_state(&key(intent), intent)?;
            sent += 1;
        }
    }
    if sent == 0 && intent.delivered.is_empty() && !peer.devices.is_empty() {
        complete = false;
    } else if undelivered_active_devices == 0 && (!intent.delivered.is_empty() || sent > 0) {
        complete = true;
    }
    if needs_open_cost {
        enqueue_open_cost_control(client, intent, peer.principal_id, bytes.to_vec())?;
    }
    Ok((sent, complete))
}

fn device_has_active_message_lease(
    roster: Option<&crate::client::identity_authority::VerifiedLayerRoster>,
    now: Option<u64>,
    device_id: &str,
) -> bool {
    match (roster, now) {
        (Some(roster), Some(at)) => {
            roster.media_devices(at).iter().any(|d| d.device_id == device_id)
        }
        _ => true,
    }
}

fn requires_open_cost(error: &SdkError) -> bool {
    matches!(error, SdkError::GatewaySessionRejected(code) if code == "send_cost_required")
        || matches!(
            error.custody_refusal(),
            Some(ramflux_protocol::custody::CustodyRefusal::SendCostRequired)
        )
}

fn enqueue_open_cost_control(
    client: &RamfluxClient,
    intent: &Intent,
    principal_id: String,
    body: Vec<u8>,
) -> Result<(), SdkError> {
    crate::bus::username_directory::open_messages::enqueue_control(
        client,
        crate::bus::username_directory::open_messages::ControlSend {
            source_key: key(intent),
            request_id: intent.request_id.clone(),
            request: intent.kind == Decision::Request,
            peer_root: intent.peer_root.clone(),
            principal_id,
            conversation_id: conversation(&intent.requester_root, &intent.target_root)?,
            body,
            expires_at: intent.expires_at,
        },
    )
}

fn log_recipient_delivery_deferral(peer_root: &str, error: &SdkError) {
    if matches!(error, SdkError::NetworkingPending | SdkError::InboundPending(_)) {
        tracing::debug!(
            principal_id = %peer_root,
            %error,
            "contact control recipient awaiting MLS channel readiness"
        );
    } else {
        tracing::warn!(
            principal_id = %peer_root,
            %error,
            "contact control recipient deferred; retry later"
        );
    }
}

fn is_unapprovable_secondary_human_intent(
    client: &RamfluxClient,
    intent: &Intent,
    error: &SdkError,
) -> bool {
    if !matches!(
        error,
        SdkError::CustodyVaultUnavailable | SdkError::PairingCode("PrimaryRequired")
    ) || intent.native_approval.is_some()
    {
        return false;
    }
    let Some(account) = client.born_v3_account.as_ref() else {
        return false;
    };
    if account.record().body.principal_kind != ramflux_protocol::PrincipalKind::Human {
        return false;
    }
    let primary_id =
        account.record().body.master_certificate.body.primary_device_ref.device_id.as_str();
    account.local_device_id().is_ok_and(|id| id != primary_id)
}

fn is_terminal_control_refusal(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::GatewaySessionRejected(code)
            if matches!(code.as_str(), "recipient_blocked" | "reach_closed")
    ) || matches!(
        error.custody_refusal(),
        Some(
            ramflux_protocol::custody::CustodyRefusal::RecipientBlocked
                | ramflux_protocol::custody::CustodyRefusal::ReachClosed
        )
    )
}

async fn send_one(
    client: &RamfluxClient,
    engine: &mut impl GatewaySessionAccess,
    intent: &Intent,
    device: &crate::prekey::SdkDeviceManifestEntry,
    body: &[u8],
    target_node: Option<&str>,
) -> Result<(), SdkError> {
    let id =
        format!("contact_{}", ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?));
    let mut message = GatewayDirectMessage {
        conversation_id: conversation(&intent.requester_root, &intent.target_root)?,
        message_id: super::generated::message_id(body, &id)?,
        envelope_id: id,
        source_principal_id: engine.config().principal_id.clone(),
        sender_id: engine.config().device_id.clone(),
        recipient_device_id: Some(device.device_id.clone()),
        recipient_principal_commitment: Some(intent.peer_root.clone()),
        target_delivery_id: device.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: now_unix_timestamp(),
        ttl: client.content_ttl()?.min(
            u32::try_from(intent.expires_at.saturating_sub(now_unix_timestamp()).clamp(1, TTL))
                .map_err(|_| invalid("contact carrier lifetime is invalid"))?,
        ),
    };
    let sealed = client
        .seal_routed_as(engine, &message, body, crate::client::routed::Route::control())
        .await?;
    let envelope = crate::dm::gateway_generated_envelope_from_sealed(
        client,
        &engine.sealing_config()?,
        &mut message,
        sealed,
    )?;
    if let Some(target) = target_node {
        let submitted = engine.submit_classified_to(envelope, Some(target.to_owned())).await?;
        if let Err(refusal) = submitted {
            return Err(SdkError::GatewaySessionRejected(refusal.reason().to_owned()));
        }
        return Ok(());
    }
    engine.submit_envelope(envelope).await?;
    Ok(())
}

impl RamfluxClient {
    pub(crate) fn contact_control_live(&self, source: &str) -> Result<bool, SdkError> {
        let Some(intent) = self.account_db()?.load_actor_state::<Intent>(source)? else {
            return Ok(false);
        };
        let direction = if intent.kind == Decision::Request { "outbound" } else { "inbound" };
        let state = match intent.kind {
            Decision::Request => "pending",
            Decision::Accept => "accepted",
            Decision::Decline => "declined",
        };
        Ok(intent.expires_at > now_unix_timestamp()
            && self
                .account_db()?
                .contact_request(&intent.peer_root, direction)?
                .is_some_and(|row| row.request_id == intent.request_id && row.state == state))
    }

    /// True only when a secondary human device (lacking `MasterKey`) already holds proven primary
    /// consent for `peer_root` (`MasterKey`-certified own-agent or an accepted inbound request),
    /// never merely a pre-created local `contact.add` `friend_link` to an unaccepted stranger.
    pub(crate) fn secondary_outbound_has_primary_consent(
        &self,
        peer_root: &str,
    ) -> Result<bool, SdkError> {
        if self.signs_contact_consent_locally()? || !self.friend_link_peer_is_accepted(peer_root)? {
            return Ok(false);
        }
        if let Ok(net_now) = crate::custody::network_now()
            && self.verified_custodian_or_own_agent(peer_root, net_now)?
        {
            return Ok(true);
        }
        Ok(self
            .account_db()?
            .contact_request(peer_root, "inbound")?
            .is_some_and(|row| row.state == "accepted"))
    }

    /// True when this secondary human device holds a pre-created local `friend_link` paired with
    /// an unaccepted `"outbound"` `"pending"` contact request lacking `MasterKey` primary consent.
    pub(crate) fn has_unconsented_secondary_outbound(
        &self,
        peer_root: &str,
    ) -> Result<bool, SdkError> {
        if self.born_v3_account.is_none() || self.signs_contact_consent_locally()? {
            return Ok(false);
        }
        if self.secondary_outbound_has_primary_consent(peer_root)? {
            return Ok(false);
        }
        Ok(self
            .account_db()?
            .contact_request(peer_root, "outbound")?
            .is_some_and(|row| row.state == "pending"))
    }

    /// Accepted `friend_link` excluding unconsented secondary-device local `outbound pending` rows.
    pub(crate) fn peer_has_effective_consent(&self, peer_root: &str) -> Result<bool, SdkError> {
        Ok(self.friend_link_peer_is_accepted(peer_root)?
            && !self.has_unconsented_secondary_outbound(peer_root)?)
    }

    pub(crate) fn settle_secondary_outbound_request(
        &self,
        peer_root: &str,
        now: i64,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        if let Some(row) = db.contact_request(peer_root, "outbound")?
            && row.state == "pending"
        {
            db.decide_contact_request(peer_root, "outbound", &row.request_id, "accepted", now)?;
            self.record_outbound_contact_state(peer_root, "accepted", now)?;
        }
        for intent in db.list_actor_states::<Intent>(PREFIX)? {
            if intent.peer_root == peer_root && intent.kind == Decision::Request {
                db.remove_actor_state(&key(&intent))?;
            }
        }
        clear_refused(db, peer_root)?;
        Ok(())
    }

    pub(crate) fn has_queued_outbound_request_intent(
        &self,
        peer_root: &str,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        Ok(db.list_actor_states::<Intent>(PREFIX)?.into_iter().any(|intent| {
            intent.peer_root == peer_root
                && intent.kind == Decision::Request
                && intent.expires_at > now
        }))
    }

    pub(crate) fn revive_refused_custodian_request(&self, peer_root: &str) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        let Some(mut row) = db.contact_request(peer_root, "outbound")? else {
            return Ok(());
        };
        if row.state == "accepted" || !self.friend_link_peer_is_accepted(peer_root)? {
            return Ok(());
        }
        if matches!(row.state.as_str(), "expired") || row.expires_at <= now {
            row.state = "pending".into();
            row.expires_at = now.saturating_add(TTL);
            row.updated_at = now;
            db.persist_contact_request(&row).map_err(request_storage_error)?;
            self.record_outbound_contact_state(peer_root, "pending", now)?;
        }
        if row.state != "pending" || self.has_queued_outbound_request_intent(peer_root)? {
            return Ok(());
        }
        let refused = db.actor_state_exists(&refused_key(Decision::Request, peer_root))?;
        if !refused {
            return Ok(());
        }
        let metadata = super::Metadata::read(&row)?;
        let own = self.owned_device_identity()?;
        let intent = Intent {
            kind: Decision::Request,
            request_id: row.request_id,
            requester_root: own.root_commitment().into(),
            target_root: peer_root.into(),
            peer_root: peer_root.into(),
            note: metadata.note,
            expires_at: row.expires_at,
            issued_at: metadata.issued_at.max(1),
            nonce: metadata.nonce,
            attempts: 0,
            next_at: now,
            delivered: BTreeSet::new(),
            native_approval: None,
        };
        let source_key = key(&intent);
        crate::bus::username_directory::open_messages::clear_refused_control(self, &source_key)?;
        enqueue(self, &intent)?;
        Ok(())
    }
    pub(crate) fn contact_control_material(
        &self,
        root: &str,
        device: &str,
    ) -> Result<String, SdkError> {
        material_hash(self, &self.device_identity_for_root(root, device)?)
    }
    pub(crate) fn contact_control_submitted(
        &self,
        source: &str,
        root: &str,
        device: &str,
        material: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let Some(mut intent) = db.load_actor_state::<Intent>(source)? else {
            return Ok(());
        };
        if intent.peer_root != root {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        db.write_transaction(|| {
            if intent.kind == Decision::Request {
                db.mark_contact_request_delivered(
                    &intent.request_id,
                    &self.device_identity_for_root(root, device)?,
                    material,
                    now_unix_timestamp(),
                )?;
            }
            intent.delivered.insert((root.into(), device.into()));
            db.persist_actor_state(source, &intent)?;
            Ok(())
        })
    }
}

pub(crate) fn status(client: &RamfluxClient, root: &str) -> Result<&'static str, SdkError> {
    let db = client.account_db()?;
    for intent in db.list_actor_states::<Intent>(PREFIX)? {
        if intent.peer_root == root {
            return Ok(if intent.attempts >= 8 { "failed" } else { "queued" });
        }
    }
    let now = now_unix_timestamp();
    for kind in [Decision::Request, Decision::Accept, Decision::Decline] {
        let key = refused_key(kind, root);
        if let Some(expires_at) = db.load_actor_state::<i64>(&key)? {
            if expires_at > now {
                return Ok("failed");
            }
            db.remove_actor_state(&key)?;
        }
    }
    Ok("submitted")
}

fn request_storage_error(error: StorageError) -> SdkError {
    match error {
        StorageError::AuthorizationRejected => {
            SdkError::InboundPending("pending contact capacity exhausted".into())
        }
        other => other.into(),
    }
}

pub(super) mod background;

#[cfg(test)]
mod secondary_human_tests {
    use super::*;

    #[tokio::test]
    async fn primary_vs_secondary_human_device_distinguishes_own_agent_accept_and_unsigned_intent_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        crate::client::native_test_support::watchdog::within(async {
            let mut primary =
                Box::pin(crate::client::native_test_support::Fixture::new("owner-primary")).await?;
            let secondary = Box::pin(primary.enroll_sibling("owner-secondary", "secondary")).await?;
            let stranger =
                Box::pin(crate::client::native_test_support::Fixture::new("stranger-peer")).await?;
            assert!(
                primary.client.local_device_is_owner_primary(),
                "creator device holds MasterKey and must be recognized as owner primary"
            );
            assert!(
                !secondary.client.local_device_is_owner_primary(),
                "paired secondary device lacks MasterKey and must not claim primary status"
            );

            let stranger_root = stranger.manifest.principal_commitment.clone();
            let owner_root = secondary.client.own_account_anchor()?;
            let unsigned_intent = Intent {
                kind: Decision::Request,
                request_id: "req-1".into(),
                requester_root: owner_root.clone(),
                target_root: stranger_root.clone(),
                peer_root: stranger_root.clone(),
                note: None,
                expires_at: 9_999_999_999,
                issued_at: 1,
                nonce: "n1".into(),
                attempts: 1,
                next_at: 1,
                delivered: BTreeSet::new(),
                native_approval: None,
            };
            let vault_err = SdkError::CustodyVaultUnavailable;

            // Positive control: secondary human device drops unapprovable unsigned CustodyVaultUnavailable intent.
            assert!(
                is_unapprovable_secondary_human_intent(
                    &secondary.client,
                    &unsigned_intent,
                    &vault_err
                ),
                "secondary human device must drop unapprovable unsigned contact intent"
            );

            // Negative control 1: primary human device must NOT drop its own contact request intent.
            assert!(
                !is_unapprovable_secondary_human_intent(
                    &primary.client,
                    &unsigned_intent,
                    &vault_err
                ),
                "primary device must never drop its own contact request intent"
            );

            // Negative control 2: transient network error on secondary device must NOT drop the intent.
            assert!(
                !is_unapprovable_secondary_human_intent(
                    &secondary.client,
                    &unsigned_intent,
                    &SdkError::NetworkingPending
                ),
                "transient networking error must defer rather than drop"
            );

            // Negative control 3 (BLOCKING-1): pre-created local friend_link + pending outbound request
            // to an unaccepted foreign stranger on a secondary device must NOT bypass MasterKey consent.
            secondary.client.persist_observed_identity_directory_now(&stranger.manifest)?;
            secondary.client.establish_friend_link(
                "link:unaccepted-stranger",
                &owner_root,
                &stranger_root,
            )?;
            secondary.client.account_db()?.persist_contact_request(&ContactRequestRecord {
                contact_identity_commitment: stranger_root.clone(),
                direction: "outbound".into(),
                request_id: "req-1".into(),
                principal_id: stranger.manifest.principal_id.clone(),
                link_id: "link:unaccepted-stranger".into(),
                state: "pending".into(),
                request_json: br#"{"nonce":"n1","issued_at":1}"#.to_vec(),
                expires_at: 9_999_999_999,
                updated_at: 1,
            })?;
            let id = key(&unsigned_intent);
            secondary.client.account_db()?.persist_actor_state(&id, &unsigned_intent)?;
            assert!(
                !secondary.client.secondary_outbound_has_primary_consent(&stranger_root)?,
                "unaccepted foreign stranger must never claim primary consent on a secondary device"
            );
            handle_delivery_error(&secondary.client, &unsigned_intent, &id, &vault_err)?;
            assert_eq!(
                secondary
                    .client
                    .account_db()?
                    .contact_request(&stranger_root, "outbound")?
                    .map(|row| row.state),
                Some("pending".into()),
                "dropping unapprovable secondary intent must keep unaccepted stranger request pending"
            );

            drop(stranger);
            drop(secondary);
            drop(primary);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await?
    }

    #[tokio::test]
    async fn secondary_device_drops_primary_required_intents_and_refuses_stranger_add()
    -> Result<(), Box<dyn std::error::Error>> {
        crate::client::native_test_support::watchdog::within(async {
            let mut alice =
                Box::pin(crate::client::native_test_support::Fixture::new("alice-primary")).await?;
            let alice_secondary =
                Box::pin(alice.enroll_sibling("alice-secondary", "secondary")).await?;
            let bob =
                Box::pin(crate::client::native_test_support::Fixture::new("bob-primary")).await?;
            let alice_root = alice.client.own_account_anchor()?;
            let bob_root = bob.manifest.principal_commitment.clone();

            let unsigned_intent = Intent {
                kind: Decision::Request,
                request_id: "req-primary-req".into(),
                requester_root: alice_root.clone(),
                target_root: bob_root.clone(),
                peer_root: bob_root,
                note: None,
                expires_at: 9_999_999_999,
                issued_at: 1,
                nonce: "nonce-13a".into(),
                attempts: 1,
                next_at: 1,
                delivered: BTreeSet::new(),
                native_approval: None,
            };
            let primary_req_err = SdkError::PairingCode("PrimaryRequired");
            assert!(is_unapprovable_secondary_human_intent(
                &alice_secondary.client,
                &unsigned_intent,
                &primary_req_err
            ));
            assert!(!is_unapprovable_secondary_human_intent(
                &alice.client,
                &unsigned_intent,
                &primary_req_err
            ));
            let intent_key = key(&unsigned_intent);
            alice_secondary
                .client
                .account_db()?
                .persist_actor_state(&intent_key, &unsigned_intent)?;
            let retained = queue(&alice_secondary.client)?;
            assert!(
                retained.is_empty()
                    && !alice_secondary.client.account_db()?.actor_state_exists(&intent_key)?
            );

            let sec_root = alice_secondary.root.0.clone();
            let mut sec_state = LocalBusDaemonState {
                config: LocalBusConfig::new(sec_root.join("bus.sock"), &sec_root),
                account_index: None,
                nodes: crate::node::NodeStore::default(),
                accounts: BTreeMap::from([(
                    "alice-secondary".into(),
                    LocalBusAccountState::disconnected(
                        alice_secondary.client,
                        alice_secondary.config,
                        alice_root,
                    ),
                )]),
                active_account_id: Some("alice-secondary".into()),
                attended_accounts: BTreeSet::new(),
                subscribers: BTreeMap::new(),
            };
            let add_req = LocalBusFrame::request(
                "sec-add",
                Some("alice-secondary".into()),
                "contact",
                "contact.add",
                serde_json::json!({ "principal_id": bob.manifest.principal_id }),
            );
            let Err(add_err) = crate::bus::dispatch::contact::dispatch_contact_bus_request(
                &add_req,
                &mut sec_state,
            )
            .await
            else {
                return Err(
                    "secondary human device must refuse unsigned stranger contact.add".into()
                );
            };
            assert!(matches!(add_err, SdkError::PairingCode("PrimaryRequired")));
            drop(sec_state);
            drop(bob);
            drop(alice);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await?
    }

    #[tokio::test]
    async fn multi_device_peer_offline_secondary_unblocks_dm_after_primary_delivery()
    -> Result<(), Box<dyn std::error::Error>> {
        crate::client::native_test_support::watchdog::within(async {
            let alice =
                Box::pin(crate::client::native_test_support::Fixture::new("alice-dm-13b")).await?;
            let mut bob =
                Box::pin(crate::client::native_test_support::Fixture::new("bob-dm-13b")).await?;
            let bob_offline_secondary =
                Box::pin(bob.enroll_sibling("bob-secondary-13b", "offline-tablet")).await?;
            let bob_root = bob.manifest.principal_commitment.clone();

            alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
            assert_eq!(bob.manifest.devices.len(), 2);
            let now = now_unix_timestamp();
            alice.client.account_db()?.persist_contact_request(&ContactRequestRecord {
                contact_identity_commitment: bob_root.clone(),
                direction: "outbound".into(),
                request_id: "req-13b".into(),
                principal_id: bob.manifest.principal_id.clone(),
                link_id: "link-13b".into(),
                state: "pending".into(),
                request_json: "{}".into(),
                expires_at: now + 3600,
                updated_at: now,
            })?;
            assert!(
                !alice.client.any_verified_peer_device_received_request(&bob_root, "req-13b")?,
                "zero delivered peer devices must fail closed"
            );
            let bob_primary_id = alice.client.device_identity_for_root(&bob_root, "primary")?;
            let bob_primary_mat = material_hash(&alice.client, &bob_primary_id)?;
            alice.client.account_db()?.mark_contact_request_delivered(
                "req-13b",
                &bob_primary_id,
                &bob_primary_mat,
                now,
            )?;
            assert!(alice.client.any_verified_peer_device_received_request(&bob_root, "req-13b")?);
            assert!(
                !alice
                    .client
                    .any_verified_peer_device_received_request(&bob_root, "req-different")?
            );
            drop(bob_offline_secondary);
            drop(bob);
            drop(alice);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await?
    }
}
