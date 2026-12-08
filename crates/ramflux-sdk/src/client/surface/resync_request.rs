// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Peer resync requests use authenticated controls; the original author device answers once per window.
use super::{Carrier, invalid, key};
use crate::client::identity_authority::HeadUse;
use crate::{GatewayInboxEntry, RamfluxClient, SdkError};
use prost::Message as _;
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
const KIND: &str = "surface.resync.request.v1";
const WINDOW: i64 = 60;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResyncRequest {
    #[serde(rename = "type")]
    kind: String,
    pub conversation_id: String,
    pub surface_ref: String,
    pub author: String,
    surface_id: String,
    group: Option<String>,
    epoch: Option<u64>,
}
impl ResyncRequest {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        g::Surface {
            payload: Some(g::surface::Payload::ResyncRequest(g::SurfaceResyncRequest {
                kind: self.kind.clone(),
                conversation_id: self.conversation_id.clone(),
                surface_ref: self.surface_ref.clone(),
                author: self.author.clone(),
                surface_id: self.surface_id.clone(),
                group: self.group.clone(),
                epoch: self.epoch,
            })),
        }
        .encode_to_vec()
    }
    fn from_generated(value: g::SurfaceResyncRequest) -> Result<Self, SdkError> {
        if value.kind != KIND {
            return Err(invalid("surface resync kind mismatch"));
        }
        Ok(Self {
            kind: value.kind,
            conversation_id: value.conversation_id,
            surface_ref: value.surface_ref,
            author: value.author,
            surface_id: value.surface_id,
            group: value.group,
            epoch: value.epoch,
        })
    }
}
#[derive(Serialize, Deserialize)]
pub(crate) struct ResyncReply {
    pub carrier: Carrier,
    #[serde(flatten)]
    pub destination: ResyncDestination,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct ResyncDestination {
    pub principal: String,
    pub root: String,
    pub device: String,
    pub target: String,
    pub group: Option<String>,
    pub epoch: Option<u64>,
    pub expires_at: i64,
}
#[derive(Serialize, Deserialize)]
struct AnswerWindow {
    answered: BTreeSet<String>,
    expires_at: i64,
}
#[derive(Serialize, Deserialize)]
struct RequesterWindow {
    surfaces: BTreeSet<String>,
    expires_at: i64,
}
const MAX_GUARDS: u32 = 2048;
const MAX_REPLIES: u32 = 256;
const MAX_SURFACE_REQUESTERS: usize = 64;
const MAX_REQUESTER_SURFACES: usize = 32;
impl RamfluxClient {
    pub(crate) fn prepare_surface_resync_request(
        &self,
        reference: &str,
    ) -> Result<Option<ResyncRequest>, SdkError> {
        let db = self.account_db()?;
        let view = db
            .client_record("surface", reference)?
            .ok_or_else(|| crate::SurfaceRefusalCode::NotFound.error("surface is unknown"))?;
        if view["out_of_sync"] != true {
            return Err(crate::SurfaceRefusalCode::NotOutOfSync.error("surface is not out of sync"));
        }
        let local = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let author = required(&view, "author_principal_id")?;
        if author == local.principal_id && view["author_device_id"] == local.device_id {
            return Err(crate::SurfaceRefusalCode::NotOutOfSync
                .error("the author already owns the resync state"));
        }
        let conversation = required(&view, "conversation_id")?;
        let thread = db
            .client_record("conversation", conversation)?
            .ok_or_else(|| invalid("surface conversation absent"))?;
        let group = thread["group_id"].as_str();
        let request = ResyncRequest {
            kind: KIND.into(),
            conversation_id: conversation.into(),
            surface_ref: reference.into(),
            author: author.into(),
            surface_id: required(&view, "surface_id")?.into(),
            group: group.map(str::to_owned),
            epoch: group.map(|id| self.group_state(id).map(|s| s.group_epoch)).transpose()?,
        };
        if !self.claim_resync_window(&key("resync_requested", reference))? {
            return Ok(None);
        }
        Ok(Some(request))
    }
    fn claim_resync_window(&self, id: &str) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        db.write_transaction(|| {
            let now = crate::prelude::now_unix_timestamp();
            self.prune_surface_resync_state()?;
            if db
                .load_actor_state::<Value>(id)?
                .and_then(|v| v["expires_at"].as_i64())
                .is_some_and(|at| at > now)
            {
                return Ok(false);
            }
            if db.actor_state_usage("surface/resync_requested/")?.0 >= u64::from(MAX_GUARDS) {
                return Ok(false);
            }
            db.persist_actor_state(
                id,
                &serde_json::json!({"expires_at":now.saturating_add(WINDOW)}),
            )?;
            Ok::<_, SdkError>(true)
        })
    }
    pub(crate) fn prune_surface_resync_state(&self) -> Result<(), SdkError> {
        let now = crate::prelude::now_unix_timestamp();
        for prefix in [
            "surface/resync_requested/",
            "surface/resync_answered/",
            "surface/resync_requester_budget/",
        ] {
            self.account_db()?.retain_expiring_actor_states(prefix, now, MAX_GUARDS)?;
        }
        self.account_db()?.retain_expiring_actor_states(
            "surface/resync-response/",
            now,
            MAX_REPLIES,
        )?;
        Ok(())
    }
    pub(crate) fn receive_surface_resync_request(
        &self,
        entry: &GatewayInboxEntry,
        conversation: &str,
        body: &[u8],
    ) -> Result<bool, SdkError> {
        if body.len() > 4096 {
            return Err(invalid("surface resync request too large"));
        }
        g::validation::scan_message("Surface", body, g::registry::COMPILED_LAYER)
            .map_err(|_| invalid("invalid Surface"))?;
        let surface = g::Surface::decode(body).map_err(|_| invalid("invalid Surface"))?;
        let Some(g::surface::Payload::ResyncRequest(value)) = surface.payload else {
            return Ok(false);
        };
        let request = ResyncRequest::from_generated(value)?;
        if request.conversation_id != conversation
            || request.surface_ref
                != super::scope::surface_reference(
                    conversation,
                    &request.author,
                    &request.surface_id,
                )?
        {
            return Err(invalid("surface resync request binding mismatch"));
        }
        let local = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        if request.author != local.principal_id {
            return Err(invalid("surface resync request is not for the author"));
        }
        let thread = self
            .account_db()?
            .client_record("conversation", conversation)?
            .ok_or_else(|| invalid("resync conversation absent"))?;
        if thread["group_id"].as_str() != request.group.as_deref() {
            return Err(invalid("resync group context mismatch"));
        }
        let source = self.trusted_device(
            HeadUse::NewAuthorization,
            &self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?,
        )?;
        if entry.envelope.source_principal_id == local.principal_id {
            self.authorize_owned_surface_source(&source)?;
        } else {
            self.authorize_surface_peer_context(
                conversation,
                request.group.as_deref(),
                &entry.envelope.source_principal_id,
                &entry.envelope.source_device_id,
                request.epoch,
            )?;
        }
        let Some((record, _)) = self.surface_state_ref(&request.surface_ref)? else {
            return Ok(true);
        };
        // A deterministic coordinator prevents multiple devices of the author amplifying one request.
        if record.author_device_id != local.device_id {
            return Ok(true);
        }
        if source["principal_id"] != entry.envelope.source_principal_id {
            return Err(invalid("resync requester owner mismatch"));
        }
        let root = required(&source, "principal_commitment")?;
        let target = required(&source, "target_delivery_id")?;
        let now = crate::prelude::now_unix_timestamp();
        let epoch = request
            .group
            .as_deref()
            .map(|g| self.group_state(g).map(|s| s.group_epoch))
            .transpose()?;
        let destination = ResyncDestination {
            principal: entry.envelope.source_principal_id.clone(),
            root: root.into(),
            device: entry.envelope.source_device_id.clone(),
            target: target.into(),
            group: request.group.clone(),
            epoch,
            expires_at: now.saturating_add(WINDOW),
        };
        self.queue_surface_resync_reply(entry, &request.surface_ref, destination)?;
        Ok(true)
    }
    fn queue_surface_resync_reply(
        &self,
        entry: &GatewayInboxEntry,
        reference: &str,
        destination: ResyncDestination,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        db.write_transaction(|| {
            self.prune_surface_resync_state()?;
            let now = crate::prelude::now_unix_timestamp();
            if db.actor_state_usage("surface/resync-response/")?.0 >= u64::from(MAX_REPLIES) {
                return Ok(());
            }
            // One shared window and total reply budget per surface, across all requesters.
            let rate = key("resync_answered", reference);
            let old = db.load_actor_state::<AnswerWindow>(&rate)?;
            if old.is_none()
                && db.actor_state_usage("surface/resync_answered/")?.0 >= u64::from(MAX_GUARDS)
            {
                return Ok(());
            }
            let mut window = old.unwrap_or(AnswerWindow {
                answered: BTreeSet::new(),
                expires_at: now.saturating_add(WINDOW),
            });
            let requester =
                super::scoped_key("resync_requester", &[&destination.root, &destination.device])?;
            if window.answered.contains(&requester)
                || window.answered.len() >= MAX_SURFACE_REQUESTERS
            {
                return Ok(());
            }
            let budget = super::scoped_key(
                "resync_requester_budget",
                &[&destination.root, &destination.principal],
            )?;
            let old = db.load_actor_state::<RequesterWindow>(&budget)?;
            if old.is_none()
                && db.actor_state_usage("surface/resync_requester_budget/")?.0
                    >= u64::from(MAX_GUARDS)
            {
                return Ok(());
            }
            let mut peer = old.unwrap_or(RequesterWindow {
                surfaces: BTreeSet::new(),
                expires_at: now.saturating_add(WINDOW),
            });
            if !peer.surfaces.contains(reference) && peer.surfaces.len() >= MAX_REQUESTER_SURFACES {
                return Ok(());
            }
            let reply = ResyncReply {
                carrier: self
                    .prepare_surface_resync(reference, &crate::new_surface_message_id()?)?,
                destination,
            };
            peer.surfaces.insert(reference.into());
            window.answered.insert(requester);
            db.persist_actor_state(&rate, &window)?;
            db.persist_actor_state(&budget, &peer)?;
            db.persist_actor_state(
                &format!(
                    "surface/resync-response/{}",
                    self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?
                ),
                &reply,
            )?;
            Ok::<_, SdkError>(())
        })
    }
    pub(crate) fn validate_surface_resync_reply(
        &self,
        reply: &ResyncReply,
    ) -> Result<(), SdkError> {
        let local = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let rpc = reply.carrier.payload_kind.rpc_kind().is_some();
        if (!rpc && reply.carrier.author_principal_id != local.principal_id)
            || reply.carrier.sender_principal_id != local.principal_id
            || reply.carrier.sender_device_id != local.device_id
        {
            return Err(invalid("resync reply requires the original author device"));
        }
        if rpc && !self.rpc_resync_reply_author_bound(&reply.carrier)? {
            return Err(invalid("RPC resync reply is not bound to this conversation"));
        }
        let target = &reply.destination;
        let device = self.trusted_device(
            HeadUse::NewAuthorization,
            &self.device_identity_for_root(&target.root, &target.device)?,
        )?;
        if device["principal_id"] != target.principal
            || device["principal_commitment"] != target.root
        {
            return Err(invalid("resync reply recipient binding changed"));
        }
        if target.principal == local.principal_id {
            self.authorize_owned_surface_source(&device)?;
        } else {
            self.authorize_surface_peer_context(
                &reply.carrier.conversation_id,
                target.group.as_deref(),
                &target.principal,
                &target.device,
                target.epoch,
            )?;
        }
        Ok(())
    }
    /// This device may answer an RPC when it is the author, owns the author, or shares
    /// the card's conversation with that author. Snapshot replies stay author-device only.
    fn rpc_resync_reply_author_bound(&self, carrier: &Carrier) -> Result<bool, SdkError> {
        let local = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        if carrier.author_principal_id == local.principal_id
            || self.surface_author_is_own_agent(&carrier.author_principal_id)?
        {
            return Ok(true);
        }
        let Some(thread) =
            self.account_db()?.client_record("conversation", &carrier.conversation_id)?
        else {
            return Ok(false);
        };
        if let Some(group) =
            thread.get("group_id").and_then(Value::as_str).filter(|id| !id.is_empty())
        {
            return self.surface_group_device_allowed(group, &self.owned_device_identity()?);
        }
        let author = carrier.author_principal_id.as_str();
        let local_id = local.principal_id.as_str();
        Ok(thread.get("participants").and_then(Value::as_array).is_some_and(|ids| {
            ids.iter().any(|peer| peer.as_str() == Some(local_id))
                && ids.iter().any(|peer| peer.as_str() == Some(author))
        }))
    }

    /// Content builder shared with the live surface courier `prepare` path.
    pub(crate) fn surface_resync_direct_message(
        &self,
        config: &crate::GatewaySessionConfig,
        reply: &ResyncReply,
    ) -> Result<crate::GatewayDirectMessage, SdkError> {
        Ok(crate::GatewayDirectMessage {
            conversation_id: reply.carrier.conversation_id.clone(),
            message_id: reply.carrier.message_id.clone(),
            envelope_id: surface_reply_envelope_id()?,
            source_principal_id: config.principal_id.clone(),
            sender_id: config.device_id.clone(),
            recipient_device_id: Some(reply.destination.device.clone()),
            recipient_principal_commitment: Some(reply.destination.root.clone()),
            target_delivery_id: reply.destination.target.clone(),
            encrypted_body: Vec::new(),
            created_at: crate::prelude::now_unix_timestamp(),
            ttl: self.content_ttl()?,
        })
    }

    /// Pair-material request for a surface resync reply; fetch happens before W1.
    pub(crate) fn surface_resync_send_material_request(
        &self,
        config: &crate::GatewaySessionConfig,
        reply: &ResyncReply,
    ) -> Result<crate::client::routed::SendMaterialRequest, SdkError> {
        self.routed_send_material_request(
            config,
            &self.surface_resync_direct_message(config, reply)?,
        )
    }

    /// Prepare + seal the live courier envelope. `admit_in` and the surface courier share this.
    pub(crate) fn seal_surface_resync_reply(
        &self,
        config: &crate::SealingConfig,
        reply: &ResyncReply,
        material: crate::client::routed::SendMaterial,
    ) -> Result<ramflux_protocol::Envelope, SdkError> {
        let control = self.surface_control_packet(
            &reply.carrier,
            super::ControlKind::Peer,
            reply.destination.epoch,
        )?;
        let mut message = self.surface_resync_direct_message(config.config(), reply)?;
        let surface =
            g::Surface { payload: Some(g::surface::Payload::Delivery(control.to_generated()?)) };
        let body = self.prepare_authored_content(
            &mut message,
            reply.destination.group.as_deref(),
            &g::Content { value: Some(g::content::Value::Surface(surface)) },
        )?;
        let route = crate::client::routed::Route::from_inner(&body.wire)?;
        let packet = self.seal_routed_prepared(config, &message, &body.wire, route, material)?;
        crate::dm::gateway_generated_envelope_from_sealed(config, &mut message, packet)
    }

    pub(crate) fn take_surface_resync_answer(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<ResyncReply>, SdkError> {
        self.prune_surface_resync_state()?;
        let id = format!(
            "surface/resync-response/{}",
            self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?
        );
        let db = self.account_db()?;
        let Some(reply) = db.load_actor_state::<ResyncReply>(&id)? else { return Ok(None) };
        // Consume before submission; a lost ACK cannot bypass the shared window.
        db.remove_actor_state(&id)?;
        Ok(Some(reply))
    }
}
fn required<'a>(value: &'a Value, field: &str) -> Result<&'a str, SdkError> {
    value[field].as_str().ok_or_else(|| invalid("surface resync metadata absent"))
}

fn surface_reply_envelope_id() -> Result<String, SdkError> {
    #[cfg(test)]
    if let Some(id) = FIXED_ENVELOPE_ID.with(|cell| cell.borrow().clone()) {
        return Ok(id);
    }
    crate::new_surface_message_id()
}

#[cfg(test)]
thread_local! {
    static FIXED_ENVELOPE_ID: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Pins the surface reply envelope id until the guard drops (byte-equality tests).
#[cfg(test)]
pub(crate) fn with_fixed_surface_envelope_id<T>(id: &str, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FIXED_ENVELOPE_ID.with(|cell| cell.replace(None));
        }
    }
    FIXED_ENVELOPE_ID.with(|cell| cell.replace(Some(id.to_owned())));
    let _reset = Reset;
    f()
}
