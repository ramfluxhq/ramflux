// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Consent before conversation projection; request-only device authority cannot admit other controls.
use crate::prelude::*;
use ramflux_storage::ContactRequestRecord;
use serde_json::{Value, json};
pub(in crate::client) mod delivery;
mod generated;
mod ingress;
mod messages;
mod metadata;
mod native;
mod native_delivery;
mod native_history;
mod native_prepare;
mod own_agent;
pub(crate) use native_prepare::NativeContactHistory;
#[cfg(test)]
pub(crate) mod native_tests;
mod retention;
use metadata::Metadata;
pub(crate) use retention::authority_digest;
mod wire;
#[cfg(test)]
pub(crate) use delivery::background::refusal_cells;
pub(crate) use delivery::background::{
    ContactWork, apply as apply_background, run as run_background,
};
pub(crate) use delivery::decline_reply_queued;
pub(crate) use delivery::flush;
pub(crate) use delivery::status as delivery_status;
pub(crate) use wire::{Control, Decision, conversation};
use wire::{TTL, invalid};

enum ContactApplyError {
    Unchanged,
    Failure(SdkError),
}
impl From<StorageError> for ContactApplyError {
    fn from(error: StorageError) -> Self {
        Self::Failure(error.into())
    }
}

impl RamfluxClient {
    pub(crate) fn contact_request_policy(&self) -> Result<String, SdkError> {
        Ok(self
            .account_db()?
            .client_record("settings", "contact_requests")?
            .and_then(|value| value["contact_requests"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "manual".into()))
    }
    /// An agent accepts a request from the human its own record names as custodian. The human's
    /// acceptance of its own agent is [`Self::accept_pending_own_agent`]: the local record is not
    /// enough.
    fn requester_is_named_custodian(&self, requester_root: &str) -> bool {
        self.born_v3_account.as_ref().is_some_and(|account| {
            account
                .record()
                .body
                .profile
                .custodian
                .as_ref()
                .is_some_and(|custodian| custodian.account_anchor == requester_root)
        })
    }
    pub(crate) fn set_contact_request_policy(&self, policy: &str) -> Result<(), SdkError> {
        if !matches!(policy, "manual" | "auto_accept") {
            return Err(invalid("contact_requests must be manual or auto_accept"));
        }
        self.account_db()?.persist_client_record(
            "settings",
            "contact_requests",
            &json!({"contact_requests":policy}),
        )?;
        Ok(())
    }
    pub(crate) fn contact_request_retryable(&self, selector: &str) -> Result<bool, SdkError> {
        self.maintain_contact_requests()?;
        let root = self
            .account_db()?
            .client_record("identity", selector)?
            .and_then(|row| row["contact_identity_commitment"].as_str().map(str::to_owned))
            .unwrap_or_else(|| selector.into());
        let db = self.account_db()?;
        let state = if let Some(row) = db.contact_request(&root, "outbound")? {
            row.state
        } else if let Some(status) = db.client_record("contact_request_status", &root)? {
            status["state"].as_str().unwrap_or_default().to_owned()
        } else {
            return Ok(false);
        };
        Ok(matches!(state.as_str(), "pending" | "expired" | "declined"))
    }
    pub(crate) fn accepted_contact_source(
        &self,
        root: &str,
        principal: &str,
    ) -> Result<bool, SdkError> {
        let own = self.owned_device_identity()?;
        if own.root_commitment() == root {
            return Ok(true);
        }
        let db = self.account_db()?;
        // Migrate existing consent only through its saved root pin, never a packet's name.
        if !self.friend_link_peer_is_accepted(root)?
            && !self.contact_request_owns_identity_cache(root)?
            && db
                .client_record("identity", principal)?
                .is_some_and(|row| row["contact_identity_commitment"] == root)
            && self.friend_link_peer_is_accepted(principal)?
        {
            let branch = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
            db.replace_contact_link_root(
                &branch.principal_id,
                own.root_commitment(),
                principal,
                root,
            )?;
        }
        self.friend_link_peer_is_accepted(root)
    }
    pub(crate) fn pending_contact_root(&self, root: &str) -> Result<bool, SdkError> {
        Ok(self
            .account_db()?
            .contact_request(root, "inbound")?
            .is_some_and(|row| row.state == "pending" && row.expires_at > now_unix_timestamp()))
    }
    pub(crate) fn contact_request_admission(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        let reference = self.inbound_device_reference(entry)?;
        let Some((root, _)) = ramflux_protocol::parse_qualified_device_id(&reference)? else {
            return Ok(());
        };
        let db = self.account_db()?;
        // An accepted contact link is never fenced; block and decline fences gate strangers only.
        if self.peer_has_effective_consent(&root)? {
            return Ok(());
        }
        // Own-device controls must be able to deliver the snapshot that clears this gate.
        if root == self.own_account_anchor()? {
            return Ok(());
        }
        if db.block_sync_pending(now_unix_timestamp())? {
            return Err(SdkError::InboundPending("block_sync".into()));
        }
        if db.contact_request_fence(&root, now_unix_timestamp())?.is_some() {
            return Err(invalid("contact request is declined or blocked"));
        }
        // A local outbound request to this root restores consent for its response.
        let consented = db
            .contact_request(&root, "outbound")?
            .is_some_and(|row| matches!(row.state.as_str(), "pending" | "accepted"));
        if let Some(request) = db.contact_request(&root, "inbound")?
            && !(consented && request.state != "blocked")
            && (request.state != "pending" || request.expires_at <= now_unix_timestamp())
        {
            return Err(invalid("contact request is declined, blocked or expired"));
        }
        Ok(())
    }

    pub(crate) fn apply_contact_control(&self, control: &Control) -> Result<(), SdkError> {
        if control.body.kind != Decision::Request {
            return self.apply_contact_response(control);
        }
        match self.account_db()?.write_transaction(|| {
            if self.apply_contact_request(control).map_err(ContactApplyError::Failure)? {
                Ok(())
            } else {
                Err(ContactApplyError::Unchanged)
            }
        }) {
            Ok(()) | Err(ContactApplyError::Unchanged) => Ok(()),
            Err(ContactApplyError::Failure(error)) => Err(error),
        }
    }
    fn apply_contact_request(&self, control: &Control) -> Result<bool, SdkError> {
        let body = &control.body;
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        if !self.has_unconsented_secondary_outbound(&body.requester_root)?
            && db
                .friend_link_decided_at(&body.requester_root)?
                .is_some_and(|at| body.issued_at < at)
        {
            return Ok(false);
        }
        db.expire_contact_requests(now)?;
        let root = &body.requester_root;
        if let Some((state, until)) = db.retained_contact_request_fence(root)?
            && (state == "blocked" || now < until || body.issued_at <= until)
        {
            return Err(invalid("contact request is fenced or predates the last decline"));
        }
        if self.contact_request_rejection_reason(&body.actor_root)?.is_some() {
            return Ok(false);
        }
        if let Some(old) = db.contact_request(root, "inbound")? {
            if old.state == "blocked"
                || (old.state == "declined" && body.issued_at <= old.updated_at)
            {
                return Ok(false);
            }
            if old.request_id == body.request_id {
                if old.state == "accepted" {
                    self.ensure_direct_conversation(
                        &old.contact_identity_commitment,
                        &old.principal_id,
                    )?;
                    self.stage_contact_response(&old, Decision::Accept)?;
                    return Ok(true);
                }
                return Ok(false);
            }
            let legacy_pending = old.state == "pending"
                && !Metadata::read(&old)?.valid_for(root, &old.request_id)?;
            if legacy_pending {
                db.decide_contact_request(root, "inbound", &old.request_id, "expired", now)?;
            }
            if !legacy_pending && !matches!(old.state.as_str(), "expired" | "declined" | "accepted")
            {
                return Err(invalid("another contact request is already pending"));
            }
        }
        if !db.charge_contact_request(&format!("inbound:{root}"), 64, 3600, now)? {
            if db.contact_request_budget_available(&format!("inbound:{root}"), 64, now)? {
                return Err(SdkError::ContactRequestCapacity(
                    "contact rate bucket capacity exhausted".into(),
                ));
            }
            return Err(invalid("contact requester rate limit exceeded"));
        }
        if !db.charge_contact_request("inbound-account", 64, 3600, now)? {
            return Err(SdkError::ContactRequestCapacity(
                "contact request rate limit exceeded".into(),
            ));
        }
        let (link_id, reciprocal) = self.prepare_inbound_contact_link(body)?;
        let request = ContactRequestRecord {
            contact_identity_commitment: root.clone(),
            direction: "inbound".into(),
            request_id: body.request_id.clone(),
            principal_id: body.manifest.principal_id.clone(),
            link_id,
            state: "pending".into(),
            request_json: Metadata::from_control(control).bytes()?,
            expires_at: body.expires_at,
            updated_at: now,
        };
        if !db.persist_contact_request(&request).map_err(|error| match error {
            StorageError::AuthorizationRejected => {
                SdkError::ContactRequestCapacity("pending contact capacity exhausted".into())
            }
            other => other.into(),
        })? {
            return Ok(false);
        }
        self.record_pending_friend_link(&request.link_id, root, &body.target_root)?;
        let signs_locally = self.signs_contact_consent_locally()?;
        if reciprocal
            || (signs_locally
                && (self.requester_is_named_custodian(root)
                    || self.contact_request_policy()? == "auto_accept"))
        {
            self.decide_inbound_contact(&request, "accepted")?;
        } else if signs_locally {
            self.accept_pending_own_agent(&request)?;
        }
        Ok(true)
    }
    fn prepare_inbound_contact_link(&self, body: &wire::Body) -> Result<(String, bool), SdkError> {
        let reciprocal = self.signs_contact_consent_locally()?
            && self.peer_has_effective_consent(&body.requester_root)?;
        let prior = self.account_db()?.friend_link_for_peer(&body.requester_root)?.filter(|link| {
            !link.blocked && link.capability_revoked_at.is_none() && link.state != "removed"
        });
        Ok((
            prior.map_or_else(|| format!("contact:{}", body.request_id), |link| link.link_id),
            reciprocal,
        ))
    }
    fn apply_contact_response(&self, control: &Control) -> Result<(), SdkError> {
        let body = &control.body;
        let db = self.account_db()?;
        let request = db
            .contact_request(&body.target_root, "outbound")?
            .filter(|request| request.request_id == body.request_id)
            .ok_or_else(|| invalid("contact response has no matching outbound request"))?;
        let state = if body.kind == Decision::Accept { "accepted" } else { "declined" };
        if request.state == state {
            if state == "accepted" {
                self.ensure_direct_conversation(
                    &request.contact_identity_commitment,
                    &request.principal_id,
                )?;
            }
            return Ok(());
        }
        if request.expires_at <= now_unix_timestamp()
            || (request.state != state && request.state != "pending")
        {
            return Err(invalid("contact response cannot reactivate a terminal request"));
        }
        if self.friend_rejection_reason(&body.actor_root)?.is_some() {
            return Ok(());
        }
        db.write_transaction(|| -> Result<(), SdkError> {
            db.decide_contact_request(
                &body.target_root,
                "outbound",
                &body.request_id,
                state,
                now_unix_timestamp(),
            )?;
            self.record_outbound_contact_state(&body.target_root, state, now_unix_timestamp())?;
            if body.kind == Decision::Accept {
                self.establish_friend_link(
                    &request.link_id,
                    &body.requester_root,
                    &body.target_root,
                )?;
                self.replicate_contact_acceptance(&request)?;
                // The acceptor may have published after our cached manifest was fetched.
                self.manifest_demand.request(&body.target_root);
                self.promote_contact_request_cache(&request.contact_identity_commitment)?;
                self.persist_native_accepted_contact_safety(
                    &request.principal_id,
                    &request.contact_identity_commitment,
                )?;
                self.ensure_direct_conversation(
                    &request.contact_identity_commitment,
                    &request.principal_id,
                )?;
            }
            Ok(())
        })?;
        if body.kind == Decision::Accept {
            let _ = crate::bus::dispatch::conversation_security::replay_admitted_strangers(self);
        }
        Ok(())
    }
    pub(crate) fn decide_inbound_contact(
        &self,
        request: &ContactRequestRecord,
        state: &str,
    ) -> Result<(), SdkError> {
        self.decide_inbound_contact_mode(request, state, true)
    }
    fn decide_inbound_contact_mode(
        &self,
        request: &ContactRequestRecord,
        state: &str,
        consume_erased: bool,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        if request.state == state {
            if state == "accepted" {
                db.write_transaction(|| {
                    self.ensure_direct_conversation(
                        &request.contact_identity_commitment,
                        &request.principal_id,
                    )
                    .map(drop)
                })?;
            }
            return Ok(());
        }
        db.write_transaction(|| -> Result<(), SdkError> {
            if !db.decide_contact_request(
                &request.contact_identity_commitment,
                "inbound",
                &request.request_id,
                state,
                now_unix_timestamp(),
            )? {
                return Err(crate::ContactReason::RequestClosed.into());
            }
            let outbound_pending = state == "declined"
                && db
                    .contact_request(&request.contact_identity_commitment, "outbound")?
                    .is_some_and(|row| {
                        row.state == "pending" && row.expires_at > now_unix_timestamp()
                    });
            if state == "blocked" || state == "declined" {
                db.fence_contact_request(
                    &request.contact_identity_commitment,
                    state,
                    if state == "blocked" { 0 } else { now_unix_timestamp() },
                )?;
            }
            let own = self.owned_device_identity()?;
            if state == "accepted" {
                db.clear_contact_request_fence(
                    &request.contact_identity_commitment,
                    Some("declined"),
                )?;
                if !self.friend_link_peer_is_accepted(&request.contact_identity_commitment)? {
                    self.establish_friend_link(
                        &request.link_id,
                        &request.contact_identity_commitment,
                        own.root_commitment(),
                    )?;
                }
                db.confirm_reciprocal_contact(
                    &request.contact_identity_commitment,
                    now_unix_timestamp(),
                )?;
                self.replicate_contact_acceptance(request)?;
                self.promote_contact_request_cache(&request.contact_identity_commitment)?;
                self.persist_native_accepted_contact_safety(
                    &request.principal_id,
                    &request.contact_identity_commitment,
                )?;
                self.ensure_direct_conversation(
                    &request.contact_identity_commitment,
                    &request.principal_id,
                )?;
                self.stage_contact_response(request, Decision::Accept)?;
                self.release_contact_messages(
                    &request.contact_identity_commitment,
                    consume_erased,
                )?;
            } else {
                if state == "blocked" {
                    self.block_friend_link(&request.link_id)?;
                } else if !outbound_pending && db.friend_link(&request.link_id)?.state == "pending"
                {
                    self.reject_friend_link(&request.link_id)?;
                }
                db.discard_contact_messages(&request.contact_identity_commitment)?;
                if state == "declined" {
                    self.stage_contact_response(request, Decision::Decline)?;
                }
            }
            Ok(())
        })?;
        if state == "blocked" {
            self.stage_block_decisions_best_effort_on_full(now_unix_timestamp())?;
        }
        if state == "accepted" {
            let _ = crate::bus::dispatch::conversation_security::replay_admitted_strangers(self);
        }
        if state == "declined" || state == "blocked" {
            // Outside the decision transaction: a failed cleanup never undoes the decision.
            if let Err(error) = crate::bus::dispatch::conversation_security::on_contact_closed(
                self,
                &request.contact_identity_commitment,
            ) {
                tracing::warn!(%error, "stranger MLS scope cleanup after a closed request deferred");
            }
        }
        Ok(())
    }
    fn replicate_contact_acceptance(&self, request: &ContactRequestRecord) -> Result<(), SdkError> {
        self.record_outbound_contact_state(
            &request.contact_identity_commitment,
            "accepted",
            now_unix_timestamp(),
        )?;
        let manifest: crate::prekey::SdkDeviceManifestResponse = self
            .account_db()?
            .load_actor_state(&format!(
                "identity/manifest-root/{}",
                request.contact_identity_commitment
            ))?
            .ok_or_else(|| invalid("verified accepted contact manifest is unavailable"))?;
        self.stage_own_contact_or_defer(&manifest, &request.link_id)
    }
    pub(crate) fn contact_requests_list(&self) -> Result<Value, SdkError> {
        self.with_profile_read_scope(|| self.contact_requests_list_inner())
    }
    fn contact_requests_list_inner(&self) -> Result<Value, SdkError> {
        self.maintain_contact_requests()?;
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        let mut records = db.pending_contact_requests()?;
        records.retain(|row| row.expires_at > now);
        records.extend(db.outgoing_contact_requests()?.into_iter().map(|mut row| {
            if row.state == "pending" && row.expires_at <= now {
                row.state = "expired".into();
            }
            row
        }));
        let requests = records
            .iter()
            .map(|record| self.contact_request_preview(record))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(
            json!({"requests":requests,"contact_requests":self.contact_request_policy()?,"authority_floors":self.contact_request_floor_status()?}),
        )
    }
    pub(crate) fn contact_request_preview(
        &self,
        record: &ContactRequestRecord,
    ) -> Result<Value, SdkError> {
        if self.born_v3_account.is_none() {
            return Err(SdkError::CustodyModeDowngrade);
        }
        let metadata = Metadata::read(record)?;
        let note =
            metadata.note.as_deref().map(ramflux_protocol::text_safety::quote_fallback_field);
        let held = if record.direction == "inbound" {
            self.account_db()?.held_contact_messages(&record.contact_identity_commitment)?
        } else {
            Vec::new()
        };
        let own = self.read_device_identity()?.ok_or(SdkError::IdentityRootMissing)?;
        let safety = ramflux_crypto::custody::safety_number(
            own.root_commitment(),
            &record.contact_identity_commitment,
        )?;

        let contact = self.contact_entry(&record.principal_id)?;
        let mut preview = json!({"kind_asserted":contact["kind_asserted"],"kind_verified":contact["kind_verified"],"display_name":contact["display_name"],"display_name_confusable_with":contact["display_name_confusable_with"],"mixed_script":contact["mixed_script"],"request_id":record.request_id,"link_id":record.link_id,"principal_id":record.principal_id,
            "root_commitment":record.contact_identity_commitment,"direction":record.direction,"state":record.state,
            "expires_at":record.expires_at,"note":note,"message_count":held.len(),
            "preview":Self::contact_message_preview(held.first().map(Vec::as_slice))?,
            "safety_number":safety});
        preview[crate::VerifiedClassification::FIELD] =
            contact[crate::VerifiedClassification::FIELD].clone();
        Ok(preview)
    }
}
