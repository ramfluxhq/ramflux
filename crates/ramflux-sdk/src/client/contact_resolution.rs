// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Single first-contact resolution boundary for TOFU lookup and root-pinned cards.
use crate::ContactReason;
use crate::prelude::*;
use serde_json::{Value, json};

#[derive(Clone, Copy)]
enum AcceptedSafetyRepair {
    Required,
    BestEffort,
}

pub(crate) fn lookup_failure(error: SdkError) -> SdkError {
    match error {
        SdkError::Transport(_) | SdkError::GatewaySessionRejected(_) | SdkError::Io(_) => {
            SdkError::ContactUnavailable(Box::new(error))
        }
        SdkError::Json(_) => ContactReason::ManifestInvalid.into(),
        other => other,
    }
}

fn resolution_root<'a>(
    selector: &'a str,
    expected: Option<&'a str>,
    cached: Option<&'a Value>,
    allow_commitment: bool,
) -> Option<&'a str> {
    expected.or_else(|| cached.and_then(|row| row["contact_identity_commitment"].as_str())).or_else(
        || {
            (allow_commitment
                && ramflux_protocol::decode_base64url(selector)
                    .is_ok_and(|bytes| bytes.len() == 32))
            .then_some(selector)
        },
    )
}
pub(crate) fn manifest_failure(error: SdkError) -> SdkError {
    match error {
        SdkError::Transport(_)
        | SdkError::GatewaySessionRejected(_)
        | SdkError::Io(_)
        | SdkError::Json(_) => lookup_failure(error),
        _ => ContactReason::ManifestInvalid.into(),
    }
}
/// A native card is an account introduction, not a snapshot: the fetched, fully verified current
/// authority must carry the card's account and master certificate, and must be at or above the
/// card's signed issuance epoch (the exact signed head when the epochs are equal). Later roster
/// and layer changes therefore keep the card valid, a replayed older head does not, and the card's
/// own device list is never an input to recipient selection.
pub(crate) fn verify_native_card_head(
    card: Option<&crate::ContactCardBody>,
    manifest: &SdkDeviceManifestResponse,
) -> Result<(), SdkError> {
    if let Some(card) = card.filter(|card| card.version == 3) {
        if card.root_commitment != manifest.principal_commitment {
            return Err(ContactReason::AnchorMismatch.into());
        }
        let authority = manifest.custody.as_ref().ok_or(ContactReason::ManifestInvalid)?;
        let chain = card.native_authority.as_ref().ok_or(ContactReason::ManifestInvalid)?;
        let record = &authority.publication.record;
        if ramflux_protocol::custody::object_hash(&record.body.master_certificate)?
            != chain.master_certificate_hash
        {
            return Err(ContactReason::ManifestInvalid.into());
        }
        let expected_kind =
            crate::contact_card_native::principal_kind_str(record.body.principal_kind);
        if record.body.principal_kind != record.body.master_certificate.body.principal_kind
            || card.kind_asserted.as_deref() != Some(expected_kind)
        {
            return Err(ContactReason::ManifestInvalid.into());
        }
        let epoch = record.body.device_set_epoch;
        if epoch < chain.epoch
            || (epoch == chain.epoch
                && ramflux_protocol::custody::object_hash(record)? != chain.head_hash)
        {
            return Err(ContactReason::AuthorityStale.into());
        }
        if epoch == chain.epoch
            && card.display_name.as_deref() != Some(record.body.profile.display_name.as_str())
        {
            return Err(ContactReason::ManifestInvalid.into());
        }
    }
    Ok(())
}

impl RamfluxClient {
    pub(crate) fn accepted_contact_retry(
        &self,
        selector: &str,
        card: Option<&crate::ContactCardBody>,
    ) -> Result<Option<Value>, SdkError> {
        self.accepted_contact(selector, card, AcceptedSafetyRepair::BestEffort)
    }

    pub(crate) fn accepted_contact_first_accept(
        &self,
        selector: &str,
    ) -> Result<Option<Value>, SdkError> {
        self.accepted_contact(selector, None, AcceptedSafetyRepair::Required)
    }

    fn accepted_contact(
        &self,
        selector: &str,
        card: Option<&crate::ContactCardBody>,
        safety_repair: AcceptedSafetyRepair,
    ) -> Result<Option<Value>, SdkError> {
        let db = self.account_db()?;
        let principal = db
            .client_record("commitment", selector)?
            .and_then(|row| row["principal_id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| selector.to_owned());
        let Some(identity) = db.client_record("identity", &principal)? else {
            return Ok(None);
        };
        let Some(root) = identity["contact_identity_commitment"].as_str() else {
            return Ok(None);
        };
        if !self.friend_link_peer_is_accepted(root)? {
            return Ok(None);
        }
        if let Some(card) = card
            && (card.root_commitment != root
                || (!(card.version == 3 && card.root_public_key.is_empty())
                    && crate::identity_root_public_key_commitment(&card.root_public_key)? != root))
        {
            return Err(ContactReason::RootConflict.into());
        }
        let mut upgraded = identity.clone();
        if upgraded["safety_number"].is_null() {
            match self.safety_number_from_verified_local_authority(root) {
                Ok(Some(safety)) => {
                    upgraded["safety_number"] = json!(safety.safety_number);
                    upgraded["safety_number_algorithm_version"] = json!(safety.algorithm_version);
                }
                Ok(None) | Err(_) if matches!(safety_repair, AcceptedSafetyRepair::BestEffort) => {
                    tracing::debug!(
                        "accepted contact safety cache repair skipped; verified local material unavailable"
                    );
                }
                Ok(None) => {
                    return Err(SdkError::LocalBus(
                        "verified contact safety material unavailable".into(),
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        // A retry of an already accepted contact is read-only for provenance: the card's locator
        // and origin change only through a resolution that fetched and checked current authority
        // (floor, certificate, pins). Replaying a still-valid old card changes nothing.
        if upgraded != identity {
            db.persist_client_record("identity", &principal, &upgraded)?;
        }
        self.contact_entry(&principal).map(Some)
    }

    fn safety_number_from_verified_local_authority(
        &self,
        contact_root: &str,
    ) -> Result<Option<SdkContactSafetyNumber>, SdkError> {
        let _account = self.born_v3_account.as_ref().ok_or(SdkError::CustodyModeDowngrade)?;
        self.contact_safety_number(contact_root).map(Some)
    }

    pub(crate) async fn resolve_contact(
        &self,
        gateway: &GatewaySessionConfig,
        own_gateway: &GatewaySessionConfig,
        input: ContactResolution<'_>,
        engine: &mut impl GatewaySessionAccess,
    ) -> Result<Value, SdkError> {
        let ContactResolution {
            selector,
            expected_root,
            card,
            link_id,
            allow_commitment,
            requester_is_peer,
            replace_provisional_root,
            verification,
            send_request,
            request_note,
            directory_base,
        } = input;
        if !crate::contact_card::valid_principal(selector) {
            return Err(ContactReason::UnknownPrincipal.into());
        }
        let cached = self.account_db()?.client_record("identity", selector)?;
        let root_hint = resolution_root(selector, expected_root, cached.as_ref(), allow_commitment);
        let manifest =
            resolve_directory_manifest(gateway, engine, root_hint, selector, directory_base)
                .await?;
        verify_native_card_head(card, &manifest)?;
        let principal = &manifest.principal_id;
        if principal != selector && !(allow_commitment && manifest.principal_commitment == selector)
        {
            return Err(ContactReason::UnknownPrincipal.into());
        }
        if principal == &own_gateway.principal_id {
            return Err(ContactReason::SelfContact.into());
        }
        let pinned = self.account_db()?.client_record("identity", principal)?;
        let expected = root_hint
            .or_else(|| pinned.as_ref().and_then(|r| r["contact_identity_commitment"].as_str()))
            .unwrap_or(&manifest.principal_commitment);
        // Keep first-contact verification at one boundary; lookup is TOFU only without a pin.
        super::contact::verify_device_manifest(&manifest, expected)
            .map_err(|_| SdkError::ContactInput(ContactReason::ManifestInvalid))?;
        let old = pinned.clone().unwrap_or_else(|| json!({}));
        let own_commitment = self.contact_own_commitment()?;
        let own_manifest =
            super::contact::fetch_verified_device_manifest(own_gateway, &own_commitment)
                .await
                .map_err(manifest_failure)?;
        let db = self.account_db()?;
        if self.contact_request_rejection_reason(&manifest.principal_commitment)?.is_some() {
            return Err(SdkError::InboundRejected("contact peer is blocked".into()));
        }
        let live = db.friend_link_for_peer(&manifest.principal_commitment)?.filter(|link| {
            link.state == "accepted" && !link.blocked && link.capability_revoked_at.is_none()
        });
        let link_id = live.as_ref().map_or_else(
            || self.fresh_contact_link_id(&link_id),
            |link| Ok(link.link_id.clone()),
        )?;
        let replacement = self.contact_replacement(
            &old,
            principal,
            &manifest.principal_commitment,
            replace_provisional_root,
        )?;
        let contact = db.write_transaction(|| {
            if let Some(change) = &replacement {
                self.clear_provisional_contact(&old, change, &own_commitment)?;
            }
            self.persist_root_verified_directory(&own_manifest)?;
            self.persist_root_verified_directory(&manifest)?;
            self.record_contact_device_origin(&manifest, card.is_some())?;
            let mut identity =
                db.client_record("identity", principal)?.ok_or(ContactReason::UnknownPrincipal)?;
            self.decorate_contact_identity(&old, &mut identity, card, replacement.is_some())?;
            db.persist_client_record("identity", principal, &identity)?;
            let (requester, target) = if requester_is_peer {
                (&manifest.principal_commitment, &own_commitment)
            } else {
                (&own_commitment, &manifest.principal_commitment)
            };
            if live.is_none() {
                self.establish_friend_link(&link_id, requester, target)?;
            }
            self.resolve_contact_safety(
                &mut identity,
                &own_manifest,
                &manifest,
                verification,
                &own_gateway.device_id,
            )?;

            db.persist_client_record("identity", principal, &identity)?;
            self.stage_own_contact_or_defer(&manifest, &link_id)?;
            self.ensure_direct_conversation(&manifest.principal_commitment, principal)?;
            if send_request {
                self.resolve_contact_consent(&manifest, &link_id, request_note)?;
            }
            self.contact_entry(principal)
        })?;
        self.finish_pair_retirement()?;
        Ok(contact)
    }

    fn record_contact_device_origin(
        &self,
        manifest: &SdkDeviceManifestResponse,
        card: bool,
    ) -> Result<(), SdkError> {
        for device in &manifest.devices {
            self.account_db()?.upsert_device_directory_entry(
                &device.device_id,
                &manifest.principal_commitment,
                if card { "contact_card" } else { "contact_lookup" },
                now_unix_timestamp(),
            )?;
        }
        Ok(())
    }

    fn resolve_contact_consent(
        &self,
        manifest: &SdkDeviceManifestResponse,
        link_id: &str,
        note: Option<&str>,
    ) -> Result<(), SdkError> {
        if let Some(pending) =
            self.account_db()?.contact_request(&manifest.principal_commitment, "inbound")?
            && pending.state == "pending"
        {
            self.decide_inbound_contact(&pending, "accepted")
        } else {
            self.stage_contact_request(manifest, link_id, note)
        }
    }

    pub(crate) fn contact_entry(&self, principal: &str) -> Result<Value, SdkError> {
        self.with_profile_read_scope(|| self.contact_entry_inner(principal))
    }
    fn contact_entry_inner(&self, principal: &str) -> Result<Value, SdkError> {
        let db = self.account_db()?;
        let identity = db.client_record("identity", principal)?.unwrap_or_else(|| json!({}));
        let commitment = identity["contact_identity_commitment"].as_str();
        let verified = if let Some(commitment) = commitment {
            // A missing born account is CustodyModeDowngrade. Authority that is
            // still loading is NetworkingPending. Neither is a stored unverified bit.
            self.contact_safety_verification_state(
                commitment,
                identity["device_set_hash"].as_str(),
            )? == "verified"
        } else {
            false
        };
        let linked = self.friend_link_peer_is_accepted(principal)?
            || commitment
                .map(|root| self.friend_link_peer_is_accepted(root))
                .transpose()?
                .unwrap_or(false);
        let reachable = linked
            && identity["devices"].as_array().is_some_and(|devices| {
                devices.iter().any(|d| {
                    d["device_id"].as_str().is_some() && d["target_delivery_id"].as_str().is_some()
                })
            })
            && commitment.is_some();
        let outgoing_request =
            commitment.map(|root| db.contact_request(root, "outbound")).transpose()?.flatten();
        let retained_status = commitment
            .map(|root| db.client_record("contact_request_status", root))
            .transpose()?
            .flatten();
        let request_state = outgoing_request
            .as_ref()
            .map(|request| request.state.as_str())
            .or_else(|| retained_status.as_ref().and_then(|row| row["state"].as_str()));
        let request_id = outgoing_request.as_ref().map(|request| &request.request_id);
        let profile = self.read_profile_facts(principal).map(|facts| facts.profile.clone());
        let display_name = if identity["display_name"].is_null() {
            profile.as_ref().map_or(Value::Null, |p| json!(p.display_name))
        } else {
            identity["display_name"].clone()
        };
        let asserted = identity["kind_asserted"].as_str().map_or_else(
            || profile.as_ref().map_or(Value::Null, |p| json!(p.kind)),
            |kind| json!(kind),
        );
        let warnings = self.identity_name_warnings(principal, display_name.as_str())?;
        let voice_call_capable = self.principal_voice_call_capable(principal, commitment);
        let mut entry = json!({"principal_id":principal,"kind_verified":profile.is_some(),"display_name_confusable_with":warnings["display_name_confusable_with"],"mixed_script":warnings["mixed_script"],"display_name":display_name,"reachable":reachable,"verified":verified,"kind_asserted":asserted,"root_commitment":commitment,"root_source":self.contact_root_source(&identity)?,"node":identity["node"],"request_state":request_state,"request_id":request_id,"voice_call_capable":voice_call_capable});
        entry[crate::VerifiedClassification::FIELD] =
            json!(self.verified_classification(principal)?);
        super::trust_pins::apply_identity(&mut entry, self, commitment, verified)?;
        Ok(entry)
    }

    /// True when `principal` / `commitment` resolves to an active voice-capable agent in the
    /// owner's local `AgentRecordStore` or a verified `AgentProfileEnvelope` projection in
    /// `AccountDb`.
    #[must_use]
    pub(crate) fn principal_voice_call_capable(
        &self,
        principal: &str,
        commitment: Option<&str>,
    ) -> bool {
        let resolved_commitment =
            commitment.filter(|s| !s.is_empty()).map(str::to_owned).or_else(|| {
                (!principal.is_empty()).then(|| {
                    self.account_db()
                        .ok()
                        .and_then(|db| db.client_record("identity", principal).ok().flatten())
                        .and_then(|saved| {
                            saved
                                .get("contact_identity_commitment")
                                .and_then(serde_json::Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                        })
                })?
            });
        if let Ok(store) = self.agent_record_store() {
            for candidate in [resolved_commitment.as_deref(), Some(principal)].into_iter().flatten()
            {
                if crate::custody::valid_id(candidate).is_ok()
                    && let Ok(Some(record)) = store.load(candidate)
                {
                    return record.voice_call_capable();
                }
            }
        }
        let Ok(db) = self.account_db() else {
            return false;
        };
        for candidate in [resolved_commitment.as_deref(), Some(principal)].into_iter().flatten() {
            if let Ok(Some(bytes)) =
                db.load_actor_state::<Vec<u8>>(&format!("identity/agent-profile/{candidate}"))
                && let Ok(envelope) = ramflux_protocol::agent_profile::decode_agent_profile(&bytes)
            {
                return envelope.body.is_voice_call_capable();
            }
        }
        false
    }

    /// Verifies `profile_bytes` against `agent` and `human` and persists the authenticated
    /// `AgentProfileEnvelope` bytes under `identity/agent-profile/<agent_anchor>` so contact
    /// and identity directory projections surface `voice_call_capable`.
    ///
    /// # Errors
    /// Returns [`SdkError::CustodySetupInvalid`] if cryptographic signature verification or
    /// canonical `AgentProfileEnvelope` decoding fails, or storage errors if `AccountDb` is locked.
    pub fn observe_verified_agent_profile(
        &self,
        profile_bytes: &[u8],
        agent: &ramflux_crypto::custody::VerifiedRecord,
        human: &ramflux_crypto::custody::VerifiedRecord,
        now: u64,
    ) -> Result<bool, SdkError> {
        ramflux_crypto::agent_profile::verify_agent_profile(profile_bytes, agent, human, now)
            .map_err(|_| SdkError::CustodySetupInvalid)?;
        let envelope = ramflux_protocol::agent_profile::decode_agent_profile(profile_bytes)
            .map_err(|_| SdkError::CustodySetupInvalid)?;
        let anchor = &envelope.body.agent_anchor;
        let key = format!("identity/agent-profile/{anchor}");
        let db = self.account_db()?;
        if let Some(existing_bytes) = db.load_actor_state::<Vec<u8>>(&key)?
            && let Ok(existing) =
                ramflux_protocol::agent_profile::decode_agent_profile(&existing_bytes)
            && existing.body.agent_custody_hash == envelope.body.agent_custody_hash
            && (envelope.body.profile_epoch < existing.body.profile_epoch
                || (envelope.body.profile_epoch == existing.body.profile_epoch
                    && existing_bytes.as_slice() != profile_bytes))
        {
            return Err(SdkError::CustodySetupInvalid);
        }
        db.persist_actor_state(&key, &profile_bytes.to_vec())?;
        Ok(envelope.body.is_voice_call_capable())
    }
}

pub(crate) struct ContactResolution<'a> {
    pub send_request: bool,
    pub request_note: Option<&'a str>,
    pub selector: &'a str,
    pub expected_root: Option<&'a str>,
    pub card: Option<&'a crate::ContactCardBody>,
    pub link_id: String,
    pub allow_commitment: bool,
    pub requester_is_peer: bool,
    pub replace_provisional_root: Option<&'a str>,
    pub verification: Option<&'a SdkContactSafetyNumber>,
    /// Public prekey base for a card whose home is not this node.
    pub directory_base: Option<&'a str>,
}

pub(crate) async fn fetch_directory_manifest_by_root(
    gateway: &GatewaySessionConfig,
    root: &str,
    directory_base: Option<&str>,
) -> Result<SdkDeviceManifestResponse, SdkError> {
    let started = std::time::Instant::now();
    let manifest = if let Some(base) = directory_base {
        crate::prekey::http_async::get::<Option<SdkDeviceManifestResponse>>(
            base,
            &format!("/mvp1/device-manifest/{root}"),
            std::time::Duration::from_secs(10),
        )
        .await
        .map_err(lookup_failure)?
    } else {
        sdk_gateway_get_json(gateway, &format!("/mvp1/device-manifest/{root}"))
            .await
            .map_err(lookup_failure)?
    };
    Ok(manifest.ok_or(ContactReason::UnknownPrincipal)?.fetched_from(started))
}

async fn resolve_directory_manifest(
    gateway: &GatewaySessionConfig,
    engine: &mut impl GatewaySessionAccess,
    root_hint: Option<&str>,
    selector: &str,
    directory_base: Option<&str>,
) -> Result<SdkDeviceManifestResponse, SdkError> {
    if directory_base.is_some() || root_hint.is_some() {
        let root = root_hint.ok_or(ContactReason::UnknownPrincipal)?;
        return fetch_directory_manifest_by_root(gateway, root, directory_base).await;
    }
    let started = std::time::Instant::now();
    let manifest = engine.fetch_principal_manifest(selector).await.map_err(lookup_failure)?;
    Ok(manifest.ok_or(ContactReason::UnknownPrincipal)?.fetched_from(started))
}

#[cfg(test)]
#[path = "contact_card_authority_tests.rs"]
mod authority_tests;
