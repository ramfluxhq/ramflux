// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Verified v3 directory state for the ordinary account database and feature paths.
use super::invalid;
use crate::client::identity_authority::HeadUse;
use crate::{RamfluxClient, SdkError};
use ramflux_crypto::{
    RootQualifiedDeviceRef,
    custody::{AuthorityPins, PinOutcome, VerifiedRecord},
};
use ramflux_protocol::custody::{CustodyManifest, DeviceRef, Publication};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedAuthority {
    pins: AuthorityPins,
    publication: Option<Publication>,
    custodian: Option<Publication>,
}
fn key(anchor: &str) -> Result<String, SdkError> {
    let bytes = ramflux_protocol::decode_base64url(anchor)
        .map_err(|_| invalid("invalid custody anchor encoding"))?;
    if bytes.len() != 32 || ramflux_protocol::encode_base64url(bytes) != anchor {
        return Err(invalid("invalid custody account anchor"));
    }
    Ok(format!("identity/custody/{anchor}"))
}
impl RamfluxClient {
    /// Authenticate complete v3 authority and branch prekeys before recording directory facts.
    /// # Errors
    /// Rejects malformed evidence, wrong roots/keys, rollback, equivocation and storage errors.
    pub fn observe_custody_manifest(
        &self,
        manifest: &CustodyManifest,
        expected: &str,
        now: u64,
    ) -> Result<(), SdkError> {
        self.record_custody_observation(manifest, expected, now, true)
    }

    /// Authenticate a fetched custody manifest without storing it.
    /// # Errors
    /// Rejects a root mismatch, an oversized manifest, or a publication that does not verify.
    pub(crate) fn authenticate_custody_manifest(
        manifest: &CustodyManifest,
        expected: &str,
    ) -> Result<VerifiedRecord, SdkError> {
        verify_native_authority(manifest, expected, crate::custody::network_now()?)
    }

    pub(crate) fn check_custody_manifest_pins(
        &self,
        manifest: &CustodyManifest,
        expected: &str,
    ) -> Result<(), SdkError> {
        let verified = verify_native_authority(manifest, expected, crate::custody::network_now()?)?;
        let Some(db) = self.active_account_db.as_ref() else {
            return Ok(());
        };
        let Some(mut probed) = db.load_actor_state::<RetainedAuthority>(&key(expected)?)? else {
            return Ok(());
        };
        let outcome = probed
            .pins
            .observe_with_previous(
                &verified,
                probed.publication.as_ref().map(|publication| &publication.record),
            )
            .map_err(|_| SdkError::ContactInput(crate::ContactReason::AuthorityStale))?;
        if matches!(outcome, PinOutcome::Fenced(_)) {
            return Err(crate::ContactReason::AuthorityStale.into());
        }
        Ok(())
    }

    /// Record candidate pins inside the caller's transaction. The public authority file and
    /// the principal pin stay unchanged until that transaction commits.
    /// # Errors
    /// Rejects malformed evidence, equivocation, and storage errors.
    pub(crate) fn stage_candidate_pins(
        &self,
        manifest: &CustodyManifest,
        expected: &str,
    ) -> Result<(), SdkError> {
        let now = crate::custody::network_now()?;
        let verified = verify_native_authority(manifest, expected, now)?;
        let outcome = self
            .account_db()?
            .join_write(|| self.write_observed_pins(manifest, expected, &verified))?;
        if matches!(outcome, PinOutcome::Fenced(_)) {
            return Err(invalid("custody authority equivocation fenced"));
        }
        Ok(())
    }

    /// Commit equivocation before a compare-and-record transaction.
    ///
    /// A fence discovered inside that transaction would roll back with it. This write
    /// commits only when the observation is a fence, so a later rollback cannot drop it.
    /// # Errors
    /// Returns the fence error after the evidence is committed, plus storage errors.
    pub(crate) fn commit_equivocation_fence(
        &self,
        manifest: &CustodyManifest,
        expected: &str,
    ) -> Result<(), SdkError> {
        let now = crate::custody::network_now()?;
        let verified = verify_native_authority(manifest, expected, now)?;
        let db = self.account_db()?;
        let state_key = key(expected)?;
        let mut probed = db.load_actor_state::<RetainedAuthority>(&state_key)?.unwrap_or_default();
        let outcome = probed.pins.observe_with_previous(
            &verified,
            probed.publication.as_ref().map(|publication| &publication.record),
        )?;
        if !matches!(outcome, PinOutcome::Fenced(_)) {
            return Ok(());
        }
        db.write_transaction(|| self.write_observed_pins(manifest, expected, &verified))?;
        Err(invalid("custody authority equivocation fenced"))
    }

    /// Advance the public own-account authority file after a committed compare.
    ///
    /// The file is outside the SQL transaction, so it moves only after that commit succeeds.
    /// # Errors
    /// Returns storage, publication, and equivocation errors.
    pub(crate) fn advance_committed_own_authority(&self) -> Result<(), SdkError> {
        let Some(own) = &self.born_v3_account else {
            return Err(SdkError::CustodyModeDowngrade);
        };
        let anchor = own.record().body.account_anchor.clone();
        let account_id = own.local_account_id().to_owned();
        let now = crate::custody::network_now()?;
        let Some(state) =
            self.account_db()?.load_actor_state::<RetainedAuthority>(&key(&anchor)?)?
        else {
            return Ok(());
        };
        let Some(publication) = state.publication else {
            return Ok(());
        };
        let manifest = CustodyManifest {
            publication,
            custodian_publication: state.custodian,
            devices: Vec::new(),
        };
        let verified = verify_native_authority(&manifest, &anchor, now)?;
        self.invalidate_changed_custody_head(
            &anchor,
            &ramflux_protocol::custody::object_hash(verified.envelope())?,
        );
        let outcome = crate::custody::accept_publication(
            self.account_index()?.root(),
            &account_id,
            &ramflux_protocol::custody::CustodyAuthority {
                publication: manifest.publication,
                custodian_publication: manifest.custodian_publication,
            },
            now,
        )?;
        if matches!(outcome, PinOutcome::Fenced(_)) {
            return Err(invalid("custody authority equivocation fenced"));
        }
        Ok(())
    }

    fn write_observed_pins(
        &self,
        manifest: &CustodyManifest,
        expected: &str,
        verified: &VerifiedRecord,
    ) -> Result<PinOutcome, SdkError> {
        let db = self.account_db()?;
        let state_key = key(expected)?;
        let mut state = db.load_actor_state::<RetainedAuthority>(&state_key)?.unwrap_or_default();
        let previous_devices = state.publication.as_ref().map_or_else(Vec::new, |publication| {
            publication.record.body.devices.iter().map(|entry| entry.device_id.clone()).collect()
        });
        let outcome = state
            .pins
            .observe_with_previous(verified, state.publication.as_ref().map(|p| &p.record))?;
        if outcome == PinOutcome::Advanced
            || (outcome == PinOutcome::Unchanged && state.publication.is_none())
        {
            state.publication = Some(manifest.publication.clone());
            state.custodian.clone_from(&manifest.custodian_publication);
        }
        db.persist_actor_state(&state_key, &state)?;
        if !matches!(outcome, PinOutcome::Fenced(_)) {
            self.apply_custody_retirements(verified, &previous_devices)?;
            if !self.local_revoked_by(verified)? {
                crate::bus::dispatch::conversation_security::schedule_observed_devices(
                    self, verified, false,
                )?;
            }
        }
        Ok(outcome)
    }

    fn local_revoked_by(&self, verified: &VerifiedRecord) -> Result<bool, SdkError> {
        let Some(own) = &self.born_v3_account else { return Ok(false) };
        Ok(own.record().body.account_anchor == verified.envelope().body.account_anchor
            && verified.revoked_ids().contains(own.local_device_id()?))
    }

    fn record_custody_observation(
        &self,
        manifest: &CustodyManifest,
        expected: &str,
        now: u64,
        adopt_directory: bool,
    ) -> Result<(), SdkError> {
        let verified = verify_native_authority(manifest, expected, now)?;
        self.prepare_local_custody_floor(manifest, expected, &verified, now, adopt_directory)?;
        let db = self.account_db()?;
        // Persist a detected fence even though the caller receives a refusal.
        let outcome =
            db.write_transaction(|| self.write_observed_pins(manifest, expected, &verified))?;
        self.finish_pair_retirement()?;
        if matches!(outcome, PinOutcome::Fenced(_)) {
            return Err(invalid("custody authority equivocation fenced"));
        }
        self.current_custody_authority(expected, now)?
            .ok_or_else(|| invalid("custody authority absent"))?;
        verify_native_material(manifest, expected, now)?;
        if !adopt_directory {
            return Ok(());
        }
        self.adopt_observed_directory(manifest, expected, now, &verified)
    }

    fn adopt_observed_directory(
        &self,
        manifest: &CustodyManifest,
        expected: &str,
        now: u64,
        verified: &VerifiedRecord,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let state_key = key(expected)?;
        db.write_transaction(|| -> Result<(), SdkError> {
            let current = db.load_actor_state::<RetainedAuthority>(&state_key)?
                .ok_or_else(|| invalid("custody authority absent"))?;
            current.pins.require_current(verified)?;
            let body = &verified.envelope().body;
            let old = db.client_record("identity", &body.principal_id)?;
            if old.as_ref().and_then(|row| row["contact_identity_commitment"].as_str())
                .is_some_and(|anchor| anchor != expected)
            { return Err(invalid("principal root changed")); }
            let previous_name = old.as_ref().and_then(|row| row["display_name"].as_str()).map(str::to_owned);
            let previous_fingerprint = old.as_ref().and_then(|row| row["device_set_hash"].as_str()).map(str::to_owned);
            let previous_commitment = old
                .as_ref()
                .and_then(|row| row["contact_identity_commitment"].as_str())
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            let fingerprint = native_fingerprint(verified)?;
            let retained = retained_routes(old.as_ref(), verified, expected, now);
            let mut row = old.unwrap_or_else(|| json!({"id":body.principal_id,"principal_id":body.principal_id}));
            row["contact_identity_commitment"] = json!(expected);
            row["root_public_key"] = json!(body.master_certificate.body.master_public_key);
            row["device_set_epoch"] = json!(body.device_set_epoch);
            row["device_set_hash"] = json!(fingerprint);
            row["principal_kind"] = json!(body.principal_kind);
            row["public_display_name"] = json!(body.profile.display_name);
            row["custody_v3_observed"] = json!(true);
            row["kind"] = json!(body.principal_kind);
            row["kind_asserted"] = json!(body.principal_kind);
            row["kind_verified"] = json!(true);
            row["display_name"] = json!(body.profile.display_name);
            row["is_self"] = json!(self.born_v3_account.as_ref().is_some_and(|account| account.record().body.account_anchor == expected));
            row["devices"] = json!(manifest.devices.iter().map(|device| {
                let cert = verified.authorize(&device.device_ref, "message", now)?;
                Ok(json!({"id":device.device_ref.device_id,"device_id":device.device_ref.device_id,"device_epoch":device.device_ref.device_epoch,"target_delivery_id":device.target_delivery_id,"signing_public_key":cert.branch_signing_public_key}))
            }).collect::<Result<Vec<_>, SdkError>>()?);
            if manifest.devices.is_empty() {
                row["devices"] = json!(retained);
                if let Some(previous) = previous_commitment {
                    row["contact_identity_commitment"] = json!(previous);
                }
            }
            if previous_name.as_deref().is_some_and(|name| name != body.profile.display_name) {
                db.append_journal(&format!("identity-public-name:{expected}:{}", body.device_set_epoch), "contact.changed",
                    &json!({"principal_id":body.principal_id,"reason":"public_profile_renamed","old_display_name":previous_name,"new_display_name":body.profile.display_name}),
                    crate::time::now_unix_timestamp(), None)?;
            }
            if previous_fingerprint.as_ref().is_some_and(|old| old != &fingerprint) {
                db.append_journal(&format!("identity-safety:{expected}:{}", body.device_set_epoch), "safety.changed",
                    &json!({"principal_id":body.principal_id,"device_set_epoch":body.device_set_epoch,"reason":"native_device_authority_changed"}),
                    crate::time::now_unix_timestamp(), None)?;
            }
            db.persist_client_record("commitment", expected, &json!({"principal_id":body.principal_id}))?;
            db.persist_client_record("identity", &body.principal_id, &row)?;
            // Authority-only material (an agent's custodian publication carries no device
            // entries) proves the head but cannot describe the human's devices, so it must
            // never replace a stored manifest with an empty one; the first observation of a
            // root still stores it.
            let manifest_key = format!("identity/manifest-root/{expected}");
            if !manifest.devices.is_empty() || !db.actor_state_exists(&manifest_key)? {
                let sdk = crate::prekey::SdkDeviceManifestResponse::from_native(manifest.clone())?;
                self.record_contact_directory_change(&sdk)?;
                db.persist_actor_state(&manifest_key, &sdk)?;
            }
            for device in &manifest.devices {
                let cert = verified.authorize(&device.device_ref, "message", now)?;
                let identity = RootQualifiedDeviceRef::from_custody_record(verified, &device.device_ref.device_id)?;
                let agreement = ramflux_protocol::decode_base64url(&cert.agreement_identity_public_key).map_err(|_| invalid("invalid custody agreement encoding"))?;
                db.persist_client_record("device", identity.storage_key(), &json!({
                    "device_id": device.device_ref.device_id, "device_epoch": device.device_ref.device_epoch,
                    "principal_id": verified.envelope().body.principal_id, "principal_commitment": expected,
                    "signing_public_key": cert.branch_signing_public_key,
                    "x25519_identity_public": agreement, "target_delivery_id": device.target_delivery_id,
                    "custody_v3_observed": true, "revoked": false, "authority_epoch": body.device_set_epoch,
                }))?;
            }
            Ok(())
        })
    }

    fn prepare_local_custody_floor(
        &self,
        manifest: &CustodyManifest,
        expected: &str,
        verified: &VerifiedRecord,
        now: u64,
        adopt_directory: bool,
    ) -> Result<(), SdkError> {
        self.invalidate_changed_custody_head(
            expected,
            &ramflux_protocol::custody::object_hash(verified.envelope())?,
        );
        self.observe_custodian_manifest(manifest, now, adopt_directory)?;
        if let Some(own) = &self.born_v3_account
            && own.record().body.account_anchor == expected
        {
            let root = self.account_index()?.root();
            let authority = ramflux_protocol::custody::CustodyAuthority {
                publication: manifest.publication.clone(),
                custodian_publication: manifest.custodian_publication.clone(),
            };
            if own.pairing_adoption_required() {
                if let Some(vault) = &self.born_v3_vault {
                    if !self.unchanged_admitted_paired_authority(root, own, &authority, now)? {
                        crate::custody::pairing::refresh_owner::observe(
                            root,
                            self.account_db()?,
                            vault.as_ref(),
                            own.local_account_id(),
                            &authority,
                            now,
                        )?;
                    }
                } else if ramflux_protocol::custody::object_hash(own.record())?
                    != ramflux_protocol::custody::object_hash(&authority.publication.record)?
                    || !crate::custody::pairing::ordinary_session_admitted(
                        self,
                        own.local_account_id(),
                    )?
                {
                    return Err(SdkError::PairingCode("PublicationPending"));
                }
            } else {
                crate::custody::accept_publication(root, own.local_account_id(), &authority, now)?;
            }
        }
        Ok(())
    }

    /// Skips repeating hardware-keystore branch re-derivation on passive directory observations
    /// when the observed own authority is byte-identical to the already-admitted in-memory head
    /// and no refresh or install handover is pending. Any changed record, full-generation
    /// handover, or pending marker falls back to full `refresh_owner::observe` verification.
    pub(super) fn unchanged_admitted_paired_authority(
        &self,
        root: &std::path::Path,
        own: &crate::custody::BornAccount,
        authority: &ramflux_protocol::custody::CustodyAuthority,
        now: u64,
    ) -> Result<bool, SdkError> {
        if own.branch_pending()
            || own.authority_blocked()
            || self.device_branch.is_none()
            || own.record() != &authority.publication.record
        {
            return Ok(false);
        }
        let db = self.account_db()?;
        if db.authority_refresh_pending()? {
            return Ok(false);
        }
        if own.custodian_publication(root, now)?.as_ref()
            != authority.custodian_publication.as_ref()
        {
            return Ok(false);
        }
        let id = own.local_account_id();
        if !crate::custody::pairing::install_store::list_pending(root, id)?.is_empty() {
            return Ok(false);
        }
        let (Some(installed), Some(adoption)) = (
            crate::custody::pairing::install_store::read_installed(root, id)?,
            db.pairing_adoption()?,
        ) else {
            return Ok(false);
        };
        if installed.state != "installed"
            || installed.full_transfer.is_some()
            || adoption.full_generation_nonce.is_some()
            || adoption.full_initial_union_root.is_some()
        {
            return Ok(false);
        }
        Ok(crate::custody::pairing::activate::adoption(&installed)? == adoption
            && crate::custody::matches_install(own, &installed)?)
    }

    fn observe_custodian_manifest(
        &self,
        manifest: &CustodyManifest,
        now: u64,
        adopt_directory: bool,
    ) -> Result<(), SdkError> {
        if let Some(human) = &manifest.custodian_publication {
            self.record_custody_observation(
                &CustodyManifest {
                    publication: human.clone(),
                    custodian_publication: None,
                    devices: Vec::new(),
                },
                &human.record.body.account_anchor,
                now,
                adopt_directory,
            )?;
        }
        Ok(())
    }

    pub(crate) fn custody_mode_observed(&self, anchor: &str) -> Result<bool, SdkError> {
        Ok(self
            .born_v3_account
            .as_ref()
            .is_some_and(|account| account.record().body.account_anchor == anchor)
            || self.account_db()?.actor_state_exists(&key(anchor)?)?)
    }

    pub(crate) fn current_custody_authority(
        &self,
        anchor: &str,
        now: u64,
    ) -> Result<Option<VerifiedRecord>, SdkError> {
        Ok(self.load_current_custody_authority(anchor, now, true)?.map(|(record, _)| record))
    }

    pub(crate) fn current_custody_authority_with_hash(
        &self,
        anchor: &str,
        now: u64,
    ) -> Result<Option<(VerifiedRecord, String)>, SdkError> {
        self.load_current_custody_authority(anchor, now, true)
    }

    fn try_cached_custody_authority(
        &self,
        anchor: &str,
        now: u64,
        allow_external: bool,
        writer_stamp: Option<ramflux_storage::WriterStamp>,
        raw_hash: Option<[u8; 32]>,
    ) -> Result<Option<(VerifiedRecord, String)>, SdkError> {
        if let Some(stamp) = writer_stamp
            && raw_hash.is_none()
        {
            let l1 = {
                let cache = self.verified_authority_cache.borrow();
                cache.entry(anchor).and_then(|entry| {
                    (entry.writer_stamp == Some(stamp)
                        && now >= entry.verified_at
                        && now <= entry.valid_until)
                        .then(|| {
                            (
                                entry.custodian.is_some(),
                                entry.pins.clone(),
                                entry.record.clone(),
                                entry.record_object_hash.clone(),
                            )
                        })
                })
            };
            if let Some((has_custodian, pins, record, object_hash)) = l1 {
                if has_custodian && !allow_external {
                    return Err(invalid("human custodian cannot be externally chained"));
                }
                pins.require_current_with_object_hash(&record, &object_hash)?;
                #[cfg(test)]
                self.verified_authority_cache.borrow_mut().note_l1_hit();
                return Ok(Some((record, object_hash)));
            }
            return Ok(None);
        }
        let Some(raw_hash) = raw_hash else {
            return Ok(None);
        };
        let l2_candidate = {
            let cache = self.verified_authority_cache.borrow();
            cache.entry(anchor).and_then(|entry| {
                (entry.raw_hash == raw_hash && now >= entry.verified_at && now <= entry.valid_until)
                    .then(|| {
                        (
                            entry.custodian.clone(),
                            entry.pins.clone(),
                            entry.record.clone(),
                            entry.record_object_hash.clone(),
                        )
                    })
            })
        };
        let Some((custodian, pins, record, object_hash)) = l2_candidate else {
            return Ok(None);
        };
        let custodian_matches = match custodian {
            None => true,
            Some(_) if !allow_external => {
                return Err(invalid("human custodian cannot be externally chained"));
            }
            Some((human_anchor, expected_human_hash)) => {
                let (_, actual_human_hash) = self
                    .load_current_custody_authority(&human_anchor, now, false)?
                    .ok_or_else(|| invalid("current human custodian authority absent"))?;
                actual_human_hash == expected_human_hash
            }
        };
        if !custodian_matches {
            return Ok(None);
        }
        pins.require_current_with_object_hash(&record, &object_hash)?;
        let mut cache = self.verified_authority_cache.borrow_mut();
        cache.refresh_writer_stamp(anchor, writer_stamp);
        #[cfg(test)]
        cache.note_l2_hit();
        Ok(Some((record, object_hash)))
    }

    fn load_current_custody_authority(
        &self,
        anchor: &str,
        now: u64,
        allow_external: bool,
    ) -> Result<Option<(VerifiedRecord, String)>, SdkError> {
        let db = self.account_db()?;
        let writer_stamp = db.exclusive_writer_stamp();
        if let Some(hit) =
            self.try_cached_custody_authority(anchor, now, allow_external, writer_stamp, None)?
        {
            return Ok(Some(hit));
        }
        let actor_key = key(anchor)?;
        let Some(raw_bytes) = db.actor_state_raw(&actor_key)? else {
            self.verified_authority_cache.borrow_mut().remove(anchor);
            return Ok(None);
        };
        let raw_hash = *blake3::hash(&raw_bytes).as_bytes();
        if let Some(hit) = self.try_cached_custody_authority(
            anchor,
            now,
            allow_external,
            writer_stamp,
            Some(raw_hash),
        )? {
            return Ok(Some(hit));
        }
        #[cfg(test)]
        self.verified_authority_cache.borrow_mut().note_parse();
        let state: RetainedAuthority = serde_json::from_slice(&raw_bytes)?;
        let Some(publication) = state.publication.as_ref() else {
            self.verified_authority_cache.borrow_mut().remove(anchor);
            return Err(invalid("custody publication absent"));
        };
        if publication.record.body.account_anchor != anchor {
            return Err(invalid("custody cache namespace mismatch"));
        }
        let master = &publication.record.body.master_certificate.body;
        let human = if master.custody_kind == ramflux_protocol::custody::CustodyKind::ExternalHuman
        {
            if !allow_external {
                return Err(invalid("human custodian cannot be externally chained"));
            }
            Some(
                self.load_current_custody_authority(
                    &master.primary_device_ref.account_anchor,
                    now,
                    false,
                )?
                .ok_or_else(|| invalid("current human custodian authority absent"))?,
            )
        } else {
            None
        };
        #[cfg(test)]
        self.verified_authority_cache.borrow_mut().note_verification();
        let verified = ramflux_crypto::custody::verify_record(
            &publication.record,
            now,
            publication.compacted_ids.as_deref(),
            human.as_ref().map(|(record, _)| record),
        )?;
        let record_object_hash = ramflux_protocol::custody::object_hash(verified.envelope())?;
        state.pins.require_current_with_object_hash(&verified, &record_object_hash)?;
        let valid_until = match human.as_ref() {
            Some((human_record, _)) => human_record
                .authorization_deadline(&master.primary_device_ref, "register", now)?
                .min(ramflux_protocol::MAX_SAFE_JSON_INTEGER),
            None => ramflux_protocol::MAX_SAFE_JSON_INTEGER,
        };
        let custodian = human
            .map(|(_, human_hash)| (master.primary_device_ref.account_anchor.clone(), human_hash));
        self.verified_authority_cache.borrow_mut().remember(
            anchor,
            super::verification_cache::CachedAuthority {
                writer_stamp,
                raw_hash,
                pins: state.pins,
                custodian,
                verified_at: now,
                valid_until,
                record_object_hash: record_object_hash.clone(),
                record: verified.clone(),
            },
        );
        Ok(Some((verified, record_object_hash)))
    }

    pub(crate) fn custody_epoch_floor(&self, anchor: &str) -> Result<Option<u64>, SdkError> {
        let db = self.account_db()?;
        let writer_stamp = db.exclusive_writer_stamp();
        if let Some(stamp) = writer_stamp {
            let cached = self.verified_authority_cache.borrow().entry(anchor).and_then(|entry| {
                (entry.writer_stamp == Some(stamp)).then(|| entry.pins.accepted_epoch_floor(anchor))
            });
            if let Some(floor) = cached {
                return Ok(floor);
            }
        }
        let actor_key = key(anchor)?;
        let Some(raw_bytes) = db.actor_state_raw(&actor_key)? else {
            self.verified_authority_cache.borrow_mut().remove(anchor);
            return Ok(None);
        };
        let raw_hash = *blake3::hash(&raw_bytes).as_bytes();
        let cached = {
            let cache = self.verified_authority_cache.borrow();
            cache.entry(anchor).and_then(|entry| {
                (entry.raw_hash == raw_hash).then(|| entry.pins.accepted_epoch_floor(anchor))
            })
        };
        if let Some(floor) = cached {
            self.verified_authority_cache.borrow_mut().refresh_writer_stamp(anchor, writer_stamp);
            return Ok(floor);
        }
        let state: RetainedAuthority = serde_json::from_slice(&raw_bytes)?;
        Ok(state.pins.accepted_epoch_floor(anchor))
    }

    pub(crate) fn retire_custody_directory_payload(&self, anchor: &str) -> Result<(), SdkError> {
        let key = key(anchor)?;
        let mut state = self
            .account_db()?
            .load_actor_state::<RetainedAuthority>(&key)?
            .ok_or_else(|| invalid("retired custody pins absent"))?;
        state.publication = None;
        state.custodian = None;
        self.account_db()?.persist_actor_state(&key, &state)?;
        Ok(())
    }

    pub(crate) fn current_custody_evidence(
        &self,
        anchor: &str,
        now: u64,
    ) -> Result<Option<ramflux_protocol::custody::CustodyAuthority>, SdkError> {
        let Some(current) = self.current_custody_authority(anchor, now)? else {
            return Ok(None);
        };
        let state = self
            .account_db()?
            .load_actor_state::<RetainedAuthority>(&key(anchor)?)?
            .ok_or_else(|| invalid("custody authority absent"))?;
        let publication = state.publication.ok_or_else(|| invalid("custody publication absent"))?;
        let master = &current.envelope().body.master_certificate.body;
        let custodian_publication =
            if master.custody_kind == ramflux_protocol::custody::CustodyKind::ExternalHuman {
                self.account_db()?
                    .load_actor_state::<RetainedAuthority>(&key(&master
                        .primary_device_ref
                        .account_anchor)?)?
                    .and_then(|state| state.publication)
                    .ok_or_else(|| invalid("human custodian publication absent"))?
                    .into()
            } else {
                None
            };
        Ok(Some(ramflux_protocol::custody::CustodyAuthority { publication, custodian_publication }))
    }

    /// For this account's own root, returns the durable authority when it differs from the
    /// cached directory authority. The same mismatch asks the head refresh for an immediate
    /// network observation (rate limited), so the cache follows the floor without waiting
    /// for the periodic sweep.
    pub(crate) fn owned_custody_floor_mismatch(
        &self,
        anchor: &str,
        cached: &VerifiedRecord,
        now: u64,
    ) -> Result<Option<VerifiedRecord>, SdkError> {
        let Some(owned) = &self.born_v3_account else {
            return Ok(None);
        };
        if owned.record().body.account_anchor != anchor {
            return Ok(None);
        }
        let root = match &self.reader_account_root {
            Some(root) => root.as_path(),
            None => self.account_index()?.root(),
        };
        let (current, current_hash) = crate::custody::load_account_with_cache_and_hash(
            root,
            owned.local_account_id(),
            now,
            &mut self.verified_durable_authority.borrow_mut(),
        )?;
        let cached_hash =
            match self.verified_authority_cache.borrow().object_hash_for(anchor, cached) {
                Some(hash) => hash,
                None => ramflux_protocol::custody::object_hash(cached.envelope())?,
            };
        if current_hash == cached_hash {
            return Ok(None);
        }
        self.manifest_demand.request_throttled(anchor);
        Ok(Some(current.verified().clone()))
    }

    pub(super) fn require_custody_device(
        &self,
        purpose: HeadUse,
        identity: &RootQualifiedDeviceRef,
        now: u64,
    ) -> Result<bool, SdkError> {
        self.check_custody_device(purpose, identity, now, false)
    }

    pub(crate) fn require_active_own_pair_device(
        &self,
        identity: &RootQualifiedDeviceRef,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        if db.load_actor_state::<bool>(&Self::device_revocation_key(identity))?.unwrap_or(false) {
            return Err(invalid("device is locally fenced by a pending root revocation"));
        }
        let now = u64::try_from(crate::time::now_unix_timestamp())
            .map_err(|_| invalid("invalid authority clock"))?;
        if !self.check_custody_device(HeadUse::NewAuthorization, identity, now, true)? {
            return Err(SdkError::InboundPending("custody device authority unavailable".into()));
        }
        Ok(())
    }

    fn check_custody_device(
        &self,
        purpose: HeadUse,
        identity: &RootQualifiedDeviceRef,
        now: u64,
        allow_newer_own_floor: bool,
    ) -> Result<bool, SdkError> {
        let Some((cached, cached_hash)) =
            self.current_custody_authority_with_hash(identity.root_commitment(), now)?
        else {
            return Ok(false);
        };
        let (verified, preloaded_row) =
            self.resolve_custody_device_floor(identity, &cached, now, allow_newer_own_floor)?;
        // Freshness tracks the fetched directory head while any newer local floor stands in.
        self.require_fresh_custody_head_hash(purpose, identity.root_commitment(), &cached_hash)?;
        let db = self.account_db()?;
        let writer_stamp = db.exclusive_writer_stamp();
        if preloaded_row.is_none()
            && let Some(stamp) = writer_stamp
            && let Some(device_epoch) =
                self.verified_authority_cache.borrow().verified_device_epoch(
                    stamp,
                    identity.storage_key(),
                    &verified.envelope().signature,
                )
        {
            let reference = DeviceRef {
                account_anchor: identity.root_commitment().into(),
                device_id: identity.device_id().into(),
                device_epoch,
            };
            verified.authorize(&reference, "message", now)?;
            return Ok(true);
        }
        let row = match preloaded_row {
            Some(row) => row,
            None => db
                .client_record("device", identity.storage_key())?
                .ok_or_else(|| invalid("custody device metadata absent"))?,
        };
        let device_epoch =
            row["device_epoch"].as_u64().ok_or_else(|| invalid("custody device epoch absent"))?;
        let reference = DeviceRef {
            account_anchor: identity.root_commitment().into(),
            device_id: identity.device_id().into(),
            device_epoch,
        };
        let cert = verified.authorize(&reference, "message", now)?;
        let agreement: Vec<u8> = serde_json::from_value(row["x25519_identity_public"].clone())?;
        if row["custody_v3_observed"] != true
            || row["target_delivery_id"] != identity.storage_key()
            || row["principal_id"] != verified.envelope().body.principal_id
            || row["principal_commitment"] != reference.account_anchor
            || row["signing_public_key"] != cert.branch_signing_public_key
            || ramflux_protocol::encode_base64url(agreement) != cert.agreement_identity_public_key
        {
            return Err(invalid("custody directory differs from signed authority"));
        }
        if let Some(stamp) = writer_stamp {
            self.verified_authority_cache.borrow_mut().remember_verified_device_epoch(
                stamp,
                identity.storage_key().to_owned(),
                device_epoch,
                verified.envelope().signature.clone(),
            );
        }
        Ok(true)
    }

    fn resolve_custody_device_floor(
        &self,
        identity: &RootQualifiedDeviceRef,
        cached: &VerifiedRecord,
        now: u64,
        allow_newer_own_floor: bool,
    ) -> Result<(VerifiedRecord, Option<serde_json::Value>), SdkError> {
        let Some(durable) =
            self.owned_custody_floor_mismatch(identity.root_commitment(), cached, now)?
        else {
            return Ok((cached.clone(), None));
        };
        if !allow_newer_own_floor
            || durable.envelope().body.device_set_epoch <= cached.envelope().body.device_set_epoch
        {
            return Err(SdkError::InboundPending(
                "own custody cache is behind the durable authority floor".into(),
            ));
        }
        if self.device_locally_revoked_fenced(identity)? {
            return Err(invalid("device is locally fenced by a pending root revocation"));
        }
        let Some(row) = self.account_db()?.client_record("device", identity.storage_key())? else {
            return Err(SdkError::InboundPending(
                "own custody cache is behind the durable authority floor".into(),
            ));
        };
        let reference = DeviceRef {
            account_anchor: identity.root_commitment().into(),
            device_id: identity.device_id().into(),
            device_epoch: row["device_epoch"]
                .as_u64()
                .ok_or_else(|| invalid("custody device epoch absent"))?,
        };
        if durable.authorize(&reference, "message", now).is_err() {
            return Err(SdkError::InboundPending(
                "own custody cache is behind the durable authority floor".into(),
            ));
        }
        Ok((durable, Some(row)))
    }
}

// Authority-only observations, including a nested external custodian record, carry no
// prekeys. Keep previously verified routes only if the current roster still authorizes
// their exact epoch, signing key and root-qualified delivery binding.
fn retained_routes(
    old: Option<&serde_json::Value>,
    verified: &VerifiedRecord,
    expected: &str,
    now: u64,
) -> Vec<serde_json::Value> {
    old.and_then(|row| row["devices"].as_array()).map_or_default(|devices| {
        devices
            .iter()
            .filter(|device| {
                let Some(id) = device["device_id"].as_str() else {
                    return false;
                };
                let Some(epoch) = device["device_epoch"].as_u64() else {
                    return false;
                };
                verified
                    .authorize(
                        &DeviceRef {
                            account_anchor: expected.into(),
                            device_id: id.into(),
                            device_epoch: epoch,
                        },
                        "message",
                        now,
                    )
                    .is_ok_and(|cert| {
                        device["signing_public_key"] == cert.branch_signing_public_key
                            && ramflux_protocol::qualified_device_id(expected, id)
                                .is_ok_and(|target| device["target_delivery_id"] == target)
                    })
            })
            .cloned()
            .collect()
    })
}

pub(crate) fn verify_native_authority(
    manifest: &CustodyManifest,
    expected: &str,
    now: u64,
) -> Result<VerifiedRecord, SdkError> {
    if manifest.devices.len() > ramflux_protocol::custody::MAX_ROSTER
        || ramflux_protocol::canonical_json_bytes(manifest)?.len() > 5 * 1024 * 1024
        || manifest.publication.record.body.account_anchor != expected
    {
        return Err(invalid("custody manifest root or budget mismatch"));
    }
    crate::custody::verify_public_authority(
        &manifest.publication,
        manifest.custodian_publication.as_ref(),
        now,
    )
}
pub(super) fn verify_native_material(
    manifest: &CustodyManifest,
    expected: &str,
    now: u64,
) -> Result<(), SdkError> {
    let verified = verify_native_authority(manifest, expected, now)?;
    let mut seen = std::collections::BTreeSet::new();
    for device in &manifest.devices {
        let endorsed = verified.envelope().body.devices.iter().find(|entry| {
            entry.device_id == device.device_ref.device_id
                && entry.device_epoch == device.device_ref.device_epoch
        });
        if endorsed.and_then(|entry| entry.message_layer.as_ref()) != device.message_layer.as_ref()
        {
            return Err(invalid("custody message-layer projection differs from signed roster"));
        }
        let identity =
            RootQualifiedDeviceRef::from_custody_record(&verified, &device.device_ref.device_id)?;
        let cert = verified.authorize(&device.device_ref, "message", now)?;
        let bundle: ramflux_crypto::PrekeyBundle = ramflux_protocol::custody::decode(
            &ramflux_protocol::canonical_json_bytes(&device.prekey_bundle)?,
            64 * 1024,
        )?;
        if !seen.insert(identity.storage_key().to_owned())
            || bundle.device_id != device.device_ref.device_id
            || bundle.device_epoch != device.device_ref.device_epoch
            || bundle.identity_commitment != verified.envelope().body.principal_id
            || bundle.device_identity_ed25519_public != cert.branch_signing_public_key
            || ramflux_protocol::encode_base64url(bundle.identity_key)
                != cert.agreement_identity_public_key
            || bundle.device_agreement_x25519_public != bundle.identity_key
            || device.target_delivery_id
                != ramflux_protocol::qualified_device_id(expected, &device.device_ref.device_id)?
        {
            return Err(invalid("custody prekey or delivery binding mismatch"));
        }
        ramflux_crypto::verify_custody_prekey_bundle(&cert.branch_signing_public_key, &bundle)?;
    }
    Ok(())
}

pub(crate) fn native_fingerprint(authority: &VerifiedRecord) -> Result<String, SdkError> {
    let body = &authority.envelope().body;
    let devices: Vec<_> = body
        .devices
        .iter()
        .map(|entry| {
            (
                &entry.device_id,
                entry.device_epoch,
                &entry.signing_key_commitment,
                &entry.agreement_key_commitment,
                entry.status,
                entry.branch_certificate.as_ref().map(|certificate| &certificate.body.capabilities),
            )
        })
        .collect();
    Ok(ramflux_protocol::hash_base64url(
        "ramflux.sdk.verified_device_authority.v3",
        &ramflux_protocol::canonical_json_bytes(&(
            &body.account_anchor,
            body.principal_kind,
            ramflux_protocol::custody::object_hash(&body.master_certificate)?,
            devices,
            &body.delegations,
        ))?,
    ))
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    use crate::client::native_test_support::{Fixture, TestResult};
    #[tokio::test]
    async fn cached_native_authority_rechecks_changed_storage_and_verification_time() -> TestResult
    {
        let fixture = Fixture::new("authority-cache").await?;
        let anchor = fixture.client.own_account_anchor()?;
        let now = crate::custody::network_now()?;
        let original =
            fixture.client.current_custody_authority(&anchor, now)?.ok_or("verified authority")?;
        assert_eq!(
            fixture
                .client
                .current_custody_authority(&anchor, now)?
                .ok_or("cached authority")?
                .envelope(),
            original.envelope()
        );
        let db = fixture.client.account_db()?;
        let storage_key = key(&anchor)?;
        let mut state: RetainedAuthority =
            db.load_actor_state(&storage_key)?.ok_or("retained authority")?;
        let valid = ramflux_protocol::canonical_json_bytes(&state)?;
        state.publication.as_mut().ok_or("publication")?.record.signature =
            ramflux_protocol::encode_base64url([0; 64]);
        db.persist_actor_state(&storage_key, &state)?;
        assert!(
            fixture.client.current_custody_authority(&anchor, now).is_err(),
            "a same-second signature mutation cannot use the cached verification"
        );
        let state: RetainedAuthority = serde_json::from_slice(&valid)?;
        db.persist_actor_state(&storage_key, &state)?;
        assert!(fixture.client.current_custody_authority(&anchor, now)?.is_some());
        assert!(
            fixture.client.current_custody_authority(&anchor, 0).is_err(),
            "verification time changes must check the signed record again"
        );
        Ok(())
    }
    #[tokio::test]
    async fn durable_floor_signature_cache_rechecks_same_second_file_changes() -> TestResult {
        use std::io::Read as _;
        const MAX_FIXTURE_AUTHORITY: u64 = 1024 * 1024;
        let fixture = Fixture::new("durable-floor-cache").await?;
        let own = fixture.client.owned_device_identity()?;
        fixture.client.trusted_device(HeadUse::NewAuthorization, &own)?;
        let id = fixture.client.account_db()?.local_account_id.clone();
        let path = fixture.root.0.join("custody_accounts").join(id).join("authority.json");
        let mut original = Vec::new();
        std::fs::File::open(&path)?.take(MAX_FIXTURE_AUTHORITY + 1).read_to_end(&mut original)?;
        assert!(u64::try_from(original.len())? <= MAX_FIXTURE_AUTHORITY);
        let mut changed: serde_json::Value = serde_json::from_slice(&original)?;
        changed["record"]["signature"] =
            serde_json::json!(ramflux_protocol::encode_base64url([0; 64]));
        std::fs::write(&path, serde_json::to_vec(&changed)?)?;
        assert!(
            fixture.client.trusted_device(HeadUse::NewAuthorization, &own).is_err(),
            "durable authority mutation must invalidate signature reuse even in the same second"
        );
        std::fs::write(&path, original)?;
        fixture.client.trusted_device(HeadUse::NewAuthorization, &own)?;
        Ok(())
    }

    struct CountingVault {
        inner: std::sync::Arc<crate::custody::tests::TestVault>,
        load_branch_calls: std::sync::atomic::AtomicUsize,
    }

    impl crate::custody::PrimaryVault for CountingVault {
        fn preflight(&self) -> Result<(), SdkError> {
            self.inner.preflight()
        }
        fn store_new(
            &self,
            reference: &str,
            key: &ramflux_crypto::custody::SelfSigningKey,
        ) -> Result<(), SdkError> {
            self.inner.store_new(reference, key)
        }
        fn load_primary(
            &self,
            reference: &str,
        ) -> Result<ramflux_crypto::custody::SelfSigningKey, SdkError> {
            self.inner.load_primary(reference)
        }
        fn delete(&self, reference: &str) -> Result<(), SdkError> {
            self.inner.delete(reference)
        }
        fn store_branch(
            &self,
            reference: &str,
            seeds: &zeroize::Zeroizing<[u8; 64]>,
        ) -> Result<(), SdkError> {
            self.inner.store_branch(reference, seeds)
        }
        fn load_branch(
            &self,
            reference: &str,
            principal: &str,
            device: &ramflux_protocol::custody::DeviceRef,
        ) -> Result<crate::custody::BranchCredentials, SdkError> {
            self.load_branch_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.load_branch(reference, principal, device)
        }
        fn store_provisioning_secret(
            &self,
            reference: &str,
            secret: &[u8],
        ) -> Result<(), SdkError> {
            self.inner.store_provisioning_secret(reference, secret)
        }
        fn load_provisioning_secret(
            &self,
            reference: &str,
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
            self.inner.load_provisioning_secret(reference)
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn paired_secondary_unchanged_manifest_skips_vault_load_branch_while_changed_head_invokes_it()
    -> TestResult {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut primary = Fixture::with_device("paired-obs-primary", "phone").await?;
        let mut secondary_seed = primary.enroll_sibling("paired-obs-sec", "oppo-secondary").await?;
        let now = crate::custody::network_now()?;

        // Convert secondary_seed into a genuine pairing-adopted store (`pairing_adoption_required = true`)
        // with matching `installed.json` and `pairing_adoption` receipt, mirroring mobile pairing.
        let sec_id = "paired-obs-sec";
        let anchor = primary.manifest.principal_commitment.clone();
        let sec_native = secondary_seed.manifest.custody.as_ref().ok_or("secondary custody")?;
        let authority = ramflux_protocol::custody::CustodyAuthority {
            publication: sec_native.publication.clone(),
            custodian_publication: sec_native.custodian_publication.clone(),
        };
        let sec_device_entry = authority
            .publication
            .record
            .body
            .devices
            .iter()
            .find(|d| d.device_id == "oppo-secondary")
            .ok_or("oppo-secondary device entry")?;
        let recipient_ref = ramflux_protocol::custody::DeviceRef {
            account_anchor: anchor.clone(),
            device_id: "oppo-secondary".into(),
            device_epoch: sec_device_entry.device_epoch,
        };
        let branch_vault_ref = secondary_seed
            .client
            .born_v3_account
            .as_ref()
            .ok_or("seed born account")?
            .branch_vault_ref()
            .to_owned();
        let mut install = crate::custody::pairing::install_store::Install {
            schema: "ramflux.pairing.Install.v2".into(),
            version: 2,
            account_id: sec_id.into(),
            account_anchor: anchor.clone(),
            operation_id: ramflux_protocol::encode_base64url([7_u8; 32]),
            recipient_mode: "new".into(),
            install_purpose: "enroll".into(),
            record_hash: Some(ramflux_protocol::custody::object_hash(
                &authority.publication.record,
            )?),
            prior_record_hash: None,
            branch_vault_ref,
            data_vault_ref: ramflux_storage::FileVaultSecretSource::owner_ref(sec_id),
            primary_vault_ref: None,
            recipient_ref,
            state: "installed".into(),
            cleanup_ref: None,
            cleanup_owner_ref: None,
            full_transfer: None,
        };
        let counting_vault = Arc::new(CountingVault {
            inner: secondary_seed.vault.clone(),
            load_branch_calls: AtomicUsize::new(0),
        });
        let _ = std::fs::remove_file(
            secondary_seed.root.0.join("custody_accounts").join(sec_id).join("authority.json"),
        );
        crate::custody::write_pairing_authority(
            &secondary_seed.root.0,
            &install,
            &authority,
            counting_vault.as_ref(),
            now,
        )?;
        crate::custody::pairing::install_store::write_installed(&secondary_seed.root.0, &install)?;
        let adoption = crate::custody::pairing::activate::adoption(&install)?;
        secondary_seed.client.account_db()?.put_pairing_adoption(&adoption)?;
        secondary_seed
            .client
            .initialize_born_v3_branch("oppo-secondary", counting_vault.clone())
            .await?;
        assert!(
            secondary_seed
                .client
                .born_v3_account
                .as_ref()
                .is_some_and(|own| own.pairing_adoption_required()),
            "fixture must exercise pairing_adoption_required == true"
        );

        // Positive control: 16 passive directory observations of the unchanged own manifest
        // must invoke vault.load_branch 0 times (zero Android Keystore TEE IPC spin).
        counting_vault.load_branch_calls.store(0, Ordering::SeqCst);
        for _ in 0..16 {
            secondary_seed.client.persist_observed_identity_directory_now(&primary.manifest)?;
        }
        assert_eq!(
            counting_vault.load_branch_calls.load(Ordering::SeqCst),
            0,
            "unchanged admitted paired manifest observations must not re-invoke vault.load_branch"
        );

        // Negative sensitivity control 1: tampered pairing_adoption receipt must not take the
        // fast bypass; it falls through to refresh_owner::observe and fails closed.
        let mut tampered = adoption.clone();
        tampered.data_vault_ref = "foreign-owner".into();
        secondary_seed.client.account_db()?.put_pairing_adoption(&tampered)?;
        assert!(
            secondary_seed
                .client
                .persist_observed_identity_directory_now(&primary.manifest)
                .is_err(),
            "corrupted pairing_adoption must fail closed rather than bypassing refresh_owner"
        );
        secondary_seed.client.account_db()?.put_pairing_adoption(&adoption)?;

        // Negative sensitivity control 2: when primary publishes a new device_set_epoch head,
        // the secondary detects record inequality and invokes vault.load_branch in refresh_owner.
        crate::client::native_test_support::activation_send::tests::publish_layer_four(
            &mut primary,
        )
        .await?;
        let new_hash = ramflux_protocol::custody::object_hash(
            &primary.manifest.custody.as_ref().ok_or("new primary custody")?.publication.record,
        )?;
        assert_ne!(Some(new_hash.as_str()), install.record_hash.as_deref());
        counting_vault.load_branch_calls.store(0, Ordering::SeqCst);
        secondary_seed.client.persist_observed_identity_directory_now(&primary.manifest)?;
        assert!(
            counting_vault.load_branch_calls.load(Ordering::SeqCst) >= 1,
            "changed primary authority epoch must invoke vault.load_branch during refresh_owner::observe"
        );
        install.record_hash = Some(new_hash.clone());
        let refreshed_account = crate::custody::load_account(&secondary_seed.root.0, sec_id, now)?;
        assert_eq!(
            ramflux_protocol::custody::object_hash(refreshed_account.record())?,
            new_hash,
            "refresh_owner::observe must adopt the advanced primary record"
        );
        Ok(())
    }
}
