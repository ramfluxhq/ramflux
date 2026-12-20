// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Device-manifest trust anchors for inbound identity, principal and envelope signatures.
use super::{
    GatewayInboxEntry, GatewaySessionConfig, RamfluxClient, SdkDmX3dhHeader, SdkError, decode,
    invalid, now_unix_timestamp,
};
use crate::client::identity_authority::HeadUse;
use serde_json::Value;

/// How far a sender's clock may lag behind ours before an envelope looks older than it is.
const SENDER_CLOCK_LAG_SECS: i64 = 60;

pub(crate) type InboundManifest =
    Result<Option<crate::prekey::SdkDeviceManifestResponse>, SdkError>;

pub(crate) struct PreparedInbound {
    pub manifest: Option<crate::prekey::SdkDeviceManifestResponse>,
    pub native_prepared: bool,

    pub candidate: Option<crate::prekey::SdkDeviceManifestResponse>,
}

const ABSENT_SENDER: &str = "sender absent from active root manifest";

/// A known device of an accepted contact whose lease ran out (see
/// [`RamfluxClient::expired_lease_sender`]).
pub(crate) struct ExpiredLeaseSender {
    pub identity: ramflux_crypto::RootQualifiedDeviceRef,
    reference: ramflux_protocol::custody::DeviceRef,
    signing_public_key: String,
}

#[derive(Clone, Copy)]
enum Observation {
    Preview,
    /// Test callers record immediately. Live apply records inside the W1 fence.
    #[cfg(test)]
    Commit,
}

impl RamfluxClient {
    pub(super) async fn ensure_prepared_inbound_device(
        &self,
        gateway: &GatewaySessionConfig,
        entry: &GatewayInboxEntry,
        prepared: Option<InboundManifest>,
    ) -> Result<(), SdkError> {
        if let Some(result) = prepared {
            return self.prepare_inbound_device_manifest(entry, result?.as_ref());
        }
        let request = self.inbound_device_manifest_request(entry)?;
        let manifest = if let Some(root) = request {
            let origin = self.sender_manifest_origin(&entry.envelope, &root)?;
            Some(
                crate::client::foreign_manifest::fetch_sender_manifest(gateway, origin, &root)
                    .await
                    .map_err(|source| SdkError::DirectoryAuthorityUnavailable {
                        root,
                        source: Box::new(source),
                    })?,
            )
        } else {
            None
        };
        self.prepare_inbound_device_manifest(entry, manifest.as_ref())
    }

    #[cfg(test)]
    pub(crate) async fn ensure_inbound_device(
        &self,
        gateway: &GatewaySessionConfig,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        let request = self.inbound_device_manifest_request(entry)?;
        let manifest = if let Some(root) = request {
            Some(crate::client::contact::fetch_verified_device_manifest(gateway, &root).await?)
        } else {
            None
        };
        self.apply_inbound_device_manifest(entry, manifest.as_ref())
    }

    pub(crate) fn inbound_device_manifest_request(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<String>, SdkError> {
        let remote = &entry.envelope.source_device_id;
        let reference = self.inbound_device_reference(entry)?;
        let (commitment, _) = ramflux_protocol::parse_qualified_device_id(&reference)?
            .ok_or_else(|| invalid("sender root address required"))?;
        if let Some(roster) =
            self.custody_message_roster(&commitment, &entry.envelope.source_principal_id)?
            && !roster.devices.contains(remote)
        {
            // A device the cached head does not name can be newer than that head: a sibling
            // paired after this device last fetched it. The refusal is final only when the head
            // revokes the device or was fetched after the envelope was authored. The authoring
            // bound is capped by the first time this device held the entry, a clock this device
            // controls, so a future-dated envelope costs at most one refresh.
            let authored = entry.envelope.created_at.saturating_add(SENDER_CLOCK_LAG_SECS);
            let held = self
                .account_db()?
                .inbox_hold_first_seen(&self.inbox_admission_key(entry)?, entry.inbox_seq)?;
            let anchor = held.map_or(authored, |first_seen| authored.min(first_seen));
            if roster.authority.revoked_ids().contains(remote)
                || self.custody_head_observed_after(&commitment, anchor)
            {
                return Err(invalid("sender device is revoked or lacks message capability"));
            }
            return Err(SdkError::FreshHeadRequired { root: commitment });
        }
        if self
            .device_identity(&reference)
            .and_then(|identity| {
                self.require_cached_root_authority(HeadUse::NewAuthorization, &identity)
            })
            .is_ok()
        {
            return Ok(None);
        }
        if !self
            .inbound_relationship_names_root(&entry.envelope.source_principal_id, &commitment)?
        {
            return Err(invalid("unsolicited sender root has no accepted relationship"));
        }
        Ok(Some(commitment))
    }

    /// Records the inbound device in the open writer, or in one new transaction at autocommit.
    ///
    /// Live apply calls this from the W1 fence after [`Self::prepare_inbound_device_manifest`].
    ///
    /// # Errors
    /// Returns the same root-address and storage errors as a commit observation.
    pub(crate) fn record_inbound_device_observation(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        let remote = &entry.envelope.source_device_id;
        let reference = self.inbound_device_reference(entry)?;
        let (commitment, _) = ramflux_protocol::parse_qualified_device_id(&reference)?
            .ok_or_else(|| invalid("sender root address required"))?;
        self.account_db()?.upsert_device_directory_entry(
            remote,
            &commitment,
            "inbound_signature",
            now_unix_timestamp(),
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn apply_inbound_device_manifest(
        &self,
        entry: &GatewayInboxEntry,
        manifest: Option<&crate::prekey::SdkDeviceManifestResponse>,
    ) -> Result<(), SdkError> {
        self.validate_inbound_device_manifest(entry, manifest, Observation::Commit)
    }

    /// Prepare verified authority and lazy group pins without recording a second receive observation.
    /// Final application repeats the checks and records its own current timestamp.
    pub(crate) fn prepare_inbound_device_manifest(
        &self,
        entry: &GatewayInboxEntry,
        manifest: Option<&crate::prekey::SdkDeviceManifestResponse>,
    ) -> Result<(), SdkError> {
        self.validate_inbound_device_manifest(entry, manifest, Observation::Preview)
    }

    fn validate_inbound_device_manifest(
        &self,
        entry: &GatewayInboxEntry,
        manifest: Option<&crate::prekey::SdkDeviceManifestResponse>,
        observation: Observation,
    ) -> Result<(), SdkError> {
        let remote = &entry.envelope.source_device_id;
        if let Some(commitment) = self.inbound_device_manifest_request(entry)? {
            let manifest = manifest
                .filter(|manifest| manifest.principal_commitment == commitment)
                .ok_or_else(|| SdkError::SenderManifestRequired { root: commitment.clone() })?;
            let Some(device) = manifest.devices.iter().find(|device| device.device_id == *remote)
            else {
                return Err(self.absent_sender_refusal(entry, manifest, &commitment)?);
            };
            let record = serde_json::json!({"principal_id":manifest.principal_id,"signing_public_key":device.branch_public_key,"x25519_identity_public":device.prekey_bundle.identity_key});
            self.verify_sender_record_cached(entry, &record)?;
            if let Ok(packet) = decode(&entry.envelope)
                && let Some(header) = packet.x3dh
                && header.initiator_identity_public != device.prekey_bundle.identity_key
            {
                return Err(invalid("X3DH initiator differs from verified device identity"));
            }
            // Relationship, signature and X3DH identity are rechecked at the writer checkpoint.
            self.persist_fetched_identity_directory(manifest)?;
        }
        let reference = self.inbound_device_reference(entry)?;
        let (commitment, _) = ramflux_protocol::parse_qualified_device_id(&reference)?
            .ok_or_else(|| invalid("sender root address required"))?;
        self.authenticated_envelope_sender(HeadUse::NewAuthorization, entry)?;
        #[cfg(test)]
        if matches!(observation, Observation::Commit) {
            self.account_db()?.upsert_device_directory_entry(
                remote,
                &commitment,
                "inbound_signature",
                now_unix_timestamp(),
            )?;
        }
        #[cfg(not(test))]
        let _ = (observation, commitment);
        Ok(())
    }

    /// The refusal for a sender the freshly fetched manifest does not list. The node leaves out
    /// a device whose lease ran out, and the primary can still renew it, so an authentic entry
    /// of such a device waits. A device the fetched signed record revokes or re-keys is refused
    /// with that proof; every other absent sender keeps the plain final refusal. No result
    /// authorizes the entry.
    fn absent_sender_refusal(
        &self,
        entry: &GatewayInboxEntry,
        manifest: &crate::prekey::SdkDeviceManifestResponse,
        commitment: &str,
    ) -> Result<SdkError, SdkError> {
        // The fetched head can be newer than the cached one. Revocations and device epochs only
        // move forward, so any verified record is proof of them, whatever its own age.
        let fetched = manifest
            .custody
            .as_deref()
            .and_then(|native| Self::authenticate_custody_manifest(native, commitment).ok());
        if fetched
            .as_ref()
            .is_some_and(|record| record.revoked_ids().contains(&entry.envelope.source_device_id))
        {
            return Ok(crate::client::inbox_failure::sender_withdrawn());
        }
        let known = match self.expired_lease_sender(entry) {
            Ok(Some(known)) => known,
            Err(error @ SdkError::Storage(_)) => return Err(error),
            Ok(None) | Err(_) => return Ok(invalid(ABSENT_SENDER)),
        };
        let Some(fetched) = fetched else {
            return Ok(invalid(ABSENT_SENDER));
        };
        if fetched.envelope().body.devices.iter().any(|device| {
            device.device_id == known.reference.device_id
                && device.device_epoch > known.reference.device_epoch
        }) {
            return Ok(crate::client::inbox_failure::sender_withdrawn());
        }
        let listed = active_message_branch(&fetched, &known.reference)
            .is_some_and(|branch| branch.branch_signing_public_key == known.signing_public_key);
        Ok(if listed {
            crate::client::inbox_failure::sender_lease_expired()
        } else {
            invalid(ABSENT_SENDER)
        })
    }

    /// Names the sender when the last verified signed record of an accepted contact lists the
    /// device as active, its lease has expired, and the envelope verifies against that branch
    /// key. This is evidence for waiting only: it never authorizes the entry.
    ///
    /// # Errors
    /// Returns storage errors, and the typed refusal of an envelope that does not verify.
    pub(crate) fn expired_lease_sender(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<ExpiredLeaseSender>, SdkError> {
        let identity = self.device_identity(&self.inbound_device_reference(entry)?)?;
        let commitment = identity.root_commitment();
        if identity.device_id() != entry.envelope.source_device_id
            || !self.friend_link_peer_is_accepted(commitment)?
            || self
                .account_db()?
                .load_actor_state::<bool>(&Self::device_revocation_key(&identity))?
                .unwrap_or(false)
        {
            return Ok(None);
        }
        let now = crate::custody::network_now()?;
        let Some(authority) = self.current_custody_authority(commitment, now)? else {
            return Ok(None);
        };
        let body = &authority.envelope().body;
        let Some(device) =
            body.devices.iter().find(|device| device.device_id == identity.device_id())
        else {
            return Ok(None);
        };
        let reference = ramflux_protocol::custody::DeviceRef {
            account_anchor: commitment.to_owned(),
            device_id: device.device_id.clone(),
            device_epoch: device.device_epoch,
        };
        // No clock-skew allowance: the node may already leave the device out while this clock
        // still grants the allowance.
        let Some(branch) =
            active_message_branch(&authority, &reference).filter(|branch| now > branch.expires_at)
        else {
            return Ok(None);
        };
        self.verify_sender_record_cached(
            entry,
            &serde_json::json!({
                "principal_id": body.principal_id,
                "signing_public_key": branch.branch_signing_public_key,
            }),
        )?;
        Ok(Some(ExpiredLeaseSender {
            identity,
            reference,
            signing_public_key: branch.branch_signing_public_key.clone(),
        }))
    }

    /// True when the last verified signed record of the sender's root revokes the device that
    /// `entry` names. A record cannot drop a device without revoking it. `false` is no
    /// statement about the device.
    ///
    /// # Errors
    /// Returns storage errors; evidence that cannot be read is no proof.
    pub(crate) fn sender_device_revoked(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        let Some(identity) = proven(
            self.inbound_device_reference(entry)
                .and_then(|reference| self.device_identity(&reference)),
        )?
        else {
            return Ok(false);
        };
        if self
            .account_db()?
            .load_actor_state::<bool>(&Self::device_revocation_key(&identity))?
            .unwrap_or(false)
        {
            return Ok(true);
        }
        let authority = proven(
            crate::custody::network_now()
                .and_then(|now| self.current_custody_authority(identity.root_commitment(), now)),
        )?
        .flatten();
        Ok(authority.is_some_and(|record| record.revoked_ids().contains(identity.device_id())))
    }

    /// True when the sender of an entry held since `first_seen` can no longer be accepted: the
    /// contact was removed or blocked, or the verified head fetched since then lists the device
    /// with a key that did not sign the entry. `false` is no statement about the sender.
    ///
    /// # Errors
    /// Returns storage errors; evidence that cannot be read is no proof.
    pub(crate) fn held_sender_closed(
        &self,
        entry: &GatewayInboxEntry,
        first_seen: i64,
    ) -> Result<bool, SdkError> {
        // The contact check must not need the sender's record: removing a contact can drop it.
        let Some((root, device_id)) =
            proven(self.inbound_device_reference(entry).and_then(|reference| {
                Ok(ramflux_protocol::parse_qualified_device_id(&reference)?)
            }))?
            .flatten()
        else {
            return Ok(false);
        };
        if self
            .account_db()?
            .friend_link_for_peer(&root)?
            .is_some_and(|link| crate::client::own_contact::contact_link_restricted(&link))
        {
            return Ok(true);
        }
        // An older head can list the key the device used before the one that signed the entry.
        if !self.custody_head_observed_after(&root, first_seen) {
            return Ok(false);
        }
        let authority = proven(
            crate::custody::network_now()
                .and_then(|now| self.current_custody_authority(&root, now)),
        )?
        .flatten();
        Ok(authority.is_some_and(|record| {
            record
                .envelope()
                .body
                .devices
                .iter()
                .find(|device| device.device_id == device_id)
                .and_then(|device| device.branch_certificate.as_ref())
                .is_some_and(|certificate| {
                    ramflux_protocol::verify_envelope_sender_signature(
                        &entry.envelope,
                        &certificate.body.branch_signing_public_key,
                    )
                    .is_err()
                })
        }))
    }

    pub(crate) fn trusted_device(
        &self,
        purpose: HeadUse,
        identity: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<Value, SdkError> {
        if self
            .account_db()?
            .load_actor_state::<bool>(&Self::device_revocation_key(identity))?
            .unwrap_or(false)
        {
            return Err(SdkError::InboundRejected("revoked device".to_owned()));
        }

        self.require_cached_root_authority(purpose, identity).map_err(|error| {
            crate::client::inbox_failure::lookup_error(
                error,
                "cached sender directory is incomplete",
            )
        })?;
        self.account_db()?.client_record("device", identity.storage_key())?.ok_or_else(|| {
            SdkError::InboundPending("sender device has no verified manifest".to_owned())
        })
    }

    pub(crate) fn authenticated_envelope_sender(
        &self,
        purpose: HeadUse,
        entry: &GatewayInboxEntry,
    ) -> Result<String, SdkError> {
        let record = self.authenticated_sender_record(purpose, entry)?;
        Ok(record["principal_id"]
            .as_str()
            .ok_or_else(|| invalid("sender principal missing"))?
            .to_owned())
    }

    pub(crate) fn authenticated_sender_record(
        &self,
        purpose: HeadUse,
        entry: &GatewayInboxEntry,
    ) -> Result<Value, SdkError> {
        let record = self.trusted_device(
            purpose,
            &self.device_identity(&self.inbound_device_reference(entry)?)?,
        )?;
        if let Some(hint) =
            decode(&entry.envelope).ok().and_then(|wrapper| wrapper.source_principal_commitment)
            && record["principal_commitment"] != hint
        {
            return Err(invalid("sender Root hint differs from verified device owner"));
        }
        self.verify_sender_record_cached(entry, &record)?;
        Ok(record)
    }

    pub(super) fn authenticated_direct_participant(
        &self,
        thread: &Value,
        entry: &GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        let principal = self.authenticated_envelope_sender(HeadUse::NewAuthorization, entry)?;
        Ok(thread["participants"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(&principal))))
    }

    pub(super) fn verify_initiator_identity(
        &self,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        header: &SdkDmX3dhHeader,
    ) -> Result<(), SdkError> {
        let record = self.trusted_device(HeadUse::NewAuthorization, remote)?;
        let expected: [u8; 32] = serde_json::from_value(
            record
                .get("x25519_identity_public")
                .cloned()
                .ok_or_else(|| invalid("sender X3DH identity key missing"))?,
        )?;
        if header.initiator_identity_public != expected {
            return Err(invalid("X3DH initiator differs from verified device identity"));
        }
        Ok(())
    }

    /// Verifies `(entry.envelope, record["signing_public_key"])` once and memoizes only the
    /// mathematical envelope signature + ciphertext digest verification under a domain-separated
    /// BLAKE3 digest of the full serialized `(envelope, signing_public_key)` tuple.
    ///
    /// Authority, revocation, principal matching, and device-directory bindings still run on
    /// every call.
    pub(crate) fn verify_sender_record_cached(
        &self,
        entry: &GatewayInboxEntry,
        record: &Value,
    ) -> Result<String, SdkError> {
        const MAX_VERIFIED_ENVELOPE_SIGNATURES: usize = 64;
        const VERIFIED_ENVELOPE_SENDER_DOMAIN: &str = "ramflux.sdk.verified-envelope-sender.v1";

        let envelope = &entry.envelope;
        let principal = record
            .get("principal_id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("sender principal missing"))?;
        if envelope.source_principal_id != principal {
            return Err(invalid("sender principal differs from verified device owner"));
        }
        let key = record
            .get("signing_public_key")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("sender signing key missing"))?;
        let digest = ramflux_crypto::blake3_256(
            VERIFIED_ENVELOPE_SENDER_DOMAIN,
            &serde_json::to_vec(&(envelope, key))?,
        );
        if self
            .verified_envelope_signatures
            .borrow()
            .as_deref()
            .is_some_and(|cache| cache.contains(&digest))
        {
            return Ok(principal.to_owned());
        }
        let verified = verify_sender_record(entry, record)?;
        let mut slot = self.verified_envelope_signatures.borrow_mut();
        let cache = slot.get_or_insert_with(|| Box::new(std::collections::VecDeque::new()));
        if !cache.contains(&digest) {
            if cache.len() >= MAX_VERIFIED_ENVELOPE_SIGNATURES {
                cache.pop_front();
            }
            cache.push_back(digest);
        }
        Ok(verified)
    }
}

/// Evidence that cannot be read proves nothing; only a storage fault stays an error.
fn proven<T>(evidence: Result<T, SdkError>) -> Result<Option<T>, SdkError> {
    match evidence {
        Ok(value) => Ok(Some(value)),
        Err(error @ SdkError::Storage(_)) => Err(error),
        Err(_) => Ok(None),
    }
}

/// The message branch of a device the signed record lists as active and does not revoke,
/// whatever its lease dates.
fn active_message_branch<'a>(
    authority: &'a ramflux_crypto::custody::VerifiedRecord,
    reference: &ramflux_protocol::custody::DeviceRef,
) -> Option<&'a ramflux_protocol::custody::BranchCertificate> {
    if authority.revoked_ids().contains(&reference.device_id) {
        return None;
    }
    let device = authority.envelope().body.devices.iter().find(|device| {
        device.device_id == reference.device_id && device.device_epoch == reference.device_epoch
    })?;
    if device.status != ramflux_protocol::DeviceSetStatus::Active {
        return None;
    }
    let branch = &device.branch_certificate.as_ref()?.body;
    branch.capabilities.iter().any(|scope| scope == "message").then_some(branch)
}

pub(crate) fn verify_sender_record(
    entry: &GatewayInboxEntry,
    record: &Value,
) -> Result<String, SdkError> {
    let envelope = &entry.envelope;
    let principal = record
        .get("principal_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("sender principal missing"))?;
    if envelope.source_principal_id != principal {
        return Err(invalid("sender principal differs from verified device owner"));
    }
    let key = record
        .get("signing_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("sender signing key missing"))?;
    ramflux_protocol::verify_envelope_sender_signature(envelope, key)?;
    let hash = ramflux_crypto::blake3_256_base64url(
        ramflux_protocol::domain::ENVELOPE,
        envelope.encrypted_payload.as_bytes(),
    );
    if envelope.payload_hash != hash {
        return Err(invalid("envelope payload hash mismatch"));
    }
    Ok(principal.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_fixture_entry(seed_byte: u8, envelope_suffix: usize) -> (GatewayInboxEntry, Value) {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../ramflux-protocol/src/sender_transcript_vectors.json"
        ))
        .expect("test: parse sender_transcript_vectors.json");
        let mut envelope: ramflux_protocol::Envelope =
            serde_json::from_value(fixture["envelope"].clone())
                .expect("test: decode fixture envelope");
        envelope.envelope_id = format!("{}-{envelope_suffix}", envelope.envelope_id);
        let seed = [seed_byte; 32];
        let public = ramflux_crypto::public_key_base64url_from_seed(&seed);
        let transcript = ramflux_protocol::envelope_sender_signed_bytes(&envelope)
            .expect("test: canonical sender transcript");
        envelope.signed.signature =
            ramflux_crypto::sign_canonical_bytes_with_seed(&transcript, seed);
        let record = serde_json::json!({
            "principal_id": envelope.source_principal_id,
            "signing_public_key": public,
        });
        let entry = GatewayInboxEntry {
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: envelope.target_delivery_id.clone(),
            envelope,
        };
        (entry, record)
    }

    #[test]
    fn cached_sender_verification_hits_on_identical_tuple_and_fails_closed_on_mutations() {
        let client = RamfluxClient::new();
        let (entry, record) = signed_fixture_entry(29, 0);

        let first = client
            .verify_sender_record_cached(&entry, &record)
            .expect("test: valid signed envelope must verify");
        assert_eq!(
            first, entry.envelope.source_principal_id,
            "verified principal must match envelope source_principal_id"
        );
        assert_eq!(
            client
                .verified_envelope_signatures
                .borrow()
                .as_deref()
                .map_or(0, std::collections::VecDeque::len),
            1,
            "first verification must populate bounded memoization cache"
        );
        let second = client
            .verify_sender_record_cached(&entry, &record)
            .expect("test: repeated identical tuple must hit cache");
        assert_eq!(second, first, "cached verification principal mismatch");
        assert_eq!(
            client
                .verified_envelope_signatures
                .borrow()
                .as_deref()
                .map_or(0, std::collections::VecDeque::len),
            1,
            "repeated verification must not duplicate digest entry"
        );

        // Negative control 1: mutated encrypted_payload must miss cache and fail closed.
        let mut mutated_payload = entry.clone();
        mutated_payload.envelope.encrypted_payload =
            ramflux_protocol::encode_base64url(b"tampered-ciphertext-bytes");
        assert!(
            client.verify_sender_record_cached(&mutated_payload, &record).is_err(),
            "tampered encrypted_payload must miss cache and fail verification"
        );

        // Negative control 2: mutated sender signature must miss cache and fail closed.
        let mut mutated_sig = entry.clone();
        let mut sig_chars: Vec<char> = mutated_sig.envelope.signed.signature.chars().collect();
        sig_chars[0] = if sig_chars[0] == 'A' { 'B' } else { 'A' };
        mutated_sig.envelope.signed.signature = sig_chars.into_iter().collect();
        assert!(
            client.verify_sender_record_cached(&mutated_sig, &record).is_err(),
            "tampered signature must miss cache and fail verification"
        );

        // Negative control 3: mutated payload_hash must miss cache and fail closed.
        let mut mutated_hash = entry.clone();
        mutated_hash.envelope.payload_hash =
            ramflux_crypto::blake3_256_base64url(ramflux_protocol::domain::ENVELOPE, b"other");
        assert!(
            client.verify_sender_record_cached(&mutated_hash, &record).is_err(),
            "tampered payload_hash must miss cache and fail verification"
        );

        // Negative control 4: mutated source_device_id must miss cache and fail closed.
        let mut mutated_device = entry.clone();
        mutated_device.envelope.source_device_id = "dev-tampered".to_owned();
        assert!(
            client.verify_sender_record_cached(&mutated_device, &record).is_err(),
            "tampered source_device_id must miss cache and fail verification"
        );

        // Negative control 5: different signing_public_key must miss cache and fail closed.
        let wrong_key = ramflux_crypto::public_key_base64url_from_seed(&[91; 32]);
        let wrong_record = serde_json::json!({
            "principal_id": entry.envelope.source_principal_id,
            "signing_public_key": wrong_key,
        });
        assert!(
            client.verify_sender_record_cached(&entry, &wrong_record).is_err(),
            "different signing_public_key must miss cache and fail verification"
        );

        // Bounded capacity check: >64 distinct valid envelopes stay capped at 64 entries.
        for idx in 1..=70 {
            let (distinct_entry, distinct_record) = signed_fixture_entry(29, idx);
            client
                .verify_sender_record_cached(&distinct_entry, &distinct_record)
                .expect("test: distinct valid fixture must verify");
        }
        assert_eq!(
            client
                .verified_envelope_signatures
                .borrow()
                .as_deref()
                .map_or(0, std::collections::VecDeque::len),
            64,
            "verified_envelope_signatures cache must stay strictly bounded at 64 entries"
        );
    }
}
