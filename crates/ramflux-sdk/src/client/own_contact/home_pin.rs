// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-root replication of verified foreign contact home pins over the own-device Control channel.
//!
//! `OwnContactSync` carries only the contact's signed manifest and `FriendLinkRecord`, while
//! `NativeDataOnly` pairing snapshots omit `directory/identity/*` rows. Replicating verified
//! foreign `(home_node_id, node_url, key_fingerprint)` pins inside a branch-signed own-device
//! control record ensures every active sibling device routes outbound DMs, prekey refreshes, and
//! attachments to the contact's verified foreign home without altering `.proto` or C-ABI schemas.

use crate::prelude::*;
use ramflux_protocol::DeviceSetStatus;
use ramflux_protocol::device_label::MAX_SIGNED_RECORD_BYTES;
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(crate) const SIGNED_CONTACT_HOME_PIN_SCHEMA: &str = "ramflux.contact_home_pin.signed.v1";
const CONTACT_HOME_PIN_BODY_SCHEMA: &str = "ramflux.contact_home_pin.v1";
const COPY_DOMAIN: &str = "ramflux.sdk.own_contact_home_pin.v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactHomePinBody {
    schema: String,
    peer_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer_principal: Option<String>,
    home_node_id: String,
    node_url: String,
    key_fingerprint: String,
    writer_device_id: String,
    writer_device_epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedContactHomePin {
    schema: String,
    body: ContactHomePinBody,
    signature: String,
}

struct ForeignHomePin {
    home_node_id: String,
    node_url: String,
    key_fingerprint: String,
    peer_principal: Option<String>,
}

#[derive(Clone, Copy)]
struct ValidatedPin<'a> {
    peer_root: &'a str,
    peer_principal: Option<&'a str>,
    home: &'a str,
    node_url: &'a str,
    fingerprint: &'a str,
}

fn refused(reason: &str) -> SdkError {
    SdkError::GeneratedRefused {
        code: crate::error::GeneratedRefusalCode::Content,
        reason: reason.to_owned(),
    }
}

impl RamfluxClient {
    fn latest_own_custody_record(
        &self,
        anchor: &str,
    ) -> Result<
        Option<ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>>,
        SdkError,
    > {
        let observed = if self.account_db().is_ok() {
            let now = crate::custody::network_now()?;
            self.current_custody_authority(anchor, now)?
        } else {
            None
        };
        let born = self.born_v3_account.as_deref().and_then(|native| {
            let record = native.record();
            (record.body.account_anchor == anchor).then(|| record.clone())
        });
        Ok(match (observed, born) {
            (Some(verified), Some(born_rec)) => {
                if verified.envelope().body.device_set_epoch >= born_rec.body.device_set_epoch {
                    Some(verified.envelope().clone())
                } else {
                    Some(born_rec)
                }
            }
            (Some(verified), None) => Some(verified.envelope().clone()),
            (None, Some(born_rec)) => Some(born_rec),
            (None, None) => None,
        })
    }

    /// Best-effort stage of a verified foreign contact home pin to all active sibling devices.
    ///
    /// No-op when the account is single-device, unconfigured, or when the contact is hosted on
    /// this account's own home node.
    pub(crate) fn stage_own_contact_home_pin_for_root(
        &self,
        peer_root: &str,
    ) -> Result<(), SdkError> {
        if !crate::client::foreign_manifest::is_valid_source_root(peer_root)
            || self.account_db().is_err()
        {
            return Ok(());
        }
        let Some(own) = self.read_device_identity()? else { return Ok(()) };
        let anchor = own.root_commitment().to_owned();
        if peer_root == anchor {
            return Ok(());
        }
        let local = own.device_id().to_owned();
        let Some(branch) = self.device_branch.as_ref() else { return Ok(()) };
        let Some(record) = self.latest_own_custody_record(&anchor)? else { return Ok(()) };
        let targets: Vec<String> = record
            .body
            .devices
            .iter()
            .filter(|device| device.status == DeviceSetStatus::Active && device.device_id != local)
            .map(|device| device.device_id.clone())
            .collect();
        if targets.is_empty() {
            return Ok(());
        }
        let Some(writer) =
            record.body.devices.iter().find(|device| {
                device.device_id == local && device.status == DeviceSetStatus::Active
            })
        else {
            return Ok(());
        };
        let Some(certificate) = writer.branch_certificate.as_ref() else {
            return Ok(());
        };
        let Ok(local_key) = branch.hybrid_public_key() else {
            return Ok(());
        };
        if local_key != certificate.body.branch_signing_public_key || branch.device_id != local {
            return Ok(());
        }

        let Some(ForeignHomePin { home_node_id, node_url, key_fingerprint, peer_principal }) =
            self.foreign_contact_home_pin_tuple(peer_root)?
        else {
            return Ok(());
        };

        let body = ContactHomePinBody {
            schema: CONTACT_HOME_PIN_BODY_SCHEMA.to_owned(),
            peer_root: peer_root.to_owned(),
            peer_principal,
            home_node_id,
            node_url,
            key_fingerprint,
            writer_device_id: local,
            writer_device_epoch: certificate.body.device_epoch,
        };
        let signature = ramflux_crypto::sign_protocol_object_with_device_branch(branch, &body)?;
        let signed = SignedContactHomePin {
            schema: SIGNED_CONTACT_HOME_PIN_SCHEMA.to_owned(),
            body,
            signature,
        };
        let bytes = ramflux_protocol::canonical_json_bytes(&signed)?;
        if bytes.len() > MAX_SIGNED_RECORD_BYTES {
            return Err(refused("contact home pin record is too large"));
        }
        self.fanout_home_pin_targets(&anchor, &targets, &bytes)
    }

    pub(crate) fn stage_own_contact_home_pin_or_defer(
        &self,
        peer_root: &str,
    ) -> Result<(), SdkError> {
        const DEFERRED_HOME_PIN_PREFIX: &str = "own-device/deferred-home-pin/";
        let deferred_key = format!("{DEFERRED_HOME_PIN_PREFIX}{peer_root}");
        match self.stage_own_contact_home_pin_for_root(peer_root) {
            Ok(()) => {
                if let Ok(db) = self.account_db() {
                    db.remove_actor_state(&deferred_key)?;
                }
                Ok(())
            }
            Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
                if crate::client::foreign_manifest::is_valid_source_root(peer_root)
                    && let Ok(db) = self.account_db()
                {
                    db.persist_actor_state(&deferred_key, &true)?;
                }
                tracing::warn!(
                    %error,
                    "local foreign contact home pin committed; sibling fanout deferred under full own-device queue"
                );
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn flush_deferred_home_pins(&self) -> Result<(), SdkError> {
        const DEFERRED_HOME_PIN_PREFIX: &str = "own-device/deferred-home-pin/";
        let db = self.account_db()?;
        let keys = db.actor_state_keys(DEFERRED_HOME_PIN_PREFIX)?;
        for key in keys {
            if !crate::bus::own_device_copy::has_stage_headroom(self)? {
                break;
            }
            let Some(peer_root) = key.strip_prefix(DEFERRED_HOME_PIN_PREFIX) else {
                continue;
            };
            if !crate::client::foreign_manifest::is_valid_source_root(peer_root) {
                db.remove_actor_state(&key)?;
                continue;
            }
            match self.stage_own_contact_home_pin_for_root(peer_root) {
                Ok(()) => db.remove_actor_state(&key)?,
                Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => break,
                Err(error) => {
                    tracing::debug!(%error, "deferred contact home-pin flush skipped");
                }
            }
        }
        Ok(())
    }

    fn fanout_home_pin_targets(
        &self,
        anchor: &str,
        targets: &[String],
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        let control = crate::client::generated_control::control_from_payload(
            g::control::Payload::OwnDeviceLabel(g::OwnDeviceLabel {
                signed_record_json: bytes.to_vec(),
            }),
        )?;
        let encoded = prost::Message::encode_to_vec(&control);
        let created_at = crate::time::now_unix_timestamp();
        for target in targets {
            let Ok(device) = self.device_identity_for_root(anchor, target) else {
                continue;
            };
            let id = ramflux_protocol::hash_base64url(
                COPY_DOMAIN,
                &ramflux_protocol::canonical_json_bytes(&(bytes, target))?,
            );
            match crate::bus::own_device_copy::stage_to(
                self,
                crate::client::own_device_copy::OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::Control,
                    id: &id,
                    created_at,
                    conversation: "contact-home-pin",
                    body: &encoded,
                },
                &device,
            ) {
                Ok(()) | Err(SdkError::InboundPending(_) | SdkError::NetworkingPending) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn foreign_contact_home_pin_tuple(
        &self,
        peer_root: &str,
    ) -> Result<Option<ForeignHomePin>, SdkError> {
        let db = self.account_db()?;
        let own_home = db.load_actor_state::<String>("account/node-id")?;
        let principal = crate::client::recipient_home::principal_for_commitment(self, peer_root)?;
        let mut from_identity: Option<(String, Option<String>, Option<String>)> = None;
        if let Some(ref p) = principal
            && let Some(identity) = db.client_record("identity", p)?
        {
            let home = crate::client::recipient_home::node_id(
                identity.get("home_node_id").and_then(Value::as_str),
            );
            let url = identity
                .get("node")
                .and_then(|node| node.get("url"))
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let fp = identity
                .get("node")
                .and_then(|node| node.get("key_fingerprint"))
                .and_then(Value::as_str)
                .and_then(|v| crate::client::recipient_home::require_card_fingerprint(v).ok());
            if let Some(home) = home {
                from_identity = Some((home, url, fp));
            }
        }
        let stored = crate::client::foreign_manifest::stored_source(self, peer_root)?;
        let (home, url_opt, fp) = match (from_identity, stored) {
            (Some((ihome, iurl, Some(ifp))), Some((shome, sfp))) => {
                if ihome != shome || ifp != sfp {
                    return Err(SdkError::LocalBus(
                        "pinned home disagrees with the verified source".into(),
                    ));
                }
                (ihome, iurl, ifp)
            }
            (Some((ihome, iurl, Some(ifp))), None) => (ihome, iurl, ifp),
            (Some((ihome, iurl, None)), Some((shome, sfp))) => {
                if ihome != shome {
                    return Err(SdkError::LocalBus(
                        "pinned home disagrees with the verified source".into(),
                    ));
                }
                (ihome, iurl, sfp)
            }
            (None, Some((shome, sfp))) => (shome, None, sfp),
            _ => return Ok(None),
        };

        if own_home.as_deref() == Some(home.as_str()) {
            return Ok(None);
        }
        let normalized_url = match url_opt {
            Some(ref raw) => {
                crate::node::discovery_origin(raw).unwrap_or_else(|_| format!("https://{home}"))
            }
            None => format!("https://{home}"),
        };
        Ok(Some(ForeignHomePin {
            home_node_id: home,
            node_url: normalized_url,
            key_fingerprint: fp,
            peer_principal: principal,
        }))
    }

    /// Hydrates `directory/identity/<principal>` from `source-home/<peer_root>` when a verified
    /// foreign source pin arrived before `OwnContactSync` (or via `NativeDataOnly` pairing).
    pub(crate) fn hydrate_contact_from_stored_source(
        &self,
        peer_root: &str,
        principal: &str,
    ) -> Result<(), SdkError> {
        let Some((home, fingerprint)) =
            crate::client::foreign_manifest::stored_source(self, peer_root)?
        else {
            return Ok(());
        };
        let Some(identity) = self.account_db()?.client_record("identity", principal)? else {
            return Ok(());
        };
        if identity.get("contact_identity_commitment").and_then(Value::as_str) != Some(peer_root) {
            return Ok(());
        }
        let url = format!("https://{home}");
        self.pin_verified_contact_home_from_sibling(principal, &home, &url, &fingerprint)
    }

    /// Authenticates and applies a branch-signed foreign contact home pin from an active sibling.
    pub(crate) fn receive_own_contact_home_pin(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        if bytes.is_empty() || bytes.len() > MAX_SIGNED_RECORD_BYTES {
            return Err(refused("contact home pin record is empty or too large"));
        }
        let signed: SignedContactHomePin = ramflux_protocol::parse_i_json(bytes)
            .map_err(|_| refused("contact home pin record is not canonical JSON"))?;
        if ramflux_protocol::canonical_json_bytes(&signed)? != bytes {
            return Err(refused("contact home pin record is not canonical"));
        }
        if signed.schema != SIGNED_CONTACT_HOME_PIN_SCHEMA
            || signed.body.schema != CONTACT_HOME_PIN_BODY_SCHEMA
        {
            return Err(refused("contact home pin schema mismatch"));
        }
        let own_anchor = self.own_account_anchor()?;
        if source.root_commitment() != own_anchor
            || source.device_id() != signed.body.writer_device_id
        {
            return Err(refused("contact home pin writer does not match sender"));
        }
        let record =
            self.latest_own_custody_record(&own_anchor)?.ok_or(SdkError::NetworkingPending)?;
        let writer = record
            .body
            .devices
            .iter()
            .find(|device| {
                device.device_id == signed.body.writer_device_id
                    && device.device_epoch == signed.body.writer_device_epoch
                    && device.status == DeviceSetStatus::Active
            })
            .ok_or_else(|| refused("contact home pin writer is not active"))?;
        let certificate = writer
            .branch_certificate
            .as_ref()
            .ok_or_else(|| refused("contact home pin writer has no branch"))?;
        let signing_bytes = ramflux_protocol::signed_bytes(&signed.body)?;
        ramflux_crypto::verify_device_transport_signature(
            &signing_bytes,
            &signed.signature,
            &certificate.body.branch_signing_public_key,
        )?;

        if !crate::client::foreign_manifest::is_valid_source_root(&signed.body.peer_root)
            || signed.body.peer_root == own_anchor
        {
            return Err(refused("contact home pin peer root is invalid"));
        }
        let home = crate::client::recipient_home::node_id(Some(&signed.body.home_node_id))
            .ok_or_else(|| refused("contact home pin home_node_id is invalid"))?;
        let fingerprint =
            crate::client::recipient_home::require_card_fingerprint(&signed.body.key_fingerprint)
                .map_err(|_| refused("contact home pin fingerprint is invalid"))?;
        if fingerprint != signed.body.key_fingerprint {
            return Err(refused("contact home pin fingerprint must be lowercase hex"));
        }
        let node_url = crate::node::discovery_origin(&signed.body.node_url)
            .map_err(|_| refused("contact home pin node_url is invalid"))?;

        self.persist_received_contact_home_pin(
            source,
            ValidatedPin {
                peer_root: &signed.body.peer_root,
                peer_principal: signed.body.peer_principal.as_deref(),
                home: &home,
                node_url: &node_url,
                fingerprint: &fingerprint,
            },
        )
    }

    fn persist_received_contact_home_pin(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        pin: ValidatedPin<'_>,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        db.join_write(|| {
            if db.load_actor_state::<String>("account/node-id")?.as_deref() == Some(pin.home) {
                return Err(refused("contact home pin names own home"));
            }
            if let Some((stored_home, stored_fp)) =
                crate::client::foreign_manifest::stored_source(self, pin.peer_root)?
                && (stored_home != pin.home || stored_fp != pin.fingerprint)
            {
                return Err(refused("contact home pin conflicts with verified source"));
            }

            let mut candidate_principals = Vec::with_capacity(2);
            if let Some(principal) =
                crate::client::recipient_home::principal_for_commitment(self, pin.peer_root)?
            {
                candidate_principals.push(principal);
            }
            if let Some(principal) = pin.peer_principal
                && !principal.is_empty()
                && !candidate_principals.iter().any(|existing| existing == principal)
            {
                candidate_principals.push(principal.to_owned());
            }

            let mut matching_principals = Vec::with_capacity(candidate_principals.len());
            for principal in candidate_principals {
                let Some(identity) = db.client_record("identity", &principal)? else {
                    continue;
                };
                if identity.get("contact_identity_commitment").and_then(Value::as_str)
                    != Some(pin.peer_root)
                {
                    continue;
                }
                if let Some(existing_home) = identity.get("home_node_id").and_then(Value::as_str)
                    && existing_home != pin.home
                {
                    return Err(refused("contact home pin conflicts with existing identity home"));
                }
                if let Some(existing_fp) = identity
                    .get("node")
                    .and_then(|node| node.get("key_fingerprint"))
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    && !existing_fp.eq_ignore_ascii_case(pin.fingerprint)
                {
                    return Err(refused(
                        "contact home pin conflicts with existing identity fingerprint",
                    ));
                }
                matching_principals.push(principal);
            }

            self.remember_source_home_from_sibling(pin.peer_root, pin.home, pin.fingerprint)?;
            for principal in &matching_principals {
                self.pin_verified_contact_home_from_sibling(
                    principal,
                    pin.home,
                    pin.node_url,
                    pin.fingerprint,
                )
                .map_err(|error| match error {
                    SdkError::ContactInput(
                        crate::ContactReason::RootConflict
                        | crate::ContactReason::NodeFingerprintMismatch,
                    ) => refused("contact home pin conflicts with existing pin"),
                    other => other,
                })?;
            }

            self.note_device_seen(source)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::foreign_manifest::SenderManifestOrigin;
    use crate::client::native_test_support::{Fixture, TestResult};
    use crate::custody::layer_declaration::endorsed_for;
    use serde_json::json;

    type TestError = Box<dyn std::error::Error>;

    async fn paired_primary_and_secondary() -> Result<(Fixture, Fixture), TestError> {
        let primary = Fixture::new("home-pin-primary").await?;
        let mut secondary = Fixture::new("home-pin-secondary-temp").await?;

        let mut native = primary.manifest.custody.as_ref().ok_or("native")?.clone();
        let self_signer = primary.vault.primary_for_public_key(
            &native.publication.record.body.master_certificate.body.self_signing_public_key,
        )?;
        let now = crate::custody::network_now()?;
        let current =
            ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
        let signing_seed = zeroize::Zeroizing::new(ramflux_crypto::random_32()?);
        let sec_branch = ramflux_crypto::create_custody_device_branch(
            &primary.manifest.principal_id,
            "desktop-2",
            1,
            *signing_seed,
        );
        let agreement = ramflux_crypto::X25519KeyPair::from_seed(ramflux_crypto::random_32()?);
        let mut certificate = native.publication.record.body.devices[0]
            .branch_certificate
            .as_ref()
            .ok_or("branch")?
            .body
            .clone();
        certificate.device_id = "desktop-2".into();
        certificate.capabilities.retain(|c| c != "mobile_account_delete");
        certificate.branch_signing_public_key = sec_branch.hybrid_public_key()?;
        certificate.agreement_identity_public_key =
            ramflux_protocol::encode_base64url(&agreement.public);
        certificate.cert_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
        let message_layer =
            ramflux_crypto::custody::sign_enrollment_layer(&sec_branch, &certificate)?;
        native.publication.record = self_signer.enroll_device(
            &current,
            self_signer.certify_branch(certificate)?,
            message_layer,
            now,
        )?;

        let sec_ref = ramflux_protocol::custody::DeviceRef {
            account_anchor: primary.manifest.principal_commitment.clone(),
            device_id: "desktop-2".into(),
            device_epoch: 1,
        };
        let mut seeds = zeroize::Zeroizing::new([0; 64]);
        seeds[..32].copy_from_slice(signing_seed.as_ref());
        seeds[32..].copy_from_slice(&agreement.secret.to_bytes());
        let credentials = crate::custody::BranchCredentials::from_vault_seeds(
            &primary.manifest.principal_id,
            &sec_ref,
            &seeds,
        )?;
        let verified =
            ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
        let qualified =
            ramflux_crypto::RootQualifiedDeviceRef::from_custody_record(&verified, "desktop-2")?;
        native.devices.push(ramflux_protocol::custody::CustodyManifestDevice {
            message_layer: endorsed_for(&native.publication.record, &sec_ref),
            device_ref: sec_ref.clone(),
            target_delivery_id: qualified.storage_key().into(),
            prekey_bundle: serde_json::to_value(credentials.prekey_bundle()?)?,
        });
        let combined = crate::prekey::SdkDeviceManifestResponse::from_native((*native).clone())?;

        primary.client.observe_custody_manifest(
            &native,
            &primary.manifest.principal_commitment,
            now,
        )?;
        primary.client.persist_observed_identity_directory_now(&combined)?;
        primary.client.account_db()?.persist_actor_state("account/node-id", &"node-a")?;

        crate::custody::install_sibling_fixture(crate::custody::SiblingSetup {
            root: &secondary.root.0,
            id: "desktop-sibling",
            device: "desktop-2",
            record: native.publication.record.clone(),
            branch: &seeds,
            vault: secondary.vault.as_ref(),
            passphrase: b"test-sibling-passphrase",
            now,
        })?;
        secondary.manifest = combined.clone();
        secondary.client.born_v3_account = Some(Box::new(crate::custody::load_account(
            &secondary.root.0,
            "desktop-sibling",
            now,
        )?));
        secondary.client.device_branch = Some(sec_branch);
        secondary.client.observe_custody_manifest(
            &native,
            &primary.manifest.principal_commitment,
            now,
        )?;
        secondary.client.persist_observed_identity_directory_now(&combined)?;
        secondary.client.account_db()?.persist_actor_state("account/node-id", &"node-a")?;

        Ok((primary, secondary))
    }

    fn build_signed_pin_bytes(
        primary: &Fixture,
        peer_root: &str,
        peer_principal: Option<&str>,
        home_node_id: &str,
        node_url: &str,
        key_fingerprint: &str,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let native = primary.client.born_v3_account.as_deref().ok_or("born_v3")?;
        let local = native.local_device_id()?.to_owned();
        let epoch = native
            .record()
            .body
            .devices
            .iter()
            .find(|d| d.device_id == local)
            .and_then(|d| d.branch_certificate.as_ref())
            .ok_or("cert")?
            .body
            .device_epoch;
        let branch = primary.client.device_branch.as_ref().ok_or("branch")?;
        let body = ContactHomePinBody {
            schema: CONTACT_HOME_PIN_BODY_SCHEMA.to_owned(),
            peer_root: peer_root.to_owned(),
            peer_principal: peer_principal.map(str::to_owned),
            home_node_id: home_node_id.to_owned(),
            node_url: node_url.to_owned(),
            key_fingerprint: key_fingerprint.to_owned(),
            writer_device_id: local,
            writer_device_epoch: epoch,
        };
        let signature = ramflux_crypto::sign_protocol_object_with_device_branch(branch, &body)?;
        let signed = SignedContactHomePin {
            schema: SIGNED_CONTACT_HOME_PIN_SCHEMA.to_owned(),
            body,
            signature,
        };
        Ok(ramflux_protocol::canonical_json_bytes(&signed)?)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn foreign_contact_home_pin_syncs_to_sibling_and_fails_closed_on_tamper_or_conflict()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let (primary, secondary) = paired_primary_and_secondary().await?;
            let foreign = Fixture::new("foreign-peer-node-b").await?;
            let peer_root = foreign.manifest.principal_commitment.clone();
            let peer_principal = foreign.manifest.principal_id.clone();
            let fp_b = "b".repeat(64);
            let fp_c = "c".repeat(64);

            // 1. Primary adds foreign friend on `node-b` via verified card home pin + friend link.
            primary.client.persist_observed_identity_directory_now(&foreign.manifest)?;
            primary.client.pin_verified_card_home(
                &peer_principal,
                "node-b",
                "https://node-b.example.org",
                &fp_b,
            )?;
            primary.client.establish_friend_link(
                "link-foreign-1",
                &primary.manifest.principal_commitment,
                &peer_root,
            )?;
            primary.client.stage_own_contact(&foreign.manifest, "link-foreign-1")?;

            assert_eq!(
                crate::client::foreign_manifest::stored_source(&primary.client, &peer_root)?,
                Some(("node-b".into(), fp_b.clone()))
            );
            assert!(primary.client.account_db()?.actor_state_usage("own-device/send/")?.0 >= 2);

            // 2. Simulate secondary receiving `OwnContactSync` BEFORE the signed home-pin packet.
            let link = primary.client.account_db()?.friend_link("link-foreign-1")?;
            secondary.client.receive_generated_own_contact(&g::OwnContactSync {
                manifest: Some(g::NativeDeviceManifest::try_from(&foreign.manifest)?),
                link: Some(super::super::generated::generated_link(&link)),
                ..Default::default()
            })?;
            assert_eq!(
                crate::client::recipient_home::foreign_target(&secondary.client, &peer_root)?,
                None
            );

            let primary_ref = primary.client.owned_device_identity()?;
            let valid_bytes = build_signed_pin_bytes(
                &primary,
                &peer_root,
                Some(&peer_principal),
                "node-b",
                "https://node-b.example.org",
                &fp_b,
            )?;

            // 3. Negative Control A: Tampered signature / mutated home_node_id MUST fail closed!
            let mut tampered_json: serde_json::Value = serde_json::from_slice(&valid_bytes)?;
            tampered_json["body"]["home_node_id"] = json!("evil.example.org");
            let tampered_bytes = ramflux_protocol::canonical_json_bytes(&tampered_json)?;
            assert!(
                secondary
                    .client
                    .receive_device_label(
                        &primary_ref,
                        &g::OwnDeviceLabel { signed_record_json: tampered_bytes },
                    )
                    .is_err(),
                "tampered home_node_id without valid branch signature must fail closed"
            );
            assert_eq!(
                crate::client::foreign_manifest::stored_source(&secondary.client, &peer_root)?,
                None
            );

            // 4. Negative Control B: Validly signed packet naming own home (`node-a`) MUST fail!
            let own_home_spoof = build_signed_pin_bytes(
                &primary,
                &peer_root,
                Some(&peer_principal),
                "node-a",
                "https://node-a.example.org",
                &"a".repeat(64),
            )?;
            assert!(
                secondary
                    .client
                    .receive_device_label(
                        &primary_ref,
                        &g::OwnDeviceLabel { signed_record_json: own_home_spoof },
                    )
                    .is_err(),
                "foreign home-pin packet naming own home must fail closed"
            );

            // 5. Positive: Validly signed foreign home-pin packet applies on secondary.
            secondary.client.receive_device_label(
                &primary_ref,
                &g::OwnDeviceLabel { signed_record_json: valid_bytes },
            )?;
            assert_eq!(
                crate::client::recipient_home::pin_choice(&secondary.client, &peer_root, None)?,
                Some("node-b".into())
            );
            assert_eq!(
                crate::client::recipient_home::foreign_target(&secondary.client, &peer_root)?,
                Some("node-b".into())
            );
            assert_eq!(
                secondary.client.pinned_manifest_origin(&peer_root)?,
                SenderManifestOrigin::Remote { home: "node-b".into(), fingerprint: fp_b.clone() }
            );
            let sec_identity = secondary
                .client
                .account_db()?
                .client_record("identity", &peer_principal)?
                .ok_or("secondary identity")?;
            assert_eq!(sec_identity["home_node_id"], "node-b");
            assert_eq!(sec_identity["node"]["key_fingerprint"], fp_b);

            // 6. Negative Control C: Conflicting pin for an already-pinned peer MUST fail closed!
            let conflicting_bytes = build_signed_pin_bytes(
                &primary,
                &peer_root,
                Some(&peer_principal),
                "node-c",
                "https://node-c.example.org",
                &fp_c,
            )?;
            assert!(
                secondary
                    .client
                    .receive_device_label(
                        &primary_ref,
                        &g::OwnDeviceLabel { signed_record_json: conflicting_bytes },
                    )
                    .is_err(),
                "conflicting foreign home pin must fail closed"
            );
            assert_eq!(
                secondary.client.pinned_manifest_origin(&peer_root)?,
                SenderManifestOrigin::Remote { home: "node-b".into(), fingerprint: fp_b }
            );
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn home_pin_before_own_contact_hydrates_nudges_retries_and_preserves_lookup_source()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let (primary, secondary) = paired_primary_and_secondary().await?;
            let foreign = Fixture::new("foreign-peer-reverse-order").await?;
            let peer_root = foreign.manifest.principal_commitment.clone();
            let peer_principal = foreign.manifest.principal_id.clone();
            let fp_b = "d".repeat(64);
            let now = crate::time::now_unix_timestamp();

            // Park a bounded retry entry on secondary in future backoff (`now + 2`).
            let sec_db = secondary.client.account_db()?;
            let packet = serde_json::to_vec(&json!({
                "inbox_seq": 7,
                "target_delivery_id": "d",
                "envelope": { "created_at": now, "ttl": 600 }
            }))?;
            assert!(sec_db.set_verified_inbox_failure_policy(
                "parked-before-pin",
                &packet,
                ramflux_storage::InboxFailurePolicy {
                    verified_source: None,
                    trusted: false,
                    dependency: ("manifest", peer_root.as_str()),
                    at: now,
                },
            )?);
            assert_eq!(sec_db.defer_inbox_entry("parked-before-pin", &packet, now)?, 1);
            assert!(
                sec_db.due_inbox_retry_rows(now)?.is_empty(),
                "retry row starts in future backoff before pin arrives"
            );

            // 1. Reverse arrival order: secondary receives signed home-pin BEFORE `OwnContactSync`.
            let primary_ref = primary.client.owned_device_identity()?;
            let pin_bytes = build_signed_pin_bytes(
                &primary,
                &peer_root,
                Some(&peer_principal),
                "node-b",
                "https://node-b.example.org",
                &fp_b,
            )?;
            secondary.client.receive_device_label(
                &primary_ref,
                &g::OwnDeviceLabel { signed_record_json: pin_bytes },
            )?;
            assert_eq!(
                sec_db.due_inbox_retry_rows(crate::time::now_unix_timestamp())?.len(),
                1,
                "recording verified source-home pin must nudge parked inbox retries immediately"
            );

            // Now `OwnContactSync` lands on secondary -> `apply_own_contact` hydrates `identity`
            // while keeping accepted sibling-replicated contacts immutable (`"card"`), and
            // `pin_verified_contact_home` on primary preserves explicit `"lookup"` provenance.
            primary.client.persist_observed_identity_directory_now(&foreign.manifest)?;
            primary.client.mark_lookup_root(&peer_principal)?;
            primary.client.pin_verified_contact_home(
                &peer_principal,
                "node-b",
                "https://node-b.example.org",
                &fp_b,
            )?;
            let pri_identity = primary
                .client
                .account_db()?
                .client_record("identity", &peer_principal)?
                .ok_or("primary identity")?;
            assert_eq!(pri_identity["root_source"], "lookup");

            primary.client.establish_friend_link(
                "link-reverse-1",
                &primary.manifest.principal_commitment,
                &peer_root,
            )?;
            let link = primary.client.account_db()?.friend_link("link-reverse-1")?;
            secondary.client.receive_generated_own_contact(&g::OwnContactSync {
                manifest: Some(g::NativeDeviceManifest::try_from(&foreign.manifest)?),
                link: Some(super::super::generated::generated_link(&link)),
                ..Default::default()
            })?;
            let hydrated = sec_db.client_record("identity", &peer_principal)?.ok_or("hydrated")?;
            assert_eq!(hydrated["home_node_id"], "node-b");
            assert_eq!(hydrated["node"]["key_fingerprint"], fp_b);
            assert_eq!(hydrated["root_source"], "card");
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn same_home_conflict_preserves_atomicity_and_obsolete_snapshot_restores_friend_link()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let (primary, secondary) = paired_primary_and_secondary().await?;
            let primary_ref = primary.client.owned_device_identity()?;
            let fp_a = "a".repeat(64);
            let fp_b = "e".repeat(64);

            // 1. Negative Control D (Atomicity & GeneratedRefused): `same_home_peer` is already
            // pinned to `node-a` on secondary (`stored_source == None`). A signed foreign pin for
            // `node-b` MUST return deterministic `GeneratedRefused` AND leave SQLite state intact!
            let same_home_peer = Fixture::new("same-home-conflict-peer").await?;
            let same_root = same_home_peer.manifest.principal_commitment.clone();
            let same_principal = same_home_peer.manifest.principal_id.clone();
            secondary.client.persist_observed_identity_directory_now(&same_home_peer.manifest)?;
            secondary.client.pin_verified_card_home(
                &same_principal,
                "node-a",
                "https://node-a.example.org",
                &fp_a,
            )?;
            assert_eq!(
                crate::client::foreign_manifest::stored_source(&secondary.client, &same_root)?,
                None
            );

            let conflict_pin = build_signed_pin_bytes(
                &primary,
                &same_root,
                Some(&same_principal),
                "node-b",
                "https://node-b.example.org",
                &fp_b,
            )?;
            let err = secondary
                .client
                .receive_device_label(
                    &primary_ref,
                    &g::OwnDeviceLabel { signed_record_json: conflict_pin },
                )
                .expect_err("test: foreign pin conflicting with same-home identity must fail");
            assert!(
                matches!(err, SdkError::GeneratedRefused { .. }),
                "conflict must classify as deterministic GeneratedRefused, got {err:?}"
            );
            assert_eq!(
                crate::client::foreign_manifest::stored_source(&secondary.client, &same_root)?,
                None,
                "failed conflict must not leave partial source-home row behind"
            );
            assert_eq!(
                crate::client::recipient_home::pinned_home(&secondary.client, &same_principal)?,
                Some("node-a".into())
            );

            // 2. Obsolete snapshot hydration + missing/mismatched `identity` guards:
            // (a) `obs_pin` arrives on secondary before `obs_peer` is in `directory/identity`;
            // (b) `hydrate_contact_from_stored_source` is a clean no-op on absent or mismatched
            //     `identity` rows (never failing with `UnknownPrincipal` or touching other roots);
            // (c) secondary observes `obs_peer` at newer epoch (`directory_snapshot_is_obsolete`
            //     for `stale_manifest` is `true`);
            // (d) `OwnContactSync` carrying `stale_manifest` skips overwriting the newer 2-device
            //     directory while hydrating `home_node_id = "node-b"` and restoring `link-obs-1`!
            let mut obs_peer = Fixture::new("obsolete-snapshot-foreign-peer").await?;
            let stale_manifest = obs_peer.manifest.clone();
            let _ = obs_peer.enroll_sibling("obs-sib", "second").await?;
            let obs_root = obs_peer.manifest.principal_commitment.clone();
            let obs_principal = obs_peer.manifest.principal_id.clone();

            let obs_pin = build_signed_pin_bytes(
                &primary,
                &obs_root,
                Some(&obs_principal),
                "node-b",
                "https://node-b.example.org",
                &fp_b,
            )?;
            secondary.client.receive_device_label(
                &primary_ref,
                &g::OwnDeviceLabel { signed_record_json: obs_pin },
            )?;
            secondary.client.hydrate_contact_from_stored_source(&obs_root, "absent-principal")?;
            secondary.client.hydrate_contact_from_stored_source(&obs_root, &same_principal)?;
            assert_eq!(
                crate::client::recipient_home::pinned_home(&secondary.client, &same_principal)?,
                Some("node-a".into())
            );

            secondary.client.persist_observed_identity_directory_now(&obs_peer.manifest)?;
            assert!(secondary.client.directory_snapshot_is_obsolete(&stale_manifest)?);

            primary.client.persist_observed_identity_directory_now(&stale_manifest)?;
            primary.client.establish_friend_link(
                "link-obs-1",
                &primary.manifest.principal_commitment,
                &obs_root,
            )?;
            let link = primary.client.account_db()?.friend_link("link-obs-1")?;
            secondary.client.receive_generated_own_contact(&g::OwnContactSync {
                manifest: Some(g::NativeDeviceManifest::try_from(&stale_manifest)?),
                link: Some(super::super::generated::generated_link(&link)),
                ..Default::default()
            })?;
            assert_eq!(secondary.client.account_db()?.friend_link("link-obs-1")?.state, "accepted");
            assert_eq!(
                crate::client::recipient_home::foreign_target(&secondary.client, &obs_root)?,
                Some("node-b".into())
            );
            let obs_identity = secondary
                .client
                .account_db()?
                .client_record("identity", &obs_principal)?
                .ok_or("obs identity")?;
            assert_eq!(obs_identity["home_node_id"], "node-b");
            assert_eq!(obs_identity["devices"].as_array().map(Vec::len), Some(2));
            Ok(())
        })
        .await?
    }
}
