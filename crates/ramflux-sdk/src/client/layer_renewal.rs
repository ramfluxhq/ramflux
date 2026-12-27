// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Primary side of secondary layer renewal (SECONDARY-LAYER-01).
//!
//! A secondary device sends its own branch-signed declaration to the current primary over the
//! authenticated own-device Control. The primary authenticates it against the current roster
//! and stores one pending request for the layer-publish courier. Receipt never publishes.
use crate::SdkError;
use crate::bus::couriers::layer_publish::renewal_due;
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::DeviceSetStatus;
use ramflux_protocol::canonical_json_bytes;
use ramflux_protocol::custody::{DeviceRef, SignedLayerDeclaration};
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};

/// Pending request held per exact account/device/epoch until the courier endorses it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct PendingLayerRenewal {
    pub(crate) declaration_sequence: u64,
    pub(crate) digest: [u8; 32],
    pub(crate) signed: SignedLayerDeclaration,
}

/// Actor-state key for the one pending request of one exact device epoch.
pub(crate) fn pending_key(device: &DeviceRef) -> String {
    format!(
        "layer-renewal/pending/{}/{}/{}",
        device.account_anchor, device.device_id, device.device_epoch
    )
}

/// Actor-state key for a branch-verified renewal observed directly from an active own-account
/// sibling while the primary device may be offline (`layer-renewal/pending/*` remains primary-only).
pub(crate) fn observed_key(device: &DeviceRef) -> String {
    format!(
        "layer-renewal/observed/{}/{}/{}",
        device.account_anchor, device.device_id, device.device_epoch
    )
}

impl super::RamfluxClient {
    /// Select the fresher verified own authority between the cached directory head and the
    /// unlock-time `BornAccount` snapshot so newly enrolled siblings or endorsements observed on
    /// the wire are recognized before `adopt_own_authority` replaces `born_v3_account`.
    fn freshest_own_authority(
        &self,
        own_anchor: &str,
        born: &crate::custody::BornAccount,
        now: u64,
    ) -> Result<ramflux_crypto::custody::VerifiedRecord, SdkError> {
        if born.authority_blocked() {
            return Err(SdkError::CustodyForkFenced);
        }
        if born.branch_pending() {
            return Err(refused("own layer renewal local branch pending"));
        }
        if let Some(directory) = self.current_custody_authority(own_anchor, now)?
            && directory.envelope().body.device_set_epoch >= born.record().body.device_set_epoch
        {
            return Ok(directory);
        }
        Ok(born.verified().clone())
    }

    /// Authenticate and store one renewal request. The current primary stages `pending_key` for
    /// the `layer-publish` courier; non-primary active siblings also verify the sender's hybrid
    /// branch signature against the freshest verified roster certificate and record monotonic layer
    /// upgrades under `observed_key` so online secondaries converge even while primary is offline.
    /// # Errors
    /// Refuses a request whose sender, epochs, roster endorsement, lease, sequence or
    /// signature does not match the current authority.
    pub(crate) fn receive_own_layer_renewal(
        &self,
        source: &RootQualifiedDeviceRef,
        renewal: &g::OwnLayerRenewal,
    ) -> Result<(), SdkError> {
        let own_anchor = self.own_account_anchor()?;
        if source.root_commitment() != own_anchor {
            return Err(refused("own layer renewal sender mismatch"));
        }
        let born = self.born_v3_account.as_deref().ok_or(SdkError::NetworkingPending)?;
        let now = crate::custody::network_now()?;
        let verified = self.freshest_own_authority(&own_anchor, born, now)?;
        let record = verified.envelope();
        let primary = &record.body.master_certificate.body.primary_device_ref;
        let is_primary = born.local_device_id()? == primary.device_id;
        let primary_named = renewal.primary.as_ref().is_some_and(|reference| {
            reference.account_anchor == own_anchor
                && reference.device_id == primary.device_id
                && reference.device_epoch == primary.device_epoch
        });
        if !primary_named {
            return Ok(());
        }
        let bytes = renewal.signed_declaration_json.as_slice();
        let signed: SignedLayerDeclaration = ramflux_protocol::parse_i_json(bytes)
            .map_err(|_| refused("own layer renewal declaration malformed"))?;
        if canonical_json_bytes(&signed)? != bytes {
            return Err(refused("own layer renewal declaration is not canonical"));
        }
        let declaration = &signed.declaration;
        let db = self.account_db()?;
        let sender_epoch =
            db.client_device_record(source)?.and_then(|entry| entry["device_epoch"].as_u64());
        if declaration.device.account_anchor != own_anchor
            || declaration.device.device_id != source.device_id()
            || Some(declaration.device.device_epoch) != sender_epoch
        {
            return Err(refused("own layer renewal sender mismatch"));
        }
        if now >= declaration.expires_at {
            return if is_primary {
                Err(refused("own layer renewal declaration expired"))
            } else {
                Ok(())
            };
        }
        verified
            .exact_capability_window(&declaration.device, "message", now)
            .map_err(|_| refused("own layer renewal device not active"))?;
        let row = record
            .body
            .devices
            .iter()
            .find(|device| {
                device.device_id == declaration.device.device_id
                    && device.device_epoch == declaration.device.device_epoch
                    && device.status == DeviceSetStatus::Active
            })
            .ok_or_else(|| refused("own layer renewal device not active"))?;
        let certificate = row
            .branch_certificate
            .as_ref()
            .ok_or_else(|| refused("own layer renewal has no branch"))?;
        ramflux_crypto::custody::verify_enrollment_layer(certificate, &signed, now)
            .map_err(|_| refused("own layer renewal declaration rejected"))?;
        persist_verified_own_layer_renewal(
            db,
            born,
            row.message_layer.as_ref(),
            signed,
            *blake3::hash(bytes).as_bytes(),
            is_primary,
        )
    }

    /// Look up any verified strictly-newer sibling renewal observed directly over own-device
    /// Control for `device_id` on this account's current active branch certificate at `now`.
    pub(crate) fn observed_own_sibling_layer_window(
        &self,
        roster: &crate::client::identity_authority::VerifiedLayerRoster,
        device_id: &str,
        now: u64,
    ) -> Option<(u32, u64, u64)> {
        if self.own_account_anchor().ok().as_deref() != Some(roster.account_anchor()) {
            return None;
        }
        let auth = roster.authorize_message_device(device_id, now)?;
        let cert = &auth.certificate.body;
        let device_ref = DeviceRef {
            account_anchor: cert.account_anchor.clone(),
            device_id: cert.device_id.clone(),
            device_epoch: cert.device_epoch,
        };
        let observed = self
            .account_db()
            .ok()?
            .load_actor_state::<PendingLayerRenewal>(&observed_key(&device_ref))
            .ok()??;
        ramflux_crypto::custody::verify_enrollment_layer(auth.certificate, &observed.signed, now)
            .ok()?;
        let endorsed_seq = roster
            .device(device_id)
            .and_then(|d| d.message_layer.as_ref())
            .map_or(0, |s| s.declaration.declaration_sequence);
        let endorsed_layer = auth.endorsed_layer.map_or(0, |(layer, _, _)| layer);
        if observed.declaration_sequence <= endorsed_seq
            || observed.signed.declaration.max_layer < endorsed_layer
        {
            return None;
        }
        let (lease_from, lease_until) = auth.lease_window?;
        let valid_from = observed.signed.declaration.issued_at.max(lease_from);
        let valid_until = lease_until;
        (valid_from <= now && now <= valid_until).then_some((
            observed.signed.declaration.max_layer,
            valid_from,
            valid_until,
        ))
    }
}

fn persist_verified_own_layer_renewal(
    db: &ramflux_storage::AccountDb,
    born: &crate::custody::BornAccount,
    endorsed: Option<&SignedLayerDeclaration>,
    signed: SignedLayerDeclaration,
    digest: [u8; 32],
    is_primary: bool,
) -> Result<(), SdkError> {
    let declaration = &signed.declaration;
    let endorsed_max_layer = endorsed.map_or(0, |item| item.declaration.max_layer);
    if !is_primary && declaration.max_layer < endorsed_max_layer {
        return Err(refused("own layer renewal cannot downgrade endorsed max_layer"));
    }
    let retained = born.retained_layer_sequence(&declaration.device)?;
    let current = endorsed.map_or(0, |item| item.declaration.declaration_sequence).max(retained);
    if declaration.declaration_sequence < current
        || (declaration.declaration_sequence == current && endorsed != Some(&signed))
    {
        return Err(refused("own layer renewal sequence is not newer"));
    }
    if declaration.declaration_sequence == current {
        return Ok(());
    }
    let p_key = pending_key(&declaration.device);
    let o_key = observed_key(&declaration.device);
    let sequence = declaration.declaration_sequence;
    let max_layer = declaration.max_layer;
    db.write_transaction(|| {
        if is_primary {
            if let Some(old) = db.load_actor_state::<PendingLayerRenewal>(&p_key)? {
                if sequence < old.declaration_sequence
                    || (sequence == old.declaration_sequence && old.digest != digest)
                {
                    return Err(refused("own layer renewal conflicts with a pending request"));
                }
                if sequence == old.declaration_sequence {
                    return Ok(());
                }
            }
            db.persist_actor_state(
                &p_key,
                &PendingLayerRenewal {
                    declaration_sequence: sequence,
                    digest,
                    signed: signed.clone(),
                },
            )?;
        }
        if max_layer >= endorsed_max_layer {
            if let Some(old) = db.load_actor_state::<PendingLayerRenewal>(&o_key)? {
                if sequence < old.declaration_sequence
                    || (sequence == old.declaration_sequence && old.digest != digest)
                {
                    return Err(refused(
                        "own layer renewal conflicts with an observed sibling renewal",
                    ));
                }
                if max_layer < old.signed.declaration.max_layer {
                    return if is_primary {
                        Ok(())
                    } else {
                        Err(refused(
                            "own layer renewal cannot downgrade observed sibling max_layer",
                        ))
                    };
                }
                if sequence == old.declaration_sequence {
                    return Ok(());
                }
            }
            db.persist_actor_state(
                &o_key,
                &PendingLayerRenewal { declaration_sequence: sequence, digest, signed },
            )?;
        }
        Ok(())
    })
}

/// Own-copy identity domain of one renewal Control (the complete body is hashed).
const RENEWAL_DOMAIN: &str = "ramflux.sdk.own_layer_renewal.v1";
/// Validity of one renewal declaration (24 h, or the integration lease).
const RENEWAL_MAX_VALIDITY: u64 = crate::bus::couriers::layer_publish::DECLARATION_VALIDITY_SECONDS;

/// Actor-state key of the latest renewal this secondary issued for one exact device epoch.
pub(crate) fn issued_key(device: &DeviceRef) -> String {
    format!(
        "layer-renewal/issued/{}/{}/{}",
        device.account_anchor, device.device_id, device.device_epoch
    )
}

impl super::RamfluxClient {
    /// Secondary send half. Signs a fresh branch declaration when the endorsed one is absent,
    /// expired, capability-stale or half elapsed, unless a newer issued one is still in flight.
    /// The issuance high-water and the own-device Control outbox row commit together.
    /// # Errors
    /// Typed refusal when the branch cannot be used or the certificate lease cannot carry a
    /// declaration. Primary devices return without work.
    pub(crate) fn stage_own_layer_renewal(&self, now: u64) -> Result<(), SdkError> {
        let born = self.born_v3_account.as_deref().ok_or(SdkError::NetworkingPending)?;
        let record = born.record();
        let primary = &record.body.master_certificate.body.primary_device_ref;
        let local = born.local_device_id()?;
        if primary.device_id == local {
            return Ok(());
        }
        let row = record
            .body
            .devices
            .iter()
            .find(|device| device.device_id == local && device.status == DeviceSetStatus::Active)
            .ok_or(SdkError::NetworkingPending)?;
        let certificate = row.branch_certificate.as_ref().ok_or(SdkError::NetworkingPending)?;
        let device = DeviceRef {
            account_anchor: record.body.account_anchor.clone(),
            device_id: local.to_owned(),
            device_epoch: certificate.body.device_epoch,
        };
        let db = self.account_db()?;
        let key = issued_key(&device);
        let issued = db.load_actor_state::<PendingLayerRenewal>(&key)?;
        let endorsed_sequence =
            row.message_layer.as_ref().map_or(0, |signed| signed.declaration.declaration_sequence);
        let issued_out_of_window = issued.as_ref().is_some_and(|issued| {
            issued.signed.declaration.issued_at < certificate.body.not_before
                || issued.signed.declaration.expires_at > certificate.body.expires_at
        });
        if let Some(issued) = &issued
            && issued.declaration_sequence > endorsed_sequence
            && issued.signed.declaration.issued_at >= certificate.body.not_before
            && issued.signed.declaration.expires_at <= certificate.body.expires_at
            && !renewal_due(Some(&issued.signed), now)
        {
            return Ok(());
        }
        if !issued_out_of_window && !renewal_due(row.message_layer.as_ref(), now) {
            return Ok(());
        }
        let retained = born.retained_layer_sequence(&device)?;
        let sequence = issued
            .as_ref()
            .map_or(0, |issued| issued.declaration_sequence)
            .max(endorsed_sequence)
            .max(retained)
            .checked_add(1)
            .ok_or(SdkError::NetworkingPending)?;
        let expires_at = now.saturating_add(RENEWAL_MAX_VALIDITY).min(certificate.body.expires_at);
        if now < certificate.body.not_before || expires_at <= now {
            return Err(refused("own layer renewal has no usable certificate lease"));
        }
        let branch = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let signed = crate::custody::layer_declaration::candidate(
            branch,
            device.clone(),
            ramflux_protocol::message::registry::COMPILED_LAYER,
            sequence,
            now,
            expires_at,
        )?;
        ramflux_crypto::custody::verify_enrollment_layer(certificate, &signed, now)
            .map_err(|_| refused("own layer renewal declaration rejected"))?;
        let bytes = canonical_json_bytes(&signed)?;
        let renewal = g::OwnLayerRenewal {
            primary: Some(g::QualifiedDevice {
                account_anchor: primary.account_anchor.clone(),
                device_id: primary.device_id.clone(),
                device_epoch: primary.device_epoch,
            }),
            signed_declaration_json: bytes.clone(),
        };
        let control = crate::client::generated_control::control_from_payload(
            g::control::Payload::OwnLayerRenewal(renewal),
        )?;
        let body = prost::Message::encode_to_vec(&control);
        let id = ramflux_protocol::hash_base64url(RENEWAL_DOMAIN, &body);
        let pending = PendingLayerRenewal {
            declaration_sequence: sequence,
            digest: *blake3::hash(&bytes).as_bytes(),
            signed,
        };
        db.join_write(|| {
            db.persist_actor_state(&key, &pending)?;
            crate::bus::own_device_copy::stage(
                self,
                crate::client::own_device_copy::OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::Control,
                    id: &id,
                    created_at: i64::try_from(now).unwrap_or(i64::MAX),
                    conversation: "own-layer-renewal",
                    body: &body,
                },
                None,
            )
        })
    }
}

impl super::RamfluxClient {
    /// True while this secondary has issued a renewal that the endorsed row does not yet carry.
    pub(crate) fn own_layer_renewal_in_flight(&self) -> Result<bool, SdkError> {
        let born = self.born_v3_account.as_deref().ok_or(SdkError::NetworkingPending)?;
        let record = born.record();
        let local = born.local_device_id()?;
        let Some(row) =
            record.body.devices.iter().find(|device| {
                device.device_id == local && device.status == DeviceSetStatus::Active
            })
        else {
            return Ok(false);
        };
        let Some(certificate) = row.branch_certificate.as_ref() else { return Ok(false) };
        let device = DeviceRef {
            account_anchor: record.body.account_anchor.clone(),
            device_id: local.to_owned(),
            device_epoch: certificate.body.device_epoch,
        };
        let issued =
            self.account_db()?.load_actor_state::<PendingLayerRenewal>(&issued_key(&device))?;
        let endorsed =
            row.message_layer.as_ref().map_or(0, |signed| signed.declaration.declaration_sequence);
        Ok(issued.is_some_and(|issued| issued.declaration_sequence > endorsed))
    }
}

fn refused(message: &str) -> SdkError {
    SdkError::LocalBus(message.into())
}
