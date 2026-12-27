// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! P04-verified custody roster. Layer declarations exist only after `verify_native_authority`.
use super::invalid;
use crate::SdkError;
use crate::prekey::SdkDeviceManifestResponse;
use ramflux_crypto::custody::VerifiedRecord;
use ramflux_protocol::custody::Device;

/// Active `"message"`-authorized device entry with exact non-skewed lease bounds for layer uplift.
pub(crate) struct AuthorizedLayerDevice<'a> {
    pub certificate:
        &'a ramflux_protocol::custody::Envelope<ramflux_protocol::custody::BranchCertificate>,
    pub lease_window: Option<(u64, u64)>,
    pub endorsed_layer: Option<(u32, u64, u64)>,
}

/// Directory roster whose nested signatures and layer bounds have passed P04.
///
/// The only constructor from directory bytes is [`Self::verify`]. An unverified
/// [`SdkDeviceManifestResponse`] cannot manufacture this type.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedLayerRoster {
    record: VerifiedRecord,
}

impl VerifiedLayerRoster {
    /// Run the P04 `verify_manifest` native-authority path.
    ///
    /// # Errors
    /// Rejects legacy unsigned directories and any record `verify_native_authority` refuses,
    /// including a swapped branch key, a validity window above 24 h, a forged layer
    /// signature, and a foreign or wrong-epoch declaration.
    pub(crate) fn verify(manifest: &SdkDeviceManifestResponse, now: u64) -> Result<Self, SdkError> {
        let native =
            manifest.custody.as_ref().ok_or_else(|| invalid("legacy unsigned directory"))?;
        let record = super::custody_directory::verify_native_authority(
            native,
            &manifest.principal_commitment,
            now,
        )?;
        Ok(Self { record })
    }

    /// Wrap a record that already came from P04 `verify_record` / `verify_publication`.
    #[must_use]
    pub(crate) fn from_verified(record: VerifiedRecord) -> Self {
        Self { record }
    }

    #[must_use]
    pub(crate) fn account_anchor(&self) -> &str {
        &self.record.envelope().body.account_anchor
    }

    /// Authorize `device_id` for `"message"` at `now` (preserving 300 s clock-skew tolerance for
    /// active device membership) while clamping its endorsed `(max_layer, valid_from, valid_until)`
    /// window to the exact non-skewed branch + human custodian `"register"` lease bounds.
    #[must_use]
    pub(crate) fn authorize_message_device(
        &self,
        device_id: &str,
        now: u64,
    ) -> Option<AuthorizedLayerDevice<'_>> {
        let body = &self.record.envelope().body;
        let entry = body.devices.iter().find(|row| row.device_id == device_id)?;
        let reference = ramflux_protocol::custody::DeviceRef {
            account_anchor: body.account_anchor.clone(),
            device_id: entry.device_id.clone(),
            device_epoch: entry.device_epoch,
        };
        let lease_window = self.record.exact_capability_bounds(&reference, "message", now).ok()?;
        let certificate = entry.branch_certificate.as_ref()?;
        let endorsed_layer = lease_window.zip(entry.message_layer.as_ref()).and_then(
            |((lease_from, lease_until), signed)| {
                let valid_from = signed.declaration.issued_at.max(lease_from);
                let valid_until = lease_until;
                (valid_from <= valid_until).then_some((
                    signed.declaration.max_layer,
                    valid_from,
                    valid_until,
                ))
            },
        );
        Some(AuthorizedLayerDevice { certificate, lease_window, endorsed_layer })
    }

    /// Every device that holds a current `message` lease in this record, with the keys the
    /// signed branch certificate names and the layer its endorsed declaration grants across the
    /// active branch certificate lease once `declaration.issued_at <= now`.
    /// A device whose declaration is absent or future-dated has layer 0.
    #[must_use]
    pub(crate) fn media_devices(&self, now: u64) -> Vec<VerifiedMediaDevice> {
        let body = &self.record.envelope().body;
        body.devices
            .iter()
            .filter_map(|entry| {
                let auth = self.authorize_message_device(&entry.device_id, now)?;
                let certificate = &auth.certificate.body;
                let layer = auth
                    .endorsed_layer
                    .filter(|(_, valid_from, valid_until)| {
                        *valid_from <= now && now <= *valid_until
                    })
                    .map_or(0, |(max_layer, _, _)| max_layer);
                Some(VerifiedMediaDevice {
                    account_anchor: body.account_anchor.clone(),
                    device_id: entry.device_id.clone(),
                    device_epoch: entry.device_epoch,
                    signing_public: decode_signing_key(&certificate.branch_signing_public_key)?,
                    agreement_public: decode_key(&certificate.agreement_identity_public_key)?,
                    layer,
                })
            })
            .collect()
    }

    #[must_use]
    pub(crate) fn device(&self, device_id: &str) -> Option<&Device> {
        self.record.envelope().body.devices.iter().find(|row| row.device_id == device_id)
    }
}

/// One device of a verified record that may be a media target.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedMediaDevice {
    pub account_anchor: String,
    pub device_id: String,
    pub device_epoch: u64,
    pub signing_public: Box<[u8]>,
    pub agreement_public: [u8; 32],
    pub layer: u32,
}

fn decode_signing_key(text: &str) -> Option<Box<[u8]>> {
    Some(
        ramflux_crypto::custody::HybridVerifyingKey::from_base64url(text)
            .ok()?
            .as_bytes()
            .as_slice()
            .into(),
    )
}

fn decode_key(text: &str) -> Option<[u8; 32]> {
    ramflux_protocol::decode_base64url(text).ok()?.try_into().ok()
}
