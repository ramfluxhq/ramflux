// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native directory documents retain canonical bytes and their native authority checks.
use super::{g, invalid};
use crate::{
    RamfluxClient, SdkError,
    prekey::{SdkDeviceManifestEntry, SdkDeviceManifestResponse},
};
use prost::Message as _;
use serde::{Serialize, de::DeserializeOwned};

impl RamfluxClient {
    /// Map all native manifest fields, retaining canonical signed native documents.
    /// Verifies against existing trusted account material without importing keys.
    /// # Errors
    /// Rejects invalid native authority, inconsistent projections or delivery caps.
    pub fn encode_generated_task_manifest(
        &self,
        native: &SdkDeviceManifestResponse,
    ) -> Result<Vec<u8>, SdkError> {
        if native.custody.is_none()
            && native.devices.iter().any(|device| device.message_layer.is_some())
        {
            return Err(invalid("message-layer declaration requires native custody evidence"));
        }
        let generated = g::NativeDeviceManifest::try_from(native)?;
        let bytes = generated.encode_to_vec();
        self.decode_generated_task_manifest(&bytes, &native.principal_id)?;
        Ok(bytes)
    }

    /// Decode canonical generated directory fields and verify unchanged native
    /// evidence against the existing trusted root. Never installs supplied keys.
    /// # Errors
    /// Rejects noncanonical/unsupported bytes, wrong principal/root, invalid native
    /// signatures, mixed custody projections, missing bundles or delivery caps.
    pub fn decode_generated_task_manifest(
        &self,
        bytes: &[u8],
        expected_principal: &str,
    ) -> Result<SdkDeviceManifestResponse, SdkError> {
        super::super::check_delivery_size(bytes.len())?;
        if g::validation::scan_message("NativeDeviceManifest", bytes, g::registry::COMPILED_LAYER)
            .map_err(|_| invalid("noncanonical generated task manifest"))?
            != g::validation::ScanOutcome::Supported
        {
            return Err(invalid("unsupported generated task manifest"));
        }
        let generated = g::NativeDeviceManifest::decode(bytes)
            .map_err(|_| invalid("invalid generated task manifest"))?;
        self.check_generated_task_manifest(&generated, expected_principal)
    }

    pub(super) fn check_generated_task_manifest(
        &self,
        manifest: &g::NativeDeviceManifest,
        expected_principal: &str,
    ) -> Result<SdkDeviceManifestResponse, SdkError> {
        if manifest.principal_id != expected_principal {
            return Err(invalid("task manifest principal mismatch"));
        }
        let native = generated_manifest_fields(manifest)?;
        let local_principal = if let Some(account) = &self.born_v3_account {
            account.record().body.principal_id.clone()
        } else {
            self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.principal_id.clone()
        };
        let commitment = if native.principal_id == local_principal {
            self.surface_local_root_commitment()?
        } else {
            self.account_db()?
                .client_record("identity", &native.principal_id)?
                .and_then(|value| value["contact_identity_commitment"].as_str().map(str::to_owned))
                .ok_or_else(|| invalid("task manifest has no trusted principal commitment"))?
        };
        crate::client::contact::verify_device_manifest(&native, &commitment)?;
        Ok(native)
    }
}

pub(crate) fn generated_manifest_fields(
    manifest: &g::NativeDeviceManifest,
) -> Result<SdkDeviceManifestResponse, SdkError> {
    let native_custody = manifest
        .custody
        .as_ref()
        .map(|value| canonical::<ramflux_protocol::custody::CustodyManifest>(&value.canonical))
        .transpose()?;
    let native = SdkDeviceManifestResponse {
        fetched_after: crate::prekey::FetchStamp::default(),
        custody: manifest
            .custody
            .as_ref()
            .map(|value| canonical(&value.canonical).map(Box::new))
            .transpose()?,
        signed_device_set: manifest
            .signed_device_set
            .as_ref()
            .map(|value| canonical(&value.canonical))
            .transpose()?,
        principal_id: manifest.principal_id.clone(),
        principal_commitment: manifest.principal_commitment.clone(),
        root_public_key: manifest.root_public_key.clone(),
        devices: manifest
            .devices
            .iter()
            .map(|device| {
                Ok(SdkDeviceManifestEntry {
                    principal_id: device.principal_id.clone(),
                    principal_commitment: device.principal_commitment.clone(),
                    device_id: device.device_id.clone(),
                    device_epoch: device.device_epoch,
                    branch_public_key: device.branch_public_key.clone(),
                    target_delivery_id: device.target_delivery_id.clone(),
                    message_layer: native_custody.as_ref().and_then(|custody| {
                        custody
                            .publication
                            .record
                            .body
                            .devices
                            .iter()
                            .find(|native| native.device_id == device.device_id)
                            .and_then(|native| native.message_layer.clone())
                    }),
                    branch_proof: device
                        .branch_proof
                        .as_ref()
                        .map(|value| canonical(&value.canonical))
                        .transpose()?,
                    prekey_bundle: canonical(
                        &device
                            .prekey_bundle
                            .as_ref()
                            .ok_or_else(|| invalid("task manifest prekey bundle missing"))?
                            .canonical,
                    )?,
                    branch_authorized_event_id: device.branch_authorized_event_id.clone(),
                })
            })
            .collect::<Result<Vec<_>, SdkError>>()?,
        send_cost: None,
        reach: None,
    };
    // The native deserializer owns mixed custody/legacy projection consistency.
    let native: SdkDeviceManifestResponse = serde_json::from_value(serde_json::to_value(native)?)?;
    Ok(native)
}

impl RamfluxClient {
    /// The caller's authenticated same-root Sync link authorizes this explicit peer root.
    /// This decoder verifies native evidence without installing directory keys.
    pub(crate) fn decode_generated_own_contact_manifest(
        manifest: &g::NativeDeviceManifest,
        peer_root: &str,
    ) -> Result<SdkDeviceManifestResponse, SdkError> {
        let native =
            generated_manifest_fields(manifest).map_err(|_| SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Content,
                reason: "own contact native manifest fields invalid".into(),
            })?;
        if native.custody.is_none() {
            return Err(SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Authority,
                reason: "own contact requires native custody evidence".into(),
            });
        }
        crate::client::contact::verify_device_manifest(&native, peer_root).map_err(|_| {
            SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Authority,
                reason: "own contact native manifest authority mismatch".into(),
            }
        })?;
        Ok(native)
    }
}

fn canonical<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, SdkError> {
    let value: T = ramflux_protocol::parse_i_json(bytes)?;
    if ramflux_protocol::canonical_json_bytes(&value)? != bytes {
        return Err(invalid("noncanonical native task manifest document"));
    }
    Ok(value)
}

/// Compact protobuf projection for unsigned-wrapper snapshots (`TaskOwnPacket`): when
/// `native.custody` is present, `custody.canonical` already carries every active device's
/// prekey entry and `generated_manifest_fields` reconstructs `devices` losslessly on both
/// current and older (`eaf465900351`) decoders. Signed `TaskAck` transcripts continue using
/// [`g::NativeDeviceManifest::try_from`] so wire `TaskAck` bytes stay bit-identical across
/// rolling upgrades.
pub(crate) fn compact_generated_manifest(
    native: &SdkDeviceManifestResponse,
) -> Result<g::NativeDeviceManifest, SdkError> {
    let mut generated = g::NativeDeviceManifest::try_from(native)?;
    if native.custody.is_some() {
        generated.devices.clear();
    }
    Ok(generated)
}

impl TryFrom<&SdkDeviceManifestResponse> for g::NativeDeviceManifest {
    type Error = SdkError;
    fn try_from(native: &SdkDeviceManifestResponse) -> Result<Self, Self::Error> {
        Ok(g::NativeDeviceManifest {
            custody: native
                .custody
                .as_ref()
                .map(|value| {
                    Ok::<_, SdkError>(g::NativeCustodyManifest {
                        canonical: ramflux_protocol::canonical_json_bytes(value)?,
                    })
                })
                .transpose()?,
            signed_device_set: native
                .signed_device_set
                .as_ref()
                .map(|value| {
                    Ok::<_, SdkError>(g::NativeSignedDeviceSet {
                        canonical: ramflux_protocol::canonical_json_bytes(value)?,
                    })
                })
                .transpose()?,
            principal_id: native.principal_id.clone(),
            principal_commitment: native.principal_commitment.clone(),
            root_public_key: native.root_public_key.clone(),
            devices: native
                .devices
                .iter()
                .map(|device| {
                    Ok(g::ManifestDevice {
                        principal_id: device.principal_id.clone(),
                        principal_commitment: device.principal_commitment.clone(),
                        device_id: device.device_id.clone(),
                        device_epoch: device.device_epoch,
                        branch_public_key: device.branch_public_key.clone(),
                        target_delivery_id: device.target_delivery_id.clone(),
                        branch_proof: device
                            .branch_proof
                            .as_ref()
                            .map(|value| {
                                Ok::<_, SdkError>(g::NativeBranchProof {
                                    canonical: ramflux_protocol::canonical_json_bytes(value)?,
                                })
                            })
                            .transpose()?,
                        prekey_bundle: Some(g::NativePrekeyBundle {
                            canonical: ramflux_protocol::canonical_json_bytes(
                                &device.prekey_bundle,
                            )?,
                        }),
                        branch_authorized_event_id: device.branch_authorized_event_id.clone(),
                    })
                })
                .collect::<Result<Vec<_>, SdkError>>()?,
        })
    }
}
