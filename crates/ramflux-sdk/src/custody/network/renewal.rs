// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A sealed Publish-only transport. No ordinary connection or request capability escapes it.
use super::{CustodyConnection, CustodyNetworkConfig, LocalAuthority, now, object_hash};
use crate::{
    SdkError,
    custody::{self, PrimaryVault},
};
use ramflux_protocol::custody::{
    CustodyAuthority, CustodyProofAction, CustodyServerFrame, Publication,
};
use std::sync::Arc;

impl CustodyConnection<ramflux_transport::GatewayTcpTlsStream> {
    pub(crate) async fn publish_branch_renewal(
        config: CustodyNetworkConfig,
        stream: ramflux_transport::GatewayTcpTlsStream,
        vault: Arc<dyn PrimaryVault>,
        publication: Publication,
        current: CustodyAuthority,
    ) -> Result<String, SdkError> {
        if config.binding_mode == ramflux_protocol::custody::BindingMode::NoChannelBinding {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        let local_config = config.clone();
        let candidate = publication.clone();
        let authority = tokio::task::spawn_blocking(move || {
            let now = now()?;
            let reader = local_config
                .pairing_admission
                .as_ref()
                .ok_or(SdkError::PairingCode("PublicationPending"))?;
            let head = reader
                .renewal_head_for(&local_config.account_root, &local_config.account_id)?
                .ok_or(SdkError::PairingCode("PublicationPending"))?;
            if head.kind != "branch_renewal"
                || head.candidate_hash != object_hash(&candidate.record)?
                || ramflux_protocol::canonical_json_bytes(&candidate)? != head.candidate
            {
                return Err(SdkError::PairingCode("HeadChanged"));
            }
            let account = custody::load_data_account(
                &local_config.account_root,
                &local_config.account_id,
                now,
            )?;
            account.validate_refresh_target(&current, now)?;
            let primary =
                &current.publication.record.body.master_certificate.body.primary_device_ref;
            if primary != &candidate.record.body.master_certificate.body.primary_device_ref
                || primary.device_id != account.local_device_id()?
            {
                return Err(SdkError::PairingCode("PrimaryRequired"));
            }
            if object_hash(&current.publication.record)? != object_hash(&candidate.record)? {
                verify_renewal_or_mobile_delete_upgrade(
                    &current.publication.record,
                    &candidate.record,
                )?;
                if candidate.record.body.previous_record_hash.as_deref()
                    != Some(object_hash(&current.publication.record)?.as_str())
                {
                    return Err(SdkError::PairingCode("HeadChanged"));
                }
            }
            let verified = ramflux_crypto::custody::verify_record(
                &candidate.record,
                now,
                candidate.compacted_ids.as_deref(),
                None,
            )?;
            let certificate = verified.authorize(primary, "register", now)?;
            let credentials = vault.load_branch(
                account.branch_vault_ref(),
                &candidate.record.body.principal_id,
                primary,
            )?;
            if credentials.signing.hybrid_public_key()? != certificate.branch_signing_public_key
                || ramflux_protocol::encode_base64url(credentials.agreement.public)
                    != certificate.agreement_identity_public_key
            {
                return Err(SdkError::CustodyVaultUnavailable);
            }
            Ok::<_, SdkError>(LocalAuthority {
                account,
                device: primary.clone(),
                credentials,
                publishing: None,
            })
        })
        .await
        .map_err(|_| SdkError::PairingCode("Retired"))??;
        let opened = Self::open_stream(&config, stream).await?;
        let mut connection = Self::from_authority(authority, opened, &config);
        match connection
            .prove_admitted(CustodyProofAction::Publish { publication: Box::new(publication) })
            .await?
        {
            CustodyServerFrame::Published { record_hash } => Ok(record_hash),
            CustodyServerFrame::Refused {
                code: ramflux_protocol::custody::CustodyRefusal::UpdateRequired,
                ..
            } => Err(SdkError::PairingCode("HeadChanged")),
            CustodyServerFrame::Refused { code, .. } => Err(code.into()),
            _ => Err(SdkError::PairingCode("InvalidInput")),
        }
    }
}

fn verify_renewal_or_mobile_delete_upgrade(
    previous: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
    next: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
) -> Result<(), SdkError> {
    if ramflux_crypto::custody::verify_branch_extensions(previous, next)? {
        ramflux_crypto::custody::verify_branch_renewal_only(previous, next)?;
        return Ok(());
    }
    if previous.body.master_certificate != next.body.master_certificate
        || previous.body.principal_kind != ramflux_protocol::PrincipalKind::Human
        || previous.body.master_certificate.body.custody_kind
            != ramflux_protocol::custody::CustodyKind::LocalHuman
        || previous.body.devices.len() != next.body.devices.len()
    {
        return Err(SdkError::PairingCode("InvalidInput"));
    }
    let primary_ref = &previous.body.master_certificate.body.primary_device_ref;
    let mut normalized = next.body.clone();
    normalized.device_set_epoch = previous.body.device_set_epoch;
    normalized.previous_record_hash.clone_from(&previous.body.previous_record_hash);
    normalized.issued_at = previous.body.issued_at;
    normalized.section_hashes = previous.body.section_hashes.clone();
    let mut saw_primary_upgrade = false;
    for new in &mut normalized.devices {
        let old = previous
            .body
            .devices
            .iter()
            .find(|old| old.device_id == new.device_id && old.device_epoch == new.device_epoch)
            .ok_or(SdkError::PairingCode("InvalidInput"))?;
        if new.device_id == primary_ref.device_id && new.device_epoch == primary_ref.device_epoch {
            let (Some(before), Some(after)) = (&old.branch_certificate, &new.branch_certificate)
            else {
                return Err(SdkError::PairingCode("InvalidInput"));
            };
            let mut expected_caps = before.body.capabilities.clone();
            if expected_caps
                .iter()
                .any(|cap| cap == ramflux_protocol::custody::CAPABILITY_MOBILE_ACCOUNT_DELETE)
            {
                return Err(SdkError::PairingCode("InvalidInput"));
            }
            expected_caps
                .push(ramflux_protocol::custody::CAPABILITY_MOBILE_ACCOUNT_DELETE.to_owned());
            expected_caps.sort();
            let mut cert_body = after.body.clone();
            if cert_body.capabilities != expected_caps || cert_body.cert_id == before.body.cert_id {
                return Err(SdkError::PairingCode("InvalidInput"));
            }
            cert_body.capabilities.clone_from(&before.body.capabilities);
            cert_body.cert_id.clone_from(&before.body.cert_id);
            if cert_body != before.body {
                return Err(SdkError::PairingCode("InvalidInput"));
            }
            new.branch_certificate.clone_from(&old.branch_certificate);
            saw_primary_upgrade = true;
        } else if new != old {
            return Err(SdkError::PairingCode("InvalidInput"));
        }
    }
    if !saw_primary_upgrade || normalized != previous.body {
        return Err(SdkError::PairingCode("InvalidInput"));
    }
    Ok(())
}
