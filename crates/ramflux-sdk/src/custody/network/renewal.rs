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
                ramflux_crypto::custody::verify_branch_renewal_only(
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
            if ramflux_protocol::encode_base64url(
                credentials.signing.signing_key.verifying_key().to_bytes(),
            ) != certificate.branch_signing_public_key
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
