// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Verified declaration prerequisite before Issue freezes an enrollment head.
use super::{HeadKind, HeadWrite, LocalPairingParticipant};
use crate::{SdkError, custody};
use ramflux_protocol::custody::object_hash;

/// Native Issue/Create tickets and invitations are limited to five minutes.
pub(crate) const CEREMONY_LIFETIME_SECONDS: u64 = 300;
/// Clock and dispatch allowance in addition to the ceremony and history lifetime.
pub(crate) const DECLARATION_MARGIN_SECONDS: u64 = 600;
pub(crate) const REQUIRED_LAYER: u32 = 7;

struct LayerPublication<'a>(&'a dyn super::NodeHeadPersist);
impl super::NodeHeadPersist for LayerPublication<'_> {
    fn persist_head(
        &self,
        publication: &ramflux_protocol::custody::Publication,
        now: u64,
    ) -> Result<String, SdkError> {
        self.0.persist_pre_issue_layer(publication, now)
    }
}

pub(crate) fn layer_ready(account: &custody::BornAccount, now: u64) -> Result<bool, SdkError> {
    let local = account.local_device_id()?;
    let body = &account.record().body;
    if body.master_certificate.body.primary_device_ref.device_id != local {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    let required = now
        .saturating_add(CEREMONY_LIFETIME_SECONDS)
        .saturating_add(ramflux_storage::PAIRING_HISTORY_LIFETIME_SECONDS)
        .saturating_add(DECLARATION_MARGIN_SECONDS);
    Ok(!account.branch_pending()
        && !account.authority_blocked()
        && body
            .devices
            .iter()
            .find(|device| device.device_id == local)
            .and_then(|device| device.message_layer.as_ref())
            .is_some_and(|signed| {
                signed.declaration.max_layer >= REQUIRED_LAYER
                    && signed.declaration.issued_at <= now
                    && signed.declaration.expires_at >= required
                    && !crate::bus::couriers::layer_publish::renewal_due(
                        Some(signed),
                        now.saturating_add(CEREMONY_LIFETIME_SECONDS)
                            .saturating_add(DECLARATION_MARGIN_SECONDS),
                    )
            }))
}

impl LocalPairingParticipant {
    pub(crate) fn prepare_issue_in(
        &self,
        db: &ramflux_storage::AccountDb,
    ) -> Result<(String, u64), SdkError> {
        let now = custody::network_now()?;
        let account = custody::load_account(&self.root, &self.account_id, now)?;
        if db.authority_refresh_pending()?
            || db.pairing_head()?.is_some()
            || !super::recipient::ordinary_session_admitted_in(&self.root, db, &self.account_id)?
            || !layer_ready(&account, now)?
        {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        Ok((object_hash(account.record())?, account.record().body.device_set_epoch))
    }

    /// Direct SDK consumers publish through the same durable head writer before Issue.
    pub(crate) fn prepare_issue(&self) -> Result<(String, u64), SdkError> {
        {
            let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
            let db = slot.as_ref().ok_or(SdkError::AccountDbNotUnlocked)?;
            match self.prepare_issue_in(db) {
                Ok(ready) => return Ok(ready),
                Err(SdkError::PairingCode("PublicationPending")) => {}
                Err(error) => return Err(error),
            }
            if db.authority_refresh_pending()?
                || !super::recipient::ordinary_session_admitted_in(
                    &self.root,
                    db,
                    &self.account_id,
                )?
                || db.next_pairing_own_sync(crate::custody::network_now()?)?.is_some()
                || db.pairing_head()?.is_some()
            {
                return Err(SdkError::PairingCode("PublicationPending"));
            }
        }
        let now = custody::network_now()?;
        let account = custody::load_account(&self.root, &self.account_id, now)?;
        let write = layer_write(&account, &self.account_id, now)?;
        let db = self
            .db
            .lock()
            .map_err(|_| SdkError::PairingCode("Busy"))?
            .take()
            .ok_or(SdkError::AccountDbNotUnlocked)?;
        let db = std::sync::Mutex::new(db);
        let result = super::publish_head(
            &db,
            &self.root,
            self.vault.as_ref(),
            &write,
            &LayerPublication(self.persist.as_ref()),
        );
        let db = db.into_inner().map_err(|_| SdkError::PairingCode("Busy"))?;
        *self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))? = Some(db);
        let _published = result?;
        let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        self.prepare_issue_in(slot.as_ref().ok_or(SdkError::AccountDbNotUnlocked)?)
    }
}

/// Build the same durable primary-layer publication for the courier-independent SDK entry.
pub(crate) fn layer_write(
    account: &custody::BornAccount,
    account_id: &str,
    now: u64,
) -> Result<HeadWrite, SdkError> {
    let local = account.record().body.master_certificate.body.primary_device_ref.clone();
    if account.local_device_id()? != local.device_id {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    let issued_at = now.max(account.record().body.issued_at.saturating_add(1));
    let expiry = account
        .record()
        .body
        .devices
        .iter()
        .find(|device| device.device_id == local.device_id)
        .and_then(|device| device.branch_certificate.as_ref())
        .ok_or(SdkError::NetworkingPending)?
        .body
        .expires_at;
    Ok(HeadWrite {
        account_id: account_id.to_owned(),
        operation_id: ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
        invitation_id: None,
        generation: 1,
        issuer_seq: 0,
        local_seq: 0,
        kind: HeadKind::Layer(custody::DeclarationValidity {
            issued_at,
            expires_at: issued_at
                .saturating_add(crate::bus::couriers::layer_publish::DECLARATION_VALIDITY_SECONDS)
                .min(expiry),
        }),
        publisher_ref: local.clone(),
        local_ref: local,
        recipient_ref: None,
        revoked_id: None,
        certificate: None,
        message_layer: None,
        display_name: None,
        now: issued_at,
        branch_vault_ref: account.branch_vault_ref().into(),
        data_vault_ref: ramflux_storage::FileVaultSecretSource::owner_ref(account_id),
        primary_vault_ref: Some(account.primary_vault_ref().into()),
    })
}
