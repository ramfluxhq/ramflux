// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Real SDK storage/vault owner for the continuity fixture's pre-Issue publication.
use super::*;
use ramflux_sdk::custody::pairing::{
    CredentialOutcome, LocalCredentialProvider, LocalPairingParticipant, NativePairingPublication,
    PairingAuthorityQuery, PairingNative,
};
use ramflux_sdk::{
    RamfluxClient,
    custody::{self},
};
const PASSWORD: &[u8] = b"continuity-local-data";
const ACCOUNT: &str = "primary";

pub(super) struct Owner {
    pub(super) root: tempfile::TempDir,
    pub(super) vault: Arc<native_devices::vault::Vault>,
}
struct NoCredential;
impl LocalCredentialProvider for NoCredential {
    fn provide(
        &self,
        _: &ramflux_protocol::custody::pairing::local_dto::CredentialRequest,
    ) -> Result<CredentialOutcome, SdkError> {
        Ok(CredentialOutcome::Refused)
    }
}
impl Owner {
    pub(super) fn create() -> TestResult<(Self, RamfluxClient, custody::BornAccount)> {
        let owner = Self {
            root: tempfile::tempdir()?,
            vault: Arc::new(native_devices::vault::Vault::default()),
        };
        let now = wall()?.saturating_sub(2);
        let mut ceremony = custody::CreationCeremony::begin(
            owner.root.path(),
            custody::CreateInput {
                local_account_id: ACCOUNT.into(),
                principal_id: "continuity-owner".into(),
                device_id: "primary".into(),
                display_name: "Human".into(),
                principal_kind: ramflux_protocol::PrincipalKind::Human,
                custodian_account_id: None,
            },
            now,
        )?;
        let phrase = ceremony.show_once()?;
        let words = phrase
            .split_whitespace()
            .map(|word| Zeroizing::new(word.to_owned()))
            .collect::<Vec<_>>();
        let mut answers = Vec::new();
        for position in ceremony.hidden_challenge()? {
            answers.push(
                words
                    .get(usize::from(position.checked_sub(1).ok_or("test: phrase position")?))
                    .ok_or("test: phrase word")?
                    .clone(),
            );
        }
        let answers: [Zeroizing<String>; 3] =
            answers.try_into().map_err(|_| "test: phrase answers")?;
        let account =
            ceremony.confirm_with_passphrase(&answers, owner.vault.as_ref(), now, PASSWORD)?;
        let mut client = RamfluxClient::new();
        client.open_account_index(owner.root.path())?;
        client.bind_device_unlock(
            owner.root.path(),
            owner.vault.as_ref(),
            ACCOUNT,
            ramflux_sdk::DeviceSecret::Load,
        )?;
        client.unlock_account(ACCOUNT, PASSWORD)?;
        Ok((owner, client, account))
    }
    pub(super) fn install(
        &self,
        participant: &LocalPairingParticipant,
        record: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
    ) -> TestResult {
        let slot = participant.db.lock().map_err(|_| "test: continuity writer mutex")?;
        custody::pairing::refresh_authority(
            self.root.path(),
            slot.as_ref().ok_or("test: continuity actual writer")?,
            self.vault.as_ref(),
            ACCOUNT,
            &ramflux_protocol::custody::CustodyAuthority {
                publication: Publication { record: record.clone(), compacted_ids: None },
                custodian_publication: None,
            },
            wall()?,
        )?;
        Ok(())
    }
    pub(super) fn participant(
        &self,
        client: &mut RamfluxClient,
        native: Arc<dyn PairingNative>,
        query: Arc<dyn PairingAuthorityQuery>,
    ) -> TestResult<Arc<LocalPairingParticipant>> {
        let participant = Arc::new(LocalPairingParticipant {
            root: self.root.path().into(),
            account_id: ACCOUNT.into(),
            vault: self.vault.clone(),
            provider: Arc::new(NoCredential),
            db: Mutex::new(None),
            persist: Arc::new(NativePairingPublication {
                native,
                runtime: tokio::runtime::Handle::current(),
            }),
            query,
        });
        participant.take_client(client)?;
        Ok(participant)
    }
}
impl PairingAuthorityQuery for PrimaryProver {
    fn current_authority(
        &self,
        anchor: &str,
    ) -> Result<ramflux_protocol::custody::CustodyAuthority, SdkError> {
        let current = self
            .router
            .custody_record(anchor, wall().map_err(|error| SdkError::LocalBus(error.to_string()))?)
            .map_err(|error| SdkError::LocalBus(error.to_string()))?
            .ok_or(SdkError::PairingCode("NotFound"))?;
        Ok(ramflux_protocol::custody::CustodyAuthority {
            publication: Publication {
                record: current.record,
                compacted_ids: current.compacted_ids,
            },
            custodian_publication: None,
        })
    }
}
