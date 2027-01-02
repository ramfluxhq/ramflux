// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Root-authenticated device authority, monotonic observation and local root publication.
/// Distinguish display of admitted data from decisions that authorize new work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum HeadUse {
    HistoricalRead,
    #[default]
    NewAuthorization,
}
pub(crate) mod classification;
pub use classification::VerifiedClassification;
pub(crate) mod custody_directory;
mod verification_cache;
pub(crate) use verification_cache::VerifiedAuthorityCache;
mod custody_freshness;
pub(crate) use custody_freshness::{NativeHeadFreshness, PERSIST_DEDUP_FOR};
mod custody_lifecycle;
mod custody_scopes;
pub(crate) use custody_scopes::NativeOperation;
#[cfg(test)]
mod custody_lifecycle_tests;
pub(crate) use custody_directory::native_fingerprint as native_authority_fingerprint;
mod device_identity;
pub(crate) mod device_namespace;
mod directory;
mod message_roster;
mod owned;
mod profile;
pub(crate) mod profile_read;
mod publication;
mod reconcile;
pub(crate) mod registration;
mod verified_roster;
mod verify;
use crate::{RamfluxClient, SdkError};
use ramflux_protocol::PrincipalKind;
pub(crate) use verified_roster::VerifiedLayerRoster;
pub(crate) use verify::{ready_manifest, verify_manifest, verify_manifest_authority};
pub(crate) fn invalid(reason: &str) -> SdkError {
    SdkError::InboundRejected(format!("identity authority: {reason}"))
}
pub(crate) fn record_key(commitment: &str) -> String {
    format!("identity/signed_set/{commitment}")
}
impl RamfluxClient {
    /// Returns an authenticated root assertion. It does not attest that a root holder is human.
    /// # Errors
    /// Returns storage errors. Unknown/legacy identities return None.
    pub fn root_asserted_principal_kind(
        &self,
        principal: &str,
    ) -> Result<Option<PrincipalKind>, SdkError> {
        let Some(identity) = self.account_db()?.client_record("identity", principal)? else {
            return Ok(None);
        };
        let Some(commitment) = identity["contact_identity_commitment"].as_str() else {
            return Ok(None);
        };
        Ok(self
            .current_custody_authority(commitment, crate::custody::network_now()?)?
            .filter(|authority| authority.envelope().body.principal_id == principal)
            .map(|authority| authority.envelope().body.principal_kind))
    }
    /// Returns a signed kind only after the user verified this contact's current safety material.
    /// # Errors
    /// Returns storage errors. A missing born account is [`SdkError::CustodyModeDowngrade`].
    /// Authority that is still loading is [`SdkError::NetworkingPending`].
    /// An unverified or stale contact returns None.
    pub fn verified_principal_kind(
        &self,
        principal: &str,
    ) -> Result<Option<PrincipalKind>, SdkError> {
        let Some(identity) = self.account_db()?.client_record("identity", principal)? else {
            return Ok(None);
        };
        let Some(commitment) = identity["contact_identity_commitment"].as_str() else {
            return Ok(None);
        };
        let verified = self
            .contact_safety_verification_state(commitment, identity["device_set_hash"].as_str())?
            == "verified";
        if verified { self.root_asserted_principal_kind(principal) } else { Ok(None) }
    }
    /// Verify and atomically cache a live manifest, including rollback and key lifecycle checks.
    /// # Errors
    /// Rejects legacy authority, substitution, rollback, ownership changes or storage failures.
    pub fn observe_device_manifest_json(
        &self,
        value: serde_json::Value,
        expected: &str,
    ) -> Result<(), SdkError> {
        let owned_native = self
            .born_v3_account
            .as_ref()
            .is_some_and(|account| account.record().body.account_anchor == expected);
        let cached_native = self.account_db().is_ok() && self.custody_mode_observed(expected)?;
        if (owned_native || cached_native)
            && value.get("custody").is_none_or(serde_json::Value::is_null)
            && value.get("publication").is_none()
        {
            return Err(SdkError::CustodyModeDowngrade);
        }
        let manifest: crate::prekey::SdkDeviceManifestResponse = serde_json::from_value(value)?;
        verify::verify_manifest_authority(&manifest, expected)?;
        self.persist_identity_directory(&manifest)
    }
}

impl RamfluxClient {
    pub(crate) fn root_qualified_device_lookup(&self, device: &str) -> Result<String, SdkError> {
        let identity = self.device_identity(device)?;
        self.require_cached_root_authority(HeadUse::NewAuthorization, &identity)?;
        Ok(identity.storage_key().into())
    }

    pub(crate) fn device_locally_revoked_fenced(
        &self,
        identity: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        let rev_key = Self::device_revocation_key(identity);
        let stamp = db.exclusive_writer_stamp();
        if let Some(s) = stamp
            && self.verified_authority_cache.borrow().device_known_unrevoked(s, &rev_key)
        {
            return Ok(false);
        }
        let revoked = db.load_actor_state::<bool>(&rev_key)?.unwrap_or(false);
        if !revoked && let Some(s) = stamp {
            self.verified_authority_cache.borrow_mut().remember_device_unrevoked(s, rev_key);
        }
        Ok(revoked)
    }

    pub(crate) fn require_cached_root_authority(
        &self,
        purpose: HeadUse,
        identity: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<(), SdkError> {
        if self.device_locally_revoked_fenced(identity)? {
            return Err(invalid("device is locally fenced by a pending root revocation"));
        }
        let now = u64::try_from(crate::time::now_unix_timestamp())
            .map_err(|_| invalid("invalid authority clock"))?;
        if !self.require_custody_device(purpose, identity, now)? {
            return Err(SdkError::InboundPending("custody device authority unavailable".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod custody_directory_tests;

#[cfg(test)]
mod caller_classification_tests;
