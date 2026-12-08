// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Signed person / AI classification. Safety-number trust is a separate fact.
use crate::{RamfluxClient, SdkError};
use ramflux_crypto::custody::VerifiedRecord;
use ramflux_protocol::PrincipalKind;
use serde::Serialize;
use std::path::Path;

/// Account class taken from the accepted signed custody record.
///
/// `true` and `false` require the device set, its master certificate, and its
/// profile to name that same kind. A card label, a stored assertion, and a
/// safety-number check do not produce either value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifiedClassification {
    /// The accepted record names a human principal.
    Person,
    /// The accepted record names a headless AI principal.
    AiAgent,
    /// No current signed person or AI class is available.
    Unknown,
}

impl VerifiedClassification {
    /// JSON field every identity, contact, and person projection uses.
    pub const FIELD: &str = "ai_flag";

    /// `true` is a verified agent, `false` a verified person, `None` unknown.
    #[must_use]
    pub const fn as_flag(self) -> Option<bool> {
        match self {
            Self::AiAgent => Some(true),
            Self::Person => Some(false),
            Self::Unknown => None,
        }
    }

    /// One predicate for a device set, its master certificate, and its profile.
    #[must_use]
    pub(crate) const fn from_custody_kinds(
        device: PrincipalKind,
        certificate: PrincipalKind,
        profile: PrincipalKind,
    ) -> Self {
        if !kind_eq(device, certificate) || !kind_eq(device, profile) {
            return Self::Unknown;
        }
        match device {
            PrincipalKind::Human => Self::Person,
            PrincipalKind::HeadlessAi => Self::AiAgent,
            PrincipalKind::Bot | PrincipalKind::Workflow => Self::Unknown,
        }
    }
}

impl Serialize for VerifiedClassification {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.as_flag().serialize(serializer)
    }
}

const fn kind_eq(left: PrincipalKind, right: PrincipalKind) -> bool {
    matches!(
        (left, right),
        (PrincipalKind::Human, PrincipalKind::Human)
            | (PrincipalKind::HeadlessAi, PrincipalKind::HeadlessAi)
            | (PrincipalKind::Bot, PrincipalKind::Bot)
            | (PrincipalKind::Workflow, PrincipalKind::Workflow)
    )
}

impl RamfluxClient {
    /// Classify `principal` from current signed custody only.
    ///
    /// The local account uses its accepted authority file. Any other principal
    /// uses the observed custody publication for that identity's commitment.
    /// A missing publication, a label with no publication, and a stale or
    /// fenced head are [`VerifiedClassification::Unknown`].
    ///
    /// # Errors
    /// Returns storage and I/O errors. Authority that does not verify is
    /// [`VerifiedClassification::Unknown`].
    pub fn verified_classification(
        &self,
        principal: &str,
    ) -> Result<VerifiedClassification, SdkError> {
        if principal.is_empty() {
            return Ok(VerifiedClassification::Unknown);
        }
        if let Some(class) = self.own_marker(principal)? {
            return Ok(class);
        }
        self.observed_marker(principal)
    }

    /// Classify the principal that owns `anchor` from current signed custody.
    ///
    /// The anchor is an account commitment, not a display label. A missing or
    /// unusable publication is [`VerifiedClassification::Unknown`].
    ///
    /// # Errors
    /// Returns storage and I/O errors. Authority that does not verify is
    /// [`VerifiedClassification::Unknown`].
    pub fn verified_classification_for_anchor(
        &self,
        anchor: &str,
    ) -> Result<VerifiedClassification, SdkError> {
        if anchor.is_empty() {
            return Ok(VerifiedClassification::Unknown);
        }
        if let Some(own) = &self.born_v3_account
            && own.record().body.account_anchor == anchor
        {
            let principal = own.record().body.principal_id.clone();
            return Ok(self.own_marker(&principal)?.unwrap_or(VerifiedClassification::Unknown));
        }
        let now = crate::custody::network_now()?;
        match self.current_custody_authority(anchor, now) {
            Ok(Some(record)) => {
                let principal = record.envelope().body.principal_id.clone();
                Ok(from_verified(&record, &principal))
            }
            Ok(None) => Ok(VerifiedClassification::Unknown),
            Err(error) if authority_unusable(&error) => Ok(VerifiedClassification::Unknown),
            Err(error) => Err(error),
        }
    }

    fn own_marker(&self, principal: &str) -> Result<Option<VerifiedClassification>, SdkError> {
        let Some(own) = &self.born_v3_account else {
            return Ok(None);
        };
        if own.record().body.principal_id != principal {
            return Ok(None);
        }
        let now = crate::custody::network_now()?;
        let root = authority_root(self)?;
        match crate::custody::load_data_account(root, own.local_account_id(), now) {
            Ok(current) => Ok(Some(loaded_class(&current, principal))),
            Err(error) if authority_unusable(&error) => Ok(Some(VerifiedClassification::Unknown)),
            Err(error) => Err(error),
        }
    }

    fn observed_marker(&self, principal: &str) -> Result<VerifiedClassification, SdkError> {
        let Some(row) = self.account_db()?.client_record("identity", principal)? else {
            return Ok(VerifiedClassification::Unknown);
        };
        let Some(anchor) = row.get("contact_identity_commitment").and_then(|value| value.as_str())
        else {
            return Ok(VerifiedClassification::Unknown);
        };
        if anchor.is_empty() {
            return Ok(VerifiedClassification::Unknown);
        }
        // `kind` and `kind_asserted` on this row are not an authority input.
        let now = crate::custody::network_now()?;
        match self.current_custody_authority(anchor, now) {
            Ok(Some(record)) => Ok(from_verified(&record, principal)),
            Ok(None) => Ok(VerifiedClassification::Unknown),
            Err(error) if authority_unusable(&error) => Ok(VerifiedClassification::Unknown),
            Err(error) => Err(error),
        }
    }
}

fn loaded_class(current: &crate::custody::BornAccount, principal: &str) -> VerifiedClassification {
    if current.authority_blocked() {
        return VerifiedClassification::Unknown;
    }
    from_verified(current.verified(), principal)
}

fn from_verified(record: &VerifiedRecord, principal: &str) -> VerifiedClassification {
    let body = &record.envelope().body;
    let cert = &body.master_certificate.body;
    if body.principal_id != principal {
        return VerifiedClassification::Unknown;
    }
    VerifiedClassification::from_custody_kinds(
        body.principal_kind,
        cert.principal_kind,
        body.profile.kind,
    )
}

fn authority_root(client: &RamfluxClient) -> Result<&Path, SdkError> {
    if let Some(root) = &client.reader_account_root {
        return Ok(root.as_path());
    }
    Ok(client.account_index()?.root())
}

fn authority_unusable(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Crypto(_)
            | SdkError::InboundRejected(_)
            | SdkError::CustodyForkFenced
            | SdkError::CustodyModeDowngrade
            | SdkError::CustodySetupInvalid
            | SdkError::PairingCode(_)
            | SdkError::NetworkingPending
            | SdkError::FreshHeadRequired { .. }
    )
}
