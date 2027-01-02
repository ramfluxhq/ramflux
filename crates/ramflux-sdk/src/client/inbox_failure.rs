// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared immutable-error classification and authenticated retry admission.
use crate::client::identity_authority::HeadUse;
use crate::prelude::*;
/// Checks immutable signature encoding independently of a possibly incomplete directory cache.
pub(crate) fn wire_signature_error(entry: &GatewayInboxEntry) -> Option<SdkError> {
    match ramflux_protocol::decode_base64url(&entry.envelope.signed.signature) {
        Ok(bytes)
            if bytes.len() == 64
                || bytes.len() == ramflux_protocol::custody::HYBRID_SIGNATURE_BYTES =>
        {
            None
        }
        Ok(bytes) => {
            Some(SdkError::Crypto(ramflux_crypto::CryptoError::InvalidSignatureLength(bytes.len())))
        }
        Err(source) => {
            Some(SdkError::Protocol(ramflux_protocol::ProtocolError::InvalidBase64Url {
                field: "signature",
                source,
            }))
        }
    }
}

/// Directory response failures do not prove that immutable message bytes are invalid.
pub(crate) fn lookup_error(error: SdkError, context: &str) -> SdkError {
    match error {
        SdkError::DirectoryAuthorityUnavailable { root, source } => {
            SdkError::DirectoryAuthorityUnavailable {
                root,
                source: Box::new(lookup_error(*source, context)),
            }
        }
        SdkError::Json(_) | SdkError::Protocol(_) | SdkError::Crypto(_) => {
            SdkError::InboundPending(context.into())
        }
        other => other,
    }
}

/// Failure code of an entry that waits for its sender's primary to renew an expired lease.
pub(crate) const SENDER_LEASE_EXPIRED: &str = "sender_lease_expired";

/// An entry waits for a lease renewal only while its account root has fewer waiting entries
/// than this, over all its devices and whatever they wait for. One device may hold 8 retry rows
/// and the store 64, so a per-device bound alone would let a contact with eight expired devices
/// take every row until the wire expiry.
const LEASE_HOLDS_PER_ROOT: usize = 8;

const SENDER_LEASE_EXPIRED_REASON: &str = "identity authority: sender device lease expired";

pub(crate) fn sender_lease_expired() -> SdkError {
    SdkError::InboundRejected(SENDER_LEASE_EXPIRED_REASON.to_owned())
}

pub(crate) fn is_sender_lease_expired(error: &SdkError) -> bool {
    matches!(error, SdkError::InboundRejected(reason) if reason == SENDER_LEASE_EXPIRED_REASON)
}

const SENDER_WITHDRAWN_REASON: &str = "sender device is revoked or re-keyed by its signed record";

/// The final refusal of a device that a verified signed record revokes or re-keys. Unlike a
/// sender that is only absent from a manifest, this also ends an entry that already waits.
pub(crate) fn sender_withdrawn() -> SdkError {
    SdkError::InboundRejected(SENDER_WITHDRAWN_REASON.to_owned())
}

pub(crate) fn is_sender_withdrawn(error: &SdkError) -> bool {
    matches!(error, SdkError::InboundRejected(reason) if reason == SENDER_WITHDRAWN_REASON)
}

pub(crate) fn deterministic(error: &SdkError) -> Option<&'static str> {
    match error {
        SdkError::DirectoryAuthorityUnavailable { source, .. } => deterministic(source),
        SdkError::GeneratedRefused { code, .. } => Some(code.as_str()),
        SdkError::HistoryEvidence(error) => Some(match error {
            ramflux_protocol::message::original_header::EvidenceError::OriginEvidenceMissing => {
                "generated_origin_evidence_missing"
            }
            ramflux_protocol::message::original_header::EvidenceError::OriginCommitmentMismatch => {
                "generated_origin_commitment_mismatch"
            }
            ramflux_protocol::message::original_header::EvidenceError::EditTargetMismatch => {
                "generated_edit_target_mismatch"
            }
            ramflux_protocol::message::original_header::EvidenceError::EditAuthorMismatch => {
                "generated_edit_author_mismatch"
            }
            ramflux_protocol::message::original_header::EvidenceError::ReportOpeningRetired => {
                "generated_report_opening_retired"
            }
        }),
        SdkError::ReplayMismatch => Some("replay_mismatch"),
        SdkError::EditConflict { .. } => Some("edit_conflict"),
        SdkError::Crypto(
            ramflux_crypto::CryptoError::VerifyFailed
            | ramflux_crypto::CryptoError::InvalidSignatureLength(_)
            | ramflux_crypto::CryptoError::InvalidPublicKeyLength(_)
            | ramflux_crypto::CryptoError::Base64(_)
            | ramflux_crypto::CryptoError::IdentityAuthority(_)
            | ramflux_crypto::CryptoError::DeviceRevoked
            | ramflux_crypto::CryptoError::BranchProofReplay
            | ramflux_crypto::CryptoError::TransparencyProofFailed
            | ramflux_crypto::CryptoError::InvalidHomeNodeMigrationProof(_)
            | ramflux_crypto::CryptoError::Pairing(_)
            | ramflux_crypto::CryptoError::VoiceRebind(_)
            | ramflux_crypto::CryptoError::ReportFrameTooShort
            | ramflux_crypto::CryptoError::ReportInnerLengthMismatch
            | ramflux_crypto::CryptoError::ReportPaddingOrHeaderRefused
            | ramflux_crypto::CryptoError::ReportInnerTooLarge
            | ramflux_crypto::CryptoError::ReportA0TooLarge
            | ramflux_crypto::CryptoError::NodeReportReceiptTooLarge
            | ramflux_crypto::CryptoError::NodeReportReceiptMismatch
            | ramflux_crypto::CryptoError::AeadFailed
            | ramflux_crypto::CryptoError::KeyCommitmentMismatch
            | ramflux_crypto::CryptoError::CommitmentMismatch
            | ramflux_crypto::CryptoError::ReportCommitmentMismatch
            | ramflux_crypto::CryptoError::ReportCommitmentMissing
            | ramflux_crypto::CryptoError::MissingCollapseKey,
        )
        | SdkError::Protocol(
            ramflux_protocol::ProtocolError::PayloadHashMismatch
            | ramflux_protocol::ProtocolError::SignatureVerificationFailed,
        ) => Some("authentication_failed"),
        SdkError::Protocol(ramflux_protocol::ProtocolError::IJson(_)) => Some("i_json_rejected"),
        SdkError::Crypto(ramflux_crypto::CryptoError::Protocol(_))
        | SdkError::Json(_)
        | SdkError::Protocol(_)
        | SdkError::CustodySetupInvalid
        // An oversized body stays oversized on every retry.
        | SdkError::PayloadTooLarge => Some("schema_invalid"),
        // Transient local file-copy / rebind fences (`reassociation_pending` / `rebind_pending`)
        // stay retryable as `InboundPending` (`sync_driver::inbound_failure_kind`).
        SdkError::AgentCreationRefused(code)
            if !matches!(*code, "reassociation_pending" | "rebind_pending") =>
        {
            Some("schema_invalid")
        }
        SdkError::InboundRejected(_)
        | SdkError::CustodyExpired
        | SdkError::AgentCustodyUnsupported
        | SdkError::CallControlReceiptCapacity { .. } => {
            Some("routing_rejected")
        }
        SdkError::UsernameDirectoryRefused(code)
            if !matches!(
                code,
                ramflux_protocol::username_directory::DirectoryCode::DirectoryUnavailable
                    | ramflux_protocol::username_directory::DirectoryCode::RateLimited
                    | ramflux_protocol::username_directory::DirectoryCode::OperationPending
                    | ramflux_protocol::username_directory::DirectoryCode::ClockUnsafe
            ) =>
        {
            Some("routing_rejected")
        }
        // `HeadChanged` stays off this list. A stale observation is retryable until
        // a head refresh fails to advance the local epoch (`head_refresh::inbound`).
        _ => None,
    }
}

/// What the receive pass does with one inbox entry whose MLS open failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MlsDisposition {
    /// The local store or random source failed: the device is not ready, hold the pass.
    Local,
    /// The group, its commit log or its authority can still arrive: park under the bounded retry.
    Park,
    /// The entry can never open on this device: settle it with a logged reason.
    Settle,
}

/// Maps a typed `SdkError::Mls` code. A future epoch is caught up before the open
/// (`prepare_routed_mls_epoch`), so `wrong_epoch` reaching the open is a past epoch: one
/// outside the retained window (`MAX_PAST_EPOCHS`) never opens again and settles.
/// `dm_order_refused` and `policy_rejected` from re-establishing a known scope settle too.
#[must_use]
pub(crate) fn mls_disposition(code: &str) -> MlsDisposition {
    match code {
        "storage" | "rng_unavailable" => MlsDisposition::Local,
        "no_group"
        | "authority_needed"
        | "epoch_changed"
        | "not_ready"
        | "policy_not_ready"
        | "operation_pending"
        | "queued"
        | "host_unreachable"
        | "rate_limited"
        | "reconciliation_required"
        | "internal" => MlsDisposition::Park,
        // removed, not_member, not_found, decrypt_failed (including a consumed generation),
        // wrong_epoch, credential_rejected, policy_rejected, dm_order_refused, too_large, mls
        // and the rest.
        _ => MlsDisposition::Settle,
    }
}

/// Owned verified-sender policy; pass `.policy()` into `ReceiveFailure`.
pub(crate) struct VerifiedInboxFailure {
    verified_source: Option<ramflux_crypto::RootQualifiedDeviceRef>,
    trusted: bool,
    class: &'static str,
    subject: String,
    at: i64,
}

impl VerifiedInboxFailure {
    /// An authenticated source this account is related to (accepted contact, own device,
    /// admitted pending contact or pending pair recovery).
    #[must_use]
    pub(crate) const fn trusted(&self) -> bool {
        self.trusted
    }

    #[must_use]
    pub(crate) fn policy(&self) -> ramflux_storage::InboxFailurePolicy<'_> {
        ramflux_storage::InboxFailurePolicy {
            verified_source: self.verified_source.as_ref(),
            trusted: self.trusted,
            dependency: (self.class, self.subject.as_str()),
            at: self.at,
        }
    }
}

/// Builds the verified sender policy used by both client retry admission and the P08 adapter.
pub(crate) fn verified_failure_policy(
    client: &RamfluxClient,
    local: &str,
    entry: &GatewayInboxEntry,
    at: i64,
) -> Result<VerifiedInboxFailure, SdkError> {
    verified_failure_policy_for_kind(
        client,
        local,
        entry,
        at,
        ramflux_storage::ReceiveFailureKind::Retryable,
    )
}

/// Variant of [`verified_failure_policy`] parameterized by failure disposition: terminal
/// (`Deterministic` / `Exhausted`) settlements never park a retry dependency, so skipping the
/// redundant decrypt preview avoids re-verifying large Born-PQ custody chains and emitting a
/// second `routed_mls` decrypt warning on entries already being settled.
pub(crate) fn verified_failure_policy_for_kind(
    client: &RamfluxClient,
    local: &str,
    entry: &GatewayInboxEntry,
    at: i64,
    kind: ramflux_storage::ReceiveFailureKind,
) -> Result<VerifiedInboxFailure, SdkError> {
    // Candidate directory writes roll back when a joined sibling awaits consent metadata.
    // Its exact-envelope, authenticated MLS preview still identifies the source for the
    // existing related-peer hold budget; it never authorizes projection or a later retry.
    let admitted_source = client.admitted_pending_contact_source(entry, local).ok().flatten();
    let verified_source = client
        .authenticated_device_identity(HeadUse::NewAuthorization, entry)
        .ok()
        .or_else(|| admitted_source.clone());
    let authenticated = verified_source.is_some();
    // Policy discovery must not consume an MLS generation before W1 records its disposition.
    // Only retryable holds use `target_dependency` (`message_target`); deterministic/exhausted
    // settlements discard dependency metadata immediately upon dead-lettering.
    let opened = if authenticated && matches!(kind, ramflux_storage::ReceiveFailureKind::Retryable)
    {
        client.preview_inbound_route(entry, local).ok().flatten()
    } else {
        None
    };
    let db = client.account_db()?;
    let source_record =
        verified_source.as_ref().and_then(|source| db.client_device_record(source).ok().flatten());
    let verified_principal = source_record
        .as_ref()
        .and_then(|record| record["principal_id"].as_str())
        .filter(|principal| *principal == entry.envelope.source_principal_id);
    let related = admitted_source
        .as_ref()
        .is_some_and(|source| Some(source) == verified_source.as_ref())
        || verified_source.as_ref().is_some_and(|source| {
            client.own_account_anchor().is_ok_and(|own| source.root_commitment() == own)
                || client.friend_link_peer_is_accepted(source.root_commitment()).unwrap_or(false)
                || client
                    .local_device_identity(local)
                    .and_then(|local| client.pair_recovery_pending(&local, source))
                    .unwrap_or(false)
        })
        || verified_principal.is_some_and(|principal| {
            client.friend_link_peer_is_accepted(principal).unwrap_or(false)
                || client
                    .device_branch
                    .as_ref()
                    .is_some_and(|branch| branch.principal_id == principal)
        });
    // A failed cache lookup is a dependency miss, not a second failure that wedges the inbox.
    let missing_manifest =
        source_record.as_ref().is_none_or(|record| record.get("x25519_identity_public").is_none());
    let target_dependency = if let Some((_, body)) = opened.as_ref() {
        missing_generated_target(client, body)?
    } else {
        None
    };
    let (class, subject) = if !authenticated || missing_manifest {
        (
            "manifest",
            verified_source.as_ref().map_or_else(
                || entry.envelope.source_device_id.clone(),
                |source| source.storage_key().to_owned(),
            ),
        )
    } else if let Some(subject) = target_dependency {
        ("message_target", subject)
    } else {
        ("none", String::new())
    };
    Ok(VerifiedInboxFailure {
        verified_source,
        trusted: authenticated && related,
        class,
        subject,
        at,
    })
}

/// The hold policy of an entry refused with [`sender_lease_expired`]. The sender is named from
/// the cached signed record and its branch key, for the retry budget only: the entry is never
/// opened here and stays unauthorized. `None` when the evidence does not hold or the root
/// already fills its share; the refusal is then final.
pub(crate) fn expired_lease_policy(
    client: &RamfluxClient,
    entry: &GatewayInboxEntry,
    at: i64,
) -> Result<Option<VerifiedInboxFailure>, SdkError> {
    let sender = match client.expired_lease_sender(entry) {
        Ok(Some(sender)) => sender,
        Err(error @ SdkError::Storage(_)) => return Err(error),
        Ok(None) | Err(_) => return Ok(None),
    };
    let root = sender.identity.root_commitment();
    let held = client
        .account_db()?
        .due_inbox_retry_rows(i64::MAX)?
        .iter()
        .filter_map(|(_, bytes)| serde_json::from_slice::<GatewayInboxEntry>(bytes).ok())
        .filter(|row| {
            (row.inbox_seq, &row.envelope.envelope_id)
                != (entry.inbox_seq, &entry.envelope.envelope_id)
        })
        .filter_map(|row| client.inbound_device_reference(&row).ok())
        .filter_map(|reference| ramflux_protocol::parse_qualified_device_id(&reference).ok()?)
        .filter(|(other, _)| other == root)
        .count();
    if held >= LEASE_HOLDS_PER_ROOT {
        return Ok(None);
    }
    let subject = sender.identity.storage_key().to_owned();
    Ok(Some(VerifiedInboxFailure {
        verified_source: Some(sender.identity),
        trusted: true,
        class: "manifest",
        subject,
        at,
    }))
}

fn missing_generated_target(
    client: &RamfluxClient,
    bytes: &[u8],
) -> Result<Option<String>, SdkError> {
    use ramflux_protocol::message as g;
    let Ok((_, content)) = RamfluxClient::decode_generated_inner(bytes) else {
        return Ok(None);
    };
    let references = match content.value {
        Some(g::content::Value::Edit(value)) => value.target.into_iter().collect::<Vec<_>>(),
        Some(g::content::Value::Reaction(value)) => value.target.into_iter().collect(),
        Some(g::content::Value::SelfSync(value)) => {
            value.read_through.into_iter().chain(value.pin).collect()
        }
        _ => Vec::new(),
    };
    for reference in references {
        let id = ramflux_protocol::encode_base64url(&reference.id);
        if client.direct_message_by_id(&id)?.is_none()
            && !client.account_db()?.message_is_deleted(&id)?
        {
            return Ok(Some(format!("{}/{id}", reference.conversation_id)));
        }
    }
    Ok(None)
}

pub(crate) fn set_failure_policy(
    client: &RamfluxClient,
    local: &str,
    entry: &GatewayInboxEntry,
    key: &str,
    bytes: &[u8],
    at: i64,
) -> Result<bool, SdkError> {
    let built = verified_failure_policy(client, local, entry, at)?;
    Ok(client.account_db()?.set_verified_inbox_failure_policy(key, bytes, built.policy())?)
}

/// Admits a retry under the verified source's budget without charging a fallback claimed identity.
pub(crate) fn defer_entry(
    client: &RamfluxClient,
    local: &str,
    entry: &GatewayInboxEntry,
    key: &str,
    bytes: &[u8],
    at: i64,
) -> Result<bool, SdkError> {
    Ok(set_failure_policy(client, local, entry, key, bytes, at)?
        && client.account_db()?.defer_inbox_entry(key, bytes, at)? != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_refusal_codes_are_stable() {
        assert_eq!(deterministic(&SdkError::ReplayMismatch), Some("replay_mismatch"));
        assert_eq!(
            deterministic(&SdkError::Crypto(ramflux_crypto::CryptoError::VerifyFailed)),
            Some("authentication_failed")
        );
        assert_eq!(
            deterministic(&SdkError::Crypto(ramflux_crypto::CryptoError::ReportCommitmentMismatch)),
            Some("authentication_failed")
        );
        assert_eq!(deterministic(&SdkError::InboundRejected("x".into())), Some("routing_rejected"));
        for error in [
            ramflux_protocol::ProtocolError::PayloadHashMismatch,
            ramflux_protocol::ProtocolError::SignatureVerificationFailed,
        ] {
            assert_eq!(deterministic(&SdkError::Protocol(error)), Some("authentication_failed"));
        }
        assert_eq!(deterministic(&SdkError::IdentityRootMissing), None);
        for transient in [
            ramflux_protocol::username_directory::DirectoryCode::DirectoryUnavailable,
            ramflux_protocol::username_directory::DirectoryCode::RateLimited,
            ramflux_protocol::username_directory::DirectoryCode::OperationPending,
            ramflux_protocol::username_directory::DirectoryCode::ClockUnsafe,
        ] {
            let err = SdkError::UsernameDirectoryRefused(transient);
            assert_eq!(deterministic(&err), None, "transient directory code must stay retryable");
            assert_eq!(crate::bus::sync_driver::inbound_failure_kind(&err), "InboundPending");
        }
        for permanent in [
            ramflux_protocol::username_directory::DirectoryCode::OwnershipMismatch,
            ramflux_protocol::username_directory::DirectoryCode::ProfileEquivocation,
            ramflux_protocol::username_directory::DirectoryCode::SignatureInvalid,
            ramflux_protocol::username_directory::DirectoryCode::AccountDeleted,
        ] {
            let err = SdkError::UsernameDirectoryRefused(permanent);
            assert_eq!(deterministic(&err), Some("routing_rejected"));
        }
        assert_eq!(deterministic(&SdkError::CustodySetupInvalid), Some("schema_invalid"));
        assert_eq!(
            deterministic(&SdkError::AgentCreationRefused("field_invalid")),
            Some("schema_invalid")
        );
        assert_eq!(deterministic(&SdkError::CustodyExpired), Some("routing_rejected"));
        assert_eq!(deterministic(&SdkError::AgentCustodyUnsupported), Some("routing_rejected"));
        // Negative controls: local vault, publication, or transient reassociation/rebind fences
        // must remain retryable (`deterministic == None`).
        assert_eq!(deterministic(&SdkError::CustodyVaultUnavailable), None);
        assert_eq!(deterministic(&SdkError::CustodyPublicationFailed), None);
        for fenced in ["reassociation_pending", "rebind_pending"] {
            let err = SdkError::AgentCreationRefused(fenced);
            assert_eq!(deterministic(&err), None, "transient fence {fenced} must not dead-letter");
            assert_eq!(crate::bus::sync_driver::inbound_failure_kind(&err), "InboundPending");
        }
    }

    #[test]
    fn mls_failures_hold_the_pass_only_for_local_conditions() {
        for code in ["storage", "rng_unavailable"] {
            assert_eq!(mls_disposition(code), MlsDisposition::Local, "{code} is a local condition");
        }
        for code in [
            "no_group",
            "authority_needed",
            "epoch_changed",
            "not_ready",
            "policy_not_ready",
            "operation_pending",
            "queued",
            "host_unreachable",
            "rate_limited",
            "reconciliation_required",
            "internal",
        ] {
            assert_eq!(mls_disposition(code), MlsDisposition::Park, "{code} can still resolve");
        }
        for code in [
            "removed",
            "not_member",
            "not_found",
            "decrypt_failed",
            "wrong_epoch",
            "credential_rejected",
            "policy_rejected",
            "dm_order_refused",
            "too_large",
            "mls",
        ] {
            assert_eq!(mls_disposition(code), MlsDisposition::Settle, "{code} never opens later");
        }
        assert_eq!(deterministic(&SdkError::PayloadTooLarge), Some("schema_invalid"));
    }
}

#[cfg(test)]
mod immutable_crypto_refusal_tests {
    use super::deterministic;
    use crate::SdkError;
    use ramflux_crypto::CryptoError;
    #[test]
    fn malformed_crypto_frames_and_authority_failures_never_become_local_retries() {
        for error in [
            CryptoError::ReportFrameTooShort,
            CryptoError::ReportInnerLengthMismatch,
            CryptoError::ReportPaddingOrHeaderRefused,
            CryptoError::InvalidPublicKeyLength(7),
            CryptoError::IdentityAuthority("scope denied"),
            CryptoError::DeviceRevoked,
            CryptoError::NodeReportReceiptMismatch,
        ] {
            assert_eq!(deterministic(&SdkError::Crypto(error)), Some("authentication_failed"));
        }
        for error in [CryptoError::MaxSkipExceeded, CryptoError::RandomUnavailable("local".into())]
        {
            assert_eq!(deterministic(&SdkError::Crypto(error)), None);
        }
    }

    #[test]
    fn own_sibling_without_device_directory_row_is_trusted_while_stranger_stays_untrusted()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::native_test_support::people::{native_person, native_sibling};
        let mut primary = native_person("own-trust-owner", "primary")?;
        let desktop = native_sibling(&mut primary, "own-trust-desktop", "desktop")?;
        let stranger = native_person("own-trust-stranger", "primary")?;

        let sign_for = |sender: &crate::bus::state::LocalBusAccountState,
                        target: &crate::bus::state::LocalBusAccountState|
         -> Result<crate::GatewayInboxEntry, Box<dyn std::error::Error>> {
            let branch = sender.client.device_branch.as_ref().ok_or("sender branch")?;
            let target_delivery_id = ramflux_protocol::qualified_device_id(
                &target.client.own_account_anchor()?,
                &target.gateway_config.device_id,
            )?;
            let mut envelope = ramflux_protocol::Envelope {
                schema: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
                version: 2,
                domain: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
                ext: ramflux_protocol::Ext::default(),
                signed: crate::gateway::helpers::sdk_device_signed_fields(&branch.device_id, ""),
                envelope_id: ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
                source_principal_id: branch.principal_id.clone(),
                source_device_id: branch.device_id.clone(),
                target_delivery_id: target_delivery_id.clone(),
                routing_set_id: None,
                delivery_class: ramflux_protocol::DeliveryClass::Message,
                priority: ramflux_protocol::Priority::Normal,
                ttl: 3600,
                created_at: 1_760_000_000,
                encrypted_payload: ramflux_protocol::encode_base64url(b"payload"),
                payload_hash: ramflux_crypto::blake3_256_base64url(
                    ramflux_protocol::domain::ENVELOPE,
                    ramflux_protocol::encode_base64url(b"payload").as_bytes(),
                ),
                delivery_mode: Some("durable".into()),
                collapse_tag: None,
                report_commitment: Some(ramflux_protocol::encode_base64url([0_u8; 32])),
            };
            crate::dm::apply_candidate_named_fields_with(&mut envelope, None, None);
            envelope.ext.ext.insert(
                "source_root_commitment".into(),
                serde_json::Value::String(sender.client.own_account_anchor()?),
            );
            envelope.signed.signature =
                ramflux_crypto::sign_protocol_object_with_device_branch(branch, &envelope)?;
            Ok(crate::GatewayInboxEntry {
                forwarded: false,
                inbox_seq: 1,
                target_delivery_id,
                envelope,
            })
        };

        // Positive control: newly paired desktop has no `client_device_record` for primary yet,
        // only its Born-v3 custody authority, and must still classify primary as trusted.
        let from_primary = sign_for(&primary, &desktop)?;
        let own_policy = super::verified_failure_policy(
            &desktop.client,
            &desktop.gateway_config.device_id,
            &from_primary,
            1_760_000_000,
        )?;
        assert!(
            own_policy.trusted(),
            "authenticated own-account sibling must be trusted even before directory cache sync"
        );

        // Negative control: unaccepted stranger must remain untrusted.
        let from_stranger = sign_for(&stranger, &desktop)?;
        let stranger_policy = super::verified_failure_policy(
            &desktop.client,
            &desktop.gateway_config.device_id,
            &from_stranger,
            1_760_000_000,
        )?;
        assert!(!stranger_policy.trusted(), "unaccepted stranger must stay untrusted");
        Ok(())
    }
}
