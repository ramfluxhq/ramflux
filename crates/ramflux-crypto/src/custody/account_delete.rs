// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Mobile-only account deletion dual-hybrid signing and verification, plus Ed25519 receipt
//! signing and strict verification for home nodes and the central username directory.

use super::{
    MasterKey, SelfSigningKey, VerifiedRecord,
    validate::{bytes, ed25519_key, reject},
    verify_hybrid_signature, verify_record,
};
use crate::{CryptoError, DeviceBranch};
use ed25519_dalek::{Signature, Signer, SigningKey};
use ramflux_protocol::{
    MAX_SAFE_JSON_INTEGER, PrincipalKind,
    custody::{
        ACCOUNT_DELETE_AUTHORIZATION_SCHEMA, ACCOUNT_DELETE_CLOCK_SKEW_SECONDS,
        ACCOUNT_DELETE_MAX_TTL_SECONDS, ACCOUNT_DELETE_VERSION, AccountDeleteAuthorityKind,
        AccountDeleteAuthorizationBodyV1, AccountDeleteAuthorizationV1,
        CAPABILITY_MOBILE_ACCOUNT_DELETE, CENTRAL_ACCOUNT_DELETE_RECEIPT_SCHEMA,
        CentralAccountDeleteReceiptBodyV1, CentralAccountDeleteReceiptV1, CustodyKind,
        NODE_ACCOUNT_DELETE_RECEIPT_SCHEMA, NodeAccountDeleteReceiptBodyV1,
        NodeAccountDeleteReceiptV1, Publication, object_hash, signing_bytes,
        validate_account_delete_authorization, validate_central_account_delete_receipt,
        validate_node_account_delete_receipt,
    },
    domain, encode_base64url,
};

/// Typed verification error distinguishing mobile-primary capability/role refusals
/// (`403 account_delete_mobile_primary_required`) from malformed or forged inputs.
#[derive(Debug, thiserror::Error)]
pub enum AccountDeleteVerifyError {
    #[error("account delete requires active mobile primary with mobile_account_delete capability")]
    MobilePrimaryRequired,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Account-level signing credential used alongside the mobile primary `DeviceBranch`.
#[derive(Clone, Copy)]
pub enum AccountDeleteAuthoritySigner<'a> {
    SelfSigning(&'a SelfSigningKey),
    Master(&'a MasterKey),
}

impl AccountDeleteAuthoritySigner<'_> {
    #[must_use]
    pub const fn kind(&self) -> AccountDeleteAuthorityKind {
        match self {
            Self::SelfSigning(_) => AccountDeleteAuthorityKind::SelfSigning,
            Self::Master(_) => AccountDeleteAuthorityKind::Master,
        }
    }
}

/// Dual-sign an [`AccountDeleteAuthorizationBodyV1`] with both the account authority
/// (`SelfSigningKey` or `MasterKey`) and the mobile primary `DeviceBranch`, then self-verify.
///
/// # Errors
/// Rejects mismatched authority kinds, non-mobile/non-primary branches, invalid bounds,
/// or signature/canonicalization failures.
pub fn sign_account_delete_authorization(
    authority: AccountDeleteAuthoritySigner<'_>,
    primary_branch: &DeviceBranch,
    body: AccountDeleteAuthorizationBodyV1,
    custody_publication: Publication,
    now_unix_s: u64,
) -> Result<AccountDeleteAuthorizationV1, AccountDeleteVerifyError> {
    if body.authority_kind != authority.kind() {
        return Err(CryptoError::IdentityAuthority("account delete authority_kind mismatch").into());
    }
    if primary_branch.device_id != body.issuer_device_ref.device_id
        || primary_branch.device_epoch != body.issuer_device_ref.device_epoch
    {
        return Err(CryptoError::IdentityAuthority("account delete primary branch mismatch").into());
    }
    let transcript =
        signing_bytes(domain::ACCOUNT_DELETE_AUTHORIZATION, &body).map_err(CryptoError::from)?;
    let authority_signature = match authority {
        AccountDeleteAuthoritySigner::SelfSigning(key) => key.sign_bytes(&transcript)?,
        AccountDeleteAuthoritySigner::Master(key) => {
            key.hybrid_key().try_sign_base64url(&transcript)?
        }
    };
    let primary_branch_signature = primary_branch.sign_hybrid(&transcript)?;
    let auth = AccountDeleteAuthorizationV1 {
        schema: ACCOUNT_DELETE_AUTHORIZATION_SCHEMA.into(),
        version: ACCOUNT_DELETE_VERSION,
        body,
        custody_publication,
        authority_signature,
        primary_branch_signature,
    };
    verify_account_delete_authorization(&auth, now_unix_s)?;
    Ok(auth)
}

/// Verify an [`AccountDeleteAuthorizationV1`] at `verify_at_unix_s`, enforcing:
/// - Schema/version, integer bounds, and `ttl <= 900s` with `[issued_at - 120, expires_at]`;
/// - Complete `CustodyPublication` verification (`MasterKey -> MasterCertificate -> SelfSigningKey -> BranchCertificate`);
/// - `Human` + `LocalHuman` + `anchor_version == 2` + `custody_record_hash` + `device_set_epoch`;
/// - **Mobile-Only Gate**: `issuer_device_ref == master_certificate.body.primary_device_ref` AND
///   active `"mobile_account_delete"` capability on that branch (returning [`AccountDeleteVerifyError::MobilePrimaryRequired`] when absent);
/// - Dual Born-PQ hybrid signatures (`authority_signature` + `primary_branch_signature`).
///
/// # Errors
/// Returns [`AccountDeleteVerifyError::MobilePrimaryRequired`] if the issuer is not the primary
/// device or lacks `"mobile_account_delete"`, or [`AccountDeleteVerifyError::Crypto`] on any other failure.
pub fn verify_account_delete_authorization(
    auth: &AccountDeleteAuthorizationV1,
    verify_at_unix_s: u64,
) -> Result<VerifiedRecord, AccountDeleteVerifyError> {
    if verify_at_unix_s > MAX_SAFE_JSON_INTEGER {
        return Err(reject("unsafe account delete verification time").into());
    }
    validate_account_delete_authorization(auth).map_err(CryptoError::from)?;
    let body = &auth.body;
    let ttl = body
        .expires_at
        .checked_sub(body.issued_at)
        .ok_or_else(|| reject("account delete validity window"))?;
    if ttl == 0 || ttl > ACCOUNT_DELETE_MAX_TTL_SECONDS {
        return Err(reject("account delete validity window").into());
    }
    if verify_at_unix_s < body.issued_at.saturating_sub(ACCOUNT_DELETE_CLOCK_SKEW_SECONDS)
        || verify_at_unix_s > body.expires_at
    {
        return Err(reject("account delete authorization expired or in future").into());
    }
    let verified = verify_record(
        &auth.custody_publication.record,
        verify_at_unix_s,
        auth.custody_publication.compacted_ids.as_deref(),
        None,
    )?;
    let record = &auth.custody_publication.record.body;
    let master_cert = &record.master_certificate.body;
    if record.principal_kind != PrincipalKind::Human
        || master_cert.custody_kind != CustodyKind::LocalHuman
    {
        return Err(AccountDeleteVerifyError::MobilePrimaryRequired);
    }
    if body.anchor_version != 2
        || body.account_anchor != record.account_anchor
        || body.device_set_epoch != record.device_set_epoch
        || object_hash(&auth.custody_publication.record).map_err(CryptoError::from)?
            != body.custody_record_hash
    {
        return Err(reject("account delete custody publication binding mismatch").into());
    }
    if body.issuer_device_ref != master_cert.primary_device_ref {
        return Err(AccountDeleteVerifyError::MobilePrimaryRequired);
    }
    let primary_branch_cert = match verified.authorize_with_reason(
        &body.issuer_device_ref,
        CAPABILITY_MOBILE_ACCOUNT_DELETE,
        verify_at_unix_s,
    ) {
        Ok(cert) => cert,
        Err(err) if err.reason() == "device_capability" => {
            return Err(AccountDeleteVerifyError::MobilePrimaryRequired);
        }
        Err(err) => return Err(AccountDeleteVerifyError::Crypto(err.into_error())),
    };
    let transcript =
        signing_bytes(domain::ACCOUNT_DELETE_AUTHORIZATION, body).map_err(CryptoError::from)?;
    let authority_pk = match body.authority_kind {
        AccountDeleteAuthorityKind::SelfSigning => &master_cert.self_signing_public_key,
        AccountDeleteAuthorityKind::Master => &master_cert.master_public_key,
    };
    verify_hybrid_signature(&transcript, &auth.authority_signature, authority_pk)?;
    verify_hybrid_signature(
        &transcript,
        &auth.primary_branch_signature,
        &primary_branch_cert.branch_signing_public_key,
    )?;
    Ok(verified)
}

/// Sign a [`NodeAccountDeleteReceiptBodyV1`] with the home node's Ed25519 signing key.
///
/// # Errors
/// Rejects malformed body fields, mismatched public key, or serialization failure.
pub fn sign_node_account_delete_receipt(
    signer: &SigningKey,
    body: NodeAccountDeleteReceiptBodyV1,
) -> Result<NodeAccountDeleteReceiptV1, CryptoError> {
    let expected_pk = encode_base64url(signer.verifying_key().to_bytes());
    if body.home_node_public_key != expected_pk {
        return Err(reject("node account delete receipt public key mismatch"));
    }
    let transcript = signing_bytes(domain::NODE_ACCOUNT_DELETE_RECEIPT, &body)?;
    let signature = encode_base64url(signer.sign(&transcript).to_bytes());
    let receipt = NodeAccountDeleteReceiptV1 {
        schema: NODE_ACCOUNT_DELETE_RECEIPT_SCHEMA.into(),
        version: ACCOUNT_DELETE_VERSION,
        body,
        signature,
    };
    validate_node_account_delete_receipt(&receipt)?;
    Ok(receipt)
}

/// Strictly verify a [`NodeAccountDeleteReceiptV1`] against the pinned home node identity.
///
/// # Errors
/// Rejects malformed fields, weak keys, mismatched node identity, or invalid Ed25519 signature.
pub fn verify_node_account_delete_receipt(
    receipt: &NodeAccountDeleteReceiptV1,
    expected_home_node_id: &str,
    expected_home_node_public_key: &str,
) -> Result<(), CryptoError> {
    validate_node_account_delete_receipt(receipt)?;
    if receipt.body.home_node_id != expected_home_node_id
        || receipt.body.home_node_public_key != expected_home_node_public_key
    {
        return Err(reject("node account delete receipt node identity mismatch"));
    }
    let vk = ed25519_key(expected_home_node_public_key)?;
    let sig = Signature::from_slice(&bytes(&receipt.signature, 64)?)
        .map_err(|_| reject("invalid node account delete receipt signature"))?;
    let transcript = signing_bytes(domain::NODE_ACCOUNT_DELETE_RECEIPT, &receipt.body)?;
    vk.verify_strict(&transcript, &sig).map_err(|_| CryptoError::VerifyFailed)
}

/// Sign a [`CentralAccountDeleteReceiptBodyV1`] with the central witness Ed25519 signing key.
///
/// # Errors
/// Rejects malformed body fields or serialization failure.
pub fn sign_central_account_delete_receipt(
    signer: &SigningKey,
    key_id: impl Into<String>,
    body: CentralAccountDeleteReceiptBodyV1,
) -> Result<CentralAccountDeleteReceiptV1, CryptoError> {
    let transcript = signing_bytes(domain::CENTRAL_ACCOUNT_DELETE_RECEIPT, &body)?;
    let signature = encode_base64url(signer.sign(&transcript).to_bytes());
    let receipt = CentralAccountDeleteReceiptV1 {
        schema: CENTRAL_ACCOUNT_DELETE_RECEIPT_SCHEMA.into(),
        version: ACCOUNT_DELETE_VERSION,
        body,
        key_id: key_id.into(),
        signature,
    };
    validate_central_account_delete_receipt(&receipt)?;
    Ok(receipt)
}

/// Strictly verify a [`CentralAccountDeleteReceiptV1`] against the pinned central directory key.
///
/// # Errors
/// Rejects malformed fields, weak keys, mismatched centre identity, or invalid Ed25519 signature.
pub fn verify_central_account_delete_receipt(
    receipt: &CentralAccountDeleteReceiptV1,
    expected_centre_id: &str,
    expected_public_key: &str,
) -> Result<(), CryptoError> {
    validate_central_account_delete_receipt(receipt)?;
    if receipt.body.centre_id != expected_centre_id {
        return Err(reject("central account delete receipt centre_id mismatch"));
    }
    let vk = ed25519_key(expected_public_key)?;
    let sig = Signature::from_slice(&bytes(&receipt.signature, 64)?)
        .map_err(|_| reject("invalid central account delete receipt signature"))?;
    let transcript = signing_bytes(domain::CENTRAL_ACCOUNT_DELETE_RECEIPT, &receipt.body)?;
    vk.verify_strict(&transcript, &sig).map_err(|_| CryptoError::VerifyFailed)
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::custody::{
        GenesisInput, RecoveryInput, RecoveryPhrase, cooperative_transfer_preserving_devices,
        create_genesis, create_mobile_primary_genesis, recover_primary,
        verify_cooperative_preservation,
    };
    use crate::{X25519KeyPair, create_custody_device_branch};
    use ramflux_protocol::custody::{
        CentralSyncState, DeviceRef, GENESIS_BRANCH_CAPABILITIES,
        MOBILE_PRIMARY_BRANCH_CAPABILITIES,
    };
    use zeroize::Zeroizing;

    const NOW: u64 = 1_797_596_400;

    type MobileFixture = (
        MasterKey,
        SelfSigningKey,
        DeviceBranch,
        ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
    );

    fn mobile_fixture() -> Result<MobileFixture, Box<dyn std::error::Error>> {
        let phrase = RecoveryPhrase::from_entropy(&[7; 32])?;
        let master = MasterKey::from_phrase(&phrase)?;
        let primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([8; 32]));
        let branch = create_custody_device_branch("mobile.example", "ios-primary", 1, [9; 32]);
        let agreement = X25519KeyPair::from_seed([10; 32]);
        let record = create_mobile_primary_genesis(
            &master,
            &primary,
            &branch,
            &agreement,
            GenesisInput {
                principal_kind: PrincipalKind::Human,
                display_name: "Mobile Primary".into(),
                issued_at: NOW,
                master_cert_id: encode_base64url([11; 32]),
                branch_cert_id: encode_base64url([12; 32]),
                external_human_primary: None,
            },
        )?;
        Ok((master, primary, branch, record))
    }

    #[test]
    fn mobile_delete_capability_gates_secondary_roster_and_verifies_dual_signatures()
    -> Result<(), Box<dyn std::error::Error>> {
        let (master, primary, branch, record) = mobile_fixture()?;
        let verified = verify_record(&record, NOW, None, None)?;
        let primary_ref = record.body.master_certificate.body.primary_device_ref.clone();
        let cert = verified.authorize(&primary_ref, CAPABILITY_MOBILE_ACCOUNT_DELETE, NOW)?;
        assert_eq!(
            cert.capabilities,
            MOBILE_PRIMARY_BRANCH_CAPABILITIES.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            "mobile primary genesis must mint all 6 mobile primary capabilities"
        );

        // Secondary companion device with mobile_account_delete must be rejected by roster validation.
        let sec_branch = create_custody_device_branch("mobile.example", "desktop-01", 1, [21; 32]);
        let mut bad_sec_cert = cert.clone();
        bad_sec_cert.device_id = "desktop-01".into();
        bad_sec_cert.branch_signing_public_key = sec_branch.hybrid_public_key()?;
        bad_sec_cert.agreement_identity_public_key =
            encode_base64url(X25519KeyPair::from_seed([22; 32]).public);
        bad_sec_cert.cert_id = encode_base64url([23; 32]);
        let layer = crate::custody::sign_enrollment_layer(&sec_branch, &bad_sec_cert)?;
        let bad_enrolled =
            primary.enroll_device(&verified, primary.certify_branch(bad_sec_cert)?, layer, NOW);
        assert!(
            matches!(
                bad_enrolled,
                Err(CryptoError::IdentityAuthority(
                    "forbidden secondary capability mobile_account_delete"
                ))
            ),
            "secondary branch carrying mobile_account_delete must fail record validation"
        );

        // Dual-signed authorization under SelfSigningKey and MasterKey both verify.
        let node_signing_key = SigningKey::from_bytes(&[31; 32]);
        let node_public_key = encode_base64url(node_signing_key.verifying_key().to_bytes());
        let publication = Publication { record: record.clone(), compacted_ids: None };
        let record_hash = object_hash(&record)?;
        for (signer, kind) in [
            (
                AccountDeleteAuthoritySigner::SelfSigning(&primary),
                AccountDeleteAuthorityKind::SelfSigning,
            ),
            (AccountDeleteAuthoritySigner::Master(&master), AccountDeleteAuthorityKind::Master),
        ] {
            let body = AccountDeleteAuthorizationBodyV1 {
                operation_id: "op_01JFM8K2P9Q4R5S6T7U8V9W0XY".into(),
                account_anchor: record.body.account_anchor.clone(),
                anchor_version: 2,
                home_node_id: "node.ramflux.org".into(),
                home_node_public_key: node_public_key.clone(),
                issuer_device_ref: primary_ref.clone(),
                device_set_epoch: record.body.device_set_epoch,
                custody_record_hash: record_hash.clone(),
                authority_kind: kind,
                release_username: true,
                retire_owned_agents: true,
                issued_at: NOW,
                expires_at: NOW + 900,
            };
            let auth = sign_account_delete_authorization(
                signer,
                &branch,
                body,
                publication.clone(),
                NOW + 10,
            )?;
            verify_account_delete_authorization(&auth, NOW + 10)?;

            // Tampering either signature fails verification.
            let mut bad_branch_sig = auth.clone();
            bad_branch_sig.primary_branch_signature.clone_from(&auth.authority_signature);
            assert!(
                verify_account_delete_authorization(&bad_branch_sig, NOW + 10).is_err(),
                "swapped primary branch signature must fail verification"
            );
        }

        // Legacy 5-capability genesis without upgrade returns MobilePrimaryRequired,
        // and upgrading via SelfSigningKey enables deletion.
        let legacy_record = create_genesis(
            &master,
            &primary,
            &branch,
            &X25519KeyPair::from_seed([10; 32]),
            GenesisInput {
                principal_kind: PrincipalKind::Human,
                display_name: "Legacy Mobile".into(),
                issued_at: NOW,
                master_cert_id: encode_base64url([41; 32]),
                branch_cert_id: encode_base64url([42; 32]),
                external_human_primary: None,
            },
        )?;
        let legacy_verified = verify_record(&legacy_record, NOW, None, None)?;
        let legacy_body = AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_legacy_01".into(),
            account_anchor: legacy_record.body.account_anchor.clone(),
            anchor_version: 2,
            home_node_id: "node.ramflux.org".into(),
            home_node_public_key: node_public_key.clone(),
            issuer_device_ref: primary_ref.clone(),
            device_set_epoch: legacy_record.body.device_set_epoch,
            custody_record_hash: object_hash(&legacy_record)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: NOW,
            expires_at: NOW + 300,
        };
        let refused = sign_account_delete_authorization(
            AccountDeleteAuthoritySigner::SelfSigning(&primary),
            &branch,
            legacy_body,
            Publication { record: legacy_record, compacted_ids: None },
            NOW,
        );
        assert!(
            matches!(refused, Err(AccountDeleteVerifyError::MobilePrimaryRequired)),
            "5-capability primary without mobile_account_delete must return MobilePrimaryRequired"
        );

        let upgraded =
            primary.upgrade_mobile_primary_delete_capability(&legacy_verified, NOW + 1)?;
        let upgraded_verified = verify_record(&upgraded, NOW + 1, None, None)?;
        upgraded_verified.authorize(&primary_ref, CAPABILITY_MOBILE_ACCOUNT_DELETE, NOW + 1)?;

        // Cooperative transfer to a 5-capability destination strips mobile_account_delete from old primary.
        let mut sec_cert = cert.clone();
        sec_cert.master_certificate_hash = object_hash(&upgraded.body.master_certificate)?;
        sec_cert.device_id = "new-phone".into();
        sec_cert.capabilities =
            GENESIS_BRANCH_CAPABILITIES.iter().map(|s| (*s).to_owned()).collect();
        let new_branch = create_custody_device_branch("mobile.example", "new-phone", 1, [51; 32]);
        sec_cert.branch_signing_public_key = new_branch.hybrid_public_key()?;
        sec_cert.agreement_identity_public_key =
            encode_base64url(X25519KeyPair::from_seed([52; 32]).public);
        sec_cert.cert_id = encode_base64url([53; 32]);
        let sec_layer = crate::custody::sign_enrollment_layer(&new_branch, &sec_cert)?;
        let with_sec = primary.enroll_device(
            &upgraded_verified,
            primary.certify_branch(sec_cert)?,
            sec_layer,
            NOW + 2,
        )?;
        let with_sec_verified = verify_record(&with_sec, NOW + 2, None, None)?;
        let next_primary_key = SelfSigningKey::generate()?;
        let dest_ref = DeviceRef {
            account_anchor: with_sec.body.account_anchor.clone(),
            device_id: "new-phone".into(),
            device_epoch: 1,
        };
        let transferred = cooperative_transfer_preserving_devices(
            &master,
            &next_primary_key,
            &with_sec_verified,
            crate::custody::CooperativeTransferInput {
                destination: dest_ref.clone(),
                fresh_destination: None,
                highest_observed_range: 1,
                issued_at: NOW + 3,
                master_cert_id: encode_base64url([54; 32]),
            },
        )?;
        let transferred_verified = verify_record(&transferred, NOW + 3, None, None)?;
        verify_cooperative_preservation(
            &with_sec_verified,
            &transferred_verified,
            &dest_ref,
            false,
        )?;
        assert!(
            transferred_verified
                .authorize(&primary_ref, CAPABILITY_MOBILE_ACCOUNT_DELETE, NOW + 3)
                .is_err(),
            "demoted old primary must lose mobile_account_delete"
        );

        // Recovery mints mobile_account_delete on the replacement mobile primary.
        let rec_branch =
            create_custody_device_branch("mobile.example", "recovered-ios", 1, [61; 32]);
        let rec_record = recover_primary(
            &master,
            &SelfSigningKey::generate()?,
            &rec_branch,
            &X25519KeyPair::from_seed([62; 32]),
            &transferred_verified,
            RecoveryInput {
                highest_observed_range: 2,
                issued_at: NOW + 4,
                master_cert_id: encode_base64url([63; 32]),
                branch_cert_id: encode_base64url([64; 32]),
            },
        )?;
        let rec_verified = verify_record(&rec_record, NOW + 4, None, None)?;
        rec_verified.authorize(
            &rec_record.body.master_certificate.body.primary_device_ref,
            CAPABILITY_MOBILE_ACCOUNT_DELETE,
            NOW + 4,
        )?;

        // Node and Central receipt signing + strict Ed25519 verification roundtrip.
        let central_signing_key = SigningKey::from_bytes(&[71; 32]);
        let central_public_key = encode_base64url(central_signing_key.verifying_key().to_bytes());
        let central_receipt = sign_central_account_delete_receipt(
            &central_signing_key,
            "central-witness-g1",
            CentralAccountDeleteReceiptBodyV1 {
                centre_id: "central.ramflux.org".into(),
                operation_id: "op_01JFM8K2P9Q4R5S6T7U8V9W0XY".into(),
                account_anchor: rec_record.body.account_anchor.clone(),
                directory_epoch: 2,
                username_vacated: true,
                cooldown_until: Some(NOW + 2_592_000),
                deleted_at: NOW + 5,
                witness_seq: 42,
            },
        )?;
        verify_central_account_delete_receipt(
            &central_receipt,
            "central.ramflux.org",
            &central_public_key,
        )?;
        let node_receipt = sign_node_account_delete_receipt(
            &node_signing_key,
            NodeAccountDeleteReceiptBodyV1 {
                operation_id: "op_01JFM8K2P9Q4R5S6T7U8V9W0XY".into(),
                account_anchor: rec_record.body.account_anchor.clone(),
                home_node_id: "node.ramflux.org".into(),
                home_node_public_key: node_public_key.clone(),
                node_deleted: true,
                tombstone_committed_at: NOW + 5,
                revoked_device_count: 1,
                retired_agent_anchors: vec![],
                purged_push_route_count: 2,
                central_sync_state: CentralSyncState::Completed,
                central_username_receipt: Some(central_receipt),
            },
        )?;
        verify_node_account_delete_receipt(&node_receipt, "node.ramflux.org", &node_public_key)?;
        Ok(())
    }
}
