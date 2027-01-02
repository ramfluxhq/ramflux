// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Born-v3 account authority. Legacy v1/v2 signing functions remain separate.
mod account_delete;
mod agent_master;
mod branch_renewal;
mod cooperative_transfer;
mod genesis;
mod keys;
mod management;
pub use account_delete::{
    AccountDeleteAuthoritySigner, AccountDeleteVerifyError, sign_account_delete_authorization,
    sign_central_account_delete_receipt, sign_node_account_delete_receipt,
    verify_account_delete_authorization, verify_central_account_delete_receipt,
    verify_node_account_delete_receipt,
};
pub use branch_renewal::{
    branch_renewal_due, verify_branch_extensions, verify_branch_renewal_only,
};
mod recovery;
pub use cooperative_transfer::{
    CooperativeTransferInput, cooperative_transfer_preserving_devices,
    verify_cooperative_preservation,
};
pub use recovery::{RecoveryInput, recover_primary};
mod contact_card;
pub use contact_card::verify_contact_card_v3;
pub use genesis::{
    GenesisDraft, GenesisInput, create_genesis, create_genesis_from_draft,
    create_mobile_primary_genesis,
};
mod phrase;
mod pins;
pub use pins::{
    AuthorityPins, CustodyConflictAlert, CustodyConflictEvidence, CustodyConflictKind, PinOutcome,
};
mod anchor;
mod device_chain;
pub mod hybrid_sig;
mod validate;
pub use crate::{create_custody_device_branch, create_custody_device_branch_from_seed};
pub use anchor::validate_native_account_anchor;
pub use device_chain::{
    DeviceChain, DeviceChainCapability, MAX_DEVICE_CHAIN_BYTES, VerifiedDeviceChain,
    device_chain_principal_kind, encode_device_chain, verify_device_chain,
};
pub use hybrid_sig::{HybridSigningKey, HybridVerifyingKey, verify_hybrid_signature};
pub use validate::{
    device_key_commitments, root_commitment, root_commitment_from_base64url,
    root_commitment_from_bytes,
};
mod verify;
pub use agent_master::{
    AgentMasterItem, AgentMasterPurpose, AgentMasterRequest, certify_agent_master, master_anchor,
    sign_register_decision, sign_register_decision_request, verify_register_decision,
};
pub use keys::{MasterKey, SelfSigningKey};
pub use management::{sign_enrollment_layer, verify_enrollment_layer};
pub use phrase::RecoveryPhrase;
pub use verify::{
    CapacityLimit, CapacityPressure, VerifiedRecord, verify_publication, verify_record,
};

#[cfg(test)]
mod tests;

fn random_secret() -> Result<zeroize::Zeroizing<[u8; 32]>, crate::CryptoError> {
    let mut bytes = zeroize::Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *bytes)
        .map_err(|error| crate::CryptoError::RandomUnavailable(error.to_string()))?;
    Ok(bytes)
}

mod branch_proof;
mod node_identity;
pub use branch_proof::{
    BranchProofError, MAX_BRANCH_PROOF_BYTES, ProofChannel, branch_exporter_hash,
    sign_branch_proof_v3, sign_proxy_acceptance, verify_branch_proof_v3,
    verify_branch_proof_v3_detailed,
};
pub use node_identity::{
    NodeKeyBinding, VerifiedNodeRecord, sign_node_identity_record, verify_node_identity_record,
};

#[cfg(test)]
mod network_tests;

mod safety;
pub use safety::{safety_fingerprint, safety_number};

pub mod pairing;

mod contact;
pub use contact::verify_contact_consent;

pub(crate) fn verify_home_management_certificate(
    cert: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::MasterCertificate>,
    anchor: &str,
) -> Result<(), crate::CryptoError> {
    validate::master_body(&cert.body)?;
    if cert.body.account_anchor != anchor
        || cert.body.custody_kind != ramflux_protocol::custody::CustodyKind::LocalHuman
    {
        return Err(validate::reject("migration historical manager anchor/kind mismatch"));
    }
    validate::signature(
        &validate::key(&cert.body.master_public_key)?,
        ramflux_protocol::domain::CUSTODY_MASTER_CERTIFICATE,
        cert,
    )
}
pub(crate) fn verify_home_branch_certificate(
    cert: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::BranchCertificate>,
    manager_key: &str,
) -> Result<(), crate::CryptoError> {
    validate::branch_body(&cert.body)?;
    validate::signature(
        &validate::key(manager_key)?,
        ramflux_protocol::domain::CUSTODY_BRANCH_CERTIFICATE,
        cert,
    )
}
