// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Born-v3 setup and explicit channel-bound networking; legacy authentication stays separate.
mod bus;
mod ceremony;
mod commit_gate;
pub(crate) mod mobile_gate;
pub use bus::{ConfirmedAccount, CustodyBusClient};
pub(crate) use commit_gate::CommitGate;
pub(crate) use mobile_gate::{
    AccountDeleteCapabilities, is_local_human_primary, mobile_client_required,
    mobile_primary_allowed, mobile_primary_build_allowed, primary_lacks_mobile_delete_capability,
};
pub mod agent_creation;
pub mod pairing;
mod primary_signing;
pub(crate) use primary_signing::PrimarySigningLease;
mod secret_buffer;
pub(crate) use secret_buffer::serialize_secret;
pub(crate) mod home_authorization;
mod store;
pub(crate) use store::record_trace;
pub(crate) mod vault;
pub use ceremony::{CreateInput, CreationCeremony};
pub use home_authorization::HomeAuthorizationRequest;
pub use store::RecoveryCeremony;
pub(crate) use store::load_account_after_install;
pub(crate) use store::pairing::{
    discard_unpublished_pairing_account, matches_generation_install, matches_install,
    matches_local_install_owners, verify_generation_keys, verify_local as verify_pairing_local,
    write_authority as write_pairing_authority, write_generation_authority,
};
#[cfg(test)]
pub(crate) use store::sibling_fixture::{SiblingSetup, install_sibling_fixture};
pub use store::{AgentProvisioningBundle, BornAccount, CreationState, load_account};
pub(crate) use store::{
    PublicAuthorityCache, accept_publication, account_exists, authority_exists,
    custody_vault_reference, export_agent_credentials, failed_setup, failed_setup_error,
    list_accounts, load_account_with_cache, load_account_with_cache_and_hash, load_data_account,
    pairing_setup_in_progress, pending_head_fence_blocks, reconcile_incomplete_markers,
    remember_issued_layers, remember_pending_conflict, remember_refresh_conflict,
    remember_refresh_observation, remove_custody_tree, reserve_pairing_account,
    retarget_agent_custodian, stored_custodian_id, with_anchor_ceremony,
};
pub(crate) use store::{finish_recovery, pending_restore, previous_vault_refs};
#[cfg(feature = "c-abi")]
pub(crate) use vault::agent_key_unavailable;
#[cfg(target_os = "linux")]
pub use vault::linux::LinuxDesktopVault;
pub(crate) use vault::require_vault_reference;
pub use vault::{
    AgentDecisionSigning, BranchCredentials, CustodyVaultReason, DEVICE_UNLOCK_PREFIX,
    NativePrimaryVault, PrimaryVault, VAULT_CLASS_LOGIN_KEYCHAIN, VAULT_CLASS_PROTECTED,
};
#[cfg(windows)]
pub use vault::{VAULT_CLASS_WINDOWS_DPAPI, WindowsDpapiVault};

#[cfg(any(target_os = "linux", test))]
pub use vault::linux::{
    LinuxCredentialPaths, LinuxVaultConfig, LinuxVaultConfigError, LinuxVaultMode, LinuxVaultRole,
};

use crate::SdkError;
fn invalid() -> SdkError {
    SdkError::CustodySetupInvalid
}
pub(crate) fn random() -> Result<zeroize::Zeroizing<[u8; 32]>, SdkError> {
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut *seed).map_err(|_| SdkError::CustodyRandomUnavailable)?;
    Ok(seed)
}
pub(crate) fn valid_id(id: &str) -> Result<(), SdkError> {
    if id.is_empty()
        || id.len() > 128
        || !id.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        || matches!(id, "." | "..")
    {
        return Err(invalid());
    }
    Ok(())
}

impl crate::RamfluxClient {
    /// Select verified local born-v3 authority on a fresh client without opening a session.
    /// # Errors
    /// Rejects missing, corrupt, unverified or downgraded local custody state.
    pub fn load_born_v3_account(
        &mut self,
        root: &std::path::Path,
        id: &str,
        now: u64,
    ) -> Result<CreationState, SdkError> {
        if self.active_account_db.is_some()
            || self.identity_root.is_some()
            || self.device_branch.is_some()
            || self.reader_device_identity.is_some()
        {
            return Err(SdkError::CustodySetupInvalid);
        }
        let account = load_account(root, id, now)?;
        self.identity_root = None;
        self.device_branch = None;
        self.born_v3_account = Some(Box::new(account));
        Ok(self.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?.state())
    }
    pub(crate) fn require_legacy_networking(&self) -> Result<(), SdkError> {
        if let Some(account) = &self.born_v3_account {
            return Err(if account.state() == CreationState::NetworkingPending {
                SdkError::NetworkingPending
            } else {
                SdkError::CustodyModeDowngrade
            });
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod observer;
#[cfg(test)]
mod seam_guard_tests;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(feature = "test-support")]
pub(crate) mod agent_fixture;
#[cfg(any(test, feature = "itest-memory-vault"))]
pub(crate) mod memory_vault;
#[cfg(feature = "itest-memory-vault")]
pub use memory_vault::MemoryPrimaryVault;

pub(crate) mod layer_declaration;
pub use layer_declaration::DeclarationValidity;
#[cfg(test)]
pub(crate) use layer_declaration::candidate as sign_layer_declaration;
mod network;
mod node_pins;
pub(crate) mod retry;
pub use network::{CustodyConnection, CustodyNetworkConfig};
pub(crate) use node_pins::verify_authority as verify_public_authority;

#[cfg(test)]
pub(crate) mod network_tests;

mod discovery;

pub(crate) use network::now as network_now;

mod capacity_backoff;
pub(crate) mod capacity_hint;

pub(crate) use capacity_backoff::{
    RETRY_AFTER_MS as CAPACITY_RETRY_AFTER_MS, RETRY_AFTER_SECS as CAPACITY_RETRY_AFTER_SECS,
};

/// Dormant native DM bootstrap component adapters.
pub mod dm_fs_v3;

#[cfg(target_os = "linux")]
pub use vault::linux::{LinuxVaultInitError, LinuxVaultInstallation};

#[cfg(target_os = "linux")]
pub use vault::linux::{LinuxDataCredentials, LinuxPrimaryVault};
