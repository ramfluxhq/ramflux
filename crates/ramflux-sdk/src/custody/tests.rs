// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::*;
use ramflux_crypto::custody::SelfSigningKey;
use ramflux_protocol::PrincipalKind;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
pub(crate) struct Root(pub(crate) ramflux_test_support::TestPath);
impl Root {
    pub(crate) fn new() -> Result<Self> {
        let root = ramflux_test_support::TestPath::new()?.child("custody");
        std::fs::create_dir(&root)?;
        // Private whatever the process umask is: the C ABI refuses group/other-accessible roots.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self(root))
    }
}
#[derive(Default)]
pub(crate) struct TestVault {
    secrets: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>,
    pub(crate) fail: AtomicBool,
    pub(crate) fail_branch: AtomicBool,
    cancel_commit: Mutex<Option<std::sync::Arc<CommitGate>>>,
    commit_obstacle: Mutex<Option<PathBuf>>,
    /// The plan hash whose one-shot agent decision approval is armed (test presence).
    agent_approval: Mutex<Option<String>>,
    /// Agent master and pending provisioning items, held by the memory vault (test only).
    agent_items: crate::custody::memory_vault::MemoryPrimaryVault,
}
impl TestVault {
    /// Whether the agent master seed or one of its certificate items is still held (test presence:
    /// the agent items live in the memory store, see `agent_items`).
    pub(crate) fn agent_item_present(
        &self,
        reference: &str,
    ) -> std::result::Result<bool, SdkError> {
        use crate::custody::vault::agent_master_item::AgentMasterCells;
        Ok(self.agent_items.read_item(reference)?.is_some())
    }
    pub(crate) fn entry_count(&self) -> std::result::Result<usize, SdkError> {
        Ok(self.secrets.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?.len())
    }
    pub(crate) fn contains_material(&self, material: &[u8]) -> std::result::Result<bool, SdkError> {
        Ok(self
            .secrets
            .lock()
            .map_err(|_| SdkError::CustodyVaultUnavailable)?
            .values()
            .any(|entry| entry.windows(material.len()).any(|part| part == material)))
    }
    pub(crate) fn primary_for_public_key(
        &self,
        public: &str,
    ) -> std::result::Result<SelfSigningKey, SdkError> {
        let entries = self.secrets.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?;
        for bytes in entries.values().filter(|bytes| bytes.len() == 32) {
            let mut seed = Zeroizing::new([0; 32]);
            seed.copy_from_slice(bytes);
            let key = SelfSigningKey::from_vault_seed(&seed);
            if key.public_key() == public {
                return Ok(key);
            }
        }
        Err(SdkError::CustodyVaultUnavailable)
    }
    fn put(&self, reference: &str, bytes: &[u8]) -> std::result::Result<(), SdkError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        let mut secrets = self.secrets.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?;
        if secrets.contains_key(reference) {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        secrets.insert(reference.into(), Zeroizing::new(bytes.to_vec()));
        Ok(())
    }
}
impl TestVault {
    /// Arm the one-shot agent decision approval for one plan hash (test presence).
    pub(crate) fn arm_agent_decision(&self, plan_hash: &str) -> std::result::Result<(), SdkError> {
        *self.agent_approval.lock().map_err(|_| SdkError::CustodyVaultUnavailable)? =
            Some(plan_hash.into());
        Ok(())
    }
}
impl PrimaryVault for TestVault {
    fn store_agent_master(
        &self,
        reference: &str,
        master: &ramflux_crypto::custody::MasterKey,
    ) -> std::result::Result<(), SdkError> {
        PrimaryVault::store_agent_master(&self.agent_items, reference, master)
    }
    fn certify_agent_master(
        &self,
        reference: &str,
        request: ramflux_crypto::custody::AgentMasterRequest,
    ) -> std::result::Result<
        ramflux_protocol::custody::Envelope<ramflux_protocol::custody::MasterCertificate>,
        SdkError,
    > {
        PrimaryVault::certify_agent_master(&self.agent_items, reference, request)
    }
    fn delete_agent_master(
        &self,
        reference: &str,
        last_range: u64,
    ) -> std::result::Result<(), SdkError> {
        PrimaryVault::delete_agent_master(&self.agent_items, reference, last_range)
    }
    /// Same rules as the memory vault: the primary key must match, the one-shot approval for this
    /// plan hash is consumed, then the primary branch signs the body.
    fn sign_agent_register_decision(
        &self,
        request: crate::custody::AgentDecisionSigning<'_>,
    ) -> std::result::Result<ramflux_protocol::custody::RegisterDecision, SdkError> {
        let body = ramflux_protocol::custody::register_decision_body(request.request)
            .map_err(|_| SdkError::CustodySetupInvalid)?;
        let primary = self.load_primary(request.primary_reference)?;
        if primary.public_key() != request.expected_primary_public_key {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        {
            let mut armed =
                self.agent_approval.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?;
            if armed.as_deref() != Some(request.request.plan_hash.as_str()) {
                return Err(SdkError::CustodyVaultUnavailable);
            }
            *armed = None;
        }
        let branch = self.load_branch(
            request.branch_reference,
            request.principal_id,
            &request.request.signer,
        )?;
        ramflux_crypto::custody::sign_register_decision(&branch.signing, body)
            .map_err(|_| SdkError::CustodyVaultUnavailable)
    }
    fn delete(&self, reference: &str) -> std::result::Result<(), SdkError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        self.secrets.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?.remove(reference);
        // Pending agent items live in the memory store; an absent item is not an error here.
        let _ = PrimaryVault::delete(&self.agent_items, reference);
        Ok(())
    }
    fn preflight(&self) -> std::result::Result<(), SdkError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        Ok(())
    }
    fn store_new(
        &self,
        reference: &str,
        key: &SelfSigningKey,
    ) -> std::result::Result<(), SdkError> {
        self.put(reference, &*key.vault_seed())
    }
    fn load_primary(&self, reference: &str) -> std::result::Result<SelfSigningKey, SdkError> {
        let map = self.secrets.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?;
        let bytes = map.get(reference).ok_or(SdkError::CustodyVaultUnavailable)?;
        if bytes.len() != 32 {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(bytes);
        Ok(SelfSigningKey::from_vault_seed(&seed))
    }
    fn load_branch(
        &self,
        reference: &str,
        principal: &str,
        device: &ramflux_protocol::custody::DeviceRef,
    ) -> std::result::Result<BranchCredentials, SdkError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        let secrets = self.secrets.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?;
        let bytes = secrets
            .get(reference)
            .filter(|bytes| bytes.len() == 64)
            .ok_or(SdkError::CustodyVaultUnavailable)?;
        let mut seeds = Zeroizing::new([0; 64]);
        seeds.copy_from_slice(bytes);
        BranchCredentials::from_vault_seeds(principal, device, &seeds)
    }
    fn store_branch(
        &self,
        reference: &str,
        seeds: &Zeroizing<[u8; 64]>,
    ) -> std::result::Result<(), SdkError> {
        if self.fail_branch.load(Ordering::SeqCst) {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        self.put(reference, &**seeds)?;
        if let Some(gate) =
            self.cancel_commit.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?.take()
        {
            gate.cancel();
        }
        if let Some(path) =
            self.commit_obstacle.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?.take()
        {
            std::fs::write(path, b"incomplete test reservation")?;
        }
        Ok(())
    }
    fn store_provisioning_secret(
        &self,
        reference: &str,
        secret: &[u8],
    ) -> std::result::Result<(), SdkError> {
        self.put(reference, secret)
    }
    fn load_provisioning_secret(
        &self,
        reference: &str,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, SdkError> {
        let secrets = self.secrets.lock().map_err(|_| SdkError::CustodyVaultUnavailable)?;
        secrets.get(reference).cloned().ok_or(SdkError::CustodyVaultUnavailable)
    }
}
pub(crate) fn input(id: &str) -> CreateInput {
    CreateInput {
        local_account_id: id.into(),
        principal_id: format!("principal-{id}"),
        device_id: "primary".into(),
        display_name: "Example Human".into(),
        principal_kind: PrincipalKind::Human,
        custodian_account_id: None,
    }
}
pub(crate) fn words(phrase: &str, positions: [u8; 3]) -> Result<[Zeroizing<String>; 3]> {
    let mut words = [
        Zeroizing::new(String::new()),
        Zeroizing::new(String::new()),
        Zeroizing::new(String::new()),
    ];
    for (target, index) in words.iter_mut().zip(positions) {
        *target = Zeroizing::new(
            phrase.split_whitespace().nth(usize::from(index) - 1).ok_or("position")?.into(),
        );
    }
    Ok(words)
}
pub(crate) fn create(
    root: &Path,
    id: &str,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<BornAccount> {
    create_with_device(root, id, "primary", vault, now)
}
pub(crate) fn create_with_phrase(
    root: &Path,
    id: &str,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<(BornAccount, Zeroizing<String>)> {
    let mut ceremony = CreationCeremony::begin(root, input(id), now)?;
    let phrase = ceremony.show_once()?;
    let positions = ceremony.hidden_challenge()?;
    let account = ceremony.confirm(&words(&phrase, positions)?, vault, now)?;
    Ok((account, phrase))
}
pub(crate) fn create_with_device(
    root: &Path,
    id: &str,
    device: &str,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<BornAccount> {
    Ok(create_with_device_and_phrase(root, id, device, vault, now)?.0)
}
pub(crate) fn create_with_device_and_phrase(
    root: &Path,
    id: &str,
    device: &str,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<(BornAccount, Zeroizing<String>)> {
    let mut input = input(id);
    input.device_id = device.into();
    let mut ceremony = CreationCeremony::begin(root, input, now)?;
    let phrase = ceremony.show_once()?;
    let positions = ceremony.hidden_challenge()?;
    Ok((ceremony.confirm(&words(&phrase, positions)?, vault, now)?, phrase))
}
pub(crate) fn mark_live(root: &Path, id: &str, now: u64) -> Result {
    let mut account = load_account(root, id, now)?;
    account.mark_live(root)?;
    Ok(())
}
/// An agent created for the human account `human` on `root` through the real approved creation
/// flow (decision D6). `vault` holds the human's keys and receives the agent's. The agent's local
/// account id and data passphrase are in the result.
pub(crate) fn create_agent(
    root: &Path,
    human: &str,
    vault: &TestVault,
    name: &str,
    now: u64,
) -> Result<super::agent_creation::test_agent::CreatedAgent> {
    use super::agent_creation::test_agent::{AgentRequest, create_test_agent};
    Ok(create_test_agent(
        &AgentRequest {
            root,
            human_account_id: human,
            human_principal: &format!("principal-{human}"),
            human_vault: vault,
            arm_approval: &|plan_hash| vault.arm_agent_decision(plan_hash),
            agent_vault: vault,
            agent_principal: &format!("principal-{name}"),
            display_name: "Example Agent",
            request_id: &format!("agent-{name}"),
        },
        now,
    )?)
}
#[test]
fn custody_preparation_does_not_persist_recovery_material() -> Result {
    let root = Root::new()?;
    let pending = CreationCeremony::begin(&root.0, input("prepared"), 100)?;
    assert!(!root.0.join("custody_accounts").exists());
    assert_eq!(std::fs::read_dir(&root.0)?.count(), 1);
    drop(pending);
    assert_eq!(std::fs::read_dir(&root.0)?.count(), 1);
    Ok(())
}
#[test]
fn custody_show_once_ordering_and_single_confirmation_attempt_are_enforced() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    let mut ceremony = CreationCeremony::begin(&root.0, input("repeat"), 100)?;
    let phrase = ceremony.show_once()?;
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert!(ceremony.show_once().is_err());
    assert!(ceremony.hidden_challenge().is_err());
    drop(ceremony);
    let mut ceremony = CreationCeremony::begin(&root.0, input("wrong"), 100)?;
    assert!(ceremony.hidden_challenge().is_err());
    assert!(ceremony.show_once().is_err());
    drop(ceremony);
    let mut ceremony = CreationCeremony::begin(&root.0, input("failed"), 100)?;
    let phrase = ceremony.show_once()?;
    let positions = ceremony.hidden_challenge()?;
    assert!(positions.iter().all(|p| (1..=24).contains(p)));
    assert_ne!(positions[0], positions[1]);
    assert_ne!(positions[0], positions[2]);
    assert_ne!(positions[1], positions[2]);
    let mut answers = words(&phrase, positions)?;
    answers[1] = Zeroizing::new("not-a-word".into());
    let error =
        ceremony.confirm(&answers, &vault, 100).expect_err("a mismatched word must be rejected");
    assert!(
        matches!(
            error,
            SdkError::CustodyConfirmRejected(crate::CustodyConfirmReason::WordMismatch {
                position
            }) if position == positions[1]
        ),
        "{error}"
    );
    assert!(!error.to_string().contains("not-a-word"), "{error}");
    assert!(!root.0.join("custody_accounts").exists());
    Ok(())
}
#[test]
fn custody_confirmed_authority_reloads_with_latch_and_without_phrase_or_master_on_disk() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    let mut ceremony = CreationCeremony::begin(&root.0, input("new"), 100)?;
    let phrase = ceremony.show_once()?;
    let positions = ceremony.hidden_challenge()?;
    let account = ceremony.confirm(&words(&phrase, positions)?, &vault, 100)?;
    assert_eq!(account.state(), CreationState::NetworkingPending);
    assert!(matches!(account.require_networking(), Err(SdkError::NetworkingPending)));
    let loaded = load_account(&root.0, "new", 100)?;
    assert_eq!(loaded.record(), account.record());
    for version in [1, 2, 4] {
        assert!(matches!(
            loaded.require_record_version(version),
            Err(SdkError::CustodyModeDowngrade)
        ));
    }
    let path = root.0.join("custody_accounts/new/authority.json");
    let bytes = std::fs::read(&path)?;
    assert!(bytes.len() < 600_000);
    let text = std::str::from_utf8(&bytes)?;
    for forbidden in [
        phrase.as_str(),
        "root_seed",
        "master_seed",
        "self_signing_seed",
        "account_secret",
        "device_seed",
        "current_record",
        "range_records",
        "conflicts",
    ] {
        assert!(!text.contains(forbidden));
    }
    let stored: super::store::StoredAuthority = serde_json::from_slice(&bytes)?;
    assert_ne!(stored.primary_vault_ref, stored.branch_vault_ref);
    assert_eq!(
        vault.load_primary(&stored.primary_vault_ref)?.public_key(),
        loaded.record().body.master_certificate.body.self_signing_public_key
    );
    let mut bad: serde_json::Value = serde_json::from_slice(&bytes)?;
    bad["custody_v3_observed"] = serde_json::Value::Bool(false);
    std::fs::write(&path, serde_json::to_vec(&bad)?)?;
    assert!(load_account(&root.0, "new", 100).is_err());
    assert!(account_exists(&root.0, "new")?);
    Ok(())
}
#[test]
fn custody_vault_failure_removes_the_reservation_and_creates_no_legacy_manifest() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    vault.fail.store(true, Ordering::SeqCst);
    assert!(create(&root.0, "failed", &vault, 100).is_err());
    assert!(!account_exists(&root.0, "failed")?, "vault failure left a locked account");
    assert!(matches!(
        ramflux_storage::AccountIndex::open(&root.0)?.account("failed"),
        Err(ramflux_storage::StorageError::AccountNotFound(_))
    ));
    assert!(load_account(&root.0, "failed", 100).is_err());
    let _again = CreationCeremony::begin(&root.0, input("failed"), 100)?;
    Ok(())
}
#[test]
fn custody_agent_genesis_is_bound_to_the_human_primary_through_the_approved_flow() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    let now = super::network_now()?;
    let human = create(&root.0, "human", &vault, now)?;
    mark_live(&root.0, "human", now)?;
    let created = create_agent(&root.0, "human", &vault, "service", now)?;
    let agent = load_account(&root.0, &created.account_id, now + 3)?;
    assert_eq!(
        agent.record().body.master_certificate.body.primary_device_ref.account_anchor,
        human.record().body.account_anchor,
        "the agent names the human primary it was approved by"
    );
    assert_eq!(agent.custodian_account_id(), Some("human"));
    Ok(())
}

#[test]
fn agent_bundle_is_private_custodian_bound_and_one_shot() -> Result {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let root = Root::new()?;
    let vault = TestVault::default();
    let now = super::network_now()?;
    create(&root.0, "human", &vault, now)?;
    mark_live(&root.0, "human", now)?;
    let created = create_agent(&root.0, "human", &vault, "agent", now)?;
    let id = created.account_id.as_str();
    let secret = created.passphrase.as_bytes();
    let listed = super::store::list_accounts(&root.0, now + 3)?;
    let agent =
        listed.iter().find(|row| row["local_account_id"] == id).ok_or("agent summary missing")?;
    assert_eq!(agent["custodian_account_id"], "human");
    assert!(!agent.to_string().contains("provisioning_vault_ref"));
    let path = root.0.join("agent.bundle");
    super::store::export_agent_credentials(&root.0, "human", id, &path, &vault, now + 3)?;
    #[cfg(unix)]
    assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    let bytes = std::fs::read(&path)?;
    let bundle: super::store::AgentProvisioningBundle = serde_json::from_slice(&bytes)?;
    assert_eq!(bundle.account_id, id);
    assert_eq!(bundle.data_passphrase.as_bytes(), secret);
    let fields: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        fields.as_object().map(serde_json::Map::len),
        Some(2),
        "the bundle carries only the account id and the data passphrase"
    );
    assert!(
        super::store::export_agent_credentials(
            &root.0,
            "human",
            id,
            &root.0.join("second.bundle"),
            &vault,
            now + 3,
        )
        .is_err()
    );
    assert!(
        super::store::export_agent_credentials(
            &root.0,
            id,
            id,
            &root.0.join("invalid.bundle"),
            &vault,
            now + 3,
        )
        .is_err()
    );
    Ok(())
}
#[tokio::test]
async fn custody_gateway_refuses_before_network_io_and_legacy_proof_generation() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    let account = create(&root.0, "new", &vault, 100)?;
    let mut client = crate::RamfluxClient::new();
    client.load_born_v3_account(&root.0, "new", 100)?;
    assert!(matches!(
        client.observe_device_manifest_json(
            serde_json::Value::Null,
            &account.record().body.account_anchor
        ),
        Err(SdkError::CustodyModeDowngrade)
    ));
    assert!(matches!(
        client.authorize_current_device("node", vec![], 100, 200),
        Err(SdkError::NetworkingPending)
    ));
    let endpoint = crate::GatewayQuicEndpointConfig {
        bind_addr: "127.0.0.1:0".parse()?,
        gateway_addr: "127.0.0.1:1".parse()?,
        server_name: "invalid.example".into(),
        ca_cert: root.0.join("nonexistent.pem"),
        principal_id: "unused".into(),
        device_id: "primary".into(),
        target_delivery_id: "unused".into(),
        prekey_http_url: None,
    };
    assert!(matches!(
        crate::GatewaySessionConfig::auto(endpoint.clone()).with_account_identity(&client),
        Err(SdkError::NetworkingPending)
    ));
    let config = crate::GatewaySessionConfig::auto(endpoint).with_born_v3_account(&account);
    let legacy = ramflux_crypto::create_identity_root("unused", [1; 32]);
    let branch = ramflux_crypto::create_device_branch("unused", "primary", 1, [2; 32]);
    assert!(matches!(
        config.clone().with_owned_device(&legacy, branch),
        Err(SdkError::NetworkingPending)
    ));
    assert!(matches!(
        crate::GatewaySessionEngine::connect(config).await,
        Err(SdkError::NetworkingPending)
    ));
    Ok(())
}

/// P07 case set of the growing cleanup contract: export conversion and serializer/destination
/// failure paths. Every owned buffer is observed after cleanup, not merely trait-asserted.
#[test]
fn linux_vault_owned_buffers_clear_on_all_exits() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    let now = super::network_now()?;
    create(&root.0, "human", &vault, now)?;
    mark_live(&root.0, "human", now)?;
    // Setup first (no observed buffers), then one scoped Session per exported case.
    let mut cases: Vec<(String, &[u8], bool)> = Vec::new();
    for (name, secret, occupied) in [
        ("agent-a", &b"\xff\xfe-not-utf8-passphrase"[..], false),
        ("agent-b", &b"valid-agent-data-passphrase"[..], true),
    ] {
        // Create through the approved creation flow, then model corrupted vault bytes to reach
        // the export UTF-8 cleanup branch independently of creation validation.
        let created = create_agent(&root.0, "human", &vault, name, now)?;
        let account = created.account_id;
        let born = load_account(&root.0, &account, now + 3)?;
        let reference = format!("agent-provisioning:{}", born.primary_vault_ref());
        vault.delete(&reference)?;
        vault.store_provisioning_secret(&reference, secret)?;
        if occupied {
            // Destination failure after the passphrase String was built.
            std::fs::write(root.0.join(format!("{account}.bundle")), b"occupied")?;
        }
        cases.push((account, secret, occupied));
    }
    for (account, secret, occupied) in cases {
        let account = account.as_str();
        let _session = super::observer::begin(&[
            "p07-export-utf8",
            "p07-export-passphrase",
            "p07-export-serializer",
        ]);
        let path = root.0.join(format!("{account}.bundle"));
        let outcome = super::store::export_agent_credentials(
            &root.0,
            "human",
            account,
            &path,
            &vault,
            now + 3,
        );
        if occupied {
            // Destination failure: the exact I/O class, not any error.
            assert!(
                matches!(&outcome, Err(crate::SdkError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists),
                "{account}: {outcome:?}"
            );
        } else {
            assert!(matches!(outcome, Err(crate::SdkError::CustodySetupInvalid)), "{account}");
        }
        let observed = super::observer::take();
        let mut expected = vec!["p07-export-utf8"];
        if occupied {
            expected.push("p07-export-passphrase");
            expected.push("p07-export-serializer");
        }
        for label in expected {
            let seen = observed
                .iter()
                .find(|item| item.label == label)
                .ok_or_else(|| format!("{account}: missing {label}"))?;
            // A full-allocation observation: never empty, never smaller than the secret.
            assert!(seen.capacity >= secret.len() && seen.capacity > 0, "{account}: {label}");
            assert_eq!(seen.bytes.len(), seen.capacity, "{account}: {label} saw a partial slice");
            assert!(seen.bytes.iter().all(|b| *b == 0), "P07 uncleared {label}");
            if label == "p07-export-serializer" {
                // Exactly sized up front: no reallocation left an unguarded copy behind.
                let secret_text = std::str::from_utf8(secret)?;
                let reference = ramflux_protocol::canonical_json_bytes(&serde_json::json!({
                    "account_id": account,
                    "data_passphrase": secret_text,
                }))?;
                assert_eq!(seen.capacity, reference.len(), "{account}: serializer capacity");
            }
        }
    }
    Ok(())
}
/// A serializer failure after N passphrase bytes still wipes the complete allocation.
#[test]
fn custody_agent_bundle_serializer_wipes_on_partial_write_failure() -> Result {
    let passphrase = "partial-write-secret";
    for after in [1, passphrase.len() / 2, passphrase.len()] {
        let bundle = super::store::AgentProvisioningBundle {
            account_id: "agent-partial".into(),
            data_passphrase: passphrase.into(),
        };
        let expected = ramflux_protocol::canonical_json_bytes(&bundle)?.len();
        let _session = super::observer::begin(&["p07-export-serializer"]);
        let outcome = super::store::BundleBytes::serialize_failing(&bundle, after);
        assert!(matches!(outcome, Err(crate::SdkError::CustodySetupInvalid)), "after {after}");
        let observed = super::observer::take();
        let seen = observed
            .iter()
            // Other tests may drop same-label buffers meanwhile; ours has the exact capacity.
            .find(|item| item.label == "p07-export-serializer" && item.capacity == expected)
            .ok_or_else(|| format!("after {after}: missing p07-export-serializer"))?;
        assert_eq!(seen.capacity, expected, "after {after}: full capacity");
        assert!(seen.capacity >= after, "after {after}");
        assert_eq!(seen.bytes.len(), seen.capacity, "after {after}: partial slice");
        assert!(seen.bytes.iter().all(|b| *b == 0), "after {after}: uncleared partial write");
    }
    Ok(())
}
/// The guarded writer must be byte-identical to the canonical JSON encoder for every escape class.
#[test]
fn custody_agent_bundle_bytes_match_canonical_json() -> Result {
    let _session = super::observer::begin(&["p07-export-serializer"]);
    let long = "x".repeat(8192);
    let fixtures: [(&str, String); 17] = [
        ("len1", "a".into()),
        ("len8192", long),
        ("quote", "a\"b".into()),
        ("backslash", "a\\b".into()),
        ("nul", "a\u{0}b".into()),
        ("bs", "a\u{8}b".into()),
        ("tab", "a\tb".into()),
        ("lf", "a\nb".into()),
        ("ff", "a\u{c}b".into()),
        ("cr", "a\rb".into()),
        ("us", "a\u{1f}b".into()),
        ("del", "a\u{7f}b".into()),
        ("ls", "a\u{2028}b".into()),
        ("astral", "a\u{1F600}b".into()),
        ("mixed", "\"\\\u{1}\u{1F600}\u{2029}é".into()),
        ("space", "\u{20}".into()),
        ("empty", String::new()),
    ];
    for (name, passphrase) in fixtures {
        let bundle = super::store::AgentProvisioningBundle {
            account_id: format!("acct-{name}\"\n"),
            data_passphrase: passphrase,
        };
        let expected = ramflux_protocol::canonical_json_bytes(&bundle)?;
        let written = super::store::BundleBytes::serialize(&bundle)?;
        assert_eq!(written.as_slice(), expected.as_slice(), "{name}");
    }
    Ok(())
}
#[test]
fn custody_partial_vault_import_cannot_be_retried_as_a_legacy_account() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    vault.fail_branch.store(true, Ordering::SeqCst);
    assert!(create(&root.0, "partial", &vault, 100).is_err());
    assert!(!account_exists(&root.0, "partial")?, "partial vault import left a locked account");
    assert!(!root.0.join("custody_accounts/partial/authority.json").exists());
    let mut legacy = crate::RamfluxClient::new();
    legacy.open_account_index(&root.0)?;
    assert!(matches!(
        legacy.unlock_account("partial", b"data-secret"),
        Err(SdkError::Storage(ramflux_storage::StorageError::AccountNotFound(_)))
    ));
    assert!(matches!(
        ramflux_storage::AccountIndex::open(&root.0)?.account("partial"),
        Err(ramflux_storage::StorageError::AccountNotFound(_))
    ));
    assert_eq!(vault.secrets.lock().map_err(|_| "vault lock")?.len(), 0);
    Ok(())
}

#[test]
fn custody_valid_sibling_authority_cannot_replace_the_indexed_local_anchor() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    let first = create(&root.0, "first", &vault, 100)?;
    create(&root.0, "second", &vault, 100)?;
    let mut public: serde_json::Value = serde_json::from_slice(&std::fs::read(
        root.0.join("custody_accounts/second/authority.json"),
    )?)?;
    public["local_account_id"] = serde_json::json!("first");
    std::fs::write(
        root.0.join("custody_accounts/first/authority.json"),
        serde_json::to_vec(&public)?,
    )?;
    assert!(load_account(&root.0, "first", 100).is_err());
    assert_eq!(
        ramflux_storage::AccountIndex::open(&root.0)?.account("first")?.principal_commitment,
        first.record().body.account_anchor
    );
    Ok(())
}
#[test]
fn custody_loading_requires_a_separate_client_from_an_existing_legacy_identity() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    create(&root.0, "born", &vault, 100)?;
    let mut legacy = crate::RamfluxClient::new();
    let original = legacy.create_identity_root("legacy", [27; 32]);
    assert!(matches!(
        legacy.load_born_v3_account(&root.0, "born", 100),
        Err(SdkError::CustodySetupInvalid)
    ));
    assert_eq!(
        legacy.identity_root.as_ref().map(|root| root.principal_id.as_str()),
        Some(original.principal_id.as_str())
    );
    assert!(legacy.born_v3_account.is_none());
    Ok(())
}

#[test]
fn custody_cancel_during_persistence_removes_new_primary_and_branch_credentials() -> Result {
    let root = Root::new()?;
    let vault = TestVault::default();
    let mut pending = CreationCeremony::begin(&root.0, input("cancelled-commit"), 100)?;
    let phrase = pending.show_once()?;
    let positions = pending.hidden_challenge()?;
    let gate = std::sync::Arc::new(CommitGate::new(pending.deadline()));
    pending.guard_commit(std::sync::Arc::clone(&gate));
    *vault.cancel_commit.lock().map_err(|_| "vault lock")? = Some(gate);
    assert!(
        pending
            .confirm_with_passphrase(&words(&phrase, positions)?, &vault, 100, b"314159")
            .is_err()
    );
    assert_eq!(vault.secrets.lock().map_err(|_| "vault lock")?.len(), 0);
    assert!(
        !account_exists(&root.0, "cancelled-commit")?,
        "cancelled confirm left a locked account"
    );
    assert!(
        list_accounts(&root.0, 100)?.is_empty(),
        "cancelled confirm stayed in the account list"
    );
    assert_eq!(crate::custody::failed_setup(&root.0, "cancelled-commit")?, None);
    Ok(())
}

#[test]
fn list_accounts_distinguishes_in_progress_pairing_staging_from_failed_pre_authority_setup()
-> TestResult {
    let root = Root::new()?;
    let pairing_dir = root.0.join("custody_accounts").join("joining-device");
    std::fs::create_dir_all(&pairing_dir)?;
    std::fs::write(pairing_dir.join("pairing-reservation.json"), b"{}")?;

    // Positive control: active `proposal_pending` / pairing reservation before `authority.json`
    // is written must report `setup_incomplete: true`, `setup_failed: false`, and NO `setup_error`.
    assert!(crate::custody::pairing_setup_in_progress(&root.0, "joining-device")?);
    assert_eq!(crate::custody::failed_setup(&root.0, "joining-device")?, None);

    // Negative control: a bare abandoned pre-authority directory with no pairing markers
    // must still be flagged as `setup_failed: true` / `CustodySetupInvalid`.
    let abandoned_dir = root.0.join("custody_accounts").join("abandoned-genesis");
    std::fs::create_dir_all(&abandoned_dir)?;
    assert!(!crate::custody::pairing_setup_in_progress(&root.0, "abandoned-genesis")?);
    assert_eq!(
        crate::custody::failed_setup(&root.0, "abandoned-genesis")?,
        Some("setup_failed_before_authority")
    );

    let listed = list_accounts(&root.0, 100)?;
    assert_eq!(listed.len(), 2, "both directories must appear in raw custody list_accounts");
    let abandoned = &listed[0];
    assert_eq!(abandoned["local_account_id"], "abandoned-genesis");
    assert_eq!(abandoned["setup_incomplete"], true);
    assert_eq!(abandoned["setup_failed"], true);
    assert_eq!(abandoned["reason"], "setup_failed_before_authority");
    assert_eq!(abandoned["setup_error"], "CustodySetupInvalid");

    let joining = &listed[1];
    assert_eq!(joining["local_account_id"], "joining-device");
    assert_eq!(joining["setup_incomplete"], true);
    assert_eq!(joining["setup_failed"], false);
    assert_eq!(joining["reason"], "pairing_in_progress");
    assert!(
        joining.get("setup_error").is_none(),
        "in-progress pairing staging must not emit false CustodySetupInvalid setup_error"
    );
    Ok(())
}
