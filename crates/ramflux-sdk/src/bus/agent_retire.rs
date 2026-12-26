// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Node proof for `agent.retire` (the current primary) and the node half of `agent.delete`
//! (the agent device, while the host fence still passes). One connect attempt. The retirement
//! record changes only after the node accepts. A leftover authority-refresh marker is settled
//! first, because that marker fences a primary until the next unlock.

use super::actor::AccountActor;
use super::supervisor::Supervisor;
use crate::SdkError;
use crate::custody::agent_creation::{AgentCreationStore, agent_account_id};
use crate::custody::{CustodyConnection, CustodyNetworkConfig, PrimaryVault};
use crate::gateway::GatewayQuicEndpointConfig;
use crate::node::NodeProfile;
use ramflux_protocol::custody::BindingMode;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub(super) struct AgentAdmissionGuard {
    client: crate::RamfluxClient,
    account_id: String,
    had_device_wrap: bool,
}

impl Drop for AgentAdmissionGuard {
    fn drop(&mut self) {
        self.client.active_account_db = None;
        if !self.had_device_wrap
            && let Ok(index) = self.client.account_index()
        {
            let _ = index.clear_device_wrapped_db_key(&self.account_id);
        }
    }
}

pub(super) async fn prove_primary_retire(
    supervisor: &Supervisor,
    actor: &AccountActor,
    human: &str,
    agent_anchor: &str,
) -> Result<(), SdkError> {
    let root = supervisor.config.data_root.clone();
    let now = super::custody_setup::now()?;
    if load_record(&root, human, agent_anchor)?.is_none()
        && !super::agent_directory::anchor_is_hosted(actor, agent_anchor).await?
    {
        return Err(SdkError::AgentCreationRefused("agent_not_found"));
    }
    actor.settle_primary_admission().await?;
    require_local_primary(&root, human, now)?;
    let node = home_node(actor).await.map_err(super::agent_methods::post_effect_backpressure)?;
    let profile = supervisor.node_profile(&node)?;
    let device = local_device_id(&root, human, now)?;
    let admission =
        actor.pairing_admission().await.map_err(super::agent_methods::post_effect_backpressure)?;
    let config =
        proof_config(&root, &profile, human, &device, binding_mode(supervisor), admission).await?;
    let vault = super::custody_setup::primary_provider(&supervisor.config);
    Box::pin(CustodyConnection::prove_agent_retirement(config, vault, agent_anchor.to_owned()))
        .await
}

pub(super) async fn prove_agent_delete(
    supervisor: &Supervisor,
    actor: &AccountActor,
    human: &str,
    agent_anchor: &str,
) -> Result<(), SdkError> {
    let root = supervisor.config.data_root.clone();
    require_active_record(&root, human, agent_anchor)?;
    let agent_account = agent_account(&root, human, agent_anchor)?
        .ok_or(SdkError::AgentCreationRefused("agent_not_found"))?;
    let vault = super::custody_setup::primary_provider(&supervisor.config);
    let (admission_guard, admission) =
        open_agent_admission(supervisor, &root, human, &agent_account, vault.as_ref())?;
    let now = super::custody_setup::now()?;
    let device = local_device_id(&root, &agent_account, now)?;
    let node = home_node(actor).await.map_err(super::agent_methods::post_effect_backpressure)?;
    let profile = supervisor.node_profile(&node)?;
    let config =
        proof_config(&root, &profile, &agent_account, &device, binding_mode(supervisor), admission)
            .await?;
    let outcome =
        Box::pin(CustodyConnection::prove_agent_retirement(config, vault, agent_anchor.to_owned()))
            .await;
    drop(admission_guard);
    outcome
}

pub(super) fn open_agent_admission(
    supervisor: &Supervisor,
    root: &Path,
    human: &str,
    agent_account: &str,
    vault: &dyn PrimaryVault,
) -> Result<
    (Option<AgentAdmissionGuard>, Option<Arc<ramflux_storage::PairingAdmissionReader>>),
    SdkError,
> {
    let Some(reference) = agent_provisioning_reference(root, human, agent_account)? else {
        return Ok((None, None));
    };
    let secret = vault.load_provisioning_secret(&reference)?;
    let passphrase = Zeroizing::new(
        std::str::from_utf8(&secret).map_err(|_| SdkError::CustodySetupInvalid)?.to_owned(),
    );
    let mut client = crate::RamfluxClient::new();
    client.account_index = Some(supervisor.index.clone());
    client.open_account_index(root)?;
    let had_device_wrap =
        client.account_index()?.load_device_wrapped_db_key(agent_account)?.is_some();
    client.bind_device_unlock(
        root,
        vault,
        agent_account,
        crate::client::device_unlock::DeviceSecret::Load,
    )?;
    let mut guard =
        AgentAdmissionGuard { client, account_id: agent_account.to_owned(), had_device_wrap };
    guard.client.unlock_account(agent_account, passphrase.as_bytes())?;
    drop(passphrase);
    crate::bus::couriers::layer_publish::repair_on_unlock(
        &mut guard.client,
        root,
        agent_account,
        vault,
    )?;
    let reader = Arc::new(guard.client.account_db()?.pairing_admission_reader());
    Ok((Some(guard), Some(reader)))
}

fn agent_provisioning_reference(
    root: &Path,
    human: &str,
    agent_account: &str,
) -> Result<Option<String>, SdkError> {
    let directory = root.join("custody_accounts").join(human).join("agent_creation");
    if !directory.is_dir() {
        return Ok(None);
    }
    let store = AgentCreationStore::open(root.to_path_buf(), human)?;
    Ok(store
        .records()?
        .into_iter()
        .filter(|candidate| candidate.account_id.as_deref() == Some(agent_account))
        .find_map(|candidate| {
            candidate
                .vault_refs
                .into_iter()
                .find(|reference| reference.starts_with("agent-provisioning:"))
        }))
}

fn binding_mode(supervisor: &Supervisor) -> BindingMode {
    #[cfg(test)]
    {
        supervisor.config.rebind_binding_mode.unwrap_or(BindingMode::HomeRelayReceipt)
    }
    #[cfg(not(test))]
    {
        let _ = supervisor;
        BindingMode::HomeRelayReceipt
    }
}

async fn home_node(actor: &AccountActor) -> Result<String, SdkError> {
    actor.agent_home_node().await?.ok_or(SdkError::NetworkingPending)
}

fn require_active_record(root: &Path, human: &str, agent: &str) -> Result<(), SdkError> {
    let Some(record) = load_record(root, human, agent)? else {
        return Err(SdkError::AgentCreationRefused("agent_not_found"));
    };
    if record.lifecycle != crate::agent_record::LIFECYCLE_ACTIVE {
        return Err(SdkError::AgentCreationRefused("unsupported"));
    }
    Ok(())
}

fn load_record(
    root: &Path,
    human: &str,
    agent: &str,
) -> Result<Option<crate::agent_record::StoredAgentRecord>, SdkError> {
    let directory = root.join("custody_accounts").join(human).join("agent_creation");
    if !directory.is_dir() {
        return Ok(None);
    }
    let store = AgentCreationStore::open(root.to_path_buf(), human)?;
    crate::agent_record::AgentRecordStore::at(store.agent_record_dir()).load(agent)
}

fn agent_account(root: &Path, human: &str, agent: &str) -> Result<Option<String>, SdkError> {
    let directory = root.join("custody_accounts").join(human).join("agent_creation");
    if !directory.is_dir() {
        return Ok(None);
    }
    let store = AgentCreationStore::open(root.to_path_buf(), human)?;
    agent_account_id(&store, agent)
}

fn require_local_primary(root: &Path, human: &str, now: u64) -> Result<(), SdkError> {
    let account = crate::custody::load_account(root, human, now)?;
    let own = account.local_device_id()?;
    let body = &account.record().body;
    let primary = &body.master_certificate.body.primary_device_ref;
    if primary.device_id != own || primary.account_anchor != body.account_anchor {
        return Err(SdkError::AgentCreationRefused("creation_not_primary"));
    }
    Ok(())
}

fn local_device_id(root: &Path, account_id: &str, now: u64) -> Result<String, SdkError> {
    let account = crate::custody::load_account(root, account_id, now)?;
    Ok(account.local_device_id()?.to_owned())
}

async fn proof_config(
    root: &Path,
    profile: &NodeProfile,
    account_id: &str,
    device_id: &str,
    binding_mode: BindingMode,
    pairing_admission: Option<std::sync::Arc<ramflux_storage::PairingAdmissionReader>>,
) -> Result<CustodyNetworkConfig, SdkError> {
    let unset = std::net::SocketAddr::from(([0, 0, 0, 0], 0));
    let endpoint = profile
        .gateway_config(
            root,
            GatewayQuicEndpointConfig {
                bind_addr: unset,
                gateway_addr: unset,
                server_name: String::new(),
                ca_cert: PathBuf::new(),
                principal_id: String::new(),
                device_id: device_id.to_owned(),
                target_delivery_id: String::new(),
                prekey_http_url: None,
            },
        )
        .await?;
    Ok(CustodyNetworkConfig {
        pairing_admission,
        account_root: root.to_path_buf(),
        account_id: account_id.to_owned(),
        device_id: device_id.to_owned(),
        gateway_address: crate::node::resolve_node_addr(&profile.gateway.tcp_addr).await?,
        server_name: endpoint.server_name,
        ca_certificate: endpoint.ca_cert,
        node_id: profile.node_id.clone(),
        node_public_key: profile.node_public_key.clone(),
        audience: profile.node_id.clone(),
        binding_mode,
        allow_no_channel_binding: false,
        timeout: Duration::from_secs(10),
    })
}
