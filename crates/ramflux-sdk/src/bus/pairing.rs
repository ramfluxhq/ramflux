// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Root-bound ceremony construction; ordinary session setup never owns this connection.
use super::state::LocalBusDaemonState;
use crate::custody::pairing::{
    FreshPairingNative, HttpRelay, LocalPairingParticipant, NativePairingPublication,
    NativePairingQuery, PairingActor, PairingIdentity, install_actor_with_writer,
    private_credential::provider_for_account, rebase_idle_actor, work_signal,
};
use crate::{
    GatewayCustodyConfig, GatewayQuicEndpointConfig, GatewaySessionConfig, LocalBusFrame, SdkError,
};
use ramflux_protocol::custody::pairing::{
    PairingWire,
    local_dto::{Begin, FullTransferBegin, Join, JoinQrAccept, StatusRequest},
};
use ramflux_protocol::custody::{DeviceRef, object_hash};
use std::sync::{Arc, Mutex};

pub(crate) mod capability;
pub(in crate::bus) mod events;
pub(crate) mod home_node;
pub(in crate::bus) mod qr_rendezvous;
mod staged_resume;
#[cfg(test)]
pub(crate) use staged_resume::unlock_for_test;

pub(super) struct StagedResume {
    config: Arc<crate::LocalBusConfig>,
    nodes: Arc<crate::node::NodeStore>,
    account: String,
    request: StatusRequest,
    owner: staged_resume::Owner,
}
impl StagedResume {
    fn new(
        state: &LocalBusDaemonState,
        account: &str,
        request: StatusRequest,
    ) -> Result<Self, SdkError> {
        Ok(Self {
            config: Arc::new(state.config.clone()),
            nodes: Arc::new(state.nodes.clone()),
            account: account.into(),
            request,
            owner: staged_resume::Owner::new(&state.config.data_root, account)?,
        })
    }
    pub(super) async fn install(&self) -> Result<(), SdkError> {
        staged_resume::install(
            self.config.clone(),
            self.nodes.clone(),
            &self.account,
            &self.request,
            &self.owner,
        )
        .await
    }
    pub(super) async fn drain(&self, cancel: bool) {
        self.owner.drain(cancel).await;
    }
}
pub(super) fn capture_staged_resume(
    state: &LocalBusDaemonState,
    account: &str,
    request: &LocalBusFrame,
) -> Result<Option<StagedResume>, SdkError> {
    if request.method != "device.transfer.status"
        || state.accounts.contains_key(account)
        || work_signal(&state.config.data_root, account).is_some()
    {
        return Ok(None);
    }
    let status: StatusRequest = serde_json::from_value(request.body.clone())?;
    if !state.config.pairing.as_ref().is_some_and(|config| config.enabled)
        || !staged_resume::has_pending(&state.config.data_root, account, &status)?
    {
        return Err(SdkError::PairingCode("NotFound"));
    }
    Ok(Some(StagedResume::new(state, account, status)?))
}

pub(super) async fn ensure_actor(
    state: &LocalBusDaemonState,
    account_id: &str,
    request: &LocalBusFrame,
) -> Result<(), SdkError> {
    if work_signal(&state.config.data_root, account_id).is_some() {
        if !state.accounts.contains_key(account_id)
            && matches!(
                request.method.as_str(),
                "device.pair.join" | "device.transfer.join" | "device.pair.join_qr.accept"
            )
            && crate::custody::pairing::can_replace_staging_actor(
                &state.config.data_root,
                account_id,
            )
            .await
        {
            crate::custody::pairing::remove_actor_and_drain(&state.config.data_root, account_id)
                .await?;
        } else {
            // The installed actor kept the head of its last ceremony; a removal or another
            // authority change since then must not leak into the next invitation's base.
            if matches!(request.method.as_str(), "device.pair.begin" | "device.transfer.begin") {
                let root = &state.config.data_root;
                let now = crate::custody::network_now()?;
                let current =
                    crate::custody::load_account_after_install(root, account_id, now).await?;
                let record = current.record();
                let hash = object_hash(record)?;
                rebase_idle_actor(root, account_id, hash, record.body.device_set_epoch).await?;
            }
            return Ok(());
        }
    }
    let requires_enrollment_capacity = match request.method.as_str() {
        "device.pair.begin" => {
            let begin: Begin = serde_json::from_value(request.body.clone())?;
            begin.validate().map_err(|_| SdkError::PairingCode("InvalidInput"))?;
            true
        }
        "device.transfer.begin" => {
            let begin: FullTransferBegin = serde_json::from_value(request.body.clone())?;
            begin.validate().map_err(|_| SdkError::PairingCode("InvalidInput"))?;
            begin.recipient_mode == "new"
        }
        "device.pair.join" | "device.transfer.join" => {
            let join = validated_join(request)?;
            return if join.token.invitation.body.recipient_mode == "existing" {
                install_source(state, account_id, Some(&join), None, false).await
            } else {
                install_new_recipient(state, account_id, join, None).await
            };
        }
        "device.pair.join_qr.accept" => {
            let accept: JoinQrAccept = crate::custody::pairing::bus_body(request.body.clone())?;
            accept.validate().map_err(|_| SdkError::PairingCode("InvalidInput"))?;
            let (join, profile) = crate::custody::pairing::rendezvous::take_delivered_for_accept(
                &state.config.data_root,
                account_id,
                &accept,
            )?;
            return install_new_recipient(state, account_id, join, Some(profile)).await;
        }
        "device.transfer.status" => {
            let status: StatusRequest = serde_json::from_value(request.body.clone())?;
            status.validate().map_err(|_| SdkError::PairingCode("InvalidInput"))?;
            return if state.accounts.contains_key(account_id) {
                install_source(state, account_id, None, Some(&status), false).await
            } else {
                let captured = StagedResume::new(state, account_id, status)?;
                let result = captured.install().await;
                captured.drain(result.is_err()).await;
                result
            };
        }
        _ => return Ok(()),
    };
    install_source(state, account_id, None, None, requires_enrollment_capacity).await
}

async fn install_source(
    state: &LocalBusDaemonState,
    account_id: &str,
    recipient: Option<&Join>,
    resume: Option<&StatusRequest>,
    requires_enrollment_capacity: bool,
) -> Result<(), SdkError> {
    let config = state
        .config
        .pairing
        .clone()
        .filter(|config| config.enabled)
        .ok_or(SdkError::PairingCode("NotFound"))?;
    let account = state
        .accounts
        .get(account_id)
        .ok_or_else(|| SdkError::AccountNotOpen(account_id.into()))?;
    let root = &state.config.data_root;
    let native = source_authority(root, account_id, recipient, resume)?;
    let record = native.record();
    let device_id = native.local_device_id()?;
    let device = record
        .body
        .devices
        .iter()
        .find(|device| device.device_id == device_id)
        .ok_or(SdkError::CustodySetupInvalid)?;
    let reference = DeviceRef {
        account_anchor: record.body.account_anchor.clone(),
        device_id: device_id.into(),
        device_epoch: device.device_epoch,
    };
    account.client.account_db()?.recover_pairing()?;
    let primary = if let Some(request) = resume {
        retained_data_role(account.client.account_db()?, request, &reference, record)?
    } else {
        source_or_linked_role(recipient, &reference, record)?
    };
    if requires_enrollment_capacity {
        crate::custody::pairing::require_enrollment_capacity(record)?;
    }
    let saved = account.client.account_db()?.load_actor_state::<String>("account/node-id")?;
    let profile =
        state.nodes.selected(saved.as_deref(), saved.is_some())?.ok_or(SdkError::NoNodeSelected)?;
    capability::require_for_new_ceremony(&profile, resume.is_none())?;
    let (gateway, vault) = build_source_gateway(
        state,
        account_id,
        account,
        &profile,
        &record.body.principal_id,
        device_id,
    )
    .await?;
    let network = crate::gateway::proof_network_config(&gateway)?;
    let recipient_node = verified_recipient_node(recipient, network.clone(), &gateway).await?;
    let proof = FreshPairingNative::for_gateway(network, vault.clone(), gateway.clone());
    let runtime = tokio::runtime::Handle::current();
    let participant = Arc::new(LocalPairingParticipant {
        root: root.clone(),
        account_id: account_id.into(),
        vault,
        provider: provider_for_account(root, account_id.into())?,
        db: Mutex::new(None),
        persist: Arc::new(NativePairingPublication {
            native: proof.clone(),
            runtime: runtime.clone(),
        }),
        query: Arc::new(NativePairingQuery { config: gateway, runtime }),
    });
    let mut actor = PairingActor::new(
        PairingIdentity {
            account_id: account_id.into(),
            local_ref: reference,
            master_public_key: Some(record.body.master_certificate.body.master_public_key.clone()),
            base_record_hash: object_hash(record)?,
            base_epoch: record.body.device_set_epoch,
            is_primary: primary,
        },
        Some(proof),
        Arc::new(HttpRelay::from_config(&config)?),
        config,
    );
    if let Some(node) = recipient_node {
        actor.set_full_node(node);
    }
    actor.set_home_node(profile.node_public_key.clone(), profile.discovery_origin().ok());
    actor.set_participant(participant);
    let writer = actor.bind_frontend_writer(account.client.account_db()?)?;
    install_actor_with_writer(root, account_id.into(), actor, Some(writer))
}

async fn build_source_gateway(
    state: &LocalBusDaemonState,
    account_id: &str,
    account: &super::state::LocalBusAccountState,
    profile: &crate::node::NodeProfile,
    principal_id: &str,
    device_id: &str,
) -> Result<(GatewaySessionConfig, Arc<dyn crate::custody::PrimaryVault>), SdkError> {
    let root = &state.config.data_root;
    let old = &account.gateway_config;
    let endpoint = profile
        .gateway_config(
            root,
            GatewayQuicEndpointConfig {
                bind_addr: old.bind_addr,
                gateway_addr: old.gateway_addr,
                server_name: old.server_name.clone(),
                ca_cert: old.ca_cert.clone(),
                principal_id: principal_id.into(),
                device_id: device_id.into(),
                target_delivery_id: old.target_delivery_id.clone(),
                prekey_http_url: None,
            },
        )
        .await?;
    let tcp = crate::node::resolve_node_addr(&profile.gateway.tcp_addr).await?;
    let vault = super::custody_setup::primary_provider(&state.config);
    let gateway = GatewaySessionConfig::auto(endpoint)
        .with_host_network(&state.config)
        .with_tcp_gateway_addr(tcp)
        .with_native_custody(GatewayCustodyConfig {
            account_root: root.clone(),
            account_id: account_id.into(),
            node_id: profile.node_id.clone(),
            node_public_key: profile.node_public_key.clone(),
            vault: vault.clone(),
        })
        .with_account_identity(&account.client)?;
    Ok((gateway, vault))
}

fn source_authority(
    root: &std::path::Path,
    account: &str,
    recipient: Option<&Join>,
    resume: Option<&StatusRequest>,
) -> Result<crate::custody::BornAccount, SdkError> {
    let native = actor_authority(root, account, resume.is_some())?;
    if recipient.is_none() && resume.is_none() && native.branch_pending() {
        return Err(SdkError::NetworkingPending);
    }
    Ok(native)
}

fn actor_authority(
    root: &std::path::Path,
    account: &str,
    data_only: bool,
) -> Result<crate::custody::BornAccount, SdkError> {
    let now = crate::custody::network_now()?;
    if data_only {
        crate::custody::load_data_account(root, account, now)
    } else {
        crate::custody::load_account(root, account, now)
    }
}

async fn verified_recipient_node(
    recipient: Option<&Join>,
    network: crate::custody::CustodyNetworkConfig,
    gateway: &GatewaySessionConfig,
) -> Result<Option<ramflux_crypto::custody::VerifiedNodeRecord>, SdkError> {
    let Some(join) = recipient else {
        return Ok(None);
    };
    let node = crate::gateway::discover_node(network, gateway).await?;
    if node.envelope().body.node_signing_public_key != join.token.invitation.body.node_key {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    Ok(Some(node))
}

fn retained_data_role(
    db: &ramflux_storage::AccountDb,
    request: &StatusRequest,
    reference: &DeviceRef,
    record: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
) -> Result<bool, SdkError> {
    let row = db
        .pairing_live_rows()?
        .into_iter()
        .find(|row| row.operation_id == request.operation_id)
        .ok_or(SdkError::PairingCode("NotFound"))?;
    if row.generation != request.generation || row.full_stage_reference()?.is_none() {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    if let Some(head) = db.pairing_head()? {
        if row.role == "initiator"
            && head.state == "prepared"
            && head.kind == "transfer"
            && head.operation_id == request.operation_id
            && head.generation == request.generation
            && head.publisher_ref == ramflux_protocol::canonical_json_bytes(reference)?
            && head.base_record_hash == object_hash(record)?
        {
            return Ok(reference == &record.body.master_certificate.body.primary_device_ref);
        }
        if row.role == "responder"
            && head.operation_id == request.operation_id
            && head.generation == request.generation
            && head.kind == "transfer"
            && matches!(head.state.as_str(), "prepared" | "acknowledged")
        {
            let identity = db.full_recipient_recovery_identity(
                &request.operation_id,
                request.generation,
                crate::custody::network_now()?,
            )?;
            if identity.grant.destination_ref != *reference {
                return Err(SdkError::PairingCode("WrongContext"));
            }
            return Ok(reference == &record.body.master_certificate.body.primary_device_ref);
        }
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    if row.role == "initiator"
        && let Some(scope) = db.full_installed_source_tail_scope(
            &request.operation_id,
            request.generation,
            crate::custody::network_now()?,
        )?
    {
        if scope.grant.source_ref != *reference {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        return Ok(reference == &record.body.master_certificate.body.primary_device_ref);
    }
    if row.role == "responder"
        && db.pairing_adoption()?.is_some_and(|adoption| adoption.full_generation_nonce.is_some())
    {
        let scope = db.full_installed_recipient_tail_scope(
            &request.operation_id,
            request.generation,
            crate::custody::network_now()?,
        )?;
        if scope.grant.destination_ref != *reference {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        return Ok(reference == &record.body.master_certificate.body.primary_device_ref);
    }
    if row.phase != "mutually_confirmed" || db.pairing_head()?.is_some() {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    let primary = reference == &record.body.master_certificate.body.primary_device_ref;
    if !matches!((row.role.as_str(), primary), ("initiator", true) | ("responder", false)) {
        return Err(SdkError::PairingCode("HeadChanged"));
    }
    Ok(primary)
}

fn source_or_linked_role(
    recipient: Option<&Join>,
    reference: &DeviceRef,
    record: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
) -> Result<bool, SdkError> {
    let primary = reference == &record.body.master_certificate.body.primary_device_ref;
    if let Some(join) = recipient {
        let invitation = &join.token.invitation.body;
        if invitation.destination_ref.as_ref() != Some(reference)
            || invitation.account_anchor != record.body.account_anchor
            || invitation.base_record_hash != object_hash(record)?
            || invitation.base_epoch != record.body.device_set_epoch
            || primary
        {
            return Err(SdkError::PairingCode("WrongContext"));
        }
    } else if !primary {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    Ok(primary)
}

fn validated_join(request: &LocalBusFrame) -> Result<Join, SdkError> {
    let join: Join = serde_json::from_value(request.body.clone())?;
    join.validate().map_err(|_| SdkError::PairingCode("InvalidInput"))?;
    let invitation = &join.token.invitation;
    ramflux_crypto::verify_canonical_signature(
        &ramflux_protocol::custody::pairing::native::invitation_signing_bytes(&invitation.body)
            .map_err(|_| SdkError::PairingCode("InvalidInput"))?,
        &invitation.signature,
        &invitation.body.node_key,
    )
    .map_err(|_| SdkError::PairingCode("InvalidInput"))?;
    Ok(join)
}

/// Pairing invitations and retained transfer status can own a staging actor without a session.
/// This grants neither an ordinary account nor session admission.
pub(super) fn creates_recipient(
    config: &crate::LocalBusConfig,
    request: &LocalBusFrame,
) -> Result<bool, SdkError> {
    if request.method == "device.transfer.status" {
        if !config.pairing.as_ref().is_some_and(|config| config.enabled) {
            return Err(SdkError::PairingCode("NotFound"));
        }
        let status: StatusRequest = serde_json::from_value(request.body.clone())?;
        let account = request.account_id.as_deref().ok_or(SdkError::PairingCode("InvalidInput"))?;
        return staged_resume::has_pending(&config.data_root, account, &status);
    }
    if request.method == "device.pair.join_qr.accept" {
        if !config.pairing.as_ref().is_some_and(|config| config.enabled) {
            return Err(SdkError::PairingCode("NotFound"));
        }
        let account = request.account_id.as_deref().ok_or(SdkError::PairingCode("InvalidInput"))?;
        let accept: JoinQrAccept = crate::custody::pairing::bus_body(request.body.clone())?;
        accept.validate().map_err(|_| SdkError::PairingCode("InvalidInput"))?;
        crate::custody::pairing::rendezvous::peek_delivered_for_accept(
            &config.data_root,
            account,
            &accept,
        )?;
        return Ok(true);
    }
    if !matches!(request.method.as_str(), "device.pair.join" | "device.transfer.join") {
        return Ok(false);
    }
    if !config.pairing.as_ref().is_some_and(|config| config.enabled) {
        return Err(SdkError::PairingCode("NotFound"));
    }
    Ok(validated_join(request)?.token.invitation.body.recipient_mode == "new")
}

async fn install_new_recipient(
    state: &LocalBusDaemonState,
    account_id: &str,
    join: Join,
    node_profile: Option<crate::node::NodeProfile>,
) -> Result<(), SdkError> {
    let config = state.config.pairing.clone().ok_or(SdkError::PairingCode("NotFound"))?;
    if !config.enabled {
        return Err(SdkError::PairingCode("NotFound"));
    }
    if join.token.invitation.body.recipient_mode != "new" {
        return Err(SdkError::AccountDbNotUnlocked);
    }
    if state.accounts.contains_key(account_id) {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    let root = &state.config.data_root;
    // Account IDs are local choices; a token cannot select an existing account's vault.
    let provider = provider_for_account(root, account_id.into())?;
    if crate::custody::account_exists(root, account_id)? {
        return Err(SdkError::PairingCode("Busy"));
    }
    let qr_accept = node_profile.is_some();
    let profile = match node_profile {
        Some(profile) => profile,
        None => state.nodes.selected(None, false)?.ok_or(SdkError::NoNodeSelected)?,
    };
    capability::require_device_pairing(&profile)?;
    let invitation = &join.token.invitation.body;
    let tcp = crate::node::resolve_node_addr(&profile.gateway.tcp_addr).await?;
    let vault = super::custody_setup::primary_provider(&state.config);
    let endpoint = profile
        .gateway_config(
            root,
            GatewayQuicEndpointConfig {
                bind_addr: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                gateway_addr: tcp,
                server_name: String::new(),
                ca_cert: std::path::PathBuf::new(),
                principal_id: invitation.account_anchor.clone(),
                device_id: "unreserved".into(),
                target_delivery_id: String::new(),
                prekey_http_url: None,
            },
        )
        .await?;
    let gateway = GatewaySessionConfig::auto(endpoint)
        .with_host_network(&state.config)
        .with_tcp_gateway_addr(tcp)
        .with_native_custody(GatewayCustodyConfig {
            account_root: root.clone(),
            account_id: account_id.into(),
            node_id: profile.node_id,
            node_public_key: profile.node_public_key,
            vault: vault.clone(),
        });
    let network = crate::gateway::proof_network_config(&gateway)?;
    let node = crate::gateway::discover_node(network.clone(), &gateway).await?;
    if node.envelope().body.node_signing_public_key != invitation.node_key {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    home_node::save_pending_home_node(root, account_id, &node.envelope().body.node_id)?;
    let proof = FreshPairingNative::for_gateway(network, vault.clone(), gateway.clone());
    let runtime = tokio::runtime::Handle::current();
    let participant = Arc::new(LocalPairingParticipant {
        root: root.clone(),
        account_id: account_id.into(),
        vault,
        provider,
        db: Mutex::new(None),
        persist: Arc::new(NativePairingPublication {
            native: proof.clone(),
            runtime: runtime.clone(),
        }),
        query: Arc::new(NativePairingQuery { config: gateway, runtime }),
    });
    let mut actor = PairingActor::new(
        PairingIdentity {
            account_id: account_id.into(),
            local_ref: DeviceRef {
                account_anchor: invitation.account_anchor.clone(),
                device_id: "unreserved".into(),
                device_epoch: 1,
            },
            master_public_key: None,
            base_record_hash: invitation.base_record_hash.clone(),
            base_epoch: invitation.base_epoch,
            is_primary: false,
        },
        Some(proof),
        Arc::new(HttpRelay::from_config(&config)?),
        config,
    );
    actor.set_full_node(node);
    actor.set_participant(participant);
    if qr_accept {
        actor.set_pending_qr_join(join);
    }
    install_actor_with_writer(root, account_id.into(), actor, None)
}

/// G3 is the only path from a new recipient staging actor to an ordinary unlocked account.
pub(super) fn adopt_installed(
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<bool, SdkError> {
    if state.accounts.contains_key(account_id) {
        return Ok(false);
    }
    let Some(client) =
        crate::custody::pairing::take_installed_recipient(&state.config.data_root, account_id)?
    else {
        return Ok(false);
    };
    let native = client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
    let anchor = native.record().body.account_anchor.clone();
    let device_id = native.local_device_id()?.to_owned();
    let endpoint = GatewayQuicEndpointConfig {
        bind_addr: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        gateway_addr: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        server_name: String::new(),
        ca_cert: std::path::PathBuf::new(),
        principal_id: native.record().body.principal_id.clone(),
        device_id: device_id.clone(),
        target_delivery_id: client.owned_device_identity()?.storage_key().into(),
        prekey_http_url: None,
    };
    let gateway = GatewaySessionConfig::auto(endpoint)
        .with_host_network(&state.config)
        .with_born_v3_account(native);
    let mut account =
        super::state::LocalBusAccountState::disconnected(client, gateway, anchor.clone());
    account.activation_pending = true;
    account.native_setup = Some(state.config.clone());
    let index = account.client.account_index()?;
    index.set_account_unlocked(account_id, true)?;
    index.set_active_account(account_id)?;
    account.client.bind_process_media_ownership(state.config.media_ownership())?;
    account.client.bind_process_pcm_carrier(state.config.pcm_carrier());
    state.accounts.insert(account_id.into(), account);
    state.active_account_id = Some(account_id.into());
    let account = state.accounts.get(account_id).ok_or(SdkError::CustodySetupInvalid)?;
    account.client.accept_pairing_declaration(&state.config.data_root, account_id, None)?;
    home_node::clear_pending_home_node(&state.config.data_root, account_id);
    Ok(true)
}

pub(super) fn refresh_source_role(
    account: &mut super::state::LocalBusAccountState,
) -> Result<(), SdkError> {
    if account.client.born_v3_account.is_none() {
        return Ok(());
    }
    let id = account.client.account_db()?.local_account_id.clone();
    let root = account.client.account_index()?.root();
    let current = crate::custody::load_data_account(root, &id, crate::custody::network_now()?)?;
    if account
        .client
        .born_v3_account
        .as_ref()
        .is_some_and(|cached| cached.record() != current.record())
    {
        // Refresh public authority without resetting the installed transport credentials.
        account.gateway_config.principal_id.clone_from(&current.record().body.principal_id);
        let verified = current.verified().clone();
        if let Some(previous) = account.client.born_v3_account.as_ref() {
            for device in &verified.envelope().body.devices {
                if device.status == ramflux_protocol::DeviceSetStatus::Active
                    && !verified.revoked_ids().contains(&device.device_id)
                    && device.branch_certificate.as_ref().is_some_and(|certificate| {
                        certificate.body.capabilities.iter().any(|scope| scope == "message")
                    })
                    && !previous
                        .record()
                        .body
                        .devices
                        .iter()
                        .any(|old| old.device_id == device.device_id)
                {
                    crate::mls::group::schedule_own_device_add(
                        &account.client,
                        &id,
                        &device.device_id,
                    )?;
                }
            }
        }
        account.client.born_v3_account = Some(Box::new(current));
        crate::bus::dispatch::conversation_security::schedule_observed_devices(
            &account.client,
            &verified,
            true,
        )?;
    }
    // A pairing generation restart stores a config with no branch and no source.
    // Put back the same fields `sealing_config` reads, so the stored copy is not
    // incomplete for the rest of the session.
    if account.gateway_config.device_branch.is_none() {
        account.gateway_config.device_branch =
            account.client.device_branch.clone().map(std::sync::Arc::new);
    }
    if account.gateway_config.source_identity.is_none() {
        account.gateway_config.source_identity = Some(account.client.owned_device_identity()?);
    }
    Ok(())
}
