// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native possession proof on the same transport used by the ordinary session engine.
use super::GatewaySessionConfig;
use crate::{
    SdkError,
    custody::{CustodyConnection, CustodyNetworkConfig, PrimaryVault},
};
use ramflux_protocol::custody::{BindingMode, CustodyRefusal};
use std::{path::PathBuf, sync::Arc};

type SessionStream = Box<dyn ramflux_transport::GatewaySessionTransport + Send>;

/// Independent receiving-node trust and the selected account's branch vault provider.
#[derive(Clone)]
pub struct GatewayCustodyConfig {
    pub account_root: PathBuf,
    pub account_id: String,
    pub node_id: String,
    pub node_public_key: String,
    pub vault: Arc<dyn PrimaryVault>,
}
impl std::fmt::Debug for GatewayCustodyConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GatewayCustodyConfig")
            .field("account_id", &self.account_id)
            .field("node_id", &self.node_id)
            .field("vault", &"<redacted>")
            .finish_non_exhaustive()
    }
}
pub(crate) struct Prepared {
    network: CustodyNetworkConfig,
    vault: Arc<dyn PrimaryVault>,
    established_manifest: Option<Box<crate::prekey::SdkDeviceManifestResponse>>,
}
pub(crate) async fn prepare(
    config: &GatewaySessionConfig,
) -> Result<Option<Box<Prepared>>, SdkError> {
    let Some(custody) = &config.custody else { return Ok(None) };
    let established_manifest = refresh_local_publication(config, custody).await?;
    let network = proof_network_config(config)?;
    Ok(Some(Box::new(Prepared {
        network,
        vault: Arc::clone(&custody.vault),
        established_manifest,
    })))
}
/// Build a separate proof connection without sharing the ordinary session transport.
pub(crate) fn proof_network_config(
    config: &GatewaySessionConfig,
) -> Result<CustodyNetworkConfig, SdkError> {
    let custody = config.custody.as_ref().ok_or(SdkError::NetworkingPending)?;
    Ok(CustodyNetworkConfig {
        pairing_admission: config.pairing_admission.clone(),
        account_root: custody.account_root.clone(),
        account_id: custody.account_id.clone(),
        device_id: config.device_id.clone(),
        gateway_address: config.tcp_gateway_addr.unwrap_or(config.gateway_addr),
        server_name: config.server_name.clone(),
        ca_certificate: config.ca_cert.clone(),
        node_id: custody.node_id.clone(),
        node_public_key: custody.node_public_key.clone(),
        audience: custody.node_id.clone(),
        binding_mode: BindingMode::HomeRelayReceipt,
        allow_no_channel_binding: false,
        timeout: config.timeout,
    })
}

pub(crate) async fn probe_deleted_anchor(config: &GatewaySessionConfig, anchor: &str) -> bool {
    let Ok(network) = proof_network_config(config) else {
        return false;
    };
    let Ok((transport, stream, _)) = super::engine::open_gateway_session_transport(config).await
    else {
        return false;
    };
    let deleted = matches!(
        CustodyConnection::probe_anchor_deleted_over(&network, stream, anchor).await,
        Ok(true)
    );
    drop(transport);
    deleted
}

async fn refresh_local_publication(
    config: &GatewaySessionConfig,
    custody: &GatewayCustodyConfig,
) -> Result<Option<Box<crate::prekey::SdkDeviceManifestResponse>>, SdkError> {
    let root = custody.account_root.clone();
    let id = custody.account_id.clone();
    let (anchor, state) = tokio::task::spawn_blocking(move || {
        let account = crate::custody::load_account(&root, &id, crate::custody::network_now()?)?;
        Ok::<_, SdkError>((account.record().body.account_anchor.clone(), account.state()))
    })
    .await
    .map_err(|_| SdkError::CustodySetupInvalid)??;
    // This is a public directory read over the configured TLS/QUIC peer. It does not
    // enter either identity-proof mode and remains possible before initial registration.
    let started = std::time::Instant::now();
    let manifest = crate::prekey::sdk_gateway_get_json::<
        Option<crate::prekey::SdkDeviceManifestResponse>,
    >(config, &format!("/mvp1/device-manifest/{anchor}"))
    .await?;
    let Some(mut manifest) = manifest else {
        if state == crate::custody::CreationState::NetworkingPending {
            return Ok(None);
        }
        if probe_deleted_anchor(config, &anchor).await {
            return Err(CustodyRefusal::AccountDeleted.into());
        }
        return Err(SdkError::InboundPending("native current head unavailable".into()));
    };
    manifest.fetched_after = crate::prekey::FetchStamp(Some(started));
    if manifest.principal_commitment != anchor {
        return Err(SdkError::CustodySetupInvalid);
    }
    let native = manifest.custody.clone().ok_or(SdkError::CustodyModeDowngrade)?;
    let root = custody.account_root.clone();
    let id = custody.account_id.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let now = crate::custody::network_now()?;
        let authority = ramflux_protocol::custody::CustodyAuthority {
            publication: native.publication,
            custodian_publication: native.custodian_publication,
        };
        let verified = ramflux_crypto::custody::verify_publication(&authority, now)?;
        let local = crate::custody::load_account(&root, &id, now)?;
        if verified.envelope().body.account_anchor != local.record().body.account_anchor {
            return Err(SdkError::CustodySetupInvalid);
        }
        // An explicit recovery must publish its journaled successor before the directory
        // can serve it. Authenticate the predecessor without adopting it or lowering pins.
        if local.recovery_publication_pending(&root)?
            && verified.envelope().body.device_set_epoch < local.record().body.device_set_epoch
        {
            return Ok(ramflux_crypto::custody::PinOutcome::Unchanged);
        }
        if local.pairing_adoption_required()
            && ramflux_protocol::custody::object_hash(local.record())?
                != ramflux_protocol::custody::object_hash(&authority.publication.record)?
        {
            // The directory moved and this account will not adopt it yet. A recovery
            // or revoke that names this device is still proof, and must be stored
            // before the pending error or the desktop retries without learning it.
            crate::custody::agent_creation::note_if_verified_revokes(
                &root, &id, &local, &verified, now,
            )?;
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        crate::custody::accept_publication(&root, &id, &authority, now)
    })
    .await
    .map_err(|_| SdkError::CustodySetupInvalid)??;
    if matches!(outcome, ramflux_crypto::custody::PinOutcome::Fenced(_)) {
        return Err(SdkError::InboundRejected("native current head is fenced".into()));
    }
    Ok(Some(Box::new(manifest)))
}

pub(super) async fn authenticate<T, F, Fut>(
    prepared: Box<Prepared>,
    open: F,
    config: &mut GatewaySessionConfig,
) -> Result<(T, SessionStream, Option<Box<crate::prekey::SdkDeviceManifestResponse>>), SdkError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(T, SessionStream), SdkError>>,
{
    let Prepared { network, vault, established_manifest } = *prepared;
    let mut retry = crate::custody::retry::AdmissionRetry::default();
    let (transport, connection) =
        Box::pin(CustodyConnection::connect_with(network, vault, &mut retry, open)).await?;
    let grant_expires_at = connection.session().map(|session| session.expires_at);
    let (stream, account, reference, credentials) = connection.into_gateway_parts().await?;
    let source = ramflux_crypto::RootQualifiedDeviceRef::from_custody_record(
        account.verified(),
        &reference.device_id,
    )?;
    account.verified().authorize(&reference, "register", crate::custody::network_now()?)?;
    let certificate = account
        .record()
        .body
        .devices
        .iter()
        .find(|entry| entry.device_id == reference.device_id)
        .and_then(|entry| entry.branch_certificate.as_ref())
        .ok_or(SdkError::CustodySetupInvalid)?;
    config.principal_id.clone_from(&account.record().body.principal_id);
    config.device_id.clone_from(&reference.device_id);
    config.device_epoch = reference.device_epoch;
    source.storage_key().clone_into(&mut config.target_delivery_id);
    config.branch_proof_hash = ramflux_protocol::custody::object_hash(certificate)?;
    config.device_branch = Some(Arc::new(credentials.signing));
    config.source_identity = Some(source);
    config.custody_networking_pending = false;
    config.native_grant_expires_at = grant_expires_at;
    let established_manifest = established_manifest.filter(|manifest| {
        manifest
            .custody
            .as_ref()
            .is_some_and(|custody| custody.publication.record == *account.record())
    });
    Ok((transport, Box::new(NativeSessionStream(stream)), established_manifest))
}

// The native directory can carry checkpoint evidence beyond the ordinary frame budget.
// Select the larger bounded reader only after the channel-bound native handoff.
struct NativeSessionStream(SessionStream);
impl ramflux_transport::GatewaySessionFrameSink for NativeSessionStream {
    fn send_frame<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> ramflux_transport::GatewaySessionFrameFuture<'a, ()> {
        self.0.send_frame(bytes)
    }
    fn finish(&mut self) -> Result<(), ramflux_transport::TransportError> {
        self.0.finish()
    }
}
impl ramflux_transport::GatewaySessionFrameSource for NativeSessionStream {
    fn recv_idle_frame(&mut self) -> ramflux_transport::GatewaySessionFrameFuture<'_, Vec<u8>> {
        self.0.recv_idle_custody_frame()
    }

    fn recv_frame(&mut self) -> ramflux_transport::GatewaySessionFrameFuture<'_, Vec<u8>> {
        self.0.recv_custody_frame()
    }
}

#[cfg(test)]
#[path = "custody_publication_tests.rs"]
mod publication_tests;

/// Fresh proof connection with the same host routing policy as the ordinary session.
pub(crate) async fn connect_proof(
    network: CustodyNetworkConfig,
    vault: Arc<dyn PrimaryVault>,
    gateway: &GatewaySessionConfig,
) -> Result<CustodyConnection<ramflux_transport::GatewayTcpTlsStream>, SdkError> {
    let mut retry = crate::custody::retry::AdmissionRetry::default();
    let ((), connection) = Box::pin(CustodyConnection::connect_with_mode(
        network,
        vault,
        &mut retry,
        true,
        || async { Ok(((), super::auto_dial::open_native_tcp(gateway).await?)) },
    ))
    .await?;
    Ok(connection)
}

pub(crate) async fn discover_node(
    network: CustodyNetworkConfig,
    gateway: &GatewaySessionConfig,
) -> Result<ramflux_crypto::custody::VerifiedNodeRecord, SdkError> {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let stream = super::auto_dial::open_native_tcp(gateway).await?;
        CustodyConnection::discover_pairing_node_over(network, stream).await
    })
    .await
    .map_err(|_| SdkError::PairingCode("ResumeRequired"))?
}

/// A fresh transport for one immutable renewal candidate; this returns no ordinary capability.
pub(crate) async fn publish_branch_renewal(
    gateway: GatewaySessionConfig,
    vault: Arc<dyn PrimaryVault>,
    publication: ramflux_protocol::custody::Publication,
    current: ramflux_protocol::custody::CustodyAuthority,
) -> Result<String, SdkError> {
    let network = proof_network_config(&gateway)?;
    let stream = super::auto_dial::open_native_tcp(&gateway).await?;
    CustodyConnection::publish_branch_renewal(network, stream, vault, publication, current).await
}
