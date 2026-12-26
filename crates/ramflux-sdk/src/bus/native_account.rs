// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ordinary unlocked account state using public native authority and independent node pins.
use super::state::{LocalBusAccountState, LocalBusDaemonState};
use crate::client::identity_authority::HeadUse;
use crate::custody::pairing::local_credential::{
    LocalCredentialProvider, acquire_unlock, load_reservation,
};
use crate::{
    AccountNetworkingReason, GatewayCustodyConfig, GatewayQuicEndpointConfig, GatewaySessionConfig,
    LocalBusCreatedAccount, LocalBusCreatedAccountState, RamfluxClient, SdkError,
};
use ramflux_protocol::custody::CustodyRefusal;
use ramflux_protocol::custody::pairing::local_dto::CredentialRequest;
use std::{net::SocketAddr, path::PathBuf};
use zeroize::Zeroizing;

/// Annex E private provider then the ordinary native unlock path. Dispatch wiring is P16.
#[allow(dead_code)]
pub(crate) fn unlock_from_provider(
    state: &mut LocalBusDaemonState,
    id: &str,
    expected: &CredentialRequest,
    provider: &dyn LocalCredentialProvider,
    home_node_id: Option<String>,
) -> Result<LocalBusCreatedAccount, SdkError> {
    let stored = load_reservation(&state.config.data_root, id)?
        .ok_or(SdkError::PairingField("credential_reservation"))?;
    let secret = acquire_unlock(&state.config.data_root, expected, provider, &stored)?;
    let passphrase = std::str::from_utf8(secret.as_bytes())
        .map_err(|_| SdkError::PairingField("credential_utf8"))?;
    unlock(state, id, NativeUnlockSecret::Code(Zeroizing::new(passphrase.to_owned())), home_node_id)
}

/// How a native account is opened: with its account code, or silently with the device wrap.
pub(crate) enum NativeUnlockSecret {
    Code(Zeroizing<String>),
    Device,
}

pub(super) fn unlock(
    state: &mut LocalBusDaemonState,
    id: &str,
    secret: NativeUnlockSecret,
    home_node_id: Option<String>,
) -> Result<LocalBusCreatedAccount, SdkError> {
    if let Some(account) = state.accounts.get(id) {
        if let NativeUnlockSecret::Code(passphrase) = &secret {
            account.client.verify_active_account_secret(id, passphrase.as_bytes()).map_err(
                |error| {
                    crate::client::device_unlock::wrong_code(
                        account.client.account_index.as_ref(),
                        id,
                        error,
                    )
                },
            )?;
        }
        return response(account);
    }
    let root = state.config.data_root.clone();
    let repair_vault = super::custody_setup::primary_provider(&state.config);
    let mut client = RamfluxClient::new();
    // Share the supervisor index. A second connection keeps the inode lock, so park cannot close it.
    client.account_index.clone_from(&state.account_index);
    client.open_account_index(&root)?;
    client.bind_device_unlock(
        &root,
        repair_vault.as_ref(),
        id,
        crate::client::device_unlock::DeviceSecret::Load,
    )?;
    match &secret {
        NativeUnlockSecret::Code(passphrase) => {
            client.unlock_account(id, passphrase.as_bytes()).map_err(|error| {
                crate::client::device_unlock::wrong_code(client.account_index.as_ref(), id, error)
            })?;
        }
        NativeUnlockSecret::Device => client.unlock_account_with_device(id)?,
    }
    let resolved_home_node = match home_node_id {
        Some(node_id) => Some(node_id),
        None => super::pairing::home_node::load_pending_home_node(&root, id)?,
    };
    if let Some(node_id) = resolved_home_node {
        client.account_db()?.persist_actor_state("account/node-id", &node_id)?;
        client.account_db()?.persist_actor_state("sync/node-id", &Some(&node_id))?;
        super::pairing::home_node::clear_pending_home_node(&root, id);
    }
    drop(secret);
    // A crash inside a layer head's local installation is repaired before admission, so the
    // pending marker never leaves the account locked out.
    let repair = crate::bus::couriers::layer_publish::repair_on_unlock(
        &mut client,
        &root,
        id,
        repair_vault.as_ref(),
    );
    if let Err(error) = repair
        && !maintenance_only(&client, &root, id, repair_vault.as_ref())?
    {
        return Err(error);
    }
    if !client.account_db()?.authority_refresh_pending()? {
        refresh_after_recovery(&mut client, &root, id, repair_vault.as_ref())?;
    }
    if !crate::custody::pairing::recipient::ordinary_session_admitted(&client, id)?
        && !maintenance_only(&client, &root, id, repair_vault.as_ref())?
    {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    let native = client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
    let anchor = native.record().body.account_anchor.clone();
    if native.recovery_publication_pending(&root)? {
        client.account_db()?.retire_outbound_for_recovery(
            &ramflux_protocol::custody::object_hash(native.record())?,
        )?;
    }
    let device = native.local_device_id()?.to_owned();
    // Pending restore branches are only local data selectors until recovery certifies them.
    let delivery = if native.branch_pending() {
        ramflux_protocol::qualified_device_id(&anchor, &device)?
    } else {
        client.owned_device_identity()?.storage_key().to_owned()
    };
    if native.recovery_publication_pending(&root)?
        && client.account_db()?.reset_receive_ledger_for_new_target(&delivery)?
    {
        tracing::info!(
            reason_code = "recovery_receive_ledger_reset",
            "receive ledger reset for the recovered device"
        );
    }
    let publication = native.publication();
    let custodian_publication =
        native.custodian_publication(&root, crate::custody::network_now()?)?;
    if !native.authority_blocked() && !native.branch_pending() {
        client.observe_custody_manifest(
            &ramflux_protocol::custody::CustodyManifest {
                publication,
                custodian_publication,
                devices: Vec::new(),
            },
            &anchor,
            crate::custody::network_now()?,
        )?;
    }
    admit_native_account(state, id, client, anchor, device, delivery)
}

fn maintenance_only(
    client: &RamfluxClient,
    root: &std::path::Path,
    id: &str,
    vault: &dyn crate::custody::PrimaryVault,
) -> Result<bool, SdkError> {
    // A staged recipient has data but no native authority to maintain yet.
    if client.born_v3_account.is_none() {
        return Ok(false);
    }
    let now = crate::custody::network_now()?;
    let account = crate::custody::load_data_account(root, id, now)?;
    Ok(crate::custody::pairing::refresh_owner::validate_maintenance_source(
        root,
        client.account_db()?,
        &account,
        vault,
        now,
    )
    .is_ok())
}

/// A recovery replaces the device id and vault refs, so the installed marker and adoption row the
/// account carried before still name the old owners and admission would refuse for good. The
/// recovered record is the proof: refresh the authority owners from it through the ordinary
/// verified refresh (keys checked before any write, ordered and crash-resumable).
fn refresh_after_recovery(
    client: &mut RamfluxClient,
    root: &std::path::Path,
    id: &str,
    vault: &dyn crate::custody::PrimaryVault,
) -> Result<(), SdkError> {
    use crate::custody::pairing::{activate, install_store, recipient};
    let Some(account) = client.born_v3_account.as_ref() else {
        // A staged recipient has authenticated local data but deliberately no authority yet.
        if recipient::unadmitted_data_unlock(root, id)?
            && !recipient::ordinary_session_admitted(client, id)?
        {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        return Err(SdkError::CustodySetupInvalid);
    };
    if client.account_db()?.authority_refresh_pending()? {
        return Ok(());
    }
    if !account.recovery_publication_pending(root)? {
        return Ok(());
    }
    let Some(installed) = install_store::read_installed(root, id)? else { return Ok(()) };
    if installed.state != "installed"
        || install_store::list_pending(root, id)?.iter().any(|row| row.full_transfer.is_some())
        || crate::custody::matches_install(account, &installed)?
        || crate::custody::matches_generation_install(account, &installed)?
    {
        return Ok(());
    }
    if installed.account_id != account.local_account_id()
        || installed.account_anchor != account.record().body.account_anchor
    {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    let hash = ramflux_protocol::custody::object_hash(account.record())?;
    let now = crate::custody::network_now()?;
    let authority = ramflux_protocol::custody::CustodyAuthority {
        publication: account.publication(),
        custodian_publication: account.custodian_publication(root, now)?,
    };
    {
        // Only the stale non-generation rows go; the lock is never held around the refresh.
        let _lock = activate::authority_lock(root, id)?;
        for row in install_store::list_pending(root, id)? {
            let own_refresh = row.install_purpose == "authority_refresh"
                && row.record_hash.as_deref() == Some(hash.as_str());
            if row.full_transfer.is_none() && !own_refresh {
                install_store::remove_pending(root, id, &row.operation_id)?;
            }
        }
    }
    custody_refresh(client, root, id, vault, &authority, now)
}

fn custody_refresh(
    client: &mut RamfluxClient,
    root: &std::path::Path,
    id: &str,
    vault: &dyn crate::custody::PrimaryVault,
    authority: &ramflux_protocol::custody::CustodyAuthority,
    now: u64,
) -> Result<(), SdkError> {
    crate::custody::pairing::refresh_authority(
        root,
        client.account_db()?,
        vault,
        id,
        authority,
        now,
    )?;
    client.born_v3_account = Some(Box::new(crate::custody::load_account(root, id, now)?));
    Ok(())
}

fn admit_native_account(
    state: &mut LocalBusDaemonState,
    id: &str,
    client: RamfluxClient,
    anchor: String,
    device: String,
    delivery: String,
) -> Result<LocalBusCreatedAccount, SdkError> {
    let endpoint = GatewayQuicEndpointConfig {
        bind_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
        gateway_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
        server_name: String::new(),
        ca_cert: PathBuf::new(),
        principal_id: client
            .born_v3_account
            .as_ref()
            .ok_or(SdkError::CustodySetupInvalid)?
            .record()
            .body
            .principal_id
            .clone(),
        device_id: device,
        target_delivery_id: delivery,
        prekey_http_url: None,
    };
    let mut gateway =
        GatewaySessionConfig::auto(endpoint).with_host_network(&state.config).with_born_v3_account(
            client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?,
        );
    // Restart restore of the stored push-route book, its control sequence and the device policy.
    let stored_push = super::dispatch::device::stored_push_route(&client)?;
    gateway.push_routes = stored_push.routes;
    gateway.push_route_clears = stored_push.clears;
    gateway.push_route_clear_pending = stored_push.clear_pending;
    // Next sequence = max(saved + 1, now in ms): a reset clock never reuses one.
    gateway.push_route_last_seq = super::dispatch::device::stored_push_route_seq(&client)?;
    gateway.device_policy = super::dispatch::device::stored_device_policy(&client)?;
    let mut account = LocalBusAccountState::disconnected(client, gateway, anchor);
    account.activation_pending = true;
    account.native_setup = Some(state.config.clone());
    // The owning runtime starts networking after installing its bounded writer channel.
    let result = response(&account)?;
    // Restart hydrates: rebuild call, bot, MCP, object and upload-spool state from the unlocked
    // account DB (no-ops on a fresh create). Errors abort the unlock, fail-closed.
    super::dispatch::call::recover(&mut account)?;
    super::dispatch::call_bot::hydrate_local_bot_records(&mut account)?;
    super::dispatch::grant_mcp::hydrate_local_mcp_state(&mut account)?;
    super::dispatch::object::hydrate_local_object_state(&mut account)?;
    super::dispatch::object::rehydrate_object_put_spools(
        &mut account,
        &state.config.data_root,
        id,
    )?;
    account.client.bind_process_media_ownership(state.config.media_ownership())?;
    account.client.bind_process_pcm_carrier(state.config.pcm_carrier());
    state.accounts.insert(id.into(), account);
    state.active_account_id = Some(id.into());
    Ok(result)
}

pub(super) fn response(account: &LocalBusAccountState) -> Result<LocalBusCreatedAccount, SdkError> {
    let native = account.client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
    Ok(LocalBusCreatedAccount {
        account_id: native.local_account_id().into(),
        display_name: native.record().body.profile.display_name.clone(),
        state: LocalBusCreatedAccountState::Unlocked,
        networking: native.state(),
    })
}

#[allow(dead_code)]
pub(super) fn locked_status(
    root: &std::path::Path,
    id: &str,
) -> Result<serde_json::Value, SdkError> {
    locked_status_with_mobile(root, id, crate::custody::mobile_primary_build_allowed())
}

pub(super) fn locked_status_with_mobile(
    root: &std::path::Path,
    id: &str,
    mobile_allowed: bool,
) -> Result<serde_json::Value, SdkError> {
    let native = crate::custody::load_data_account(root, id, crate::custody::network_now()?)?;
    let mut status = native.summary();
    crate::custody::AccountDeleteCapabilities::for_account(&native, mobile_allowed)
        .write_into(&mut status);
    status["account_id"] = id.into();
    status["state"] = "locked".into();
    status["networking"] = serde_json::to_value(native.state())?;
    super::host_branch::overlay_status(&mut status, root, id);
    Ok(status)
}

pub(super) fn status(
    account: &LocalBusAccountState,
    account_id: &str,
) -> Result<serde_json::Value, SdkError> {
    status_at(account, account_id, crate::custody::network_now()?)
}

pub(super) fn status_at(
    account: &LocalBusAccountState,
    account_id: &str,
    now: u64,
) -> Result<serde_json::Value, SdkError> {
    let native = account.client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
    let root = account.client.account_index()?.root().to_path_buf();
    let current = crate::custody::load_data_account(&root, account_id, now)?;
    let authorized = !current.authority_blocked()
        && !current.branch_pending()
        && current
            .record()
            .body
            .devices
            .iter()
            .find(|entry| entry.device_id == account.gateway_config.device_id)
            .is_some_and(|entry| {
                current
                    .verified()
                    .authorize(
                        &ramflux_protocol::custody::DeviceRef {
                            account_anchor: current.record().body.account_anchor.clone(),
                            device_id: entry.device_id.clone(),
                            device_epoch: entry.device_epoch,
                        },
                        "message",
                        now,
                    )
                    .is_ok()
            });
    let reason = current.networking_view(now);
    let mut status = serde_json::json!({
        "account_id":account_id,"local_account_id":account_id,"state":"unlocked","networking":current.state(),
        "networking_reason":reason,
        "display_name":native.record().body.profile.display_name,"principal_id":native.record().body.principal_id,
        "principal_kind":native.record().body.principal_kind,
        "local_device_authorized":authorized,
        "authority_blocked":native.authority_blocked(),
        "principal_commitment":native.record().body.account_anchor,"device_id":account.gateway_config.device_id,
        "target_delivery_id":account.target_delivery_id,
        "node_id":account.client.account_db()?.load_actor_state::<String>("account/node-id")?,
        "session_delivery_mode":account.session_delivery_mode(),
        "session_id":account.engine.as_ref().map(|engine|engine.session().session_id.clone()),
        "active_transport_kind":account.engine.as_ref().map(|engine|engine.active_transport_kind().wire_name()),
        "pending_deliveries":account.pending_deliveries.len(),
    });
    let mobile_allowed = account.native_setup.as_ref().map_or_else(
        crate::custody::mobile_primary_build_allowed,
        crate::custody::mobile_primary_allowed,
    );
    crate::custody::AccountDeleteCapabilities::for_account(&current, mobile_allowed)
        .write_into(&mut status);
    if let Some(custodian) = native.custodian_account_id() {
        status["custodian_account_id"] = serde_json::Value::from(custodian);
    }
    if let Some(AccountNetworkingReason::NodeBusy { capacity: Some(hint), .. }) =
        reason.as_ref().map(|view| &view.cause)
    {
        status["networking_hint"] = crate::custody::capacity_hint::message(hint).into();
    }
    super::host_branch::overlay_status(&mut status, &root, account_id);
    Ok(status)
}

pub(super) fn unlock_request(
    state: &mut LocalBusDaemonState,
    id: &str,
    request: &crate::LocalBusFrame,
) -> Result<LocalBusCreatedAccount, SdkError> {
    let passphrase = request
        .body
        .as_object()
        .filter(|body| body.len() == 1)
        .and_then(|body| body.get("passphrase"))
        .and_then(serde_json::Value::as_str)
        .ok_or(SdkError::CustodySetupInvalid)?;
    unlock(state, id, NativeUnlockSecret::Code(Zeroizing::new(passphrase.to_owned())), None)
}

pub(super) async fn finish_connection(
    account: &mut LocalBusAccountState,
    established_manifest: Option<Box<crate::prekey::SdkDeviceManifestResponse>>,
) -> Result<(), SdkError> {
    if let Some(engine) = &account.engine {
        account.gateway_config = engine.config.clone();
        engine.target_delivery_id().clone_into(&mut account.target_delivery_id);
    }
    account.client.born_v3_account = Some(Box::new(crate::custody::load_account(
        account.client.account_index()?.root(),
        &account.client.account_db()?.local_account_id,
        crate::custody::network_now()?,
    )?));
    let (anchor, local_record_hash) = {
        let native =
            account.client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
        (
            native.record().body.account_anchor.clone(),
            ramflux_protocol::custody::object_hash(native.record())?,
        )
    };
    let mut reload_born_account = false;
    if let Some(manifest) = established_manifest {
        let adopted_hash = adopt_established_manifest(&account.client, &anchor, *manifest)?;
        reload_born_account = adopted_hash.as_deref() != Some(local_record_hash.as_str());
    }
    let needs_network_fetch = {
        let native =
            account.client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
        account
            .client
            .require_fresh_custody_head(
                HeadUse::NewAuthorization,
                &native.record().body.account_anchor,
                native.record(),
            )
            .is_err()
    };
    if needs_network_fetch {
        account
            .client
            .cache_verified_device_manifest(
                &account.gateway_config,
                &anchor,
                "native_session_current_head",
            )
            .await?;
        reload_born_account = true;
    }
    if reload_born_account {
        account.client.born_v3_account = Some(Box::new(crate::custody::load_account(
            account.client.account_index()?.root(),
            &account.client.account_db()?.local_account_id,
            crate::custody::network_now()?,
        )?));
    }
    account.activation_pending = false;
    if let Some(custody) = &account.gateway_config.custody {
        crate::custody::finish_recovery(
            &custody.account_root,
            &custody.account_id,
            custody.vault.as_ref(),
            crate::custody::network_now()?,
        )?;
    }
    Ok(())
}

fn adopt_established_manifest(
    client: &RamfluxClient,
    anchor: &str,
    manifest: crate::prekey::SdkDeviceManifestResponse,
) -> Result<Option<String>, SdkError> {
    if manifest.principal_commitment != anchor {
        return Err(SdkError::CustodySetupInvalid);
    }
    crate::client::contact::verify_device_manifest(&manifest, anchor)?;
    let ready = crate::client::identity_authority::ready_manifest(
        manifest,
        crate::time::now_unix_timestamp(),
    );
    let record_hash = ready
        .custody
        .as_ref()
        .map(|custody| ramflux_protocol::custody::object_hash(&custody.publication.record))
        .transpose()?;
    let accepted =
        client.accept_fetched_device_manifest(ready, anchor, "native_session_current_head")?;
    client.keep_verified_manifest(
        anchor,
        crate::client::foreign_manifest::SenderManifestOrigin::Local,
        &accepted,
    );
    Ok(record_hash)
}

fn fetched_directory_revokes(
    root: &std::path::Path,
    account_id: &str,
    local: &crate::custody::BornAccount,
    manifest: &crate::prekey::SdkDeviceManifestResponse,
) -> Result<bool, SdkError> {
    let Some(custody) = manifest.custody.as_ref() else {
        return Ok(false);
    };
    let now = crate::custody::network_now()?;
    let verified = ramflux_crypto::custody::verify_publication(
        &ramflux_protocol::custody::CustodyAuthority {
            publication: custody.publication.clone(),
            custodian_publication: custody.custodian_publication.clone(),
        },
        now,
    )?;
    crate::custody::agent_creation::note_if_verified_revokes(
        root, account_id, local, &verified, now,
    )
}

pub(super) async fn refresh_public_authority(
    account: &mut LocalBusAccountState,
) -> Result<(), SdkError> {
    if let Some(custody) = &account.gateway_config.custody {
        account.client.born_v3_vault = Some(custody.vault.clone());
    }
    let root = account.client.account_index()?.root();
    let id = &account.client.account_db()?.local_account_id;
    let native = crate::custody::load_account(root, id, crate::custody::network_now()?)?;
    if native.branch_pending() {
        return Err(SdkError::NetworkingPending);
    }
    // Only an explicitly journaled master-certified replacement may precede directory publication.
    if native.recovery_publication_pending(root)? {
        account.client.born_v3_account = Some(Box::new(native));
        return Ok(());
    }
    let anchor = native.record().body.account_anchor.clone();
    if account
        .client
        .require_fresh_custody_head(HeadUse::NewAuthorization, &anchor, native.record())
        .is_err()
    {
        let started = std::time::Instant::now();
        let manifest = crate::prekey::sdk_gateway_get_json::<
            Option<crate::prekey::SdkDeviceManifestResponse>,
        >(
            &account.gateway_config, &format!("/mvp1/device-manifest/{anchor}")
        )
        .await?;
        if let Some(manifest) = manifest.map(|manifest| manifest.fetched_from(started)) {
            if manifest.principal_commitment != anchor || manifest.custody.is_none() {
                return Err(SdkError::CustodyModeDowngrade);
            }
            if fetched_directory_revokes(root, id, &native, &manifest)? {
                return Err(SdkError::PairingCode("PublicationPending"));
            }
            account.client.persist_fetched_identity_directory(&manifest)?;
        } else if native.state() == crate::custody::CreationState::Live {
            return Err(SdkError::InboundPending("native current head unavailable".into()));
        }
    }
    account.client.born_v3_account = Some(Box::new(crate::custody::load_account(
        account.client.account_index()?.root(),
        &account.client.account_db()?.local_account_id,
        crate::custody::network_now()?,
    )?));
    Ok(())
}

pub(super) async fn configure_pending(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    if account.gateway_config.custody.is_some() {
        return Ok(());
    }
    let setup = account.native_setup.as_ref().ok_or(SdkError::NetworkingPending)?;
    let root = &setup.data_root;
    let account_id = account.client.account_db()?.local_account_id.clone();
    let saved = match account.client.account_db()?.load_actor_state::<String>("account/node-id")? {
        Some(id) => Some(id),
        None => super::pairing::home_node::load_pending_home_node(root, &account_id)?,
    };
    let nodes = crate::node::NodeStore::load(root, &setup.builtin_nodes)?;
    let profile = if let Some(id) = saved.as_deref() {
        nodes.profiles.get(id).cloned().ok_or(SdkError::NoNodeSelected)?
    } else {
        nodes.selected(None, false)?.ok_or(SdkError::NoNodeSelected)?
    };
    let old = &account.gateway_config;
    let endpoint = GatewayQuicEndpointConfig {
        bind_addr: old.bind_addr,
        gateway_addr: old.gateway_addr,
        server_name: old.server_name.clone(),
        ca_cert: old.ca_cert.clone(),
        principal_id: old.principal_id.clone(),
        device_id: old.device_id.clone(),
        target_delivery_id: old.target_delivery_id.clone(),
        prekey_http_url: None,
    };
    let endpoint = profile.gateway_config(root, endpoint).await?;
    let tcp = crate::node::resolve_node_addr(&profile.gateway.tcp_addr).await?;
    let gateway = GatewaySessionConfig::auto(endpoint)
        .with_host_network(setup)
        .with_tcp_gateway_addr(tcp)
        .with_native_custody(GatewayCustodyConfig {
            account_root: root.clone(),
            account_id: account.client.account_db()?.local_account_id.clone(),
            node_id: profile.node_id.clone(),
            node_public_key: profile.node_public_key.clone(),
            vault: super::custody_setup::primary_provider(setup),
        })
        .with_account_identity(&account.client)?;
    gateway.push.set_node_public_key(profile.node_public_key.clone());
    crate::push_keyset::restore_keyset(&account.client, &gateway)?;
    let relay = profile.relay_options(root, &gateway.principal_id).await?;
    let own_url =
        profile.discovery_origin().unwrap_or_else(|_| format!("https://{}", profile.node_id));
    let own_fingerprint = crate::contact_node_fingerprint(&profile.node_public_key)?;
    account.client.account_db()?.persist_actor_state("account/node-id", &profile.node_id)?;
    account.client.account_db()?.persist_actor_state("account/node-url", &own_url)?;
    account
        .client
        .account_db()?
        .persist_actor_state("account/node-fingerprint", &own_fingerprint)?;
    account.client.account_db()?.persist_actor_state("sync/node-id", &Some(&profile.node_id))?;
    account.client.heal_same_node_contact_pins(&profile.node_id, &own_url, &own_fingerprint)?;
    super::pairing::home_node::clear_pending_home_node(root, &account_id);
    account.client.node_relay_options = Some(relay);
    account.gateway_config = gateway;
    Ok(())
}

const NODE_BUSY_RETRY_AFTER_MS: u64 = 16_000;
const NODE_UNREACHABLE_RETRY_AFTER_MS: u64 = 5_000;

pub(super) fn networking_reason(error: &SdkError) -> Option<AccountNetworkingReason> {
    if let SdkError::CustodyAdmission { code, retry } = error {
        return if matches!(code, CustodyRefusal::Busy | CustodyRefusal::Capacity) {
            Some(AccountNetworkingReason::NodeBusy {
                retry_after_ms: u64::from(retry.clamped().retry_after_ms),
                capacity: None,
            })
        } else {
            networking_reason(&SdkError::CustodyNetwork(code.clone()))
        };
    }
    match error {
        SdkError::GatewayWriterBusy => {
            Some(AccountNetworkingReason::NodeBusy { retry_after_ms: 1000, capacity: None })
        }
        SdkError::NoNodeSelected => Some(AccountNetworkingReason::NoNodeSelected),
        SdkError::NodeUnreachable { retry_after_ms, .. }
        | SdkError::NodeTimeout { retry_after_ms } => {
            Some(AccountNetworkingReason::NodeUnreachable { retry_after_ms: *retry_after_ms })
        }
        SdkError::CustodyNetwork(CustodyRefusal::Unsupported) => {
            Some(AccountNetworkingReason::NodeCustodyUnavailable)
        }
        SdkError::CustodyCapacity { capacity } => Some(AccountNetworkingReason::NodeBusy {
            retry_after_ms: crate::custody::capacity_hint::retry_after_ms(
                *capacity,
                crate::custody::capacity_hint::unix_now(),
            ),
            capacity: Some(*capacity),
        }),
        SdkError::CustodyNetwork(CustodyRefusal::Capacity) => {
            Some(AccountNetworkingReason::NodeBusy {
                retry_after_ms: crate::custody::CAPACITY_RETRY_AFTER_MS,
                capacity: None,
            })
        }
        SdkError::CustodyNetwork(CustodyRefusal::Busy) => Some(AccountNetworkingReason::NodeBusy {
            retry_after_ms: NODE_BUSY_RETRY_AFTER_MS,
            capacity: None,
        }),
        SdkError::CustodyNetwork(
            CustodyRefusal::ChallengeExpired | CustodyRefusal::SessionExpired,
        )
        | SdkError::CustodyExpired => Some(AccountNetworkingReason::CustodyExpired),
        SdkError::CustodyNetwork(code) => {
            Some(AccountNetworkingReason::RegistrationRefused { code: code.clone() })
        }
        SdkError::Transport(error) if transport_is_unreachable(error) => {
            Some(AccountNetworkingReason::NodeUnreachable {
                retry_after_ms: NODE_UNREACHABLE_RETRY_AFTER_MS,
            })
        }
        _ => None,
    }
}

fn transport_is_unreachable(error: &ramflux_transport::TransportError) -> bool {
    match error {
        ramflux_transport::TransportError::NotOpen
        | ramflux_transport::TransportError::Io(_)
        | ramflux_transport::TransportError::Quic(_)
        | ramflux_transport::TransportError::RetryExhausted { .. } => true,
        ramflux_transport::TransportError::HttpClient(error) => {
            error.is_connect() || error.is_timeout()
        }
        _ => false,
    }
}

pub(super) fn record_networking(
    account: &mut LocalBusAccountState,
    error: Option<&SdkError>,
) -> Result<(), SdkError> {
    record_networking_at(account, error, crate::custody::network_now()?)
}

pub(super) fn record_networking_at(
    account: &mut LocalBusAccountState,
    error: Option<&SdkError>,
    now: u64,
) -> Result<(), SdkError> {
    let root = account.client.account_index()?.root().to_path_buf();
    let id = account.client.account_db()?.local_account_id.clone();
    // Admission refusal must leave fenced data accounts open for local reads.
    let mut native = crate::custody::load_data_account(&root, &id, now)?;
    if native.authority_blocked() {
        super::networking_events::record(account, &native, now)?;
        account.client.born_v3_account = Some(Box::new(native));
        return Ok(());
    }
    if native.state() == crate::custody::CreationState::NetworkingPending {
        // A shared cooldown can return before connect_admitted loads the account.
        // Persist its cause under the actual attempted node, including on a switch back.
        if let Some(config) = account.gateway_config.custody.as_ref() {
            native.bind_capacity_node(&root, &config.node_id, &config.node_public_key, now)?;
        }
        if let Some(error) = error {
            native.set_networking_error_at(&root, networking_reason(error), error, now)?;
        }
        native = crate::custody::load_account(&root, &id, now)?;
    }
    super::networking_events::record(account, &native, now)?;
    account.client.born_v3_account = Some(Box::new(native));
    Ok(())
}

#[cfg(test)]
mod pairing_provider_unlock {
    use super::*;
    use crate::LocalBusConfig;
    use crate::custody::pairing::local_credential::{
        CredentialOutcome, LocalCredentialProvider, PersistedReservation, persist_reservation,
    };
    use ramflux_protocol::encode_base64url;
    use std::collections::{BTreeMap, BTreeSet};

    struct Refuse;

    impl LocalCredentialProvider for Refuse {
        fn provide(&self, _: &CredentialRequest) -> Result<CredentialOutcome, SdkError> {
            Ok(CredentialOutcome::Refused)
        }
    }

    #[test]
    fn provider_refusal_does_not_open_native_unlock() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let mut state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::default(),
            config: LocalBusConfig::new(root.path().join("bus.sock"), root.path()),
            accounts: BTreeMap::new(),
            active_account_id: None,
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };
        let expected = CredentialRequest {
            local_account_id: "acct".into(),
            reservation_id: encode_base64url([1_u8; 32]),
            frontend_generation: 1,
            action: "unlock".into(),
        };
        persist_reservation(
            root.path(),
            &PersistedReservation {
                account_id: "acct".into(),
                reservation_id: expected.reservation_id.clone(),
                frontend_generation: 1,
            },
        )?;
        let Err(error) = unlock_from_provider(&mut state, "acct", &expected, &Refuse, None) else {
            return Err("expected credential_input_refused".into());
        };
        assert!(matches!(error, SdkError::PairingCode("credential_input_refused")));
        Ok(())
    }

    #[test]
    fn adopt_established_manifest_rejects_mismatched_anchor_fail_closed() {
        let client = RamfluxClient::new();
        let mismatched = crate::prekey::SdkDeviceManifestResponse {
            custody: None,
            signed_device_set: None,
            principal_id: "pr_other".to_owned(),
            principal_commitment: encode_base64url([0x11_u8; 32]),
            root_public_key: String::new(),
            devices: Vec::new(),
            fetched_after: crate::prekey::FetchStamp(Some(std::time::Instant::now())),
            send_cost: None,
            reach: None,
        };
        let expected_anchor = encode_base64url([0x22_u8; 32]);
        let result = super::adopt_established_manifest(&client, &expected_anchor, mismatched);
        assert!(
            matches!(result, Err(SdkError::CustodySetupInvalid)),
            "mismatched established_manifest anchor must fail closed with CustodySetupInvalid"
        );
    }
}
