// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Creating an agent makes it its owner's contact. The agent's account on the device that hosts
//! it sends the ordinary contact request to its custodian once (signed with the agent's own key,
//! `BornAccount::contact_signer`). The owner's primary accepts that request only when the agent's
//! pinned current publication names this owner and the local record is still live
//! (`contact_requests`). Acceptance creates the direct conversation. The owner's other devices
//! learn the contact by own-device sync.
use super::AccountRuntime;
use crate::bus::dispatch::contact::dispatch_contact_bus_request;
use crate::custody::load_account;
use crate::prelude::*;

impl AccountRuntime {
    /// Requests contact with this agent's custodian when the two have never been in contact. A
    /// refusal (networking not ready, node unreachable) leaves nothing behind and is retried on the
    /// next sync pass. Any other account is left alone.
    pub(super) async fn maintain_agent_owner_contact(&mut self) {
        self.fanout_published_agent_profile().await;
        let Some((principal_id, anchor)) = self.local_custodian() else { return };
        match self.contact_known(&anchor) {
            Ok(false) => {}
            Ok(true) => {
                self.ensure_owner_home_pinned(&principal_id);
                if let Some(account) = self.state.accounts.get(&self.id) {
                    let _ = account.client.reconcile_accepted_custodian_agent_peer(&anchor);
                }
                return;
            }
            Err(error) => {
                tracing::debug!(%error, "agent owner contact state unreadable; deferred");
                return;
            }
        }
        let request = LocalBusFrame::request(
            "agent-owner-contact",
            Some(self.id.clone()),
            "contact",
            "contact.add",
            serde_json::json!({ "principal_id": principal_id }),
        );
        match Box::pin(dispatch_contact_bus_request(&request, &mut self.state)).await {
            Ok(_) => self.ensure_owner_home_pinned(&principal_id),
            Err(error) => {
                tracing::debug!(%error, "agent contact request to its owner deferred");
            }
        }
    }

    fn ensure_owner_home_pinned(&self, principal_id: &str) {
        ensure_owner_home_pinned_in_state(&self.state, &self.id, principal_id);
    }

    /// The (principal id, anchor) of the human that custodies this account, when this account is
    /// a headless agent whose custodian's account is stored on this device.
    fn local_custodian(&self) -> Option<(String, String)> {
        let account = self.state.accounts.get(&self.id)?;
        let born = account.client.born_v3_account.as_ref()?;
        if born.record().body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi
            || born.authority_blocked()
        {
            return None;
        }
        let owner_id = born.custodian_account_id()?;
        let now = super::super::custody_setup::now().ok()?;
        let owner = load_account(&self.state.config.data_root, owner_id, now).ok()?;
        let body = &owner.record().body;
        let named = born.record().body.profile.custodian.as_ref()?;
        (named.account_anchor == body.account_anchor)
            .then(|| (body.principal_id.clone(), body.account_anchor.clone()))
    }

    /// Whether this account already has, or once had, any contact state with `anchor`: a link in
    /// any state or a request in either direction. A contact that was removed is never requested
    /// again.
    fn contact_known(&self, anchor: &str) -> Result<bool, SdkError> {
        let account = self.state.accounts.get(&self.id).ok_or(SdkError::AccountDbNotUnlocked)?;
        let db = account.client.account_db()?;
        Ok(db.friend_link_for_peer(anchor)?.is_some()
            || db.contact_request(anchor, "outbound")?.is_some()
            || db.contact_request(anchor, "inbound")?.is_some())
    }

    fn read_published_agent_profile_raw(
        &self,
    ) -> Option<(Vec<u8>, ramflux_protocol::agent_profile::AgentProfileEnvelope)> {
        use std::io::Read as _;
        let account = self.state.accounts.get(&self.id)?;
        let born = account.client.born_v3_account.as_ref()?;
        if born.record().body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi {
            return None;
        }
        let path = self
            .state
            .config
            .data_root
            .join("custody_accounts")
            .join(&self.id)
            .join(crate::client::agent_record_sync::PUBLISHED_AGENT_PROFILE_FILE);
        let file = std::fs::File::open(&path).ok()?;
        let mut bytes = Vec::new();
        file.take(ramflux_protocol::agent_profile::MAX_AGENT_PROFILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > ramflux_protocol::agent_profile::MAX_AGENT_PROFILE_BYTES {
            return None;
        }
        let envelope = ramflux_protocol::agent_profile::decode_agent_profile(&bytes).ok()?;
        if born.record().body.account_anchor != envelope.body.agent_anchor {
            return None;
        }
        Some((bytes, envelope))
    }

    fn verify_published_agent_profile(
        &self,
        bytes: &[u8],
        envelope: &ramflux_protocol::agent_profile::AgentProfileEnvelope,
    ) -> bool {
        let Ok(now) = super::super::custody_setup::now() else {
            return false;
        };
        let Some(account) = self.state.accounts.get(&self.id) else {
            return false;
        };
        let Some(born) = account.client.born_v3_account.as_ref() else {
            return false;
        };
        let human_verified = if let Ok(Some(verified)) =
            account.client.current_custody_authority(&envelope.body.custodian_anchor, now)
        {
            verified
        } else {
            let Some(custodian_id) = born.custodian_account_id() else {
                return false;
            };
            let Ok(loaded) = load_account(&self.state.config.data_root, custodian_id, now) else {
                return false;
            };
            loaded.verified().clone()
        };
        ramflux_crypto::agent_profile::verify_agent_profile(
            bytes,
            born.verified(),
            &human_verified,
            now,
        )
        .is_ok()
    }

    async fn fanout_published_agent_profile(&mut self) {
        let Some((bytes, envelope)) = self.read_published_agent_profile_raw() else {
            return;
        };
        let profile_b3_hex = blake3::hash(&bytes).to_hex().to_string();
        let state_key =
            format!("{PROFILE_FANOUT_TARGETS_PREFIX}{}", envelope.body.agent_custody_hash);
        let now_unix = crate::time::now_unix_timestamp();
        let (peers, initial_state, mut fanout_state) = {
            let Some(account) = self.state.accounts.get(&self.id) else { return };
            let Ok(db) = account.client.account_db() else { return };
            let stored = db.load_actor_state::<ProfileFanoutState>(&state_key).ok().flatten();
            let Some(mut state) = resolve_profile_fanout_state(
                stored.as_ref(),
                envelope.body.profile_epoch,
                &profile_b3_hex,
            ) else {
                return;
            };
            let peers = accepted_agent_profile_peers(&account.client, &envelope.body.agent_anchor);
            prune_profile_fanout_state(&mut state, &peers);
            if peers.is_empty()
                || !has_due_profile_fanout_work(&account.client, &peers, &state, now_unix)
            {
                return;
            }
            (peers, stored, state)
        };
        if !self.verify_published_agent_profile(&bytes, &envelope) {
            return;
        }
        let Some(account) = self.state.accounts.get_mut(&self.id) else { return };
        let Ok(engine) = account.live_session_client() else { return };
        let mut engine = engine.with_class(crate::bus::connection_manager::CallClass::Priority);
        let Ok(control) = crate::client::generated_control::control_from_payload(
            ramflux_protocol::message::control::Payload::Avatar(
                ramflux_protocol::message::AvatarAuthor { signed_record_json: bytes },
            ),
        ) else {
            account.apply_session_metadata(engine);
            return;
        };
        let content = ramflux_protocol::message::Content {
            value: Some(ramflux_protocol::message::content::Value::Control(control)),
        };
        let Ok(own_device) = account.client.owned_device_identity() else {
            account.apply_session_metadata(engine);
            return;
        };
        let overall_deadline = tokio::time::Instant::now() + PROFILE_FANOUT_TICK_BUDGET;
        for friend in &peers {
            if tokio::time::Instant::now() >= overall_deadline {
                break;
            }
            send_agent_profile_to_friend(
                account,
                &mut engine,
                &own_device,
                friend,
                &envelope,
                &content,
                (&mut fanout_state, overall_deadline, now_unix),
            )
            .await;
        }
        account.apply_session_metadata(engine);
        prune_profile_fanout_state(&mut fanout_state, &peers);
        if initial_state.as_ref() != Some(&fanout_state)
            && let Ok(db) = account.client.account_db()
        {
            if let Ok(keys) = db.actor_state_keys(PROFILE_FANOUT_TARGETS_PREFIX) {
                for key in keys {
                    if key != state_key {
                        let _ = db.remove_actor_state(&key);
                    }
                }
            }
            let _ = db.persist_actor_state(&state_key, &fanout_state);
        }
    }
}

const PROFILE_FANOUT_TARGETS_PREFIX: &str = "agent-profile/fanout-targets/";
const PROFILE_TARGET_RETRY_SECS: i64 = 30;
const PROFILE_FANOUT_TICK_BUDGET: std::time::Duration = std::time::Duration::from_millis(1_500);
const PROFILE_PER_TARGET_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(750);
const MAX_PROFILE_FANOUT_TARGETS: usize = 4096;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ProfileFanoutState {
    profile_epoch: u64,
    #[serde(default)]
    profile_b3_hex: String,
    #[serde(default)]
    manifest_checked_friends: std::collections::BTreeSet<String>,
    #[serde(default)]
    delivered_devices: std::collections::BTreeSet<String>,
    #[serde(default)]
    retry_after_unix: std::collections::BTreeMap<String, i64>,
}

fn resolve_profile_fanout_state(
    stored: Option<&ProfileFanoutState>,
    profile_epoch: u64,
    profile_b3_hex: &str,
) -> Option<ProfileFanoutState> {
    match stored {
        Some(prior) if profile_epoch < prior.profile_epoch => None,
        Some(prior) if profile_epoch == prior.profile_epoch => {
            if prior.profile_b3_hex == profile_b3_hex {
                Some(prior.clone())
            } else {
                tracing::warn!(
                    profile_epoch,
                    "refusing equivocated published agent profile at identical epoch"
                );
                None
            }
        }
        _ => Some(ProfileFanoutState {
            profile_epoch,
            profile_b3_hex: profile_b3_hex.to_owned(),
            ..ProfileFanoutState::default()
        }),
    }
}

fn manifest_retry_key(friend: &str) -> String {
    format!("manifest:{friend}")
}

fn prune_profile_fanout_state(state: &mut ProfileFanoutState, peers: &[String]) {
    let active: std::collections::BTreeSet<&str> = peers.iter().map(String::as_str).collect();
    state.manifest_checked_friends.retain(|friend| active.contains(friend.as_str()));
    state
        .delivered_devices
        .retain(|key| key.split_once(':').is_some_and(|(friend, _)| active.contains(friend)));
    state.retry_after_unix.retain(|key, _| {
        key.strip_prefix("manifest:").is_some_and(|friend| active.contains(friend))
            || key.split_once(':').is_some_and(|(friend, _)| active.contains(friend))
    });
    while state.delivered_devices.len() > MAX_PROFILE_FANOUT_TARGETS {
        let _ = state.delivered_devices.pop_first();
    }
    while state.retry_after_unix.len() > MAX_PROFILE_FANOUT_TARGETS {
        let _ = state.retry_after_unix.pop_first();
    }
}

fn profile_fanout_target_key(
    friend: &str,
    device: &crate::prekey::SdkDeviceManifestEntry,
) -> String {
    format!("{friend}:{}:{}", device.device_id, device.device_epoch)
}

fn accepted_agent_profile_peers(client: &RamfluxClient, own_anchor: &str) -> Vec<String> {
    let Ok(db) = client.account_db() else { return Vec::new() };
    let Ok(links) = db.friend_links() else { return Vec::new() };
    links
        .into_iter()
        .filter(|link| link.state == "accepted" && !link.blocked)
        .filter_map(|link| {
            if link.requester_id == own_anchor && link.target_id != own_anchor {
                Some(link.target_id)
            } else if link.target_id == own_anchor && link.requester_id != own_anchor {
                Some(link.requester_id)
            } else {
                None
            }
        })
        .collect()
}

fn has_due_profile_fanout_work(
    client: &RamfluxClient,
    peers: &[String],
    state: &ProfileFanoutState,
    now_unix: i64,
) -> bool {
    let Ok(db) = client.account_db() else { return false };
    for friend in peers {
        let manifest_key = manifest_retry_key(friend);
        if !state.manifest_checked_friends.contains(friend) {
            if state.retry_after_unix.get(&manifest_key).is_none_or(|&until| now_unix >= until) {
                return true;
            }
            continue;
        }
        let Ok(Some(manifest)) = db.load_actor_state::<crate::prekey::SdkDeviceManifestResponse>(
            &format!("identity/manifest-root/{friend}"),
        ) else {
            if state.retry_after_unix.get(&manifest_key).is_none_or(|&until| now_unix >= until) {
                return true;
            }
            continue;
        };
        if manifest.devices.is_empty() {
            if state.retry_after_unix.get(&manifest_key).is_none_or(|&until| now_unix >= until) {
                return true;
            }
            continue;
        }
        for device in &manifest.devices {
            let key = profile_fanout_target_key(friend, device);
            if state.delivered_devices.contains(&key) {
                continue;
            }
            if state.retry_after_unix.get(&key).is_none_or(|&until| now_unix >= until) {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments, reason = "internal per-friend profile fanout pass")]
async fn send_agent_profile_to_friend(
    account: &LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    own_device: &ramflux_crypto::RootQualifiedDeviceRef,
    friend: &str,
    envelope: &ramflux_protocol::agent_profile::AgentProfileEnvelope,
    content: &ramflux_protocol::message::Content,
    progress: (&mut ProfileFanoutState, tokio::time::Instant, i64),
) {
    let (state, overall_deadline, now_unix) = progress;
    let manifest_key = manifest_retry_key(friend);
    if state.retry_after_unix.get(&manifest_key).is_some_and(|&until| now_unix < until) {
        return;
    }
    let Ok(Ok(manifest)) = tokio::time::timeout_at(
        overall_deadline,
        account.client.cache_verified_device_manifest(&engine.config, friend, "agent-profile"),
    )
    .await
    else {
        state
            .retry_after_unix
            .insert(manifest_key, now_unix.saturating_add(PROFILE_TARGET_RETRY_SECS));
        return;
    };
    state.manifest_checked_friends.insert(friend.to_owned());
    if manifest.devices.is_empty() {
        state
            .retry_after_unix
            .insert(manifest_key, now_unix.saturating_add(PROFILE_TARGET_RETRY_SECS));
        return;
    }
    state.retry_after_unix.remove(&manifest_key);
    ensure_manifest_devices_imported(&account.client, friend, &manifest);
    let mut devices: Vec<&crate::prekey::SdkDeviceManifestEntry> =
        manifest.devices.iter().collect();
    devices.sort_by_key(|device| {
        let key = profile_fanout_target_key(friend, device);
        u8::from(state.retry_after_unix.contains_key(&key))
    });
    for device in devices {
        let target_key = profile_fanout_target_key(friend, device);
        if state.delivered_devices.contains(&target_key) {
            continue;
        }
        if state.retry_after_unix.get(&target_key).is_some_and(|&until| now_unix < until) {
            continue;
        }
        let now_instant = tokio::time::Instant::now();
        if now_instant >= overall_deadline {
            return;
        }
        let message =
            match build_agent_profile_direct_message(account, own_device, friend, device, envelope)
            {
                Ok(message) => message,
                Err(error) => {
                    tracing::debug!(
                        %friend,
                        device_id = %device.device_id,
                        %error,
                        "agent profile target not yet addressable; scheduled retry"
                    );
                    state
                        .retry_after_unix
                        .insert(target_key, now_unix.saturating_add(PROFILE_TARGET_RETRY_SECS));
                    continue;
                }
            };
        let target_deadline = (now_instant + PROFILE_PER_TARGET_SEND_TIMEOUT).min(overall_deadline);
        let Ok(next_engine) = account.live_session_client() else {
            return;
        };
        *engine = next_engine
            .with_class(crate::bus::connection_manager::CallClass::Priority)
            .with_deadline(target_deadline);
        match account.client.send_generated_content_via_gateway(engine, message, content).await {
            Ok(_) => {
                state.delivered_devices.insert(target_key.clone());
                state.retry_after_unix.remove(&target_key);
            }
            Err(error) => {
                tracing::debug!(
                    %friend,
                    device_id = %device.device_id,
                    %error,
                    "agent profile direct delivery deferred on target; isolated"
                );
                state
                    .retry_after_unix
                    .insert(target_key, now_unix.saturating_add(PROFILE_TARGET_RETRY_SECS));
            }
        }
    }
}

fn ensure_manifest_devices_imported(
    client: &RamfluxClient,
    friend: &str,
    manifest: &crate::prekey::SdkDeviceManifestResponse,
) {
    let missing_any = manifest.devices.iter().any(|device| {
        ramflux_protocol::qualified_device_id(friend, &device.device_id)
            .ok()
            .and_then(|qualified| client.device_identity(&qualified).ok())
            .and_then(|peer_dev| client.generated_direct_conversation_id(&peer_dev).ok())
            .is_none()
    });
    if missing_any {
        let _ = client.persist_fetched_identity_directory(manifest);
    }
}

fn build_agent_profile_direct_message(
    account: &LocalBusAccountState,
    own_device: &ramflux_crypto::RootQualifiedDeviceRef,
    friend: &str,
    device: &crate::prekey::SdkDeviceManifestEntry,
    envelope: &ramflux_protocol::agent_profile::AgentProfileEnvelope,
) -> Result<crate::gateway::engine::GatewayDirectMessage, SdkError> {
    let qualified = ramflux_protocol::qualified_device_id(friend, &device.device_id)?;
    let peer_dev = account.client.device_identity(&qualified)?;
    let conversation = account.client.generated_direct_conversation_id(&peer_dev)?;
    let token = ramflux_protocol::encode_base64url(
        blake3::hash(
            format!(
                "agent-profile:{friend}:{}:{}:{}",
                device.device_id, envelope.body.agent_anchor, envelope.body.profile_epoch
            )
            .as_bytes(),
        )
        .as_bytes(),
    );
    Ok(crate::gateway::engine::GatewayDirectMessage {
        conversation_id: conversation,
        message_id: token,
        envelope_id: String::new(),
        source_principal_id: own_device.root_commitment().to_owned(),
        sender_id: own_device.device_id().to_owned(),
        recipient_device_id: Some(device.device_id.clone()),
        recipient_principal_commitment: Some(friend.to_owned()),
        target_delivery_id: device.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: crate::time::now_unix_timestamp(),
        ttl: account.client.content_ttl()?,
    })
}

fn ensure_owner_home_pinned_in_state(
    state: &LocalBusDaemonState,
    account_id: &str,
    principal_id: &str,
) {
    let missing = (|| -> Result<bool, SdkError> {
        let account = state.accounts.get(account_id).ok_or(SdkError::AccountDbNotUnlocked)?;
        let Some(record) = account.client.account_db()?.client_record("identity", principal_id)?
        else {
            return Ok(false);
        };
        let has_home = record
            .get("home_node_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|home| !home.is_empty());
        let has_fp = record
            .get("node")
            .and_then(|node| node.get("key_fingerprint"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|fp| !fp.is_empty());
        Ok(!has_home || !has_fp)
    })();
    if !matches!(missing, Ok(true)) {
        return;
    }
    if let Err(error) = (|| -> Result<(), SdkError> {
        let home = crate::bus::dispatch::contact_resolution::account_home(state, account_id)?;
        let origin = home.discovery_origin()?;
        let fp = crate::contact_node_fingerprint(&home.node_public_key)?;
        let account = state.accounts.get(account_id).ok_or(SdkError::AccountDbNotUnlocked)?;
        account.client.pin_verified_contact_home(principal_id, &home.node_id, &origin, &fp)
    })() {
        tracing::debug!(%error, "agent owner home node pin deferred");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{NodeGateway, NodePinSource, NodeProfile, NodeRelay};
    use serde_json::json;

    #[tokio::test]
    async fn ensure_owner_home_pinned_backfills_missing_home_node_and_preserves_existing_pin()
    -> Result<(), Box<dyn std::error::Error>> {
        crate::client::native_test_support::watchdog::within(async {
            let agent =
                Box::pin(crate::client::native_test_support::Fixture::new("agent-pin-home"))
                    .await?;
            let root_dir = agent.root.0.clone();
            let agent_root = agent.manifest.principal_commitment.clone();
            let owner_principal = "owner-principal-1";

            agent.client.account_db()?.persist_client_record(
                "identity",
                owner_principal,
                &json!({
                    "principal_id": owner_principal,
                    "contact_identity_commitment": "owner-anchor-1",
                    "display_name": "Owner",
                    "kind": "human"
                }),
            )?;
            agent
                .client
                .account_db()?
                .persist_actor_state("account/node-id", &"node.example".to_owned())?;

            let mut nodes = crate::node::NodeStore::default();
            let node_pk = ramflux_protocol::encode_base64url([0x42_u8; 32]);
            let expected_fp = crate::contact_node_fingerprint(&node_pk)?;
            let profile = NodeProfile {
                discovery_url: "https://node.example:8443".into(),
                node_id: "node.example".into(),
                node_public_key: node_pk,
                pin_source: NodePinSource::Tofu,
                ca_cert_pem: String::new(),
                gateway: NodeGateway {
                    quic_addr: "127.0.0.1:8443".into(),
                    tcp_addr: "127.0.0.1:8443".into(),
                    server_name: "node.example".into(),
                },
                relay: NodeRelay {
                    quic_addr: "127.0.0.1:8444".into(),
                    server_name: "node.example".into(),
                },
                key_package_http_url: "https://node.example:8443".into(),
                signaling_turn_addr: String::new(),
                protocol_versions: vec!["1.0".into()],
                client_capabilities: Vec::new(),
                discovered_at: 1,
                expires_at: u64::MAX,
                enabled: true,
                builtin: false,
                safety_warnings: BTreeSet::new(),
            };
            nodes.profiles.insert("node.example".into(), profile);

            let account =
                LocalBusAccountState::disconnected(agent.client, agent.config, agent_root);
            let state = LocalBusDaemonState {
                account_index: None,
                nodes,
                config: LocalBusConfig::new(root_dir.join("bus.sock"), &root_dir),
                accounts: BTreeMap::from([("agent-pin-home".into(), account)]),
                active_account_id: None,
                attended_accounts: BTreeSet::new(),
                subscribers: BTreeMap::new(),
            };

            // Positive control: backfills missing home_node_id and node.key_fingerprint.
            ensure_owner_home_pinned_in_state(&state, "agent-pin-home", owner_principal);
            let updated = state
                .accounts
                .get("agent-pin-home")
                .ok_or("missing account")?
                .client
                .account_db()?
                .client_record("identity", owner_principal)?
                .ok_or("missing owner identity record")?;
            assert_eq!(updated["home_node_id"], json!("node.example"));
            assert_eq!(updated["node"]["key_fingerprint"], json!(expected_fp));

            // Negative control: unknown principal_id does not create a spurious identity record.
            ensure_owner_home_pinned_in_state(&state, "agent-pin-home", "nonexistent-principal");
            let missing = state
                .accounts
                .get("agent-pin-home")
                .ok_or("missing account")?
                .client
                .account_db()?
                .client_record("identity", "nonexistent-principal")?;
            assert!(missing.is_none(), "unknown principal must not be synthesized");

            drop(state);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await?
    }

    fn dummy_profile_envelope_for_test(
        agent_anchor: &str,
        custody_hash: &str,
        friend_anchor: &str,
        primary_device_id: &str,
    ) -> ramflux_protocol::agent_profile::AgentProfileEnvelope {
        use ramflux_protocol::agent_profile::AgentProfileV1;
        use ramflux_protocol::custody::{DeviceRef, Envelope};

        Envelope {
            body: AgentProfileV1 {
                schema: ramflux_protocol::domain::AGENT_PROFILE.into(),
                version: 1,
                agent_anchor: agent_anchor.into(),
                agent_custody_hash: custody_hash.into(),
                custodian_anchor: friend_anchor.into(),
                custodian_primary: DeviceRef {
                    account_anchor: friend_anchor.into(),
                    device_id: primary_device_id.into(),
                    device_epoch: 1,
                },
                kind: "headless_ai".into(),
                profile_epoch: 4,
                responsibility: "assistant".into(),
                provider: "local".into(),
                model: "prx".into(),
                persona_version: 1,
                persona_hash: "b3-persona".into(),
                voice_call_capable: Some(true),
            },
            signature: "sig".into(),
        }
    }

    fn assert_profile_fanout_backoff_quiescence_and_pruning(
        client: &RamfluxClient,
        friend_anchor: &str,
        primary_entry: &crate::prekey::SdkDeviceManifestEntry,
        secondary_entry: &crate::prekey::SdkDeviceManifestEntry,
        fanout_state: &mut ProfileFanoutState,
    ) {
        let peers = vec![friend_anchor.to_owned()];
        fanout_state.retry_after_unix.insert(manifest_retry_key(friend_anchor), 1_030);
        assert!(
            !has_due_profile_fanout_work(client, &peers, fanout_state, 1_010),
            "failed manifest fetch must obey 30s retry backoff instead of spinning every tick"
        );
        assert!(
            has_due_profile_fanout_work(client, &peers, fanout_state, 1_030),
            "expired manifest retry backoff must wake fanout"
        );
        fanout_state.retry_after_unix.remove(&manifest_retry_key(friend_anchor));
        fanout_state.manifest_checked_friends.insert(friend_anchor.to_owned());

        let primary_key = profile_fanout_target_key(friend_anchor, primary_entry);
        let secondary_key = profile_fanout_target_key(friend_anchor, secondary_entry);
        fanout_state.delivered_devices.insert(primary_key);
        fanout_state.retry_after_unix.insert(secondary_key.clone(), 1_030);
        assert!(
            !has_due_profile_fanout_work(client, &peers, fanout_state, 1_010),
            "steady-state idle check must not spin while undelivered sibling is in retry backoff"
        );
        assert!(
            has_due_profile_fanout_work(client, &peers, fanout_state, 1_030),
            "expired retry backoff on secondary must wake fanout without dropping epoch 4"
        );
        fanout_state.retry_after_unix.remove(&secondary_key);
        fanout_state.delivered_devices.insert(secondary_key);
        assert!(
            !has_due_profile_fanout_work(client, &peers, fanout_state, 1_031),
            "once both devices are delivered, steady-state fanout must short-circuit to zero work"
        );
        assert!(
            !has_due_profile_fanout_work(client, &peers, fanout_state, 100_000),
            "steady-state idle fanout must remain permanently quiescent past 60s+ when roster is unchanged"
        );

        fanout_state.delivered_devices.insert("removed-friend:dev:1".into());
        fanout_state.retry_after_unix.insert("manifest:removed-friend".into(), 2_000);
        prune_profile_fanout_state(fanout_state, &peers);
        assert!(
            !fanout_state.delivered_devices.contains("removed-friend:dev:1")
                && !fanout_state.retry_after_unix.contains_key("manifest:removed-friend"),
            "pruning must evict removed friends from ProfileFanoutState"
        );
    }

    #[test]
    fn profile_fanout_tracks_per_device_delivery_repairs_missing_device_records_and_ignores_legacy_coarse_epoch()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::native_test_support::people::{
            install_native_directories, native_person, native_sibling,
        };

        let agent = native_person("hosted-agent-fanout", "agent-host")?;
        let mut owner_primary = native_person("warm-owner-primary", "desktop")?;
        install_native_directories(&[&agent, &owner_primary])?;

        let owner_secondary = native_sibling(&mut owner_primary, "warm-owner-secondary", "oppo")?;
        install_native_directories(&[&owner_primary, &owner_secondary])?;

        let friend_anchor = owner_primary.client.own_account_anchor()?;
        let agent_anchor = agent.client.own_account_anchor()?;
        let primary_dev = owner_primary.client.owned_device_identity()?;
        let secondary_dev = owner_secondary.client.owned_device_identity()?;
        let own_agent_dev = agent.client.owned_device_identity()?;

        let mut friend_manifest: crate::prekey::SdkDeviceManifestResponse = owner_primary
            .client
            .account_db()?
            .load_actor_state(&format!("identity/manifest-root/{friend_anchor}"))?
            .ok_or("test: owner_primary must hold updated 2-device manifest")?;
        friend_manifest.fetched_after = crate::prekey::FetchStamp(Some(std::time::Instant::now()));
        assert_eq!(friend_manifest.devices.len(), 2, "friend must expose both active devices");

        let custody_hash = "b3-agent-custody-hash-test";
        agent
            .client
            .account_db()?
            .persist_actor_state(&format!("agent-profile/fanout-epoch/{custody_hash}"), &4_u64)?;
        let mut fanout_state = ProfileFanoutState {
            profile_epoch: 4,
            profile_b3_hex: "deadbeef".into(),
            ..ProfileFanoutState::default()
        };
        assert!(
            resolve_profile_fanout_state(Some(&fanout_state), 4, "different-hash").is_none(),
            "negative control: same-epoch profile hash equivocation must be refused"
        );
        assert!(
            resolve_profile_fanout_state(Some(&fanout_state), 3, "older").is_none(),
            "negative control: stale profile epoch rollback must be refused"
        );

        let dummy_envelope = dummy_profile_envelope_for_test(
            &agent_anchor,
            custody_hash,
            &friend_anchor,
            primary_dev.device_id(),
        );
        let secondary_entry = friend_manifest
            .devices
            .iter()
            .find(|d| d.device_id == secondary_dev.device_id())
            .ok_or("test: secondary device entry missing from manifest")?
            .clone();
        let primary_entry = friend_manifest
            .devices
            .iter()
            .find(|d| d.device_id == primary_dev.device_id())
            .ok_or("test: primary device entry missing from manifest")?
            .clone();

        assert!(
            build_agent_profile_direct_message(
                &agent,
                &own_agent_dev,
                &friend_anchor,
                &secondary_entry,
                &dummy_envelope,
            )
            .is_err(),
            "negative control: unimported secondary device must return Err rather than silent skip"
        );

        ensure_manifest_devices_imported(&agent.client, &friend_anchor, &friend_manifest);
        assert!(
            has_due_profile_fanout_work(
                &agent.client,
                std::slice::from_ref(&friend_anchor),
                &fanout_state,
                1_000,
            ),
            "warm DB with legacy fanout-epoch=4 must still schedule per-device fanout"
        );
        let repaired_msg = build_agent_profile_direct_message(
            &agent,
            &own_agent_dev,
            &friend_anchor,
            &secondary_entry,
            &dummy_envelope,
        )?;
        assert_eq!(
            repaired_msg.recipient_device_id.as_deref(),
            Some(secondary_dev.device_id()),
            "ensure_manifest_devices_imported must import secondary device from verified manifest"
        );
        assert!(repaired_msg.ttl > 0, "profile direct message must carry positive content_ttl");

        assert_profile_fanout_backoff_quiescence_and_pruning(
            &agent.client,
            &friend_anchor,
            &primary_entry,
            &secondary_entry,
            &mut fanout_state,
        );
        Ok(())
    }
}
