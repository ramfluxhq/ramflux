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

    fn load_verified_published_agent_profile(
        &self,
    ) -> Option<(Vec<u8>, ramflux_protocol::agent_profile::AgentProfileEnvelope)> {
        use std::io::Read as _;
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
        let now = super::super::custody_setup::now().ok()?;
        let account = self.state.accounts.get(&self.id)?;
        let born = account.client.born_v3_account.as_ref()?;
        if born.record().body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi
            || born.record().body.account_anchor != envelope.body.agent_anchor
        {
            return None;
        }
        let human_verified = if let Ok(Some(verified)) =
            account.client.current_custody_authority(&envelope.body.custodian_anchor, now)
        {
            verified
        } else {
            let custodian_id = born.custodian_account_id()?;
            load_account(&self.state.config.data_root, custodian_id, now).ok()?.verified().clone()
        };
        ramflux_crypto::agent_profile::verify_agent_profile(
            &bytes,
            born.verified(),
            &human_verified,
            now,
        )
        .ok()?;
        Some((bytes, envelope))
    }

    async fn fanout_published_agent_profile(&mut self) {
        let Some((bytes, envelope)) = self.load_verified_published_agent_profile() else {
            return;
        };
        let Some(account) = self.state.accounts.get_mut(&self.id) else { return };
        let state_key = format!("agent-profile/fanout-epoch/{}", envelope.body.agent_custody_hash);
        let already = account
            .client
            .account_db()
            .ok()
            .and_then(|db| db.load_actor_state::<u64>(&state_key).ok().flatten())
            .unwrap_or(0);
        if envelope.body.profile_epoch <= already {
            return;
        }
        let own_anchor = envelope.body.agent_anchor.clone();
        let Ok(links) = account.client.account_db().and_then(|db| Ok(db.friend_links()?)) else {
            return;
        };
        let peers: Vec<String> = links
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
            .collect();
        if peers.is_empty() {
            return;
        }
        let Ok(mut engine) = account.session_client().await else { return };
        let Ok(control) = crate::client::generated_control::control_from_payload(
            ramflux_protocol::message::control::Payload::Avatar(
                ramflux_protocol::message::AvatarAuthor { signed_record_json: bytes },
            ),
        ) else {
            return;
        };
        let content = ramflux_protocol::message::Content {
            value: Some(ramflux_protocol::message::content::Value::Control(control)),
        };
        let Ok(own_device) = account.client.owned_device_identity() else { return };
        let mut all_ok = true;
        for friend in &peers {
            if !send_agent_profile_to_friend(
                account,
                &mut engine,
                &own_device,
                friend,
                &envelope,
                &content,
            )
            .await
            {
                all_ok = false;
            }
        }
        account.apply_session_metadata(engine);
        if all_ok && let Ok(db) = account.client.account_db() {
            let _ = db.persist_actor_state(&state_key, &envelope.body.profile_epoch);
        }
    }
}

async fn send_agent_profile_to_friend(
    account: &LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    own_device: &ramflux_crypto::RootQualifiedDeviceRef,
    friend: &str,
    envelope: &ramflux_protocol::agent_profile::AgentProfileEnvelope,
    content: &ramflux_protocol::message::Content,
) -> bool {
    let Ok(manifest) = account
        .client
        .cache_verified_device_manifest(&engine.config, friend, "agent-profile")
        .await
    else {
        return false;
    };
    let mut ok = true;
    for device in &manifest.devices {
        let message =
            match build_agent_profile_direct_message(account, own_device, friend, device, envelope)
            {
                Ok(Some(message)) => message,
                Ok(None) => continue,
                Err(_) => {
                    ok = false;
                    continue;
                }
            };
        if account
            .client
            .send_generated_content_via_gateway(engine, message, content)
            .await
            .is_err()
        {
            ok = false;
        }
    }
    ok
}

fn build_agent_profile_direct_message(
    account: &LocalBusAccountState,
    own_device: &ramflux_crypto::RootQualifiedDeviceRef,
    friend: &str,
    device: &crate::prekey::SdkDeviceManifestEntry,
    envelope: &ramflux_protocol::agent_profile::AgentProfileEnvelope,
) -> Result<Option<crate::gateway::engine::GatewayDirectMessage>, SdkError> {
    let Ok(qualified) = ramflux_protocol::qualified_device_id(friend, &device.device_id) else {
        return Ok(None);
    };
    let Ok(peer_dev) = account.client.device_identity(&qualified) else {
        return Ok(None);
    };
    let Ok(conversation) = account.client.generated_direct_conversation_id(&peer_dev) else {
        return Ok(None);
    };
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
    Ok(Some(crate::gateway::engine::GatewayDirectMessage {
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
    }))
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
}
