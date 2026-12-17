// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Supervisor routing for joiner QR rendezvous (`open`, `status`, `cancel`, node adoption).
use crate::bus::{actor::ActorResponse, io::request_account_id, supervisor::Supervisor};
use crate::custody::pairing::{
    HttpRelay, bus_body,
    rendezvous::{cancel_join_qr, open_join_qr, peek_delivered_profile, status_join_qr},
};
use crate::{LocalBusFrame, SdkError};
use ramflux_protocol::custody::pairing::PairingWire;
use ramflux_protocol::custody::pairing::local_dto::{
    JoinQr, JoinQrAccept, JoinQrCancel, JoinQrStatus,
};
use std::sync::Arc;

fn wire_err(error: &ramflux_protocol::custody::pairing::WireError) -> SdkError {
    match error {
        ramflux_protocol::custody::pairing::WireError::Field(name) => SdkError::PairingField(name),
        _ => SdkError::PairingCode("InvalidInput"),
    }
}

pub(in crate::bus) fn merge_adopted_slot_node(
    nodes: &mut crate::node::NodeStore,
    mut profile: crate::node::NodeProfile,
) -> Result<bool, SdkError> {
    let node_id = profile.node_id.clone();
    let mut changed = false;
    profile.enabled = true;
    profile.safety_warnings.remove("tofu_unverified");
    let (insert_profile, remove_shipped) = if let Some(existing) = nodes.profiles.get(&node_id) {
        let key_matches = existing.node_public_key == profile.node_public_key;
        let rotated =
            !key_matches && nodes.shipped_builtin_key_matches(&node_id, &profile.node_public_key);
        if !key_matches && !rotated {
            return Err(SdkError::PairingCode("UntrustedPeer"));
        }
        if existing.builtin {
            profile.builtin = true;
            profile.pin_source = crate::node::NodePinSource::Builtin;
        } else if existing.pin_source == crate::node::NodePinSource::Operator {
            profile.pin_source = crate::node::NodePinSource::Operator;
        }
        if profile.discovery_url.is_empty() && !existing.discovery_url.is_empty() {
            existing.discovery_url.clone_into(&mut profile.discovery_url);
        }
        profile.safety_warnings.remove("key_changed");
        for warning in &existing.safety_warnings {
            if warning != "tofu_unverified" && warning != "key_changed" {
                profile.safety_warnings.insert(warning.clone());
            }
        }
        let refresh = profile.expires_at >= existing.expires_at || !existing.enabled || rotated;
        (refresh && *existing != profile, rotated)
    } else {
        (true, false)
    };
    if remove_shipped {
        nodes.shipped_builtins.remove(&node_id);
    }
    if insert_profile {
        nodes.profiles.insert(node_id.clone(), profile);
        changed = true;
    }
    if nodes.default_node_id.is_none() {
        nodes.default_node_id = Some(node_id);
        changed = true;
    }
    Ok(changed)
}

pub(in crate::bus) fn adopt_slot_node(
    supervisor: &Supervisor,
    request: &LocalBusFrame,
) -> Result<(), SdkError> {
    if request.method != "device.pair.join_qr.accept" {
        return Ok(());
    }
    let account_id = request_account_id(request)?;
    let accept: JoinQrAccept = bus_body(request.body.clone())?;
    accept.validate().map_err(|error| wire_err(&error))?;
    let profile = peek_delivered_profile(&supervisor.config.data_root, account_id, &accept)?;
    let mut nodes = supervisor.nodes.borrow_mut();
    if merge_adopted_slot_node(&mut nodes, profile)? {
        nodes.save(&supervisor.config.data_root)?;
    }
    Ok(())
}

impl Supervisor {
    pub(in crate::bus) async fn join_qr_open(
        &self,
        request: &LocalBusFrame,
    ) -> Result<ActorResponse, SdkError> {
        let account_id = request_account_id(request)?;
        crate::custody::valid_id(account_id)?;
        if self
            .accounts
            .borrow()
            .get(account_id)
            .is_some_and(crate::bus::actor::AccountActor::is_open)
            || crate::custody::account_exists(&self.config.data_root, account_id)?
            || !crate::custody::pairing::can_replace_staging_actor(
                &self.config.data_root,
                account_id,
            )
            .await
        {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        let pairing_config = self
            .config
            .pairing
            .clone()
            .filter(|config| config.enabled)
            .ok_or(SdkError::PairingCode("NotFound"))?;
        let req: JoinQr = bus_body(request.body.clone())?;
        req.validate().map_err(|error| wire_err(&error))?;
        let transport = Arc::new(HttpRelay::from_config(&pairing_config)?);
        let existing_nodes = self.nodes.borrow().clone();
        let result = open_join_qr(
            &self.config.data_root,
            account_id,
            &req,
            &pairing_config,
            &existing_nodes,
            transport,
        )
        .await?;
        Ok(super::super::supervisor::reply(serde_json::to_value(result)?))
    }

    pub(in crate::bus) async fn join_qr_status(
        &self,
        request: &LocalBusFrame,
    ) -> Result<ActorResponse, SdkError> {
        let account_id = request_account_id(request)?;
        crate::custody::valid_id(account_id)?;
        let _ = self
            .config
            .pairing
            .as_ref()
            .filter(|config| config.enabled)
            .ok_or(SdkError::PairingCode("NotFound"))?;
        let req: JoinQrStatus = bus_body(request.body.clone())?;
        req.validate().map_err(|error| wire_err(&error))?;
        let result = status_join_qr(&self.config.data_root, account_id, &req).await?;
        Ok(super::super::supervisor::reply(serde_json::to_value(result)?))
    }

    pub(in crate::bus) async fn join_qr_cancel(
        &self,
        request: &LocalBusFrame,
    ) -> Result<ActorResponse, SdkError> {
        let account_id = request_account_id(request)?;
        crate::custody::valid_id(account_id)?;
        let _ = self
            .config
            .pairing
            .as_ref()
            .filter(|config| config.enabled)
            .ok_or(SdkError::PairingCode("NotFound"))?;
        let req: JoinQrCancel = bus_body(request.body.clone())?;
        req.validate().map_err(|error| wire_err(&error))?;
        let result = cancel_join_qr(&self.config.data_root, account_id, &req).await?;
        Ok(super::super::supervisor::reply(serde_json::to_value(result)?))
    }
}

#[cfg(test)]
mod tests {
    use super::merge_adopted_slot_node;
    use crate::SdkError;
    use crate::node::{NodeGateway, NodePinSource, NodeProfile, NodeRelay, NodeStore};
    use std::collections::{BTreeMap, BTreeSet};

    fn test_profile(
        node_id: &str,
        key: &str,
        expires_at: u64,
        pin_source: NodePinSource,
    ) -> NodeProfile {
        NodeProfile {
            discovery_url: "https://node.ramflux.org:443".into(),
            node_id: node_id.into(),
            node_public_key: key.into(),
            pin_source,
            ca_cert_pem: String::new(),
            gateway: NodeGateway {
                quic_addr: "127.0.0.1:443".into(),
                tcp_addr: "127.0.0.1:443".into(),
                server_name: "ramflux-gateway".into(),
            },
            relay: NodeRelay {
                quic_addr: "127.0.0.1:17447".into(),
                server_name: "ramflux-relay".into(),
            },
            key_package_http_url: String::new(),
            signaling_turn_addr: String::new(),
            protocol_versions: vec!["1".into()],
            client_capabilities: vec!["device_pairing_v2".into()],
            discovered_at: 100,
            expires_at,
            enabled: true,
            builtin: pin_source == NodePinSource::Builtin,
            safety_warnings: BTreeSet::new(),
        }
    }

    #[test]
    fn merge_adopted_slot_node_refreshes_existing_profile_sets_default_and_preserves_pin() {
        let mut builtin_existing =
            test_profile("node.ramflux.org", "key-a", 200, NodePinSource::Builtin);
        builtin_existing.enabled = false;
        builtin_existing.safety_warnings =
            BTreeSet::from(["tofu_unverified".into(), "key_changed".into()]);
        let mut nodes = NodeStore {
            profiles: BTreeMap::from([("node.ramflux.org".into(), builtin_existing)]),
            default_node_id: None,
            ..Default::default()
        };
        let incoming = test_profile("node.ramflux.org", "key-a", 500, NodePinSource::Invitation);
        let changed = merge_adopted_slot_node(&mut nodes, incoming)
            .expect("test: matching builtin pin must merge cleanly");
        assert!(changed, "test: refreshing expired profile and setting default must report change");
        assert_eq!(
            nodes.default_node_id.as_deref(),
            Some("node.ramflux.org"),
            "test: default_node_id must be populated when previously unset"
        );
        let saved =
            nodes.profiles.get("node.ramflux.org").expect("test: profile must remain stored");
        assert_eq!(saved.expires_at, 500, "test: newer expiry must be adopted");
        assert!(saved.enabled, "test: adopted slot node must be enabled");
        assert!(saved.builtin, "test: builtin flag must be preserved");
        assert_eq!(
            saved.pin_source,
            NodePinSource::Builtin,
            "test: builtin pin source must not be downgraded to invitation"
        );
        assert!(
            saved.safety_warnings.is_empty(),
            "test: cleared tofu_unverified and key_changed warnings must not linger"
        );

        let operator_existing =
            test_profile("node.ramflux.org", "key-a", 200, NodePinSource::Operator);
        let mut operator_nodes = NodeStore {
            profiles: BTreeMap::from([("node.ramflux.org".into(), operator_existing)]),
            default_node_id: None,
            ..Default::default()
        };
        let operator_incoming =
            test_profile("node.ramflux.org", "key-a", 600, NodePinSource::Invitation);
        let operator_changed = merge_adopted_slot_node(&mut operator_nodes, operator_incoming)
            .expect("test: matching operator pin must merge cleanly");
        assert!(operator_changed, "test: operator refresh must report change");
        assert_eq!(
            operator_nodes.default_node_id.as_deref(),
            Some("node.ramflux.org"),
            "test: operator merge must set default_node_id when unset"
        );
        let operator_saved = operator_nodes
            .profiles
            .get("node.ramflux.org")
            .expect("test: operator profile must remain stored");
        assert_eq!(
            operator_saved.pin_source,
            NodePinSource::Operator,
            "test: operator pin source must be preserved"
        );
        assert!(!operator_saved.builtin, "test: operator profile must not become builtin");
    }

    #[test]
    fn merge_adopted_slot_node_rejects_mismatched_key_without_mutating_store() {
        let existing = test_profile("node.ramflux.org", "key-a", 200, NodePinSource::Builtin);
        let mut nodes = NodeStore {
            profiles: BTreeMap::from([("node.ramflux.org".into(), existing)]),
            default_node_id: None,
            ..Default::default()
        };
        let mismatched =
            test_profile("node.ramflux.org", "key-evil", 500, NodePinSource::Invitation);
        let err = merge_adopted_slot_node(&mut nodes, mismatched)
            .expect_err("test: mismatched key without builtin rotation must fail");
        assert!(
            matches!(err, SdkError::PairingCode("UntrustedPeer")),
            "test: expected UntrustedPeer error, got {err}"
        );
        let stored = nodes.profiles.get("node.ramflux.org").expect("test: existing profile kept");
        assert_eq!(stored.node_public_key, "key-a", "test: stored key must stay unchanged");
        assert_eq!(stored.expires_at, 200, "test: stored expiry must stay unchanged");
        assert!(nodes.default_node_id.is_none(), "test: default_node_id must stay None on failure");
    }
}
