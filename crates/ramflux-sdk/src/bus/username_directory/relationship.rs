// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Mirror the account's accepted peers and BLOCK-PERSIST block decisions to its home.
use super::super::super::prelude::{LocalBusAccountState, SdkError};
use ramflux_protocol::username_directory as w;

const DIRTY: &str = "relationship/dirty";
const ACK: &str = "relationship/ack";
const HOME_MIGRATION_CAPABILITY: &str = "home_migration_v1";

pub(crate) fn effective_pin(
    state: &crate::prelude::LocalBusDaemonState,
    account: &LocalBusAccountState,
) -> Result<Option<w::NativeDirectoryPin>, SdkError> {
    if let Some(pin) = state.config.username_directory.clone() {
        return Ok(Some(pin));
    }
    if let Some(pin) =
        account.client.account_db()?.load_actor_state::<w::NativeDirectoryPin>("reach/center")?
    {
        return Ok(Some(pin));
    }
    let Ok(sealing) = account.sealing_config() else {
        return Ok(None);
    };
    let Some(custody) = sealing.config().custody.as_ref() else {
        return Ok(None);
    };
    let supports_home = state
        .nodes
        .profiles
        .get(&custody.node_id)
        .is_some_and(|p| p.client_capabilities.iter().any(|c| c == HOME_MIGRATION_CAPABILITY))
        || crate::node::NodeStore::load(&state.config.data_root, &state.config.builtin_nodes)
            .ok()
            .and_then(|store| store.profiles.get(&custody.node_id).cloned())
            .is_some_and(|p| p.client_capabilities.iter().any(|c| c == HOME_MIGRATION_CAPABILITY));
    if !supports_home {
        return Ok(None);
    }
    let pin = w::NativeDirectoryPin {
        url: format!("https://{}", custody.node_id),
        id: custody.node_id.clone(),
        public_key: custody.node_public_key.clone(),
        generation: 1,
    };
    Ok(pin.validate().ok().map(|()| pin))
}

pub(crate) fn ignorable_unacknowledged_refusal(
    account: &LocalBusAccountState,
    error: &SdkError,
) -> Result<bool, SdkError> {
    let db = account.client.account_db()?;
    let has_server_state = db.load_actor_state::<u64>(ACK)?.is_some()
        || stored_revision(account)? > 0
        || crate::account_reach::sync_pending(db, &account.principal_commitment)?
        || db.actor_state_exists(&format!("reach/floor/{}", account.principal_commitment))?
        || db.actor_state_exists(&format!("reach/grants/{}", account.principal_commitment))?;
    Ok(!has_server_state
        && matches!(
            error,
            SdkError::CustodyNetwork(ramflux_protocol::custody::CustodyRefusal::Unsupported)
                | SdkError::UsernameDirectoryRefused(
                    w::DirectoryCode::DirectoryUnavailable | w::DirectoryCode::OwnershipMismatch
                )
        ))
}

pub(super) fn prepare(
    state: &crate::prelude::LocalBusDaemonState,
    id: &str,
) -> Result<Option<super::Prepared>, SdkError> {
    let account = crate::prelude::local_bus_account(state, id)?;
    let db = account.client.account_db()?;
    let Some(pin) = effective_pin(state, account)? else {
        return Ok(None);
    };
    let generation = db.load_actor_state::<u64>(DIRTY)?.unwrap_or(1);
    if db.load_actor_state::<u64>(ACK)? == Some(generation) {
        return Ok(None);
    }
    let (accepted, blocked) = projection(account)?;
    Ok(Some(super::Prepared {
        gateway: account.sealing_config()?,
        pin,
        root: account.principal_commitment.clone(),
        action: w::NativeUsernameAction::RelationshipReport {
            expected_revision: stored_revision(account)?,
            accepted,
            blocked,
            decisions: decisions(account)?,
        },
        repairs: Vec::new(),
        transport: crate::username_directory::UsernameConnection::default(),
        purpose: super::Purpose::Relationship { generation },
    }))
}

/// The relationship generation the home has not acknowledged, when a centre pin can carry it.
pub(in crate::bus) fn pending_generation(
    state: &crate::prelude::LocalBusDaemonState,
    id: &str,
) -> Result<Option<u64>, SdkError> {
    if !w::enabled() {
        return Ok(None);
    }
    let account = crate::prelude::local_bus_account(state, id)?;
    let db = account.client.account_db()?;
    let generation = db.load_actor_state::<u64>(DIRTY)?.unwrap_or(1);
    if db.load_actor_state::<u64>(ACK)? == Some(generation)
        || effective_pin(state, account)?.is_none()
    {
        return Ok(None);
    }
    Ok(Some(generation))
}

pub(super) fn apply(
    account: &LocalBusAccountState,
    result: crate::username_directory::UsernameNetworkReply,
    generation: u64,
) -> Result<crate::prelude::LocalBusDispatchResult, SdkError> {
    let w::NativeUsernameReply::Relationship { revision, conflict, decisions } = result.reply
    else {
        return Err(w::DirectoryCode::DirectoryUnavailable.into());
    };
    merge(account, &decisions)?;
    store_revision(account, revision)?;
    let db = account.client.account_db()?;
    let acknowledged = !conflict && db.load_actor_state::<u64>(DIRTY)?.unwrap_or(1) == generation;
    if acknowledged {
        db.persist_actor_state(ACK, &generation)?;
    }
    tracing::debug!(generation, revision, conflict, acknowledged, "relationship report applied");
    Ok(crate::prelude::local_bus_ok(
        serde_json::json!({"relationship_revision":revision,"conflict":conflict}),
    ))
}

fn projection(account: &LocalBusAccountState) -> Result<(Vec<String>, Vec<String>), SdkError> {
    let db = account.client.account_db()?;
    let links = db.friend_links()?;
    let decisions = db.block_decision_records()?;
    let principal = account.gateway_config.principal_id.as_str();
    let root = account.principal_commitment.as_str();
    let built = crate::relationship_projection::projection(&links, &decisions, &[principal, root])
        .map_err(|reason| SdkError::LocalBus(reason.into()))?;
    Ok((built.accepted, built.blocked))
}

fn revision_key(account: &LocalBusAccountState) -> String {
    format!("relationship/revision/{}", account.principal_commitment)
}

fn stored_revision(account: &LocalBusAccountState) -> Result<u64, SdkError> {
    Ok(account.client.account_db()?.load_actor_state(&revision_key(account))?.unwrap_or(0))
}

fn store_revision(account: &LocalBusAccountState, revision: u64) -> Result<(), SdkError> {
    account.client.account_db()?.persist_actor_state(&revision_key(account), &revision)?;
    Ok(())
}

pub(super) fn decisions(
    account: &LocalBusAccountState,
) -> Result<Vec<ramflux_protocol::account_reach::RelationshipDecision>, SdkError> {
    let db = account.client.account_db()?;
    let links = db.friend_links()?;
    let mut result = Vec::new();
    for decision in db.block_decision_records()? {
        if result.len() >= 4096 {
            return Err(w::DirectoryCode::InvalidProfile.into());
        }
        let peers = if decision.kind == ramflux_storage::KIND_CONTACT_REQUEST {
            vec![decision.root.clone()]
        } else {
            links.iter().find(|link| link.link_id == decision.root).map_or_else(Vec::new, |link| {
                [&link.requester_id, &link.target_id]
                    .into_iter()
                    .filter(|peer| {
                        peer.as_str() != account.principal_commitment
                            && peer.as_str() != account.gateway_config.principal_id
                    })
                    .cloned()
                    .collect()
            })
        };
        result.push(ramflux_protocol::account_reach::RelationshipDecision {
            kind: decision.kind,
            root: decision.root,
            peers,
            state: decision.state,
            counter: decision.counter,
            device_id: decision.device_id,
            decided_at: decision.decided_at,
        });
    }
    Ok(result)
}
fn merge(
    account: &LocalBusAccountState,
    decisions: &[ramflux_protocol::account_reach::RelationshipDecision],
) -> Result<(), SdkError> {
    if decisions.len() > 4096
        || !decisions.iter().all(ramflux_protocol::account_reach::RelationshipDecision::valid)
    {
        return Err(w::DirectoryCode::InvalidProfile.into());
    }
    let db = account.client.account_db()?;
    db.write_transaction(|| {
        for decision in decisions {
            db.apply_block_decision(&ramflux_storage::BlockDecisionRecord {
                kind: decision.kind.clone(),
                root: decision.root.clone(),
                state: decision.state.clone(),
                counter: decision.counter,
                device_id: decision.device_id.clone(),
                decided_at: decision.decided_at,
            })?;
        }
        Ok::<_, SdkError>(())
    })
}

/// Foreground restrictive decisions return only after the router has fenced admission.
/// Failed publication keeps the storage trigger's dirty generation for autonomous replay.
pub(crate) async fn report(
    account: &LocalBusAccountState,
    pin: &w::NativeDirectoryPin,
) -> Result<(), SdkError> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    for _ in 0..2 {
        let generation = account.client.account_db()?.load_actor_state::<u64>(DIRTY)?.unwrap_or(1);
        let (accepted, blocked) = projection(account)?;
        let result = crate::username_directory::exchange_username(
            account.sealing_config()?.config(),
            &account.client.username_connection,
            pin.clone(),
            w::NativeUsernameAction::RelationshipReport {
                expected_revision: stored_revision(account)?,
                accepted,
                blocked,
                decisions: decisions(account)?,
            },
            deadline,
        )
        .await?;
        let output = apply(account, result, generation)?;
        if output.response_body.get("conflict").and_then(serde_json::Value::as_bool) == Some(false)
        {
            return Ok(());
        }
    }
    Err(w::DirectoryCode::StaleEpoch.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelude::LocalBusDaemonState;

    fn sample_profile(
        node_id: &str,
        node_pk: &str,
        capabilities: Vec<String>,
    ) -> crate::NodeProfile {
        crate::NodeProfile {
            discovery_url: format!("https://{node_id}"),
            node_id: node_id.to_owned(),
            node_public_key: node_pk.to_owned(),
            pin_source: crate::NodePinSource::Operator,
            ca_cert_pem: String::new(),
            gateway: crate::NodeGateway {
                quic_addr: "127.0.0.1:443".into(),
                tcp_addr: "127.0.0.1:443".into(),
                server_name: node_id.to_owned(),
            },
            relay: crate::NodeRelay {
                quic_addr: "127.0.0.1:17447".into(),
                server_name: node_id.to_owned(),
            },
            key_package_http_url: format!("https://{node_id}"),
            signaling_turn_addr: String::new(),
            protocol_versions: Vec::new(),
            client_capabilities: capabilities,
            discovered_at: 1,
            expires_at: u64::MAX,
            enabled: true,
            builtin: false,
            safety_warnings: std::collections::BTreeSet::new(),
        }
    }

    #[test]
    fn effective_pin_and_unacknowledged_refusal_gate_enforce_positive_and_negative_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let config = crate::prelude::LocalBusConfig::new(dir.path().join("bus.sock"), dir.path());
        let mut state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::default(),
            config,
            accounts: std::collections::BTreeMap::new(),
            active_account_id: None,
            attended_accounts: std::collections::BTreeSet::new(),
            subscribers: std::collections::BTreeMap::new(),
        };
        let person = crate::client::native_test_support::people::native_person("rel-pin-a", "d1")?;
        let custody =
            person.gateway_config.custody.as_ref().ok_or("missing custody config")?.clone();
        let anchor = person.client.own_account_anchor()?;
        let acct = crate::prelude::LocalBusAccountState::disconnected(
            person.client,
            person.gateway_config,
            anchor,
        );

        // Minimal node without `home_migration_v1` (e.g. S1-S4 smoke): no synthetic pin, 0 extra challenges.
        state.nodes.profiles.insert(
            custody.node_id.clone(),
            sample_profile(&custody.node_id, &custody.node_public_key, vec!["key_package".into()]),
        );
        assert!(
            effective_pin(&state, &acct)?.is_none(),
            "minimal node without home_migration_v1 must not synthesize a directory pin"
        );

        // Node advertising `home_migration_v1` (full home node): synthesizes valid home pin without writing `reach/center`.
        state.nodes.profiles.insert(
            custody.node_id.clone(),
            sample_profile(
                &custody.node_id,
                &custody.node_public_key,
                vec![HOME_MIGRATION_CAPABILITY.into()],
            ),
        );
        let pin = effective_pin(&state, &acct)?.ok_or("expected synthesized home pin")?;
        assert_eq!(pin.id, custody.node_id);
        assert_eq!(pin.public_key, custody.node_public_key);
        assert!(
            acct.client
                .account_db()?
                .load_actor_state::<w::NativeDirectoryPin>("reach/center")?
                .is_none(),
            "synthesized home pin must never pollute persisted reach/center"
        );

        // Unacknowledged directory unavailability / ownership mismatch is ignorable on contact.remove.
        assert!(ignorable_unacknowledged_refusal(
            &acct,
            &SdkError::UsernameDirectoryRefused(w::DirectoryCode::OwnershipMismatch),
        )?);
        assert!(ignorable_unacknowledged_refusal(
            &acct,
            &SdkError::UsernameDirectoryRefused(w::DirectoryCode::DirectoryUnavailable),
        )?);
        assert!(ignorable_unacknowledged_refusal(
            &acct,
            &SdkError::CustodyNetwork(ramflux_protocol::custody::CustodyRefusal::Unsupported),
        )?);

        // Negative control 1: Equivocation / StaleEpoch are never ignored.
        assert!(!ignorable_unacknowledged_refusal(
            &acct,
            &SdkError::UsernameDirectoryRefused(w::DirectoryCode::ProfileEquivocation),
        )?);
        assert!(!ignorable_unacknowledged_refusal(
            &acct,
            &SdkError::UsernameDirectoryRefused(w::DirectoryCode::StaleEpoch),
        )?);

        // Negative control 2: Stored revision > 0 (even without ACK) fails closed.
        store_revision(&acct, 1)?;
        assert!(
            !ignorable_unacknowledged_refusal(
                &acct,
                &SdkError::UsernameDirectoryRefused(w::DirectoryCode::OwnershipMismatch),
            )?,
            "negative control: observed server relationship revision > 0 must fail closed"
        );

        // Negative control 3: Once `relationship/ack` exists, OwnershipMismatch / DirectoryUnavailable fail closed.
        store_revision(&acct, 0)?;
        acct.client.account_db()?.persist_actor_state(ACK, &1_u64)?;
        assert!(
            !ignorable_unacknowledged_refusal(
                &acct,
                &SdkError::UsernameDirectoryRefused(w::DirectoryCode::OwnershipMismatch),
            )?,
            "negative control: acknowledged server relationship must fail closed on restrictive contact removal"
        );
        Ok(())
    }
}
