// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Mirror the account's accepted peers and BLOCK-PERSIST block decisions to its home.
use super::super::super::prelude::{LocalBusAccountState, SdkError};
use ramflux_protocol::username_directory as w;

const DIRTY: &str = "relationship/dirty";
const ACK: &str = "relationship/ack";

pub(super) fn prepare(
    state: &crate::prelude::LocalBusDaemonState,
    id: &str,
) -> Result<Option<super::Prepared>, SdkError> {
    let account = crate::prelude::local_bus_account(state, id)?;
    let db = account.client.account_db()?;
    let Some(pin) = state
        .config
        .username_directory
        .clone()
        .or(db.load_actor_state::<w::NativeDirectoryPin>("reach/center")?)
    else {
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
    let db = crate::prelude::local_bus_account(state, id)?.client.account_db()?;
    let generation = db.load_actor_state::<u64>(DIRTY)?.unwrap_or(1);
    if db.load_actor_state::<u64>(ACK)? == Some(generation)
        || (state.config.username_directory.is_none()
            && db.load_actor_state::<w::NativeDirectoryPin>("reach/center")?.is_none())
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
