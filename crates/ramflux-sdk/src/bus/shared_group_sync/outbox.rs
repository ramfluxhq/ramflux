// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Coalesced group-state delivery with bounded retries and idempotent state application.
use crate::prelude::*;
use ramflux_crypto::VerifiedGroupState;
use ramflux_protocol::group_state::GroupStateSnapshot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub(super) mod background;
#[cfg(test)]
mod delivery;
mod recipients;

const PREFIX: &str = "group-state/send/";
const MAX_GROUPS: usize = 32;
const MAX_DEVICES: usize = 1024;
const ROOTS_PER_DRAIN: usize = 4;
const DEVICES_PER_DRAIN: usize = 4;
const DRIVER_PROGRESS: &str = "group-state/driver-progress";
const BOUNDARY_SECONDS: i64 = 7 * 86400;
#[derive(Clone, Deserialize, Serialize)]
struct StatePointer {
    group_id: String,
    epoch: u64,
    state_hash: String,
}
impl StatePointer {
    fn from_state(state: &VerifiedGroupState) -> Self {
        Self {
            group_id: state.view().group_id.clone(),
            epoch: state.view().epoch,
            state_hash: state.snapshot().state_hash.clone(),
        }
    }
}
#[derive(Deserialize, Serialize)]
struct Delivered {
    state_hash: String,
    devices: BTreeSet<(String, String)>,
}
fn delivered_key(group: &str) -> String {
    format!("group-state/delivered/{}", ramflux_protocol::encode_base64url(group))
}
fn boundary_key(group: &str) -> String {
    format!("group-state/boundaries/{}", ramflux_protocol::encode_base64url(group))
}
fn proof_key(hash: &str) -> String {
    format!("group-state/boundary-proof/{hash}")
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum DeliveryOrigin {
    #[default]
    Local,
    Recovery,
}
#[derive(Clone, Deserialize, Serialize)]
struct Intent {
    snapshot: StatePointer,
    eligible: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    origin: DeliveryOrigin,
    #[serde(default)]
    priority: bool,
    #[serde(default)]
    terminal: Vec<TerminalSnapshot>,
    created_at: i64,
    active: Option<StagedEnvelope>,
    delivered: BTreeSet<(String, String)>,
    attempt: u8,
    next_at: i64,
    expires_at: i64,
    #[serde(default)]
    round_active: bool,
    #[serde(default)]
    round_failed: bool,
    #[serde(default)]
    round_devices: usize,
    /// A gateway `capacity_retry_after` floor, in seconds, for the next deferral.
    #[serde(default)]
    min_defer_secs: i64,
    #[serde(default)]
    cursor: Option<RecipientCursor>,
}
#[derive(Clone, Deserialize, Serialize)]
struct RecipientCursor {
    root: String,
    after_device: Option<String>,
    complete: bool,
}
// A removed recipient receives its removal boundary, never subsequent roster or name changes.
#[derive(Clone, Deserialize, Serialize)]
struct TerminalSnapshot {
    root: String,
    device: Option<String>,
    devices: BTreeSet<String>,
    snapshot: StatePointer,
    expires_at: i64,
}
#[derive(Clone, Deserialize, Serialize)]
struct StagedEnvelope {
    #[serde(default)]
    federation: Option<LocalBusFederationRoute>,
    root: String,
    device: String,
    envelope: ramflux_protocol::Envelope,
}
fn merge_eligible(
    into: &mut BTreeMap<String, BTreeSet<String>>,
    incoming: BTreeMap<String, BTreeSet<String>>,
) {
    for (root, excluded) in incoming {
        into.entry(root)
            .and_modify(|old| old.retain(|device| excluded.contains(device)))
            .or_insert(excluded);
    }
}
fn eligibility(state: &VerifiedGroupState) -> BTreeMap<String, BTreeSet<String>> {
    state
        .view()
        .members
        .iter()
        .map(|member| {
            let root = member.identity.root_commitment.clone();
            let excluded = state
                .view()
                .excluded
                .iter()
                .filter(|e| e.root_commitment == root)
                .map(|e| e.device_id.clone())
                .collect();
            (root, excluded)
        })
        .collect()
}

fn freeze_removals(
    client: &RamfluxClient,
    intent: &mut Intent,
    previous: &VerifiedGroupState,
    state: &VerifiedGroupState,
) -> Result<(), SdkError> {
    let previous_devices = client.shared_group_selected_devices(previous)?;
    for root in eligibility(previous).keys() {
        if !eligibility(state).contains_key(root) {
            intent.terminal.retain(|entry| entry.root != *root || entry.device.is_some());
            intent.terminal.push(TerminalSnapshot {
                root: root.clone(),
                device: None,
                devices: previous_devices.get(root).cloned().unwrap_or_default(),
                snapshot: StatePointer::from_state(state),
                expires_at: now_unix_timestamp().saturating_add(BOUNDARY_SECONDS),
            });
        }
    }
    for excluded in &state.view().excluded {
        if previous.view().effective_role(&excluded.root_commitment, &excluded.device_id).is_some()
            && eligibility(state).contains_key(&excluded.root_commitment)
        {
            intent.terminal.retain(|entry| {
                entry.root != excluded.root_commitment
                    || entry.device.as_deref() != Some(&excluded.device_id)
            });
            intent.terminal.push(TerminalSnapshot {
                root: excluded.root_commitment.clone(),
                device: Some(excluded.device_id.clone()),
                devices: BTreeSet::from([excluded.device_id.clone()]),
                snapshot: StatePointer::from_state(state),
                expires_at: now_unix_timestamp().saturating_add(BOUNDARY_SECONDS),
            });
        }
    }
    if !intent.terminal.is_empty() {
        // Store each immutable proof once, regardless of removed recipient count.
        if intent
            .terminal
            .iter()
            .any(|entry| entry.snapshot.state_hash == state.snapshot().state_hash)
        {
            client
                .account_db()?
                .persist_actor_state(&proof_key(&state.snapshot().state_hash), state.snapshot())?;
        }
        client
            .account_db()?
            .persist_actor_state(&boundary_key(&state.view().group_id), &intent.terminal)?;
    }
    Ok(())
}
fn recipient_snapshot(
    client: &RamfluxClient,
    intent: &Intent,
    state: &VerifiedGroupState,
    root: &str,
    device: &str,
) -> Result<Option<GroupStateSnapshot>, SdkError> {
    if state.view().effective_role(root, device).is_some() {
        return Ok(Some(state.snapshot().clone()));
    }
    let boundary = intent
        .terminal
        .iter()
        .filter(|entry| entry.expires_at > now_unix_timestamp())
        .find(|entry| entry.root == root && entry.device.as_deref() == Some(device))
        .or_else(|| {
            intent.terminal.iter().find(|entry| {
                entry.root == root
                    && entry.device.is_none()
                    && entry.expires_at > now_unix_timestamp()
            })
        });
    boundary
        .map(|entry| {
            client
                .account_db()?
                .load_actor_state(&proof_key(&entry.snapshot.state_hash))?
                .ok_or_else(|| {
                    SdkError::InboundPending("removal boundary proof unavailable".into())
                })
        })
        .transpose()
}

fn key(group: &str) -> String {
    format!("{PREFIX}{}", ramflux_protocol::encode_base64url(group))
}
pub(crate) fn enqueue(
    client: &RamfluxClient,
    state: &VerifiedGroupState,
    previous: Option<&VerifiedGroupState>,
) -> Result<(), SdkError> {
    enqueue_kind(client, state, previous, false)
}
/// Re-send an unconfirmed grant without adding duplicate signed membership or a new carrier.
pub(super) fn reinvite(
    client: &RamfluxClient,
    state: &VerifiedGroupState,
    member: &ramflux_protocol::group_state::GroupMemberIdentity,
) -> Result<(), SdkError> {
    enqueue(client, state, None)?;
    let db = client.account_db()?;
    let id = key(&state.view().group_id);
    let mut intent: Intent =
        db.load_actor_state(&id)?.ok_or(StorageError::GroupPermissionDenied)?;
    let recipient = (member.root_commitment.clone(), member.device_id.clone());
    intent.delivered.remove(&recipient);
    intent.active = None;
    intent.cursor = None;
    intent.round_active = false;
    intent.attempt = 0;
    intent.next_at = now_unix_timestamp();
    intent.expires_at = intent.next_at.saturating_add(3600);
    db.persist_actor_state(
        &delivered_key(&state.view().group_id),
        &Delivered {
            state_hash: state.snapshot().state_hash.clone(),
            devices: intent.delivered.clone(),
        },
    )?;
    persist_intent(client, &intent)
}

/// Gateway acceptance does not settle a membership grant. Keep its existing bounded retry
/// owner alive so a pair repaired after submission can still receive the same signed grant.
fn defer_unconfirmed(
    client: &RamfluxClient,
    state: &VerifiedGroupState,
    intent: &mut Intent,
) -> Result<bool, SdkError> {
    let pending = client
        .group_member_delivery_outcomes(state)?
        .into_iter()
        .filter(|row| row["state"] == "pending")
        .filter_map(|row| {
            Some((
                row["root_commitment"].as_str()?.to_owned(),
                row["device_id"].as_str()?.to_owned(),
            ))
        })
        .collect::<BTreeSet<_>>();
    if pending.is_empty() {
        return Ok(false);
    }
    if intent.attempt >= 8 || now_unix_timestamp() >= intent.expires_at {
        // Budget exhaustion is still unconfirmed delivery, never evidence of peer refusal.
        client.account_db()?.remove_actor_state(&key(&state.view().group_id))?;
        return Ok(true);
    }
    intent.delivered.retain(|recipient| !pending.contains(recipient));
    client.account_db()?.persist_actor_state(
        &delivered_key(&state.view().group_id),
        &Delivered {
            state_hash: state.snapshot().state_hash.clone(),
            devices: intent.delivered.clone(),
        },
    )?;
    defer_round(client, intent)?;
    Ok(true)
}
pub(super) fn enqueue_recovery(
    client: &RamfluxClient,
    state: &VerifiedGroupState,
) -> Result<bool, SdkError> {
    if client.account_db()?.shared_group_recovery_count()? >= MAX_GROUPS as u64
        && !client.account_db()?.actor_state_exists(&key(&state.view().group_id))?
    {
        return Ok(false);
    }
    enqueue_kind(client, state, None, true)?;
    Ok(true)
}
fn enqueue_kind(
    client: &RamfluxClient,
    state: &VerifiedGroupState,
    previous: Option<&VerifiedGroupState>,
    recovery: bool,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let id = key(&state.view().group_id);
    let pending = db.load_actor_state::<Intent>(&id)?;
    let mut eligible = eligibility(state);
    if let Some(old) = previous {
        merge_eligible(&mut eligible, eligibility(old));
    }
    let now = now_unix_timestamp();
    let mut intent = if let Some(mut old) = pending.filter(|old| old.expires_at > now) {
        merge_eligible(&mut eligible, old.eligible);
        let changed = old.snapshot.state_hash != state.snapshot().state_hash;
        old.snapshot = StatePointer::from_state(state);
        old.eligible = eligible;
        if changed {
            old.delivered.clear();
        }
        // Restart recipient discovery for new devices while preserving same-head acknowledgements.
        old.cursor = None;
        old.round_devices = 0;
        old
    } else {
        Intent {
            snapshot: StatePointer::from_state(state),
            eligible,
            origin: if recovery { DeliveryOrigin::Recovery } else { DeliveryOrigin::Local },
            priority: false,
            terminal: db
                .load_actor_state::<Vec<TerminalSnapshot>>(&boundary_key(&state.view().group_id))?
                .unwrap_or_default(),
            created_at: now,
            active: None,
            delivered: db
                .load_actor_state::<Delivered>(&delivered_key(&state.view().group_id))?
                .filter(|receipt| receipt.state_hash == state.snapshot().state_hash)
                .map_or_else(BTreeSet::new, |receipt| receipt.devices),
            attempt: 0,
            next_at: now,
            expires_at: now.saturating_add(3600),
            round_active: false,
            round_failed: false,
            round_devices: 0,
            min_defer_secs: 0,
            cursor: None,
        }
    };
    intent.terminal.retain(|boundary| boundary.expires_at > now);
    if let Some(previous) = previous {
        freeze_removals(client, &mut intent, previous, state)?;
        intent.priority |= previous.view().members.len() > state.view().members.len()
            || previous.view().excluded != state.view().excluded;
    }
    if !recovery {
        intent.origin = DeliveryOrigin::Local;
    }
    intent.terminal.retain(|boundary| boundary.expires_at > now);
    for boundary in &intent.terminal {
        let excluded = intent.eligible.entry(boundary.root.clone()).or_default();
        if let Some(device) = &boundary.device {
            excluded.remove(device);
        }
    }
    intent.snapshot = StatePointer::from_state(state);
    db.persist_actor_state(&id, &intent)?;
    Ok(())
}
#[cfg(test)]
pub(in crate::bus) async fn flush(account: &mut LocalBusAccountState) -> Result<usize, SdkError> {
    let db = account.client.account_db()?;
    let after = db.load_actor_state::<String>(DRIVER_PROGRESS)?.unwrap_or_default();
    let selected = db.next_shared_group_intent::<Intent>(&after, now_unix_timestamp())?;
    let Some(intent) = selected else {
        return Ok(0);
    };
    drive_one(account, intent).await
}
#[cfg(test)]
async fn drive_one(
    account: &mut LocalBusAccountState,
    mut intent: Intent,
) -> Result<usize, SdkError> {
    let mut delivered = 0;
    let now = now_unix_timestamp();
    let id = key(&intent.snapshot.group_id);
    account.client.account_db()?.persist_actor_state(DRIVER_PROGRESS, &id)?;
    if now < intent.next_at {
        return Ok(0);
    }
    if now >= intent.expires_at || (!intent.round_active && intent.attempt >= 8) {
        account.client.account_db()?.append_group_journal(&format!("{id}/{now}"),"group.state.delivery_failed",
                &serde_json::json!({"group_id":intent.snapshot.group_id,"epoch":intent.snapshot.epoch,"reason":"retry_budget_exhausted"}),now,&id)?;
        if intent.terminal.iter().any(|boundary| boundary.expires_at > now) {
            intent.attempt = 0;
            intent.round_active = false;
            intent.next_at = now.saturating_add(300);
            intent.expires_at =
                intent.terminal.iter().map(|boundary| boundary.expires_at).max().unwrap_or(now);
            persist_intent(&account.client, &intent)?;
        } else {
            account.client.account_db()?.remove_actor_state(&id)?;
        }
        return Ok(0);
    }
    if !intent.round_active {
        intent.attempt += 1;
        intent.round_active = true;
        intent.round_failed = false;
        intent.round_devices = 0;
        intent.cursor = None;
    }
    account.client.account_db()?.persist_actor_state(&id, &intent)?;
    let state = match prepare_intent(&account.client, &mut intent, &account.target_delivery_id) {
        Ok(Some(state)) => state,
        Ok(None) => return Ok(0),
        Err(error) => {
            defer_round(&account.client, &mut intent)?;
            tracing::warn!(%error, group_id = %intent.snapshot.group_id,
                    "group state preparation deferred; other groups remain eligible");
            return Ok(0);
        }
    };
    let mut engine = account.session_client().await?;
    let outcome = delivery::deliver(&account.client, &mut engine, &mut intent, &state).await;
    account.apply_session_metadata(engine);
    match outcome {
        Ok((count, progress)) => {
            delivered += count;
            match progress {
                DeliveryProgress::Complete => {
                    if !defer_unconfirmed(&account.client, &state, &mut intent)? {
                        account.client.account_db()?.remove_actor_state(&id)?;
                    }
                }
                DeliveryProgress::Continue => {
                    persist_intent(&account.client, &intent)?;
                }
                DeliveryProgress::Retry => {
                    defer_round(&account.client, &mut intent)?;
                }
            }
        }
        Err(error) => {
            defer_round(&account.client, &mut intent)?;
            tracing::debug!(%error, group_id = %intent.snapshot.group_id,
                    "group state batch remains pending");
        }
    }
    Ok(delivered)
}
fn prepare_intent(
    client: &RamfluxClient,
    intent: &mut Intent,
    target: &str,
) -> Result<Option<VerifiedGroupState>, SdkError> {
    let latest = client.account_db()?.shared_group_state(&intent.snapshot.group_id)?;
    let Some(latest) = latest else {
        client.account_db()?.remove_actor_state(&key(&intent.snapshot.group_id))?;
        return Ok(None);
    };
    let state = latest;
    let own = client.owned_device_identity()?;
    let revoked = client.observed_device_set(own.root_commitment())?.is_some_and(|set| {
        !set.devices.iter().any(|device| {
            device.device_id == own.device_id()
                && device.status == ramflux_protocol::DeviceSetStatus::Active
        })
    });
    if revoked || state.view().effective_role(own.root_commitment(), own.device_id()).is_none() {
        client.account_db()?.remove_actor_state(&key(&intent.snapshot.group_id))?;
        return Ok(None);
    }
    let state = ramflux_crypto::resign_group_state_snapshot(
        client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?,
        &client.owned_group_actor(target)?,
        &state,
    )?;
    if intent.snapshot.state_hash != state.snapshot().state_hash {
        intent.delivered.clear();
        intent.cursor = None;
        intent.round_devices = 0;
    }
    intent.snapshot = StatePointer::from_state(&state);
    // A retry uses a fresh carrier ID; the state and sender-key import remain idempotent.
    intent.active = None;
    merge_eligible(&mut intent.eligible, eligibility(&state));
    persist_intent(client, intent)?;
    Ok(Some(state))
}
#[cfg(test)]
enum DeliveryProgress {
    Complete,
    Continue,
    Retry,
}
fn defer_round(client: &RamfluxClient, intent: &mut Intent) -> Result<(), SdkError> {
    intent.round_active = false;
    let backoff = (1_i64 << intent.attempt).min(60);
    intent.next_at = now_unix_timestamp().saturating_add(backoff.max(intent.min_defer_secs));
    intent.min_defer_secs = 0;
    persist_intent(client, intent)
}
fn persist_intent(client: &RamfluxClient, intent: &Intent) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.persist_actor_state(&key(&intent.snapshot.group_id), intent)?;
    Ok(())
}
#[cfg(test)]
async fn submit_staged(
    client: &RamfluxClient,
    engine: &mut impl GatewaySessionAccess,
    intent: &mut Intent,
) -> Result<(), SdkError> {
    if let Some(staged) = &intent.active {
        if let Some(federation) = &staged.federation {
            let response = RamfluxClient::forward_federated_envelope(
                engine,
                federation,
                staged.envelope.clone(),
            )
            .await?;
            if !response.accepted {
                return Err(SdkError::InboundPending(
                    "group state federation submission refused".into(),
                ));
            }
        } else {
            engine.submit_envelope(staged.envelope.clone()).await?;
        }
        intent.delivered.insert((staged.root.clone(), staged.device.clone()));
        client.account_db()?.persist_actor_state(
            &delivered_key(&intent.snapshot.group_id),
            &Delivered {
                state_hash: intent.snapshot.state_hash.clone(),
                devices: intent.delivered.clone(),
            },
        )?;
        intent.active = None;
        persist_intent(client, intent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
