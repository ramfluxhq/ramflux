// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Joiner-initiated QR rendezvous coordinator, background poller, and ephemeral slot registry.
use super::coordinator::registry::{
    EventStream, ensure_event_stream, release_event_stream_if_unused,
};
use super::coordinator::verify_invitation;
use super::transport::wire;
use super::{PairingConfig, PairingTransport};
use crate::SdkError;
use crate::node::{NodePinSource, NodeProfile, NodeStore, fetch_client_record_with_ca};
use ramflux_crypto::pairing_rendezvous::RendezvousKeyPair;
use ramflux_protocol::custody::pairing::PairingWire;
use ramflux_protocol::custody::pairing::local_dto::{
    Join, JoinQr, JoinQrAccept, JoinQrCancel, JoinQrStatus, LocalResult, Outcome, RendezvousReady,
    RendezvousStatus,
};
use ramflux_protocol::custody::pairing::native::InviteToken;
use ramflux_protocol::custody::pairing::qr_rendezvous::{
    QrRendezvousPayload, normalize_https_origin,
};
use ramflux_protocol::custody::pairing::relay::{
    RendezvousClose, RendezvousOpen, RendezvousOpened, RendezvousPoll, RendezvousPolled,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_PROCESS_SLOTS: usize = 32;
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

type SlotKey = (PathBuf, String);

enum SlotPhase {
    Waiting { keypair: RendezvousKeyPair, poll_token: Zeroizing<String> },
    Delivered { token: Box<InviteToken>, accept_expires_at: u64 },
    Expired,
    Cancelled,
}

struct SlotInner {
    rendezvous_id: String,
    node_origin: String,
    node_key: String,
    profile: NodeProfile,
    slot_expires_at: u64,
    phase: SlotPhase,
    transport: Arc<dyn PairingTransport>,
    event_stream: Arc<EventStream>,
    poller: Option<tokio::task::JoinHandle<()>>,
    last_polled_at: Option<Instant>,
}

struct SlotEntry {
    inner: Mutex<SlotInner>,
    poll_gate: tokio::sync::Mutex<()>,
}

fn slots() -> &'static Mutex<HashMap<SlotKey, Arc<SlotEntry>>> {
    static SLOTS: OnceLock<Mutex<HashMap<SlotKey, Arc<SlotEntry>>>> = OnceLock::new();
    SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn canonical_key(root: &Path, account_id: &str) -> Result<SlotKey, SdkError> {
    Ok((std::fs::canonicalize(root)?, account_id.to_owned()))
}

fn now_u64() -> u64 {
    u64::try_from(crate::time::now_unix_timestamp().max(0)).unwrap_or(0)
}

pub(crate) fn has_active_slot_canonical(canonical_root: &Path, account_id: &str) -> bool {
    let key = (canonical_root.to_path_buf(), account_id.to_owned());
    let map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(entry) = map.get(&key) else { return false };
    let inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    !matches!(inner.phase, SlotPhase::Cancelled)
}

pub(crate) fn active_event_stream(
    root: &Path,
    account_id: &str,
) -> Result<Option<Arc<EventStream>>, SdkError> {
    let key = canonical_key(root, account_id)?;
    let map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(entry) = map.get(&key) else { return Ok(None) };
    let inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if matches!(inner.phase, SlotPhase::Cancelled) {
        return Ok(None);
    }
    Ok(Some(inner.event_stream.clone()))
}

fn status_result(rendezvous_id: String, state: &str, expires_at: u64) -> LocalResult {
    LocalResult {
        schema: "ramflux.pairing.LocalResult.v2".into(),
        version: 2,
        outcome: Outcome::RendezvousStatus {
            value: Box::new(RendezvousStatus {
                schema: "ramflux.pairing.RendezvousStatus.v2".into(),
                version: 2,
                rendezvous_id,
                state: state.into(),
                expires_at,
            }),
        },
    }
}

fn emit_status(stream: &EventStream, rendezvous_id: &str, state: &str, expires_at: u64) {
    let _ = stream.remember_result(status_result(rendezvous_id.to_owned(), state, expires_at));
}

async fn close_relay_best_effort(
    transport: &dyn PairingTransport,
    origin: String,
    rendezvous_id: String,
    poll_token: &str,
) {
    let req = RendezvousClose {
        schema: "ramflux.pairing.RendezvousClose.v2".into(),
        version: 2,
        rendezvous_id,
        poll_token: poll_token.to_owned(),
    };
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, transport.rendezvous_close(origin, req)).await;
}

type PriorSlotClose = (Arc<dyn PairingTransport>, String, String, Zeroizing<String>);

fn cancel_prior_slot(key: &SlotKey) -> Option<PriorSlotClose> {
    let removed = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(key)?;
    let mut inner = removed.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(handle) = inner.poller.take() {
        handle.abort();
    }
    let prior = std::mem::replace(&mut inner.phase, SlotPhase::Cancelled);
    if let SlotPhase::Waiting { poll_token, .. } = prior {
        Some((
            inner.transport.clone(),
            inner.node_origin.clone(),
            inner.rendezvous_id.clone(),
            poll_token,
        ))
    } else {
        None
    }
}

fn prune_finished_slots(now: u64) {
    let mut map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if map.len() < MAX_PROCESS_SLOTS {
        return;
    }
    map.retain(|_, entry| {
        let inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match &inner.phase {
            SlotPhase::Cancelled | SlotPhase::Expired => false,
            SlotPhase::Waiting { .. } => now < inner.slot_expires_at,
            SlotPhase::Delivered { accept_expires_at, .. } => now < *accept_expires_at,
        }
    });
}

async fn resolve_node_profile(
    origin: &str,
    opened: &RendezvousOpened,
    pairing_config: &PairingConfig,
    existing_nodes: &NodeStore,
) -> Result<NodeProfile, SdkError> {
    let now = now_u64();
    let matched = existing_nodes.profiles.values().find(|p| {
        p.discovery_origin().ok().as_deref() == Some(origin)
            || normalize_https_origin(&p.discovery_url).ok().as_deref() == Some(origin)
    });
    if let Some(existing) = matched {
        if existing.node_public_key != opened.node_key
            && !existing_nodes.shipped_builtin_key_matches(&existing.node_id, &opened.node_key)
        {
            return Err(SdkError::PairingCode("UntrustedPeer"));
        }
        if existing.enabled
            && now < existing.expires_at
            && existing.node_public_key == opened.node_key
        {
            crate::bus::pairing::capability::require_device_pairing(existing)?;
            return Ok(existing.clone());
        }
    }
    let record =
        fetch_client_record_with_ca(origin, pairing_config.extra_root_ca_pem.as_deref()).await?;
    if record.node_public_key != opened.node_key {
        return Err(SdkError::PairingCode("UntrustedPeer"));
    }
    let existing = existing_nodes.profiles.get(&record.node_id);
    if let Some(existing) = existing
        && existing.node_public_key != record.node_public_key
        && !existing_nodes.shipped_builtin_key_matches(&record.node_id, &record.node_public_key)
    {
        return Err(SdkError::PairingCode("UntrustedPeer"));
    }
    let mut profile = NodeProfile::from_record(record, now);
    origin.clone_into(&mut profile.discovery_url);
    profile.enabled = true;
    profile.safety_warnings.clear();
    profile.pin_source = match existing {
        Some(existing) if existing.builtin => {
            profile.builtin = true;
            NodePinSource::Builtin
        }
        Some(existing) if existing.pin_source == NodePinSource::Operator => NodePinSource::Operator,
        _ => NodePinSource::Invitation,
    };
    crate::bus::pairing::capability::require_device_pairing(&profile)?;
    Ok(profile)
}

struct VerifiedOpenedSlot {
    keypair: RendezvousKeyPair,
    opened: RendezvousOpened,
    profile: NodeProfile,
    qr_payload: String,
}

async fn verify_opened_slot(
    origin: &str,
    opened: &RendezvousOpened,
    keypair: &RendezvousKeyPair,
    pairing_config: &PairingConfig,
    existing_nodes: &NodeStore,
) -> Result<(NodeProfile, String), SdkError> {
    opened.validate().map_err(|e| wire(&e))?;
    let profile = resolve_node_profile(origin, opened, pairing_config, existing_nodes).await?;
    let qr_payload = (QrRendezvousPayload {
        v: 2,
        o: origin.to_owned(),
        nk: opened.node_key.clone(),
        rid: opened.rendezvous_id.clone(),
        jpk: keypair.public_key_base64url().to_owned(),
        exp: opened.expires_at,
    })
    .encode_qr()
    .map_err(|e| wire(&e))?;
    Ok((profile, qr_payload))
}

async fn open_verified_slot(
    origin: &str,
    pairing_config: &PairingConfig,
    existing_nodes: &NodeStore,
    transport: &dyn PairingTransport,
) -> Result<VerifiedOpenedSlot, SdkError> {
    let keypair = RendezvousKeyPair::generate()?;
    let opened = transport
        .rendezvous_open(
            origin.to_owned(),
            RendezvousOpen {
                schema: "ramflux.pairing.RendezvousOpen.v2".into(),
                version: 2,
                joiner_ephemeral_pk: keypair.public_key_base64url().to_owned(),
            },
        )
        .await?;
    match verify_opened_slot(origin, &opened, &keypair, pairing_config, existing_nodes).await {
        Ok((profile, qr_payload)) => {
            Ok(VerifiedOpenedSlot { keypair, opened, profile, qr_payload })
        }
        Err(err) => {
            close_relay_best_effort(
                transport,
                origin.to_owned(),
                opened.rendezvous_id,
                &opened.poll_token,
            )
            .await;
            Err(err)
        }
    }
}

fn spawn_slot_poller(slot_entry: &Arc<SlotEntry>) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        let weak = Arc::downgrade(slot_entry);
        let handle = runtime.spawn(async move {
            loop {
                tokio::time::sleep(POLL_INTERVAL).await;
                let Some(entry) = weak.upgrade() else { break };
                if !poll_slot_once(&entry).await {
                    break;
                }
            }
        });
        slot_entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).poller =
            Some(handle);
    }
}

/// Open a new joiner QR rendezvous slot on `request.node_origin` and start background polling.
/// # Errors
/// Refuses disabled pairing, invalid origin, untrusted node key, capability mismatch, or slot cap.
pub(crate) async fn open_join_qr(
    root: &Path,
    account_id: &str,
    request: &JoinQr,
    pairing_config: &PairingConfig,
    existing_nodes: &NodeStore,
    transport: Arc<dyn PairingTransport>,
) -> Result<LocalResult, SdkError> {
    if !pairing_config.enabled {
        return Err(SdkError::PairingCode("NotFound"));
    }
    request.validate().map_err(|e| wire(&e))?;
    let origin = normalize_https_origin(&request.node_origin).map_err(|e| wire(&e))?;
    let key = canonical_key(root, account_id)?;
    if let Some((prior_tx, prior_origin, prior_rid, prior_token)) = cancel_prior_slot(&key) {
        close_relay_best_effort(prior_tx.as_ref(), prior_origin, prior_rid, &prior_token).await;
    }
    prune_finished_slots(now_u64());
    {
        let map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(&key) && map.len() >= MAX_PROCESS_SLOTS {
            return Err(SdkError::PairingCode("Busy"));
        }
    }
    let verified =
        open_verified_slot(&origin, pairing_config, existing_nodes, transport.as_ref()).await?;
    let event_stream = ensure_event_stream(root, account_id)?;
    let rid = verified.opened.rendezvous_id.clone();
    let expires_at = verified.opened.expires_at;
    let slot_entry = Arc::new(SlotEntry {
        inner: Mutex::new(SlotInner {
            rendezvous_id: rid.clone(),
            node_origin: origin.clone(),
            node_key: verified.opened.node_key,
            profile: verified.profile,
            slot_expires_at: expires_at,
            phase: SlotPhase::Waiting {
                keypair: verified.keypair,
                poll_token: Zeroizing::new(verified.opened.poll_token),
            },
            transport,
            event_stream: event_stream.clone(),
            poller: None,
            last_polled_at: None,
        }),
        poll_gate: tokio::sync::Mutex::new(()),
    });
    spawn_slot_poller(&slot_entry);
    slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key, slot_entry);
    emit_status(&event_stream, &rid, "waiting", expires_at);
    Ok(LocalResult {
        schema: "ramflux.pairing.LocalResult.v2".into(),
        version: 2,
        outcome: Outcome::Rendezvous {
            value: Box::new(RendezvousReady {
                schema: "ramflux.pairing.RendezvousReady.v2".into(),
                version: 2,
                rendezvous_id: rid,
                qr_payload: verified.qr_payload,
                node_origin: origin,
                expires_at,
            }),
        },
    })
}

fn apply_polled_delivery(slot: &SlotEntry, rid: &str, polled: &RendezvousPolled) -> bool {
    if polled.validate().is_err() || polled.rendezvous_id != rid {
        return true;
    }
    if polled.state != "delivered" {
        return true;
    }
    let mut inner = slot.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.rendezvous_id != rid {
        return false;
    }
    let origin = inner.node_origin.clone();
    let node_key = inner.node_key.clone();
    let slot_expires_at = inner.slot_expires_at;
    let stream = inner.event_stream.clone();
    let opened_token = match &inner.phase {
        SlotPhase::Waiting { keypair, .. } => {
            let origin_ok = polled.node_origin.as_deref() == Some(origin.as_str());
            if origin_ok && let Some(sealed_invite) = polled.sealed_invite.as_deref() {
                keypair
                    .open_invite_token(sealed_invite, rid, &node_key, &origin, slot_expires_at)
                    .ok()
                    .filter(|tok| {
                        verify_invitation(&tok.invitation).is_ok()
                            && tok.invitation.body.node_key == node_key
                            && tok.invitation.body.recipient_mode == "new"
                    })
            } else {
                None
            }
        }
        _ => return false,
    };
    if let Some(token) = opened_token {
        let accept_expires_at = slot_expires_at.max(token.invitation.body.expires_at);
        inner.phase = SlotPhase::Delivered { token: Box::new(token), accept_expires_at };
        drop(inner);
        emit_status(&stream, rid, "delivered", accept_expires_at);
    } else {
        inner.phase = SlotPhase::Expired;
        drop(inner);
        emit_status(&stream, rid, "expired", slot_expires_at);
    }
    false
}

/// Perform at most one serialized poll on a `Waiting` slot. Returns `true` if still `Waiting`.
async fn poll_slot_once(slot: &SlotEntry) -> bool {
    let _gate = slot.poll_gate.lock().await;
    let (rid, poll_token, origin, slot_expires_at, transport, stream) = {
        let mut inner = slot.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let SlotPhase::Waiting { poll_token, .. } = &inner.phase else {
            return false;
        };
        if now_u64() >= inner.slot_expires_at {
            let rid = inner.rendezvous_id.clone();
            let exp = inner.slot_expires_at;
            let stream = inner.event_stream.clone();
            inner.phase = SlotPhase::Expired;
            drop(inner);
            emit_status(&stream, &rid, "expired", exp);
            return false;
        }
        let snapshot = (
            inner.rendezvous_id.clone(),
            poll_token.clone(),
            inner.node_origin.clone(),
            inner.slot_expires_at,
            inner.transport.clone(),
            inner.event_stream.clone(),
        );
        inner.last_polled_at = Some(Instant::now());
        snapshot
    };
    let poll_req = RendezvousPoll {
        schema: "ramflux.pairing.RendezvousPoll.v2".into(),
        version: 2,
        rendezvous_id: rid.clone(),
        poll_token: (*poll_token).clone(),
    };
    match transport.rendezvous_poll(origin, poll_req).await {
        Ok(polled) => apply_polled_delivery(slot, &rid, &polled),
        Err(SdkError::PairingCode("Expired" | "NotFound")) => {
            let mut inner = slot.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.rendezvous_id == rid && matches!(inner.phase, SlotPhase::Waiting { .. }) {
                inner.phase = SlotPhase::Expired;
                drop(inner);
                emit_status(&stream, &rid, "expired", slot_expires_at);
            }
            false
        }
        Err(_) => true,
    }
}

/// Query status of an active joiner QR rendezvous slot (polling on-demand if `Waiting`).
/// # Errors
/// Refuses missing or mismatched slots (`NotFound`).
pub(crate) async fn status_join_qr(
    root: &Path,
    account_id: &str,
    request: &JoinQrStatus,
) -> Result<LocalResult, SdkError> {
    request.validate().map_err(|e| wire(&e))?;
    let key = canonical_key(root, account_id)?;
    let entry = {
        let map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&key).cloned().ok_or(SdkError::PairingCode("NotFound"))?
    };
    let should_poll = {
        let inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.rendezvous_id != request.rendezvous_id {
            return Err(SdkError::PairingCode("NotFound"));
        }
        matches!(inner.phase, SlotPhase::Waiting { .. })
            && (inner.poller.is_none()
                || inner.last_polled_at.is_none_or(|t| t.elapsed() >= Duration::from_millis(350)))
    };
    if should_poll {
        let _ = poll_slot_once(&entry).await;
    }
    let now = now_u64();
    let mut inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.rendezvous_id != request.rendezvous_id {
        return Err(SdkError::PairingCode("NotFound"));
    }
    let rid = inner.rendezvous_id.clone();
    let slot_exp = inner.slot_expires_at;
    let stream = inner.event_stream.clone();
    let (state, expires_at, expired_now) = match &inner.phase {
        SlotPhase::Waiting { .. } => {
            if now >= slot_exp {
                ("expired", slot_exp, true)
            } else {
                ("waiting", slot_exp, false)
            }
        }
        SlotPhase::Delivered { accept_expires_at, .. } => {
            if now >= *accept_expires_at {
                ("expired", *accept_expires_at, true)
            } else {
                ("delivered", *accept_expires_at, false)
            }
        }
        SlotPhase::Expired => ("expired", slot_exp, false),
        SlotPhase::Cancelled => ("cancelled", slot_exp, false),
    };
    if expired_now {
        inner.phase = SlotPhase::Expired;
        drop(inner);
        emit_status(&stream, &rid, "expired", expires_at);
    }
    Ok(status_result(rid, state, expires_at))
}

/// Cancel an active joiner QR rendezvous slot, abort polling, wipe secrets, and close relay slot.
/// # Errors
/// Refuses missing (`NotFound`) or mismatched `rendezvous_id` (`WrongContext`).
pub(crate) async fn cancel_join_qr(
    root: &Path,
    account_id: &str,
    request: &JoinQrCancel,
) -> Result<LocalResult, SdkError> {
    request.validate().map_err(|e| wire(&e))?;
    let key = canonical_key(root, account_id)?;
    let entry = {
        let mut map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let existing = map.get(&key).ok_or(SdkError::PairingCode("NotFound"))?;
        {
            let inner = existing.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.rendezvous_id != request.rendezvous_id {
                return Err(SdkError::PairingCode("WrongContext"));
            }
        }
        map.remove(&key).ok_or(SdkError::PairingCode("NotFound"))?
    };
    let (rid, exp, stream, close_target) = {
        let mut inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(handle) = inner.poller.take() {
            handle.abort();
        }
        let prior = std::mem::replace(&mut inner.phase, SlotPhase::Cancelled);
        let close_target = if let SlotPhase::Waiting { poll_token, .. } = prior {
            Some((
                inner.transport.clone(),
                inner.node_origin.clone(),
                inner.rendezvous_id.clone(),
                poll_token,
            ))
        } else {
            None
        };
        (
            inner.rendezvous_id.clone(),
            inner.slot_expires_at,
            inner.event_stream.clone(),
            close_target,
        )
    };
    if let Some((transport, origin, rid_close, poll_token)) = close_target {
        close_relay_best_effort(transport.as_ref(), origin, rid_close, &poll_token).await;
    }
    emit_status(&stream, &rid, "cancelled", exp);
    release_event_stream_if_unused(root, account_id);
    Ok(status_result(rid, "cancelled", exp))
}

fn check_delivered_inner(inner: &mut SlotInner, accept: &JoinQrAccept) -> Result<u64, SdkError> {
    if inner.rendezvous_id != accept.rendezvous_id {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    let now = now_u64();
    match &inner.phase {
        SlotPhase::Waiting { .. } => {
            if now >= inner.slot_expires_at {
                inner.phase = SlotPhase::Expired;
                Err(SdkError::PairingCode("Expired"))
            } else {
                Err(SdkError::PairingCode("NotFound"))
            }
        }
        SlotPhase::Delivered { accept_expires_at, .. } => {
            if now >= *accept_expires_at {
                inner.phase = SlotPhase::Expired;
                Err(SdkError::PairingCode("Expired"))
            } else {
                Ok(*accept_expires_at)
            }
        }
        SlotPhase::Expired => Err(SdkError::PairingCode("Expired")),
        SlotPhase::Cancelled => Err(SdkError::PairingCode("NotFound")),
    }
}

/// Peek that `(root, account_id)` has a non-expired `Delivered` slot for `accept.rendezvous_id`.
/// # Errors
/// Refuses missing/waiting/cancelled (`NotFound`), mismatched (`WrongContext`), or `Expired` slots.
pub(crate) fn peek_delivered_for_accept(
    root: &Path,
    account_id: &str,
    accept: &JoinQrAccept,
) -> Result<(), SdkError> {
    accept.validate().map_err(|e| wire(&e))?;
    let key = canonical_key(root, account_id)?;
    let entry = {
        let map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&key).cloned().ok_or(SdkError::PairingCode("NotFound"))?
    };
    let mut inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = check_delivered_inner(&mut inner, accept)?;
    Ok(())
}

/// Peek the verified `NodeProfile` of a non-expired `Delivered` slot matching `accept`.
/// # Errors
/// Refuses missing/waiting/cancelled (`NotFound`), mismatched (`WrongContext`), or `Expired` slots.
pub(crate) fn peek_delivered_profile(
    root: &Path,
    account_id: &str,
    accept: &JoinQrAccept,
) -> Result<NodeProfile, SdkError> {
    accept.validate().map_err(|e| wire(&e))?;
    let key = canonical_key(root, account_id)?;
    let entry = {
        let map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&key).cloned().ok_or(SdkError::PairingCode("NotFound"))?
    };
    let mut inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = check_delivered_inner(&mut inner, accept)?;
    Ok(inner.profile.clone())
}

/// Consume a non-expired `Delivered` slot once and synthesize a `Join` request.
/// # Errors
/// Refuses missing/waiting/cancelled (`NotFound`), mismatched (`WrongContext`), or `Expired` slots.
pub(crate) fn take_delivered_for_accept(
    root: &Path,
    account_id: &str,
    accept: &JoinQrAccept,
) -> Result<(Join, NodeProfile), SdkError> {
    accept.validate().map_err(|e| wire(&e))?;
    let key = canonical_key(root, account_id)?;
    let entry = {
        let mut map = slots().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let existing = map.get(&key).cloned().ok_or(SdkError::PairingCode("NotFound"))?;
        {
            let mut inner =
                existing.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = check_delivered_inner(&mut inner, accept)?;
        }
        map.remove(&key).ok_or(SdkError::PairingCode("NotFound"))?
    };
    let mut inner = entry.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(handle) = inner.poller.take() {
        handle.abort();
    }
    let prior = std::mem::replace(&mut inner.phase, SlotPhase::Cancelled);
    let SlotPhase::Delivered { token, .. } = prior else {
        return Err(SdkError::PairingCode("NotFound"));
    };
    let join = Join {
        schema: "ramflux.pairing.Join.v2".into(),
        version: 2,
        token: *token,
        display_name: accept.display_name.clone(),
        device_label: accept.device_label.clone(),
        platform: accept.platform.clone(),
    };
    join.validate().map_err(|e| wire(&e))?;
    Ok((join, inner.profile.clone()))
}
