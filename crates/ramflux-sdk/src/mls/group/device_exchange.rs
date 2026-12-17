// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable, account-private bootstrap of a new per-group device leaf.

mod diagnostics;
mod driver;
mod reconcile;

pub(super) use diagnostics::warn_failure;

use prost::Message as _;
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::{custody::DeviceRef, message as g};
use serde::{Deserialize, Serialize};

use super::{host, join, store::Store};
use crate::client::identity_authority::NativeOperation;
use crate::{RamfluxClient, SdkError};

const RECORDS: &str = "rf/lg/device-exchange";
const ACTIVE: &str = "rf/lg/device-exchange-active";
const MAX_ACTIVE: usize = 64;
const MAX_RECORDS: u64 = 65_536;
const TARGET_WINDOW: usize = 16;
const TTL_MS: u64 = super::join::DAY_MS;
const RETRY_MS: u64 = 10_000;
const OFFER: i32 = 1;
const PREPARED: i32 = 2;
const PROOF: i32 = 3;
const SIGNED: i32 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum TerminalState {
    Joined,
    Expired,
}

#[derive(Clone, Serialize, Deserialize)]
struct Exchange {
    packet: g::OwnGroupDeviceExchange,
    terminal: Option<TerminalState>,
    submitted: bool,
    last_sent_ms: u64,
}

fn refused(detail: &str) -> SdkError {
    host::fail("policy_rejected", detail)
}

fn authority_pending() -> SdkError {
    SdkError::InboundPending("device exchange authority unavailable".into())
}

fn endpoint(value: Option<&g::QualifiedDevice>) -> Result<&g::QualifiedDevice, SdkError> {
    value.ok_or_else(|| refused("device exchange endpoint"))
}

pub(super) fn validate(packet: &g::OwnGroupDeviceExchange) -> Result<(), SdkError> {
    let source = endpoint(packet.source.as_ref())?;
    let target = endpoint(packet.target.as_ref())?;
    for device in [source, target] {
        if device.account_anchor.is_empty()
            || device.account_anchor.len() > 256
            || device.device_id.is_empty()
            || device.device_id.len() > 256
            || device.device_epoch == 0
        {
            return Err(refused("device exchange endpoint bounds"));
        }
    }
    if source.account_anchor != target.account_anchor
        || source.device_id == target.device_id
        || packet.exchange_id.len() != 16
        || packet.group_id.len() != 32
        || packet.host_node.is_empty()
        || packet.host_node.len() > 256
        || packet.join_pk.is_empty()
        || packet.join_pk.len() > ramflux_crypto::large_group::MAX_JOIN_PK_BYTES
        || packet.expires_at_ms == 0
        || packet.key_package.len() > 64 * 1024
        || packet.roster.len() > 64 * 1024
        || packet.join_request.len() > 64 * 1024
    {
        return Err(refused("device exchange bounds"));
    }
    let valid = match packet.phase {
        OFFER => {
            packet.key_package.is_empty()
                && packet.roster.is_empty()
                && packet.join_request.is_empty()
        }
        PREPARED | PROOF => {
            !packet.key_package.is_empty()
                && !packet.roster.is_empty()
                && packet.join_request.is_empty()
        }
        SIGNED => {
            !packet.key_package.is_empty()
                && !packet.roster.is_empty()
                && !packet.join_request.is_empty()
        }
        _ => false,
    };
    if !valid {
        return Err(refused("device exchange phase fields"));
    }
    Ok(())
}

/// Exchange binding adds same-account, Group and exact-epoch checks to native Sync authority.
/// Removal can reuse this live lookup; no revocation snapshot is retained here.
fn authorize(
    client: &RamfluxClient,
    device: &g::QualifiedDevice,
) -> Result<RootQualifiedDeviceRef, SdkError> {
    if device.account_anchor != client.own_account_anchor()? {
        return Err(refused("device exchange foreign account"));
    }
    let now = crate::custody::network_now()?;
    let current = client
        .current_custody_authority(&device.account_anchor, now)?
        .ok_or_else(authority_pending)?;
    let reference = DeviceRef {
        account_anchor: device.account_anchor.clone(),
        device_id: device.device_id.clone(),
        device_epoch: device.device_epoch,
    };
    current.authorize(&reference, "group", now)?;
    let identity = RootQualifiedDeviceRef::from_custody_record(&current, &device.device_id)?;
    client.require_native_operation(&identity, NativeOperation::Sync)?;
    Ok(identity)
}

fn local_device(client: &RamfluxClient) -> Result<g::QualifiedDevice, SdkError> {
    let own = client.owned_device_identity()?;
    let branch = client
        .device_branch
        .as_ref()
        .ok_or_else(|| refused("device exchange local branch absent"))?;
    let local = g::QualifiedDevice {
        account_anchor: own.root_commitment().into(),
        device_id: own.device_id().into(),
        device_epoch: branch.device_epoch,
    };
    authorize(client, &local)?;
    let now = crate::custody::network_now()?;
    let current = client
        .current_custody_authority(&local.account_anchor, now)?
        .ok_or_else(authority_pending)?;
    let cert = current.authorize(
        &DeviceRef {
            account_anchor: local.account_anchor.clone(),
            device_id: local.device_id.clone(),
            device_epoch: local.device_epoch,
        },
        "group",
        now,
    )?;
    if branch.device_id != local.device_id
        || branch.hybrid_public_key().ok().as_deref()
            != Some(cert.branch_signing_public_key.as_str())
    {
        return Err(refused("device exchange local branch differs from current authority"));
    }
    Ok(local)
}

fn authorize_pair(
    client: &RamfluxClient,
    packet: &g::OwnGroupDeviceExchange,
) -> Result<(), SdkError> {
    authorize(client, endpoint(packet.source.as_ref())?)?;
    authorize(client, endpoint(packet.target.as_ref())?)?;
    Ok(())
}

fn group_id(packet: &g::OwnGroupDeviceExchange) -> Result<[u8; 32], SdkError> {
    packet.group_id.as_slice().try_into().map_err(|_| refused("device exchange group"))
}

fn record_key(packet: &g::OwnGroupDeviceExchange) -> Result<[u8; 32], SdkError> {
    let target = endpoint(packet.target.as_ref())?;
    let mut key = ramflux_crypto::large_group::LgWriter::new(b"rf-lg-device-exchange-v1");
    key.fixed(&group_id(packet)?)
        .var(target.account_anchor.as_bytes())
        .var(target.device_id.as_bytes())
        .u64(target.device_epoch);
    Ok(*blake3::hash(&key.finish()).as_bytes())
}

fn same_binding(left: &g::OwnGroupDeviceExchange, right: &g::OwnGroupDeviceExchange) -> bool {
    left.exchange_id == right.exchange_id
        && left.group_id == right.group_id
        && left.host_node == right.host_node
        && left.join_pk == right.join_pk
        && left.source == right.source
        && left.target == right.target
        && left.expires_at_ms == right.expires_at_ms
}

fn save(store: &Store, record: &Exchange) -> Result<(), SdkError> {
    let key = record_key(&record.packet)?;
    store.project(|pending| {
        if pending.read::<Exchange>(RECORDS, &key)?.is_none() {
            let count: u64 = pending.read("rf/lg/device-exchange-count", b"all")?.unwrap_or(0);
            if count >= MAX_RECORDS {
                return Err(host::fail("rate_limited", "device exchange record capacity"));
            }
            pending.write("rf/lg/device-exchange-count", b"all", &count.saturating_add(1))?;
        }
        let mut active: Vec<[u8; 32]> = pending.read(ACTIVE, b"all")?.unwrap_or_default();
        active.retain(|old| old != &key);
        if record.terminal.is_none() {
            if active.len() >= MAX_ACTIVE {
                return Err(host::fail("rate_limited", "device exchange active window"));
            }
            active.push(key);
        }
        pending.write(RECORDS, &key, record)?;
        pending.write(ACTIVE, b"all", &active)
    })
}

fn terminal(store: &Store, record: &mut Exchange, state: TerminalState) -> Result<(), SdkError> {
    record.terminal = Some(state);
    record.packet.key_package.clear();
    record.packet.roster.clear();
    record.packet.join_request.clear();
    save(store, record)
}

// Same-key completed attempts remain terminal. A removal rotates the join key,
// allowing a later membership to use a new binding for the same target device.
// The old expiry remains the high-water mark until a strictly newer binding is stored.
fn can_restart(record: &Exchange, now: u64) -> bool {
    record.terminal == Some(TerminalState::Expired) && record.packet.expires_at_ms < now
}

fn can_rebind(record: &Exchange, packet: &g::OwnGroupDeviceExchange, now: u64) -> bool {
    can_restart(record, now)
        || (record.terminal.is_some() && record.packet.join_pk != packet.join_pk)
}

pub(super) fn receive(
    client: &RamfluxClient,
    source: &RootQualifiedDeviceRef,
    packet: &g::OwnGroupDeviceExchange,
) -> Result<(), SdkError> {
    validate(packet)?;
    authorize_pair(client, packet)?;
    let now = crate::push_keyset::unix_millis_now().ok_or_else(|| refused("clock"))?;
    if packet.expires_at_ms > now.saturating_add(TTL_MS).saturating_add(30_000) {
        return Err(refused("device exchange invalid lifetime"));
    }
    let local = local_device(client)?;
    authenticate_endpoints(client, source, packet, &local)?;
    let store = Store::open(client.account_db()?.mls_kv());
    let key = record_key(packet)?;
    let Some(mut record) = store.read::<Exchange>(RECORDS, &key)? else {
        if packet.expires_at_ms <= now && packet.phase != OFFER {
            return Ok(());
        }
        return accept_offer(&store, packet, now);
    };
    if record.terminal.is_none() && record.packet.expires_at_ms <= now {
        expire(&store, &local, &mut record)?;
    }
    if packet.phase == OFFER
        && packet.expires_at_ms > now
        && can_rebind(&record, packet, now)
        && packet.expires_at_ms > record.packet.expires_at_ms
        && packet.exchange_id != record.packet.exchange_id
    {
        return store.project(|pending| {
            if record.packet.phase == SIGNED && record.packet.target.as_ref() == Some(&local) {
                join::resume_device_preparation(
                    pending,
                    &group_id(packet)?,
                    &packet.host_node,
                    &packet.join_pk,
                    packet.expires_at_ms,
                )?;
            }
            accept_offer(pending, packet, now)
        });
    }
    if record.terminal.is_some() || packet.expires_at_ms <= now {
        return Ok(());
    }
    advance_received(&store, &mut record, packet)
}

fn authenticate_endpoints(
    client: &RamfluxClient,
    source: &RootQualifiedDeviceRef,
    packet: &g::OwnGroupDeviceExchange,
    local: &g::QualifiedDevice,
) -> Result<(), SdkError> {
    let sender = if matches!(packet.phase, OFFER | PROOF) {
        endpoint(packet.source.as_ref())?
    } else {
        endpoint(packet.target.as_ref())?
    };
    let recipient = if matches!(packet.phase, OFFER | PROOF) {
        endpoint(packet.target.as_ref())?
    } else {
        endpoint(packet.source.as_ref())?
    };
    if sender.account_anchor != source.root_commitment()
        || sender.device_id != source.device_id()
        || recipient != local
        || client.device_epoch_of(source)? != sender.device_epoch
    {
        return Err(refused("device exchange authenticated endpoints"));
    }
    Ok(())
}

fn accept_offer(
    store: &Store,
    packet: &g::OwnGroupDeviceExchange,
    now: u64,
) -> Result<(), SdkError> {
    if packet.phase != OFFER {
        return Err(refused("unsolicited device exchange phase"));
    }
    let mut state = if packet.expires_at_ms <= now { Some(TerminalState::Expired) } else { None };
    if let Some(group) = store.group(&group_id(packet)?)? {
        if group.host_node_id != packet.host_node {
            return Err(refused("device exchange known group binding"));
        }
        // A live membership needs no bootstrap. A departed membership can follow
        // a fresh exchange; source proof and the nonce-bound Welcome still have
        // to pass the ordinary current-membership admission checks.
        if group.member && !group.removed {
            state = Some(TerminalState::Joined);
        } else if group.dissolved_seq.is_some() {
            state = Some(TerminalState::Expired);
        } else if group.applied_seq == 0 && group.join_pk.as_slice() != packet.join_pk {
            return Err(refused("device exchange known group binding"));
        }
    }
    save(
        store,
        &Exchange { packet: packet.clone(), terminal: state, submitted: false, last_sent_ms: 0 },
    )
}

fn advance_received(
    store: &Store,
    record: &mut Exchange,
    packet: &g::OwnGroupDeviceExchange,
) -> Result<(), SdkError> {
    if !same_binding(&record.packet, packet) {
        return Err(refused("device exchange binding changed"));
    }
    if packet.phase < record.packet.phase {
        return Ok(());
    }
    if packet.phase == record.packet.phase {
        return if packet == &record.packet {
            Ok(())
        } else {
            Err(refused("device exchange phase changed"))
        };
    }
    if packet.phase != record.packet.phase + 1
        || (packet.phase >= PROOF && packet.key_package != record.packet.key_package)
        || (packet.phase == SIGNED && packet.roster != record.packet.roster)
    {
        return Err(refused("device exchange phase transition"));
    }
    record.packet = packet.clone();
    record.last_sent_ms = 0;
    save(store, record)?;
    tracing::debug!(phase = packet.phase, "own-device group phase accepted");
    Ok(())
}

fn expire(
    store: &Store,
    local: &g::QualifiedDevice,
    record: &mut Exchange,
) -> Result<(), SdkError> {
    store.project(|pending| {
        // A signed pending row may already have an accepted Welcome. Preserve its read path;
        // expiry forbids sending the old request again, not reading its immutable outcome.
        if record.packet.target.as_ref() == Some(local) && record.packet.phase < SIGNED {
            join::expire_device_preparation(
                pending,
                &group_id(&record.packet)?,
                &record.packet.host_node,
                &record.packet.join_pk,
            )?;
        }
        terminal(pending, record, TerminalState::Expired)
    })?;
    tracing::warn!(phase = record.packet.phase, "own-device group exchange expired");
    Ok(())
}

fn target_roster(
    client: &RamfluxClient,
    packet: &g::OwnGroupDeviceExchange,
) -> Result<join::OpenedRoster, SdkError> {
    authorize_pair(client, packet)?;
    let target = endpoint(packet.target.as_ref())?;
    let opened = join::parse_opened(&packet.roster)?;
    join::roster_checks(&group_id(packet)?, &opened, blake3::hash(&packet.join_pk).as_bytes())?;
    let mut reader = ramflux_crypto::large_group::LgReader::new(&opened.credential);
    let _version = reader.u8().map_err(|_| refused("roster credential"))?;
    let anchor = host::read_var(&mut reader, 256)?;
    let device = host::read_var(&mut reader, 256)?;
    let epoch = reader.u64().map_err(|_| refused("roster epoch"))?;
    let _set_epoch = reader.u64().map_err(|_| refused("roster set epoch"))?;
    let key = Box::new(host::read_fixed::<{ ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES }>(
        &mut reader,
    )?);
    let now = crate::custody::network_now()?;
    let current = client
        .current_custody_authority(&target.account_anchor, now)?
        .ok_or_else(authority_pending)?;
    let cert = current.authorize(
        &DeviceRef {
            account_anchor: target.account_anchor.clone(),
            device_id: target.device_id.clone(),
            device_epoch: target.device_epoch,
        },
        "group",
        now,
    )?;
    if opened.role != super::host::ROLE_MEMBER
        || anchor != target.account_anchor.as_bytes()
        || device != target.device_id.as_bytes()
        || epoch != target.device_epoch
        || host::b64(key.as_slice()) != cert.branch_signing_public_key
    {
        return Err(refused("device exchange roster authority binding"));
    }
    Ok(opened)
}

fn stage(
    client: &RamfluxClient,
    packet: &g::OwnGroupDeviceExchange,
    now: u64,
) -> Result<(), SdkError> {
    validate(packet)?;
    authorize_pair(client, packet)?;
    let local = local_device(client)?;
    let target = if packet.source.as_ref() == Some(&local) {
        endpoint(packet.target.as_ref())?
    } else {
        endpoint(packet.source.as_ref())?
    };
    if packet.source.as_ref() != Some(&local) && packet.target.as_ref() != Some(&local) {
        return Err(refused("device exchange local endpoint"));
    }
    if now >= packet.expires_at_ms {
        return Err(refused("device exchange delivery expired"));
    }
    // At most TTL_MS / RETRY_MS + 1 identities per phase. One interval has one stable id,
    // while a later interval must bypass the own-copy outbox's terminal submitted status.
    let attempt = now.saturating_sub(packet.expires_at_ms.saturating_sub(TTL_MS)) / RETRY_MS;
    if attempt > TTL_MS / RETRY_MS {
        return Err(refused("device exchange delivery attempt limit"));
    }
    let mut digest = blake3::Hasher::new();
    digest.update(&packet.encode_to_vec());
    digest.update(&attempt.to_be_bytes());
    let nonce = digest.finalize();
    let control = g::OwnGroupControl {
        delivery_nonce: nonce
            .as_bytes()
            .get(..16)
            .ok_or_else(|| refused("delivery nonce"))?
            .to_vec(),
        packet: Some(g::own_group_control::Packet::DeviceExchange(packet.clone())),
    };
    let body = crate::client::generated_control::control_from_payload(
        g::control::Payload::OwnGroup(control),
    )?
    .encode_to_vec();
    let id = ramflux_protocol::hash_base64url("ramflux.sdk.group_device_exchange.v1", &body);
    crate::bus::own_device_copy::stage_to(
        client,
        crate::client::own_device_copy::OwnMessageInput {
            payload_kind: crate::client::own_device_copy::OwnPayloadKind::Control,
            id: &id,
            created_at: i64::try_from(packet.expires_at_ms.saturating_sub(TTL_MS) / 1000)
                .map_err(|_| refused("time"))?,
            conversation: "own-group-control",
            body: &body,
        },
        &authorize(client, target)?,
    )?;
    tracing::debug!(phase = packet.phase, attempt, "own-device group phase staged");
    Ok(())
}
