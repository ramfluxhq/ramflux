// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-private owner requests use the existing authenticated self-MLS delivery queue.

use prost::Message as _;
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{GroupEngine, authority, commit, display, host, ownership, store::Store};
use crate::{RamfluxClient, SdkError};

const QUEUE: &str = "rf/lg/own-command-queue";
const OUTGOING: &str = "rf/lg/own-command-outgoing";
const DECISIONS: &str = "rf/lg/own-command-decisions";
const MAX_PENDING: usize = 32;
const INDEX: &str = "rf/lg/own-outgoing-index";
const RETRY_EXTENSION_MS: u64 = 30_000;
const REFUSAL_RETRY_MS: u64 = 2_000;
const EXPIRED_DETAIL: &str =
    "owner request expired without authenticated reply; retry with a new operation";

fn now_ms() -> Result<u64, SdkError> {
    crate::push_keyset::unix_millis_now().ok_or_else(|| host::fail("internal", "clock"))
}

fn trace(request: &g::OwnGroupRequest, stage: &'static str) {
    if std::env::var_os("RAMFLUX_OWNER_CONTROL_TRACE").as_deref() != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    tracing::debug!(target: "ramflux_sdk::owner_control",
        operation = %blake3::hash(request.operation_id.as_bytes()).to_hex().chars().take(12).collect::<String>(),
        group = %blake3::hash(&request.group_id).to_hex().chars().take(12).collect::<String>(),
        stage, "owner control");
}

fn failed_reply(request: &g::OwnGroupRequest, code: &str) -> g::OwnGroupReply {
    g::OwnGroupReply {
        request: Some(request.clone()),
        state: "failed".into(),
        error_code: code.into(),
        error_detail: code.into(),
        ..Default::default()
    }
}

fn expire_outgoing(client: &RamfluxClient, store: &Store, now: u64) -> Result<(), SdkError> {
    let pending: Vec<[u8; 32]> = store.read(INDEX, b"all")?.unwrap_or_default();
    if pending.is_empty() {
        return Ok(());
    }
    client.account_db()?.join_write(|| {
        let mut retained = Vec::new();
        for key in &pending {
            let Some(mut outgoing) = store.read::<Outgoing>(OUTGOING, key)? else { continue };
            if outgoing.reply.is_some() {
                continue;
            }
            if now >= outgoing.request.deadline_ms.saturating_add(RETRY_EXTENSION_MS) {
                let mut expired = failed_reply(&outgoing.request, "owner_device_unavailable");
                expired.error_detail = EXPIRED_DETAIL.into();
                outgoing.reply = Some(expired);
                store.write(OUTGOING, key, &outgoing)?;
                trace(&outgoing.request, "marker_expired");
            } else {
                retained.push(*key);
            }
        }
        store.write(INDEX, b"all", &retained)
    })
}

fn send_reply(
    client: &RamfluxClient,
    request: &g::OwnGroupRequest,
    reply: g::OwnGroupReply,
    now: u64,
) -> Result<(), SdkError> {
    let initiator = request.initiating_device.as_ref().ok_or_else(|| invalid("initiator"))?;
    stage(
        client,
        g::OwnGroupControl {
            delivery_nonce: host::random_bytes::<16>()?.to_vec(),
            packet: Some(g::own_group_control::Packet::Reply(reply)),
        },
        initiator,
        now,
    )?;
    trace(request, "reply_staged");
    Ok(())
}

fn answer_refusal(
    client: &RamfluxClient,
    request: &g::OwnGroupRequest,
    error: SdkError,
    now: u64,
) -> Result<(), SdkError> {
    let SdkError::Mls { code, .. } = &error else { return Err(error) };
    if matches!(*code, "internal" | "host_unreachable") {
        return Err(error);
    }
    trace(request, code);
    send_reply(client, request, failed_reply(request, code), now)
}

#[derive(Clone, Serialize, Deserialize)]
struct Outgoing {
    request: g::OwnGroupRequest,
    owner_p: [u8; 32],
    reply: Option<g::OwnGroupReply>,
    last_sent_ms: u64,
}

fn invalid(detail: impl Into<String>) -> SdkError {
    host::fail("bad_request", detail)
}

fn request_body(request: &g::OwnGroupRequest) -> Result<Value, SdkError> {
    match request.method.as_str() {
        "group.leave" if request.role.is_empty() => {
            host::b64_fixed::<32>(&request.target_anchor)?;
            host::b64_fixed::<32>(&request.to_anchor)?;
            Ok(
                json!({"group_id":host::b64(&request.group_id),"source_p":request.target_anchor,"target_p":request.to_anchor}),
            )
        }
        "group.owner.transfer" if request.target_anchor.is_empty() && request.role.is_empty() => {
            Ok(json!({"group_id":host::b64(&request.group_id),"to":request.to_anchor}))
        }
        "group.dissolve"
            if request.to_anchor.is_empty()
                && request.target_anchor.is_empty()
                && request.role.is_empty() =>
        {
            Ok(json!({"group_id":host::b64(&request.group_id)}))
        }
        "group.role.set"
            if request.to_anchor.is_empty()
                && matches!(request.role.as_str(), "admin" | "member") =>
        {
            Ok(
                json!({"group_id":host::b64(&request.group_id),"anchor":request.target_anchor,"role":request.role}),
            )
        }
        _ => Err(invalid("unsupported own group method")),
    }
}

pub(super) fn input_fingerprint(method: &str, body: &Value) -> Result<[u8; 32], SdkError> {
    let mut hash = blake3::Hasher::new();
    hash.update(b"rf-lg-authority-operation-v1");
    hash.update(method.as_bytes());
    hash.update(&ramflux_protocol::canonical_json_bytes(body).map_err(|e| invalid(e.to_string()))?);
    Ok(*hash.finalize().as_bytes())
}

fn request_key(request: &g::OwnGroupRequest) -> Result<[u8; 32], SdkError> {
    let source = request.initiating_device.as_ref().ok_or_else(|| invalid("initiating device"))?;
    let mut transcript = ramflux_crypto::large_group::LgWriter::new(b"rf-lg-own-command-v1");
    transcript
        .var(source.account_anchor.as_bytes())
        .var(source.device_id.as_bytes())
        .u64(source.device_epoch)
        .var(request.operation_id.as_bytes());
    Ok(*blake3::hash(&transcript.finish()).as_bytes())
}

fn same_input(left: &g::OwnGroupRequest, right: &g::OwnGroupRequest) -> bool {
    let mut left = left.clone();
    let mut right = right.clone();
    left.deadline_ms = 0;
    right.deadline_ms = 0;
    left == right
}

fn bounded_request(request: &g::OwnGroupRequest) -> Result<(), SdkError> {
    if request.group_id.len() != 32
        || request.operation_id.is_empty()
        || request.operation_id.len() > 256
        || request.input_fingerprint.len() != 32
        || request.to_anchor.len() > 1024
        || request.target_anchor.len() > 1024
        || request.initiating_device.is_none()
        || request.owner_device.is_none()
    {
        return Err(invalid("own group request shape"));
    }
    let expected = input_fingerprint(&request.method, &request_body(request)?)?;
    if request.input_fingerprint != expected {
        return Err(invalid("own group input fingerprint"));
    }
    Ok(())
}

pub(crate) fn validate_own_control(control: &g::OwnGroupControl) -> Result<(), SdkError> {
    let owner = match control.packet.as_ref() {
        Some(g::own_group_control::Packet::Request(request)) => request.method != "group.leave",
        Some(g::own_group_control::Packet::Reply(reply)) => {
            reply.request.as_ref().is_none_or(|request| request.method != "group.leave")
        }
        _ => false,
    };
    validate_control_shape(control).map_err(|error| match error {
        SdkError::Mls { code: "bad_request", .. } if owner => {
            SdkError::InboundRejected("invalid own owner-control shape".into())
        }
        other => other,
    })
}

fn validate_control_shape(control: &g::OwnGroupControl) -> Result<(), SdkError> {
    if control.delivery_nonce.len() != 16 {
        return Err(invalid("own group delivery nonce"));
    }
    match control.packet.as_ref() {
        Some(g::own_group_control::Packet::DeviceExchange(packet)) => {
            super::device_exchange::validate(packet)
        }
        Some(g::own_group_control::Packet::Request(request)) => bounded_request(request),
        Some(g::own_group_control::Packet::ReadThrough(packet)) => {
            super::read_sync::validate(packet)
        }
        Some(g::own_group_control::Packet::VoicePlayed(packet)) => {
            crate::client::voice_played::validate_packet(packet)
        }
        Some(g::own_group_control::Packet::Reply(reply)) => {
            bounded_request(
                reply.request.as_ref().ok_or_else(|| invalid("own group reply request"))?,
            )?;
            if reply.accepted_read_proof.len() > 128 * 1024
                || reply.error_detail.len() > 1024
                || (!matches!(reply.state.as_str(), "failed" | "unchanged")
                    && reply.operation_nonce.len() != 16)
                || reply.error_code.len() > 64
                || !matches!(
                    reply.state.as_str(),
                    "committed" | "unchanged" | "dissolved" | "failed"
                )
            {
                return Err(invalid("own group reply bounds"));
            }
            Ok(())
        }
        None => Err(invalid("own group packet")),
    }
}

fn local_device(client: &RamfluxClient) -> Result<g::QualifiedDevice, SdkError> {
    let own = client.owned_device_identity()?;
    Ok(g::QualifiedDevice {
        account_anchor: own.root_commitment().to_owned(),
        device_id: own.device_id().to_owned(),
        device_epoch: client.device_epoch_of(&own)?,
    })
}

pub(super) fn stage(
    client: &RamfluxClient,
    packet: g::OwnGroupControl,
    target: &g::QualifiedDevice,
    now_ms: u64,
) -> Result<(), SdkError> {
    validate_own_control(&packet)?;
    let control = crate::client::generated_control::control_from_payload(
        g::control::Payload::OwnGroup(packet),
    )?;
    let body = control.encode_to_vec();
    let id = ramflux_protocol::hash_base64url("ramflux.sdk.own_group.v1", &body);
    let target = client.device_identity_for_root(&target.account_anchor, &target.device_id)?;
    crate::bus::own_device_copy::stage_to(
        client,
        crate::client::own_device_copy::OwnMessageInput {
            payload_kind: crate::client::own_device_copy::OwnPayloadKind::Control,
            id: &id,
            created_at: i64::try_from(now_ms / 1000).map_err(|_| invalid("own group time"))?,
            conversation: "own-group-control",
            body: &body,
        },
        &target,
    )
}

/// Receipt authentication proves a same-account endpoint, never permission to sign as owner.
pub(crate) fn receive_own_control(
    client: &RamfluxClient,
    source: &RootQualifiedDeviceRef,
    control: &g::OwnGroupControl,
) -> Result<(), SdkError> {
    validate_own_control(control)?;
    if let Some(g::own_group_control::Packet::DeviceExchange(packet)) = control.packet.as_ref() {
        return super::device_exchange::receive(client, source, packet);
    }
    if let Some(g::own_group_control::Packet::ReadThrough(packet)) = control.packet.as_ref() {
        return super::read_sync::receive(client, source, packet);
    }
    if let Some(g::own_group_control::Packet::VoicePlayed(packet)) = control.packet.as_ref() {
        return crate::client::voice_played::receive_packet(client, source, packet);
    }
    if let Some(g::own_group_control::Packet::Request(request)) = control.packet.as_ref()
        && request.method == "group.leave"
    {
        return super::departure::receive(client, source, request);
    }
    receive_owner_control(client, source, control).map_err(|error| match error {
        SdkError::Mls { code: "unauthorized" | "bad_request", .. } => {
            SdkError::InboundRejected("own owner-control authentication or binding refused".into())
        }
        other => other,
    })
}

fn receive_owner_control(
    client: &RamfluxClient,
    source: &RootQualifiedDeviceRef,
    control: &g::OwnGroupControl,
) -> Result<(), SdkError> {
    if source.root_commitment() != client.own_account_anchor()? {
        return Err(host::fail("unauthorized", "own group sender root"));
    }
    let local = local_device(client)?;
    let source_epoch = client.device_epoch_of(source)?;
    let same = |device: &g::QualifiedDevice| {
        device.account_anchor == source.root_commitment()
            && device.device_id == source.device_id()
            && device.device_epoch == source_epoch
    };
    let store = Store::open(client.account_db()?.mls_kv());
    match control.packet.as_ref() {
        Some(g::own_group_control::Packet::Request(request)) => {
            let initiator =
                request.initiating_device.as_ref().ok_or_else(|| invalid("initiator"))?;
            if !same(initiator) || request.owner_device.as_ref() != Some(&local) {
                return Err(host::fail("unauthorized", "own group request endpoints"));
            }
            let now = now_ms()?;
            trace(request, "receipt");
            expire_owner_queue(client, &store, now)?;
            admit_request(client, &store, request, now)
        }
        Some(g::own_group_control::Packet::Reply(reply)) => {
            let request = reply.request.as_ref().ok_or_else(|| invalid("reply request"))?;
            if !request.owner_device.as_ref().is_some_and(same)
                || request.initiating_device.as_ref() != Some(&local)
            {
                return Err(host::fail("unauthorized", "own group reply endpoints"));
            }
            let key = *blake3::hash(request.operation_id.as_bytes()).as_bytes();
            let now = now_ms()?;
            expire_outgoing(client, &store, now)?;
            let Some(mut outgoing) = store.read::<Outgoing>(OUTGOING, &key)? else {
                return Ok(());
            };
            if !same_input(&outgoing.request, request) {
                return Err(host::fail("unauthorized", "own group reply binding"));
            }
            if outgoing.reply.is_some() {
                trace(request, "late_reply_ignored");
                return Ok(());
            }
            outgoing.reply = Some(reply.clone());
            outgoing.last_sent_ms = now;
            let mut pending: Vec<[u8; 32]> = store.read(INDEX, b"all")?.unwrap_or_default();
            pending.retain(|pending| pending != &key);
            store.write(INDEX, b"all", &pending)?;
            store.write(OUTGOING, &key, &outgoing)?;
            trace(request, "reply_applied");
            trace(request, "marker_cleared");
            Ok(())
        }
        Some(
            g::own_group_control::Packet::DeviceExchange(_)
            | g::own_group_control::Packet::ReadThrough(_)
            | g::own_group_control::Packet::VoicePlayed(_),
        ) => Err(invalid("device exchange dispatch")),
        None => Err(invalid("own group packet")),
    }
}

fn finish_reply(
    client: &RamfluxClient,
    store: &Store,
    request: &g::OwnGroupRequest,
    reply: &g::OwnGroupReply,
    now: u64,
) -> Result<(), SdkError> {
    let key = request_key(request)?;
    client.account_db()?.join_write(|| {
        if !ownership::retryable(&reply.error_code) && reply.error_code != "operation_conflict" {
            store.write(DECISIONS, &key, reply)?;
        }
        send_reply(client, request, reply.clone(), now)?;
        remove_request(store, &key)
    })
}

fn expired_owner_reply(
    client: &RamfluxClient,
    store: &Store,
    request: &g::OwnGroupRequest,
) -> Result<Option<g::OwnGroupReply>, SdkError> {
    let result = request_admission(client, store, request);
    let code = match result {
        Err(SdkError::InboundRejected(_) | SdkError::InboundPending(_)) => return Ok(None),
        Err(error) if deferable(&error) => "not_ready",
        Err(SdkError::Mls { code, .. }) if code != "internal" => code,
        Err(error) => return Err(error),
        Ok(()) => {
            let key = request_key(request)?;
            if let Some(reply) = store.read::<g::OwnGroupReply>(DECISIONS, &key)? {
                return Ok(Some(reply));
            }
            if ownership::operation_exists(store, &format!("own:{}", host::b64(&key)))? {
                "not_ready"
            } else {
                "owner_device_unavailable"
            }
        }
    };
    trace(request, "owner_deadline_expired");
    Ok(Some(failed_reply(request, code)))
}

fn expire_owner_queue(client: &RamfluxClient, store: &Store, now: u64) -> Result<(), SdkError> {
    let queue: Vec<g::OwnGroupRequest> = store.read(QUEUE, b"all")?.unwrap_or_default();
    for request in queue.iter().filter(|request| request.deadline_ms <= now) {
        match expired_owner_reply(client, store, request)? {
            Some(reply) => finish_reply(client, store, request, &reply, now)?,
            None => remove_request(store, &request_key(request)?)?,
        }
    }
    Ok(())
}

fn request_admission(
    client: &RamfluxClient,
    store: &Store,
    request: &g::OwnGroupRequest,
) -> Result<(), SdkError> {
    let initiator = request.initiating_device.as_ref().ok_or_else(|| invalid("initiator"))?;
    // Endpoint authentication alone never grants permission to execute owner work.
    ownership::require_group_sibling(client, initiator)?;
    let id = request.group_id.as_slice().try_into().map_err(|_| invalid("group id"))?;
    let group = commit::load_group(store, &id)?;
    let key = request_key(request)?;
    let replay = ownership::operation_exists(store, &format!("own:{}", host::b64(&key)))?
        || store.read::<g::OwnGroupReply>(DECISIONS, &key)?.is_some();
    if !replay {
        ownership::require_active(&group)?;
    }
    let owner = super::presentation::subject(store, &group, &group.owner_p)?;
    if !replay
        && (display::our_p(&group.owner_seed) != group.owner_p
            || owner.anchor != initiator.account_anchor)
    {
        return Err(host::fail("not_owner", "designated owner leaf required"));
    }
    Ok(())
}

fn deferable(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::InboundPending(_) | SdkError::Mls { code: "not_ready" | "policy_rejected", .. }
    )
}

fn admit_request(
    client: &RamfluxClient,
    store: &Store,
    request: &g::OwnGroupRequest,
    now: u64,
) -> Result<(), SdkError> {
    let (ready, authenticated) = match request_admission(client, store, request) {
        Ok(()) => (true, true),
        Err(SdkError::InboundRejected(_)) => {
            trace(request, "consumed_unauthenticated");
            return Ok(());
        }
        Err(SdkError::InboundPending(_)) => (false, false),
        Err(error) if deferable(&error) => (false, true),
        Err(error) => return answer_refusal(client, request, error, now),
    };
    let key = request_key(request)?;
    if ready && let Some(reply) = store.read::<g::OwnGroupReply>(DECISIONS, &key)? {
        if !reply.request.as_ref().is_some_and(|saved| same_input(saved, request)) {
            return answer_refusal(
                client,
                request,
                host::fail("operation_conflict", "own group operation reused"),
                now,
            );
        }
        return send_reply(client, request, reply, now);
    }
    if request.deadline_ms <= now {
        if let Some(reply) = expired_owner_reply(client, store, request)? {
            return finish_reply(client, store, request, &reply, now);
        }
        return Ok(());
    }
    let mut queue: Vec<g::OwnGroupRequest> = store.read(QUEUE, b"all")?.unwrap_or_default();
    if let Some(saved) = queue.iter().find(|saved| request_key(saved).ok() == Some(key)) {
        if !same_input(saved, request) {
            if !authenticated {
                return Ok(());
            }
            return answer_refusal(
                client,
                request,
                host::fail("operation_conflict", "own group operation reused"),
                now,
            );
        }
        // A repeated delivery never renews the durable first-receipt bound.
        return Ok(());
    }
    let code = if queue.iter().any(|saved| saved.group_id == request.group_id) {
        Some("not_ready")
    } else if queue.len() >= MAX_PENDING {
        Some("rate_limited")
    } else {
        None
    };
    if let Some(code) = code {
        // Never answer an endpoint whose group authority has not been authenticated.
        if !authenticated {
            return Ok(());
        }
        return answer_refusal(client, request, host::fail(code, "own group queue admission"), now);
    }
    let mut queued = request.clone();
    queued.deadline_ms = queued.deadline_ms.min(now.saturating_add(RETRY_EXTENSION_MS));
    queue.push(queued);
    store.write(QUEUE, b"all", &queue)?;
    trace(request, if ready { "admitted" } else { "deferred" });
    Ok(())
}

pub(super) fn has_outgoing(store: &Store, key: &[u8; 32]) -> Result<bool, SdkError> {
    Ok(store.read::<Outgoing>(OUTGOING, key)?.is_some())
}

impl GroupEngine<'_> {
    pub(super) fn forward_owner_command(
        &self,
        method: &str,
        body: &Value,
        operation_id: &str,
        deadline_ms: u64,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        let store = self.store_handle()?;
        expire_outgoing(self.client, &store, now_ms)?;
        let id = host::b64_fixed::<32>(
            body.get("group_id").and_then(Value::as_str).ok_or_else(|| invalid("group id"))?,
        )?;
        let group = commit::load_group(&store, &id)?;
        let key = *blake3::hash(operation_id.as_bytes()).as_bytes();
        let fingerprint = input_fingerprint(method, body)?;
        if let Some(outgoing) = store.read::<Outgoing>(OUTGOING, &key)? {
            if outgoing.request.input_fingerprint != fingerprint {
                return Err(host::fail("operation_conflict", "own operation_id reused"));
            }
            return self.retry_owner_command(&store, &group, outgoing, deadline_ms, now_ms);
        }
        let owner = super::presentation::subject(&store, &group, &group.owner_p)?;
        let local = local_device(self.client)?;
        if owner.anchor != local.account_anchor {
            return Err(if method == "group.role.set" {
                host::fail(
                    "not_admin",
                    if body.get("role").and_then(Value::as_str) == Some("admin") {
                        "owner"
                    } else {
                        "admin"
                    },
                )
            } else {
                host::fail("not_owner", "required owner")
            });
        }
        let target = ownership::owner_json(&owner)?;
        let device = target
            .get("device_id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("owner device"))?;
        let target = self.client.device_identity_for_root(&owner.anchor, device)?;
        let owner_device = g::QualifiedDevice {
            account_anchor: owner.anchor,
            device_id: device.to_owned(),
            device_epoch: self.client.device_epoch_of(&target)?,
        };
        let request = g::OwnGroupRequest {
            group_id: id.to_vec(),
            method: method.to_owned(),
            to_anchor: body.get("to").and_then(Value::as_str).unwrap_or("").to_owned(),
            operation_id: operation_id.to_owned(),
            deadline_ms,
            initiating_device: Some(local),
            owner_device: Some(owner_device.clone()),
            input_fingerprint: fingerprint.to_vec(),
            target_anchor: body.get("anchor").and_then(Value::as_str).unwrap_or("").to_owned(),
            role: body.get("role").and_then(Value::as_str).unwrap_or("").to_owned(),
        };
        let mut pending: Vec<[u8; 32]> = store.read(INDEX, b"all")?.unwrap_or_default();
        if pending.len() >= MAX_PENDING {
            return Err(host::fail("rate_limited", "own owner-command queue"));
        }
        if pending.iter().any(|pending_key| {
            store
                .read::<Outgoing>(OUTGOING, pending_key)
                .ok()
                .flatten()
                .is_some_and(|old| old.request.group_id == id && old.reply.is_none())
        }) {
            return Err(host::fail("operation_pending", "owner command already pending for group"));
        }
        pending.push(key);
        let outgoing = Outgoing {
            request: request.clone(),
            owner_p: group.owner_p,
            reply: None,
            last_sent_ms: now_ms,
        };
        self.client.account_db()?.join_write(|| {
            store.write(OUTGOING, &key, &outgoing)?;
            store.write(INDEX, b"all", &pending)?;
            stage(
                self.client,
                g::OwnGroupControl {
                    delivery_nonce: host::random_bytes::<16>()?.to_vec(),
                    packet: Some(g::own_group_control::Packet::Request(request)),
                },
                &owner_device,
                now_ms,
            )
        })?;
        trace(&outgoing.request, "stage");
        Err(host::fail(
            "owner_device_unavailable",
            "owner request queued; retry the same operation",
        ))
    }

    fn retry_owner_command(
        &self,
        store: &Store,
        group: &super::store::GroupRow,
        mut outgoing: Outgoing,
        deadline_ms: u64,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        let key = *blake3::hash(outgoing.request.operation_id.as_bytes()).as_bytes();
        if let Some(reply) = &outgoing.reply {
            if reply.state == "failed"
                && ownership::retryable(&reply.error_code)
                && reply.error_detail != EXPIRED_DETAIL
                && now_ms.saturating_sub(outgoing.last_sent_ms) >= REFUSAL_RETRY_MS
                && deadline_ms > now_ms
                && deadline_ms <= now_ms.saturating_add(RETRY_EXTENSION_MS)
            {
                return self.retry_refused_command(store, outgoing, deadline_ms, now_ms);
            }
            return Self::project_owner_reply(
                store,
                group,
                &outgoing.request,
                outgoing.owner_p,
                reply,
            );
        }
        if now_ms.saturating_sub(outgoing.last_sent_ms) >= 10_000 {
            let owner_device =
                outgoing.request.owner_device.clone().ok_or_else(|| invalid("owner device"))?;
            let packet = g::OwnGroupControl {
                delivery_nonce: host::random_bytes::<16>()?.to_vec(),
                packet: Some(g::own_group_control::Packet::Request(outgoing.request.clone())),
            };
            outgoing.last_sent_ms = now_ms;
            self.client.account_db()?.join_write(|| {
                store.write(OUTGOING, &key, &outgoing)?;
                stage(self.client, packet, &owner_device, now_ms)
            })?;
        }
        Err(host::fail("owner_device_unavailable", "owner request awaiting authenticated reply"))
    }

    fn retry_refused_command(
        &self,
        store: &Store,
        mut outgoing: Outgoing,
        deadline: u64,
        now: u64,
    ) -> Result<Value, SdkError> {
        let key = *blake3::hash(outgoing.request.operation_id.as_bytes()).as_bytes();
        let mut pending: Vec<[u8; 32]> = store.read(INDEX, b"all")?.unwrap_or_default();
        for pending_key in &pending {
            if let Some(other) = store.read::<Outgoing>(OUTGOING, pending_key)?
                && *pending_key != key
                && other.request.group_id == outgoing.request.group_id
                && other.reply.is_none()
            {
                return Err(host::fail("not_ready", "another owner command is pending"));
            }
        }
        if !pending.contains(&key) {
            if pending.len() >= MAX_PENDING {
                return Err(host::fail("not_ready", "owner queue full"));
            }
            pending.push(key);
        }
        outgoing.request.deadline_ms = deadline;
        outgoing.reply = None;
        outgoing.last_sent_ms = now;
        let target =
            outgoing.request.owner_device.as_ref().ok_or_else(|| invalid("owner device"))?;
        self.client.account_db()?.join_write(|| {
            store.write(OUTGOING, &key, &outgoing)?;
            store.write(INDEX, b"all", &pending)?;
            stage(
                self.client,
                g::OwnGroupControl {
                    delivery_nonce: host::random_bytes::<16>()?.to_vec(),
                    packet: Some(g::own_group_control::Packet::Request(outgoing.request.clone())),
                },
                target,
                now,
            )
        })?;
        trace(&outgoing.request, "retry_after_refusal");
        Err(host::fail(
            "owner_device_unavailable",
            "owner request queued; retry the same operation",
        ))
    }

    fn project_owner_reply(
        store: &Store,
        group: &super::store::GroupRow,
        request: &g::OwnGroupRequest,
        owner_p: [u8; 32],
        reply: &g::OwnGroupReply,
    ) -> Result<Value, SdkError> {
        if reply.state == "failed" {
            return Err(host::fail(
                if reply.error_code == "not_ready" {
                    "not_ready"
                } else {
                    ownership::error_code(&reply.error_code)
                },
                reply.error_detail.clone(),
            ));
        }
        if reply.state == "unchanged" {
            let owner = reply.owner.as_ref().ok_or_else(|| invalid("unchanged owner"))?;
            if request.method != "group.owner.transfer"
                || !request.owner_device.as_ref().is_some_and(|named| {
                    named.account_anchor == owner.anchor && named.device_id == owner.device_id
                })
                || !ownership::transfer_matches(&request.to_anchor, &owner.anchor, &owner.device_id)
            {
                return Err(host::fail("policy_rejected", "unchanged owner result binding"));
            }
            return Ok(
                json!({"state":"unchanged","owner":{"anchor":owner.anchor,"device_id":owner.device_id}}),
            );
        }
        let proof = ramflux_crypto::large_group::ReadReply::decode(&reply.accepted_read_proof)
            .map_err(|e| host::fail("policy_rejected", e.to_string()))?;
        if proof.genesis != group.genesis {
            return Err(host::fail("policy_rejected", "owner reply genesis"));
        }
        if !proof.entries.is_empty() || proof.closure.is_some() || proof.last_seq != reply.log_seq {
            return Err(host::fail("policy_rejected", "owner reply proof shape"));
        }
        let nonce: [u8; 16] =
            reply.operation_nonce.as_slice().try_into().map_err(|_| invalid("operation nonce"))?;
        let observed: Option<(u64, [u8; 32])> = store.read("rf/lg/authority-observed", &nonce)?;
        let meta: Option<([u8; 32], u64, u64, u8)> =
            store.read("rf/lg/authority-observed-meta", &nonce)?;
        let Some((entry_hash, epoch, appended_at, kind)) =
            meta.filter(|_| observed.is_some_and(|(seq, _)| seq == reply.log_seq))
        else {
            return Err(host::fail(
                "operation_pending",
                "owner result awaiting local accepted log projection",
            ));
        };
        if request.method == "group.dissolve" {
            let prefix = authority::state(group, &proof.admin_chain, None)?;
            if prefix.owner_p != owner_p
                || reply.state != "dissolved"
                || kind != ramflux_crypto::large_group::EnvKind::State.code()
                || group.dissolved_seq != Some(reply.log_seq)
            {
                return Err(host::fail("policy_rejected", "dissolve result binding"));
            }
            return Ok(json!({"state":"dissolved","log_seq":reply.log_seq}));
        }
        let link = proof
            .admin_chain
            .iter()
            .map(|bytes| {
                ramflux_crypto::large_group::AuthorityLink::decode(bytes)
                    .map_err(|e| host::fail("policy_rejected", e.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .find(|link| link.log_seq == reply.log_seq)
            .ok_or_else(|| host::fail("policy_rejected", "owner result authority link"))?;
        let prefix = authority::state(group, &proof.admin_chain, Some(link.previous_hash))?;
        if prefix.owner_p != owner_p
            || link.entry_hash != entry_hash
            || link.appended_at_ms != appended_at
        {
            return Err(host::fail("policy_rejected", "owner result authority binding"));
        }
        project_authority_change(
            store,
            request,
            reply,
            link,
            &Observed { nonce, epoch, appended_at, kind, owner_p },
        )
    }

    pub(super) async fn drain_owner_controls(&self, now_ms: u64) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        expire_outgoing(self.client, &store, now_ms)?;
        expire_owner_queue(self.client, &store, now_ms)?;
        let queued: Vec<g::OwnGroupRequest> = store.read(QUEUE, b"all")?.unwrap_or_default();
        for request in queued {
            self.drain_owner_request(&store, &request, now_ms).await?;
        }
        Ok(())
    }

    async fn drain_owner_request(
        &self,
        store: &Store,
        request: &g::OwnGroupRequest,
        now: u64,
    ) -> Result<(), SdkError> {
        let key = request_key(request)?;
        let operation = format!("own:{}", host::b64(&key));
        // First receipt sets this bound; duplicate delivery and polling cannot extend it.
        let bound = request.deadline_ms;
        let admission = request_admission(self.client, store, request);
        let result = match admission {
            Err(SdkError::InboundRejected(_)) => return remove_request(store, &key),
            Err(SdkError::InboundPending(_)) => {
                if now < bound {
                    return Ok(());
                }
                // Group capability could not be authenticated. No reply is authorized.
                return remove_request(store, &key);
            }
            Err(error) if deferable(&error) => {
                if now < bound {
                    return Ok(());
                }
                Err(host::fail("not_ready", "owner state not ready before admission bound"))
            }
            Err(error) => Err(error),
            Ok(()) => {
                if let Some(reply) = store.read::<g::OwnGroupReply>(DECISIONS, &key)? {
                    return self.finish_owner_request(store, request, &reply, now);
                }
                let existed = ownership::operation_exists(store, &operation)?;
                if now >= request.deadline_ms && !existed {
                    Err(host::fail(
                        "owner_device_unavailable",
                        "owner command expired before execution",
                    ))
                } else {
                    self.authority_command(
                        &request.method,
                        &request_body(request)?,
                        &operation,
                        request.deadline_ms,
                        now,
                    )
                    .await
                }
            }
        };
        let result = if matches!(
            &result,
            Err(SdkError::Mls {
                code: "operation_pending" | "host_unreachable" | "queued" | "catch_up_running",
                ..
            })
        ) {
            if now < bound {
                return Ok(());
            }
            // The authority operation's immutable submission is retained for reconciliation.
            Err(host::fail(
                "not_ready",
                "owner command outcome unresolved at bound; retry operation",
            ))
        } else {
            result
        };
        if let Err(error) = &result
            && !matches!(error, SdkError::Mls { code, .. } if *code != "internal")
        {
            return result.map(|_| ());
        }
        let reply = owner_reply(store, request, &operation, result)?;
        self.finish_owner_request(store, request, &reply, now)
    }

    fn finish_owner_request(
        &self,
        store: &Store,
        request: &g::OwnGroupRequest,
        reply: &g::OwnGroupReply,
        now: u64,
    ) -> Result<(), SdkError> {
        finish_reply(self.client, store, request, reply, now)
    }
}

struct Observed {
    nonce: [u8; 16],
    epoch: u64,
    appended_at: u64,
    kind: u8,
    owner_p: [u8; 32],
}

fn project_authority_change(
    store: &Store,
    request: &g::OwnGroupRequest,
    reply: &g::OwnGroupReply,
    link: ramflux_crypto::large_group::AuthorityLink,
    observed: &Observed,
) -> Result<Value, SdkError> {
    let Observed { nonce, epoch, appended_at, kind, owner_p } = *observed;
    if request.method == "group.role.set" {
        let ramflux_crypto::large_group::AuthorityChange::Role(signed) = link.change else {
            return Err(host::fail("policy_rejected", "role proof kind"));
        };
        let role = ramflux_crypto::large_group::RoleRequest::decode(&signed.body)
            .map_err(|e| host::fail("policy_rejected", e.to_string()))?;
        let observed_role: Option<(String, String)> =
            store.read("rf/lg/authority-observed-role", &nonce)?;
        if reply.state != "committed"
            || kind != ramflux_crypto::large_group::EnvKind::Admin.code()
            || signed.p != owner_p
            || role.operation_nonce != nonce
            || observed_role != Some((request.target_anchor.clone(), request.role.clone()))
            || reply.appended_at != appended_at
        {
            return Err(host::fail("policy_rejected", "role result binding"));
        }
        return Ok(json!({"state":"committed","log_seq":reply.log_seq,"appended_at":appended_at}));
    }
    let ramflux_crypto::large_group::AuthorityChange::Transfer(record) = link.change else {
        return Err(host::fail("policy_rejected", "transfer proof kind"));
    };
    let owner = reply.owner.as_ref().ok_or_else(|| invalid("new owner"))?;
    let previous = reply.previous_owner.as_ref().ok_or_else(|| invalid("previous owner"))?;
    let observed_owners: Option<(Value, Value)> =
        store.read("rf/lg/authority-observed-owners", &nonce)?;
    let named_owner = json!({"anchor":owner.anchor,"device_id":owner.device_id});
    let named_previous = json!({"anchor":previous.anchor,"device_id":previous.device_id});
    if reply.state != "committed"
        || !ownership::transfer_matches(&request.to_anchor, &owner.anchor, &owner.device_id)
        || !request.owner_device.as_ref().is_some_and(|named| {
            named.account_anchor == previous.anchor && named.device_id == previous.device_id
        })
        || observed_owners != Some((named_owner, named_previous))
        || record.body.operation_nonce != nonce
        || record.body.old_owner_p != owner_p
        || kind != ramflux_crypto::large_group::EnvKind::Commit.code()
        || epoch.checked_add(1) != Some(reply.epoch)
    {
        return Err(host::fail("policy_rejected", "transfer result binding"));
    }
    Ok(json!({"state":"committed","log_seq":reply.log_seq,"epoch":reply.epoch,
            "owner":{"anchor":owner.anchor,"device_id":owner.device_id},
            "previous_owner":{"anchor":previous.anchor,"device_id":previous.device_id}}))
}

fn remove_request(store: &Store, key: &[u8; 32]) -> Result<(), SdkError> {
    let mut queue: Vec<g::OwnGroupRequest> = store.read(QUEUE, b"all")?.unwrap_or_default();
    queue.retain(|row| request_key(row).ok().as_ref() != Some(key));
    store.write(QUEUE, b"all", &queue)
}

fn owner_reply(
    store: &Store,
    request: &g::OwnGroupRequest,
    operation: &str,
    result: Result<Value, SdkError>,
) -> Result<g::OwnGroupReply, SdkError> {
    let mut reply = g::OwnGroupReply {
        request: Some(request.clone()),
        state: "failed".to_owned(),
        log_seq: 0,
        epoch: 0,
        owner: None,
        previous_owner: None,
        error_code: String::new(),
        error_detail: String::new(),
        accepted_read_proof: Vec::new(),
        appended_at: 0,
        operation_nonce: Vec::new(),
    };
    match result {
        Ok(value) => {
            value
                .get("state")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("owner result state"))?
                .clone_into(&mut reply.state);
            reply.log_seq = value.get("log_seq").and_then(Value::as_u64).unwrap_or(0);
            reply.epoch = value.get("epoch").and_then(Value::as_u64).unwrap_or(0);
            reply.appended_at = value.get("appended_at").and_then(Value::as_u64).unwrap_or(0);
            let qualified = |field: &str| -> Result<Option<g::OwnGroupOwner>, SdkError> {
                let Some(owner) = value.get(field) else {
                    return Ok(None);
                };
                let anchor = owner
                    .get("anchor")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid("owner anchor"))?;
                let device = owner
                    .get("device_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid("owner device"))?;
                Ok(Some(g::OwnGroupOwner {
                    anchor: anchor.to_owned(),
                    device_id: device.to_owned(),
                }))
            };
            reply.owner = qualified("owner")?;
            reply.previous_owner = qualified("previous_owner")?;
            reply.accepted_read_proof = ownership::operation_proof(store, operation)?;
            reply.operation_nonce = ownership::operation_nonce(store, operation)?;
        }
        Err(error) => {
            reply.error_code = match &error {
                SdkError::Mls { code, .. } => (*code).to_owned(),
                _ => "owner_device_unavailable".to_owned(),
            };
            reply.error_detail = match &error {
                SdkError::Mls { detail, .. } => detail.chars().take(1024).collect(),
                _ => reply.error_code.clone(),
            };
        }
    }
    Ok(reply)
}
