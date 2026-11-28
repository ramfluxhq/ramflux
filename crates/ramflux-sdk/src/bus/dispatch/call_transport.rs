// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Daemon entry for the WebRTC voice transport.
//!
//! SDP is not a call-control field. The offer and the answer travel through this
//! authenticated local bus, which is the smallest existing path that can carry
//! them until W-VOICE owns the signaling wire. Host addresses inside an SDP are
//! returned only to that caller and are not logged.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use ramflux_protocol::{decode_base64url, encode_base64url};
use ramflux_webrtc::{
    CallMaterial, FRAME_BYTES, MAX_FRAME, MAX_SDP, TransportConfig, VoiceTransport, pcm_from_bytes,
    pcm_to_bytes,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::bus::protocol::LocalBusFrame;
use crate::client::identity_authority::NativeOperation;
use crate::mls::MlsRuntime;
use crate::mls::order::{ConvStore, Scope};
use crate::prelude::*;

const MAX_SESSIONS: usize = 4;

#[derive(Clone, Eq, Hash, PartialEq)]
struct SessionKey {
    account: String,
    call_id: String,
}

fn invalid(message: &str) -> SdkError {
    SdkError::LocalBus(format!("voice transport: {message}"))
}

fn sessions()
-> Result<std::sync::MutexGuard<'static, HashMap<SessionKey, VoiceTransport>>, SdkError> {
    static SESSIONS: OnceLock<Mutex<HashMap<SessionKey, VoiceTransport>>> = OnceLock::new();
    SESSIONS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| invalid("session lock poisoned"))
}

pub(super) async fn dispatch(
    account: &mut LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    account.client.require_native_operation(
        &account.client.owned_device_identity()?,
        NativeOperation::Call,
    )?;
    let account_id = request_account_id(request)?.to_owned();
    let call_id = required_id(&request.body, "call_id")?;
    let key = SessionKey { account: account_id, call_id: call_id.clone() };
    let value = match request.method.as_str() {
        "call.transport.offer" => offer(account, &key).await?,
        "call.transport.answer" => answer(account, &key, &request.body).await?,
        "call.transport.complete" => complete(&key, &request.body).await?,
        "call.transport.push_pcm" => push_pcm(account, &key, &request.body).await?,
        "call.transport.push_frame" => push_frame(account, &key, &request.body).await?,
        "call.transport.take_pcm" => take_pcm(account, &key)?,
        "call.transport.status" => status(account, &key)?,
        "call.transport.close" => close(&key).await?,
        _ => return Err(invalid("unknown transport method")),
    };
    Ok(local_bus_ok(value))
}

async fn offer(account: &LocalBusAccountState, key: &SessionKey) -> Result<Value, SdkError> {
    let material = load_material(account, &key.call_id)?;
    let config = TransportConfig::default();
    let (transport, description) =
        VoiceTransport::offer(&material, &config).await.map_err(transport_error)?;
    insert(key, transport)?;
    Ok(description_json(&key.call_id, &description, material_fields(&material)?))
}

async fn answer(
    account: &LocalBusAccountState,
    key: &SessionKey,
    body: &Value,
) -> Result<Value, SdkError> {
    let sdp = required_sdp(body)?;
    let material = load_material(account, &key.call_id)?;
    let (transport, description) =
        VoiceTransport::answer(&material, &TransportConfig::default(), &sdp)
            .await
            .map_err(transport_error)?;
    insert(key, transport)?;
    Ok(description_json(&key.call_id, &description, material_fields(&material)?))
}

async fn complete(key: &SessionKey, body: &Value) -> Result<Value, SdkError> {
    let sdp = required_sdp(body)?;
    let transport = lookup(key)?;
    transport.complete(&sdp).await.map_err(transport_error)?;
    status_of(&transport, &key.call_id)
}

async fn push_pcm(
    account: &LocalBusAccountState,
    key: &SessionKey,
    body: &Value,
) -> Result<Value, SdkError> {
    require_live(account, &key.call_id)?;
    let pcm = decode_exact(required_str(body, "pcm_b64")?, FRAME_BYTES, "pcm")?;
    let frame = pcm_from_bytes(&pcm).map_err(transport_error)?;
    let transport = lookup(key)?;
    let _ = transport.push_pcm(&frame).await.map_err(transport_error)?;
    status_of(&transport, &key.call_id)
}

async fn push_frame(
    account: &LocalBusAccountState,
    key: &SessionKey,
    body: &Value,
) -> Result<Value, SdkError> {
    require_live(account, &key.call_id)?;
    let frame = decode_exact(required_str(body, "frame_b64")?, MAX_FRAME, "frame")?;
    if frame.is_empty() {
        return Err(invalid("sealed frame is empty"));
    }
    let transport = lookup(key)?;
    let _ = transport.push_frame(&frame).await.map_err(transport_error)?;
    status_of(&transport, &key.call_id)
}

fn take_pcm(account: &LocalBusAccountState, key: &SessionKey) -> Result<Value, SdkError> {
    require_live(account, &key.call_id)?;
    let transport = lookup(key)?;
    let frame = transport.take_pcm().map_err(transport_error)?;
    let mut value = status_of(&transport, &key.call_id)?;
    let pcm = frame.as_ref().map(pcm_to_bytes);
    value["pcm_b64"] =
        pcm.map_or(Value::Null, |bytes| Value::String(encode_base64url(bytes)));
    Ok(value)
}

fn status(account: &LocalBusAccountState, key: &SessionKey) -> Result<Value, SdkError> {
    require_live(account, &key.call_id)?;
    status_of(&lookup(key)?, &key.call_id)
}

async fn close(key: &SessionKey) -> Result<Value, SdkError> {
    let transport = {
        let mut map = sessions()?;
        map.remove(key).ok_or_else(|| invalid("voice transport is not open"))?
    };
    transport.close().await.map_err(transport_error)?;
    Ok(json!({"call_id": key.call_id, "closed": true}))
}

fn insert(key: &SessionKey, transport: VoiceTransport) -> Result<(), SdkError> {
    let mut map = sessions()?;
    if map.contains_key(key) {
        return Err(invalid("voice transport is already open"));
    }
    if map.len() >= MAX_SESSIONS {
        return Err(invalid("voice transport session cap"));
    }
    let _ = map.insert(key.clone(), transport);
    Ok(())
}

fn lookup(key: &SessionKey) -> Result<VoiceTransport, SdkError> {
    sessions()?.get(key).cloned().ok_or_else(|| invalid("voice transport is not open"))
}

fn require_live(account: &LocalBusAccountState, call_id: &str) -> Result<(), SdkError> {
    let call = account.client.voice_calls.get(call_id).ok_or_else(|| invalid("call not live"))?;
    if call.media_held || call.row.state != "active" {
        return Err(invalid("call is not active"));
    }
    Ok(())
}

fn load_material(account: &LocalBusAccountState, call_id: &str) -> Result<CallMaterial, SdkError> {
    let peer = {
        let live =
            account.client.voice_calls.get(call_id).ok_or_else(|| invalid("call not live"))?;
        if live.media_held || live.row.state != "active" {
            return Err(invalid("call is not active"));
        }
        let host = live.local.clone();
        if host == live.caller { live.callee.clone() } else { live.caller.clone() }
    };
    let own = account.client.own_account_anchor()?;
    let peer_anchor = crate::identity_root_public_key_commitment(&peer.root_public_key)?;
    let scope = Scope::dm(&own, &peer_anchor)?;
    let runtime = MlsRuntime::open_for(&account.client, &[&peer_anchor])?;
    let state = ConvStore::new(runtime.mls().kv())
        .get(&scope.conversation_id)?
        .ok_or_else(|| invalid("conversation has no MLS group"))?;
    if state.removed {
        return Err(invalid("local device was removed from the call group"));
    }
    let keying = runtime.mls().call_keying(&state.group_id, call_id)?;
    let mut base_key = Zeroizing::new([0_u8; 32]);
    base_key.copy_from_slice(keying.base_key.as_ref());
    Ok(CallMaterial {
        epoch: keying.epoch,
        own_leaf: keying.own_leaf,
        base_key,
        member_leaves: keying.members.iter().map(|member| member.leaf).collect(),
    })
}

fn material_fields(material: &CallMaterial) -> Result<(u64, u64), SdkError> {
    let kid = ramflux_webrtc::audio_kid(material.own_leaf, material.epoch)
        .map_err(|_| invalid("leaf does not fit the call key id"))?;
    Ok((material.epoch, kid))
}

fn description_json(
    call_id: &str,
    description: &ramflux_webrtc::SessionDescription,
    fields: (u64, u64),
) -> Value {
    json!({
        "call_id": call_id,
        "sdp_type": description.sdp_type,
        "sdp": description.sdp,
        "epoch": fields.0,
        "send_kid": fields.1,
    })
}

fn status_of(transport: &VoiceTransport, call_id: &str) -> Result<Value, SdkError> {
    let status = transport.status().map_err(transport_error)?;
    let last = transport.last_frame().map_err(transport_error)?;
    Ok(json!({
        "call_id": call_id,
        "connection": status.connection,
        "gathering": status.gathering,
        "epoch": status.counters.epoch,
        "send_kid": status.counters.send_kid,
        "target_bitrate_bps": status.counters.target_bitrate_bps,
        "sent": status.counters.sent,
        "authenticated": status.counters.authenticated,
        "decoded": status.counters.decoded,
        "auth_failed": status.counters.auth_failed,
        "replay_rejected": status.counters.replay_rejected,
        "unknown_kid": status.counters.unknown_kid,
        "concealed": status.counters.concealed,
        "overflow": status.counters.overflow,
        "last_sent_frame_b64": last.map(encode_base64url),
    }))
}

fn required_id(body: &Value, key: &str) -> Result<String, SdkError> {
    let value = required_str(body, key)?;
    if value.len() > 512 {
        return Err(invalid("call id length"));
    }
    Ok(value.to_owned())
}

fn required_str<'a>(body: &'a Value, key: &str) -> Result<&'a str, SdkError> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid("missing argument"))
}

fn required_sdp(body: &Value) -> Result<String, SdkError> {
    let value = required_str(body, "sdp")?;
    if value.len() > MAX_SDP {
        return Err(invalid("sdp length"));
    }
    Ok(value.to_owned())
}

fn decode_exact(encoded: &str, max: usize, what: &str) -> Result<Vec<u8>, SdkError> {
    if encoded.len() > max.saturating_mul(2) {
        return Err(invalid(what));
    }
    let bytes = decode_base64url(encoded).map_err(|_| invalid(what))?;
    if bytes.len() > max {
        return Err(invalid(what));
    }
    Ok(bytes)
}

fn transport_error(error: ramflux_webrtc::Error) -> SdkError {
    match error {
        ramflux_webrtc::Error::Rejected(reason) => invalid(reason),
        other => {
            let text = redact(&other.to_string());
            invalid(&text)
        }
    }
}

fn redact(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("candidate")
            || lower.contains("fingerprint")
            || lower.contains("ice-ufrag")
            || lower.contains("ice-pwd")
        {
            continue;
        }
        if out.len().saturating_add(line.len()) > 180 {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(line.trim());
    }
    if out.is_empty() { "voice transport failed".to_owned() } else { out }
}
