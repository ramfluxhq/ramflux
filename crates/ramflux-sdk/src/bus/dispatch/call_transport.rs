// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Daemon entry for PCM and status on the signed WebRTC voice path.
//!
//! SDP, trickle ICE and restart travel as device-signed call controls. This
//! module does not return a description for an operator to copy.

use ramflux_protocol::{decode_base64url, encode_base64url};
use ramflux_webrtc::{FRAME_BYTES, MAX_FRAME, VoiceTransport, pcm_from_bytes, pcm_to_bytes};
use serde_json::{Value, json};

use crate::bus::protocol::LocalBusFrame;
use crate::client::identity_authority::NativeOperation;
use crate::prelude::*;

#[derive(Clone, Eq, Hash, PartialEq)]
struct SessionKey {
    account: String,
    call_id: String,
}

fn invalid(message: &str) -> SdkError {
    SdkError::LocalBus(format!("voice transport: {message}"))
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
        "call.transport.push_pcm" => push_pcm(account, &key, &request.body).await?,
        "call.transport.push_frame" => push_frame(account, &key, &request.body).await?,
        "call.transport.take_pcm" => take_pcm(account, &key)?,
        "call.transport.status" => status(account, &key).await?,
        "call.transport.close" => close(account, &call_id).await?,
        _ => return Err(invalid("unknown transport method")),
    };
    Ok(local_bus_ok(value))
}

async fn push_pcm(
    account: &LocalBusAccountState,
    key: &SessionKey,
    body: &Value,
) -> Result<Value, SdkError> {
    require_live(account, &key.call_id)?;
    let pcm = decode_exact(required_str(body, "pcm_b64")?, FRAME_BYTES, "pcm")?;
    let frame = pcm_from_bytes(&pcm).map_err(transport_error)?;
    let transport = lookup(account, &key.call_id)?;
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
    let transport = lookup(account, &key.call_id)?;
    let _ = transport.push_frame(&frame).await.map_err(transport_error)?;
    status_of(&transport, &key.call_id)
}

fn take_pcm(account: &LocalBusAccountState, key: &SessionKey) -> Result<Value, SdkError> {
    require_live(account, &key.call_id)?;
    let transport = lookup(account, &key.call_id)?;
    let frame = transport.take_pcm().map_err(transport_error)?;
    let mut value = status_of(&transport, &key.call_id)?;
    let pcm = frame.as_ref().map(pcm_to_bytes);
    value["pcm_b64"] = pcm.map_or(Value::Null, |bytes| Value::String(encode_base64url(bytes)));
    Ok(value)
}

async fn status(account: &LocalBusAccountState, key: &SessionKey) -> Result<Value, SdkError> {
    let call =
        account.client.voice_calls.get(&key.call_id).ok_or_else(|| invalid("call not live"))?;
    if call.row.state == "ended" {
        return Err(invalid("call is not active"));
    }
    if call.media_held || call.row.state != "active" {
        return Err(not_ready());
    }
    let transport = lookup(account, &key.call_id).map_err(|_| not_ready())?;
    transport.refresh_meters().await.map_err(transport_error)?;
    let mut value = status_of(&transport, &key.call_id)?;
    value["pcm"] = account.client.voice_pcm_diagnostics(&key.call_id);
    Ok(value)
}

fn not_ready() -> SdkError {
    SdkError::LocalBusRefused {
        code: "Unavailable".into(),
        message: "voice transport is not ready".into(),
        body: Box::new(json!({"state":"not_ready"})),
    }
}

async fn close(account: &LocalBusAccountState, call_id: &str) -> Result<Value, SdkError> {
    let transport = account.client.voice.take_transport(call_id)?;
    transport.close().await.map_err(transport_error)?;
    Ok(json!({"call_id": call_id, "closed": true}))
}

fn lookup(account: &LocalBusAccountState, call_id: &str) -> Result<VoiceTransport, SdkError> {
    account.client.voice.transport(call_id)
}

fn require_live(account: &LocalBusAccountState, call_id: &str) -> Result<(), SdkError> {
    let call = account.client.voice_calls.get(call_id).ok_or_else(|| invalid("call not live"))?;
    if call.media_held || call.row.state != "active" {
        return Err(invalid("call is not active"));
    }
    Ok(())
}

fn status_of(transport: &VoiceTransport, call_id: &str) -> Result<Value, SdkError> {
    let status = transport.status().map_err(transport_error)?;
    let last = transport.last_frame().map_err(transport_error)?;
    Ok(json!({
        "call_id": call_id,
        "connection": status.connection,
        "pcm_queued": status.pcm_queued,
        "gathering": status.gathering,
        "epoch": status.counters.epoch,
        "send_kid": status.counters.send_kid,
        "target_bitrate_bps": status.counters.target_bitrate_bps,
        "rtp_before_jitter": status.counters.rtp_before_jitter,
        "encoded": status.counters.encoded,
        "sealed": status.counters.sealed,
        "jitter_out": status.counters.jitter_out,
        "decode_failed": status.counters.decode_failed,
        "decoder_unavailable": status.counters.decoder_unavailable,
        "sent": status.counters.sent,
        "authenticated": status.counters.authenticated,
        "decrypted": status.counters.decrypted,
        "decoded": status.counters.decoded,
        "ice": status.ice,
        "ice_rtt_ms": status.counters.ice_rtt_ms,
        "packets_lost": status.counters.packets_lost,
        "rtp_received": status.counters.rtp_received,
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
