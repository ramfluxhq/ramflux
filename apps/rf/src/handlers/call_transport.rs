// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! `rf call transport` commands. They talk to the daemon over the local bus.

use std::io::Read;

use super::{
    CallTransport, CallTransportAction, CallTransportCall, CallTransportFile, CallTransportSdp,
    LocalBusClient, PathBuf, RfError, print_json,
};

const SDP_LIMIT: usize = 64 * 1024;
const PCM_BYTES: usize = 960 * 2;
const FRAME_LIMIT: usize = 2048;

pub(super) async fn handle(
    bus: &mut LocalBusClient,
    command: CallTransport,
) -> Result<(), RfError> {
    match command.action {
        CallTransportAction::Offer(call) => {
            print_json(&request(bus, &call, "call.transport.offer", serde_json::json!({})).await?)
        }
        CallTransportAction::Answer(sdp) => {
            let body = serde_json::json!({"sdp": read_sdp(&sdp.sdp_file)?});
            print_json(&request_sdp(bus, &sdp, "call.transport.answer", body).await?)
        }
        CallTransportAction::Complete(sdp) => {
            let body = serde_json::json!({"sdp": read_sdp(&sdp.sdp_file)?});
            print_json(&request_sdp(bus, &sdp, "call.transport.complete", body).await?)
        }
        CallTransportAction::PushPcm(file) => {
            let pcm = read_exact(&file.file, PCM_BYTES)?;
            let body = serde_json::json!({"pcm_b64": base64(pcm)});
            print_json(&request_file(bus, &file, "call.transport.push_pcm", body).await?)
        }
        CallTransportAction::TakePcm(call) => print_json(
            &request(bus, &call, "call.transport.take_pcm", serde_json::json!({})).await?,
        ),
        CallTransportAction::PushFrame(file) => {
            let frame = read_bounded(&file.file, FRAME_LIMIT)?;
            let body = serde_json::json!({"frame_b64": base64(frame)});
            print_json(&request_file(bus, &file, "call.transport.push_frame", body).await?)
        }
        CallTransportAction::Status(call) => {
            print_json(&request(bus, &call, "call.transport.status", serde_json::json!({})).await?)
        }
        CallTransportAction::Close(call) => {
            print_json(&request(bus, &call, "call.transport.close", serde_json::json!({})).await?)
        }
    }
}

async fn request(
    bus: &mut LocalBusClient,
    call: &CallTransportCall,
    method: &str,
    mut body: serde_json::Value,
) -> Result<serde_json::Value, RfError> {
    body["call_id"] = serde_json::Value::String(call.call.clone());
    Ok(bus.request(Some(call.account.clone()), "call", method, body).await?)
}

async fn request_sdp(
    bus: &mut LocalBusClient,
    sdp: &CallTransportSdp,
    method: &str,
    mut body: serde_json::Value,
) -> Result<serde_json::Value, RfError> {
    body["call_id"] = serde_json::Value::String(sdp.call.clone());
    Ok(bus.request(Some(sdp.account.clone()), "call", method, body).await?)
}

async fn request_file(
    bus: &mut LocalBusClient,
    file: &CallTransportFile,
    method: &str,
    mut body: serde_json::Value,
) -> Result<serde_json::Value, RfError> {
    body["call_id"] = serde_json::Value::String(file.call.clone());
    Ok(bus.request(Some(file.account.clone()), "call", method, body).await?)
}

fn read_sdp(path: &PathBuf) -> Result<String, RfError> {
    let bytes = read_bounded(path, SDP_LIMIT)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| RfError::Message("sdp file is not utf-8".to_owned()))?;
    let trimmed = text.trim();
    if let Some(sdp) = trimmed.strip_prefix('{').and_then(|_| json_sdp(trimmed)) {
        return Ok(sdp);
    }
    if trimmed.is_empty() || trimmed.len() > SDP_LIMIT {
        return Err(RfError::Message("sdp file length".to_owned()));
    }
    Ok(trimmed.to_owned())
}

fn json_sdp(text: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    value.get("sdp").and_then(serde_json::Value::as_str).map(str::to_owned)
}

fn read_exact(path: &PathBuf, len: usize) -> Result<Vec<u8>, RfError> {
    let bytes = read_bounded(path, len)?;
    if bytes.len() != len {
        return Err(RfError::Message(format!("file must be {len} bytes")));
    }
    Ok(bytes)
}

fn read_bounded(path: &PathBuf, limit: usize) -> Result<Vec<u8>, RfError> {
    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::new(file)
        .take(u64::try_from(limit).map_or(0, |len| len.saturating_add(1)));
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(RfError::Message(format!("file exceeds {limit} bytes")));
    }
    Ok(bytes)
}

fn base64(bytes: Vec<u8>) -> String {
    ramflux_protocol::encode_base64url(bytes)
}
