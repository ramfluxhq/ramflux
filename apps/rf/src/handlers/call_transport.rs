// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! `rf call transport` commands. They talk to the daemon over the local bus.

use std::io::Read;

use super::{
    CallTransport, CallTransportAction, CallTransportCall, CallTransportFile, LocalBusClient,
    PathBuf, RfError, print_json,
};

const PCM_BYTES: usize = 960 * 2;
const FRAME_LIMIT: usize = 2048;

pub(super) async fn handle(
    bus: &mut LocalBusClient,
    command: CallTransport,
) -> Result<(), RfError> {
    match command.action {
        CallTransportAction::Offer(_)
        | CallTransportAction::Answer(_)
        | CallTransportAction::Complete(_) => {
            Err(RfError::Message("sdp is carried by the signed call control".into()))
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

async fn request_file(
    bus: &mut LocalBusClient,
    file: &CallTransportFile,
    method: &str,
    mut body: serde_json::Value,
) -> Result<serde_json::Value, RfError> {
    body["call_id"] = serde_json::Value::String(file.call.clone());
    Ok(bus.request(Some(file.account.clone()), "call", method, body).await?)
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
