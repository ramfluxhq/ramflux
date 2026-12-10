// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local encoded-video adapter over the same owner-fenced handle as the C exports.
//! Access units use the existing bounded JSON/base64url local-bus framing.

use super::InProcessMediaControl;
use crate::client::call::media_contract::decimal;
use crate::{LocalBusFrame, SdkError};
use ramflux_media::video::access_unit::{self, AccessUnit, MAX_AU_BYTES};
use ramflux_protocol::{decode_base64url, encode_base64url};
use ramflux_webrtc::video::{FrameRefusal, VideoFrame};
use serde::Deserialize;
use serde_json::{Value, json};

const TEXT_MAX: usize = 256;
const MAX_ENCODED: usize = MAX_AU_BYTES.div_ceil(3) * 4;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u32,
    #[serde(deserialize_with = "decimal")]
    frame_id: u64,
    #[serde(deserialize_with = "decimal")]
    pts_us: u64,
    track_revision: u32,
    config_revision: u32,
    rotation: u16,
    flags: u16,
    reserved: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    call_id: String,
    frame: Header,
    au_base64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Take {
    call_id: String,
    capacity: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    call_id: String,
}

pub(crate) fn handles(method: &str) -> bool {
    matches!(
        method,
        "call.transport.video_submit" | "call.transport.video_take" | "call.transport.video_status"
    )
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= TEXT_MAX && !value.chars().any(char::is_control)
}

/// The native result belongs to the video operation, rather than the JSON carrier.
fn result(code: i32) -> Value {
    json!({"code":code})
}

pub(crate) const fn refusal_code(reason: FrameRefusal) -> i32 {
    match reason {
        FrameRefusal::Dropped => 32,
        FrameRefusal::KeyframeNeeded => 33,
        FrameRefusal::TooFast => 34,
        FrameRefusal::InvalidFrame => 35,
        FrameRefusal::NotEnabled => 36,
        FrameRefusal::HandleClosed => 37,
        FrameRefusal::Busy => 38,
        FrameRefusal::BandwidthLimited => 39,
        FrameRefusal::BufferTooSmall => 1,
    }
}

fn refusal(reason: FrameRefusal) -> Value {
    result(refusal_code(reason))
}

pub(crate) fn dispatch(
    control: Option<&InProcessMediaControl>,
    request: &LocalBusFrame,
) -> Result<Value, SdkError> {
    let account = super::super::io::request_account_id(request)?;
    if !valid_text(account) {
        return Ok(result(1));
    }
    let value = match request.method.as_str() {
        "call.transport.video_submit" => submit(control, account, &request.body),
        "call.transport.video_take" => take(control, account, &request.body),
        "call.transport.video_status" => status(control, account, &request.body),
        _ => return Err(SdkError::LocalBus("unknown video method".into())),
    };
    Ok(value)
}

fn submit(control: Option<&InProcessMediaControl>, account: &str, body: &Value) -> Value {
    let Ok(body) = serde_json::from_value::<Submit>(body.clone()) else {
        return result(1);
    };
    if !valid_text(&body.call_id) || body.frame.version != 1 {
        return result(1);
    }
    let frame = body.frame;
    if frame.rotation > 3 || frame.flags & !3 != 0 || frame.reserved != 0 {
        return refusal(FrameRefusal::InvalidFrame);
    }
    if body.au_base64.is_empty() || body.au_base64.len() > MAX_ENCODED {
        return result(1);
    }
    let Ok(data) = decode_base64url(&body.au_base64) else {
        return result(1);
    };
    if data.is_empty() || data.len() > MAX_AU_BYTES {
        return result(1);
    }
    if access_unit::validate_avcc(&data).is_err() {
        return refusal(FrameRefusal::InvalidFrame);
    }
    let Ok(rotation) = u8::try_from(frame.rotation) else {
        return refusal(FrameRefusal::InvalidFrame);
    };
    let Some(control) = control else {
        return refusal(FrameRefusal::NotEnabled);
    };
    let unit = AccessUnit {
        frame_id: frame.frame_id,
        pts_us: frame.pts_us,
        track_revision: frame.track_revision,
        config_revision: frame.config_revision,
        rotation,
        idr: frame.flags & 1 != 0,
        config: frame.flags & 2 != 0,
        data,
    };
    match control.submit_video(account, &body.call_id, unit) {
        Ok(()) => result(0),
        Err(reason) => refusal(reason),
    }
}

fn take(control: Option<&InProcessMediaControl>, account: &str, body: &Value) -> Value {
    let Ok(body) = serde_json::from_value::<Take>(body.clone()) else {
        return result(1);
    };
    if !valid_text(&body.call_id) || body.capacity > MAX_AU_BYTES {
        return result(1);
    }
    let Some(control) = control else {
        return refusal(FrameRefusal::NotEnabled);
    };
    match control.take_video(account, &body.call_id, body.capacity) {
        Ok(None) => json!({"code":0,"written":0,"frame":null,"au_base64":""}),
        Ok(Some(frame)) => taken(&frame),
        Err(reason) => json!({"code":refusal_code(reason),"written":0}),
    }
}

fn taken(frame: &VideoFrame) -> Value {
    let header = &frame.metadata;
    json!({"code":0,"written":frame.avcc.len(),"au_base64":encode_base64url(&frame.avcc),
        "frame":{"version":1,"frame_id":header.frame_id.to_string(),
        "pts_us":header.pts_us.to_string(),"track_revision":header.track_revision,
        "config_revision":header.config_revision,"rotation":header.rotation,
        "flags":header.flags,"reserved":0}})
}

fn status(control: Option<&InProcessMediaControl>, account: &str, body: &Value) -> Value {
    let Ok(body) = serde_json::from_value::<Status>(body.clone()) else {
        return result(1);
    };
    if !valid_text(&body.call_id) {
        return result(1);
    }
    let Some(control) = control else {
        return refusal(FrameRefusal::NotEnabled);
    };
    match control.video_status(account, &body.call_id) {
        Ok(status) => json!({"code":0,"video_target_bps":status.target_bps,
            "keyframe_request_revision":status.request_revision,
            "keyframe_ack_revision":status.ack_revision}),
        Err(reason) => refusal(reason),
    }
}
