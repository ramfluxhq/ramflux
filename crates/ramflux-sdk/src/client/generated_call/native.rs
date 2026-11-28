// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Lossless typed Call/native bridge. Native signatures and lease consent keep their owners.
use super::{g, refused};
use crate::SdkError;
use ramflux_protocol as n;

const MAX_START_BYTES: usize = 8 * 1024;

fn endpoint(value: &n::CallEndpoint) -> g::CallEndpoint {
    g::CallEndpoint {
        principal_id: value.principal_id.clone(),
        root_public_key: value.root_public_key.clone(),
        device_id: value.device_id.clone(),
    }
}
fn native_endpoint(value: Option<g::CallEndpoint>) -> Result<n::CallEndpoint, SdkError> {
    let value = value.ok_or_else(|| refused("call endpoint missing"))?;
    Ok(n::CallEndpoint {
        principal_id: value.principal_id,
        root_public_key: value.root_public_key,
        device_id: value.device_id,
    })
}
fn consent(value: &n::VoiceLeaseConsent) -> g::VoiceLeaseConsent {
    g::VoiceLeaseConsent {
        scope: Some(g::VoiceAllocationRequest {
            call_id: value.scope.call_id.clone(),
            caller: Some(endpoint(&value.scope.caller)),
            callee: Some(endpoint(&value.scope.callee)),
        }),
        lease_id: value.lease_id.clone(),
        expires_at: value.expires_at,
        signature: value.signature.clone(),
    }
}
fn native_consent(value: g::VoiceLeaseConsent) -> Result<n::VoiceLeaseConsent, SdkError> {
    let scope = value.scope.ok_or_else(|| refused("voice lease scope missing"))?;
    Ok(n::VoiceLeaseConsent {
        scope: n::VoiceAllocationRequest {
            call_id: scope.call_id,
            caller: native_endpoint(scope.caller)?,
            callee: native_endpoint(scope.callee)?,
        },
        lease_id: value.lease_id,
        expires_at: value.expires_at,
        signature: value.signature,
    })
}

pub(crate) fn from_native(value: &n::CallControl) -> Result<g::Call, SdkError> {
    let call_start = value
        .call_start
        .as_ref()
        .map(|start| {
            start.body.validate_shape()?;
            if start.signature.len() > 128 {
                return Err(refused("call Start signature byte budget"));
            }
            Ok::<_, SdkError>(serde_json::to_vec(start)?)
        })
        .transpose()?;
    if call_start.as_ref().is_some_and(|bytes| bytes.len() > MAX_START_BYTES) {
        return Err(refused("call Start byte budget"));
    }
    Ok(g::Call {
        payload: Some(g::call::Payload::Control(g::CallControl {
            schema: value.schema.clone(),
            call_id: value.call_id.clone(),
            conversation_id: value.conversation_id.clone(),
            caller: Some(endpoint(&value.caller)),
            callee: Some(endpoint(&value.callee)),
            sender: Some(endpoint(&value.sender)),
            seq: value.seq,
            created_at: value.created_at,
            body: Some(g::CallAction { value: Some(action(&value.body)) }),
            signature: value.signature.clone(),
            call_ref: value.call_ref.clone(),
            call_start,
        })),
    })
}

pub(crate) fn to_native(value: g::Call) -> Result<n::CallControl, SdkError> {
    super::validate_generated_call(&value)?;
    let Some(g::call::Payload::Control(control)) = value.payload else {
        return Err(refused("call control missing"));
    };
    let action =
        control.body.and_then(|body| body.value).ok_or_else(|| refused("call action missing"))?;
    Ok(n::CallControl {
        schema: control.schema,
        call_id: control.call_id,
        conversation_id: control.conversation_id,
        caller: native_endpoint(control.caller)?,
        callee: native_endpoint(control.callee)?,
        sender: native_endpoint(control.sender)?,
        seq: control.seq,
        created_at: control.created_at,
        body: native_action(action)?,
        signature: control.signature,
        call_ref: control.call_ref,
        call_start: control.call_start.as_deref().map(decode_start).transpose()?,
    })
}

fn decode_start(bytes: &[u8]) -> Result<n::SignedCallIntentV1, SdkError> {
    if bytes.len() > MAX_START_BYTES {
        return Err(refused("call Start byte budget"));
    }
    Ok(n::parse_signed_call_intent_v1(bytes)?)
}

fn offer(value: &n::VideoOffer) -> g::CallVideoOffer {
    g::CallVideoOffer {
        version: value.version,
        codec: value.codec.clone(),
        profile: value.profile.clone(),
        max_rung: value.max_rung,
        packet_format: value.packet_format,
        receive_enabled: value.receive_enabled,
    }
}
fn native_offer(value: g::CallVideoOffer) -> n::VideoOffer {
    n::VideoOffer {
        version: value.version,
        codec: value.codec,
        profile: value.profile,
        max_rung: value.max_rung,
        packet_format: value.packet_format,
        receive_enabled: value.receive_enabled,
    }
}
fn selection(value: &n::VideoSelection) -> g::CallVideoSelection {
    g::CallVideoSelection {
        version: value.version,
        accepted: value.accepted,
        codec: value.codec.clone(),
        profile: value.profile.clone(),
        max_rung: value.max_rung,
        packet_format: value.packet_format,
        receive_enabled: value.receive_enabled,
    }
}
fn native_selection(value: g::CallVideoSelection) -> n::VideoSelection {
    n::VideoSelection {
        version: value.version,
        accepted: value.accepted,
        codec: value.codec,
        profile: value.profile,
        max_rung: value.max_rung,
        packet_format: value.packet_format,
        receive_enabled: value.receive_enabled,
    }
}

fn action(value: &n::CallAction) -> g::call_action::Value {
    use g::call_action::Value as G;
    use n::CallAction as N;
    match value {
        N::Invite { video_offer } => {
            G::Invite(g::CallActionInvite { video_offer: video_offer.as_ref().map(offer) })
        }
        N::Ringing => G::Ringing(g::CallActionRinging {}),
        N::Answer { video_selection } => G::Answer(g::CallActionAnswer {
            video_selection: video_selection.as_ref().map(selection),
        }),
        N::VideoTrack { revision, enabled, max_rung } => G::VideoTrack(g::CallActionVideoTrack {
            revision: *revision,
            enabled: *enabled,
            max_rung: *max_rung,
        }),
        N::Ack { allocation } => G::Ack(g::CallActionAck {
            allocation: Some(g::VoicePeerAllocation {
                lease_id: allocation.lease_id.clone(),
                endpoint: allocation.endpoint.clone(),
                expires_at: allocation.expires_at,
                hard_expires_at: allocation.hard_expires_at,
            }),
        }),
        N::Ready { consent: value } => {
            G::Ready(g::CallActionReady { consent: Some(consent(value)) })
        }
        N::Reject => G::Reject(g::CallActionReject {}),
        N::Busy => G::Busy(g::CallActionBusy {}),
        N::Hangup => G::Hangup(g::CallActionHangup {}),
        N::Timeout => G::Timeout(g::CallActionTimeout {}),
        N::Failed => G::Failed(g::CallActionFailed {}),
        N::AnsweredElsewhere => G::AnsweredElsewhere(g::CallActionAnsweredElsewhere {}),
        N::Sdp { generation, sdp_type, sdp, fingerprint } => G::Sdp(g::CallActionSdp {
            generation: *generation,
            sdp_type: sdp_type.clone(),
            sdp: sdp.clone(),
            fingerprint: fingerprint.clone(),
        }),
        N::Ice { generation, mid, mline_index, candidate } => G::Ice(g::CallActionIce {
            generation: *generation,
            mid: mid.clone(),
            mline_index: *mline_index,
            candidate: candidate.clone(),
        }),
        N::Restart { generation } => G::Restart(g::CallActionRestart { generation: *generation }),
    }
}

fn native_action(value: g::call_action::Value) -> Result<n::CallAction, SdkError> {
    use g::call_action::Value as G;
    use n::CallAction as N;
    Ok(match value {
        G::Invite(value) => {
            N::Invite { video_offer: value.video_offer.map(native_offer) }
        }
        G::Ringing(_) => N::Ringing,
        G::Answer(value) => {
            N::Answer { video_selection: value.video_selection.map(native_selection) }
        }
        G::VideoTrack(value) => N::VideoTrack {
            revision: value.revision,
            enabled: value.enabled,
            max_rung: value.max_rung,
        },
        G::Ack(value) => {
            let allocation = value.allocation.ok_or_else(|| refused("voice allocation missing"))?;
            N::Ack {
                allocation: Box::new(n::VoicePeerAllocation {
                    lease_id: allocation.lease_id,
                    endpoint: allocation.endpoint,
                    expires_at: allocation.expires_at,
                    hard_expires_at: allocation.hard_expires_at,
                }),
            }
        }
        G::Ready(value) => N::Ready {
            consent: Box::new(native_consent(
                value.consent.ok_or_else(|| refused("voice consent missing"))?,
            )?),
        },
        G::Reject(_) => N::Reject,
        G::Busy(_) => N::Busy,
        G::Hangup(_) => N::Hangup,
        G::Timeout(_) => N::Timeout,
        G::Failed(_) => N::Failed,
        G::AnsweredElsewhere(_) => N::AnsweredElsewhere,
        G::Sdp(value) => N::Sdp {
            generation: value.generation,
            sdp_type: value.sdp_type,
            sdp: value.sdp,
            fingerprint: value.fingerprint,
        },
        G::Ice(value) => N::Ice {
            generation: value.generation,
            mid: value.mid,
            mline_index: value.mline_index,
            candidate: value.candidate,
        },
        G::Restart(value) => N::Restart { generation: value.generation },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_start_refuses_oversize_and_malformed_proof_before_projection() {
        for proof in [vec![b' '; MAX_START_BYTES + 1], b"{}".to_vec()] {
            let endpoint = g::CallEndpoint {
                principal_id: "caller".into(),
                root_public_key: "root".into(),
                device_id: "device".into(),
            };
            let call = g::Call {
                payload: Some(g::call::Payload::Control(g::CallControl {
                    schema: "ramflux.call.control.v1".into(),
                    call_id: "call".into(),
                    conversation_id: "direct".into(),
                    caller: Some(endpoint.clone()),
                    callee: Some(g::CallEndpoint {
                        principal_id: "callee".into(),
                        ..endpoint.clone()
                    }),
                    sender: Some(endpoint),
                    seq: 1,
                    created_at: 1,
                    body: Some(g::CallAction {
                        value: Some(g::call_action::Value::Ringing(g::CallActionRinging {})),
                    }),
                    signature: "signature".into(),
                    call_ref: Some("reference".into()),
                    call_start: Some(proof),
                })),
            };
            assert!(to_native(call).is_err(), "invalid Start proof reached native projection");
        }
    }
}
