// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! State, replay and device-selection regressions independent of transport timing.
use super::*;
use crate::client::call::state::LiveCall;
use ramflux_protocol::{CallAction, VoiceCallFailureReason};
fn endpoint(principal: &str, device: &str) -> CallEndpoint {
    CallEndpoint {
        principal_id: principal.into(),
        device_id: device.into(),
        root_public_key: format!("root-{principal}"),
    }
}
// State/key tests start after the transport layer has verified its correlated decision.
fn outgoing() -> Result<LiveCall, SdkError> {
    let mut call = LiveCall::outgoing(
        ramflux_protocol::encode_base64url([7; 16]),
        "thread".into(),
        endpoint("alice", "a1"),
        vec![endpoint("bob", "b1"), endpoint("bob", "b2")],
        false,
        100,
    )?;
    assert!(call.media_held, "new outgoing calls must start held");
    call.allow_media();
    Ok(call)
}
fn resolved_incoming(
    control: &ramflux_protocol::CallControl,
    local: CallEndpoint,
    now: i64,
) -> Result<LiveCall, SdkError> {
    let mut call = LiveCall::incoming(control, local, now)?;
    assert!(call.media_held, "new incoming calls must start held");
    call.allow_media();
    Ok(call)
}
#[test]
fn first_answer_wins_and_other_devices_do_not_replace_it() -> Result<(), SdkError> {
    let mut origin = outgoing()?;
    let mut first = resolved_incoming(&origin.pending[0], endpoint("bob", "b1"), 100)?;
    let mut second = resolved_incoming(&origin.pending[1], endpoint("bob", "b2"), 100)?;
    origin.pending.clear();
    first.pending.clear();
    second.pending.clear();
    first.answer(101)?;
    second.answer(101)?;
    let answer = first.pending.pop().ok_or_else(|| invalid("test answer missing"))?;
    assert!(origin.apply(&answer, 102)?, "the first answer selects the callee");
    let alternative = second.pending.pop().ok_or_else(|| invalid("test answer missing"))?;
    assert!(
        !origin.apply(&alternative, 102)?,
        "a later sibling answer does not replace the winner"
    );
    assert_eq!(origin.callee.device_id, "b1", "the first answering device stays selected");
    assert_eq!(origin.row.state, "active", "the selected answer makes the call active");
    let loser = origin
        .pending
        .iter()
        .find(|c| c.callee.device_id == "b2")
        .ok_or_else(|| invalid("test loser missing"))?;
    second.apply(loser, 102)?;
    assert_eq!(second.row.end_reason.as_deref(), Some("answered_elsewhere"));
    assert_eq!(first.row.state, "active", "the answering device is active without a relay lease");
    Ok(())
}
#[test]
fn replay_cross_call_and_uninvited_endpoint_cannot_mutate_call() -> Result<(), SdkError> {
    let mut origin = outgoing()?;
    let mut peer = resolved_incoming(&origin.pending[0], endpoint("bob", "b1"), 100)?;
    let ringing = peer.pending.pop().ok_or_else(|| invalid("test ringing missing"))?;
    origin.apply(&ringing, 100)?;
    assert!(origin.clone().apply(&ringing, 100).is_err());
    let before = origin.row.clone();
    for mode in 0..4 {
        let mut forged = ringing.clone();
        forged.seq += 1;
        match mode {
            0 => forged.call_id.push('x'),
            1 => forged.conversation_id.push('x'),
            2 => forged.sender.root_public_key.push('x'),
            _ => forged.callee.device_id.push('x'),
        }
        assert!(origin.clone().apply(&forged, 101).is_err());
    }
    assert_eq!(origin.row, before);
    Ok(())
}
#[test]
fn unanswered_call_expires_at_forty_five_seconds_and_wipes_media_keys() -> Result<(), SdkError> {
    let mut call = outgoing()?;
    assert!(!call.expire(144)?);
    assert!(call.expire(145)?);
    assert_eq!(call.row.end_reason.as_deref(), Some("timeout"));
    assert!(!call.expire(146)?);
    assert!(resolved_incoming(&outgoing()?.pending[0], endpoint("bob", "b1"), 146).is_err());
    Ok(())
}
#[test]
fn a_siblings_rejection_does_not_cancel_another_ringing_device() -> Result<(), SdkError> {
    let mut call = outgoing()?;
    let mut first = resolved_incoming(&call.pending[0], endpoint("bob", "b1"), 100)?;
    first.pending.clear();
    first.end(true, 101)?;
    call.apply(&first.pending[0], 101)?;
    assert_eq!(call.row.state, "outgoing_ringing");
    assert_eq!(call.invited.len(), 1);
    Ok(())
}

#[test]
fn a_future_dated_invite_cannot_extend_the_local_ring_timer() -> Result<(), SdkError> {
    let origin = outgoing()?;
    let mut invite = origin.pending[0].clone();
    invite.created_at = 130;
    let mut recipient = resolved_incoming(&invite, endpoint("bob", "b1"), 100)?;
    assert!(!recipient.expire(144)?);
    assert!(recipient.expire(145)?);
    assert_eq!(recipient.row.end_reason.as_deref(), Some("missed"));
    invite.created_at = 161;
    assert!(resolved_incoming(&invite, endpoint("bob", "b1"), 100).is_err());
    Ok(())
}
#[test]
fn a_late_answer_times_out_instead_of_selecting_a_key_or_claiming_another_winner()
-> Result<(), SdkError> {
    let mut origin = outgoing()?;
    let mut recipient = resolved_incoming(&origin.pending[0], endpoint("bob", "b1"), 100)?;
    recipient.pending.clear();
    recipient.answer(144)?;
    assert!(!origin.apply(&recipient.pending[0], 145)?);
    assert_eq!(origin.row.end_reason.as_deref(), Some("timeout"));
    assert!(!origin.pending.iter().any(|c| matches!(c.body, CallAction::AnsweredElsewhere)));
    Ok(())
}
#[test]
fn a_selected_device_cannot_replace_an_active_key_with_a_second_answer() -> Result<(), SdkError> {
    let mut origin = outgoing()?;
    let mut recipient = resolved_incoming(&origin.pending[0], endpoint("bob", "b1"), 100)?;
    recipient.pending.clear();
    recipient.answer(101)?;
    let mut answer = recipient.pending[0].clone();
    origin.apply(&answer, 101)?;
    answer.seq += 1;
    assert!(origin.apply(&answer, 103).is_err());
    assert_eq!(origin.row.state, "active");
    Ok(())
}
#[test]
fn a_busy_callee_sends_a_terminal_control_and_never_keeps_media_keys() -> Result<(), SdkError> {
    let origin = outgoing()?;
    let mut recipient = resolved_incoming(&origin.pending[0], endpoint("bob", "b1"), 100)?;
    recipient.busy(101)?;
    assert_eq!(recipient.row.end_reason.as_deref(), Some("busy"));
    assert_eq!(recipient.pending.len(), 1);
    assert!(matches!(recipient.pending[0].body, CallAction::Busy));
    Ok(())
}

#[test]
fn a_peer_failure_is_not_attributed_as_a_local_failure() -> Result<(), SdkError> {
    let mut origin = outgoing()?;
    let mut recipient = resolved_incoming(&origin.pending[0], endpoint("bob", "b1"), 100)?;
    recipient.fail(ramflux_protocol::VoiceCallFailureReason::RelayUnavailable, 101)?;
    let failed = recipient
        .pending
        .iter()
        .find(|control| matches!(control.body, CallAction::Failed))
        .ok_or_else(|| invalid("failed control missing"))?;
    origin.apply(failed, 101)?;
    assert_eq!(origin.row.end_reason.as_deref(), Some("failed"));
    assert_eq!(origin.row.failure_reason, None);
    assert_eq!(
        origin.row.peer_reason,
        Some(ramflux_protocol::VoiceCallFailureReason::SignalingUnavailable)
    );
    assert_eq!(
        recipient.row.failure_reason,
        Some(ramflux_protocol::VoiceCallFailureReason::RelayUnavailable)
    );
    assert_eq!(recipient.row.peer_reason, None);
    Ok(())
}

fn active_pair() -> Result<(LiveCall, LiveCall), SdkError> {
    let mut origin = outgoing()?;
    let mut callee = resolved_incoming(&origin.pending[0], origin.callee.clone(), 100)?;
    callee.pending.clear();
    callee.answer(101)?;
    origin.apply(&callee.pending[0], 101)?;
    Ok((origin, callee))
}

#[test]
fn active_callee_waits_for_pending_hangup_after_relay_refusal() -> Result<(), SdkError> {
    let (mut origin, mut callee) = active_pair()?;
    origin.end(false, 120)?;
    callee.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, 121)?;
    assert_eq!(callee.row.state, "active");
    assert!(callee.media_lost());
    assert!(!callee.expire_media(130)?);
    callee.apply(&origin.pending[0], 199)?;
    assert_eq!(callee.row.end_reason.as_deref(), Some("completed"));
    assert_eq!(callee.row.failure_reason, None);
    assert!(!callee.expire_media(201)?);
    Ok(())
}

#[test]
fn refused_callee_without_hangup_fails_at_original_lease_expiry() -> Result<(), SdkError> {
    let (_, mut callee) = active_pair()?;
    callee.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, 121)?;
    // A later refusal does not move the original deadline.
    callee.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, 125)?;
    assert!(callee.media_lost());
    assert!(!callee.expire_media(130)?);
    assert!(callee.expire_media(131)?);
    assert_eq!(callee.row.end_reason.as_deref(), Some("failed"));
    assert_eq!(callee.row.failure_reason, Some(VoiceCallFailureReason::RelayUnavailable));
    assert!(callee.pending.iter().any(|c| matches!(c.body, CallAction::Failed)));
    Ok(())
}

#[test]
fn connecting_endpoints_and_authority_refusals_still_fail_immediately() -> Result<(), SdkError> {
    let (mut origin, mut callee) = active_pair()?;
    origin.row.state = "connecting".into();
    origin.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, 121)?;
    assert_eq!(origin.row.end_reason.as_deref(), Some("failed"));
    callee.row.state = "connecting".into();
    callee.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, 121)?;
    assert_eq!(callee.row.end_reason.as_deref(), Some("failed"));
    let (_, mut callee) = active_pair()?;
    callee.relay_unavailable(VoiceCallFailureReason::AuthorityRefused, 121)?;
    assert_eq!(callee.row.end_reason.as_deref(), Some("failed"));
    Ok(())
}

#[test]
fn active_caller_waits_for_pending_callee_hangup_after_relay_refusal() -> Result<(), SdkError> {
    let (mut origin, mut callee) = active_pair()?;
    callee.end(false, 120)?;
    assert_eq!(callee.row.end_reason.as_deref(), Some("completed"));
    assert!(matches!(callee.pending.last().map(|c| &c.body), Some(CallAction::Hangup)));
    origin.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, 121)?;
    assert_eq!(origin.row.state, "active");
    assert!(origin.media_lost());
    assert!(!origin.expire_media(130)?);
    origin.apply(callee.pending.last().ok_or_else(|| invalid("hangup"))?, 199)?;
    assert_eq!(origin.row.end_reason.as_deref(), Some("completed"));
    assert_eq!(origin.row.failure_reason, None);
    assert!(!origin.expire_media(201)?);
    Ok(())
}

#[test]
fn refused_caller_without_hangup_fails_at_original_lease_expiry() -> Result<(), SdkError> {
    let (mut origin, _) = active_pair()?;
    origin.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, 121)?;
    origin.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, 125)?;
    assert_eq!(origin.row.state, "active");
    assert!(!origin.expire_media(130)?);
    assert!(origin.expire_media(131)?);
    assert_eq!(origin.row.end_reason.as_deref(), Some("failed"));
    assert_eq!(origin.row.failure_reason, Some(VoiceCallFailureReason::RelayUnavailable));
    assert!(origin.pending.iter().any(|c| matches!(c.body, CallAction::Failed)));
    assert!(!origin.expire_media(201)?);
    Ok(())
}

#[test]
fn late_callee_hangup_revises_answered_caller_failure_to_completed() -> Result<(), SdkError> {
    let (mut origin, mut callee) = active_pair()?;
    origin.fail(VoiceCallFailureReason::SignalingUnavailable, 120)?;
    assert_eq!(origin.row.state, "ended");
    assert_eq!(origin.row.end_reason.as_deref(), Some("failed"));
    assert_eq!(origin.row.failure_reason, Some(VoiceCallFailureReason::SignalingUnavailable));

    callee.pending.clear();
    callee.end(false, 121)?;
    let hangup = callee.pending.last().ok_or_else(|| invalid("test: callee hangup missing"))?;
    assert!(
        origin.accepts_authoritative_end(hangup),
        "answered caller must accept late callee Hangup"
    );
    origin.apply(hangup, 121)?;
    assert_eq!(origin.row.end_reason.as_deref(), Some("completed"));
    assert_eq!(origin.row.failure_reason, None);
    assert_eq!(origin.row.peer_reason, None);
    Ok(())
}

#[test]
fn late_caller_hangup_revises_unanswered_signaling_failure_but_preserves_relay_failure()
-> Result<(), SdkError> {
    let mut origin = outgoing()?;
    let mut callee = resolved_incoming(&origin.pending[0], origin.callee.clone(), 100)?;
    callee.fail(VoiceCallFailureReason::SignalingUnavailable, 110)?;
    assert_eq!(callee.row.end_reason.as_deref(), Some("failed"));
    assert_eq!(callee.row.failure_reason, Some(VoiceCallFailureReason::SignalingUnavailable));

    origin.pending.clear();
    origin.end(false, 111)?;
    let caller_hangup = origin
        .pending
        .iter()
        .find(|c| c.callee == callee.local && matches!(c.body, CallAction::Hangup))
        .ok_or_else(|| invalid("test: caller hangup missing"))?;
    assert!(callee.accepts_authoritative_end(caller_hangup));
    callee.apply(caller_hangup, 111)?;
    assert_eq!(callee.row.end_reason.as_deref(), Some("missed"));
    assert_eq!(callee.row.failure_reason, None);

    // Genuine RelayUnavailable failure must remain "failed".
    let mut origin_relay = outgoing()?;
    let mut callee_relay =
        resolved_incoming(&origin_relay.pending[0], origin_relay.callee.clone(), 100)?;
    callee_relay.fail(VoiceCallFailureReason::RelayUnavailable, 110)?;
    origin_relay.pending.clear();
    origin_relay.end(false, 111)?;
    let relay_hangup = origin_relay
        .pending
        .iter()
        .find(|c| c.callee == callee_relay.local && matches!(c.body, CallAction::Hangup))
        .ok_or_else(|| invalid("test: relay caller hangup missing"))?;
    callee_relay.apply(relay_hangup, 111)?;
    assert_eq!(callee_relay.row.end_reason.as_deref(), Some("failed"));
    assert_eq!(callee_relay.row.failure_reason, Some(VoiceCallFailureReason::RelayUnavailable));
    Ok(())
}

#[test]
fn voice_initiated_call_allows_mid_call_video_upgrade_with_strict_camera_privacy()
-> Result<(), SdkError> {
    use ramflux_protocol::VideoFlag::{Disabled, Enabled};

    let mut origin = outgoing()?;
    let mut callee = resolved_incoming(&origin.pending[0], origin.callee.clone(), 100)?;
    assert_eq!(origin.row.video.offered, Disabled);
    assert_eq!(origin.row.video.local_enabled, Disabled);
    assert_eq!(origin.row.video.peer_enabled, Disabled);
    assert_eq!(callee.row.video.offered, Disabled);

    callee.pending.clear();
    callee.answer(101)?;
    origin.apply(&callee.pending[0], 101)?;
    assert_eq!(origin.row.state, "active");
    assert_eq!(origin.row.video.offered, Disabled);

    origin.set_video(true, 102)?;
    let track =
        origin.pending.last().ok_or_else(|| invalid("test: expected queued VideoTrack"))?.clone();
    assert!(
        matches!(track.body, CallAction::VideoTrack { revision: 1, enabled: true, max_rung: 3 }),
        "expected queued VideoTrack(revision=1, enabled=true, max_rung=3)"
    );
    assert_eq!(origin.row.video.negotiated, Enabled);
    assert_eq!(origin.row.video.local_enabled, Enabled);
    assert_eq!(origin.row.video.peer_receive_enabled, Enabled);

    callee.apply(&track, 102)?;
    assert_eq!(callee.row.video.negotiated, Enabled);
    assert_eq!(callee.row.video.peer_enabled, Enabled);
    assert_eq!(callee.row.video.local_receive_enabled, Enabled);
    assert_eq!(
        callee.row.video.local_enabled, Disabled,
        "peer enabling camera must never turn on local camera"
    );

    callee.set_video(true, 103)?;
    assert_eq!(callee.row.video.local_enabled, Enabled);
    Ok(())
}

#[test]
fn initial_video_call_declined_at_answer_still_refuses_caller_forcing_receive()
-> Result<(), SdkError> {
    use ramflux_protocol::VideoFlag::{Disabled, Enabled};

    let mut origin = LiveCall::outgoing(
        ramflux_protocol::encode_base64url([17; 16]),
        "thread".into(),
        endpoint("alice", "a1"),
        vec![endpoint("bob", "b1")],
        true,
        100,
    )?;
    origin.allow_media();
    let mut callee = resolved_incoming(&origin.pending[0], endpoint("bob", "b1"), 100)?;
    assert_eq!(origin.row.video.offered, Enabled);
    callee.pending.clear();
    callee.video.set_accept(false);
    callee.answer(101)?;
    origin.apply(&callee.pending[0], 101)?;
    assert_eq!(origin.row.video.negotiated, Disabled);

    origin.set_video(true, 102)?;
    assert_eq!(
        origin.row.video.negotiated, Disabled,
        "caller cannot force negotiated video when callee explicitly declined initial video offer"
    );
    Ok(())
}

#[path = "native_tests.rs"]
mod native;
