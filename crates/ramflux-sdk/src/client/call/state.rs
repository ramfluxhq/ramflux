// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! RAM-only call secrets, endpoint selection and authenticated transition rules.
use crate::SdkError;
use ramflux_protocol::{CallAction, CallControl, CallEndpoint, CallRow, VoiceCallFailureReason};
use std::collections::BTreeMap;

#[derive(Clone, PartialEq)]
struct PeerMedia {
    call_ref: String,
    start_digest: String,
    allowed: bool,
    answered: bool,
}

/// An answer tapped while media is still held.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeldAnswer {
    None,
    Requested,
}

#[derive(Clone, PartialEq)]
pub(crate) struct LiveCall {
    pub row: CallRow,
    pub caller: CallEndpoint,
    pub callee: CallEndpoint,
    pub invited: Vec<CallEndpoint>,
    pub local: CallEndpoint,
    pub retry_at: i64,
    pub retry_attempts: u32,
    pub release_until: u64,
    pub pending: Vec<CallControl>,
    media_loss: Option<(VoiceCallFailureReason, u64)>,
    peer_keys: BTreeMap<CallEndpoint, String>,
    peer_media: BTreeMap<CallEndpoint, PeerMedia>,
    next_seq: u64,
    ring_deadline: i64,
    seen: BTreeMap<CallEndpoint, u64>,
    /// Bound before the encrypted control is signed. Copied onto later controls.
    pub(crate) call_ref: Option<String>,
    pub(crate) call_start: Option<ramflux_protocol::SignedCallIntentV1>,
    pub(crate) local_generation: u64,
    /// Signed SDP/ICE negotiation round; MLS key installations do not advance it.
    pub(crate) signaling_generation: u64,
    pub(crate) gateway_generation: Option<String>,
    pub(crate) gateway_answered: bool,
    /// Calls start held. Media stays blocked until the
    /// gateway accepts a resolve of that reference.
    pub(crate) media_held: bool,
    /// The callee asked to answer while media was still held. Promoted once a resolution releases it.
    pub(crate) held_answer: HeldAnswer,
    /// Video state of the selected peer device (video calls). Starts refused.
    pub(crate) video: super::video_signaling::VideoTrackPeer,
    /// Caller: the offer it attached. Callee: the offer received on its Invite.
    pub(crate) video_offer: Option<ramflux_protocol::VideoOffer>,
    #[cfg(feature = "test-support")]
    pub(crate) last_control_error: Option<String>,
}

/// One outcome for every device of the person. A device that lost the answer still records
/// `completed` once the hangup names the call's end.
pub(crate) fn revise_person_row(row: &mut CallRow, control: &CallControl) -> bool {
    // A refused invitation cannot acquire a different outcome after identity acceptance.
    if row.end_reason.as_deref() == Some("identity_change_pending") {
        return false;
    }
    let reason = person_reason(
        row.end_reason.as_deref(),
        row.failure_reason,
        row.answered_at.is_some(),
        row.direction == "outgoing",
        control,
    );
    if row.end_reason.as_deref() == Some(reason) && row.ended_at == Some(control.created_at) {
        return false;
    }
    row.seq = row.seq.saturating_add(1);
    row.end_reason = Some(reason.to_owned());
    if reason != "failed" {
        row.failure_reason = None;
        row.peer_reason = None;
    }
    row.ended_at = Some(control.created_at);
    true
}

fn person_reason(
    current: Option<&str>,
    failure_reason: Option<VoiceCallFailureReason>,
    answered: bool,
    outgoing: bool,
    control: &CallControl,
) -> &'static str {
    if answered || matches!(current, Some("answered_elsewhere" | "completed")) {
        return "completed";
    }
    match current {
        Some("declined") => "declined",
        Some("busy") => "busy",
        Some("cancelled") => "cancelled",
        Some("missed") => "missed",
        Some("timeout") => "timeout",
        Some("failed")
            if failure_reason == Some(VoiceCallFailureReason::SignalingUnavailable)
                && control.sender == control.caller
                && matches!(control.body, CallAction::Hangup | CallAction::Timeout) =>
        {
            if outgoing {
                "cancelled"
            } else {
                "missed"
            }
        }
        Some("failed") => "failed",
        _ => {
            if matches!(control.body, CallAction::Timeout) {
                "missed"
            } else {
                "cancelled"
            }
        }
    }
}

pub(super) fn invalid(message: &str) -> SdkError {
    SdkError::InboundRejected(format!("voice call: {message}"))
}
impl LiveCall {
    pub(crate) fn pin_peer(&mut self, peer: CallEndpoint, key: String) -> Result<(), SdkError> {
        if !ramflux_protocol::decode_base64url(&key).is_ok_and(|k| {
            matches!(k.len(), 32 | ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES)
        }) || self.peer_keys.get(&peer).is_some_and(|old| *old != key)
        {
            return Err(invalid("call device key changed; start a fresh call"));
        }
        self.peer_keys.insert(peer, key);
        Ok(())
    }
    pub(crate) fn peer_key_matches(&self, peer: &CallEndpoint, key: &str) -> bool {
        self.peer_keys.get(peer).is_some_and(|old| old == key)
    }
    pub(super) fn has_seen(&self, sender: &CallEndpoint, seq: u64) -> bool {
        self.seen.get(sender).is_some_and(|old| seq <= *old)
    }
    /// `video` attaches the video offer to every Invite; `false` keeps the call voice-only.
    /// # Errors
    /// Refuses too many devices, no peer device, or a failed key draw.
    pub fn outgoing(
        id: String,
        conversation: String,
        local: CallEndpoint,
        invited: Vec<CallEndpoint>,
        video: bool,
        now: i64,
    ) -> Result<Self, SdkError> {
        if invited.len() > 96 {
            return Err(invalid("too many callee devices"));
        }
        let callee = invited.first().cloned().ok_or_else(|| invalid("no callable peer device"))?;
        let mut call = Self::new(id, conversation, (local.clone(), callee), local, now);
        call.invited = invited;
        call.video_offer = video.then(|| super::video_signaling::offer(true));
        if let Some(offer) = &call.video_offer {
            call.video.offered(offer, true);
            call.row.video = call.video.state.clone();
        } else {
            call.video.allow_mid_call_upgrade();
        }
        for peer in call.invited.clone() {
            let body = CallAction::Invite { video_offer: call.video_offer.clone() };
            let mut control = call.control(body, now)?;
            control.callee = peer;
            call.queue_control(control);
        }
        Ok(call)
    }
    pub fn incoming(
        control: &CallControl,
        local: CallEndpoint,
        now: i64,
    ) -> Result<Self, SdkError> {
        let CallAction::Invite { video_offer } = &control.body else {
            return Err(invalid("unknown call"));
        };
        if control.sender != control.caller
            || control.callee != local
            || control.seq == 0
            || control.created_at > now.saturating_add(60)
            || now.saturating_sub(control.created_at) >= 45
        {
            return Err(invalid("invalid or expired invite"));
        }
        let mut call = Self::new(
            control.call_id.clone(),
            control.conversation_id.clone(),
            (control.caller.clone(), control.callee.clone()),
            local,
            control.created_at,
        );
        call.ring_deadline = now.min(control.created_at).saturating_add(45);
        call.video_offer.clone_from(video_offer);
        if let Some(offer) = &call.video_offer {
            call.video.offered(offer, false);
            call.row.video = call.video.state.clone();
        } else {
            call.video.allow_mid_call_upgrade();
        }
        call.seen.insert(control.sender.clone(), control.seq);
        call.call_ref.clone_from(&control.call_ref);
        call.call_start.clone_from(&control.call_start);
        if let Some(start) = &call.call_start {
            call.ring_deadline =
                call.ring_deadline.min(i64::try_from(start.body.expires_at).unwrap_or(i64::MAX));
        }
        let ringing = call.control(CallAction::Ringing, now)?;
        call.queue_control(ringing);
        Ok(call)
    }
    fn new(
        id: String,
        conversation: String,
        endpoints: (CallEndpoint, CallEndpoint),
        local: CallEndpoint,
        now: i64,
    ) -> Self {
        let (origin, target) = endpoints;
        let outgoing = local == origin;
        Self {
            row: CallRow {
                call_id: id,
                conversation_id: conversation,
                peer_id: if outgoing {
                    target.principal_id.clone()
                } else {
                    origin.principal_id.clone()
                },
                direction: if outgoing { "outgoing" } else { "incoming" }.into(),
                state: if outgoing { "outgoing_ringing" } else { "incoming_ringing" }.into(),
                end_reason: None,
                failure_reason: None,
                peer_reason: None,
                seq: 1,
                created_at: now,
                answered_at: None,
                ended_at: None,
                media_generation: 0,
                video: ramflux_protocol::CallVideoState::default(),
            },
            caller: origin,
            callee: target,
            local,
            invited: Vec::new(),
            retry_at: 0,
            retry_attempts: 0,
            release_until: 0,
            pending: Vec::new(),
            media_loss: None,
            video: super::video_signaling::VideoTrackPeer::default(),
            video_offer: None,
            peer_keys: BTreeMap::new(),
            peer_media: BTreeMap::new(),
            next_seq: 1,
            ring_deadline: now.saturating_add(45),
            seen: BTreeMap::new(),
            call_ref: None,
            call_start: None,
            local_generation: 1,
            signaling_generation: 0,
            gateway_generation: None,
            gateway_answered: false,
            media_held: true,
            held_answer: HeldAnswer::None,
            #[cfg(feature = "test-support")]
            last_control_error: None,
        }
    }
    pub(crate) fn bind_gateway_generation(
        &mut self,
        generation: Option<&str>,
    ) -> Result<(), SdkError> {
        if self.gateway_generation.as_deref() != generation {
            self.local_generation = self
                .local_generation
                .checked_add(1)
                .ok_or_else(|| invalid("local call generation exhausted"))?;
            self.gateway_generation = generation.map(str::to_owned);
            self.peer_media.clear();
            self.media_held = true;
        }
        Ok(())
    }

    fn media_peer(&self) -> &CallEndpoint {
        if self.local == self.caller { &self.callee } else { &self.caller }
    }

    fn refresh_media(&mut self) {
        let permission = self.peer_media.get(self.media_peer());
        self.media_held = permission.is_none_or(|permission| !permission.allowed);
        self.gateway_answered |= permission.is_some_and(|permission| permission.answered);
        if let Some(permission) = permission
            && !permission.call_ref.is_empty()
        {
            self.call_ref = Some(permission.call_ref.clone());
        }
    }

    fn select_callee(&mut self, peer: CallEndpoint) {
        if self.callee != peer {
            self.gateway_answered = false;
        }
        self.callee = peer;
        self.refresh_media();
    }

    fn retire_invited_callee(&mut self, callee: &CallEndpoint) -> bool {
        self.invited.retain(|peer| peer != callee);
        if self.invited.is_empty() {
            return true;
        }
        if !self.invited.contains(&self.callee)
            && let Some(next) = self.invited.first().cloned()
        {
            self.select_callee(next);
        }
        false
    }

    /// Retain only a verified operation's exact peer and immutable Start binding.
    pub(crate) fn apply_media_for(
        &mut self,
        peer: CallEndpoint,
        start: &ramflux_protocol::SignedCallIntentV1,
        allowed: bool,
        answered: bool,
    ) -> Result<(), SdkError> {
        if (self.local == self.caller && !self.invited.contains(&peer))
            || (self.local != self.caller && peer != self.caller)
        {
            return Err(invalid("media decision peer is not invited"));
        }
        let digest = ramflux_protocol::call_intent_digest(start)?;
        if self.peer_media.get(&peer).is_some_and(|prior| {
            prior.call_ref != start.body.call_ref || prior.start_digest != digest
        }) {
            return Err(invalid("media Start binding changed"));
        }
        let answered = answered || self.peer_media.get(&peer).is_some_and(|prior| prior.answered);
        self.ring_deadline =
            self.ring_deadline.min(i64::try_from(start.body.expires_at).unwrap_or(i64::MAX));
        self.peer_media.insert(
            peer,
            PeerMedia {
                call_ref: start.body.call_ref.clone(),
                start_digest: digest,
                allowed,
                answered,
            },
        );
        self.refresh_media();
        Ok(())
    }

    pub(crate) fn hold_media_for(&mut self, peer: &CallEndpoint) {
        if let Some(permission) = self.peer_media.get_mut(peer) {
            permission.allowed = false;
        }
        self.refresh_media();
    }

    pub(super) fn peer_reference(&self, peer: &CallEndpoint) -> Option<&str> {
        if self.local == self.caller {
            self.peer_media.get(peer).map(|permission| permission.call_ref.as_str())
        } else {
            self.call_start.as_ref().map(|start| start.body.call_ref.as_str())
        }
    }

    #[cfg(test)]
    pub(crate) fn allow_media(&mut self) {
        let peers = if self.local == self.caller {
            self.invited.clone()
        } else {
            vec![self.caller.clone()]
        };
        for peer in peers {
            self.peer_media.insert(
                peer,
                PeerMedia {
                    call_ref: self.call_ref.clone().unwrap_or_default(),
                    start_digest: String::new(),
                    allowed: true,
                    answered: self.gateway_answered,
                },
            );
        }
        self.refresh_media();
    }

    #[cfg(test)]
    pub(crate) fn apply_gateway_resolution(&mut self, media_allowed: bool) {
        if media_allowed {
            self.allow_media();
        } else {
            self.peer_media.clear();
            self.refresh_media();
        }
    }
    pub(crate) fn queue_control(&mut self, control: CallControl) {
        super::signal_trace::control("outbox_queued", &control, "");
        self.pending.push(control);
    }
    pub fn control(&mut self, body: CallAction, now: i64) -> Result<CallControl, SdkError> {
        if self.holds_media_for(&body) {
            let peer = self.media_peer().clone();
            self.hold_media_for(&peer);
        }
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1).ok_or_else(|| invalid("sequence exhausted"))?;
        let control = CallControl {
            call_start: None,
            schema: "ramflux.call.control.v1".into(),
            call_id: self.row.call_id.clone(),
            conversation_id: self.row.conversation_id.clone(),
            caller: self.caller.clone(),
            callee: self.callee.clone(),
            sender: self.local.clone(),
            seq,
            created_at: now,
            body,
            call_ref: self.call_ref.clone(),
            signature: String::new(),
        };
        super::signal_trace::control("created", &control, "");
        Ok(control)
    }
    /// A media grant already in hand stays until its correlated decision replaces it.
    /// Continue actions must not take a ringing or answered grant back while that
    /// decision is in flight. Answer and hangup still require a new decision.
    fn holds_media_for(&self, body: &CallAction) -> bool {
        if self.call_ref.is_none()
            || matches!(body, CallAction::Invite { .. } | CallAction::AnsweredElsewhere)
        {
            return false;
        }
        let continue_action = matches!(
            body,
            CallAction::Sdp { .. }
                | CallAction::Ice { .. }
                | CallAction::Restart { .. }
                | CallAction::VideoTrack { .. }
        );
        !(continue_action && (!self.media_held || self.gateway_answered))
    }

    /// Remember an answer that arrived before the gateway released media.
    pub(crate) fn request_answer(&mut self) {
        self.held_answer = HeldAnswer::Requested;
    }

    /// Send the remembered answer once media is released. A held or expired call stays ringing.
    /// # Errors
    /// Returns the answer error when the released call can no longer be answered.
    pub(crate) fn queue_requested_answer(&mut self, now: i64) -> Result<(), SdkError> {
        if self.held_answer != HeldAnswer::Requested
            || self.media_held
            || self.row.state != "incoming_ringing"
        {
            return Ok(());
        }
        if self.expired(now) {
            self.held_answer = HeldAnswer::None;
            return Ok(());
        }
        self.answer(now)
    }

    /// Outbound preparation keeps its authority, target, generation and pending-control fences.
    /// Receiving verified SDP/ICE only advances `seen`; it must not cancel an unchanged send.
    /// The actual replay cursors remain owned by receive and are never restored from this snapshot.
    pub(crate) fn same_outbound_signaling(&self, other: &Self) -> bool {
        let mut left = self.clone();
        let mut right = other.clone();
        left.held_answer = HeldAnswer::None;
        right.held_answer = HeldAnswer::None;
        left.seen.clear();
        right.seen.clear();
        left == right
    }

    pub fn answer(&mut self, now: i64) -> Result<(), SdkError> {
        if self.media_held {
            return Err(invalid("call resolution missing"));
        }
        if self.local != self.callee || self.row.state != "incoming_ringing" || self.expired(now) {
            return Err(invalid("call cannot be answered"));
        }
        let video_selection = self.video_offer.as_ref().map(|offer| {
            super::video_signaling::selection(offer, self.video.accepts(), self.video.accepts())
        });
        let accepted = video_selection.as_ref().is_some_and(|selection| selection.accepted);
        let answer = self.control(CallAction::Answer { video_selection }, now)?;
        self.queue_control(answer);
        if accepted {
            self.queue_video_track(now)?;
        }
        self.set_state("active", now)?;
        self.held_answer = HeldAnswer::None;
        Ok(())
    }

    /// Initial callee camera consent follows the explicit local video answer.
    fn queue_video_track(&mut self, now: i64) -> Result<(), SdkError> {
        self.set_video(true, now)?;
        Ok(())
    }

    pub(crate) fn set_video(&mut self, enabled: bool, now: i64) -> Result<(), SdkError> {
        if !matches!(self.row.state.as_str(), "active" | "incoming_ringing") {
            return Err(invalid("video requires an answered call"));
        }
        if let Some(body) = self.video.local(enabled)? {
            let control = self.control(body, now)?;
            self.queue_control(control);
            self.row.seq =
                self.row.seq.checked_add(1).ok_or_else(|| invalid("row sequence exhausted"))?;
        }
        self.row.video = self.video.state.clone();
        Ok(())
    }

    /// The first answer selects that callee and tells every other invited device.
    /// Caller side: the answer's video selection, checked against the caller's own offer.
    fn negotiate_video(&mut self, selection: Option<&ramflux_protocol::VideoSelection>) {
        let Some(selection) = selection else {
            self.video.negotiate(false);
            self.row.video = self.video.state.clone();
            return;
        };
        let accepted = self.video_offer.as_ref().is_some_and(|offer| {
            super::video_signaling::check_selection(offer, selection).unwrap_or(false)
        });
        self.video.selected(accepted, selection.receive_enabled, selection.max_rung);
        self.row.video = self.video.state.clone();
    }

    fn apply_answer(&mut self, control: &CallControl, now: i64) -> Result<bool, SdkError> {
        if self.expired(now) {
            self.expire(now)?;
            return Ok(false);
        }
        if self.row.state != "outgoing_ringing" {
            if control.callee == self.callee {
                return Err(invalid("answer cannot replace an active key"));
            }
            // The first answer already queued an authenticated terminal notice for siblings.
            return Ok(false);
        }
        self.select_callee(control.callee.clone());
        self.set_state("active", now)?;
        for loser in
            self.invited.clone().into_iter().filter(|peer| peer != &self.callee).collect::<Vec<_>>()
        {
            let mut other = self.control(CallAction::AnsweredElsewhere, now)?;
            other.callee = loser;
            self.queue_control(other);
        }
        Ok(true)
    }

    /// Whether a media control belongs to the selected peer's current negotiation.
    /// False is a stale/future round, not a transport action to queue.
    pub(super) fn admits_signaling(&self, control: &CallControl) -> Result<bool, SdkError> {
        let (generation, restart) = match &control.body {
            CallAction::Sdp { generation, .. } | CallAction::Ice { generation, .. } => {
                (*generation, false)
            }
            CallAction::Restart { generation } => (*generation, true),
            _ => return Ok(true),
        };
        if !matches!(self.row.state.as_str(), "connecting" | "active") {
            return Err(invalid("media control outside a connected call"));
        }
        let peer = if self.local == self.caller { &self.callee } else { &self.caller };
        if &control.sender != peer {
            return Err(invalid("media control from a device that is not selected"));
        }
        ramflux_protocol::check_media_control(&control.body).map_err(invalid)?;
        let expected = if restart {
            self.signaling_generation
                .checked_add(1)
                .ok_or_else(|| invalid("signaling generation exhausted"))?
        } else {
            self.signaling_generation
        };
        Ok(generation == expected)
    }

    pub fn apply(&mut self, c: &CallControl, now: i64) -> Result<bool, SdkError> {
        if c.call_id != self.row.call_id
            || c.conversation_id != self.row.conversation_id
            || c.caller != self.caller
            || c.sender == self.local
            || c.seq == 0
            || self.seen.get(&c.sender).is_some_and(|seq| c.seq <= *seq)
            || c.created_at > now.saturating_add(60)
        {
            return Err(invalid("control binding or replay"));
        }
        let peer = if self.local == self.caller { &c.callee } else { &self.caller };
        if &c.sender != peer
            || (self.local == self.caller && !self.invited.contains(&c.callee))
            || (self.local != self.caller && c.callee != self.local)
        {
            return Err(invalid("control endpoint not invited"));
        }
        if self.row.state == "ended" {
            if self.adopt_later_end(c) {
                return Ok(false);
            }
            return Err(invalid("call already ended"));
        }
        if !self.admits_signaling(c)? {
            return Ok(false);
        }
        self.seen.insert(c.sender.clone(), c.seq);
        match &c.body {
            CallAction::Ringing if self.row.state == "outgoing_ringing" => {}
            CallAction::Answer { video_selection } if self.local == self.caller => {
                // Only the selecting answer may settle video; a sibling's answer must not.
                if self.row.state == "outgoing_ringing" {
                    self.negotiate_video(video_selection.as_ref());
                }
                // A peer answer changes peer consent only. Capture requires a local action.
                return self.apply_answer(c, now);
            }
            CallAction::AnsweredElsewhere if self.local == self.callee => {
                self.finish("answered_elsewhere", c.created_at)?;
            }
            CallAction::Reject | CallAction::Busy if self.row.state == "outgoing_ringing" => {
                // One device refusing does not suppress another ringing sibling.
                if self.retire_invited_callee(&c.callee) {
                    self.finish(
                        if matches!(c.body, CallAction::Busy) { "busy" } else { "declined" },
                        c.created_at,
                    )?;
                }
            }
            CallAction::Failed => {
                if self.local == self.caller
                    && self.row.state != "outgoing_ringing"
                    && c.callee != self.callee
                {
                    return Ok(false);
                }
                self.finish_peer_failure(
                    VoiceCallFailureReason::SignalingUnavailable,
                    c.created_at,
                )?;
            }
            CallAction::Timeout
                if self.local == self.caller && self.row.state == "outgoing_ringing" =>
            {
                if self.retire_invited_callee(&c.callee) {
                    self.finish("timeout", c.created_at)?;
                }
            }
            CallAction::Hangup | CallAction::Timeout => self.apply_terminal_control(c)?,
            CallAction::VideoTrack { .. }
                if matches!(self.row.state.as_str(), "connecting" | "active") =>
            {
                self.admit_video_control(c)?;
            }
            CallAction::Sdp { sdp, .. } => {
                if sdp.lines().any(|line| line.trim().starts_with("m=video ")) {
                    self.video.note_peer_video_sdp();
                }
            }
            CallAction::Ice { .. } => {}
            CallAction::Restart { generation } => {
                self.signaling_generation = *generation;
                self.row.media_generation = self.row.media_generation.saturating_add(1);
            }
            _ => return Err(invalid("control invalid for current state")),
        }
        Ok(false)
    }

    fn apply_terminal_control(&mut self, c: &CallControl) -> Result<(), SdkError> {
        if self.local == self.caller && c.callee != self.callee {
            return Ok(());
        }
        // The selected device's terminal is the clock every other device stores.
        if self.local == self.caller {
            self.relay_terminal(c)?;
        }
        let reason = if matches!(c.body, CallAction::Timeout) {
            if self.local == self.caller { "timeout" } else { "missed" }
        } else if self.row.answered_at.is_some() {
            "completed"
        } else if self.local == self.callee {
            "missed"
        } else {
            "declined"
        };
        self.finish(reason, c.created_at)
    }

    fn admit_video_control(&mut self, control: &CallControl) -> Result<(), SdkError> {
        let CallAction::VideoTrack { revision, enabled, max_rung } = &control.body else {
            return Err(invalid("video track control required"));
        };
        let peer = if self.local == self.caller { &self.callee } else { &self.caller };
        if &control.sender != peer {
            return Err(invalid("video track from a device that is not selected"));
        }
        self.video.admit(*revision, *enabled, *max_rung)?;
        self.row.video = self.video.state.clone();
        self.row.seq =
            self.row.seq.checked_add(1).ok_or_else(|| invalid("row sequence exhausted"))?;
        Ok(())
    }
    pub fn end(&mut self, reject: bool, now: i64) -> Result<(), SdkError> {
        if self.row.state == "ended" {
            return Ok(());
        }
        if reject && (self.local != self.callee || self.row.state != "incoming_ringing") {
            return Err(invalid("only a ringing callee can reject a call"));
        }
        self.pending.clear();
        self.retry_at = 0;
        self.retry_attempts = 0;
        let action = if reject { CallAction::Reject } else { CallAction::Hangup };
        if self.local == self.caller {
            let targets = if self.invited.is_empty() {
                vec![self.callee.clone()]
            } else {
                self.invited.clone()
            };
            for target in targets {
                let mut control = self.control(action.clone(), now)?;
                control.callee = target;
                self.queue_control(control);
            }
        } else {
            let control = self.control(action, now)?;
            self.queue_control(control);
        }
        self.finish(
            if reject {
                "declined"
            } else if self.row.answered_at.is_some() {
                "completed"
            } else if self.local == self.caller {
                "cancelled"
            } else {
                "missed"
            },
            now,
        )
    }
    pub fn busy(&mut self, now: i64) -> Result<(), SdkError> {
        if self.local != self.callee || self.row.state != "incoming_ringing" {
            return Err(invalid("busy outside incoming call"));
        }
        self.pending.clear();
        let control = self.control(CallAction::Busy, now)?;
        self.queue_control(control);
        self.finish("busy", now)
    }
    pub fn expire(&mut self, now: i64) -> Result<bool, SdkError> {
        if !self.expired(now) {
            return Ok(false);
        }
        self.end(false, now)?;
        for control in &mut self.pending {
            control.body = CallAction::Timeout;
        }
        self.row.end_reason =
            Some(if self.local == self.caller { "timeout" } else { "missed" }.into());
        Ok(true)
    }
    pub fn fail(&mut self, reason: VoiceCallFailureReason, now: i64) -> Result<(), SdkError> {
        if self.row.state == "ended" {
            return Ok(());
        }
        self.end(false, now)?;
        for control in &mut self.pending {
            control.body = CallAction::Failed;
        }
        self.row.end_reason = Some("failed".into());
        self.row.failure_reason = Some(reason);
        self.row.peer_reason = None;
        Ok(())
    }
    pub fn expire_media(&mut self, now: i64) -> Result<bool, SdkError> {
        if let Some((reason, deadline)) = self.media_loss {
            if now.unsigned_abs() >= deadline {
                self.fail(reason, now)?;
                return Ok(true);
            }
            return Ok(false);
        }
        Ok(false)
    }
    pub(crate) fn relay_unavailable(
        &mut self,
        reason: VoiceCallFailureReason,
        now: i64,
    ) -> Result<(), SdkError> {
        if self.row.state == "active" && reason == VoiceCallFailureReason::RelayUnavailable {
            if self.media_loss.is_none() {
                self.media_loss = Some((reason, now.unsigned_abs().saturating_add(10)));
            }
            self.expire_media(now)?;
            Ok(())
        } else {
            self.fail(reason, now)
        }
    }
    pub(crate) fn media_lost(&self) -> bool {
        self.media_loss.is_some()
    }
    pub(crate) fn expired(&self, now: i64) -> bool {
        // A peer Answer can select an active endpoint before its gateway decision arrives.
        // That held operation still has the original signed Start deadline.
        let awaiting_answer =
            self.row.state == "active" && self.media_held && !self.gateway_answered;
        (awaiting_answer
            || (matches!(
                self.row.state.as_str(),
                "outgoing_ringing" | "incoming_ringing" | "connecting"
            ) && self.row.answered_at.is_none()))
            && !self.gateway_answered
            && now >= self.ring_deadline
    }
    pub(super) fn set_state(&mut self, state: &str, now: i64) -> Result<(), SdkError> {
        self.row.seq =
            self.row.seq.checked_add(1).ok_or_else(|| invalid("row sequence exhausted"))?;
        self.row.state = state.into();
        if state == "active" {
            self.row.answered_at = Some(now);
        }
        Ok(())
    }
    /// A caller Hangup or Timeout (or a selected callee Hangup after answer) is the person's end,
    /// including after this device already stopped.
    pub(crate) fn accepts_authoritative_end(&self, control: &CallControl) -> bool {
        self.row.state == "ended"
            && ((control.sender == self.caller
                && control.callee == self.local
                && matches!(control.body, CallAction::Hangup | CallAction::Timeout))
                || (self.local == self.caller
                    && control.sender == self.callee
                    && control.callee == self.callee
                    && self.row.answered_at.is_some()
                    && matches!(control.body, CallAction::Hangup)))
    }

    /// Copy the terminal clock to every invited device except the one that produced it.
    fn relay_terminal(&mut self, source: &CallControl) -> Result<(), SdkError> {
        let targets =
            self.invited.iter().filter(|peer| *peer != &source.callee).cloned().collect::<Vec<_>>();
        for target in targets {
            let mut control = self.control(CallAction::Hangup, source.created_at)?;
            control.callee = target;
            self.queue_control(control);
        }
        Ok(())
    }

    /// The hangup clock replaces a device-local end. An answered sibling becomes `completed`.
    fn adopt_later_end(&mut self, control: &CallControl) -> bool {
        if !self.accepts_authoritative_end(control) {
            return false;
        }
        revise_person_row(&mut self.row, control);
        true
    }

    pub fn finish(&mut self, reason: &str, now: i64) -> Result<(), SdkError> {
        self.local_generation = self
            .local_generation
            .checked_add(1)
            .ok_or_else(|| invalid("local call generation exhausted"))?;
        self.peer_media.clear();
        self.media_held = true;
        self.video.state.retire();
        self.row.video = self.video.state.clone();
        self.held_answer = HeldAnswer::None;
        self.set_state("ended", now)?;
        self.row.end_reason = Some(reason.into());
        self.row.failure_reason = None;
        self.row.peer_reason = None;
        self.row.ended_at = Some(now);
        self.pending.retain(|c| {
            matches!(
                c.body,
                CallAction::Reject
                    | CallAction::Busy
                    | CallAction::Hangup
                    | CallAction::Timeout
                    | CallAction::Failed
                    | CallAction::AnsweredElsewhere
            )
        });
        self.release_until = 0;
        self.media_loss = None;
        Ok(())
    }
    fn finish_peer_failure(
        &mut self,
        reason: VoiceCallFailureReason,
        now: i64,
    ) -> Result<(), SdkError> {
        // A peer's generic Failed control carries no cause. Preserve an already
        // observed local relay refusal when that control wins the expiry race.
        let local_reason = self.media_loss.map(|(reason, _)| reason);
        self.finish("failed", now)?;
        self.row.failure_reason = local_reason;
        self.row.peer_reason = Some(reason);
        Ok(())
    }
}

#[cfg(test)]
mod resolution_gate {
    use super::LiveCall;

    fn endpoint(id: &str) -> ramflux_protocol::CallEndpoint {
        ramflux_protocol::CallEndpoint {
            principal_id: id.to_owned(),
            root_public_key: "key".to_owned(),
            device_id: id.to_owned(),
        }
    }

    fn invite(call_ref: Option<String>, now: i64) -> ramflux_protocol::CallControl {
        let caller = endpoint("caller");
        ramflux_protocol::CallControl {
            call_start: None,
            schema: "ramflux.call.control.v1".into(),
            call_id: "call-1".into(),
            conversation_id: "conv-1".into(),
            caller: caller.clone(),
            callee: endpoint("callee"),
            sender: caller,
            seq: 1,
            created_at: now,
            body: ramflux_protocol::CallAction::Invite { video_offer: None },
            call_ref,
            signature: String::new(),
        }
    }

    #[test]
    fn incoming_calls_hold_media_with_or_without_a_reference_until_resolution()
    -> Result<(), crate::SdkError> {
        let now = 1_700_000_000;
        let plain = LiveCall::incoming(&invite(None, now), endpoint("callee"), now)?;
        assert!(plain.media_held, "a missing reference cannot grant media authority");
        let mut held =
            LiveCall::incoming(&invite(Some("ref".to_owned()), now), endpoint("callee"), now)?;
        assert!(held.media_held, "a reference alone cannot grant media authority");
        assert_eq!(
            held.pending.first().and_then(|control| control.call_ref.as_deref()),
            Some("ref")
        );
        assert!(held.answer(now).is_err());
        held.apply_gateway_resolution(false);
        assert!(held.answer(now).is_err());
        held.allow_media();
        held.answer(now)?;
        assert!(held.media_held, "a new answer control requires a new correlated decision");
        let answer = held.pending.last().ok_or_else(|| super::invalid("answer missing"))?;
        assert_eq!(super::super::resolution_terminal(answer).as_deref(), Some("answer"));
        let mut covered = invite(Some("ref".to_owned()), now);
        let with_ref = super::super::signing_bytes(&covered)?;
        covered.call_ref = None;
        let without_ref = super::super::signing_bytes(&covered)?;
        assert_ne!(with_ref.as_slice(), without_ref.as_slice());
        Ok(())
    }
}
