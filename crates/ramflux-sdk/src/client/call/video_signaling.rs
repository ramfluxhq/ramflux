// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Compatible video capabilities and explicit directional consent. No media keys on this wire.
use super::state::invalid;
use crate::SdkError;
use ramflux_protocol::{CallAction, CallVideoState, VideoOffer, VideoSelection};

pub(crate) const VIDEO_VERSION: u32 = 1;
pub(crate) const VIDEO_CODEC: &str = "h264";
pub(crate) const VIDEO_PROFILE: &str = "42e01f";
pub(crate) const VIDEO_PACKET_FORMAT: u32 = 2;
pub(crate) const VIDEO_MAX_RUNG: u32 = 3;
const MAX_VIDEO_STATE_CHANGES: u32 = 32;

pub(crate) fn offer(receive_enabled: bool) -> VideoOffer {
    VideoOffer {
        version: VIDEO_VERSION,
        codec: VIDEO_CODEC.to_owned(),
        profile: VIDEO_PROFILE.to_owned(),
        max_rung: VIDEO_MAX_RUNG,
        packet_format: VIDEO_PACKET_FORMAT,
        receive_enabled,
    }
}

pub(crate) fn check_offer(offer: &VideoOffer) -> Result<(), SdkError> {
    if offer.version != VIDEO_VERSION
        || offer.codec != VIDEO_CODEC
        || offer.profile != VIDEO_PROFILE
        || offer.packet_format != VIDEO_PACKET_FORMAT
        || offer.max_rung > VIDEO_MAX_RUNG
    {
        return Err(invalid("unsupported video offer"));
    }
    Ok(())
}

/// Incompatible video is an explicit decline; it never fails the voice answer.
pub(crate) fn selection(offer: &VideoOffer, accept: bool, receive_enabled: bool) -> VideoSelection {
    VideoSelection {
        version: VIDEO_VERSION,
        accepted: accept && check_offer(offer).is_ok(),
        codec: VIDEO_CODEC.to_owned(),
        profile: VIDEO_PROFILE.to_owned(),
        max_rung: offer.max_rung.min(VIDEO_MAX_RUNG),
        packet_format: VIDEO_PACKET_FORMAT,
        receive_enabled: accept && receive_enabled && check_offer(offer).is_ok(),
    }
}

pub(crate) fn check_selection(
    offer: &VideoOffer,
    selected: &VideoSelection,
) -> Result<bool, SdkError> {
    check_offer(offer)?;
    if selected.version != VIDEO_VERSION
        || selected.codec != VIDEO_CODEC
        || selected.profile != VIDEO_PROFILE
        || selected.packet_format != VIDEO_PACKET_FORMAT
        || selected.max_rung > offer.max_rung
    {
        return Err(invalid("unsupported video selection"));
    }
    Ok(selected.accepted)
}

#[derive(Clone, Default, Eq, PartialEq)]
struct Consent {
    local: bool,
    peer: bool,
    peer_accepted: bool,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum Capability {
    #[default]
    Incompatible,
    Offered,
    VoiceUpgrade,
}

#[derive(Clone, Default, Eq, PartialEq)]
pub(crate) struct VideoTrackPeer {
    capability: Capability,
    accept: bool,
    peer_selected_layer6: bool,
    consent: Consent,
    pub(crate) state: CallVideoState,
}

impl VideoTrackPeer {
    pub(crate) fn allow_mid_call_upgrade(&mut self) {
        self.capability = Capability::VoiceUpgrade;
    }

    pub(crate) fn note_peer_video_sdp(&mut self) {
        self.peer_selected_layer6 = true;
    }

    pub(crate) fn offered(&mut self, offer: &VideoOffer, caller: bool) {
        self.capability =
            if check_offer(offer).is_ok() { Capability::Offered } else { Capability::Incompatible };
        self.state.offered = true.into();
        self.state.max_rung = offer.max_rung.min(VIDEO_MAX_RUNG);
        self.consent.local = caller && offer.receive_enabled;
        self.consent.peer = !caller && offer.receive_enabled;
        self.consent.peer_accepted = !caller;
        self.state.local_receive_enabled = self.consent.local.into();
        self.state.peer_receive_enabled = self.consent.peer.into();
    }

    pub(crate) fn negotiate(&mut self, accepted: bool) {
        self.state.negotiated = (self.is_capable() && accepted).into();
    }

    pub(crate) fn selected(&mut self, accepted: bool, receive_enabled: bool, max_rung: u32) {
        self.peer_selected_layer6 = true;
        self.consent.peer = accepted && receive_enabled;
        self.consent.peer_accepted = accepted;
        self.state.peer_receive_enabled = self.consent.peer.into();
        self.state.max_rung = self.state.max_rung.min(max_rung);
        self.negotiate(self.consent.local && self.consent.peer_accepted);
    }

    pub(crate) fn set_accept(&mut self, accept: bool) {
        self.accept = accept;
        self.consent.local = accept;
        self.state.local_receive_enabled = accept.into();
    }

    pub(crate) fn accepts(&self) -> bool {
        self.accept
    }
    pub(crate) fn is_capable(&self) -> bool {
        !matches!(self.capability, Capability::Incompatible)
    }
    pub(crate) fn peer_selected_layer6(&self) -> bool {
        self.peer_selected_layer6
    }

    pub(crate) fn local(&mut self, enabled: bool) -> Result<Option<CallAction>, SdkError> {
        if enabled && !self.is_capable() {
            return Err(invalid("video not offered or incompatible"));
        }
        if self.state.local_revision != 0 && self.state.local_enabled.is_enabled() == enabled {
            return Ok(None);
        }
        // Revision 32 is reserved for the final off. Off remains idempotently available.
        if enabled && self.state.local_revision >= MAX_VIDEO_STATE_CHANGES - 1 {
            return Err(invalid("video state change budget"));
        }
        self.state.local_revision =
            self.state.local_revision.saturating_add(1).min(MAX_VIDEO_STATE_CHANGES);
        self.state.local_enabled = enabled.into();
        if enabled {
            self.consent.local = true;
            if self.capability == Capability::VoiceUpgrade {
                if self.state.max_rung == 0 {
                    self.state.max_rung = VIDEO_MAX_RUNG;
                }
                self.consent.peer = true;
                self.consent.peer_accepted = true;
                self.state.peer_receive_enabled = true.into();
            }
        }
        self.state.local_receive_enabled = self.consent.local.into();
        self.negotiate(self.consent.local && self.consent.peer_accepted);
        Ok(Some(CallAction::VideoTrack {
            revision: u64::from(self.state.local_revision),
            enabled,
            max_rung: self.state.max_rung,
        }))
    }

    pub(crate) fn admit(
        &mut self,
        revision: u64,
        enabled: bool,
        max_rung: u32,
    ) -> Result<(), SdkError> {
        if enabled && self.capability == Capability::VoiceUpgrade && self.state.max_rung == 0 {
            self.state.max_rung = VIDEO_MAX_RUNG;
        }
        if enabled && (!self.is_capable() || max_rung > self.state.max_rung) {
            return Err(invalid("video not offered or unsupported rung"));
        }
        if enabled
            && (revision <= u64::from(self.state.peer_revision)
                || revision >= u64::from(MAX_VIDEO_STATE_CHANGES))
        {
            return Err(invalid("video track revision or budget"));
        }
        self.state.peer_revision =
            self.state.peer_revision.max(u32::try_from(revision).unwrap_or(u32::MAX));
        self.peer_selected_layer6 = true;
        self.state.peer_enabled = enabled.into();
        if enabled {
            self.consent.peer = true;
            self.consent.peer_accepted = true;
            if self.capability == Capability::VoiceUpgrade {
                self.consent.local = true;
                self.state.local_receive_enabled = true.into();
            }
        }
        self.state.peer_receive_enabled = self.consent.peer.into();
        self.negotiate(self.consent.local && self.consent.peer_accepted);
        Ok(())
    }
}
