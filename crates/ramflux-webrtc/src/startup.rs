// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One diagnostic per startup stage, with no candidate addresses or key material.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Bounded milestones in a single peer connection's startup.
#[derive(Clone, Copy)]
pub enum StartupStage {
    /// Peer construction begins.
    Build,
    /// Local description installed; gathering continues independently.
    LocalDescription,
    /// First local candidate gathered.
    LocalCandidate,
    /// First candidate queued for signed signaling as its own control. Candidates that were
    /// already gathered when the first SDP was produced travel inside that SDP and never reach
    /// this stage; the `sdp_embedded` line reports their number.
    CandidateQueued,
    /// First separately trickled candidate acknowledged by signed control delivery. Absent when
    /// every candidate was embedded in the SDP.
    CandidateSent,
    /// Local SDP, with the candidates gathered when it was produced, acknowledged by signed
    /// control delivery.
    DescriptionSent,
    /// First remote candidate applied.
    RemoteCandidate,
    /// Remote description installed.
    RemoteDescription,
    /// ICE connectivity checks started.
    IceChecking,
    /// ICE reports a usable pair.
    IceConnected,
    /// Peer connection, including DTLS, reports connected.
    Connected,
    /// Gathering completed.
    GatherComplete,
    /// First inbound RTP before the jitter buffer.
    FirstRtp,
    /// First sealed frame submitted.
    FirstSend,
}

impl StartupStage {
    fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::LocalDescription => "local_description",
            Self::LocalCandidate => "local_candidate",
            Self::CandidateQueued => "candidate_queued",
            Self::CandidateSent => "candidate_sent",
            Self::DescriptionSent => "sdp_sent",
            Self::RemoteCandidate => "remote_candidate",
            Self::RemoteDescription => "remote_description",
            Self::IceChecking => "ice_checking",
            Self::IceConnected => "ice_connected",
            Self::Connected => "connected_dtls",
            Self::GatherComplete => "gather_complete",
            Self::FirstRtp => "first_rtp",
            Self::FirstSend => "first_send",
        }
    }
}

pub(crate) struct StartupTiming {
    began: Instant,
    seen: AtomicU64,
    dispatch: tracing::Dispatch,
}

impl StartupTiming {
    pub(crate) fn new() -> Self {
        Self {
            began: Instant::now(),
            seen: AtomicU64::new(0),
            dispatch: tracing::dispatcher::get_default(Clone::clone),
        }
    }

    pub(crate) fn record(&self, stage: StartupStage) {
        let bit = 1_u64 << stage as u32;
        if self.seen.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
            return;
        }
        let duration_ms = u64::try_from(self.began.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::dispatcher::with_default(&self.dispatch, || {
            tracing::info!(target: "rf_diag", kind = "voice_startup", stage = stage.name(), duration_ms);
        });
    }
}
