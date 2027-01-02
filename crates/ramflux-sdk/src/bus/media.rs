// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Typed in-process control, routed to the existing account writer. Never serializes keys.

pub(crate) mod video;

use super::actor::{AccountActor, PrivateCommand};
use crate::SdkError;
use crate::client::call::InProcessMediaStatus;
use crate::client::call::media_owner::{NativeVideoHandle, PcmCarrier};
use ramflux_media::video::access_unit::AccessUnit;
use ramflux_webrtc::video::{EncoderStatus, FrameRefusal, VideoFrame};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

pub(crate) enum MediaCommand {
    Open { call_id: String, expected_seq: u64 },
    Status { call_id: String },
    AudioActive { call_id: String, active: bool },
    Close { call_id: String },
}

pub(crate) enum MediaResult {
    Status(Box<InProcessMediaStatus>),
}

/// Trusted host-side control of the engine in this process; adapters see PCM only.
/// Obtain it from an immutable in-process [`crate::LocalBusConfig`] before starting its daemon.
#[derive(Clone, Default)]
pub struct InProcessMediaControl {
    actors: Arc<Mutex<BTreeMap<String, AccountActor>>>,
    video: Arc<Mutex<BTreeMap<String, (String, NativeVideoHandle)>>>,
    carrier: PcmCarrier,
}

impl InProcessMediaControl {
    /// The socket daemon has no host audio callbacks: PCM stays on `call.transport.*`.
    pub(crate) fn carry_pcm_on_bus(&mut self) {
        self.carrier = PcmCarrier::Bus;
    }

    pub(crate) const fn carrier(&self) -> PcmCarrier {
        self.carrier
    }

    pub(super) fn register(&self, account: &str, actor: AccountActor) {
        self.actors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(account.to_owned(), actor);
    }

    /// Move the session once into the SDK engine, initially with host audio inactive.
    /// # Errors
    /// Returns account, sequence, ownership, authority or startup refusal without exporting keys.
    pub async fn open(
        &self,
        account: &str,
        call_id: &str,
        expected_seq: u64,
    ) -> Result<InProcessMediaStatus, SdkError> {
        self.status_request(
            account,
            MediaCommand::Open { call_id: call_id.to_owned(), expected_seq },
        )
        .await
    }

    /// Current SDK-fenced snapshot, without consuming another session.
    /// # Errors
    /// Returns the owning writer's typed refusal.
    pub async fn status(
        &self,
        account: &str,
        call_id: &str,
    ) -> Result<InProcessMediaStatus, SdkError> {
        self.status_request(account, MediaCommand::Status { call_id: call_id.to_owned() }).await
    }

    /// Report audio readiness. A host report cannot open an SDK authority gate.
    /// # Errors
    /// Returns the owning writer's typed refusal.
    pub async fn audio_active(
        &self,
        account: &str,
        call_id: &str,
        active: bool,
    ) -> Result<InProcessMediaStatus, SdkError> {
        self.status_request(
            account,
            MediaCommand::AudioActive { call_id: call_id.to_owned(), active },
        )
        .await
    }

    /// Close and drain. This does not hang up or allow a second take.
    /// # Errors
    /// Returns the owning writer's typed refusal.
    pub async fn close(
        &self,
        account: &str,
        call_id: &str,
    ) -> Result<InProcessMediaStatus, SdkError> {
        self.status_request(account, MediaCommand::Close { call_id: call_id.to_owned() }).await
    }

    pub(crate) fn publish_video(&self, account: &str, call: &str, handle: NativeVideoHandle) {
        self.video
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(account.to_owned(), (call.to_owned(), handle));
    }

    fn video_handle(&self, account: &str, call: &str) -> Result<NativeVideoHandle, FrameRefusal> {
        let slots = self.video.try_lock().map_err(|_| FrameRefusal::Busy)?;
        let (id, handle) = slots.get(account).ok_or(FrameRefusal::NotEnabled)?;
        if id != call {
            return Err(FrameRefusal::HandleClosed);
        }
        Ok(handle.clone())
    }

    pub(crate) fn submit_video(
        &self,
        account: &str,
        call: &str,
        unit: AccessUnit,
    ) -> Result<(), FrameRefusal> {
        self.video_handle(account, call)?.submit(unit)
    }

    pub(crate) fn take_video(
        &self,
        account: &str,
        call: &str,
        capacity: usize,
    ) -> Result<Option<VideoFrame>, FrameRefusal> {
        self.video_handle(account, call)?.take(capacity)
    }

    pub(crate) fn video_status(
        &self,
        account: &str,
        call: &str,
    ) -> Result<EncoderStatus, FrameRefusal> {
        self.video_handle(account, call)?.status()
    }

    async fn status_request(
        &self,
        account: &str,
        command: MediaCommand,
    ) -> Result<InProcessMediaStatus, SdkError> {
        let MediaResult::Status(status) = self.request(account, command).await?;
        Ok(*status)
    }

    async fn request(&self, account: &str, command: MediaCommand) -> Result<MediaResult, SdkError> {
        let actor = self
            .actors
            .lock()
            .map_err(|_| SdkError::LocalBusPermissionDenied)?
            .get(account)
            .cloned()
            .ok_or_else(|| SdkError::AccountNotOpen(account.to_owned()))?;
        let (reply, response) = oneshot::channel();
        actor.send_private(PrivateCommand::Media { command, reply })?;
        tokio::time::timeout(std::time::Duration::from_secs(25), response)
            .await
            .map_err(|_| SdkError::LocalBus("voice call: engine control deadline exceeded".into()))?
            .map_err(|_| SdkError::AccountNotOpen(account.to_owned()))?
    }
}

pub(super) fn apply(
    account: &mut super::state::LocalBusAccountState,
    command: MediaCommand,
) -> Result<MediaResult, SdkError> {
    reconcile(account);
    let client = &mut account.client;
    match command {
        MediaCommand::Open { call_id, expected_seq } => {
            let carrier = account_carrier(account);
            let control = account
                .native_setup
                .as_ref()
                .and_then(super::protocol::LocalBusConfig::media_control);
            let id = session_account(&account.client);
            let status = account.client.start_owned_media(&call_id, expected_seq, carrier)?;
            if let Some(control) = control
                && let Some(id) = id
                && let Some(owned) = account.client.in_process_media.as_ref()
            {
                control.publish_video(&id, &call_id, owned.video_handle());
            }
            Ok(MediaResult::Status(Box::new(status)))
        }
        MediaCommand::Status { call_id } => client
            .in_process_media_status(&call_id)
            .map(|status| MediaResult::Status(Box::new(status))),
        MediaCommand::AudioActive { call_id, active } => client
            .set_in_process_audio_active(&call_id, active)
            .map(|status| MediaResult::Status(Box::new(status))),
        MediaCommand::Close { call_id } => client
            .close_in_process_media(&call_id)
            .map(|status| MediaResult::Status(Box::new(status))),
    }
}

/// Install a call's new transport into its owned session.
///
/// A bus daemon has no host open step (its host never takes the PCM bridge), so the first
/// transport of an answered call opens the session here: the video gate and handle then exist
/// for `call.transport.video_*` without `call.media.open`. A bridge host still opens explicitly.
pub(crate) fn attach(account: &mut super::state::LocalBusAccountState, call_id: &str) {
    if let Some(control) =
        account.native_setup.as_ref().and_then(super::protocol::LocalBusConfig::media_control)
        && control.carrier == PcmCarrier::Bus
        && let Err(error) = open_on_bus(account, &control, call_id)
    {
        tracing::warn!(target: "rf_diag", kind = "media_open", stage = "bus_open_refused",
            session_id = call_id, %error);
    }
    account.client.attach_voice_pump(call_id);
}

fn open_on_bus(
    account: &mut super::state::LocalBusAccountState,
    control: &InProcessMediaControl,
    call_id: &str,
) -> Result<(), SdkError> {
    // Retire a session whose call ended and release its reservation before the next take.
    account.client.reconcile_in_process_media()?;
    let client = &mut account.client;
    if let Some(owned) = client.in_process_media.as_deref() {
        let current = owned.receipt.call_id.as_str();
        // Same call: already open, or closed by the host (no second take). Another live call
        // keeps the process's one session.
        if current == call_id
            || client.voice_calls.get(current).is_some_and(|call| call.row.state != "ended")
        {
            return Ok(());
        }
    }
    // `commit` also runs for idle work while the call still rings. Open only once the call
    // is answered and unheld and its transport exists, so the session binds the settled
    // peer and call reference instead of retiring at the first binding change.
    let Some(seq) = client
        .voice_calls
        .get(call_id)
        .filter(|call| call.row.state == "active" && !call.media_held)
        .map(|call| call.row.seq)
    else {
        return Ok(());
    };
    if client.voice.transport(call_id).is_err() {
        return Ok(());
    }
    let Some(id) = session_account(client) else { return Ok(()) };
    let _ = client.start_owned_media(call_id, seq, PcmCarrier::Bus)?;
    if let Some(owned) = client.in_process_media.as_ref() {
        control.publish_video(&id, call_id, owned.video_handle());
    }
    Ok(())
}

pub(crate) fn account_carrier(account: &super::state::LocalBusAccountState) -> PcmCarrier {
    account
        .native_setup
        .as_ref()
        .and_then(super::protocol::LocalBusConfig::media_control)
        .map_or(account.client.pcm_carrier, |control| control.carrier)
}

/// The account that owns this client's media session. One daemon serves several accounts and
/// `call.transport.video_*` looks a handle up by the request's account, so the handle is keyed
/// by the session's own account, never by the account index's active setting.
fn session_account(client: &crate::RamfluxClient) -> Option<String> {
    client.account_db().ok().map(|db| db.local_account_id.clone())
}

pub(crate) fn reconcile(account: &super::state::LocalBusAccountState) {
    let current = account.connection.as_ref().and_then(|handle| {
        let snapshot = handle.snapshot();
        // The home rejected this session's authority. A reconnect may establish
        // new authority, but it cannot revive the consumed media session.
        if matches!(snapshot.last_reason.as_deref(), Some("renewal_refused" | "branch_revoked")) {
            account
                .client
                .stop_in_process_media(crate::client::call::media_gate::GateReason::Terminal);
            return None;
        }
        handle
            .metadata()
            .filter(|metadata| {
                snapshot.state == super::connection_manager::NetworkingState::Live
                    && metadata.generation == snapshot.generation
            })
            .and_then(|metadata| metadata.session.call_session_generation.clone())
    });
    *account.client.media_connection_generation.borrow_mut() = current;
    // A failed journal append leaves the mark unchanged, so the next reconcile retries it.
    let _ = account.client.reconcile_in_process_media();
}
