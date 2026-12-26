// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Directory work for sibling backfill and requested contact safety refresh.

use crate::bus::connection_manager::{AccountWork, SessionContext};
use crate::{GatewaySessionConfig, SdkDeviceManifestResponse, SdkError};
use std::cell::RefCell;
use std::{sync::Arc, time::Duration};
use tokio::sync::{Mutex, mpsc, oneshot};

#[derive(Clone, Copy, Debug)]
pub(crate) enum BackfillKind {
    Own,
    Peer,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BackfillProgress {
    Idle,
    Active,
    Pending,
}
pub(crate) enum BackfillPreparation {
    Fetch(Box<BackfillPlan>),
    Staged(BackfillProgress),
}
pub(crate) struct BackfillPlan {
    pub kind: BackfillKind,
    pub root: String,
    pub config: GatewaySessionConfig,
    pub checkpoint_key: &'static str,
    pub checkpoint: serde_json::Value,
}
pub(crate) struct SafetyPlan {
    pub peer: String,
    pub own: String,
    pub config: GatewaySessionConfig,
    pub link: serde_json::Value,
}
pub(crate) enum DirectoryWork {
    HeadRefresh(super::head_refresh::Work),
    PrepareBackfill {
        generation: u64,
        reply: oneshot::Sender<Result<BackfillPreparation, SdkError>>,
    },
    ApplyBackfill {
        generation: u64,
        plan: Box<BackfillPlan>,
        outcome: Result<SdkDeviceManifestResponse, SdkError>,
        reply: oneshot::Sender<Result<BackfillProgress, SdkError>>,
    },
    PrepareSafety {
        generation: u64,
        root: String,
        reply: oneshot::Sender<Result<Option<SafetyPlan>, SdkError>>,
    },
    ApplySafety {
        generation: u64,
        plan: Box<SafetyPlan>,
        own: Box<SdkDeviceManifestResponse>,
        peer: SdkDeviceManifestResponse,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
}
const ATTEMPT: Duration = Duration::from_secs(5);
const ACTIVE_STEP: Duration = Duration::from_millis(10);
const PENDING_WAKE_FLOOR: Duration = Duration::from_millis(250);
const BACKFILL_MAX_BACKOFF: Duration = Duration::from_secs(60);

thread_local! {
    static PAUSED: RefCell<Option<DirectoryWork>> = const { RefCell::new(None) };
}

pub(crate) fn stash_paused(work: DirectoryWork) {
    let _ = PAUSED.try_with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = Some(work);
        }
    });
}

pub(crate) fn take_paused() -> Option<DirectoryWork> {
    PAUSED
        .try_with(|slot| slot.try_borrow_mut().ok().and_then(|mut guard| guard.take()))
        .ok()
        .flatten()
}

fn backfill_delay(idle: bool, streak: &mut u32, jitter_byte: u8) -> Duration {
    if idle {
        *streak = 0;
        let jitter_ms = u64::from(jitter_byte) * 6_000 / 255;
        Duration::from_secs(60) + Duration::from_millis(jitter_ms)
    } else {
        *streak = streak.saturating_add(1);
        let shift = streak.saturating_sub(1).min(4);
        let attempt_ms = u64::try_from(ATTEMPT.as_millis()).unwrap_or(u64::MAX);
        let max_ms = u64::try_from(BACKFILL_MAX_BACKOFF.as_millis()).unwrap_or(u64::MAX);
        let base_ms = attempt_ms.saturating_mul(1_u64 << shift).min(max_ms);
        let jitter_ms = (base_ms / 4) * u64::from(jitter_byte) / 255;
        Duration::from_millis(base_ms + jitter_ms)
    }
}

fn next_backfill_delay(
    result: &Result<BackfillProgress, SdkError>,
    streak: &mut u32,
    jitter_byte: u8,
) -> (Duration, bool) {
    match result {
        Ok(BackfillProgress::Active) => {
            *streak = 0;
            (ACTIVE_STEP, false)
        }
        Ok(BackfillProgress::Idle) => (backfill_delay(true, streak, jitter_byte), false),
        Ok(BackfillProgress::Pending) => (backfill_delay(false, streak, jitter_byte), false),
        Err(_) => (backfill_delay(false, streak, jitter_byte), true),
    }
}

pub(crate) async fn backfill(
    context: SessionContext,
    writer: crate::bus::connection_manager::WorkSender,
) {
    let mut cancel = context.cancel.clone();
    let mut streak = 0_u32;
    loop {
        let pass = backfill_pass(context.generation, &writer);
        let result = tokio::select! {biased;_=cancel.changed()=>break,result=pass=>result};
        let jitter_byte = ramflux_crypto::random_32()
            .map_or(0, |bytes| bytes.first().copied().unwrap_or_default());
        let (delay, failed) = next_backfill_delay(&result, &mut streak, jitter_byte);
        let is_pending = matches!(result, Ok(BackfillProgress::Pending));
        if let Err(error) = result {
            tracing::debug!(%error,"own-contact backfill deferred");
        }
        if is_pending {
            tokio::select! {
                biased;
                _=cancel.changed()=>break,
                ()=tokio::time::sleep(PENDING_WAKE_FLOOR.min(delay))=>{}
            }
        }
        let remaining = if is_pending { delay.saturating_sub(PENDING_WAKE_FLOOR) } else { delay };
        let woke = tokio::select! {
            biased;
            _=cancel.changed()=>break,
            ()=tokio::time::sleep(remaining)=>false,
            ()=context.courier_wake("own-contact-backfill"),if !failed=>true,
        };
        if woke {
            streak = 0;
        }
    }
}
async fn backfill_pass(
    generation: u64,
    writer: &crate::bus::connection_manager::WorkSender,
) -> Result<BackfillProgress, SdkError> {
    let (reply, response) = oneshot::channel();
    writer
        .send(AccountWork::Directory(Box::new(DirectoryWork::PrepareBackfill {
            generation,
            reply,
        })))
        .await
        .map_err(|_| stopped())?;
    let plan = match response.await.map_err(|_| stopped())?? {
        BackfillPreparation::Fetch(plan) => plan,
        BackfillPreparation::Staged(progress) => return Ok(progress),
    };
    let outcome = fetch(&plan.config, &plan.root).await;
    let (reply, response) = oneshot::channel();
    writer
        .send(AccountWork::Directory(Box::new(DirectoryWork::ApplyBackfill {
            generation,
            plan,
            outcome,
            reply,
        })))
        .await
        .map_err(|_| stopped())?;
    response.await.map_err(|_| stopped())?
}

pub(crate) async fn safety(
    mut context: SessionContext,
    writer: crate::bus::connection_manager::WorkSender,
    requests: Arc<Mutex<mpsc::Receiver<String>>>,
) {
    loop {
        let root = tokio::select! {biased;_=context.cancel.changed()=>break,root=async {requests.lock().await.recv().await}=>root};
        let Some(root) = root else {
            break;
        };
        let pass = safety_pass(context.generation, &writer, root);
        let result = tokio::select! {biased;_=context.cancel.changed()=>break,result=pass=>result};
        if let Err(error) = result {
            tracing::debug!(%error,"contact safety refresh deferred");
        }
        tokio::select! {biased;_=context.cancel.changed()=>break,()=tokio::time::sleep(ATTEMPT)=>{}}
    }
}
async fn safety_pass(
    generation: u64,
    writer: &crate::bus::connection_manager::WorkSender,
    root: String,
) -> Result<(), SdkError> {
    let (reply, response) = oneshot::channel();
    writer
        .send(AccountWork::Directory(Box::new(DirectoryWork::PrepareSafety {
            generation,
            root,
            reply,
        })))
        .await
        .map_err(|_| stopped())?;
    let Some(plan) = response.await.map_err(|_| stopped())?? else {
        return Ok(());
    };
    let own = fetch(&plan.config, &plan.own).await?;
    let peer = fetch(&plan.config, &plan.peer).await?;
    let (reply, response) = oneshot::channel();
    writer
        .send(AccountWork::Directory(Box::new(DirectoryWork::ApplySafety {
            generation,
            plan: Box::new(plan),
            own: Box::new(own),
            peer,
            reply,
        })))
        .await
        .map_err(|_| stopped())?;
    response.await.map_err(|_| stopped())?
}
pub(crate) async fn fetch(
    config: &GatewaySessionConfig,
    root: &str,
) -> Result<SdkDeviceManifestResponse, SdkError> {
    let started = std::time::Instant::now();
    tokio::time::timeout(ATTEMPT, async {
        crate::prekey::sdk_gateway_get_json::<Option<SdkDeviceManifestResponse>>(
            config,
            &format!("/mvp1/device-manifest/{root}"),
        )
        .await?
        .map(|manifest| manifest.fetched_from(started))
        .ok_or_else(|| SdkError::InboundPending("directory response unavailable".into()))
    })
    .await
    .map_err(|_| SdkError::NodeTimeout { retry_after_ms: 5_000 })?
}
fn stopped() -> SdkError {
    ramflux_transport::TransportError::ShutdownDraining.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backfill_delay_backs_off_exponentially_and_resets_on_idle() {
        let mut streak = 0_u32;
        for expected_secs in [5, 10, 20, 40, 60, 60] {
            let delay = backfill_delay(false, &mut streak, 0);
            assert_eq!(
                delay,
                Duration::from_secs(expected_secs),
                "non-idle delay without jitter must step exponentially up to 60s"
            );
        }
        assert_eq!(streak, 6, "streak increments once per non-idle iteration");

        let idle_delay = backfill_delay(true, &mut streak, 0);
        assert_eq!(idle_delay, Duration::from_secs(60), "idle delay without jitter must be 60s");
        assert_eq!(streak, 0, "idle result must reset failure/pending streak");

        let mut jitter_streak = 0_u32;
        for expected_ms in [6_250, 12_500, 25_000, 50_000, 75_000, 75_000] {
            let delay = backfill_delay(false, &mut jitter_streak, u8::MAX);
            assert_eq!(
                delay,
                Duration::from_millis(expected_ms),
                "max jitter byte must add bounded +25% positive jitter"
            );
        }
        let idle_jitter_delay = backfill_delay(true, &mut jitter_streak, u8::MAX);
        assert_eq!(
            idle_jitter_delay,
            Duration::from_secs(66),
            "idle max jitter byte must add bounded +6s positive jitter"
        );
        assert_eq!(jitter_streak, 0, "idle result must reset jittered streak");
    }

    #[test]
    fn active_backfill_uses_short_step_and_resets_streak_without_weakening_error_backoff() {
        let mut streak = 0_u32;
        for expected_secs in [5, 10, 20] {
            let (delay, failed) =
                next_backfill_delay(&Ok(BackfillProgress::Pending), &mut streak, 0);
            assert_eq!(delay, Duration::from_secs(expected_secs));
            assert!(!failed);
        }
        assert_eq!(streak, 3);

        let (delay, failed) =
            next_backfill_delay(&Ok(BackfillProgress::Active), &mut streak, u8::MAX);
        assert_eq!(delay, ACTIVE_STEP, "local multi-pass staging must chain immediately");
        assert!(!failed);
        assert_eq!(streak, 0, "active local progress must reset pending backoff streak");

        let (delay, failed) = next_backfill_delay(
            &Err(SdkError::InboundPending("directory unavailable".into())),
            &mut streak,
            0,
        );
        assert_eq!(delay, Duration::from_secs(5), "errors must still back off exponentially");
        assert!(failed, "errors must suppress courier_wake bypass");
        assert_eq!(streak, 1);
    }
}
