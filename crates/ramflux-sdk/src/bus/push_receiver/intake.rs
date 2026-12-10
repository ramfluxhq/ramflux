// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Activated Deliver/Resync intake: durable W0, then RAM reorder, then contiguous `ApplyPage`.

use super::reorder::{AdmitOutcome, CatchUpHint, DurableW0};
use crate::SdkError;
use crate::bus::connection_manager::subscriptions::SessionEvent;
use crate::bus::connection_manager::{
    AccountWork, ConnectionHandle, NetworkingState, ReceiveEntry, ReceiveTurn,
};
use crate::gateway::frame_dispatch::FrameKind;
use crate::gateway::session_push::CapableEvent;
use crate::{GatewayInboxEntry, time::now_unix_timestamp};
use ramflux_storage::ReceiveStage;
use std::collections::BTreeMap;
use tokio::sync::{oneshot, watch};

/// Wait until Live (the worker replaces the hub in `announce_live`), then subscribe.
pub(crate) async fn run(
    handle: ConnectionHandle,
    work: crate::bus::connection_manager::WorkSender,
) {
    let mut stop = handle.stopping();
    while wait_live(&handle, &mut stop).await {
        Box::pin(run_session(&handle, &work, &mut stop)).await;
    }
}

async fn wait_live(handle: &ConnectionHandle, stop: &mut watch::Receiver<bool>) -> bool {
    let mut changed = handle.snapshot_watch();
    loop {
        if *stop.borrow() {
            return false;
        }
        if handle.snapshot().state == NetworkingState::Live {
            return true;
        }
        tokio::select! {
            biased;
            _ = stop.changed() => return false,
            result = changed.changed() => {
                if result.is_err() {
                    return false;
                }
            }
        }
    }
}

async fn run_session(
    handle: &ConnectionHandle,
    work: &crate::bus::connection_manager::WorkSender,
    stop: &mut watch::Receiver<bool>,
) {
    let generation = handle.generation();
    let mut changed = handle.snapshot_watch();
    let mut events =
        handle.subscribe([FrameKind::Deliver, FrameKind::Resync, FrameKind::NotificationsCleared]);
    let mut pending = BTreeMap::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => return,
            event = events.recv() => {
                let Some(event) = event else {
                    return;
                };
                if matches!(event, SessionEvent::Disconnected { .. })
                    || handle.snapshot().state != NetworkingState::Live
                {
                    return;
                }
                if let Err(error) = Box::pin(handle_event(handle, work, &mut pending, event)).await
                {
                    tracing::debug!(%error, "deliver intake deferred");
                }
            }
            result = changed.changed() => {
                if result.is_err() || handle.generation() != generation
                    || handle.snapshot().state != NetworkingState::Live
                {
                    return;
                }
                // A completed catch-up can close the hole before buffered live rows.
                // Its readiness notification must drain those rows without another push.
                if let Err(error) = Box::pin(drain_ready(handle, work, &mut pending)).await {
                    tracing::debug!(%error, "contiguous deliver intake deferred");
                }
            }
        }
    }
}

async fn drain_ready(
    handle: &ConnectionHandle,
    work: &crate::bus::connection_manager::WorkSender,
    pending: &mut BTreeMap<u64, GatewayInboxEntry>,
) -> Result<(), SdkError> {
    // Intake cannot add rows while this drain is running; each page removes at least one.
    for _ in 0..pending.len() {
        let Some(seq) = handle.reorder().peek_contiguous().first().copied() else {
            return Ok(());
        };
        if !pending.contains_key(&seq) {
            return Ok(());
        }
        // The pending map contains only rows with a successful durable W0 witness.
        // Refresh the fence on the actor; catch-up may have advanced it since staging.
        let generation = handle.generation();
        let turn = crate::bus::couriers::writer::Writer::new(work.clone(), generation)
            .apply(move |account| {
                crate::bus::sync_driver::source::w0::actor_turn(account, generation)
            })
            .await?;
        let Some(turn) = turn else {
            return Ok(());
        };
        handle
            .reorder()
            .advance_cursor(handle.receive_now_ms(), turn.cursor)
            .map_err(|error| SdkError::InboundRejected(error.to_string()))?;
        pending.retain(|seq, _| *seq > turn.cursor);
        let Some(seq) = handle.reorder().peek_contiguous().first().copied() else {
            return Ok(());
        };
        handle.reorder().note_local_work();
        apply_ready(handle, work, pending, turn, seq).await?;
    }
    Ok(())
}

async fn handle_event(
    handle: &ConnectionHandle,
    work: &crate::bus::connection_manager::WorkSender,
    pending: &mut BTreeMap<u64, GatewayInboxEntry>,
    event: SessionEvent,
) -> Result<(), SdkError> {
    match event {
        SessionEvent::Capable { event, generation } => {
            if generation != handle.generation() {
                return Ok(());
            }
            Box::pin(apply_capable(handle, work, pending, event)).await
        }
        SessionEvent::Frame { frame, generation }
            if matches!(*frame, crate::GatewayServerFrame::NotificationsCleared {}) =>
        {
            // The read fan-out reached this session (K12): publish the account event once.
            if generation != handle.generation() {
                return Ok(());
            }
            crate::bus::couriers::writer::Writer::new(work.clone(), generation)
                .apply(|account| {
                    account.notifications_cleared_pending =
                        account.notifications_cleared_pending.saturating_add(1);
                    Ok(())
                })
                .await
        }
        SessionEvent::Lagged { generation, .. } => {
            if generation == handle.generation() {
                handle.reorder().note_hint(CatchUpHint::Lagged);
                handle.wake_receive();
            }
            Ok(())
        }
        SessionEvent::Disconnected { .. } | SessionEvent::Frame { .. } => Ok(()),
    }
}

async fn apply_capable(
    handle: &ConnectionHandle,
    work: &crate::bus::connection_manager::WorkSender,
    pending: &mut BTreeMap<u64, GatewayInboxEntry>,
    event: std::sync::Arc<CapableEvent>,
) -> Result<(), SdkError> {
    match &*event {
        CapableEvent::Deliver { entry, incarnation_id, retain_until } => {
            handle.receive_observations().deliver();
            Box::pin(stage_and_admit(
                handle,
                work,
                pending,
                entry.clone(),
                incarnation_id.as_str(),
                *retain_until,
            ))
            .await
        }
        CapableEvent::Resync { .. } => {
            handle.reorder().note_hint(CatchUpHint::Resync);
            handle.wake_receive();
            Ok(())
        }
    }
}

async fn stage_and_admit(
    handle: &ConnectionHandle,
    work: &crate::bus::connection_manager::WorkSender,
    pending: &mut BTreeMap<u64, GatewayInboxEntry>,
    entry: GatewayInboxEntry,
    incarnation: &str,
    retain_until: i64,
) -> Result<(), SdkError> {
    let seq = entry.inbox_seq;
    let Some((witness, turn)) =
        request_stage(handle, work, entry.clone(), incarnation, retain_until).await?
    else {
        return Ok(());
    };
    let json = serde_json::to_vec(&entry).unwrap_or_default();
    let outcome = handle.reorder().admit(handle.receive_now_ms(), seq, json.len(), witness);
    match outcome {
        AdmitOutcome::ReadyToApply { seq } => {
            pending.insert(seq, entry);
            handle.reorder().note_local_work();
            apply_ready(handle, work, pending, turn, seq).await
        }
        AdmitOutcome::Buffered { seq, evicted } => {
            pending.insert(seq, entry);
            for dropped in evicted {
                pending.remove(&dropped);
            }
            handle.wake_receive();
            Ok(())
        }
        AdmitOutcome::Evicted { evicted, .. } => {
            for dropped in evicted {
                pending.remove(&dropped);
            }
            handle.wake_receive();
            Ok(())
        }
        AdmitOutcome::Duplicate { .. } | AdmitOutcome::Refused { .. } => Ok(()),
    }
}

async fn request_stage(
    handle: &ConnectionHandle,
    work: &crate::bus::connection_manager::WorkSender,
    entry: GatewayInboxEntry,
    incarnation: &str,
    retain_until: i64,
) -> Result<Option<(DurableW0, ReceiveTurn)>, SdkError> {
    let (reply, response) = oneshot::channel();
    work.send(AccountWork::StageIntake {
        generation: handle.generation(),
        entry: Box::new(entry),
        incarnation: incarnation.to_owned(),
        retain_until,
        reply,
    })
    .await
    .map_err(|_| handle.pending())?;
    response.await.map_err(|_| handle.pending())?
}

async fn apply_ready(
    handle: &ConnectionHandle,
    work: &crate::bus::connection_manager::WorkSender,
    pending: &mut BTreeMap<u64, GatewayInboxEntry>,
    mut turn: ReceiveTurn,
    seq: u64,
) -> Result<(), SdkError> {
    apply_one(handle, work, pending, &turn, seq).await?;
    turn.cursor = seq;
    let contiguous = handle.reorder().peek_contiguous();
    for next in contiguous {
        apply_one(handle, work, pending, &turn, next).await?;
        turn.cursor = next;
    }
    // Live Deliver with a ledger writes WA in ApplyPage and skips ack_prepared.
    // run_anchored then waits on planner/gap/receive_wake and never ticks the 1s
    // ACK flush, so a contiguous first live apply would leave the node cursor at
    // inbox_seq=0. Force-flush the just-written WA on this same intake pass.
    crate::bus::connection_manager::receive::flush_acks(
        handle,
        work,
        handle.generation(),
        true,
        handle.call_timeout(),
    )
    .await
}

async fn apply_one(
    handle: &ConnectionHandle,
    work: &crate::bus::connection_manager::WorkSender,
    pending: &mut BTreeMap<u64, GatewayInboxEntry>,
    turn: &ReceiveTurn,
    seq: u64,
) -> Result<(), SdkError> {
    let Some(entry) = pending.remove(&seq) else {
        return Ok(());
    };
    let _ = crate::bus::connection_manager::receive::apply_entry(
        handle,
        work,
        handle.generation(),
        ReceiveEntry { entry, retry_key: None, replay: false, turn: Some(turn.clone()) },
        handle.call_timeout(),
        Box::default(),
    )
    .await?;
    handle
        .reorder()
        .applied(handle.receive_now_ms(), seq)
        .map_err(|error| SdkError::InboundRejected(error.to_string()))?;
    Ok(())
}

/// Actor-side W0 stage. Pause/erase produce no witness; conflict is a typed refusal.
pub(crate) fn stage_on_actor(
    account: &crate::bus::state::LocalBusAccountState,
    generation: u64,
    entry: &GatewayInboxEntry,
    incarnation: &str,
    retain_until: i64,
) -> Result<Option<(DurableW0, ReceiveTurn)>, SdkError> {
    let Some(turn) = crate::bus::sync_driver::source::w0::actor_turn(account, generation)? else {
        return Ok(None);
    };
    if turn.incarnation != incarnation {
        return Err(SdkError::InboundRejected("receive intake incarnation mismatch".into()));
    }
    let json = serde_json::to_vec(entry)?;
    let key = account.client.inbox_admission_key(entry)?;
    let result = crate::bus::sync_driver::source::w0::SourceW0::from_actor(&turn, generation)
        .stage(
            account.client.account_db()?,
            ReceiveStage {
                target: &turn.target,
                incarnation: &turn.incarnation,
                sequence: entry.inbox_seq,
                entry_json: &json,
                admission_key: &key,
                retain_until,
                first_seen: now_unix_timestamp(),
            },
        )?;
    match DurableW0::from_stage(entry.inbox_seq, result) {
        Some(witness) => Ok(Some((witness, turn))),
        None => match result {
            ramflux_storage::ReceiveStageResult::Conflict { .. } => {
                Err(SdkError::InboundRejected("receive stage conflict".into()))
            }
            _ => Ok(None),
        },
    }
}
