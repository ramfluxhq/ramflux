// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Signed ICE restart rounds after the local ICE link of an established call is lost.
//!
//! Either side may start a round with the existing signed `Restart` control. The caller
//! restarts ICE and sends the new offer; the callee waits for that offer. Both sides rebind
//! their sockets during the round, so the call moves onto the interfaces that exist now.
use super::hub::{Decision, Established};
use super::{Work, invalid};
use crate::SdkError;
use crate::prelude::LocalBusAccountState;
use ramflux_protocol::{CallAction, VoiceCallFailureReason};

/// Start, wait for or give up on a restart round of the established transport.
///
/// # Errors
/// The call, source or round no longer admits the transport, or the control cannot be signed.
pub(super) fn prepare(
    account: &mut LocalBusAccountState,
    id: &str,
    current: &Established,
    caller: bool,
) -> Result<Work, SdkError> {
    match account.client.voice.restart_decision(id, current.transport())? {
        Decision::Hold => Ok(Work::Idle),
        Decision::Restart => start(account, id, current, caller),
        Decision::GiveUp => {
            give_up(account, id)?;
            Ok(Work::Idle)
        }
    }
}

fn start(
    account: &mut LocalBusAccountState,
    id: &str,
    current: &Established,
    caller: bool,
) -> Result<Work, SdkError> {
    // Same group, keys, endpoint and pins: the round only gathers new candidates.
    current.validate(&account.client, id)?;
    let call = account.client.voice_calls.get(id).ok_or_else(|| invalid("call not live"))?;
    let round = call
        .signaling_generation
        .checked_add(1)
        .ok_or_else(|| invalid("signaling generation exhausted"))?;
    let mut next = call.clone();
    // The peer refuses descriptions and candidates of the lost round.
    next.pending.retain(|control| {
        !matches!(&control.body, CallAction::Sdp { .. } | CallAction::Ice { .. })
    });
    let restart =
        next.control(CallAction::Restart { generation: round }, crate::time::now_unix_timestamp())?;
    next.signaling_generation = round;
    next.row.media_generation = next.row.media_generation.saturating_add(1);
    next.queue_control(restart);
    // The hub admits the round first: if it refuses (the group is being replaced), the
    // stored row keeps its generation. If the durable write fails, roll the hub back too.
    let previous = account.client.voice.note_local_restart(id, round)?;
    // The public row's media generation advances on every restart round, as on the peer.
    if let Err(error) =
        account.client.account_db()?.write_transaction(|| account.client.persist_live_call(&next))
    {
        account.client.voice.rollback_local_restart(id, round, previous);
        return Err(error);
    }
    account.client.voice_calls.insert(id.to_owned(), next);
    tracing::info!(target: "rf_diag", kind = "voice_recovery", stage = "restart_queued", session_id = id, round, caller);
    if !caller {
        return Ok(Work::Idle);
    }
    let established = account.client.voice.established(id, round)?;
    Ok(Work::Remote(established, vec![CallAction::Restart { generation: round }], true))
}

fn give_up(account: &mut LocalBusAccountState, id: &str) -> Result<(), SdkError> {
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(()) };
    let mut next = call.clone();
    // No path, direct or relayed, came back within the bounded rounds.
    next.fail(VoiceCallFailureReason::RelayUnavailable, crate::time::now_unix_timestamp())?;
    account.client.account_db()?.write_transaction(|| account.client.persist_live_call(&next))?;
    account.client.voice_calls.insert(id.to_owned(), next);
    crate::bus::media::reconcile(account);
    tracing::warn!(target: "rf_diag", kind = "voice_recovery", stage = "restart_exhausted", session_id = id);
    Ok(())
}
