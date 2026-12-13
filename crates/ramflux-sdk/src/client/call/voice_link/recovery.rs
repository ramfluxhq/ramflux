// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Signed next-round coordination for fresh transport work on a replacement group.
use super::{Work, invalid, load_keying};
use crate::SdkError;
use crate::prelude::LocalBusAccountState;
use ramflux_protocol::CallAction;

pub(super) fn prepare(account: &mut LocalBusAccountState, id: &str) -> Result<Work, SdkError> {
    let Some(minimum_round) = account.client.voice.replacement_round(id)? else {
        return Ok(Work::Idle);
    };
    let call = account.client.voice_calls.get(id).ok_or_else(|| invalid("call not live"))?;
    // A fresh transport never bypasses the current endpoint, pin or group checks.
    let _current = load_keying(&account.client, call)?;
    let caller = call.local == call.caller;
    if caller {
        let round = call
            .signaling_generation
            .checked_add(1)
            .ok_or_else(|| invalid("signaling generation exhausted"))?;
        if round < minimum_round {
            return Err(invalid("replacement restart predates its reservation"));
        }
        let mut next = call.clone();
        // Preserve any unsent round transitions: skipping one would strand the
        // peer if a second group replacement superseded an asynchronous startup.
        next.pending.retain(|control| {
            !matches!(&control.body, CallAction::Sdp { .. } | CallAction::Ice { .. })
        });
        let restart = next.control(
            CallAction::Restart { generation: round },
            crate::time::now_unix_timestamp(),
        )?;
        next.signaling_generation = round;
        next.row.media_generation = next.row.media_generation.saturating_add(1);
        next.pending.push(restart);
        let mut startup = account.client.voice.claim_replacement(id, round)?;
        startup.video = next.video.is_capable();
        account.client.voice_calls.insert(id.to_owned(), next);
        return Ok(Work::Offer(startup));
    }
    let round = call.signaling_generation;
    if round < minimum_round {
        return Ok(Work::Idle);
    }
    let mut inbox = account.client.voice.take_inbox(id);
    let offer = inbox.iter().position(|action| {
        matches!(action,
        CallAction::Sdp { generation, sdp_type, .. } if *generation == round && sdp_type == "offer")
    });
    let sdp = offer.and_then(|index| inbox.remove(index)).and_then(|action| match &action {
        CallAction::Sdp { sdp, .. } => Some(sdp.clone()),
        _ => None,
    });
    // The newly constructed answerer has no prior peer connection to restart.
    inbox.retain(|action| !matches!(action, CallAction::Restart { .. }));
    account.client.voice.put_inbox(id, inbox);
    let Some(sdp) = sdp else { return Ok(Work::Idle) };
    let mut startup = account.client.voice.claim_replacement(id, round)?;
    startup.video = call.video.is_capable();
    Ok(Work::Answer(startup, sdp))
}
