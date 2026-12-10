// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A proven refusal of an ordinary admin removal must not become a queued removal.

use ramflux_crypto::large_group::{EnvAuth, EnvKind, Envelope, Lifecycle, RemoveGround};

use super::{Parts, commit, store::GroupRow};
use crate::SdkError;

pub(super) fn settle(
    parts: &Parts<'_>,
    group: &GroupRow,
    envelope: &Envelope,
    status: &str,
) -> Result<(), SdkError> {
    let header = &envelope.header;
    let admin_remove = header.kind == EnvKind::Commit
        && matches!(header.auth, EnvAuth::AdminSig(_))
        && matches!(header.lifecycle, Lifecycle::None)
        && header.added_p.is_empty()
        && !header.removed.is_empty()
        && header.removed.iter().all(|row| row.ground == RemoveGround::Admin);
    if !admin_remove || !commit::definitive_refusal(status) {
        return Ok(());
    }
    // The host answered before appending. Join the MLS rollback and outbox deletion in
    // one account-store transaction; a lost transport response never reaches this path.
    let pending = parts.store.staging();
    pending.clear_outbox(&group.group_id)?;
    let staged = parts.mls.discard_own(&group.group_id)?;
    pending.commit_staged(parts.mls, &group.group_id, staged)?;
    tracing::debug!(status, "refused admin removal rolled back");
    Ok(())
}
