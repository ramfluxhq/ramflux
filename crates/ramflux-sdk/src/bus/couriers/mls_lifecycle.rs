// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Wake and deadline ticks for DM device membership, package top-up and reconciliation.
use crate::SdkError;
use crate::bus::{connection_manager::SessionContext, couriers::writer::Writer};
use std::time::Duration;

const DEFERRED_UNLOCK_RETRY: Duration = Duration::from_millis(50);

pub(crate) async fn pass(context: SessionContext, _writer: Writer) -> Result<bool, SdkError> {
    context.clear_deferred_mls_unlock();
    context.mls_lifecycle(None, None, crate::bus::connection_manager::CallClass::Bulk).await?;
    if !context.take_deferred_mls_unlock() || context.is_stopping() {
        return Ok(false);
    }
    let mut cancel = context.cancel.clone();
    let mut stop = context.stopping_receiver();
    tokio::select! {
        biased;
        _ = cancel.changed() => Ok(false),
        _ = stop.changed() => Ok(false),
        () = tokio::time::sleep(DEFERRED_UNLOCK_RETRY) => Ok(!context.is_stopping()),
    }
}
