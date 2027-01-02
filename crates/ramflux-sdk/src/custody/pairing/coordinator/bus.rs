// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local bus dispatch into the installed `PairingActor`.
use super::{PairingWire, bus_body, registry, wire};
use crate::SdkError;
use ramflux_protocol::custody::pairing::local_dto::{JoinQrAccept, LocalResult};

/// Dispatch a pairing bus method to the actor for `account_id`.
/// # Errors
/// `NotFound` when no actor is installed, or the method/ceremony error.
pub async fn handle_bus(
    root: &std::path::Path,
    account_id: &str,
    method: &str,
    body: serde_json::Value,
) -> Result<LocalResult, SdkError> {
    let entry = registry::find(root, account_id)?;
    let mut actor = entry.actor.lock().await;
    entry.require_live()?;
    let result = match method {
        "device.pair.begin" => Box::pin(actor.begin(bus_body(body)?)).await,
        "device.pair.join" | "device.transfer.join" => {
            Box::pin(actor.join_attended(bus_body(body)?)).await
        }
        "device.pair.join_qr.accept" => {
            let accept: JoinQrAccept = bus_body(body)?;
            accept.validate().map_err(|e| wire(&e))?;
            let join = actor.take_pending_qr_join()?;
            Box::pin(actor.join_attended(join)).await
        }
        "device.pair.confirm" | "device.transfer.confirm" => {
            Box::pin(actor.confirm(&bus_body(body)?)).await
        }
        "device.pair.approve" => Box::pin(actor.approve(&bus_body(body)?)).await,
        "device.pair.cancel" | "device.transfer.cancel" => {
            Box::pin(actor.cancel(&bus_body(body)?)).await
        }
        "device.pair.status" => Box::pin(actor.status(&bus_body(body)?)).await,
        "device.transfer.begin" => Box::pin(actor.begin_full(bus_body(body)?)).await,
        "device.transfer.tail_abandon" => Box::pin(actor.tail_abandon(&bus_body(body)?)).await,
        "device.transfer.prepare" => Box::pin(actor.prepare_full_transfer(&bus_body(body)?)).await,
        "device.transfer.affirm" => Box::pin(actor.affirm_full_transfer(&bus_body(body)?)).await,
        "device.transfer.status" => {
            let request = bus_body(body)?;
            if actor.ceremony.is_none() {
                if let Some(result) = Box::pin(actor.resume_full_tail(&request)).await? {
                    Ok(result)
                } else if let Some(result) =
                    Box::pin(actor.recover_full_installation(&request)).await?
                {
                    Ok(result)
                } else {
                    Box::pin(actor.resume_full_data(&request)).await
                }
            } else {
                Box::pin(actor.transfer_status(&request)).await
            }
        }
        _ => Err(SdkError::LocalBus(format!("unsupported local bus method: {method}"))),
    };
    if result.is_ok()
        && let Err(error) = entry.remember_display(&actor)
    {
        tracing::warn!(
            error_code = crate::bus::io::local_bus_error_code(&error),
            "pairing display publication deferred"
        );
    }
    if entry.require_live().is_err() {
        actor.retire_owned_runtime().await;
        return Err(SdkError::PairingCode("Retired"));
    }
    result
}

pub(crate) async fn ceremony_role(
    root: &std::path::Path,
    account_id: &str,
) -> Result<String, SdkError> {
    let entry = registry::find(root, account_id)?;
    let actor = entry.actor.lock().await;
    entry.require_live()?;
    actor.with_ceremony(|ceremony| Ok(ceremony.role.as_str().to_owned()))
}
