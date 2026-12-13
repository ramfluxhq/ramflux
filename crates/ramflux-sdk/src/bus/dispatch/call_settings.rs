// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Public `call.settings.*` controls for the account's relay-only ICE policy.
//!
//! The policy lives in the encrypted account database. Each new peer connection reads it
//! again, so a change applies to the next call; a call already in progress keeps its
//! transport. Setting the policy drops this account's cached TURN credentials.

use crate::prelude::*;
use serde_json::{Value, json};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBody {
    always_relay: bool,
}

fn invalid() -> SdkError {
    SdkError::LocalBus("voice call: settings body".into())
}

/// Entry for `call.settings.get` and `call.settings.set`.
pub(super) fn dispatch(
    account: &mut LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    match request.method.as_str() {
        "call.settings.get" => {}
        "call.settings.set" => {
            let body: SetBody =
                serde_json::from_value(request.body.clone()).map_err(|_| invalid())?;
            account.client.account_db()?.set_calls_always_relay(body.always_relay)?;
            crate::client::call::ice::clear_account(&account.principal_commitment);
            crate::client::call::ice::clear_account(&account.gateway_config.principal_id);
        }
        _ => return Err(SdkError::LocalBus("voice call: unknown settings method".into())),
    }
    Ok(local_bus_ok(settings(account)?))
}

fn settings(account: &LocalBusAccountState) -> Result<Value, SdkError> {
    Ok(json!({ "always_relay": account.client.account_db()?.calls_always_relay()? }))
}
