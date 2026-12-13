// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Lifecycle checkpoints for single-courier fixtures without a complete account actor.

use super::AccountWork;
use crate::SdkError;
use crate::bus::state::LocalBusAccountState;

/// Mirror the actor's `EnsureDm` checkpoint using the real lifecycle and resident transport.
pub(crate) fn apply(
    account: &mut LocalBusAccountState,
    work: AccountWork,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SdkError>> + '_>> {
    Box::pin(async move {
        let AccountWork::EnsureDm { generation, anchor, manifest, class, reply } = work else {
            return Err(SdkError::LocalBus("test: unexpected courier checkpoint".into()));
        };
        let handle = account.connection.as_ref().ok_or(SdkError::GatewaySessionNotEstablished)?;
        if generation != handle.generation() || reply.is_closed() {
            return Ok(());
        }
        let result = async {
            let Some((anchor, operation)) = anchor else {
                return crate::bus::dispatch::conversation_security::on_unlock(account).await;
            };
            if let Some(manifest) = manifest {
                account.client.accept_fetched_device_manifest(*manifest, &anchor, "mls-prepare")?;
            }
            let mut engine = account.session_client().await?.with_class(class);
            let result = crate::bus::dispatch::conversation_security::ensure_dm(
                &account.client,
                &mut engine,
                &anchor,
                &operation,
            )
            .await;
            account.apply_session_metadata(engine);
            result
        }
        .await;
        let _ = reply.send(result);
        Ok(())
    })
}
