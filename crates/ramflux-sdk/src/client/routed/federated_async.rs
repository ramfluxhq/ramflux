// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Federation seals through the same MLS channel as a local send.

use super::{
    Duration, GatewayDirectMessage, GatewaySessionAccess, LocalBusFederationRoute, RamfluxClient,
    Route, SdkError, SealPair,
};

pub(crate) struct SealForward<'a> {
    pub message: &'a GatewayDirectMessage,
    pub plaintext: &'a [u8],
    pub route: Route,
}
impl RamfluxClient {
    /// The pre-seal lifecycle of a send to a recipient on another node: the group's first
    /// `KeyPackage` fetch from a foreign node, then the common DM lifecycle (D5), which creates
    /// the group and queues its Welcome. Every federated send runs this before it seals.
    pub(crate) async fn prepare_federated_dm_async(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: &GatewayDirectMessage,
        federation: &LocalBusFederationRoute,
        timeout: Duration,
    ) -> Result<(), SdkError> {
        let Some(anchor) = message.recipient_principal_commitment.as_deref() else {
            return Ok(());
        };
        if !federation.target_node_id.is_empty()
            && let Err(error) =
                crate::bus::dispatch::conversation_security::cache_foreign_key_packages(
                    self, anchor, timeout,
                )
                .await
        {
            tracing::debug!(%error, "foreign key package fetch");
        }
        crate::bus::dispatch::conversation_security::ensure_dm(
            self,
            engine,
            anchor,
            &message.message_id,
        )
        .await
    }

    /// Seal for a recipient on another node. The one `PrivateMessage` of the conversation group
    /// does not depend on the recipient's node.
    pub(crate) async fn seal_federated_message_async(
        &self,
        engine: &impl GatewaySessionAccess,
        request: SealForward<'_>,
    ) -> Result<super::SealedRouted, SdkError> {
        let SealForward { message, plaintext, route } = request;
        let local = self.local_device_identity(&engine.config().device_id)?;
        self.require_pair_device_active(&local)?;
        let recipient = Self::qualified_recipient(message)?;
        self.bind_outgoing_delivery(&local, message, &route.kind)?;
        self.seal_routed_with_route(
            message,
            plaintext,
            route,
            SealPair { local: &engine.config().device_id, remote: &recipient },
        )
    }
}
