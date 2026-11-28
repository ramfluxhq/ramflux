// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Transient pair encryption. Only ratchet metadata persists; Typing never enters W0/W1 or history.
use super::{
    GatewayDirectMessage, GatewaySessionAccess, RamfluxClient, SdkError, SealedRouted, decode,
    invalid, report,
};
use crate::GatewayServerFrame;
use crate::bindings::{AdapterError, GeneratedErrorCode};
use ramflux_protocol::message as g;

impl RamfluxClient {
    /// Seal generated Typing on the S6c ephemeral channel, without durable send/retry state.
    /// # Errors
    /// Refuses unsupported capability, lifetime, source authority, size and crypto failures.
    pub fn prepare_typing_delivery(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: &GatewayDirectMessage,
        active: bool,
    ) -> Result<ramflux_protocol::Envelope, SdkError> {
        Ok(self.prepare_typing_update_delivery(engine, message, active)?.0)
    }

    pub(crate) fn prepare_typing_update_delivery(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: &GatewayDirectMessage,
        active: bool,
    ) -> Result<(ramflux_protocol::Envelope, g::MessageUpdate), SdkError> {
        // MLS seals commit their ratchet before publishing the RAM-only retry entry.
        // Do not wrap that commit in an application transaction that can roll it back.
        self.prepare_typing_delivery_in(engine, message, active)
    }

    fn prepare_typing_delivery_in(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: &GatewayDirectMessage,
        active: bool,
    ) -> Result<(ramflux_protocol::Envelope, g::MessageUpdate), SdkError> {
        let (source, remote) = self.typing_sender_target(engine, message, active)?;
        let expires = message
            .created_at
            .checked_add(i64::from(message.ttl))
            .and_then(|at| u64::try_from(at).ok())
            .ok_or_else(|| invalid("typing deadline overflow"))?;
        let (inner, identity, typing) =
            self.encode_typing_inner(message, &source, active, expires)?;
        let envelope = self.seal_ephemeral_inner(engine, message, &source, &remote, &inner)?;
        Ok((
            envelope,
            g::MessageUpdate {
                account_id: self.account_db()?.local_account_id.clone(),
                journal_sequence: 0,
                identity: Some(identity),
                state: Some(g::message_update::State::Content(g::Content {
                    value: Some(g::content::Value::Typing(typing)),
                })),
            },
        ))
    }

    pub(super) fn seal_ephemeral_inner(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: &GatewayDirectMessage,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        inner: &[u8],
    ) -> Result<ramflux_protocol::Envelope, SdkError> {
        let expires = message
            .created_at
            .checked_add(i64::from(message.ttl))
            .and_then(|at| u64::try_from(at).ok())
            .ok_or_else(|| invalid("ephemeral deadline overflow"))?;
        let _ = source;
        let channel = self.send_channel(remote)?;
        let shared = self.seal_ephemeral_shared(&channel, inner)?;
        let opening =
            shared.opening.as_ref().ok_or_else(|| invalid("typing report opening missing"))?;
        let report = report::assemble_target_report(
            self,
            message,
            &report::SharedReport { kcollapse: &*channel.collapse_key()?, inner, opening },
            remote,
            &report::ReportPolicy {
                outer_profile: None,
                local_device_id: &engine.config().device_id,
                mode: "ephemeral",
                priority: ramflux_protocol::Priority::Low,
            },
        )?;
        let sealed = SealedRouted {
            packet: super::mls_channel::packet(
                self,
                &shared.message,
                Some(ramflux_protocol::encode_base64url(report.collapse_tag)),
                Some(ramflux_protocol::encode_base64url(report.report_commitment)),
            )?,
            committed_a0: Some(report.a0_bytes),
            metadata_commitment: None,
            suppress_wake: true,
        };
        let mut message = message.clone();
        let envelope = crate::dm::gateway_ephemeral_envelope_from_sealed(
            &engine.sealing_config()?,
            &mut message,
            sealed,
        )?;
        Self::check_typing_frame(&envelope, expires)?;
        Ok(envelope)
    }

    fn typing_sender_target(
        &self,
        engine: &impl GatewaySessionAccess,
        message: &GatewayDirectMessage,
        active: bool,
    ) -> Result<
        (ramflux_crypto::RootQualifiedDeviceRef, ramflux_crypto::RootQualifiedDeviceRef),
        SdkError,
    > {
        use ramflux_protocol::ephemeral::GATEWAY_EPHEMERAL_CAPABILITY;

        // Session capabilities are advertised when the device proof is signed
        // (`session_push_advertise`); the stored scope only lists them in fixtures.
        let advertised = engine.config().session_push_advertise
            || engine
                .config()
                .capability_scope
                .iter()
                .any(|scope| scope == GATEWAY_EPHEMERAL_CAPABILITY);
        if !engine.ephemeral_negotiated() || !advertised {
            return Err(typing_unavailable("typing requires negotiated ephemeral mode"));
        }
        if message.ttl != if active { 5 } else { 1 } {
            return Err(AdapterError::new(
                GeneratedErrorCode::InvalidArgument,
                "typing TTL must be 5 (active) or 1 (clear)",
            )
            .into());
        }
        let source = self.owned_device_identity()?;
        let recipient = Self::qualified_recipient(message)?;
        let remote = self.device_identity(&recipient).map_err(|error| match error {
            SdkError::InboundPending(_) => {
                typing_unavailable("typing requires cached recipient authority")
            }
            other => other,
        })?;
        let scope = self
            .account_db()?
            .client_record("conversation", &message.conversation_id)?
            .ok_or_else(|| {
                typing_unavailable("typing requires an established conversation scope")
            })?;
        if scope["kind"] == "group" || !scope["group_id"].is_null() {
            return Err(AdapterError::new(
                GeneratedErrorCode::InvalidArgument,
                "Typing is DM only",
            )
            .into());
        }
        if !self.raw_reparse_scope_allowed(&remote, &message.conversation_id)? {
            return Err(AdapterError::new(
                GeneratedErrorCode::NotAuthorized,
                "Typing requires an immutable direct root binding",
            )
            .into());
        }
        if remote.root_commitment() == source.root_commitment()
            || !self.friend_link_peer_is_accepted(remote.root_commitment())?
        {
            return Err(AdapterError::new(
                GeneratedErrorCode::NotAuthorized,
                "typing recipient requires accepted root consent",
            )
            .into());
        }
        Ok((source, remote))
    }

    fn check_typing_frame(
        envelope: &ramflux_protocol::Envelope,
        expires: u64,
    ) -> Result<(), SdkError> {
        let frame = GatewayServerFrame::Ephemeral {
            envelope: envelope.clone(),
            expires_at_ms: expires
                .checked_mul(1000)
                .ok_or_else(|| invalid("typing deadline overflow"))?,
        };
        if ramflux_protocol::canonical_json_bytes(&frame)?.len() > 32_768 {
            return Err(invalid("typing exceeds ephemeral frame cap"));
        }
        Ok(())
    }

    fn encode_typing_inner(
        &self,
        message: &GatewayDirectMessage,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        active: bool,
        expires_at: u64,
    ) -> Result<(Vec<u8>, g::EventIdentity, g::Typing), SdkError> {
        let identity = g::EventIdentity {
            id: ramflux_protocol::decode_base64url(&ramflux_crypto::blake3_256_base64url(
                "ramflux.typing.event.v1",
                &ramflux_protocol::canonical_json_bytes(&(
                    source.root_commitment(),
                    source.device_id(),
                    &message.conversation_id,
                    &message.message_id,
                    message.created_at,
                    active,
                ))?,
            ))
            .map_err(|_| invalid("typing event identity malformed"))?,
            conversation_id: message.conversation_id.clone(),
            author: Some(g::QualifiedDevice {
                account_anchor: source.root_commitment().into(),
                device_id: source.device_id().into(),
                device_epoch: self
                    .device_branch
                    .as_ref()
                    .ok_or(SdkError::IdentityRootMissing)?
                    .device_epoch,
            }),
            ..Default::default()
        };
        let typing = g::Typing { active, expires_at };
        let bytes = Self::encode_generated_inner(
            identity.clone(),
            &g::Content { value: Some(g::content::Value::Typing(typing)) },
        )?;
        Ok((bytes, identity, g::Typing { active, expires_at }))
    }

    pub(crate) fn typing_conversation_before_decrypt(
        &self,
        envelope: &ramflux_protocol::Envelope,
    ) -> Result<Option<String>, SdkError> {
        let packet = decode(envelope)?;
        if packet.x3dh.is_some() {
            return Ok(None);
        }
        let header = crate::mls::channel::outer_header(&packet.ciphertext.ciphertext)?;
        let runtime = crate::mls::MlsRuntime::open_for(self, &[])?;
        crate::mls::order::ConvStore::new(runtime.mls().kv())
            .scope_of(&header.group_id)?
            .map(|bytes| {
                String::from_utf8(bytes).map_err(|_| invalid("MLS conversation index invalid"))
            })
            .transpose()
    }

    #[cfg(test)]
    pub(crate) fn open_typing_delivery(
        &self,
        envelope: &ramflux_protocol::Envelope,
        local: &str,
    ) -> Result<(g::EventIdentity, g::Typing), SdkError> {
        match self.open_ephemeral_delivery(envelope, local)? {
            super::EphemeralContent::Typing(identity, typing) => Ok((identity, typing)),
            _ => Err(invalid("ephemeral content is not known Typing")),
        }
    }
}

fn typing_unavailable(reason: &str) -> SdkError {
    AdapterError::new(GeneratedErrorCode::EphemeralUnavailable, reason).into()
}
