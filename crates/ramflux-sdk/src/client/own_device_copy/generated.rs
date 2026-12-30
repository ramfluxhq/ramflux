// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Reuse original DM content for siblings; own-only content is sealed once in self MLS.

use super::{OwnCopyDraft, invalid};
use crate::client::identity_authority::NativeOperation;
use crate::client::routed::{Route, SendMaterial};
use crate::prelude::*;
use prost::Message as _;
use ramflux_protocol::message as g;

pub(crate) fn qualified(root: &str, device_id: &str, device_epoch: u64) -> g::QualifiedDevice {
    g::QualifiedDevice {
        account_anchor: root.to_owned(),
        device_id: device_id.to_owned(),
        device_epoch,
    }
}

pub(super) fn required_input_layer_and_kind(
    input: super::OwnMessageInput<'_>,
) -> Option<(u32, g::KindId)> {
    match input.payload_kind {
        super::OwnPayloadKind::Sent => {
            let sent = g::OwnSentMessage::decode(input.body).ok()?;
            let inner = g::Inner::decode(sent.exact_inner.as_slice()).ok()?;
            let kind = g::KindId::try_from(i32::try_from(inner.kind).ok()?).ok()?;
            Some((inner.layer, kind))
        }
        super::OwnPayloadKind::RawInner | super::OwnPayloadKind::ContactInner => {
            let inner = g::Inner::decode(input.body).ok()?;
            let kind = g::KindId::try_from(i32::try_from(inner.kind).ok()?).ok()?;
            Some((inner.layer, kind))
        }
        super::OwnPayloadKind::Control => {
            let control = g::Control::decode(input.body).ok()?;
            let layer = RamfluxClient::required_content_layer(&g::Content {
                value: Some(g::content::Value::Control(control)),
            })
            .ok()?;
            Some((layer, g::KindId::KindControl))
        }
        super::OwnPayloadKind::Surface => {
            let surface = g::Surface::decode(input.body).ok()?;
            let layer = RamfluxClient::required_content_layer(&g::Content {
                value: Some(g::content::Value::Surface(surface)),
            })
            .ok()?;
            Some((layer, g::KindId::KindSurface))
        }
        super::OwnPayloadKind::Task => {
            let task = g::Task::decode(input.body).ok()?;
            let layer = RamfluxClient::required_content_layer(&g::Content {
                value: Some(g::content::Value::Task(task)),
            })
            .ok()?;
            Some((layer, g::KindId::KindTask))
        }
    }
}

impl RamfluxClient {
    #[cfg(test)]
    pub(crate) fn seal_own_copy_generated(
        &self,
        config: &crate::SealingConfig,
        mut draft: OwnCopyDraft,
        materials: Vec<SendMaterial>,
    ) -> Result<Vec<(String, ramflux_protocol::Envelope)>, SdkError> {
        self.seal_own_copy_generated_mut(config, &mut draft, materials)
    }

    pub(crate) fn seal_own_copy_generated_mut(
        &self,
        config: &crate::SealingConfig,
        draft: &mut OwnCopyDraft,
        materials: Vec<SendMaterial>,
    ) -> Result<Vec<(String, ramflux_protocol::Envelope)>, SdkError> {
        self.account_db()?
            .write_transaction(|| self.seal_own_copy_generated_in(config, draft, materials))
    }

    fn seal_own_copy_generated_in(
        &self,
        config: &crate::SealingConfig,
        draft: &mut OwnCopyDraft,
        materials: Vec<SendMaterial>,
    ) -> Result<Vec<(String, ramflux_protocol::Envelope)>, SdkError> {
        if materials.len() != draft.messages.len() || draft.siblings.len() != draft.messages.len() {
            return Err(invalid("own-device material count mismatch"));
        }
        self.require_native_operation(&self.owned_device_identity()?, NativeOperation::Sync)?;
        let body = zeroize::Zeroizing::new(draft.nested_body()?);
        let messages = std::mem::take(&mut draft.messages);
        let siblings = std::mem::take(&mut draft.siblings);
        let mut envelopes = Vec::with_capacity(messages.len());
        let mut pruned_broadcast = false;
        let identity = self.own_copy_event_identity(draft, &body)?;
        for (message, (material, sibling)) in
            messages.into_iter().zip(materials.into_iter().zip(siblings))
        {
            match self.seal_one_own_copy_target(
                config,
                draft,
                message,
                material,
                sibling,
                &body,
                identity.clone(),
            ) {
                Ok(Some(pair)) => envelopes.push(pair),
                Ok(None) => pruned_broadcast = true,
                Err(error) => return Err(error),
            }
        }
        if pruned_broadcast {
            draft.packet.context_delivery = None;
            if envelopes.is_empty() {
                return Err(SdkError::LocalBusRefused {
                    code: "PeerUpgradeRequired".into(),
                    message: "no active own-device sibling supports required message layer".into(),
                    body: Box::new(serde_json::json!({})),
                });
            }
        }
        Ok(envelopes)
    }

    fn own_copy_event_identity(
        &self,
        draft: &OwnCopyDraft,
        body: &[u8],
    ) -> Result<g::EventIdentity, SdkError> {
        match draft.payload_kind {
            super::OwnPayloadKind::Sent => {
                let sent = g::OwnSentMessage::decode(body)
                    .map_err(|_| invalid("typed sent Inner missing"))?;
                Ok(Self::decode_generated_inner(&sent.exact_inner)?.0)
            }
            super::OwnPayloadKind::RawInner | super::OwnPayloadKind::ContactInner => {
                Ok(Self::decode_generated_inner(body)?.0)
            }
            _ => self.allocate_generated_identity(
                &draft.conversation,
                crate::client::generated_identity::now_ms(),
                true,
            ),
        }
    }

    #[allow(clippy::too_many_arguments, reason = "internal per-target own-copy seal step")]
    fn seal_one_own_copy_target(
        &self,
        config: &crate::SealingConfig,
        draft: &OwnCopyDraft,
        mut message: GatewayDirectMessage,
        material: SendMaterial,
        sibling: g::QualifiedDevice,
        body: &[u8],
        identity: g::EventIdentity,
    ) -> Result<Option<(String, ramflux_protocol::Envelope)>, SdkError> {
        let recipient = Self::qualified_recipient(&message)?;
        if let Err(error) = self
            .device_identity(&recipient)
            .and_then(|id| self.require_native_operation(&id, NativeOperation::Sync))
        {
            if draft.broadcast {
                tracing::debug!(
                    sibling = %sibling.device_id,
                    %error,
                    "skipping inactive own-device broadcast sibling during seal"
                );
                return Ok(None);
            }
            return Err(error);
        }
        message.conversation_id.clone_from(&draft.conversation);
        message.created_at = draft.created_at;
        message.ttl = u32::try_from(
            draft
                .expires_at
                .checked_sub(draft.created_at)
                .ok_or_else(|| invalid("own delivery lifetime overflow"))?,
        )
        .map_err(|_| invalid("own delivery lifetime invalid"))?;
        message.envelope_id = crate::new_surface_message_id()?;
        let inner = self.encode_own_message_copy_inner(draft, &sibling, body, identity)?;
        let (event, _) = Self::decode_generated_inner(&inner)?;
        message.message_id = ramflux_protocol::encode_base64url(&event.id);
        let mut sealed = match self.seal_generated_routed_prepared(
            config,
            &message,
            &inner,
            Route::from_inner(&inner)?,
            material,
        ) {
            Ok(sealed) => sealed,
            Err(SdkError::LocalBusRefused { ref code, .. })
                if draft.broadcast && code == "PeerUpgradeRequired" =>
            {
                tracing::debug!(
                    sibling = %sibling.device_id,
                    "skipping own-device broadcast sibling without required verified message layer during seal"
                );
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        // A sibling copy re-seals the original Message on the own group. The retained
        // sender evidence belongs to the original DM seal and must not be replaced by it.
        sealed.authored_inner = None;
        if ramflux_protocol::message::dm_scope::is_notepad_id(&draft.conversation) {
            sealed.suppress_wake = true;
            sealed.clear_wake = false;
        }
        let envelope =
            crate::dm::gateway_generated_envelope_from_sealed(self, config, &mut message, sealed)?;
        Ok(Some((sibling.device_id, envelope)))
    }

    fn encode_own_message_copy_inner(
        &self,
        draft: &OwnCopyDraft,
        _sibling: &g::QualifiedDevice,
        body: &[u8],
        identity: g::EventIdentity,
    ) -> Result<Vec<u8>, SdkError> {
        match draft.payload_kind {
            super::OwnPayloadKind::Sent => {
                g::validation::scan_message("OwnSentMessage", body, g::registry::COMPILED_LAYER)
                    .map_err(|_| invalid("invalid typed sent message"))?;
                let sent = g::OwnSentMessage::decode(body)
                    .map_err(|_| invalid("invalid typed sent message"))?;
                self.authorize_generated_own_sent(
                    &self.owned_device_identity()?,
                    &draft.conversation,
                    &sent,
                )?;
                Ok(sent.exact_inner)
            }
            super::OwnPayloadKind::Control => {
                g::validation::scan_message("Control", body, g::registry::COMPILED_LAYER)
                    .map_err(|_| invalid("invalid own Control"))?;
                let control =
                    g::Control::decode(body).map_err(|_| invalid("invalid own Control"))?;
                if !matches!(control.operation, 6 | 13 | 17 | 18 | 19 | 20 | 21 | 22) {
                    return Err(invalid("own control operation mismatch"));
                }
                Self::encode_generated_inner(
                    identity,
                    &g::Content { value: Some(g::content::Value::Control(control)) },
                )
            }
            super::OwnPayloadKind::ContactInner => {
                let scanned = g::validation::scan_inner(body)
                    .map_err(|_| invalid("own contact origin Inner malformed"))?;
                let carried = g::Inner::decode(body)
                    .map_err(|_| invalid("own contact origin Inner malformed"))?;
                let control = g::Control::decode(scanned.body)
                    .map_err(|_| invalid("own contact origin Control missing"))?;
                let own = self.owned_device_identity()?;
                let authored =
                    carried.identity.as_ref().and_then(|id| id.author.as_ref()).is_some_and(
                        |author| {
                            author.account_anchor == own.root_commitment()
                                && author.device_id == own.device_id()
                        },
                    );
                if !matches!(control.payload, Some(g::control::Payload::OwnContactSync(_)))
                    || !authored
                {
                    return Err(invalid("own contact origin Inner is not authored here"));
                }
                Ok(body.to_vec())
            }
            super::OwnPayloadKind::Surface => {
                g::validation::scan_message("Surface", body, g::registry::COMPILED_LAYER)
                    .map_err(|_| invalid("invalid own Surface"))?;
                let surface =
                    g::Surface::decode(body).map_err(|_| invalid("invalid own Surface"))?;
                Self::encode_generated_inner(
                    identity,
                    &g::Content { value: Some(g::content::Value::Surface(surface)) },
                )
            }
            super::OwnPayloadKind::Task => {
                g::validation::scan_message("Task", body, g::registry::COMPILED_LAYER)
                    .map_err(|_| invalid("invalid own Task"))?;
                let task = g::Task::decode(body).map_err(|_| invalid("invalid own Task"))?;
                Self::encode_generated_inner(
                    identity,
                    &g::Content { value: Some(g::content::Value::Task(task)) },
                )
            }
            super::OwnPayloadKind::RawInner => {
                let inner =
                    g::Inner::decode(body).map_err(|_| invalid("own exact Inner missing"))?;
                let author = inner
                    .identity
                    .as_ref()
                    .and_then(|identity| identity.author.as_ref())
                    .ok_or_else(|| invalid("own exact Inner author missing"))?;
                if author.account_anchor != draft.source.account_anchor
                    || author.device_id != draft.source.device_id
                {
                    return Err(invalid("own exact Inner is not authored here"));
                }
                Ok(body.to_vec())
            }
        }
    }

    #[allow(clippy::unused_self, reason = "retired method shape retained until D16")]
    pub(crate) fn receive_generated_own_message_copy(
        &self,
        opened: &crate::client::routed::Opened,
        entry: &GatewayInboxEntry,
        copy: &g::OwnMessageCopy,
    ) -> Result<(), SdkError> {
        let _ = (opened, entry, copy);
        Err(invalid("targeted DM own-copy envelopes are retired"))
    }
}

impl OwnCopyDraft {
    fn nested_body(&self) -> Result<Vec<u8>, SdkError> {
        let key = &self.key;
        let (context, body) = self.packet.open(key)?;
        drop(context);
        Ok(body.to_vec())
    }
}
