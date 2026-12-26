// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authored structural events use the generated carrier and existing native projection rules.
use super::{RamfluxClient, Route, SealPair, invalid};
use crate::prelude::*;
use ramflux_protocol::message as g;

pub(crate) struct ConversationEvent<'a> {
    pub message: GatewayDirectMessage,
    pub exact: &'a [u8],
    pub wire: &'a [u8],
    pub reconcile: Option<&'a dyn Fn() -> Result<(), SdkError>>,
    pub recipients: &'a [String],
}

#[derive(Clone, Copy)]
struct AuthoredProjection<'a> {
    message: &'a GatewayDirectMessage,
    entry: &'a GatewayInboxEntry,
    identity: &'a g::EventIdentity,
    content: &'a g::Content,
    exact: &'a [u8],
    wire: &'a [u8],
}

impl RamfluxClient {
    #[cfg(test)]
    pub(crate) async fn submit_conversation_event(
        &self,
        engine: &mut impl GatewaySessionAccess,
        event: ConversationEvent<'_>,
    ) -> Result<GatewayInboxEntry, SdkError> {
        self.submit_conversation_event_with_siblings(engine, event, Vec::new()).await
    }

    /// Like `submit_conversation_event`; `siblings` are messages addressed to the sender's other
    /// DM-group member devices. Once the peer target accepted the event, each sibling gets the
    /// identical sealed bytes BEFORE the local projection: an accepted Edit retires the payload
    /// copies (including the original seal) that are owned by its target message.
    pub(crate) async fn submit_conversation_event_with_siblings(
        &self,
        engine: &mut impl GatewaySessionAccess,
        event: ConversationEvent<'_>,
        siblings: Vec<GatewayDirectMessage>,
    ) -> Result<GatewayInboxEntry, SdkError> {
        let ConversationEvent { mut message, exact, wire, reconcile, recipients } = event;
        let (identity, content) = Self::decode_generated_inner(exact)?;
        let (wire_identity, _) = Self::decode_generated_inner(wire)?;
        if !matches!(
            content.value,
            Some(
                g::content::Value::Message(_)
                    | g::content::Value::Edit(_)
                    | g::content::Value::Delete(_)
                    | g::content::Value::Reaction(_)
            )
        ) {
            return Err(invalid("unsupported conversation event kind"));
        }

        let local = self.owned_device_identity()?;
        if identity != wire_identity
            || identity.conversation_id != message.conversation_id
            || identity.author.as_ref().is_none_or(|author| {
                author.account_anchor != local.root_commitment()
                    || author.device_id != local.device_id()
            })
        {
            return Err(invalid("conversation event differs from authenticated author or wire"));
        }
        let route = Route::direct();
        self.current_custody_authority(local.root_commitment(), crate::custody::network_now()?)?
            .ok_or(SdkError::NetworkingPending)?;
        let root = message
            .recipient_principal_commitment
            .as_deref()
            .ok_or_else(|| invalid("conversation peer root absent"))?;
        if !self.friend_link_peer_is_accepted(root)? {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        message.message_id = ramflux_protocol::encode_base64url(&identity.id);
        self.send_authority_gate(engine, &message, true).await?;
        let recipient = Self::qualified_recipient(&message)?;
        let envelope = self.account_db()?.write_transaction(|| {
            self.bind_outgoing_delivery(&local, &message, &route.kind)?;
            let sealed = self.seal_routed_with_route_in(
                &message,
                wire,
                route,
                SealPair { local: &engine.config().device_id, remote: &recipient },
                Some((g::outer::CANDIDATE_ENVELOPE_SCHEMA, 2)),
            )?;
            crate::dm::gateway_generated_envelope_from_sealed(
                self,
                &engine.sealing_config()?,
                &mut message,
                sealed,
            )
        })?;
        let accepted = crate::client::recipient_home::submit_addressed(
            self,
            engine,
            envelope,
            message.recipient_principal_commitment.as_deref(),
            None,
        )
        .await?;
        for sibling in siblings {
            let target = sibling.recipient_device_id.clone().unwrap_or_default();
            match self.submit_conversation_event_to_group_sibling(engine, sibling, wire).await {
                Ok(_) => tracing::debug!(%target, "event handed to group sibling"),
                Err(error) => tracing::warn!(%error, %target, "event sibling handoff deferred"),
            }
        }
        self.account_db()?.write_transaction(|| {
            self.project_authored_conversation_event(AuthoredProjection {
                message: &message,
                entry: &accepted,
                identity: &identity,
                content: &content,
                exact,
                wire,
            })?;
            if matches!(content.value, Some(g::content::Value::Reaction(_))) {
                let peer = self.own_sent_peer(&message)?;
                self.stage_authored_conversation_reaction(AuthoredReactionCopy {
                    conversation_id: &message.conversation_id,
                    message_id: &message.message_id,
                    sender_id: &message.sender_id,
                    peer: Some(&peer),
                    created_at: message.created_at,
                    exact,
                    recipients,
                })?;
            }
            reconcile.map_or(Ok(()), |commit| commit())?;
            Ok::<_, SdkError>(())
        })?;
        Ok(accepted)
    }

    /// Transport-only handoff of an already authored event to another member device of the same
    /// DM group: the original seal bytes are reused (`own_copy` channel, never a reseal) and no
    /// projection, authority gate or self-group step runs because nothing new is authored.
    async fn submit_conversation_event_to_group_sibling(
        &self,
        engine: &mut impl GatewaySessionAccess,
        mut message: GatewayDirectMessage,
        wire: &[u8],
    ) -> Result<GatewayInboxEntry, SdkError> {
        self.require_native_pair_device_not_revoked()?;
        let (identity, _) = Self::decode_generated_inner(wire)?;
        let local = self.owned_device_identity()?;
        if identity.conversation_id != message.conversation_id
            || identity.author.as_ref().is_none_or(|author| {
                author.account_anchor != local.root_commitment()
                    || author.device_id != local.device_id()
            })
        {
            return Err(invalid("sibling handoff differs from authenticated author"));
        }
        message.message_id = ramflux_protocol::encode_base64url(&identity.id);
        let recipient = Self::qualified_recipient(&message)?;
        let envelope = self.account_db()?.write_transaction(|| {
            let mut sealed = self.seal_routed_with_route_in(
                &message,
                wire,
                Route::direct(),
                SealPair { local: &engine.config().device_id, remote: &recipient },
                Some((g::outer::CANDIDATE_ENVELOPE_SCHEMA, 2)),
            )?;
            // The original seal owns the sender evidence; a handoff never replaces it.
            sealed.authored_inner = None;
            crate::dm::gateway_generated_envelope_from_sealed(
                self,
                &engine.sealing_config()?,
                &mut message,
                sealed,
            )
        })?;
        crate::client::recipient_home::submit_addressed(
            self,
            engine,
            envelope,
            message.recipient_principal_commitment.as_deref(),
            None,
        )
        .await
    }

    pub(crate) fn project_authored_reaction_locally(
        &self,
        input: LocalReactionProjection<'_>,
    ) -> Result<(), SdkError> {
        let LocalReactionProjection {
            conversation_id,
            event_id,
            peer_root,
            created_at,
            exact,
            recipients,
        } = input;
        let (identity, content) = Self::decode_generated_inner(exact)?;
        let Some(g::content::Value::Reaction(reaction)) = content.value.as_ref() else {
            return Ok(());
        };
        let local = self.owned_device_identity()?;
        if identity.conversation_id != conversation_id
            || identity.author.as_ref().is_none_or(|author| {
                author.account_anchor != local.root_commitment()
                    || author.device_id != local.device_id()
            })
        {
            return Err(invalid("reaction event differs from authenticated author"));
        }
        let sender_id =
            self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.device_id.clone();
        let peer = match crate::client::recipient_home::principal_for_commitment(self, peer_root)? {
            Some(principal) => Some(principal),
            None => match recipients.first() {
                Some(reference) => self
                    .account_db()?
                    .client_record("device", reference)?
                    .and_then(|v| v["principal_id"].as_str().map(str::to_owned)),
                None => None,
            },
        };
        self.account_db()?.write_transaction(|| {
            self.apply_generated_reaction_authorized(&local, &identity, conversation_id, reaction)?;
            self.stage_authored_conversation_reaction(AuthoredReactionCopy {
                conversation_id,
                message_id: event_id,
                sender_id: &sender_id,
                peer: peer.as_deref(),
                created_at,
                exact,
                recipients,
            })?;
            Ok::<_, SdkError>(())
        })
    }

    fn stage_authored_conversation_reaction(
        &self,
        copy: AuthoredReactionCopy<'_>,
    ) -> Result<(), SdkError> {
        if let Err(error) =
            self.stage_authored_mutation_copy(crate::client::own_sent_message::OwnSentInput {
                envelope: &format!("conversation-mutation-copy-{}", copy.message_id),
                conversation: copy.conversation_id,
                message: copy.message_id,
                sender: copy.sender_id,
                original_recipients: copy.recipients,
                peer: copy.peer,
                body: copy.exact,
                ciphertext: &[],
                at: copy.created_at,
            })
        {
            if crate::bus::own_device_copy::is_capacity_exceeded(&error) {
                tracing::warn!(
                    conversation_id = %copy.conversation_id,
                    message_id = %copy.message_id,
                    "authored reaction own-device copy deferred on queue capacity"
                );
                return Ok(());
            }
            return Err(error);
        }
        Ok(())
    }

    fn project_authored_conversation_event(
        &self,
        projection: AuthoredProjection<'_>,
    ) -> Result<(), SdkError> {
        let AuthoredProjection { message, entry, identity, content, exact, wire } = projection;
        let local = self.owned_device_identity()?;
        let conversation = &identity.conversation_id;
        match content.value.as_ref() {
            Some(g::content::Value::Edit(_)) => {
                self.apply_generated_edit_authorized(
                    crate::client::message_mutations::EditContext {
                        entry,
                        source: &local,
                        imported: None,
                        own_sent: false,
                        author_submit: true,
                    },
                    conversation,
                    exact,
                    None,
                )?;
            }
            Some(g::content::Value::Delete(delete)) => {
                self.project_authored_delete(message, identity, delete, exact)?;
            }
            Some(g::content::Value::Reaction(reaction)) => {
                self.apply_generated_reaction_authorized(&local, identity, conversation, reaction)?;
            }
            Some(g::content::Value::Message(_)) => {
                let id = ramflux_protocol::encode_base64url(&identity.id);
                self.account_db()?.write_transaction(|| {
                    if self.direct_message_by_id(&id)?.is_none() {
                        self.send_direct_message(
                            conversation,
                            &id,
                            local.device_id(),
                            &message.encrypted_body,
                        )?;
                        self.account_db()?.store_message_content(conversation, &id, wire)?;
                        self.record_authored_conversation_origin(identity)?;
                        self.account_db()?.persist_message_actor_state(
                            &id,
                            &format!("routed/generated-identity/{id}"),
                            identity,
                        )?;
                        self.account_db()?.mark_generated_message_owned(&id, &local)?;
                    }
                    Ok::<_, SdkError>(())
                })?;
            }
            _ => return Err(invalid("unsupported authored conversation content")),
        }
        Ok(())
    }

    pub(crate) fn record_authored_conversation_origin(
        &self,
        identity: &g::EventIdentity,
    ) -> Result<(), SdkError> {
        g::identity::verify(identity).map_err(|_| invalid("invalid authored identity"))?;
        let own = self.owned_device_identity()?;
        if identity.author.as_ref().is_none_or(|author| {
            author.account_anchor != own.root_commitment()
                || author.device_id != own.device_id()
                || self
                    .device_branch
                    .as_ref()
                    .is_none_or(|branch| author.device_epoch != branch.device_epoch)
        }) {
            return Err(invalid("authored origin differs from local identity"));
        }
        let id = ramflux_protocol::encode_base64url(&identity.id);
        let key = crate::client::delivery_receipts::origin_key(&identity.conversation_id, &id)?;
        self.account_db()?.persist_message_actor_state(
            &id,
            &key,
            &serde_json::json!({
                "sender_device_id": own.device_id(), "sender_root_commitment":own.root_commitment()
            }),
        )?;
        self.account_db()?.persist_message_actor_state(
            &id,
            &format!("routed/generated-identity/{id}"),
            identity,
        )?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct LocalReactionProjection<'a> {
    pub conversation_id: &'a str,
    pub event_id: &'a str,
    pub peer_root: &'a str,
    pub created_at: i64,
    pub exact: &'a [u8],
    pub recipients: &'a [String],
}

#[derive(Clone, Copy)]
struct AuthoredReactionCopy<'a> {
    conversation_id: &'a str,
    message_id: &'a str,
    sender_id: &'a str,
    peer: Option<&'a str>,
    created_at: i64,
    exact: &'a [u8],
    recipients: &'a [String],
}
