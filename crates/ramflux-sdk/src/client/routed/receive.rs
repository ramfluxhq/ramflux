// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Authenticated routing dispatch and commit-before-cursor receive processing.
use super::committed::Committed;
use super::{
    GatewayInboxEntry, GatewayPlaintextDelivery, GatewaySessionAccess, Kind, MessageMetadata,
    Opened, RamfluxClient, Routing, SdkError, associated_data_from_outer, decode, invalid,
};
use crate::client::dm::franking_report_metadata_for_delivery;
use crate::client::identity_authority::HeadUse;

pub(crate) struct Delivery {
    pub routing: Option<Routing>,
    pub plaintext: Option<GatewayPlaintextDelivery>,
    pub call_control: bool,
    pub pair_reply: Option<ramflux_protocol::Envelope>,
}
impl Delivery {
    fn committed(receipt: Committed, plaintext: Option<GatewayPlaintextDelivery>) -> Self {
        let call_control = receipt.routing.kind == Kind::Control
            && receipt.entry.envelope.encrypted_payload.is_empty();
        Self { routing: Some(receipt.routing), plaintext, call_control, pair_reply: None }
    }
    fn opened(opened: Opened, plaintext: Option<GatewayPlaintextDelivery>, body: &[u8]) -> Self {
        let call_control = (opened.routing.kind == Kind::Control
            && crate::client::call::is_call_body(body))
            || super::generated_receive::mutation_erasure_targets(body).0;
        Self { routing: Some(opened.routing), plaintext, call_control, pair_reply: None }
    }
}

struct Finish {
    opened: Opened,
    body: zeroize::Zeroizing<Vec<u8>>,
    plaintext: Option<Vec<u8>>,
    background: bool,
}

struct PreparedGroupControls {
    shared: Option<crate::client::shared_group::PreparedSharedGroup>,
}

struct ApplyOpts {
    prepared: Option<Result<super::PreparedInbound, SdkError>>,
}

pub(crate) struct Commit<'a> {
    opened: &'a Opened,
    entry: &'a GatewayInboxEntry,
    body: &'a [u8],
    metadata: Option<&'a MessageMetadata>,
    membership: Option<&'a (ramflux_protocol::GroupEvent, String)>,
    shared_group: Option<&'a crate::client::shared_group::PreparedSharedGroup>,
    local_target: Option<&'a str>,
    slots: &'a [crate::SdkObjectKeySlot],
    references: Vec<(
        &'a crate::dm::SdkDmAttachmentRef,
        Option<crate::client::object::DeferredObjectKeySlot>,
    )>,
    receipt: &'a str,
    consume_erased: bool,
    /// Prepare-time pending-contact hold. Joining cover uses the commit-time
    /// decision returned by [`RamfluxClient::commit_routed_w1_in`].
    #[expect(dead_code, reason = "prepare-time hold is recorded; cover uses commit-time pending")]
    pub contact_held: bool,
}

/// Plaintext, admitted attachment slots, and commit-time pending-contact hold.
type RoutedW1Persist = (Option<Vec<u8>>, Vec<usize>, bool);

/// One joining persist: project, cover an already-applied sequence, or bootstrap.
pub(crate) enum JoinedW1<'a> {
    Project(Commit<'a>),
    Cover,
    ContactBootstrap {
        entry: &'a GatewayInboxEntry,
        manifest: &'a crate::prekey::SdkDeviceManifestResponse,
        local: &'a str,
    },
}

impl RamfluxClient {
    async fn prepare_contact_request_manifest(
        &self,
        config: &crate::GatewaySessionConfig,
        entry: &GatewayInboxEntry,
        prepared: Option<crate::prekey::SdkDeviceManifestResponse>,
    ) -> Result<crate::prekey::SdkDeviceManifestResponse, SdkError> {
        let reference = self.inbound_device_reference(entry)?;
        if let Some((peer, _)) = ramflux_protocol::parse_qualified_device_id(&reference)? {
            Box::pin(crate::reach_grants::refresh_before_receive(self, config, &peer)).await?;
        }
        if let Some(candidate) = prepared {
            self.confirm_contact_candidate_manifest(entry, &candidate)?;
            return Ok(candidate);
        }
        let manifest = self.contact_request_candidate(config, entry).await?;
        if manifest.custody.is_some()
            && let Some((route, body)) =
                self.preview_native_contact_request(entry, &manifest, &config.device_id)?
        {
            self.prepare_native_contact_control(config, entry, &route, &body, Some(&manifest))
                .await?;
        }
        Ok(manifest)
    }

    async fn apply_contact_request_entry(
        &self,
        config: &crate::GatewaySessionConfig,
        entry: &GatewayInboxEntry,
        prepared: Option<crate::prekey::SdkDeviceManifestResponse>,
    ) -> Result<Delivery, SdkError> {
        let manifest = self.prepare_contact_request_manifest(config, entry, prepared).await?;
        self.commit_contact_request_bootstrap(entry, &manifest, &config.device_id)
    }

    async fn open_authorized_routed_entry(
        &self,
        engine: &mut impl GatewaySessionAccess,
        entry: &GatewayInboxEntry,
        native_prepared: bool,
    ) -> Result<Opened, SdkError> {
        let reference = self.inbound_device_reference(entry)?;
        if let Some((peer, _)) = ramflux_protocol::parse_qualified_device_id(&reference)? {
            Box::pin(crate::reach_grants::refresh_before_receive(self, engine.config(), &peer))
                .await?;
        }
        let mut opened = if native_prepared {
            self.require_pair_device_active(
                &self.local_device_identity(&engine.config().device_id)?,
            )?;
            self.open_routed(entry, &engine.config().device_id)?
        } else {
            self.open_routed_with_recovery(engine, entry).await?
        };
        if native_prepared {
            self.confirm_prepared_native_contact_control(entry, &opened.routing, &opened.body)?;
        } else {
            self.prepare_native_contact_control(
                engine.config(),
                entry,
                &opened.routing,
                &opened.body,
                None,
            )
            .await?;
        }
        self.contact_route_gate(entry, &opened.routing, &opened.body)?;
        let generated_id = {
            use prost::Message as _;
            ramflux_protocol::message::Inner::decode(opened.body.as_slice())
                .ok()
                .and_then(|inner| inner.identity)
                .map(|identity| ramflux_protocol::encode_base64url(identity.id))
        };
        if let Some(id) = generated_id {
            if opened.routing.message_id != id {
                return Err(SdkError::GeneratedRefused {
                    code: crate::GeneratedRefusalCode::Identity,
                    reason: "route and generated id disagree".into(),
                });
            }
        } else if matches!(opened.routing.kind, Kind::Direct | Kind::GroupMessage) {
            opened.routing.message_id = self.projection_id(entry, &opened.routing)?;
        }
        self.confirm_routed_context(&opened.routing, entry)?;
        Ok(opened)
    }

    fn routed_duplicate_delivery(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<Delivery>, SdkError> {
        self.validate_routed_receipt_or_ciphertext(entry)?;
        let Some((_, payload_hash)) = self.routed_seen_marker(entry)? else { return Ok(None) };
        if payload_hash != entry.envelope.payload_hash {
            return Err(SdkError::ReplayMismatch);
        }
        // A seen marker bypasses authentication and decryption. Live copies may still supply
        // read-model routing; deletion removes both this index binding and the committed copy.
        let routing = self
            .account_db()?
            .message_copy_actor_states::<Committed>(
                &format!("payload:{}", entry.envelope.payload_hash),
                "routed/committed/",
            )?
            .into_iter()
            .find(|copy| {
                copy.entry.envelope.envelope_id == entry.envelope.envelope_id
                    && copy.entry.envelope.payload_hash == entry.envelope.payload_hash
            })
            .map(|copy| copy.routing);
        Ok(Some(Delivery { routing, plaintext: None, call_control: false, pair_reply: None }))
    }

    fn committed_routed_delivery(
        &self,
        commit: &str,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<Delivery>, SdkError> {
        let Some(receipt) = self.account_db()?.load_actor_state::<Committed>(commit)? else {
            return Ok(None);
        };
        if receipt.entry.envelope.payload_hash != entry.envelope.payload_hash {
            return Err(invalid("envelope id reused with a different authenticated payload"));
        }
        let plaintext = self.routed_committed_content(&receipt.routing, &receipt.entry)?;
        Ok(Some(Delivery::committed(receipt, plaintext)))
    }

    pub(crate) async fn apply_routed_entry(
        &mut self,
        engine: &mut impl GatewaySessionAccess,
        pool: &ramflux_transport::RelayQuicPool,
        entry: &GatewayInboxEntry,
    ) -> Result<Delivery, SdkError> {
        let apply = self.apply_routed_entry_with_source::<true, false>(
            engine,
            pool,
            entry,
            ApplyOpts { prepared: None },
            Self::standalone_persist,
        );
        // The receive state machine must stay off caller stacks in every feature set.
        let apply = Box::pin(apply);
        apply.await
    }

    pub(crate) async fn apply_routed_prepared_entry(
        &mut self,
        engine: &mut impl GatewaySessionAccess,
        pool: &ramflux_transport::RelayQuicPool,
        entry: &GatewayInboxEntry,
        prepared: Result<super::PreparedInbound, SdkError>,
    ) -> Result<Delivery, SdkError> {
        let apply = self.apply_routed_entry_with_source::<true, false>(
            engine,
            pool,
            entry,
            ApplyOpts { prepared: Some(prepared) },
            Self::standalone_persist,
        );
        let apply = Box::pin(apply);
        apply.await
    }

    /// Same prepare/open as live apply; persist joins the caller's receive transaction.
    pub(crate) async fn apply_routed_entry_joining(
        &mut self,
        engine: &mut impl GatewaySessionAccess,
        pool: &ramflux_transport::RelayQuicPool,
        entry: &GatewayInboxEntry,
        prepared: Option<Result<super::PreparedInbound, SdkError>>,
        persist: impl FnOnce(&Self, JoinedW1<'_>) -> Result<(Option<Vec<u8>>, Vec<usize>), SdkError>,
    ) -> Result<Delivery, SdkError> {
        let apply = self.apply_routed_entry_with_source::<true, true>(
            engine,
            pool,
            entry,
            ApplyOpts { prepared },
            persist,
        );
        let apply = Box::pin(apply);
        apply.await
    }

    #[cfg(test)]
    pub(crate) fn persist_routed_projection_for_fixture(
        &self,
        write: JoinedW1<'_>,
    ) -> Result<(Option<Vec<u8>>, Vec<usize>), SdkError> {
        self.standalone_persist(write)
    }

    fn standalone_persist(
        &self,
        write: JoinedW1<'_>,
    ) -> Result<(Option<Vec<u8>>, Vec<usize>), SdkError> {
        match write {
            JoinedW1::Project(ctx) => self.commit_routed_projection(ctx),
            JoinedW1::Cover | JoinedW1::ContactBootstrap { .. } => {
                Err(invalid("standalone receive requires a projection commit"))
            }
        }
    }

    fn joined_cover<const JOINING: bool>(
        &self,
        persist: impl FnOnce(&Self, JoinedW1<'_>) -> Result<(Option<Vec<u8>>, Vec<usize>), SdkError>,
        delivery: Delivery,
    ) -> Result<Delivery, SdkError> {
        if JOINING {
            persist(self, JoinedW1::Cover)?;
        }
        Ok(delivery)
    }

    async fn apply_contact_request_for<const JOINING: bool>(
        &self,
        engine: &mut impl GatewaySessionAccess,
        entry: &GatewayInboxEntry,
        prepared: Option<super::PreparedInbound>,
        persist: impl FnOnce(&Self, JoinedW1<'_>) -> Result<(Option<Vec<u8>>, Vec<usize>), SdkError>,
    ) -> Result<Delivery, SdkError> {
        let candidate = prepared.and_then(|value| value.candidate);
        if !JOINING {
            return self.apply_contact_request_entry(engine.config(), entry, candidate).await;
        }
        let local = engine.config().device_id.clone();
        let manifest =
            self.prepare_contact_request_manifest(engine.config(), entry, candidate).await?;
        persist(self, JoinedW1::ContactBootstrap { entry, manifest: &manifest, local: &local })?;
        self.finish_pair_retirement()?;
        let source =
            Self::device_identity_from_manifest(&manifest, &entry.envelope.source_device_id)?;
        let receipt = super::committed::committed_key(&source, &entry.envelope.envelope_id)?;
        Ok(self.committed_routed_delivery(&receipt, entry)?.unwrap_or(Delivery {
            routing: None,
            plaintext: None,
            call_control: false,
            pair_reply: None,
        }))
    }

    async fn apply_routed_entry_with_source<const CONSUME_ERASED: bool, const JOINING: bool>(
        &mut self,
        engine: &mut impl GatewaySessionAccess,
        _pool: &ramflux_transport::RelayQuicPool,
        entry: &GatewayInboxEntry,
        opts: ApplyOpts,
        persist: impl FnOnce(&Self, JoinedW1<'_>) -> Result<(Option<Vec<u8>>, Vec<usize>), SdkError>,
    ) -> Result<Delivery, SdkError> {
        self.require_native_pair_device_not_revoked()?;
        #[cfg(feature = "itest-rfd-fault")]
        let fault_entry = crate::itest_rfd_fault::tamper_received_binding(entry)?;
        #[cfg(feature = "itest-rfd-fault")]
        let entry = fault_entry.as_deref().unwrap_or(entry);
        let consume_erased = CONSUME_ERASED;
        let ApplyOpts { prepared } = opts;
        if let Some(delivery) = self.routed_duplicate_delivery(entry)? {
            return self.joined_cover::<JOINING>(persist, delivery);
        }
        let prepared = prepared.transpose()?;
        if prepared.as_ref().is_some_and(|value| value.candidate.is_some())
            || self.contact_bootstrap_required(entry)?
        {
            return self
                .apply_contact_request_for::<JOINING>(engine, entry, prepared, persist)
                .await;
        }
        let (native_prepared, directory) =
            self.prepare_routed_authority(engine, entry, prepared).await?;
        let commit = self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?;
        if let Some(delivery) = self.committed_routed_delivery(&commit, entry)? {
            return self.joined_cover::<JOINING>(persist, delivery);
        }
        let opened = self.open_authorized_routed_entry(engine, entry, native_prepared).await?;
        let body = opened.body.clone();
        let envelope = decode(&entry.envelope)?;
        let aad = associated_data_from_outer(
            &entry.envelope,
            &entry.envelope.source_device_id,
            opened.local_device.device_id(),
            &opened.bundle_hash,
        )?;
        let metadata = routed_message_metadata(&opened, entry, &envelope, &aad)?;
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let held = opened.routing.kind == Kind::Direct
            && self.pending_contact_root(source.root_commitment())?
            && !self.accepted_contact_source(
                source.root_commitment(),
                &entry.envelope.source_principal_id,
            )?;
        let consumed_slots = Vec::<crate::SdkObjectKeySlot>::new();
        let groups = self
            .prepare_routed_group_controls(engine, &opened, entry, &body, directory.as_ref())
            .await?;
        let (plaintext, _) = persist(
            self,
            JoinedW1::Project(Commit {
                opened: &opened,
                entry,
                body: &body,
                metadata: metadata.as_ref(),
                membership: None,
                shared_group: groups.shared.as_ref(),
                local_target: Some(&engine.config().target_delivery_id),
                slots: &consumed_slots,
                references: Vec::new(),
                receipt: &commit,
                consume_erased,
                contact_held: held,
            }),
        )?;
        self.finish_routed_volatile(&opened, &body, plaintext.is_some());
        if JOINING {
            self.finish_pair_retirement()?;
        }
        let background = native_prepared;
        self.finish_routed_receive(engine, entry, Finish { opened, body, plaintext, background })
            .await
    }

    // Both persist callbacks complete their outer writer before this hook. Volatile
    // changes must not survive a failed SQLite commit.
    fn finish_routed_volatile(&self, opened: &Opened, body: &[u8], projected: bool) {
        self.typing_sender.borrow_mut().received(opened.remote_device.storage_key());
        if projected
            && Self::decode_generated_inner(body).is_ok_and(|(_, content)| {
                matches!(content.value, Some(ramflux_protocol::message::content::Value::Message(_)))
            })
        {
            self.typing_receiver.borrow_mut().clear_author(
                opened.remote_device.root_commitment(),
                &opened.routing.conversation_id,
            );
        }
    }

    async fn finish_routed_receive(
        &mut self,
        engine: &mut impl GatewaySessionAccess,
        entry: &GatewayInboxEntry,
        finish: Finish,
    ) -> Result<Delivery, SdkError> {
        let Finish { opened, body, plaintext, background } = finish;
        // Durable pair-secret retirement runs at the end of `commit_routed_projection` /
        // `commit_contact_request_bootstrap` after that writer transaction commits (a WAL
        // checkpoint cannot run while the transaction is open). After commit, `voice_calls`,
        // `voice_transition`, and `object_store.tombstone` are RAM-only (rebuilt on load /
        // session). The call refresh (`refresh_call_control` -> `retire_call_without_keys`)
        // persists its call row durably; `dispatch::call::recover` rebuilds it at startup. Network post-commit (pair-reset reply) is P17;
        // the seen early-return stays for those.
        let pair_reply = if background {
            match self.prepare_received_pair_reply(&engine.sealing_config()?, &opened, &body) {
                Ok(reply) => reply,
                Err(error) => {
                    tracing::debug!(%error, "encrypted reset acknowledgement awaits a later reset");
                    None
                }
            }
        } else {
            self.reply_pair_reset(engine, &opened, &body).await;
            None
        };
        self.refresh_routed_control_cache(&opened, &body)?;
        let plaintext = plaintext.map(|plaintext| {
            let plaintext = zeroize::Zeroizing::new(plaintext);
            GatewayPlaintextDelivery {
                entry: entry.clone(),
                conversation_id: opened.routing.conversation_id.clone(),
                message_id: opened.routing.message_id.clone(),
                sender_id: entry.envelope.source_principal_id.clone(),
                plaintext_body_base64: ramflux_protocol::encode_base64url(&plaintext),
                attachments: Vec::new(),
            }
        });
        #[cfg(feature = "itest-rfd-fault")]
        crate::itest_rfd_fault::barrier(crate::itest_rfd_fault::Mode::DmRecv).await?;
        let mut delivery = Delivery::opened(opened, plaintext, &body);
        delivery.pair_reply = pair_reply;
        Ok(delivery)
    }

    async fn prepare_routed_authority(
        &self,
        engine: &impl GatewaySessionAccess,
        entry: &GatewayInboxEntry,
        mut prepared: Option<super::PreparedInbound>,
    ) -> Result<(bool, Option<super::ReceiveGroupDirectory>), SdkError> {
        let directory = prepared.as_mut().and_then(|value| value.group_directory.take());
        let native_prepared = prepared.as_ref().is_some_and(|value| value.native_prepared);
        self.ensure_prepared_inbound_device(
            engine.config(),
            entry,
            prepared.map(|value| Ok(value.manifest)),
        )
        .await?;
        Ok((native_prepared, directory))
    }

    fn routed_committed_content(
        &self,
        routing: &Routing,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<GatewayPlaintextDelivery>, SdkError> {
        if !matches!(routing.kind, Kind::Direct | Kind::GroupMessage)
            || self
                .direct_message_by_id(&routing.message_id)?
                .is_some_and(|message| message.deleted)
        {
            return Ok(None);
        }
        let plaintext =
            if let Some(body) = self.account_db()?.message_content(&routing.message_id)? {
                Some(GatewayPlaintextDelivery {
                    entry: entry.clone(),
                    conversation_id: routing.conversation_id.clone(),
                    message_id: routing.message_id.clone(),
                    sender_id: entry.envelope.source_principal_id.clone(),
                    plaintext_body_base64: ramflux_protocol::encode_base64url(&body),
                    attachments: Vec::new(),
                })
            } else {
                self.plaintext_projection_delivery(&routing.conversation_id, entry)?
            };
        Ok(plaintext)
    }

    pub(crate) fn confirm_routed_context(
        &self,
        route: &Routing,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        if matches!(route.kind, Kind::GroupMessage | Kind::GroupControl) {
            ramflux_protocol::message::dm_scope::validate_group(&route.conversation_id)
                .map_err(|_| invalid("group uses reserved DM namespace"))?;
        } else if route.kind == Kind::Direct && route.conversation_id.starts_with("dm:") {
            let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
            ramflux_protocol::message::dm_scope::validate_direct(
                &route.conversation_id,
                &self.own_account_anchor()?,
                source.root_commitment(),
            )
            .map_err(|_| invalid("reserved DM root pair mismatch"))?;
        }
        let context = self.account_db()?.client_record("conversation", &route.conversation_id)?;
        if route.kind == Kind::Direct
            && context.is_none()
            && self
                .conversation_list()?
                .iter()
                .any(|conversation| conversation.conversation_id == route.conversation_id)
        {
            return Err(invalid(
                "existing direct conversation has no explicit participant binding",
            ));
        }
        if let Some(conversation) = context {
            let kind = conversation.get("kind").and_then(serde_json::Value::as_str);
            if route.kind == Kind::Direct
                && !self.authenticated_direct_participant(&conversation, entry)?
            {
                return Err(invalid(
                    "authenticated sender is not a direct conversation participant",
                ));
            }
            if (route.kind == Kind::Direct && kind == Some("group"))
                || (matches!(route.kind, Kind::GroupMessage | Kind::GroupControl)
                    && kind == Some("direct"))
            {
                return Err(invalid(
                    "authenticated routing kind conflicts with local conversation",
                ));
            }
            if matches!(route.kind, Kind::GroupMessage | Kind::GroupControl)
                && let Some(group) =
                    conversation.get("group_id").and_then(serde_json::Value::as_str)
                && Some(group) != route.group_id.as_deref()
            {
                return Err(invalid("authenticated group conflicts with local conversation"));
            }
        }
        if let Some(group) = route.group_id.as_deref()
            && let Some(link) = self.account_db()?.client_record("group", group)?
            && let Some(conversation) =
                link.get("conversation_id").and_then(serde_json::Value::as_str)
            && conversation != route.conversation_id
        {
            return Err(invalid("authenticated group conversation conflicts with local binding"));
        }
        Ok(())
    }

    async fn prepare_routed_group_controls(
        &self,
        engine: &impl GatewaySessionAccess,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        body: &[u8],
        directory: Option<&super::ReceiveGroupDirectory>,
    ) -> Result<PreparedGroupControls, SdkError> {
        let shared = match directory {
            Some(super::ReceiveGroupDirectory::Shared(evidence)) => {
                self.prepare_shared_group_receive_with_directory(
                    engine,
                    opened,
                    entry,
                    body,
                    Some(evidence),
                )
                .await?
            }
            _ => self.prepare_shared_group_receive(engine, opened, entry, body).await?,
        };
        if shared.is_none() && opened.routing.kind == Kind::GroupControl {
            self.authorize_generated_group_control_body(entry, &opened.routing, body)?;
        }
        Ok(PreparedGroupControls { shared })
    }

    pub(super) fn commit_contact_request_bootstrap(
        &self,
        entry: &GatewayInboxEntry,
        manifest: &crate::prekey::SdkDeviceManifestResponse,
        local: &str,
    ) -> Result<Delivery, SdkError> {
        let delivery = self.account_db()?.write_transaction(|| {
            self.commit_contact_request_bootstrap_in(entry, manifest, local)
        })?;
        self.finish_pair_retirement()?;
        Ok(delivery)
    }

    /// Bootstrap writes that join an open receive transaction (generation-checked by the caller).
    pub(crate) fn commit_contact_request_bootstrap_in(
        &self,
        entry: &GatewayInboxEntry,
        manifest: &crate::prekey::SdkDeviceManifestResponse,
        local: &str,
    ) -> Result<Delivery, SdkError> {
        let receipt = Self::contact_bootstrap_receipt(entry, manifest)?;
        if let Some(committed) = self.account_db()?.load_actor_state::<Committed>(&receipt)? {
            if committed.entry.envelope.payload_hash != entry.envelope.payload_hash {
                return Err(invalid("contact envelope id reused with another payload"));
            }
            return Ok(Delivery {
                routing: Some(committed.routing),
                plaintext: None,
                call_control: false,
                pair_reply: None,
            });
        }
        // A malformed request cannot leave a cached root or device, pair state, consent,
        // or message projection behind. Candidate authentication preceded this transaction.
        let root = manifest.principal_commitment.as_str();
        let (cache_existed, floor_existed, first_seen) = {
            let db = self.account_db()?;
            (
                db.actor_state_exists(&format!("contact-request/cache/{root}"))?,
                db.contact_request_authority_floor(root, crate::time::now_unix_timestamp())?
                    .is_some(),
                db.client_record("identity", &manifest.principal_id)?.is_none(),
            )
        };
        self.remember_contact_request_cache(manifest)?;
        self.persist_root_verified_directory(manifest)?;
        let opened = self.open_routed(entry, local)?;
        if self.commit_stranger_group_invitation(&opened, entry, &receipt)? {
            // The directory is real. The requester cache and its floor are not.
            self.release_borrowed_contact_cache(root, cache_existed, floor_existed)?;
            #[cfg(test)]
            commit_fault::take(commit_fault::Kind::Bootstrap)?;
            return Ok(Delivery {
                routing: Some(opened.routing),
                plaintext: None,
                call_control: false,
                pair_reply: None,
            });
        }
        if let Some(delivery) =
            self.commit_open_message_bootstrap(&opened, entry, manifest, &receipt)?
        {
            return Ok(delivery);
        }
        if first_seen {
            // A requester's root comes from the network, never from an imported card.
            self.mark_lookup_root(&manifest.principal_id)?;
        }
        let control = self.verify_contact_control(entry, &opened.routing, &opened.body)?;
        if control.body.kind != crate::client::contact_requests::Decision::Request {
            return Err(invalid("stranger envelope can only carry a contact request"));
        }
        self.confirm_routed_context(&opened.routing, entry)?;
        self.persist_routed_projection(Commit {
            opened: &opened,
            entry,
            body: &opened.body,
            metadata: None,
            membership: None,
            shared_group: None,
            local_target: None,
            slots: &[],
            references: Vec::new(),
            receipt: &receipt,
            consume_erased: false,
            contact_held: false,
        })?;
        // Fault after the marker and every effect, so the rollback must undo both.
        #[cfg(test)]
        commit_fault::take(commit_fault::Kind::Bootstrap)?;
        Ok(Delivery {
            routing: Some(opened.routing),
            plaintext: None,
            call_control: false,
            pair_reply: None,
        })
    }

    fn commit_stranger_group_invitation(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        receipt: &str,
    ) -> Result<bool, SdkError> {
        let Some(invitation) = self.stranger_invitation_packet(&opened.routing, &opened.body)?
        else {
            return Ok(false);
        };
        let own = self.owned_device_identity()?;
        let trusted = self.trusted_device(HeadUse::NewAuthorization, &own)?;
        let target = trusted
            .get("target_delivery_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("group receive target is absent"))?
            .to_owned();
        self.confirm_routed_context(&opened.routing, entry)?;
        self.persist_routed_projection(Commit {
            opened,
            entry,
            body: &opened.body,
            metadata: None,
            membership: None,
            shared_group: Some(&invitation),
            local_target: Some(&target),
            slots: &[],
            references: Vec::new(),
            receipt,
            consume_erased: false,
            contact_held: false,
        })?;
        Ok(true)
    }

    fn release_borrowed_contact_cache(
        &self,
        root: &str,
        cache_existed: bool,
        floor_existed: bool,
    ) -> Result<(), SdkError> {
        if cache_existed {
            return Ok(());
        }
        let db = self.account_db()?;
        db.remove_actor_state(&format!("contact-request/cache/{root}"))?;
        if !floor_existed {
            db.release_contact_request_authority_floor(root)?;
        }
        Ok(())
    }

    /// A content refusal still consumes its authenticated pair ciphertext. This joins the
    /// terminal receive transaction so a refused first packet cannot strand its successor.
    pub(crate) fn commit_generated_refusal_pair(
        &self,
        entry: &GatewayInboxEntry,
        local: &str,
        code: &str,
    ) -> Result<(), SdkError> {
        if matches!(code, "authentication_failed" | "schema_invalid" | "routing_rejected") {
            return match self.commit_authenticated_refused_transport(entry, local) {
                Err(error @ SdkError::Storage(_)) => Err(error),
                _ => Ok(()),
            };
        }
        if !code.starts_with("generated_") && code != "typing_durable" {
            return Ok(());
        }
        let opened = match self.open_routed(entry, local) {
            Ok(opened) => opened,
            Err(error @ SdkError::Storage(_)) => return Err(error),
            Err(_) => return Ok(()), // No authenticated, C-checked transport state to commit.
        };
        self.commit_routed_pair_context(&opened, entry, &opened.body)
    }

    fn commit_routed_pair_context(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        body: &[u8],
    ) -> Result<(), SdkError> {
        if self.friend_rejection_reason(opened.remote_device.root_commitment())?.is_none()
            || matches!(opened.routing.kind, Kind::GroupMessage | Kind::GroupControl)
        {
            self.commit_bootstrap_sequence(
                &opened.local_device,
                &opened.remote_device,
                decode(&entry.envelope)?.x3dh.as_ref(),
                &opened.session.session_id,
            )?;
            self.persist_pair(
                &opened.local_device,
                &opened.remote_device,
                &opened.bundle_hash,
                &opened.session,
            )?;
            let reset = opened.routing.kind == Kind::Control
                && Self::decode_generated_inner(body).is_ok_and(|(_, content)| {
                    matches!(content.value,
                        Some(ramflux_protocol::message::content::Value::Control(control))
                            if matches!(control.operation, 1 | 2))
                });
            self.confirm_pair(
                &opened.local_device,
                &opened.remote_device,
                &opened.session,
                reset,
                decode(&entry.envelope)?.x3dh.is_some(),
            )?;
        }
        Ok(())
    }

    fn remember_typing_conversation(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        if opened.routing.kind == Kind::Direct
            && let Some(tag) = &entry.envelope.collapse_tag
        {
            self.account_db()?.persist_actor_state(
                &format!("dm-pair/collapse-scope/{}/{tag}", opened.session.session_id),
                &opened.routing.conversation_id,
            )?;
        }
        Ok(())
    }

    fn commit_routed_projection(
        &self,
        context: Commit<'_>,
    ) -> Result<(Option<Vec<u8>>, Vec<usize>), SdkError> {
        let (plaintext, admitted, _held) =
            self.account_db()?.write_transaction(|| self.persist_routed_projection(context))?;
        self.finish_pair_retirement()?;
        Ok((plaintext, admitted))
    }

    /// Joins an open receive transaction. Live [`Self::commit_routed_projection`] stays on its writer.
    /// The bool is the commit-time pending-contact hold used for the ledger cover.
    pub(crate) fn commit_routed_w1_in(
        &self,
        tx: &ramflux_storage::ReceiveTransaction<'_>,
        sequence: u64,
        context: Commit<'_>,
    ) -> Result<RoutedW1Persist, SdkError> {
        tx.require_open_input(sequence)?;
        tx.project_message(|| self.persist_routed_projection(context))
    }

    fn contact_bootstrap_receipt(
        entry: &GatewayInboxEntry,
        manifest: &crate::prekey::SdkDeviceManifestResponse,
    ) -> Result<String, SdkError> {
        // Candidate authentication supplies receipt scope without resurrecting requester caches.
        let source =
            Self::device_identity_from_manifest(manifest, &entry.envelope.source_device_id)?;
        let packet = decode(&entry.envelope)?;
        if packet.source_principal_commitment.as_deref() != Some(source.root_commitment()) {
            return Err(invalid("contact receipt root mismatch"));
        }
        let device = manifest
            .devices
            .iter()
            .find(|d| d.device_id == entry.envelope.source_device_id)
            .ok_or_else(|| invalid("contact receipt device missing"))?;
        super::verify_sender_record(
            entry,
            &serde_json::json!({
                "principal_id": manifest.principal_id,
                "signing_public_key": device.branch_public_key
            }),
        )?;
        super::committed::committed_key(&source, &entry.envelope.envelope_id)
    }

    fn commit_open_message_bootstrap(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        manifest: &crate::prekey::SdkDeviceManifestResponse,
        receipt: &str,
    ) -> Result<Option<Delivery>, SdkError> {
        let root = manifest.principal_commitment.as_str();
        if opened.routing.kind == Kind::Direct
            && self.open_direct_allowed(root, &opened.routing.conversation_id)?
        {
            let (_, content) = Self::decode_generated_inner(&opened.body)?;
            if !matches!(content.value, Some(ramflux_protocol::message::content::Value::Message(ref value)) if value.media.is_empty() && value.sealed_group.is_none())
            {
                return Err(invalid(
                    "open conversation bootstrap requires an authenticated text Message",
                ));
            }
            self.confirm_routed_context(&opened.routing, entry)?;
            self.remember_open_conversation(
                root,
                &manifest.principal_id,
                &opened.routing.conversation_id,
            )?;
            let (plaintext, _, _) = self.persist_routed_projection(Commit {
                opened,
                entry,
                body: &opened.body,
                metadata: None,
                membership: None,
                shared_group: None,
                local_target: None,
                slots: &[],
                references: Vec::new(),
                receipt,
                consume_erased: false,
                contact_held: false,
            })?;
            let plaintext = plaintext.map(|body| crate::GatewayPlaintextDelivery {
                entry: entry.clone(),
                conversation_id: opened.routing.conversation_id.clone(),
                message_id: opened.routing.message_id.clone(),
                sender_id: entry.envelope.source_device_id.clone(),
                plaintext_body_base64: ramflux_protocol::encode_base64url(&body),
                attachments: Vec::new(),
            });
            return Ok(Some(Delivery {
                routing: Some(opened.routing.clone()),
                plaintext,
                call_control: false,
                pair_reply: None,
            }));
        }
        Ok(None)
    }

    fn pending_direct_projection(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let open_direct = opened.routing.kind == Kind::Direct
            && self
                .open_direct_allowed(source.root_commitment(), &opened.routing.conversation_id)?;
        if open_direct {
            self.remember_open_conversation(
                source.root_commitment(),
                &entry.envelope.source_principal_id,
                &opened.routing.conversation_id,
            )?;
        }
        if opened.routing.kind == Kind::Direct
            && !open_direct
            && self.friend_rejection_reason(source.root_commitment())?.is_none()
            && !self.pending_contact_root(source.root_commitment())?
            && !self.accepted_contact_source(
                source.root_commitment(),
                &entry.envelope.source_principal_id,
            )?
        {
            return Err(invalid("direct message requires current root consent at commit"));
        }
        let pending = opened.routing.kind == Kind::Direct
            && !open_direct
            && self.pending_contact_root(source.root_commitment())?
            && !self.accepted_contact_source(
                source.root_commitment(),
                &entry.envelope.source_principal_id,
            )?;
        Ok(pending)
    }

    fn persist_routed_projection(&self, context: Commit<'_>) -> Result<RoutedW1Persist, SdkError> {
        let Commit {
            opened,
            entry,
            body,
            metadata,
            membership,
            shared_group,
            local_target,
            slots,
            receipt,
            references,
            consume_erased,
            contact_held: _,
        } = context;
        if matches!(opened.routing.kind, Kind::Direct | Kind::GroupMessage)
            && self.account_db()?.message_is_deleted(&opened.routing.message_id)?
        {
            self.persist_routed_seen(entry)?;
            return Ok((None, Vec::new(), false));
        }
        let mut admitted = Vec::new();
        let deferred_group = deferred_generated_group(shared_group, body);
        if let Some(shared) = shared_group.filter(|_| deferred_group.is_none()) {
            self.apply_authorized_prepared_shared_group(shared, opened, entry, local_target)?;
        }
        if let Some((event, key)) = membership {
            self.apply_bootstrap_group_member_join_event(
                event,
                &entry.envelope.source_device_id,
                key,
            )?;
        }
        let pending = self.pending_direct_projection(opened, entry)?;
        let plaintext = if pending {
            self.hold_contact_routed_message(&opened.routing, entry, body, metadata, references)?;
            None
        } else {
            for (index, (reference, prepared)) in references.into_iter().enumerate() {
                let registration = self.persist_sender_attachment_reference(
                    reference,
                    &entry.envelope.source_device_id,
                    crate::client::deferred_attachment::ReferenceContext {
                        owner: &entry.envelope.source_principal_id,
                        conversation: &opened.routing.conversation_id,
                        message: &opened.routing.message_id,
                    },
                    prepared,
                );
                match registration {
                    Ok(()) => admitted.push(index),
                    Err(SdkError::ObjectErased) if consume_erased => {}
                    Err(error) => return Err(error),
                }
            }
            self.project_routed(opened, entry, body, metadata)?
        };
        // Generated control origin/identity/route authority precedes its native effect.
        if let Some(shared) = deferred_group {
            self.apply_authorized_prepared_shared_group(shared, opened, entry, local_target)?;
        }
        self.finish_generated_projection(opened, entry)?;
        self.commit_routed_pair_context(opened, entry, body)?;
        self.remember_typing_conversation(opened, entry)?;

        for slot in slots {
            self.persist_message_slot_receipt(&opened.routing.message_id, slot)?;
        }
        if matches!(opened.routing.kind, Kind::Direct | Kind::GroupMessage) {
            self.persist_projection_owner(entry, &opened.routing.message_id)?;
            self.account_db()?.persist_actor_state(
                &format!("routed/message-metadata/{}", opened.routing.message_id),
                &opened.routing,
            )?;
        }
        self.persist_routed_marker(opened, entry, body, receipt)?;
        // Faults land after the marker, the last write before commit, so a rollback must undo
        // the effects and the marker together.
        #[cfg(test)]
        {
            commit_fault::take(commit_fault::Kind::Pair)?;
            commit_fault::take(commit_fault::projection(&opened.routing.kind))?;
        }
        Ok((plaintext, admitted, pending))
    }

    fn apply_authorized_prepared_shared_group(
        &self,
        shared: &crate::client::shared_group::PreparedSharedGroup,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        local_target: Option<&str>,
    ) -> Result<(), SdkError> {
        self.authorize_prepared_shared_group(shared, entry, &opened.routing)?;
        self.apply_prepared_shared_group(
            shared,
            local_target.ok_or_else(|| invalid("group receive target is absent"))?,
        )?;
        Ok(())
    }

    fn persist_routed_marker(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        body: &[u8],
        receipt: &str,
    ) -> Result<(), SdkError> {
        self.account_db()?.persist_message_watermark(
            &opened.routing.message_id,
            &opened.routing.conversation_id,
            &super::conversation_watermark(&opened.routing.conversation_id),
            &receipt,
        )?;
        let mut retained = entry.clone();
        let (delete_control, mut erasure_targets) =
            super::generated_receive::mutation_erasure_targets(body);
        let erased_reference = erasure_targets.iter().try_fold(false, |erased, target| {
            let db = self.account_db()?;
            let retired = db
                .load_actor_state::<bool>(&format!(
                    "routed/report-opening-retired/{}",
                    target.message_id
                ))?
                .unwrap_or(false);
            Ok::<_, SdkError>(erased || retired || db.message_is_deleted(&target.message_id)?)
        })?;
        let call = opened.routing.kind == Kind::Control && crate::client::call::is_call_body(body);
        let retired_original = self
            .account_db()?
            .load_actor_state::<bool>(&format!(
                "routed/report-opening-retired/{}",
                opened.routing.message_id
            ))?
            .unwrap_or(false);
        let self_sync = ramflux_protocol::message::validation::scan_inner(body)
            .is_ok_and(|scanned| scanned.kind == 12);
        if call
            || delete_control
            || erased_reference
            || retired_original
            || self_sync
            || self.generated_edit_reference_erased(body)?
        {
            // Reusable X3DH private prekeys can reconstruct a bootstrap chain. Do not retain
            // sensitive ciphertext alongside them, including enclosing copies whose nested
            // original has been retired: committed replay needs only attribution/hash.
            retained.envelope.encrypted_payload.clear();
            erasure_targets.clear();
            self.append_event(&entry.envelope.envelope_id, if call { "call.control.committed" } else { "message.control.committed" }, &ramflux_protocol::canonical_json_bytes(&serde_json::json!({"envelope_id":entry.envelope.envelope_id,"source_device_id":entry.envelope.source_device_id,"payload_hash":entry.envelope.payload_hash}))?)?;
        } else {
            self.append_gateway_delivery(entry)?;
            for target in &erasure_targets {
                self.account_db()?.bind_message_event_reference(
                    &target.message_id,
                    &format!("gateway/delivery/v2/{receipt}"),
                )?;
                self.account_db()?.bind_message_container_reference(&target.message_id, receipt)?;
            }
        }
        self.account_db()?.persist_actor_state(
            receipt,
            &Committed {
                routing: opened.routing.clone(),
                entry: retained,
                projected: false,
                erasure_targets,
            },
        )?;
        self.persist_routed_seen(entry)
    }
}

fn deferred_generated_group<'a>(
    shared: Option<&'a crate::client::shared_group::PreparedSharedGroup>,
    body: &[u8],
) -> Option<&'a crate::client::shared_group::PreparedSharedGroup> {
    shared.filter(|_| {
        ramflux_protocol::message::validation::scan_inner(body)
            .is_ok_and(|scanned| scanned.kind == 8)
    })
}

fn routed_message_metadata(
    opened: &Opened,
    entry: &GatewayInboxEntry,
    envelope: &crate::dm::SdkDmEncryptedEnvelope,
    aad: &[u8],
) -> Result<Option<MessageMetadata>, SdkError> {
    if opened.routing.kind == Kind::Direct {
        franking_report_metadata_for_delivery(
            &opened.routing.conversation_id,
            entry,
            envelope,
            &opened.decrypted,
            Some(aad),
        )
    } else {
        Ok(None)
    }
}

#[cfg(test)]
pub(crate) mod commit_fault {
    use super::SdkError;
    use std::cell::Cell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Kind {
        Bootstrap,
        Pair,
        GroupControl,
        Content,
        Control,
    }

    thread_local! {
        static FAIL: Cell<Option<Kind>> = const { Cell::new(None) };
    }

    pub(crate) fn projection(kind: &super::Kind) -> Kind {
        match kind {
            super::Kind::Direct | super::Kind::GroupMessage => Kind::Content,
            super::Kind::Control => Kind::Control,
            super::Kind::GroupControl | super::Kind::Receipt => Kind::GroupControl,
        }
    }

    pub(crate) fn fail_before(kind: Kind) {
        FAIL.with(|cell| cell.set(Some(kind)));
    }

    pub(crate) fn take(kind: Kind) -> Result<(), SdkError> {
        FAIL.with(|cell| {
            if cell.get() == Some(kind) {
                cell.set(None);
                return Err(SdkError::LocalBus("routed commit fault".into()));
            }
            Ok(())
        })
    }
}
