// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The DM facade's MLS channel (spec §3.3): find the conversation's group, seal ONE
//! `PrivateMessage` per message for every target device, open one on receive.
//!
//! The group is created and kept current by the lifecycle (D5); a send or receive without a
//! group is a typed error here, never a fallback.
use super::report;
use super::send_cache::{Binding, SealedShared};
use super::{
    GatewayDirectMessage, GatewaySessionAccess, RamfluxClient, SdkDmEncryptedEnvelope, SdkError,
    invalid,
};
use crate::client::identity_authority::HeadUse;
use crate::mls::MlsRuntime;
use crate::mls::channel::{OuterHeader, outer_header, seal_once};
use crate::mls::lifecycle::note_sealed;
use crate::mls::order::{self, CatchUpOutcome, ConvStore, Scope};
use ramflux_mls::{MlsError, ReceivedMessage};
use zeroize::Zeroizing;

/// Exporter label of the collapse key (S-2): the key moves from the pair session to the group.
const COLLAPSE_EXPORT_LABEL: &str = "rf-collapse-v1";

/// The group of one conversation, with the runtime that holds its state.
pub(super) struct Channel {
    runtime: MlsRuntime,
    scope: Scope,
    group_id: Vec<u8>,
    own_copy: bool,
}

impl Channel {
    /// The collapse key of the group's current epoch (HKDF-free: the MLS exporter).
    pub(super) fn collapse_key(&self) -> Result<Zeroizing<[u8; 32]>, SdkError> {
        let secret = self.runtime.mls().export(&self.group_id, COLLAPSE_EXPORT_LABEL, &[], 32)?;
        let key = <[u8; 32]>::try_from(secret.as_slice()).map_err(|_| SdkError::Mls {
            code: "internal",
            detail: "the collapse exporter returned an unexpected length".to_owned(),
        })?;
        Ok(Zeroizing::new(key))
    }
}

/// What an opened `PrivateMessage` yields.
pub(super) struct OpenedMessage {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub group_id: Vec<u8>,
}

fn no_group() -> SdkError {
    SdkError::Mls { code: "no_group", detail: "the conversation has no MLS group yet".to_owned() }
}

fn require_recipient(
    runtime: &MlsRuntime,
    group_id: &[u8],
    remote: &ramflux_crypto::RootQualifiedDeviceRef,
) -> Result<(), SdkError> {
    if !runtime.mls().status(group_id)?.members.iter().any(|member| {
        member.root_commitment.as_deref() == Some(remote.root_commitment())
            && member.device_id.as_deref() == Some(remote.device_id())
    }) {
        return Err(SdkError::InboundPending("MLS recipient awaits its Add".into()));
    }
    Ok(())
}

impl RamfluxClient {
    fn dm_scope(&self, peer_anchor: &str) -> Result<Scope, SdkError> {
        let own = self.own_account_anchor()?;
        if own == peer_anchor {
            Ok(Scope::own(&own))
        } else {
            Scope::dm_homed(self, &own, peer_anchor)
        }
    }

    pub(crate) fn future_routed_mls_epoch(
        &self,
        entry: &crate::GatewayInboxEntry,
    ) -> Result<Option<(OuterHeader, u64)>, SdkError> {
        self.authenticated_envelope_sender(HeadUse::NewAuthorization, entry)?;
        let packet = super::decode(&entry.envelope)?;
        let header = outer_header(&packet.ciphertext.ciphertext)?;
        crate::bus::dispatch::conversation_security::require_admitted_epoch(
            self,
            &header.group_id,
            header.epoch,
        )?;
        let runtime = MlsRuntime::open_for(self, &[])?;
        let local_epoch = match runtime.mls().status(&header.group_id) {
            Ok(status) => status.epoch,
            Err(MlsError::NotFound(_)) => {
                // A sibling can receive an application before the Welcome later in its inbox.
                // Retain the authenticated entry without blocking that dependency's delivery.
                return Err(SdkError::InboundPending("MLS group awaits its Welcome".into()));
            }
            Err(error) => return Err(error.into()),
        };
        Ok((header.epoch > local_epoch).then_some((header, local_epoch)))
    }

    /// True when an inbound routed `PrivateMessage` needs MLS preparation before preview decrypt:
    /// either its epoch is ahead of local MLS state, or the group was already joined via `Welcome`
    /// while `ConvStore` has not yet mapped its scope against `dm_order`.
    pub(crate) fn needs_routed_mls_prepare(
        &self,
        entry: &crate::GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        if self.future_routed_mls_epoch(entry)?.is_some() {
            return Ok(true);
        }
        let packet = super::decode(&entry.envelope)?;
        let header = outer_header(&packet.ciphertext.ciphertext)?;
        let runtime = MlsRuntime::open_for(self, &[])?;
        Ok(ConvStore::new(runtime.mls().kv()).scope_of(&header.group_id)?.is_none())
    }

    /// Reconciles `ConvStore` when an inbound `PrivateMessage` targets a group already installed by
    /// `Welcome` (typically at `epoch == 1`) before any outbound send mapped its scope.
    async fn reconcile_unmapped_routed_group(
        &self,
        engine: &mut impl GatewaySessionAccess,
        entry: &crate::GatewayInboxEntry,
        group_id: &[u8],
    ) -> Result<(), SdkError> {
        let runtime = MlsRuntime::open_for(self, &[])?;
        if ConvStore::new(runtime.mls().kv()).scope_of(group_id)?.is_some() {
            return Ok(());
        }
        let status = match runtime.mls().status(group_id) {
            Ok(status) => status,
            Err(MlsError::NotFound(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let own = self.own_account_anchor()?;
        let roots: std::collections::BTreeSet<_> =
            status.members.iter().filter_map(|member| member.root_commitment.as_deref()).collect();
        if !roots.contains(own.as_str()) {
            return Ok(());
        }
        let peer = match status.kind {
            ramflux_mls::GroupKind::Own if roots.len() == 1 => own.clone(),
            ramflux_mls::GroupKind::Dm if roots.len() == 2 => roots
                .into_iter()
                .find(|root| *root != own)
                .ok_or_else(|| invalid("MLS direct peer missing"))?
                .to_owned(),
            _ => return Ok(()),
        };
        let remote = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if remote.root_commitment() != own && remote.root_commitment() != peer {
            return Err(invalid("MLS signing root is outside the conversation"));
        }
        let scope = self.dm_scope(&peer)?;
        let runtime = MlsRuntime::open_for(self, &[&peer])?;
        let store = ConvStore::new(runtime.mls().kv());
        let now = u64::try_from(crate::time::now_unix_timestamp()).unwrap_or(0);
        let _ = order::reconcile(engine, runtime.mls(), &store, &scope, now).await?;
        Ok(())
    }

    /// Bring an authenticated future-epoch application into the accepted commit window before
    /// any decrypt preview consumes its sender ratchet. An unavailable log keeps the inbox held.
    pub(crate) async fn prepare_routed_mls_epoch(
        &self,
        engine: &mut impl GatewaySessionAccess,
        entry: &crate::GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        let Some((header, local_epoch)) = self.future_routed_mls_epoch(entry)? else {
            let packet = super::decode(&entry.envelope)?;
            let header = outer_header(&packet.ciphertext.ciphertext)?;
            self.reconcile_unmapped_routed_group(engine, entry, &header.group_id).await?;
            return Ok(());
        };
        self.reconcile_unmapped_routed_group(engine, entry, &header.group_id).await?;
        let peer = self.mls_group_peer(&header.group_id)?;
        let own = self.own_account_anchor()?;
        let remote = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if remote.root_commitment() != own && remote.root_commitment() != peer {
            return Err(invalid("MLS signing root is outside the conversation"));
        }
        let scope = self.dm_scope(&peer)?;
        let runtime = MlsRuntime::open_for(self, &[&peer])?;
        let store = ConvStore::new(runtime.mls().kv());
        let state = store.get(&scope.conversation_id)?.ok_or_else(no_group)?;
        if state.group_id != header.group_id {
            // Retained old groups keep their original read-only window; a current group's log
            // must never be applied to an envelope naming a different group.
            return Ok(());
        }
        let caught = order::catch_up(engine, runtime.mls(), &store, &scope).await?;
        if matches!(caught, CatchUpOutcome::Pruned | CatchUpOutcome::Forked) {
            crate::bus::dispatch::conversation_security::reestablish_known_scope(
                self, engine, &scope,
            )
            .await?;
            return Err(SdkError::InboundPending(
                "MLS scope was replaced after catch-up failed".into(),
            ));
        }
        if matches!(caught, CatchUpOutcome::Removed) {
            return Err(SdkError::Mls {
                code: "removed",
                detail: "this device was removed by the accepted commit log".into(),
            });
        }
        let caught_up_epoch = runtime.mls().status(&header.group_id)?.epoch;
        tracing::debug!(
            inbox_seq = entry.inbox_seq,
            local_epoch,
            message_epoch = header.epoch,
            caught_up_epoch,
            "MLS receive epoch catch-up"
        );
        if !matches!(caught, CatchUpOutcome::Current { .. }) || caught_up_epoch < header.epoch {
            return Err(SdkError::InboundPending(
                "MLS application awaits its accepted commit epoch".into(),
            ));
        }
        Ok(())
    }

    /// The sender's gate before sealing (the part of the old pair selection that is not about the
    /// pair): the local device is active, and a content send authorizes against a freshly fetched
    /// recipient authority.
    pub(super) async fn send_authority_gate(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: &GatewayDirectMessage,
        fresh_authority: bool,
    ) -> Result<(), SdkError> {
        let local = self.local_device_identity(&engine.config().device_id)?;
        self.require_pair_device_active(&local)?;
        let recipient = Self::qualified_recipient(message)?;
        #[cfg(any(test, feature = "test-support"))]
        let fresh_authority = fresh_authority && !self.scaffold_seal_without_fetch.get();
        let cached = self.device_identity(&recipient).and_then(|identity| {
            self.require_cached_root_authority(HeadUse::NewAuthorization, &identity)
        });
        if fresh_authority || cached.is_err() {
            self.resolve_target_principal_commitment(
                engine.config(),
                message.recipient_principal_commitment.as_deref(),
                message
                    .recipient_device_id
                    .as_deref()
                    .ok_or_else(|| invalid("recipient absent"))?,
            )
            .await?;
        }
        let remote = self.device_identity(&recipient)?;
        crate::bus::dispatch::conversation_security::ensure_dm(
            self,
            engine,
            remote.root_commitment(),
            &message.message_id,
        )
        .await
    }

    pub(super) fn mls_group_peer(&self, group_id: &[u8]) -> Result<String, SdkError> {
        let runtime = MlsRuntime::open_for(self, &[])?;
        let store = ConvStore::new(runtime.mls().kv());
        let id = store.scope_of(group_id)?.ok_or_else(no_group)?;
        let own = self.own_account_anchor()?;
        let status = runtime.mls().status(group_id)?;
        let roots: std::collections::BTreeSet<_> =
            status.members.iter().filter_map(|member| member.root_commitment.as_deref()).collect();
        if !roots.contains(own.as_str()) {
            return Err(invalid("MLS conversation omits the local root"));
        }
        if status.kind == ramflux_mls::GroupKind::Own && id == Scope::own(&own).conversation_id {
            return Ok(own);
        }
        if status.kind != ramflux_mls::GroupKind::Dm || roots.len() != 2 {
            return Err(invalid("MLS direct conversation root set invalid"));
        }
        let peer = roots
            .into_iter()
            .find(|root| *root != own)
            .ok_or_else(|| invalid("MLS direct peer missing"))?;
        if Scope::dm(&own, peer)?.conversation_id != id {
            return Err(invalid("MLS direct root scope mismatch"));
        }
        Ok(peer.to_owned())
    }

    pub(super) fn send_conversation_channel(
        &self,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        conversation: &str,
        dm_content: bool,
    ) -> Result<Channel, SdkError> {
        let own = self.own_account_anchor()?;
        if remote.root_commitment() != own || !dm_content || !conversation.starts_with("dm:") {
            return self.send_channel(remote);
        }
        let runtime = MlsRuntime::open_for(self, &[])?;
        let state = ConvStore::new(runtime.mls().kv())
            .get(conversation.as_bytes())?
            .ok_or_else(no_group)?;
        if state.removed {
            return Err(invalid("local device removed from the DM group"));
        }
        let peer = self.mls_group_peer(&state.group_id)?;
        let scope = Scope::dm_homed(self, &own, &peer)?;
        let runtime = MlsRuntime::open_for(self, &[&peer])?;
        require_recipient(&runtime, &state.group_id, remote)?;
        Ok(Channel { runtime, scope, group_id: state.group_id, own_copy: true })
    }

    /// The group a message to `remote` is sealed in.
    pub(super) fn send_channel(
        &self,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<Channel, SdkError> {
        let scope = self.dm_scope(remote.root_commitment())?;
        let runtime = MlsRuntime::open_for(self, &[remote.root_commitment()])?;
        let state =
            ConvStore::new(runtime.mls().kv()).get(&scope.conversation_id)?.ok_or_else(no_group)?;
        if state.removed {
            return Err(SdkError::Mls {
                code: "removed",
                detail: "this device was removed from the conversation group".to_owned(),
            });
        }
        require_recipient(&runtime, &state.group_id, remote)?;
        Ok(Channel { runtime, scope, group_id: state.group_id, own_copy: false })
    }

    /// Seal `inner` once: a retry (same group, epoch and plaintext) returns the record kept by the
    /// first seal; a miss opens the report once, seals once and keeps the record. Every target
    /// of the message reuses the returned bytes and opening (S-1, S-2, S-6).
    pub(super) fn seal_shared(
        &self,
        channel: &Channel,
        body: &[u8],
        inner: &[u8],
        with_report: bool,
    ) -> Result<SealedShared, SdkError> {
        let mls = channel.runtime.mls();
        let epoch = mls.status(&channel.group_id)?.epoch;
        let binding = Binding::new(body, &channel.group_id, epoch)?;
        if channel.own_copy {
            let binding = binding.as_ref().ok_or_else(|| invalid("DM origin binding missing"))?;
            let shared = binding.load_origin(self)?.ok_or_else(|| {
                invalid("the original DM seal is unavailable; a sibling delivery cannot reseal it")
            })?;
            #[cfg(feature = "itest-mls-debug")]
            crate::bus::dispatch::debug_mls::observe::sealed(
                self,
                &channel.group_id,
                inner,
                &shared.message,
            );
            return Ok(shared);
        }
        if let Some(binding) = &binding
            && let Some(shared) = binding.load(self)?
        {
            #[cfg(feature = "itest-mls-debug")]
            crate::bus::dispatch::debug_mls::observe::sealed(
                self,
                &channel.group_id,
                inner,
                &shared.message,
            );
            return Ok(shared);
        }
        let opening = if with_report { Some(report::fresh_report_opening()?) } else { None };
        let plaintext = match &opening {
            Some(opening) => Zeroizing::new(
                ramflux_crypto::frame_report_plaintext(inner, opening)?.as_bytes().to_vec(),
            ),
            None => Zeroizing::new(inner.to_vec()),
        };
        let sealed =
            seal_once(mls, &mut self.seal_cache.borrow_mut(), &channel.group_id, &plaintext)?;
        if !sealed.cached {
            note_sealed(&ConvStore::new(mls.kv()), &channel.scope, sealed.epoch)?;
        }
        let shared = SealedShared { message: sealed.message, epoch: sealed.epoch, opening };
        if let Some(binding) = &binding {
            binding.persist(self, &shared)?;
        }
        #[cfg(feature = "itest-mls-debug")]
        crate::bus::dispatch::debug_mls::observe::sealed(
            self,
            &channel.group_id,
            inner,
            &shared.message,
        );
        Ok(shared)
    }

    pub(super) fn seal_ephemeral_shared(
        &self,
        channel: &Channel,
        inner: &[u8],
    ) -> Result<SealedShared, SdkError> {
        if inner.len() > crate::RECEIVER_MAX_FRAME_BYTES {
            return Err(SdkError::PayloadTooLarge);
        }
        let mls = channel.runtime.mls();
        let epoch = mls.status(&channel.group_id)?.epoch;
        let key = (channel.group_id.clone(), epoch, *blake3::hash(inner).as_bytes());
        if let Some((message, opening)) = self.ephemeral_seals.borrow().get(&key) {
            return Ok(SealedShared {
                message: message.clone(),
                epoch,
                opening: Some(Zeroizing::new(**opening)),
            });
        }
        let opening = report::fresh_report_opening()?;
        let plaintext = Zeroizing::new(
            ramflux_crypto::frame_report_plaintext(inner, &opening)?.as_bytes().to_vec(),
        );
        let sealed =
            seal_once(mls, &mut self.seal_cache.borrow_mut(), &channel.group_id, &plaintext)?;
        let mut cache = self.ephemeral_seals.borrow_mut();
        if cache.len() >= 64 {
            cache.clear();
        }
        cache.insert(key, (sealed.message.clone(), opening.clone()));
        Ok(SealedShared { message: sealed.message, epoch, opening: Some(opening) })
    }

    pub(super) fn open_ephemeral_mls(
        &self,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        message: &[u8],
    ) -> Result<OpenedMessage, SdkError> {
        if !self.inbox_allows_ephemeral() {
            return Err(invalid("durable inbox has not drained"));
        }
        self.require_sender_settled(remote.root_commitment())?;
        self.open_shared(remote, message)
    }

    /// Open one `PrivateMessage` from `remote`. The group must be the conversation's current
    /// group, or its old group inside the read-only window; the sender leaf must be the device
    /// that signed the outer envelope and must pass the local directory check (rule V, V6).
    pub(super) fn open_shared(
        &self,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        message: &[u8],
    ) -> Result<OpenedMessage, SdkError> {
        self.open_shared_captured(remote, message, None)
    }

    pub(super) fn open_shared_captured(
        &self,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        message: &[u8],
        capture: Option<crate::mls::ReceiveCapture>,
    ) -> Result<OpenedMessage, SdkError> {
        let header = outer_header(message)?;
        crate::bus::dispatch::conversation_security::require_admitted_epoch(
            self,
            &header.group_id,
            header.epoch,
        )?;
        let peer = self.mls_group_peer(&header.group_id)?;
        let own = self.own_account_anchor()?;
        if remote.root_commitment() != own && remote.root_commitment() != peer {
            return Err(invalid("MLS signing root is outside the conversation"));
        }
        let scope = self.dm_scope(&peer)?;
        let kv = crate::mls::SqlMlsKv::new(self.account_db()?.mls_kv());
        let kv = if let Some(capture) = capture { kv.capturing(capture) } else { kv };
        let runtime = MlsRuntime::open_on(self, &[&peer], kv)?;
        let mls = runtime.mls();
        let state = ConvStore::new(mls.kv()).get(&scope.conversation_id)?.ok_or_else(no_group)?;
        let now = u64::try_from(crate::time::now_unix_timestamp()).unwrap_or(0);
        if !state.readable(&header.group_id, now) {
            return Err(SdkError::Mls {
                code: "not_found",
                detail: "the message is not in this conversation's group".to_owned(),
            });
        }
        let received = mls.receive(message)?.commit_plain().map_err(MlsError::from)?;
        let ReceivedMessage::Application { plaintext, sender_leaf, .. } = received else {
            return Err(invalid("only application messages open on the routed path"));
        };
        let sender = mls.check_leaf_directory(&header.group_id, sender_leaf)?;
        if sender.device_key() != Some((remote.root_commitment(), remote.device_id())) {
            return Err(invalid("the MLS sender differs from the signing device"));
        }
        Ok(OpenedMessage { plaintext, group_id: header.group_id })
    }
}

/// The nested packet that carries the one `PrivateMessage` in the compact crypto box (the sealed
/// bytes ride as the raw ciphertext; every other field is empty).
pub(super) fn packet(
    client: &RamfluxClient,
    message: &[u8],
    collapse_tag: Option<String>,
    report_commitment: Option<String>,
) -> Result<SdkDmEncryptedEnvelope, SdkError> {
    Ok(SdkDmEncryptedEnvelope {
        source_principal_commitment: Some(client.own_account_anchor()?),
        schema: "ramflux.sdk.dm_x3dh_envelope.v2".to_owned(),
        version: 2,
        x3dh: None,
        ciphertext: ramflux_crypto::DmCiphertext {
            session_id: String::new(),
            counter: 0,
            nonce: [0; 12],
            ciphertext: message.to_vec(),
            ratchet_public_key: None,
            previous_chain_length: 0,
            sender_device_id_hash: [0; 32],
            recipient_device_id_hash: [0; 32],
            device_epoch: 0,
            message_event_id: String::new(),
            canonical_header_bytes: Vec::new(),
            header_hash: String::new(),
            key_commitment: String::new(),
            franking_commitment: String::new(),
            commitment: String::new(),
            ciphertext_hash: String::new(),
        },
        collapse_tag,
        report_commitment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::dispatch::surface_transport::fixture::RecordingGateway;
    use crate::client::native_test_support::people::{manifest_of, native_person, native_sibling};
    use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
    use crate::gateway::access::CountingGateway;
    use crate::mls::order::DmOrderReply;
    use ramflux_mls::{MlsKv as _, WriteBatch, WriteOp};
    use std::sync::Arc;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn forge_foreign_sender(
        eve: &crate::bus::state::LocalBusAccountState,
        base: &crate::GatewayInboxEntry,
    ) -> TestResult<crate::GatewayInboxEntry> {
        let mut forged = base.clone();
        let eve_id = eve.client.owned_device_identity()?;
        let branch = eve.client.device_branch.as_ref().ok_or("eve branch")?;
        forged.envelope.ext.ext.clear();
        forged.envelope.source_principal_id.clone_from(&branch.principal_id);
        forged.envelope.source_device_id.clone_from(&branch.device_id);
        forged.envelope.signed.signing_key_id = format!("device:{}", branch.device_id);
        let bytes = ramflux_protocol::decode_base64url(&forged.envelope.encrypted_payload)?;
        let compact = ramflux_protocol::message::outer::decode_compact_cryptobox(&bytes)?;
        let mut sidecar: serde_json::Value = serde_json::from_slice(compact.sidecar)?;
        sidecar["source_principal_commitment"] =
            serde_json::Value::String(eve_id.root_commitment().to_owned());
        let rebuilt = ramflux_protocol::message::outer::encode_compact_cryptobox(
            compact.ciphertext,
            &serde_json::to_vec(&sidecar)?,
        )?;
        forged.envelope.encrypted_payload = ramflux_protocol::encode_base64url(&rebuilt);
        forged.envelope.payload_hash = ramflux_crypto::blake3_256_base64url(
            ramflux_protocol::domain::ENVELOPE,
            forged.envelope.encrypted_payload.as_bytes(),
        );
        forged.envelope.signed.signature =
            ramflux_crypto::sign_protocol_object_with_device_branch(branch, &forged.envelope)?;
        Ok(forged)
    }

    async fn stage_epoch_one_entry(
        phone: &mut crate::bus::state::LocalBusAccountState,
    ) -> TestResult<crate::GatewayInboxEntry> {
        let ctrl = crate::client::generated_control::control_from_payload(
            ramflux_protocol::message::control::Payload::OwnDeviceLabel(
                ramflux_protocol::message::OwnDeviceLabel { signed_record_json: b"{}".to_vec() },
            ),
        )?;
        let body = prost::Message::encode_to_vec(&ctrl);
        crate::bus::own_device_copy::stage(
            &phone.client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::Control,
                id: "unmapped-epoch1-msg",
                created_at: crate::time::now_unix_timestamp(),
                conversation: "dm:test",
                body: &body,
            },
            None,
        )?;
        let gw = RecordingGateway::new(Arc::default());
        let attempted = gw.attempted.clone();
        phone.install_test_session(crate::GatewaySessionEngine::with_test_transport(
            phone.gateway_config.clone(),
            Box::new(gw),
        ));
        assert_eq!(crate::bus::own_device_copy::flush(phone).await?, 1);
        let envelope =
            attempted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(0);
        Ok(crate::GatewayInboxEntry {
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: envelope.target_delivery_id.clone(),
            envelope,
        })
    }

    #[test]
    fn needs_routed_mls_prepare_reconciles_unmapped_epoch_one_group_and_rejects_foreign_signer()
    -> TestResult {
        let mut phone = native_person("unmapped-owner", "phone")?;
        let laptop = native_sibling(&mut phone, "unmapped-laptop", "laptop")?;
        let eve = native_person("unmapped-foreign-eve", "eve-phone")?;
        let latest = manifest_of(&phone)?;
        for holder in [&phone, &laptop] {
            holder.client.persist_observed_identity_directory_now(&latest)?;
        }
        laptop.client.persist_observed_identity_directory_now(&manifest_of(&eve)?)?;
        crate::client::native_test_support::bus::seed_pair(&phone.client, &laptop.client)?;

        let own = phone.client.own_account_anchor()?;
        let scope = Scope::own(&own);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        rt.block_on(async {
            let entry = stage_epoch_one_entry(&mut phone).await?;

            // Simulate Welcome-installed MLS group at epoch 1 on laptop before ConvStore mapped it.
            let group_id = {
                let runtime = MlsRuntime::open_for(&laptop.client, &[])?;
                let state = ConvStore::new(runtime.mls().kv())
                    .get(&scope.conversation_id)?
                    .ok_or("initial ConvState")?;
                let gid = state.group_id;
                runtime.mls().kv().commit_batch(
                    WriteBatch {
                        ops: vec![
                            WriteOp::Delete {
                                label: "mls/conv".into(),
                                key: scope.conversation_id.clone(),
                            },
                            WriteOp::Delete { label: "mls/conv_group".into(), key: gid.clone() },
                        ],
                        epoch_changed: false,
                    },
                    |_| Ok(()),
                )?;
                assert!(ConvStore::new(runtime.mls().kv()).scope_of(&gid)?.is_none());
                gid
            };

            assert!(laptop.client.future_routed_mls_epoch(&entry)?.is_none());
            assert!(
                laptop.client.needs_routed_mls_prepare(&entry)?,
                "unmapped epoch-1 Welcome group must trigger prepare_mls_receive"
            );

            let mut engine = CountingGateway::new(laptop.gateway_config.clone());
            engine.dm_order_reply =
                Some(DmOrderReply::Status { group_id: group_id.clone(), epoch: 1, log_seq: 1 });

            // Negative control: authenticated foreign signer targeting unmapped group fails closed.
            let forged = forge_foreign_sender(&eve, &entry)?;
            let err = laptop
                .client
                .prepare_routed_mls_epoch(&mut engine, &forged)
                .await
                .expect_err("foreign signer must not reconcile own group");
            assert!(
                err.to_string().contains("MLS signing root is outside the conversation"),
                "got: {err:?}"
            );
            assert!(
                ConvStore::new(MlsRuntime::open_for(&laptop.client, &[])?.mls().kv())
                    .scope_of(&group_id)?
                    .is_none()
            );

            // Positive control: valid own-device entry reconciles ConvStore and previews cleanly.
            laptop.client.prepare_routed_mls_epoch(&mut engine, &entry).await?;
            assert_eq!(
                ConvStore::new(MlsRuntime::open_for(&laptop.client, &[])?.mls().kv())
                    .scope_of(&group_id)?,
                Some(scope.conversation_id)
            );
            assert!(!laptop.client.needs_routed_mls_prepare(&entry)?);
            let preview =
                laptop.client.preview_inbound_route(&entry, &laptop.gateway_config.device_id)?;
            assert!(preview.is_some(), "reconciled epoch-1 entry must open without no_group");
            Ok(())
        })
    }
}
