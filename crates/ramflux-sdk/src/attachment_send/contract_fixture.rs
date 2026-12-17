// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![cfg(test)]

//! Current MLS media delivery, authenticated recovery cuts and account import handles.
use super::*;
use crate::bus::{protocol::LocalBusFrame, state::LocalBusAccountState};
use crate::client::native_test_support::{Fixture as Native, TestResult};
use prost::Message as _;
use ramflux_protocol::{large_attachment::QualifiedOwner, message as g};
use serde_json::{Value, json};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

pub(crate) const BODY: &[u8] = b"received attachment";
pub(crate) struct Fixture {
    pub account: LocalBusAccountState,
    pub source: Native,
    pub media: g::MediaRef,
    pub message: String,
    pub conversation: String,
    plane: Arc<listener::Listener>,
    root: tempfile::TempDir,
    restored: Option<(ramflux_storage::AccountIndex, ramflux_storage::AccountDbKey)>,
    envelope: ramflux_protocol::Envelope,
    _clock: crate::time::FixedClock,
}
impl Fixture {
    pub(crate) async fn new() -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let clock = crate::time::FixedClock::set(crate::time::now_unix_timestamp());
        let mut source = Native::new("media-contract-source").await?;
        let mut target = Native::new("media-contract-target").await?;
        crate::client::native_test_support::activation_send::tests::publish_layer_four(&mut source)
            .await?;
        crate::client::native_test_support::activation_send::tests::publish_layer_four(&mut target)
            .await?;
        source.accept_peer(&target)?;
        target.accept_peer(&source)?;
        let (plane, media) = publish_file(&source, &mut target, root.path())?;
        let (conversation, message, envelope) = deliver_media(&source, &mut target, &media).await?;
        Ok(Self {
            account: target.into_bus(),
            source,
            media,
            message,
            conversation,
            plane,
            root,
            restored: None,
            envelope,
            _clock: clock,
        })
    }
    pub(crate) fn offline(&self) {
        self.plane.set_unreachable(true);
    }
    pub(crate) fn reads(&self) -> u64 {
        self.plane.reads()
    }
    pub(crate) async fn call(&mut self, method: &str, body: Value) -> TestResult<Value> {
        let id = self.account.client.account_db()?.local_account_id.clone();
        let request =
            LocalBusFrame::request("media-contract", Some(id), "ramflux.sdk.v1", method, body);
        let result = match method {
            "attachment.import.begin" => {
                Box::pin(handles::begin(&mut self.account, &request)).await?
            }
            "attachment.import.read" => {
                Box::pin(handles::read(&mut self.account, &request)).await?
            }
            "attachment.import.status" => {
                Box::pin(handles::status(&mut self.account, &request)).await?
            }
            "attachment.import.finish" => {
                Box::pin(handles::finish(&mut self.account, &request)).await?
            }
            "attachment.import.cancel" => handles::cancel(&mut self.account, &request)?,
            _ => return Err("unsupported fixture method".into()),
        };
        Ok(result.response_body)
    }
    pub(crate) async fn begin(&mut self, operation: &str) -> TestResult<Value> {
        self.call(
            "attachment.import.begin",
            json!({"message_id":self.message,"index":0,"operation_id":operation}),
        )
        .await
    }
    pub(crate) async fn ready(&mut self, operation: &str) -> TestResult<Value> {
        let begun = self.begin(operation).await?;
        tokio::time::timeout(Duration::from_secs(10), async {
            crate::bus::account_runtime::attachment_sends::complete_fixture_import(
                &mut self.account,
            )
            .await;
            loop {
                let status = self
                    .call("attachment.import.status", json!({"import_id":begun["import_id"]}))
                    .await?;
                if status["state"] == "ready" {
                    return Ok(status);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    }
    pub(crate) async fn read(&mut self, handle: &Value) -> TestResult<Value> {
        self.call("attachment.import.read",json!({"import_id":handle["import_id"],"generation":handle["generation"],"offset":0,"max_bytes":1024})).await
    }
    pub(crate) async fn finish(&mut self, handle: &Value) -> TestResult<Value> {
        self.call("attachment.import.finish", json!({"import_id":handle["import_id"]})).await
    }
    /// Merge authenticated media recovery into this device's private current generation.
    pub(crate) fn cache(&mut self) -> TestResult {
        let id = self.account.client.account_db()?.local_account_id.clone();
        let context = recovery::Capture::new(&self.account, &id)?.ok_or("media capture")?;
        let path = self.root.path().join("cached.db");
        let db = self.account.client.account_db()?;
        let snapshot = db.write_backup_snapshot(&path)?;
        let backup = ramflux_storage::BackupDatabase::open(&path, &snapshot.key)?;
        recovery::write(db, Some(&context), &backup, &AtomicBool::new(false))?;
        backup.check_integrity()?;
        drop(backup);
        // An archive deliberately excludes MLS/device authority. Retain this device's
        // current private generation and admit only archive data, as native restore does.
        // This cut stays local; neither it nor its key is part of the archive.
        let current_path = self.root.path().join("current-private.db");
        let current_key = db.copy_current_key();
        let source = ramflux_storage::BackupDatabase::open_live_account(&db.path, &current_key)?;
        source.copy_to(&current_path, &current_key)?;
        let mut merged = source.reopen_restore_input(
            &current_path,
            &current_key,
            ramflux_storage::BackupOpenMode::PreNormalization,
        )?;
        merged.merge_native_backup_candidate(&path, &snapshot.key, || Ok(()))?;
        merged.check_integrity()?;
        drop(merged);
        drop(source);
        let index = ramflux_storage::AccountIndex::open(self.root.path().join("restored"))?;
        index.create_account(&id, &self.account.client.own_account_anchor()?)?;
        let destination = index.root().join(index.account(&id)?.db_relative_path);
        std::fs::create_dir_all(destination.parent().ok_or("database parent")?)?;
        std::fs::copy(&current_path, &destination)?;
        self.account.client.active_account_db = None;
        self.account.client.active_account_db =
            Some(ramflux_storage::AccountDb::open(&index, &id, &current_key)?);
        self.restored = Some((index, current_key));
        Ok(())
    }
    pub(crate) fn reopen(&mut self) -> TestResult {
        let id = self.account.client.account_db()?.local_account_id.clone();
        let (index, key) = self.restored.as_ref().ok_or("cache must be captured before reopen")?;
        self.account.client.active_account_db = None;
        self.account.client.active_account_db =
            Some(ramflux_storage::AccountDb::open(index, &id, key)?);
        Ok(())
    }
    pub(crate) fn saved(&self) -> TestResult<Option<ramflux_storage::BackupMedia>> {
        Ok(recovery::stored(
            self.account.client.account_db()?,
            &self.message,
            0,
            &self.media.encode_to_vec(),
        )?)
    }
    pub(crate) async fn delete(&mut self, remote: bool) -> TestResult {
        if remote {
            let mut target = Native::take_bus(&mut self.account)?;
            let draft = self.source.client.authored_delete_draft(
                &self.conversation,
                &self.message,
                None,
            )?;
            let mut message = crate::GatewayDirectMessage {
                conversation_id: self.conversation.clone(),
                message_id: draft.operation.clone(),
                envelope_id: ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
                source_principal_id: self.source.config.principal_id.clone(),
                sender_id: self.source.config.device_id.clone(),
                recipient_device_id: Some(target.config.device_id.clone()),
                recipient_principal_commitment: Some(target.client.own_account_anchor()?),
                target_delivery_id: target.config.target_delivery_id.clone(),
                encrypted_body: Vec::new(),
                created_at: crate::time::now_unix_timestamp(),
                ttl: self.source.client.content_ttl()?,
            };
            let prepared =
                self.source.client.prepare_authored_content(&mut message, &draft.content)?;
            let envelope =
                self.source.seal_inner_to_with_id(&target, &prepared.wire, &message.envelope_id)?;
            self.source.client.project_authored_message(&message, &prepared.exact, &[])?;
            target.receive(envelope, 2).await?;
            self.account = target.into_bus();
        } else {
            self.account.client.delete_direct_message(
                &self.conversation,
                &self.message,
                "local",
                &ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
            )?;
        }
        Ok(())
    }
    pub(crate) fn corrupt(&self) -> TestResult {
        let saved = self.saved()?.ok_or("cached metadata")?;
        let key = saved.segment_key(0)?;
        let db = self.account.client.account_db()?;
        let mut chunk = db
            .backup_media_state::<ramflux_storage::BackupMediaSegment>(&key)?
            .ok_or("cached segment")?;
        let mut cipher = ramflux_protocol::decode_base64url(&chunk.ciphertext)?;
        *cipher.first_mut().ok_or("cipher byte")? ^= 1;
        chunk.ciphertext = ramflux_protocol::encode_base64url(cipher);
        // Deliberate corruption of an already admitted cache, never a manufactured key grant.
        db.persist_actor_state(&key, &chunk)?;
        Ok(())
    }
    pub(crate) async fn replay(&mut self) -> TestResult {
        let mut target = Native::take_bus(&mut self.account)?;
        target.receive(self.envelope.clone(), 1).await?;
        self.account = target.into_bus();
        Ok(())
    }
    pub(crate) fn expire_grant(&self) -> TestResult {
        let native = import_job::canonical(&self.media).map_err(crate::SdkError::from)?;
        let slot = native.key_slots.first().ok_or("recipient grant")?;
        let grant =
            ramflux_protocol::large_attachment::AttachmentRegistrationReceipt::signed_grant(
                &slot.read_capability,
            )?;
        crate::time::FixedClock::advance_to(i64::try_from(grant.grant().expires_at + 1)?);
        Ok(())
    }
}

pub(crate) fn code<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a str> {
    error.downcast_ref::<crate::SdkError>().and_then(|e| match e {
        crate::SdkError::LocalBusRefused { code, .. } => Some(code.as_str()),
        _ => None,
    })
}

pub(crate) fn cached_for(
    fixture: &Fixture,
    media: &g::MediaRef,
) -> TestResult<Option<ramflux_storage::BackupMedia>> {
    Ok(recovery::stored(
        fixture.account.client.account_db()?,
        &fixture.message,
        0,
        &media.encode_to_vec(),
    )?)
}

fn publish_file(
    source: &Native,
    target: &mut Native,
    root: &std::path::Path,
) -> TestResult<(Arc<listener::Listener>, g::MediaRef)> {
    let branch = source.client.device_branch.as_ref().ok_or("source branch")?;
    let owner = QualifiedOwner {
        account_anchor: source.client.own_account_anchor()?,
        device_id: branch.device_id.clone(),
        device_epoch: branch.device_epoch,
        signing_public_key: branch.signing_key.verifying_key().to_bytes(),
        home_node_id: "node-a".into(),
    };
    let now = bus::unix_now()?;
    let plane = Arc::new(listener::Listener::open_at(root, owner.clone(), now)?);
    let store = Store::open(root, "source", [3; 32]).map_err(crate::SdkError::from)?;
    let row = store
        .begin(
            meta::Intent {
                account: "source",
                operation_id: "current-media",
                recipient: Recipient::Dm { peer: target.client.own_account_anchor()? },
                file_name: "media.bin",
                mime: "application/octet-stream",
            },
            true,
            now,
            None,
        )
        .map_err(crate::SdkError::from)?;
    store.chunk(&row.prepare_id, row.generation, 0, BODY, now).map_err(crate::SdkError::from)?;
    let row = store
        .finish(
            &row.prepare_id,
            row.generation,
            u64::try_from(BODY.len())?,
            metadata::Finished {
                digest: *blake3::hash(BODY).as_bytes(),
                thumbnail: None,
                metadata: metadata::Metadata::default(),
            },
            now,
        )
        .map_err(crate::SdkError::from)?;
    let identity = target.client.owned_device_identity()?;
    let bundle = target.client.load_x3dh_private_state(&identity)?.bundle;
    let signing_public = if bundle.device_identity_ed25519_public.len()
        == ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BASE64URL_LEN
    {
        ramflux_crypto::custody::HybridVerifyingKey::from_base64url(
            &bundle.device_identity_ed25519_public,
        )?
        .ed25519_bytes()
    } else {
        ramflux_crypto::verifying_key_from_base64url(&bundle.device_identity_ed25519_public)?
            .to_bytes()
    };
    let device = MediaDevice {
        account_anchor: identity.root_commitment().into(),
        device_id: identity.device_id().into(),
        device_epoch: bundle.device_epoch,
        signing_public,
        home_node_id: "node-a".into(),
        hpke_public: bundle.identity_key,
        layer: 4,
        own: false,
    };
    let wrapped = publish::publish_all(
        &PublishInput {
            media_audience: ramflux_protocol::large_attachment::MediaAudience::Device,
            store: &store,
            plane: plane.as_ref(),
            owner: &owner,
            owner_key: &branch.signing_key,
            targets: std::slice::from_ref(&device),
            audience: "node-a",
            authority_generation: 4,
            source: "node-a",
            now,
            caption: "",
            journal: &upload::TEST_JOURNAL,
        },
        std::slice::from_ref(&row),
    )
    .map_err(crate::SdkError::from)?;
    let media = wrapped.into_iter().next().ok_or("published media")?.media;
    plane.set_reader(QualifiedOwner {
        account_anchor: device.account_anchor,
        device_id: device.device_id,
        device_epoch: device.device_epoch,
        signing_public_key: signing_public,
        home_node_id: "node-a".into(),
    });
    let pin = ed25519_dalek::SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
    target.client.account_db()?.persist_client_record(CONFIG_DIRECTORY,CONFIG_ID,&json!({"enabled":true,"source":"node-a","authority_generation":4,"authority_public_key":owner_wire::encode_hex(&pin),"home_node_id":"node-a"}))?;
    target.client.attachment_plane = Some(plane.clone());
    Ok((plane, media))
}

async fn deliver_media(
    source: &Native,
    target: &mut Native,
    media: &g::MediaRef,
) -> TestResult<(String, String, ramflux_protocol::Envelope)> {
    let conversation = g::dm_scope::derive(
        &source.client.own_account_anchor()?,
        &target.client.own_account_anchor()?,
    )?;
    let identity = source.client.allocate_generated_identity(
        &conversation,
        u64::try_from(crate::time::now_unix_timestamp())?.saturating_mul(1000),
        false,
    )?;
    let message = ramflux_protocol::encode_base64url(&identity.id);
    let exact = crate::RamfluxClient::encode_generated_inner(
        identity,
        &g::Content {
            value: Some(g::content::Value::Message(g::Message {
                text: "media owner".into(),
                media: vec![media.clone()],
                ..Default::default()
            })),
        },
    )?;
    let envelope = source.seal_inner_to(target, &exact)?;
    let authored = crate::GatewayDirectMessage {
        conversation_id: conversation.clone(),
        message_id: message.clone(),
        envelope_id: envelope.envelope_id.clone(),
        source_principal_id: source.config.principal_id.clone(),
        sender_id: source.config.device_id.clone(),
        recipient_device_id: Some(target.config.device_id.clone()),
        recipient_principal_commitment: Some(target.client.own_account_anchor()?),
        target_delivery_id: target.config.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: envelope.created_at,
        ttl: envelope.ttl,
    };
    source
        .client
        .account_db()?
        .write_transaction(|| source.client.project_authored_message(&authored, &exact, &[]))?;
    target.receive(envelope.clone(), 1).await?;
    assert!(
        target.client.account_db()?.message_content(&message)?.is_some(),
        "W1 must commit the authenticated Message.media before any import"
    );
    Ok((conversation, message, envelope))
}
