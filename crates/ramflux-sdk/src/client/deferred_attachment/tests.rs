// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

use super::*;
use crate::client::identity_authority::HeadUse;

struct Fixture {
    client: RamfluxClient,
    reference: SdkDmAttachmentRef,
    package: SdkObjectSharePackage,
    root: ramflux_test_support::TestPath,
    authority: crate::client::native_test_support::Fixture,
    source: crate::client::native_test_support::Fixture,
}
impl Fixture {
    async fn new() -> Result<Self, SdkError> {
        let fixture = Self::without_owner().await?;
        fixture.client.persist_received_attachment_reference(
            &fixture.reference,
            "owner",
            "conversation",
            "message",
        )?;
        Ok(fixture)
    }
    async fn without_owner() -> Result<Self, SdkError> {
        Self::native_reference()
            .await
            .map_err(|error| SdkError::LocalBus(format!("native attachment fixture: {error}")))
    }
    async fn native_reference() -> crate::client::native_test_support::TestResult<Self> {
        use crate::client::native_test_support::Fixture as Native;
        let mut authority =
            Native::with_principal("account", "recipient-device", "recipient").await?;
        let source = Native::with_principal("owner-account", "owner-device", "owner").await?;
        source.accept_peer(&authority)?;
        authority.accept_peer(&source)?;
        crate::client::mls_test_fixture::ensure_dm(&source.client, &authority.client, 0)?;
        let mut donor = RamfluxClient::new();
        let object = donor.put_encrypted_object("remote-object", b"received attachment")?;
        let key = donor.object_store.object_key(&object.object_id)?;
        let slot = source.object_key_slot_for(&authority, &object.object_id, &key)?;
        let root = authority.root.0.clone();
        let client = std::mem::take(&mut authority.client);
        let reference = SdkDmAttachmentRef {
            schema: "ramflux.sdk.dm_attachment_ref.v1".to_owned(),
            version: 1,
            object_id: object.object_id.clone(),
            manifest_hash: object.manifest_hash.clone(),
            plaintext_hash: object.plaintext_hash.clone(),
            cipher_size: object.ciphertext.len() as u64,
            chunk_size: 64,
            total_chunks: 1,
            relay_endpoint: "https://relay.invalid".to_owned(),
            owner_home_node_id: Some("owner.invalid".to_owned()),
            relay_audience_node_id: Some("relay.invalid".to_owned()),
            owner_principal_id: "owner".to_owned(),
            owner_device_epoch: 1,
            access_grant: None,
            key_slot: slot.clone(),
        };
        let package = SdkObjectSharePackage {
            schema: "ramflux.sdk.object_share_package.v1".to_owned(),
            version: 1,
            ciphertext_base64: ramflux_protocol::encode_base64url(&object.ciphertext),
            object,
            key_slot: slot,
        };
        Ok(Self { client, reference, package, root, authority, source })
    }
}
impl Fixture {
    async fn reopen(&self) -> Result<RamfluxClient, SdkError> {
        let mut client = RamfluxClient::new();
        client.open_account_index(&self.root)?;
        client.unlock_account("account", b"native fixture data passphrase")?;
        client.initialize_born_v3_branch("recipient-device", self.authority.vault.clone()).await?;
        let remote = self.source.client.owned_device_identity()?;
        assert!(
            matches!(
                client.require_cached_root_authority(HeadUse::NewAuthorization, &remote),
                Err(SdkError::FreshHeadRequired { .. })
            ),
            "reopen must not restore a process-local freshness stamp"
        );
        let directory =
            Box::pin(crate::client::native_test_support::directory::Directory::new(vec![
                self.source.manifest.clone(),
            ]))
            .await
            .map_err(|error| SdkError::LocalBus(error.to_string()))?;
        let mut config = self.authority.config.clone();
        directory.configure_session(&mut config);
        let manifest = Box::pin(crate::client::contact::fetch_verified_device_manifest(
            &config,
            remote.root_commitment(),
        ))
        .await?;
        client.persist_observed_identity_directory_now(&manifest)?;
        client.require_cached_root_authority(HeadUse::NewAuthorization, &remote)?;
        Ok(client)
    }
}

#[tokio::test]
async fn reference_and_key_slot_survive_encrypted_account_reopen() -> Result<(), SdkError> {
    let mut f = Fixture::new().await?;
    let db_path = f.client.account_db()?.path.clone();
    let old = std::mem::replace(&mut f.client, RamfluxClient::new());
    drop(old);
    f.client = f.reopen().await?;
    let stored: ReceivedAttachment = f
        .client
        .account_db()?
        .load_actor_state(&reference_key("remote-object"))?
        .ok_or_else(|| SdkError::LocalBus("reference missing".to_owned()))?;
    assert_eq!(stored.reference.manifest_hash, f.reference.manifest_hash);
    assert!(
        stored.prepared_slot.is_some(),
        "content key and original slot reference must be durable"
    );
    assert!(f.client.received_attachment_prepared_slot(&stored.reference)?.is_some());
    let key = f.client.decrypt_object_key_slot(&stored.reference.key_slot)?;
    assert!(key.object_key.iter().any(|byte| *byte != 0));
    assert_eq!(
        f.client.account_db()?.client_directory_ids("object", "", 10)?,
        vec!["remote-object"]
    );
    assert_eq!(
        f.client.account_db()?.client_object_metadata("remote-object")?["transfer_state"],
        "not_fetched"
    );
    let bytes = std::fs::read(db_path)?;
    assert!(!bytes.starts_with(b"SQLite format 3"));
    assert!(!bytes.windows(b"remote-object".len()).any(|part| part == b"remote-object"));
    Ok(())
}

#[tokio::test]
async fn failed_fetch_preserves_message_then_same_operation_retries_and_replays()
-> Result<(), SdkError> {
    let mut f = Fixture::new().await?;
    f.client.account_db()?.import_direct_message_projection(DirectMessageWrite {
        conversation_id: "conversation",
        message_id: "message",
        sender_id: "owner",
        encrypted_body: b"still visible",
        metadata: &MessageMetadata::default(),
        created_at: 1,
    })?;
    let before = serde_json::to_value(f.client.account_db()?.direct_messages("conversation")?)?;
    let failed = f
        .client
        .fetch_received_with(
            "remote-object",
            "operation",
            FETCH_TIMEOUT,
            async |_client, _reference| {
                Err(SdkError::LocalBus("secret grant and key must never escape".to_owned()))
            },
        )
        .await?;
    assert_eq!(failed["transfer_state"], "failed");
    assert_eq!(
        serde_json::to_value(f.client.account_db()?.direct_messages("conversation")?)?,
        before
    );
    assert!(!failed.to_string().contains("secret grant"));
    let old = std::mem::replace(&mut f.client, RamfluxClient::new());
    drop(old);
    f.client = f.reopen().await?;
    let package = f.package.clone();
    let success = f
        .client
        .fetch_received_with(
            "remote-object",
            "operation",
            FETCH_TIMEOUT,
            async |client, _reference| {
                assert_eq!(
                    client
                        .received_attachment_status("remote-object")?
                        .ok_or(SdkError::AccountDbNotUnlocked)?["transfer_state"],
                    "retrying"
                );
                client.import_shared_object(&package)?;
                Ok(())
            },
        )
        .await?;
    assert_eq!(success["transfer_state"], "available");
    assert_eq!(f.client.decrypt_object("remote-object")?, b"received attachment");
    let replay = f
        .client
        .fetch_received_with(
            "remote-object",
            "operation",
            FETCH_TIMEOUT,
            async |_client, _reference| {
                Err(SdkError::LocalBus("must not run after success".to_owned()))
            },
        )
        .await?;
    assert_eq!(success, replay);
    let collision = f
        .client
        .fetch_received_with(
            "other-object",
            "operation",
            FETCH_TIMEOUT,
            async |_client, _reference| Ok(()),
        )
        .await;
    assert!(collision.is_err());
    for value in [failed, success, replay] {
        for private in ["key_slot", "access_grant", "ciphertext", "plaintext_base64", "object_key"]
        {
            assert!(!value.to_string().contains(private));
        }
    }
    Ok(())
}

#[tokio::test]
async fn receive_replay_preserves_reference_and_chunk_checkpoint() -> Result<(), SdkError> {
    let mut f = Fixture::new().await?;
    let payload = ChunkPayload {
        chunk_index: 0,
        nonce: "nonce".to_owned(),
        ciphertext: vec![1, 2, 3],
        cipher_hash: "hash".to_owned(),
    };
    f.client.persist_received_attachment_chunk(&f.reference, &payload)?;
    f.client.persist_received_attachment_reference(
        &f.reference,
        "different-owner",
        "other-conversation",
        "other-message",
    )?;
    let old = std::mem::replace(&mut f.client, RamfluxClient::new());
    drop(old);
    f.client = f.reopen().await?;
    assert_eq!(f.client.received_attachment_chunk(&f.reference, 0)?, Some(payload));
    let saved = f
        .client
        .account_db()?
        .client_record("object", "remote-object")?
        .ok_or(SdkError::AccountDbNotUnlocked)?;
    assert_eq!(saved["message_id"], "message");
    assert_eq!(saved["owner"], "owner");
    Ok(())
}

#[tokio::test]
async fn deadline_and_invalid_reference_are_recorded_without_touching_messages()
-> Result<(), SdkError> {
    let mut f = Fixture::new().await?;
    let result = f
        .client
        .fetch_received_with(
            "remote-object",
            "deadline",
            Duration::from_millis(1),
            async |_client, _reference| std::future::pending().await,
        )
        .await?;
    assert_eq!(result["transfer_state"], "failed");
    assert!(result["last_error"].as_str().is_some_and(|error| error.contains("deadline")));
    let mut malformed = f.reference.clone();
    malformed.total_chunks = 4097;
    f.client.account_db()?.persist_actor_state(
        &reference_key("remote-object"),
        &ReceivedAttachment {
            reference: malformed,
            prepared_slot: None,
            authenticated_sender: None,
        },
    )?;
    let result = f
        .client
        .fetch_received_with(
            "remote-object",
            "oversized",
            FETCH_TIMEOUT,
            async |_client, _reference| {
                Err(SdkError::LocalBus("should never invoke transport".to_owned()))
            },
        )
        .await?;
    assert_eq!(result["transfer_state"], "failed");
    assert!(!result.to_string().contains("should never invoke transport"));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn committed_slot_checkpoint_recovers_a_lost_success_receipt()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{Fixture as Current, BODY};
        let mut f=Current::new().await?;
        f.cache()?;
        let handle=f.ready("lost-completion").await?;
        let read=f.read(&handle).await?;
        assert_eq!(ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,BODY,"completion requires verified plaintext");
        let committed=f.finish(&handle).await?;
        f.reopen()?;
        f.offline();
        let replay=f.begin("lost-completion").await?;
        assert_eq!(replay,committed,"a lost completion response must recover its committed result after reopen without a relay read");
        Ok(())
    }).await?
}

#[tokio::test]
async fn interrupted_fetch_becomes_retryable_after_restart() -> Result<(), SdkError> {
    let mut f = Fixture::new().await?;
    f.client.persist_attachment_fetch_state(&FetchState {
        wire_object_id: Some(f.reference.object_id.clone()),
        manifest_hash: Some(f.reference.manifest_hash.clone()),
        object_id: "remote-object".to_owned(),
        operation_id: "interrupted".to_owned(),
        transfer_state: "fetching".to_owned(),
        last_error: None,
        attempts: 1,
        retryable: true,
    })?;
    let old = std::mem::replace(&mut f.client, RamfluxClient::new());
    drop(old);
    f.client = f.reopen().await?;
    f.client.recover_received_attachment_fetches()?;
    let status = f
        .client
        .received_attachment_status("remote-object")?
        .ok_or(SdkError::AccountDbNotUnlocked)?;
    assert_eq!(status["transfer_state"], "failed");
    assert_eq!(status["retryable"], true);
    assert!(status["last_error"].as_str().is_some_and(|error| error.contains("interrupted")));
    assert!(f.client.received_attachment_receipt("remote-object", "interrupted")?.is_none());
    Ok(())
}

#[tokio::test]
async fn received_attachment_reference_contains_no_live_ratchet_snapshot() -> Result<(), SdkError> {
    let f = Fixture::new().await?;
    let value: serde_json::Value = f
        .client
        .account_db()?
        .load_actor_state(&reference_key("remote-object"))?
        .ok_or_else(|| SdkError::LocalBus("missing reference".to_owned()))?;
    assert!(value["prepared_slot"].get("session").is_none());
    assert!(value["prepared_slot"].get("object_key").is_some());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn a_received_object_selector_resolves_only_its_expected_manifest()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        let mut f = Current::new().await?;
        f.cache()?;
        let before = f.saved()?.ok_or("cached exact media")?;
        let handle = f.ready("exact-selector").await?;
        let read = f.read(&handle).await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
            BODY,
            "exact message/index selector must resolve its own authenticated manifest"
        );
        let mut unrelated = f.media.clone();
        unrelated.object_id = ramflux_protocol::encode_base64url([42; 32]);
        assert!(
            crate::attachment_send::contract_fixture::cached_for(&f, &unrelated)?.is_none(),
            "another media reference must not select this cached key or bytes"
        );
        let error = f
            .call(
                "attachment.import.begin",
                json!({"message_id":f.message,"index":1,"operation_id":"other-selector"}),
            )
            .await
            .err()
            .ok_or("unexpected second entry")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("layout_invalid"),
            "unknown entry cannot alias entry zero"
        );
        assert_eq!(
            f.saved()?.ok_or("unchanged cache")?.media,
            before.media,
            "wrong selector cannot replace the legitimate manifest"
        );
        f.finish(&handle).await?;
        Ok(())
    })
    .await?
}

#[path = "tests/ack_progress.rs"]
mod ack_progress;

mod cached_commit;
mod revocation_refusal;
// Mutation: omit the in-transaction fence check after the relay ACK future completes.
#[tokio::test]
async fn attachment_ack_completion_after_deletion_returns_object_erased_without_new_progress()
-> Result<(), SdkError> {
    let fixture = Fixture::new().await?;
    let client = &fixture.client;
    client.send_direct_message("conversation", "message", "owner", b"body")?;
    let outcome = client
        .acknowledge_received_attachment_with(&fixture.reference, 1, async |_| {
            client.account_db()?.delete_direct_message(
                "conversation",
                "message",
                "local",
                "erase-during-ack",
            )?;
            Ok(())
        })
        .await;
    assert!(matches!(outcome, Err(SdkError::ObjectErased)));
    assert!(matches!(
        client
            .acknowledge_received_attachment_with(&fixture.reference, 1, async |_| {
                Err(SdkError::LocalBus("late ACK must never run".into()))
            })
            .await,
        Err(SdkError::ObjectErased)
    ));
    assert_eq!(client.account_db()?.actor_state_keys("attachment/ack/")?, Vec::<String>::new());
    assert!(matches!(
        client.persist_received_attachment_reference(
            &fixture.reference,
            "owner",
            "conversation",
            "message"
        ),
        Err(SdkError::ObjectErased)
    ));
    Ok(())
}

// Mutation: skip the owner registration in prepare_legacy_attachment_imports before import.
#[tokio::test(flavor = "current_thread")]
async fn legacy_attachment_half_import_survives_reopen_and_receive_retry()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        let mut f = Current::new().await?;
        let exact = f
            .account
            .client
            .account_db()?
            .message_content(&f.message)?
            .ok_or("W1 Message.media")?;
        f.cache()?;
        let cached = f.saved()?.ok_or("current key/reference cut")?;
        f.reopen()?;
        f.replay().await?;
        assert_eq!(
            f.account.client.account_db()?.message_content(&f.message)?,
            Some(exact),
            "receive retry must preserve the exact W1-committed media and owner"
        );
        assert_eq!(
            f.saved()?.ok_or("cached after replay")?.media,
            cached.media,
            "receive retry cannot replace the durable key/reference"
        );
        f.offline();
        let handle = f.ready("post-crash-completion").await?;
        let read = f.read(&handle).await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
            BODY,
            "reopen must complete verified cached media after W1 but before job completion"
        );
        f.finish(&handle).await?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn surface_image_authority_uses_registered_conversation_and_exact_manifest()
-> Result<(), SdkError> {
    let f = Fixture::new().await?;
    assert!(
        f.client.surface_attachment_in_conversation(
            &f.reference.object_id,
            &f.reference.manifest_hash,
            "conversation"
        )?,
        "the registered attachment belongs to its authenticated message conversation"
    );
    assert!(
        !f.client.surface_attachment_in_conversation(
            &f.reference.object_id,
            &f.reference.manifest_hash,
            "attachment-slot"
        )?,
        "the cryptographic key-slot session name cannot grant another conversation access"
    );
    assert!(
        !f.client.surface_attachment_in_conversation(
            &f.reference.object_id,
            &f.reference.manifest_hash,
            "other-conversation"
        )?,
        "a valid encrypted reference cannot cross conversation scope"
    );
    assert!(
        !f.client.surface_attachment_in_conversation(
            &f.reference.object_id,
            "wrong-manifest",
            "conversation"
        )?,
        "manifest mismatch must fail closed"
    );
    assert!(
        !f.client.surface_attachment_in_conversation(
            "missing",
            &f.reference.manifest_hash,
            "conversation"
        )?,
        "unknown references cannot grant Image authority"
    );
    Ok(())
}
