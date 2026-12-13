// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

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

#[tokio::test(flavor = "current_thread")]
async fn reference_and_key_slot_survive_encrypted_account_reopen()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        use std::io::Read as _;
        const MAX_DATABASE_BYTES: u64 = 32 * 1024 * 1024;
        let mut f = Current::new().await?;
        let exact =
            f.account.client.account_db()?.message_content(&f.message)?.ok_or("W1 reference")?;
        f.cache()?;
        let before = f.saved()?.ok_or("verified recovery media")?;
        let path = f.account.client.account_db()?.path.clone();
        f.reopen()?;
        let after = f.saved()?.ok_or("durable file key/reference")?;
        assert_eq!(
            after.key, before.key,
            "reopen must retain the exact already-authorized MLS file key"
        );
        assert_eq!(
            after.media, before.media,
            "reopen must retain the exact current media reference"
        );
        assert_eq!(
            f.account.client.account_db()?.message_content(&f.message)?,
            Some(exact),
            "reopen must preserve the exact W1 owning content"
        );
        f.offline();
        let handle = f.ready("reopened-key").await?;
        let read = f.read(&handle).await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
            BODY,
            "the persisted key must actually verify/decrypt cached ciphertext"
        );
        f.finish(&handle).await?;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?.take(MAX_DATABASE_BYTES + 1).read_to_end(&mut bytes)?;
        assert!(
            u64::try_from(bytes.len())? <= MAX_DATABASE_BYTES,
            "fixture database exceeded the bounded inspection limit"
        );
        assert!(
            !bytes.starts_with(b"SQLite format 3"),
            "private media state must stay SQLCipher encrypted"
        );
        assert!(
            !bytes.windows(after.object_id.len()).any(|part| part == after.object_id.as_bytes()),
            "the stored object selector must not appear in plaintext database bytes"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn failed_fetch_preserves_message_then_new_operation_retries_and_replays()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        let mut f = Current::new().await?;
        f.cache()?;
        let saved = f.saved()?.ok_or("verified media")?;
        let segment = saved.segment_key(0)?;
        let original = f
            .account
            .client
            .account_db()?
            .backup_media_state::<ramflux_storage::BackupMediaSegment>(&segment)?
            .ok_or("verified encrypted segment")?;
        let before =
            f.account.client.account_db()?.message_content(&f.message)?.ok_or("owning message")?;
        f.corrupt()?;
        let error =
            f.ready("retry-current").await.err().ok_or("corrupt import unexpectedly succeeded")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("seal_failed"),
            "failed fetch must retain a stable safe refusal"
        );
        assert_eq!(
            f.account.client.account_db()?.message_content(&f.message)?,
            Some(before.clone()),
            "a failed import must preserve its owning message"
        );
        // Repair only the originally authenticated encrypted bytes; retain their exact digest/key.
        f.account.client.account_db()?.persist_actor_state(&segment, &original)?;
        f.reopen()?;
        f.offline();
        let reads = f.reads();
        let success = f.ready("retry-repaired").await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(
                f.read(&success).await?["bytes"].as_str().ok_or("bytes")?
            )?,
            BODY,
            "a fresh operation must read the repaired authenticated cache after terminal failure"
        );
        let replay = f.ready("retry-repaired").await?;
        assert_eq!(
            success, replay,
            "a completed available import must replay the same live handle without refetch"
        );
        assert_eq!(f.reads(), reads, "cached retry/replay must not fetch relay bytes");
        let collision = f
            .call(
                "attachment.import.begin",
                json!({"message_id":"different-message","index":0,"operation_id":"retry-repaired"}),
            )
            .await
            .err()
            .ok_or("selector collision accepted")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(collision.as_ref()),
            Some("duplicate_operation"),
            "one operation id cannot authorize another message selector"
        );
        assert_eq!(
            f.account.client.account_db()?.message_content(&f.message)?,
            Some(before),
            "retry must preserve exact owning content"
        );
        for view in [&success, &replay] {
            for private in
                ["key_slot", "access_grant", "ciphertext", "plaintext_base64", "object_key"]
            {
                assert!(
                    !view.to_string().contains(private),
                    "public import status must not expose key/grant material"
                );
            }
        }
        assert!(
            !error.to_string().contains("object_key"),
            "failure diagnostics must not expose a file key"
        );
        f.finish(&success).await?;
        Ok(())
    })
    .await?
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
        // Begin starts a fresh read after Finished; retry Finish to recover its receipt.
        let replay=f.finish(&handle).await?;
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

#[tokio::test(flavor = "current_thread")]
async fn received_attachment_reference_contains_no_live_ratchet_snapshot()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{Fixture as Current,BODY};
        let mut f=Current::new().await?;
        f.cache()?;
        let saved=f.saved()?.ok_or("current durable media")?;
        let reference=saved.reference()?;
        assert_eq!(reference.large_manifest.read_capability.as_slice(),saved.key.as_slice(),"W1/recovery must retain the actual MLS-protected common file key");
        assert_eq!(saved.key.len(),32,"the durable value must be one file key, not a live session snapshot");
        assert!(reference.key_slots.iter().all(|slot|slot.format==2 && slot.encrypted_key.is_empty()),"current recipient entries carry only registered access grants, never a pair-ratchet snapshot");
        let value=serde_json::to_value(&saved)?;
        for field in ["session","send_chain_key","receive_chain_key","ratchet"] {
            assert!(value.get(field).is_none(),"a media reference must not persist live transport ratchet state");
        }
        let handle=f.ready("no-ratchet-snapshot").await?;
        assert_eq!(ramflux_protocol::decode_base64url(f.read(&handle).await?["bytes"].as_str().ok_or("bytes")?)?,BODY,"the reference must remain usable without serializing a live session");
        f.finish(&handle).await?;
        Ok(())
    }).await?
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
