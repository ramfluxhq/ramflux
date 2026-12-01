// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

use super::*;
use crate::object::{
    build_signed_object_access_grant, recipient_device_hash, verify_recipient_object_access_grant,
};

use ramflux_transport::{GatewaySessionFrameSink, GatewaySessionFrameSource, TransportError};
use tracing::instrument::WithSubscriber;

pub(super) fn revocation_entry(f: &Fixture) -> Result<GatewayInboxEntry, SdkError> {
    use crate::client::routed::{Route, SendMaterial};
    use ramflux_protocol::message as g;
    let target_root = f.client.own_account_anchor()?;
    let exact = f.source.client.generated_object_revoke_inner(
        g::ObjectRevokeAccess {
            object_id: "remote-object".into(),
            recipient_principal_id: target_root.clone(),
            link_id: "attachment-test-link".into(),
            reason: "withdraw access".into(),
            effective_at: now_unix_timestamp(),
        },
        &target_root,
    )?;
    let (identity, _) = RamfluxClient::decode_generated_inner(&exact)?;
    let local = f.client.owned_device_identity()?;
    let mut message = GatewayDirectMessage {
        conversation_id: identity.conversation_id,
        message_id: ramflux_protocol::encode_base64url(&identity.id),
        envelope_id: "revoke-wire".into(),
        source_principal_id: f.source.config.principal_id.clone(),
        sender_id: f.source.config.device_id.clone(),
        recipient_device_id: Some(local.device_id().into()),
        recipient_principal_commitment: Some(target_root),
        target_delivery_id: local.storage_key().into(),
        encrypted_body: Vec::new(),
        created_at: now_unix_timestamp(),
        ttl: 300,
    };
    let bundle = f.client.load_x3dh_private_state(&local)?.bundle;
    let sealed = f.source.client.seal_generated_routed_prepared(
        &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&f.source.config)?,
        &message,
        &exact,
        Route::control(),
        SendMaterial { manifest: None, bundle: Some(bundle) },
    )?;
    let envelope = crate::dm::gateway_generated_envelope_from_sealed(
        &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&f.source.config)?,
        &mut message,
        sealed,
    )?;
    Ok(GatewayInboxEntry {
        forwarded: false,
        inbox_seq: 1,
        target_delivery_id: local.storage_key().into(),
        envelope,
    })
}

fn revoke_before_import(f: &Fixture) -> Result<(), SdkError> {
    assert!(f.client.account_db()?.load_object::<Value>("remote-object")?.is_none());
    f.client.project_contact_control(
        &revocation_entry(f)?,
        &json!({"type":"object.revoke_access","object_id":"remote-object"}),
    )
}

#[tokio::test]
async fn attachment_fetch_maps_mid_fetch_object_tombstone_to_deleted() -> Result<(), SdkError> {
    let mut f = Fixture::new().await?;
    let mut fetches = 0;
    let receipt = f
        .client
        .fetch_received_with(
            "remote-object",
            "mid-fetch-revoke",
            FETCH_TIMEOUT,
            async |client, _reference| {
                fetches += 1;
                client.account_db()?.set_object_tombstoned("remote-object")?;
                // The generic object read retains its public error inside an attachment fetch.
                client.decrypt_object("remote-object")?;
                Ok(())
            },
        )
        .await?;
    assert_eq!(fetches, 1);
    assert_eq!(receipt["transfer_state"], "failed");
    assert_eq!(receipt["last_error"], crate::error::ATTACHMENT_DELETED);
    assert_eq!(receipt["retryable"], false);
    assert!(matches!(
        f.client.decrypt_object("remote-object"),
        Err(SdkError::Sync(SyncError::ObjectTombstoned))
    ));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn revocation_before_first_import_blocks_cached_completion()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::Fixture as Current;
        let mut f = Current::new().await?;
        f.cache()?;
        let saved = f.saved()?.ok_or("cached media")?;
        let segment = saved.segment_key(0)?;
        f.delete(true).await?;
        f.reopen()?;
        let reads = f.reads();
        let error = f.begin("after-deletion").await.err().ok_or("cached media resurrected")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("attachment_deleted"),
            "a reopened import must refuse the durable local/author fence"
        );
        assert_eq!(f.reads(), reads, "a durable fence must refuse before relay I/O");
        assert!(
            f.account
                .client
                .account_db()?
                .backup_media_state::<serde_json::Value>(&segment)?
                .is_none(),
            "last-owner deletion must erase cached encrypted segments"
        );
        assert!(
            f.account
                .client
                .account_db()?
                .backup_media_state::<serde_json::Value>(&ramflux_storage::BackupMedia::state_key(
                    &saved.message_id,
                    saved.index,
                    &saved.media
                )?)?
                .is_none(),
            "last-owner deletion must erase the cached file key and reference"
        );
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn revocation_before_first_import_blocks_relay_import()
-> Result<(), Box<dyn std::error::Error>> {
    let mut f = Fixture::new().await?;
    revoke_before_import(&f)?;
    assert!(f.client.received_attachment_chunk(&f.reference, 0)?.is_none());
    let mut engine = unused_engine()?;
    let pool = ramflux_transport::RelayQuicPool::new(
        ramflux_transport::RelayQuicPoolConfig::functional_default()?,
    );
    let result = f
        .client
        .import_dm_attachment_from_relay_via_gateway(&mut engine, &pool, &f.reference, None)
        .await;
    assert!(
        matches!(result, Err(SdkError::AttachmentDeleted)),
        "revocation must refuse before grant validation, download or persistence"
    );
    assert!(!f.client.object_key_slot_committed(&f.reference.key_slot)?);
    Ok(())
}

#[tokio::test]
async fn revocation_for_unknown_reference_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new().await?;
    // One capture: a second revoke in a later unix second is a different payload.
    let entry = revocation_entry(&f)?;
    let error = f
        .client
        .project_contact_control(
            &entry,
            &json!({"type":"object.revoke_access","object_id":"unknown-object"}),
        )
        .err()
        .ok_or("unknown reference accepted")?;
    assert!(error.to_string().contains("does not own the received reference"));
    assert!(f.client.account_db()?.load_object::<Value>("unknown-object")?.is_none());
    // A known reference still requires the authenticated owner's identity.
    f.client.account_db()?.persist_client_record(
        "object",
        "remote-object",
        &json!({"owner":"other-owner"}),
    )?;
    assert!(
        f.client
            .project_contact_control(
                &entry,
                &json!({"type":"object.revoke_access","object_id":"remote-object"}),
            )
            .is_err()
    );
    assert!(f.client.account_db()?.load_object::<Value>("remote-object")?.is_none());
    Ok(())
}

fn expired_reference(f: &mut Fixture) -> Result<(), SdkError> {
    let branch = f.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let identity = f.client.owned_device_identity()?;
    let now = u64::try_from(now_unix_timestamp()).unwrap_or(0);
    let grant = build_signed_object_access_grant(
        branch,
        f.reference.object_id.clone(),
        f.reference.manifest_hash.clone(),
        recipient_device_hash(&identity),
        vec![
            ramflux_protocol::ObjectRelayCapability::Get,
            ramflux_protocol::ObjectRelayCapability::Ack,
        ],
        now - 241,
        now - 1,
    )?;
    verify_recipient_object_access_grant(
        Some(&grant),
        branch,
        &identity,
        &f.reference.object_id,
        &f.reference.manifest_hash,
        now - 2,
    )?;
    assert!(
        verify_recipient_object_access_grant(
            Some(&grant),
            branch,
            &identity,
            &f.reference.object_id,
            &f.reference.manifest_hash,
            now
        )
        .is_err()
    );
    f.reference.access_grant = Some(grant);
    let db = f.client.account_db()?;
    let mut stored: ReceivedAttachment = db
        .load_actor_state(&reference_key("remote-object"))?
        .ok_or_else(|| SdkError::LocalBus("reference missing".into()))?;
    stored.reference = f.reference.clone();
    db.persist_actor_state(&reference_key("remote-object"), &stored)?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn expired_attachment_grant_completes_cached_bytes_but_not_missing_bytes()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        for cached in [false, true] {
            let mut f = Current::new().await?;
            if cached {
                f.cache()?;
            }
            f.expire_grant()?;
            let reads = f.reads();
            if cached {
                f.offline();
                let handle = f.ready("expired-cached").await?;
                let read = f.read(&handle).await?;
                assert_eq!(
                    ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
                    BODY,
                    "expired grants do not erase legitimately cached verified bytes"
                );
                f.finish(&handle).await?;
            } else {
                let error = f
                    .begin("expired-missing")
                    .await
                    .err()
                    .ok_or("expired missing-byte grant authorized import")?;
                assert_eq!(
                    crate::attachment_send::contract_fixture::code(error.as_ref()),
                    Some("not_grantee"),
                    "missing bytes still require a current registered grant"
                );
            }
            assert_eq!(
                f.reads(),
                reads,
                "neither cached completion nor expired refusal may read the relay"
            );
        }
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn attachment_import_sweeps_acks_and_skips_committed_ack_replays()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        let mut f = Current::new().await?;
        f.cache()?;
        let handle = f.ready("completion-ack").await?;
        let read = f.read(&handle).await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
            BODY,
            "only verified complete bytes may be ACKed"
        );
        let completed = f.finish(&handle).await?;
        let reads = f.reads();
        assert_eq!(
            f.finish(&handle).await?,
            completed,
            "a committed completion ACK must replay after transient handle cleanup"
        );
        assert_eq!(f.reads(), reads, "completion ACK replay must never refetch bytes");
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn attachment_owned_state_erasure_survives_account_reopen()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        let mut f = Current::new().await?;
        f.cache()?;
        let saved = f.saved()?.ok_or("cached state")?;
        let handle = f.ready("erase-complete").await?;
        let read = f.read(&handle).await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
            BODY,
            "erasure must start from genuinely readable media"
        );
        f.finish(&handle).await?;
        f.delete(false).await?;
        f.reopen()?;
        let db = f.account.client.account_db()?;
        let metadata =
            ramflux_storage::BackupMedia::state_key(&saved.message_id, saved.index, &saved.media)?;
        assert!(
            db.backup_media_state::<serde_json::Value>(&metadata)?.is_none(),
            "reopen must not restore the erased owned file key/reference"
        );
        assert!(
            db.backup_media_state::<ramflux_storage::BackupMediaSegment>(&saved.segment_key(0)?)?
                .is_none(),
            "reopen must not restore erased encrypted payload"
        );
        assert!(
            db.message_content(&f.message)?.is_none(),
            "erasure must remove the owning Message.media content"
        );
        let error = f.begin("erased-retry").await.err().ok_or("erased import resurrected")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("attachment_deleted"),
            "erased data must stay inaccessible through product import"
        );
        Ok(())
    })
    .await?
}

// Mutation: skip last-owner object_index payload/key erasure.
#[tokio::test(flavor = "current_thread")]
async fn attachment_object_payload_erasure_survives_account_reopen()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        let mut f = Current::new().await?;
        f.cache()?;
        let saved = f.saved()?.ok_or("cached state")?;
        let handle = f.ready("erase-complete").await?;
        let read = f.read(&handle).await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
            BODY,
            "erasure must start from genuinely readable media"
        );
        f.finish(&handle).await?;
        f.delete(false).await?;
        f.reopen()?;
        let db = f.account.client.account_db()?;
        let metadata =
            ramflux_storage::BackupMedia::state_key(&saved.message_id, saved.index, &saved.media)?;
        assert!(
            db.backup_media_state::<serde_json::Value>(&metadata)?.is_none(),
            "reopen must not restore the erased owned file key/reference"
        );
        assert!(
            db.backup_media_state::<ramflux_storage::BackupMediaSegment>(&saved.segment_key(0)?)?
                .is_none(),
            "reopen must not restore erased encrypted payload"
        );
        assert!(
            db.message_content(&f.message)?.is_none(),
            "erasure must remove the owning Message.media content"
        );
        let error = f.begin("erased-retry").await.err().ok_or("erased import resurrected")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("attachment_deleted"),
            "erased data must stay inaccessible through product import"
        );
        assert!(
            f.saved().is_err() || f.saved()?.is_none(),
            "erased object identity cannot resolve a cached payload after reopen"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn attachment_cached_completion_rejects_corrupt_encrypted_chunks()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::Fixture as Current;
        let mut f = Current::new().await?;
        f.cache()?;
        f.corrupt()?;
        f.offline();
        let reads = f.reads();
        let error = f.ready("corrupt-cache").await.err().ok_or("corrupt cache became readable")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("seal_failed"),
            "a corrupted encrypted segment must fail digest/AEAD verification"
        );
        assert_eq!(
            f.reads(),
            reads,
            "corruption cannot silently refetch or bypass local verification"
        );
        Ok(())
    })
    .await?
}

type TransportFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, TransportError>> + Send + 'a>>;
struct NoNetwork;
impl GatewaySessionFrameSink for NoNetwork {
    fn send_frame<'a>(&'a mut self, _: &'a [u8]) -> TransportFuture<'a, ()> {
        Box::pin(async {
            Err(TransportError::Quic("cached lifecycle attempted network I/O".into()))
        })
    }
    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}
impl GatewaySessionFrameSource for NoNetwork {
    fn recv_frame(&mut self) -> TransportFuture<'_, Vec<u8>> {
        Box::pin(async {
            Err(TransportError::Quic("cached lifecycle attempted network I/O".into()))
        })
    }
}
fn unused_engine() -> Result<GatewaySessionEngine, Box<dyn std::error::Error>> {
    let endpoint = crate::GatewayQuicEndpointConfig {
        bind_addr: "127.0.0.1:0".parse()?,
        gateway_addr: "127.0.0.1:1".parse()?,
        server_name: "unused.example".into(),
        ca_cert: "unused.pem".into(),
        principal_id: "recipient".into(),
        device_id: "recipient-device".into(),
        target_delivery_id: "recipient-device".into(),
        prekey_http_url: None,
    };
    Ok(GatewaySessionEngine::with_test_transport(
        crate::GatewaySessionConfig::auto(endpoint),
        Box::new(NoNetwork),
    ))
}

#[tokio::test(flavor = "current_thread")]
async fn attachment_cached_completion_preserves_local_delete()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        let mut f = Current::new().await?;
        f.cache()?;
        let saved = f.saved()?.ok_or("cached media")?;
        let segment = saved.segment_key(0)?;
        let handle = f.ready("before-deletion").await?;
        let read = f.read(&handle).await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
            BODY,
            "media must be readable before the fence"
        );
        f.delete(false).await?;
        let error = f.read(&handle).await.err().ok_or("open handle bypassed deletion")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("attachment_deleted"),
            "a handle opened before deletion must obey the durable fence"
        );
        f.reopen()?;
        let reads = f.reads();
        let error = f.begin("after-deletion").await.err().ok_or("cached media resurrected")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("attachment_deleted"),
            "a reopened import must refuse the durable local/author fence"
        );
        assert_eq!(f.reads(), reads, "a durable fence must refuse before relay I/O");
        assert!(
            f.account
                .client
                .account_db()?
                .backup_media_state::<serde_json::Value>(&segment)?
                .is_none(),
            "last-owner deletion must erase cached encrypted segments"
        );
        assert!(
            f.account
                .client
                .account_db()?
                .backup_media_state::<serde_json::Value>(&ramflux_storage::BackupMedia::state_key(
                    &saved.message_id,
                    saved.index,
                    &saved.media
                )?)?
                .is_none(),
            "last-owner deletion must erase the cached file key and reference"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn attachment_cached_completion_obeys_durable_sender_revocation()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::{BODY, Fixture as Current};
        let mut f = Current::new().await?;
        f.cache()?;
        let saved = f.saved()?.ok_or("cached media")?;
        let segment = saved.segment_key(0)?;
        let handle = f.ready("before-deletion").await?;
        let read = f.read(&handle).await?;
        assert_eq!(
            ramflux_protocol::decode_base64url(read["bytes"].as_str().ok_or("bytes")?)?,
            BODY,
            "media must be readable before the fence"
        );
        f.delete(true).await?;
        let error = f.read(&handle).await.err().ok_or("open handle bypassed deletion")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("attachment_deleted"),
            "a handle opened before deletion must obey the durable fence"
        );
        f.reopen()?;
        let reads = f.reads();
        let error = f.begin("after-deletion").await.err().ok_or("cached media resurrected")?;
        assert_eq!(
            crate::attachment_send::contract_fixture::code(error.as_ref()),
            Some("attachment_deleted"),
            "a reopened import must refuse the durable local/author fence"
        );
        assert_eq!(f.reads(), reads, "a durable fence must refuse before relay I/O");
        assert!(
            f.account
                .client
                .account_db()?
                .backup_media_state::<serde_json::Value>(&segment)?
                .is_none(),
            "last-owner deletion must erase cached encrypted segments"
        );
        assert!(
            f.account
                .client
                .account_db()?
                .backup_media_state::<serde_json::Value>(&ramflux_storage::BackupMedia::state_key(
                    &saved.message_id,
                    saved.index,
                    &saved.media
                )?)?
                .is_none(),
            "last-owner deletion must erase the cached file key and reference"
        );
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn attachment_valid_grant_completes_remaining_cached_acks()
-> Result<(), Box<dyn std::error::Error>> {
    let mut f = Fixture::new().await?;
    expired_reference(&mut f)?;
    let expired = f.reference.access_grant.as_ref().ok_or("grant missing")?;
    let branch = f.client.device_branch.as_ref().ok_or("branch missing")?;
    let now = u64::try_from(now_unix_timestamp())?;
    f.reference.access_grant = Some(build_signed_object_access_grant(
        branch,
        expired.object_id.clone(),
        expired.manifest_hash.clone(),
        expired.grantee_device_hash.clone(),
        expired.capabilities.clone(),
        now - 1,
        now + 239,
    )?);
    f.reference.chunk_size = 16;
    let manifest = ramflux_sync::chunk_manifest_for_object(
        &f.reference.object_id,
        &f.package.object.ciphertext,
        16,
    );
    f.reference.total_chunks = manifest.total_chunks;
    let db = f.client.account_db()?;
    let mut stored: ReceivedAttachment =
        db.load_actor_state(&reference_key("remote-object"))?.ok_or("stored reference missing")?;
    stored.reference = f.reference.clone();
    db.persist_actor_state(&reference_key("remote-object"), &stored)?;
    let key =
        f.client.received_attachment_prepared_slot(&f.reference)?.ok_or("slot missing")?.object_key;
    for (index, bytes) in f.package.object.ciphertext.chunks(16).enumerate() {
        f.client.persist_received_attachment_chunk(
            &f.reference,
            &ramflux_sync::chunk_payload(&key, &manifest, u32::try_from(index)?, bytes),
        )?;
    }
    f.client.acknowledge_received_attachment_with(&f.reference, 1, async |_| Ok(())).await?;
    let mut fetches = 0;
    let mut acknowledgements = Vec::new();
    let receipt = f
        .client
        .fetch_received_with(
            "remote-object",
            "valid-cached",
            FETCH_TIMEOUT,
            async |client, reference| {
                fetches += 1;
                let slot = client
                    .received_attachment_prepared_slot(reference)?
                    .ok_or_else(|| SdkError::LocalBus("slot missing".into()))?;
                client.materialize_cached_attachment(
                    reference,
                    slot.object_key,
                    ramflux_storage::ObjectRetention::Imported,
                    &mut "cached_chunk",
                )?;
                client
                    .acknowledge_received_attachment_with(
                        reference,
                        reference.total_chunks,
                        async |index| {
                            acknowledgements.push(index);
                            Ok(())
                        },
                    )
                    .await?;
                assert!(client.try_import_cached_attachment(reference)?.is_some());
                Ok(())
            },
        )
        .await?;
    assert_eq!(fetches, 1, "an unexpired grant must finish its pending ACK pass");
    assert_eq!(acknowledgements, (1..f.reference.total_chunks).collect::<Vec<_>>());
    assert_eq!(receipt["transfer_state"], "available");
    assert!(f.client.object_key_slot_committed(&f.reference.key_slot)?);
    assert_eq!(
        f.client.account_db()?.actor_state_keys(&ack_progress_prefix(&f.reference)?)?,
        Vec::<String>::new()
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn attachment_deleted_and_unverified_causes_keep_one_warning_each()
-> crate::client::native_test_support::TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::attachment_send::contract_fixture::Fixture as Current;
        for deleted in [true, false] {
            let mut f = Current::new().await?;
            f.cache()?;
            if deleted {
                f.delete(false).await?;
            } else {
                f.corrupt()?;
            }
            let (capture, lines) = crate::client::attachment_diagnostics::capture_for_test();
            let result = f.ready("warn-current-cause").with_subscriber(capture).await;
            assert!(result.is_err(), "deleted or unverified bytes cannot become available");
            let lines = lines.lock().map_err(|_| "capture lock")?;
            let warnings =
                lines.iter().filter(|line| line.starts_with("WARN ")).collect::<Vec<_>>();
            assert_eq!(
                warnings.len(),
                1,
                "each actual current import refusal must emit one diagnostic warning: {lines:?}"
            );
            let cause = if deleted { "attachment_deleted" } else { "seal_failed" };
            assert!(
                warnings.first().ok_or("warning")?.contains(cause),
                "warning must identify the local refusal category"
            );
        }
        Ok(())
    })
    .await?
}

// Mutation: stop normalizing placeholder identity conflicts at the attachment boundary.
#[tokio::test]
async fn attachment_fetch_maps_zero_manifest_placeholder_conflict_to_deleted()
-> Result<(), Box<dyn std::error::Error>> {
    let mut f = Fixture::new().await?;
    let sql = super::revocation_refusal::connection(&f)?;
    let object = f.package.object.clone();
    let receipt = f
        .client
        .fetch_received_with(
            "remote-object",
            "zero-manifest-race",
            FETCH_TIMEOUT,
            async |client, _| {
                let db = client.account_db()?;
                db.persist_client_record("object", "remote-object", &json!({"owner":"owner"}))?;
                // Keep the managed source for creation, then inject the historical v12 zero identity.
                db.remove_actor_state(&reference_key("remote-object"))?;
                db.set_object_tombstoned("remote-object")?;
                sql.execute_batch("UPDATE object_index SET manifest_hash=zeroblob(32), chunk_manifest_hash=zeroblob(32) WHERE object_id='remote-object';")
                    .map_err(ramflux_storage::StorageError::from)?;
                // The actual checked storage write observes the unknown-manifest placeholder.
                db.upsert_object(&ramflux_storage::ObjectWrite {
                    object_id: &object.object_id,
                    manifest_hash: &object.manifest_hash,
                    nonce: &object.nonce,
                    ciphertext: &object.ciphertext,
                    plaintext_hash: &object.plaintext_hash,
                    tombstoned: false,
                    backup_excluded: false,
                    content_key: None,
                    object: &object,
                    updated_at: 1,
                })?;
                Err(SdkError::LocalBus("late import unexpectedly succeeded".into()))
            },
        )
        .await?;
    assert_eq!(receipt["transfer_state"], "failed");
    assert_eq!(receipt["last_error"], crate::error::ATTACHMENT_DELETED);
    assert_eq!(receipt["retryable"], false);
    assert!(matches!(
        f.client.decrypt_object("remote-object"),
        Err(SdkError::Sync(SyncError::ObjectTombstoned))
    ));
    Ok(())
}

#[tokio::test]
async fn attachment_error_preserves_live_identity_conflict_and_object_erased()
-> Result<(), SdkError> {
    let mut f = Fixture::new().await?;
    assert!(matches!(
        f.client.attachment_error(
            &f.reference,
            ramflux_storage::StorageError::ObjectIdentityConflict.into()
        ),
        SdkError::Storage(ramflux_storage::StorageError::ObjectIdentityConflict)
    ));
    f.client.send_direct_message("conversation", "message", "owner", b"body")?;
    let result = f
        .client
        .fetch_received_with(
            "remote-object",
            "erase-during-fetch",
            FETCH_TIMEOUT,
            async |client, reference| {
                client.account_db()?.delete_direct_message(
                    "conversation",
                    "message",
                    "local",
                    "erase",
                )?;
                client
                    .account_db()?
                    .check_object_identity(&reference.object_id, &reference.manifest_hash)?;
                Ok(())
            },
        )
        .await;
    assert!(matches!(result, Err(SdkError::ObjectErased)));
    assert!(matches!(
        f.client.attachment_error(&f.reference, SdkError::ObjectErased),
        SdkError::ObjectErased
    ));
    assert!(matches!(
        f.client.attachment_error(
            &f.reference,
            ramflux_storage::StorageError::ObjectIdentityConflict.into()
        ),
        SdkError::ObjectErased
    ));
    Ok(())
}
