// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Adversarial positive and negative-control tests for offline historical voice/attachment
//! playback (`attachment.import.{begin,status,read,finish}`), resumed same-directory offline
//! cache preservation, `TinyASR` offline voice preparation & online ciphertext segment caching,
//! 1-byte cached ciphertext corruption detection, offline uncached fail-fast refusal, and atomic
//! disk wipe on message deletion & disappearing-message expiry.

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use ramflux_protocol::large_attachment::QualifiedOwner;
use ramflux_protocol::message as g;
use serde_json::json;

use crate::bus::account_runtime::attachment_sends::complete_fixture_import;
use crate::bus::daemon::dispatch_local_bus_request;
use crate::bus::protocol::LocalBusFrame;
use crate::bus::state::{LocalBusConnectionState, LocalBusDaemonState};
use crate::client::native_test_support::Fixture;
use crate::{LocalBusConfig, RamfluxClient, SdkError};

use super::codes::{CODE_ATTACHMENT_DELETED, CODE_AUTHORITY_UNAVAILABLE};
use super::import_journal::{self, Binding as ImportBinding, ImportPhase, ImportRecord};
use super::listener::Listener;
use super::meta::{Intent, Recipient, Row};
use super::publish::{self, PublishInput};
use super::section10::owner_pair;
use super::store::Store;
use super::targets::MediaDevice;
use super::voice_read::prepare_direct_voice_source;
use super::{CONFIG_DIRECTORY, CONFIG_ID, offline_cache, retire};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn accept_at(store: &Store, operation: &str, body: &[u8], now: u64) -> Result<Row, SdkError> {
    let row = store.begin(
        Intent {
            account: "sender",
            operation_id: operation,
            recipient: Recipient::Dm { peer: "peer".into() },
            file_name: "voice.ogg",
            mime: "audio/ogg",
        },
        true,
        now,
        None,
    )?;
    store.chunk(&row.prepare_id, row.generation, 0, body, now)?;
    let digest = *blake3::hash(body).as_bytes();
    let len = u64::try_from(body.len()).unwrap_or(0);
    Ok(store.finish(
        &row.prepare_id,
        row.generation,
        len,
        super::metadata::Finished {
            digest,
            thumbnail: None,
            metadata: super::metadata::Metadata::default(),
        },
        now,
    )?)
}

fn publish_voice_at(
    store: &Store,
    listener: &Listener,
    (owner_key, owner): (&SigningKey, &QualifiedOwner),
    targets: &[MediaDevice],
    row: &Row,
    now: u64,
) -> Result<g::MediaRef, SdkError> {
    let wrapped = publish::publish_all(
        &PublishInput {
            media_audience: ramflux_protocol::large_attachment::MediaAudience::Device,
            journal: &crate::attachment_send::upload::TEST_JOURNAL,
            store,
            plane: listener,
            owner,
            owner_key,
            targets,
            audience: "node-a",
            authority_generation: 4,
            source: "node-a",
            now,
            caption: "",
        },
        std::slice::from_ref(row),
    )?;
    wrapped
        .into_iter()
        .next()
        .map(|item| item.media)
        .ok_or_else(|| SdkError::LocalBus("missing published media".into()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn recipient_media_device(
    client: &RamfluxClient,
) -> Result<MediaDevice, Box<dyn std::error::Error>> {
    let anchor = client.own_account_anchor()?;
    let branch = client.device_branch.as_ref().ok_or("missing device_branch")?;
    let secret = client.attachment_device_secret()?;
    let hpke = ramflux_crypto::X25519KeyPair::from_seed(*secret);
    let signing = ramflux_crypto::custody::HybridSigningKey::from_seed_infallible(&[0x55; 32]);
    Ok(MediaDevice {
        account_anchor: anchor,
        device_id: branch.device_id.clone(),
        device_epoch: branch.device_epoch,
        signing_public: signing.public_key_bytes().as_slice().into(),
        home_node_id: "node-a".into(),
        hpke_public: hpke.public,
        layer: 4,
        own: false,
    })
}

fn reader_owner(client: &RamfluxClient) -> Result<QualifiedOwner, Box<dyn std::error::Error>> {
    let anchor = client.own_account_anchor()?;
    let branch = client.device_branch.as_ref().ok_or("missing device_branch")?;
    let signing = ramflux_crypto::custody::HybridSigningKey::from_seed_infallible(&[0x55; 32]);
    Ok(QualifiedOwner {
        account_anchor: anchor,
        device_id: branch.device_id.clone(),
        device_epoch: branch.device_epoch,
        signing_public_key: signing.ed25519_signing_key().verifying_key().to_bytes(),
        home_node_id: "node-a".into(),
    })
}

fn seed_remote_voice_dm(
    client: &RamfluxClient,
    conversation_id: &str,
    seq: u64,
    media: g::MediaRef,
) -> Result<String, Box<dyn std::error::Error>> {
    let owned = client.owned_device_identity()?;
    let author = g::QualifiedDevice {
        account_anchor: owned.root_commitment().to_owned(),
        device_id: "peer-voice-sender-dev".to_owned(),
        device_epoch: 1,
    };
    let id_bytes = g::identity::derive(&author, conversation_id, seq)?;
    let message_id = ramflux_protocol::encode_base64url(id_bytes);
    let identity = g::EventIdentity {
        id: id_bytes.to_vec(),
        conversation_id: conversation_id.to_owned(),
        author: Some(author),
        device_sequence: seq,
        hlc: (1_780_000_000_000_u64.saturating_add(seq)) << 16,
    };
    let message =
        g::Message { media: vec![media], erasure_nonce: vec![0x61; 32], ..Default::default() };
    let exact = RamfluxClient::encode_generated_inner(
        identity.clone(),
        &g::Content { value: Some(g::content::Value::Message(message)) },
    )?;
    let db = client.account_db()?;
    db.write_transaction(|| {
        db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
            conversation_id,
            message_id: &message_id,
            sender_id: owned.device_id(),
            encrypted_body: b"sealed-remote-voice-ciphertext",
            metadata: &ramflux_storage::MessageMetadata::default(),
            created_at: 1_780_000_000 + i64::try_from(seq).unwrap_or(0),
        })?;
        db.store_message_content(conversation_id, &message_id, &exact)?;
        db.persist_message_actor_state(
            &message_id,
            &format!("routed/generated-identity/{message_id}"),
            &identity,
        )?;
        db.persist_message_actor_state(
            &message_id,
            &format!("routed/generated-order/{message_id}"),
            &identity.hlc,
        )?;
        Ok::<_, SdkError>(())
    })?;
    Ok(message_id)
}

async fn run_import_begin_read_finish(
    state: &mut LocalBusDaemonState,
    conn: &mut LocalBusConnectionState,
    account_id: &str,
    op_tag: &str,
    message_id: &str,
) -> Result<(String, Vec<u8>), SdkError> {
    let op_id = format!("op-import-{op_tag}");
    let mut begin_req = LocalBusFrame::request(
        format!("req-begin-{op_tag}"),
        Some(account_id.to_owned()),
        "v1",
        "attachment.import.begin",
        json!({
            "operation_id": op_id,
            "message_id": message_id,
            "index": 0,
        }),
    );
    begin_req.operation_id = Some(format!("op-import-{op_tag}"));
    let begin = dispatch_local_bus_request(&begin_req, state, conn).await?.response_body;
    let import_id = begin["import_id"]
        .as_str()
        .ok_or_else(|| SdkError::LocalBus("missing import_id".into()))?
        .to_owned();
    let generation = begin["generation"]
        .as_u64()
        .ok_or_else(|| SdkError::LocalBus("missing generation".into()))?;

    if let Some(account) = state.accounts.get_mut(account_id) {
        complete_fixture_import(account).await;
    }

    let status = dispatch_local_bus_request(
        &LocalBusFrame::request(
            format!("req-status-{op_tag}"),
            Some(account_id.to_owned()),
            "v1",
            "attachment.import.status",
            json!({ "import_id": import_id, "generation": generation }),
        ),
        state,
        conn,
    )
    .await?
    .response_body;
    if status["state"].as_str() != Some("ready") {
        return Err(SdkError::LocalBus(format!("unexpected import status: {status}")));
    }

    let read_resp = dispatch_local_bus_request(
        &LocalBusFrame::request(
            format!("req-read-{op_tag}"),
            Some(account_id.to_owned()),
            "v1",
            "attachment.import.read",
            json!({
                "import_id": import_id,
                "generation": generation,
                "offset": 0,
                "max_bytes": 65_536,
            }),
        ),
        state,
        conn,
    )
    .await?
    .response_body;
    let data_b64 = read_resp["bytes"]
        .as_str()
        .ok_or_else(|| SdkError::LocalBus("missing bytes in attachment.import.read".into()))?;
    let bytes = ramflux_protocol::decode_base64url(data_b64)
        .map_err(|e| SdkError::LocalBus(e.to_string()))?;

    let _ = dispatch_local_bus_request(
        &LocalBusFrame::request(
            format!("req-finish-{op_tag}"),
            Some(account_id.to_owned()),
            "v1",
            "attachment.import.finish",
            json!({ "import_id": import_id, "generation": generation }),
        ),
        state,
        conn,
    )
    .await?;

    Ok((import_id, bytes))
}

fn find_cached_segment_files(account_dir: &Path) -> Vec<std::path::PathBuf> {
    let root = account_dir.join("attachment-imports");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dir_entry in entries.flatten() {
        if let Ok(sub) = fs::read_dir(dir_entry.path()) {
            for file in sub.flatten() {
                if file.file_name().to_str().is_some_and(|n| {
                    n.starts_with("seg-")
                        && Path::new(n)
                            .extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
                }) {
                    out.push(file.path());
                }
            }
        }
    }
    out
}

#[test]
fn completed_import_retains_ciphertext_cache_for_offline_playback_and_tinyasr_with_tamper_and_delete_controls()
-> TestResult {
    const VOICE_PAYLOAD: &[u8] =
        b"OggS\x00\x02VOICE_NOTE_PLAINTEXT_CANARY_MUST_NEVER_REST_UNENCRYPTED_ON_DISK_237";

    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let fixture = Box::pin(Fixture::new("offline-voice-cache")).await?;
        let account_id = fixture.client.account_db()?.local_account_id.clone();
        let own_anchor = fixture.client.own_account_anchor()?;
        let account_dir = fixture
            .client
            .account_db()?
            .path
            .parent()
            .ok_or("missing account_dir")?
            .to_path_buf();

        let target_dev = recipient_media_device(&fixture.client)?;
        let reader = reader_owner(&fixture.client)?;
        let now = super::bus::unix_now()?;

        let relay_dir = tempfile::tempdir()?;
        let (sender_key, sender_owner) = owner_pair();
        let listener = Listener::open_at(relay_dir.path(), sender_owner.clone(), now)?;
        listener.set_reader(reader);
        let sender_store = Store::open(relay_dir.path(), "sender", [9; 32]).map_err(SdkError::from)?;
        let row_cached = accept_at(&sender_store, "voice-cached", VOICE_PAYLOAD, now)?;
        let mut voice_media = publish_voice_at(
            &sender_store,
            &listener,
            (&sender_key, &sender_owner),
            std::slice::from_ref(&target_dev),
            &row_cached,
            now,
        )?;
        voice_media.mime_type = "audio/ogg".into();
        voice_media.duration_ms = Some(3_400);
        voice_media.voice_note = Some(true);
        voice_media.waveform = Some(vec![12, 48, 86, 31]);

        let row_uncached =
            accept_at(&sender_store, "voice-uncached", b"OggS\x00\x02UNCACHED_VOICE", now)?;
        let mut uncached_media = publish_voice_at(
            &sender_store,
            &listener,
            (&sender_key, &sender_owner),
            std::slice::from_ref(&target_dev),
            &row_uncached,
            now,
        )?;
        uncached_media.mime_type = "audio/ogg".into();
        uncached_media.duration_ms = Some(1_500);
        uncached_media.voice_note = Some(true);

        let authority_pk = SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
        let dm_cid = "dm:offline-voice-cache-peer";
        fixture.client.account_db()?.persist_client_record(
            "conversation",
            dm_cid,
            &json!({
                "kind": "direct",
                "participants": [&account_id, "peer-voice"],
                "participant_roots": [&own_anchor, "peer-voice-anchor"],
            }),
        )?;
        fixture.client.account_db()?.persist_client_record(
            CONFIG_DIRECTORY,
            CONFIG_ID,
            &json!({
                "enabled": true,
                "source": "node-a",
                "authority_generation": 4,
                "authority_public_key": hex_encode(&authority_pk),
                "home_node_id": "node-a",
            }),
        )?;

        let cached_mid = seed_remote_voice_dm(&fixture.client, dm_cid, 1, voice_media.clone())?;
        let uncached_mid =
            seed_remote_voice_dm(&fixture.client, dm_cid, 2, uncached_media.clone())?;

        let mut bus_account = fixture.into_bus();
        bus_account.client.attachment_plane = Some(Arc::new(listener));

        let root = tempfile::tempdir()?;
        let mut state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::load(root.path(), &[])?,
            config: LocalBusConfig::new(root.path().join("bus.sock"), root.path()),
            accounts: BTreeMap::from([(account_id.clone(), bus_account)]),
            active_account_id: Some(account_id.clone()),
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut conn = LocalBusConnectionState::new(1, tx);

        // 1. Online playback (`begin -> status -> read -> finish`) downloads & authenticates once.
        let (first_import_id, online_bytes) =
            run_import_begin_read_finish(&mut state, &mut conn, &account_id, "online-1", &cached_mid)
                .await?;
        assert_eq!(online_bytes, VOICE_PAYLOAD);

        // Plaintext staging file `body.bin` MUST be wiped on `finish`, while encrypted `seg-000000.bin`
        // remains and contains ZERO plaintext canary bytes!
        let first_dir = account_dir.join("attachment-imports").join(&first_import_id);
        assert!(!first_dir.join("body.bin").exists(), "plaintext body.bin must be wiped on finish");
        assert!(
            !first_dir.join("body.part").exists(),
            "plaintext body.part must be wiped on finish"
        );
        let seg_path = first_dir.join("seg-000000.bin");
        let seg_cipher = fs::read(&seg_path)?;
        assert_ne!(seg_cipher.len(), 0);
        assert!(
            !seg_cipher
                .windows(b"VOICE_NOTE_PLAINTEXT_CANARY".len())
                .any(|w| w == b"VOICE_NOTE_PLAINTEXT_CANARY"),
            "on-disk cached segment must stay E2EE ciphertext, never plaintext"
        );

        // 2. Simulate total node outage (`attachment_plane = None` AND clear `large_attachments`
        //    authority pin record so any attempt to hit `bus::authority` or WAN relay would fail!).
        {
            let acc = state.accounts.get_mut(&account_id).ok_or("missing account")?;
            acc.client.attachment_plane = None;
            acc.client.account_db()?.persist_client_record(
                CONFIG_DIRECTORY,
                CONFIG_ID,
                &json!({ "enabled": true }),
            )?;
        }

        // POSITIVE 1: Historical voice playback (`attachment.import.begin -> read -> finish`)
        // succeeds 100% offline with zero relay plane and zero authority pin!
        let (_offline_import_id, offline_bytes) = run_import_begin_read_finish(
            &mut state,
            &mut conn,
            &account_id,
            "offline-play-2",
            &cached_mid,
        )
        .await?;
        assert_eq!(offline_bytes, VOICE_PAYLOAD);

        // POSITIVE 1b (`P1-2` regression): Resuming an interrupted `ImportRecord` offline where
        // `job.dir == cache_dir` (the sole directory holding verified `seg-000000.bin`!) MUST
        // preserve `interrupted_dir/seg-000000.bin` across `attachment.import.finish` while
        // wiping `body.bin`, instead of deleting its own cache directory!
        let interrupted_id = "interrupted_offline_resume_cache_id";
        let interrupted_dir = account_dir.join("attachment-imports").join(interrupted_id);
        let interrupted_seg_path = interrupted_dir.join("seg-000000.bin");
        {
            fs::remove_dir_all(&first_dir)?;
            fs::create_dir_all(&interrupted_dir)?;
            fs::write(&interrupted_seg_path, &seg_cipher)?;
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let db = acc.client.account_db()?;
            let resumed_op = "op-import-resumed-same-dir";
            let fp = import_journal::fingerprint(&cached_mid, 0);
            let pending_record = ImportRecord {
                import_id: interrupted_id.to_owned(),
                generation: 1,
                message_id: cached_mid.clone(),
                index: 0,
                operation_id: resumed_op.to_owned(),
                plaintext_length: VOICE_PAYLOAD.len() as u64,
                expires_at: now + 3_600,
                phase: ImportPhase::Pending,
                revision: 1,
                verified: vec![true],
                failure: None,
            };
            import_journal::save_record(db, &pending_record)?;
            import_journal::save_binding(
                db,
                resumed_op,
                &ImportBinding { import_id: interrupted_id.to_owned(), fingerprint: fp },
            )?;
        }
        let (resumed_id, resumed_bytes) = run_import_begin_read_finish(
            &mut state,
            &mut conn,
            &account_id,
            "resumed-same-dir",
            &cached_mid,
        )
        .await?;
        assert_eq!(resumed_id, interrupted_id);
        assert_eq!(resumed_bytes, VOICE_PAYLOAD);
        assert!(
            interrupted_seg_path.exists(),
            "resumed same-directory offline cached import must preserve seg-000000.bin on finish"
        );
        assert!(!interrupted_dir.join("body.bin").exists());

        // POSITIVE 2: `TinyASR` voice audio preparation (`prepare_direct_voice_source`) ALSO
        // resolves `VoiceAudioSource::Ready` 100% offline from the encrypted segment cache!
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let src = prepare_direct_voice_source(
                acc,
                &account_id,
                &cached_mid,
                0,
                &voice_media,
                None,
            )?;
            assert!(
                src.captured_cache_handle().is_none(),
                "cached offline voice source must be Ready without WAN fetch"
            );
            let materialized = src.materialize().map_err(|e| e.message())?;
            assert_eq!(materialized.as_slice(), VOICE_PAYLOAD);
        }

        // NEGATIVE CONTROL 1: Uncached remote voice note fails fast (< 200 ms) while offline!
        let started = Instant::now();
        let uncached_play_err = run_import_begin_read_finish(
            &mut state,
            &mut conn,
            &account_id,
            "offline-uncached",
            &uncached_mid,
        )
        .await
        .expect_err("uncached remote attachment must fail closed offline");
        assert!(started.elapsed() < Duration::from_millis(200));
        assert!(
            matches!(uncached_play_err, SdkError::LocalBusRefused { ref code, .. } if code == CODE_AUTHORITY_UNAVAILABLE),
            "expected authority_unavailable offline fail-fast, got {uncached_play_err:?}"
        );
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let Err(uncached_asr_err) = prepare_direct_voice_source(
                acc,
                &account_id,
                &uncached_mid,
                0,
                &uncached_media,
                None,
            ) else {
                return Err("uncached offline TinyASR prep must fail closed".into());
            };
            assert!(
                matches!(uncached_asr_err, SdkError::LocalBusRefused { ref code, .. } if code == "attachment_unavailable_offline"),
                "expected attachment_unavailable_offline, got {uncached_asr_err:?}"
            );

            // POSITIVE 3 (pre-upgrade legacy client local audio file fallback): when
            // `attachment-imports/` has zero `seg-*.bin` for `uncached_mid`, supplying a client
            // media path whose exact length + BLAKE3-256 `plaintext_digest` match the signed E2EE
            // manifest succeeds 100% offline — while 1-byte tamper or symlinks fail closed!
            let pre_upgrade_dir = tempfile::tempdir()?;
            let valid_local_path = pre_upgrade_dir.path().join("legacy-voice.ogg");
            fs::write(&valid_local_path, b"OggS\x00\x02UNCACHED_VOICE")?;
            let legacy_src = prepare_direct_voice_source(
                acc,
                &account_id,
                &uncached_mid,
                0,
                &uncached_media,
                Some(&valid_local_path),
            )?;
            let legacy_bytes = legacy_src.materialize().map_err(|e| e.message())?;
            assert_eq!(legacy_bytes.as_slice(), b"OggS\x00\x02UNCACHED_VOICE");

            // Negative path-safety controls: relative, `..`, `.`, UNC (`\\server\share`),
            // Win32 device namespace (`\\.\pipe`), and `//server/share` are all rejected!
            for unsafe_raw in [
                "relative/voice.ogg",
                "/tmp/../etc/passwd",
                "/tmp/./voice.ogg",
                r"\\attacker.example\share\voice.ogg",
                r"\\?\UNC\attacker.example\share\voice.ogg",
                r"\\.\pipe\voice.ogg",
                "//attacker.example/share/voice.ogg",
            ] {
                assert!(
                    !offline_cache::is_safe_local_disk_audio_path(Path::new(unsafe_raw)),
                    "unsafe path {unsafe_raw:?} must be rejected"
                );
            }
            assert!(offline_cache::is_safe_local_disk_audio_path(&valid_local_path));

            let tampered_local_path = pre_upgrade_dir.path().join("tampered-voice.ogg");
            let mut tampered_bytes = b"OggS\x00\x02UNCACHED_VOICE".to_vec();
            tampered_bytes[0] ^= 0x55;
            fs::write(&tampered_local_path, &tampered_bytes)?;
            let Err(tampered_err) = prepare_direct_voice_source(
                acc,
                &account_id,
                &uncached_mid,
                0,
                &uncached_media,
                Some(&tampered_local_path),
            ) else {
                return Err("1-byte tampered local_audio_path must fail closed".into());
            };
            assert!(
                matches!(tampered_err, SdkError::LocalBusRefused { ref code, .. } if code == "attachment_unavailable_offline"),
                "tampered local_audio_path must fail closed without oracle: {tampered_err:?}"
            );

            #[cfg(unix)]
            {
                let link_path = pre_upgrade_dir.path().join("symlink-voice.ogg");
                std::os::unix::fs::symlink(&valid_local_path, &link_path)?;
                let Err(link_err) = prepare_direct_voice_source(
                    acc,
                    &account_id,
                    &uncached_mid,
                    0,
                    &uncached_media,
                    Some(&link_path),
                ) else {
                    return Err("symlink local_audio_path must fail closed".into());
                };
                assert!(
                    matches!(link_err, SdkError::LocalBusRefused { ref code, .. } if code == "attachment_unavailable_offline"),
                    "symlink local_audio_path must fail closed: {link_err:?}"
                );
            }
        }

        // NEGATIVE CONTROL 2: Corrupting 1 byte of cached `seg-000000.bin` on disk while offline
        // MUST fail closed (digest mismatch) and never yield corrupted audio!
        let mut corrupted = seg_cipher.clone();
        corrupted[0] ^= 0x80;
        fs::write(&interrupted_seg_path, &corrupted)?;
        let corrupt_err = run_import_begin_read_finish(
            &mut state,
            &mut conn,
            &account_id,
            "offline-corrupt",
            &cached_mid,
        )
        .await
        .expect_err("tampered cached segment must fail closed offline");
        assert!(matches!(corrupt_err, SdkError::LocalBusRefused { .. }));

        // Restore valid ciphertext segment & verified bit, then verify NEGATIVE CONTROL 3:
        // deleting/tombstoning the message atomically unlinks `attachment-imports/<id>/` from disk!
        fs::create_dir_all(&interrupted_dir)?;
        fs::write(&interrupted_seg_path, &seg_cipher)?;
        assert_ne!(find_cached_segment_files(&account_dir).len(), 0);
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            retire::fence_deleted(acc.client.account_db()?, &cached_mid, now)?;
        }
        assert!(
            find_cached_segment_files(&account_dir).is_empty(),
            "message deletion must physically unlink all cached seg-*.bin files from disk"
        );
        let deleted_err = run_import_begin_read_finish(
            &mut state,
            &mut conn,
            &account_id,
            "offline-after-delete",
            &cached_mid,
        )
        .await
        .expect_err("deleted message must refuse cached offline playback");
        assert!(
            matches!(deleted_err, SdkError::LocalBusRefused { ref code, .. } if code == CODE_ATTACHMENT_DELETED),
            "expected attachment_deleted after message fence, got {deleted_err:?}"
        );
        {
            // Even when a caller supplies a byte-valid `local_audio_path`, a deleted/fenced
            // message MUST refuse at `retire::barrier` (`attachment_deleted`)!
            let deleted_local_dir = tempfile::tempdir()?;
            let deleted_local_file = deleted_local_dir.path().join("deleted-voice.ogg");
            fs::write(&deleted_local_file, VOICE_PAYLOAD)?;
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let Err(deleted_asr_err) = prepare_direct_voice_source(
                acc,
                &account_id,
                &cached_mid,
                0,
                &voice_media,
                Some(&deleted_local_file),
            ) else {
                return Err("deleted message must block local_audio_path via retire::barrier".into());
            };
            assert!(
                matches!(deleted_asr_err, SdkError::LocalBusRefused { ref code, .. } if code == CODE_ATTACHMENT_DELETED),
                "expected attachment_deleted for deleted message with local_audio_path, got {deleted_asr_err:?}"
            );
        }

        // NEGATIVE CONTROL 4 (`P1-1` regression): Disappearing-message expiry
        // (`client.expire_disappearing_messages`) MUST also physically unlink cached `seg-*.bin`!
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let db = acc.client.account_db()?;
            offline_cache::persist_verified_voice_segments(
                db,
                &uncached_mid,
                0,
                b"OggS\x00\x02UNCACHED_VOICE".len() as u64,
                &[(0, vec![0xAB; 64])],
                &super::live_import_ids(),
            )?;
            assert_ne!(find_cached_segment_files(&account_dir).len(), 0);
            let _ = db.set_disappearing_policy(dm_cid, 60, "on_send", "conversation", 1_780_000_000)?;
            let expired = acc.client.expire_disappearing_messages(dm_cid, 1_780_001_000)?;
            assert!(expired.iter().any(|t| t.message_id == uncached_mid));
            assert!(
                find_cached_segment_files(&account_dir).is_empty(),
                "expire_disappearing_messages must physically erase cached seg-*.bin files"
            );
        }

        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

#[test]
fn online_transcribe_capture_persists_encrypted_segments_for_subsequent_offline_playback()
-> TestResult {
    const VOICE_BYTES: &[u8] = b"OggS\x00\x02CAPTURED_BY_TINYASR_FOR_OFFLINE_PLAYBACK";

    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let fixture = Box::pin(Fixture::new("tinyasr-populates-cache")).await?;
        let account_id = fixture.client.account_db()?.local_account_id.clone();
        let own_anchor = fixture.client.own_account_anchor()?;
        let target_dev = recipient_media_device(&fixture.client)?;
        let reader = reader_owner(&fixture.client)?;
        let now = super::bus::unix_now()?;

        let relay_dir = tempfile::tempdir()?;
        let (sender_key, sender_owner) = owner_pair();
        let listener = Listener::open_at(relay_dir.path(), sender_owner.clone(), now)?;
        listener.set_reader(reader);
        let sender_store =
            Store::open(relay_dir.path(), "sender", [8; 32]).map_err(SdkError::from)?;
        let row = accept_at(&sender_store, "voice-from-asr", VOICE_BYTES, now)?;
        let mut media = publish_voice_at(
            &sender_store,
            &listener,
            (&sender_key, &sender_owner),
            std::slice::from_ref(&target_dev),
            &row,
            now,
        )?;
        media.mime_type = "audio/ogg".into();
        media.duration_ms = Some(2_000);
        media.voice_note = Some(true);

        let authority_pk = SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
        let dm_cid = "dm:tinyasr-populates-cache";
        fixture.client.account_db()?.persist_client_record(
            "conversation",
            dm_cid,
            &json!({
                "kind": "direct",
                "participants": [&account_id, "peer-voice"],
                "participant_roots": [&own_anchor, "peer-voice-anchor"],
            }),
        )?;
        fixture.client.account_db()?.persist_client_record(
            CONFIG_DIRECTORY,
            CONFIG_ID,
            &json!({
                "enabled": true,
                "source": "node-a",
                "authority_generation": 4,
                "authority_public_key": hex_encode(&authority_pk),
                "home_node_id": "node-a",
            }),
        )?;
        let mid = seed_remote_voice_dm(&fixture.client, dm_cid, 1, media.clone())?;

        let mut bus_account = fixture.into_bus();
        bus_account.client.attachment_plane = Some(Arc::new(listener));

        // Phase 1 + Phase 2 + Phase 3 of online `conversation.transcribe_voice` captures ciphertext segments.
        let src = prepare_direct_voice_source(&bus_account, &account_id, &mid, 0, &media, None)?;
        let handle = src.captured_cache_handle().ok_or("expected Remote VoiceAudioSource")?;
        let plain = src.materialize().map_err(|e| e.message())?;
        assert_eq!(plain.as_slice(), VOICE_BYTES);
        let captured = handle
            .lock()
            .map_err(|_| "poisoned")?
            .take()
            .ok_or("expected captured ciphertext segments")?;
        offline_cache::persist_verified_voice_segments(
            bus_account.client.account_db()?,
            &captured.message_id,
            captured.index,
            captured.plaintext_length,
            &captured.segments,
            &super::live_import_ids(),
        )?;

        // Disconnect from relay completely (`attachment_plane = None`) and verify subsequent
        // offline `attachment.import.begin -> read -> finish` plays back byte-identical audio!
        bus_account.client.attachment_plane = None;
        bus_account.client.account_db()?.persist_client_record(
            CONFIG_DIRECTORY,
            CONFIG_ID,
            &json!({ "enabled": true }),
        )?;

        let root = tempfile::tempdir()?;
        let mut state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::load(root.path(), &[])?,
            config: LocalBusConfig::new(root.path().join("bus.sock"), root.path()),
            accounts: BTreeMap::from([(account_id.clone(), bus_account)]),
            active_account_id: Some(account_id.clone()),
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut conn = LocalBusConnectionState::new(1, tx);

        let (_id, replayed) = run_import_begin_read_finish(
            &mut state,
            &mut conn,
            &account_id,
            "offline-from-asr",
            &mid,
        )
        .await?;
        assert_eq!(replayed, VOICE_BYTES);
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}
