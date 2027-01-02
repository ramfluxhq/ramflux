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
        let listener = Arc::new(Listener::open_at(relay_dir.path(), sender_owner.clone(), now)?);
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
        bus_account.client.attachment_plane = Some(listener);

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
        let listener = Arc::new(Listener::open_at(relay_dir.path(), sender_owner.clone(), now)?);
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
        bus_account.client.attachment_plane = Some(listener);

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

#[test]
fn online_relay_revocation_invalidates_cached_import_and_offline_replay_while_wan_outage_serves_cache()
-> TestResult {
    const PAYLOAD: &[u8] = b"OggS\x00\x02REVOCABLE_REMOTE_VOICE_ATTACHMENT";

    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let fixture = Box::pin(Fixture::new("online-revoke-vs-outage")).await?;
        let account_id = fixture.client.account_db()?.local_account_id.clone();
        let own_anchor = fixture.client.own_account_anchor()?;
        let target_dev = recipient_media_device(&fixture.client)?;
        let reader = reader_owner(&fixture.client)?;
        let now = super::bus::unix_now()?;

        let relay_dir = tempfile::tempdir()?;
        let (sender_key, sender_owner) = owner_pair();
        let listener = Arc::new(Listener::open_at(relay_dir.path(), sender_owner.clone(), now)?);
        listener.set_reader(reader);
        let sender_store =
            Store::open(relay_dir.path(), "sender", [9; 32]).map_err(SdkError::from)?;
        let row = accept_at(&sender_store, "revocable-send", PAYLOAD, now)?;
        let mut media = publish_voice_at(
            &sender_store,
            &listener,
            (&sender_key, &sender_owner),
            std::slice::from_ref(&target_dev),
            &row,
            now,
        )?;
        media.mime_type = "audio/ogg".into();
        media.duration_ms = Some(1_500);
        media.voice_note = Some(true);

        let authority_pk = SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
        let mid = seed_remote_voice_dm(&fixture.client, "dm:revoke-cache", 1, media.clone())?;

        fixture.client.account_db()?.persist_client_record(
            "conversation",
            "dm:revoke-cache",
            &json!({
                "kind": "direct",
                "participants": [&account_id, "peer-sender"],
                "participant_roots": [&own_anchor, "peer-sender-anchor"],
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

        let mut bus_account = fixture.into_bus();
        let plane: Arc<dyn super::Plane> = Arc::clone(&listener) as Arc<dyn super::Plane>;
        bus_account.client.attachment_plane = Some(Arc::clone(&plane));
        let account_dir = super::bus::account_dir(&bus_account.client)?;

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

        // 1. Initial online download populates the local encrypted segment cache (`reads == 1`).
        let (_id1, first_bytes) =
            run_import_begin_read_finish(&mut state, &mut conn, &account_id, "op-first", &mid)
                .await?;
        assert_eq!(first_bytes, PAYLOAD);
        assert_eq!(listener.reads(), 1);
        assert_eq!(find_cached_segment_files(&account_dir).len(), 1);

        // 2. POSITIVE CONTROL: When WAN/relay goes unreachable while `attachment_plane` is present,
        //    the bounded `Head` probe falls back cleanly to local `Source::Cached` (`0` extra GETs!).
        listener.set_unreachable(true);
        let (_id2, outage_bytes) =
            run_import_begin_read_finish(&mut state, &mut conn, &account_id, "op-outage", &mid)
                .await?;
        assert_eq!(outage_bytes, PAYLOAD);
        assert_eq!(listener.reads(), 1);

        // 3. NEGATIVE CONTROL: Relay comes back online and sender revokes the attachment on the relay
        //    (`object_erased: true`). Subsequent recipient import MUST fail closed with
        //    `attachment_deleted`, physically wipe `seg-*.bin` from disk, and durably tombstone the
        //    message so going offline or passing `local_audio_path` afterward CANNOT resurrect it!
        listener.set_unreachable(false);
        {
            use ed25519_dalek::Signer as _;
            use ramflux_protocol::large_attachment::{
                AttachmentRegistrationReceipt, AttachmentRetirement,
            };
            let (grant, _) = AttachmentRegistrationReceipt::decode_capability(
                &media.key_slots[0].read_capability,
                "node-a",
                4,
                &authority_pk,
                now,
            )
            .map_err(|e| format!("decode capability: {e:?}"))?;
            let g = grant.grant();
            let req = AttachmentRetirement {
                reference_id: g.reference_id,
                grant_id: g.grant_id,
                grant_hash: g.hash().map_err(|e| format!("grant hash: {e:?}"))?,
                grant_epoch: g.epoch,
                source_authority: "node-a".into(),
                authority_generation: 4,
                operation_id: [0x99; 32],
                issued_at: now,
            };
            let sig = sender_key
                .sign(&req.signing_bytes().map_err(|e| format!("signing bytes: {e:?}"))?)
                .to_bytes();
            let canonical = req.canonical_bytes().map_err(|e| format!("canonical bytes: {e:?}"))?;
            let reply_bytes = plane
                .retire(&super::RetireCall { retirement: &canonical, signature: &sig })
                .map_err(SdkError::from)?;
            let reply_json: serde_json::Value = serde_json::from_slice(&reply_bytes)?;
            assert_eq!(reply_json["state"], "retired");
            assert_eq!(reply_json["object_erased"], true);
        }

        let revoked_err =
            run_import_begin_read_finish(&mut state, &mut conn, &account_id, "op-revoked", &mid)
                .await
                .expect_err("online import after sender relay revoke must fail closed");
        assert!(
            matches!(revoked_err, SdkError::LocalBusRefused { ref code, .. } if code == CODE_ATTACHMENT_DELETED),
            "expected attachment_deleted after relay revocation, got {revoked_err:?}"
        );
        assert!(
            find_cached_segment_files(&account_dir).is_empty(),
            "relay revocation must physically unlink cached seg-*.bin files from disk"
        );

        // Even after disconnecting completely (`attachment_plane = None`) and providing a
        // byte-valid `local_audio_path`, both offline import and offline TinyASR remain blocked!
        let local_copy_dir = tempfile::tempdir()?;
        let local_copy = local_copy_dir.path().join("pre-revoked.ogg");
        fs::write(&local_copy, PAYLOAD)?;
        {
            let acc = state.accounts.get_mut(&account_id).ok_or("missing account")?;
            acc.client.attachment_plane = None;
            let Err(asr_err) = prepare_direct_voice_source(
                acc,
                &account_id,
                &mid,
                0,
                &media,
                Some(&local_copy),
            ) else {
                return Err("tombstoned relay revocation must block offline local_audio_path".into());
            };
            assert!(
                matches!(asr_err, SdkError::LocalBusRefused { ref code, .. } if code == CODE_ATTACHMENT_DELETED),
                "expected attachment_deleted on offline local_audio_path after revocation, got {asr_err:?}"
            );
        }
        let offline_after_revoke = run_import_begin_read_finish(
            &mut state,
            &mut conn,
            &account_id,
            "op-offline-after-revoke",
            &mid,
        )
        .await
        .expect_err("offline import after observed relay revocation must stay refused");
        assert!(
            matches!(offline_after_revoke, SdkError::LocalBusRefused { ref code, .. } if code == CODE_ATTACHMENT_DELETED),
            "expected attachment_deleted offline after tombstone, got {offline_after_revoke:?}"
        );

        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

/// Simulates production `GatewayPlane`, which invokes `tokio::runtime::Handle::block_on` on an
/// independent account runtime handle inside `Plane::read` and `Plane::probe_head`.
struct BlockingHandlePlane {
    inner: Arc<Listener>,
    account_rt_handle: tokio::runtime::Handle,
}

impl super::Plane for BlockingHandlePlane {
    fn upload_status(
        &self,
        query: &super::UploadQuery,
    ) -> Result<ramflux_protocol::attachment_wire::AttachmentUploadStatus, super::Refusal> {
        self.account_rt_handle.block_on(async { self.inner.upload_status(query) })
    }

    fn owner(&self, call: &super::OwnerCall<'_>) -> Result<Vec<u8>, super::Refusal> {
        self.account_rt_handle.block_on(async { self.inner.owner(call) })
    }

    fn register(&self, call: &super::RegisterCall<'_>) -> Result<Vec<u8>, super::Refusal> {
        self.account_rt_handle.block_on(async { self.inner.register(call) })
    }

    fn read(&self, call: &super::ReadCall<'_>) -> Result<Vec<u8>, super::Refusal> {
        assert_eq!(
            std::thread::current().name(),
            Some("rf-tinyasr-worker"),
            "VoiceAudioSource::Remote::materialize must run on isolated rf-tinyasr-worker OS thread"
        );
        self.account_rt_handle.block_on(async {
            tokio::task::yield_now().await;
            self.inner.read(call)
        })
    }

    fn probe_head(&self, call: &super::ReadCall<'_>) -> Result<Vec<u8>, super::Refusal> {
        assert_eq!(
            std::thread::current().name(),
            Some("rf-tinyasr-worker"),
            "VoiceAudioSource::CachedWithProbe::materialize must run on isolated rf-tinyasr-worker OS thread"
        );
        self.account_rt_handle.block_on(async {
            tokio::task::yield_now().await;
            self.inner.probe_head(call)
        })
    }

    fn authority(&self) -> Result<Vec<u8>, super::Refusal> {
        self.account_rt_handle.block_on(async { self.inner.authority() })
    }

    fn reader_authority(&self, capability: &[u8]) -> Result<Vec<u8>, super::Refusal> {
        self.account_rt_handle.block_on(async { self.inner.reader_authority(capability) })
    }

    fn retire(&self, call: &super::RetireCall<'_>) -> Result<Vec<u8>, super::Refusal> {
        self.account_rt_handle.block_on(async { self.inner.retire(call) })
    }
}

#[test]
fn tinyasr_worker_with_handle_block_on_plane_never_triggers_nested_tokio_runtime_panic()
-> TestResult {
    // Minimal 0.3s 16 kHz mono WAV so TinyASR reaches audio decode / model resolution after
    // `VoiceAudioSource::{Remote, CachedWithProbe}::materialize` runs `Handle::block_on`!
    let mut wav = Vec::with_capacity(9644);
    let pcm_bytes: u32 = 9600;
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + pcm_bytes).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16_u32.to_le_bytes());
    wav.extend_from_slice(&1_u16.to_le_bytes());
    wav.extend_from_slice(&1_u16.to_le_bytes());
    wav.extend_from_slice(&16_000_u32.to_le_bytes());
    wav.extend_from_slice(&32_000_u32.to_le_bytes());
    wav.extend_from_slice(&2_u16.to_le_bytes());
    wav.extend_from_slice(&16_u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&pcm_bytes.to_le_bytes());
    wav.resize(44 + pcm_bytes as usize, 0);

    // Separate background multi-thread account runtime (whose Handle is used by `BlockingHandlePlane::block_on`),
    // paired with a `current_thread` Supervisor Tokio runtime awaiting `run_or_join_transcribe_job`.
    let account_rt =
        tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let account_rt_handle = account_rt.handle().clone();

    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let fixture = Box::pin(Fixture::new("nested-runtime-guard")).await?;
        let account_id = fixture.client.account_db()?.local_account_id.clone();
        let own_anchor = fixture.client.own_account_anchor()?;
        let target_dev = recipient_media_device(&fixture.client)?;
        let reader = reader_owner(&fixture.client)?;
        let now = super::bus::unix_now()?;

        let relay_dir = tempfile::tempdir()?;
        let (sender_key, sender_owner) = owner_pair();
        let listener = Arc::new(Listener::open_at(relay_dir.path(), sender_owner.clone(), now)?);
        listener.set_reader(reader);
        let sender_store =
            Store::open(relay_dir.path(), "sender", [10; 32]).map_err(SdkError::from)?;
        let row = accept_at(&sender_store, "wav-nested-rt", &wav, now)?;
        let mut media = publish_voice_at(
            &sender_store,
            &listener,
            (&sender_key, &sender_owner),
            std::slice::from_ref(&target_dev),
            &row,
            now,
        )?;
        media.mime_type = "audio/ogg".into();
        media.duration_ms = Some(300);
        media.voice_note = Some(true);

        let authority_pk = SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
        fixture.client.account_db()?.persist_client_record(
            "conversation",
            "dm:nested-rt",
            &json!({
                "kind": "direct",
                "participants": [&account_id, "peer-wav"],
                "participant_roots": [&own_anchor, "peer-wav-anchor"],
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
        let mid = seed_remote_voice_dm(&fixture.client, "dm:nested-rt", 1, media.clone())?;

        let blocking_plane: Arc<dyn super::Plane> =
            Arc::new(BlockingHandlePlane { inner: Arc::clone(&listener), account_rt_handle });
        let mut bus_account = fixture.into_bus();
        bus_account.client.attachment_plane = Some(Arc::clone(&blocking_plane));

        // 1. Test `VoiceAudioSource::Remote` inside `run_or_join_transcribe_job` (would previously
        //    panic with `Cannot start a runtime from within a runtime` inside `spawn_blocking`!).
        let remote_src =
            prepare_direct_voice_source(&bus_account, &account_id, &mid, 0, &media, None)?;
        let captured_handle =
            remote_src.captured_cache_handle().ok_or("expected Remote source first")?;
        let data_root = tempfile::tempdir()?;
        let _remote_res = crate::voice_asr::engine::run_or_join_transcribe_job(
            crate::voice_asr::engine::EngineJobInput {
                data_root: data_root.path().to_path_buf(),
                dedup_key: (bus_account.client.account_db()?.path.clone(), "dm:nested-1".into()),
                audio_source: remote_src,
                mime_type: "audio/wav".into(),
                hint_duration_ms: Some(300),
                language_hint: "en".into(),
                ui_locale: None,
                model_base_url: Some("http://127.0.0.1:1/unreachable-models".into()),
            },
            |_| {},
        )
        .await;
        let captured =
            captured_handle.lock().map_err(|_| "poisoned")?.take().ok_or(
                "Remote materialize on rf-tinyasr-worker must complete without runtime panic",
            )?;
        offline_cache::persist_verified_voice_segments(
            bus_account.client.account_db()?,
            &captured.message_id,
            captured.index,
            captured.plaintext_length,
            &captured.segments,
            &super::live_import_ids(),
        )?;

        // 2. Seed a prior cached transcript, revoke the attachment on the relay, and run
        //    `VoiceAudioSource::CachedWithProbe` inside `run_or_join_transcribe_job` +
        //    `commit_transcribe_voice` (`force: true` equivalent): zero nested-runtime panic,
        //    `AttachmentFetchFailed("attachment_deleted")` returned, and stale transcript wiped!
        let scope = crate::client::voice_transcript::TranscriptScope::Direct {
            conversation_id: "dm:nested-rt".into(),
            message_id: mid.clone(),
        };
        bus_account.client.account_db()?.persist_actor_state(
            &crate::client::voice_transcript::dm_transcript_key("dm:nested-rt", &mid),
            &crate::client::voice_transcript::StoredVoiceTranscript {
                status: "ready".into(),
                text: "stale transcript before revoke".into(),
                language: Some("en".into()),
                model_pack: Some("en-ru-uk".into()),
                duration_ms: 300,
                transcribed_at_ms: 1_780_000_000_000,
            },
        )?;
        assert!(
            crate::client::voice_transcript::load_dm_transcript_record(
                bus_account.client.account_db()?,
                "dm:nested-rt",
                &mid,
            )?
            .is_some(),
            "positive pre-check: seeded StoredVoiceTranscript must decode before revoke"
        );
        {
            use ed25519_dalek::Signer as _;
            use ramflux_protocol::large_attachment::{
                AttachmentRegistrationReceipt, AttachmentRetirement,
            };
            let (grant, _) = AttachmentRegistrationReceipt::decode_capability(
                &media.key_slots[0].read_capability,
                "node-a",
                4,
                &authority_pk,
                now,
            )
            .map_err(|e| format!("decode capability: {e:?}"))?;
            let g = grant.grant();
            let req = AttachmentRetirement {
                reference_id: g.reference_id,
                grant_id: g.grant_id,
                grant_hash: g.hash().map_err(|e| format!("grant hash: {e:?}"))?,
                grant_epoch: g.epoch,
                source_authority: "node-a".into(),
                authority_generation: 4,
                operation_id: [0x77; 32],
                issued_at: now,
            };
            let sig = sender_key
                .sign(&req.signing_bytes().map_err(|e| format!("signing bytes: {e:?}"))?)
                .to_bytes();
            let canonical = req.canonical_bytes().map_err(|e| format!("canonical bytes: {e:?}"))?;
            let _ = super::Plane::retire(
                &*listener,
                &super::RetireCall { retirement: &canonical, signature: &sig },
            )
            .map_err(SdkError::from)?;
        }

        let cached_src =
            prepare_direct_voice_source(&bus_account, &account_id, &mid, 0, &media, None)?;
        assert!(cached_src.captured_cache_handle().is_none(), "expected CachedWithProbe");
        let probed_res = crate::voice_asr::engine::run_or_join_transcribe_job(
            crate::voice_asr::engine::EngineJobInput {
                data_root: data_root.path().to_path_buf(),
                dedup_key: (bus_account.client.account_db()?.path.clone(), "dm:nested-2".into()),
                audio_source: cached_src,
                mime_type: "audio/wav".into(),
                hint_duration_ms: Some(300),
                language_hint: "en".into(),
                ui_locale: None,
                model_base_url: None,
            },
            |_| {},
        )
        .await;
        assert!(
            matches!(
                &probed_res,
                Err(crate::voice_asr::VoiceAsrError::AttachmentFetchFailed(code))
                    if *code == CODE_ATTACHMENT_DELETED
            ),
            "expected AttachmentFetchFailed(attachment_deleted), got {probed_res:?}"
        );
        let _ = crate::client::voice_transcript::commit_transcribe_voice(
            &bus_account,
            crate::client::voice_transcript::TranscribeCommitInput {
                scope,
                result: probed_res,
                captured_cache: None,
            },
        );
        assert!(
            crate::client::voice_transcript::load_dm_transcript_record(
                bus_account.client.account_db()?,
                "dm:nested-rt",
                &mid,
            )?
            .is_none(),
            "revoked force re-transcription must scrub stale StoredVoiceTranscript"
        );

        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    drop(account_rt);
    Ok(())
}

#[test]
fn unverified_bitmap_missing_online_plane_and_failed_fence_fail_closed() -> TestResult {
    const PAYLOAD: &[u8] = b"OggS\x00\x02AUDIT_NEGATIVE_CONTROL_VOICE";

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (mut state, account_id, mid, media, import_id, _root_guard, _relay_guard) =
        rt.block_on(async {
            let fixture = Box::pin(Fixture::new("audit-nc-bitmap-plane-fence")).await?;
            let account_id = fixture.client.account_db()?.local_account_id.clone();
            let own_anchor = fixture.client.own_account_anchor()?;
            let target_dev = recipient_media_device(&fixture.client)?;
            let reader = reader_owner(&fixture.client)?;
            let now = super::bus::unix_now()?;

            let relay_dir = tempfile::tempdir()?;
            let (sender_key, sender_owner) = owner_pair();
            let listener =
                Arc::new(Listener::open_at(relay_dir.path(), sender_owner.clone(), now)?);
            listener.set_reader(reader);
            let sender_store =
                Store::open(relay_dir.path(), "sender", [93; 32]).map_err(SdkError::from)?;
            let row = accept_at(&sender_store, "prep-audit-nc", PAYLOAD, now)?;
            let mut media = publish_voice_at(
                &sender_store,
                &listener,
                (&sender_key, &sender_owner),
                std::slice::from_ref(&target_dev),
                &row,
                now,
            )?;
            media.mime_type = "audio/ogg".into();
            media.duration_ms = Some(1_000);
            media.voice_note = Some(true);

            let authority_pk = SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
            let mid = seed_remote_voice_dm(&fixture.client, "dm:audit-nc", 1, media.clone())?;
            fixture.client.account_db()?.persist_client_record(
                "conversation",
                "dm:audit-nc",
                &json!({
                    "kind": "direct",
                    "participants": [&account_id, "peer-sender"],
                    "participant_roots": [&own_anchor, "peer-sender-anchor"],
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

            let mut bus_account = fixture.into_bus();
            let plane: Arc<dyn super::Plane> = Arc::clone(&listener) as Arc<dyn super::Plane>;
            bus_account.client.attachment_plane = Some(plane);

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
            let (import_id, bytes) = run_import_begin_read_finish(
                &mut state,
                &mut conn,
                &account_id,
                "audit-seed",
                &mid,
            )
            .await?;
            assert_eq!(bytes, PAYLOAD);

            Ok::<_, Box<dyn std::error::Error>>((
                state, account_id, mid, media, import_id, root, relay_dir,
            ))
        })?;
    drop(rt);

    // Switch offline and verify baseline positive control works with `verified = [true]`.
    {
        let acc = state.accounts.get_mut(&account_id).ok_or("missing account")?;
        acc.client.attachment_plane = None;
    }
    {
        let acc = state.accounts.get(&account_id).ok_or("missing account")?;
        let src = prepare_direct_voice_source(acc, &account_id, &mid, 0, &media, None)?;
        assert_eq!(src.materialize().map_err(|e| e.message())?.as_slice(), PAYLOAD);
    }

    // NEGATIVE CONTROL (d): Even with valid `seg-000000.bin` intact on disk, clearing
    // `record.verified` (`vec![false]`) or marking `phase = Failed` MUST make both
    // `try_stream_cached` and `find_verified_cached_dir` reject the cache fail-closed!
    {
        let acc = state.accounts.get(&account_id).ok_or("missing account")?;
        let db = acc.client.account_db()?;
        let mut unverified =
            super::import_journal::load_record(db, &import_id)?.ok_or("missing ImportRecord")?;
        assert!(
            super::bus::account_dir(&acc.client)?
                .join("attachment-imports")
                .join(&import_id)
                .join("seg-000000.bin")
                .is_file(),
            "seg-000000.bin must remain present on disk for bitmap negative control"
        );
        unverified.verified = vec![false];
        super::import_journal::save_record(db, &unverified)?;
        assert!(
            prepare_direct_voice_source(acc, &account_id, &mid, 0, &media, None).is_err(),
            "unverified bitmap bit must reject cached segment directory even when seg-000000.bin exists"
        );

        unverified.verified = vec![true];
        unverified.phase = super::import_journal::ImportPhase::Failed;
        unverified.failure = Some("seal_failed".into());
        super::import_journal::save_record(db, &unverified)?;
        assert!(
            prepare_direct_voice_source(acc, &account_id, &mid, 0, &media, None).is_err(),
            "Failed ImportPhase must reject cached segment directory"
        );

        // Restore valid Finished + verified=[true] record.
        unverified.phase = super::import_journal::ImportPhase::Finished;
        unverified.failure = None;
        super::import_journal::save_record(db, &unverified)?;
    }

    // NEGATIVE CONTROL (e): When `has_live_plane(account)` is `true` (`NetworkingState::Live`
    // connection handle without `attachment_plane`) and `bus::plane_for(account)` fails (called
    // outside a Tokio runtime so `Handle::try_current()` fails), `prepare_direct_voice_source`
    // MUST propagate the plane error instead of swallowing `.ok()` and bypassing revocation probe!
    {
        let handle = crate::bus::connection_manager::ConnectionHandle::test_live_detached_handle();
        let acc = state.accounts.get_mut(&account_id).ok_or("missing account")?;
        acc.connection = Some(handle);
        assert!(
            super::offline_cache::has_live_plane(acc),
            "account must report live plane when connection state is Live"
        );
        let Err(err) = prepare_direct_voice_source(acc, &account_id, &mid, 0, &media, None) else {
            return Err("failed plane_for while online must fail closed, never skip probe".into());
        };
        assert!(
            matches!(err, SdkError::LocalBusRefused { ref code, .. } if code == CODE_AUTHORITY_UNAVAILABLE),
            "expected authority_unavailable when online plane construction fails, got {err:?}"
        );
        acc.connection = None;
    }

    // NEGATIVE CONTROL (f): `commit_transcribe_voice` on `CODE_ATTACHMENT_DELETED` must propagate
    // `fence_deleted` / SQLite write failures (via a read-only `AccountDb` backup handle) instead
    // of swallowing `let _ = fence_deleted(...)` and returning `Ok`/`AttachmentFetchFailed`!
    {
        let acc = state.accounts.get_mut(&account_id).ok_or("missing account")?;
        let readonly_db = acc.client.account_db()?.open_backup_reader()?;
        let writable_db = acc.client.active_account_db.replace(readonly_db);
        let scope = crate::client::voice_transcript::TranscriptScope::Direct {
            conversation_id: "dm:audit-nc".into(),
            message_id: mid.clone(),
        };
        let commit_res = crate::client::voice_transcript::commit_transcribe_voice(
            acc,
            crate::client::voice_transcript::TranscribeCommitInput {
                scope,
                result: Err(crate::voice_asr::VoiceAsrError::AttachmentFetchFailed(
                    CODE_ATTACHMENT_DELETED,
                )),
                captured_cache: None,
            },
        );
        acc.client.active_account_db = writable_db;
        let commit_err = commit_res
            .expect_err("read-only DB failure in fence_deleted must propagate, not be swallowed");
        assert!(
            matches!(commit_err, SdkError::Storage(_)),
            "expected Storage error from failed fence_deleted, got {commit_err:?}"
        );
    }

    Ok(())
}
