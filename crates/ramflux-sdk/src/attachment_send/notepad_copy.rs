// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Stream verified 1:1 DM or MLS group attachment plaintext into fresh own-account Notepad
//! prepare rows so `publish_prepares` re-encrypts each saved file with an independent key
//! granted strictly to the local account's devices.

use std::io::{self, Write};
use std::sync::Arc;

use prost::Message as _;
use ramflux_protocol::message as g;
use zeroize::Zeroizing;

use super::codes::{CODE_LAYOUT_INVALID, CODE_SEAL_FAILED, Refusal};
use super::digest::PlaintextDigester;
use super::import_job::{self, Importer, Opened, SourcePin};
use super::meta::{CHUNK, Intent, Phase, Recipient, Row};
use super::metadata::{Finished, Metadata};
use super::store::Store;
use super::{budget, bus, group_import, handles, recovery};
use crate::SdkError;
use crate::bus::state::LocalBusAccountState;

enum CopySource {
    Recovered {
        reader: Box<ramflux_storage::AccountDb>,
        media: Box<ramflux_storage::BackupMedia>,
        length: u64,
    },
    Owned {
        store: Store,
        row: Box<Row>,
        length: u64,
    },
    Remote {
        opened: Arc<Opened>,
        length: u64,
    },
}

struct PrepareChunkSink<'a> {
    store: &'a Store,
    prepare_id: &'a str,
    generation: u64,
    now: u64,
    buffer: Zeroizing<Vec<u8>>,
    offset: u64,
    digester: PlaintextDigester,
}

impl<'a> PrepareChunkSink<'a> {
    fn new(store: &'a Store, prepare_id: &'a str, generation: u64, now: u64) -> Self {
        let cap = usize::try_from(CHUNK).unwrap_or(524_288);
        Self {
            store,
            prepare_id,
            generation,
            now,
            buffer: Zeroizing::new(Vec::with_capacity(cap)),
            offset: 0,
            digester: PlaintextDigester::new(),
        }
    }

    fn flush_full_chunks(&mut self) -> io::Result<()> {
        let chunk_len = usize::try_from(CHUNK).unwrap_or(524_288);
        while self.buffer.len() >= chunk_len {
            let slice = self.buffer.get(..chunk_len).ok_or_else(|| io::Error::other("chunk"))?;
            let delta = u64::try_from(slice.len()).map_err(|_| io::Error::other("chunk len"))?;
            self.store
                .chunk(self.prepare_id, self.generation, self.offset, slice, self.now)
                .map_err(|err| io::Error::other(err.code))?;
            self.offset = self.offset.saturating_add(delta);
            self.buffer.drain(..chunk_len);
        }
        Ok(())
    }

    fn finish_into(
        mut self,
        expected_length: u64,
        thumbnail: Option<g::Thumbnail>,
        metadata: Metadata,
    ) -> Result<(), Refusal> {
        if !self.buffer.is_empty() {
            let delta =
                u64::try_from(self.buffer.len()).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
            self.store.chunk(
                self.prepare_id,
                self.generation,
                self.offset,
                &self.buffer,
                self.now,
            )?;
            self.offset = self.offset.saturating_add(delta);
            self.buffer.clear();
        }
        if self.offset != expected_length {
            return Err(Refusal::new(CODE_LAYOUT_INVALID));
        }
        let digest = self.digester.finalize();
        let _ = self.store.finish(
            self.prepare_id,
            self.generation,
            self.offset,
            Finished { digest, thumbnail, metadata },
            self.now,
        )?;
        Ok(())
    }
}

impl Write for PrepareChunkSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.digester.update(buf);
        self.buffer.extend_from_slice(buf);
        self.flush_full_chunks()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_full_chunks()
    }
}

fn find_dm_source(
    account: &LocalBusAccountState,
    account_id: &str,
    source_message_id: &str,
    index: u64,
    media: &g::MediaRef,
) -> Result<CopySource, SdkError> {
    let reference = import_job::canonical(media)?;
    let length = reference.large_manifest.plaintext_length;
    if let Some(saved) = recovery::stored(
        account.client.account_db()?,
        source_message_id,
        index,
        &media.encode_to_vec(),
    )? {
        return Ok(CopySource::Recovered {
            reader: Box::new(account.client.account_db()?.open_backup_reader()?),
            media: Box::new(saved),
            length,
        });
    }
    if let Some(prepare_id) =
        handles::prepare_at_on(account.client.account_db()?, source_message_id, index)?
    {
        let store = bus::open_store(&account.client, account_id)?;
        let row = store.load(&prepare_id)?;
        if row.plaintext_length != Some(length) {
            return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
        }
        return Ok(CopySource::Owned { store, row: Box::new(row), length });
    }
    let anchor = account.client.own_account_anchor()?;
    let local = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let secret = account.client.attachment_device_secret()?;
    let pin = bus::authority(&account.client)?;
    let opened = import_job::open_entry(
        media,
        &Importer {
            account_anchor: &anchor,
            device_id: &local.device_id,
            device_epoch: local.device_epoch,
            secret: &secret,
        },
        &SourcePin {
            source: &pin.source,
            generation: pin.generation,
            public_key: &pin.public_key,
            now: bus::unix_now()?,
        },
    )?;
    Ok(CopySource::Remote { opened: Arc::new(opened), length })
}

pub(crate) async fn copy_dm_media_to_notepad_prepares(
    account: &mut LocalBusAccountState,
    account_id: &str,
    operation_id: &str,
    notepad_id: &str,
    source_message_id: &str,
    media_list: &[g::MediaRef],
) -> Result<Vec<String>, SdkError> {
    if media_list.is_empty() {
        return Ok(Vec::new());
    }
    bus::ensure_headless_authority(account).await?;
    let store = bus::open_store(&account.client, account_id)?;
    let now = bus::unix_now()?;
    let mut prepare_ids = Vec::with_capacity(media_list.len());
    for (idx, media) in media_list.iter().enumerate() {
        let index_u64 = u64::try_from(idx).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let copy_op = format!("notepad-copy:{operation_id}:dm:{idx}");
        let file_name =
            media.file_name.as_deref().filter(|s| !s.is_empty()).unwrap_or("attachment.bin");
        let row = store.begin(
            Intent {
                account: account_id,
                operation_id: &copy_op,
                recipient: Recipient::Dm { peer: notepad_id.to_owned() },
                file_name,
                mime: &media.mime_type,
            },
            true,
            now,
            None,
        )?;
        if row.phase != Phase::Accepted {
            let source = find_dm_source(account, account_id, source_message_id, index_u64, media)?;
            let plane = if matches!(source, CopySource::Remote { .. }) {
                Some(bus::plane_for(account)?)
            } else {
                None
            };
            let target_store = store.clone();
            let prepare_id = row.prepare_id.clone();
            let generation = row.generation;
            let thumb = media.inline_thumbnail.clone();
            let metadata = Metadata {
                width: media.width,
                height: media.height,
                duration_ms: media.duration_ms,
                animated: media.animated,
                voice_note: media.voice_note,
                waveform: media.waveform.clone(),
            };
            tokio::task::spawn_blocking(move || -> Result<(), Refusal> {
                let mut sink = PrepareChunkSink::new(&target_store, &prepare_id, generation, now);
                let meter = budget::Meter::default();
                let length = match &source {
                    CopySource::Recovered { reader, media, length } => {
                        recovery::stream(reader, media, &mut sink, &|| false, &meter)?;
                        *length
                    }
                    CopySource::Owned { store: src_store, row: src_row, length } => {
                        import_job::stream_owned(src_store, src_row, &mut sink, &|| false, &meter)?;
                        *length
                    }
                    CopySource::Remote { opened, length } => {
                        let plane_ref =
                            plane.as_deref().ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
                        import_job::stream_remote(
                            plane_ref,
                            opened,
                            &mut sink,
                            &|| false,
                            &meter,
                            None,
                        )?;
                        *length
                    }
                };
                sink.finish_into(length, thumb, metadata)
            })
            .await
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))??;
        }
        prepare_ids.push(row.prepare_id);
    }
    Ok(prepare_ids)
}

pub(crate) struct GroupMediaCopyInput<'a> {
    pub(crate) account_id: &'a str,
    pub(crate) operation_id: &'a str,
    pub(crate) notepad_id: &'a str,
    pub(crate) group: &'a [u8; 32],
    pub(crate) post: &'a [u8; 16],
    pub(crate) files: &'a [crate::mls::group::store::GroupFileRef],
}

pub(crate) async fn copy_group_media_to_notepad_prepares(
    account: &mut LocalBusAccountState,
    input: GroupMediaCopyInput<'_>,
) -> Result<Vec<String>, SdkError> {
    if input.files.is_empty() {
        return Ok(Vec::new());
    }
    bus::ensure_headless_authority(account).await?;
    let store = bus::open_store(&account.client, input.account_id)?;
    let now = bus::unix_now()?;
    let plane = bus::plane_for(account)?;
    let mut prepare_ids = Vec::with_capacity(input.files.len());
    for (idx, file) in input.files.iter().enumerate() {
        let index_u64 = u64::try_from(idx).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let copy_op = format!("notepad-copy:{}:grp:{idx}", input.operation_id);
        let file_name = if file.name.is_empty() { "attachment.bin" } else { file.name.as_str() };
        let row = store.begin(
            Intent {
                account: input.account_id,
                operation_id: &copy_op,
                recipient: Recipient::Dm { peer: input.notepad_id.to_owned() },
                file_name,
                mime: &file.mime,
            },
            true,
            now,
            None,
        )?;
        if row.phase != Phase::Accepted {
            let (opened, length, _) =
                group_import::open(account, input.group, input.post, index_u64).await?;
            let target_store = store.clone();
            let prepare_id = row.prepare_id.clone();
            let generation = row.generation;
            let worker_plane = Arc::clone(&plane);
            let thumb = decode_group_thumb(file.thumb.as_ref());
            let metadata = Metadata {
                width: file.width,
                height: file.height,
                duration_ms: file.duration_ms,
                animated: file.animated,
                voice_note: file.voice_note,
                waveform: file.waveform.clone(),
            };
            tokio::task::spawn_blocking(move || -> Result<(), Refusal> {
                let mut sink = PrepareChunkSink::new(&target_store, &prepare_id, generation, now);
                let meter = budget::Meter::default();
                import_job::stream_remote(
                    worker_plane.as_ref(),
                    &opened,
                    &mut sink,
                    &|| false,
                    &meter,
                    None,
                )?;
                sink.finish_into(length, thumb, metadata)
            })
            .await
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))??;
        }
        prepare_ids.push(row.prepare_id);
    }
    Ok(prepare_ids)
}

fn decode_group_thumb(value: Option<&serde_json::Value>) -> Option<g::Thumbnail> {
    let obj = value?.as_object()?;
    let mime_type = obj
        .get("mimeType")
        .or_else(|| obj.get("mime_type"))
        .and_then(serde_json::Value::as_str)?
        .to_owned();
    let width = u32::try_from(obj.get("width").and_then(serde_json::Value::as_u64)?).ok()?;
    let height = u32::try_from(obj.get("height").and_then(serde_json::Value::as_u64)?).ok()?;
    let data_b64 = obj.get("data").and_then(serde_json::Value::as_str)?;
    let data = ramflux_protocol::decode_base64url(data_b64).ok()?;
    Some(g::Thumbnail { mime_type, width, height, encoded_image: data })
}

struct OfflineSealAckJournal;

impl super::upload::AckJournal for OfflineSealAckJournal {
    fn load(&self, _key: &str) -> Result<Option<Vec<u8>>, Refusal> {
        Ok(None)
    }

    fn save(&self, _key: &str, _acks: &[u8]) -> Result<(), Refusal> {
        Ok(())
    }

    fn emit(&self, _source: &str, _body: &serde_json::Value) -> Result<(), Refusal> {
        Ok(())
    }
}

/// Seals finished local Notepad prepare rows onto local encrypted segments (`Phase::Reserved`)
/// without requiring a live relay or gateway connection, returning canonical self-addressed
/// `MediaRef` entries that open immediately via `Source::Owned` (`stream_owned`) while offline
/// and resume relay upload (`Phase::Reserved -> Committed -> Granted -> Admitted`) on reconnect.
#[allow(clippy::too_many_lines)]
pub(crate) fn seal_notepad_prepares_offline(
    account: &LocalBusAccountState,
    account_id: &str,
    notepad_id: &str,
    caption: &str,
    message_id: &str,
    prepares: &[String],
) -> Result<g::Content, SdkError> {
    use ramflux_protocol::large_attachment::{
        MediaKeySlot, MediaManifest, MediaRef, QualifiedDevice, QualifiedOwner, SEGMENT_BYTES,
        SegmentLayout,
    };
    use ramflux_protocol::message::outer::{MAX_INNER_BYTES, MAX_UNPADDED_PLAINTEXT_BYTES};

    const NETWORK_CHUNK: u32 = 524_288;

    if prepares.is_empty() || prepares.len() > super::meta::MAX_ATTACHMENTS {
        return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
    }
    let branch = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let own_anchor = account.client.own_account_anchor()?;
    let (relay_source, home_node_id) = if let Ok(pin) = bus::authority(&account.client) {
        (pin.source, pin.home)
    } else {
        let db = account.client.account_db()?;
        let node_id = db
            .load_actor_state::<String>("account/node-id")?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "local-notepad".to_owned());
        (node_id.clone(), node_id)
    };
    let owner = QualifiedOwner {
        account_anchor: own_anchor.clone(),
        device_id: branch.device_id.clone(),
        device_epoch: branch.device_epoch,
        signing_public_key: branch.signing_key.verifying_key().to_bytes(),
        home_node_id,
    };
    let store = bus::open_store(&account.client, account_id)?;
    let now = bus::unix_now()?;
    let mut media_list = Vec::with_capacity(prepares.len());

    for (idx, prepare_id) in prepares.iter().enumerate() {
        if prepares.iter().take(idx).any(|earlier| earlier == prepare_id) {
            return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
        }
        let mut row = store.load(prepare_id)?;
        let recipient_ok = matches!(
            &row.recipient,
            Recipient::Dm { peer } if peer == notepad_id || peer == "notepad"
        );
        if !recipient_ok
            || matches!(row.phase, Phase::Accepting | Phase::Fenced | Phase::Cleaning)
            || row.plaintext_length.is_none()
            || row.plaintext_digest.is_none()
        {
            return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
        }
        if matches!(row.phase, Phase::Accepted | Phase::Reserved) {
            store.verify_snapshot(&mut row)?;
            if row.phase == Phase::Accepted {
                row = store.draw(prepare_id, now)?;
            }
            if row.segment_digests.is_empty() || row.manifest_hash.is_none() {
                let sealed = super::seal_job::seal_persisted(
                    &store,
                    &row,
                    &owner,
                    &branch.signing_key,
                    &OfflineSealAckJournal,
                )?;
                row.upload_acks = vec![0; sealed.digests.len()];
                row.segment_digests = sealed.digests;
                row.manifest_hash = Some(sealed.hash);
                // Stay in Phase::Reserved so online publish_prepares runs OwnerReserve -> Bind -> Upload.
                row.phase = Phase::Reserved;
                store.save_row(&row)?;
            }
        }
        let (file_key, object_id) = store.open_secret(&row)?;
        super::preflight::manifest_capability(file_key.as_slice())?;
        let length = row.plaintext_length.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
        let digest_bytes = row.plaintext_digest.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
        let manifest_hash = row.manifest_hash.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
        let layout = SegmentLayout { plaintext_length: length, network_chunk_bytes: NETWORK_CHUNK };
        let (_, cipher_len) = layout.dimensions().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let grant_id = ramflux_crypto::blake3_256(
            "ramflux.notepad.offline-local-slot.v1",
            &ramflux_protocol::canonical_json_bytes(&(
                &own_anchor,
                &branch.device_id,
                branch.device_epoch,
                &prepare_id,
            ))
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?,
        );
        let local_slot = MediaKeySlot {
            recipient: QualifiedDevice {
                account_anchor: own_anchor.clone(),
                device_id: branch.device_id.clone(),
                device_epoch: branch.device_epoch,
            },
            encrypted_key: Vec::new(),
            format: 2,
            grant_id: grant_id.to_vec(),
            read_capability: b"notepad-local-pending-v1".to_vec(),
        };
        let slots = vec![local_slot];
        let large = MediaManifest {
            manifest_id: manifest_hash,
            plaintext_digest: digest_bytes,
            plaintext_length: length,
            ciphertext_length: cipher_len,
            encrypted_segment_bytes: SEGMENT_BYTES,
            network_chunk_bytes: NETWORK_CHUNK,
            segment_digests: row.segment_digests.clone(),
            key_slots: slots.clone(),
            relay_origin: relay_source.clone(),
            read_capability: file_key.to_vec(),
            expires_at: row.hard_deadline,
            retention_class: "relay_retained.v1".into(),
        };
        let manifest_digest =
            large.hash().map_err(|_| Refusal::new(super::codes::CODE_MANIFEST_TOO_LARGE))?;
        let canonical_ref = MediaRef {
            mime_type: row.mime.clone(),
            file_name: Some(row.file_name.clone()),
            width: row.metadata.width,
            height: row.metadata.height,
            duration_ms: row.metadata.duration_ms,
            animated: row.metadata.animated,
            voice_note: row.metadata.voice_note,
            waveform: row.metadata.waveform.clone(),
            inline_thumbnail: row.thumbnail.as_ref().map(super::thumbnail::to_canonical),
            object_id: ramflux_protocol::encode_base64url(object_id),
            manifest_digest,
            size: length,
            key_slots: slots,
            large_manifest: large,
        };
        canonical_ref
            .canonical_bytes()
            .map_err(|_| Refusal::new(super::codes::CODE_MANIFEST_TOO_LARGE))?;
        media_list.push(super::preflight::to_prost(&canonical_ref));
    }

    let inner =
        g::Message { text: caption.to_owned(), media: media_list.clone(), ..Default::default() }
            .encode_to_vec();
    if inner.len() > MAX_INNER_BYTES
        || inner.len().saturating_add(36) > MAX_UNPADDED_PLAINTEXT_BYTES
    {
        return Err(Refusal::new(super::codes::CODE_MANIFEST_TOO_LARGE).into());
    }
    let db = account.client.account_db()?;
    for (reference, prepare) in media_list.iter().zip(prepares) {
        db.persist_client_record(
            "attachment-object",
            &reference.object_id,
            &serde_json::json!({ "message_id": message_id, "prepare_id": prepare }),
        )?;
    }
    crate::RamfluxClient::attachment_message_content(caption, &media_list)
}
