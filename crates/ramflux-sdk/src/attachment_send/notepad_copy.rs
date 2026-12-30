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
