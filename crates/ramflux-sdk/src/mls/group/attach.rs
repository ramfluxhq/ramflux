// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Attachment seal and host put/get/delete. Ciphertext is padded onto `attach_size_ok`.

#![allow(clippy::too_many_arguments)]

use ramflux_crypto::large_attachment::{SegmentSealer, open_segment};
use ramflux_crypto::large_group::{
    ATTACH_MAX_BYTES, ATTACH_PAD, ATTACH_PER_POST_MAX, TokenBucket, attach_put_body,
    attach_size_ok, op_bind,
};
use ramflux_protocol::large_attachment::{PLAINTEXT_SEGMENT_BYTES, SEGMENT_BYTES, SegmentLayout};

use super::host::{CHUNK_BYTES, attach_put_chunk, chunk_count, fail};
use super::session::{reply_bytes, status_code};
use super::store::{AttachRef, AttachSecret, GroupRow, Store};
use super::tokens::take;
use crate::SdkError;

pub(crate) struct SealedAttach {
    pub secret: AttachSecret,
    pub cipher: Vec<u8>,
}

pub(crate) fn padded_plain_len(raw: u64) -> Option<u64> {
    if raw == 0 {
        return None;
    }
    let full = raw / PLAINTEXT_SEGMENT_BYTES;
    let rem = raw % PLAINTEXT_SEGMENT_BYTES;
    if rem == 0 {
        let cipher = full.saturating_mul(u64::from(SEGMENT_BYTES));
        return attach_size_ok(cipher).then_some(raw);
    }
    let need = rem.saturating_add(16);
    let up = need.div_ceil(ATTACH_PAD).saturating_mul(ATTACH_PAD);
    if up <= u64::from(SEGMENT_BYTES) {
        let padded_rem = up.saturating_sub(16);
        let total = full.saturating_mul(PLAINTEXT_SEGMENT_BYTES).saturating_add(padded_rem);
        let cipher = full.saturating_mul(u64::from(SEGMENT_BYTES)).saturating_add(up);
        return (cipher <= ATTACH_MAX_BYTES && attach_size_ok(cipher)).then_some(total);
    }
    let segments = full.saturating_add(1);
    let total = segments.saturating_mul(PLAINTEXT_SEGMENT_BYTES);
    let cipher = segments.saturating_mul(u64::from(SEGMENT_BYTES));
    (cipher <= ATTACH_MAX_BYTES && attach_size_ok(cipher)).then_some(total)
}

pub(crate) fn seal(post_id: &str, plain: &[u8]) -> Result<SealedAttach, SdkError> {
    let raw = u64::try_from(plain.len()).map_err(|_| fail("attachment_too_large", "length"))?;
    let padded = padded_plain_len(raw).ok_or_else(|| fail("attachment_too_large", "pad"))?;
    if padded > ATTACH_MAX_BYTES {
        return Err(fail("attachment_too_large", "ciphertext"));
    }
    let layout = SegmentLayout { plaintext_length: padded, network_chunk_bytes: 524_288 };
    let (segments, cipher_len) =
        layout.dimensions().map_err(|error| fail("attachment_too_large", error.to_string()))?;
    if !attach_size_ok(cipher_len) {
        return Err(fail("attachment_too_large", "sealed length is not a 64 KiB multiple"));
    }
    let mut sealer =
        SegmentSealer::new(layout).map_err(|error| fail("internal", error.to_string()))?;
    let mut padded_bytes = plain.to_vec();
    let padded_len = usize::try_from(padded).map_err(|_| fail("internal", "pad"))?;
    padded_bytes.resize(padded_len, 0);
    let mut cipher = Vec::new();
    let mut offset = 0usize;
    for index in 0..u64::from(segments) {
        let len = layout
            .segment_plaintext_length(index)
            .map_err(|error| fail("internal", error.to_string()))?;
        let len_us = usize::try_from(len).map_err(|_| fail("internal", "segment length"))?;
        let end = offset.saturating_add(len_us);
        let piece =
            padded_bytes.get(offset..end).ok_or_else(|| fail("internal", "segment bounds"))?;
        let segment =
            sealer.seal(index, piece).map_err(|error| fail("internal", error.to_string()))?;
        cipher.extend_from_slice(&segment);
        offset = end;
    }
    let blob_ref = *blake3::hash(&cipher).as_bytes();
    let del_secret = super::host::random_bytes::<32>()?;
    let del_hash = *blake3::hash(&del_secret).as_bytes();
    let key = *sealer.file_key();
    let object_id = *sealer.object_id();
    Ok(SealedAttach {
        secret: AttachSecret {
            blob_ref,
            key,
            object_id,
            del_secret,
            del_hash,
            plain_len: raw,
            cipher_len,
            post_id: post_id.to_owned(),
        },
        cipher,
    })
}

pub(crate) async fn upload(
    store: &Store,
    group: &GroupRow,
    data_root: &std::path::Path,
    sealed: &SealedAttach,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<(), SdkError> {
    super::ownership::require_active(&super::commit::load_group(store, &group.group_id)?)?;
    let total_bytes =
        u64::try_from(sealed.cipher.len()).map_err(|_| fail("attachment_too_large", "cipher"))?;
    let total = chunk_count(total_bytes)?;
    let mut secrets = take(store, group, data_root, TokenBucket::Attach, 1, now_ms, seed).await?;
    let token = secrets.pop().ok_or_else(|| fail("rate_limited", "attach"))?;
    let bind_body =
        attach_put_body(&sealed.secret.blob_ref, total, total_bytes, &sealed.secret.del_hash);
    let bound = token.bind(&op_bind("attach.put", &group.group_id, &bind_body)).to_bytes();
    let chunk_len = u64::try_from(CHUNK_BYTES).map_err(|_| fail("internal", "chunk"))?;
    for idx in 0..total {
        let start = usize::try_from(u64::from(idx).saturating_mul(chunk_len))
            .map_err(|_| fail("internal", "chunk start"))?;
        let end = start.saturating_add(CHUNK_BYTES).min(sealed.cipher.len());
        let chunk = sealed.cipher.get(start..end).ok_or_else(|| fail("internal", "chunk"))?;
        let (del, auth): (&[u8], &[u8]) =
            if idx == 0 { (&sealed.secret.del_hash, &bound) } else { (&[], &[]) };
        let body =
            attach_put_chunk(&sealed.secret.blob_ref, idx, total, total_bytes, del, auth, chunk);
        let reply = super::session::member_op(
            &group.host_node_id,
            super::session::MemberContext { root: data_root, store },
            group.group_id,
            "attach.put",
            &body,
            || super::commit::open_frame(store, group, data_root, now_ms, seed),
        )
        .await?;
        if reply.status != "ok" {
            return Err(fail(status_code(&reply.status), reply.status));
        }
        super::ownership::require_active(&super::commit::load_group(store, &group.group_id)?)?;
    }
    store.put_attach(&group.group_id, &sealed.secret)?;
    Ok(())
}

/// Reads at most 512 KiB; every requested segment is authenticated before releasing bytes.
pub(crate) async fn download(
    store: &Store,
    group: &GroupRow,
    data_root: &std::path::Path,
    secret: &AttachSecret,
    offset: u64,
    limit: u32,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<Vec<u8>, SdkError> {
    super::ownership::require_active(&super::commit::load_group(store, &group.group_id)?)?;
    if !attach_size_ok(secret.cipher_len)
        || secret.plain_len > ATTACH_MAX_BYTES
        || offset > secret.plain_len
        || limit == 0
        || limit > 512 * 1024
    {
        return Err(fail("bad_request", "attachment range or bounds"));
    }
    let end = offset.saturating_add(u64::from(limit)).min(secret.plain_len);
    if offset == end {
        return Ok(Vec::new());
    }
    let layout = SegmentLayout {
        plaintext_length: padded_plain_len(secret.plain_len)
            .ok_or_else(|| fail("bad_request", "attachment layout"))?,
        network_chunk_bytes: 524_288,
    };
    let (_, cipher_len) =
        layout.dimensions().map_err(|error| fail("bad_request", error.to_string()))?;
    if cipher_len != secret.cipher_len {
        return Err(fail("bad_request", "attachment ciphertext length"));
    }
    let first = offset / PLAINTEXT_SEGMENT_BYTES;
    let last = end.saturating_sub(1) / PLAINTEXT_SEGMENT_BYTES;
    let start_cipher = first.saturating_mul(u64::from(SEGMENT_BYTES));
    let end_cipher =
        last.saturating_add(1).saturating_mul(u64::from(SEGMENT_BYTES)).min(cipher_len);
    let chunk_bytes = u64::try_from(CHUNK_BYTES).map_err(|_| fail("internal", "chunk width"))?;
    let first_chunk = start_cipher / chunk_bytes;
    let last_chunk = end_cipher.saturating_sub(1) / chunk_bytes;
    let cipher =
        fetch_range(store, group, data_root, secret, first_chunk, last_chunk, now_ms, seed).await?;
    if first_chunk == 0
        && u64::try_from(cipher.len()).ok() == Some(cipher_len)
        && blake3::hash(&cipher).as_bytes() != &secret.blob_ref
    {
        return Err(fail("bad_request", "attachment content address"));
    }
    super::ownership::require_active(&super::commit::load_group(store, &group.group_id)?)?;
    let mut output = Vec::new();
    for index in first..=last {
        let len = layout
            .segment_plaintext_length(index)
            .map_err(|error| fail("bad_request", error.to_string()))?;
        let start = usize::try_from(
            index
                .saturating_mul(u64::from(SEGMENT_BYTES))
                .saturating_sub(first_chunk.saturating_mul(chunk_bytes)),
        )
        .map_err(|_| fail("bad_request", "segment offset"))?;
        let width = usize::try_from(len.saturating_add(16))
            .map_err(|_| fail("bad_request", "segment width"))?;
        let piece = cipher
            .get(start..start.saturating_add(width))
            .ok_or_else(|| fail("bad_request", "segment bounds"))?;
        let opened = open_segment(&secret.key, &secret.object_id, layout, index, piece)
            .map_err(|error| fail("bad_request", error.to_string()))?;
        let base = index.saturating_mul(PLAINTEXT_SEGMENT_BYTES);
        let low = usize::try_from(offset.saturating_sub(base))
            .map_err(|_| fail("bad_request", "range start"))?;
        let high = usize::try_from(end.saturating_sub(base).min(len))
            .map_err(|_| fail("bad_request", "range end"))?;
        output.extend_from_slice(
            opened
                .as_staging_bytes()
                .get(low..high)
                .ok_or_else(|| fail("bad_request", "plaintext range"))?,
        );
    }
    Ok(output)
}

async fn fetch_range(
    store: &Store,
    group: &GroupRow,
    data_root: &std::path::Path,
    secret: &AttachSecret,
    first: u64,
    last: u64,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<Vec<u8>, SdkError> {
    let chunk_bytes = u64::try_from(CHUNK_BYTES).map_err(|_| fail("internal", "chunk width"))?;
    let mut cipher = Vec::new();
    for idx in first..=last {
        let mut body = ramflux_crypto::large_group::LgWriter::default();
        body.fixed(&secret.blob_ref)
            .u32(u32::try_from(idx).map_err(|_| fail("bad_request", "chunk index"))?);
        let reply = super::session::member_op(
            &group.host_node_id,
            super::session::MemberContext { root: data_root, store },
            group.group_id,
            "attach.get",
            &body.finish(),
            || super::commit::open_frame(store, group, data_root, now_ms, seed),
        )
        .await?;
        if reply.status == "not_found" {
            return Err(fail("expired", "attachment"));
        }
        if reply.status != "ok" {
            return Err(fail(status_code(&reply.status), reply.status));
        }
        let bytes = reply_bytes(&reply)?;
        let expected =
            secret.cipher_len.saturating_sub(idx.saturating_mul(chunk_bytes)).min(chunk_bytes);
        if u64::try_from(bytes.len()).ok() != Some(expected) {
            return Err(fail("bad_request", "attachment chunk length"));
        }
        cipher.extend_from_slice(&bytes);
    }
    Ok(cipher)
}

pub(crate) async fn delete(
    store: &Store,
    group: &GroupRow,
    data_root: &std::path::Path,
    secret: &AttachSecret,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<(), SdkError> {
    let mut body = ramflux_crypto::large_group::LgWriter::default();
    body.fixed(&secret.blob_ref).fixed(&secret.del_secret);
    let reply = super::session::member_op(
        &group.host_node_id,
        super::session::MemberContext { root: data_root, store },
        group.group_id,
        "attach.delete",
        &body.finish(),
        || super::commit::open_frame(store, group, data_root, now_ms, seed),
    )
    .await?;
    if reply.status != "ok" && reply.status != "not_found" {
        return Err(fail(status_code(&reply.status), reply.status));
    }
    Ok(())
}

pub(crate) fn too_many(count: usize) -> Result<(), SdkError> {
    if count > ATTACH_PER_POST_MAX {
        Err(fail("too_many_attachments", "a post carries at most 10 attachments"))
    } else {
        Ok(())
    }
}

/// Attachment keys travel only inside the MLS application, never in host headers.
pub(crate) fn post_content(
    store: &Store,
    group_id: &[u8; 32],
    refs: &[AttachRef],
) -> Result<Vec<u8>, SdkError> {
    let mut enc = ramflux_crypto::large_group::LgWriter::default();
    enc.u32(u32::try_from(refs.len()).map_err(|_| fail("too_many_attachments", "count"))?);
    for item in refs {
        let id = super::host::b64_fixed(&item.blob_ref)?;
        let key =
            store.attach(group_id, &id)?.ok_or_else(|| fail("not_found", "attachment key"))?;
        enc.fixed(&id).fixed(&key.key).fixed(&key.object_id).u64(key.plain_len).u64(key.cipher_len);
        super::host::put_var(&mut enc, item.name.as_bytes());
        super::host::put_var(&mut enc, item.mime.as_bytes());
    }
    Ok(enc.finish())
}

pub(crate) fn receive_content(
    store: &Store,
    group_id: &[u8; 32],
    post_id: &str,
    bytes: &[u8],
    refs: &[[u8; 32]],
) -> Result<Vec<AttachRef>, SdkError> {
    let mut dec = ramflux_crypto::large_group::LgReader::new(bytes);
    let count = dec.u32().map_err(|e| fail("bad_request", e.to_string()))?;
    if usize::try_from(count).ok() != Some(refs.len()) || refs.len() > ATTACH_PER_POST_MAX {
        return Err(fail("bad_request", "attachment count"));
    }
    let mut out = Vec::new();
    for expected in refs {
        let blob_ref = super::host::read_fixed(&mut dec)?;
        let key = super::host::read_fixed(&mut dec)?;
        let object_id = super::host::read_fixed(&mut dec)?;
        let plain_len = dec.u64().map_err(|e| fail("bad_request", e.to_string()))?;
        let cipher_len = dec.u64().map_err(|e| fail("bad_request", e.to_string()))?;
        let name = super::host::read_var(&mut dec, 1024)?;
        let mime = super::host::read_var(&mut dec, 256)?;
        if &blob_ref != expected || !attach_size_ok(cipher_len) || plain_len > ATTACH_MAX_BYTES {
            return Err(fail("bad_request", "attachment bounds"));
        }
        store.put_attach(
            group_id,
            &AttachSecret {
                blob_ref,
                key,
                object_id,
                plain_len,
                cipher_len,
                del_secret: [0; 32],
                del_hash: [0; 32],
                post_id: post_id.to_owned(),
            },
        )?;
        let id = super::host::b64(&blob_ref);
        out.push(AttachRef {
            attachment_id: id.clone(),
            blob_ref: id,
            name: String::from_utf8(name.to_vec()).map_err(|_| fail("bad_request", "name"))?,
            mime: String::from_utf8(mime.to_vec()).map_err(|_| fail("bad_request", "mime"))?,
            size: plain_len,
            state: "available".to_owned(),
            thumb: None,
        });
    }
    super::host::finish_dec(&dec)?;
    Ok(out)
}
