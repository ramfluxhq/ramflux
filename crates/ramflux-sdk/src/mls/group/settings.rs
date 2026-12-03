// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Complete encrypted settings and portable evidence of their accepted admin State.

use super::{
    Parts, events,
    host::{self, b64, fail},
    presentation,
    store::{GroupRow, Store},
};
use crate::SdkError;
use ramflux_crypto::large_group::{
    AuthorityLink, EnvAuth, EnvKind, LogView, ReadReply, verify_envelope_sig,
};
use serde_json::{Value, json};

pub(super) const IMAGE_MAX: usize = 40 * 1024;
const STATE_MAX: usize = 64 * 1024;
const PROOF_MAX: usize = 256 * 1024;

pub(super) fn document_id(bytes: &[u8]) -> Result<[u8; 16], SdkError> {
    blake3::hash(bytes)
        .as_bytes()
        .get(..16)
        .and_then(|id| id.try_into().ok())
        .ok_or_else(|| fail("internal", "settings digest"))
}

pub(super) fn state_id(bytes: &[u8]) -> Result<[u8; 16], SdkError> {
    let value = parse(bytes)?;
    if value.get("kind").and_then(Value::as_str) == Some("settings") {
        document_id(bytes)
    } else {
        host::random_bytes()
    }
}

fn parse(bytes: &[u8]) -> Result<Value, SdkError> {
    if bytes.len() > STATE_MAX {
        return Err(fail("too_large", "settings State exceeds 64 KiB"));
    }
    serde_json::from_slice(bytes).map_err(SdkError::from)
}

pub(super) fn document(
    store: &Store,
    group: &GroupRow,
    name: Option<&str>,
    approval: Option<bool>,
    avatar: Option<Value>,
) -> Result<Vec<u8>, SdkError> {
    let current: Option<Value> = store.read("rf/lg/settings", &group.group_id)?;
    let avatar = avatar.unwrap_or_else(|| {
        current.as_ref().and_then(|row| row.get("avatar")).cloned().unwrap_or(Value::Null)
    });
    let bytes = serde_json::to_vec(&json!({
        "kind":"settings", "revision": b64(&host::random_bytes::<16>()?), "name": name.unwrap_or(&group.name),
        "approval":approval.unwrap_or(group.approval), "avatar":avatar,
    }))?;
    if bytes.len() > STATE_MAX {
        return Err(fail("too_large", "settings State exceeds 64 KiB"));
    }
    Ok(bytes)
}

pub(super) fn avatar_view(store: &Store, id: &[u8; 32]) -> Result<Value, SdkError> {
    let settings: Option<Value> = store.read("rf/lg/settings", id)?;
    Ok(settings.as_ref().and_then(|row| row.get("avatar")).filter(|row| row.is_object()).map_or(
        Value::Null,
        |row| json!({"avatar_id":row.get("avatar_id"), "updated_at":row.get("updated_at")}),
    ))
}

pub(super) fn image_bytes(avatar: &Value) -> Result<Option<Vec<u8>>, SdkError> {
    if avatar.is_null() {
        return Ok(None);
    }
    let text = avatar
        .get("png")
        .and_then(Value::as_str)
        .filter(|text| text.len() <= IMAGE_MAX.div_ceil(3) * 4)
        .ok_or_else(|| fail("avatar_too_large", "group avatar exceeds 40960 bytes"))?;
    let bytes = host::b64_bytes(text)?;
    if bytes.len() > IMAGE_MAX {
        return Err(fail("avatar_too_large", "group avatar exceeds 40960 bytes"));
    }
    let image = crate::bus::sanitize_avatar(&bytes)?;
    if image.png != bytes
        || avatar.get("avatar_id").and_then(Value::as_str)
            != Some(&b64(blake3::hash(&bytes).as_bytes()))
        || avatar.get("updated_at").and_then(Value::as_u64).is_none()
    {
        return Err(fail("avatar_invalid_image", "invalid group avatar"));
    }
    Ok(Some(bytes))
}

fn receipt(entry: &LogView) -> Vec<u8> {
    ReadReply {
        genesis: Vec::new(),
        te: 0,
        epoch: 0,
        last_seq: entry.seq,
        floor_seq: 0,
        now_ms: 0,
        admin_chain: Vec::new(),
        closure: None,
        entries: vec![entry.clone()],
    }
    .encode()
}

pub(super) fn receive(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    bytes: &[u8],
    entry: &LogView,
) -> Result<(), SdkError> {
    let value = parse(bytes)?;
    let signer = verify(parts.store, group, bytes, entry)?;
    install(parts, group, bytes, &value, entry, &signer)
}

fn verify(
    store: &Store,
    group: &GroupRow,
    bytes: &[u8],
    entry: &LogView,
) -> Result<[u8; 32], SdkError> {
    let header = &entry.envelope.header;
    if header.group_id != group.group_id
        || header.kind != EnvKind::State
        || header.post_id != document_id(bytes)?
    {
        return Err(fail("policy_rejected", "settings document binding"));
    }
    super::authority::verify_head(group, entry)?;
    let chain: Vec<Vec<u8>> = store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
    let mut prefix = Vec::new();
    for bytes in chain {
        let link =
            AuthorityLink::decode(&bytes).map_err(|e| fail("policy_rejected", e.to_string()))?;
        if link.log_seq < entry.seq {
            prefix.push(bytes);
        }
    }
    let authority = super::authority::state(group, &prefix, None)?;
    if authority.hash != header.authority_hash {
        return Err(fail("policy_rejected", "settings authority at receipt"));
    }
    let EnvAuth::AdminSig(sig) = &header.auth else {
        return Err(fail("policy_rejected", "settings admin signature"));
    };
    authority
        .roles
        .into_keys()
        .find(|p| verify_envelope_sig(p, header, &entry.envelope.payload, sig).is_ok())
        .ok_or_else(|| fail("policy_rejected", "settings signer is not an admin"))
}

fn install(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    bytes: &[u8],
    value: &Value,
    entry: &LogView,
    signer: &[u8; 32],
) -> Result<(), SdkError> {
    let previous: u64 = parts.store.read("rf/lg/settings-seq", &group.group_id)?.unwrap_or(0);
    if entry.seq <= previous {
        return Ok(());
    }
    if value.get("kind").and_then(Value::as_str) != Some("settings") {
        return Err(fail("policy_rejected", "settings kind"));
    }
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| fail("bad_request", "settings name"))?;
    let approval = value
        .get("approval")
        .and_then(Value::as_bool)
        .ok_or_else(|| fail("bad_request", "settings approval"))?;
    let avatar = value.get("avatar").ok_or_else(|| fail("bad_request", "settings avatar"))?;
    let _ = image_bytes(avatar)?;
    let cache = cache_file(&parts.root, parts.store.session_owner()?, &group.group_id);
    match std::fs::remove_file(cache) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(fail("storage", error.to_string())),
    }
    name.clone_into(&mut group.name);
    group.approval = approval;
    parts.store.write("rf/lg/settings", &group.group_id, value)?;
    parts.store.write("rf/lg/settings-seq", &group.group_id, &entry.seq)?;
    parts.store.write(
        "rf/lg/settings-proof",
        &group.group_id,
        &json!({"body":b64(bytes), "receipt":b64(&receipt(entry))}),
    )?;
    // A settings signer can have left before a later member joins.
    let by =
        parts.store.roster(&group.group_id)?.iter().find(|row| &row.p == signer).map_or_else(
            || json!({"pseudonym": b64(signer)}),
            |row| presentation::member(row, group),
        );
    let mut event = events::settings_event(&group.group_id, Some(name), Some(approval), Some(&by));
    if let Some(body) = event.body.as_mut().and_then(Value::as_object_mut) {
        body.insert("avatar".into(), avatar_view(parts.store, &group.group_id)?);
    }
    super::apply::service_event(parts, group, entry, event)
}

pub(super) fn receive_snapshot(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    value: &Value,
) -> Result<(), SdkError> {
    let Some(proof) = value.get("settings").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let decode = |key: &str| -> Result<Vec<u8>, SdkError> {
        let text = proof
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| text.len() <= PROOF_MAX)
            .ok_or_else(|| fail("policy_rejected", "settings proof capacity"))?;
        host::b64_bytes(text)
    };
    let bytes = decode("body")?;
    let page = ReadReply::decode(&decode("receipt")?)
        .map_err(|e| fail("policy_rejected", e.to_string()))?;
    if page.entries.len() != 1 {
        return Err(fail("policy_rejected", "settings receipt count"));
    }
    let entry = page.entries.first().ok_or_else(|| fail("policy_rejected", "settings receipt"))?;
    let basis = value
        .get("policy_seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| fail("policy_rejected", "snapshot cursor"))?;
    if entry.seq > basis {
        return Err(fail("policy_rejected", "settings newer than snapshot"));
    }
    receive(parts, group, &bytes, entry)
}

pub(super) fn cache_file(root: &std::path::Path, owner: &str, id: &[u8; 32]) -> std::path::PathBuf {
    root.join("group-avatar-cache")
        .join(blake3::hash(owner.as_bytes()).to_hex().as_str())
        .join(format!("{}.png", b64(id)))
}
