// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Complete encrypted settings with monotonic host-log ordering and portable admin evidence.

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
pub(crate) const DESCRIPTION_MAX_CHARS: usize = 512;
const DESCRIPTION_RAW_MAX_BYTES: usize = 8 * 1024;
const STATE_MAX: usize = 64 * 1024;
const PROOF_MAX: usize = 256 * 1024;

pub(crate) fn clean_description(raw: &str) -> Result<String, SdkError> {
    if raw.len() > DESCRIPTION_RAW_MAX_BYTES {
        return Err(fail("bad_request", "group description exceeds 512 characters"));
    }
    let normalized = raw.replace("\r\n", "\n");
    if normalized.chars().any(|c| c.is_control() && c != '\n') {
        return Err(fail("bad_request", "invalid group description"));
    }
    let trimmed = normalized.trim();
    if trimmed.chars().count() > DESCRIPTION_MAX_CHARS {
        return Err(fail("bad_request", "group description exceeds 512 characters"));
    }
    Ok(trimmed.to_owned())
}

pub(super) struct SettingsMutation<'a> {
    pub name: Option<&'a str>,
    pub description: Option<&'a str>,
    pub approval: Option<bool>,
    pub avatar: Option<Value>,
}

pub(super) fn document_id(bytes: &[u8]) -> Result<[u8; 16], SdkError> {
    blake3::hash(bytes)
        .as_bytes()
        .get(..16)
        .and_then(|id| id.try_into().ok())
        .ok_or_else(|| fail("internal", "settings digest"))
}

pub(super) fn state_id(bytes: &[u8]) -> Result<[u8; 16], SdkError> {
    if parse(bytes).is_ok_and(|value| {
        value.get("kind").and_then(Value::as_str) == Some("settings")
            || (value.get("kind").and_then(Value::as_str) == Some("roster")
                && value.get("name").is_some()
                && value.get("approval").is_some())
    }) {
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

fn storage(error: SdkError) -> SdkError {
    match error {
        error @ (SdkError::Storage(_) | SdkError::Mls { code: "storage", .. }) => error,
        other => fail("storage", other.to_string()),
    }
}

pub(super) fn sequence(store: &Store, id: &[u8; 32]) -> Result<u64, SdkError> {
    Ok(store.read("rf/lg/settings-seq", id).map_err(storage)?.unwrap_or(0))
}

pub(super) fn ensure_sequence(store: &Store, id: &[u8; 32], observed: u64) -> Result<(), SdkError> {
    if sequence(store, id)? != observed {
        return Err(fail("settings_conflict", "refresh and retry settings"));
    }
    Ok(())
}

pub(super) fn document(
    store: &Store,
    group: &GroupRow,
    mutation: SettingsMutation<'_>,
) -> Result<Vec<u8>, SdkError> {
    let current: Option<Value> = store.read("rf/lg/settings", &group.group_id).map_err(storage)?;
    if mutation
        .name
        .is_some_and(|n| n.trim().is_empty() || n.len() > 256 || n.chars().any(char::is_control))
    {
        return Err(fail("bad_request", "invalid group name"));
    }
    let clean_desc = mutation.description.map(clean_description).transpose()?;
    let avatar = mutation.avatar.unwrap_or_else(|| {
        current.as_ref().and_then(|row| row.get("avatar")).cloned().unwrap_or(Value::Null)
    });
    let bytes = serde_json::to_vec(&json!({
        "kind": "settings",
        "revision": b64(&host::random_bytes::<16>()?),
        "name": mutation.name.unwrap_or(&group.name),
        "description": clean_desc.as_deref().unwrap_or(&group.description),
        "approval": mutation.approval.unwrap_or(group.approval),
        "avatar": avatar,
    }))?;
    if bytes.len() > STATE_MAX {
        return Err(fail("too_large", "settings State exceeds 64 KiB"));
    }
    Ok(bytes)
}

pub(super) fn avatar_view(store: &Store, id: &[u8; 32]) -> Result<Value, SdkError> {
    let settings: Option<Value> = store.read("rf/lg/settings", id).map_err(storage)?;
    Ok(settings.as_ref().and_then(|row| row.get("avatar")).filter(|row| row.is_object()).map_or(
        Value::Null,
        |row| json!({"avatar_id":row.get("avatar_id"),"updated_at":row.get("updated_at")}),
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
    if avatar.get("avatar_id").and_then(Value::as_str)
        != Some(&b64(blake3::hash(&bytes).as_bytes()))
        || avatar.get("updated_at").and_then(Value::as_u64).is_none()
    {
        return Err(fail("avatar_invalid_image", "invalid group avatar"));
    }
    // Digest identifies the stored sender PNG; the local cache contains our sanitized rendering.
    Ok(Some(crate::bus::sanitize_avatar(&bytes)?.png))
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

pub(super) fn drop_error(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    seq: u64,
    error: SdkError,
) -> Result<(), SdkError> {
    if matches!(error, SdkError::Storage(_) | SdkError::Mls { code: "storage", .. }) {
        return Err(error);
    }
    tracing::warn!(log_seq=seq, %error, "dropping unusable group settings evidence");
    parts
        .store
        .write(
            "rf/lg/settings-drop",
            &group.group_id,
            &json!({"log_seq":seq,"reason":error.to_string()}),
        )
        .map_err(storage)?;
    restore(parts.store, group)
}

pub(super) fn receive(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    bytes: &[u8],
    entry: &LogView,
) -> Result<(), SdkError> {
    match receive_inner(parts, group, bytes, entry) {
        Ok(()) => Ok(()),
        Err(error) => drop_error(parts, group, entry.seq, error),
    }
}

fn receive_inner(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    bytes: &[u8],
    entry: &LogView,
) -> Result<(), SdkError> {
    let signer = verify(parts.store, group, bytes, entry)?;
    let value = parse(bytes)?;
    let settings = if value.get("kind").and_then(Value::as_str) == Some("roster") && entry.seq == 1
    {
        json!({
            "kind": "settings",
            "name": value.get("name"),
            "description": value.get("description").cloned().unwrap_or_else(|| json!("")),
            "approval": value.get("approval"),
            "avatar": null,
        })
    } else {
        value
    };
    install(parts, group, bytes, &settings, (entry, signer))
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
    let chain: Vec<Vec<u8>> =
        store.read("rf/lg/admin-chain", &group.group_id).map_err(storage)?.unwrap_or_default();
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
    proof: (&LogView, [u8; 32]),
) -> Result<(), SdkError> {
    let (entry, signer) = proof;
    if entry.seq <= sequence(parts.store, &group.group_id)? {
        return restore(parts.store, group);
    }
    let (name, description, approval, avatar) = content(value)?;
    let current: Option<Value> =
        parts.store.read("rf/lg/settings", &group.group_id).map_err(storage)?;
    if current.as_ref().and_then(|v| v.get("avatar")).and_then(|v| v.get("avatar_id"))
        != avatar.get("avatar_id")
        && let Ok(owner) = parts.store.session_owner()
    {
        clear_cache(&parts.root, owner, &group.group_id);
    }
    name.clone_into(&mut group.name);
    group.description = description;
    group.approval = approval;
    parts.store.write("rf/lg/settings", &group.group_id, value).map_err(storage)?;
    parts.store.write("rf/lg/settings-seq", &group.group_id, &entry.seq).map_err(storage)?;
    parts
        .store
        .write(
            "rf/lg/settings-proof",
            &group.group_id,
            &json!({"body":b64(bytes),"receipt":b64(&receipt(entry))}),
        )
        .map_err(storage)?;
    let by = parts
        .store
        .roster(&group.group_id)
        .map_err(storage)?
        .iter()
        .find(|row| row.p == signer)
        .map_or_else(|| json!({"pseudonym":b64(&signer)}), |row| presentation::member(row, group));
    let mut event = events::settings_event(&group.group_id, Some(name), Some(approval), Some(&by));
    if let Some(body) = event.body.as_mut().and_then(Value::as_object_mut) {
        body.insert("description".into(), json!(group.description));
        body.insert("avatar".into(), avatar_view(parts.store, &group.group_id)?);
    }
    super::apply::service_event(parts, group, entry, event).map_err(storage)
}

fn content(value: &Value) -> Result<(&str, String, bool, &Value), SdkError> {
    if value.get("kind").and_then(Value::as_str) != Some("settings") {
        return Err(fail("bad_request", "settings kind"));
    }
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| fail("bad_request", "settings name"))?;
    if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err(fail("bad_request", "settings name"));
    }
    let raw_desc = match value.get("description") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err(fail("bad_request", "settings description")),
    };
    let description = clean_description(raw_desc)?;
    let approval = value
        .get("approval")
        .and_then(Value::as_bool)
        .ok_or_else(|| fail("bad_request", "settings approval"))?;
    let avatar = value.get("avatar").ok_or_else(|| fail("bad_request", "settings avatar"))?;
    let _ = image_bytes(avatar)?;
    Ok((name, description, approval, avatar))
}

pub(super) fn restore(store: &Store, group: &mut GroupRow) -> Result<(), SdkError> {
    if let Some(value) = store.read::<Value>("rf/lg/settings", &group.group_id).map_err(storage)? {
        if let Some(name) = value.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()) {
            name.clone_into(&mut group.name);
        }
        if let Some(desc) = value.get("description").and_then(Value::as_str)
            && let Ok(clean) = clean_description(desc)
        {
            group.description = clean;
        }
        if let Some(approval) = value.get("approval").and_then(Value::as_bool) {
            group.approval = approval;
        }
    }
    Ok(())
}

pub(super) fn seed_document(group: &GroupRow, roster: &[u8]) -> Result<Vec<u8>, SdkError> {
    let mut value = parse(roster)?;
    let object = value.as_object_mut().ok_or_else(|| fail("internal", "seed roster shape"))?;
    object.insert("name".into(), json!(group.name));
    // Keep seq=1 `kind == "roster"` strictly 4-key (`kind`, `entries`, `name`, `approval`) so
    // pre-description 0.2.9 clients pass `admission::decode`; non-empty initial `description`
    // is published immediately after as a standard `kind == "settings"` State.
    object.insert("approval".into(), json!(group.approval));
    let bytes = serde_json::to_vec(&value)?;
    if bytes.len() > STATE_MAX {
        return Err(fail("too_large", "seed State capacity"));
    }
    Ok(bytes)
}

pub(super) fn clear_cache(root: &std::path::Path, owner: &str, id: &[u8; 32]) {
    prune_cache_except(root, owner, id, None);
}

pub(super) fn prune_cache_except(
    root: &std::path::Path,
    owner: &str,
    id: &[u8; 32],
    keep_file_name: Option<&str>,
) {
    let legacy = legacy_cache_file(root, owner, id);
    if keep_file_name != legacy.file_name().and_then(|n| n.to_str())
        && let Err(error) = std::fs::remove_file(&legacy)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%error, "group avatar cache removal failed");
    }
    let dir = owner_cache_dir(root, owner);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let prefix = format!("{}-", b64(id));
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let is_png = std::path::Path::new(name_str)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("png"));
        if name_str.starts_with(&prefix) && is_png && Some(name_str) != keep_file_name {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

pub(super) fn erase(parts: &Parts<'_>, id: &[u8; 32]) -> Result<(), SdkError> {
    if let Ok(owner) = parts.store.session_owner() {
        clear_cache(&parts.root, owner, id);
    }
    for label in
        ["rf/lg/settings", "rf/lg/settings-proof", "rf/lg/settings-seq", "rf/lg/settings-drop"]
    {
        parts.store.remove(label, id).map_err(storage)?;
    }
    Ok(())
}

pub(super) fn receive_snapshot(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    value: &Value,
) -> Result<(), SdkError> {
    match snapshot_inner(parts, group, value) {
        Ok(()) => Ok(()),
        Err(error) => drop_error(parts, group, group.applied_seq, error),
    }
}

fn snapshot_inner(parts: &Parts<'_>, group: &mut GroupRow, value: &Value) -> Result<(), SdkError> {
    let Some(proof) = value.get("settings").filter(|v| !v.is_null()) else {
        return restore(parts.store, group);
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
    receive_inner(parts, group, &bytes, entry)
}

fn owner_cache_dir(root: &std::path::Path, owner: &str) -> std::path::PathBuf {
    root.join("group-avatar-cache").join(blake3::hash(owner.as_bytes()).to_hex().as_str())
}

fn legacy_cache_file(root: &std::path::Path, owner: &str, id: &[u8; 32]) -> std::path::PathBuf {
    owner_cache_dir(root, owner).join(format!("{}.png", b64(id)))
}

pub(super) fn cache_file_versioned(
    root: &std::path::Path,
    owner: &str,
    id: &[u8; 32],
    avatar_id: &str,
) -> Result<std::path::PathBuf, SdkError> {
    if avatar_id.is_empty()
        || avatar_id.len() > 64
        || !avatar_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(fail("avatar_invalid_image", "invalid avatar_id"));
    }
    Ok(owner_cache_dir(root, owner).join(format!("{}-{avatar_id}.png", b64(id))))
}
