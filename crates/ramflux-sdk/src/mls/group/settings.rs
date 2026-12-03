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
    if parse(bytes).is_ok_and(|value| value.get("kind").and_then(Value::as_str) == Some("settings"))
    {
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
    if name.is_some_and(|n| n.trim().is_empty() || n.len() > 256 || n.chars().any(char::is_control))
    {
        return Err(fail("bad_request", "invalid group name"));
    }
    let base_seq: u64 = store.read("rf/lg/settings-seq", &group.group_id)?.unwrap_or(0);
    if current.is_none() && base_seq != 0 {
        return Err(fail("settings_unavailable", "refresh settings before changing them"));
    }
    let avatar = avatar.unwrap_or_else(|| {
        current.as_ref().and_then(|row| row.get("avatar")).cloned().unwrap_or(Value::Null)
    });
    let bytes = serde_json::to_vec(&json!({
        "kind":"settings", "revision": b64(&host::random_bytes::<16>()?), "name": name.unwrap_or(&group.name),
        "approval":approval.unwrap_or(group.approval), "avatar":avatar, "base_seq":base_seq,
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
    if image.png.len() > IMAGE_MAX {
        return Err(fail("avatar_too_large", "group avatar exceeds 40960 bytes"));
    }
    if avatar.get("avatar_id").and_then(Value::as_str)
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
    receive_inner(parts, group, bytes, entry, false)
}

fn receive_inner(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    bytes: &[u8],
    entry: &LogView,
    snapshot: bool,
) -> Result<(), SdkError> {
    let signer = verify(parts.store, group, bytes, entry)?;
    install(parts, group, bytes, entry, &signer, snapshot)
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
    entry: &LogView,
    signer: &[u8; 32],
    snapshot: bool,
) -> Result<(), SdkError> {
    let Ok(value) = parse(bytes) else {
        return dropped(parts, group, entry, signer, "invalid_document");
    };
    let previous: u64 = parts.store.read("rf/lg/settings-seq", &group.group_id)?.unwrap_or(0);
    if entry.seq < previous
        || (entry.seq == previous
            && parts.store.read::<Value>("rf/lg/settings", &group.group_id)?.is_some())
    {
        return restore(parts.store, group);
    }
    let (name, approval, avatar, base_seq) = match content(&value) {
        Ok(fields) => fields,
        Err(reason) => return dropped(parts, group, entry, signer, reason),
    };
    if base_seq != previous && (!snapshot || (previous != 0 && entry.seq > previous)) {
        if !snapshot && previous == 0 {
            defer_retained(parts.store, group, bytes, entry)?;
        }
        return dropped(parts, group, entry, signer, "settings_conflict");
    }
    let current: Option<Value> = parts.store.read("rf/lg/settings", &group.group_id)?;
    if current.as_ref().and_then(|v| v.get("avatar")).and_then(|v| v.get("avatar_id"))
        != avatar.get("avatar_id")
    {
        clear_cache(&parts.root, parts.store.session_owner()?, &group.group_id);
    }
    name.clone_into(&mut group.name);
    group.approval = approval;
    parts.store.write("rf/lg/settings", &group.group_id, &value)?;
    parts.store.write("rf/lg/settings-seq", &group.group_id, &entry.seq)?;
    parts.store.write(
        "rf/lg/settings-proof",
        &group.group_id,
        &json!({"body":b64(bytes), "receipt":b64(&receipt(entry))}),
    )?;
    if !snapshot {
        outcome(parts.store, group, entry, signer, "applied")?;
    }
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

fn content(value: &Value) -> Result<(&str, bool, &Value, u64), &'static str> {
    if value.get("kind").and_then(Value::as_str) != Some("settings") {
        return Err("invalid_kind");
    }
    let name = value.get("name").and_then(Value::as_str).ok_or("invalid_name")?;
    if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err("invalid_name");
    }
    let approval = value.get("approval").and_then(Value::as_bool).ok_or("invalid_approval")?;
    let avatar = value.get("avatar").ok_or("invalid_avatar")?;
    image_bytes(avatar).map_err(|_| "invalid_image")?;
    let base = value.get("base_seq").and_then(Value::as_u64).ok_or("invalid_base_seq")?;
    Ok((name, approval, avatar, base))
}

fn outcome(
    store: &Store,
    group: &GroupRow,
    entry: &LogView,
    signer: &[u8; 32],
    code: &str,
) -> Result<(), SdkError> {
    if signer == &super::display::our_p(&group.owner_seed) {
        store.write("rf/lg/settings-result", &result_key(&group.group_id, entry.seq), &code)?;
    }
    Ok(())
}

fn result_key(id: &[u8; 32], seq: u64) -> Vec<u8> {
    let mut key = id.to_vec();
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

pub(super) fn confirmed(store: &Store, id: &[u8; 32], seq: u64) -> Result<(), SdkError> {
    let key = result_key(id, seq);
    let result: Option<String> = store.read("rf/lg/settings-result", &key)?;
    store.remove("rf/lg/settings-result", &key)?;
    match result.as_deref() {
        Some("applied") => Ok(()),
        Some("settings_conflict") => Err(fail("settings_conflict", "refresh and retry settings")),
        Some(reason) => Err(fail("bad_request", reason)),
        None => Err(fail("apply_pending", "settings receipt has not been applied")),
    }
}

fn dropped(
    parts: &Parts<'_>,
    group: &GroupRow,
    entry: &LogView,
    signer: &[u8; 32],
    reason: &str,
) -> Result<(), SdkError> {
    tracing::warn!(log_seq = entry.seq, reason, "dropping unusable signed group settings");
    parts.store.write(
        "rf/lg/settings-drop",
        &group.group_id,
        &json!({"log_seq":entry.seq,"reason":reason}),
    )?;
    outcome(parts.store, group, entry, signer, reason)
}

pub(super) fn restore(store: &Store, group: &mut GroupRow) -> Result<(), SdkError> {
    if let Some(value) = store.read::<Value>("rf/lg/settings", &group.group_id)? {
        if let Some(name) = value.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()) {
            name.clone_into(&mut group.name);
        }
        if let Some(approval) = value.get("approval").and_then(Value::as_bool) {
            group.approval = approval;
        }
    }
    Ok(())
}

pub(super) fn seed_document(
    store: &Store,
    group: &GroupRow,
    roster: &[u8],
) -> Result<Vec<u8>, SdkError> {
    let mut value = parse(&document(store, group, None, None, Some(Value::Null))?)?;
    value
        .as_object_mut()
        .ok_or_else(|| fail("internal", "seed document shape"))?
        .insert("seed_roster".into(), parse(roster)?);
    let bytes = serde_json::to_vec(&value)?;
    if bytes.len() > STATE_MAX {
        return Err(fail("too_large", "seed settings State capacity"));
    }
    Ok(bytes)
}

pub(super) fn clear_cache(root: &std::path::Path, owner: &str, id: &[u8; 32]) {
    if let Err(error) = std::fs::remove_file(cache_file(root, owner, id))
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%error, "group avatar cache removal failed");
    }
}

pub(super) fn erase(parts: &Parts<'_>, id: &[u8; 32]) -> Result<(), SdkError> {
    clear_cache(&parts.root, parts.store.session_owner()?, id);
    for label in [
        "rf/lg/settings",
        "rf/lg/settings-proof",
        "rf/lg/settings-seq",
        "rf/lg/settings-drop",
        "rf/lg/settings-retained",
    ] {
        parts.store.remove(label, id)?;
    }
    Ok(())
}

// A joiner can encounter live settings before its first policy snapshot. Preserve
// those bounded documents and replay them in log order after the snapshot supplies
// their base; an older snapshot must not win merely because it arrived later.
type RetainedSettings = Vec<(Vec<u8>, Vec<u8>)>;
const RETAINED_MAX: usize = 16;

fn defer_retained(
    store: &Store,
    group: &GroupRow,
    bytes: &[u8],
    entry: &LogView,
) -> Result<(), SdkError> {
    let mut rows: RetainedSettings =
        store.read("rf/lg/settings-retained", &group.group_id)?.unwrap_or_default();
    if rows.len() >= RETAINED_MAX {
        tracing::warn!(log_seq = entry.seq, "settings bootstrap retained capacity reached");
        return Ok(());
    }
    let receipt = receipt(entry);
    if bytes.len() <= STATE_MAX && receipt.len() <= PROOF_MAX {
        rows.push((bytes.to_vec(), receipt));
    }
    store.write("rf/lg/settings-retained", &group.group_id, &rows)
}

fn replay_retained(parts: &Parts<'_>, group: &mut GroupRow) -> Result<(), SdkError> {
    let seq: u64 = parts.store.read("rf/lg/settings-seq", &group.group_id)?.unwrap_or(0);
    if seq == 0 {
        return Ok(());
    }
    let rows: RetainedSettings =
        parts.store.read("rf/lg/settings-retained", &group.group_id)?.unwrap_or_default();
    parts.store.remove("rf/lg/settings-retained", &group.group_id)?;
    for (bytes, receipt) in rows.into_iter().take(RETAINED_MAX) {
        if bytes.len() > STATE_MAX || receipt.len() > PROOF_MAX {
            continue;
        }
        let page =
            ReadReply::decode(&receipt).map_err(|e| fail("policy_rejected", e.to_string()))?;
        if let Some(entry) = page.entries.first() {
            receive_inner(parts, group, &bytes, entry, false)?;
        }
    }
    Ok(())
}

pub(super) fn receive_snapshot(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    value: &Value,
) -> Result<(), SdkError> {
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
    receive_inner(parts, group, &bytes, entry, true)?;
    replay_retained(parts, group)
}

pub(super) fn cache_file(root: &std::path::Path, owner: &str, id: &[u8; 32]) -> std::path::PathBuf {
    root.join("group-avatar-cache")
        .join(blake3::hash(owner.as_bytes()).to_hex().as_str())
        .join(format!("{}.png", b64(id)))
}
