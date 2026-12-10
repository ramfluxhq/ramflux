// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `profile.avatar.*` and `contact.avatar.get`. Group methods stay absent.

use base64::Engine as _;
use serde_json::{Value, json};

use super::state::{self, OwnAvatar};
use super::{object_keys, refused, revision};
use crate::SdkError;
use crate::bus::daemon::LocalBusDispatchResult;
use crate::bus::protocol::{LocalBusFrame, LocalBusFrameKind};
use crate::bus::state::LocalBusDaemonState;

const BURST: u32 = 2;
const REFILL_MS: u64 = 60_000;

pub(crate) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request
        .account_id
        .clone()
        .ok_or_else(|| refused("avatar_writer_unavailable", "no account"))?;
    let vault = crate::bus::custody_setup::primary_provider(&state.config);
    let account = state
        .accounts
        .get_mut(&account_id)
        .ok_or_else(|| SdkError::AccountNotOpen(account_id.clone()))?;
    let mutation =
        request.method == "profile.avatar.set" || request.method == "profile.avatar.remove";
    let mut body = match request.method.as_str() {
        "profile.avatar.set" => set(account, request, vault.as_ref())?,
        "profile.avatar.remove" => remove(account, request, vault.as_ref())?,
        "profile.avatar.get" => get_own(account, request)?,
        "contact.avatar.get" => get_contact(account, request)?,
        _ => {
            return Err(SdkError::LocalBus(format!(
                "unsupported local bus method: {}",
                request.method
            )));
        }
    };
    if mutation || request.method == "profile.avatar.get" {
        super::publish::after_local_commit(account).await;
        if mutation {
            body = result_body(&state::load_own(&account.client)?);
        }
    }
    let mut event = None;
    if mutation {
        let mut frame = LocalBusFrame::request(
            request.request_id.clone(),
            request.account_id.clone(),
            "profile",
            "profile.avatar.changed",
            body.clone(),
        );
        frame.kind = LocalBusFrameKind::Event;
        event = Some(frame);
    }
    Ok(LocalBusDispatchResult { response_body: body, event, owner_copy: None })
}

fn set(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
    vault: &dyn crate::custody::PrimaryVault,
) -> Result<Value, SdkError> {
    let fields = object_keys(&request.body)?;
    super::reject_unknown(fields, &["bytes_base64", "expected_revision"])?;
    let encoded = fields
        .get("bytes_base64")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("avatar_invalid_image", "bytes_base64 is required"))?;
    let bytes = decode_canonical_base64(encoded)?;
    let expected = revision(fields.get("expected_revision").unwrap_or(&Value::Null))?;
    let operation = request.operation_id.clone().unwrap_or_default();
    let request_hash = hash_request(encoded, &expected.0, expected.1);
    let current = state::load_own(&account.client)?;
    if let Some(saved) = replay(&current, &operation, &request_hash)? {
        return Ok(saved);
    }
    admit_change(&account.client)?;
    if current.seq == u64::MAX {
        return Err(refused("avatar_conflict", "avatar revision cannot advance"));
    }
    ensure_live_epoch(account, &current, &expected)?;
    let image = super::image::sanitize(&bytes)?;
    let prepared = seal(&mut account.client, &image.png)?;
    let signed = sign_current(
        account,
        vault,
        &prepared,
        &image,
        current.seq.saturating_add(1),
        &Mark { operation: &operation, request_hash: &request_hash },
    )?;
    state::save_own(&account.client, &signed)?;
    Ok(result_body(&signed))
}

fn remove(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
    vault: &dyn crate::custody::PrimaryVault,
) -> Result<Value, SdkError> {
    let fields = object_keys(&request.body)?;
    super::reject_unknown(fields, &["expected_revision"])?;
    let expected = revision(fields.get("expected_revision").unwrap_or(&Value::Null))?;
    let operation = request.operation_id.clone().unwrap_or_default();
    let request_hash = hash_request("", &expected.0, expected.1);
    let current = state::load_own(&account.client)?;
    if let Some(saved) = replay(&current, &operation, &request_hash)? {
        return Ok(saved);
    }
    if current.seq == 0 {
        return Err(refused("avatar_conflict", "there is no avatar to remove"));
    }
    if current.seq == u64::MAX {
        return Err(refused("avatar_conflict", "avatar revision cannot advance"));
    }
    ensure_live_epoch(account, &current, &expected)?;
    admit_change(&account.client)?;
    let signed = sign_tombstone(
        account,
        vault,
        current.seq.saturating_add(1),
        &Mark { operation: &operation, request_hash: &request_hash },
    )?;
    state::save_own(&account.client, &signed)?;
    Ok(result_body(&signed))
}

fn get_own(
    account: &crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<Value, SdkError> {
    let include = include_bytes(&request.body)?;
    let row = state::load_own(&account.client)?;
    let mut body = json!({
        "avatar": state::view_of(&row),
        "publication": if row.seq == 0 { "published" } else { row.publication.as_str() }
    });
    if include && !row.tombstone && !row.png_b64.is_empty() {
        body["bytes_base64"] = json!(row.png_b64);
    } else {
        body["bytes_base64"] = Value::Null;
    }
    Ok(body)
}

fn get_contact(
    account: &crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<Value, SdkError> {
    let fields = object_keys(&request.body)?;
    super::reject_unknown(fields, &["contact", "include_bytes"])?;
    let contact = fields
        .get("contact")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("avatar_not_visible", "contact is required"))?;
    if !state::accepted_contact(&account.client, contact)? {
        return Err(refused("avatar_not_visible", "avatar is not visible to this relationship"));
    }
    let include = flag(fields, "include_bytes")?;
    let Some(row) = state::load_peer(&account.client, contact)? else {
        return Ok(json!({
            "avatar": {
                "revision": {"writer_epoch": "0", "seq": "0"},
                "has_avatar": false,
                "availability": "none",
                "mime": Value::Null,
                "byte_len": 0,
                "width": 0,
                "height": 0
            },
            "bytes_base64": Value::Null
        }));
    };
    let mut body = json!({ "avatar": state::peer_view(&row) });
    if include && row.availability == "ready" && !row.png_b64.is_empty() {
        body["bytes_base64"] = json!(row.png_b64);
    } else {
        body["bytes_base64"] = Value::Null;
    }
    Ok(body)
}

fn include_bytes(body: &Value) -> Result<bool, SdkError> {
    let fields = object_keys(body)?;
    super::reject_unknown(fields, &["include_bytes"])?;
    flag(fields, "include_bytes")
}

fn flag(fields: &serde_json::Map<String, Value>, name: &str) -> Result<bool, SdkError> {
    fields
        .get(name)
        .and_then(Value::as_bool)
        .ok_or_else(|| refused("avatar_invalid_image", "include_bytes is required"))
}

struct Sealed {
    object_id: String,
    manifest_hash: String,
    nonce: String,
    key_b64: String,
    plaintext_hash: String,
}

pub(super) fn rotate_for_removed(
    account: &mut crate::bus::state::LocalBusAccountState,
    vault: &dyn crate::custody::PrimaryVault,
    peer: &str,
) -> Result<(), SdkError> {
    let current = state::load_own(&account.client)?;
    if current.tombstone
        || current.seq == 0
        || current.seq == u64::MAX
        || current.png_b64.is_empty()
    {
        return Ok(());
    }
    let png = base64::engine::general_purpose::STANDARD.decode(&current.png_b64).map_err(|_| {
        super::refused("avatar_invalid_image", "stored avatar is not canonical base64")
    })?;
    let image = super::image::sanitize(&png)?;
    let sealed = seal(&mut account.client, &image.png)?;
    let operation = format!("fence:{peer}");
    let signed = sign_current(
        account,
        vault,
        &sealed,
        &image,
        current.seq.saturating_add(1),
        &Mark { operation: &operation, request_hash: &current.request_hash },
    )?;
    state::save_own(&account.client, &signed)
}

fn seal(client: &mut crate::RamfluxClient, png: &[u8]) -> Result<Sealed, SdkError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| SdkError::CustodyRandomUnavailable)?;
    let object_id = ramflux_protocol::encode_base64url(raw);
    let prepared = client.prepare_encrypted_object(&object_id, png)?;
    let object = prepared.object();
    let sealed = Sealed {
        object_id: object.object_id.clone(),
        manifest_hash: object.manifest_hash.clone(),
        nonce: object.nonce.clone(),
        key_b64: ramflux_protocol::encode_base64url(*prepared.object_key()),
        plaintext_hash: object.plaintext_hash.clone(),
    };
    let _installed = client.commit_prepared_object_local(
        prepared,
        &object_id,
        &sealed.manifest_hash,
        crate::time::now_unix_timestamp(),
        crate::time::now_unix_timestamp(),
    )?;
    Ok(sealed)
}

struct Mark<'a> {
    operation: &'a str,
    request_hash: &'a str,
}

fn sign_current(
    account: &crate::bus::state::LocalBusAccountState,
    vault: &dyn crate::custody::PrimaryVault,
    sealed: &Sealed,
    image: &super::image::Sanitized,
    seq: u64,
    mark: &Mark<'_>,
) -> Result<OwnAvatar, SdkError> {
    let born = account
        .client
        .born_v3_account
        .as_ref()
        .ok_or_else(|| refused("avatar_writer_unavailable", "no primary account"))?;
    let certificate = &born.record().body.master_certificate;
    let epoch = certificate.body.range_index.to_string();
    let certificate_hash = ramflux_protocol::custody::object_hash(certificate).map_err(|_| {
        refused("avatar_writer_unavailable", "custody certificate cannot be hashed")
    })?;
    let digest = content_digest(&image.png);
    let byte_len =
        u32::try_from(image.png.len()).map_err(|_| refused("avatar_too_large", "length"))?;
    let body = json!({
        "owner": born.record().body.account_anchor,
        "scope": {"kind": "friends", "group_id": Value::Null},
        "revision": {"writer_epoch": epoch, "seq": seq.to_string()},
        "authority": {
            "certificate_hash": certificate_hash,
            "primary": born.record().body.master_certificate.body.primary_device_ref
        },
        "avatar": {
            "object_id": sealed.object_id,
            "manifest_hash": sealed.manifest_hash,
            "plaintext_hash": sealed.plaintext_hash,
            "nonce": sealed.nonce,
            "key": sealed.key_b64,
            "content_digest": digest,
            "byte_len": byte_len,
            "width": image.width,
            "height": image.height,
            "mime": "image/png"
        }
    });
    let canonical = ramflux_protocol::canonical_json_bytes(&body).map_err(|_| {
        refused("avatar_writer_unavailable", "author record cannot be canonicalised")
    })?;
    let signature = born.sign_avatar_author(vault, &canonical).map_err(writer_error)?;
    let signed = json!({ "body": body, "signature": signature });
    let signed_record = serde_json::to_string(&signed)
        .map_err(|_| refused("avatar_writer_unavailable", "signed record cannot be stored"))?;
    if signed_record.len() > ramflux_protocol::avatar::MAX_SIGNED_RECORD_BYTES {
        return Err(refused("avatar_too_large", "signed avatar record is too large"));
    }
    Ok(OwnAvatar {
        seq,
        writer_epoch: epoch,
        certificate_hash,
        publication: "pending".to_owned(),
        width: image.width,
        height: image.height,
        byte_len,
        png_b64: base64::engine::general_purpose::STANDARD.encode(&image.png),
        content_digest: digest,
        object_id: sealed.object_id.clone(),
        manifest_hash: sealed.manifest_hash.clone(),
        nonce: sealed.nonce.clone(),
        key_b64: sealed.key_b64.clone(),
        operation_id: mark.operation.to_owned(),
        request_hash: mark.request_hash.to_owned(),
        signed_record,
        tombstone: false,
        fanout_seq: 0,
        fanout_cursor: 0,
        storage_expires_at: 0,
    })
}

fn sign_tombstone(
    account: &crate::bus::state::LocalBusAccountState,
    vault: &dyn crate::custody::PrimaryVault,
    seq: u64,
    mark: &Mark<'_>,
) -> Result<OwnAvatar, SdkError> {
    let born = account
        .client
        .born_v3_account
        .as_ref()
        .ok_or_else(|| refused("avatar_writer_unavailable", "no primary account"))?;
    let certificate = &born.record().body.master_certificate;
    let epoch = certificate.body.range_index.to_string();
    let certificate_hash = ramflux_protocol::custody::object_hash(certificate).map_err(|_| {
        refused("avatar_writer_unavailable", "custody certificate cannot be hashed")
    })?;
    let body = json!({
        "owner": born.record().body.account_anchor,
        "scope": {"kind": "friends", "group_id": Value::Null},
        "revision": {"writer_epoch": epoch, "seq": seq.to_string()},
        "authority": {
            "certificate_hash": certificate_hash,
            "primary": certificate.body.primary_device_ref
        },
        "avatar": Value::Null
    });
    let canonical = ramflux_protocol::canonical_json_bytes(&body).map_err(|_| {
        refused("avatar_writer_unavailable", "author record cannot be canonicalised")
    })?;
    let signature = born.sign_avatar_author(vault, &canonical).map_err(writer_error)?;
    let signed_record = serde_json::to_string(&json!({ "body": body, "signature": signature }))
        .map_err(|_| refused("avatar_writer_unavailable", "signed record cannot be stored"))?;
    if signed_record.len() > ramflux_protocol::avatar::MAX_SIGNED_RECORD_BYTES {
        return Err(refused("avatar_too_large", "signed avatar record is too large"));
    }
    Ok(OwnAvatar {
        seq,
        writer_epoch: epoch,
        certificate_hash,
        publication: "pending".to_owned(),
        width: 0,
        height: 0,
        byte_len: 0,
        png_b64: String::new(),
        content_digest: String::new(),
        object_id: String::new(),
        manifest_hash: String::new(),
        nonce: String::new(),
        key_b64: String::new(),
        operation_id: mark.operation.to_owned(),
        request_hash: mark.request_hash.to_owned(),
        signed_record,
        tombstone: true,
        fanout_seq: 0,
        fanout_cursor: 0,
        storage_expires_at: 0,
    })
}

fn ensure_live_epoch(
    account: &crate::bus::state::LocalBusAccountState,
    current: &OwnAvatar,
    expected: &(String, u64),
) -> Result<(), SdkError> {
    let born = account
        .client
        .born_v3_account
        .as_ref()
        .ok_or_else(|| refused("avatar_writer_unavailable", "no primary account"))?;
    let live = born.record().body.master_certificate.body.range_index.to_string();
    if current.seq == 0 {
        if expected.0 == "0" && expected.1 == 0 {
            return Ok(());
        }
        return Err(refused("avatar_conflict", "avatar revision does not match"));
    }
    if current.writer_epoch != live {
        return Err(refused("avatar_stale_authority", "the avatar writer epoch is not current"));
    }
    if current.writer_epoch != expected.0 || current.seq != expected.1 {
        return Err(refused("avatar_conflict", "avatar revision does not match"));
    }
    Ok(())
}

fn writer_error(error: SdkError) -> SdkError {
    match error {
        SdkError::PairingCode("PrimaryRequired" | "PublicationPending") => {
            refused("avatar_writer_unavailable", "the current primary must publish the avatar")
        }
        other => other,
    }
}

fn result_body(row: &OwnAvatar) -> Value {
    json!({
        "avatar": state::view_of(row),
        "publication": if row.publication.is_empty() { "pending" } else { row.publication.as_str() }
    })
}

fn replay(
    current: &OwnAvatar,
    operation: &str,
    request_hash: &str,
) -> Result<Option<Value>, SdkError> {
    if operation.is_empty() || current.operation_id != operation {
        return Ok(None);
    }
    if current.request_hash != request_hash {
        return Err(refused(
            "avatar_operation_conflict",
            "the operation id was reused for a different avatar request",
        ));
    }
    Ok(Some(result_body(current)))
}

fn admit_change(client: &crate::RamfluxClient) -> Result<(), SdkError> {
    let now = u64::try_from(crate::time::now_unix_timestamp().saturating_mul(1000)).unwrap_or(0);
    let mut budget = state::load_budget(client)?;
    if budget.window_start_ms == 0 || now.saturating_sub(budget.window_start_ms) >= REFILL_MS {
        budget.window_start_ms = now;
        budget.used_in_window = 0;
    }
    if budget.used_in_window >= BURST {
        return Err(refused("avatar_busy", "avatar changes are limited to two per minute"));
    }
    budget.used_in_window = budget.used_in_window.saturating_add(1);
    state::save_budget(client, &budget)
}

fn decode_canonical_base64(text: &str) -> Result<Vec<u8>, SdkError> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(text).map_err(|_| {
        refused("avatar_invalid_image", "bytes_base64 is not canonical padded base64")
    })?;
    if base64::engine::general_purpose::STANDARD.encode(&bytes) != text {
        return Err(refused("avatar_invalid_image", "bytes_base64 is not canonical padded base64"));
    }
    Ok(bytes)
}

fn content_digest(png: &[u8]) -> String {
    let preimage = ramflux_protocol::avatar::content_preimage(png);
    ramflux_protocol::encode_base64url(blake3::hash(&preimage).as_bytes())
}

fn hash_request(bytes_b64: &str, epoch: &str, seq: u64) -> String {
    let material = format!("{epoch}:{seq}:{bytes_b64}");
    ramflux_protocol::encode_base64url(blake3::hash(material.as_bytes()).as_bytes())
}
