// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local bus methods for prepare and import. They do not allocate an object.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::SdkError;
use crate::bus::daemon::LocalBusDispatchResult;
use crate::bus::dispatch::{local_bus_account_mut, local_bus_ok};
use crate::bus::io::request_account_id;
use crate::bus::protocol::LocalBusFrame;

use super::codes::{
    CODE_AUTHORITY_UNAVAILABLE, CODE_DISABLED, CODE_DUPLICATE, CODE_LAYOUT_INVALID,
    CODE_SEAL_FAILED, Refusal,
};
use super::handles;
use super::meta::{CHUNK, Intent, Phase, Recipient, Row, SnapshotKind};
use super::owner_wire::decode_hex;
use super::store::Store;
use super::upload::{self, AckRecord, journal_key};
use super::{CONFIG_DIRECTORY, CONFIG_ID, enabled_value};

/// # Errors
/// Returns a stable refusal or a local-bus decode error.
pub(crate) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut crate::bus::state::LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account_mut(state, request_account_id(request)?)?;
    if request.method.starts_with("attachment.prepare.")
        && request.method != "attachment.prepare.begin"
        && let Some(id) = request.body.get("prepare_id").and_then(Value::as_str)
    {
        let store = open_store(&account.client, request_account_id(request)?)?;
        let row = store.load(id)?;
        if row.snapshot_kind != SnapshotKind::File {
            return Err(Refusal::new(super::codes::CODE_NOT_OWNER).into());
        }
        if request.method != "attachment.prepare.cancel"
            && let Recipient::Group { group_id } = &row.recipient
        {
            authorize_group_prepare(account, group_id).await?;
        }
    }
    match request.method.as_str() {
        "attachment.prepare.begin" => begin(account, request).await,
        "attachment.prepare.chunk" => chunk(account, request),
        "attachment.prepare.finish" => finish(account, request),
        "attachment.prepare.status" => status(account, request),
        "attachment.prepare.cancel" => cancel(account, request).await,
        "attachment.prepare.renew" => renew(account, request),
        "attachment.import.begin" => handles::begin(account, request).await,
        "attachment.import.status" => handles::status(account, request).await,
        "attachment.import.read" => handles::read(account, request).await,
        "attachment.import.finish" => handles::finish(account, request).await,
        "attachment.import.cancel" => handles::cancel(account, request),
        "attachment.import.export" => handles::export(&account.client, request, &|| Ok(())),
        "attachment.revoke" => revoke(account, request).await,
        "attachment.enable" => enable(account, request).await,
        _ => Err(SdkError::LocalBus(format!("unsupported local bus method: {}", request.method))),
    }
}

async fn begin(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: BeginBody = serde_json::from_value(request.body.clone())?;
    let id = request_account_id(request)?;
    ensure_headless_authority(account).await?;
    let recipient = recipient(&body)?;
    if let Recipient::Group { group_id } = &recipient {
        authority(&account.client)?;
        authorize_group_prepare(account, group_id).await?;
    }
    let store = open_store(&account.client, id)?;
    let enabled = flag(&account.client)?;
    let now = unix_now()?;
    let intent = Intent {
        account: id,
        operation_id: &body.operation_id,
        recipient,
        file_name: &body.file_name,
        mime: &body.mime,
    };
    let relative = body.path.as_deref().map(std::path::Path::new);
    let row = store.begin(intent, enabled, now, relative)?;
    Ok(local_bus_ok(json!({
        "prepare_id": row.prepare_id,
        "generation": row.generation,
        "max_chunk": CHUNK,
        "expires_at": row.expires_at,
        "state": phase_name(&row.phase),
        "accepted_through": row.accepted_through,
        "plaintext_length": row.plaintext_length,
        "plaintext_digest": row.plaintext_digest.map(|digest| super::owner_wire::encode_hex(&digest)),
    })))
}

fn chunk(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: ChunkBody = serde_json::from_value(request.body.clone())?;
    let store = open_store(&account.client, request_account_id(request)?)?;
    let bytes = ramflux_protocol::decode_base64url(&body.data_base64)
        .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let row = store.chunk(&body.prepare_id, body.generation, body.offset, &bytes, unix_now()?)?;
    Ok(local_bus_ok(progress(&row)))
}

fn finish(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: FinishBody = serde_json::from_value(request.body.clone())?;
    let store = open_store(&account.client, request_account_id(request)?)?;
    let digest =
        decode_hex(&body.plaintext_digest).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    if body.voice_note == Some(false) && body.waveform.is_some() {
        return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
    }
    let (width, height) = if body.width == Some(0) && body.height == Some(0) {
        (None, None)
    } else {
        (body.width, body.height)
    };
    let row = store.finish(
        &body.prepare_id,
        body.generation,
        body.plaintext_length,
        super::metadata::Finished {
            digest,
            metadata: super::metadata::Metadata {
                width,
                height,
                duration_ms: body.duration_ms.filter(|ms| *ms > 0),
                animated: body.animated,
                voice_note: body.voice_note.filter(|flag| *flag),
                waveform: body.waveform,
            },
            thumbnail: body.thumbnail.map(super::thumbnail::Input::decode).transpose()?,
        },
        unix_now()?,
    )?;
    Ok(local_bus_ok(progress(&row)))
}

fn status(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: IdBody = serde_json::from_value(request.body.clone())?;
    let store = open_store(&account.client, request_account_id(request)?)?;
    let row = store.status(&body.prepare_id)?;
    let mut response = progress(&row);
    response["message_id"] = json!(
        super::send_reconcile::message_for_prepare(&account.client, &body.prepare_id,)?
            .or(row.message_id)
    );
    response["retirement_state"] = if matches!(row.phase, Phase::Cleaning | Phase::Fenced) {
        let now = unix_now()?;
        match super::retire::with_ctx(account, |ctx| {
            super::retire::cancelled::state(ctx, &body.prepare_id, now)
        }) {
            Ok(state) => json!(state),
            Err(SdkError::NetworkingPending) => json!("retirement_pending"),
            Err(error) => return Err(error),
        }
    } else {
        Value::Null
    };
    Ok(local_bus_ok(response))
}

async fn cancel(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: CancelBody = serde_json::from_value(request.body.clone())?;
    let store = open_store(&account.client, request_account_id(request)?)?;
    let before = store.load(&body.prepare_id)?;
    phase_guard(&before.phase, body.expected_phase.as_deref())?;
    if let Recipient::Group { group_id } = &before.recipient {
        if before.generation != body.generation {
            return Err(Refusal::new(CODE_DUPLICATE).into());
        }
        super::group_journal::cancel_prepare(&account.client, group_id, &body.prepare_id)?;
        let row = store.cancel(&body.prepare_id, body.generation)?;
        if let Err(error) = super::group_cleanup::sweep(account).await {
            tracing::warn!(%error, "group attachment cleanup deferred");
        }
        return Ok(local_bus_ok(progress(&row)));
    }
    super::retire::cancelled::request(&account.client, &before, body.generation)?;
    let row = store.cancel(&body.prepare_id, body.generation)?;
    let operation = row.operation_id.clone();
    super::send_journal::retire_intent(&account.client, &operation, |prepare| {
        match store.load(prepare) {
            Ok(row) => Ok(row.retired || matches!(row.phase, Phase::Fenced | Phase::Cleaning)),
            Err(error) => Err(error.into()),
        }
    })?;
    let mut retirement_state = "retirement_pending";
    // Every phase, including Admitted and a repeated Cleaning cancellation, resumes the
    // durable intent. A missing authority never loses that intent or implies remote erasure.
    if let Ok(pin) = authority(&account.client) {
        {
            let source = super::retire::Source {
                authority: &pin.source,
                generation: pin.generation,
                public_key: &pin.public_key,
            };
            let now = unix_now()?;
            super::retire::with_ctx(account, |ctx| {
                super::retire::cancel_registered(ctx, None, &body.prepare_id, &source, now)
            })?;
            if let Ok(plane) = plane_for(account) {
                let _ = super::hooks::deliver_pending(account, plane, &pin).await;
            }
            retirement_state = super::retire::with_ctx(account, |ctx| {
                super::retire::cancelled::state(ctx, &body.prepare_id, now)
            })?;
        }
    }
    let mut response = progress(&row);
    response["retirement_state"] = json!(retirement_state);
    response["message_id"] = json!(
        super::send_reconcile::message_for_prepare(&account.client, &body.prepare_id)?
            .or(row.message_id)
    );
    Ok(local_bus_ok(response))
}

async fn revoke(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: MessageBody = serde_json::from_value(request.body.clone())?;
    if body.message_id.is_empty() || body.message_id.len() > 256 {
        return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
    }
    let pin = authority(&account.client)?;
    let now = unix_now()?;
    super::retire::with_ctx(account, |ctx| {
        super::retire::revoke_local(ctx, &body.message_id, now)
    })?;
    // Delivery runs on workers; an unreachable relay leaves the retirement queued and the
    // answer `retirement_pending`.
    if let Ok(plane) = plane_for(account) {
        let _ = super::hooks::deliver_pending(account, plane, &pin).await;
    }
    let state = super::retire::with_ctx(account, |ctx| {
        super::retire::revoke_state_of(ctx, &body.message_id)
    })?;
    Ok(local_bus_ok(json!({ "message_id": body.message_id, "state": state })))
}

/// Turns the feature on for this account by pinning one source authority. With `from_node`
/// the pin is read from the home relay through the gateway; otherwise the caller supplies
/// source, generation and the 64-hex public key. The pin is explicit account state: nothing
/// else ever writes it, and a later pin must equal it.
async fn enable(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: EnableBody = serde_json::from_value(request.body.clone())?;
    let row = if body.from_node {
        let reply = node_authority(account).await?;
        let key = ramflux_protocol::decode_base64url(&reply.signing_public_key)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(|| SdkError::from(Refusal::new(CODE_AUTHORITY_UNAVAILABLE)))?;
        json!({
            "enabled": true,
            "source": reply.source,
            "authority_generation": reply.generation,
            "authority_public_key": super::owner_wire::encode_hex(&key),
            "home_node_id": reply.home_node_id,
        })
    } else {
        let key = decode_hex(body.public_key_hex.as_deref().unwrap_or_default())
            .map_err(|_| Refusal::new(CODE_AUTHORITY_UNAVAILABLE))?;
        json!({
            "enabled": true,
            "source": body.source.unwrap_or_default(),
            "authority_generation": body.generation.unwrap_or(0),
            "authority_public_key": super::owner_wire::encode_hex(&key),
            "home_node_id": body.home_node_id.unwrap_or_default(),
        })
    };
    let db = account.client.account_db()?;
    if let Some(existing) = db.client_record(CONFIG_DIRECTORY, CONFIG_ID)?
        && enabled_value(Some(&existing))
        && existing != row
    {
        return Err(Refusal::new(CODE_DUPLICATE).into());
    }
    db.persist_client_record(CONFIG_DIRECTORY, CONFIG_ID, &row)?;
    Ok(local_bus_ok(json!({
        "enabled": true,
        "source": row["source"],
        "authority_generation": row["authority_generation"],
    })))
}

pub(crate) async fn ensure_headless_authority(
    account: &mut crate::bus::state::LocalBusAccountState,
) -> Result<(), SdkError> {
    if account.client.born_v3_account.as_ref().is_none_or(|born| {
        born.record().body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi
    }) {
        return Ok(());
    }
    if flag(&account.client)? {
        return Ok(());
    }
    let reply = node_authority(account).await?;
    let key = ramflux_protocol::decode_base64url(&reply.signing_public_key)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| SdkError::from(Refusal::new(CODE_AUTHORITY_UNAVAILABLE)))?;
    let row = json!({
        "enabled": true,
        "source": reply.source,
        "authority_generation": reply.generation,
        "authority_public_key": super::owner_wire::encode_hex(&key),
        "home_node_id": reply.home_node_id,
    });
    account.client.account_db()?.persist_client_record(CONFIG_DIRECTORY, CONFIG_ID, &row)?;
    Ok(())
}

async fn node_authority(
    account: &mut crate::bus::state::LocalBusAccountState,
) -> Result<ramflux_protocol::attachment_wire::AttachmentAuthorityReply, SdkError> {
    let bytes = if let Some(plane) = account.client.attachment_plane.clone() {
        tokio::task::spawn_blocking(move || plane.authority())
            .await
            .map_err(|_| SdkError::from(Refusal::new(CODE_AUTHORITY_UNAVAILABLE)))??
    } else {
        crate::bus::attachment_plane::authority(account).await?
    };
    serde_json::from_slice(&bytes)
        .map_err(|_| SdkError::from(Refusal::new(CODE_AUTHORITY_UNAVAILABLE)))
}

fn renew(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: GenerationBody = serde_json::from_value(request.body.clone())?;
    let store = open_store(&account.client, request_account_id(request)?)?;
    Ok(local_bus_ok(progress(&store.renew(&body.prepare_id, body.generation, unix_now()?)?)))
}

/// The unlocked account's own data directory: the folder that holds its database.
/// # Errors
/// Returns `AccountDbNotUnlocked` when no database is open.
pub(crate) fn account_dir(client: &crate::RamfluxClient) -> Result<std::path::PathBuf, SdkError> {
    client
        .account_db()?
        .path
        .parent()
        .map(std::path::Path::to_path_buf)
        .ok_or(SdkError::AccountDbNotUnlocked)
}

pub(crate) fn open_store(
    client: &crate::RamfluxClient,
    account_id: &str,
) -> Result<Store, SdkError> {
    let root = account_dir(client)?;
    let secret = client.vault_secret_source()?.vault_secret(account_id)?;
    let store = Store::open(&root, account_id, secret)?;
    store.recover_once(unix_now()?)?;
    Ok(store)
}

pub(crate) fn flag(client: &crate::RamfluxClient) -> Result<bool, SdkError> {
    let row = client.account_db()?.client_record(CONFIG_DIRECTORY, CONFIG_ID)?;
    Ok(enabled_value(row.as_ref()))
}

/// Source pin stored on the account. Absent fields are `authority_unavailable`.
pub(crate) struct AuthorityPin {
    pub source: String,
    pub generation: u64,
    pub public_key: [u8; 32],
    pub home: String,
}

/// # Errors
/// Returns `authority_unavailable` when the feature record has no source pin.
pub(crate) fn authority(client: &crate::RamfluxClient) -> Result<AuthorityPin, SdkError> {
    let row = client
        .account_db()?
        .client_record(CONFIG_DIRECTORY, CONFIG_ID)?
        .ok_or_else(|| SdkError::from(Refusal::new(CODE_AUTHORITY_UNAVAILABLE)))?;
    if !enabled_value(Some(&row)) {
        return Err(Refusal::new(CODE_DISABLED).into());
    }
    let source = text(&row, "source")?;
    let generation = row
        .get("authority_generation")
        .and_then(Value::as_u64)
        .ok_or_else(|| SdkError::from(Refusal::new(CODE_AUTHORITY_UNAVAILABLE)))?;
    let public_key = decode_hex(&text(&row, "authority_public_key")?)
        .map_err(|_| Refusal::new(CODE_AUTHORITY_UNAVAILABLE))?;
    let home = match row.get("home_node_id").and_then(Value::as_str) {
        Some(home) if !home.is_empty() => home.to_owned(),
        _ => source.clone(),
    };
    Ok(AuthorityPin { source, generation, public_key, home })
}

fn text(row: &Value, field: &str) -> Result<String, SdkError> {
    row.get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| SdkError::from(Refusal::new(CODE_AUTHORITY_UNAVAILABLE)))
}

/// The production plane rides the account's live gateway session; a test installs its own.
/// # Errors
/// Returns `authority_unavailable` when no plane and no live connection exist.
pub(crate) fn plane_for(
    account: &crate::bus::state::LocalBusAccountState,
) -> Result<std::sync::Arc<dyn super::plane::Plane>, SdkError> {
    if let Some(plane) = account.client.attachment_plane.clone() {
        return Ok(plane);
    }
    let handle = account.connection.clone().ok_or_else(|| {
        super::because(CODE_AUTHORITY_UNAVAILABLE, "the account has no live gateway connection")
    })?;
    let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
        super::because(CODE_AUTHORITY_UNAVAILABLE, "the attachment plane has no async runtime")
    })?;
    Ok(std::sync::Arc::new(crate::bus::attachment_plane::GatewayPlane::new(handle, runtime)))
}

pub(crate) fn unix_now() -> Result<u64, SdkError> {
    u64::try_from(crate::time::now_unix_timestamp()).map_err(|_| SdkError::LocalBus("clock".into()))
}

fn recipient(body: &BeginBody) -> Result<Recipient, Refusal> {
    match body.kind.as_str() {
        "dm" if !body.peer.is_empty() && body.group_id.is_none() => {
            Ok(Recipient::Dm { peer: body.peer.clone() })
        }
        "notepad" if body.group_id.is_none() => Ok(Recipient::Dm {
            peer: if body.peer.is_empty() { "notepad".to_owned() } else { body.peer.clone() },
        }),
        "group" if body.peer.is_empty() => {
            let text = body.group_id.as_deref().ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
            let id =
                crate::mls::group::parse_id(text).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
            Ok(Recipient::Group { group_id: crate::mls::group::b64_id(&id) })
        }
        _ => Err(Refusal::new(CODE_LAYOUT_INVALID)),
    }
}

async fn authorize_group_prepare(
    account: &crate::bus::state::LocalBusAccountState,
    group_id: &str,
) -> Result<(), SdkError> {
    let id = crate::mls::group::parse_id(group_id)?;
    let now_ms = crate::push_keyset::unix_millis_now().ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let engine = crate::mls::group::GroupEngine::new(&account.client, runtime);
    let admitted = engine.require_media_member(&id, now_ms).await;
    crate::mls::group::journal_events(&account.client, &engine.take_events())?;
    admitted.map(|_| ()).map_err(crate::bus::dispatch::group::bus_error)
}

fn progress(row: &Row) -> Value {
    json!({
        "prepare_id": row.prepare_id,
        "generation": row.generation,
        "state": phase_name(&row.phase),
        "accepted_through": row.accepted_through,
        "plaintext_length": row.plaintext_length,
        "expires_at": row.expires_at,
    })
}

pub(crate) fn phase_name(phase: &super::meta::Phase) -> &'static str {
    use super::meta::Phase::{
        Accepted, Accepting, Admitted, Bound, Cleaning, Committed, Fenced, Granted, Reserved,
        Sealing, Uploading,
    };
    match phase {
        Accepting => "accepting",
        Accepted => "accepted",
        Reserved => "reserved",
        Sealing => "sealing",
        Bound => "bound",
        Uploading => "uploading",
        Committed => "committed",
        Granted => "granted",
        Admitted => "admitted",
        Cleaning => "cleaning",
        Fenced => "fenced",
    }
}

#[derive(Deserialize)]
struct EnableBody {
    #[serde(default)]
    from_node: bool,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    generation: Option<u64>,
    #[serde(default)]
    public_key_hex: Option<String>,
    #[serde(default)]
    home_node_id: Option<String>,
}

#[derive(Deserialize)]
struct BeginBody {
    operation_id: String,
    kind: String,
    #[serde(default)]
    peer: String,
    #[serde(default)]
    group_id: Option<String>,
    file_name: String,
    mime: String,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Deserialize)]
struct ChunkBody {
    prepare_id: String,
    generation: u64,
    offset: u64,
    data_base64: String,
}

#[derive(Deserialize)]
struct FinishBody {
    prepare_id: String,
    generation: u64,
    plaintext_length: u64,
    plaintext_digest: String,
    thumbnail: Option<super::thumbnail::Input>,
    width: Option<u32>,
    height: Option<u32>,
    #[serde(default, deserialize_with = "super::metadata::duration::deserialize")]
    duration_ms: Option<u64>,
    animated: Option<bool>,
    #[serde(default)]
    voice_note: Option<bool>,
    #[serde(default, deserialize_with = "super::metadata::waveform::deserialize")]
    waveform: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct IdBody {
    prepare_id: String,
}

#[derive(Deserialize)]
struct GenerationBody {
    prepare_id: String,
    generation: u64,
}

#[derive(Deserialize)]
struct CancelBody {
    prepare_id: String,
    generation: u64,
    #[serde(default)]
    expected_phase: Option<String>,
}

/// Refuses when `expected_phase` is set and the row is in another phase.
/// A mismatch writes nothing. Absent means the caller did not ask for the check.
fn phase_guard(phase: &Phase, expected: Option<&str>) -> Result<(), SdkError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let current = phase_name(phase);
    if expected == current {
        return Ok(());
    }
    Err(SdkError::LocalBusRefused {
        code: "phase_changed".into(),
        message: "prepare phase changed".into(),
        body: Box::new(json!({"code":"phase_changed","current": current})),
    })
}

#[derive(Deserialize)]
struct MessageBody {
    message_id: String,
}

/// Page size of the download part of `attachment.transfer.list`: default 64, at most 128.
const LIST_DEFAULT: u32 = 64;
const LIST_MAX: u32 = 128;

/// `attachment.transfer.list` as a reader: running uploads in this process, merged with the
/// pending sends that the durable rows and the encrypted account-DB ACK journal still hold, and
/// one bounded page of the durable download records. Readers run beside the account actor, so
/// the list answers while a transfer is in flight.
/// # Errors
/// Returns a local-bus error when the request is malformed or the account store cannot open.
pub(crate) fn transfer_list(
    client: &crate::RamfluxClient,
    request: &LocalBusFrame,
) -> Result<Value, SdkError> {
    let account = request_account_id(request)?;
    let limit = request
        .body
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(LIST_DEFAULT)
        .clamp(1, LIST_MAX);
    let cursor = request.body.get("cursor").and_then(Value::as_str).unwrap_or("");
    let root = account_dir(client)?;
    // The reader thread has no vault secret; the listing never unseals, so it reads without one.
    let store = Store::open_reader(&root, account)?;
    let db = client.account_db()?;
    let mut durable = Vec::new();
    for mut row in store.pending_rows()? {
        if row.snapshot_kind != SnapshotKind::File {
            continue;
        }
        let Some(upload) = row.upload_id else { continue };
        let acks = db
            .load_actor_state::<AckRecord>(&journal_key(&row.prepare_id, upload))
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        row.upload_acks = acks.map_or_else(Vec::new, |record| record.acks);
        durable.push(super::transfer::Snapshot {
            prepare_id: row.prepare_id.clone(),
            paused: false,
            total_bytes: upload::ciphertext_total(&row)?,
            unique_bytes: upload::ack_unique(&row)?,
        });
    }
    let mut transfers: Vec<Value> = super::transfer::listed(account, durable)
        .into_iter()
        .filter(|row| {
            store.load(&row.prepare_id).is_ok_and(|row| row.snapshot_kind == SnapshotKind::File)
        })
        .map(|row| {
            json!({
                "transfer_id": row.prepare_id,
                "prepare_id": row.prepare_id,
                "direction": "upload",
                "paused": row.paused,
                "total_bytes": row.total_bytes,
                "unique_bytes": row.unique_bytes,
            })
        })
        .collect();
    let (downloads, next_cursor) = download_page(db, cursor, limit)?;
    transfers.extend(downloads);
    Ok(json!({ "transfers": transfers, "next_cursor": next_cursor }))
}

/// One page of the durable download records, in key order, after `cursor`. Finished records are
/// released and not listed. `next_cursor` is set when the page is full.
fn download_page(
    db: &ramflux_storage::AccountDb,
    cursor: &str,
    limit: u32,
) -> Result<(Vec<Value>, Option<String>), SdkError> {
    if !cursor.is_empty() && !cursor.starts_with(super::import_journal::RECORD_PREFIX) {
        return Err(SdkError::LocalBus("cursor is not a transfer list cursor".into()));
    }
    let keys = db
        .actor_state_key_page_after(super::import_journal::RECORD_PREFIX, cursor, limit)
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let full = u32::try_from(keys.len()).is_ok_and(|len| len == limit);
    let next = full.then(|| keys.last().cloned()).flatten();
    let mut rows = Vec::new();
    for key in keys {
        let stored =
            db.load_actor_state::<AckRecord>(&key).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let Some(stored) = stored else { continue };
        let record = super::import_journal::decode(&stored.acks)?;
        if record.phase == super::import_journal::ImportPhase::Finished {
            continue;
        }
        let total = super::import_journal::ciphertext_total(&record);
        let verified = super::import_journal::verified_bytes(&record);
        rows.push(json!({
            "transfer_id": record.import_id,
            "import_id": record.import_id,
            "message_id": record.message_id,
            "index": record.index,
            "operation_id": record.operation_id,
            "direction": "download",
            "generation": record.generation,
            "phase": record.phase.wire(),
            "paused": super::handles::download_paused(&record.import_id),
            "total_bytes": total,
            "unique_bytes": verified,
            "verified_bytes": verified,
            "plaintext_length": record.plaintext_length,
            "expires_at": record.expires_at,
        }));
    }
    Ok((rows, next))
}

/// Transfer control of this process's running uploads. Served beside the account actor, so it
/// answers while an upload holds that actor; it never waits on the upload itself.
/// # Errors
/// Returns a local-bus error for a missing or oversized `prepare_id`. A resume whose worker has
/// already left is success; the account actor starts that operation again.
pub(crate) fn transfer_body(request: &LocalBusFrame) -> Result<Value, SdkError> {
    let account = request_account_id(request)?;
    match request.method.as_str() {
        "attachment.transfer.pause" | "attachment.transfer.resume"
            if request.body.get("import_id").is_some() =>
        {
            // A download is named by its import id and generation; the worker holds its relay reads.
            let import_id = request
                .body
                .get("import_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty() && id.len() <= 256)
                .ok_or_else(|| {
                    SdkError::LocalBus("import_id must contain 1 to 256 bytes".into())
                })?;
            let generation =
                request.body.get("generation").and_then(Value::as_u64).ok_or_else(|| {
                    SdkError::LocalBus("generation must be an unsigned integer".into())
                })?;
            let paused = request.method == "attachment.transfer.pause";
            super::handles::set_download_paused(account, import_id, generation, paused)
        }
        "attachment.transfer.pause" | "attachment.transfer.resume" => {
            let prepare = request
                .body
                .get("prepare_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty() && id.len() <= 256)
                .ok_or_else(|| {
                    SdkError::LocalBus("prepare_id must contain 1 to 256 bytes".into())
                })?;
            let paused = request.method == "attachment.transfer.pause";
            super::transfer::set_paused(account, prepare, paused)?;
            Ok(json!({ "prepare_id": prepare, "paused": paused }))
        }
        other => Err(SdkError::LocalBus(format!("unsupported local bus method: {other}"))),
    }
}

#[cfg(test)]
mod cancel_phase_tests {
    use super::*;

    fn committed_store() -> (tempfile::TempDir, Store, Row) {
        let root = tempfile::tempdir().expect("test: dir");
        let store = Store::open(root.path(), "acct", [4_u8; 32]).expect("test: open");
        let intent = Intent {
            account: "acct",
            operation_id: "op",
            recipient: Recipient::Dm { peer: "peer".into() },
            file_name: "note.bin",
            mime: "application/octet-stream",
        };
        let mut row = Row::fresh_with_kind(
            intent,
            "prep-1".into(),
            1,
            crate::attachment_send::SnapshotKind::File,
        );
        row.phase = Phase::Committed;
        std::fs::create_dir_all(store.dir(&row.prepare_id)).expect("test: prepare dir");
        store.save(&row).expect("test: save");
        (root, store, row)
    }

    fn meta_bytes(store: &Store, prepare_id: &str) -> Vec<u8> {
        std::fs::read(store.dir(prepare_id).join("meta.json")).expect("test: read meta")
    }

    #[test]
    fn expected_phase_mismatch_refuses_and_writes_nothing() {
        let (_root, store, row) = committed_store();
        let before = meta_bytes(&store, &row.prepare_id);
        let error = phase_guard(&row.phase, Some("granted")).expect_err("test: mismatch");
        let SdkError::LocalBusRefused { code, body, .. } = error else {
            panic!("test: phase_changed refusal");
        };
        assert_eq!(code, "phase_changed");
        assert_eq!(body["current"], "committed");
        assert_eq!(meta_bytes(&store, &row.prepare_id), before, "mismatch must not write");
        assert_eq!(store.load(&row.prepare_id).expect("test: load").phase, Phase::Committed);
    }

    #[test]
    fn expected_phase_match_cancels_and_keeps_cleaning() {
        let (_root, store, mut row) = committed_store();
        row.phase = Phase::Cleaning;
        store.save(&row).expect("test: save cleaning");
        phase_guard(&row.phase, Some("cleaning")).expect("test: matching phase");
        let cancelled = store.cancel(&row.prepare_id, row.generation).expect("test: cancel");
        assert_eq!(cancelled.phase, Phase::Cleaning);
        assert_eq!(store.load(&row.prepare_id).expect("test: reload").phase, Phase::Cleaning);
    }
}
