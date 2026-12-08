// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Debug-feature-only observations. Public replies contain metadata and digests, never keys.

use std::collections::BTreeSet;

use ramflux_mls::MemberSummary;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::SdkError;
use crate::gateway::access::MlsFrameAccess;
use crate::mls::order::{ConvStore, Scope};
use crate::mls::{MlsRuntime, SqlMlsKv};
use crate::prelude::{LocalBusAccountState, RamfluxClient};

const SCOPE_PREFIX: &str = "mls-scope/";
const DEBUG_GROUPS: &str = "mls-debug-observe/groups";
const LAST_DAILY: &str = "mls-daemon/last-daily";
const MAX_GROUPS: usize = 256;
const MAX_INDEX_BYTES: u64 = 128 * 1024;

fn fail(detail: &str) -> SdkError {
    SdkError::Mls { code: "debug_observation", detail: detail.to_owned() }
}

fn text<'a>(body: &'a Value, name: &str) -> Result<&'a str, SdkError> {
    body.get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| fail(&format!("missing {name}")))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn members(rows: &[MemberSummary]) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            json!({
                "leaf": row.leaf, "device_id": row.device_id,
                "anchor": row.root_commitment, "ai_flag": row.ai_flag, "revoked": row.revoked,
            })
        })
        .collect()
}

/// The one feature-gated observation bus method. This never runs from a release build.
pub(super) async fn dispatch(
    account: &mut LocalBusAccountState,
    body: &Value,
) -> Result<Value, SdkError> {
    let mut value = match text(body, "action")? {
        "capabilities" => Ok(
            json!({"actions":["scope","inventory","epoch_key_pairs","key_packages","daily","snapshot","inbox_drain","recovery_barrier","network_changed"]}),
        ),
        "inbox_drain" => {
            let gate = account.client.inbox_drain.get();
            Ok(
                json!({"generation":gate.generation(),"allows_ephemeral":gate.allows_ephemeral(gate.generation()),"typing_dropped":gate.typing_dropped()}),
            )
        }
        "scope" => scope(&account.client, body),
        "recovery_barrier" => {
            let scope = scope_id(&account.client, body)?;
            super::submit_barrier::arm_recovery(
                &account.client,
                &scope,
                std::path::PathBuf::from(text(body, "socket_path")?),
            )?;
            Ok(json!({"armed":true}))
        }
        "network_changed" => {
            let key = crate::NetworkKey::from_host_label(text(body, "label")?.as_bytes());
            crate::NetworkMonitor::new().on_network_changed(crate::NetworkChangeKind::Changed(key));
            Ok(json!({"reported":true}))
        }
        "inventory" => inventory(&account.client),
        "epoch_key_pairs" => epoch_key_pairs(&account.client, body),
        "key_packages" => key_packages(account).await,
        "daily" => daily(&account.client, body),
        "snapshot" => records::snapshot(&account.client, body),
        other => Err(fail(&format!("unknown observation action {other}"))),
    }?;
    value
        .as_object_mut()
        .ok_or_else(|| fail("observation response must be an object"))?
        .insert("schema".to_owned(), json!("ramflux.mls.debug-observe.v1"));
    Ok(value)
}

fn scope_id(client: &RamfluxClient, body: &Value) -> Result<Vec<u8>, SdkError> {
    if body.get("kind").and_then(Value::as_str) == Some("self") {
        return Ok(Scope::own(&client.own_account_anchor()?).conversation_id);
    }
    let conversation = text(body, "conversation_id")?;
    if !conversation.starts_with("dm:") || conversation.len() > 128 {
        return Err(fail("expected a bounded dm: conversation or kind=self"));
    }
    Ok(conversation.as_bytes().to_vec())
}

fn scope(client: &RamfluxClient, body: &Value) -> Result<Value, SdkError> {
    let id = scope_id(client, body)?;
    let kv = SqlMlsKv::new(client.account_db()?.mls_kv());
    let Some(state) = ConvStore::new(&kv).get(&id)? else {
        return Ok(json!({"state":"absent", "scope_id_hex":hex(&id)}));
    };
    let runtime = MlsRuntime::open(client)?;
    let status = runtime.mls().status(&state.group_id)?;
    Ok(json!({
        "state":"joined", "scope_id_hex":hex(&id), "group_id_hex":hex(&state.group_id),
        "epoch":status.epoch, "log_seq":state.log_seq, "generation":if state.generations_epoch==status.epoch {state.generations} else {0},
        "kind":status.kind.as_str(), "members":members(&status.members),
        "old_group_ids":state.old.iter().map(|row|hex(&row.group_id)).collect::<Vec<_>>(),
        "removed":state.removed,
    }))
}

async fn key_packages(account: &mut LocalBusAccountState) -> Result<Value, SdkError> {
    let mut engine = account.session_client().await?;
    let result = engine.key_package_status().await;
    account.apply_session_metadata(engine);
    let status = result?;
    Ok(
        json!({"one_time_left":status.one_time, "last_resort":status.last_resort, "top_up":status.top_up}),
    )
}

#[derive(Deserialize, Serialize)]
struct DailyMarker {
    at: i64,
    expires_at: i64,
}

fn daily(client: &RamfluxClient, body: &Value) -> Result<Value, SdkError> {
    let now = crate::time::now_unix_timestamp();
    if let Some(age) = body.get("age_s") {
        let age = age
            .as_u64()
            .filter(|age| *age <= 2 * 86_400)
            .ok_or_else(|| fail("daily age_s must be 0..172800"))?;
        let age = i64::try_from(age).map_err(|_| fail("daily age conversion"))?;
        let at = now.checked_sub(age).ok_or_else(|| fail("daily timestamp underflow"))?;
        client.account_db()?.persist_actor_state(
            LAST_DAILY,
            &DailyMarker { at, expires_at: now.saturating_add(30 * 86_400) },
        )?;
    }
    let marker = client.account_db()?.load_actor_state::<DailyMarker>(LAST_DAILY)?;
    Ok(json!({"last_daily_at":marker.map(|marker|marker.at), "now":now}))
}

#[derive(Default, Deserialize, Serialize)]
struct DebugGroups {
    ids: Vec<Vec<u8>>,
}

fn debug_groups(client: &RamfluxClient) -> Result<DebugGroups, SdkError> {
    if client.account_db()?.actor_state_usage(DEBUG_GROUPS)?.1 > MAX_INDEX_BYTES {
        return Err(fail("debug group index byte limit"));
    }
    let index =
        client.account_db()?.load_actor_state::<DebugGroups>(DEBUG_GROUPS)?.unwrap_or_default();
    if index.ids.len() > MAX_GROUPS {
        return Err(fail("debug group index count limit"));
    }
    Ok(index)
}

/// Record a group installed by a debug create/join, including an unexpected accepted tamper.
pub(super) fn installed(client: &RamfluxClient, gid: &[u8]) -> Result<(), SdkError> {
    let mut index = debug_groups(client)?;
    if index.ids.iter().any(|old| old == gid) {
        return Ok(());
    }
    if index.ids.len() == MAX_GROUPS || gid.is_empty() || gid.len() > 64 {
        return Err(fail("debug group index full or invalid group id"));
    }
    index.ids.push(gid.to_vec());
    client.account_db()?.persist_actor_state(DEBUG_GROUPS, &index)?;
    Ok(())
}

/// Which epochs of one group still hold this device's `EpochKeyPairs` row: epoch numbers and value
/// sizes only. While the group is present it also reports its epoch and own leaf.
fn epoch_key_pairs(client: &RamfluxClient, body: &Value) -> Result<Value, SdkError> {
    let digits = text(body, "group_id_hex")?;
    if digits.len() != 64 {
        return Err(fail("group_id_hex must be 32 bytes"));
    }
    let group_id = digits
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair).ok().and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(|| fail("group_id_hex is not hex"))?;
    let runtime = MlsRuntime::open(client)?;
    let status = match runtime.mls().status(&group_id) {
        Ok(status) => Some((status.epoch, status.own_leaf)),
        Err(error) if error.code() == "not_found" => None,
        Err(error) => return Err(error.into()),
    };
    let leaf = match (body.get("leaf").and_then(Value::as_u64), status) {
        (Some(leaf), _) => u32::try_from(leaf).map_err(|_| fail("leaf out of range"))?,
        (None, Some((_, own))) => own,
        (None, None) => return Err(fail("leaf is required once the group is gone")),
    };
    let from = body.get("epoch_from").and_then(Value::as_u64).unwrap_or(0);
    let to = body.get("epoch_to").and_then(Value::as_u64).unwrap_or(from);
    if to < from || to - from > 64 {
        return Err(fail("epoch range must be 0..=64 epochs"));
    }
    let kv = SqlMlsKv::new(client.account_db()?.mls_kv());
    let mut rows = Vec::new();
    for epoch in from..=to {
        let (label, key) = ramflux_mls::epoch_key_pairs_row(&group_id, epoch, leaf)
            .map_err(|error| fail(&error.to_string()))?;
        let bytes = ramflux_mls::MlsKv::get(&kv, label, &key)
            .map_err(|error| fail(&error.to_string()))?
            .map(|value| value.len());
        rows.push(json!({"epoch":epoch, "present":bytes.is_some(), "bytes":bytes.unwrap_or(0)}));
    }
    Ok(json!({
        "label":"EpochKeyPairs", "group_present":status.is_some(),
        "epoch":status.map(|(epoch, _)| epoch), "own_leaf":status.map(|(_, own)| own),
        "leaf":leaf, "rows":rows,
    }))
}

fn inventory(client: &RamfluxClient) -> Result<Value, SdkError> {
    let db = client.account_db()?;
    if db.actor_state_usage(SCOPE_PREFIX)?.1 > MAX_INDEX_BYTES {
        return Err(fail("scope inventory byte limit"));
    }
    let scopes = db.actor_state_key_page(SCOPE_PREFIX, 257)?;
    if scopes.len() > MAX_GROUPS {
        return Err(fail("scope inventory limit"));
    }
    let mut groups: BTreeSet<Vec<u8>> = debug_groups(client)?.ids.into_iter().collect();
    let kv = SqlMlsKv::new(db.mls_kv());
    let store = ConvStore::new(&kv);
    let mut scope_kinds = Vec::new();
    for key in scopes {
        let Some(row) = db.load_actor_state::<Value>(&key)? else { continue };
        scope_kinds
            .push(json!({"kind":row.get("kind"),"unconsented":row.get("unconsented").is_some()}));
        let id = match row.get("kind").and_then(Value::as_str) {
            Some("self") => Scope::own(&client.own_account_anchor()?).conversation_id,
            Some("dm") => {
                let roots = row
                    .get("anchors")
                    .and_then(Value::as_array)
                    .ok_or_else(|| fail("scope anchors absent"))?;
                let first = roots
                    .first()
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("first root absent"))?;
                let second = roots
                    .get(1)
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("second root absent"))?;
                Scope::dm(first, second)?.conversation_id
            }
            _ => return Err(fail("unexpected scope kind")),
        };
        if let Some(state) = store.get(&id)? {
            groups.insert(state.group_id);
            groups.extend(state.old.into_iter().map(|old| old.group_id));
        }
        if groups.len() > MAX_GROUPS {
            return Err(fail("joined group inventory limit"));
        }
    }
    let runtime = MlsRuntime::open(client)?;
    let mut rows = Vec::new();
    for gid in groups {
        match runtime.mls().status(&gid) {
            Ok(status) => rows.push(json!({"group_id_hex":hex(&gid), "kind":status.kind.as_str(), "epoch":status.epoch})),
            Err(error) if error.code()=="not_found" => {}
            Err(error) => return Err(error.into()),
        }
    }
    let admission_rows = db.actor_state_keys("mls-admission/")?.len();
    Ok(json!({"groups":rows, "scope_rows":scope_kinds, "admission_rows":admission_rows}))
}

mod records {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{LazyLock, Mutex};

    use ramflux_mls::{Mls, MlsKv, StatusOutput};
    use serde::Serialize;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use crate::mls::order::{DmOrderOp, DmOrderReply};
    use crate::prelude::RamfluxClient;
    use crate::{GatewaySessionConfig, SdkError};

    use super::{fail, hex};

    const MAX_GROUP_RECORDS: usize = 512;
    const MAX_SEALS: usize = 256;
    const MAX_SUBMITS: usize = 512;
    const MAX_TRACE: usize = 256;
    type Owner = (String, String);
    type Key = (Owner, String);

    static STORE: LazyLock<Mutex<Recorder>> = LazyLock::new(|| Mutex::new(Recorder::default()));
    static COMPLETE: AtomicBool = AtomicBool::new(true);

    #[derive(Default, Serialize)]
    struct GroupRecord {
        wire_available: bool,
        since_calls: u64,
        since_pages: u64,
        rejected_commits: u64,
        stale_commits: u64,
        scope_taken: u64,
        fork_refetches: u64,
        last_catch_up: Option<&'static str>,
        committer_device_id: Option<String>,
        added_devices: Vec<String>,
        removed_devices: Vec<String>,
        merge_event_seq: Option<u64>,
        remove_event_seq: Option<u64>,
        #[serde(skip)]
        refetch_cursor: Option<u64>,
    }

    #[derive(Clone, Serialize)]
    struct SealRecord {
        message_id: String,
        group_id_hex: String,
        mls_sha256: String,
        content_kind: &'static str,
        routing_class: &'static str,
        per_recipient_key_slots: usize,
        seal_event_seq: u64,
        remove_event_seq: Option<u64>,
        removed_devices: Vec<String>,
        #[serde(skip)]
        owner: Owner,
    }

    #[derive(Serialize)]
    struct SubmitRecord {
        event_seq: u64,
        envelope_id: String,
        target_delivery_id: String,
        mls_sha256: String,
        routing_class: &'static str,
        own_device_copy: bool,
        accepted: bool,
        #[serde(skip)]
        owner: Owner,
    }

    #[derive(Default)]
    struct Recorder {
        sequence: u64,
        groups: BTreeMap<Key, GroupRecord>,
        seals: VecDeque<SealRecord>,
        submits: VecDeque<SubmitRecord>,
        trace: VecDeque<Value>,
        last_dropped_submit_seq: u64,
    }

    fn owner(client: &RamfluxClient) -> Option<Owner> {
        let identity = client.owned_device_identity().ok()?;
        Some((identity.root_commitment().to_owned(), identity.device_id().to_owned()))
    }

    fn gateway_owner(config: &GatewaySessionConfig) -> Option<Owner> {
        let identity = config.source_identity.as_ref()?;
        Some((identity.root_commitment().to_owned(), identity.device_id().to_owned()))
    }

    fn update(f: impl FnOnce(&mut Recorder)) {
        match STORE.lock() {
            Ok(mut store) => f(&mut store),
            Err(_) => COMPLETE.store(false, Ordering::Relaxed),
        }
    }

    fn next(store: &mut Recorder) -> Option<u64> {
        let Some(next) = store.sequence.checked_add(1) else {
            COMPLETE.store(false, Ordering::Relaxed);
            return None;
        };
        store.sequence = next;
        Some(next)
    }

    fn count(value: &mut u64) {
        match value.checked_add(1) {
            Some(next) => *value = next,
            None => COMPLETE.store(false, Ordering::Relaxed),
        }
    }

    fn group(store: &mut Recorder, key: Key) -> Option<&mut GroupRecord> {
        if !store.groups.contains_key(&key) && store.groups.len() >= MAX_GROUP_RECORDS {
            COMPLETE.store(false, Ordering::Relaxed);
            return None;
        }
        Some(store.groups.entry(key).or_default())
    }

    fn trace(store: &mut Recorder, value: Value) {
        if store.trace.len() == MAX_TRACE {
            store.trace.pop_front();
        }
        store.trace.push_back(value);
    }

    pub(crate) struct OrderMetadata {
        owner: Owner,
        gid: String,
        cursor: Option<u64>,
        op: &'static str,
    }

    /// Capture only bounded public request metadata before the gateway takes ownership.
    pub(crate) fn order_metadata(
        config: &GatewaySessionConfig,
        request: &DmOrderOp,
    ) -> Option<OrderMetadata> {
        let owner = gateway_owner(config)?;
        let (gid, cursor, op) = match request {
            DmOrderOp::Submit(request) => (hex(&request.group_id), None, "submit"),
            DmOrderOp::Since(request) => (hex(&request.group_id), Some(request.log_seq), "since"),
            DmOrderOp::Status(_) => (String::new(), None, "status"),
        };
        if gid.len() > 128 {
            COMPLETE.store(false, Ordering::Relaxed);
            return None;
        }
        Some(OrderMetadata { owner, gid, cursor, op })
    }

    /// Record an actual decoded orderer reply. Request bytes and keys are never retained.
    pub(crate) fn wire(metadata: Option<OrderMetadata>, reply: &DmOrderReply) {
        let Some(OrderMetadata { owner, mut gid, cursor, op }) = metadata else { return };
        if gid.is_empty() {
            match reply {
                DmOrderReply::Status { group_id, .. } if group_id.len() <= 64 => {
                    gid = hex(group_id);
                }
                _ => return,
            }
        }
        update(|store| {
            let Some(seq) = next(store) else { return };
            let Some(record) = group(store, (owner.clone(), gid.clone())) else { return };
            record.wire_available = true;
            let outcome = match reply {
                DmOrderReply::Accepted { .. } => "accepted",
                DmOrderReply::Stale { .. } => {
                    count(&mut record.stale_commits);
                    "stale"
                }
                DmOrderReply::ScopeTaken { .. } => {
                    count(&mut record.scope_taken);
                    "scope_taken"
                }
                DmOrderReply::Refused { .. } => {
                    count(&mut record.rejected_commits);
                    "refused"
                }
                DmOrderReply::Pruned => {
                    record.last_catch_up = Some("pruned");
                    "pruned"
                }
                DmOrderReply::Commits { entries, .. } => {
                    if !entries.is_empty() {
                        count(&mut record.since_pages);
                    }
                    "commits"
                }
                DmOrderReply::Replaced { .. } => "replaced",
                DmOrderReply::RateLimited { .. } => "rate_limited",
                DmOrderReply::GroupTaken => "group_taken",
                DmOrderReply::Status { .. } => "status",
                DmOrderReply::UnknownScope => "unknown_scope",
            };
            if let Some(cursor) = cursor {
                count(&mut record.since_calls);
                if record.refetch_cursor == Some(cursor) {
                    count(&mut record.fork_refetches);
                    record.refetch_cursor = None;
                }
            }
            trace(
                store,
                json!({"event_seq":seq,"owner":owner,"group_id_hex":gid,"op":op,"reply":outcome}),
            );
        });
    }

    /// The real actor's roster immediately before an own staged commit is merged.
    pub(crate) struct Before {
        owner: Owner,
        epoch: u64,
        members: Vec<String>,
    }

    fn own_status(status: &StatusOutput) -> Option<Owner> {
        let own = status.members.iter().find(|row| row.leaf == status.own_leaf)?;
        Some((own.root_commitment.clone()?, own.device_id.clone()?))
    }

    pub(crate) fn before_merge<K: MlsKv>(mls: &Mls<K>, gid: &[u8]) -> Option<Before> {
        let status = mls.status(gid).ok()?;
        Some(Before {
            owner: own_status(&status)?,
            epoch: status.epoch,
            members: status.members.into_iter().filter_map(|row| row.device_id).collect(),
        })
    }

    /// Capture the applied roster delta after the real own commit was accepted and merged.
    pub(crate) fn merged<K: MlsKv>(mls: &Mls<K>, gid: &[u8], before: Option<Before>) {
        let Some(before) = before else { return };
        let Ok(after) = mls.status(gid) else {
            COMPLETE.store(false, Ordering::Relaxed);
            return;
        };
        if after.epoch <= before.epoch {
            return;
        }
        let members: Vec<_> = after.members.into_iter().filter_map(|row| row.device_id).collect();
        let added: Vec<_> =
            members.iter().filter(|id| !before.members.contains(id)).cloned().collect();
        let removed: Vec<_> =
            before.members.iter().filter(|id| !members.contains(id)).cloned().collect();
        update(|store| {
            let Some(seq) = next(store) else { return };
            let Some(record) = group(store, (before.owner.clone(), hex(gid))) else { return };
            if !added.is_empty() || !removed.is_empty() {
                record.committer_device_id = Some(before.owner.1);
            }
            if !added.is_empty() {
                record.added_devices = added;
            }
            if !removed.is_empty() {
                record.removed_devices = removed;
                record.remove_event_seq = Some(seq);
            }
            record.merge_event_seq = Some(seq);
        });
    }

    /// A real failed entry marks the cursor whose subsequent Since request is a refetch.
    pub(crate) fn failed_entry<K: MlsKv>(mls: &Mls<K>, gid: &[u8], cursor: u64) {
        let Ok(status) = mls.status(gid) else { return };
        let Some(owner) = own_status(&status) else { return };
        update(|store| {
            if let Some(record) = group(store, (owner, hex(gid))) {
                record.refetch_cursor = Some(cursor);
                count(&mut record.rejected_commits);
            }
        });
    }

    fn slots(content: &ramflux_protocol::message::Content) -> usize {
        let Some(ramflux_protocol::message::content::Value::Message(message)) = &content.value
        else {
            return 0;
        };
        message
            .media
            .iter()
            .map(|media| {
                media.key_slots.len().saturating_add(
                    media.large_manifest.as_ref().map_or(0, |manifest| manifest.key_slots.len()),
                )
            })
            .fold(0usize, usize::saturating_add)
    }

    fn routing_class(
        client: &RamfluxClient,
        owner: &str,
        gid: &[u8],
        conversation: &str,
        kind: &str,
    ) -> &'static str {
        use crate::mls::SqlMlsKv;
        use crate::mls::order::{ConvStore, Scope};
        let Ok(db) = client.account_db() else { return "unobserved" };
        let kv = SqlMlsKv::new(db.mls_kv());
        let Ok(Some(scope)) = ConvStore::new(&kv).scope_of(gid) else { return "unobserved" };
        if kind == "own_history" {
            return "own_history";
        }
        if scope == Scope::own(owner).conversation_id {
            if kind == "message" && conversation.starts_with("dm:") {
                "own_device_copy"
            } else {
                "self_group_control"
            }
        } else if scope == conversation.as_bytes() && scope.starts_with(b"dm:") {
            "shared_mls"
        } else {
            "unobserved"
        }
    }

    /// Observe real seal input and output. Digests only; the plaintext is never stored.
    pub(crate) fn sealed(client: &RamfluxClient, gid: &[u8], inner: &[u8], message: &[u8]) {
        let Some(owner) = owner(client) else { return };
        let Ok((identity, content)) = RamfluxClient::decode_generated_inner(inner) else { return };
        let kind = match &content.value {
            Some(ramflux_protocol::message::content::Value::Message(_)) => "message",
            Some(ramflux_protocol::message::content::Value::Control(control))
                if matches!(
                    control.payload.as_ref(),
                    Some(ramflux_protocol::message::control::Payload::OwnHistory(_))
                ) =>
            {
                "own_history"
            }
            _ => "other",
        };
        let route = routing_class(client, &owner.0, gid, &identity.conversation_id, kind);
        let key = hex(gid);
        let digest = hex(&Sha256::digest(message));
        update(|store| {
            if store.seals.iter().any(|row| row.owner == owner && row.mls_sha256 == digest) {
                return;
            }
            let Some(seq) = next(store) else { return };
            let (removed, remove_seq) =
                store.groups.get(&(owner.clone(), key.clone())).map_or((Vec::new(), None), |row| {
                    (row.removed_devices.clone(), row.remove_event_seq)
                });
            if store.seals.len() == MAX_SEALS {
                store.seals.pop_front();
            }
            store.seals.push_back(SealRecord {
                message_id: ramflux_protocol::encode_base64url(&identity.id),
                group_id_hex: key,
                mls_sha256: digest,
                content_kind: kind,
                routing_class: route,
                per_recipient_key_slots: slots(&content),
                seal_event_seq: seq,
                remove_event_seq: remove_seq,
                removed_devices: removed,
                owner,
            });
        });
    }

    pub(crate) struct SubmitMetadata {
        owner: Owner,
        envelope_id: String,
        target_delivery_id: String,
        digest: String,
    }

    pub(crate) fn submit_metadata(
        config: &GatewaySessionConfig,
        envelope: &ramflux_protocol::Envelope,
    ) -> Option<SubmitMetadata> {
        let owner = gateway_owner(config)?;
        if envelope.encrypted_payload.len() > 24 * 1024 * 1024 {
            COMPLETE.store(false, Ordering::Relaxed);
            return None;
        }
        let Ok(raw) = ramflux_protocol::decode_base64url(&envelope.encrypted_payload) else {
            COMPLETE.store(false, Ordering::Relaxed);
            return None;
        };
        let Ok(compact) = ramflux_protocol::message::outer::decode_compact_cryptobox(&raw) else {
            COMPLETE.store(false, Ordering::Relaxed);
            return None;
        };
        if envelope.envelope_id.len() > 256 || envelope.target_delivery_id.len() > 256 {
            COMPLETE.store(false, Ordering::Relaxed);
            return None;
        }
        Some(SubmitMetadata {
            owner,
            envelope_id: envelope.envelope_id.clone(),
            target_delivery_id: envelope.target_delivery_id.clone(),
            digest: hex(&Sha256::digest(compact.ciphertext)),
        })
    }

    /// Record the exact envelope passed to the real gateway submit and its decoded outcome.
    pub(crate) fn submitted(metadata: Option<SubmitMetadata>, accepted: bool) {
        let Some(SubmitMetadata { owner, envelope_id, target_delivery_id, digest }) = metadata
        else {
            return;
        };
        update(|store| {
            let Some(seq) = next(store) else { return };
            let class = store
                .seals
                .iter()
                .rev()
                .find(|row| row.owner == owner && row.mls_sha256 == digest)
                .map_or("unobserved", |row| row.routing_class);
            if store.submits.len() == MAX_SUBMITS
                && let Some(dropped) = store.submits.pop_front()
            {
                store.last_dropped_submit_seq = dropped.event_seq;
            }
            store.submits.push_back(SubmitRecord {
                event_seq: seq,
                envelope_id,
                target_delivery_id,
                mls_sha256: digest,
                routing_class: class,
                own_device_copy: matches!(class, "own_history" | "own_device_copy"),
                accepted,
                owner,
            });
        });
    }

    pub(super) fn snapshot(client: &RamfluxClient, body: &Value) -> Result<Value, SdkError> {
        let owner = owner(client).ok_or_else(|| fail("observation owner absent"))?;
        let gid = body
            .get("group_id_hex")
            .and_then(Value::as_str)
            .filter(|gid| gid.len() == 64 && gid.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .ok_or_else(|| fail("group_id_hex must encode 32 bytes"))?;
        let store = STORE.lock().map_err(|_| fail("observation mutex poisoned"))?;
        if !COMPLETE.load(Ordering::Relaxed) {
            return Err(fail("observation resource limit or capture failure"));
        }
        let group = store.groups.get(&(owner.clone(), gid.to_owned()));
        let last = store.seals.iter().rev().find(|row| {
            row.owner == owner && row.group_id_hex == gid && row.content_kind == "message"
        });
        let last = last.map(|seal| {
            let unique: BTreeMap<_,_> = store.submits.iter().filter(|row|row.owner==owner && row.mls_sha256==seal.mls_sha256 && row.accepted)
                .map(|row|(row.envelope_id.as_str(),row)).collect();
            let envelopes: Vec<_> = unique.into_values().collect();
            json!({"message_id":seal.message_id,"mls_sha256":seal.mls_sha256,"envelopes":envelopes,
                "per_recipient_key_slots":seal.per_recipient_key_slots,"seal_event_seq":seal.seal_event_seq,
                "remove_event_seq":seal.remove_event_seq,"removed_devices":seal.removed_devices,
                "remove_accepted":seal.remove_event_seq.is_some(),"remove_device_id":seal.removed_devices.first()})
        });
        let after = body.get("after_seq").and_then(Value::as_u64);
        let window: Vec<_> = store
            .submits
            .iter()
            .filter(|row| row.owner == owner && after.is_some_and(|after| row.event_seq > after))
            .collect();
        let identity = json!(owner);
        let trace: Vec<_> =
            store.trace.iter().filter(|row| row.get("owner") == Some(&identity)).collect();
        Ok(
            json!({"event_seq":store.sequence,"complete":true,"counters":group,"last_send":last,"window_submissions":window,
            "window_complete":after.is_some_and(|after|after>=store.last_dropped_submit_seq),"trace":trace}),
        )
    }
}

pub(crate) use records::{
    before_merge, failed_entry, merged, order_metadata, sealed, submit_metadata, submitted, wire,
};
