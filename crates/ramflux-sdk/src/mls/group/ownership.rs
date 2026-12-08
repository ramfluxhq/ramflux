// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable owner and role commands. The exact signed submission is retained until reconciled.

use ramflux_crypto::large_group::{
    AdminReceipt, EnvAuth, EnvHeader, EnvKind, Envelope, Genesis, Lifecycle, RoleRequest,
    SignedReq, TransferBody, TransferRecord, sign_envelope,
};
use ramflux_mls::CommitMeta;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    GroupEngine, Parts, authority, commit, display, host, join, session,
    store::{GroupRow, RosterEntry, Store},
};
use crate::SdkError;

const OPERATIONS: &str = "rf/lg/authority-operations";
const NONCES: &str = "rf/lg/authority-operation-nonces";
const IN_FLIGHT: &str = "rf/lg/authority-operation-in-flight";

#[derive(Clone, Serialize, Deserialize)]
struct Operation {
    fingerprint: [u8; 32],
    nonce: [u8; 16],
    group_id: [u8; 32],
    method: String,
    deadline_ms: u64,
    envelope: Vec<u8>,
    result: Option<Value>,
    result_template: Value,
    proof: Vec<u8>,
    failure: Option<String>,
    failure_detail: String,
}

/// A host refusal is conclusive about that attempt; these outcomes may be prepared again.
pub(super) fn retryable(code: &str) -> bool {
    matches!(
        code,
        "paced"
            | "quota"
            | "rate_limited"
            | "stale"
            | "authority_conflict"
            | "owner_device_unavailable"
            | "not_ready"
    )
}

pub(super) fn error_code(code: &str) -> &'static str {
    match code {
        "not_admin" => "not_admin",
        "credential_rejected" => "credential_rejected",
        "owner_protected" => "owner_protected",
        "rate_limited" => "rate_limited",
        "paced" => "paced",
        "operation_pending" => "operation_pending",
        "catch_up_running" => "catch_up_running",
        "queued" => "queued",
        "policy_rejected" => "policy_rejected",
        "not_member" => "not_member",
        "state_lost" => "state_lost",
        "apply_failed" => "apply_failed",
        "too_large" => "too_large",
        _ => session::status_code(code),
    }
}

pub(super) fn require_active(group: &GroupRow) -> Result<(), SdkError> {
    commit::require_member(group)?;
    if let Some(seq) = group.dissolved_seq {
        return Err(host::fail("group_dissolved", format!("{}:{seq}", host::b64(&group.group_id))));
    }
    Ok(())
}

pub(super) fn owner_json(row: &RosterEntry) -> Result<Value, SdkError> {
    let device =
        row.devices.first().ok_or_else(|| host::fail("policy_rejected", "owner device missing"))?;
    if row.devices.len() != 1 {
        return Err(host::fail("policy_rejected", "owner leaf device count"));
    }
    Ok(json!({"anchor":row.anchor,"device_id":device}))
}

/// A qualified transfer names one own device; an account-only transfer keeps account selection.
pub(super) fn transfer_matches(to: &str, anchor: &str, device: &str) -> bool {
    match to.split_once('/') {
        Some((named_anchor, named_device)) => named_anchor == anchor && named_device == device,
        None => to == anchor,
    }
}

fn transfer_target(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &GroupRow,
    to: &str,
) -> Result<RosterEntry, SdkError> {
    let Some((anchor, device)) = to.split_once('/') else {
        let target = select(parts, group, to)?;
        if target.ai_flag != 0 {
            return Err(host::fail("policy_rejected", "agent cannot hold ownership"));
        }
        return Ok(target);
    };
    if anchor != client.own_account_anchor()? || device.is_empty() || device.contains('/') {
        return Err(host::fail("bad_request", "handover requires one own device"));
    }
    let leaving: Vec<[u8; 32]> =
        parts.store.read("rf/lg/leaves", &group.group_id)?.unwrap_or_default();
    let target = parts
        .store
        .roster(&group.group_id)?
        .into_iter()
        .find(|row| {
            row.anchor == anchor
                && row.devices.len() == 1
                && row.devices.first().is_some_and(|id| id == device)
        })
        .ok_or_else(|| host::fail("member_not_found", "handover device is not a group member"))?;
    // A transfer to the current owner cannot grant authority. Preserve the no-op
    // even when custody head freshness would block a new authorization.
    if target.p == group.owner_p {
        return Ok(target);
    }
    if target.ai_flag != 0 || target.leaf.is_none() || leaving.contains(&target.p) {
        return Err(host::fail("policy_rejected", "handover requires an active non-agent leaf"));
    }
    validate_handover_authority(client, anchor, device)?;
    Ok(target)
}

fn validate_handover_authority(
    client: &crate::RamfluxClient,
    anchor: &str,
    device: &str,
) -> Result<(), SdkError> {
    let now = crate::custody::network_now()?;
    // Retryable while the own authority record is missing or its head is not fresh: the
    // demand below asks the head-refresh courier to fetch it, and the same operation id retries.
    let authority = client
        .current_custody_authority(anchor, now)?
        .ok_or_else(|| host::fail("stale", "handover device authority unavailable"))?;
    if let Err(error) = client.require_fresh_custody_head(
        crate::client::identity_authority::HeadUse::NewAuthorization,
        anchor,
        authority.envelope(),
    ) {
        if !matches!(error, SdkError::FreshHeadRequired { .. }) {
            return Err(error);
        }
        client.manifest_demand.request_throttled(anchor);
        return Err(host::fail("stale", "handover device authority head is not fresh"));
    }
    if authority.revoked_ids().contains(device) {
        return Err(host::fail("credential_rejected", "handover device is revoked"));
    }
    let enrolled = authority
        .envelope()
        .body
        .devices
        .iter()
        .find(|row| row.device_id == device)
        .ok_or_else(|| host::fail("credential_rejected", "handover device is not enrolled"))?;
    let certificate = authority
        .authorize(
            &ramflux_protocol::custody::DeviceRef {
                account_anchor: anchor.to_owned(),
                device_id: device.to_owned(),
                device_epoch: enrolled.device_epoch,
            },
            "group",
            now,
        )
        .map_err(|_| host::fail("credential_rejected", "handover device lacks group authority"))?;
    if certificate.principal_kind != ramflux_protocol::PrincipalKind::Human {
        return Err(host::fail("policy_rejected", "handover requires a human device"));
    }
    Ok(())
}

/// The requesting sibling of a forwarded owner command must be a currently authorized,
/// non-revoked human device with the group capability. A proven revocation or a non-human
/// device is a deterministic receive refusal (dead-lettered, cursor advances); unknown or
/// not-yet-visible authority defers the receipt as pending and is retried.
pub(super) fn require_group_sibling(
    client: &crate::RamfluxClient,
    requester: &ramflux_protocol::message::QualifiedDevice,
) -> Result<(), SdkError> {
    let (anchor, device) = (requester.account_anchor.as_str(), requester.device_id.as_str());
    let now = crate::custody::network_now()?;
    let authority = client.current_custody_authority(anchor, now)?.ok_or_else(|| {
        SdkError::InboundPending("own group requester authority unavailable".into())
    })?;
    if authority.revoked_ids().contains(device) {
        return Err(SdkError::InboundRejected("own group requester is revoked".into()));
    }
    let certificate = authority
        .authorize(
            &ramflux_protocol::custody::DeviceRef {
                account_anchor: anchor.to_owned(),
                device_id: device.to_owned(),
                device_epoch: requester.device_epoch,
            },
            "group",
            now,
        )
        .map_err(|_| {
            SdkError::InboundPending("own group requester authority not yet established".into())
        })?;
    if certificate.principal_kind != ramflux_protocol::PrincipalKind::Human {
        return Err(SdkError::InboundRejected("own group requester must be a human device".into()));
    }
    Ok(())
}

fn select(parts: &Parts<'_>, group: &GroupRow, anchor: &str) -> Result<RosterEntry, SdkError> {
    let leaving: Vec<[u8; 32]> =
        parts.store.read("rf/lg/leaves", &group.group_id)?.unwrap_or_default();
    let mut candidates: Vec<_> = parts
        .store
        .roster(&group.group_id)?
        .into_iter()
        .filter(|row| row.anchor == anchor && row.leaf.is_some())
        .collect();
    if candidates.is_empty() {
        return Err(host::fail("member_not_found", "target is not a verified member"));
    }
    candidates.retain(|row| !leaving.contains(&row.p));
    if candidates.is_empty() {
        return Err(host::fail("member_leaving", "target has left"));
    }
    candidates.sort_by_key(|row| (row.role != super::host::ROLE_ADMIN, row.p));
    candidates.into_iter().next().ok_or_else(|| host::fail("member_not_found", "target"))
}

fn header(group: &GroupRow, kind: EnvKind, nonce: [u8; 16], lifecycle: Lifecycle) -> EnvHeader {
    EnvHeader {
        group_id: group.group_id,
        authority_hash: group.authority_hash,
        ban_set_hash: group.ban_set_hash,
        revoke_ban_ids: Vec::new(),
        lifecycle,
        kind,
        epoch: group.epoch,
        post_id: nonce,
        bucket: None,
        tags: [[0; 16]; 8],
        del_hash: None,
        blob_ref: None,
        welcome_ref: None,
        added_p: Vec::new(),
        added_nonces: Vec::new(),
        removed: Vec::new(),
        join_pk_new: None,
        auth: EnvAuth::AdminSig([0; 64]),
    }
}

fn signed(mut header: EnvHeader, group: &GroupRow, payload: Vec<u8>) -> Result<Vec<u8>, SdkError> {
    header.auth = EnvAuth::AdminSig(sign_envelope(&group.owner_seed, &header, &payload));
    header.check().map_err(|e| host::fail("internal", e.to_string()))?;
    let bytes = Envelope { header, payload }.encode();
    let limit = if matches!(
        Envelope::decode(&bytes)
            .map_err(|e| host::fail("internal", e.to_string()))?
            .header
            .lifecycle,
        Lifecycle::Transfer(_)
    ) {
        ramflux_crypto::large_group::MAX_ENVELOPE_BYTES
    } else {
        16 * 1024
    };
    if bytes.len() > limit {
        return Err(host::fail("too_large", "authority entry"));
    }
    Ok(bytes)
}

fn save(store: &Store, key: &[u8; 32], operation: &Operation) -> Result<(), SdkError> {
    store.write(OPERATIONS, key, operation)?;
    store.write(NONCES, &operation.nonce, key)
}

fn finish(
    store: &Store,
    key: &[u8; 32],
    operation: &mut Operation,
    result: Value,
) -> Result<(), SdkError> {
    operation.result = Some(result);
    save(store, key, operation)?;
    if store.read::<[u8; 32]>(IN_FLIGHT, &operation.group_id)? == Some(*key) {
        store.remove(IN_FLIGHT, &operation.group_id)?;
    }
    Ok(())
}

/// Completes the initiating operation inside the same projection transaction as its log row.
pub(super) fn complete(
    store: &Store,
    group: &GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
) -> Result<(), SdkError> {
    if matches!(&entry.envelope.header.lifecycle, Lifecycle::None)
        && entry.envelope.header.kind != EnvKind::Admin
    {
        return Ok(());
    }
    store.write(
        "rf/lg/authority-observed",
        &entry.envelope.header.post_id,
        &(entry.seq, entry.entry_bind_hash()),
    )?;
    store.write(
        "rf/lg/authority-observed-meta",
        &entry.envelope.header.post_id,
        &(
            entry.entry_hash(),
            entry.envelope.header.epoch,
            entry.appended_at_ms,
            entry.envelope.header.kind.code(),
        ),
    )?;
    if entry.envelope.header.kind == EnvKind::Admin {
        let signed = SignedReq::decode(&entry.envelope.payload)
            .map_err(|e| host::fail("policy_rejected", e.to_string()))?;
        let request = RoleRequest::decode(&signed.body)
            .map_err(|e| host::fail("policy_rejected", e.to_string()))?;
        let subject = super::presentation::subject(store, group, &request.target_p)?;
        store.write(
            "rf/lg/authority-observed-role",
            &entry.envelope.header.post_id,
            &(subject.anchor, if request.action == 1 { "admin" } else { "member" }),
        )?;
    }
    if let Lifecycle::Transfer(record) = &entry.envelope.header.lifecycle {
        let owner = super::presentation::subject(store, group, &record.body.new_owner_p)?;
        let previous = super::presentation::subject(store, group, &record.body.old_owner_p)?;
        store.write(
            "rf/lg/authority-observed-owners",
            &entry.envelope.header.post_id,
            &(owner_json(&owner)?, owner_json(&previous)?),
        )?;
    }
    let Some(key) = store.read::<[u8; 32]>(NONCES, &entry.envelope.header.post_id)? else {
        return Ok(());
    };
    let Some(mut operation) = store.read::<Operation>(OPERATIONS, &key)? else {
        return Ok(());
    };
    if operation.result.is_some() {
        return Ok(());
    }
    let expected =
        Envelope::decode(&operation.envelope).map_err(|e| host::fail("internal", e.to_string()))?;
    if expected.bind_hash() != entry.entry_bind_hash() || operation.group_id != group.group_id {
        return Err(host::fail("policy_rejected", "operation log binding"));
    }
    if operation.method == "group.role.set"
        && let Some(bytes) = store.read::<Vec<u8>>("rf/lg/role-receipt", &operation.nonce)?
    {
        let receipt = AdminReceipt::decode(&bytes)
            .map_err(|e| host::fail("policy_rejected", e.to_string()))?;
        if receipt.log_seq != entry.seq
            || receipt.appended_at_ms != entry.appended_at_ms
            || receipt.entry_hash != entry.entry_hash()
            || receipt.head_hash != entry.head
            || receipt.authority_hash != group.authority_hash
        {
            return Err(host::fail("policy_rejected", "role receipt accepted prefix"));
        }
    }
    let mut result = operation.result_template.clone();
    let object =
        result.as_object_mut().ok_or_else(|| host::fail("internal", "operation result"))?;
    object.insert("log_seq".to_owned(), json!(entry.seq));
    if operation.method == "group.owner.transfer" {
        object.insert("epoch".to_owned(), json!(group.epoch));
    }
    if operation.method == "group.role.set" {
        object.insert("appended_at".to_owned(), json!(entry.appended_at_ms));
    }
    operation.proof = ramflux_crypto::large_group::ReadReply {
        genesis: group.genesis.clone(),
        te: group.te,
        epoch: group.epoch,
        last_seq: entry.seq,
        floor_seq: group.floor_seq,
        now_ms: entry.appended_at_ms,
        admin_chain: store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default(),
        closure: None,
        entries: Vec::new(),
    }
    .encode();
    finish(store, &key, &mut operation, result)
}

pub(super) fn operation_exists(store: &Store, operation_id: &str) -> Result<bool, SdkError> {
    let key = *blake3::hash(operation_id.as_bytes()).as_bytes();
    Ok(store.read::<Operation>(OPERATIONS, &key)?.is_some())
}

pub(super) fn operation_nonce(store: &Store, operation_id: &str) -> Result<Vec<u8>, SdkError> {
    let key = *blake3::hash(operation_id.as_bytes()).as_bytes();
    store
        .read::<Operation>(OPERATIONS, &key)?
        .map(|operation| operation.nonce.to_vec())
        .ok_or_else(|| host::fail("internal", "owner operation nonce missing"))
}

pub(super) fn operation_proof(store: &Store, operation_id: &str) -> Result<Vec<u8>, SdkError> {
    let key = *blake3::hash(operation_id.as_bytes()).as_bytes();
    store
        .read::<Operation>(OPERATIONS, &key)?
        .map(|operation| operation.proof)
        .ok_or_else(|| host::fail("internal", "owner operation proof missing"))
}

impl GroupEngine<'_> {
    pub(crate) async fn authority_command(
        &self,
        method: &str,
        body: &Value,
        operation_id: &str,
        deadline_ms: u64,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        let mut body = body.clone();
        // Bind account-only self transfers to the requesting device before persisting or forwarding.
        if method == "group.owner.transfer"
            && body.get("to").and_then(Value::as_str)
                == Some(self.client.own_account_anchor()?.as_str())
        {
            let own = self.client.owned_device_identity()?;
            let to = body.get_mut("to").ok_or_else(|| host::fail("bad_request", "to"))?;
            *to = json!(format!("{}/{}", own.root_commitment(), own.device_id()));
        }
        let body = &body;
        let (group_id, fingerprint) = command_input(method, body, operation_id)?;
        let store = self.store_handle()?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        let key = *blake3::hash(operation_id.as_bytes()).as_bytes();
        if super::own_control::has_outgoing(&store, &key)? {
            let events = super::apply::apply(&parts, &group_id, now_ms).await?;
            self.events.borrow_mut().extend(events);
            return self.forward_owner_command(method, body, operation_id, deadline_ms, now_ms);
        }
        let existing = store.read::<Operation>(OPERATIONS, &key)?;
        if let Some(saved) = &existing {
            if saved.fingerprint != fingerprint {
                return Err(host::fail("operation_conflict", "operation_id reused"));
            }
            if let Some(result) = &saved.result {
                return Ok(result.clone());
            }
            if let Some(code) = &saved.failure
                && !retryable(code)
            {
                return Err(host::fail(error_code(code), saved.failure_detail.clone()));
            }
        }
        let events = super::apply::apply(&parts, &group_id, now_ms).await?;
        self.events.borrow_mut().extend(events);
        if let Some(result) = store.read::<Operation>(OPERATIONS, &key)?.and_then(|row| row.result)
        {
            return Ok(result);
        }
        let group = commit::load_group(&store, &group_id)?;
        require_active(&group)?;
        let attempt = Attempt { key, body, deadline_ms, now_ms };
        let operation = match existing {
            Some(saved) if saved.failure.is_none() => saved,
            previous => {
                check_ready(&parts, &group, &attempt)?;
                let needs_owner = method != "group.role.set"
                    || body.get("role").and_then(Value::as_str) == Some("admin")
                    || !group.admin;
                if needs_owner && display::our_p(&group.owner_seed) != group.owner_p {
                    return self.forward_owner_command(
                        method,
                        body,
                        operation_id,
                        deadline_ms,
                        now_ms,
                    );
                }
                let mut row = new_operation(&group, method, fingerprint, previous, &attempt)?;
                prepare(self.client, &parts, &group, &mut row, &attempt)?;
                if let Some(result) = &row.result {
                    return Ok(result.clone());
                }
                row
            }
        };
        self.submit_authority(&parts, &group, operation, &attempt).await
    }

    async fn submit_authority(
        &self,
        parts: &Parts<'_>,
        group: &GroupRow,
        mut operation: Operation,
        attempt: &Attempt<'_>,
    ) -> Result<Value, SdkError> {
        revalidate_handover(self.client, parts, group, &mut operation, attempt)?;
        let store = parts.store;
        let group_id = group.group_id;
        let key = attempt.key;
        let deadline_ms = attempt.deadline_ms;
        let now_ms = attempt.now_ms;
        let method = operation.method.clone();
        // An expired ambiguous operation is reconciled by reading; never append it after expiry.
        let current_ms = crate::push_keyset::unix_millis_now()
            .ok_or_else(|| host::fail("internal", "command clock"))?;
        if deadline_ms > operation.deadline_ms
            && deadline_ms > current_ms
            && deadline_ms <= current_ms.saturating_add(30_000)
        {
            // Renew only the submission deadline; the exact business input and signed bytes stay fixed.
            operation.deadline_ms = deadline_ms;
            save(store, &key, &operation)?;
        }
        let remaining = operation
            .deadline_ms
            .checked_sub(current_ms)
            .filter(|remaining| *remaining > 0)
            .ok_or_else(|| {
                host::fail("operation_pending", "deadline elapsed; reconcile the same operation")
            })?;
        let spilled = Envelope::decode(&operation.envelope)
            .map_err(|e| host::fail("internal", e.to_string()))?
            .header;
        super::commit_blob::ensure_upload(parts, group, &spilled, now_ms).await?;
        let response = tokio::time::timeout(
            std::time::Duration::from_millis(remaining),
            session::ident_call(
                &group.host_node_id,
                &parts.root,
                group_id,
                if method == "group.role.set" { "admin" } else { "submit" },
                &operation.envelope,
            ),
        )
        .await
        .map_err(|_| {
            host::fail("operation_pending", "submission deadline; reconcile the same operation")
        })??;
        if response.status != "ok" {
            let error = record_refusal(parts, &mut operation, attempt, &response)?;
            if matches!(response.status.as_str(), "authority_conflict" | "group_dissolved") {
                let events = super::apply::apply(parts, &group_id, now_ms).await?;
                self.events.borrow_mut().extend(events);
                let current = commit::load_group(store, &group_id)?;
                require_active(&current)?;
                if response.status == "authority_conflict" {
                    let owner = super::presentation::subject(store, &current, &current.owner_p)?;
                    return Err(host::fail("authority_conflict", owner.anchor));
                }
            }
            return Err(error);
        }
        record_acceptance(parts, group, &operation, &response)?;
        let events = super::apply::apply(parts, &group_id, now_ms).await?;
        self.events.borrow_mut().extend(events);
        operation = store
            .read::<Operation>(OPERATIONS, &key)?
            .ok_or_else(|| host::fail("internal", "operation disappeared"))?;
        let result = operation
            .result
            .ok_or_else(|| host::fail("operation_pending", "accepted; local projection pending"))?;
        if method == "group.dissolve" {
            super::routes::cleanup_closed(parts, group).await;
        }
        Ok(result)
    }
}

fn revalidate_handover(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &GroupRow,
    operation: &mut Operation,
    attempt: &Attempt<'_>,
) -> Result<(), SdkError> {
    match validate_prepared_handover(client, parts, group, operation, attempt) {
        Err(SdkError::Mls {
            code:
                code @ ("credential_rejected"
                | "policy_rejected"
                | "member_not_found"
                | "member_leaving"),
            detail,
        }) => Err(settle_refusal(parts, operation, &attempt.key, code, detail)?),
        result => result,
    }
}

fn validate_prepared_handover(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &GroupRow,
    operation: &Operation,
    attempt: &Attempt<'_>,
) -> Result<(), SdkError> {
    if operation.method != "group.owner.transfer" {
        return Ok(());
    }
    let to = required_text(attempt.body, "to")?;
    let Some((anchor, device)) = to.split_once('/') else {
        return Ok(());
    };
    let target = transfer_target(client, parts, group, to)?;
    // Resubmission must authorize the exact leaf in the already-signed transfer,
    // not a replacement roster leaf for the same device.
    let envelope = Envelope::decode(&operation.envelope)
        .map_err(|error| host::fail("internal", error.to_string()))?;
    let Lifecycle::Transfer(record) = envelope.header.lifecycle else {
        return Err(host::fail("internal", "prepared handover lifecycle"));
    };
    if target.p != record.body.new_owner_p {
        return Err(host::fail("credential_rejected", "prepared handover target leaf changed"));
    }
    validate_handover_authority(client, anchor, device)
}

fn required_text<'a>(body: &'a Value, name: &str) -> Result<&'a str, SdkError> {
    body.get(name).and_then(Value::as_str).ok_or_else(|| host::fail("bad_request", name.to_owned()))
}

fn prepare(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &GroupRow,
    operation: &mut Operation,
    attempt: &Attempt<'_>,
) -> Result<(), SdkError> {
    match operation.method.as_str() {
        "group.role.set" => prepare_role(parts, group, &attempt.key, operation, attempt.body),
        "group.owner.transfer" => {
            let target = transfer_target(client, parts, group, required_text(attempt.body, "to")?)?;
            prepare_transfer(parts, group, &attempt.key, operation, &target, attempt.now_ms)
        }
        "group.dissolve" => prepare_dissolve(parts, group, &attempt.key, operation, attempt.now_ms),
        _ => Err(host::fail("bad_request", "authority method")),
    }
}

fn prepare_role(
    parts: &Parts<'_>,
    group: &GroupRow,
    key: &[u8; 32],
    operation: &mut Operation,
    body: &Value,
) -> Result<(), SdkError> {
    let pending = parts.store.staging();
    let action = match required_text(body, "role")? {
        "admin" if display::our_p(&group.owner_seed) == group.owner_p => 1,
        "member" if group.admin => 2,
        "admin" => return Err(host::fail("not_admin", "owner")),
        "member" => return Err(host::fail("not_admin", "admin")),
        _ => return Err(host::fail("bad_request", "role")),
    };
    if authority::current(parts.store, group)?.count >= ramflux_crypto::large_group::AUTHORITY_LIMIT
    {
        return Err(host::fail("authority_limit", "authority proof chain is full"));
    }
    let target = select(parts, group, required_text(body, "anchor")?)?;
    if target.p == group.owner_p {
        return Err(host::fail("owner_protected", "owner"));
    }
    let request = RoleRequest {
        operation_nonce: operation.nonce,
        expected_authority_hash: group.authority_hash,
        action,
        target_p: target.p,
    };
    let signed_request =
        SignedReq::sign("admin", &group.group_id, &group.owner_seed, request.encode());
    operation.envelope = signed(
        header(group, EnvKind::Admin, operation.nonce, Lifecycle::None),
        group,
        signed_request.encode(),
    )?;
    operation.result_template = json!({"state":"committed"});
    save(&pending, key, operation)?;
    pending.write(IN_FLIGHT, &group.group_id, key)?;
    pending.commit_projection()
}

fn prepare_transfer(
    parts: &Parts<'_>,
    group: &GroupRow,
    key: &[u8; 32],
    operation: &mut Operation,
    target: &RosterEntry,
    now_ms: u64,
) -> Result<(), SdkError> {
    let pending = parts.store.staging();
    let owner = super::presentation::subject(parts.store, group, &group.owner_p)?;
    if target.p == group.owner_p {
        finish(&pending, key, operation, json!({"state":"unchanged","owner":owner_json(&owner)?}))?;
        return pending.commit_projection();
    }
    let authority = authority::current(parts.store, group)?;
    if authority.count >= ramflux_crypto::large_group::AUTHORITY_LIMIT {
        return Err(host::fail("authority_limit", "authority proof chain is full"));
    }
    let transfer = TransferRecord::sign(
        &group.group_id,
        TransferBody {
            previous_hash: group.authority_hash,
            authority_seq: u64::try_from(authority.count)
                .map_err(|_| host::fail("authority_limit", "authority count"))?
                .checked_add(1)
                .ok_or_else(|| host::fail("authority_limit", "authority count"))?,
            old_owner_p: group.owner_p,
            new_owner_p: target.p,
            expected_epoch: group.epoch,
            operation_nonce: operation.nonce,
        },
        &group.owner_seed,
    )
    .map_err(|e| host::fail("not_owner", e.to_string()))?;
    let mut header =
        header(group, EnvKind::Commit, operation.nonce, Lifecycle::Transfer(Box::new(transfer)));
    super::roster::prepare(parts.store, &header)?;
    let aad = header.aad_bytes();
    let staged = parts.mls.update_with(&group.group_id, CommitMeta { aad: &aad })?;
    let payload = super::commit_blob::spill(&pending, &mut header, &staged.output().message)?;
    operation.envelope = signed(header, group, payload)?;
    operation.result_template = json!({"state":"committed","owner":owner_json(target)?,"previous_owner":owner_json(&owner)?});
    save(&pending, key, operation)?;
    pending.write(IN_FLIGHT, &group.group_id, key)?;
    commit::remember_outbox(&pending, group, operation.envelope.clone(), "commit", now_ms)?;
    pending.commit_staged(parts.mls, &group.group_id, staged).map(|_| ())
}

fn prepare_dissolve(
    parts: &Parts<'_>,
    group: &GroupRow,
    key: &[u8; 32],
    operation: &mut Operation,
    now_ms: u64,
) -> Result<(), SdkError> {
    let pending = parts.store.staging();
    let header = header(
        group,
        EnvKind::State,
        operation.nonce,
        Lifecycle::Dissolve { operation_nonce: operation.nonce },
    );
    let plaintext = br#"{"kind":"dissolved"}"#.to_vec();
    let padded = commit::padded(plaintext.clone())?;
    let aad = header.aad_bytes();
    let staged = parts.mls.send(&group.group_id, &padded, &aad)?;
    operation.envelope = signed(header, group, staged.output().message.clone())?;
    operation.result_template = json!({"state":"dissolved"});
    let mut plain_key = group.group_id.to_vec();
    plain_key.extend_from_slice(&operation.nonce);
    pending.write("rf/lg/own-state", &plain_key, &plaintext)?;
    save(&pending, key, operation)?;
    pending.write(IN_FLIGHT, &group.group_id, key)?;
    commit::remember_outbox(&pending, group, operation.envelope.clone(), "state", now_ms)?;
    pending.commit_staged(parts.mls, &group.group_id, staged).map(|_| ())
}

struct Attempt<'a> {
    key: [u8; 32],
    body: &'a Value,
    deadline_ms: u64,
    now_ms: u64,
}

fn check_ready(parts: &Parts<'_>, group: &GroupRow, attempt: &Attempt<'_>) -> Result<(), SdkError> {
    if attempt.deadline_ms <= attempt.now_ms
        || attempt.deadline_ms > attempt.now_ms.saturating_add(30_000)
    {
        return Err(host::fail("bad_request", "owner command deadline must be within 30 seconds"));
    }
    if group.applied_seq != group.log_seq {
        return Err(host::fail("catch_up_running", "group replay"));
    }
    if parts.store.outbox(&group.group_id)?.is_some() {
        return Err(host::fail("queued", "pending group submission"));
    }
    if parts.store.read::<[u8; 32]>(IN_FLIGHT, &group.group_id)?.is_some() {
        return Err(host::fail("operation_pending", "one authority mutation per group"));
    }
    Ok(())
}

fn new_operation(
    group: &GroupRow,
    method: &str,
    fingerprint: [u8; 32],
    previous: Option<Operation>,
    attempt: &Attempt<'_>,
) -> Result<Operation, SdkError> {
    Ok(Operation {
        fingerprint,
        nonce: match previous {
            Some(saved) => saved.nonce,
            None => host::random_bytes()?,
        },
        group_id: group.group_id,
        method: method.to_owned(),
        deadline_ms: attempt.deadline_ms,
        envelope: Vec::new(),
        result: None,
        result_template: Value::Null,
        proof: Vec::new(),
        failure: None,
        failure_detail: String::new(),
    })
}

fn record_refusal(
    parts: &Parts<'_>,
    operation: &mut Operation,
    attempt: &Attempt<'_>,
    response: &crate::gateway::GroupHostReply,
) -> Result<SdkError, SdkError> {
    // A refusal is definitive: no host write occurred. Transport errors above stay pending.
    let method = operation.method.as_str();
    let body = attempt.body;
    let now_ms = attempt.now_ms;
    let key = attempt.key;
    let code = match response.status.as_str() {
        "forbidden" | "unauthorized" if method != "group.role.set" => "not_owner",
        "forbidden" | "unauthorized" => "not_admin",
        "paced" => "paced",
        other => session::status_code(other),
    };
    let detail = match code {
        "paced" => response
            .retry_at_ms
            .ok_or_else(|| host::fail("policy_rejected", "paced retry time missing"))?
            .to_string(),
        "rate_limited" => response.retry_at_ms.map_or_else(
            || "commit".to_owned(),
            |at| format!("commit:{}", at.saturating_sub(now_ms).div_ceil(1000)),
        ),
        "not_admin" => if body.get("role").and_then(Value::as_str) == Some("admin") {
            "owner"
        } else {
            "admin"
        }
        .to_owned(),
        _ => response.status.clone(),
    };
    settle_refusal(parts, operation, &key, code, detail)
}

fn settle_refusal(
    parts: &Parts<'_>,
    operation: &mut Operation,
    key: &[u8; 32],
    code: &'static str,
    detail: String,
) -> Result<SdkError, SdkError> {
    let pending = parts.store.staging();
    let group_id = operation.group_id;
    operation.failure = Some(code.to_owned());
    operation.failure_detail.clone_from(&detail);
    save(&pending, key, operation)?;
    pending.remove(IN_FLIGHT, &group_id)?;
    pending.clear_outbox(&group_id)?;
    if operation.method == "group.owner.transfer" {
        match parts.mls.discard_own(&group_id) {
            Ok(staged) => {
                pending.commit_staged(parts.mls, &group_id, staged)?;
            }
            Err(ramflux_mls::MlsError::NotFound(_)) => pending.commit_projection()?,
            Err(error) => return Err(error.into()),
        }
    } else {
        pending.commit_projection()?;
    }
    Ok(host::fail(code, detail))
}

fn record_acceptance(
    parts: &Parts<'_>,
    group: &GroupRow,
    operation: &Operation,
    response: &crate::gateway::GroupHostReply,
) -> Result<(), SdkError> {
    if operation.method == "group.role.set" {
        let receipt = AdminReceipt::decode(&session::reply_bytes(response)?)
            .map_err(|e| host::fail("policy_rejected", e.to_string()))?;
        let genesis =
            Genesis::decode(&group.genesis).map_err(|e| host::fail("internal", e.to_string()))?;
        receipt
            .verify(&genesis.host_head_pk)
            .map_err(|e| host::fail("policy_rejected", e.to_string()))?;
        let env = Envelope::decode(&operation.envelope)
            .map_err(|e| host::fail("internal", e.to_string()))?;
        if receipt.group_id != group.group_id
            || receipt.operation_nonce != operation.nonce
            || receipt.request_hash != *blake3::hash(&env.payload).as_bytes()
            || receipt.previous_authority_hash != env.header.authority_hash
            || receipt.epoch != env.header.epoch
            || receipt.entry_hash != env.chain_hash(receipt.appended_at_ms, receipt.log_seq)
        {
            return Err(host::fail("policy_rejected", "role receipt binding"));
        }
        let expected = ramflux_crypto::large_group::AuthorityLink {
            previous_hash: receipt.previous_authority_hash,
            change: ramflux_crypto::large_group::AuthorityChange::Role(
                SignedReq::decode(&env.payload)
                    .map_err(|e| host::fail("policy_rejected", e.to_string()))?,
            ),
            log_seq: receipt.log_seq,
            appended_at_ms: receipt.appended_at_ms,
            entry_hash: receipt.entry_hash,
        };
        if expected.hash() != receipt.authority_hash {
            return Err(host::fail("policy_rejected", "role receipt successor"));
        }
        parts.store.write("rf/lg/role-receipt", &operation.nonce, &receipt.encode())?;
    } else {
        let receipt = commit::parse_receipt(&session::reply_bytes(response)?)?;
        parts.store.note_accepted(&group.group_id, receipt.log_seq, &operation.envelope)?;
    }
    Ok(())
}

fn command_input(
    method: &str,
    body: &Value,
    operation_id: &str,
) -> Result<([u8; 32], [u8; 32]), SdkError> {
    if operation_id.is_empty() || operation_id.len() > 256 {
        return Err(host::fail("bad_request", "operation_id must be 1..256 bytes"));
    }
    let id = body
        .get("group_id")
        .and_then(Value::as_str)
        .ok_or_else(|| host::fail("bad_request", "group_id"))?;
    let group_id = host::b64_fixed::<32>(id)?;
    let object = body.as_object().ok_or_else(|| host::fail("bad_request", "authority body"))?;
    if object.keys().any(|field| {
        !matches!(field.as_str(), "group_id" | "to" | "anchor" | "role")
            || (method != "group.role.set" && matches!(field.as_str(), "anchor" | "role"))
            || (method == "group.dissolve" && field == "to")
            || (method == "group.role.set" && field == "to")
    }) {
        return Err(host::fail("bad_request", "unknown authority input field"));
    }
    Ok((group_id, super::own_control::input_fingerprint(method, body)?))
}
