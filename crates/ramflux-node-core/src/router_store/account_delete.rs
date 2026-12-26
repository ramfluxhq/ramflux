// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable router tombstones (`custody_accounts_v3`), atomic 14-table account deletion wipe,
//! single-device branch self-revocation wipe, and central synchronization outbox
//! (`account_delete_outbox_v1`).

use super::{
    IdentityRegistry, InboxEntry, NodeCoreError, ROUTER_CURSOR_STATE_TABLE,
    ROUTER_DEACTIVATED_TARGET_TABLE, ROUTER_DELETED_TARGET_TABLE, ROUTER_INBOX_ENTRY_TABLE,
    ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE, ROUTER_SESSION_ENTRY_TABLE, RouterRedbStore,
    custody_accounts::ACCOUNTS, identity_registry, incarnation, incarnation_state, publication,
    put_bool, remove_inbox_entries_for_target, remove_key,
};
use crate::custody_authority::CustodyAccountState;
use ramflux_protocol::{
    account_reach::ReachRecord,
    custody::{
        AccountDeleteAuthorizationV1, DeviceRef, NodeAccountDeleteReceiptV1, PurgeRouteItem,
    },
    home_migration::ResolveResult,
};
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const DELETED_ACCOUNT_TOMBSTONE_SCHEMA: &str = "ramflux.router.account_delete_tombstone.v1";
const MAX_TOMBSTONE_BYTES: usize = 64 * 1024;
const MAX_ACCOUNT_STATE_BYTES: usize = 16 * 1024 * 1024;
const MAX_OUTBOX_ROW_BYTES: usize = crate::MAX_FEDERATION_ACCOUNT_DELETE_BYTES + 64 * 1024;

pub(crate) const ACCOUNT_DELETE_OUTBOX_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("account_delete_outbox_v1");
const SELF_REVOKED_DEVICES: TableDefinition<&str, u64> =
    TableDefinition::new("custody_self_revoked_devices_v1");
const PREKEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("custody_prekeys_v3");
const REGISTERED: TableDefinition<&str, &[u8]> = TableDefinition::new("custody_registered_v1");
const OPEN_ACCOUNT_POLICY: TableDefinition<&str, &[u8]> =
    TableDefinition::new("open_account_policy_v1");
const CONSENT_RECORDS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("custody_consent_history_v1");
const CONSENT_EXPIRY: TableDefinition<&str, &str> =
    TableDefinition::new("custody_consent_history_expiry_v1");
const CONSENT_USAGE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("custody_consent_history_usage_v1");
const KEY_PACKAGE_ONE_TIME: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("key_package_one_time_v1");
const KEY_PACKAGE_LAST_RESORT: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("key_package_last_resort_v1");
const KEY_PACKAGE_POPS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("key_package_pops_v1");
const AGENT_RETIREMENTS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("agent_retirements_v1");
const HOME_HEADS: TableDefinition<&str, &[u8]> = TableDefinition::new("home_head_v1");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletedAccountTombstoneV1 {
    pub schema: String,
    pub version: u8,
    pub account_anchor: String,
    pub operation_id: String,
    pub deleted_at: u64,
    pub final_device_set_epoch: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_agent_anchors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<NodeAccountDeleteReceiptV1>,
}

impl DeletedAccountTombstoneV1 {
    #[must_use]
    pub fn new(
        account_anchor: String,
        operation_id: String,
        deleted_at: u64,
        final_device_set_epoch: u64,
        retired_agent_anchors: Vec<String>,
        receipt: Option<NodeAccountDeleteReceiptV1>,
    ) -> Self {
        Self {
            schema: DELETED_ACCOUNT_TOMBSTONE_SCHEMA.to_owned(),
            version: 1,
            account_anchor,
            operation_id,
            deleted_at,
            final_device_set_epoch,
            retired_agent_anchors,
            receipt,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeleteOutboxEntryV1 {
    pub account_anchor: String,
    pub operation_id: String,
    pub authorization: AccountDeleteAuthorizationV1,
    pub tombstone_committed_at: u64,
    pub revoked_device_count: u32,
    #[serde(default)]
    pub retired_agent_anchors: Vec<String>,
    pub purged_push_route_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<ResolveResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<ReachRecord>,
    #[serde(default)]
    pub routes: Vec<PurgeRouteItem>,
    pub need_username: bool,
    pub need_push: bool,
    #[serde(default)]
    pub need_notify_purge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub central_username_receipt: Option<ramflux_protocol::custody::CentralAccountDeleteReceiptV1>,
    pub attempts: u32,
    pub next_retry_at: u64,
}

/// Pluggable same-node mTLS mesh coordination port for `ramflux-router` account deletion and
/// branch self-revocation.
pub trait AccountDeleteCoordinator: Send + Sync {
    /// Harvest sealed push routes `(rt, st)` and wipe local notify tables.
    ///
    /// # Errors
    /// Returns transport or notify errors before router tombstone commit.
    fn notify_purge(
        &self,
        request: &crate::NotifyAccountDeleteRequest,
    ) -> Result<crate::NotifyAccountDeleteResponse, NodeCoreError>;

    /// Tear down live gateway sessions and purge persisted resume tokens.
    ///
    /// # Errors
    /// Returns transport or gateway errors.
    fn gateway_purge_sessions(
        &self,
        request: &crate::GatewayPurgeSessionsRequest,
    ) -> Result<crate::GatewayPurgeSessionsResponse, NodeCoreError>;

    /// Retire attachment reservations and scoped grants owned by `account_anchors` on relay.
    ///
    /// # Errors
    /// Returns transport or relay errors.
    fn relay_retire_owners(&self, account_anchors: &[String]) -> Result<(), NodeCoreError>;

    /// Drive Central Username Directory `/v1/accounts/delete` and Central Push `purge_routes`.
    ///
    /// # Errors
    /// Returns transport or federation errors.
    fn federation_sync(
        &self,
        request: &crate::FederationAccountDeleteRequest,
    ) -> Result<crate::FederationAccountDeleteResponse, NodeCoreError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StoredCustodyAccount {
    Active(Box<CustodyAccountState>),
    Deleted(Box<DeletedAccountTombstoneV1>),
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentUsageRow {
    rows: u64,
    bytes: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentHistoricalRow {
    expires_at: u64,
    publication: crate::CustodyPublication,
}

pub(crate) struct AccountDeleteCommitPlan<'a> {
    pub tombstones: &'a [DeletedAccountTombstoneV1],
    pub retired_agents: &'a [(String, DeviceRef)],
    pub owner_anchor: &'a str,
    pub updated_registry: &'a IdentityRegistry,
    pub outbox: Option<&'a AccountDeleteOutboxEntryV1>,
    pub seed_targets: &'a [String],
    pub now: u64,
}

fn error(source: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::Redb(source.to_string())
}

/// Decode an internal `redb` JSON row that carries `#[serde(default)]` rolling-upgrade fields
/// while still enforcing byte cap, nesting depth `<= 16`, strict I-JSON, and `deny_unknown_fields`,
/// returning both the typed value and the original parsed JSON value for exact wire-subtree checks.
fn decode_stored_json_row<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    limit: usize,
) -> Result<(T, serde_json::Value), NodeCoreError> {
    if bytes.len() > limit {
        return Err(error("stored custody row byte budget exceeded"));
    }
    let mut depth = 0_u32;
    let mut quoted = false;
    let mut escaped = false;
    for &byte in bytes {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 16 {
                        return Err(error("stored custody row nesting exceeds 16"));
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    let raw: serde_json::Value = ramflux_protocol::parse_i_json(bytes).map_err(error)?;
    let typed: T = serde_json::from_value(raw.clone()).map_err(error)?;
    Ok((typed, raw))
}

fn require_exact_wire_subtree<T: Serialize>(
    raw: &serde_json::Value,
    field: &str,
    typed: &T,
) -> Result<(), NodeCoreError> {
    let expected = serde_json::to_value(typed).map_err(error)?;
    if raw.get(field) != Some(&expected) {
        return Err(error("custody wire fields must be explicit and exact"));
    }
    Ok(())
}

pub(crate) fn decode_stored_custody_account(
    bytes: &[u8],
) -> Result<StoredCustodyAccount, NodeCoreError> {
    if bytes.len() > MAX_ACCOUNT_STATE_BYTES {
        return Err(NodeCoreError::Capacity { resource: "custody account authority bytes" });
    }
    if bytes.len() <= MAX_TOMBSTONE_BYTES
        && let Ok((tombstone, raw)) =
            decode_stored_json_row::<DeletedAccountTombstoneV1>(bytes, MAX_TOMBSTONE_BYTES)
        && tombstone.schema == DELETED_ACCOUNT_TOMBSTONE_SCHEMA
        && tombstone.version == 1
    {
        if let Some(receipt) = &tombstone.receipt {
            require_exact_wire_subtree(&raw, "receipt", receipt)?;
        }
        return Ok(StoredCustodyAccount::Deleted(Box::new(tombstone)));
    }
    let state: CustodyAccountState =
        ramflux_protocol::custody::decode(bytes, MAX_ACCOUNT_STATE_BYTES).map_err(error)?;
    Ok(StoredCustodyAccount::Active(Box::new(state)))
}

fn table_exists(tx: &redb::WriteTransaction, name: &str) -> Result<bool, NodeCoreError> {
    Ok(tx.list_tables().map_err(error)?.any(|h| h.name() == name))
}

fn target_belongs_to_anchors(target: &str, anchors: &BTreeSet<&str>) -> bool {
    if anchors.contains(target) {
        return true;
    }
    ramflux_protocol::parse_qualified_device_id(target)
        .ok()
        .flatten()
        .is_some_and(|(root, _)| anchors.contains(root.as_str()))
}

fn wipe_key_packages_for_anchor(
    tx: &redb::WriteTransaction,
    anchor: &str,
) -> Result<(), NodeCoreError> {
    let prefix = anchor.as_bytes();
    for definition in [KEY_PACKAGE_ONE_TIME, KEY_PACKAGE_LAST_RESORT, KEY_PACKAGE_POPS] {
        if !table_exists(tx, definition.name())? {
            continue;
        }
        let mut table = tx.open_table(definition).map_err(error)?;
        let mut keys = Vec::new();
        for entry in table.range(prefix..).map_err(error)? {
            let (key, _) = entry.map_err(error)?;
            if !key.value().starts_with(prefix) {
                break;
            }
            keys.push(key.value().to_vec());
        }
        for key in keys {
            table.remove(key.as_slice()).map_err(error)?;
        }
    }
    Ok(())
}

fn wipe_key_packages_for_device(
    tx: &redb::WriteTransaction,
    anchor: &str,
    device_id: &str,
) -> Result<(), NodeCoreError> {
    let Ok(device_len) = u8::try_from(device_id.len()) else {
        return Ok(());
    };
    if anchor.len() != 43 || device_id.is_empty() || device_id.len() > 128 {
        return Ok(());
    }
    let mut dev_key = Vec::with_capacity(44 + device_id.len());
    dev_key.extend_from_slice(anchor.as_bytes());
    dev_key.push(device_len);
    dev_key.extend_from_slice(device_id.as_bytes());

    for definition in [KEY_PACKAGE_LAST_RESORT, KEY_PACKAGE_POPS] {
        if table_exists(tx, definition.name())? {
            let mut table = tx.open_table(definition).map_err(error)?;
            table.remove(dev_key.as_slice()).map_err(error)?;
        }
    }
    if table_exists(tx, KEY_PACKAGE_ONE_TIME.name())? {
        let mut start = dev_key.clone();
        start.extend_from_slice(&0_u64.to_be_bytes());
        let mut end = dev_key;
        end.extend_from_slice(&u64::MAX.to_be_bytes());
        let mut table = tx.open_table(KEY_PACKAGE_ONE_TIME).map_err(error)?;
        let mut keys = Vec::new();
        for entry in table.range(start.as_slice()..=end.as_slice()).map_err(error)? {
            let (key, _) = entry.map_err(error)?;
            keys.push(key.value().to_vec());
        }
        for key in keys {
            table.remove(key.as_slice()).map_err(error)?;
        }
    }
    Ok(())
}

fn wipe_consent_history_for_anchor(
    tx: &redb::WriteTransaction,
    anchor: &str,
) -> Result<(), NodeCoreError> {
    if !table_exists(tx, CONSENT_RECORDS.name())? {
        return Ok(());
    }
    let prefix = format!("{anchor}/");
    let mut removed_rows = 0_u64;
    let mut removed_bytes = 0_u64;
    let mut record_keys = Vec::new();
    let mut expiry_keys = Vec::new();
    {
        let records = tx.open_table(CONSENT_RECORDS).map_err(error)?;
        for item in records.range(prefix.as_str()..).map_err(error)? {
            let (k, v) = item.map_err(error)?;
            if !k.value().starts_with(prefix.as_str()) {
                break;
            }
            let key_str = k.value().to_owned();
            let len_u64 = u64::try_from(v.value().len()).unwrap_or(0);
            if let Ok(hist) = ramflux_protocol::custody::decode::<ConsentHistoricalRow>(
                v.value(),
                MAX_ACCOUNT_STATE_BYTES,
            ) {
                expiry_keys.push(format!("{:020}/{key_str}", hist.expires_at));
            }
            record_keys.push(key_str);
            removed_rows = removed_rows.saturating_add(1);
            removed_bytes = removed_bytes.saturating_add(len_u64);
        }
    }
    if !record_keys.is_empty() {
        let mut records = tx.open_table(CONSENT_RECORDS).map_err(error)?;
        for k in &record_keys {
            records.remove(k.as_str()).map_err(error)?;
        }
    }
    if !expiry_keys.is_empty() && table_exists(tx, CONSENT_EXPIRY.name())? {
        let mut expiry = tx.open_table(CONSENT_EXPIRY).map_err(error)?;
        for ek in &expiry_keys {
            expiry.remove(ek.as_str()).map_err(error)?;
        }
    }
    if table_exists(tx, CONSENT_USAGE.name())? {
        let mut usage = tx.open_table(CONSENT_USAGE).map_err(error)?;
        usage.remove(anchor).map_err(error)?;
        let global_bytes = if removed_rows > 0 {
            usage.get("").map_err(error)?.map(|v| v.value().to_vec())
        } else {
            None
        };
        if let Some(global_bytes) = global_bytes
            && let Ok(mut global) =
                ramflux_protocol::custody::decode::<ConsentUsageRow>(&global_bytes, 256)
        {
            global.rows = global.rows.saturating_sub(removed_rows);
            global.bytes = global.bytes.saturating_sub(removed_bytes);
            let encoded = ramflux_protocol::canonical_json_bytes(&global).map_err(error)?;
            usage.insert("", encoded.as_slice()).map_err(error)?;
        }
    }
    Ok(())
}

impl RouterRedbStore {
    /// Return `true` when `custody_accounts_v3[anchor]` holds a [`DeletedAccountTombstoneV1`].
    ///
    /// # Errors
    /// Returns storage or decoding errors.
    pub fn is_account_deleted_in_db(&self, anchor: &str) -> Result<bool, NodeCoreError> {
        Ok(self.deleted_account_tombstone(anchor)?.is_some())
    }

    /// Load a durable [`DeletedAccountTombstoneV1`] for `anchor` if one exists.
    ///
    /// # Errors
    /// Returns storage or decoding errors.
    pub fn deleted_account_tombstone(
        &self,
        anchor: &str,
    ) -> Result<Option<DeletedAccountTombstoneV1>, NodeCoreError> {
        let tx = self.db.begin_read().map_err(error)?;
        let table = match tx.open_table(ACCOUNTS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(error(e)),
        };
        let Some(value) = table.get(anchor).map_err(error)? else {
            return Ok(None);
        };
        match decode_stored_custody_account(value.value())? {
            StoredCustodyAccount::Deleted(tombstone) => Ok(Some(*tombstone)),
            StoredCustodyAccount::Active(_) => Ok(None),
        }
    }

    /// Discover all qualified device targets (`<anchor>:<device_id>`) persisted across router
    /// tables for `anchors`.
    ///
    /// # Errors
    /// Returns redb read errors.
    pub(crate) fn discover_targets_for_anchors(
        &self,
        anchors: &[String],
        seed_targets: &[String],
    ) -> Result<Vec<String>, NodeCoreError> {
        let anchor_set: BTreeSet<&str> = anchors.iter().map(String::as_str).collect();
        let mut targets: BTreeSet<String> = seed_targets.iter().cloned().collect();
        let read_txn = self.db.begin_read().map_err(error)?;
        for definition in
            [PREKEYS, REGISTERED, ROUTER_SESSION_ENTRY_TABLE, ROUTER_CURSOR_STATE_TABLE]
        {
            if let Ok(table) = read_txn.open_table(definition) {
                for entry in table.iter().map_err(error)? {
                    let (key, _) = entry.map_err(error)?;
                    if target_belongs_to_anchors(key.value(), &anchor_set) {
                        targets.insert(key.value().to_owned());
                    }
                }
            }
        }
        if let Ok(table) = read_txn.open_table(SELF_REVOKED_DEVICES) {
            for entry in table.iter().map_err(error)? {
                let (key, _) = entry.map_err(error)?;
                if target_belongs_to_anchors(key.value(), &anchor_set) {
                    targets.insert(key.value().to_owned());
                }
            }
        }
        if let Ok(table) = read_txn.open_table(ROUTER_INBOX_ENTRY_TABLE) {
            for entry in table.iter().map_err(error)? {
                let (_, value) = entry.map_err(error)?;
                if let Ok(inbox_entry) =
                    ramflux_protocol::custody::decode::<InboxEntry>(value.value(), 4 * 1024 * 1024)
                    && target_belongs_to_anchors(&inbox_entry.target_delivery_id, &anchor_set)
                {
                    targets.insert(inbox_entry.target_delivery_id);
                }
            }
        }
        Ok(targets.into_iter().collect())
    }

    /// Atomically commit `DeletedAccountTombstoneV1` rows, cascade agent retirements, wipe all
    /// custody/prekey/key-package/policy/inbox/cursor/session tables, checkpoint the updated
    /// [`IdentityRegistry`], fence remote notify owner mirrors, and persist `account_delete_outbox_v1`.
    ///
    /// # Errors
    /// Returns storage, serialization, or notification-fence errors.
    #[allow(
        clippy::too_many_lines,
        reason = "single atomic write transaction committing tombstones, outbox, and 14-table wipe"
    )]
    pub(crate) fn commit_account_delete(
        &self,
        plan: &AccountDeleteCommitPlan<'_>,
    ) -> Result<Vec<String>, NodeCoreError> {
        let anchors: Vec<String> =
            plan.tombstones.iter().map(|t| t.account_anchor.clone()).collect();
        let anchor_set: BTreeSet<&str> = anchors.iter().map(String::as_str).collect();
        let targets = self.discover_targets_for_anchors(&anchors, plan.seed_targets)?;

        let mut encoded_tombstones = Vec::with_capacity(plan.tombstones.len());
        for tombstone in plan.tombstones {
            let bytes = ramflux_protocol::canonical_json_bytes(tombstone).map_err(error)?;
            encoded_tombstones.push((tombstone.account_anchor.clone(), bytes));
        }
        let encoded_outbox = plan
            .outbox
            .map(|entry| {
                ramflux_protocol::canonical_json_bytes(entry)
                    .map(|bytes| (entry.account_anchor.clone(), bytes))
                    .map_err(error)
            })
            .transpose()?;

        let prepared_notify = self.prepare_notify_owner_tombstones(&encoded_tombstones)?;
        let pub_core = self.publication.lock().map_err(incarnation::error)?.clone();
        let mut retirements = Vec::new();
        if let Some(core) = &pub_core {
            for target in &targets {
                retirements.push(core.retire_target(target)?);
            }
        }

        let write_txn = self.begin_write().map_err(error)?;
        {
            let mut accounts = write_txn.open_table(ACCOUNTS).map_err(error)?;
            for (anchor, bytes) in &encoded_tombstones {
                accounts.insert(anchor.as_str(), bytes.as_slice()).map_err(error)?;
            }
        }
        if !plan.retired_agents.is_empty() {
            let mut retire_table = write_txn.open_table(AGENT_RETIREMENTS).map_err(error)?;
            for (agent_anchor, issuer) in plan.retired_agents {
                if retire_table.get(agent_anchor.as_str()).map_err(error)?.is_none() {
                    let record = super::agent_host::AgentRetirement {
                        owner_anchor: plan.owner_anchor.to_owned(),
                        retired_by: issuer.clone(),
                        retired_at: plan.now,
                    };
                    let bytes = ramflux_protocol::canonical_json_bytes(&record).map_err(error)?;
                    retire_table.insert(agent_anchor.as_str(), bytes.as_slice()).map_err(error)?;
                }
            }
        }
        if table_exists(&write_txn, HOME_HEADS.name())? {
            let mut heads = write_txn.open_table(HOME_HEADS).map_err(error)?;
            for anchor in &anchors {
                heads.remove(anchor.as_str()).map_err(error)?;
            }
        }
        if table_exists(&write_txn, OPEN_ACCOUNT_POLICY.name())? {
            let mut policy = write_txn.open_table(OPEN_ACCOUNT_POLICY).map_err(error)?;
            for anchor in &anchors {
                policy.remove(anchor.as_str()).map_err(error)?;
            }
        }
        for anchor in &anchors {
            wipe_consent_history_for_anchor(&write_txn, anchor)?;
            wipe_key_packages_for_anchor(&write_txn, anchor)?;
        }
        for definition in [PREKEYS, REGISTERED] {
            if table_exists(&write_txn, definition.name())? {
                let mut table = write_txn.open_table(definition).map_err(error)?;
                for target in &targets {
                    table.remove(target.as_str()).map_err(error)?;
                }
            }
        }
        if table_exists(&write_txn, SELF_REVOKED_DEVICES.name())? {
            let mut table = write_txn.open_table(SELF_REVOKED_DEVICES).map_err(error)?;
            for target in &targets {
                table.remove(target.as_str()).map_err(error)?;
            }
        }
        for target in &targets {
            remove_key(&write_txn, ROUTER_SESSION_ENTRY_TABLE, target)?;
            remove_key(&write_txn, ROUTER_CURSOR_STATE_TABLE, target)?;
            remove_key(&write_txn, incarnation_state::TABLE, target)?;
            remove_key(&write_txn, publication::persistence::TABLE, target)?;
            put_bool(&write_txn, ROUTER_DEACTIVATED_TARGET_TABLE, target, false)?;
            put_bool(&write_txn, ROUTER_DELETED_TARGET_TABLE, target, true)?;
            remove_inbox_entries_for_target(&write_txn, target)?;
        }
        if table_exists(&write_txn, ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE.name())? {
            let mut local_deliv =
                write_txn.open_table(ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE).map_err(error)?;
            let mut remove_ids = Vec::new();
            for item in local_deliv.iter().map_err(error)? {
                let (k, v) = item.map_err(error)?;
                if let Ok(env) = ramflux_protocol::custody::decode::<ramflux_protocol::Envelope>(
                    v.value(),
                    4 * 1024 * 1024,
                ) && (targets.contains(&env.target_delivery_id)
                    || target_belongs_to_anchors(&env.target_delivery_id, &anchor_set))
                {
                    remove_ids.push(k.value().to_owned());
                }
            }
            for id in remove_ids {
                local_deliv.remove(id.as_str()).map_err(error)?;
            }
        }
        if let Some((anchor, bytes)) = &encoded_outbox {
            write_txn
                .open_table(ACCOUNT_DELETE_OUTBOX_TABLE)
                .map_err(error)?
                .insert(anchor.as_str(), bytes.as_slice())
                .map_err(error)?;
        }
        identity_registry::checkpoint(&write_txn, plan.updated_registry)?;
        let committed_notify = RouterRedbStore::commit_notify_owner(&write_txn, &prepared_notify)?;
        crate::durability_io::boundary(&self.path, "account_delete_commit", || {
            write_txn.commit().map_err(std::io::Error::other)
        })
        .map_err(incarnation::error)?;

        for retirement in retirements {
            retirement.commit();
        }
        let _ = self.publish_notify_owner(&prepared_notify, &committed_notify);
        self.observe_custody_publication_commit();
        Ok(targets)
    }

    /// Update the signed [`NodeAccountDeleteReceiptV1`] on a committed tombstone and clear or
    /// reschedule its `account_delete_outbox_v1` row.
    ///
    /// # Errors
    /// Returns storage or serialization errors.
    pub fn finalize_account_delete_tombstone(
        &self,
        anchor: &str,
        receipt: &NodeAccountDeleteReceiptV1,
        clear_outbox: bool,
        outbox_update: Option<&AccountDeleteOutboxEntryV1>,
    ) -> Result<DeletedAccountTombstoneV1, NodeCoreError> {
        let write_txn = self.begin_write().map_err(error)?;
        let updated = {
            let mut accounts = write_txn.open_table(ACCOUNTS).map_err(error)?;
            let existing = accounts
                .get(anchor)
                .map_err(error)?
                .map(|v| v.value().to_vec())
                .ok_or(NodeCoreError::AccountDeleted)?;
            let StoredCustodyAccount::Deleted(mut tombstone) =
                decode_stored_custody_account(&existing)?
            else {
                return Err(NodeCoreError::InvalidConfiguration(
                    "expected deleted tombstone in custody_accounts_v3".into(),
                ));
            };
            tombstone.receipt = Some(receipt.clone());
            let bytes = ramflux_protocol::canonical_json_bytes(&*tombstone).map_err(error)?;
            accounts.insert(anchor, bytes.as_slice()).map_err(error)?;
            *tombstone
        };
        if table_exists(&write_txn, ACCOUNT_DELETE_OUTBOX_TABLE.name())? || outbox_update.is_some()
        {
            let mut outbox = write_txn.open_table(ACCOUNT_DELETE_OUTBOX_TABLE).map_err(error)?;
            if clear_outbox {
                outbox.remove(anchor).map_err(error)?;
            } else if let Some(entry) = outbox_update {
                let bytes = ramflux_protocol::canonical_json_bytes(entry).map_err(error)?;
                outbox.insert(anchor, bytes.as_slice()).map_err(error)?;
            }
        }
        write_txn.commit().map_err(error)?;
        Ok(updated)
    }

    /// Read up to `limit` due [`AccountDeleteOutboxEntryV1`] rows with `next_retry_at <= now`.
    ///
    /// # Errors
    /// Returns redb read or JSON decoding errors.
    pub fn due_account_delete_outbox(
        &self,
        now: u64,
        limit: usize,
    ) -> Result<Vec<AccountDeleteOutboxEntryV1>, NodeCoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let read_txn = self.db.begin_read().map_err(error)?;
        let table = match read_txn.open_table(ACCOUNT_DELETE_OUTBOX_TABLE) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(error(e)),
        };
        let mut due = Vec::new();
        for item in table.iter().map_err(error)? {
            let (_, value) = item.map_err(error)?;
            let (entry, raw): (AccountDeleteOutboxEntryV1, _) =
                decode_stored_json_row(value.value(), MAX_OUTBOX_ROW_BYTES)?;
            require_exact_wire_subtree(&raw, "authorization", &entry.authorization)?;
            if let Some(central) = &entry.central_username_receipt {
                require_exact_wire_subtree(&raw, "central_username_receipt", central)?;
            }
            if entry.next_retry_at <= now {
                due.push(entry);
                if due.len() >= limit {
                    break;
                }
            }
        }
        Ok(due)
    }

    /// Check whether `target` has self-revoked at or above `device_epoch` via `SelfRevokeBranch`.
    ///
    /// # Errors
    /// Returns redb read errors.
    pub(crate) fn is_device_self_revoked(
        &self,
        target: &str,
        device_epoch: u64,
    ) -> Result<bool, NodeCoreError> {
        let read_txn = self.db.begin_read().map_err(error)?;
        let table = match read_txn.open_table(SELF_REVOKED_DEVICES) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(e) => return Err(error(e)),
        };
        Ok(table.get(target).map_err(error)?.is_some_and(|guard| device_epoch <= guard.value()))
    }

    /// Durably fence a secondary device via `SELF_REVOKED_DEVICES` and wipe its prekeys, MLS key
    /// packages, active router session, and queued inbox entries upon `SelfRevokeBranch` without
    /// retiring `PublicationCore` (`inbox.retired`), so sibling/peer envelopes addressed to the
    /// unrevoked `CustodyRecord` slot do not trigger `IncarnationMismatch` on the sender's session.
    ///
    /// # Errors
    /// Returns storage errors.
    pub(crate) fn revoke_single_device(
        &self,
        anchor: &str,
        device_id: &str,
        device_epoch: u64,
    ) -> Result<String, NodeCoreError> {
        let target = ramflux_protocol::qualified_device_id(anchor, device_id).map_err(error)?;

        let write_txn = self.begin_write().map_err(error)?;
        {
            let mut revoked = write_txn.open_table(SELF_REVOKED_DEVICES).map_err(error)?;
            let next_epoch = revoked
                .get(target.as_str())
                .map_err(error)?
                .map_or(device_epoch, |existing| existing.value().max(device_epoch));
            revoked.insert(target.as_str(), next_epoch).map_err(error)?;
        }
        for definition in [PREKEYS, REGISTERED] {
            if table_exists(&write_txn, definition.name())? {
                write_txn
                    .open_table(definition)
                    .map_err(error)?
                    .remove(target.as_str())
                    .map_err(error)?;
            }
        }
        wipe_key_packages_for_device(&write_txn, anchor, device_id)?;
        remove_key(&write_txn, ROUTER_SESSION_ENTRY_TABLE, &target)?;
        remove_inbox_entries_for_target(&write_txn, &target)?;
        write_txn.commit().map_err(error)?;

        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ramflux_crypto::custody::{
        AccountDeleteAuthoritySigner, GenesisInput, MasterKey, RecoveryPhrase, SelfSigningKey,
        create_mobile_primary_genesis, sign_account_delete_authorization,
    };
    use ramflux_protocol::custody::{AccountDeleteAuthorityKind, AccountDeleteAuthorizationBodyV1};
    use zeroize::Zeroizing;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn sample_outbox_entry(now: u64) -> TestResult<AccountDeleteOutboxEntryV1> {
        let master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[0x41; 32])?)?;
        let primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([0x42; 32]));
        let branch =
            ramflux_crypto::create_custody_device_branch("del-alice", "phone", 1, [0x43; 32]);
        let agreement = ramflux_crypto::X25519KeyPair::from_seed([0x44; 32]);
        let record = create_mobile_primary_genesis(
            &master,
            &primary,
            &branch,
            &agreement,
            GenesisInput {
                principal_kind: ramflux_protocol::PrincipalKind::Human,
                display_name: "Alice".into(),
                issued_at: now,
                master_cert_id: ramflux_protocol::encode_base64url([0x45; 32]),
                branch_cert_id: ramflux_protocol::encode_base64url([0x46; 32]),
                external_human_primary: None,
            },
        )?;
        let anchor = record.body.account_anchor.clone();
        let body = AccountDeleteAuthorizationBodyV1 {
            operation_id: ramflux_protocol::encode_base64url([0x47; 32]),
            account_anchor: anchor.clone(),
            anchor_version: 2,
            home_node_id: "vd2".into(),
            home_node_public_key: ramflux_protocol::encode_base64url([0x48; 32]),
            issuer_device_ref: DeviceRef {
                account_anchor: anchor.clone(),
                device_id: "phone".into(),
                device_epoch: 1,
            },
            device_set_epoch: record.body.device_set_epoch,
            custody_record_hash: ramflux_protocol::custody::object_hash(&record)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: now,
            expires_at: now + 300,
        };
        let authorization = sign_account_delete_authorization(
            AccountDeleteAuthoritySigner::SelfSigning(&primary),
            &branch,
            body,
            ramflux_protocol::custody::Publication { record, compacted_ids: None },
            now,
        )?;
        Ok(AccountDeleteOutboxEntryV1 {
            account_anchor: anchor,
            operation_id: authorization.body.operation_id.clone(),
            authorization,
            tombstone_committed_at: now,
            revoked_device_count: 1,
            retired_agent_anchors: Vec::new(),
            purged_push_route_count: 0,
            history: None,
            reach: None,
            routes: Vec::new(),
            need_username: true,
            need_push: false,
            need_notify_purge: false,
            central_username_receipt: None,
            attempts: 0,
            next_retry_at: now,
        })
    }

    #[test]
    fn due_account_delete_outbox_decodes_rolling_upgrade_default_omitted_rows_and_rejects_unknown()
    -> TestResult {
        let now = 1_797_900_000;
        let path = ramflux_test_support::TestPath::new()
            .expect("test: fixture dir")
            .child("outbox-default-roundtrip.redb");
        let store = RouterRedbStore::open_without_wal(&path)?;
        let entry = sample_outbox_entry(now)?;
        let mut raw = serde_json::to_value(&entry)?;
        let obj = raw.as_object_mut().ok_or("outbox object")?;
        // Simulate a row persisted by an earlier release before `need_notify_purge`,
        // `retired_agent_anchors`, and `routes` existed on `AccountDeleteOutboxEntryV1`.
        obj.remove("need_notify_purge");
        obj.remove("retired_agent_anchors");
        obj.remove("routes");
        {
            let tx = store.begin_write()?;
            tx.open_table(ACCOUNT_DELETE_OUTBOX_TABLE)?
                .insert(entry.account_anchor.as_str(), serde_json::to_vec(&raw)?.as_slice())?;
            tx.commit()?;
        }
        let due = store.due_account_delete_outbox(now, 8)?;
        assert_eq!(due.len(), 1);
        assert!(!due[0].need_notify_purge);
        assert_eq!(due[0].retired_agent_anchors, [] as [String; 0]);
        assert_eq!(due[0].routes.len(), 0);

        // Negative control 1: unknown top-level field must fail closed (`deny_unknown_fields`).
        let mut with_unknown = raw.clone();
        with_unknown
            .as_object_mut()
            .ok_or("object")?
            .insert("unexpected_field".into(), serde_json::json!(true));
        {
            let tx = store.begin_write()?;
            tx.open_table(ACCOUNT_DELETE_OUTBOX_TABLE)?.insert(
                entry.account_anchor.as_str(),
                serde_json::to_vec(&with_unknown)?.as_slice(),
            )?;
            tx.commit()?;
        }
        assert!(store.due_account_delete_outbox(now, 8).is_err());

        // Negative control 2: omitting `compacted_ids: null` inside embedded `authorization`
        // must fail closed under strict `custody::decode` verification.
        let mut partial_auth = raw;
        partial_auth["authorization"]["custody_publication"]
            .as_object_mut()
            .ok_or("publication object")?
            .remove("compacted_ids");
        {
            let tx = store.begin_write()?;
            tx.open_table(ACCOUNT_DELETE_OUTBOX_TABLE)?.insert(
                entry.account_anchor.as_str(),
                serde_json::to_vec(&partial_auth)?.as_slice(),
            )?;
            tx.commit()?;
        }
        assert!(store.due_account_delete_outbox(now, 8).is_err());
        Ok(())
    }
}
