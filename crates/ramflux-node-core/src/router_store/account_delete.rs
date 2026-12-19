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

pub(crate) fn decode_stored_custody_account(
    bytes: &[u8],
) -> Result<StoredCustodyAccount, NodeCoreError> {
    if bytes.len() > MAX_ACCOUNT_STATE_BYTES {
        return Err(NodeCoreError::Capacity { resource: "custody account authority bytes" });
    }
    if bytes.len() <= MAX_TOMBSTONE_BYTES
        && let Ok(tombstone) = ramflux_protocol::custody::decode::<DeletedAccountTombstoneV1>(
            bytes,
            MAX_TOMBSTONE_BYTES,
        )
        && tombstone.schema == DELETED_ACCOUNT_TOMBSTONE_SCHEMA
        && tombstone.version == 1
    {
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
            let entry: AccountDeleteOutboxEntryV1 =
                ramflux_protocol::custody::decode(value.value(), MAX_OUTBOX_ROW_BYTES)
                    .map_err(error)?;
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
