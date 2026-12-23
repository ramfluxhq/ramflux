// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]

use crate::{
    AbuseReportRecord, AccountLifecycleRecord, CursorAckState, HomeNodeMigrationRecord,
    HomeNodeRouteRecord, IdentityLifecycleTombstone, IdentityLineageEventRecord, IdentityRegistry,
    InboxEntry, NodeCoreError, NodeReplayGuardState, OpaqueDeviceInbox, ROUTER_ABUSE_REPORT_KEY,
    ROUTER_ABUSE_REPORT_TABLE, ROUTER_CURSOR_STATE_TABLE, ROUTER_DEACTIVATED_TARGET_TABLE,
    ROUTER_DEACTIVATED_TARGETS_KEY, ROUTER_DELETED_TARGET_TABLE, ROUTER_DELETED_TARGETS_KEY,
    ROUTER_HOME_NODE_MIGRATION_KEY, ROUTER_HOME_NODE_ROUTE_KEY, ROUTER_IDENTITY_LINEAGE_EVENTS_KEY,
    ROUTER_IDENTITY_LINEAGE_HEADS_KEY, ROUTER_IDENTITY_REGISTRY_KEY, ROUTER_INBOX_ENTRY_TABLE,
    ROUTER_INBOX_SLICE_KEY, ROUTER_LIFECYCLE_RECORD_TABLE, ROUTER_LIFECYCLE_STATE_KEY,
    ROUTER_LIFECYCLE_TOMBSTONE_KEY, ROUTER_LIFECYCLE_TOMBSTONE_TABLE,
    ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE, ROUTER_REPLAY_GUARD_STATE_KEY, ROUTER_REPLAY_TUPLE_TABLE,
    ROUTER_SESSION_CHECKPOINT_KEY, ROUTER_SESSION_ENTRY_TABLE, ROUTER_SNAPSHOT_TABLE, RouterCore,
    RouterWalLocalDelivery, RouterWalStore, SessionDescriptor, SessionRegistry, inbox_retain_until,
    load_snapshot, now_unix_seconds, save_snapshot,
};
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(test)]
pub(crate) type DurableIngressSnapshot = (u64, [u8; 32], u64, (u64, u64), usize);

pub mod account_delete;
pub use account_delete::{
    AccountDeleteCoordinator, AccountDeleteOutboxEntryV1, DELETED_ACCOUNT_TOMBSTONE_SCHEMA,
    DeletedAccountTombstoneV1,
};
mod agent_publish;
mod custody;
mod custody_accounts;
mod open_account_policy;
pub(crate) use agent_publish::{AgentPublicationWrite, StoredAgentPublish, agent_host};
pub(crate) mod direct_write;
pub(crate) use custody_accounts::CustodyAccountWrite;
mod custody_budget_policy;
pub use custody_accounts::CustodyPublicationBudgetRow;
mod custody_history;
pub(crate) mod dm_order;
pub(crate) mod expiry_index;
mod identity_registry;
pub(crate) mod incarnation;
pub(crate) mod incarnation_state;
pub mod key_packages;
pub(crate) mod lg_store;
mod migration_barrier;
pub mod publication;
mod retention;
pub mod sender_retry;
pub(crate) mod settlement;
mod startup_format;
mod submission_barrier;
mod tuple_format;
pub use identity_registry::IdentityJournalDiscardReport;
pub use submission_barrier::SubmissionLease;

const ROUTER_COMMIT_BATCH_MAX_ENV: &str = "RAMFLUX_ROUTER_COMMIT_BATCH_MAX";
const ROUTER_COMMIT_BATCH_MAX_DEFAULT: usize = 256;
const ROUTER_COMMIT_WINDOW_US_ENV: &str = "RAMFLUX_ROUTER_COMMIT_WINDOW_US";
const ROUTER_COMMIT_WINDOW_US_DEFAULT: u64 = 1_000;
const ROUTER_COMMIT_QUEUE_CAPACITY_ENV: &str = "RAMFLUX_ROUTER_COMMIT_QUEUE_CAPACITY";
const ROUTER_COMMIT_QUEUE_CAPACITY_DEFAULT: usize = 4_096;
const ROUTER_GROUP_COMMIT_ENV: &str = "RAMFLUX_ROUTER_GROUP_COMMIT";
const ROUTER_WAL_ENABLED_ENV: &str = "RAMFLUX_ROUTER_WAL";
const ROUTER_WAL_DIR_ENV: &str = "RAMFLUX_ROUTER_WAL_DIR";
const CUSTODY_NEW_PRINCIPALS_PER_DAY_ENV: &str = "RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_DAY";
const CUSTODY_NEW_PRINCIPALS_PER_MINUTE_ENV: &str = "RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_MINUTE";
const DEFAULT_CUSTODY_NEW_PRINCIPALS_PER_MINUTE: u64 = 4_096;

mod notify_owner;

pub struct RouterRedbStore {
    notify_authority: std::sync::OnceLock<Arc<crate::send_authority::AuthorityClient>>,
    db: Arc<redb::Database>,
    path: PathBuf,
    publication: std::sync::Mutex<Option<Arc<publication::PublicationCore>>>,
    commit_writer: Option<RouterCommitWriter>,
    pub(crate) submission_wal: Option<RouterWalStore>,
    submission_gates: submission_barrier::TargetGates,
    open_account_gate: std::sync::RwLock<()>,
    submission_admission: Arc<tokio::sync::Semaphore>,
    migration_root_gates: submission_barrier::TargetGates,
    pub(crate) inactive_migration_roots:
        std::sync::RwLock<BTreeMap<String, ramflux_protocol::home_migration::Refusal>>,
    pub(crate) inactive_migration_targets:
        std::sync::RwLock<BTreeMap<String, ramflux_protocol::home_migration::Refusal>>,
    sender_retries: Arc<sender_retry::Registry>,
    identity_registry_writes: std::sync::atomic::AtomicU64,
    custody_publication_writes: std::sync::atomic::AtomicU64,
    foreign_authority_writes: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    fail_next_registration_admission: std::sync::atomic::AtomicBool,
    custody_new_principals_per_day: u64,
    custody_new_principals_per_prefix_per_day: Option<u64>,
    custody_new_principals_per_minute: u64,
    #[cfg(test)]
    pub(crate) fail_next_migration_commit: std::sync::atomic::AtomicBool,
    pub(crate) attachment_verdicts: std::sync::Mutex<crate::home_migration_store::VerdictCache>,
    #[cfg(test)]
    pub(crate) attachment_verdict_hook:
        std::sync::Mutex<Option<crate::home_migration_store::VerdictHook>>,
}

impl Drop for RouterRedbStore {
    fn drop(&mut self) {
        // Drain writer ownership before resolving remaining non-writes. Routers
        // may outlive this store, but their publication view must not pin redb.
        let core =
            self.publication.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        drop(self.commit_writer.take());
        drop(self.submission_wal.take());
        if let Some(core) = core {
            core.shutdown();
        }
    }
}

struct RouterCommitWriter {
    sender: Option<mpsc::SyncSender<RouterCommitRequest>>,
    thread: Option<thread::JoinHandle<()>>,
}

struct RouterCommitRequest {
    op: RouterCommitOp,
    reply: mpsc::SyncSender<Result<(), NodeCoreError>>,
}

enum RouterCommitOp {
    Incarnated {
        ids: BTreeMap<String, (String, u64)>,
        inner: Box<RouterCommitOp>,
    },
    Forwarded {
        replay_key: String,
        replay_expires_at: i64,
        entry: Box<InboxEntry>,
        root: String,
        retain_until: i64,
    },
    Submission {
        replay_key: String,
        replay_expires_at: i64,
        entry: Option<Box<InboxEntry>>,
        local_delivery: Option<RouterWalLocalDelivery>,
    },
    ReplayTuple {
        replay_key: String,
        replay_expires_at: i64,
    },
    InboxEntry {
        entry: Box<InboxEntry>,
    },
    Fanout {
        replay_key: String,
        replay_expires_at: i64,
        sender_root_commitment: String,
        entries: Vec<InboxEntry>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct LocalDeliveryEnvelopeRecord {
    target_delivery_id: String,
    expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    assignment: Option<sender_retry::SenderAssignment>,
}

impl RouterCommitWriter {
    fn start(db: Arc<redb::Database>, path: PathBuf) -> Result<Self, NodeCoreError> {
        let batch_max =
            router_usize_env(ROUTER_COMMIT_BATCH_MAX_ENV, ROUTER_COMMIT_BATCH_MAX_DEFAULT).max(1);
        let queue_capacity = router_usize_env(
            ROUTER_COMMIT_QUEUE_CAPACITY_ENV,
            ROUTER_COMMIT_QUEUE_CAPACITY_DEFAULT,
        )
        .max(batch_max);
        let window = Duration::from_micros(router_u64_env(
            ROUTER_COMMIT_WINDOW_US_ENV,
            ROUTER_COMMIT_WINDOW_US_DEFAULT,
        ));
        let (sender, receiver) = mpsc::sync_channel(queue_capacity);
        let thread = thread::Builder::new()
            .name("ramflux-router-commit-writer".to_owned())
            .spawn(move || router_commit_writer_loop(&db, &path, &receiver, batch_max, window))
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        Ok(Self { sender: Some(sender), thread: Some(thread) })
    }

    fn commit(&self, op: RouterCommitOp) -> Result<(), NodeCoreError> {
        crate::fatal_durability::check()?;
        let (reply, response) = mpsc::sync_channel(1);
        self.sender
            .as_ref()
            .ok_or_else(|| NodeCoreError::ItestJson("router commit writer stopped".to_owned()))?
            .send(RouterCommitRequest { op, reply })
            .map_err(|source| {
                crate::fatal_durability::fence(false);
                NodeCoreError::ItestJson(format!("router commit writer stopped: {source}"))
            })?;
        response.recv().map_err(|source| {
            crate::fatal_durability::fence(false);
            NodeCoreError::ItestJson(format!("router commit response closed: {source}"))
        })?
    }
}

impl Drop for RouterCommitWriter {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}

fn router_commit_writer_loop(
    db: &redb::Database,
    path: &Path,
    receiver: &mpsc::Receiver<RouterCommitRequest>,
    batch_max: usize,
    window: Duration,
) {
    while crate::fatal_durability::check().is_ok() {
        let Ok(first) = receiver.recv() else { break };
        let Ok(batch_guard) = crate::fatal_durability::WriteGuard::new(false) else { return };
        if crate::fatal_durability::check().is_err() {
            return;
        }
        let mut batch = Vec::with_capacity(batch_max);
        batch.push(first);
        let deadline = Instant::now() + window;
        while batch.len() < batch_max {
            if crate::fatal_durability::check().is_err() {
                return;
            }
            match receiver.try_recv() {
                Ok(request) => batch.push(request),
                Err(mpsc::TryRecvError::Disconnected) => break,
                Err(mpsc::TryRecvError::Empty) => {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    match receiver.recv_timeout(deadline.saturating_duration_since(now)) {
                        Ok(request) => batch.push(request),
                        Err(
                            mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected,
                        ) => break,
                    }
                }
            }
        }
        let result = router_commit_batch(db, path, batch.iter().map(|request| &request.op));
        match result {
            Ok(()) => {
                for request in batch {
                    let Ok(_gate) = crate::fatal_durability::publication() else { return };
                    let _sent = request.reply.send(Ok(()));
                }
            }
            Err(error) => {
                crate::fatal_durability::fence(false);
                let message = error.to_string();
                for request in batch {
                    let _sent = request.reply.send(Err(NodeCoreError::Redb(message.clone())));
                }
            }
        }

        let _ = batch_guard.complete();
    }
}

fn router_commit_batch<'a>(
    db: &redb::Database,
    path: &Path,
    ops: impl Iterator<Item = &'a RouterCommitOp>,
) -> Result<(), NodeCoreError> {
    crate::fatal_durability::run(|| {
        let begin_write_started = Instant::now();
        let write_txn = crate::durability_io::boundary(path, "begin_write", || {
            db.begin_write().map_err(std::io::Error::other)
        })
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        crate::record_router_save_begin_write_us(elapsed_us(begin_write_started));
        let mutation_started = Instant::now();
        {
            for op in ops {
                crate::durability_io::boundary(path, "commit_apply", || {
                    router_apply_commit_op(&write_txn, op).map_err(std::io::Error::other)
                })
                .map_err(incarnation::error)?;
            }
        }
        crate::record_router_save_mutation_us(elapsed_us(mutation_started));
        let commit_started = Instant::now();
        crate::durability_io::boundary(path, "commit", || {
            write_txn.commit().map_err(std::io::Error::other)
        })
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        crate::record_router_save_commit_us(elapsed_us(commit_started));
        Ok(())
    })
}

fn router_apply_commit_op(
    write_txn: &redb::WriteTransaction,
    op: &RouterCommitOp,
) -> Result<(), NodeCoreError> {
    match op {
        RouterCommitOp::Incarnated { ids, inner } => {
            for (target, (id, issued)) in ids {
                incarnation::set_cursor(write_txn, target, *issued, id, false)?;
            }
            router_apply_commit_op(write_txn, inner)
        }
        RouterCommitOp::Forwarded { replay_key, replay_expires_at, entry, root, retain_until } => {
            record_replay_tuple_in_txn(write_txn, replay_key, *replay_expires_at)?;
            record_inbox_entry_until_in_txn(write_txn, entry, *retain_until)?;
            record_local_delivery_envelope_in_txn(
                write_txn,
                entry,
                *replay_expires_at,
                Some(root),
            )?;
            sender_retry::constrain_assignment(write_txn, root, entry, *retain_until)
        }
        RouterCommitOp::Submission { replay_key, replay_expires_at, entry, local_delivery } => {
            record_replay_tuple_in_txn(write_txn, replay_key, *replay_expires_at)?;
            if let Some(entry) = entry {
                record_inbox_entry_in_txn(write_txn, entry)?;
                record_local_delivery_envelope_in_txn(
                    write_txn,
                    entry,
                    *replay_expires_at,
                    local_delivery
                        .as_ref()
                        .map(|delivery| delivery.sender_root_commitment.as_str()),
                )?;
            }
            Ok(())
        }
        RouterCommitOp::ReplayTuple { replay_key, replay_expires_at } => {
            record_replay_tuple_in_txn(write_txn, replay_key, *replay_expires_at)
        }
        RouterCommitOp::InboxEntry { entry } => record_inbox_entry_in_txn(write_txn, entry),
        RouterCommitOp::Fanout {
            replay_key,
            replay_expires_at,
            sender_root_commitment,
            entries,
        } => {
            record_replay_tuple_in_txn(write_txn, replay_key, *replay_expires_at)?;
            for entry in entries {
                record_inbox_entry_in_txn(write_txn, entry)?;
                record_local_delivery_envelope_in_txn(
                    write_txn,
                    entry,
                    *replay_expires_at,
                    Some(sender_root_commitment),
                )?;
            }
            Ok(())
        }
    }
}

fn record_local_delivery_envelope_in_txn(
    write_txn: &redb::WriteTransaction,
    entry: &InboxEntry,
    expires_at: i64,
    sender_root_commitment: Option<&str>,
) -> Result<(), NodeCoreError> {
    // An unscoped submission cannot create a root-qualified sender index.
    let Some(root) = sender_root_commitment else { return Ok(()) };
    let record = LocalDeliveryEnvelopeRecord {
        target_delivery_id: entry.target_delivery_id.clone(),
        expires_at,
        assignment: incarnation::read_id(write_txn, &entry.target_delivery_id)?
            .map(|id| {
                let table =
                    write_txn.open_table(ROUTER_INBOX_ENTRY_TABLE).map_err(incarnation::error)?;
                let key = inbox_entry_storage_key(&entry.target_delivery_id, entry.inbox_seq);
                let row =
                    table.get(key.as_str()).map_err(incarnation::error)?.ok_or_else(|| {
                        incarnation::error("sender index requires accepted inbox row")
                    })?;
                let (_, deadline) = expiry_index::decode_entry(row.value())?;
                sender_retry::SenderAssignment::new(entry, id, deadline)
            })
            .transpose()?,
    };
    let bytes = serialize_value(&record)?;
    let mut table = write_txn
        .open_table(ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE)
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    let storage_key =
        local_delivery_storage_key(root, &entry.envelope.envelope_id, &entry.target_delivery_id);
    table
        .insert(storage_key.as_str(), bytes.as_slice())
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    drop(table);
    expiry_index::index_local_delivery_row(write_txn, storage_key.as_str(), expires_at)?;
    Ok(())
}

fn local_delivery_storage_key(
    sender_root_commitment: &str,
    envelope_id: &str,
    target: &str,
) -> String {
    format!(
        "v3/{}/{}/{}",
        ramflux_protocol::encode_base64url(sender_root_commitment),
        ramflux_protocol::encode_base64url(envelope_id),
        ramflux_protocol::encode_base64url(target)
    )
}

fn local_delivery_classification(
    entry: Option<&InboxEntry>,
    sender_root_commitment: Option<&str>,
) -> Option<RouterWalLocalDelivery> {
    let entry = entry?;
    Some(RouterWalLocalDelivery {
        sender_root_commitment: sender_root_commitment?.to_owned(),
        envelope_id: entry.envelope.envelope_id.clone(),
        target_delivery_id: entry.target_delivery_id.clone(),
    })
}

fn record_replay_tuple_in_txn(
    write_txn: &redb::WriteTransaction,
    replay_key: &str,
    replay_expires_at: i64,
) -> Result<(), NodeCoreError> {
    crate::replay_guard::key_format::require_current_key(replay_key)?;
    let replay_bytes = serialize_value(&replay_expires_at)?;
    let mut replay_table = write_txn
        .open_table(ROUTER_REPLAY_TUPLE_TABLE)
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    replay_table
        .insert(replay_key, replay_bytes.as_slice())
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    drop(replay_table);
    expiry_index::index_replay_row(write_txn, replay_key, replay_expires_at)
}

#[path = "router_store/mailbox_keys.rs"]
mod mailbox_keys;
pub(crate) use mailbox_keys::storage_key as inbox_entry_storage_key;

/// Stores a mailbox row with the deadline assigned at server acceptance time.
fn record_inbox_entry_in_txn(
    write_txn: &redb::WriteTransaction,
    entry: &InboxEntry,
) -> Result<(), NodeCoreError> {
    let accepted_at = i64::try_from(now_unix_seconds()).unwrap_or(i64::MAX);
    record_inbox_entry_until_in_txn(
        write_txn,
        entry,
        inbox_retain_until(&entry.envelope, accepted_at),
    )
}

fn record_inbox_entry_until_in_txn(
    write_txn: &redb::WriteTransaction,
    entry: &InboxEntry,
    retain_until: i64,
) -> Result<(), NodeCoreError> {
    incarnation::observe_entry(write_txn, entry)?;
    let entry_bytes = expiry_index::encode_entry(entry, retain_until)?;
    let key = inbox_entry_storage_key(&entry.target_delivery_id, entry.inbox_seq);
    expiry_index::remove_inbox_row(write_txn, &key)?;
    let mut inbox_table = write_txn
        .open_table(ROUTER_INBOX_ENTRY_TABLE)
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    inbox_table
        .insert(key.as_str(), entry_bytes.as_slice())
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    drop(inbox_table);
    expiry_index::index_inbox_row(write_txn, &key, retain_until)
}

impl RouterRedbStore {
    #[cfg(test)]
    pub(crate) fn foreign_authority_row_counts(&self) -> Result<(u64, u64), NodeCoreError> {
        const FENCES: TableDefinition<&str, &[u8]> =
            TableDefinition::new("router_foreign_set_fences_v1");
        const SETS: TableDefinition<&str, &[u8]> =
            TableDefinition::new("router_foreign_full_sets_v1");
        let txn = self.db.begin_read().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let fences =
            txn.open_table(FENCES).map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let sets = txn.open_table(SETS).map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let fence_count = fences.len().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let set_count = sets.len().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        Ok((fence_count, set_count))
    }

    #[cfg(test)]
    pub(crate) fn durable_ingress_snapshot(&self) -> Result<DurableIngressSnapshot, NodeCoreError> {
        let redb_contents =
            fs::read(&self.path).map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let redb_bytes = u64::try_from(redb_contents.len())
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let redb_digest =
            ramflux_crypto::blake3_256("ramflux.test.durable_ingress_snapshot.v1", &redb_contents);
        let wal_bytes = self
            .submission_wal
            .as_ref()
            .map(RouterWalStore::durable_ingress_byte_len)
            .transpose()?
            .unwrap_or(0);
        Ok((
            redb_bytes,
            redb_digest,
            wal_bytes,
            self.foreign_authority_row_counts()?,
            self.sender_retry_registry_size(),
        ))
    }

    pub(crate) fn migration_db(&self) -> &redb::Database {
        &self.db
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, NodeCoreError> {
        let wal_root = if router_wal_enabled() {
            Some(router_wal_root_for_redb_path(path.as_ref()))
        } else {
            None
        };
        Self::open_with_wal_root(path, wal_root.as_deref(), true)
    }

    /// Opens an existing router store without creating a file or parent directory.
    ///
    /// # Errors
    /// Returns an error when the store is missing, locked, malformed, or cannot be upgraded.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, NodeCoreError> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(NodeCoreError::StoreDoesNotExist { path: path.to_path_buf() });
        }
        let wal_root =
            if router_wal_enabled() { Some(router_wal_root_for_redb_path(path)) } else { None };
        Self::open_with_wal_root(path, wal_root.as_deref(), false)
    }

    /// Opens a router store with an explicit WAL root.
    ///
    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    #[cfg(any(test, feature = "test-support"))]
    pub fn open_with_wal(
        path: impl AsRef<Path>,
        wal_root: impl AsRef<Path>,
    ) -> Result<Self, NodeCoreError> {
        Self::open_with_wal_root(path, Some(wal_root.as_ref()), true)
    }

    /// Opens a router store without a WAL.
    ///
    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    #[cfg(any(test, feature = "test-support"))]
    pub fn open_without_wal(path: impl AsRef<Path>) -> Result<Self, NodeCoreError> {
        Self::open_with_wal_root(path, None, true)
    }

    fn open_with_wal_root(
        path: impl AsRef<Path>,
        wal_root: Option<&Path>,
        create: bool,
    ) -> Result<Self, NodeCoreError> {
        crate::fatal_durability::initialize();
        if let Some(root) = wal_root {
            RouterWalStore::validate_formats(root)?;
        }
        let path = path.as_ref();
        if create
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| NodeCoreError::StoreDirectory {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let db = Arc::new(
            if create {
                crate::redb_open::create_router(path)
            } else {
                crate::redb_open::open_router(path)
            }
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?,
        );
        if let Some(root) = wal_root {
            RouterWalStore::validate_formats(root)?;
        }
        Self::initialize_open_schema(&db)?;
        crate::send_authority::AuthorityOrigin::initialize(&db)?;
        let mut legacy_registry: IdentityRegistry =
            load_snapshot(&db, ROUTER_SNAPSHOT_TABLE, ROUTER_IDENTITY_REGISTRY_KEY)?
                .unwrap_or_default();
        crate::foreign_device_store::initialize(
            &db,
            crate::foreign_device_store::Namespace::Router,
        )?;
        identity_registry::replay(&db, &mut legacy_registry)?;
        identity_registry::initialize_budgets(&db, &legacy_registry)?;
        crate::router_wal::identity::maintenance::resume(&db, path)?;
        let commit_writer = if router_group_commit_enabled() {
            Some(RouterCommitWriter::start(Arc::clone(&db), path.to_path_buf())?)
        } else {
            None
        };
        let submission_wal = wal_root
            .map(|root| RouterWalStore::open_associated(root, Arc::clone(&db), path))
            .transpose()?;
        let custody_new_principals_per_day =
            custody_budget_env(CUSTODY_NEW_PRINCIPALS_PER_DAY_ENV, 65_536, 32, 65_536)?;
        let custody_new_principals_per_prefix_per_day =
            custody_budget_policy::prefix_budget_env(custody_new_principals_per_day)?;
        let custody_new_principals_per_minute =
            custody_minute_budget_env(custody_new_principals_per_day)?;
        migration_barrier::initialize_wal_view(&db, submission_wal.as_ref())?;
        Ok(Self {
            db: Arc::clone(&db),
            notify_authority: std::sync::OnceLock::new(),
            path: path.to_path_buf(),
            publication: std::sync::Mutex::new(None),
            commit_writer,
            submission_wal,
            submission_gates: submission_barrier::TargetGates::default(),
            open_account_gate: std::sync::RwLock::new(()),
            submission_admission: Arc::new(tokio::sync::Semaphore::new(
                router_usize_env("RAMFLUX_ROUTER_WAL_QUEUE_CAPACITY", 65_536).max(1).min(
                    router_usize_env(
                        ROUTER_COMMIT_QUEUE_CAPACITY_ENV,
                        ROUTER_COMMIT_QUEUE_CAPACITY_DEFAULT,
                    )
                    .max(1),
                ),
            )),
            migration_root_gates: submission_barrier::TargetGates::default(),
            inactive_migration_roots: std::sync::RwLock::new(Self::load_inactive_migration_roots(
                &db,
            )?),
            inactive_migration_targets: std::sync::RwLock::new(
                Self::load_inactive_migration_targets(&db)?,
            ),
            sender_retries: Arc::default(),
            identity_registry_writes: std::sync::atomic::AtomicU64::new(0),
            custody_publication_writes: std::sync::atomic::AtomicU64::new(0),
            foreign_authority_writes: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            fail_next_registration_admission: std::sync::atomic::AtomicBool::new(false),
            custody_new_principals_per_day,
            custody_new_principals_per_prefix_per_day,
            custody_new_principals_per_minute,
            #[cfg(test)]
            fail_next_migration_commit: std::sync::atomic::AtomicBool::new(false),
            attachment_verdicts: std::sync::Mutex::default(),
            #[cfg(test)]
            attachment_verdict_hook: std::sync::Mutex::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_custody_budgets_for_test(
        &mut self,
        per_prefix_per_day: Option<u64>,
        per_minute: Option<u64>,
    ) {
        if let Some(limit) = per_prefix_per_day {
            self.custody_new_principals_per_prefix_per_day = Some(limit);
        }
        if let Some(limit) = per_minute {
            self.custody_new_principals_per_minute = limit;
        }
    }

    /// Shared ordinary/maintenance prelude, before pending or cursor reads.
    pub(crate) fn initialize_open_schema(db: &redb::Database) -> Result<(), NodeCoreError> {
        startup_format::validate(db)?;
        Self::initialize_mailbox_schema(db)?;
        let txn = db.begin_write().map_err(incarnation::error)?;
        incarnation_state::import(&txn)?;
        txn.commit().map_err(incarnation::error)?;
        tuple_format::validate(db)
    }

    fn initialize_mailbox_schema(db: &redb::Database) -> Result<(), NodeCoreError> {
        let write_txn =
            db.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        {
            let _identities =
                write_txn.open_table(incarnation_state::TABLE).map_err(incarnation::error)?;
            let _table = write_txn
                .open_table(ROUTER_SNAPSHOT_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_INBOX_ENTRY_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_CURSOR_STATE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_REPLAY_TUPLE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_SESSION_ENTRY_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_LIFECYCLE_RECORD_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_LIFECYCLE_TOMBSTONE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_DEACTIVATED_TARGET_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_DELETED_TARGET_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _table = write_txn
                .open_table(ROUTER_ABUSE_REPORT_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        }
        dm_order::initialize(&write_txn)?;
        key_packages::initialize(&write_txn)?;
        lg_store::initialize(&write_txn)?;
        mailbox_keys::initialize(&write_txn)?;
        migration_barrier::initialize_snapshot_index(&write_txn)?;
        expiry_index::upgrade(&write_txn)?;
        write_txn.commit().map_err(incarnation::error)?;
        Ok(())
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn save_router(&self, router: &RouterCore) -> Result<(), NodeCoreError> {
        crate::fatal_durability::run(|| {
            let save_started = Instant::now();
            crate::record_router_snapshot_save();
            let snapshot = router.snapshot();
            self.insert_table_value(
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_SESSION_CHECKPOINT_KEY,
                &snapshot.registry,
            )?;
            let inbox_started = Instant::now();
            // Delivery and recovery tables remain owned by incremental store operations.
            crate::record_router_save_inbox_us(elapsed_us(inbox_started));
            router.persist_identity_registry(self)?;
            for record in &snapshot.foreign_device_heads.records {
                self.observe_foreign_device_set(record)?.admitted()?;
            }
            crate::foreign_device_store::save_fences(
                &self.db,
                crate::foreign_device_store::Namespace::Router,
                &snapshot.foreign_device_heads,
            )?;
            self.insert_table_value(
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_LIFECYCLE_STATE_KEY,
                &snapshot.lifecycle_by_principal,
            )?;
            self.insert_table_value(
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_LIFECYCLE_TOMBSTONE_KEY,
                &snapshot.lifecycle_tombstones,
            )?;
            self.insert_table_value(
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_DEACTIVATED_TARGETS_KEY,
                &snapshot.deactivated_delivery_targets,
            )?;
            self.insert_table_value(
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_DELETED_TARGETS_KEY,
                &snapshot.deleted_delivery_targets,
            )?;
            self.insert_table_value(
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_ABUSE_REPORT_KEY,
                &snapshot.abuse_reports,
            )?;
            self.insert_table_value(
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_IDENTITY_LINEAGE_EVENTS_KEY,
                &snapshot.identity_lineage_events,
            )?;
            self.insert_table_value(
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_IDENTITY_LINEAGE_HEADS_KEY,
                &snapshot.identity_lineage_heads,
            )?;
            self.replace_per_key_router_tables(&snapshot)?;
            let replay_guard_started = Instant::now();
            crate::record_router_save_replay_guard_us(elapsed_us(replay_guard_started));
            crate::record_router_replay_guard_redb_write();
            crate::record_router_save_total_us(elapsed_us(save_started));
            Ok(())
        })
    }

    fn replace_per_key_router_tables(
        &self,
        router: &crate::RouterCoreSnapshot,
    ) -> Result<(), NodeCoreError> {
        let sessions = router.registry.sessions().cloned().collect::<Vec<_>>();
        let lifecycle_records = router.lifecycle_by_principal.values().cloned().collect::<Vec<_>>();
        let lifecycle_tombstones =
            router.lifecycle_tombstones.values().cloned().collect::<Vec<_>>();
        let abuse_reports = router.abuse_reports.values().cloned().collect::<Vec<_>>();
        let session_bytes = sessions.iter().map(serialize_value).collect::<Result<Vec<_>, _>>()?;
        let lifecycle_record_bytes =
            lifecycle_records.iter().map(serialize_value).collect::<Result<Vec<_>, _>>()?;
        let lifecycle_tombstone_bytes =
            lifecycle_tombstones.iter().map(serialize_value).collect::<Result<Vec<_>, _>>()?;
        let abuse_report_bytes =
            abuse_reports.iter().map(serialize_value).collect::<Result<Vec<_>, _>>()?;
        let true_bytes = serialize_value(&true)?;
        let write_txn =
            self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        {
            replace_table_values(
                &write_txn,
                ROUTER_SESSION_ENTRY_TABLE,
                sessions
                    .iter()
                    .map(|session| session.target_delivery_id.as_str())
                    .zip(session_bytes.iter().map(Vec::as_slice)),
            )?;
            replace_table_values(
                &write_txn,
                ROUTER_LIFECYCLE_RECORD_TABLE,
                lifecycle_records
                    .iter()
                    .map(|record| record.principal_id.as_str())
                    .zip(lifecycle_record_bytes.iter().map(Vec::as_slice)),
            )?;
            replace_table_values(
                &write_txn,
                ROUTER_LIFECYCLE_TOMBSTONE_TABLE,
                lifecycle_tombstones
                    .iter()
                    .map(|tombstone| tombstone.tombstone_id.as_str())
                    .zip(lifecycle_tombstone_bytes.iter().map(Vec::as_slice)),
            )?;
            replace_table_values(
                &write_txn,
                ROUTER_ABUSE_REPORT_TABLE,
                abuse_reports
                    .iter()
                    .map(|report| report.report_id.as_str())
                    .zip(abuse_report_bytes.iter().map(Vec::as_slice)),
            )?;
            replace_table_values(
                &write_txn,
                ROUTER_DEACTIVATED_TARGET_TABLE,
                router
                    .deactivated_delivery_targets
                    .iter()
                    .map(String::as_str)
                    .zip(std::iter::repeat(true_bytes.as_slice())),
            )?;
            replace_table_values(
                &write_txn,
                ROUTER_DELETED_TARGET_TABLE,
                router
                    .deleted_delivery_targets
                    .iter()
                    .map(String::as_str)
                    .zip(std::iter::repeat(true_bytes.as_slice())),
            )?;
        }
        crate::durability_io::boundary(&self.path, "direct_commit", || {
            write_txn.commit().map_err(std::io::Error::other)
        })
        .map_err(incarnation::error)?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when the incremental submission cannot be durably recorded.
    pub fn record_submission_increment(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
    ) -> Result<(), NodeCoreError> {
        self.record_submission_increment_for_sender(replay_key, replay_expires_at, entry, None)
    }

    /// # Errors
    /// Returns an error when the incremental submission cannot be durably recorded.
    pub fn record_submission_increment_for_sender(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        sender_root_commitment: Option<&str>,
    ) -> Result<(), NodeCoreError> {
        let lease = self.submission_permit(entry)?;
        self.record_leased_submission(
            replay_key,
            replay_expires_at,
            entry,
            sender_root_commitment,
            lease,
        )
    }

    /// Persist an acceptance made while holding the mailbox admission lease.
    /// # Errors
    /// Returns a durability error; the lease prevents cutover from racing acceptance.
    pub fn record_leased_submission(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        sender_root_commitment: Option<&str>,
        lease: Option<SubmissionLease>,
    ) -> Result<(), NodeCoreError> {
        crate::replay_guard::key_format::require_current_key(replay_key)?;
        self.validate_submission_lease(entry, lease.as_ref())?;
        let writes = publication::operation::hand_off(&entry.into_iter().collect::<Vec<_>>())?;
        let _submission = lease;
        let save_started = Instant::now();
        let replay_started = Instant::now();
        let local_delivery = local_delivery_classification(entry, sender_root_commitment);
        if let Some(wal) = &self.submission_wal {
            let _location = wal.record_submission_classified(
                replay_key,
                replay_expires_at,
                entry,
                local_delivery,
            )?;
        } else {
            self.commit_router_op(RouterCommitOp::Submission {
                replay_key: replay_key.to_owned(),
                replay_expires_at,
                entry: entry.cloned().map(Box::new),
                local_delivery,
            })?;
            crate::record_router_replay_guard_redb_write();
        }
        crate::record_router_save_replay_guard_us(elapsed_us(replay_started));
        crate::record_router_save_total_us(elapsed_us(save_started));
        publication::operation::complete_unassigned();
        for write in writes {
            write.accepted_durable();
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error when the incremental submission cannot be durably recorded.
    pub async fn record_submission_increment_async(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
    ) -> Result<(), NodeCoreError> {
        self.record_submission_increment_for_sender_async(
            replay_key,
            replay_expires_at,
            entry,
            None,
        )
        .await
    }

    /// # Errors
    /// Returns an error when the incremental submission cannot be durably recorded.
    pub async fn record_submission_increment_for_sender_async(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        sender_root_commitment: Option<&str>,
    ) -> Result<(), NodeCoreError> {
        let lease = self.submission_permit(entry)?;
        self.record_leased_submission_async(
            replay_key,
            replay_expires_at,
            entry,
            sender_root_commitment,
            lease,
        )
        .await
    }

    /// Persist while transferring the admission lease to the asynchronous WAL worker.
    /// # Errors
    /// Returns a durability error; cancellation does not release a queued append's lease.
    pub async fn record_leased_submission_async(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        sender_root_commitment: Option<&str>,
        submission: Option<SubmissionLease>,
    ) -> Result<(), NodeCoreError> {
        crate::replay_guard::key_format::require_current_key(replay_key)?;
        self.validate_submission_lease(entry, submission.as_ref())?;
        let save_started = Instant::now();
        let replay_started = Instant::now();
        let local_delivery = local_delivery_classification(entry, sender_root_commitment);
        if let Some(wal) = &self.submission_wal {
            let _location = wal
                .record_submission_classified_with_lease_async(
                    replay_key,
                    replay_expires_at,
                    entry,
                    local_delivery,
                    submission,
                )
                .await?;
        } else {
            let _submission = submission;
            self.commit_router_op(RouterCommitOp::Submission {
                replay_key: replay_key.to_owned(),
                replay_expires_at,
                entry: entry.cloned().map(Box::new),
                local_delivery,
            })?;
            crate::record_router_replay_guard_redb_write();
        }
        crate::record_router_save_replay_guard_us(elapsed_us(replay_started));
        crate::record_router_save_total_us(elapsed_us(save_started));
        Ok(())
    }

    /// # Errors
    /// Returns an error when the replay tuple cannot be durably recorded.
    pub fn record_replay_tuple(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
    ) -> Result<(), NodeCoreError> {
        crate::replay_guard::key_format::require_current_key(replay_key)?;
        let save_started = Instant::now();
        let replay_started = Instant::now();
        self.commit_router_op(RouterCommitOp::ReplayTuple {
            replay_key: replay_key.to_owned(),
            replay_expires_at,
        })?;
        crate::record_router_save_replay_guard_us(elapsed_us(replay_started));
        crate::record_router_replay_guard_redb_write();
        crate::record_router_save_total_us(elapsed_us(save_started));
        Ok(())
    }

    /// # Errors
    /// Returns an error when the inbox entry cannot be durably recorded.
    pub fn record_inbox_entry(&self, entry: &InboxEntry) -> Result<(), NodeCoreError> {
        let _submission = self.submission_permit(Some(entry))?;
        let save_started = Instant::now();
        let inbox_started = Instant::now();
        self.commit_router_op(RouterCommitOp::InboxEntry { entry: Box::new(entry.clone()) })?;
        crate::record_router_save_inbox_us(elapsed_us(inbox_started));
        crate::record_router_save_total_us(elapsed_us(save_started));
        Ok(())
    }

    /// Returns whether the durable router store records this envelope as locally delivered.
    ///
    /// # Errors
    /// Returns an error when the persistent delivery projection cannot be read.
    pub fn has_local_delivery_envelope(
        &self,
        sender_root_commitment: &str,
        envelope_id: &str,
        target_delivery_id: &str,
        now: i64,
    ) -> Result<bool, NodeCoreError> {
        let read_txn =
            self.db.begin_read().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let table = read_txn
            .open_table(ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE)
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let storage_key =
            local_delivery_storage_key(sender_root_commitment, envelope_id, target_delivery_id);
        if let Some(value) = table
            .get(storage_key.as_str())
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?
        {
            let record: LocalDeliveryEnvelopeRecord = serde_json::from_slice(value.value())
                .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
            if record.target_delivery_id == target_delivery_id && record.expires_at > now {
                return Ok(true);
            }
        }
        Ok(self.submission_wal.as_ref().is_some_and(|wal| {
            wal.has_local_delivery_envelope(
                sender_root_commitment,
                envelope_id,
                target_delivery_id,
                now,
            )
        }))
    }

    /// # Errors
    /// Returns an error when the cursor update cannot be durably recorded.
    pub fn record_ack_increment(
        &self,
        cursor: &CursorAckState,
        envelope_id: &str,
    ) -> Result<(), NodeCoreError> {
        let lease = self.acquire_acknowledgement(&cursor.target_delivery_id)?;
        self.record_leased_ack(cursor, envelope_id, lease)
    }

    /// Persist an ACK whose in-memory update was made under this same target lease.
    /// # Errors
    /// Returns a durability error or rejects a lease for another store or mailbox.
    pub fn record_leased_ack(
        &self,
        cursor: &CursorAckState,
        _envelope_id: &str,
        lease: SubmissionLease,
    ) -> Result<(), NodeCoreError> {
        let sequence = cursor
            .last_acknowledged_inbox_seq
            .ok_or(NodeCoreError::InvalidAckBatch("ACK lacks a mailbox delivery sequence"))?;
        let result = self.record_leased_ack_batch(cursor, &[sequence], &lease);
        drop(lease);
        result
    }

    pub(crate) fn record_leased_ack_batch(
        &self,
        cursor: &CursorAckState,
        sequences: &[u64],
        lease: &SubmissionLease,
    ) -> Result<(), NodeCoreError> {
        let mut candidate = cursor.clone();
        candidate.retired_inbox_seqs.extend(sequences.iter().copied());
        let cursor = &candidate;
        self.validate_target_lease(&cursor.target_delivery_id, lease)?;
        let save_started = Instant::now();
        let inbox_started = Instant::now();
        // Installation may wait for a DB writer. Snapshot it before taking that
        // writer, then read the captured core's P inside the transaction.
        let core = self.publication.lock().map_err(incarnation::error)?.clone();

        let write_txn =
            self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        self.checkpoint_incarnation(&write_txn, cursor)?;
        let previous = retention::previous(&write_txn, cursor)?;
        let (cursor, incarnation) =
            self.receiver_settlement(&write_txn, cursor, previous.as_ref(), core.as_deref())?;
        let cursor = &cursor;
        let Some(cursor_bytes) = retention::ack_cursor_bytes(&write_txn, cursor, previous)? else {
            return Ok(());
        };
        {
            let mut cursor_table = write_txn
                .open_table(ROUTER_CURSOR_STATE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            cursor_table
                .insert(cursor.target_delivery_id.as_str(), cursor_bytes.as_slice())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        }
        crate::home_migration_store::drain::receiver_settled(&write_txn, cursor)?;
        for sequence in sequences.iter().copied().chain(cursor.retired_inbox_seqs.iter().copied()) {
            let key = inbox_entry_storage_key(&cursor.target_delivery_id, sequence);
            expiry_index::remove_inbox_row(&write_txn, &key)?;
        }
        publication::persistence::prune_ranges(&write_txn, cursor)?;
        // A failure here is proved absent: the caller still owns an uncommitted txn.
        #[cfg(test)]
        crate::durability_test_hooks::notify(&self.path, "ack_candidate", false)
            .map_err(incarnation::error)?;
        write_txn.commit()?;
        if let Some(wal) = &self.submission_wal {
            wal.observe_settlement(cursor)?;
        }
        let core = self.publication_after_commit(core)?;
        if let (Some(core), Some(id)) = (core, incarnation) {
            core.commit_settled(&cursor.target_delivery_id, &id, cursor.settled_inbox_seq);
        }
        crate::record_router_save_inbox_us(elapsed_us(inbox_started));
        crate::record_router_save_total_us(elapsed_us(save_started));
        Ok(())
    }

    /// # Errors
    /// Returns an error when the cursor update cannot be durably recorded.
    pub fn record_nack_increment(&self, cursor: &CursorAckState) -> Result<(), NodeCoreError> {
        let lease = self.acquire_acknowledgement(&cursor.target_delivery_id)?;
        self.record_leased_nack(cursor, lease)
    }
    /// Persist receiver settlement under its pre-mutation target lease.
    /// # Errors
    /// Rejects a mismatched lease or a durability failure.
    pub fn record_leased_nack(
        &self,
        cursor: &CursorAckState,
        lease: SubmissionLease,
    ) -> Result<(), NodeCoreError> {
        self.validate_target_lease(&cursor.target_delivery_id, &lease)?;
        let _lease = lease;
        let save_started = Instant::now();
        let inbox_started = Instant::now();
        // Installation may wait for a DB writer. Snapshot it before taking that
        // writer, then read the captured core's P inside the transaction.
        let core = self.publication.lock().map_err(incarnation::error)?.clone();

        let write_txn =
            self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        self.checkpoint_incarnation(&write_txn, cursor)?;
        let previous = retention::previous(&write_txn, cursor)?;
        let (cursor, incarnation) =
            self.receiver_settlement(&write_txn, cursor, previous.as_ref(), core.as_deref())?;
        let cursor = &cursor;
        let Some(cursor_bytes) = retention::ack_cursor_bytes(&write_txn, cursor, previous)? else {
            return Ok(());
        };
        {
            let mut cursor_table = write_txn
                .open_table(ROUTER_CURSOR_STATE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            cursor_table
                .insert(cursor.target_delivery_id.as_str(), cursor_bytes.as_slice())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        }
        crate::home_migration_store::drain::receiver_settled(&write_txn, cursor)?;
        for sequence in &cursor.retired_inbox_seqs {
            let key = inbox_entry_storage_key(&cursor.target_delivery_id, *sequence);
            expiry_index::remove_inbox_row(&write_txn, &key)?;
        }
        publication::persistence::prune_ranges(&write_txn, cursor)?;
        crate::durability_io::boundary(&self.path, "direct_commit", || {
            write_txn.commit().map_err(std::io::Error::other)
        })
        .map_err(incarnation::error)?;
        if let Some(wal) = &self.submission_wal {
            wal.observe_settlement(cursor)?;
        }
        let core = self.publication_after_commit(core)?;
        if let (Some(core), Some(id)) = (core, incarnation) {
            core.commit_settled(&cursor.target_delivery_id, &id, cursor.settled_inbox_seq);
        }
        crate::record_router_save_inbox_us(elapsed_us(inbox_started));
        crate::record_router_save_total_us(elapsed_us(save_started));
        Ok(())
    }

    /// # Errors
    /// Returns an error when the session entry cannot be durably recorded.
    pub fn record_session_entry(&self, session: &SessionDescriptor) -> Result<(), NodeCoreError> {
        self.insert_table_value(ROUTER_SESSION_ENTRY_TABLE, &session.target_delivery_id, session)
    }

    /// # Errors
    /// Returns an error when the identity registry cannot be durably recorded.
    pub fn record_identity_registry(
        &self,
        registry: &IdentityRegistry,
    ) -> Result<(), NodeCoreError> {
        crate::fatal_durability::run(|| {
            let txn = self.begin_write().map_err(|e| NodeCoreError::Redb(e.to_string()))?;
            identity_registry::checkpoint(&txn, registry)?;
            txn.commit().map_err(|e| NodeCoreError::Redb(e.to_string()))?;
            self.identity_registry_writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn fail_next_registration_admission(&self) {
        self.fail_next_registration_admission.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn observe_foreign_device_set(
        &self,
        record: &ramflux_protocol::SignedDeviceSetRecord,
    ) -> Result<crate::foreign_device_heads::HeadObservation, NodeCoreError> {
        let observation = crate::foreign_device_store::observe(
            &self.db,
            crate::foreign_device_store::Namespace::Router,
            record,
        )?;
        if observation.changed() {
            self.foreign_authority_writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(observation)
    }
    /// Successful per-root authority transactions, excluding unchanged observations and migration.
    #[must_use]
    pub fn foreign_authority_write_count(&self) -> u64 {
        self.foreign_authority_writes.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// Number of successful identity authority transactions by this store instance (diagnostics).
    #[must_use]
    pub fn identity_registry_write_count(&self) -> u64 {
        self.identity_registry_writes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// # Errors
    /// Returns an error when the lifecycle record cannot be durably recorded.
    pub fn record_lifecycle_record(
        &self,
        record: &AccountLifecycleRecord,
    ) -> Result<(), NodeCoreError> {
        self.insert_table_value(ROUTER_LIFECYCLE_RECORD_TABLE, &record.principal_id, record)
    }

    /// # Errors
    /// Returns an error when the lifecycle tombstone cannot be durably recorded.
    pub fn record_lifecycle_tombstone(
        &self,
        tombstone: &IdentityLifecycleTombstone,
    ) -> Result<(), NodeCoreError> {
        self.insert_table_value(
            ROUTER_LIFECYCLE_TOMBSTONE_TABLE,
            &tombstone.tombstone_id,
            tombstone,
        )
    }

    /// # Errors
    /// Returns an error when the federated target lifecycle marker cannot be recorded.
    pub fn record_target_lifecycle_marker(
        &self,
        target_delivery_id: &str,
        state: &crate::AccountLifecycleState,
    ) -> Result<(), NodeCoreError> {
        crate::fatal_durability::run(|| {
            let write_txn =
                self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            {
                record_target_lifecycle_marker_in_txn(&write_txn, target_delivery_id, state)?;
            }
            crate::durability_io::boundary(&self.path, "direct_commit", || {
                write_txn.commit().map_err(std::io::Error::other)
            })
            .map_err(incarnation::error)?;
            Ok(())
        })
    }

    /// # Errors
    /// Returns an error when the federated tombstone and lifecycle marker cannot be atomically recorded.
    pub fn record_federated_lifecycle_tombstone(
        &self,
        tombstone: Option<&IdentityLifecycleTombstone>,
        target_delivery_id: &str,
        state: &crate::AccountLifecycleState,
    ) -> Result<(), NodeCoreError> {
        crate::fatal_durability::run(|| {
            let tombstone_bytes = tombstone.map(serialize_value).transpose()?;
            let write_txn =
                self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            {
                if let (Some(tombstone), Some(bytes)) = (tombstone, tombstone_bytes.as_deref()) {
                    let mut tombstone_table = write_txn
                        .open_table(ROUTER_LIFECYCLE_TOMBSTONE_TABLE)
                        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                    tombstone_table
                        .insert(tombstone.tombstone_id.as_str(), bytes)
                        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                }
                record_target_lifecycle_marker_in_txn(&write_txn, target_delivery_id, state)?;
            }
            crate::durability_io::boundary(&self.path, "direct_commit", || {
                write_txn.commit().map_err(std::io::Error::other)
            })
            .map_err(incarnation::error)?;
            Ok(())
        })
    }

    /// # Errors
    /// Returns an error when finalized target cleanup cannot be durably recorded.
    pub(crate) fn record_target_deleted_cleanup(
        &self,
        target_delivery_id: Option<&str>,
        identity_registry: &IdentityRegistry,
        lifecycle_record: &AccountLifecycleRecord,
    ) -> Result<(), NodeCoreError> {
        let core = self.publication.lock().map_err(incarnation::error)?.clone();
        let retirement = target_delivery_id
            .and_then(|target| core.as_ref().map(|core| core.retire_target(target)))
            .transpose()?;
        crate::fatal_durability::run(|| {
            let lifecycle_bytes = serialize_value(lifecycle_record)?;
            let write_txn =
                self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            {
                identity_registry::checkpoint(&write_txn, identity_registry)?;

                let mut lifecycle_table = write_txn
                    .open_table(ROUTER_LIFECYCLE_RECORD_TABLE)
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                lifecycle_table
                    .insert(lifecycle_record.principal_id.as_str(), lifecycle_bytes.as_slice())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;

                if let Some(target_delivery_id) = target_delivery_id {
                    remove_key(&write_txn, ROUTER_SESSION_ENTRY_TABLE, target_delivery_id)?;
                    remove_key(&write_txn, ROUTER_CURSOR_STATE_TABLE, target_delivery_id)?;
                    remove_key(&write_txn, incarnation_state::TABLE, target_delivery_id)?;
                    remove_key(&write_txn, publication::persistence::TABLE, target_delivery_id)?;
                    put_bool(
                        &write_txn,
                        ROUTER_DEACTIVATED_TARGET_TABLE,
                        target_delivery_id,
                        false,
                    )?;
                    put_bool(&write_txn, ROUTER_DELETED_TARGET_TABLE, target_delivery_id, true)?;
                    remove_inbox_entries_for_target(&write_txn, target_delivery_id)?;
                }
            }
            crate::durability_io::boundary(&self.path, "direct_commit", || {
                write_txn.commit().map_err(std::io::Error::other)
            })
            .map_err(incarnation::error)?;
            if let Some(retirement) = retirement {
                retirement.commit();
            }
            self.identity_registry_writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        })
    }

    /// # Errors
    /// Returns an error when the abuse report cannot be durably recorded.
    pub fn record_abuse_report(&self, report: &AbuseReportRecord) -> Result<(), NodeCoreError> {
        self.insert_table_value(ROUTER_ABUSE_REPORT_TABLE, &report.report_id, report)
    }

    /// # Errors
    /// Returns an error when fan-out replay and inbox entries cannot be recorded.
    pub fn record_fanout_increment(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        sender_root_commitment: &str,
        entries: &[InboxEntry],
    ) -> Result<(), NodeCoreError> {
        let leases = entries
            .iter()
            .map(|entry| self.acquire_submission(&entry.target_delivery_id))
            .collect::<Result<Vec<_>, _>>()?;
        self.record_leased_fanout(
            replay_key,
            replay_expires_at,
            sender_root_commitment,
            entries,
            leases,
        )
    }
    /// Persist a fanout whose frozen targets were leased before replay acceptance.
    /// # Errors
    /// Returns a lease mismatch or durability failure.
    pub fn record_leased_fanout(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        sender_root_commitment: &str,
        entries: &[InboxEntry],
        leases: Vec<SubmissionLease>,
    ) -> Result<(), NodeCoreError> {
        crate::replay_guard::key_format::require_current_key(replay_key)?;
        for entry in entries {
            let lease =
                leases.iter().find(|lease| lease.target() == entry.target_delivery_id).ok_or_else(
                    || NodeCoreError::Redb("fanout target lacks preacceptance lease".into()),
                )?;
            self.validate_submission_lease(Some(entry), Some(lease))?;
        }
        let writes = publication::operation::hand_off(&entries.iter().collect::<Vec<_>>())?;
        let _leases = leases;
        let save_started = Instant::now();
        let replay_started = Instant::now();
        self.commit_router_op(RouterCommitOp::Fanout {
            replay_key: replay_key.to_owned(),
            replay_expires_at,
            sender_root_commitment: sender_root_commitment.to_owned(),
            entries: entries.to_vec(),
        })?;
        crate::record_router_save_replay_guard_us(elapsed_us(replay_started));
        crate::record_router_replay_guard_redb_write();
        crate::record_router_save_total_us(elapsed_us(save_started));
        for write in writes {
            write.accepted_durable();
        }
        Ok(())
    }

    fn commit_router_op(&self, op: RouterCommitOp) -> Result<(), NodeCoreError> {
        let core = self.publication.lock().map_err(incarnation::error)?.clone();
        let op = if self.submission_wal.is_some() || core.is_some() {
            let entries: Vec<&InboxEntry> = match &op {
                RouterCommitOp::Submission { entry, .. } => {
                    entry.iter().map(AsRef::as_ref).collect()
                }
                RouterCommitOp::Forwarded { entry, .. } | RouterCommitOp::InboxEntry { entry } => {
                    vec![entry.as_ref()]
                }
                RouterCommitOp::Fanout { entries, .. } => entries.iter().collect(),
                RouterCommitOp::ReplayTuple { .. } | RouterCommitOp::Incarnated { .. } => {
                    Vec::new()
                }
            };
            let mut ids: BTreeMap<String, (String, u64)> = BTreeMap::new();
            for entry in entries {
                let id = match &self.submission_wal {
                    Some(wal) => Some(wal.reserve_incarnation(&entry.target_delivery_id)?),
                    None => core
                        .as_ref()
                        .and_then(|core| core.current_incarnation(&entry.target_delivery_id)),
                };
                let Some(id) = id else {
                    continue;
                };
                ids.entry(entry.target_delivery_id.clone())
                    .and_modify(|(_, issued)| *issued = (*issued).max(entry.inbox_seq))
                    .or_insert((id, entry.inbox_seq));
            }
            RouterCommitOp::Incarnated { ids, inner: Box::new(op) }
        } else {
            op
        };
        if let Some(writer) = &self.commit_writer {
            return writer.commit(op);
        }
        router_commit_batch(&self.db, &self.path, std::iter::once(&op))
    }

    fn insert_table_value<T: Serialize>(
        &self,
        table: redb::TableDefinition<&str, &[u8]>,
        key: &str,
        value: &T,
    ) -> Result<(), NodeCoreError> {
        crate::fatal_durability::run(|| {
            let value_bytes = serialize_value(value)?;
            let write_txn =
                self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            {
                let mut table = write_txn
                    .open_table(table)
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                table
                    .insert(key, value_bytes.as_slice())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            }
            crate::durability_io::boundary(&self.path, "direct_commit", || {
                write_txn.commit().map_err(std::io::Error::other)
            })
            .map_err(incarnation::error)?;
            Ok(())
        })
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn load_router(&self) -> Result<Option<RouterCore>, NodeCoreError> {
        let mut registry = self.load_session_registry()?;
        let now = i64::try_from(now_unix_seconds()).unwrap_or(i64::MAX);
        let (mut inbox, replay_guard_state) = self.load_delivery_state(now)?;
        let mvp1_identities = self.load_identity_registry()?;
        let foreign_device_heads = crate::foreign_device_store::load(
            &self.db,
            crate::foreign_device_store::Namespace::Router,
        )?;
        let lifecycle_by_principal = self.load_lifecycle_records()?;
        let lifecycle_tombstones = self.load_lifecycle_tombstones()?;
        let deactivated_delivery_targets = self.load_target_marker_set(
            ROUTER_DEACTIVATED_TARGET_TABLE,
            ROUTER_DEACTIVATED_TARGETS_KEY,
        )?;
        let deleted_delivery_targets =
            self.load_target_marker_set(ROUTER_DELETED_TARGET_TABLE, ROUTER_DELETED_TARGETS_KEY)?;
        for target_delivery_id in &deleted_delivery_targets {
            let _removed = registry.remove_target(target_delivery_id);
            let _removed_count = inbox.remove_target(target_delivery_id);
        }
        let abuse_reports = self.load_abuse_reports()?;
        let home_node_migrations: BTreeMap<String, HomeNodeMigrationRecord> =
            load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_HOME_NODE_MIGRATION_KEY)?
                .unwrap_or_default();
        let home_node_routes: BTreeMap<String, HomeNodeRouteRecord> =
            load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_HOME_NODE_ROUTE_KEY)?
                .unwrap_or_default();
        let identity_lineage_events: BTreeMap<String, Vec<IdentityLineageEventRecord>> =
            load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_IDENTITY_LINEAGE_EVENTS_KEY)?
                .unwrap_or_default();
        let identity_lineage_heads: BTreeMap<String, String> =
            load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_IDENTITY_LINEAGE_HEADS_KEY)?
                .unwrap_or_default();
        if self.submission_wal.is_none() {
            incarnation::upgrade_redb(&self.db, &self.path, &inbox)?;
            let targets = inbox
                .cursor_states()
                .map(|cursor| cursor.target_delivery_id.clone())
                .collect::<Vec<_>>();
            for target in targets {
                if let Some(id) = self.inbox_status(&target)?.0 {
                    inbox.restore_incarnation(&target, id);
                }
            }
        }
        let router_is_empty = registry == SessionRegistry::default()
            && inbox == OpaqueDeviceInbox::default()
            && mvp1_identities == IdentityRegistry::default()
            && foreign_device_heads.is_empty()
            && lifecycle_by_principal.is_empty()
            && lifecycle_tombstones.is_empty()
            && identity_lineage_events.is_empty()
            && identity_lineage_heads.is_empty()
            && deactivated_delivery_targets.is_empty()
            && deleted_delivery_targets.is_empty()
            && abuse_reports.is_empty()
            && home_node_migrations.is_empty()
            && home_node_routes.is_empty()
            && replay_guard_state == NodeReplayGuardState::default();
        if router_is_empty {
            crate::durability_io::immediate_commit(&self.db, &self.path)?;
            return Ok(None);
        }
        let due_checkpoints = inbox.take_checkpoint_due();
        let router = RouterCore::from_snapshot(crate::RouterCoreSnapshot {
            foreign_device_heads,
            registry,
            inbox,
            mvp1_identities,
            lifecycle_by_principal,
            lifecycle_tombstones,
            deactivated_delivery_targets,
            deleted_delivery_targets,
            abuse_reports,
            replay_guard_state,
            node_franking_public_key: None,
            home_node_migrations,
            home_node_routes,
            identity_lineage_events,
            identity_lineage_heads,
        });
        // Sequence watermarks recovered from the log are durable before any new submission.
        self.retain_cursor_checkpoints_at(&due_checkpoints, Some(now))?;
        crate::durability_io::immediate_commit(&self.db, &self.path)?;
        Ok(Some(router))
    }

    /// Mailbox entries, cursors and replay tuples from redb plus the submission WAL. Sequence
    /// watermarks of every logged record are observed, so no sequence is reissued.
    pub(crate) fn load_delivery_state(
        &self,
        now: i64,
    ) -> Result<(OpaqueDeviceInbox, NodeReplayGuardState), NodeCoreError> {
        let mut incremental_entries = self.load_incremental_inbox_entries()?;
        let incremental_cursors = self.load_incremental_cursor_states()?;
        let mut incremental_replay_tuples = self.load_incremental_replay_tuples(now)?;
        let issued_watermarks =
            self.submission_wal.as_ref().map_or_default(RouterWalStore::issued_watermarks);
        self.merge_wal_submissions(
            now,
            &incremental_cursors,
            &mut incremental_entries,
            &mut incremental_replay_tuples,
        )?;
        let has_incremental_inbox =
            !incremental_entries.is_empty() || !incremental_cursors.is_empty();
        let has_incremental_replay = !incremental_replay_tuples.is_empty();
        let mut inbox = if has_incremental_inbox {
            OpaqueDeviceInbox::new()
        } else {
            load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_INBOX_SLICE_KEY)?
                .unwrap_or_default()
        };
        for (entry, retain_until) in incremental_entries {
            inbox.restore_pending_entry_until(entry, retain_until);
        }
        for cursor in incremental_cursors {
            inbox.restore_cursor_state(cursor);
        }
        inbox.requeue_checkpoints(issued_watermarks.keys().cloned());
        for (target, seq) in issued_watermarks {
            inbox.observe_issued_seq(&target, seq);
        }
        let targets = inbox
            .cursor_states()
            .map(|cursor| cursor.target_delivery_id.clone())
            .collect::<Vec<_>>();
        for target in targets {
            if let Some(id) = self.inbox_status(&target)?.0 {
                inbox.restore_incarnation(&target, id);
            }
        }
        // Recompute only from the finalized redb + WAL view, including a redb
        // counter above a WAL-only accepted row. Never checkpoint the early floor.
        inbox.finalize_recovered_settlement();
        publication::persistence::restore_ranges(self, &mut inbox)?;
        inbox.bound_retained_receipts();
        let mut replay_guard_state = if has_incremental_replay {
            NodeReplayGuardState::new()
        } else {
            load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_REPLAY_GUARD_STATE_KEY)?
                .unwrap_or_default()
        };
        for (key, expires_at) in incremental_replay_tuples {
            if !crate::replay_guard::key_format::is_current_key(&key) {
                return Err(NodeCoreError::UnsupportedPersistedFormat("router replay identity"));
            }
            replay_guard_state.restore_accepted(key, expires_at);
        }
        Ok((inbox, replay_guard_state))
    }

    fn load_identity_registry(&self) -> Result<IdentityRegistry, NodeCoreError> {
        let mut mvp1_identities: IdentityRegistry =
            load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_IDENTITY_REGISTRY_KEY)?
                .unwrap_or_default();
        identity_registry::replay(&self.db, &mut mvp1_identities)?;
        self.load_custody_accounts(&mut mvp1_identities)?;
        mvp1_identities.foreign_device_heads =
            crate::foreign_device_heads::ForeignDeviceHeads::default();
        Ok(mvp1_identities)
    }

    fn merge_wal_submissions(
        &self,
        now_unix_seconds: i64,
        incremental_cursors: &[CursorAckState],
        incremental_entries: &mut Vec<(InboxEntry, i64)>,
        incremental_replay_tuples: &mut Vec<(String, i64)>,
    ) -> Result<(), NodeCoreError> {
        let Some(wal) = &self.submission_wal else {
            return Ok(());
        };
        let submissions = wal.submissions(now_unix_seconds);
        for submission in submissions {
            if submission.accepted_at.is_none()
                || !crate::replay_guard::key_format::is_current_key(&submission.replay_key)
            {
                return Err(NodeCoreError::UnsupportedPersistedFormat("router WAL authority"));
            }
            if !incremental_replay_tuples
                .iter()
                .any(|(key, _expires_at)| key == &submission.replay_key)
            {
                incremental_replay_tuples
                    .push((submission.replay_key.clone(), submission.replay_expires_at));
            }
            let retain_until = submission.retain_until();
            let Some(entry) = submission.entry else {
                continue;
            };
            if retain_until <= now_unix_seconds {
                continue;
            }
            if incremental_cursors.iter().any(|cursor| {
                cursor.target_delivery_id == entry.target_delivery_id
                    && (cursor.acked_inbox_seqs.contains(&entry.inbox_seq)
                        || entry.inbox_seq <= cursor.settled_inbox_seq)
            }) {
                continue;
            }
            if incremental_entries.iter().any(|(existing, _)| {
                existing.target_delivery_id == entry.target_delivery_id
                    && existing.inbox_seq == entry.inbox_seq
            }) {
                continue;
            }
            incremental_entries.push((entry, retain_until));
        }
        Ok(())
    }

    /// Seed an offline router fixture or initial import before live publication is bound.
    /// # Errors
    /// Refuses live imports and returns storage failures.
    pub fn bootstrap_router(&self, router: &RouterCore) -> Result<(), NodeCoreError> {
        let installed = self.publication.lock().map_err(incarnation::error)?;
        if router.publication_is_bound() || installed.is_some() {
            return Err(NodeCoreError::Redb(
                "bootstrap requires an offline router and store".into(),
            ));
        }
        self.save_router(router)?;
        self.replace_incremental_router_tables(&router.snapshot())
    }

    fn replace_incremental_router_tables(
        &self,
        router: &crate::RouterCoreSnapshot,
    ) -> Result<(), NodeCoreError> {
        let pending_entries = router
            .inbox
            .pending_entries_with_deadline()
            .map(|(entry, deadline)| (entry.clone(), deadline))
            .collect::<Vec<_>>();
        let cursor_states = router.inbox.cursor_states().cloned().collect::<Vec<_>>();
        let replay_tuples = router
            .replay_guard_state
            .accepted_entries()
            .map(|(key, expires_at)| (key.clone(), *expires_at))
            .collect::<Vec<_>>();
        let pending_entry_bytes = pending_entries
            .iter()
            .map(|(entry, deadline)| expiry_index::encode_entry(entry, *deadline))
            .collect::<Result<Vec<_>, _>>()?;
        let replay_tuple_bytes = replay_tuples
            .iter()
            .map(|(_key, expires_at)| serialize_value(expires_at))
            .collect::<Result<Vec<_>, _>>()?;
        let write_txn =
            self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        publication::persistence::export_ranges(&write_txn, &router.inbox)?;
        {
            let mut inbox_table = write_txn
                .open_table(ROUTER_INBOX_ENTRY_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            clear_table(&mut inbox_table)?;
            for ((entry, _deadline), bytes) in
                pending_entries.iter().zip(pending_entry_bytes.iter())
            {
                inbox_table
                    .insert(
                        inbox_entry_storage_key(&entry.target_delivery_id, entry.inbox_seq)
                            .as_str(),
                        bytes.as_slice(),
                    )
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            }

            drop(inbox_table);
            let cursor_state_bytes = cursor_states
                .iter()
                .map(|cursor| {
                    if let Some(wal) = &self.submission_wal {
                        let id = wal.reserve_incarnation(&cursor.target_delivery_id)?;
                        incarnation::set_cursor(
                            &write_txn,
                            &cursor.target_delivery_id,
                            cursor.issued_inbox_seq,
                            &id,
                            false,
                        )?;
                    } else {
                        incarnation::ensure_cursor(
                            &write_txn,
                            &cursor.target_delivery_id,
                            cursor.issued_inbox_seq,
                        )?;
                    }
                    retention::cursor_bytes(self, &write_txn, cursor)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut cursor_table = write_txn
                .open_table(ROUTER_CURSOR_STATE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            clear_table(&mut cursor_table)?;
            for (cursor, bytes) in cursor_states.iter().zip(cursor_state_bytes.iter()) {
                cursor_table
                    .insert(cursor.target_delivery_id.as_str(), bytes.as_slice())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            }

            let mut replay_table = write_txn
                .open_table(ROUTER_REPLAY_TUPLE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            clear_table(&mut replay_table)?;
            for ((key, _expires_at), bytes) in replay_tuples.iter().zip(replay_tuple_bytes.iter()) {
                replay_table
                    .insert(key.as_str(), bytes.as_slice())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            }
        }
        expiry_index::rebuild(
            &write_txn,
            pending_entries.iter().map(|(entry, deadline)| {
                (inbox_entry_storage_key(&entry.target_delivery_id, entry.inbox_seq), *deadline)
            }),
            &replay_tuples,
        )?;
        crate::durability_io::boundary(&self.path, "direct_commit", || {
            write_txn.commit().map_err(std::io::Error::other)
        })
        .map_err(incarnation::error)?;
        Ok(())
    }

    fn load_session_registry(&self) -> Result<SessionRegistry, NodeCoreError> {
        let sessions: Vec<SessionDescriptor> =
            load_table_values(&self.db, ROUTER_SESSION_ENTRY_TABLE)?;
        if sessions.is_empty() {
            return Ok(load_snapshot(
                &self.db,
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_SESSION_CHECKPOINT_KEY,
            )?
            .unwrap_or_default());
        }
        let mut registry = SessionRegistry::new();
        for session in sessions {
            registry.restore_session(session);
        }
        Ok(registry)
    }

    fn load_lifecycle_records(
        &self,
    ) -> Result<BTreeMap<String, AccountLifecycleRecord>, NodeCoreError> {
        let records: Vec<AccountLifecycleRecord> =
            load_table_values(&self.db, ROUTER_LIFECYCLE_RECORD_TABLE)?;
        if records.is_empty() {
            return Ok(load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_LIFECYCLE_STATE_KEY)?
                .unwrap_or_default());
        }
        Ok(records.into_iter().map(|record| (record.principal_id.clone(), record)).collect())
    }

    fn load_lifecycle_tombstones(
        &self,
    ) -> Result<BTreeMap<String, IdentityLifecycleTombstone>, NodeCoreError> {
        let tombstones: Vec<IdentityLifecycleTombstone> =
            load_table_values(&self.db, ROUTER_LIFECYCLE_TOMBSTONE_TABLE)?;
        if tombstones.is_empty() {
            return Ok(load_snapshot(
                &self.db,
                ROUTER_SNAPSHOT_TABLE,
                ROUTER_LIFECYCLE_TOMBSTONE_KEY,
            )?
            .unwrap_or_default());
        }
        Ok(tombstones
            .into_iter()
            .map(|tombstone| (tombstone.tombstone_id.clone(), tombstone))
            .collect())
    }

    fn load_target_marker_set(
        &self,
        table: redb::TableDefinition<&str, &[u8]>,
        fallback_snapshot_key: &str,
    ) -> Result<BTreeSet<String>, NodeCoreError> {
        let (markers, has_marker_rows) = load_bool_key_set(&self.db, table)?;
        if !has_marker_rows {
            return Ok(load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, fallback_snapshot_key)?
                .unwrap_or_default());
        }
        Ok(markers)
    }

    fn load_abuse_reports(&self) -> Result<BTreeMap<String, AbuseReportRecord>, NodeCoreError> {
        let reports: Vec<AbuseReportRecord> =
            load_table_values(&self.db, ROUTER_ABUSE_REPORT_TABLE)?;
        if reports.is_empty() {
            return Ok(load_snapshot(&self.db, ROUTER_SNAPSHOT_TABLE, ROUTER_ABUSE_REPORT_KEY)?
                .unwrap_or_default());
        }
        Ok(reports.into_iter().map(|report| (report.report_id.clone(), report)).collect())
    }

    fn load_incremental_inbox_entries(&self) -> Result<Vec<(InboxEntry, i64)>, NodeCoreError> {
        let read_txn =
            self.db.begin_read().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let table = match read_txn.open_table(ROUTER_INBOX_ENTRY_TABLE) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(source) => return Err(NodeCoreError::Redb(source.to_string())),
        };
        table
            .iter()
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?
            .map(|row| {
                let (_key, value) =
                    row.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                expiry_index::decode_entry(value.value())
            })
            .collect()
    }

    fn load_incremental_cursor_states(&self) -> Result<Vec<CursorAckState>, NodeCoreError> {
        let cursors: Vec<CursorAckState> = load_table_values(&self.db, ROUTER_CURSOR_STATE_TABLE)?;
        let mut cursors = cursors
            .into_iter()
            .map(|cursor| (cursor.target_delivery_id.clone(), cursor))
            .collect::<BTreeMap<_, _>>();
        let txn = self.db.begin_read().map_err(incarnation::error)?;
        let table = txn.open_table(incarnation_state::TABLE).map_err(incarnation::error)?;
        for row in table.iter().map_err(incarnation::error)? {
            let (target, bytes) = row.map_err(incarnation::error)?;
            let (_, issued) = incarnation_state::decode(bytes.value())?;
            let cursor = cursors.entry(target.value().into()).or_insert_with(|| CursorAckState {
                target_delivery_id: target.value().into(),
                ..CursorAckState::default()
            });
            cursor.issued_inbox_seq = cursor.issued_inbox_seq.max(issued);
        }
        Ok(cursors.into_values().collect())
    }

    fn load_incremental_replay_tuples(
        &self,
        now_unix_seconds: i64,
    ) -> Result<Vec<(String, i64)>, NodeCoreError> {
        let write_txn =
            self.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let (active, expired_keys) = {
            let table = write_txn
                .open_table(ROUTER_REPLAY_TUPLE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let mut active = Vec::new();
            let mut expired_keys = Vec::new();
            for entry in table.iter().map_err(|source| NodeCoreError::Redb(source.to_string()))? {
                let (key, value) =
                    entry.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                let key = key.value().to_owned();
                let expires_at = serde_json::from_slice(value.value())
                    .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
                if expires_at < now_unix_seconds {
                    expired_keys.push(key);
                } else {
                    active.push((key, expires_at));
                }
            }
            (active, expired_keys)
        };
        if !expired_keys.is_empty() {
            let mut table = write_txn
                .open_table(ROUTER_REPLAY_TUPLE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            for key in expired_keys {
                let _removed = table
                    .remove(key.as_str())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            }
        }
        crate::durability_io::boundary(&self.path, "direct_commit", || {
            write_txn.commit().map_err(std::io::Error::other)
        })
        .map_err(incarnation::error)?;
        Ok(active)
    }
}

fn clear_table(table: &mut redb::Table<'_, &str, &[u8]>) -> Result<(), NodeCoreError> {
    let keys = table
        .iter()
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?
        .map(|entry| {
            entry
                .map(|(key, _value)| key.value().to_owned())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    for key in keys {
        let _removed =
            table.remove(key.as_str()).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    }
    Ok(())
}

fn serialize_value<T: Serialize>(value: &T) -> Result<Vec<u8>, NodeCoreError> {
    serde_json::to_vec(value)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))
}

fn router_usize_env(name: &str, default: usize) -> usize {
    crate::environment::parsed::<usize>(name).filter(|value| *value > 0).unwrap_or(default)
}

fn router_u64_env(name: &str, default: u64) -> u64 {
    crate::environment::parsed::<u64>(name).filter(|value| *value > 0).unwrap_or(default)
}

fn custody_minute_budget_env(daily: u64) -> Result<u64, NodeCoreError> {
    custody_budget_env(
        CUSTODY_NEW_PRINCIPALS_PER_MINUTE_ENV,
        DEFAULT_CUSTODY_NEW_PRINCIPALS_PER_MINUTE.min(daily),
        1,
        daily,
    )
}

#[cfg(test)]
pub(super) fn custody_minute_budget_value(
    value: Option<&str>,
    daily: u64,
) -> Result<u64, NodeCoreError> {
    custody_budget_value(
        CUSTODY_NEW_PRINCIPALS_PER_MINUTE_ENV,
        value,
        DEFAULT_CUSTODY_NEW_PRINCIPALS_PER_MINUTE.min(daily),
        1,
        daily,
    )
}

fn custody_budget_env(
    name: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, NodeCoreError> {
    let value = match std::env::var(name) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(NodeCoreError::InvalidConfiguration(format!("{name} must be valid UTF-8")));
        }
    };
    custody_budget_value(name, value.as_deref(), default, minimum, maximum)
}

fn custody_budget_value(
    name: &str,
    value: Option<&str>,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, NodeCoreError> {
    let value = value.map_or(Ok(default), str::parse::<u64>).map_err(|_| {
        NodeCoreError::InvalidConfiguration(format!(
            "{name} must be an integer in {minimum}..={maximum}"
        ))
    })?;
    if !(minimum..=maximum).contains(&value) {
        return Err(NodeCoreError::InvalidConfiguration(format!(
            "{name} must be in {minimum}..={maximum}"
        )));
    }
    Ok(value)
}

fn router_group_commit_enabled() -> bool {
    crate::environment::var(ROUTER_GROUP_COMMIT_ENV)
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

pub(crate) fn router_wal_enabled() -> bool {
    crate::environment::var(ROUTER_WAL_ENABLED_ENV).map_or(true, |value| {
        let trimmed = value.trim();
        !(trimmed == "0"
            || trimmed.eq_ignore_ascii_case("false")
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("no"))
    })
}

pub(crate) fn router_wal_root_for_redb_path(redb_path: &Path) -> PathBuf {
    if let Ok(path) = crate::environment::var(ROUTER_WAL_DIR_ENV)
        && !path.trim().is_empty()
    {
        return PathBuf::from(path);
    }
    let file_name = redb_path
        .file_name()
        .and_then(|name| name.to_str())
        .map_or_else(|| "router.redb".to_owned(), ToOwned::to_owned);
    redb_path.with_file_name(format!("{file_name}.wal"))
}

fn load_table_values<T: serde::de::DeserializeOwned>(
    db: &redb::Database,
    table: redb::TableDefinition<&str, &[u8]>,
) -> Result<Vec<T>, NodeCoreError> {
    let read_txn = db.begin_read().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    let table =
        read_txn.open_table(table).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    table
        .iter()
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?
        .map(|entry| {
            let (_key, value) = entry.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            serde_json::from_slice(value.value())
                .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))
        })
        .collect()
}

fn load_bool_key_set(
    db: &redb::Database,
    table: redb::TableDefinition<&str, &[u8]>,
) -> Result<(BTreeSet<String>, bool), NodeCoreError> {
    let read_txn = db.begin_read().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    let table =
        read_txn.open_table(table).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    let mut keys = BTreeSet::new();
    let mut has_rows = false;
    for entry in table.iter().map_err(|source| NodeCoreError::Redb(source.to_string()))? {
        has_rows = true;
        let (key, value) = entry.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let present: bool = serde_json::from_slice(value.value())
            .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
        if present {
            keys.insert(key.value().to_owned());
        }
    }
    Ok((keys, has_rows))
}

fn remove_key(
    write_txn: &redb::WriteTransaction,
    table: redb::TableDefinition<&str, &[u8]>,
    key: &str,
) -> Result<(), NodeCoreError> {
    let mut table =
        write_txn.open_table(table).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    let _removed = table.remove(key).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    Ok(())
}

fn put_bool(
    write_txn: &redb::WriteTransaction,
    table: redb::TableDefinition<&str, &[u8]>,
    key: &str,
    value: bool,
) -> Result<(), NodeCoreError> {
    let value_bytes = serialize_value(&value)?;
    let mut table =
        write_txn.open_table(table).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    table
        .insert(key, value_bytes.as_slice())
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    Ok(())
}

fn replace_table_values<'a, I>(
    write_txn: &redb::WriteTransaction,
    table: redb::TableDefinition<&str, &[u8]>,
    entries: I,
) -> Result<(), NodeCoreError>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let mut table =
        write_txn.open_table(table).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    let keys = table
        .iter()
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?
        .map(|entry| {
            entry
                .map(|(key, _value)| key.value().to_owned())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    for key in keys {
        let _removed =
            table.remove(key.as_str()).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    }
    for (key, value) in entries {
        table.insert(key, value).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    }
    Ok(())
}

fn remove_inbox_entries_for_target(
    write_txn: &redb::WriteTransaction,
    target_delivery_id: &str,
) -> Result<(), NodeCoreError> {
    let mut table = write_txn
        .open_table(ROUTER_INBOX_ENTRY_TABLE)
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    let mut keys = Vec::new();
    for entry in table.iter().map_err(|source| NodeCoreError::Redb(source.to_string()))? {
        let (key, value) = entry.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let entry: InboxEntry = serde_json::from_slice(value.value())
            .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
        if entry.target_delivery_id == target_delivery_id {
            keys.push(key.value().to_owned());
        }
    }
    for key in keys {
        let _removed =
            table.remove(key.as_str()).map_err(|source| NodeCoreError::Redb(source.to_string()))?;
    }
    Ok(())
}

fn record_target_lifecycle_marker_in_txn(
    write_txn: &redb::WriteTransaction,
    target_delivery_id: &str,
    state: &crate::AccountLifecycleState,
) -> Result<(), NodeCoreError> {
    match state {
        crate::AccountLifecycleState::Deactivated => {
            put_bool(write_txn, ROUTER_DEACTIVATED_TARGET_TABLE, target_delivery_id, true)?;
        }
        crate::AccountLifecycleState::Deleted => {
            put_bool(write_txn, ROUTER_DELETED_TARGET_TABLE, target_delivery_id, true)?;
            put_bool(write_txn, ROUTER_DEACTIVATED_TARGET_TABLE, target_delivery_id, false)?;
        }
        crate::AccountLifecycleState::Active => {
            put_bool(write_txn, ROUTER_DEACTIVATED_TARGET_TABLE, target_delivery_id, false)?;
        }
        crate::AccountLifecycleState::DeletePending | crate::AccountLifecycleState::Suspended => {}
    }
    Ok(())
}

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
impl RouterRedbStore {
    pub(crate) fn pause_next_submission_ack(
        &self,
    ) -> Result<crate::router_wal::acknowledgement_test::Control, NodeCoreError> {
        self.submission_wal
            .as_ref()
            .map(crate::router_wal::RouterWalStore::pause_next_ack)
            .ok_or_else(|| NodeCoreError::Redb("submission WAL disabled".into()))
    }
}

impl RouterRedbStore {
    /// Commit forwarded bytes, retention and tuple receipt in one durable transaction.
    /// # Errors
    /// Rejects an invalid admission lease or a persistence failure.
    pub(crate) fn record_forwarded_submission(
        &self,
        replay_key: &str,
        entry: &InboxEntry,
        root: &str,
        retain_until: i64,
        lease: SubmissionLease,
    ) -> Result<(), NodeCoreError> {
        crate::replay_guard::key_format::require_current_key(replay_key)?;
        self.validate_submission_lease(Some(entry), Some(&lease))?;
        let writes = publication::operation::hand_off(&[entry])?;
        let _lease = lease;
        self.commit_router_op(RouterCommitOp::Forwarded {
            replay_key: replay_key.into(),
            replay_expires_at: entry
                .envelope
                .created_at
                .saturating_add(i64::from(entry.envelope.ttl)),
            entry: Box::new(entry.clone()),
            root: root.into(),
            retain_until,
        })?;
        for write in writes {
            write.accepted_durable();
        }
        Ok(())
    }
}

#[cfg(test)]
impl RouterRedbStore {
    /// Enqueue directly so the fence fixture can park notification independently
    /// of the detecting commit thread. The real group writer owns the operation.
    pub(crate) fn enqueue_fence_test(
        &self,
        entry: InboxEntry,
    ) -> Result<mpsc::Receiver<Result<(), NodeCoreError>>, NodeCoreError> {
        let (reply, response) = mpsc::sync_channel(1);
        let writer = self
            .commit_writer
            .as_ref()
            .ok_or_else(|| incarnation::error("group writer required"))?;
        writer
            .sender
            .as_ref()
            .ok_or_else(|| incarnation::error("group writer stopped"))?
            .send(RouterCommitRequest {
                op: RouterCommitOp::Submission {
                    replay_key: crate::tests::request_replay_fixture(&entry.envelope.envelope_id),
                    replay_expires_at: i64::MAX,
                    entry: Some(Box::new(entry)),
                    local_delivery: None,
                },
                reply,
            })
            .map_err(incarnation::error)?;
        Ok(response)
    }
}
