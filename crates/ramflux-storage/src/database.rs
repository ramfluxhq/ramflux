// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! SQLite ownership boundary. Connections and statements never leave their DB thread.

use crate::database_checkpoint::BackgroundCheckpoint;
use rusqlite::types::{FromSql, ToSql, ToSqlOutput, Value, ValueRef};
use rusqlite::{Error, OpenFlags, Result};
use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Mutex, OnceLock};
use std::thread::JoinHandle;

mod generation_fence;
mod mls_commit;
mod park;
pub(crate) use generation_fence::require_deadline as require_generation_rebase_deadline;
pub use mls_commit::MlsCommitOutcome;

type Job = Box<dyn FnOnce(Option<&mut rusqlite::Connection>) + Send>;

/// Compiled-statement cache of an account database writer.
///
/// Only writes are cached (`Connection::execute`, plus the MLS key-value store); reads use
/// uncached `prepare`, which costs microseconds. A write to a trigger-bearing table
/// (`runtime_operation`, `direct_message_projection`, ...) compiles its triggers into the
/// statement: about 4 ms to compile and about 0.8 MB while cached.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StatementCache {
    /// 64 statements, at most about 51 MB: one send uses about 20-36 distinct cached
    /// statements, and rusqlite's default of 16 evicted them between two sends.
    #[default]
    Writer,
    /// rusqlite's default of 16 (at most about 13 MB), for a short-lived process under a
    /// tight memory limit such as the iOS notification extension.
    Compact,
}

/// Cached statements of a long-lived writer; one send uses about 20-36 distinct ones.
const WRITER_STATEMENT_CACHE: usize = 64;
/// rusqlite's own default capacity.
const COMPACT_STATEMENT_CACHE: usize = 16;

impl StatementCache {
    const fn capacity(self) -> usize {
        match self {
            Self::Writer => WRITER_STATEMENT_CACHE,
            Self::Compact => COMPACT_STATEMENT_CACHE,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Connection {
    inner: std::sync::Arc<Worker>,
    rebase: Option<generation_fence::Permit>,
}
/// Worker identity without a database or generation lease.
#[derive(Clone)]
pub(crate) struct WorkerIdentity(std::sync::Weak<Worker>);

impl WorkerIdentity {
    pub(crate) fn matches(&self, connection: &Connection) -> bool {
        self.0.ptr_eq(&std::sync::Arc::downgrade(&connection.inner))
    }
}

#[derive(Clone)]
pub(crate) struct WeakConnection {
    inner: std::sync::Weak<Worker>,
    rebase: Option<generation_fence::Permit>,
}
impl WeakConnection {
    pub(crate) fn upgrade_account_writer(&self) -> Option<Connection> {
        let inner = self.inner.upgrade()?;
        let owner = inner.account_writer.as_ref()?;
        let permit = match &self.rebase {
            Some(permit) => Some(permit.clone()),
            None => generation_fence::current(owner).ok()?,
        };
        if let Some(permit) = &permit {
            permit.require_live(inner.account_generation).ok()?;
        } else if !owner
            .generation
            .read()
            .is_ok_and(|selected| *selected == inner.account_generation)
        {
            return None;
        }
        Some(Connection { inner, rebase: permit })
    }
}

struct Worker {
    search_watch: std::sync::Arc<Mutex<Option<std::sync::Arc<crate::local_search::SearchWatch>>>>,
    id: u64,
    path: PathBuf,
    transaction_mode: Mutex<Option<TrackedTransaction>>,
    mls_commit: Mutex<Option<mls_commit::Pending>>,
    checkpoints: std::sync::Arc<BackgroundCheckpoint>,
    mutation_epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
    #[cfg(feature = "itest-work-budget")]
    work_probe: Mutex<Option<crate::SqlWorkProbe>>,
    account_writer: Option<std::sync::Arc<crate::account_writer::AccountWriter>>,
    account_generation: u64,
    keeps_generation_lease: bool,
    generation_reader: Mutex<Option<crate::account_generation::GenerationReadLease>>,
    released: std::sync::atomic::AtomicBool,
    sqlite_closed: std::sync::atomic::AtomicBool,
    gate: Mutex<()>,
    sender: Option<SyncSender<park::WorkerMsg>>,
    handle: Option<JoinHandle<()>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransactionMode {
    Deferred,
    Immediate,
}

#[derive(Clone, Copy)]
struct TrackedTransaction {
    mode: TransactionMode,
    id: u64,
}

static NEXT_CONNECTION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[derive(Clone, Copy)]
struct WriterOwner {
    connection_id: u64,
    transaction_id: u64,
}

fn active_writers() -> &'static Mutex<BTreeMap<PathBuf, WriterOwner>> {
    static WRITERS: OnceLock<Mutex<BTreeMap<PathBuf, WriterOwner>>> = OnceLock::new();
    WRITERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

impl Connection {
    pub(crate) fn identity(&self) -> WorkerIdentity {
        WorkerIdentity(std::sync::Arc::downgrade(&self.inner))
    }
    pub(crate) fn same_worker(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.inner, &other.inner)
    }
    pub(crate) fn owned_path(&self) -> &Path {
        &self.inner.path
    }
    pub(crate) fn writer_stamp(&self) -> Option<(u64, u64, u64)> {
        let owner = self.inner.account_writer.as_ref()?;
        if self.inner.released.load(std::sync::atomic::Ordering::Acquire) || !owner.holds_lock() {
            return None;
        }
        let live_generation = owner.generation.try_read().ok()?;
        if *live_generation != self.inner.account_generation {
            return None;
        }
        Some((
            owner.id,
            self.inner.account_generation,
            owner.mutation_epoch.load(std::sync::atomic::Ordering::Acquire),
        ))
    }
    pub(crate) fn downgrade(&self) -> WeakConnection {
        let rebase = self.rebase.clone().or_else(|| {
            self.inner
                .account_writer
                .as_ref()
                .and_then(|owner| generation_fence::current(owner).ok().flatten())
        });
        WeakConnection { inner: std::sync::Arc::downgrade(&self.inner), rebase }
    }
    pub(crate) fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_flags(path, OpenFlags::default())
    }

    pub(crate) fn open_with_flags(path: impl AsRef<Path>, flags: OpenFlags) -> Result<Self> {
        Self::open_owned(path.as_ref(), flags, None, None, StatementCache::default())
    }

    pub(crate) fn open_account_writer(
        path: &Path,
        writer: std::sync::Arc<crate::account_writer::AccountWriter>,
        statement_cache: StatementCache,
    ) -> Result<Self> {
        let lease = crate::account_generation::GenerationReadLease::acquire(path)
            .map_err(|_| Error::InvalidQuery)?;
        writer.mutation_epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
        Self::open_owned(path, OpenFlags::default(), Some(writer), Some(lease), statement_cache)
    }

    pub(crate) fn open_account_reader(path: &Path) -> Result<Self> {
        let lease = crate::account_generation::GenerationReadLease::acquire(path)
            .map_err(|_| Error::InvalidQuery)?;
        Self::open_owned(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
            None,
            Some(lease),
            StatementCache::default(),
        )
    }

    fn open_owned(
        path: &Path,
        flags: OpenFlags,
        writer: Option<std::sync::Arc<crate::account_writer::AccountWriter>>,
        generation_reader: Option<crate::account_generation::GenerationReadLease>,
        statement_cache: StatementCache,
    ) -> Result<Self> {
        let account_generation = writer.as_ref().map_or(Ok(0), |owner| {
            owner.generation.read().map(|epoch| *epoch).map_err(|_| Error::InvalidQuery)
        })?;
        let keeps_generation_lease = generation_reader.is_some();
        let path = path.to_path_buf();
        let connection_id = NEXT_CONNECTION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mutation_epoch = writer.as_ref().map_or_else(
            || std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            |owner| std::sync::Arc::clone(&owner.mutation_epoch),
        );
        let started = park::start(
            path.clone(),
            flags,
            writer.clone(),
            account_generation,
            statement_cache.capacity(),
            std::sync::Arc::clone(&mutation_epoch),
        )?;
        Ok(Self {
            rebase: None,
            inner: std::sync::Arc::new(Worker {
                id: connection_id,
                path,
                search_watch: std::sync::Arc::new(Mutex::new(None)),
                transaction_mode: Mutex::new(None),
                mls_commit: Mutex::new(None),
                checkpoints: started.checkpoints,
                mutation_epoch,
                #[cfg(feature = "itest-work-budget")]
                work_probe: Mutex::new(None),
                account_writer: writer,
                account_generation,
                keeps_generation_lease,
                generation_reader: Mutex::new(generation_reader),
                released: std::sync::atomic::AtomicBool::new(false),
                sqlite_closed: std::sync::atomic::AtomicBool::new(false),
                gate: Mutex::new(()),
                sender: Some(started.sender),
                handle: Some(started.handle),
            }),
        })
    }

    pub(crate) fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut rusqlite::Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let owner = self.inner.account_writer.clone();
        let epoch = self.inner.account_generation;
        let permit = self.rebase.clone().or(owner
            .as_ref()
            .map(generation_fence::current)
            .transpose()?
            .flatten());
        self.dispatch(move |db| {
            // Rebase requests carry only a same-thread, memory-scoped permit. Ordinary
            // queued jobs refuse Busy instead of blocking the fenced owner's worker.
            if let Some(permit) = permit {
                permit.require_live(epoch)?;
                return f(db);
            }
            // Acquired on the actual worker, covering SQLite lock waits as well as SQL.
            // A queued old-generation write cannot cross a successful G2 selection.
            let guard =
                owner.as_ref().map(|owner| owner.generation.try_read()).transpose().map_err(
                    |_| {
                        Error::SqliteFailure(
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                            None,
                        )
                    },
                )?;
            if guard.as_ref().is_some_and(|selected| **selected != epoch) {
                return Err(Error::InvalidQuery);
            }
            f(db)
        })
    }

    /// Run one bounded local generation switch while excluding every account worker.
    /// `retire` invalidates ALL existing writer handles, including jobs already queued.
    /// The caller must resolve an uncertain index commit before choosing `retire`.
    pub(crate) fn call_generation<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut rusqlite::Connection) -> (Result<T>, bool) + Send + 'static,
    ) -> Result<T> {
        self.inner.mutation_epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
        let owner = self.inner.account_writer.clone().ok_or(Error::InvalidQuery)?;
        let epoch = self.inner.account_generation;
        if let Some(permit) = self.rebase.clone().or(generation_fence::current(&owner)?) {
            return self.dispatch(move |db| {
                permit.require_live(epoch)?;
                if !db.is_autocommit() {
                    return Err(Error::InvalidQuery);
                }
                let (result, retire) = f(db);
                if retire {
                    permit.retire();
                }
                result
            });
        }
        self.dispatch(move |db| {
            let mut selected = owner.generation.try_write().map_err(|_| {
                Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None)
            })?;
            if *selected != epoch || !db.is_autocommit() {
                return Err(Error::InvalidQuery);
            }
            let next = selected.checked_add(1).ok_or(Error::InvalidQuery)?;
            let (result, retire) = f(db);
            if retire {
                *selected = next;
            }
            result
        })
    }

    fn dispatch<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut rusqlite::Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let _gate = self.inner.lock_gate_for_dispatch()?;
        if self.inner.released.load(std::sync::atomic::Ordering::Acquire) {
            return Err(park::released_error());
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let search_watch = std::sync::Arc::clone(&self.inner.search_watch);
        self.inner
            .sender
            .as_ref()
            .ok_or(Error::InvalidQuery)?
            .send(park::WorkerMsg::Job(Box::new(move |db| {
                let Some(db) = db else {
                    let _ = sender.send(Err(park::released_error()));
                    return;
                };
                let result = f(db);
                let watch =
                    search_watch.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
                if let Some(watch) = watch {
                    watch.refresh(db);
                }
                let _ = sender.send(result);
            })))
            .map_err(|_| Error::InvalidQuery)?;
        receiver.recv().map_err(|_| Error::InvalidQuery)?
    }

    pub(crate) fn observe_local_search(
        &self,
        watch: std::sync::Arc<crate::local_search::SearchWatch>,
    ) -> std::sync::Arc<crate::local_search::SearchWatch> {
        let mut current =
            self.inner.search_watch.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        std::sync::Arc::clone(current.get_or_insert(watch))
    }

    pub(crate) fn enable_background_checkpoints(&self) {
        self.inner.checkpoints.enable();
        self.request_background_checkpoint();
    }

    #[cfg(test)]
    pub(crate) fn disable_background_checkpoints_for_test(&self) {
        self.inner.checkpoints.disable_for_test();
    }

    pub(crate) fn request_background_checkpoint(&self) {
        self.inner.checkpoints.request();
        self.wake_checkpoint_worker();
    }

    fn wake_checkpoint_worker(&self) {
        if self.inner.released.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        if let Some(sender) = &self.inner.sender {
            let _ = sender.try_send(park::WorkerMsg::Job(Box::new(|_| {})));
        }
    }

    #[cfg(feature = "itest-work-budget")]
    pub(crate) fn observe_work(&self) -> crate::SqlWorkProbe {
        let probe = crate::SqlWorkProbe::default();
        *self.inner.work_probe.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(probe.clone());
        probe
    }

    #[cfg(feature = "itest-work-budget")]
    pub(crate) fn work_probe(&self) -> Option<crate::SqlWorkProbe> {
        self.inner.work_probe.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    pub(crate) fn execute_batch(&self, sql: &str) -> Result<()> {
        self.inner.mutation_epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
        // PRAGMA key/rekey statements contain key material. The queued worker copy
        // must erase it too, rather than outliving the caller's Zeroizing buffer.
        let sql = zeroize::Zeroizing::new(sql.to_owned());
        #[cfg(any(test, feature = "durability-test-hooks"))]
        let path = self.inner.path.clone();
        self.call(move |db| {
            #[cfg(any(test, feature = "durability-test-hooks"))]
            crate::durability_test_hooks::notify(&path, &sql, false, db.is_autocommit())?;
            db.execute_batch(&sql)?;
            #[cfg(any(test, feature = "durability-test-hooks"))]
            crate::durability_test_hooks::notify(&path, &sql, true, db.is_autocommit())?;
            Ok(())
        })
    }

    pub(crate) fn execute(&self, sql: &str, params: impl Parameters) -> Result<usize> {
        self.inner.mutation_epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
        let sql = sql.to_owned();
        let values = params.values()?;
        #[cfg(any(test, feature = "durability-test-hooks"))]
        let path = self.inner.path.clone();
        #[cfg(feature = "itest-work-budget")]
        let probe = self.work_probe();
        self.call(move |db| {
            let mut statement = db.prepare_cached(&sql)?;
            #[cfg(feature = "itest-work-budget")]
            let committed = crate::database_work::committed_state_write(&sql, &values);
            #[cfg(any(test, feature = "durability-test-hooks"))]
            crate::durability_test_hooks::notify(&path, &sql, false, db.is_autocommit())?;
            let result = statement.execute(rusqlite::params_from_iter(values));
            #[cfg(any(test, feature = "durability-test-hooks"))]
            if result.is_ok() {
                crate::durability_test_hooks::notify(&path, &sql, true, db.is_autocommit())?;
            }
            #[cfg(feature = "itest-work-budget")]
            if let Some(probe) = probe {
                probe.record_write(&statement, committed, result.as_ref().copied().unwrap_or(0));
            }
            result
        })
    }

    pub(crate) fn rows(&self, sql: &str, params: impl Parameters) -> Result<Vec<Row>> {
        let sql = sql.to_owned();
        let values = params.values()?;
        #[cfg(feature = "itest-work-budget")]
        let probe = self.work_probe();
        self.call(move |db| {
            let mut statement = db.prepare(&sql)?;
            #[cfg(feature = "itest-work-budget")]
            let committed = crate::database_work::committed_state(&sql, &values);
            let columns = statement.column_count();
            let mut rows = statement.query(rusqlite::params_from_iter(values))?;
            let mut result = Vec::new();
            while let Some(row) = rows.next()? {
                let values =
                    (0..columns).map(|index| row.get(index)).collect::<Result<Vec<Value>>>()?;
                result.push(Row(values));
            }
            #[cfg(feature = "itest-work-budget")]
            {
                drop(rows);
                if let Some(probe) = probe {
                    probe.record_read(&statement, committed, result.len());
                }
            }
            Ok(result)
        })
    }

    pub(crate) fn query_row<T>(
        &self,
        sql: &str,
        params: impl Parameters,
        f: impl FnOnce(&Row) -> Result<T>,
    ) -> Result<T> {
        let rows = self.rows(sql, params)?;
        f(rows.first().ok_or(Error::QueryReturnedNoRows)?)
    }

    pub(crate) fn prepare(&self, sql: &str) -> Result<Statement<'_>> {
        let owned = sql.to_owned();
        self.call(move |db| {
            db.prepare(&owned)?;
            Ok(())
        })?;
        Ok(Statement { connection: self, sql: sql.to_owned() })
    }

    pub(crate) fn is_autocommit(&self) -> Result<bool> {
        self.call(|db| Ok(db.is_autocommit()))
    }

    /// Execute one complete immediate transaction in a single managed worker job.
    /// The borrowed SQLite transaction cannot escape or leave an untracked BEGIN.
    pub(crate) fn call_immediate<T: Send + 'static>(
        &self,
        action: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.call_immediate_result(action)?
    }

    /// Preserve domain errors while rolling back their complete atomic callback.
    /// A managed outer transaction is deliberately refused; no worker job may
    /// join this callback's BEGIN-to-COMMIT interval.
    pub(crate) fn call_immediate_result<T: Send + 'static, E: Send + 'static>(
        &self,
        action: impl FnOnce(&rusqlite::Transaction<'_>) -> std::result::Result<T, E> + Send + 'static,
    ) -> Result<std::result::Result<T, E>> {
        self.inner.mutation_epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
        self.call(move |db| {
            if !db.is_autocommit() {
                return Err(Error::InvalidQuery);
            }
            let transaction =
                db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            match action(&transaction) {
                Ok(value) => {
                    transaction.commit()?;
                    Ok(Ok(value))
                }
                Err(error) => Ok(Err(error)),
            }
        })
    }

    pub(crate) fn deferred_transaction(&self) -> Result<Transaction<'_>> {
        self.transaction(false)
    }

    pub(crate) fn immediate_transaction(&self) -> Result<Transaction<'_>> {
        self.transaction(true)
    }

    fn transaction(&self, immediate: bool) -> Result<Transaction<'_>> {
        static NEXT_SAVEPOINT_ID: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        static NEXT_TRANSACTION_ID: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let nested = !self.call(|db| Ok(db.is_autocommit()))?;
        let outer_mode = *self.inner.transaction_mode.lock().map_err(|_| Error::InvalidQuery)?;
        if !nested && outer_mode.is_some() {
            // SQLite may roll back a transaction itself (FULL, IOERR, or ON CONFLICT
            // ROLLBACK). Invalidate its guard and fail this phase closed.
            *self.inner.transaction_mode.lock().map_err(|_| Error::InvalidQuery)? = None;
            return Err(Error::InvalidQuery);
        }
        // An untracked raw BEGIN has unknown mode: reads may nest, writes may not.
        if nested
            && immediate
            && outer_mode.map(|tracked| tracked.mode) != Some(TransactionMode::Immediate)
        {
            return Err(Error::InvalidQuery);
        }
        let savepoint = nested.then(|| {
            format!(
                "runtime_nested_{}",
                NEXT_SAVEPOINT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            )
        });
        if let Some(name) = &savepoint {
            self.execute_batch(&format!("SAVEPOINT {name}"))?;
        } else {
            // Yield before BEGIN when a queued account command is waiting. The
            // statement has not started, so the caller can retry this attempt.
            if immediate && crate::writer_budget::should_pause() {
                return Err(crate::writer_budget::pause_error());
            }
            let transaction_id =
                NEXT_TRANSACTION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mode =
                if immediate { TransactionMode::Immediate } else { TransactionMode::Deferred };
            let begin = if immediate { "BEGIN IMMEDIATE" } else { "BEGIN DEFERRED" };
            if let Err(error) = self.execute_batch(begin) {
                if immediate {
                    let owner = active_writers()
                        .lock()
                        .ok()
                        .and_then(|writers| writers.get(&self.inner.path).copied());
                    tracing::warn!(
                        connection_id = self.inner.id,
                        holder_connection_id = owner.map(|owner| owner.connection_id),
                        holder_transaction_id = owner.map(|owner| owner.transaction_id),
                        %error,
                        "database writer transaction acquisition failed"
                    );
                }
                return Err(error);
            }
            let mut transaction_mode =
                self.inner.transaction_mode.lock().map_err(|_| Error::InvalidQuery)?;
            *transaction_mode = Some(TrackedTransaction { mode, id: transaction_id });
            drop(transaction_mode);
            let writer = immediate.then(|| {
                if let Ok(mut writers) = active_writers().lock() {
                    writers.insert(
                        self.inner.path.clone(),
                        WriterOwner { connection_id: self.inner.id, transaction_id },
                    );
                }
                tracing::debug!(
                    connection_id = self.inner.id,
                    transaction_id,
                    "database writer transaction acquired"
                );
                WriterRegistration {
                    path: self.inner.path.clone(),
                    owner: WriterOwner { connection_id: self.inner.id, transaction_id },
                    started: std::time::Instant::now(),
                }
            });
            return Ok(Transaction {
                connection: self,
                committed: false,
                savepoint,
                writer_registration: writer,
                mode_registration: Some(TransactionModeRegistration {
                    connection: self,
                    id: transaction_id,
                    armed: true,
                }),
            });
        }
        Ok(Transaction {
            connection: self,
            committed: false,
            savepoint,
            writer_registration: None,
            mode_registration: None,
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let watch =
            self.search_watch.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(watch) = watch {
            watch.close();
        }
        self.sender.take();
        if let Some(worker) = self.handle.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) trait Parameters {
    fn values(self) -> Result<Vec<Value>>;
}

fn owned(value: &dyn ToSql) -> Result<Value> {
    match value.to_sql()? {
        ToSqlOutput::Borrowed(value) => Value::try_from(value).map_err(|_| Error::InvalidQuery),
        ToSqlOutput::Owned(value) => Ok(value),
        _ => Err(Error::InvalidQuery),
    }
}

impl<const N: usize> Parameters for [&dyn ToSql; N] {
    fn values(self) -> Result<Vec<Value>> {
        self.into_iter().map(owned).collect()
    }
}

impl Parameters for &[&dyn ToSql] {
    fn values(self) -> Result<Vec<Value>> {
        self.iter().map(|value| owned(*value)).collect()
    }
}

pub(crate) struct Row(Vec<Value>);

impl Row {
    pub(crate) fn get<I: TryInto<usize>, T: FromSql>(&self, index: I) -> Result<T> {
        let index = index.try_into().map_err(|_| Error::InvalidQuery)?;
        let value = self.0.get(index).ok_or(Error::InvalidColumnIndex(index))?;
        T::column_result(ValueRef::from(value)).map_err(|error| {
            Error::FromSqlConversionFailure(index, value.data_type(), Box::new(error))
        })
    }
}

pub(crate) struct Statement<'a> {
    connection: &'a Connection,
    sql: String,
}

impl Statement<'_> {
    pub(crate) fn query_row<T>(
        &mut self,
        params: impl Parameters,
        f: impl FnOnce(&Row) -> Result<T>,
    ) -> Result<T> {
        self.connection.query_row(&self.sql, params, f)
    }

    pub(crate) fn query_map<T>(
        &mut self,
        params: impl Parameters,
        mut f: impl FnMut(&Row) -> Result<T>,
    ) -> Result<std::vec::IntoIter<Result<T>>> {
        Ok(self
            .connection
            .rows(&self.sql, params)?
            .iter()
            .map(&mut f)
            .collect::<Vec<_>>()
            .into_iter())
    }

    pub(crate) fn query(&mut self, params: impl Parameters) -> Result<Rows> {
        Ok(Rows { rows: self.connection.rows(&self.sql, params)?.into_iter(), current: None })
    }
}

pub(crate) struct Rows {
    rows: std::vec::IntoIter<Row>,
    current: Option<Row>,
}
impl Rows {
    pub(crate) fn next(&mut self) -> Option<&Row> {
        self.current = self.rows.next();
        self.current.as_ref()
    }
}

pub(crate) struct Transaction<'a> {
    connection: &'a Connection,
    committed: bool,
    savepoint: Option<String>,
    writer_registration: Option<WriterRegistration>,
    mode_registration: Option<TransactionModeRegistration<'a>>,
}
impl Transaction<'_> {
    fn is_current(&self) -> bool {
        self.mode_registration.as_ref().is_none_or(|registration| {
            self.connection
                .inner
                .transaction_mode
                .lock()
                .is_ok_and(|mode| mode.is_some_and(|tracked| tracked.id == registration.id))
        })
    }

    /// Leave a query-only outer snapshot pinned until its reader connection closes.
    pub(crate) fn pin_read_snapshot(mut self) -> Result<()> {
        let query_only: bool =
            self.connection.query_row("PRAGMA query_only", [], |row| row.get(0))?;
        if !query_only
            || self.savepoint.is_some()
            || self.writer_registration.is_some()
            || !self.is_current()
        {
            return Err(Error::InvalidQuery);
        }
        self.committed = true;
        if let Some(mode) = &mut self.mode_registration {
            mode.armed = false;
        }
        Ok(())
    }

    pub(crate) fn commit(mut self) -> Result<()> {
        if !self.is_current() {
            self.notify_uncertain_mls_commit();
            return Err(Error::InvalidQuery);
        }
        if let Some(name) = &self.savepoint {
            self.connection.execute_batch(&format!("RELEASE SAVEPOINT {name}"))?;
        } else {
            if let Err(error) = self.connection.execute_batch("COMMIT") {
                self.notify_uncertain_mls_commit();
                return Err(error);
            }
            crate::writer_budget::note_durable_commit();
        }
        self.committed = true;
        if self.savepoint.is_none() {
            let action = self
                .mode_registration
                .as_ref()
                .and_then(|mode| self.connection.take_mls_commit(mode.id));
            // The observer reads the committed state on the caller thread. It must
            // not see this completed transaction's mode or run on the SQLite worker.
            drop(self.mode_registration.take());
            drop(self.writer_registration.take());
            if let Some(action) = action {
                action(MlsCommitOutcome::Durable);
            }
        }
        Ok(())
    }

    fn notify_uncertain_mls_commit(&self) {
        if let Some(mode) = &self.mode_registration
            && let Some(action) = self.connection.take_mls_commit(mode.id)
        {
            // This observer must fence media without reading the uncertain keys.
            action(MlsCommitOutcome::Uncertain);
        }
    }
}

struct WriterRegistration {
    path: PathBuf,
    owner: WriterOwner,
    started: std::time::Instant,
}

struct TransactionModeRegistration<'a> {
    connection: &'a Connection,
    id: u64,
    armed: bool,
}

impl Drop for TransactionModeRegistration<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut mode) = self.connection.inner.transaction_mode.lock()
            && mode.is_some_and(|tracked| tracked.id == self.id)
        {
            *mode = None;
        }
    }
}

impl Drop for WriterRegistration {
    fn drop(&mut self) {
        if let Ok(mut writers) = active_writers().lock()
            && writers.get(&self.path).is_some_and(|owner| {
                owner.connection_id == self.owner.connection_id
                    && owner.transaction_id == self.owner.transaction_id
            })
        {
            writers.remove(&self.path);
        }
        let elapsed = self.started.elapsed();
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        if elapsed > std::time::Duration::from_secs(1) {
            tracing::warn!(
                connection_id = self.owner.connection_id,
                transaction_id = self.owner.transaction_id,
                elapsed_ms,
                "database writer transaction held longer than one second"
            );
        } else {
            tracing::debug!(
                connection_id = self.owner.connection_id,
                transaction_id = self.owner.transaction_id,
                elapsed_ms,
                "database writer transaction released"
            );
        }
    }
}
impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.committed && self.is_current() {
            if let Some(name) = &self.savepoint {
                let _ = self.connection.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {name}; RELEASE SAVEPOINT {name}"
                ));
            } else {
                let _ = self.connection.execute_batch("ROLLBACK");
            }
        }
        if !self.committed
            && let Some(mode) = &self.mode_registration
        {
            // SQLite may have rolled back itself and invalidated this guard.
            // Its notification must still be dropped without running or leaking a handle.
            drop(self.connection.take_mls_commit(mode.id));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Connection;
    #[test]
    fn checkpoint_requests_do_not_wait_for_the_owner_and_close_with_its_worker()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = Connection::open(":memory:")?;
        db.enable_background_checkpoints();
        let weak = std::sync::Arc::downgrade(&db.inner.checkpoints);
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        db.inner
            .sender
            .as_ref()
            .ok_or("owner channel")?
            .send(super::park::WorkerMsg::Job(Box::new(move |_| {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
            })))
            .map_err(|_| "owner command")?;
        entered_rx.recv()?;
        let requester = db.clone();
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::spawn(move || {
            requester.request_background_checkpoint();
            let _ = done_tx.send(());
        });
        let scheduled = done_rx.recv_timeout(std::time::Duration::from_secs(5));
        let _ = release_tx.send(());
        thread.join().map_err(|_| "request thread")?;
        scheduled?;
        drop(db);
        assert!(weak.upgrade().is_none(), "checkpoint state must close with its worker");
        Ok(())
    }

    #[test]
    fn sqlite_connection_and_statements_stay_on_one_dedicated_thread() -> rusqlite::Result<()> {
        let caller = std::thread::current().id();
        let db = Connection::open(":memory:")?;
        let owner = db.call(|db| {
            db.execute_batch("CREATE TABLE owner(value INTEGER); INSERT INTO owner VALUES(1)")?;
            Ok(std::thread::current().id())
        })?;
        let second = db.call(|db| {
            let value: i64 = db.query_row("SELECT value FROM owner", [], |row| row.get(0))?;
            assert_eq!(value, 1);
            Ok(std::thread::current().id())
        })?;
        assert_ne!(owner, caller);
        assert_eq!(owner, second);
        Ok(())
    }
    #[test]
    fn nested_state_batches_rollback_with_the_outer_message_projection() -> rusqlite::Result<()> {
        let db = Connection::open(":memory:")?;
        db.execute_batch("CREATE TABLE state(value INTEGER)")?;
        {
            let _outer = db.deferred_transaction()?;
            db.execute_batch("INSERT INTO state VALUES(1)")?;
            let inner = db.deferred_transaction()?;
            db.execute_batch("INSERT INTO state VALUES(2)")?;
            inner.commit()?;
        }
        let count: i64 = db.query_row("SELECT count(*) FROM state", [], |row| row.get(0))?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[test]
    fn atomic_worker_transaction_rolls_back_errors_and_refuses_nested_begin() -> rusqlite::Result<()>
    {
        let db = Connection::open(":memory:")?;
        db.execute_batch("CREATE TABLE private_record(value INTEGER)")?;
        let failed = db.call_immediate(|transaction| {
            transaction.execute("INSERT INTO private_record VALUES(1)", [])?;
            Err::<(), _>(rusqlite::Error::InvalidQuery)
        });
        assert!(failed.is_err(), "test: failed atomic writer callback committed");
        let count: u64 =
            db.query_row("SELECT count(*) FROM private_record", [], |row| row.get(0))?;
        assert_eq!(count, 0, "test: failed atomic callback retained a partial record");
        let refused = db.call_immediate_result(|transaction| {
            transaction
                .execute("INSERT INTO private_record VALUES(3)", [])
                .map_err(|_| "sqlite refusal")?;
            Err::<(), _>("semantic refusal")
        })?;
        assert_eq!(refused, Err("semantic refusal"), "test: atomic callback lost its domain error");
        let count: u64 =
            db.query_row("SELECT count(*) FROM private_record", [], |row| row.get(0))?;
        assert_eq!(count, 0, "test: semantic refusal committed partial application");
        db.call_immediate(|transaction| {
            transaction.execute("INSERT INTO private_record VALUES(2)", [])?;
            Ok(())
        })?;
        let value: u64 = db.query_row("SELECT value FROM private_record", [], |row| row.get(0))?;
        assert_eq!(value, 2, "test: successful atomic callback did not commit");
        let outer = db.immediate_transaction()?;
        assert!(
            db.call_immediate(|_| Ok(())).is_err(),
            "test: atomic callback joined an already managed outer transaction"
        );
        drop(outer);
        assert!(db.is_autocommit()?, "test: nested refusal damaged outer transaction cleanup");
        Ok(())
    }

    #[test]
    fn immediate_transaction_rejects_a_deferred_outer_transaction() -> rusqlite::Result<()> {
        let db = Connection::open(":memory:")?;
        let _outer = db.deferred_transaction()?;
        assert!(matches!(db.immediate_transaction(), Err(rusqlite::Error::InvalidQuery)));
        Ok(())
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::Connection;

    #[test]
    fn raw_begin_allows_nested_reads_but_never_an_immediate_upgrade() -> rusqlite::Result<()> {
        let db = Connection::open(":memory:")?;
        db.execute_batch("BEGIN")?;
        db.deferred_transaction()?.commit()?;
        assert!(!db.is_autocommit()?);
        assert!(matches!(db.immediate_transaction(), Err(rusqlite::Error::InvalidQuery)));
        db.execute_batch("ROLLBACK")?;
        db.immediate_transaction()?.commit()?;
        Ok(())
    }

    #[test]
    fn sqlite_auto_rollback_invalidates_old_guard_without_rolling_back_new_writer()
    -> rusqlite::Result<()> {
        let db = Connection::open(":memory:")?;
        db.execute_batch("CREATE TABLE values_test(value INTEGER UNIQUE)")?;
        let old = db.immediate_transaction()?;
        db.execute_batch("INSERT INTO values_test VALUES(1)")?;
        // The ROLLBACK conflict action causes the same auto-commit transition as
        // SQLite's automatic rollback after FULL/IOERR/NOMEM.
        assert!(db.execute_batch("INSERT OR ROLLBACK INTO values_test VALUES(1)").is_err());
        assert!(db.is_autocommit()?);
        assert!(matches!(db.immediate_transaction(), Err(rusqlite::Error::InvalidQuery)));
        let fresh = db.immediate_transaction()?;
        db.execute_batch("INSERT INTO values_test VALUES(2)")?;
        drop(old);
        assert!(!db.is_autocommit()?);
        // An old mode guard must not erase the new writer's immediate mode.
        db.immediate_transaction()?.commit()?;
        fresh.commit()?;
        let value: i64 = db.query_row("SELECT value FROM values_test", [], |row| row.get(0))?;
        assert_eq!(value, 2);
        Ok(())
    }

    #[test]
    fn stale_guard_cannot_commit_a_replacement_transaction() -> rusqlite::Result<()> {
        let db = Connection::open(":memory:")?;
        let old = db.immediate_transaction()?;
        db.execute_batch("ROLLBACK")?;
        assert!(db.deferred_transaction().is_err());
        let fresh = db.immediate_transaction()?;
        assert!(old.commit().is_err());
        assert!(!db.is_autocommit()?);
        fresh.commit()?;
        Ok(())
    }
}
