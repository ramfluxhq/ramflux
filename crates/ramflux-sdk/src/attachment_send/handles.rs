// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Import handles. `begin` runs the local checks, reserves disk, and returns while a bounded
//! worker streams the body to a staging file. A range read may return an authenticated
//! segment before the whole file is ready. Export and a read of the whole plaintext wait
//! for that digest.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::SdkError;
#[cfg(feature = "c-abi")]
use crate::bus::account_runtime::attachment_sends::ImportResume;
use crate::bus::account_runtime::attachment_sends::ParkedImport;
use crate::bus::daemon::LocalBusDispatchResult;
use crate::bus::dispatch::local_bus_ok;
use crate::bus::io::request_account_id;
use crate::bus::protocol::LocalBusFrame;

use super::budget;
use super::bus;
use super::codes::{
    CODE_ATTACHMENT_DELETED, CODE_AUTHORITY_UNAVAILABLE, CODE_CANCELLED, CODE_DISK_FULL,
    CODE_DUPLICATE, CODE_EXPIRED, CODE_LAYOUT_INVALID, CODE_NOT_GRANTEE, CODE_NOT_OWNER,
    CODE_NOT_READY, CODE_SEAL_FAILED, CODE_STALE_GENERATION, CODE_STREAM_OFFSET, Refusal,
};
use super::import_cache;
use super::import_job::{self, Importer, Opened, SourcePin};
use super::import_journal::{self, Binding, ImportPhase, ImportRecord};
use super::meta::CHUNK;
use super::plane::Plane;
use super::scheduler;
use super::store::Store;
use super::transfer::TRANSFER_TOPIC;
use super::upload::JournalSink;

/// Progress snapshots of one download are at most this far apart (four per second).
const EMIT_INTERVAL: Duration = Duration::from_millis(250);

#[path = "import_completion.rs"]
mod completion;
#[path = "import_diagnostics.rs"]
mod diagnostics;

pub(crate) const TOMBSTONE: &str = "attachment-tombstone";
pub(crate) const RETIREMENT: &str = "attachment-retirement";
const SENT: &str = "attachment-send";
/// Reason on a download snapshot when a cached segment failed its digest (before its refetch).
pub(crate) const INTEGRITY_FAILED: &str = "integrity_failed";
/// Open handles one account may hold, and the whole process.
const HANDLES_ACCOUNT: usize = 16;
const HANDLES_PROCESS: usize = 64;

#[derive(Clone, PartialEq, Eq)]
struct GroupScope {
    group: [u8; 32],
    post: [u8; 16],
}

struct Job {
    account: String,
    message_id: String,
    group_scope: Option<GroupScope>,
    _metadata_budget: Option<budget::MemoryPermit<'static>>,
    index: u64,
    generation: u64,
    length: u64,
    expires_at: u64,
    dir: PathBuf,
    path: PathBuf,
    reserved: AtomicU64,
    ready: AtomicBool,
    failed: Mutex<Option<&'static str>>,
    cancelled: AtomicBool,
    /// Set by `attachment.transfer.pause`; the worker holds before its next relay read.
    paused: AtomicBool,
    /// Journal sender installed before `begin` returns, so pause can publish a snapshot.
    journal: std::sync::OnceLock<JournalSink>,
    /// Set at shutdown: the worker stops, the cache and the Pending record are kept.
    stop: Arc<AtomicBool>,
    finished: AtomicBool,
    refusal_reported: AtomicBool,
    meter: budget::Meter,
    privacy: Mutex<Option<ramflux_storage::PrivacyResourceRegistration>>,
    /// Segments whose ciphertext is durable and digest-checked. Shared with range reads.
    verified: Mutex<Vec<bool>>,
    /// Serializes cache replacement. Taken before `verified`.
    cache_io: Mutex<()>,
    range: import_job::RangeKey,
}

impl Job {
    fn release(&self) {
        budget::release_disk(self.reserved.swap(0, Ordering::AcqRel));
    }

    /// Stops the handle: marks it fenced, drops the staging directory and the reservation.
    fn invalidate(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = fs::remove_dir_all(&self.dir);
        self.release();
    }

    fn dead(&self, now: u64) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self.finished.load(Ordering::Acquire)
            || now >= self.expires_at
            || self.failed.lock().map_or(true, |code| code.is_some())
    }

    fn owns_retained_segment_cache(&self) -> bool {
        matches!(&self.range, import_job::RangeKey::Remote { .. })
            || matches!(&self.range, import_job::RangeKey::Cached { cache_dir, .. } if cache_dir == &self.dir)
    }
}

fn jobs() -> &'static Mutex<BTreeMap<String, Arc<Job>>> {
    static JOBS: OnceLock<Mutex<BTreeMap<String, Arc<Job>>>> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Fences every open handle of `message_id`: no new byte is copied out, the staging file is
/// removed, and the reservation is returned. Called when the message is retired or deleted.
pub(crate) fn fence_message(message_id: &str) {
    let table = jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for job in table.values().filter(|job| job.message_id == message_id) {
        job.invalidate();
    }
}

/// # Errors
/// Returns `not_grantee` before any body read, or another stable refusal.
pub(crate) async fn begin(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    diagnostics::observe(request, None, begin_inner(account, request).await)
}

async fn begin_inner(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    bus::ensure_headless_authority(account).await?;
    let mut body: BeginBody = serde_json::from_value(request.body.clone())?;
    match normalize(&mut body)? {
        Some(scope) => begin_group(account, request, body, scope).await,
        None => begin_direct(account, request, &body, false),
    }
}

/// Re-admits a direct import after a suspend. A group import is never replayed here: its source
/// opens through an async group check, so the client's next `begin` resumes it from the journal.
#[cfg(feature = "c-abi")]
fn begin_with_pause(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
    paused: bool,
) -> Result<LocalBusDispatchResult, SdkError> {
    let mut body: BeginBody = serde_json::from_value(request.body.clone())?;
    if normalize(&mut body)?.is_some() {
        return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
    }
    begin_direct(account, request, &body, paused)
}

fn begin_direct(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
    body: &BeginBody,
    paused: bool,
) -> Result<LocalBusDispatchResult, SdkError> {
    let id = request_account_id(request)?.to_owned();
    super::retire::barrier(&account.client, &body.message_id)?;
    let now = bus::unix_now()?;
    reap(now);
    let fingerprint = import_journal::fingerprint(&body.message_id, body.index);
    let (resumed, import_id) = match resolve(&account.client, &id, body, &fingerprint, now)? {
        Resolved::Live(job, import_id) => return Ok(local_bus_ok(job_view(&import_id, &job))),
        Resolved::Admit { resumed, import_id } => (resumed, import_id),
    };
    let source = Source::find(&account.client, &id, body)?;
    if matches!(&source, Source::Remote { .. }) && !super::offline_cache::has_live_plane(account) {
        return Err(Refusal::new(CODE_AUTHORITY_UNAVAILABLE).into());
    }
    launch(
        account,
        request,
        &id,
        body,
        now,
        Admission {
            import_id,
            resumed,
            source,
            source_expires: u64::MAX,
            group: None,
            paused,
            fingerprint,
        },
    )
}

/// A group attachment of an MLS group: the reader check, the group source open and the
/// finished-import receipt come from the group line; the journal plumbing is shared.
async fn begin_group(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
    body: BeginBody,
    scope: GroupScope,
) -> Result<LocalBusDispatchResult, SdkError> {
    let online = super::offline_cache::has_live_plane(account);
    if online {
        super::group_import::require_reader(account, &scope.group, group_now()?).await?;
    } else {
        super::offline_cache::local_group_reader_gate(&account.client, &scope.group, &scope.post)?;
    }
    let id = request_account_id(request)?.to_owned();
    super::retire::barrier(&account.client, &body.message_id)?;
    let now = bus::unix_now()?;
    reap(now);
    if let Some(binding) =
        import_journal::load_binding(account.client.account_db()?, &body.operation_id)?
        && let Some(result) = completion::replay(account, &binding.import_id, Some(&body)).await?
    {
        return Ok(local_bus_ok(result));
    }
    let fingerprint = import_journal::fingerprint(&body.message_id, body.index);
    let (resumed, import_id) = match resolve(&account.client, &id, &body, &fingerprint, now)? {
        Resolved::Live(job, import_id) => {
            current_gate(account, &job).await?;
            return Ok(local_bus_ok(job_view(&import_id, &job)));
        }
        Resolved::Admit { resumed, import_id } => (resumed, import_id),
    };
    let metadata_budget = budget::memory(128 << 10)?;
    if let Some(local_source) = super::offline_cache::try_resolve_offline_group_source(
        account,
        &id,
        &scope.group,
        &scope.post,
        body.index,
    )? {
        let source = match local_source {
            super::offline_cache::OfflineGroupSource::Owned { store, row, length } => {
                Source::Owned { store, row, length }
            }
            super::offline_cache::OfflineGroupSource::Cached { opened, cache_dir, length } => {
                Source::Cached { opened, cache_dir, length }
            }
        };
        return launch(
            account,
            request,
            &id,
            &body,
            now,
            Admission {
                import_id,
                resumed,
                source,
                source_expires: u64::MAX,
                group: Some((scope, metadata_budget)),
                paused: false,
                fingerprint,
            },
        );
    }
    if !online {
        return Err(Refusal::new(CODE_AUTHORITY_UNAVAILABLE).into());
    }
    let (opened, length, source_expires) =
        super::group_import::open(account, &scope.group, &scope.post, body.index).await?;
    launch(
        account,
        request,
        &id,
        &body,
        now,
        Admission {
            import_id,
            resumed,
            source: Source::Remote { opened: Arc::new(opened), length },
            source_expires,
            group: Some((scope, metadata_budget)),
            paused: false,
            fingerprint,
        },
    )
}

/// What `begin` resolved before a worker is scheduled.
struct Admission {
    import_id: String,
    resumed: Option<ImportRecord>,
    source: Source,
    source_expires: u64,
    group: Option<(GroupScope, budget::MemoryPermit<'static>)>,
    paused: bool,
    fingerprint: String,
}

/// Opens the handle, makes its record durable and schedules the worker. Shared by the direct and
/// the group path.
fn launch(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
    id: &str,
    body: &BeginBody,
    now: u64,
    admission: Admission,
) -> Result<LocalBusDispatchResult, SdkError> {
    #[cfg(not(feature = "c-abi"))]
    let _ = request;
    let Admission { import_id, resumed, source, source_expires, group, paused, fingerprint } =
        admission;
    let length = source.length();
    let (generation, expires_at, revision) = match &resumed {
        Some(record) if record.plaintext_length != length => {
            return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
        }
        Some(record) => (record.generation, record.expires_at, record.revision),
        None => (1, now.saturating_add(super::meta::LEASE).min(source_expires), 0),
    };
    let plane = if matches!(&source, Source::Remote { .. }) {
        Some(bus::plane_for(account)?)
    } else {
        None
    };
    let cached_probe = if matches!(&source, Source::Cached { .. })
        && super::offline_cache::has_live_plane(account)
    {
        bus::plane_for(account).ok().map(import_job::CachedRevocationProbe::new)
    } else {
        None
    };
    let scheduler_large = length >= scheduler::LARGE_BYTES;
    let root = bus::account_dir(&account.client)?;
    let (scope, metadata_budget) = match group {
        Some((scope, permit)) => (Some(scope), Some(permit)),
        None => (None, None),
    };
    let (job, record) = open_handle(
        &OpenHandle {
            account: id,
            message_id: &body.message_id,
            import_id: &import_id,
            operation_id: &body.operation_id,
            index: body.index,
            generation,
            expires_at,
            revision,
            length,
            root: &root,
            source: &source,
            plane: plane.as_ref(),
            cached_probe: cached_probe.as_ref(),
            prior: resumed.as_ref(),
            scope,
        },
        metadata_budget,
    )?;
    job.paused.store(paused, Ordering::Release);
    let fresh = resumed.is_none().then_some((body.operation_id.as_str(), fingerprint.as_str()));
    if let Err(error) = admit_record(&account.client, &record, fresh) {
        job.invalidate();
        return Err(error);
    }
    if let Err(error) = register_recovery_privacy(&account.client, &import_id, &job, &source) {
        job.invalidate();
        return Err(error);
    }
    jobs()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(import_id.clone(), Arc::clone(&job));
    let (journal, calls) = JournalSink::channel();
    let _ = job.journal.set(journal.clone());
    let (done, done_rx) = tokio::sync::oneshot::channel::<()>();
    let stop = Arc::clone(&job.stop);
    let task = Task {
        job: Arc::clone(&job),
        source,
        plane,
        cached_probe,
        ledger: Ledger {
            journal,
            record: RefCell::new(record.clone()),
            last_emit: Cell::new(None),
        },
        done,
        dispatch: tracing::dispatcher::get_default(Clone::clone),
    };
    if let Err(refusal) = scheduler::submit(id, scheduler_large, move || task.run()) {
        remove(&import_id, &job);
        return Err(refusal.into());
    }
    // The worker runs off the actor; the actor serves its journal calls until it stops.
    account.attachment_send.import = Some(ParkedImport {
        import_id: import_id.clone(),
        calls,
        done: done_rx,
        stop,
        #[cfg(feature = "c-abi")]
        resume: import_resume(
            Arc::clone(&job),
            request.clone(),
            import_id.clone(),
            matches!(&job.range, import_job::RangeKey::Remote { .. }),
        ),
    });
    let (state, through) = progress_of(&job);
    Ok(local_bus_ok(view(&import_id, generation, state, through, length, expires_at)))
}

/// Retires a stopped in-memory handle without deleting its durable ciphertext cache.
/// Called only after its streaming code has returned, or after its completion barrier.
#[cfg(feature = "c-abi")]
fn detach_preserving_cache(import_id: &str, job: &Arc<Job>) -> Result<(), Refusal> {
    {
        let mut table = jobs().lock().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        if table.get(import_id).is_some_and(|current| !Arc::ptr_eq(current, job)) {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        table.remove(import_id);
    }
    job.release();
    let registration = job.privacy.lock().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?.take();
    drop(registration);
    Ok(())
}

#[cfg(feature = "c-abi")]
fn import_resume(
    job: Arc<Job>,
    request: LocalBusFrame,
    import_id: String,
    needs_network: bool,
) -> ImportResume {
    let waiting = Arc::clone(&job);
    ImportResume {
        ready: Box::new(move |account| {
            if waiting.ready.load(Ordering::Acquire)
                || bus::unix_now().map_or(true, |now| waiting.dead(now))
            {
                return true;
            }
            !needs_network
                || account.client.attachment_plane.is_some()
                || account.connection.as_ref().is_some_and(|connection| {
                    connection.snapshot().state
                        == crate::bus::connection_manager::NetworkingState::Live
                })
        }),
        run: Box::new(move |account| {
            let result = (|| {
                let Some(account) = account else {
                    return detach_preserving_cache(&import_id, &job).map_err(SdkError::from);
                };
                gate(&account.client, &job)?;
                if job.group_scope.is_some() {
                    // A group source opens through an async reader check; the next `begin`
                    // resumes it from the journal record.
                    return detach_preserving_cache(&import_id, &job).map_err(SdkError::from);
                }
                let body: BeginBody = serde_json::from_value(request.body.clone())?;
                let db = account.client.account_db()?;
                let binding = import_journal::load_binding(db, &body.operation_id)?
                    .ok_or(Refusal::new(CODE_CANCELLED))?;
                if binding.import_id != import_id {
                    return Err(Refusal::new(CODE_DUPLICATE).into());
                }
                let record = import_journal::load_record(db, &import_id)?
                    .ok_or(Refusal::new(CODE_CANCELLED))?;
                if record.generation != job.generation {
                    return Err(Refusal::new(CODE_STALE_GENERATION).into());
                }
                import_journal::admissible(&record, bus::unix_now()?)?;
                let paused = job.paused.load(Ordering::Acquire);
                detach_preserving_cache(&import_id, &job)?;
                // The original binding supplies the same ID, generation, expiry, and verified bitmap.
                // Admission reopens the grant from the authorized message instead of retaining its key.
                begin_with_pause(account, &request, paused).map(|_| ())
            })();
            if let Err(error) = &result {
                diagnostics::emit(&import_id, "resume", error);
                if bus::unix_now().is_ok_and(|now| job.dead(now)) {
                    job.invalidate();
                }
                let _ = detach_preserving_cache(&import_id, &job);
            }
            result
        }),
    }
}

/// What `begin` resolves to: the live handle of a resumed import, or the admission to make.
enum Resolved {
    Live(Arc<Job>, String),
    Admit { resumed: Option<ImportRecord>, import_id: String },
}

/// Matches an operation to its durable import: a fresh id, a live handle, or the record to resume.
fn resolve(
    client: &crate::RamfluxClient,
    account_id: &str,
    body: &BeginBody,
    fingerprint: &str,
    now: u64,
) -> Result<Resolved, SdkError> {
    let Some(binding) = import_journal::load_binding(client.account_db()?, &body.operation_id)?
    else {
        return Ok(Resolved::Admit { resumed: None, import_id: fresh_id()? });
    };
    if binding.fingerprint != fingerprint {
        return Err(Refusal::new(CODE_DUPLICATE).into());
    }
    if let Some(job) = live_job(&binding.import_id, now) {
        if job.account != account_id {
            return Err(Refusal::new(CODE_NOT_OWNER).into());
        }
        tracing::debug!(import_id = %binding.import_id, "attachment import handle reused");
        return Ok(Resolved::Live(job, binding.import_id));
    }
    let record = import_journal::load_record(client.account_db()?, &binding.import_id)?
        .ok_or(Refusal::new(CODE_NOT_READY))?;
    if record.phase == import_journal::ImportPhase::Finished {
        // The caller already released this transfer. A later import is a new read of the
        // source: a revoke must surface as attachment_deleted, not as this operation's duplicate.
        return Ok(Resolved::Admit { resumed: None, import_id: fresh_id()? });
    }
    import_journal::admissible(&record, now)?;
    Ok(Resolved::Admit { resumed: Some(record), import_id: binding.import_id })
}

/// Writes the durable record, and the operation binding on first admission, before a worker
/// is scheduled.
fn admit_record(
    client: &crate::RamfluxClient,
    record: &ImportRecord,
    fresh: Option<(&str, &str)>,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    // The handle and operation binding become durable together before the
    // immediate begin reply or the first worker can observe either one.
    db.write_transaction(|| -> Result<(), SdkError> {
        import_journal::save_record(db, record)?;
        if let Some((operation_id, fingerprint)) = fresh {
            import_journal::save_binding(
                db,
                operation_id,
                &Binding {
                    import_id: record.import_id.clone(),
                    fingerprint: fingerprint.to_owned(),
                },
            )?;
        }
        Ok(())
    })
}

fn register_recovery_privacy(
    client: &crate::RamfluxClient,
    import_id: &str,
    job: &Arc<Job>,
    source: &Source,
) -> Result<(), SdkError> {
    let Source::Recovered { reader, .. } = source else { return Ok(()) };
    let weak = Arc::downgrade(job);
    let registration = client.account_db()?.register_privacy_resource(
        import_id,
        reader.privacy_erasure_generation()?,
        Arc::new(move || {
            if let Some(job) = weak.upgrade() {
                job.invalidate();
            }
            Ok(())
        }),
    )?;
    *job.privacy.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(registration);
    Ok(())
}

/// What the worker streams from.
enum Source {
    /// A reference this device holds an entry in.
    Remote { opened: Arc<Opened>, length: u64 },
    /// Authenticated ciphertext segments already verified in local `attachment-imports/` storage.
    Cached { opened: Arc<Opened>, cache_dir: PathBuf, length: u64 },
    /// A file this account sealed: its own prepare row and account-sealed key.
    Owned { store: Store, row: Box<super::meta::Row>, length: u64 },
    Recovered {
        reader: Box<ramflux_storage::AccountDb>,
        media: Box<ramflux_storage::BackupMedia>,
        length: u64,
    },
}

impl Source {
    fn length(&self) -> u64 {
        match self {
            Self::Remote { length, .. }
            | Self::Cached { length, .. }
            | Self::Owned { length, .. }
            | Self::Recovered { length, .. } => *length,
        }
    }
}

impl Source {
    fn find(
        client: &crate::RamfluxClient,
        account_id: &str,
        body: &BeginBody,
    ) -> Result<Self, SdkError> {
        let media = message_media(client, &body.message_id, body.index)?;
        let reference = import_job::canonical(&media)?;
        let length = reference.large_manifest.plaintext_length;
        if let Some(saved) = super::recovery::stored(
            client.account_db()?,
            &body.message_id,
            body.index,
            &prost::Message::encode_to_vec(&media),
        )? {
            return Ok(Self::Recovered {
                reader: Box::new(client.account_db()?.open_backup_reader()?),
                media: Box::new(saved),
                length,
            });
        }
        if let Some(prepare_id) = prepare_at(client, &body.message_id, body.index)? {
            let store = bus::open_store(client, account_id)?;
            let row = store.load(&prepare_id)?;
            if row.plaintext_length != Some(length) {
                return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
            }
            return Ok(Self::Owned { store, row: Box::new(row), length });
        }
        let anchor = client.own_account_anchor()?;
        let local = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let secret = client.attachment_device_secret()?;
        let importer = Importer {
            account_anchor: &anchor,
            device_id: &local.device_id,
            device_epoch: local.device_epoch,
            secret: &secret,
        };
        if let (Ok(local_opened), Ok(account_dir), Ok(db)) = (
            import_job::open_entry_for_local_cache(&media, &importer),
            bus::account_dir(client),
            client.account_db(),
        ) && let Ok(Some(cache_dir)) = import_job::find_verified_cached_dir(
            &import_job::CachedStreamTarget {
                account_dir: &account_dir,
                db,
                message_id: &body.message_id,
                index: body.index,
            },
            &local_opened,
        ) {
            return Ok(Self::Cached { opened: Arc::new(local_opened), cache_dir, length });
        }
        let pin = bus::authority(client)?;
        let opened = import_job::open_entry(
            &media,
            &importer,
            &SourcePin {
                source: &pin.source,
                generation: pin.generation,
                public_key: &pin.public_key,
                now: bus::unix_now()?,
            },
        )?;
        Ok(Self::Remote { opened: Arc::new(opened), length })
    }
}

/// What the worker writes through the actor: the record, its progress snapshots and its terminal
/// snapshot. The actor refuses a write once the stored record is no longer pending.
struct Ledger {
    journal: JournalSink,
    record: RefCell<ImportRecord>,
    last_emit: Cell<Option<Instant>>,
}

impl Ledger {
    /// Writes the record, with a snapshot when one is due. Progress (`force` false) is published
    /// at most once per interval; a phase change always is.
    fn write(
        &self,
        phase: ImportPhase,
        reason: Option<&str>,
        force: bool,
        paused: bool,
    ) -> Result<(), Refusal> {
        let now = Instant::now();
        let due = force
            || self.last_emit.get().is_none_or(|last| now.duration_since(last) >= EMIT_INTERVAL);
        let mut current = self.record.borrow_mut();
        current.revision = current.revision.saturating_add(1);
        let bytes = import_journal::encode(&current).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let event = due.then(|| {
            (
                import_journal::event_source(&current),
                import_journal::event_body(
                    &current,
                    phase,
                    reason,
                    reason == Some(INTEGRITY_FAILED),
                    paused,
                ),
            )
        });
        let key = import_journal::record_key(&current.import_id);
        drop(current);
        self.journal.import(&key, bytes, event)?;
        if due {
            self.last_emit.set(Some(now));
        }
        Ok(())
    }

    /// Moves the record to a phase and publishes that change at once.
    fn settle(&self, phase: ImportPhase, failure: Option<&str>) -> Result<(), Refusal> {
        {
            let mut current = self.record.borrow_mut();
            current.phase = phase;
            current.failure = failure.map(str::to_owned);
        }
        self.write(phase, failure, true, false)
    }
}

struct Task {
    job: Arc<Job>,
    source: Source,
    plane: Option<Arc<dyn Plane>>,
    cached_probe: Option<Arc<import_job::CachedRevocationProbe>>,
    ledger: Ledger,
    done: tokio::sync::oneshot::Sender<()>,
    dispatch: tracing::Dispatch,
}

impl Task {
    fn run(self) {
        let Self { job, source, plane, cached_probe, ledger, done, dispatch } = self;
        let import_id = ledger.record.borrow().import_id.clone();
        tracing::dispatcher::with_default(&dispatch, || {
            tracing::debug!(import_id, "attachment import worker started");
        });
        let result = stream(&job, &source, plane.as_deref(), cached_probe.as_deref(), &ledger);
        match result.and_then(|()| ledger.settle(ImportPhase::Ready, None)) {
            Ok(()) => job.ready.store(true, Ordering::Release),
            Err(_)
                if job.stop.load(Ordering::Acquire) && !job.cancelled.load(Ordering::Acquire) =>
            {
                // The stopped handle and its cache reservation remain counted until resume/release.
            }
            Err(refusal) => {
                let code = refusal.code;
                if code == CODE_ATTACHMENT_DELETED
                    || (!job.cancelled.load(Ordering::Acquire) && code != CODE_CANCELLED)
                {
                    let _ = ledger.settle(ImportPhase::Failed, Some(code));
                }
                tracing::dispatcher::with_default(&dispatch, || {
                    diagnostics::worker_refused(&import_id, &job, &SdkError::from(refusal));
                });
                // A poll cannot observe the stored failure before its diagnostic is emitted.
                fail(&job, code);
                let preserve_same_dir_cache = matches!(
                    &job.range,
                    import_job::RangeKey::Cached { cache_dir, .. } if cache_dir == &job.dir
                ) && code != INTEGRITY_FAILED
                    && code != CODE_ATTACHMENT_DELETED
                    && !job.cancelled.load(Ordering::Acquire);
                if preserve_same_dir_cache {
                    let _ = fs::remove_file(&job.path);
                    let _ = fs::remove_file(job.dir.join("body.part"));
                } else {
                    // A failed import never leaves bytes behind and returns what it reserved.
                    let _ = fs::remove_dir_all(&job.dir);
                }
                job.release();
            }
        }
        // Completion is a descriptor-close barrier, including the recovered source's DB reader.
        drop((source, plane, cached_probe, ledger, job));
        let _ = done.send(());
    }
}

struct OpenHandle<'a> {
    account: &'a str,
    message_id: &'a str,
    import_id: &'a str,
    operation_id: &'a str,
    index: u64,
    generation: u64,
    expires_at: u64,
    revision: u64,
    length: u64,
    root: &'a Path,
    source: &'a Source,
    plane: Option<&'a Arc<dyn Plane>>,
    cached_probe: Option<&'a Arc<import_job::CachedRevocationProbe>>,
    prior: Option<&'a ImportRecord>,
    scope: Option<GroupScope>,
}

fn open_handle(
    parts: &OpenHandle<'_>,
    metadata_budget: Option<budget::MemoryPermit<'static>>,
) -> Result<(Arc<Job>, ImportRecord), SdkError> {
    let dir = parts.root.join("attachment-imports").join(parts.import_id);
    let reserve = budget::import_bytes(parts.length)?;
    let count = import_cache::segment_count(parts.length)?;
    let slots = usize::try_from(count).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let verified = match parts.prior {
        Some(prior) if prior.verified.len() == slots => prior.verified.clone(),
        _ => vec![false; slots],
    };
    let range = range_key(parts.source, parts.plane, parts.cached_probe)?;
    count_ok(parts.account)?;
    budget::reserve_disk(parts.root, reserve)?;
    let job = Arc::new(Job {
        account: parts.account.to_owned(),
        message_id: parts.message_id.to_owned(),
        group_scope: parts.scope.clone(),
        _metadata_budget: metadata_budget,
        index: parts.index,
        generation: parts.generation,
        length: parts.length,
        expires_at: parts.expires_at,
        path: dir.join("body.bin"),
        dir,
        reserved: AtomicU64::new(reserve),
        ready: AtomicBool::new(false),
        failed: Mutex::new(None),
        cancelled: AtomicBool::new(false),
        paused: AtomicBool::new(false),
        journal: std::sync::OnceLock::new(),
        finished: AtomicBool::new(false),
        refusal_reported: AtomicBool::new(false),
        meter: budget::Meter::default(),
        privacy: Mutex::new(None),
        stop: Arc::new(AtomicBool::new(false)),
        verified: Mutex::new(verified.clone()),
        cache_io: Mutex::new(()),
        range,
    });
    let record = ImportRecord {
        import_id: parts.import_id.to_owned(),
        generation: parts.generation,
        message_id: parts.message_id.to_owned(),
        index: parts.index,
        operation_id: parts.operation_id.to_owned(),
        plaintext_length: parts.length,
        expires_at: parts.expires_at,
        phase: ImportPhase::Pending,
        revision: parts.revision.saturating_add(1),
        verified,
        failure: None,
    };
    Ok((job, record))
}

fn range_key(
    source: &Source,
    plane: Option<&Arc<dyn Plane>>,
    cached_probe: Option<&Arc<import_job::CachedRevocationProbe>>,
) -> Result<import_job::RangeKey, SdkError> {
    match source {
        Source::Remote { opened, .. } => {
            let Some(plane) = plane else {
                return Err(Refusal::new(CODE_NOT_GRANTEE).into());
            };
            Ok(import_job::RangeKey::Remote {
                opened: Arc::clone(opened),
                plane: Arc::clone(plane),
            })
        }
        Source::Cached { opened, cache_dir, .. } => Ok(import_job::RangeKey::Cached {
            opened: Arc::clone(opened),
            cache_dir: cache_dir.clone(),
            probe: cached_probe.cloned(),
        }),
        Source::Owned { store, row, .. } => Ok(import_job::RangeKey::Owned {
            store: store.clone(),
            row: Arc::new(row.as_ref().clone()),
        }),
        Source::Recovered { .. } => Ok(import_job::RangeKey::Whole),
    }
}

fn stream(
    job: &Job,
    source: &Source,
    plane: Option<&dyn Plane>,
    cached_probe: Option<&import_job::CachedRevocationProbe>,
    ledger: &Ledger,
) -> Result<(), Refusal> {
    fs::create_dir_all(&job.dir).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let part = job.dir.join("body.part");
    let file = File::create(&part).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let mut sink = BufWriter::with_capacity(256 * 1024, file);
    let fenced = || {
        job.cancelled.load(Ordering::Acquire)
            || job.stop.load(Ordering::Acquire)
            || bus::unix_now().map_or(true, |now| now >= job.expires_at)
    };
    match source {
        Source::Remote { opened, .. } => {
            let verified = ledger.record.borrow().verified.clone();
            let checkpoint = |bits: &[bool]| checkpoint_record(job, ledger, bits);
            let integrity = |_index: u32| {
                ledger.write(
                    ImportPhase::Pending,
                    Some(INTEGRITY_FAILED),
                    true,
                    job.paused.load(Ordering::Acquire),
                )
            };
            let paused = || job.paused.load(Ordering::Acquire);
            let mut cache = import_job::SegmentCache {
                dir: job.dir.as_path(),
                verified,
                checkpoint: &checkpoint,
                integrity: &integrity,
                paused: &paused,
                io: &job.cache_io,
                bits: &job.verified,
            };
            import_job::stream_remote(
                plane.ok_or(Refusal::new(CODE_NOT_GRANTEE))?,
                opened,
                &mut sink,
                &fenced,
                &job.meter,
                Some(&mut cache),
            )?;
        }
        Source::Cached { opened, cache_dir, .. } => {
            if let Some(probe) = cached_probe {
                probe.check(opened, Some(cache_dir), &fenced)?;
            }
            import_job::stream_from_cached_dir(cache_dir, opened, &mut sink, &fenced, &job.meter)?;
        }
        Source::Owned { store, row, .. } => {
            import_job::stream_owned(store, row, &mut sink, &fenced, &job.meter)?;
        }
        Source::Recovered { reader, media, .. } => {
            super::recovery::stream(reader, media, &mut sink, &fenced, &job.meter)?;
        }
    }
    sink.flush().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let file = sink.into_inner().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    file.sync_all().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    drop(file);
    if fenced() {
        return Err(Refusal::new(CODE_CANCELLED));
    }
    fs::rename(&part, &job.path).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    Ok(())
}

/// Writes the bitmap with its record through the account actor. The worker writes a segment
/// durably before it reaches here, so a set bit never names missing bytes.
fn checkpoint_record(job: &Job, ledger: &Ledger, bits: &[bool]) -> Result<(), Refusal> {
    let merged = {
        let mut published = job.verified.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if published.len() == bits.len() {
            for (dest, src) in published.iter_mut().zip(bits.iter().copied()) {
                *dest |= src;
            }
            published.clone()
        } else {
            bits.to_vec()
        }
    };
    ledger.record.borrow_mut().verified = merged;
    ledger.write(ImportPhase::Pending, None, false, job.paused.load(Ordering::Acquire))
}

/// Pauses or resumes a download (`attachment.transfer.pause` / `resume` with `{import_id,
/// generation}`). A paused worker makes no relay read until resumed; it still answers cancel.
/// # Errors
/// Returns `stale_generation` for another generation, `cancelled` for a cancelled import,
/// `not_ready` once the download is complete, and `not_grantee` without a live handle.
pub(crate) fn set_download_paused(
    account: &str,
    import_id: &str,
    generation: u64,
    paused: bool,
) -> Result<Value, SdkError> {
    let job = lookup(import_id, account)?;
    if generation != job.generation {
        return Err(Refusal::new(CODE_STALE_GENERATION).into());
    }
    if job.cancelled.load(Ordering::Acquire) {
        return Err(Refusal::new(CODE_CANCELLED).into());
    }
    if job.ready.load(Ordering::Acquire) {
        return Err(Refusal::new(CODE_NOT_READY).into());
    }
    job.paused.store(paused, Ordering::Release);
    if let Some(journal) = job.journal.get() {
        journal.try_pause(import_id, paused)?;
    }
    Ok(json!({ "import_id": import_id, "generation": generation, "paused": paused }))
}

/// Whether a live download is paused in this process. A download without a live handle is not.
pub(crate) fn download_paused(import_id: &str) -> bool {
    jobs()
        .lock()
        .ok()
        .and_then(|table| table.get(import_id).map(|job| job.paused.load(Ordering::Acquire)))
        .unwrap_or(false)
}

/// # Errors
/// Returns `not_ready` when the requested segment is not available, or when the
/// read covers the whole plaintext before the file is ready. `integrity_failed`
/// means the ciphertext failed its digest or AEAD check and no plaintext is
/// returned. Also `expired`, `cancelled`, and `stream_offset`.
fn read_sync(
    client: &crate::RamfluxClient,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: ReadBody = serde_json::from_value(request.body.clone())?;
    if body.max_bytes == 0 || body.max_bytes > CHUNK {
        return Err(Refusal::new(CODE_STREAM_OFFSET).into());
    }
    let account = request_account_id(request)?;
    let job = lookup_read(client, &body.import_id, account)?;
    if body.generation != job.generation {
        return Err(Refusal::new(CODE_STALE_GENERATION).into());
    }
    live(client, &job)?;
    if let Some(code) = failed_code(&job) {
        return Err(Refusal::new(code).into());
    }
    if body.offset > job.length {
        return Err(Refusal::new(CODE_STREAM_OFFSET).into());
    }
    let take = job.length.saturating_sub(body.offset).min(body.max_bytes);
    let bytes = if job.ready.load(Ordering::Acquire) {
        read_at(&job.path, body.offset, take)?
    } else if body.offset == 0 && take == job.length {
        return Err(Refusal::new(CODE_NOT_READY).into());
    } else {
        read_authenticated(&job, body.offset, take)?
    };
    live(client, &job)?;
    lookup_read(client, &body.import_id, account)?;
    if let Some(code) = failed_code(&job) {
        return Err(Refusal::new(code).into());
    }
    Ok(local_bus_ok(json!({
        "offset": body.offset,
        "bytes": ramflux_protocol::encode_base64url(&bytes),
        "eof": body.offset.saturating_add(take) >= job.length,
    })))
}

/// # Errors
/// Returns the refusals of `read_sync`, or the group reader refusal for a group handle.
pub(crate) async fn read(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let job = diagnostics::job(request);
    diagnostics::observe(
        request,
        job.as_deref(),
        async {
            if let Some(job) = &job {
                current_gate(account, job).await?;
            }
            read_sync(&account.client, request)
        }
        .await,
    )
}

fn read_authenticated(job: &Job, offset: u64, len: u64) -> Result<Vec<u8>, SdkError> {
    let gate = || {
        if job.cancelled.load(Ordering::Acquire)
            || job.stop.load(Ordering::Acquire)
            || job.finished.load(Ordering::Acquire)
        {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        if bus::unix_now().map_err(|_| Refusal::new(CODE_EXPIRED))? >= job.expires_at {
            return Err(Refusal::new(CODE_EXPIRED));
        }
        Ok(())
    };
    import_job::read_range(
        &job.range,
        &import_job::RangeRequest {
            offset,
            len,
            length: job.length,
            dir: &job.dir,
            bits: &job.verified,
            io: &job.cache_io,
            meter: &job.meter,
            gate: &gate,
        },
    )
    .map_err(Into::into)
}

fn ready_or_refuse(job: &Job) -> Result<(), SdkError> {
    if job.ready.load(Ordering::Acquire) {
        return Ok(());
    }
    if let Some(code) = failed_code(job) {
        return Err(Refusal::new(code).into());
    }
    Err(Refusal::new(CODE_NOT_READY).into())
}

/// # Errors
/// Returns `not_owner` when the handle belongs to another account.
pub(crate) async fn status(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let job = diagnostics::job(request);
    diagnostics::observe(
        request,
        job.as_deref(),
        async {
            if let Some(job) = &job {
                current_gate(account, job).await?;
            }
            status_sync(&account.client, request)
        }
        .await,
    )
}

fn status_sync(
    client: &crate::RamfluxClient,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: IdBody = serde_json::from_value(request.body.clone())?;
    let job = lookup_read(client, &body.import_id, request_account_id(request)?)?;
    gate(client, &job)?;
    if let Some(code) = failed_code(&job) {
        return Err(Refusal::new(code).into());
    }
    let (state, through) = progress_of(&job);
    Ok(local_bus_ok(view(
        &body.import_id,
        job.generation,
        state,
        through,
        job.length,
        job.expires_at,
    )))
}

/// # Errors
/// Returns `not_owner` when the handle belongs to another account.
pub(crate) async fn finish(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let job = diagnostics::job(request);
    diagnostics::observe(request, job.as_deref(), finish_inner(account, request).await)
}

async fn finish_inner(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: IdBody = serde_json::from_value(request.body.clone())?;
    request_account_id(request)?;
    if let Some(response) = completion::replay(account, &body.import_id, None).await? {
        if let Ok(job) = lookup(&body.import_id, request_account_id(request)?) {
            job.finished.store(true, Ordering::Release);
            retire_finished_handle(&account.client, &body.import_id, &job);
        } else if let Ok(root) = bus::account_dir(&account.client) {
            let dir = root.join("attachment-imports").join(&body.import_id);
            let _ = fs::remove_file(dir.join("body.bin"));
            let _ = fs::remove_file(dir.join("body.part"));
        }
        return Ok(local_bus_ok(response));
    }
    let job = lookup(&body.import_id, request_account_id(request)?)?;
    current_gate(account, &job).await?;
    ready_or_refuse(&job)?;
    let response = completion::save(&account.client, &body.import_id, &job)?;
    job.finished.store(true, Ordering::Release);
    retire_finished_handle(&account.client, &body.import_id, &job);
    import_journal::set_phase(
        account.client.account_db()?,
        &body.import_id,
        ImportPhase::Finished,
    )?;
    Ok(local_bus_ok(response))
}

/// # Errors
/// Returns `not_owner` when the handle belongs to another account.
pub(crate) fn cancel(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let job = diagnostics::job(request);
    diagnostics::observe(request, job.as_deref(), cancel_inner(account, request))
}

fn cancel_inner(
    account: &mut crate::bus::state::LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: IdBody = serde_json::from_value(request.body.clone())?;
    match lookup(&body.import_id, request_account_id(request)?) {
        Ok(job) => {
            job.cancelled.store(true, Ordering::Release);
            remove(&body.import_id, &job);
        }
        Err(refusal) if refusal.code == CODE_NOT_GRANTEE => {
            // No live handle after a restart: the durable record decides, and the cache goes.
            let db = account.client.account_db()?;
            if import_journal::load_record(db, &body.import_id)?.is_none() {
                return Err(refusal.into());
            }
            let root = bus::account_dir(&account.client)?;
            let _ = fs::remove_dir_all(root.join("attachment-imports").join(&body.import_id));
        }
        Err(refusal) => return Err(refusal.into()),
    }
    let db = account.client.account_db()?;
    let before = import_journal::load_record(db, &body.import_id)?;
    import_journal::set_phase(db, &body.import_id, ImportPhase::Cancelled)?;
    // The terminal snapshot is published once: only the first cancel of a live record emits it.
    if let Some(mut terminal) = before.filter(|record| record.phase != ImportPhase::Cancelled) {
        terminal.phase = ImportPhase::Cancelled;
        terminal.revision = terminal.revision.saturating_add(1);
        let body = import_journal::event_body(
            &terminal,
            ImportPhase::Cancelled,
            Some(CODE_CANCELLED),
            false,
            false,
        );
        db.append_journal(
            &import_journal::event_source(&terminal),
            TRANSFER_TOPIC,
            &body,
            crate::time::now_unix_timestamp(),
            None,
        )
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    }
    Ok(local_bus_ok(json!({"import_id": body.import_id, "state": "cancelled"})))
}

/// `attachment.import.export`: writes the whole verified plaintext to a new file at `path`.
/// Only a live ready handle exports; a restarted account replays the import first.
/// # Errors
/// Returns `not_owner`, `stale_generation`, `not_ready`, `cancelled`, `expired`, or `path_refused`.
pub(crate) fn export(
    client: &crate::RamfluxClient,
    request: &LocalBusFrame,
    alive: &dyn Fn() -> Result<(), SdkError>,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: ExportBody = serde_json::from_value(request.body.clone())?;
    let job = lookup(&body.import_id, request_account_id(request)?)?;
    if body.generation != job.generation {
        return Err(Refusal::new(CODE_STALE_GENERATION).into());
    }
    live(client, &job)?;
    ready_or_refuse(&job)?;
    super::import_export::publish(&job.path, job.length, Path::new(&body.path), &|| {
        alive()?;
        live(client, &job)
    })?;
    Ok(local_bus_ok(json!({
        "import_id": body.import_id,
        "generation": job.generation,
        "plaintext_length": job.length,
    })))
}

/// Runs on the bounded account reader pool, outside a read snapshot so export's
/// authorization checks see deletions committed while the file is being copied.
/// # Errors
/// Returns the same import refusals as the actor entry points, or a retired reader error.
pub(crate) fn read_import(
    client: &crate::RamfluxClient,
    request: &LocalBusFrame,
    alive: &dyn Fn() -> Result<(), SdkError>,
) -> Result<Value, SdkError> {
    alive()?;
    let result = match request.method.as_str() {
        "attachment.import.status" => {
            let job = diagnostics::job(request);
            diagnostics::observe(request, job.as_deref(), status_sync(client, request))
        }
        "attachment.import.read" => {
            let job = diagnostics::job(request);
            diagnostics::observe(request, job.as_deref(), read_sync(client, request))
        }
        "attachment.import.export" => export(client, request, alive),
        _ => return Err(SdkError::LocalBus("unsupported import read".to_owned())),
    }?;
    alive()?;
    Ok(result.response_body)
}

/// `relay_erased` is reported only after a confirmed cleanup ACK.
#[must_use]
pub(crate) fn revoke_state(existing: Option<&Value>) -> &'static str {
    if existing.and_then(|row| row.get("relay_erased")).and_then(Value::as_bool) == Some(true) {
        "relay_erased"
    } else {
        "retirement_pending"
    }
}

fn remove(import_id: &str, job: &Job) {
    job.invalidate();
    jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(import_id);
}

fn retire_finished_handle(client: &crate::RamfluxClient, import_id: &str, job: &Job) {
    let keep_segments = job.owns_retained_segment_cache();
    job.release();
    if let Ok(mut reg) = job.privacy.lock() {
        let _ = reg.take();
    }
    let live_ids = {
        let mut table = jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        table.remove(import_id);
        table.keys().cloned().collect::<std::collections::BTreeSet<_>>()
    };
    super::offline_cache::retire_finished_files(
        client,
        &job.path,
        &job.dir,
        keep_segments,
        &live_ids,
    );
}

pub(crate) fn live_import_ids() -> std::collections::BTreeSet<String> {
    jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner).keys().cloned().collect()
}

/// Drops every handle that is finished, cancelled, failed or past its lease.
fn reap(now: u64) {
    let mut table = jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dead: Vec<String> =
        table.iter().filter(|(_, job)| job.dead(now)).map(|(id, _)| id.clone()).collect();
    for id in dead {
        if let Some(job) = table.remove(&id) {
            let finished = job.finished.load(Ordering::Acquire);
            let cancelled = job.cancelled.load(Ordering::Acquire);
            tracing::debug!(
                import_id = %id,
                cancelled,
                finished,
                "attachment import handle reaped"
            );
            let has_failure = job.failed.lock().map_or(true, |code| code.is_some());
            if !cancelled && !has_failure && job.owns_retained_segment_cache() {
                let _ = fs::remove_file(&job.path);
                let _ = fs::remove_file(job.dir.join("body.part"));
                job.release();
            } else {
                job.invalidate();
            }
        }
    }
}

/// The live handle for an import, if it has not died.
fn live_job(import_id: &str, now: u64) -> Option<Arc<Job>> {
    let table = jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    table.get(import_id).filter(|job| !job.dead(now)).cloned()
}

fn job_view(import_id: &str, job: &Job) -> Value {
    let (state, through) = progress_of(job);
    view(import_id, job.generation, state, through, job.length, job.expires_at)
}

fn progress_of(job: &Job) -> (&'static str, u64) {
    if job.ready.load(Ordering::Acquire) {
        return ("ready", job.length);
    }
    let bits = {
        let guard = job.verified.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    };
    if bits.iter().any(|bit| *bit) {
        ("range_ready", import_job::prefix_through(job.length, &bits))
    } else {
        ("pending", 0)
    }
}

fn count_ok(account: &str) -> Result<(), Refusal> {
    let table = jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mine = table.values().filter(|job| job.account == account).count();
    if table.len() >= HANDLES_PROCESS || mine >= HANDLES_ACCOUNT {
        return Err(Refusal::new(CODE_DISK_FULL));
    }
    Ok(())
}

fn fail(job: &Job, code: &'static str) {
    if let Ok(mut failed) = job.failed.lock() {
        *failed = Some(code);
    }
}

/// The message's media entry, read from the stored Inner of the message, which is the sender's
/// exact Message on both sides.
fn message_media(
    client: &crate::RamfluxClient,
    message_id: &str,
    index: u64,
) -> Result<ramflux_protocol::message::MediaRef, SdkError> {
    let index = usize::try_from(index).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    message_media_entries(client.account_db()?, message_id)?.into_iter().nth(index).ok_or_else(
        || {
            Refusal::because_of(CODE_LAYOUT_INVALID, "the message has no media entry at that index")
                .into()
        },
    )
}

pub(super) fn message_media_entries(
    db: &ramflux_storage::AccountDb,
    message_id: &str,
) -> Result<Vec<ramflux_protocol::message::MediaRef>, SdkError> {
    let exact = db
        .message_content(message_id)?
        .ok_or_else(|| SdkError::from(Refusal::new(CODE_ATTACHMENT_DELETED)))?;
    let (_, content) = crate::RamfluxClient::decode_generated_inner(&exact)?;
    let Some(ramflux_protocol::message::content::Value::Message(message)) = content.value else {
        return Err(Refusal::because_of(
            CODE_LAYOUT_INVALID,
            "the stored content is not a message",
        )
        .into());
    };
    Ok(message.media)
}

/// The prepare behind entry `index` of a message this account sent.
fn prepare_at(
    client: &crate::RamfluxClient,
    message_id: &str,
    index: u64,
) -> Result<Option<String>, SdkError> {
    prepare_at_on(client.account_db()?, message_id, index)
}

pub(super) fn prepare_at_on(
    db: &ramflux_storage::AccountDb,
    message_id: &str,
    index: u64,
) -> Result<Option<String>, SdkError> {
    let Some(record) = db.client_record(SENT, message_id)? else {
        return Ok(None);
    };
    let index = usize::try_from(index).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    Ok(record
        .get("prepares")
        .and_then(Value::as_array)
        .and_then(|rows| rows.get(index))
        .and_then(Value::as_str)
        .map(str::to_owned))
}

/// Records which prepares a sent message carries, so the sender can import its own file.
/// # Errors
/// Returns a storage error when the record cannot be saved.
pub(crate) fn remember_sent(
    client: &crate::RamfluxClient,
    message_id: &str,
    prepares: &[String],
) -> Result<(), SdkError> {
    client.account_db()?.persist_client_record(
        SENT,
        message_id,
        &json!({ "prepares": prepares }),
    )?;
    Ok(())
}

fn lookup(import_id: &str, account: &str) -> Result<Arc<Job>, Refusal> {
    let table = jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let job = table.get(import_id).cloned().ok_or(Refusal::new(CODE_NOT_GRANTEE))?;
    if job.account != account {
        return Err(Refusal::new(CODE_NOT_OWNER));
    }
    Ok(job)
}

/// A reaped handle still obeys its account's durable message fence. The record never grants
/// access to bytes: an unfenced import without a live handle keeps `not_grantee`.
fn lookup_read(
    client: &crate::RamfluxClient,
    import_id: &str,
    account: &str,
) -> Result<Arc<Job>, SdkError> {
    let missing = match lookup(import_id, account) {
        Ok(job) => return Ok(job),
        Err(refusal) if refusal.code == CODE_NOT_GRANTEE => refusal,
        Err(refusal) => return Err(refusal.into()),
    };
    let db = client.account_db()?;
    if db.local_account_id == account
        && let Some(record) = import_journal::load_record(db, import_id)?
        && record.import_id == import_id
    {
        super::retire::barrier_db(db, &record.message_id)?;
    }
    Err(missing.into())
}

fn normalize(body: &mut BeginBody) -> Result<Option<GroupScope>, SdkError> {
    match (&body.group_id, &body.post_id) {
        (Some(group), Some(post)) if body.message_id.is_empty() => {
            let group = crate::mls::group::parse_id(group)?;
            let post = crate::mls::group::parse_id16(post)?;
            body.message_id = super::group_import::message_id(&group, &post);
            if body.operation_id.is_empty() {
                body.operation_id = format!("{}:{}", body.message_id, body.index);
            }
            Ok(Some(GroupScope { group, post }))
        }
        (None, None) if !body.message_id.is_empty() && !body.operation_id.is_empty() => Ok(None),
        _ => Err(Refusal::new(CODE_LAYOUT_INVALID).into()),
    }
}

async fn current_gate(
    account: &crate::bus::state::LocalBusAccountState,
    job: &Job,
) -> Result<(), SdkError> {
    if let Some(scope) = &job.group_scope {
        let gate_res = if super::offline_cache::has_live_plane(account)
            || matches!(&job.range, import_job::RangeKey::Remote { .. })
        {
            super::group_import::require_reader(account, &scope.group, group_now()?).await
        } else {
            super::offline_cache::local_group_reader_gate(
                &account.client,
                &scope.group,
                &scope.post,
            )
        };
        if let Err(error) = gate_res {
            job.invalidate();
            return Err(error);
        }
    }
    gate(&account.client, job)
}

fn group_now() -> Result<u64, SdkError> {
    crate::push_keyset::unix_millis_now().ok_or_else(|| Refusal::new(CODE_LAYOUT_INVALID).into())
}

pub(crate) fn fence_group(group: &[u8; 32]) {
    let table = jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for job in table
        .values()
        .filter(|job| job.group_scope.as_ref().is_some_and(|scope| &scope.group == group))
    {
        job.invalidate();
    }
}

fn gate(client: &crate::RamfluxClient, job: &Job) -> Result<(), SdkError> {
    super::retire::barrier(client, &job.message_id)?;
    if let Some(scope) = &job.group_scope {
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        crate::mls::group::GroupEngine::new(client, runtime)
            .media_handle_gate(&scope.group, &scope.post)?;
    }
    if job.cancelled.load(Ordering::Acquire) || job.finished.load(Ordering::Acquire) {
        return Err(Refusal::new(CODE_CANCELLED).into());
    }
    if bus::unix_now()? >= job.expires_at {
        return Err(Refusal::new(CODE_EXPIRED).into());
    }
    Ok(())
}

/// Owner, expiry, delete, and the suspend drain (`Job.stop`).
fn live(client: &crate::RamfluxClient, job: &Job) -> Result<(), SdkError> {
    gate(client, job)?;
    if job.stop.load(Ordering::Acquire) {
        return Err(Refusal::new(CODE_CANCELLED).into());
    }
    Ok(())
}

fn failed_code(job: &Job) -> Option<&'static str> {
    job.failed.lock().ok().and_then(|guard| *guard)
}

fn view(
    import_id: &str,
    generation: u64,
    state: &str,
    through: u64,
    length: u64,
    expires: u64,
) -> Value {
    json!({
        "import_id": import_id,
        "generation": generation,
        "state": state,
        "accepted_through": through,
        "plaintext_length": length,
        "expires_at": expires,
    })
}

fn read_at(path: &Path, offset: u64, len: u64) -> Result<Vec<u8>, Refusal> {
    let mut file = File::open(path).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    file.seek(SeekFrom::Start(offset)).map_err(|_| Refusal::new(CODE_STREAM_OFFSET))?;
    let len = usize::try_from(len).map_err(|_| Refusal::new(CODE_STREAM_OFFSET))?;
    let mut bytes = vec![0; len];
    file.read_exact(&mut bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    Ok(bytes)
}

fn fresh_id() -> Result<String, Refusal> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    Ok(ramflux_protocol::encode_base64url(bytes))
}

#[derive(Deserialize)]
struct BeginBody {
    #[serde(default)]
    message_id: String,
    index: u64,
    #[serde(default)]
    operation_id: String,
    group_id: Option<String>,
    post_id: Option<String>,
}

#[derive(Deserialize)]
struct ReadBody {
    import_id: String,
    generation: u64,
    offset: u64,
    max_bytes: u64,
}

#[derive(Deserialize)]
struct IdBody {
    import_id: String,
}

#[derive(Deserialize)]
struct ExportBody {
    import_id: String,
    generation: u64,
    path: String,
}

/// Test seam: registers an open import handle so a fence can be observed.
#[cfg(test)]
pub(crate) fn test_register_job(import_id: &str, account: &str, message_id: &str, path: PathBuf) {
    let job = Arc::new(Job {
        account: account.to_owned(),
        message_id: message_id.to_owned(),
        group_scope: None,
        _metadata_budget: None,
        index: 0,
        generation: 1,
        length: 0,
        expires_at: u64::MAX,
        dir: path.parent().map_or_default(Path::to_path_buf),
        path,
        reserved: AtomicU64::new(0),
        ready: AtomicBool::new(true),
        failed: Mutex::new(None),
        cancelled: AtomicBool::new(false),
        paused: AtomicBool::new(false),
        journal: std::sync::OnceLock::new(),
        finished: AtomicBool::new(false),
        refusal_reported: AtomicBool::new(false),
        meter: budget::Meter::default(),
        privacy: Mutex::new(None),
        stop: Arc::new(AtomicBool::new(false)),
        verified: Mutex::new(Vec::new()),
        cache_io: Mutex::new(()),
        range: import_job::RangeKey::Whole,
    });
    jobs()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(import_id.to_owned(), job);
}

/// Test seam: whether the registered handle was cancelled.
#[cfg(test)]
pub(crate) fn test_job_cancelled(import_id: &str) -> bool {
    jobs()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(import_id)
        .is_some_and(|job| job.cancelled.load(Ordering::Acquire))
}
