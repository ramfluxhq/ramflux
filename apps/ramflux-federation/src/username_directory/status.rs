// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Optional status file with aggregate totals for a reader outside the service. The service loops
//! only record integers here; one separate thread does every file call, so a slow or failing
//! directory can make the file stale but never delays a request.
use super::{Result, directory, error, refuse};
use ramflux_protocol::username_directory::DirectoryCode;
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const SCHEMA: &str = "ramflux.username_status.v1";
const WRITE_INTERVAL: Duration = Duration::from_secs(15);
/// Long enough for a normal start to reach its first confirmed head.
const FIRST_WRITE: Duration = Duration::from_secs(2);
/// A confirmation older than this no longer counts as healthy.
const HEALTHY_WINDOW: Duration = Duration::from_secs(30);
const MAX_BYTES: usize = 4096;
const FILE_MODE: u32 = 0o644;
const MUTATE_PATH: &str = "/v1/usernames/mutate";
const DELETE_ACCOUNT_PATH: &str = "/v1/accounts/delete";

/// `(generation, lsn)` of a checkpoint head.
type Position = (u64, u64);

#[derive(Clone, Copy, Default)]
struct Facts {
    confirmed: Option<Instant>,
    head: Option<Position>,
    counts: Option<directory::DirectoryCounts>,
}

#[derive(Default)]
struct Refusals {
    lookup: AtomicU64,
    mutate: AtomicU64,
    capacity: AtomicU64,
    connections: AtomicU64,
}

pub(super) struct Status {
    role: &'static str,
    started_at: Option<u64>,
    facts: Mutex<Facts>,
    /// Only the witness refuses requests.
    refusals: Option<Refusals>,
}

/// A value that is not known is left out, never written as zero.
#[derive(serde::Serialize)]
struct Document {
    schema: &'static str,
    role: &'static str,
    observed_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at: Option<u64>,
    healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_lsn: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    counts: Option<Counts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quota_refusals: Option<QuotaRefusals>,
}

#[derive(serde::Serialize)]
struct Counts {
    names: u64,
    held_names: u64,
    directory_accounts: u64,
    deleted_tombstones: u64,
}

#[derive(serde::Serialize)]
struct QuotaRefusals {
    lookup: u64,
    mutate: u64,
    capacity: u64,
    connections: u64,
}

impl Status {
    /// `None` when no status file is configured. A writer that cannot start is logged; the
    /// service runs without it.
    pub fn start(config: &directory::DirectoryConfig) -> Option<Arc<Self>> {
        let path = config.status_file.clone()?;
        let witness = matches!(config.role, directory::DirectoryRole::Witness { .. });
        let status = Arc::new(Self {
            role: if witness { "witness" } else { "center" },
            started_at: crate::now_unix_seconds().ok(),
            facts: Mutex::new(Facts::default()),
            refusals: witness.then(Refusals::default),
        });
        let writer = Arc::clone(&status);
        // Not joined at shutdown: a file call that hangs must not hold the service.
        match std::thread::Builder::new()
            .name("username-status".into())
            .spawn(move || writer.write_until_shutdown(&path))
        {
            Ok(_) => Some(status),
            Err(reason) => {
                tracing::warn!(%reason, "username status file writer not started");
                None
            }
        }
    }

    fn facts(&self) -> MutexGuard<'_, Facts> {
        self.facts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The witness confirmed the primary's exact head. Totals change only with the head.
    pub fn center_ready(&self, head: Position, projection: &directory::PrimaryProjection) {
        if self.facts().head != Some(head) {
            let counts = projection
                .counts()
                .inspect_err(|reason| tracing::warn!(%reason, "username totals unavailable"))
                .ok();
            let mut facts = self.facts();
            facts.head = Some(head);
            facts.counts = counts;
        }
        self.facts().confirmed = Some(Instant::now());
    }

    /// One pass of the witness loop; `ready` means the centre is connected and in sync.
    pub fn witness_observed(&self, head: Position, ready: bool) {
        let mut facts = self.facts();
        facts.head = Some(head);
        if ready {
            facts.confirmed = Some(Instant::now());
        }
    }

    /// A request answered with a refusal; only quota and capacity refusals are totalled.
    pub fn refused(&self, path: &str, code: DirectoryCode) {
        let Some(refusals) = &self.refusals else { return };
        let total = match code {
            DirectoryCode::RateLimited if path == MUTATE_PATH || path == DELETE_ACCOUNT_PATH => {
                &refusals.mutate
            }
            DirectoryCode::RateLimited => &refusals.lookup,
            DirectoryCode::Capacity => &refusals.capacity,
            _ => return,
        };
        total.fetch_add(1, Ordering::Relaxed);
    }

    /// A connection closed by an admission limit before its request was read.
    pub fn connection_dropped(&self) {
        if let Some(refusals) = &self.refusals {
            refusals.connections.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn write_until_shutdown(&self, path: &Path) {
        let mut failure: Option<String> = None;
        let mut wait = FIRST_WRITE;
        while ramflux_node_core::service_shutdown_sleep(wait) {
            wait = WRITE_INTERVAL;
            let outcome = self.encode().and_then(|bytes| replace(path, &bytes));
            match outcome.map_err(|reason| reason.to_string()) {
                Ok(()) => {
                    if failure.take().is_some() {
                        tracing::info!("username status file written again");
                    }
                }
                Err(reason) => {
                    if failure.as_ref() != Some(&reason) {
                        tracing::warn!(path = %path.display(), %reason, "username status file not written");
                        failure = Some(reason);
                    }
                }
            }
        }
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let facts = *self.facts();
        let load = |total: &AtomicU64| total.load(Ordering::Relaxed);
        let document = Document {
            schema: SCHEMA,
            role: self.role,
            observed_at: crate::now_unix_seconds()?,
            started_at: self.started_at,
            healthy: facts.confirmed.is_some_and(|at| at.elapsed() <= HEALTHY_WINDOW),
            log_generation: facts.head.map(|(generation, _)| generation),
            log_lsn: facts.head.map(|(_, lsn)| lsn),
            counts: facts.counts.map(|counts| Counts {
                names: counts.active_names,
                held_names: counts.held_names,
                directory_accounts: counts.root_slots,
                deleted_tombstones: counts.deleted_tombstones,
            }),
            quota_refusals: self.refusals.as_ref().map(|refusals| QuotaRefusals {
                lookup: load(&refusals.lookup),
                mutate: load(&refusals.mutate),
                capacity: load(&refusals.capacity),
                connections: load(&refusals.connections),
            }),
        };
        let mut bytes = serde_json::to_vec(&document)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_BYTES {
            return refuse("username status exceeds its size bound");
        }
        Ok(bytes)
    }
}

/// Replace the file by rename, so a reader sees the old or the new document and nothing between.
/// The temporary name is fixed and removed first: a crash leaves at most one, for one interval.
/// There is no fsync: the content is rebuilt every interval, and a sync could stall the
/// directory's own commits on a shared disk.
fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut name = path.file_name().ok_or_else(|| error("username status file name"))?.to_owned();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    match std::fs::remove_file(&temporary) {
        Err(reason) if reason.kind() != std::io::ErrorKind::NotFound => return Err(reason.into()),
        _ => {}
    }
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::File::create_new(&temporary)?;
        // Explicit, because the process umask may remove the reader's access.
        file.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))?;
        file.write_all(bytes)?;
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    Ok(written?)
}
