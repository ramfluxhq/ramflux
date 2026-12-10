// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded job handoff to the account writer; locked installs remain observable on the daemon.
use super::service::{BackupJobs, State, refused};
use crate::{SdkError, backup::BackupJob, bus::supervisor::Supervisor};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) const EVENT_LIMIT: usize = 1024;
// A job has at most eight phases. Keep the first and latest row per phase while quiesced.
const PENDING_PER_JOB: usize = 16;

impl State {
    pub(super) fn record(&mut self, row: BackupJob) -> Result<(), SdkError> {
        self.head = self.head.checked_add(1).ok_or_else(|| refused("interrupted"))?;
        crate::diag::events::backup_job(&row, row.error.as_ref().map(|failure| failure.code));
        let retained =
            self.registry.jobs().into_iter().map(|row| row.job_id).collect::<BTreeSet<_>>();
        self.accounts.retain(|id, _| retained.contains(id));
        self.scopes.retain(|id, _| retained.contains(id));
        self.pending.retain(|id, _| retained.contains(id));
        let pending = self.pending.entry(row.job_id.clone()).or_default();
        if pending.len() >= 2
            && pending.iter().rev().take(2).all(|previous| previous.state == row.state)
        {
            pending.pop_back();
        }
        if pending.len() >= PENDING_PER_JOB {
            return Err(refused("interrupted"));
        }
        pending.push_back(row.clone());
        self.events.push_back((self.head, row));
        while self.events.len() > EVENT_LIMIT {
            self.events.pop_front();
        }
        self.changed.notify_one();
        Ok(())
    }
}

impl BackupJobs {
    pub(super) fn bind_request_scope(
        &self,
        job: &str,
        scope: Option<String>,
    ) -> Result<(), SdkError> {
        let mut state = self.state.lock().map_err(|_| refused("interrupted"))?;
        state.registry.job(job)?;
        state.scopes.insert(job.into(), scope);
        Ok(())
    }

    pub(in crate::bus) fn changed(&self) -> Result<std::sync::Arc<tokio::sync::Notify>, SdkError> {
        Ok(self.state.lock().map_err(|_| refused("interrupted"))?.changed.clone())
    }
}

pub(in crate::bus) fn journal(
    db: &ramflux_storage::AccountDb,
    row: &BackupJob,
) -> Result<(), SdkError> {
    let body = event_body(row)?;
    let source = format!("backup:{}:{}", row.job_id, row.seq);
    db.append_journal(
        &source,
        crate::backup::BACKUP_JOB_TOPIC,
        &body,
        crate::time::now_unix_timestamp(),
        Some(&row.job_id),
    )?;
    crate::bus::journal::retention(db)
}

pub(super) fn event_body(row: &BackupJob) -> Result<serde_json::Value, SdkError> {
    let mut row = row.clone();
    // File locations belong to attended polling replies, never durable event metadata.
    row.path.clear();
    Ok(serde_json::to_value(row)?)
}

impl Supervisor {
    pub(in crate::bus) async fn flush_backup_events(&self) -> Result<(), SdkError> {
        let pending = {
            let state = self.backup_jobs.state.lock().map_err(|_| refused("interrupted"))?;
            state
                .pending
                .iter()
                .filter_map(|(id, rows)| {
                    let row = rows.front()?;
                    let account = state.accounts.get(id).cloned().or_else(|| {
                        row.archive.as_ref().map(|preview| preview.local_account_id.clone())
                    })?;
                    Some((id.clone(), account, row.clone()))
                })
                .collect::<Vec<_>>()
        };
        for (id, account, row) in pending {
            if self.installing.borrow().contains(&account)
                || self.app_fences.epoch(&account)?.blocks_access()
            {
                continue;
            }
            let actor =
                self.account_actor(&account).filter(super::super::actor::AccountActor::is_open);
            let Some(actor) = actor else { continue };
            // The single account writer commits before any journal subscriber can observe it.
            if !matches!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(250),
                    actor.journal_backup_job(row.clone())
                )
                .await,
                Ok(Ok(()))
            ) {
                continue;
            }
            let mut state = self.backup_jobs.state.lock().map_err(|_| refused("interrupted"))?;
            if let Some(rows) = state.pending.get_mut(&id) {
                while rows.front().is_some_and(|pending| pending.seq <= row.seq) {
                    rows.pop_front();
                }
                if !rows.is_empty() {
                    state.changed.notify_one();
                }
            }
        }
        Ok(())
    }

    pub(in crate::bus) fn backup_subscription_access(
        &self,
        request: &crate::LocalBusFrame,
        connection: &crate::bus::state::LocalBusConnectionState,
    ) -> Result<bool, SdkError> {
        let authorization = if request.account_id.is_some()
            && connection.attended_account_id.as_deref() != request.account_id.as_deref()
        {
            Err(SdkError::CapabilityDenied(
                "backup subscription requires an attended account".into(),
            ))
        } else {
            self.authorize_backup(request.account_id.as_deref(), connection)
        };
        let explicitly_requested = request
            .body
            .get("topics")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|topics| {
                topics.iter().any(|topic| topic.as_str() == Some(crate::backup::BACKUP_JOB_TOPIC))
            });
        if explicitly_requested {
            authorization?;
            Ok(true)
        } else {
            Ok(authorization.is_ok())
        }
    }
}

pub(super) type Pending = BTreeMap<String, VecDeque<BackupJob>>;
