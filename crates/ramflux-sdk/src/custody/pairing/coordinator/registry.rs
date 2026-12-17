// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Root-scoped frontend ownership. Account names alone cannot select another store's actor.
use super::{PairingActor, PairingNative, SdkError};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

mod events;
pub(crate) use events::{
    EventStream, PairingEventSubscription, ensure_event_stream, pairing_event_stream,
    release_event_stream_if_unused,
};

type Key = (PathBuf, String);
fn key(root: &Path, account: &str) -> Result<Key, SdkError> {
    Ok((std::fs::canonicalize(root)?, account.into()))
}
pub(super) struct Entry {
    pub(super) actor: tokio::sync::Mutex<PairingActor>,
    cancelled: AtomicBool,
    native: Option<Arc<dyn PairingNative>>,
    credential_provider: Option<Arc<dyn crate::custody::pairing::LocalCredentialProvider>>,
    full_runtime: Arc<super::full::cancel::FullRuntimeCancel>,
    work: Arc<tokio::sync::Notify>,
    event_stream: Arc<events::EventStream>,
    writer: Mutex<Option<super::PairingLocalWriterService>>,
    pump: Mutex<Option<tokio::task::JoinHandle<()>>>,
}
impl Entry {
    pub(super) fn require_live(&self) -> Result<(), SdkError> {
        if self.cancelled.load(Ordering::Acquire) {
            Err(SdkError::PairingCode("Retired"))
        } else {
            Ok(())
        }
    }
}
fn actors() -> &'static Mutex<HashMap<Key, Arc<Entry>>> {
    static ACTORS: OnceLock<Mutex<HashMap<Key, Arc<Entry>>>> = OnceLock::new();
    ACTORS.get_or_init(|| Mutex::new(HashMap::new()))
}
/// Install one owner without replacing a live frontend. Root aliases resolve to the same slot.
/// # Errors
/// Refuses a foreign account/root, an existing owner or an unavailable root.
pub fn install_actor(root: &Path, account_id: String, actor: PairingActor) -> Result<(), SdkError> {
    install_actor_with_writer(root, account_id, actor, None)
}

/// Install a short local service without transferring the actual account writer.
pub(crate) fn install_actor_with_writer(
    root: &Path,
    account_id: String,
    actor: PairingActor,
    writer: Option<super::PairingLocalWriterService>,
) -> Result<(), SdkError> {
    actor.require_open()?;
    if let Some(writer) = &writer {
        writer.require_actor(root, &actor)?;
    }
    let key = (std::fs::canonicalize(root)?, account_id);
    if actor.identity.account_id != key.1
        || actor.participant.as_ref().is_some_and(|participant| {
            std::fs::canonicalize(&participant.root).ok().as_ref() != Some(&key.0)
        })
    {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    let mut owners = actors().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if owners.contains_key(&key) {
        return Err(SdkError::PairingCode("Busy"));
    }
    let native = actor.native.clone();
    let credential_provider =
        actor.participant.as_ref().map(|participant| participant.provider.clone());
    let full_runtime = actor.full_runtime.clone();
    let entry = Arc::new(Entry {
        actor: tokio::sync::Mutex::new(actor),
        native,
        credential_provider,
        full_runtime,
        cancelled: AtomicBool::new(false),
        work: writer.as_ref().map_or_else(
            || Arc::new(tokio::sync::Notify::new()),
            super::PairingLocalWriterService::work_signal,
        ),
        event_stream: events::ensure_event_stream_for_key(&key),
        writer: Mutex::new(writer),
        pump: Mutex::new(None),
    });
    owners.insert(key, entry.clone());
    drop(owners);
    start_pump(&entry);
    Ok(())
}

fn start_pump(entry: &Arc<Entry>) {
    // Pure synchronous SDK callers may drive their actor explicitly. The bus installs
    // within its account runtime and always owns this separate relay-only pump.
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        let owner = Arc::downgrade(entry);
        let task = runtime.spawn(async move {
            while let Some(entry) = owner.upgrade() {
                if entry.require_live().is_err() {
                    break;
                }
                {
                    let mut actor = entry.actor.lock().await;
                    if entry.require_live().is_err() {
                        break;
                    }
                    let progress =
                        actor.sync_relay().await.and_then(|_| actor.service_staged_full_target());
                    if let Err(error) = progress {
                        actor.note_background_error(&error);
                    }
                    if actor.candidate_control_ready() {
                        if let Err(error) = Box::pin(actor.poll_full_management_control()).await {
                            actor.note_background_error(&error);
                        }
                        if let Err(error) = Box::pin(actor.advance_full_source_publication()).await
                        {
                            actor.note_background_error(&error);
                        }
                        if let Err(error) =
                            Box::pin(actor.advance_full_destination_installation()).await
                        {
                            actor.note_background_error(&error);
                        }
                    }
                    if let Err(error) = entry.remember_display(&actor) {
                        actor.note_background_error(&error);
                    }
                }
                entry.work.notify_one();
                drop(entry);
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        });
        *entry.pump.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
    }
}
/// Fence callbacks and close the proof connection immediately on owner lock/disconnect.
/// An already submitted head remains journaled for reconciliation.
/// # Errors
/// Returns root lookup errors. Missing owners are already removed.
pub fn remove_actor(root: &Path, account_id: &str) -> Result<(), SdkError> {
    drop(remove_entry(root, account_id)?);
    Ok(())
}
/// Fence first, then erase the actor and join even detached blocking/epoch work before
/// ordinary account lock completes. Saved data-only/uncertain-publication rows remain.
/// # Errors
/// Returns root lookup errors. Missing owners are already retired.
pub async fn remove_actor_and_drain(root: &Path, account_id: &str) -> Result<(), SdkError> {
    if let Some(entry) = remove_entry(root, account_id)? {
        let pump = entry.pump.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(pump) = pump {
            pump.abort();
            let _ = pump.await;
        }
        entry.actor.lock().await.retire_owned_runtime().await;
    }
    Ok(())
}
fn remove_entry(root: &Path, account_id: &str) -> Result<Option<Arc<Entry>>, SdkError> {
    let key = match key(root, account_id) {
        Ok(key) => key,
        Err(SdkError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let entry = actors().lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&key);
    if let Some(entry) = &entry {
        crate::custody::pairing::cancel_credential(&key.0, account_id);
        if let Some(provider) = &entry.credential_provider {
            provider.cancel();
        }
        entry.cancelled.store(true, Ordering::Release);
        events::retire_actor_stream(&key, &entry.event_stream);
        entry.full_runtime.stop();
        if let Some(pump) =
            entry.pump.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref()
        {
            pump.abort();
        }
        if let Some(native) = &entry.native {
            native.close();
        }
    }
    Ok(entry)
}

/// Re-base an idle source actor on the current verified authority head before a new ceremony.
/// The actor outlives a finished ceremony and keeps the head it last published; a later own
/// removal moves the durable head past it, so an invitation built from the retained values
/// would be refused as `HeadChanged` at approval. A live ceremony keeps its own base (its
/// approval still checks the head it was bound to).
///
/// # Errors
/// `NotFound` when no actor is installed for the account.
pub(crate) async fn rebase_idle_actor(
    root: &Path,
    account_id: &str,
    base_record_hash: String,
    base_epoch: u64,
) -> Result<(), SdkError> {
    let entry = find(root, account_id)?;
    entry.actor.lock().await.rebase_idle(base_record_hash, base_epoch);
    Ok(())
}
pub(crate) fn work_signal(root: &Path, account: &str) -> Option<Arc<tokio::sync::Notify>> {
    find(root, account).ok().map(|entry| entry.work.clone())
}
/// True when no actor owns `(root, account)` or the installed staging actor is terminal/idle and
/// holds no frontend writer, tail job, or recovered full-transfer installation.
pub(crate) async fn can_replace_staging_actor(root: &Path, account: &str) -> bool {
    let Ok(entry) = find(root, account) else { return true };
    if entry.require_live().is_err() {
        return true;
    }
    if entry.writer.lock().map_or(true, |writer| writer.is_some()) {
        return false;
    }
    let actor = entry.actor.lock().await;
    actor.local_writer.is_none()
        && actor.tail_jobs.is_empty()
        && actor.recovered_installation.is_none()
        && actor.recovered_tail_status.is_none()
        && actor.ceremony.as_ref().is_none_or(|c| super::terminal(&c.phase))
}
pub(crate) fn service_frontend(
    root: &Path,
    account: &str,
    client: &mut crate::RamfluxClient,
) -> Result<bool, SdkError> {
    let entry = match find(root, account) {
        Ok(entry) => entry,
        Err(SdkError::PairingCode("NotFound")) => return Ok(false),
        Err(error) => return Err(error),
    };
    entry.require_live()?;
    if let Ok(mut actor) = entry.actor.try_lock()
        && let Some(writer) =
            entry.writer.lock().map_err(|_| SdkError::PairingCode("Retired"))?.as_mut()
        && actor.service_linked_installation(client, writer)?
    {
        return Ok(true);
    }
    let db = client.account_db()?;
    let applied = match entry.writer.lock().map_err(|_| SdkError::PairingCode("Retired"))?.as_mut()
    {
        Some(writer) => writer.try_apply_client(client)?,
        None => false,
    };
    let Ok(mut actor) = entry.actor.try_lock() else { return Ok(applied) };
    actor.service_full_transfer(db).map(|progress| progress || applied)
}
/// Move only the admitted new recipient's actual selected writer into its ordinary frontend.
pub(crate) fn take_installed_recipient(
    root: &Path,
    account: &str,
) -> Result<Option<crate::RamfluxClient>, SdkError> {
    let entry = match find(root, account) {
        Ok(entry) => entry,
        Err(SdkError::PairingCode("NotFound")) => return Ok(None),
        Err(error) => return Err(error),
    };
    entry.require_live()?;
    let Ok(mut actor) = entry.actor.try_lock() else { return Ok(None) };
    if !actor.full_staged_recipient_installed() || actor.local_writer.is_some() {
        return Ok(None);
    }
    let mut services = entry.writer.lock().map_err(|_| SdkError::PairingCode("Retired"))?;
    if services.is_some() {
        return Ok(None);
    }
    let participant = actor.participant.clone().ok_or(SdkError::PairingCode("WrongContext"))?;
    let node_id = actor.verified_node_id().ok_or(SdkError::PairingCode("WrongContext"))?;
    let mut client = crate::RamfluxClient::new();
    participant.return_client(&mut client)?;
    let bind = (|| {
        if !crate::custody::pairing::ordinary_session_admitted(&client, account)? {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        let db = client.account_db()?;
        db.persist_actor_state("account/node-id", &node_id)?;
        db.persist_actor_state("sync/node-id", &Some(&node_id))?;
        actor.bind_installed_frontend_writer(db, entry.work.clone())
    })();
    match bind {
        Ok(service) => {
            *services = Some(service);
            Ok(Some(client))
        }
        Err(error) => {
            participant.take_client(&mut client)?;
            Err(error)
        }
    }
}

#[cfg(test)]
pub(crate) async fn settle_actor_data_for_test(
    root: &Path,
    account: &str,
) -> Result<(bool, String), SdkError> {
    let entry = find(root, account)?;
    let actor = entry.actor.lock().await;
    actor.settle_full_local_jobs_for_test().await;
    let complete = actor.full_base_disk_complete_for_test();
    let ceremony = actor.ceremony.as_ref().ok_or(SdkError::PairingCode("NotFound"))?;
    Ok((
        complete,
        format!(
            "phase={} result={:?} a3={} packet={} stream={} disk={complete}",
            ceremony.phase,
            ceremony.result,
            actor.full_epoch_in_flight_for_test(),
            actor.full_epoch_ready_for_test(),
            actor.full_base_stream_started_for_test()
        ),
    ))
}
pub(super) fn find(root: &Path, account_id: &str) -> Result<Arc<Entry>, SdkError> {
    let key = key(root, account_id)?;
    actors()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .cloned()
        .ok_or(SdkError::PairingCode("NotFound"))
}
