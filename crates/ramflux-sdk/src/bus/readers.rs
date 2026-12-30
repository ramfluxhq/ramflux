// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded per-account read routing, independent of network mutations.

use crate::prelude::*;
use ramflux_crypto::RootQualifiedDeviceRef;
use std::sync::{Arc, RwLock};
use tokio::sync::oneshot;
mod local;
mod search;
type ReaderIdentity = Arc<RwLock<Option<RootQualifiedDeviceRef>>>;
#[cfg(test)]
#[path = "readers_backup_tests.rs"]
mod backup_tests;
#[cfg(test)]
#[path = "readers_deleted_tests.rs"]
mod deleted_tests;
#[cfg(test)]
mod queue_tests;

pub(super) enum ReadCommand {
    Search(search::Work, oneshot::Sender<Result<serde_json::Value, SdkError>>),
    Request(Box<LocalBusFrame>, oneshot::Sender<Result<serde_json::Value, SdkError>>),
    MissingAttachments(oneshot::Sender<Result<super::backup_jobs::MissingAttachments, SdkError>>),
    Stop(oneshot::Sender<()>),
    #[cfg(test)]
    Hold {
        entered: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    },
}

#[cfg(test)]
pub(crate) async fn test_account_reader_request(
    db: &AccountDb,
    request: LocalBusFrame,
) -> Result<serde_json::Value, SdkError> {
    test_account_reader_request_for(db, None, request).await
}

#[cfg(test)]
pub(crate) async fn test_account_reader_request_for(
    db: &AccountDb,
    identity: Option<RootQualifiedDeviceRef>,
    request: LocalBusFrame,
) -> Result<serde_json::Value, SdkError> {
    let readers = AccountReaders::start(db, identity)?;
    let result = readers.request(request).await;
    readers.stop().await;
    result
}

pub(super) enum CachedGateway {
    Uncaptured,
    Ready(Box<Option<crate::gateway::GatewaySessionConfig>>),
}

#[derive(Clone)]
pub(crate) struct AccountReaders {
    generation_path: std::path::PathBuf,
    search: Option<Arc<crate::search::LocalSearch>>,
    identity: ReaderIdentity,
    view: Arc<RwLock<Arc<local::AccountView>>>,
    last_view_stamp: Arc<std::sync::Mutex<Option<local::AccountViewStamp>>>,
    #[cfg(test)]
    view_captures: Arc<std::sync::atomic::AtomicU64>,
    senders: Vec<mpsc::Sender<ReadCommand>>,
    next: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    import_senders: Vec<mpsc::Sender<ReadCommand>>,
    import_next: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    suspended: Arc<std::sync::atomic::AtomicBool>,
}

impl AccountReaders {
    #[cfg(feature = "c-abi")]
    pub(super) fn mark_suspend(&self) {
        self.suspended.store(true, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn retired_for_suspend(&self) -> bool {
        self.suspended.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn same_pool(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.next, &other.next)
    }

    pub(super) fn generation_path(&self) -> &std::path::Path {
        &self.generation_path
    }
    pub(super) fn networking_snapshot(
        &self,
    ) -> Option<super::connection_manager::NetworkingSnapshot> {
        self.view
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .connection
            .as_ref()
            .map(super::connection_manager::ConnectionHandle::snapshot)
    }
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    /// False only while this account's connection exists and is not yet `Live` (startup,
    /// reconnect backoff, revoked branch). An account without a connection manager is not gated.
    pub(super) fn networking_not_live(&self) -> bool {
        self.networking_snapshot().is_some_and(|snapshot| {
            snapshot.state != super::connection_manager::NetworkingState::Live
        })
    }
    #[cfg(test)]
    pub(super) fn connection_for_test(
        &self,
    ) -> Option<super::connection_manager::ConnectionHandle> {
        self.view.read().unwrap_or_else(std::sync::PoisonError::into_inner).connection.clone()
    }
    fn enqueue(&self, command: ReadCommand) -> Result<(), SdkError> {
        Self::enqueue_to(&self.senders, &self.next, command)
    }

    fn enqueue_import(&self, command: ReadCommand) -> Result<(), SdkError> {
        Self::enqueue_to(&self.import_senders, &self.import_next, command)
    }

    fn enqueue_to(
        pool: &[mpsc::Sender<ReadCommand>],
        cursor: &std::sync::atomic::AtomicUsize,
        mut command: ReadCommand,
    ) -> Result<(), SdkError> {
        let first = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % pool.len();
        for offset in 0..pool.len() {
            match pool[(first + offset) % pool.len()].try_send(command) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(returned)) => command = returned,
                Err(mpsc::error::TrySendError::Closed(_)) => return Err(closed()),
            }
        }
        Err(ramflux_transport::TransportError::BackpressureRejected {
            capacity: 128,
            in_flight: 128,
        }
        .into())
    }

    fn spawn_pool(
        db: &AccountDb,
        thread_name: &str,
        search: Option<&Arc<crate::search::LocalSearch>>,
        identity: &ReaderIdentity,
        view: &Arc<RwLock<Arc<local::AccountView>>>,
        suspended: &Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<mpsc::Sender<ReadCommand>>, SdkError> {
        let mut pool = Vec::with_capacity(2);
        for _ in 0..2 {
            let reader = db.open_reader()?;
            let search = search.cloned();
            let identity = Arc::clone(identity);
            let view = Arc::clone(view);
            let suspended = Arc::clone(suspended);
            let (sender, mut receiver) = mpsc::channel::<ReadCommand>(64);
            std::thread::Builder::new().name(thread_name.to_owned()).spawn(move || {
                let mut client = RamfluxClient::new();
                client.active_account_db = Some(reader);
                while let Some(command) = receiver.blocking_recv() {
                    match command {
                        ReadCommand::Search(work, reply) => {
                            if !reply.is_closed() {
                                let result = search::execute(
                                    &mut client,
                                    &identity,
                                    &view,
                                    search.as_ref(),
                                    work,
                                );
                                let _ = reply.send(result);
                            }
                        }
                        ReadCommand::Request(request, reply) => {
                            if !reply.is_closed() {
                                let result = reader_request(
                                    &mut client,
                                    &identity,
                                    &view,
                                    &suspended,
                                    &request,
                                );
                                let _ = reply.send(result);
                            }
                        }
                        ReadCommand::MissingAttachments(reply) => {
                            if !reply.is_closed() {
                                let result = client.account_db().and_then(|db| {
                                    db.read_snapshot(|| {
                                        let selectors = db.backup_missing_selectors()?;
                                        Ok(super::backup_jobs::MissingAttachments {
                                            account_id: db.local_account_id.clone(),
                                            total: selectors.len() as u64,
                                            selectors,
                                        })
                                    })
                                });
                                let _ = reply.send(result);
                            }
                        }
                        ReadCommand::Stop(reply) => {
                            drop(client);
                            let _ = reply.send(());
                            return;
                        }
                        #[cfg(test)]
                        ReadCommand::Hold { entered, release } => {
                            let _ = entered.send(());
                            let _ = release.recv();
                        }
                    }
                }
            })?;
            pool.push(sender);
        }
        Ok(pool)
    }

    pub(crate) fn start(
        db: &AccountDb,
        device: Option<RootQualifiedDeviceRef>,
    ) -> Result<Self, SdkError> {
        super::sync_status::initialize_coordinates(db)?;
        let identity = Arc::new(RwLock::new(device));
        let view = Arc::new(RwLock::new(Arc::new(local::AccountView::default())));
        let search = ramflux_storage::local_search::SearchActivation::configured()
            .ok()
            .and_then(|activation| crate::search::LocalSearch::for_db(db, activation).ok());
        let suspended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let senders = Self::spawn_pool(
            db,
            "ramflux-account-reader",
            search.as_ref(),
            &identity,
            &view,
            &suspended,
        )?;
        let import_senders = Self::spawn_pool(
            db,
            "ramflux-account-import-io",
            search.as_ref(),
            &identity,
            &view,
            &suspended,
        )?;
        Ok(Self {
            generation_path: db.path.clone(),
            search,
            identity,
            view,
            last_view_stamp: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            view_captures: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            senders,
            next: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            import_senders,
            import_next: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            suspended,
        })
    }

    pub(crate) fn set_account_view(
        &self,
        state: &LocalBusDaemonState,
        id: &str,
    ) -> Result<(), SdkError> {
        let stamp = local::AccountViewStamp::capture(state, id)?;
        self.capture_and_install_view(state, id, stamp)
    }

    pub(crate) fn set_account_view_if_changed(
        &self,
        state: &LocalBusDaemonState,
        id: &str,
    ) -> Result<bool, SdkError> {
        let stamp = local::AccountViewStamp::capture(state, id)?;
        let current_valid = {
            let view = self.view.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            view.captured && !view.approval_expired(crate::time::now_unix_timestamp())
        };
        if stamp.is_some()
            && current_valid
            && *self.last_view_stamp.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                == stamp
        {
            return Ok(false);
        }
        self.capture_and_install_view(state, id, stamp)?;
        Ok(true)
    }

    fn capture_and_install_view(
        &self,
        state: &LocalBusDaemonState,
        id: &str,
        stamp: Option<local::AccountViewStamp>,
    ) -> Result<(), SdkError> {
        let view = Arc::new(local::AccountView::capture(state, id)?);
        *self.view.write().map_err(|_| closed())? = view;
        *self.last_view_stamp.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = stamp;
        #[cfg(test)]
        self.view_captures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn view_capture_count(&self) -> u64 {
        self.view_captures.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The PCM gate the actor published with its last account view.
    pub(super) fn pcm_gate(&self) -> crate::bus::dispatch::call::call_transport::PcmGate {
        self.view.read().unwrap_or_else(std::sync::PoisonError::into_inner).pcm.clone()
    }

    /// Cached gateway config once the actor has published its first account view.
    pub(super) fn cached_agent_gateway(&self) -> CachedGateway {
        let view = self.view.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        if view.captured {
            CachedGateway::Ready(Box::new(view.gateway_config.clone()))
        } else {
            CachedGateway::Uncaptured
        }
    }

    /// Read-only agent record store from the actor's published born account view.
    pub(super) fn agent_record_store(
        &self,
    ) -> Option<Result<crate::agent_record::AgentRecordStore, SdkError>> {
        let view = self.view.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !view.captured {
            return None;
        }
        Some(match view.native.as_deref() {
            Some(native) => native
                .agent_creation_store()
                .map(|store| crate::agent_record::AgentRecordStore::at(store.agent_record_dir())),
            None => Err(SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Content,
                reason: "agent custody needs the unlocked human account".into(),
            }),
        })
    }

    pub(super) fn set_identity(
        &self,
        device: Option<RootQualifiedDeviceRef>,
    ) -> Result<(), SdkError> {
        *self.identity.write().map_err(|_| closed())? = device;
        Ok(())
    }

    pub(crate) async fn request(
        &self,
        request: LocalBusFrame,
    ) -> Result<serde_json::Value, SdkError> {
        let (sender, receiver) = oneshot::channel();
        let route_import = import_io(&request.method);
        let cmd = ReadCommand::Request(Box::new(request), sender);
        if route_import {
            self.enqueue_import(cmd)?;
        } else {
            self.enqueue(cmd)?;
        }
        receiver.await.map_err(|_| closed())?
    }

    pub(super) async fn backup_missing_references(
        &self,
    ) -> Result<super::backup_jobs::MissingAttachments, SdkError> {
        let (reply, result) = oneshot::channel();
        self.enqueue(ReadCommand::MissingAttachments(reply))?;
        result.await.map_err(|_| closed())?
    }

    pub(crate) async fn stop(&self) {
        self.suspended.store(true, std::sync::atomic::Ordering::Release);
        if let Some(search) = self.search.as_ref() {
            search.invalidate();
        }
        for sender in self.senders.iter().chain(self.import_senders.iter()) {
            let (reply, done) = oneshot::channel();
            if sender.send(ReadCommand::Stop(reply)).await.is_ok() {
                let _ = done.await;
            }
        }
    }
}

/// Import file I/O must not hold the actor or a SQLite snapshot. Each export
/// slice rechecks current authorization and pool lifetime before publication.
fn reader_request(
    client: &mut RamfluxClient,
    identity: &ReaderIdentity,
    view: &Arc<RwLock<Arc<local::AccountView>>>,
    suspended: &std::sync::atomic::AtomicBool,
    request: &LocalBusFrame,
) -> Result<serde_json::Value, SdkError> {
    {
        let device = identity.read().map_err(|_| closed())?;
        client.reader_device_identity.clone_from(&device);
    }
    let view = Arc::clone(&*view.read().map_err(|_| closed())?);
    view.install_reader_authority(client);
    if import_read(&request.method) {
        return crate::attachment_send::read_import(client, request, &|| {
            if suspended.load(std::sync::atomic::Ordering::Acquire) {
                return Err(closed());
            }
            Ok(())
        });
    }
    client.account_db()?.read_snapshot(|| {
        local::read(client, &view, request)?.map_or_else(|| read(client, request), Ok)
    })
}

fn import_io(method: &str) -> bool {
    matches!(method, "attachment.import.read" | "attachment.import.export")
}

fn import_read(method: &str) -> bool {
    method == "attachment.import.status" || import_io(method)
}

pub(super) fn read_account(
    state: &LocalBusDaemonState,
    id: &str,
    request: &LocalBusFrame,
) -> Result<serde_json::Value, SdkError> {
    let account = local_bus_account(state, id)?;
    if import_read(&request.method) {
        return crate::attachment_send::read_import(&account.client, request, &|| Ok(()));
    }
    let view = local::AccountView::capture(state, id)?;
    local::read(&account.client, &view, request)?.map_or_else(|| read(&account.client, request), Ok)
}

pub(super) fn is_reader_request(method: &str) -> bool {
    super::method_table::classify(method).is_some_and(|entry| {
        entry.class == super::method_table::MethodClass::LocalRead
            && entry.route == super::method_table::MethodRoute::Reader
    })
}

/// Cold data reads wait for startup restore; state queries remain immediate.
pub(super) fn waits_for_startup_restore(method: &str) -> bool {
    super::read_model::handles(method)
        || matches!(
            method,
            "sync.status.get"
                | "message.read"
                | "conversation.list"
                | "conversation.dm.id"
                | "conversation.notepad.get"
                | "surface.get"
                | "surface.list"
                | "task.get"
                | "task.list"
                | "call.list"
                | "group.list"
                | "group.history"
                | "group.info"
                | "group.members"
                | "group.invite.list"
                | "group.join.pending"
                | "group.bans.list"
        )
}

pub(super) fn read(
    client: &RamfluxClient,
    request: &LocalBusFrame,
) -> Result<serde_json::Value, SdkError> {
    if super::read_model::handles(&request.method) {
        return super::read_model::read(client, request);
    }
    if request.method == "call.list" {
        return super::dispatch::call::list(client);
    }
    if request.method == "sync.status.get" {
        return super::sync_status::read(client.account_db()?);
    }
    if matches!(request.method.as_str(), "stream.read" | "bus.subscribe") {
        return super::subscription::read(client.account_db()?, request);
    }
    if matches!(request.method.as_str(), "task.get" | "task.list") {
        return super::dispatch::task::read_task(client, request);
    }
    if matches!(request.method.as_str(), "surface.get" | "surface.list") {
        return super::dispatch::surface::read_surface(client, request);
    }
    if matches!(
        request.method.as_str(),
        "group.list"
            | "group.history"
            | "group.info"
            | "group.members"
            | "group.invite.list"
            | "group.join.pending"
            | "group.bans.list"
    ) {
        return super::dispatch::group::read_group(client, request);
    }
    match request.method.as_str() {
        "conversation.list" => {
            Ok(serde_json::json!({"conversations": client.conversation_list_rows()?}))
        }
        "conversation.dm.id" => client.conversation_dm_id(&request.body),
        "conversation.notepad.get" => client.conversation_notepad_get(&request.body),
        "message.read" => generated_page(client, &request.body),
        "attachment.limits" => crate::attachment_send::limits::limits(request),
        "attachment.transfer.list" => crate::attachment_send::transfer_list(client, request),
        _ => Err(SdkError::LocalBus("unsupported reader request".to_owned())),
    }
}

fn closed() -> SdkError {
    SdkError::LocalBus("account reader stopped".to_owned())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GeneratedPageRequest {
    conversation_id: String,
    #[serde(default)]
    before_order_key: Option<ramflux_protocol::message::EventIdentity>,
    #[serde(default = "default_generated_page_limit")]
    limit: u32,
    /// Durable change cursor. Present selects the change batch of the read model.
    #[serde(default)]
    after_sequence: Option<u64>,
    /// Base64url message identifier. Present selects the single-message read model.
    #[serde(default)]
    message_id: Option<String>,
    /// True selects the rendered read-model page instead of bare generated updates.
    #[serde(default)]
    read_model: bool,
}
pub(super) fn generated_page(
    client: &RamfluxClient,
    body: &serde_json::Value,
) -> Result<serde_json::Value, SdkError> {
    let result = (|| {
        let body: GeneratedPageRequest = serde_json::from_value(body.clone())?;
        // Read-model selectors are exclusive; every one of them reads the durable store only.
        if let Some(message_id) = body.message_id.as_deref() {
            if body.after_sequence.is_some() || body.before_order_key.is_some() {
                return Err(crate::bindings::AdapterError::new(
                    crate::bindings::GeneratedErrorCode::InvalidArgument,
                    "message_id excludes page and change cursors",
                )
                .into());
            }
            return Ok(serde_json::to_value(
                client.generated_message_detail(&body.conversation_id, message_id)?,
            )?);
        }
        if let Some(after_sequence) = body.after_sequence {
            if body.before_order_key.is_some() {
                return Err(crate::bindings::AdapterError::new(
                    crate::bindings::GeneratedErrorCode::InvalidArgument,
                    "after_sequence excludes before_order_key",
                )
                .into());
            }
            return Ok(serde_json::to_value(client.generated_message_changes(
                &body.conversation_id,
                after_sequence,
                body.limit,
            )?)?);
        }
        if body.read_model {
            return Ok(serde_json::to_value(client.generated_message_view_page(
                &body.conversation_id,
                body.before_order_key.as_ref(),
                body.limit,
            )?)?);
        }
        Ok(serde_json::to_value(client.generated_message_page(
            &body.conversation_id,
            body.before_order_key.as_ref(),
            body.limit,
        )?)?)
    })();
    result.map_err(|error| crate::bindings::AdapterError::from_sdk(&error).into())
}

fn default_generated_page_limit() -> u32 {
    100
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_page_reader_returns_bounds_and_shared_errors() -> Result<(), SdkError> {
        let fixture = crate::client::native_test_support::account::blocking(
            "generated-page-reader",
            "local",
        )?;
        let client = &fixture.client;
        let page =
            generated_page(client, &serde_json::json!({"conversation_id":"empty","limit":3}))?;
        assert_eq!(page["messages"], serde_json::json!([]));
        assert_eq!(page["snapshot_sequence"], client.account_db()?.journal_bounds()?.head_seq);
        assert!(page["next_before"].is_null());
        for (request, code) in [
            (serde_json::json!({"conversation_id":"empty","limit":0}), 1),
            (serde_json::json!({"conversation_id":"empty","limit":101}), 1),
            (serde_json::json!({"conversation_id":"empty","raw":true}), 2),
        ] {
            let error = generated_page(client, &request).err().ok_or_else(closed)?;
            let SdkError::GeneratedApi(error) = error else { return Err(closed()) };
            assert_eq!(error.code, code);
        }
        drop(fixture);
        Ok(())
    }

    #[tokio::test]
    async fn retired_actor_metadata_cannot_masquerade_as_generated_message_content()
    -> Result<(), SdkError> {
        let suffix = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |t| t.as_nanos());
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!("rf-reader-actor-kind-{}-{suffix}", std::process::id()));
        let mut client = RamfluxClient::new();
        client.open_account_index(&path)?;
        client.create_account("reader", "reader")?;
        client.unlock_account("reader", b"secret")?;
        let db = client.account_db()?;
        for id in ["headless", "unknown", "legacy"] {
            client.send_direct_message("thread", id, "peer", b"opaque")?;
            let mut metadata = serde_json::json!({"task_id":id,"actor_kind_verified":false,"fallback_text":"[Task]"});
            if id != "legacy" {
                metadata["actor_kind"] = if id == "headless" {
                    serde_json::json!("headless_ai")
                } else {
                    serde_json::Value::Null
                };
            }
            db.persist_actor_state(
                &crate::client::task::scoped("message", "thread", id)?,
                &metadata,
            )?;
        }
        let readers = AccountReaders::start(db, None)?;
        let result = readers
            .request(LocalBusFrame::request(
                "messages",
                Some("reader".into()),
                "client",
                "message.read",
                serde_json::json!({"conversation_id":"thread", "read_model":true}),
            ))
            .await;
        readers.stop().await;
        let result = result?;
        assert_eq!(result["schema"], crate::typed_read_model::READ_MODEL_SCHEMA);
        assert_eq!(
            result["messages"],
            serde_json::json!([]),
            "retired actor labels and opaque projections must not become generated Task content"
        );
        drop(client);
        Ok(())
    }
    #[test]
    fn failed_attachment_fetch_keeps_the_conversation_content_snapshot_unchanged()
    -> Result<(), SdkError> {
        let suffix = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_nanos());
        let root = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!("ramflux-message-fetch-snapshot-{}-{suffix}", std::process::id()));
        let mut client = RamfluxClient::new();
        client.open_account_index(&root)?;
        client.create_account("a", "a")?;
        client.unlock_account("a", b"secret")?;
        client.send_direct_message("thread", "message", "peer", b"ciphertext")?;
        let db = client.account_db()?;
        db.store_message_content("thread", "message", b"approved content")?;
        db.persist_actor_state("attachment/reference/remote", &serde_json::json!({}))?;
        db.persist_client_record("object","remote",&serde_json::json!({"owner":"peer","size":42,"message_id":"message","conversation_id":"thread"}))?;
        let before = (
            db.message_content("message")?,
            serde_json::to_value(client.direct_messages("thread")?)?,
        );
        db.persist_actor_state("attachment/fetch/remote",&serde_json::json!({"object_id":"remote","operation_id":"fetch","transfer_state":"failed","last_error":"attachment unavailable","attempts":1}))?;
        assert_eq!(
            (
                db.message_content("message")?,
                serde_json::to_value(client.direct_messages("thread")?)?
            ),
            before
        );
        assert_eq!(
            super::super::read_model::row(&client, "object", "remote")?["transfer_state"],
            "failed"
        );
        drop(client);
        Ok(())
    }
    #[tokio::test]
    async fn read_markers_follow_the_authenticated_viewer_root_without_copying_signing_keys()
    -> Result<(), SdkError> {
        let suffix = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_nanos());
        let root = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!("ramflux-reader-root-{}-{suffix}", std::process::id()));
        let mut client = RamfluxClient::new();
        client.create_identity_root("alice", [1; 32]);
        client.create_device_branch("alice", "phone", 1, [2; 32]);
        client.open_account_index(&root)?;
        client.create_account("a", "a")?;
        client.unlock_account("a", b"secret")?;
        client.send_direct_message("thread", "message", "peer", b"ciphertext")?;
        let own = client.owned_device_identity()?;
        let db = client.account_db()?;
        db.mark_read("thread", &own, "message")?;
        db.persist_client_record(
            "identity",
            "local",
            &serde_json::json!({"principal_id":"alice","device_id":"phone"}),
        )?;
        db.persist_client_record(
            "conversation",
            "thread",
            &serde_json::json!({"kind":"direct","participants":["alice","peer"]}),
        )?;
        let readers = AccountReaders::start(db, Some(own))?;
        let request = LocalBusFrame::request(
            "read",
            Some("a".into()),
            "conversation",
            "conversation.directory",
            serde_json::json!({}),
        );
        let first = readers.request(request.clone()).await?;
        assert_eq!(first["conversations"][0]["unread_count"], 0);
        let other = ramflux_crypto::RootQualifiedDeviceRef::for_owned_account_device(
            &ramflux_crypto::create_identity_root("mallory", [3; 32]),
            "phone",
        )?;
        readers.set_identity(Some(other))?;
        let second = readers.request(request).await?;
        assert_eq!(second["conversations"][0]["unread_count"], 1);
        readers.stop().await;
        drop(client);
        Ok(())
    }
}

#[cfg(test)]
mod read_model_selector_tests {
    use super::*;
    use crate::bindings::{AdapterError, GeneratedErrorCode};
    use serde_json::json;

    #[test]
    fn read_model_selectors_are_exclusive_typed_and_durable_on_an_empty_store()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture =
            crate::client::native_test_support::account::blocking("reader-selectors", "local")?;
        let client = &fixture.client;
        for (body, code) in [
            (
                json!({"conversation_id":"c","message_id":"x","after_sequence":1}),
                GeneratedErrorCode::InvalidArgument,
            ),
            (
                json!({"conversation_id":"c","message_id":"short"}),
                GeneratedErrorCode::InvalidArgument,
            ),
            (
                json!({"conversation_id":"c","after_sequence":0,"limit":0}),
                GeneratedErrorCode::InvalidArgument,
            ),
            (
                json!({"conversation_id":"c","after_sequence":0,"limit":101}),
                GeneratedErrorCode::InvalidArgument,
            ),
            (json!({"conversation_id":"c","unknown":1}), GeneratedErrorCode::InvalidJson),
        ] {
            let error = generated_page(client, &body).err().ok_or("request accepted")?;
            assert_eq!(AdapterError::from_sdk(&error).code, code as i32, "{body}");
        }
        let missing = ramflux_protocol::encode_base64url([3_u8; 32]);
        let error = generated_page(client, &json!({"conversation_id":"c","message_id":missing}))
            .err()
            .ok_or("missing message served")?;
        assert_eq!(AdapterError::from_sdk(&error).code, GeneratedErrorCode::TargetNotFound as i32);

        let changes = generated_page(client, &json!({"conversation_id":"c","after_sequence":0}))?;
        assert_eq!(changes["schema"], crate::typed_read_model::READ_MODEL_SCHEMA);
        assert_eq!(changes["changes"], json!([]));
        assert_eq!(changes["more"], false);
        assert_eq!(changes["next_after"], changes["snapshot_sequence"]);
        let page = generated_page(client, &json!({"conversation_id":"c","read_model":true}))?;
        assert_eq!(page["schema"], crate::typed_read_model::READ_MODEL_SCHEMA);
        assert_eq!(page["messages"], json!([]));
        assert!(page["next_before"].is_null());
        let bare = generated_page(client, &json!({"conversation_id":"c"}))?;
        assert!(bare.get("schema").is_none(), "bare generated page keeps its existing shape");
        drop(fixture);
        Ok(())
    }

    #[tokio::test]
    async fn readonly_group_methods_route_to_account_readers_while_history_and_mutations_stay_on_actor()
    -> Result<(), Box<dyn std::error::Error>> {
        for name in [
            "group.list",
            "group.history",
            "group.info",
            "group.members",
            "group.invite.list",
            "group.join.pending",
            "group.bans.list",
        ] {
            assert!(is_reader_request(name), "{name} must route to AccountReaders");
            assert!(waits_for_startup_restore(name), "{name} must wait for startup restore");
        }
        // Negative controls: mutating and avatar-blob group methods stay off AccountReaders.
        for non_reader in ["group.avatar.get", "group.send", "group.mark_read"] {
            assert!(!is_reader_request(non_reader), "{non_reader} must stay on Actor");
        }

        let own = Box::pin(crate::client::native_test_support::Fixture::new("group-reader-route"))
            .await?;
        let own_root = own.manifest.principal_commitment.clone();
        let reference = own.client.owned_device_identity()?;
        let root_dir = own.root.0.clone();
        let account = LocalBusAccountState::disconnected(own.client, own.config, own_root.clone());
        let state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::default(),
            config: LocalBusConfig::new(root_dir.join("bus.sock"), &root_dir),
            accounts: BTreeMap::from([("group-reader-route".into(), account)]),
            active_account_id: None,
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };
        let account_ref = state.accounts.get("group-reader-route").ok_or("missing account")?;
        let db = account_ref.client.account_db()?;
        let readers = AccountReaders::start(db, Some(reference.clone()))?;
        readers.set_account_view(&state, "group-reader-route")?;

        let list = readers
            .request(LocalBusFrame::request(
                "g-list",
                Some("group-reader-route".into()),
                "group",
                "group.list",
                json!({}),
            ))
            .await?;
        assert_eq!(list["groups"], json!([]));
        let pending = readers
            .request(LocalBusFrame::request(
                "g-pending",
                Some("group-reader-route".into()),
                "group",
                "group.join.pending",
                json!({}),
            ))
            .await?;
        assert_eq!(pending["requests"], json!([]));

        // Negative control 1: unknown group.info returns normalized "not_member" refusal on Reader.
        let unknown_gid = ramflux_protocol::encode_base64url([5_u8; 32]);
        let refused = readers
            .request(LocalBusFrame::request(
                "g-info-missing",
                Some("group-reader-route".into()),
                "group",
                "group.info",
                json!({ "group_id": unknown_gid }),
            ))
            .await;
        assert!(
            matches!(&refused, Err(SdkError::LocalBusRefused { code, .. }) if code == "not_member"),
            "missing group.info on Reader must normalize to not_member, got {refused:?}"
        );

        // Negative control 2: revoked host branch marker fences AccountReaders group.list with credential_rejected.
        crate::custody::agent_creation::note_host_branch_revoked(
            &root_dir,
            "group-reader-route",
            reference.device_id(),
            1,
            &own_root,
            1,
        )?;
        let revoked_res = readers
            .request(LocalBusFrame::request(
                "g-list-revoked",
                Some("group-reader-route".into()),
                "group",
                "group.list",
                json!({}),
            ))
            .await;
        assert!(
            matches!(
                &revoked_res,
                Err(SdkError::LocalBusRefused { code, .. }) if code == "credential_rejected"
            ),
            "revoked branch must fence AccountReaders group.list, got {revoked_res:?}"
        );

        readers.stop().await;
        drop(state);
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn blocking_import_io_pool_never_starves_sqlite_readers_or_group_history()
    -> Result<(), Box<dyn std::error::Error>> {
        let own = Box::pin(crate::client::native_test_support::Fixture::new("import-io-isolation"))
            .await?;
        let own_root = own.manifest.principal_commitment.clone();
        let reference = own.client.owned_device_identity()?;
        let root_dir = own.root.0.clone();
        let account = LocalBusAccountState::disconnected(own.client, own.config, own_root);
        let state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::default(),
            config: LocalBusConfig::new(root_dir.join("bus.sock"), &root_dir),
            accounts: BTreeMap::from([("import-io-isolation".into(), account)]),
            active_account_id: None,
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };
        let account_ref = state.accounts.get("import-io-isolation").ok_or("missing account")?;
        let db = account_ref.client.account_db()?;
        let readers = AccountReaders::start(db, Some(reference))?;
        readers.set_account_view(&state, "import-io-isolation")?;

        // Hold both threads of the dedicated import-I/O pool.
        let mut releases = Vec::new();
        for worker in &readers.import_senders {
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            worker.try_send(ReadCommand::Hold { entered: entered_tx, release: release_rx })?;
            entered_rx.recv()?;
            releases.push(release_tx);
        }

        // Negative control: saturating all 128 queued slots on import_senders rejects the 129th
        // attachment.import.read with BackpressureRejected, proving import I/O uses import_senders.
        let mut held_import_replies = Vec::new();
        for idx in 0..128 {
            let (tx, rx) = oneshot::channel();
            readers.enqueue_import(ReadCommand::Request(
                Box::new(LocalBusFrame::request(
                    format!("imp-{idx}"),
                    Some("import-io-isolation".into()),
                    "attachment",
                    "attachment.import.read",
                    json!({}),
                )),
                tx,
            ))?;
            held_import_replies.push(rx);
        }
        let overflow = readers
            .request(LocalBusFrame::request(
                "imp-overflow",
                Some("import-io-isolation".into()),
                "attachment",
                "attachment.import.export",
                json!({}),
            ))
            .await;
        assert!(
            matches!(
                overflow,
                Err(SdkError::Transport(
                    ramflux_transport::TransportError::BackpressureRejected { .. }
                ))
            ),
            "import_senders overflow must reject with BackpressureRejected, got {overflow:?}"
        );

        // Positive control: while import_senders is 100% blocked and full, message.read and
        // group.history on AccountReaders complete immediately.
        let page = readers
            .request(LocalBusFrame::request(
                "msg-fast",
                Some("import-io-isolation".into()),
                "message",
                "message.read",
                json!({ "conversation_id": "conv-1", "limit": 10 }),
            ))
            .await?;
        assert_eq!(page["messages"], json!([]));

        let unknown_gid = ramflux_protocol::encode_base64url([9_u8; 32]);
        let history_res = readers
            .request(LocalBusFrame::request(
                "grp-hist-fast",
                Some("import-io-isolation".into()),
                "group",
                "group.history",
                json!({ "group_id": unknown_gid, "limit": 20 }),
            ))
            .await;
        assert!(
            matches!(&history_res, Err(SdkError::LocalBusRefused { code, .. }) if code == "not_member"),
            "group.history must execute on SQLite reader pool while import I/O is blocked, got {history_res:?}"
        );

        drop(held_import_replies);
        for release in releases {
            let _ = release.send(());
        }
        readers.stop().await;
        drop(state);
        Ok(())
    }
}
