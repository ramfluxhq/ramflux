// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Process routing owns handles, never account business state or an I/O-spanning lock.

use super::actor::{AccountActor, AccountCommand, ActorResponse};
use super::events::EventBatch;
use crate::prelude::*;
use std::cell::RefCell;
use std::sync::Arc;
use tokio::sync::oneshot;

/// Upper bound for the push-route clear that `account.remove_local` sends before erasing.
const REMOVE_PUSH_CLEAR_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

#[path = "supervisor_account_delete.rs"]
mod account_delete;
pub(super) use account_delete::home_node_timeout;
#[path = "supervisor_agent_group.rs"]
mod agent_group;
#[path = "supervisor_agent_host.rs"]
mod agent_host;
#[path = "supervisor_app_lifecycle.rs"]
mod app_lifecycle;
#[path = "supervisor_app_lock.rs"]
mod app_lock;
#[path = "supervisor_device_unlock.rs"]
mod device_unlock;
#[path = "supervisor_session.rs"]
mod session;
#[path = "supervisor_shutdown.rs"]
mod shutdown;

/// Pre-native account manifests live here. The daemon never reads them.
const IGNORED_LEGACY_ACCOUNTS_DIR: &str = "local_bus_accounts";

#[derive(Clone)]
enum RestoreState {
    // Removing or replacing this state wakes reads waiting for startup unlock.
    Pending(watch::Sender<()>),
}

pub(super) struct Supervisor {
    pub(super) config: LocalBusConfig,
    pub(crate) app_fences: Arc<super::app_lock_fence::Fences>,
    pub(super) controls: RefCell<BTreeMap<u64, super::outbound::LocalBusOutbound>>,
    pub(super) control_accounts: RefCell<BTreeMap<u64, BTreeSet<String>>>,
    session_generations: RefCell<BTreeMap<String, u64>>,
    pub(super) app_control: tokio::sync::Mutex<()>,
    app_timer: RefCell<Option<tokio::task::JoinHandle<()>>>,
    app_timer_wake: Arc<tokio::sync::Notify>,
    pub(super) root_lease: RefCell<Option<Arc<super::data_root_lock::DataRootLock>>>,
    owner: RefCell<std::rc::Weak<Supervisor>>,
    pub(super) index: AccountIndex,
    pub(super) nodes: RefCell<crate::node::NodeStore>,
    pub(super) node_actor: AccountActor,
    pub(super) backup_jobs: super::backup_jobs::BackupJobs,
    pub(super) daemon_attended: RefCell<BTreeSet<u64>>,
    pub(super) installing: RefCell<BTreeSet<String>>,
    pub(super) deleting_accounts: RefCell<BTreeSet<String>>,
    backup_expiry: RefCell<Option<tokio::task::JoinHandle<()>>>,
    agent_repairs: RefCell<Option<tokio::task::JoinHandle<()>>>,
    pub(super) accounts: RefCell<BTreeMap<String, AccountActor>>,
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    agent_hosts: RefCell<crate::prx_host::participant::Participants>,
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    agent_host_settings: RefCell<Option<crate::prx_host::participant::Settings>>,
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    host_authority_caches: RefCell<BTreeMap<String, crate::custody::PublicAuthorityCache>>,
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    agent_host_control: tokio::sync::Mutex<()>,
    restore_states: RefCell<BTreeMap<String, RestoreState>>,
    subscribers: Rc<RefCell<BTreeMap<u64, LocalBusSubscriber>>>,
    events: mpsc::Sender<EventBatch>,
    event_receiver: RefCell<Option<mpsc::Receiver<EventBatch>>>,
    event_task: RefCell<Option<tokio::task::JoinHandle<()>>>,
    streams: RefCell<BTreeMap<u64, tokio::task::JoinHandle<()>>>,
    pub(super) stream_accounts: RefCell<BTreeMap<u64, Option<String>>>,
    attended: RefCell<BTreeMap<u64, String>>,
    stop_requested: watch::Sender<bool>,
    stop_response: watch::Sender<bool>,
    connections_closing: watch::Sender<bool>,
    stop_owner: RefCell<Option<(u64, String)>>,
    pub(super) lifecycle_tasks: RefCell<tokio::task::JoinSet<()>>,
    pub(super) lifecycle_changed: tokio::sync::Notify,
    lifecycle_registry: super::lifecycle_registry::Registry,
    shutdown_report: tokio::sync::OnceCell<shutdown::ShutdownReport>,
    shutdown_started: std::cell::Cell<bool>,
    shutdown_done: watch::Sender<bool>,
    stop_watch: shutdown::StopWatch,
}

pub(super) enum OpenJournal {
    Unavailable,
    Resync,
    Ready(Box<super::subscription::JournalFollow>),
}

impl Supervisor {
    pub(super) fn new(mut config: LocalBusConfig) -> Result<Rc<Self>, SdkError> {
        if config.pairing.is_none() {
            config.pairing = Some(crate::custody::pairing::PairingConfig::from_env()?);
        }
        let nodes = crate::node::NodeStore::load(&config.data_root, &config.builtin_nodes)?;
        let (stop_requested, _) = watch::channel(false);
        let (stop_response, _) = watch::channel(false);
        let (connections_closing, _) = watch::channel(false);
        let (events, event_receiver) = mpsc::channel::<EventBatch>(64);
        let index = AccountIndex::open(&config.data_root)?;
        let app_fences = super::app_lock_fence::Fences::for_root(&config.data_root)?;
        for id in index.known_account_ids()? {
            app_fences.initialize(&id, &index.app_lock_policy(&id)?)?;
        }
        let node_actor = AccountActor::start(
            String::new(),
            config.clone(),
            nodes.clone(),
            index.clone(),
            events.clone(),
        )?;
        let supervisor = Rc::new(Self {
            root_lease: RefCell::new(None),
            owner: RefCell::new(std::rc::Weak::new()),
            backup_jobs: super::backup_jobs::BackupJobs::new(&config.data_root, index.clone())?,
            daemon_attended: RefCell::new(BTreeSet::default()),
            installing: RefCell::new(BTreeSet::default()),
            deleting_accounts: RefCell::new(BTreeSet::default()),
            backup_expiry: RefCell::new(None),
            agent_repairs: RefCell::new(None),
            #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
            agent_host_settings: RefCell::new(config.agent_host.clone()),
            #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
            host_authority_caches: RefCell::new(BTreeMap::new()),
            #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
            agent_hosts: RefCell::new(crate::prx_host::participant::Participants::default()),
            #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
            agent_host_control: tokio::sync::Mutex::new(()),
            config,
            app_fences,
            controls: RefCell::new(BTreeMap::new()),
            control_accounts: RefCell::new(BTreeMap::new()),
            session_generations: RefCell::new(BTreeMap::new()),
            app_control: tokio::sync::Mutex::new(()),
            app_timer: RefCell::new(None),
            app_timer_wake: Arc::new(tokio::sync::Notify::new()),
            index,
            stop_requested,
            stop_response,
            connections_closing,
            stop_owner: RefCell::new(None),
            lifecycle_tasks: RefCell::new(tokio::task::JoinSet::new()),
            lifecycle_changed: tokio::sync::Notify::new(),
            lifecycle_registry: super::lifecycle_registry::Registry::default(),
            shutdown_report: tokio::sync::OnceCell::new(),
            shutdown_started: std::cell::Cell::new(false),
            shutdown_done: watch::channel(false).0,
            stop_watch: shutdown::StopWatch::new(),
            events,
            event_receiver: RefCell::new(Some(event_receiver)),
            event_task: RefCell::new(None),
            nodes: RefCell::new(nodes),
            node_actor,
            accounts: RefCell::new(BTreeMap::new()),
            restore_states: RefCell::new(BTreeMap::new()),
            subscribers: Rc::new(RefCell::new(BTreeMap::new())),
            streams: RefCell::new(BTreeMap::new()),
            stream_accounts: RefCell::new(BTreeMap::new()),
            attended: RefCell::new(BTreeMap::new()),
        });
        *supervisor.owner.borrow_mut() = Rc::downgrade(&supervisor);
        Ok(supervisor)
    }

    pub(super) fn search_actor(&self, id: &str) -> Result<AccountActor, SdkError> {
        self.require_restore_ready(id, false)?;
        if self.installing.borrow().contains(id) {
            return Err(crate::search::SearchError::IndexUnavailable.into());
        }
        self.accounts
            .borrow()
            .get(id)
            .filter(|actor| actor.is_open())
            .cloned()
            .ok_or_else(|| crate::search::SearchError::AccountLocked.into())
    }
    pub(super) fn search_actors(&self) -> Vec<AccountActor> {
        self.accounts.borrow().values().cloned().collect()
    }
    /// Client capabilities of one named node. A node that is not in the store refuses with
    /// `NoNodeSelected`; a default node is never substituted.
    pub(super) fn node_capabilities(&self, node_id: &str) -> Result<Vec<String>, SdkError> {
        self.nodes
            .borrow()
            .profiles
            .get(node_id)
            .map(|profile| profile.client_capabilities.clone())
            .ok_or(SdkError::NoNodeSelected)
    }
    /// The stored profile of one named node, for the proof path of a paused agent (stage E0).
    pub(super) fn node_profile(&self, node_id: &str) -> Result<crate::NodeProfile, SdkError> {
        self.nodes.borrow().profiles.get(node_id).cloned().ok_or(SdkError::NoNodeSelected)
    }
    pub(super) fn account_is_open(&self, id: &str) -> bool {
        self.accounts.borrow().get(id).is_some_and(AccountActor::is_open)
    }

    #[cfg(test)]
    pub(super) fn install_test_actor(&self, id: String, actor: AccountActor) {
        assert!(self.accounts.borrow_mut().insert(id, actor).is_none());
    }

    #[cfg(test)]
    pub(super) fn from_initializers(
        config: &LocalBusConfig,
        accounts: Vec<(String, super::actor::AccountInitializer)>,
        active: Option<String>,
    ) -> Result<Rc<Self>, SdkError> {
        let supervisor = Self::new(config.clone())?;
        for (id, initialize) in accounts {
            let actor = AccountActor::start_loaded(
                id.clone(),
                config.clone(),
                supervisor.nodes.borrow().clone(),
                supervisor.index.clone(),
                supervisor.events.clone(),
                Some(initialize),
            )?;
            supervisor.accounts.borrow_mut().insert(id, actor);
        }
        if let Some(active) = active {
            supervisor.index.set_active_account(&active)?;
        }
        Ok(supervisor)
    }

    /// Native custody accounts to reopen. Any other id in the index or in the old
    /// manifest directory is an unsupported pre-native account: it is reported
    /// once with its id only, never parsed, listed or deleted.
    fn hydrate_paths(&self) -> Result<Vec<String>, SdkError> {
        let mut ids = self.index.known_account_ids()?;
        let directory = self.config.data_root.join(IGNORED_LEGACY_ACCOUNTS_DIR);
        if directory.is_dir() {
            for entry in std::fs::read_dir(&directory)? {
                let entry = entry?;
                let path = entry.path();
                if entry.file_type()?.is_file()
                    && path.extension().and_then(std::ffi::OsStr::to_str) == Some("json")
                    && let Some(id) = path.file_stem().and_then(std::ffi::OsStr::to_str)
                {
                    ids.push(id.to_owned());
                }
            }
        }
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    pub(super) fn hydrate(
        self: &Rc<Self>,
        tasks: &mut tokio::task::JoinSet<()>,
    ) -> Result<(), SdkError> {
        self.reconcile_app_lock_wraps();
        self.start_app_timer();
        for account_id in self.hydrate_paths()? {
            if crate::custody::account_exists(&self.config.data_root, &account_id)? {
                if let Err(error) = self.hydrate_native(account_id, tasks) {
                    tracing::warn!(%error, "native account reopen was not scheduled");
                }
                continue;
            }
            if self.index.account(&account_id).is_ok_and(|row| row.account_state == "removed") {
                continue;
            }
            tracing::warn!(
                %account_id,
                reason_code = "legacy_account_ignored",
                "account is not a native custody account and is ignored"
            );
        }
        Ok(())
    }

    pub(super) async fn request(
        &self,
        request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        let access = if self.app_fences.open_for(&request.method, request.account_id.as_deref())? {
            None
        } else {
            Some(self.app_fences.for_method(&request.method, request.account_id.as_deref())?)
        };
        if let Some(access) = &access {
            access.check()?;
        }
        let attachment = (!super::app_lock_fence::redacted_view(&request.method))
            .then(|| request.account_id.clone())
            .flatten();
        if let Some(account) = &attachment {
            self.attach_app_control(connection.connection_id, account);
        }
        let mut result = Box::pin(self.request_inner(request, connection)).await;
        if let Some(access) = access
            && access.check().is_err()
        {
            if let Ok(response) = &mut result {
                super::secrets::wipe(&mut response.body);
                for event in &mut response.events {
                    super::secrets::wipe(&mut event.body);
                }
            }
            return Err(super::app_lock_fence::locked());
        }
        if result.is_ok()
            && let Some(account) = attachment
        {
            self.attach_app_control(connection.connection_id, &account);
        }
        result
    }
    async fn request_inner(
        &self,
        mut request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        self.ensure_request_allowed(&request)?;
        self.refuse_if_desktop_l1_request(&mut request)?;
        self.admit_app_access(&request)?;
        if request.method == "stream.read" {
            let allowed = self.authorize_backup(request.account_id.as_deref(), connection).is_ok();
            if let Some(fields) = request.body.as_object_mut() {
                fields.insert("backup_jobs_authorized".into(), serde_json::json!(allowed));
            }
        }
        if crate::search::capability::is_method(&request.method) {
            match crate::search::capability::guard(&request.method) {
                Ok(Some(body)) => {
                    super::secrets::wipe(&mut request.body);
                    return Ok(reply(body));
                }
                Err(error) => {
                    super::secrets::wipe(&mut request.body);
                    return Err(error);
                }
                Ok(None) => return Box::pin(self.search_request(request, connection)).await,
            }
        }
        let credential_call =
            super::credentials::call(&self.config.data_root, &request, connection)?;
        if matches!(request.method.as_str(), "account.lock" | "account.sign_out") {
            crate::custody::pairing::private_credential::cancel_call(
                &self.config.data_root,
                request_account_id(&request)?,
            )?;
        }
        if request.method == "account.unlock"
            && let Some(call) = &credential_call
        {
            let _app_control = self.app_control_guard(&request.method).await;
            self.ensure_request_allowed(&request)?;
            self.expire_app_deadlines().await?;
            return self.private_unlock(&request, call, connection.credential_prompts).await;
        }
        // Authentication and lock effects must run again; a receipt from a previous
        // unlocked epoch cannot authorize a new unlock or acknowledge a later lock.
        if matches!(request.method.as_str(), "account.unlock" | "account.lock" | "account.sign_out")
            && self.index.app_lock_policy(request_account_id(&request)?)?.enabled
        {
            return Box::pin(self.route(request, connection)).await;
        }
        if !super::lifecycle::handles(&request.method) {
            return Box::pin(self.route(request, connection)).await;
        }
        let keyed = request.operation_id.is_some()
            || request.body.get("idempotency_key").and_then(serde_json::Value::as_str).is_some();
        if !keyed {
            return Box::pin(self.lifecycle_request(request, connection, None)).await;
        }
        self.ensure_request_allowed(&request)?;
        let owner = self
            .owner
            .borrow()
            .upgrade()
            .ok_or_else(|| SdkError::LocalBus("supervisor is stopping".to_owned()))?;
        let receipt = super::lifecycle::fingerprint(self.config.data_root.clone(), &request)
            .await?
            .ok_or_else(|| SdkError::LocalBus("missing lifecycle key".into()))?;
        #[cfg(test)]
        if let Some(barrier) =
            self.config.lifecycle_gate.as_ref().and_then(|gate| gate.fingerprint_barrier.as_ref())
        {
            barrier.wait().await;
        }
        // Fingerprinting can yield; admission must be checked again before atomic ownership.
        self.ensure_request_allowed(&request)?;
        let (guard, receive) = match self.lifecycle_registry.admit(&receipt)? {
            super::lifecycle_registry::Admission::Join(receive) => {
                #[cfg(test)]
                if let Some(gate) = &self.config.lifecycle_gate {
                    gate.joined.notify_one();
                }
                let response = super::lifecycle_registry::wait(receive).await?;
                return Ok(reply(response.body));
            }
            super::lifecycle_registry::Admission::Own(guard, receive) => (guard, receive),
        };
        let connection = connection.clone();
        {
            let mut tasks = self.lifecycle_tasks.borrow_mut();
            while tasks.try_join_next().is_some() {}
            tasks.spawn_local(super::command_admission::RETAIN_COMPLETION.scope((), async move {
                let lease = owner.root_lease.borrow().clone();
                let result = super::lifecycle::ROOT_LEASE
                    .scope(lease, owner.lifecycle_request(request, &connection, Some(receipt)))
                    .await;
                guard.complete(result);
            }));
        }
        self.lifecycle_changed.notify_one();
        super::lifecycle_registry::wait(receive).await
    }

    async fn private_unlock(
        &self,
        request: &LocalBusFrame,
        call: &crate::custody::pairing::private_credential::PrivateCredentialCall,
        prompts: bool,
    ) -> Result<ActorResponse, SdkError> {
        self.ensure_request_allowed(request)?;
        if request.body.as_object().is_none_or(|body| !body.is_empty()) {
            return Err(SdkError::CustodySetupInvalid);
        }
        let id = request_account_id(request)?.to_owned();
        // AGENT-IDENTITY-01 E0 unlock guard (decision r21): the credential unlock of a paused agent
        // is refused before the provider is asked for the passphrase.
        self.refuse_unusable_agent(&id)?;
        self.require_restore_ready(&id, true)?;
        if let Some(result) = self.open_device_unlock(&id).await? {
            return Ok(reply(serde_json::to_value(result)?));
        }
        if self.silently_unlockable(&id)? {
            let result = self.unlock_native_silently(&id).await?;
            self.restore_states.borrow_mut().remove(&id);
            self.set_active(&id).await?;
            self.emit_session_changed(
                &id,
                super::session_event::SessionState::Unlocked,
                super::session_event::SessionReason::Unlock,
            );
            return Ok(reply(serde_json::to_value(result)?));
        }
        // Without a registered callback the in-process carrier cannot answer
        // `device.credential.request`. Sending it makes the C ABI reader tear the worker down.
        // A device wrap already returned above, so cold open and resume stay prompt-free.
        if !prompts && !self.credential_callback_registered() {
            return Err(code_required());
        }
        self.prompted_unlock(call, &id).await
    }

    fn credential_callback_registered(&self) -> bool {
        self.config.credential_callback.load(std::sync::atomic::Ordering::Acquire)
    }
}

fn code_required() -> SdkError {
    SdkError::LocalBusRefused {
        code: "AuthFailed".into(),
        message: "account code is required".into(),
        body: Box::new(serde_json::Value::Null),
    }
}

impl Supervisor {
    async fn open_device_unlock(
        &self,
        id: &str,
    ) -> Result<Option<crate::LocalBusCreatedAccount>, SdkError> {
        let Some(actor) = self.accounts.borrow().get(id).cloned() else {
            return Ok(None);
        };
        if !actor.is_open() {
            return Ok(None);
        }
        let result =
            actor.unlock_native(super::native_account::NativeUnlockSecret::Device, None).await?;
        self.restore_states.borrow_mut().remove(id);
        self.set_active(id).await?;
        self.set_unlocked(id, true).await?;
        self.advance_after_unlock(id).await;
        Ok(Some(result))
    }

    async fn prompted_unlock(
        &self,
        call: &crate::custody::pairing::private_credential::PrivateCredentialCall,
        id: &str,
    ) -> Result<ActorResponse, SdkError> {
        let secret =
            super::credentials::unlock_secret(self.config.data_root.clone(), id.to_owned()).await?;
        call.require_live()?;
        let (actor, started) = self.actor_for_unlock(id)?;
        let result = actor
            .unlock_native(super::native_account::NativeUnlockSecret::Code(secret), None)
            .await;
        let result = self.discard_on_failure(id, &actor, started, result).await?;
        self.restore_states.borrow_mut().remove(id);
        self.set_active(id).await?;
        self.set_unlocked(id, true).await?;
        self.advance_after_unlock(id).await;
        self.app_unlocked(id)?;
        self.emit_session_changed(
            id,
            super::session_event::SessionState::Unlocked,
            super::session_event::SessionReason::Unlock,
        );
        Ok(reply(serde_json::to_value(result)?))
    }

    async fn lifecycle_request(
        &self,
        mut request: LocalBusFrame,
        connection: &LocalBusConnectionState,
        prepared: Option<super::lifecycle::Receipt>,
    ) -> Result<ActorResponse, SdkError> {
        if let Some(body) = super::custody_setup::guard_account(&self.config.data_root, &request)? {
            return Ok(reply(body));
        }
        let receipt = if let Some(prepared) = prepared {
            super::lifecycle::reserve_fingerprint(
                self.index.clone(),
                Some(prepared),
                Some(&request.method),
            )
            .await?
        } else {
            super::lifecycle::reserve(self.index.clone(), self.config.data_root.clone(), &request)
                .await?
        };
        if let Some(body) = receipt.as_ref().and_then(|receipt| receipt.cached.clone()) {
            return Ok(reply(body));
        }
        if receipt.is_some() {
            request.operation_id = None;
            if let Some(body) = request.body.as_object_mut() {
                body.remove("idempotency_key");
            }
        }
        let result = self.route(request, connection).await;
        if let (Some(receipt), Ok(response)) = (receipt, &result) {
            #[cfg(test)]
            if let Some(gate) = &self.config.lifecycle_gate
                && gate.before_receipt
            {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
            super::lifecycle::complete(self.index.clone(), receipt, response.body.clone()).await?;
            #[cfg(test)]
            if let Some(gate) = &self.config.lifecycle_gate {
                gate.completed.notify_one();
            }
        }
        result
    }

    fn ensure_request_allowed(&self, request: &LocalBusFrame) -> Result<(), SdkError> {
        if *self.stop_requested.borrow() && request.method != "daemon.stop" {
            return Err(SdkError::LocalBus("daemon is stopping".to_owned()));
        }
        if request.kind != LocalBusFrameKind::Request {
            return Err(SdkError::LocalBus("expected request frame".to_owned()));
        }
        Ok(())
    }
    #[allow(clippy::too_many_lines)]
    async fn route(
        &self,
        request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        // Transfer control runs before admission and the app-control guard, so it answers while a
        // send holds the account actor. It needs only the unlocked account.
        if matches!(
            request.method.as_str(),
            "attachment.transfer.pause" | "attachment.transfer.resume"
        ) {
            let id = request_account_id(&request)?.to_owned();
            if !self.accounts.borrow().contains_key(&id) {
                return Err(self.account_unavailable(&id));
            }
            return Ok(reply(crate::attachment_send::transfer_body(&request)?));
        }
        self.start_event_router();
        self.ensure_request_allowed(&request)?;
        // Serialize effects in their execution owner, never lifecycle receipt waiters.
        // Retries must reach conflict detection and shutdown must close admission promptly.
        let app_control = self.app_control_guard(&request.method).await;
        self.ensure_request_allowed(&request)?;
        if app_control.is_some() {
            self.expire_app_deadlines().await?;
        }
        self.admit_app_access(&request)?;
        if let Some(body) = super::custody_setup::guard_account(&self.config.data_root, &request)? {
            return Ok(reply(body));
        }
        if super::media::video::handles(&request.method) {
            return self.video_request(&request);
        }
        if super::dispatch::call::call_transport::is_pump(&request.method) {
            return self.pcm_request(&request).await;
        }
        if crate::backup::BACKUP_JOB_METHODS.contains(&request.method.as_str()) {
            return self.backup_request(request, connection).await;
        }
        match request.method.as_str() {
            "agent.group.join" | "agent.group.leave" => {
                return self.agent_group_change(request, connection).await;
            }
            "agent.turn.stop" => {
                return self.agent_turn_stop(request, connection).await;
            }
            "account.list" => {
                return self.account_list(request.account_id.as_deref()).await;
            }
            "account.switch" => return self.switch_account(request).await,
            "diag.export" => return self.diag_export(&request),
            "diag.snapshot" => {
                return Ok(reply(crate::diag::export::snapshot(&self.config.data_root)));
            }
            "voice.asr_models.status" | "voice.asr_models.clear" => {
                return Ok(reply(crate::client::voice_transcript::dispatch_asr_models_request(
                    &request.method,
                    &request.body,
                    &self.config.data_root,
                )?));
            }
            "daemon.status" => {
                return Ok(reply(
                    serde_json::json!({"accounts": self.accounts.borrow().values().filter(|actor| actor.is_open()).count(), "socket_path": self.config.socket_path, "born_v3_creation":true, "call_video_transport": self.config.media_control.is_some(), "schema_generation": ramflux_protocol::schema_profile::ACTIVE_STORAGE_GENERATION, "agent_hosts": self.agent_host_status()}),
                ));
            }
            "daemon.stop" => {
                if self.stop_owner.borrow().is_none() {
                    *self.stop_owner.borrow_mut() =
                        Some((connection.connection_id, request.request_id.clone()));
                    self.stop_requested.send_replace(true);
                }
                return Ok(reply(self.stop_reply_body().await?));
            }
            "account.export_agent_credentials" => {
                return self.export_agent_credentials(&request, connection).await;
            }
            "account.remove_local" => return self.remove_local(request).await,
            "account.delete" | "account.delete_with_recovery" | "device.unlink_self" => {
                return Box::pin(self.route_delete_or_unlink(request, connection)).await;
            }
            "account.app_lock.configure" => {
                return self.configure_app_lock(&request, connection).await;
            }
            "account.app_lock.lock" => {
                return self.lock_app_access(&request, connection).await;
            }
            "account.app_lock.state" => {
                return self.app_lock_state(&request, connection).await;
            }
            "account.app_lock.lifecycle" => {
                return self.app_lifecycle(&request, connection).await;
            }
            "network.changed" => return self.network_changed(&request),
            "device.pair.join_qr" => return self.join_qr_open(&request).await,
            "device.pair.join_qr.status" => return self.join_qr_status(&request).await,
            "device.pair.join_qr.cancel" => return self.join_qr_cancel(&request).await,
            _ => {}
        }
        if request.method.starts_with("node.")
            && (request.method != "node.probe" || request.account_id.is_none())
        {
            let mut cmd = command(request, connection);
            cmd.nodes = Some(self.nodes.borrow().clone());
            let mut response = self.node_actor.request(cmd).await?;
            if let Some(nodes) = response.nodes.take() {
                *self.nodes.borrow_mut() = nodes;
            }
            return Ok(response);
        }
        Box::pin(self.route_account(request, connection)).await
    }

    fn diag_export(&self, request: &LocalBusFrame) -> Result<ActorResponse, SdkError> {
        let since_ms = match request.body.get("since_ms") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_u64().ok_or_else(|| {
                SdkError::LocalBus("diag.export since_ms must be an unsigned integer".into())
            })?),
        };
        Ok(reply(crate::diag::export::export(&self.config.data_root, since_ms)))
    }

    async fn execute_voice_transcribe(
        &self,
        actor: &AccountActor,
        body: serde_json::Value,
    ) -> Result<ActorResponse, SdkError> {
        use crate::client::voice_transcript::{
            TranscribeCommitInput, TranscribePrepareOutcome, TranscribeProgressInput,
        };
        use crate::voice_asr::engine::run_or_join_transcribe_job;

        let outcome = super::command_admission::RETAIN_COMPLETION
            .scope((), actor.voice_transcribe_prepare(body))
            .await?;
        let prepared = match outcome {
            TranscribePrepareOutcome::Cached(cached) => return Ok(reply(cached)),
            TranscribePrepareOutcome::NeedInference(prepared) => prepared,
        };
        let scope = prepared.scope;
        let captured_cache = prepared.captured_cache;
        let progress_scope = scope.clone();
        let progress_actor = actor.clone();
        let result = run_or_join_transcribe_job(prepared.job, move |phase| {
            progress_actor.voice_transcribe_progress(TranscribeProgressInput {
                scope: progress_scope.clone(),
                phase,
            });
        })
        .await;
        let body = super::command_admission::RETAIN_COMPLETION
            .scope(
                (),
                actor.voice_transcribe_commit(TranscribeCommitInput {
                    scope,
                    result,
                    captured_cache,
                }),
            )
            .await?;
        Ok(reply(body))
    }

    fn video_request(&self, request: &LocalBusFrame) -> Result<ActorResponse, SdkError> {
        let id = request_account_id(request)?;
        if !self.accounts.borrow().get(id).is_some_and(AccountActor::is_open) {
            return Err(self.account_unavailable(id));
        }
        // The owner updates this shared gate synchronously; frame traffic never enters
        // its account mailbox, mutation receipts, database or journal.
        Ok(reply(super::media::video::dispatch(self.config.media_control.as_ref(), request)?))
    }

    fn network_changed(&self, request: &LocalBusFrame) -> Result<ActorResponse, SdkError> {
        let body = request.body.as_object().ok_or_else(|| {
            SdkError::LocalBus("network.changed body must be a JSON object".to_owned())
        })?;
        if body.keys().any(|key| !matches!(key.as_str(), "kind" | "network_label" | "networkLabel"))
        {
            return Err(SdkError::LocalBus("unknown network.changed field".to_owned()));
        }
        let kind = body
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| SdkError::LocalBus("invalid network.changed kind".to_owned()))?;
        let label_value = match (body.get("network_label"), body.get("networkLabel")) {
            (Some(_), Some(_)) => {
                return Err(SdkError::LocalBus("duplicate network_label field".to_owned()));
            }
            (Some(value), None) | (None, Some(value)) => Some(value),
            (None, None) => None,
        };
        let key = match label_value {
            None | Some(serde_json::Value::Null) => crate::NetworkKey::unknown(),
            Some(serde_json::Value::String(label)) if label.is_empty() => {
                crate::NetworkKey::unknown()
            }
            Some(serde_json::Value::String(label)) if label.len() > 256 => {
                return Err(SdkError::LocalBus("network_label exceeds 256 bytes".to_owned()));
            }
            Some(serde_json::Value::String(label)) => {
                crate::NetworkKey::from_host_label(label.as_bytes())
            }
            Some(_) => return Err(SdkError::LocalBus("network_label must be a string".to_owned())),
        };
        let change = match kind {
            "available" => crate::NetworkChangeKind::Available(key),
            "changed" => crate::NetworkChangeKind::Changed(key),
            "lost" => crate::NetworkChangeKind::Lost,
            _ => return Err(SdkError::LocalBus("invalid network.changed kind".to_owned())),
        };
        self.config.network_monitor.on_network_changed(change);
        let snap = self.config.network_monitor.snapshot();
        Ok(reply(serde_json::json!({ "generation": snap.generation })))
    }

    /// The voice pump never enters the account mailbox: it reads the gate the actor last
    /// published and moves PCM on the call's transport.
    async fn pcm_request(&self, request: &LocalBusFrame) -> Result<ActorResponse, SdkError> {
        let id = request_account_id(request)?;
        let actor = self.accounts.borrow().get(id).filter(|actor| actor.is_open()).cloned();
        let Some(actor) = actor else {
            return Err(self.account_unavailable(id));
        };
        let gate = actor.reader_pool()?.pcm_gate();
        Ok(reply(super::dispatch::call::call_transport::pump(&gate, request).await?))
    }

    async fn route_account(
        &self,
        request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        let id = account_actor_id(&request)?;
        if request.method == "account.unlock" {
            // AGENT-IDENTITY-01 E0 unlock guard (decision r21): a passphrase unlock of a paused agent
            // is refused before the account actor is started or any secret is read.
            self.refuse_unusable_agent(&id)?;
        }
        if self.installing.borrow().contains(&id) {
            return Err(super::backup_jobs::refusal("restore_install_in_progress"));
        }
        if super::readers::waits_for_startup_restore(&request.method) {
            self.wait_for_startup_restore(&id).await?;
        }
        let actor = self.accounts.borrow().get(&id).cloned();
        self.refuse_if_desktop_l1_transfer(&request.method, actor.is_none())?;
        if let Some(status) = self.locked_native_status(&request, &id).await? {
            return Ok(status);
        }
        if actor.is_none()
            && request.method == "account.sign_out"
            && crate::custody::account_exists(&self.config.data_root, &id)?
        {
            crate::mls::group::mark_forget_open_grants(&self.config.data_root, &id);
            super::pairing::home_node::clear_pending_home_node(&self.config.data_root, &id);
            self.clear_device_wrap(&id).await?;
            self.announce_settled_session(&request.method, &id, false, true);
            return Ok(reply(serde_json::json!({
                "local_account_id": id, "locked": true, "signed_out": true,
            })));
        }
        if request.method == "device.pair.join_qr.accept" {
            super::pairing::qr_rendezvous::adopt_slot_node(self, &request)?;
        }
        let creating = opens_account(&request.method);
        let creating_pairing = super::pairing::creates_recipient(&self.config, &request)?;
        self.require_restore_ready(&id, creating)?;
        let mut started = false;
        let actor = if let Some(actor) = actor {
            actor
        } else if creating || creating_pairing {
            #[cfg(test)]
            super::lifecycle::hold_before_creation(&self.config).await;
            let actor = AccountActor::start(
                id.clone(),
                self.config.clone(),
                self.nodes.borrow().clone(),
                self.index.clone(),
                self.events.clone(),
            )?;
            self.accounts.borrow_mut().insert(id.clone(), actor.clone());
            started = true;
            actor
        } else {
            return Err(self.account_unavailable(&id));
        };
        let method = request.method.clone();
        let prior_lock_effects = self.prepare_locking_account(&id, &method, &actor).await?;
        let requested = if method == "conversation.transcribe_voice" {
            self.execute_voice_transcribe(&actor, request.body.clone()).await
        } else {
            let mut request = command(request, connection);
            request.attended = self.attended.borrow().values().any(|account| account == &id);
            request.nodes = Some(self.nodes.borrow().clone());
            if super::publication_wait::carries_prepares(&request.request)
                || matches!(
                    request.request.method.as_str(),
                    "device.transfer.begin"
                        | "device.transfer.status"
                        | "device.pair.join"
                        | "device.pair.join_qr.accept"
                        | "device.transfer.join"
                )
            {
                // Source preparation and attended recipient input belong to the initiating
                // connection/account lifecycle, beyond the ordinary command deadline.
                super::command_admission::RETAIN_COMPLETION.scope((), actor.request(request)).await
            } else {
                actor.request(request).await
            }
        };
        let requested = if prior_lock_effects {
            requested.map_err(|error| match error {
                SdkError::AccountCommandBackpressure => {
                    super::command_admission::unavailable("account command deadline expired")
                }
                other => other,
            })
        } else {
            requested
        };
        self.settle_account_route(
            AccountRoute {
                method: &method,
                id: &id,
                actor: &actor,
                started,
                pairing: creating_pairing,
            },
            requested,
        )
        .await
    }

    async fn prepare_locking_account(
        &self,
        id: &str,
        method: &str,
        actor: &AccountActor,
    ) -> Result<bool, SdkError> {
        let signing_out = method == "account.sign_out";
        if !matches!(method, "account.lock" | "account.sign_out") {
            return Ok(false);
        }
        if self.index.app_lock_policy(id)?.enabled {
            self.close_locked_account(id, signing_out, actor.is_open())?;
            self.close_app_subscriptions(id);
            self.backup_jobs.app_lock_account(id).await?;
        }
        self.stop_agent_hosts_for(id).await?;
        Ok(true)
    }

    async fn switch_account(&self, request: LocalBusFrame) -> Result<ActorResponse, SdkError> {
        let id = request_account_id(&request)?.to_owned();
        self.require_restore_ready(&id, false)?;
        let opened = !self.accounts.borrow().contains_key(&id);
        if opened {
            // Switching never asks for the code: an account that was not explicitly
            // locked opens through its device wrap first.
            if !self.silently_unlockable(&id)? {
                return Err(self.account_unavailable(&id));
            }
            self.unlock_native_silently(&id).await?;
        }
        self.set_active(&id).await?;
        if opened {
            self.emit_session_changed(
                &id,
                super::session_event::SessionState::Unlocked,
                super::session_event::SessionReason::Switch,
            );
        }
        Ok(reply(serde_json::json!({"active_account_id": id})))
    }

    async fn settle_account_route(
        &self,
        route: AccountRoute<'_>,
        response: Result<ActorResponse, SdkError>,
    ) -> Result<ActorResponse, SdkError> {
        let AccountRoute { method, id, actor, started, pairing } = route;
        let creating = opens_account(method);
        let unlocking = method == "account.unlock";
        let locking = matches!(method, "account.lock" | "account.sign_out");
        let signing_out = method == "account.sign_out";
        let response = match response {
            Ok(mut response) => {
                if let Some(nodes) = response.nodes.take() {
                    *self.nodes.borrow_mut() = nodes;
                }
                if let Some(activity) = response.owner_copy.take() {
                    self.deliver_owner_copy(*activity).await?;
                }
                Ok(response)
            }
            Err(error) => {
                if unlocking
                    || creating
                    || (pairing
                        && crate::custody::pairing::work_signal(&self.config.data_root, id)
                            .is_none())
                {
                    self.discard_started_actor(id, actor, started).await;
                }
                Err(error)
            }
        };
        if creating && response.is_ok() {
            self.restore_states.borrow_mut().remove(id);
            self.set_active(id).await?;
            self.set_unlocked(id, true).await?;
        }
        if unlocking && response.is_ok() {
            self.advance_after_unlock(id).await;
            self.app_unlocked(id)?;
        }
        if locking && response.is_ok() {
            self.finish_account_lock(id, actor, signing_out).await?;
        }
        if locking && response.is_err() {
            self.allow_agent_hosts_for(id);
        }
        self.announce_settled_session(method, id, pairing, response.is_ok());
        response
    }

    /// Finish the successful explicit lock before acknowledging it or allowing another host.
    async fn finish_account_lock(
        &self,
        id: &str,
        actor: &AccountActor,
        signing_out: bool,
    ) -> Result<(), SdkError> {
        actor.stop().await?;
        self.set_unlocked(id, false).await?;
        self.clear_device_wrap(id).await?;
        if signing_out {
            super::pairing::home_node::clear_pending_home_node(&self.config.data_root, id);
        }
        self.accounts.borrow_mut().remove(id);
        self.subscribers.borrow_mut().retain(|_, subscriber| subscriber.account_id != id);
        self.attended.borrow_mut().retain(|_, account| account != id);
        if self.index.app_lock_policy(id)?.enabled {
            self.finish_hard_app_lock(id).await?;
        }
        Ok(())
    }

    fn announce_settled_session(&self, method: &str, id: &str, pairing: bool, succeeded: bool) {
        if !succeeded {
            return;
        }
        let open = self.accounts.borrow().get(id).is_some_and(AccountActor::is_open);
        if opens_account(method) && open {
            let reason = if method == "account.create" {
                super::session_event::SessionReason::Created
            } else {
                super::session_event::SessionReason::Unlock
            };
            self.emit_session_changed(id, super::session_event::SessionState::Unlocked, reason);
            return;
        }
        if matches!(method, "account.lock" | "account.sign_out") && !open {
            let reason = if method == "account.sign_out" {
                super::session_event::SessionReason::SignOut
            } else {
                super::session_event::SessionReason::Lock
            };
            self.emit_session_changed(id, super::session_event::SessionState::Locked, reason);
            return;
        }
        if pairing && open {
            self.emit_session_changed(
                id,
                super::session_event::SessionState::Unlocked,
                super::session_event::SessionReason::Created,
            );
        }
    }

    async fn locked_native_status(
        &self,
        request: &LocalBusFrame,
        id: &str,
    ) -> Result<Option<ActorResponse>, SdkError> {
        if request.method != "account.status"
            || self.accounts.borrow().get(id).is_some_and(AccountActor::is_open)
        {
            return Ok(None);
        }
        let root = self.config.data_root.clone();
        let id = id.to_owned();
        let index = self.index.clone();
        let mobile_allowed = crate::custody::mobile_primary_allowed(&self.config);
        let status = super::lifecycle::spawn_blocking(move || {
            if !crate::custody::account_exists(&root, &id)? {
                return Ok(None);
            }
            // Authority-only compatibility ceremonies have no installed account data.
            match index.load_wrapped_db_key(&id) {
                Ok(Some(_)) => {}
                Ok(None) | Err(ramflux_storage::StorageError::AccountNotFound(_)) => {
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
            super::native_account::locked_status_with_mobile(&root, &id, mobile_allowed).map(Some)
        })
        .await
        .map_err(|_| SdkError::CustodySetupInvalid)??;
        Ok(status.map(reply))
    }

    async fn export_agent_credentials(
        &self,
        request: &LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            account: String,
            path: PathBuf,
        }
        let owner = request_account_id(request)?.to_owned();
        if connection.attended_account_id.as_deref() != Some(&owner)
            || !self.accounts.borrow().get(&owner).is_some_and(AccountActor::is_open)
        {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        let input: Input = serde_json::from_value(request.body.clone())?;
        let root = self.config.data_root.clone();
        let vault = super::custody_setup::primary_provider(&self.config);
        let owner_for_export = owner.clone();
        let account_for_export = input.account.clone();
        let path_for_export = input.path.clone();
        super::lifecycle::spawn_blocking(move || {
            crate::custody::export_agent_credentials(
                &root,
                &owner_for_export,
                &account_for_export,
                &path_for_export,
                vault.as_ref(),
                super::custody_setup::now()?,
            )
        })
        .await
        .map_err(|error| {
            SdkError::LocalBus(format!("agent credential export failed: {error}"))
        })??;
        Ok(reply(serde_json::json!({
            "account": input.account,
            "path": input.path,
            "exported": true,
        })))
    }

    pub(super) async fn activate_created(
        &self,
        id: &str,
        home_node_id: Option<String>,
    ) -> Result<crate::LocalBusCreatedAccount, SdkError> {
        // Account creation already sealed the DB under the Argon2id code wrap and wrote the
        // device wrap in `seal_new_account_data`; opening through the device wrap avoids running
        // the 256 MiB KDF a second time and drops the passphrase right after persistence.
        self.activate_with_secret(
            id,
            super::native_account::NativeUnlockSecret::Device,
            home_node_id,
            super::session_event::SessionReason::Created,
        )
        .await
    }

    pub(super) async fn activate_native(
        &self,
        id: &str,
        passphrase: zeroize::Zeroizing<String>,
        home_node_id: Option<String>,
    ) -> Result<crate::LocalBusCreatedAccount, SdkError> {
        self.activate_opened(
            id,
            passphrase,
            home_node_id,
            super::session_event::SessionReason::Created,
        )
        .await
    }

    pub(in crate::bus) async fn activate_opened(
        &self,
        id: &str,
        passphrase: zeroize::Zeroizing<String>,
        home_node_id: Option<String>,
        reason: super::session_event::SessionReason,
    ) -> Result<crate::LocalBusCreatedAccount, SdkError> {
        self.activate_with_secret(
            id,
            super::native_account::NativeUnlockSecret::Code(passphrase),
            home_node_id,
            reason,
        )
        .await
    }

    async fn activate_with_secret(
        &self,
        id: &str,
        secret: super::native_account::NativeUnlockSecret,
        home_node_id: Option<String>,
        reason: super::session_event::SessionReason,
    ) -> Result<crate::LocalBusCreatedAccount, SdkError> {
        // Stage E0 (decision r20): an agent whose rebind is pending or committed is never
        // activated or unlocked; the rebind publication owns its connection.
        self.refuse_unusable_agent(id)?;
        self.start_event_router();
        let (actor, started) = self.actor_for_unlock(id)?;
        let result = actor.unlock_native(secret, home_node_id).await;
        let result = self.discard_on_failure(id, &actor, started, result).await?;
        self.set_active(id).await?;
        self.set_unlocked(id, true).await?;
        self.emit_session_changed(id, super::session_event::SessionState::Unlocked, reason);
        Ok(result)
    }

    async fn remove_local(&self, mut request: LocalBusFrame) -> Result<ActorResponse, SdkError> {
        let confirmed = super::account_local::confirm(&request);
        super::account_local::wipe_confirmation(&mut request.body);
        confirmed?;
        let id = request_account_id(&request)?.to_owned();
        let index = self.index.clone();
        let root = self.config.data_root.clone();
        let present = {
            let index = index.clone();
            let root = root.clone();
            let id = id.clone();
            super::lifecycle::spawn_blocking(move || {
                super::account_local::present(&index, &root, &id)
            })
            .await
            .map_err(|error| SdkError::LocalBus(format!("index reader failed: {error}")))??
        };
        if !present && !self.accounts.borrow().contains_key(&id) {
            return Err(super::account_local::missing());
        }
        let actor = self.accounts.borrow().get(&id).cloned();
        if let Some(actor) = actor {
            // Only an account that is open already holds its keys; a locked one is never opened
            // here, and then no network call is made.
            if actor.is_open() {
                let _ = actor.drop_group_routes().await;
                self.clear_push_route_for_remove(&id, &actor).await;
            }
            self.lock_account_session(&id).await?;
            self.clear_device_wrap(&id).await?;
        }
        self.cascade_wipe_owned_agents(&id).await?;
        let vault = super::custody_setup::primary_provider(&self.config);
        let removed = id.clone();
        super::lifecycle::spawn_blocking(move || {
            super::account_local::erase(&index, &root, vault.as_ref(), &removed)
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("account erase failed: {error}")))??;
        // The erased account no longer fences other accounts or global methods.
        self.app_fences.forget(&id)?;
        self.control_accounts.borrow_mut().values_mut().for_each(|accounts| {
            accounts.remove(&id);
        });
        self.emit_session_changed(
            &id,
            super::session_event::SessionState::Removed,
            super::session_event::SessionReason::Removed,
        );
        Ok(reply(serde_json::json!({"local_account_id": id, "removed": true})))
    }

    /// Asks the node to drop every push route of the account before it is erased. Best effort:
    /// a failure or the 5 s limit never blocks the erase; the node route then lapses at expiry.
    async fn clear_push_route_for_remove(&self, id: &str, actor: &AccountActor) {
        let (outbound, _receiver) = mpsc::channel(1);
        let connection = LocalBusConnectionState::new(0, outbound);
        let clear = LocalBusFrame::request(
            "remove-local-push-clear",
            Some(id.to_owned()),
            "device",
            "device.push_route.set",
            serde_json::json!({"registration": null}),
        );
        let outcome = tokio::time::timeout(
            REMOVE_PUSH_CLEAR_LIMIT,
            actor.request(command(clear, &connection)),
        )
        .await;
        match outcome {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                tracing::warn!(reason_code = "push_clear_failed", %error, "push route clear failed before erase");
            }
            Err(_) => {
                tracing::warn!(
                    reason_code = "push_clear_failed",
                    "push route clear timed out before erase"
                );
            }
        }
    }

    async fn account_list(&self, header_account: Option<&str>) -> Result<ActorResponse, SdkError> {
        let index = self.index.clone();
        let root = self.config.data_root.clone();
        let (active, mut known) = super::lifecycle::spawn_blocking(move || {
            super::account_local::known_rows(&index, &root)
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("index reader failed: {error}")))??;
        let open = self
            .accounts
            .borrow()
            .iter()
            .filter(|(_, actor)| actor.is_open())
            .map(|(id, actor)| (id.clone(), actor.networking_snapshot()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let open_ids = open.keys().cloned().collect::<Vec<_>>();
        super::account_local::include_open(&mut known, &open_ids);
        let active = active.filter(|id| open.contains_key(id));
        let restore_states = self.restore_states.borrow().clone();
        let mobile_allowed = crate::custody::mobile_primary_allowed(&self.config);
        for row in &mut known {
            if !mobile_allowed {
                crate::custody::AccountDeleteCapabilities::desktop().write_into(row);
            }
            let id = super::account_local::row_id(row).to_owned();
            let is_native =
                row.get("custody_v3_observed").and_then(serde_json::Value::as_bool) == Some(true);
            if is_native {
                let networking = row.get("state").cloned().unwrap_or(serde_json::Value::Null);
                if let Some(map) = row.as_object_mut() {
                    map.insert("networking".to_owned(), networking);
                }
            }
            if let Some(Some(snapshot)) = open.get(&id) {
                let live_state = serde_json::json!(snapshot.state);
                if row.get("networking") != Some(&live_state)
                    && let Some(map) = row.as_object_mut()
                {
                    map.insert("networking".to_owned(), live_state);
                    map.insert("networking_reason".to_owned(), serde_json::json!(snapshot.cause));
                    map.remove("networking_hint");
                }
                if snapshot
                    .cause
                    .as_ref()
                    .is_some_and(crate::AccountNetworkingReason::agent_retired)
                    && let Some(map) = row.as_object_mut()
                {
                    map.insert("local_device_authorized".to_owned(), serde_json::json!(false));
                    map.insert("networking_reason".to_owned(), serde_json::json!(snapshot.cause));
                    map.remove("networking_hint");
                }
            }
            if is_native {
                super::host_branch::overlay_status(row, &self.config.data_root, &id);
            }
            let state = match restore_states.get(&id) {
                Some(RestoreState::Pending(_)) => "restore_pending",
                None if open.contains_key(&id) => "unlocked",
                None => "locked",
            };
            if let Some(map) = row.as_object_mut() {
                map.insert("state".to_owned(), serde_json::Value::from(state));
            }
            super::account_local::attach_from_state(row);
        }
        let mut details = known;
        self.redact_app_accounts(&mut details, true, header_account)?;
        let mut accounts = super::account_local::picker(&details);
        self.redact_app_accounts(&mut accounts, false, header_account)?;
        Ok(reply(serde_json::json!({
            "accounts": accounts,
            "account_details": details,
            "active_account_id": active,
        })))
    }

    /// The registered actor for `id`, or a newly started one. The flag says this call started it.
    pub(super) fn actor_for_unlock(&self, id: &str) -> Result<(AccountActor, bool), SdkError> {
        if let Some(actor) = self.accounts.borrow().get(id).cloned() {
            return Ok((actor, false));
        }
        let actor = AccountActor::start(
            id.to_owned(),
            self.config.clone(),
            self.nodes.borrow().clone(),
            self.index.clone(),
            self.events.clone(),
        )?;
        self.accounts.borrow_mut().insert(id.to_owned(), actor.clone());
        Ok((actor, true))
    }

    /// Passes `result` through; on an error discards the actor this call started.
    pub(super) async fn discard_on_failure<T>(
        &self,
        id: &str,
        actor: &AccountActor,
        started: bool,
        result: Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        if result.is_err() {
            self.discard_started_actor(id, actor, started).await;
        }
        result
    }

    /// Removes `actor` from the account, subscriber and attended maps once it has been stopped.
    pub(super) fn forget_stopped_actor(&self, id: &str, actor: &AccountActor) {
        let mut accounts = self.accounts.borrow_mut();
        if accounts.get(id).is_some_and(|current| current.same(actor)) {
            accounts.remove(id);
        }
        drop(accounts);
        self.subscribers.borrow_mut().retain(|_, subscriber| subscriber.account_id != id);
        self.attended.borrow_mut().retain(|_, account| account != id);
    }

    /// Reclaims the shell of a failed unlock so the next attempt starts a fresh actor. Only an
    /// actor this call started, still the registered entry and not open, is touched; the checks
    /// and the removal run with no await between them. A concurrent waiter that joined the
    /// discarded actor gets the retryable `account actor stopped` error with no attempt counted.
    pub(super) async fn discard_started_actor(
        &self,
        id: &str,
        actor: &AccountActor,
        started: bool,
    ) {
        if !started || actor.is_open() {
            return;
        }
        {
            let mut accounts = self.accounts.borrow_mut();
            if !accounts.get(id).is_some_and(|current| current.same(actor)) {
                return;
            }
            accounts.remove(id);
        }
        self.subscribers.borrow_mut().retain(|_, subscriber| subscriber.account_id != id);
        self.attended.borrow_mut().retain(|_, account| account != id);
        if let Err(stop) = actor.stop().await {
            tracing::warn!(%stop, "failed unlock actor did not stop cleanly");
        }
    }

    /// Closes an open account session the way the `account.lock` route does: the lock request, then
    /// stop, the index unlock flag, and the removal from the account, subscriber and attended maps.
    /// Does nothing when the account is not open. Stage D3 pauses an agent through it.
    pub(super) async fn lock_account_session(&self, id: &str) -> Result<(), SdkError> {
        self.end_account_session(id, true).await
    }

    /// `announce` reports `locked`/`lock` when an open session actually closed.
    pub(super) async fn end_account_session(
        &self,
        id: &str,
        announce: bool,
    ) -> Result<(), SdkError> {
        self.stop_agent_hosts_for(id).await?;
        let Some(actor) = self.accounts.borrow().get(id).cloned() else {
            self.allow_agent_hosts_for(id);
            return Ok(());
        };
        let (outbound, _receiver) = mpsc::channel(1);
        let connection = LocalBusConnectionState::new(0, outbound);
        let lock = LocalBusFrame::request(
            "rebind-pause-lock",
            Some(id.to_owned()),
            "account",
            "account.lock",
            serde_json::json!({}),
        );
        // A shell actor left by a failed counted attempt was never opened: the lock then finds
        // nothing to close, which is the state a lock asks for. An open actor still fails.
        let was_closed = !actor.is_open();
        match actor.request(command(lock, &connection)).await {
            Ok(_) => {}
            Err(SdkError::AccountNotOpen(_)) if was_closed => {}
            Err(error) => return Err(error),
        }
        actor.stop().await?;
        self.set_unlocked(id, false).await?;
        self.accounts.borrow_mut().remove(id);
        self.subscribers.borrow_mut().retain(|_, subscriber| subscriber.account_id.as_str() != id);
        self.attended.borrow_mut().retain(|_, account| account.as_str() != id);
        if announce && !was_closed {
            self.emit_session_changed(
                id,
                super::session_event::SessionState::Locked,
                super::session_event::SessionReason::Lock,
            );
        }
        Ok(())
    }

    async fn set_unlocked(&self, id: &str, unlocked: bool) -> Result<(), SdkError> {
        let index = self.index.clone();
        let writer_id = id.to_owned();
        super::lifecycle::spawn_blocking(move || index.set_account_unlocked(&writer_id, unlocked))
            .await
            .map_err(|error| SdkError::LocalBus(format!("index writer failed: {error}")))??;
        // The actor/index transition is now visible to maintenance; the temporary fence may lift.
        self.allow_agent_hosts_for(id);
        Ok(())
    }

    async fn set_active(&self, id: &str) -> Result<(), SdkError> {
        for actor in self.search_actors() {
            if let Ok(pool) = actor.reader_pool()
                && let Ok(runtime) = pool.search_runtime()
            {
                runtime.invalidate_views();
            }
        }
        let index = self.index.clone();
        let id = id.to_owned();
        super::lifecycle::spawn_blocking(move || index.set_active_account(&id))
            .await
            .map_err(|error| SdkError::LocalBus(format!("index writer failed: {error}")))??;
        Ok(())
    }

    pub(super) fn owned_backup_handle(&self) -> Result<Rc<Self>, SdkError> {
        self.owner.borrow().upgrade().ok_or_else(|| SdkError::LocalBus("daemon stopped".into()))
    }
    pub(super) fn replace_backup_stream(&self, id: u64, task: tokio::task::JoinHandle<()>) {
        if let Some(previous) = self.streams.borrow_mut().insert(id, task) {
            previous.abort();
        }
    }
    pub(super) fn remove_backup_actor(&self, id: &str) {
        self.accounts.borrow_mut().remove(id);
    }
    pub(super) fn clear_restore_state(&self, id: &str) {
        self.restore_states.borrow_mut().remove(id);
    }
    pub(super) fn account_actor(&self, id: &str) -> Option<AccountActor> {
        self.accounts.borrow().get(id).cloned()
    }

    fn account_unavailable(&self, id: &str) -> SdkError {
        match self.restore_states.borrow().get(id) {
            Some(RestoreState::Pending(_)) => SdkError::AccountRestorePending(id.to_owned()),
            None => not_open(id),
        }
    }

    async fn wait_for_startup_restore(&self, id: &str) -> Result<(), SdkError> {
        let completion = match self.restore_states.borrow().get(id) {
            Some(RestoreState::Pending(completion)) => Some(completion.subscribe()),
            _ => None,
        };
        if let Some(mut completion) = completion {
            // Keep cold reads behind startup unlock, as in the actor mailbox. State queries
            // remain immediate; the request's existing deadline also cancels this wait.
            let _ = completion.changed().await;
        }
        if self.installing.borrow().contains(id) {
            return Err(super::backup_jobs::refusal("restore_install_in_progress"));
        }
        Ok(())
    }

    fn require_restore_ready(&self, id: &str, allow_unlock: bool) -> Result<(), SdkError> {
        if !allow_unlock && self.restore_states.borrow().contains_key(id) {
            return Err(self.account_unavailable(id));
        }
        Ok(())
    }

    pub(super) fn stop_requested(&self) -> watch::Receiver<bool> {
        self.stop_requested.subscribe()
    }
    /// Fires when the daemon begins closing its connections; each open connection then records
    /// `shutdown` as its close reason before any socket is torn down.
    pub(super) fn connections_closing(&self) -> watch::Receiver<bool> {
        self.connections_closing.subscribe()
    }
    pub(super) fn begin_connections_closing(&self) {
        self.connections_closing.send_replace(true);
    }
    pub(super) fn stop_response(&self) -> watch::Receiver<bool> {
        self.stop_response.subscribe()
    }
    pub(super) fn finish_stop_response(&self, connection: u64, request: &str) {
        if self
            .stop_owner
            .borrow()
            .as_ref()
            .is_some_and(|(owner, id)| *owner == connection && id == request)
        {
            self.stop_response.send_replace(true);
        }
    }

    pub(super) fn finish_stop_connection(&self, connection: u64) {
        if self.stop_owner.borrow().as_ref().is_some_and(|(owner, _)| *owner == connection) {
            self.stop_response.send_replace(true);
        }
    }

    /// Stop without a requesting connection (process signal); same flag `daemon.stop` raises.
    pub(super) fn request_stop(&self) {
        self.stop_requested.send_replace(true);
    }

    pub(super) fn has_stop_requester(&self) -> bool {
        self.stop_owner.borrow().is_some()
    }

    pub(super) fn close_lifecycle_admission(&self) {
        self.stop_requested.send_replace(true);
    }

    pub(super) async fn reap_lifecycle_tasks(&self) {
        tokio::select! {
            () = self.lifecycle_changed.notified() => {},
            () = std::future::poll_fn(|cx| {
                match self.lifecycle_tasks.borrow_mut().poll_join_next(cx) {
                    std::task::Poll::Ready(Some(_)) => std::task::Poll::Ready(()),
                    _ => std::task::Poll::Pending,
                }
            }) => {},
        }
        while self.lifecycle_tasks.borrow_mut().try_join_next().is_some() {}
    }

    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn lifecycle_task_count(&self) -> usize {
        self.lifecycle_tasks.borrow().len()
    }

    pub(super) async fn subscribe_stream(
        &self,
        request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<(), SdkError> {
        self.start_event_router();
        if let Some(id) = &connection.attended_account_id {
            self.attended.borrow_mut().insert(connection.connection_id, id.clone());
        }
        if request.account_id.is_none() {
            return self.subscribe_backup_stream(request, connection).await;
        }
        let backup_access = self.backup_subscription_access(&request, connection)?;
        let id = request_account_id(&request)?;
        self.require_restore_ready(id, false)?;
        let actor =
            self.accounts.borrow().get(id).cloned().ok_or_else(|| self.account_unavailable(id))?;
        let account_id = id.to_owned();
        let transient = request
            .body
            .get("topics")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|topics| {
                topics.iter().any(|topic| {
                    matches!(topic.as_str(), Some("*" | ramflux_protocol::message::TRANSIENT_TOPIC))
                })
            });
        if let Some(task) = self.streams.borrow_mut().remove(&connection.connection_id) {
            task.abort();
        }
        self.subscribers.borrow_mut().remove(&connection.connection_id);
        if let Some(task) = super::subscription::start(
            super::subscription::StreamReaders::new(actor, Arc::clone(&self.config.background))
                .with_backup_access(backup_access),
            request,
            connection.outbound.clone(),
        )
        .await?
        {
            // The acknowledgement is already queued. Only live transient traffic uses
            // this router; all durable topics retain their journal-tail ordering.
            if transient {
                self.subscribers.borrow_mut().insert(
                    connection.connection_id,
                    LocalBusSubscriber {
                        account_id,
                        topics: BTreeSet::from([
                            ramflux_protocol::message::TRANSIENT_TOPIC.to_owned()
                        ]),
                        outbound: connection.outbound.clone(),
                    },
                );
            }
            self.streams.borrow_mut().insert(connection.connection_id, task);
            self.controls.borrow_mut().insert(
                connection.connection_id,
                connection.outbound.clone().with_group_journal(true),
            );
        }
        Ok(())
    }

    /// Tails the journal only when this account's reader pool is already open.
    /// A missing pool stays ephemeral so restore and attended opens still acknowledge.
    pub(super) async fn prepare_open_journal(
        &self,
        request: &LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<OpenJournal, SdkError> {
        let backup_access = self.backup_subscription_access(request, connection)?;
        let Some(id) = request.account_id.as_deref() else {
            return Ok(OpenJournal::Unavailable);
        };
        let Some(actor) = self.accounts.borrow().get(id).cloned() else {
            return Ok(OpenJournal::Unavailable);
        };
        if actor.reader_pool().is_err() {
            return Ok(OpenJournal::Unavailable);
        }
        let readers =
            super::subscription::StreamReaders::new(actor, Arc::clone(&self.config.background))
                .with_backup_access(backup_access);
        match super::subscription::prepare_follow(readers, request, &connection.outbound).await? {
            None => Ok(OpenJournal::Resync),
            Some(follow) => Ok(OpenJournal::Ready(Box::new(follow))),
        }
    }

    pub(super) fn install_stream(&self, id: u64, task: tokio::task::JoinHandle<()>) {
        self.clear_stream(id);
        self.streams.borrow_mut().insert(id, task);
    }

    pub(super) fn forget_attended(&self, id: u64) {
        self.attended.borrow_mut().remove(&id);
    }

    pub(super) fn clear_stream(&self, id: u64) {
        if let Some(previous) = self.streams.borrow_mut().remove(&id) {
            previous.abort();
        }
    }

    #[cfg(feature = "c-abi")]
    pub(super) fn close_account_subscription(&self, id: u64) {
        self.search_disconnect(id);
        self.daemon_attended.borrow_mut().remove(&id);
        self.clear_stream(id);
        self.stream_accounts.borrow_mut().remove(&id);
        self.subscribers.borrow_mut().remove(&id);
        self.attended.borrow_mut().remove(&id);
    }
    pub(super) fn subscribe(&self, connection: &LocalBusConnectionState, account_id: String) {
        if let Some(id) = &connection.attended_account_id {
            self.attended.borrow_mut().insert(connection.connection_id, id.clone());
        }
        self.subscribers.borrow_mut().insert(
            connection.connection_id,
            LocalBusSubscriber {
                account_id,
                topics: connection
                    .topics
                    .iter()
                    .filter(|topic| {
                        topic.as_str() != "group.event" || !connection.outbound.has_group_journal()
                    })
                    .cloned()
                    .collect(),
                outbound: connection.outbound.clone(),
            },
        );
    }

    pub(super) fn disconnect(&self, id: u64) {
        self.controls.borrow_mut().remove(&id);
        self.control_accounts.borrow_mut().remove(&id);
        self.search_disconnect(id);
        self.stream_accounts.borrow_mut().remove(&id);
        if let Some(task) = self.streams.borrow_mut().remove(&id) {
            task.abort();
        }
        self.subscribers.borrow_mut().remove(&id);
        self.attended.borrow_mut().remove(&id);
        self.daemon_attended.borrow_mut().remove(&id);
        self.drop_card_sessions(id);
    }

    /// Card sessions are bound to the bus connection that opened them.
    fn drop_card_sessions(&self, connection: u64) {
        for account in crate::client::surface::card_session::connection_closed(connection) {
            let actor = self.accounts.borrow().get(&account).cloned();
            let Some(actor) = actor else { continue };
            if let Err(error) = actor.sweep_card_sessions() {
                tracing::warn!(%error, account_id = %account, "card session sweep not queued");
            }
        }
    }

    pub(super) fn broadcast(&self, events: &[LocalBusFrame]) {
        super::events::broadcast(&mut self.subscribers.borrow_mut(), events);
    }

    #[cfg(test)]
    pub(super) fn start_test_event_router(&self) {
        self.start_event_router();
    }

    pub(super) fn start_event_router(&self) {
        if self.agent_repairs.borrow().is_none() {
            let owner = self.owner.borrow().clone();
            *self.agent_repairs.borrow_mut() = Some(spawn_agent_repairs(owner));
        }
        if self.backup_expiry.borrow().is_none() {
            let jobs = self.backup_jobs.clone();
            let owner = self.owner.borrow().clone();
            *self.backup_expiry.borrow_mut() = Some(tokio::task::spawn_local(async move {
                let Ok(changed) = jobs.changed() else { return };
                loop {
                    tokio::select! {
                        () = changed.notified() => {},
                        () = tokio::time::sleep(Duration::from_secs(1)) => {},
                    }
                    jobs.expire();
                    let Some(owner) = owner.upgrade() else { return };
                    if owner.flush_backup_events().await.is_err() {
                        tracing::warn!("backup event handoff deferred");
                    }
                }
            }));
        }
        if let Some(mut receiver) = self.event_receiver.borrow_mut().take() {
            let subscribers = Rc::clone(&self.subscribers);
            let owner = self.owner.borrow().clone();
            *self.event_task.borrow_mut() = Some(tokio::task::spawn_local(async move {
                while let Some(mut batch) = receiver.recv().await {
                    if let Some(deleted_id) = batch.remote_deleted.take()
                        && let Some(supervisor) = owner.upgrade()
                    {
                        let target = Rc::clone(&supervisor);
                        let mut tasks = supervisor.lifecycle_tasks.borrow_mut();
                        while tasks.try_join_next().is_some() {}
                        tasks.spawn_local(async move {
                            target.handle_remote_deleted(&deleted_id).await;
                        });
                        drop(tasks);
                        supervisor.lifecycle_changed.notify_one();
                    }
                    if batch.access.as_ref().is_none_or(|access| access.check().is_ok()) {
                        if let Some(supervisor) = owner.upgrade() {
                            for event in &batch.events {
                                if event.method == "group.event" {
                                    supervisor.broadcast_group(event);
                                }
                            }
                        }
                        super::events::broadcast(&mut subscribers.borrow_mut(), &batch.events);
                    }
                    for event in &mut batch.events {
                        super::secrets::wipe(&mut event.body);
                    }
                    let _ = batch.accepted.send(());
                }
            }));
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        if let Some(timer) = self.app_timer.get_mut().take() {
            timer.abort();
        }
        if let Some(task) = self.agent_repairs.get_mut().take() {
            task.abort();
        }
        if let Some(task) = self.backup_expiry.get_mut().take() {
            task.abort();
        }
        for (_, task) in std::mem::take(self.streams.get_mut()) {
            task.abort();
        }
        if let Some(task) = self.event_task.get_mut().take() {
            task.abort();
        }
    }
}

/// The worker future stays in this frame. Inlining it into `activate_native` makes that
/// caller's future larger than the clippy limit.
#[inline(never)]
fn spawn_agent_repairs(owner: std::rc::Weak<Supervisor>) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let mut tick = 0_u32;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            tick = tick.wrapping_add(1);
            let Some(supervisor) = owner.upgrade() else { break };
            if *supervisor.stop_requested.borrow() {
                break;
            }
            Box::pin(supervisor.maintain_agent_repairs()).await;
            Box::pin(supervisor.maintain_agent_hosts()).await;
            if tick.is_multiple_of(super::agent_advance::EXPIRY_SWEEP_SECS) {
                Box::pin(supervisor.expire_overdue_creations()).await;
            }
        }
    })
}

fn command(request: LocalBusFrame, connection: &LocalBusConnectionState) -> AccountCommand {
    let (reply, _) = oneshot::channel();
    AccountCommand {
        admission: None,
        private: None,
        request,
        connection_id: connection.connection_id,
        topics: connection.topics.clone(),
        attended: connection.attended_account_id.is_some(),
        nodes: None,
        outbound: connection.outbound.clone(),
        reply: Some(reply),
    }
}

fn not_open(id: &str) -> SdkError {
    SdkError::AccountNotOpen(id.to_owned())
}

impl Supervisor {
    /// Commits an agent-activity row on the human owner's actor.
    ///
    /// # Errors
    /// `AccountNotOpen` when that actor is not unlocked. The agent's own row stays stored.
    pub(super) async fn deliver_owner_copy(
        &self,
        activity: super::actor::OwnerActivity,
    ) -> Result<(), SdkError> {
        let owner_id = activity.owner_id.clone();
        let actor = self.accounts.borrow().get(&owner_id).filter(|actor| actor.is_open()).cloned();
        let Some(actor) = actor else {
            tracing::warn!(
                owner_id = %owner_id,
                reason_code = "owner_not_open",
                "agent activity owner copy was not stored"
            );
            return Err(not_open(&owner_id));
        };
        actor.project_activity(activity).await.map_err(|error| {
            tracing::warn!(
                %error,
                owner_id = %owner_id,
                reason_code = "owner_copy_failed",
                "agent activity owner copy was not stored"
            );
            error
        })
    }
}
pub(super) fn reply(body: serde_json::Value) -> ActorResponse {
    ActorResponse { body, events: Vec::new(), nodes: None, owner_copy: None }
}

struct AccountRoute<'a> {
    method: &'a str,
    id: &'a str,
    actor: &'a AccountActor,
    started: bool,
    pairing: bool,
}

fn opens_account(method: &str) -> bool {
    matches!(method, "account.create" | "account.unlock")
}

fn account_actor_id(request: &LocalBusFrame) -> Result<String, SdkError> {
    let id = if request.method.as_str() == "account.create" {
        request.body.get("local_account_id").and_then(serde_json::Value::as_str).ok_or_else(
            || SdkError::LocalBus("account creation requires local_account_id".into()),
        )?
    } else {
        request_account_id(request)?
    };
    Ok(id.to_owned())
}
