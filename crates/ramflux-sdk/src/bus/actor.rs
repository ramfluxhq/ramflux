// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One ordered mutation mailbox and independent readers per unlocked account.

use super::events::EventBatch;
use super::readers::{AccountReaders, is_reader_request};
use crate::prelude::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as RoutingMutex};
use tokio::sync::oneshot;

/// The account thread runs the whole group engine (join, admission commit, replay) as nested
/// futures on its own stack. The 2 MiB thread default overflowed in the first real run (the
/// daemon aborted after the owner's admission commit); the stack is reserved, not committed.
const ACCOUNT_THREAD_STACK_BYTES: usize = 32 * 1024 * 1024;

pub(super) type AccountInitializer =
    Box<dyn FnOnce(AccountIndex) -> Result<LocalBusAccountState, SdkError> + Send>;

/// The agent commands of a human account's runtime (AGENT-IDENTITY-01).
pub(super) enum AgentPrivate {
    Creation {
        step: crate::custody::agent_creation::AgentStep,
        reply:
            oneshot::Sender<Result<crate::custody::agent_creation::AgentCreationRecord, SdkError>>,
    },
    HomeNode {
        reply: oneshot::Sender<Result<Option<String>, SdkError>>,
    },
    /// The account's gateway config, for a public directory read outside this actor.
    Gateway {
        reply: oneshot::Sender<Result<Option<crate::gateway::GatewaySessionConfig>, SdkError>>,
    },
    /// The live pairing-admission reader of this unlocked account, if it is still open.
    Admission {
        reply: oneshot::Sender<
            Result<Option<std::sync::Arc<ramflux_storage::PairingAdmissionReader>>, SdkError>,
        >,
    },
    /// Finish or drop an authority-refresh marker that still fences this primary.
    SettleAdmission {
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    Call {
        call: super::agent_methods::AgentCall,
        reply: oneshot::Sender<Result<ramflux_protocol::message::AgentConfigResult, SdkError>>,
    },
}

pub(super) enum PrivateCommand {
    Media {
        command: super::media::MediaCommand,
        reply: oneshot::Sender<Result<super::media::MediaResult, SdkError>>,
    },
    SearchRebuild {
        owner: u64,
        job: String,
        admission: crate::search::admission::Admission,
        reset: bool,
        reply: oneshot::Sender<Result<bool, SdkError>>,
    },
    #[cfg(test)]
    HoldLocalMutation {
        entered: oneshot::Sender<tokio::time::Instant>,
        release: oneshot::Receiver<()>,
    },
    #[cfg(test)]
    ReleasePreSendHold {
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    NativeUnlock {
        secret: super::native_account::NativeUnlockSecret,
        home_node_id: Option<String>,
        reply: oneshot::Sender<Result<crate::LocalBusCreatedAccount, SdkError>>,
    },
    /// Wrap the open account key. The caller stores it with the policy change.
    SilentDeviceWrap {
        reply: oneshot::Sender<Result<ramflux_storage::WrappedAccountDbKey, SdkError>>,
    },
    Capture(oneshot::Sender<Result<super::backup_jobs::CapturedAccount, SdkError>>),
    JournalBackup {
        row: Box<crate::backup::BackupJob>,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    /// An agent creation command; boxed so the agent payloads do not grow this enum.
    Agent(Box<AgentPrivate>),
    /// Commits one owner copy of an agent-activity row. The supervisor routes it.
    ProjectActivity {
        activity: Box<OwnerActivity>,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    /// Drop the card sessions of bus connections that closed. Fire and forget.
    CardSweep,
    /// Queue media metadata hints discovered during a read-only `group.history` page read.
    GroupMediaPageHint {
        group_id: String,
        pending: Arc<RoutingMutex<BTreeMap<String, serde_json::Value>>>,
    },
    /// Best-effort `route.delete` for every joined group before the account is erased.
    DropGroupRoutes {
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    AuthorizeBackup {
        generation: i64,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    VoiceTranscribePrepare {
        body: serde_json::Value,
        reply: oneshot::Sender<
            Result<crate::client::voice_transcript::TranscribePrepareOutcome, SdkError>,
        >,
    },
    VoiceTranscribeProgress {
        progress: Box<crate::client::voice_transcript::TranscribeProgressInput>,
    },
    VoiceTranscribeCommit {
        commit: Box<crate::client::voice_transcript::TranscribeCommitInput>,
        reply: oneshot::Sender<Result<serde_json::Value, SdkError>>,
    },
    /// Close this actor's descriptors. The unlocked account and its key stay in memory.
    #[cfg(feature = "c-abi")]
    ReleaseFiles {
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    /// Reopen descriptors closed by `ReleaseFiles`. Does not ask for the unlock code.
    #[cfg(feature = "c-abi")]
    ReopenFiles {
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    /// Whether this account has a live or pending call. Answered in the normal command order,
    /// so it sees every invite or answer admitted before it.
    #[cfg(feature = "c-abi")]
    LiveCallProbe {
        reply: oneshot::Sender<Result<bool, SdkError>>,
    },
    /// Reconcile the owned media session and journal any row that is now due.
    #[cfg(feature = "c-abi")]
    MediaTick {
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
}
pub(super) struct AccountCommand {
    pub admission: Option<Arc<super::command_admission::CommandAdmission>>,
    pub private: Option<PrivateCommand>,
    pub request: LocalBusFrame,
    pub connection_id: u64,
    pub topics: BTreeSet<String>,
    pub attended: bool,
    pub nodes: Option<crate::node::NodeStore>,
    pub outbound: super::outbound::LocalBusOutbound,
    pub reply: Option<oneshot::Sender<Result<ActorResponse, SdkError>>>,
}

impl AccountCommand {
    #[cfg(feature = "c-abi")]
    pub(super) fn is_media_tick(&self) -> bool {
        matches!(self.private, Some(PrivateCommand::MediaTick { .. }))
    }

    #[cfg(not(feature = "c-abi"))]
    #[allow(clippy::unused_self)]
    pub(super) const fn is_media_tick(&self) -> bool {
        false
    }
}

/// One stored agent-activity row to commit on the human owner's actor.
#[derive(Clone)]
pub(crate) struct OwnerActivity {
    pub owner_id: String,
    pub state_kind: String,
    pub record: serde_json::Value,
}

#[derive(Clone)]
pub(super) struct ActorResponse {
    pub body: serde_json::Value,
    pub events: Vec<LocalBusFrame>,
    pub nodes: Option<crate::node::NodeStore>,
    pub owner_copy: Option<Box<OwnerActivity>>,
}

#[derive(Clone)]
enum ActorExit {
    Running,
    Complete(Result<(), String>),
}

#[derive(Clone)]
pub(super) struct AccountActor {
    account_id: String,
    timeouts: super::runtime_limits::RuntimeTimeouts,
    sender: mpsc::Sender<AccountCommand>,
    lifecycle: mpsc::Sender<AccountCommand>,
    preempt: watch::Sender<u64>,
    journal_wake: watch::Sender<u64>,
    shutdown_signal: watch::Sender<bool>,
    done: watch::Receiver<ActorExit>,
    readers: Arc<RoutingMutex<Option<AccountReaders>>>,
    pending_media_hints: Arc<RoutingMutex<BTreeMap<String, serde_json::Value>>>,
    command_waiting: Arc<AtomicUsize>,
    #[cfg_attr(not(feature = "c-abi"), allow(dead_code))]
    media_active: Arc<AtomicBool>,
    #[cfg(test)]
    expired_replies: Option<Arc<super::command_admission::ExpiredReplies>>,
    #[cfg(test)]
    backup_captures: Arc<std::sync::atomic::AtomicUsize>,
}

pub(super) struct ActorOptions {
    pub initial: Option<AccountInitializer>,
    pub timeouts: super::runtime_limits::RuntimeTimeouts,
}

struct ActorLaunch {
    actor: AccountActor,
    bootstrap: super::account_runtime::Bootstrap,
    initialized: std::sync::mpsc::Receiver<()>,
    finished: watch::Sender<ActorExit>,
    wait_for_initial: bool,
}

#[cfg(feature = "c-abi")]
fn is_lifecycle_private(command: &PrivateCommand) -> bool {
    matches!(
        command,
        PrivateCommand::NativeUnlock { .. }
            | PrivateCommand::ReleaseFiles { .. }
            | PrivateCommand::ReopenFiles { .. }
    )
}

#[cfg(not(feature = "c-abi"))]
fn is_lifecycle_private(command: &PrivateCommand) -> bool {
    matches!(command, PrivateCommand::NativeUnlock { .. })
}

impl AccountActor {
    pub(super) fn account_id(&self) -> &str {
        &self.account_id
    }
    pub(in crate::bus) fn subscribe_journal(&self) -> watch::Receiver<u64> {
        self.journal_wake.subscribe()
    }
    #[cfg(feature = "c-abi")]
    pub(super) fn wake_journal(&self) {
        self.journal_wake.send_modify(|seq| *seq = seq.wrapping_add(1));
    }
    #[cfg(test)]
    pub(super) fn connection_for_test(
        &self,
    ) -> Option<super::connection_manager::ConnectionHandle> {
        self.readers.lock().ok()?.as_ref()?.connection_for_test()
    }
    pub(super) fn start(
        account_id: String,
        config: LocalBusConfig,
        nodes: crate::node::NodeStore,
        index: AccountIndex,
        events: mpsc::Sender<EventBatch>,
    ) -> Result<Self, SdkError> {
        Self::start_loaded(account_id, config, nodes, index, events, None)
    }

    pub(super) fn start_loaded(
        account_id: String,
        config: LocalBusConfig,
        nodes: crate::node::NodeStore,
        index: AccountIndex,
        events: mpsc::Sender<EventBatch>,
        initial: Option<AccountInitializer>,
    ) -> Result<Self, SdkError> {
        let launch = Self::prepare(
            account_id,
            config,
            nodes,
            index,
            events,
            ActorOptions {
                initial,
                timeouts: super::runtime_limits::RuntimeTimeouts::configured()?,
            },
        );
        let ActorLaunch { actor, bootstrap, initialized, finished, wait_for_initial } = launch;
        std::thread::Builder::new()
            .name("ramflux-account".to_owned())
            .stack_size(ACCOUNT_THREAD_STACK_BYTES)
            .spawn(move || {
                let result = super::account_runtime::run(bootstrap);
                if let Err(error) = &result {
                    tracing::warn!(%error, "account actor stopped");
                }
                let _ =
                    finished.send(ActorExit::Complete(result.map_err(|error| error.to_string())));
            })?;
        if wait_for_initial {
            initialized.recv().map_err(|_| stopped())?;
        }
        Ok(actor)
    }

    fn prepare(
        account_id: String,
        config: LocalBusConfig,
        nodes: crate::node::NodeStore,
        index: AccountIndex,
        events: mpsc::Sender<EventBatch>,
        setup: ActorOptions,
    ) -> ActorLaunch {
        let ActorOptions { initial, timeouts } = setup;
        let wait_for_initial = initial.is_some();
        let (ready, initialized) = std::sync::mpsc::sync_channel(1);
        let (sender, receiver) = mpsc::channel(64);
        let (lifecycle, lifecycle_receiver) = mpsc::channel(super::runtime_limits::LIFECYCLE_QUEUE);
        let (preempt, preempt_receiver) = watch::channel(0);
        let (journal_wake, _) = watch::channel(0_u64);
        let (lifetime, shutdown) = watch::channel(false);
        let (finished, done) = watch::channel(ActorExit::Running);
        let readers = Arc::new(RoutingMutex::new(None));
        let pending_media_hints = Arc::new(RoutingMutex::new(BTreeMap::new()));
        let command_waiting = Arc::new(AtomicUsize::new(0));
        let media_active = Arc::new(AtomicBool::new(false));
        let media_registration =
            config.media_control.clone().map(|control| (control, account_id.clone()));
        let bootstrap = super::account_runtime::Bootstrap {
            timeouts: timeouts.clone(),
            account_id: account_id.clone(),
            config,
            nodes,
            index,
            events,
            initial,
            receiver,
            lifecycle: lifecycle_receiver,
            preempt: preempt_receiver,
            journal_wake: journal_wake.clone(),
            readers: Arc::clone(&readers),
            command_waiting: Arc::clone(&command_waiting),
            media_active: Arc::clone(&media_active),
            shutdown,
            ready,
        };
        let actor = Self {
            account_id,
            timeouts,
            sender,
            lifecycle,
            preempt,
            journal_wake,
            readers,
            pending_media_hints,
            command_waiting,
            media_active,
            shutdown_signal: lifetime,
            done,
            #[cfg(test)]
            expired_replies: None,
            #[cfg(test)]
            backup_captures: Arc::default(),
        };
        if let Some((control, account)) = media_registration {
            control.register(&account, actor.clone());
        }
        ActorLaunch { actor, bootstrap, initialized, finished, wait_for_initial }
    }

    #[cfg(test)]
    pub(super) async fn start_local(
        account_id: String,
        config: LocalBusConfig,
        nodes: crate::node::NodeStore,
        index: AccountIndex,
        events: mpsc::Sender<EventBatch>,
        setup: ActorOptions,
    ) -> Result<Self, SdkError> {
        // The same actor loop runs on the test's LocalSet so paused time has one clock.
        let ActorLaunch { actor, bootstrap, initialized, finished, .. } =
            Self::prepare(account_id, config, nodes, index, events, setup);
        tokio::task::spawn_local(async move {
            let result = super::account_runtime::run_async(bootstrap).await;
            let _ = finished.send(ActorExit::Complete(result.map_err(|error| error.to_string())));
        });
        loop {
            match initialized.try_recv() {
                Ok(()) => return Ok(actor),
                Err(std::sync::mpsc::TryRecvError::Empty) => tokio::task::yield_now().await,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    actor.stop().await?;
                    return Err(stopped());
                }
            }
        }
    }

    /// Stores one activity row on this owner actor. The caller is the supervisor.
    ///
    /// # Errors
    /// Returns the actor's typed refusal. A stopped actor is `LocalBus`.
    pub(super) async fn project_activity(&self, activity: OwnerActivity) -> Result<(), SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::ProjectActivity { activity: Box::new(activity), reply })?;
        response.await.map_err(|_| stopped())?
    }

    pub(super) async fn unlock_native(
        &self,
        secret: super::native_account::NativeUnlockSecret,
        home_node_id: Option<String>,
    ) -> Result<crate::LocalBusCreatedAccount, SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::NativeUnlock { secret, home_node_id, reply })?;
        response.await.map_err(|_| stopped())?
    }

    pub(super) async fn silent_device_wrap(
        &self,
    ) -> Result<ramflux_storage::WrappedAccountDbKey, SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::SilentDeviceWrap { reply })?;
        response.await.map_err(|_| stopped())?
    }

    pub(super) async fn drop_group_routes(&self) -> Result<(), SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::DropGroupRoutes { reply })?;
        response.await.map_err(|_| stopped())?
    }

    #[cfg(feature = "c-abi")]
    pub(super) async fn release_files(&self) -> Result<(), SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::ReleaseFiles { reply })?;
        response.await.map_err(|_| stopped())?
    }

    #[cfg(feature = "c-abi")]
    pub(super) async fn reopen_files(&self) -> Result<(), SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::ReopenFiles { reply })?;
        response.await.map_err(|_| stopped())?
    }

    #[cfg(feature = "c-abi")]
    pub(super) async fn live_call_probe(&self) -> Result<bool, SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::LiveCallProbe { reply })?;
        response.await.map_err(|_| stopped())?
    }

    #[cfg(feature = "c-abi")]
    pub(super) async fn media_tick(&self) -> Result<(), SdkError> {
        if !self.media_active.load(Ordering::Acquire) {
            return Ok(());
        }
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::MediaTick { reply })?;
        response.await.map_err(|_| stopped())?
    }

    /// Releases a pre-send hold on the actor so it never shares the account connection across
    /// threads (the connection tracks one transaction at a time and is not a cross-thread lock).
    #[cfg(test)]
    pub(super) async fn release_pre_send_hold(&self) -> Result<(), SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::ReleasePreSendHold { reply })?;
        response.await.map_err(|_| stopped())?
    }

    pub(super) async fn search_rebuild_batch(
        &self,
        owner: u64,
        job: String,
        admission: crate::search::admission::Admission,
        reset: bool,
    ) -> Result<bool, SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::SearchRebuild { owner, job, admission, reset, reply })?;
        response.await.map_err(|_| stopped())?
    }
    /// One store step of an agent creation, performed by this human account's runtime.
    pub(super) async fn agent_creation_step(
        &self,
        step: crate::custody::agent_creation::AgentStep,
    ) -> Result<crate::custody::agent_creation::AgentCreationRecord, SdkError> {
        self.send_private_admitted("agent.creation.step", |reply| {
            PrivateCommand::Agent(Box::new(AgentPrivate::Creation { step, reply }))
        })
        .await
    }
    /// One account-scoped call of the agent creation methods, run by this human account's runtime.
    pub(super) async fn agent_call(
        &self,
        call: super::agent_methods::AgentCall,
    ) -> Result<ramflux_protocol::message::AgentConfigResult, SdkError> {
        self.send_private_admitted("agent.call", |reply| {
            PrivateCommand::Agent(Box::new(AgentPrivate::Call { call, reply }))
        })
        .await
    }
    /// The gateway this account already uses, so a directory read does not build a second one.
    pub(super) async fn agent_gateway(
        &self,
    ) -> Result<Option<crate::gateway::GatewaySessionConfig>, SdkError> {
        if let Ok(readers) = self.reader_pool()
            && let super::readers::CachedGateway::Ready(cached) = readers.cached_agent_gateway()
        {
            return Ok(*cached);
        }
        self.send_private_admitted("agent.gateway", |reply| {
            PrivateCommand::Agent(Box::new(AgentPrivate::Gateway { reply }))
        })
        .await
    }
    /// The stored home node of this human account (`account/node-id`), read by its runtime.
    pub(super) async fn agent_home_node(&self) -> Result<Option<String>, SdkError> {
        self.send_private_admitted("agent.home_node", |reply| {
            PrivateCommand::Agent(Box::new(AgentPrivate::HomeNode { reply }))
        })
        .await
    }
    /// The open pairing-admission reader of this account, read by its runtime.
    pub(super) async fn pairing_admission(
        &self,
    ) -> Result<Option<std::sync::Arc<ramflux_storage::PairingAdmissionReader>>, SdkError> {
        self.send_private_admitted("agent.pairing_admission", |reply| {
            PrivateCommand::Agent(Box::new(AgentPrivate::Admission { reply }))
        })
        .await
    }
    /// Settle a leftover authority-refresh marker on this account's runtime, before a proof.
    pub(super) async fn settle_primary_admission(&self) -> Result<(), SdkError> {
        self.send_private_admitted("agent.settle_admission", |reply| {
            PrivateCommand::Agent(Box::new(AgentPrivate::SettleAdmission { reply }))
        })
        .await
    }
    pub(super) async fn capture_backup(
        &self,
    ) -> Result<super::backup_jobs::CapturedAccount, SdkError> {
        #[cfg(test)]
        self.backup_captures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (backup, received) = oneshot::channel();
        self.send_private(PrivateCommand::Capture(backup))?;
        let mut captured = received.await.map_err(|_| stopped())??;
        captured.actor = Some(self.clone());
        Ok(captured)
    }

    pub(super) async fn journal_backup_job(
        &self,
        row: crate::backup::BackupJob,
    ) -> Result<(), SdkError> {
        let (reply, response) = oneshot::channel();
        self.send_private(PrivateCommand::JournalBackup { row: Box::new(row), reply })?;
        response.await.map_err(|_| stopped())?
    }

    pub(super) fn authorize_backup_publication(&self, generation: i64) -> Result<(), SdkError> {
        let (reply, response) = oneshot::channel();
        let (outbound, _events) = mpsc::channel(1);
        self.mark_command_waiting();
        if self
            .sender
            .try_send(AccountCommand {
                admission: None,
                private: Some(PrivateCommand::AuthorizeBackup { generation, reply }),
                request: LocalBusFrame::request(
                    "backup-publication",
                    None,
                    "account",
                    "account.backup.authorize",
                    serde_json::json!({}),
                ),
                connection_id: 0,
                topics: BTreeSet::new(),
                attended: false,
                nodes: None,
                outbound: outbound.into(),
                reply: None,
            })
            .is_err()
        {
            self.unmark_command_waiting();
            return Err(stopped());
        }
        response.blocking_recv().map_err(|_| stopped())?
    }
    pub(super) async fn backup_missing_references(
        &self,
    ) -> Result<super::backup_jobs::MissingAttachments, SdkError> {
        self.reader_pool()?.backup_missing_references().await
    }
    /// Ask the actor to drop the card sessions of connections that closed.
    pub(super) fn sweep_card_sessions(&self) -> Result<(), SdkError> {
        self.send_private(PrivateCommand::CardSweep)
    }

    pub(super) async fn voice_transcribe_prepare(
        &self,
        body: serde_json::Value,
    ) -> Result<crate::client::voice_transcript::TranscribePrepareOutcome, SdkError> {
        self.send_private_admitted("conversation.transcribe_voice.prepare", |reply| {
            PrivateCommand::VoiceTranscribePrepare { body, reply }
        })
        .await
    }

    pub(super) fn voice_transcribe_progress(
        &self,
        progress: crate::client::voice_transcript::TranscribeProgressInput,
    ) {
        let _ = self
            .send_private(PrivateCommand::VoiceTranscribeProgress { progress: Box::new(progress) });
    }

    pub(super) async fn voice_transcribe_commit(
        &self,
        commit: crate::client::voice_transcript::TranscribeCommitInput,
    ) -> Result<serde_json::Value, SdkError> {
        self.send_private_admitted("conversation.transcribe_voice.commit", |reply| {
            PrivateCommand::VoiceTranscribeCommit { commit: Box::new(commit), reply }
        })
        .await
    }

    async fn send_private_admitted<T>(
        &self,
        method: &'static str,
        make: impl FnOnce(oneshot::Sender<Result<T, SdkError>>) -> PrivateCommand,
    ) -> Result<T, SdkError> {
        let (reply, response) = oneshot::channel();
        let (outbound, _events) = mpsc::channel(1);
        let admission = Arc::new(super::command_admission::CommandAdmission::new(
            tokio::time::Instant::now(),
            &self.timeouts,
        ));
        let private = make(reply);
        let lifecycle = is_lifecycle_private(&private);
        self.enqueue(
            AccountCommand {
                admission: Some(Arc::clone(&admission)),
                private: Some(private),
                request: LocalBusFrame::request(
                    method,
                    None,
                    "account",
                    method,
                    serde_json::json!({}),
                ),
                connection_id: 0,
                topics: BTreeSet::new(),
                attended: false,
                nodes: None,
                outbound: outbound.into(),
                reply: None,
            },
            lifecycle,
        )?;
        admission.private_response(response, stopped).await
    }

    fn enqueue_media_page_hint(&self, body: serde_json::Value) {
        const MAX_PENDING_HINT_GROUPS: usize = 64;
        let Some(group_id) = body
            .get("group_id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
        else {
            return;
        };
        let should_send = {
            let Ok(mut pending) = self.pending_media_hints.lock() else {
                return;
            };
            if pending.contains_key(&group_id) {
                pending.insert(group_id.clone(), body);
                false
            } else if pending.len() >= MAX_PENDING_HINT_GROUPS {
                false
            } else {
                pending.insert(group_id.clone(), body);
                true
            }
        };
        if should_send
            && self
                .send_private(PrivateCommand::GroupMediaPageHint {
                    group_id: group_id.clone(),
                    pending: Arc::clone(&self.pending_media_hints),
                })
                .is_err()
            && let Ok(mut pending) = self.pending_media_hints.lock()
        {
            pending.remove(&group_id);
        }
    }

    pub(super) fn send_private(&self, backup: PrivateCommand) -> Result<(), SdkError> {
        let (outbound, _events) = mpsc::channel(1);
        let lifecycle = is_lifecycle_private(&backup);
        self.enqueue(
            AccountCommand {
                admission: None,
                private: Some(backup),
                request: LocalBusFrame::request(
                    "backup-query",
                    None,
                    "account",
                    "account.backup.capture",
                    serde_json::json!({}),
                ),
                connection_id: 0,
                topics: BTreeSet::new(),
                attended: false,
                nodes: None,
                outbound: outbound.into(),
                reply: None,
            },
            lifecycle,
        )
    }

    #[cfg(test)]
    pub(super) fn backup_capture_count(&self) -> usize {
        self.backup_captures.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub(super) fn reader_pool(&self) -> Result<AccountReaders, SdkError> {
        self.readers.lock().map_err(|_| stopped())?.clone().ok_or_else(stopped)
    }

    /// Whether both handles drive the same running actor.
    pub(super) fn same(&self, other: &Self) -> bool {
        self.sender.same_channel(&other.sender)
    }

    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    /// Open, with a connection that has not reached `Live` yet.
    pub(super) fn awaiting_live_networking(&self) -> bool {
        self.readers
            .lock()
            .is_ok_and(|readers| readers.as_ref().is_some_and(AccountReaders::networking_not_live))
    }

    pub(in crate::bus) fn is_open(&self) -> bool {
        self.readers.lock().is_ok_and(|readers| readers.is_some())
    }

    pub(super) fn readers_clone(&self) -> Option<AccountReaders> {
        self.readers.lock().ok().and_then(|readers| readers.clone())
    }

    pub(in crate::bus) fn networking_snapshot(
        &self,
    ) -> Option<super::connection_manager::NetworkingSnapshot> {
        self.readers
            .lock()
            .ok()
            .and_then(|readers| readers.as_ref().and_then(AccountReaders::networking_snapshot))
    }

    #[cfg(test)]
    pub(super) fn has_stopped(&self) -> bool {
        matches!(*self.done.borrow(), ActorExit::Complete(_))
    }

    /// Asks the actor to stop without waiting; `stop` then only waits for the exit.
    pub(super) fn signal_stop(&self) {
        let _ = self.shutdown_signal.send(true);
    }

    pub(super) async fn stop(&self) -> Result<(), SdkError> {
        self.signal_stop();
        let mut done = self.done.clone();
        loop {
            let status = done.borrow().clone();
            match status {
                ActorExit::Running => {
                    done.changed().await.map_err(|_| stopped())?;
                }
                ActorExit::Complete(result) => return result.map_err(SdkError::LocalBus),
            }
        }
    }

    pub(super) async fn request(&self, command: AccountCommand) -> Result<ActorResponse, SdkError> {
        let readers = if is_reader_request(&command.request.method) {
            self.readers.lock().map_err(|_| stopped())?.clone()
        } else {
            None
        };
        if let Some(readers) = readers {
            let history_hint_body =
                (command.request.method == "group.history").then(|| command.request.body.clone());
            let body = readers.request(command.request).await?;
            if let Some(req_body) = history_hint_body
                && group_history_needs_media_hint(&body)
            {
                self.enqueue_media_page_hint(req_body);
            }
            return Ok(ActorResponse { body, events: Vec::new(), nodes: None, owner_copy: None });
        }
        let (sender, receiver) = oneshot::channel();
        let method = super::method_table::classify(&command.request.method);
        let lifecycle = method
            .is_some_and(|method| method.route == super::method_table::MethodRoute::Lifecycle);
        let admission = super::command_admission::CommandAdmission::new(
            tokio::time::Instant::now(),
            &self.timeouts,
        );
        #[cfg(test)]
        let admission = {
            let mut admission = admission;
            admission.expired_replies.clone_from(&self.expired_replies);
            admission
        };
        let admission = Arc::new(admission);
        let command = AccountCommand {
            reply: Some(sender),
            admission: Some(Arc::clone(&admission)),
            ..command
        };
        self.enqueue(command, lifecycle)?;
        admission.response(receiver).await
    }

    fn enqueue(&self, command: AccountCommand, lifecycle: bool) -> Result<(), SdkError> {
        if lifecycle {
            let permit = self.lifecycle.try_reserve().map_err(|_| {
                super::command_admission::unavailable("account lifecycle queue full")
            })?;
            self.preempt.send_modify(|version| *version = version.wrapping_add(1));
            self.mark_command_waiting();
            permit.send(command);
            Ok(())
        } else {
            self.mark_command_waiting();
            if self.sender.try_send(command).is_err() {
                self.unmark_command_waiting();
                return Err(super::command_admission::unavailable("account command queue full"));
            }
            Ok(())
        }
    }

    fn mark_command_waiting(&self) {
        self.command_waiting.fetch_add(1, Ordering::Release);
    }

    fn unmark_command_waiting(&self) {
        let _ = self
            .command_waiting
            .try_update(Ordering::AcqRel, Ordering::Acquire, |queued| queued.checked_sub(1));
    }
}

fn group_history_needs_media_hint(body: &serde_json::Value) -> bool {
    body.get("posts").and_then(serde_json::Value::as_array).is_some_and(|posts| {
        posts.iter().any(|post| {
            post.get("kind").and_then(serde_json::Value::as_str) == Some("attachment")
                && post
                    .get("attachments")
                    .and_then(serde_json::Value::as_array)
                    .is_none_or(Vec::is_empty)
        })
    })
}

fn stopped() -> SdkError {
    SdkError::LocalBus("account actor stopped".to_owned())
}

#[cfg(test)]
#[path = "runtime_tests/surface_restore.rs"]
mod surface_restore_tests;

#[cfg(test)]
#[path = "runtime_tests/admission.rs"]
mod admission_tests;

#[cfg(test)]
#[path = "runtime_tests/queue_deadlines.rs"]
mod queue_deadline_tests;

#[cfg(test)]
#[path = "runtime_tests/keyed_admission.rs"]
mod keyed_admission_tests;
