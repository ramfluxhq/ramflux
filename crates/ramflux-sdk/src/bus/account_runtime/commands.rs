// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Claimed commands, lifecycle preemption, and bounded ordinary dispatch.

use super::super::publication_wait::{Dispatch, dispatch};
use super::{AccountRuntime, stopped};
use crate::bus::actor::AccountCommand;
use crate::prelude::*;

type CommandReply =
    tokio::sync::oneshot::Sender<Result<super::super::actor::ActorResponse, SdkError>>;

#[cfg(test)]
async fn wait_receive_gate(hook: Option<super::ReceiveGateHook>) {
    if let Some((entered, release)) = hook {
        let _ = entered.send(());
        let _ = release.await;
    }
}

impl AccountRuntime {
    fn preemption_error(&self) -> SdkError {
        self.state.accounts.get(&self.id).and_then(|account| account.connection.as_ref()).map_or(
            SdkError::NetworkingPending,
            super::super::connection_manager::ConnectionHandle::pending,
        )
    }

    async fn cancel_native_unlock(&mut self) -> Result<(), SdkError> {
        self.stop_connection().await;
        self.stop_courier().await;
        self.close_readers().await;
        crate::custody::pairing::remove_actor_and_drain(&self.state.config.data_root, &self.id)
            .await?;
        self.state.accounts.remove(&self.id);
        Ok(())
    }

    fn authorize_backup(&self, generation: i64) -> Result<(), SdkError> {
        let account = local_bus_account(&self.state, &self.id)?;
        if account.client.account_db()?.privacy_erasure_generation()? != generation {
            return Err(SdkError::ObjectErased);
        }
        Ok(())
    }

    fn capture_backup(&self) -> Result<super::super::backup_jobs::CapturedAccount, SdkError> {
        let account = local_bus_account(&self.state, &self.id)?;
        let reader = account.client.account_db()?.open_backup_reader()?;
        let identity = super::super::backup_jobs::capture_identity(
            &account.client,
            &self.state.config.data_root,
            &self.id,
        )?;
        let erasure_generation = reader.privacy_erasure_generation()?;
        Ok(super::super::backup_jobs::CapturedAccount {
            reader,
            identity,
            erasure_generation,
            actor: None,
            media: crate::attachment_send::recovery::Capture::new(account, &self.id)?,
        })
    }

    async fn preempt_network_tasks(&mut self, hold_transfers: bool) -> Result<(), SdkError> {
        if let Some(groups) = self.groups.take() {
            groups.stop().await;
        }
        if let Some(account) = self.state.accounts.get(&self.id) {
            account
                .client
                .stop_in_process_media(crate::client::call::media_gate::GateReason::Locked);
        }
        super::command_park::cancel(&self.id, || self.preemption_error())?;
        let account = self.state.accounts.get(&self.id);
        let scope = if hold_transfers {
            super::attachment_sends::DrainScope::Hold
        } else {
            super::attachment_sends::DrainScope::Join
        };
        self.attachment_sends
            .drain(&self.id, account, scope, super::attachment_sends::shutdown_draining)
            .await?;
        self.send_flights.abort_for_lifecycle();
        self.username.stop().await;
        self.pairing.stop().await;
        self.transfers.stop().await;
        if let Some(account) = self.state.accounts.get(&self.id) {
            account.client.recover_received_attachment_fetches()?;
        }
        self.stop_connection_with_reason(super::super::connection_manager::DisconnectReason::Lock)
            .await;
        self.stop_courier().await;
        self.close_readers().await;
        Ok(())
    }

    fn silent_device_wrap(&self) -> Result<ramflux_storage::WrappedAccountDbKey, SdkError> {
        self.state
            .accounts
            .get(&self.id)
            .ok_or_else(|| SdkError::AccountNotOpen(self.id.clone()))?
            .client
            .silent_device_wrap()
    }

    async fn apply_native_unlock(
        &mut self,
        secret: super::super::native_account::NativeUnlockSecret,
        home_node_id: Option<String>,
        reply: tokio::sync::oneshot::Sender<Result<crate::LocalBusCreatedAccount, SdkError>>,
        request: &LocalBusFrame,
    ) -> Result<(), SdkError> {
        if reply.is_closed() {
            return Ok(());
        }
        let result =
            super::super::native_account::unlock(&mut self.state, &self.id, secret, home_node_id);
        if reply.is_closed() {
            self.cancel_native_unlock().await?;
            return Ok(());
        }
        let result = match self.initialize_readers() {
            Ok(()) => result,
            Err(error) => Err(error),
        };
        self.start_connection_or_defer();
        if let Some(groups) = &self.groups {
            groups.request_read();
        }
        self.start_courier();
        let result = result.and_then(|_| {
            super::super::native_account::response(local_bus_account(&self.state, &self.id)?)
        });
        let result = match self.publish_queued_yielding(request).await {
            Ok(()) => result,
            Err(error) => Err(error),
        };
        let _ = reply.send(result);
        Ok(())
    }

    fn journal_backup_job(
        &self,
        row: &crate::backup::BackupJob,
        reply: tokio::sync::oneshot::Sender<Result<(), SdkError>>,
    ) {
        if !reply.is_closed() {
            let result = local_bus_account(&self.state, &self.id)
                .and_then(|account| account.client.account_db())
                .and_then(|db| super::super::backup_jobs::account_events::journal(db, row));
            let _ = reply.send(result);
        }
    }

    fn apply_media(
        &mut self,
        command: super::super::media::MediaCommand,
    ) -> Result<super::super::media::MediaResult, SdkError> {
        let account = self
            .state
            .accounts
            .get_mut(&self.id)
            .ok_or_else(|| SdkError::AccountNotOpen(self.id.clone()))?;
        super::super::media::apply(account, command)
    }

    fn apply_media_page_hint(
        &self,
        group_id: &str,
        pending: &std::sync::Mutex<BTreeMap<String, serde_json::Value>>,
    ) {
        let body = pending.lock().ok().and_then(|mut map| map.remove(group_id));
        if let (Some(account), Some(body)) = (self.state.accounts.get(&self.id), body.as_ref()) {
            let _ = super::super::dispatch::group::queue_media_page_hint(account, body);
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn apply_private(
        &mut self,
        backup: super::super::actor::PrivateCommand,
        request: &LocalBusFrame,
    ) -> Result<(), SdkError> {
        match backup {
            super::super::actor::PrivateCommand::Media { command, reply } => {
                if !reply.is_closed() {
                    let _ = reply.send(self.apply_media(command));
                }
            }
            #[cfg(test)]
            super::super::actor::PrivateCommand::HoldLocalMutation { entered, release } => {
                let _ = entered.send(tokio::time::Instant::now());
                let _ = release.await;
            }
            #[cfg(test)]
            super::super::actor::PrivateCommand::ReleasePreSendHold { reply } => {
                let result = self
                    .state
                    .accounts
                    .get_mut(&self.id)
                    .and_then(|account| account.test_pre_send_hold.take())
                    .ok_or_else(|| SdkError::LocalBus("fixture pre-send hold missing".into()))
                    .and_then(|hold| hold.release().map_err(SdkError::from));
                let _ = reply.send(result);
            }
            super::super::actor::PrivateCommand::NativeUnlock { secret, home_node_id, reply } => {
                self.apply_native_unlock(secret, home_node_id, reply, request).await?;
            }
            super::super::actor::PrivateCommand::SilentDeviceWrap { reply } => {
                let _ = reply.send(self.silent_device_wrap());
            }
            super::super::actor::PrivateCommand::SearchRebuild {
                owner,
                job,
                admission,
                reset,
                reply,
            } => {
                if !reply.is_closed() {
                    let result = (|| {
                        let pool = self
                            .readers
                            .lock()
                            .map_err(|_| stopped())?
                            .clone()
                            .ok_or_else(stopped)?;
                        let runtime = pool.search_runtime()?;
                        let account = local_bus_account(&self.state, &self.id)?;
                        runtime.rebuild_batch(&account.client, owner, &job, &admission, reset)
                    })();
                    let _ = reply.send(result);
                }
            }
            super::super::actor::PrivateCommand::CardSweep => {
                crate::client::surface::card_session::sweep_closed(&self.id);
            }
            super::super::actor::PrivateCommand::GroupMediaPageHint { group_id, pending } => {
                self.apply_media_page_hint(&group_id, &pending);
            }
            super::super::actor::PrivateCommand::DropGroupRoutes { reply } => {
                let result = self.drop_group_routes_now().await;
                let _ = reply.send(result);
            }
            super::super::actor::PrivateCommand::AuthorizeBackup { generation, reply } => {
                let result = self.authorize_backup(generation);
                let _ = reply.send(result);
            }
            super::super::actor::PrivateCommand::VoiceTranscribePrepare { body, reply } => {
                if !reply.is_closed() {
                    let data_root = self.state.config.data_root.clone();
                    let id = self.id.clone();
                    let result = match self.state.accounts.get_mut(&self.id) {
                        Some(account) => {
                            crate::client::voice_transcript::prepare_transcribe_voice(
                                account, &id, &data_root, &body,
                            )
                            .await
                        }
                        None => Err(SdkError::AccountNotOpen(id)),
                    };
                    let _ = reply.send(result);
                }
            }
            super::super::actor::PrivateCommand::VoiceTranscribeProgress { progress } => {
                if let Some(account) = self.state.accounts.get(&self.id) {
                    let _ = crate::client::voice_transcript::record_transcribe_progress(
                        account, &progress,
                    );
                }
            }
            super::super::actor::PrivateCommand::VoiceTranscribeCommit { commit, reply } => {
                if !reply.is_closed() {
                    let result = match self.state.accounts.get(&self.id) {
                        Some(account) => crate::client::voice_transcript::commit_transcribe_voice(
                            account, *commit,
                        ),
                        None => Err(SdkError::AccountNotOpen(self.id.clone())),
                    };
                    let _ = reply.send(result);
                }
            }
            super::super::actor::PrivateCommand::ProjectActivity { activity, reply } => {
                if !reply.is_closed() {
                    let _ = reply.send(self.store_owner_activity(*activity));
                }
            }
            super::super::actor::PrivateCommand::Agent(command) => self.apply_agent(*command),
            super::super::actor::PrivateCommand::Capture(reply) => {
                if !reply.is_closed() {
                    let result = self.capture_backup();
                    let _ = reply.send(result);
                }
            }
            super::super::actor::PrivateCommand::JournalBackup { row, reply } => {
                self.journal_backup_job(&row, reply);
            }
            #[cfg(feature = "c-abi")]
            super::super::actor::PrivateCommand::ReleaseFiles { reply } => {
                let _ = reply.send(self.release_for_suspend().await);
            }
            #[cfg(feature = "c-abi")]
            super::super::actor::PrivateCommand::ReopenFiles { reply } => {
                let _ = reply.send(self.reopen_from_suspend());
            }
            #[cfg(feature = "c-abi")]
            super::super::actor::PrivateCommand::LiveCallProbe { reply } => {
                let _ = reply.send(Ok(self.has_live_call()));
            }
            #[cfg(feature = "c-abi")]
            super::super::actor::PrivateCommand::MediaTick { reply } => {
                let _ = reply.send(self.media_tick());
            }
        }
        Ok(())
    }

    async fn drop_group_routes_now(&mut self) -> Result<(), SdkError> {
        let account = self
            .state
            .accounts
            .get_mut(&self.id)
            .ok_or_else(|| SdkError::AccountNotOpen(self.id.clone()))?;
        let mut runtime_slot = None;
        let runtime = account.client.mls_runtime(&mut runtime_slot)?;
        let engine = crate::mls::group::GroupEngine::new(&account.client, runtime);
        engine.delete_routes_before_remove().await
    }

    pub(super) async fn apply(&mut self, command: AccountCommand) -> Result<bool, SdkError> {
        #[cfg(test)]
        let direct_component = command.admission.is_none() && command.private.is_none();
        let kind = match command.private.as_ref() {
            #[cfg(feature = "c-abi")]
            Some(super::super::actor::PrivateCommand::MediaTick { .. }) => "private_media_tick",
            #[cfg(feature = "c-abi")]
            Some(super::super::actor::PrivateCommand::LiveCallProbe { .. }) => "private_call_probe",
            Some(super::super::actor::PrivateCommand::CardSweep) => "private_card_sweep",
            Some(super::super::actor::PrivateCommand::GroupMediaPageHint { .. }) => {
                "private_group_media_hint"
            }
            Some(super::super::actor::PrivateCommand::VoiceTranscribeProgress { .. }) => {
                "private_voice_transcribe_progress"
            }
            Some(super::super::actor::PrivateCommand::Media { .. }) => "private_media",
            Some(_) => "private_command",
            None => &command.request.method,
        };
        let _work = crate::client::call::signal_trace::Work::start(
            kind,
            command.admission.as_ref().map(|admission| admission.admitted_at),
        );
        let method = command.request.method.clone();
        let started = tokio::time::Instant::now();
        // Time from the mailbox send to the start of this command on the actor.
        let mailbox_wait_ms = command.admission.as_ref().map(|admission| {
            u64::try_from(started.saturating_duration_since(admission.admitted_at).as_millis())
                .unwrap_or(u64::MAX)
        });
        tracing::debug!(
            phase = "actor_hold",
            event = "begin",
            method = %method,
            mailbox_wait_ms,
            "account command phase"
        );
        let stop = Box::pin(self.apply_command(command)).await;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::debug!(
            phase = "actor_hold",
            event = "end",
            method = %method,
            elapsed_ms,
            "account command phase"
        );
        super::command_park::set_final(false);
        // Direct component calls have no actor loop to drive their deferred reply.
        // Keep the same one-row completion step and yield between durable rows.
        // Admitted mailbox commands retain the production nonblocking return.
        #[cfg(test)]
        if direct_component && stop.is_ok() {
            while !self.publications.is_empty() {
                self.advance_publications()?;
                tokio::task::yield_now().await;
            }
        }
        self.refresh_media_active();
        stop
    }

    async fn park_command(&mut self, command: &mut AccountCommand) -> Result<bool, SdkError> {
        if command.private.as_ref().is_some_and(super::background::is_file_command) {
            let Some(backup) = command.private.take() else { return Ok(false) };
            self.apply_private(backup, &command.request).await?;
            return Ok(true);
        }
        if self.state.config.background.load(std::sync::atomic::Ordering::Acquire) {
            super::background::reject_suspended(command);
            return Ok(true);
        }
        Ok(false)
    }

    /// A download admitted by this command runs off the actor; its journal is served from the loop.
    /// Parks an upload that reached its worker. `None` means the waiter stays with that worker.
    fn park_upload_worker(
        &mut self,
        command: AccountCommand,
        reply: CommandReply,
    ) -> Option<(AccountCommand, CommandReply)> {
        let Some(upload) = self
            .state
            .accounts
            .get_mut(&self.id)
            .and_then(|account| account.attachment_send.upload.take())
        else {
            return Some((command, reply));
        };
        let operation = command.request.operation_id.clone().unwrap_or_default();
        self.attachment_sends.park(operation, command, reply, upload);
        None
    }

    fn park_download_worker(&mut self) {
        if let Some(import) = self
            .state
            .accounts
            .get_mut(&self.id)
            .and_then(|account| account.attachment_send.import.take())
        {
            self.attachment_sends.park_import(import);
        }
    }

    fn lifecycle_method(method: &str) -> bool {
        super::super::method_table::classify(method).is_some_and(|method| {
            method.route == super::super::method_table::MethodRoute::Lifecycle
        })
    }

    /// Stops transfers before a lifecycle command. `None` means the waiter was already answered.
    async fn preempt_if_lifecycle(
        &mut self,
        command: &AccountCommand,
        reply: CommandReply,
    ) -> Result<Option<CommandReply>, SdkError> {
        if !Self::lifecycle_method(&command.request.method) {
            return Ok(Some(reply));
        }
        let hold_transfers = command.request.method == "account.lock";
        if let Err(error) = self.preempt_network_tasks(hold_transfers).await {
            let _ = reply.send(Err(error));
            return Ok(None);
        }
        if command.request.method == "account.sign_out" {
            self.attachment_sends.abandon(super::attachment_sends::shutdown_draining);
        }
        Ok(Some(reply))
    }

    fn settle_transfer_hold(
        &mut self,
        method: &str,
        result: &Result<super::super::actor::ActorResponse, SdkError>,
    ) {
        let release = (method == "account.unlock" && result.is_ok())
            || (method == "account.lock" && result.is_err());
        if release {
            self.attachment_sends.clear_lifecycle_hold();
        }
    }

    async fn apply_command(&mut self, mut command: AccountCommand) -> Result<bool, SdkError> {
        if self.park_command(&mut command).await? {
            return Ok(false);
        }
        // Include an expired view in this command's durable prefix without
        // waiting for the subscription router inside its serial command slot.
        if let Err(error) = self.stage_networking_expiry() {
            self.note_networking_expiry(Err(error));
        }
        if !admit(&command) {
            return Ok(false);
        }

        #[cfg(test)]
        super::super::lifecycle::hold_claimed(&self.state.config, &command).await;
        if let Some(backup) = command.private.take() {
            self.apply_private(backup, &command.request).await?;
            return Ok(false);
        }
        if *self.shutdown.borrow() {
            return Ok(true);
        }
        let reply = command.reply.take().ok_or_else(stopped)?;
        if reply.is_closed() {
            return Ok(false);
        }
        let Some(reply) = self.preempt_if_lifecycle(&command, reply).await? else {
            return Ok(false);
        };
        let lifecycle = Self::lifecycle_method(&command.request.method);
        if self.pairing.busy(&command.request.method) {
            let _ = reply.send(Err(SdkError::PairingCode("Busy")));
            return Ok(false);
        }
        let Some((command, mut reply)) =
            Box::pin(self.prepare_dispatch(command, reply, lifecycle)).await
        else {
            return Ok(false);
        };
        if owned_command(&command.request.method) {
            self.start_owned_command(command, reply).await?;
            return Ok(false);
        }
        if let Some(refusal) = self.admit_attachment_send(&command) {
            let _ = reply.send(Err(refusal));
            return Ok(false);
        }
        self.stop_cancelled_upload(&command).await;
        if super::super::username_directory::handles(&command.request.method) {
            // Boxed: the username handler's future would otherwise enlarge every account command future on the stack.
            Box::pin(self.start_username(command, reply)).await;
            return Ok(false);
        }
        #[cfg(test)]
        let receive_gate_hook = self.receive_gate_hook.take();
        let command_timeout = self.timeouts.command;
        self.publish_live_sends();
        let (dispatched, stopping, cancelled, preempted) = self
            .ordinary_dispatch(
                &command,
                &mut reply,
                lifecycle,
                command_timeout,
                #[cfg(test)]
                receive_gate_hook,
            )
            .await;
        self.park_download_worker();
        let Some((command, reply)) = self.park_upload_worker(command, reply) else {
            return Ok(false);
        };
        if let Some(account) = self.state.accounts.get_mut(&self.id) {
            super::super::control_state::trim(account);
        }
        if stopping {
            return Ok(true);
        }
        if cancelled {
            if preempted {
                let error = self.preemption_error();
                let _ = reply.send(Err(error));
            }
            self.publish_after_cancel(&command.request).await;
            return Ok(false);
        }
        match dispatched {
            Dispatch::Park { deadline, generation } if !reply.is_closed() => {
                super::command_park::park(&self.id, command, reply, deadline, generation);
                Ok(false)
            }
            Dispatch::Park { .. } => Ok(false),
            Dispatch::Done(result) => {
                self.settle_transfer_hold(&command.request.method, &result);
                Ok(self.complete_command(&command, result, reply))
            }
        }
    }

    async fn prepare_dispatch(
        &mut self,
        command: AccountCommand,
        reply: CommandReply,
        lifecycle: bool,
    ) -> Option<(AccountCommand, CommandReply)> {
        let (mut command, reply) =
            if lifecycle { (command, reply) } else { self.defer_expiry_command(command, reply)? };
        if !lifecycle {
            let _phase =
                super::command_phase::Phase::start("network_prepare", &command.request.method);
            match self.prepare_network_step(&mut command).await {
                Ok(None) => {}
                Ok(Some(wait)) => {
                    super::command_park::park_network(&self.id, command, reply, wait);
                    return None;
                }
                Err(error) => {
                    let _ = reply.send(Err(error));
                    return None;
                }
            }
        }
        let (command, reply) = self.defer_recovery_layer(command, reply)?;
        let (command, reply) = self.defer_initial_receive(command, reply)?;
        self.defer_send_order(command, reply)
    }

    fn defer_recovery_layer(
        &self,
        command: AccountCommand,
        reply: CommandReply,
    ) -> Option<(AccountCommand, CommandReply)> {
        if command.request.method != "device.pair.begin" {
            return Some((command, reply));
        }
        let Some(admission) = &command.admission else {
            return Some((command, reply));
        };
        let deadline = admission.command_deadline;
        let generation = crate::custody::pairing::activate::INSTALL_GENERATION
            .load(std::sync::atomic::Ordering::Acquire);
        match self.recovery_layer_missing() {
            Ok(false) => return Some((command, reply)),
            Err(error) => {
                let _ = reply.send(Err(error));
                return None;
            }
            Ok(true) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = reply.send(Err(SdkError::PairingCode("PublicationPending")));
            return None;
        }
        // Recovery creates the primary without a declaration. Its first courier install
        // must settle before Issue freezes the head; parking releases this writer to do it.
        tracing::debug!(reason = "recovery_initial_layer", "pairing Issue waiting for publication");
        super::command_park::park(&self.id, command, reply, deadline, generation);
        None
    }

    fn recovery_layer_missing(&self) -> Result<bool, SdkError> {
        let Some(native) = self
            .state
            .accounts
            .get(&self.id)
            .and_then(|account| account.client.born_v3_account.as_deref())
        else {
            return Ok(false);
        };
        let body = &native.record().body;
        if native.branch_pending()
            || native.authority_blocked()
            || native.state() != crate::custody::CreationState::Live
            || body.principal_kind != ramflux_protocol::PrincipalKind::Human
            || body.master_certificate.body.range_index <= 1
        {
            return Ok(false);
        }
        let local = native.local_device_id()?;
        Ok(body.master_certificate.body.primary_device_ref.device_id == local
            && body
                .devices
                .iter()
                .any(|device| device.device_id == local && device.message_layer.is_none()))
    }

    fn publish_live_sends(&mut self) {
        let live = self.attachment_sends.operation_ids();
        if let Some(account) = self.state.accounts.get_mut(&self.id) {
            account.attachment_send.live = live;
        }
    }

    async fn ordinary_dispatch(
        &mut self,
        command: &AccountCommand,
        reply: &mut tokio::sync::oneshot::Sender<
            Result<super::super::actor::ActorResponse, SdkError>,
        >,
        lifecycle: bool,
        command_timeout: std::time::Duration,
        #[cfg(test)] receive_gate_hook: Option<super::ReceiveGateHook>,
    ) -> (Dispatch, bool, bool, bool) {
        let _phase = super::command_phase::Phase::start("mutation_apply", &command.request.method);
        let mut stopping = false;
        let mut cancelled = false;
        let mut preempted = false;
        let dispatched = if lifecycle {
            Dispatch::Done(
                super::super::mutations::execute(&mut self.state, &self.id, command).await,
            )
        } else {
            let final_attempt = super::command_park::is_final();
            let session =
                self.state.accounts.get(&self.id).and_then(|account| account.connection.clone());
            let dispatch_fut = async {
                #[cfg(test)]
                wait_receive_gate(receive_gate_hook).await;
                dispatch(&mut self.state, &self.id, command, command_timeout, final_attempt).await
            };
            tokio::pin!(dispatch_fut);
            tokio::select! {
                biased;
                _ = self.shutdown.changed() => {
                    // Hold the running command without driving it until any in-flight session
                    // exchange finishes (or the stop budget elapses). Dropping it immediately
                    // would cancel an orderer commit or Welcome already on the wire and retire
                    // the session before `flush_welcomes_before_stop` runs.
                    if let Some(session) = &session {
                        super::connection::wait_exchange_on_stop(session).await;
                    }
                    stopping = true;
                    Dispatch::Done(Err(stopped()))
                },
                _ = self.preempt.changed() => {
                    cancelled = true;
                    preempted = true;
                    Dispatch::Done(Err(stopped()))
                },
                () = reply.closed() => {
                    cancelled = true;
                    Dispatch::Done(Err(stopped()))
                },
                result = &mut dispatch_fut => result,
            }
        };
        (dispatched, stopping, cancelled, preempted)
    }

    /// A prepared send is parked or resumed off the actor. Returns the refusal for a live twin
    /// or an exhausted parking bound, and otherwise arms the send path for this admission.
    /// A parked upload stops before its cancel runs; its waiter resolves as cancelled.
    async fn stop_cancelled_upload(&mut self, command: &AccountCommand) {
        if command.request.method != "attachment.prepare.cancel" {
            return;
        }
        let Some(prepare) =
            command.request.body.get("prepare_id").and_then(serde_json::Value::as_str)
        else {
            return;
        };
        let account = self.state.accounts.get(&self.id);
        let _ = self
            .attachment_sends
            .drain(&self.id, account, super::attachment_sends::DrainScope::Cancel(prepare), || {
                crate::attachment_send::Refusal::new(crate::attachment_send::CODE_CANCELLED).into()
            })
            .await;
    }

    fn prepare_ids(command: &AccountCommand) -> Vec<String> {
        command.request.body.get("prepares").and_then(serde_json::Value::as_array).map_or_default(
            |rows| {
                rows.iter()
                    .filter_map(|row| {
                        row.get("prepare_id").and_then(serde_json::Value::as_str).map(str::to_owned)
                    })
                    .collect()
            },
        )
    }

    fn admit_attachment_send(&mut self, command: &AccountCommand) -> Option<SdkError> {
        let parking = super::super::publication_wait::carries_prepares(&command.request);
        let account = self.state.accounts.get_mut(&self.id);
        if let Some(account) = account {
            account.attachment_send.parking = false;
        }
        if !parking {
            return None;
        }
        let operation = command.request.operation_id.as_deref().unwrap_or_default();
        if self.attachment_sends.contains(operation) {
            return Some(
                ramflux_storage::StorageError::OperationReconciliationRequired {
                    key: operation.to_owned(),
                }
                .into(),
            );
        }
        if self.attachment_sends.take_resumed(operation) {
            return None;
        }
        if self.attachment_sends.full(operation) {
            return Some(super::super::command_admission::unavailable(
                "too many parked attachment sends",
            ));
        }
        if let Some(account) = self.state.accounts.get_mut(&self.id) {
            account.attachment_send.parking = true;
        }
        None
    }

    /// Restarts held sends whose user pause and lifecycle hold are both clear.
    ///
    /// # Errors
    /// Returns the error of the restarted command.
    pub(super) async fn release_ready_holds(&mut self) -> Result<bool, SdkError> {
        if self.attachment_sends.lifecycle_hold() {
            return Ok(false);
        }
        let operations = self.attachment_sends.held_operations();
        for operation in operations {
            let prepares = self.attachment_sends.held_prepares(&operation);
            let user_paused = match self.state.accounts.get(&self.id) {
                Some(account) => super::super::dispatch::conversation_send::user_pause_blocks(
                    &account.client,
                    &self.id,
                    &prepares,
                )?,
                None => true,
            };
            if user_paused {
                continue;
            }
            let Some((mut command, reply)) = self.attachment_sends.take_held(&operation) else {
                continue;
            };
            self.attachment_sends.mark_resumed(&operation);
            command.reply = Some(reply);
            if self.apply(command).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Serves one parked send's journal call, or applies its command again once the worker ended.
    pub(super) async fn service_attachment_send(
        &mut self,
        event: super::attachment_sends::Event,
    ) -> Result<bool, SdkError> {
        match event {
            super::attachment_sends::Event::Call(call) => {
                if let Some(account) = self.state.accounts.get(&self.id) {
                    super::super::dispatch::attachment_prepare::answer(account, call);
                }
                Ok(false)
            }
            super::attachment_sends::Event::ImportDone(import_id) => {
                self.attachment_sends.finish_import(&import_id);
                Ok(false)
            }
            super::attachment_sends::Event::Finished(operation) => {
                let Some((command, reply)) = self.attachment_sends.take(&operation) else {
                    return Ok(false);
                };
                let prepares = Self::prepare_ids(&command);
                let user_paused = match self.state.accounts.get(&self.id) {
                    Some(account) => {
                        super::super::dispatch::conversation_send::persist_user_pauses(
                            &account.client,
                            &self.id,
                            &prepares,
                        )?
                    }
                    None => true,
                };
                if self.attachment_sends.lifecycle_hold() || user_paused {
                    self.attachment_sends.keep(operation, command, reply);
                    return Ok(false);
                }
                let mut command = command;
                self.attachment_sends.mark_resumed(&operation);
                command.reply = Some(reply);
                self.apply(command).await
            }
        }
    }

    async fn publish_after_cancel(&mut self, request: &LocalBusFrame) {
        if super::super::generated_typing::is_transient(&request.method, &request.body) {
            return;
        }
        if let Err(error) = self.publish_queued_yielding(request).await {
            tracing::warn!(account_id = %self.id, %error,
                "cancelled request publication deferred; account remains open");
        }
    }

    pub(super) fn complete_command(
        &mut self,
        command: &AccountCommand,
        result: Result<super::super::actor::ActorResponse, SdkError>,
        reply: tokio::sync::oneshot::Sender<Result<super::super::actor::ActorResponse, SdkError>>,
    ) -> bool {
        let _phase =
            super::command_phase::Phase::start("completion_prepare", &command.request.method);
        if super::super::generated_typing::is_transient(
            &command.request.method,
            &command.request.body,
        ) {
            let _ = reply.send(result);
            return false;
        }
        // These admissions have already persisted their local records. They emit no
        // outbox-projected response state, and must not wait for an unrelated
        // receive/publication backlog before returning their stable handle.
        if matches!(
            command.request.method.as_str(),
            "attachment.import.begin" | "attachment.prepare.begin"
        ) {
            let _ = reply.send(result);
            return false;
        }
        let result = match self.initialize_readers() {
            Ok(()) => result,
            Err(error) => Err(error),
        };
        if let Err(SdkError::FreshHeadRequired { root } | SdkError::SenderManifestRequired { root }) =
            &result
            && let Some(account) = self.state.accounts.get(&self.id)
        {
            account.client.manifest_demand.request(root);
        }
        self.start_connection_or_defer();
        if (command.request.method == "account.unlock"
            || (command.request.method.starts_with("group.")
                && super::super::method_table::classify(&command.request.method).is_some_and(
                    |method| method.class == super::super::method_table::MethodClass::NeedsNetwork,
                )))
            && let Some(groups) = &self.groups
        {
            groups.request_read();
        }
        self.start_courier();
        // A read or idempotent replay has no new outbox work. Waking every courier here turns
        // status polling into maintenance queued ahead of the call's next writer step.
        let read_only =
            super::super::method_table::classify(&command.request.method).is_some_and(|method| {
                method.class == super::super::method_table::MethodClass::LocalRead
            });
        let replayed = self.state.accounts.get_mut(&self.id).is_some_and(|account| {
            std::mem::take(&mut account.last_command_replay)
                == super::super::state::CommandReplay::Replayed
        });
        if !read_only && !replayed {
            if let Some(courier) = &self.courier {
                courier.signal();
            }
            if let Some(connection) =
                self.state.accounts.get(&self.id).and_then(|account| account.connection.as_ref())
            {
                connection.wake_couriers();
            }
        }
        if self.state.accounts.contains_key(&self.id) {
            self.park_completion(&command.request, result, reply);
        } else {
            let _ = reply.send(result);
        }
        matches!(command.request.method.as_str(), "account.lock" | "account.sign_out")
            && self.state.accounts.is_empty()
    }
}

impl AccountRuntime {
    fn store_owner_activity(
        &self,
        activity: super::super::actor::OwnerActivity,
    ) -> Result<(), SdkError> {
        if activity.owner_id != self.id {
            tracing::warn!(
                owner_id = %activity.owner_id,
                account_id = %self.id,
                reason_code = "owner_actor_mismatch",
                "agent activity owner copy was not stored"
            );
            return Err(SdkError::AccountNotOpen(activity.owner_id));
        }
        // This thread's pause scope belongs to whichever account last armed it.
        // The copy is one short command; a foreign scope must not refuse it.
        let _guard = ramflux_storage::writer_budget::ServiceGuard::enter();
        let client = &local_bus_account(&self.state, &self.id)?.client;
        crate::client::agent_activity::store_owner_copy(
            client,
            &activity.state_kind,
            activity.record,
        )
    }

    pub(super) async fn start_owned_command(
        &mut self,
        command: AccountCommand,
        reply: tokio::sync::oneshot::Sender<Result<super::super::actor::ActorResponse, SdkError>>,
    ) -> Result<(), SdkError> {
        match command.request.method.as_str() {
            "device.transfer.begin"
            | "device.transfer.status"
            | "device.pair.join"
            | "device.pair.join_qr.accept"
            | "device.transfer.join" => {
                Box::pin(self.start_pairing_begin(command, reply)).await;
            }
            "object.fetch" => self.start_fetch(command, reply),
            "object.put.finish" => self.start_upload(command, reply).await?,
            _ => return Err(SdkError::LocalBus("unknown owned account command".into())),
        }
        Ok(())
    }
}

fn admit(command: &AccountCommand) -> bool {
    match &command.admission {
        None => true,
        Some(admission) => admission.claim() || admission.is_claimed(),
    }
}

fn owned_command(method: &str) -> bool {
    matches!(
        method,
        "device.transfer.begin"
            | "device.transfer.status"
            | "device.pair.join"
            | "device.pair.join_qr.accept"
            | "device.transfer.join"
            | "object.fetch"
            | "object.put.finish"
    )
}
