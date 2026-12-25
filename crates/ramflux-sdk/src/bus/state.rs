// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use super::connection_manager::{ConnectionHandle, SessionClient};
#[cfg(test)]
mod test_session;
use crate::prelude::*;

pub(crate) struct LocalBusDaemonState {
    pub(crate) account_index: Option<AccountIndex>,
    pub(crate) nodes: crate::node::NodeStore,
    pub(crate) config: LocalBusConfig,
    pub(crate) accounts: BTreeMap<String, LocalBusAccountState>,
    pub(crate) active_account_id: Option<String>,
    pub(crate) attended_accounts: BTreeSet<String>,
    pub(crate) subscribers: BTreeMap<u64, LocalBusSubscriber>,
}

pub(crate) struct LocalBusSubscriber {
    pub(crate) account_id: String,
    pub(crate) topics: BTreeSet<String>,
    pub(crate) outbound: super::outbound::LocalBusOutbound,
}

/// T25-A3 (CTRL-102 / OBJ-IPC-01): an in-flight bounded UPLOAD spool for one large `object.put`,
/// keyed by `operation_id` on the owning account. `object.put.begin` binds the content-and-intent
/// and opens the private (0600, `create_new`) spool file; each `object.put.chunk` appends bounded
/// plaintext at the verified `written` offset; `object.put.finish` reads the whole (<= 16 MiB)
/// plaintext back, verifies hash + len, then reuses the A2 durable commit. Any failure — and every
/// finish — removes the spool file AND its journal.
///
/// T25-A5 (OBJ-IPC-01): a durable crash-resume journal is now maintained alongside the spool. Each
/// chunk records `written` + `prefix_hash` (the BLAKE3 of the durably-written spool prefix) into a
/// fsync'd sidecar AFTER the spool bytes are fsync'd, so a mid-upload rfd `SIGKILL`/abort resumes
/// from the durable offset on restart instead of re-uploading from zero. `prefix_hasher` is the
/// incremental hasher whose current finalize is recorded into the journal each chunk.
pub(crate) struct ObjectPutSpoolSession {
    pub(crate) account_id: String,
    pub(crate) operation_id: String,
    pub(crate) object_id: String,
    pub(crate) total_len: usize,
    pub(crate) plaintext_hash: String,
    pub(crate) chunk_size: usize,
    pub(crate) relay_endpoint: Option<String>,
    pub(crate) relay_interrupt_after_chunks: Option<u32>,
    pub(crate) path: PathBuf,
    pub(crate) journal_path: PathBuf,
    pub(crate) file: std::fs::File,
    pub(crate) written: usize,
    pub(crate) prefix_hasher: ramflux_crypto::Blake3DomainHasher,
}

/// T25-A4 (CTRL-104 / OBJ-IPC-01): an in-flight bounded DOWNLOAD spool for one large `object.get`,
/// keyed by `operation_id` on the owning account. `object.get.begin` decrypts the whole (<= 16 MiB)
/// plaintext, spools it to a private (0600, `create_new`) temp file, and records `total_len` +
/// `plaintext_hash`; each `object.get.read` serves a bounded slice at the verified sequential
/// `read_offset`; `object.get.finish` (or a begin re-entry / the daemon-startup sweep) removes it. It
/// is in-memory only (no crash-resume journal: that is A5) so an rfd restart drops it and the orphan
/// file is swept on the next startup. Never echoes ciphertext.
pub(crate) struct ObjectGetSpoolSession {
    pub(crate) object_id: String,
    pub(crate) total_len: usize,
    pub(crate) plaintext_hash: String,
    pub(crate) path: PathBuf,
    pub(crate) file: std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>>,
    pub(crate) read_offset: usize,
}

impl Drop for ObjectGetSpoolSession {
    fn drop(&mut self) {
        self.file.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum CommandReplay {
    #[default]
    Fresh,
    Replayed,
}

pub(crate) struct LocalBusAccountState {
    pub(crate) timeouts: super::runtime_limits::RuntimeTimeouts,
    pub(crate) native_setup: Option<LocalBusConfig>,
    pub(crate) activation_pending: bool,
    pub(crate) head_refresh: super::couriers::head_refresh::RefreshState,
    pub(crate) branch_lease: super::account_runtime::branch_lease::State,
    pub(crate) layer_publish: super::couriers::layer_publish::LayerPublishState,
    pub(crate) pairing_own_sync: super::account_runtime::pairing_own_sync::PairingOwnSyncState,
    pub(crate) mls_tick: super::dispatch::conversation_security::TickThrottle,
    pub(crate) last_command_replay: CommandReplay,
    pub(crate) client: RamfluxClient,
    pub(crate) engine: Option<GatewaySessionEngine>,
    pub(crate) connection: Option<ConnectionHandle>,
    pub(crate) connection_work: Option<crate::bus::connection_manager::WorkSender>,
    /// Demanded head-refresh Apply. `None` until the account writer installs it.
    pub(crate) head_completion: Option<crate::bus::connection_manager::WorkSender>,
    pub(crate) transfer_slots: Option<super::transfer_slots::TransferSlots>,
    #[cfg(test)]
    pub(crate) test_connector:
        Option<std::sync::Arc<dyn super::connection_manager::SessionConnector>>,
    #[cfg(test)]
    pub(crate) test_pre_send_hold: Option<ramflux_storage::PreSendObjectHold>,
    #[cfg(test)]
    pub(crate) test_task_deliveries_applied: Option<tokio::sync::mpsc::Sender<String>>,
    /// Per-account relay QUIC connection pool (T24-A2), shared via `Arc`. Lazily built on first
    /// relay transfer and then owned by the account for its whole lifetime; each relay request
    /// takes only an `Arc::clone` (never moving the instance out), so a cancelled or failing
    /// request cannot leave the account without its pool. It persists across engine take/return and
    /// gateway reconnect, is a distinct instance per account (no process-global pool, and it is
    /// deliberately not stored inside the `GatewaySessionEngine`). `None` until first use; an rfd
    /// restart cold-rebuilds it.
    pub(crate) relay_quic_pool: Option<std::sync::Arc<ramflux_transport::RelayQuicPool>>,
    /// Endpoint and authority settings for the next connection. Not a sealing config: a native
    /// account's copy drops its device branch and source identity whenever its authority changes
    /// (unlock, pairing, role refresh) and regains them only when a session is installed. Anything
    /// that seals or signs an envelope outside a live session uses [`Self::sealing_config`].
    pub(crate) gateway_config: GatewaySessionConfig,
    /// Last `device.activity.report` send (ms); the SDK sends at most one per 60 s.
    pub(crate) last_activity_ms: Option<u64>,
    pub(crate) principal_commitment: String,
    pub(crate) target_delivery_id: String,
    pub(crate) pending_deliveries: Vec<GatewayInboxEntry>,
    pub(crate) acked_mailbox_positions: super::ack_cache::AckCache,
    pub(crate) calls: BTreeMap<String, LocalCallRecord>,
    pub(crate) call_lru: VecDeque<String>,
    pub(crate) a2i_lru: VecDeque<String>,
    pub(crate) bots: BTreeMap<String, LocalBotRecord>,
    pub(crate) pending_a2i: BTreeMap<String, A2iControlEvent>,
    pub(crate) mcp_registry: McpRegistry,
    pub(crate) mcp_grants: BTreeMap<String, LocalMcpGrantRecord>,
    pub(crate) mcp_standing_approvals: BTreeMap<String, LocalMcpStandingApprovalRecord>,
    pub(crate) mcp_pending_approvals: BTreeMap<String, LocalMcpApprovalRecord>,
    pub(crate) mcp_audit_log: Vec<LocalMcpAuditRecord>,
    pub(crate) task_approval_cursor: usize,
    pub(crate) task_ack_cursor: usize,
    pub(crate) task_forward_cursor: usize,
    /// In-band `notifications_cleared` frames not yet published as `device.notifications.cleared`.
    pub(crate) notifications_cleared_pending: u32,
    #[cfg(test)]
    pub(crate) task_forward_first: bool,
    pub(crate) task_courier_wake: Option<mpsc::Sender<()>>,
    pub(crate) task_prepared_manifests: BTreeMap<String, SdkDeviceManifestResponse>,
    pub(crate) task_prepared_only: bool,
    /// T25-A3 (OBJ-IPC-01): in-flight bounded UPLOAD spools, keyed by `operation_id`.
    pub(crate) object_put_spools: BTreeMap<String, ObjectPutSpoolSession>,
    /// T25-A4 (OBJ-IPC-01): in-flight bounded DOWNLOAD spools, keyed by `operation_id`.
    pub(crate) object_get_spools: BTreeMap<String, ObjectGetSpoolSession>,
    /// Cached receive-activation discriminator for `(connection generation, target)`.
    /// [`Self::invalidate_receive_active_cache`] must run after activation in the same generation.
    pub(crate) receive_active_cache: Option<(u64, String, bool)>,
    /// Prepared-send upload parked off the actor (`attachment_sends`).
    pub(crate) attachment_send: super::account_runtime::attachment_sends::Slot,
    /// Sealed conversation sends staged for the account runtime to submit.
    pub(crate) send_flight: super::dispatch::conversation_flight::Slot,
    /// Bounded in-memory cache of acknowledged gateway entries for `message.receipt.read`
    /// so scroll bursts on the same message return without repeating MLS seal or session I/O.
    pub(crate) sent_read_receipts: BTreeMap<String, (i64, GatewayInboxEntry)>,
    /// MLS runtime of this account, opened on first use by the debug.mls surface (MLS-0c, debug builds only).
    #[cfg(feature = "itest-mls-debug")]
    pub(crate) mls: Option<crate::mls::MlsRuntime>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct PersistedGatewayResume {
    previous_session_id: Option<String>,
    resume_token: Option<String>,
    last_seen_inbox_seq: u64,
}

impl LocalBusAccountState {
    pub(crate) const GATEWAY_RESUME_CHECKPOINT: &'static str = "gateway_session_resume.v1";

    pub(crate) fn pairing_own_sync_blocks_head_renewal(&self) -> Result<bool, SdkError> {
        self.pairing_own_sync.blocks_head_renewal(self.client.account_db()?)
    }

    pub(crate) fn signal_task_courier(&self) {
        if let Some(wake) = &self.task_courier_wake {
            let _ = wake.try_send(());
        }
    }
    #[cfg(test)]
    pub(crate) fn new(
        client: RamfluxClient,
        engine: GatewaySessionEngine,
        principal_commitment: String,
    ) -> Self {
        let gateway_config = engine.config.clone();
        let target_delivery_id = engine.target_delivery_id().to_owned();
        Self {
            timeouts: super::runtime_limits::RuntimeTimeouts::default(),
            native_setup: None,
            activation_pending: false,
            head_refresh: super::couriers::head_refresh::RefreshState::default(),
            branch_lease: super::account_runtime::branch_lease::State::default(),
            layer_publish: super::couriers::layer_publish::LayerPublishState::default(),
            pairing_own_sync:
                super::account_runtime::pairing_own_sync::PairingOwnSyncState::default(),
            mls_tick: super::dispatch::conversation_security::TickThrottle::default(),
            last_command_replay: CommandReplay::Fresh,
            client,
            engine: Some(engine),
            connection: None,
            connection_work: None,
            head_completion: None,
            transfer_slots: None,
            #[cfg(test)]
            test_connector: None,
            #[cfg(test)]
            test_pre_send_hold: None,
            #[cfg(test)]
            test_task_deliveries_applied: None,
            relay_quic_pool: None,
            last_activity_ms: None,
            gateway_config,
            principal_commitment,
            target_delivery_id,
            pending_deliveries: Vec::new(),
            acked_mailbox_positions: super::ack_cache::AckCache::new(),
            calls: BTreeMap::new(),
            call_lru: VecDeque::new(),
            a2i_lru: VecDeque::new(),
            bots: BTreeMap::new(),
            pending_a2i: BTreeMap::new(),
            mcp_registry: McpRegistry::new(),
            mcp_grants: BTreeMap::new(),
            mcp_standing_approvals: BTreeMap::new(),
            mcp_pending_approvals: BTreeMap::new(),
            mcp_audit_log: Vec::new(),
            task_approval_cursor: 0,
            task_ack_cursor: 0,
            task_forward_cursor: 0,
            notifications_cleared_pending: 0,
            #[cfg(test)]
            task_forward_first: false,
            task_courier_wake: None,
            task_prepared_manifests: BTreeMap::new(),
            task_prepared_only: false,
            object_put_spools: BTreeMap::new(),
            object_get_spools: BTreeMap::new(),
            receive_active_cache: None,
            attachment_send: super::account_runtime::attachment_sends::Slot::default(),
            send_flight: super::dispatch::conversation_flight::Slot::default(),
            sent_read_receipts: BTreeMap::new(),
            #[cfg(feature = "itest-mls-debug")]
            mls: None,
        }
    }

    pub(crate) fn disconnected(
        client: RamfluxClient,
        mut gateway_config: GatewaySessionConfig,
        principal_commitment: String,
    ) -> Self {
        // Actor handoff may reopen a new writer after the caller's old DB closes.
        // Bind networking to this actual owner rather than retaining its dead weak reader.
        if client.born_v3_account.is_some()
            && let Some(db) = client.active_account_db.as_ref()
        {
            gateway_config.pairing_admission =
                Some(std::sync::Arc::new(db.pairing_admission_reader()));
        }
        let target_delivery_id = gateway_config.target_delivery_id.clone();
        Self {
            timeouts: super::runtime_limits::RuntimeTimeouts::default(),
            native_setup: None,
            activation_pending: false,
            head_refresh: super::couriers::head_refresh::RefreshState::default(),
            branch_lease: super::account_runtime::branch_lease::State::default(),
            layer_publish: super::couriers::layer_publish::LayerPublishState::default(),
            pairing_own_sync:
                super::account_runtime::pairing_own_sync::PairingOwnSyncState::default(),
            mls_tick: super::dispatch::conversation_security::TickThrottle::default(),
            last_command_replay: CommandReplay::Fresh,
            client,
            engine: None,
            connection: None,
            connection_work: None,
            head_completion: None,
            transfer_slots: None,
            #[cfg(test)]
            test_connector: None,
            #[cfg(test)]
            test_pre_send_hold: None,
            #[cfg(test)]
            test_task_deliveries_applied: None,
            relay_quic_pool: None,
            last_activity_ms: None,
            gateway_config,
            principal_commitment,
            target_delivery_id,
            pending_deliveries: Vec::new(),
            acked_mailbox_positions: super::ack_cache::AckCache::new(),
            calls: BTreeMap::new(),
            call_lru: VecDeque::new(),
            a2i_lru: VecDeque::new(),
            bots: BTreeMap::new(),
            pending_a2i: BTreeMap::new(),
            mcp_registry: McpRegistry::new(),
            mcp_grants: BTreeMap::new(),
            mcp_standing_approvals: BTreeMap::new(),
            mcp_pending_approvals: BTreeMap::new(),
            mcp_audit_log: Vec::new(),
            task_approval_cursor: 0,
            task_ack_cursor: 0,
            task_forward_cursor: 0,
            notifications_cleared_pending: 0,
            #[cfg(test)]
            task_forward_first: false,
            task_courier_wake: None,
            task_prepared_manifests: BTreeMap::new(),
            task_prepared_only: false,
            object_put_spools: BTreeMap::new(),
            object_get_spools: BTreeMap::new(),
            receive_active_cache: None,
            attachment_send: super::account_runtime::attachment_sends::Slot::default(),
            send_flight: super::dispatch::conversation_flight::Slot::default(),
            sent_read_receipts: BTreeMap::new(),
            #[cfg(feature = "itest-mls-debug")]
            mls: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn merge_deliveries(
        &mut self,
        entries: Vec<GatewayInboxEntry>,
    ) -> Result<Vec<GatewayInboxEntry>, SdkError> {
        let mut fresh = Vec::new();
        for entry in entries {
            let receiver = self.client.owned_device_identity()?;
            let position = (receiver.clone(), entry.target_delivery_id.clone(), entry.inbox_seq);
            if self.acked_mailbox_positions.contains(&position)
                || self.client.account_db()?.has_gateway_ack(
                    &receiver,
                    &entry.target_delivery_id,
                    entry.inbox_seq,
                )?
                || self.pending_deliveries.iter().any(|pending| {
                    pending.target_delivery_id == entry.target_delivery_id
                        && pending.inbox_seq == entry.inbox_seq
                })
            {
                continue;
            }
            self.pending_deliveries.push(entry.clone());
            fresh.push(entry);
        }
        Ok(fresh)
    }

    pub(crate) fn mark_acked(&mut self, envelope_id: &str) -> Result<(), SdkError> {
        // The compatibility ACK endpoint accepts an ID only when the node can prove it unique.
        // Cache a position only when the local pending page identifies exactly one delivery too.
        let mut matches = self
            .pending_deliveries
            .iter()
            .filter(|entry| entry.envelope.envelope_id == envelope_id);
        let position =
            matches.next().map(|entry| (entry.target_delivery_id.clone(), entry.inbox_seq));
        if matches.next().is_some() {
            return Ok(());
        }
        if let Some((target, seq)) = position {
            let receiver = self.client.owned_device_identity()?;
            self.client.account_db()?.remember_gateway_ack(&receiver, &target, seq)?;
            self.acked_mailbox_positions.insert((receiver, target.clone(), seq));
            self.pending_deliveries
                .retain(|entry| entry.target_delivery_id != target || entry.inbox_seq != seq);
        }
        Ok(())
    }

    pub(crate) async fn prepare_native_branch(&mut self) -> Result<(), SdkError> {
        // A scripted gateway speaks ordinary session frames. The branch is already
        // created, and this config carries no node selection to register.
        #[cfg(test)]
        if self.gateway_config.custody.is_none()
            && !self.gateway_config.custody_networking_pending
            && self.gateway_config.device_branch.is_some()
            && self.client.device_branch.is_some()
        {
            return Ok(());
        }
        tokio::time::timeout(
            self.timeouts.network_wait,
            super::native_account::configure_pending(self),
        )
        .await
        .map_err(|_| SdkError::NodeTimeout {
            retry_after_ms: crate::node::NODE_RETRY_AFTER_MS,
        })??;
        tokio::time::timeout(
            self.timeouts.network_wait,
            super::native_account::refresh_public_authority(self),
        )
        .await
        .map_err(|_| SdkError::NodeTimeout {
            retry_after_ms: crate::node::NODE_RETRY_AFTER_MS,
        })??;
        let custody = self.gateway_config.custody.as_ref().ok_or(SdkError::NetworkingPending)?;
        if self.client.device_branch.is_none() {
            tokio::time::timeout(
                self.timeouts.network_wait,
                self.client.initialize_born_v3_branch(
                    &self.gateway_config.device_id,
                    std::sync::Arc::clone(&custody.vault),
                ),
            )
            .await
            .map_err(|_| SdkError::NodeTimeout {
                retry_after_ms: crate::node::NODE_RETRY_AFTER_MS,
            })??;
        }
        Ok(())
    }

    pub(crate) fn invalidate_receive_active_cache(&mut self) {
        self.receive_active_cache = None;
    }

    /// Live session mode. `start_connection` moves the engine onto the worker, so the
    /// connection handle is the production source; a test carrier on `engine` still wins.
    pub(crate) fn session_delivery_mode(&self) -> Option<&'static str> {
        self.bound_session_mode().map(|mode| mode.receive_label())
    }

    pub(crate) fn bound_session_mode(&self) -> Option<crate::gateway::session_push::SessionMode> {
        if let Some(engine) = self.engine.as_ref() {
            return Some(engine.mode.clone());
        }
        self.connection.as_ref().map(ConnectionHandle::session_mode)
    }

    /// The config an envelope is sealed and signed with by a courier that does not hold a session.
    /// A native account's stored config names neither its device branch (which signs the envelope)
    /// nor a source identity (the envelope's source root, which the receiver's report check
    /// reads); a session fills the branch in the same way (`connection_config`). Fields already
    /// present are kept. Only this method and session metadata can mint a [`SealingConfig`].
    /// # Errors
    /// The account has no owned device identity yet, or the branch is still missing.
    pub(crate) fn sealing_config(&self) -> Result<crate::SealingConfig, SdkError> {
        crate::SealingConfig::from_account(self)
    }

    pub(crate) fn connection_config(&self) -> Result<GatewaySessionConfig, SdkError> {
        let mut config = self.gateway_config.clone();
        let target = self.target_delivery_id.clone();
        config.last_seen_inbox_seq =
            self.client.gateway_cursor(&target)?.max(self.client.gateway_receive_cursor(&target)?);
        self.restore_gateway_resume_checkpoint(&mut config)?;
        if config.device_branch.is_none() {
            config.device_branch = self.client.device_branch.clone().map(std::sync::Arc::new);
        }
        {
            let now = now_unix_timestamp();
            let mut backpressure =
                super::contact_backpressure::Backpressure::load(&self.client, now)?;
            backpressure.clamp_inactive_resume_to_due_floor(&self.client, &target, now)?;
        }
        crate::gateway::apply_session_push_advertise(
            &mut config,
            self.client.account_db()?.receive_activation()?,
        );
        Ok(config)
    }

    pub(crate) fn start_connection(&mut self) -> Result<(), SdkError> {
        if self.connection.is_none() {
            self.invalidate_receive_active_cache();
            let config = self.connection_config()?;
            let connector: std::sync::Arc<dyn super::connection_manager::SessionConnector> =
                std::sync::Arc::new(super::connection_manager::GatewayConnector {
                    timeouts: self.timeouts.clone(),
                });
            #[cfg(test)]
            let connector = self.test_connector.clone().unwrap_or(connector);
            self.connection = Some(ConnectionHandle::start_with(
                config,
                self.engine.take(),
                self.timeouts.clone(),
                connector,
                self.connection_work.clone(),
                self.head_completion.clone(),
            ));
            if self.client.born_v3_account.is_some()
                && let Some(handle) = &self.connection
                && let Err(error) =
                    super::networking_events::record_session(self, &handle.snapshot())
            {
                tracing::warn!(%error,
                    "account session started; networking snapshot reset deferred");
            }
        }
        Ok(())
    }

    pub(crate) fn ensure_gateway_live(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SdkError>> + '_>> {
        Box::pin(async move {
            if self.client.born_v3_account.is_none() {
                return Err(SdkError::IdentityRootMissing);
            }
            if self.connection.as_ref().is_some_and(ConnectionHandle::retirement_requested)
                && self.connection_work.is_none()
                && let Some(handle) = self.connection.take()
            {
                handle.stop().await;
            }
            self.start_connection()?;
            let handle = self.connection.as_ref().ok_or(SdkError::GatewaySessionNotEstablished)?;
            handle.require_live(self.timeouts.network_wait).await?;
            if let Some(metadata) = handle.metadata() {
                self.gateway_config = metadata.config;
                self.target_delivery_id.clone_from(&self.gateway_config.target_delivery_id);
                self.finish_restored_resume_checkpoint(true)?;
            }
            Ok(())
        })
    }

    pub(crate) async fn session_client(&mut self) -> Result<SessionClient, SdkError> {
        self.ensure_gateway_live().await?;
        self.live_session_client()
    }

    /// Capture the current capability for a local writer step without waiting for a connection.
    pub(crate) fn live_session_client(&self) -> Result<SessionClient, SdkError> {
        let handle = self.connection.clone().ok_or(SdkError::GatewaySessionNotEstablished)?;
        let snapshot = handle.snapshot();
        if snapshot.state != super::connection_manager::NetworkingState::Live {
            return Err(handle.pending());
        }
        let metadata = handle.metadata().ok_or(SdkError::GatewaySessionNotEstablished)?;
        if metadata.generation != snapshot.generation {
            return Err(handle.pending());
        }
        let deadline = super::command_admission::current_deadline()
            .unwrap_or_else(|| tokio::time::Instant::now() + self.timeouts.call);
        Ok(SessionClient::new(handle, metadata, deadline))
    }

    pub(crate) fn finish_restored_resume_checkpoint(&self, restored: bool) -> Result<(), SdkError> {
        if restored {
            self.checkpoint_if_changed(Self::GATEWAY_RESUME_CHECKPOINT, "")?;
        }
        Ok(())
    }

    /// Repeated session housekeeping must not enqueue an unchanged checkpoint in the outbox.
    fn checkpoint_if_changed(&self, name: &str, value: &str) -> Result<(), SdkError> {
        if self.client.projection_checkpoint(name)?.as_deref() != Some(value) {
            self.client.set_projection_checkpoint(name, value)?;
        }
        Ok(())
    }

    fn restore_gateway_resume_checkpoint(
        &self,
        config: &mut GatewaySessionConfig,
    ) -> Result<bool, SdkError> {
        let Some(checkpoint) =
            self.client.projection_checkpoint(Self::GATEWAY_RESUME_CHECKPOINT)?
        else {
            return Ok(false);
        };
        if checkpoint.is_empty() {
            return Ok(false);
        }
        let persisted: PersistedGatewayResume = serde_json::from_str(&checkpoint)?;
        config.previous_session_id = persisted.previous_session_id;
        config.resume_token = persisted.resume_token;
        config.last_seen_inbox_seq = config.last_seen_inbox_seq.max(persisted.last_seen_inbox_seq);
        Ok(true)
    }

    pub(crate) fn session_route_matches(&self, config: &GatewaySessionConfig) -> bool {
        let current = &self.gateway_config;
        config.device_epoch == current.device_epoch
            && config.target_delivery_id == current.target_delivery_id
            && config.gateway_addr == current.gateway_addr
            && config.principal_id == current.principal_id
            && config.device_id == current.device_id
    }

    pub(crate) fn apply_session_metadata(&mut self, client: SessionClient) {
        if self.connection.as_ref().is_some_and(|handle| handle.generation() == client.generation())
            && self.session_route_matches(&client.config)
        {
            self.apply_resume_metadata(client.config);
        }
    }

    pub(crate) fn apply_resume_metadata(&mut self, config: GatewaySessionConfig) {
        self.gateway_config.previous_session_id = config.previous_session_id;
        self.gateway_config.resume_token = config.resume_token;
        self.gateway_config.last_seen_inbox_seq =
            self.gateway_config.last_seen_inbox_seq.max(config.last_seen_inbox_seq);
        // The key set store is shared with the session; only a pending failed save is retried.
        self.gateway_config.push.retry_save();
    }

    pub(crate) fn retire_session(&mut self, client: &SessionClient) -> Result<(), SdkError> {
        let Some(connection) = &self.connection else {
            return Ok(());
        };
        if connection.generation() != client.generation() {
            return Ok(());
        }
        let candidate = connection.metadata().map(|metadata| metadata.config);
        let candidate = candidate.as_ref().unwrap_or(&client.config);
        let config = if self.session_route_matches(&client.config)
            && self.session_route_matches(candidate)
        {
            candidate
        } else {
            &self.gateway_config
        };
        connection.request_retirement(
            client.generation(),
            super::connection_manager::DisconnectReason::CallTimeout,
        );
        let config = config.clone();
        self.checkpoint_gateway_resume_from(&config)?;
        self.apply_resume_metadata(config);
        Ok(())
    }

    pub(super) fn checkpoint_gateway_resume_from(
        &self,
        config: &GatewaySessionConfig,
    ) -> Result<(), SdkError> {
        let persisted = PersistedGatewayResume {
            previous_session_id: config.previous_session_id.clone(),
            resume_token: config.resume_token.clone(),
            last_seen_inbox_seq: config.last_seen_inbox_seq,
        };
        self.checkpoint_if_changed(
            Self::GATEWAY_RESUME_CHECKPOINT,
            &serde_json::to_string(&persisted)?,
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn has_pooled_engine(&self) -> bool {
        self.engine.is_some()
            || self.connection.as_ref().is_some_and(|handle| {
                handle.snapshot().state == super::connection_manager::NetworkingState::Live
                    && !handle.retirement_requested()
            })
    }

    /// Saves the engine's push route control sequence when it advanced, so the next
    /// sequence after a restart is `max(saved + 1, now_ms)`.
    pub(crate) fn persist_push_route_seq(&mut self) {
        let Some(seq) = self
            .connection
            .as_ref()
            .and_then(ConnectionHandle::metadata)
            .map(|metadata| metadata.config.push_route_last_seq)
            .or_else(|| self.engine.as_ref().map(|engine| engine.config.push_route_last_seq))
        else {
            return;
        };
        let checkpoint = crate::bus::dispatch::device::PUSH_ROUTE_SEQ_CHECKPOINT;
        let saved = self
            .client
            .projection_checkpoint(checkpoint)
            .ok()
            .flatten()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        if seq <= saved {
            return;
        }
        match self.client.set_projection_checkpoint(checkpoint, &seq.to_string()) {
            Ok(()) => self.gateway_config.push_route_last_seq = seq,
            Err(error) => tracing::warn!(%error, "push route sequence not persisted"),
        }
    }

    /// Once the engine has confirmed a background deregistration, drop the persisted
    /// pending marker so later starts do not deregister again.
    pub(crate) fn forget_confirmed_push_clear(&mut self) {
        let confirmed =
            self.connection.as_ref().and_then(ConnectionHandle::metadata).is_some_and(|metadata| {
                metadata.config.push_routes.is_empty()
                    && metadata.config.push_route_clears.is_empty()
                    && !metadata.config.push_route_clear_pending
            }) || self.engine.as_ref().is_some_and(|engine| {
                engine.config.push_routes.is_empty()
                    && engine.config.push_route_clears.is_empty()
                    && !engine.config.push_route_clear_pending
            });
        if !confirmed {
            return;
        }
        let checkpoint = crate::bus::dispatch::device::PUSH_ROUTE_CHECKPOINT;
        match self
            .checkpoint_if_changed(checkpoint, crate::bus::dispatch::device::EMPTY_PUSH_ROUTE_BOOK)
        {
            Ok(()) => self.gateway_config.push_route_clear_pending = false,
            Err(error) => tracing::warn!(%error, "push route clear confirmation not persisted"),
        }
    }

    /// Returns a shared handle to the account's relay QUIC pool, installing it (with the current
    /// safe functional defaults) on first use. The pool **instance lives on the account** for the
    /// account's whole lifetime; callers hold only an `Arc::clone` for the duration of their
    /// request, so a cancelled or failing request drops only the clone and can never leave the
    /// account without its pool. This is genuine persistent per-account ownership — an `Arc`, not a
    /// process-global, and it needs no lock across `.await`. Different accounts lazily build
    /// distinct `Arc`s. On config-creation failure the account is left unchanged and a clear error
    /// is returned.
    pub(crate) fn relay_quic_pool(
        &mut self,
    ) -> Result<std::sync::Arc<ramflux_transport::RelayQuicPool>, SdkError> {
        if let Some(pool) = self.relay_quic_pool.as_ref() {
            return Ok(std::sync::Arc::clone(pool));
        }
        let config =
            ramflux_transport::RelayQuicPoolConfig::functional_default().map_err(|error| {
                SdkError::Transport(ramflux_transport::TransportError::Quic(format!(
                    "relay QUIC pool config: {error}"
                )))
            })?;
        // The relay follows the gateway's network memory: the same network key, and a gateway
        // that remembers TCP-TLS here makes the relay skip QUIC as well.
        let monitor = self.gateway_config.network_monitor.clone();
        let hint: ramflux_transport::RelayCarrierHintSource =
            std::sync::Arc::new(move || monitor.relay_carrier_hint(std::time::Instant::now()));
        let pool =
            std::sync::Arc::new(ramflux_transport::RelayQuicPool::with_carrier_hint(config, hint));
        self.relay_quic_pool = Some(std::sync::Arc::clone(&pool));
        Ok(pool)
    }
}
#[derive(Clone)]
pub(crate) struct LocalBusConnectionState {
    pub(crate) credential_channel: Option<
        std::sync::Arc<crate::custody::pairing::private_credential::PrivateCredentialChannel>,
    >,
    /// Socket clients answer `device.credential.request`. The in-process carrier does not.
    pub(crate) credential_prompts: bool,
    pub(crate) connection_id: u64,
    pub(crate) outbound: super::outbound::LocalBusOutbound,
    pub(crate) topics: BTreeSet<String>,
    pub(crate) attended_account_id: Option<String>,
    pub(crate) pending_events: Vec<LocalBusFrame>,
}

impl LocalBusConnectionState {
    pub(crate) fn new(
        connection_id: u64,
        outbound: impl Into<super::outbound::LocalBusOutbound>,
    ) -> Self {
        Self {
            credential_channel: None,
            credential_prompts: true,
            connection_id,
            outbound: outbound.into(),
            topics: BTreeSet::new(),
            attended_account_id: None,
            pending_events: Vec::new(),
        }
    }

    pub(crate) fn with_credentials(
        mut self,
        channel: std::sync::Arc<
            crate::custody::pairing::private_credential::PrivateCredentialChannel,
        >,
        prompts: bool,
    ) -> Self {
        self.credential_channel = Some(channel);
        self.credential_prompts = prompts;
        self
    }

    pub(crate) fn push_event(&mut self, event: LocalBusFrame) {
        self.pending_events.push(event);
    }

    pub(crate) fn drain_events(&mut self) -> Vec<LocalBusFrame> {
        std::mem::take(&mut self.pending_events)
    }
}

impl LocalBusDaemonState {
    pub(crate) fn register_subscription(
        &mut self,
        connection: &LocalBusConnectionState,
        account_id: String,
    ) {
        self.subscribers.insert(
            connection.connection_id,
            LocalBusSubscriber {
                account_id,
                topics: connection.topics.clone(),
                outbound: connection.outbound.clone(),
            },
        );
    }

    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn unregister_connection(&mut self, connection_id: u64) {
        self.subscribers.remove(&connection_id);
    }

    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn broadcast_events(&mut self, events: &[LocalBusFrame]) {
        let mut stale_connections = BTreeSet::new();
        for event in events {
            let Some(account_id) = event.account_id.as_deref() else {
                continue;
            };
            for (connection_id, subscriber) in &self.subscribers {
                if subscriber.account_id != account_id || !subscriber.topics.contains(&event.method)
                {
                    continue;
                }
                match subscriber.outbound.try_send(event.clone()) {
                    Ok(()) => {}
                    Err(_) => {
                        stale_connections.insert(*connection_id);
                    }
                }
            }
        }
        for connection_id in stale_connections {
            self.subscribers.remove(&connection_id);
        }
    }
}

#[cfg(test)]
mod t24a2_pool_ownership_tests {
    //! T24-A2 pool ownership: each account owns its own `RelayQuicPool` via `Arc` for its whole
    //! lifetime (never a process-global). Requests hold only an `Arc::clone`, so a cancelled or
    //! failing request drops only the clone and never the account's pool. The
    //! engine-reconnect-keeps-pool property is structural — `take_live_engine`/`put_engine` only
    //! touch `self.engine`, a distinct field from `self.relay_quic_pool` — and is additionally
    //! exercised end-to-end by the s55/s56 realnet regression.
    use super::LocalBusAccountState;
    use crate::gateway::{GatewayQuicEndpointConfig, GatewaySessionConfig};
    use crate::prelude::RamfluxClient;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;

    fn test_account() -> LocalBusAccountState {
        let gateway = GatewaySessionConfig::quic(GatewayQuicEndpointConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            gateway_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            server_name: "ramflux-gateway".to_owned(),
            ca_cert: PathBuf::from("ca.pem"),
            principal_id: "principal_pool_test".to_owned(),
            device_id: "device_pool_test".to_owned(),
            target_delivery_id: "target_pool_test".to_owned(),
            prekey_http_url: None,
        });
        LocalBusAccountState::disconnected(
            RamfluxClient::new(),
            gateway,
            "principal_pool_test".to_owned(),
        )
    }

    #[test]
    fn accessor_installs_once_and_returns_the_same_arc_per_account() -> Result<(), crate::SdkError>
    {
        let mut account = test_account();
        assert!(account.relay_quic_pool.is_none(), "no pool until first relay transfer");
        let first = account.relay_quic_pool()?;
        assert!(
            account.relay_quic_pool.is_some(),
            "pool is installed on the account, not moved out"
        );
        let second = account.relay_quic_pool()?;
        assert!(Arc::ptr_eq(&first, &second), "same account returns the same pool instance");
        Ok(())
    }

    #[test]
    fn different_accounts_get_distinct_pool_instances() -> Result<(), crate::SdkError> {
        let mut account_a = test_account();
        let mut account_b = test_account();
        let pool_a = account_a.relay_quic_pool()?;
        let pool_b = account_b.relay_quic_pool()?;
        assert!(!Arc::ptr_eq(&pool_a, &pool_b), "each account owns a distinct pool (no global)");
        Ok(())
    }

    #[test]
    fn dropping_a_request_clone_leaves_the_account_pool_intact() -> Result<(), crate::SdkError> {
        // Models a request (or an aborted future) that acquired the pool clone and then ended: the
        // clone is dropped, but the account's own Arc must remain, so a later request sees the very
        // same instance rather than a silent cold rebuild.
        let mut account = test_account();
        let original = account.relay_quic_pool()?;
        {
            let request_clone = account.relay_quic_pool()?;
            // ... future cancelled / dropped here ...
            drop(request_clone);
        }
        assert!(
            account.relay_quic_pool.is_some(),
            "account keeps its pool after a clone is dropped"
        );
        let after = account.relay_quic_pool()?;
        assert!(Arc::ptr_eq(&original, &after), "no cold rebuild after a dropped request clone");
        Ok(())
    }

    #[test]
    fn account_retains_pool_across_simulated_pre_business_and_relay_errors()
    -> Result<(), crate::SdkError> {
        let mut account = test_account();
        let original = account.relay_quic_pool()?;
        // A pre-business validation error path: acquire the clone, then bail with an error before
        // the relay send. The `?`-propagated early return drops only the clone.
        let pre_business: Result<(), crate::SdkError> = (|| {
            let _clone = account.relay_quic_pool()?;
            Err(crate::SdkError::LocalBus("simulated pre-business rejection".to_owned()))
        })();
        assert!(pre_business.is_err());
        // A relay error path: acquire the clone, then the relay attempt fails.
        let relay_failure: Result<(), crate::SdkError> = (|| {
            let _clone = account.relay_quic_pool()?;
            Err(crate::SdkError::Transport(ramflux_transport::TransportError::Quic(
                "simulated relay failure".to_owned(),
            )))
        })();
        assert!(relay_failure.is_err());
        // After both error paths the account still owns the original pool instance.
        let after = account.relay_quic_pool()?;
        assert!(
            Arc::ptr_eq(&original, &after),
            "pool survives pre-business and relay error paths (persistent ownership)"
        );
        Ok(())
    }

    #[test]
    fn pool_is_dropped_with_its_account_no_global_leak() -> Result<(), crate::SdkError> {
        for _index in 0..8 {
            let mut account = test_account();
            assert!(account.relay_quic_pool.is_none());
            let _pool = account.relay_quic_pool()?;
            assert!(account.relay_quic_pool.is_some());
            drop(account);
        }
        assert!(test_account().relay_quic_pool.is_none(), "no global pool leaks across accounts");
        Ok(())
    }
}

#[cfg(test)]
mod forward_resume_tests;
