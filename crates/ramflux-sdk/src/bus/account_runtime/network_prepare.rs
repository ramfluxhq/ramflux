// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Nonblocking command admission while the session and authority heads become ready.

use super::{AccountRuntime, head_demand::HeadDemand, head_refresh};
use crate::SdkError;
use crate::bus::actor::AccountCommand;
use crate::bus::command_admission::CommandAdmission;
use crate::bus::connection_manager::{ConnectionHandle, NetworkingState};
use crate::bus::mutation_intent::MutationIntent;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::time::Instant;

pub(super) struct NetworkWait {
    pub deadline: Instant,
    pub changed: watch::Receiver<u64>,
    // Writer priority only: this does not occupy either command mailbox.
    pub _demand: Option<HeadDemand>,
    #[cfg(test)]
    pub _live_waiter: Option<crate::bus::connection_manager::LiveWaiter>,
}

impl AccountRuntime {
    /// Production admission is one synchronous poll, with an already-ready result future.
    #[cfg(not(test))]
    pub(super) fn prepare_network_step(
        &mut self,
        command: &mut AccountCommand,
    ) -> std::future::Ready<Result<Option<NetworkWait>, SdkError>> {
        std::future::ready(self.prepare_network(command))
    }

    /// Direct component fixtures retain their existing inline executor without a mailbox.
    #[cfg(test)]
    pub(super) async fn prepare_network_step(
        &mut self,
        command: &mut AccountCommand,
    ) -> Result<Option<NetworkWait>, SdkError> {
        if command.admission.is_none() {
            self.prepare_command_network(command).await?;
            return Ok(None);
        }
        self.prepare_network(command)
    }

    pub(super) fn prepare_network(
        &mut self,
        command: &mut AccountCommand,
    ) -> Result<Option<NetworkWait>, SdkError> {
        let Some(connection) = self.network_connection(command)? else {
            return Ok(None);
        };
        // Internal commands can enter directly, without a caller's admission object.
        let admission = command.admission.get_or_insert_with(|| {
            let admission = Arc::new(CommandAdmission::new(Instant::now(), &self.timeouts));
            let _ = admission.claim();
            admission
        });
        let attachment_enable = command.request.method == "attachment.enable";
        let deadline = if attachment_enable {
            admission.command_deadline
        } else {
            // Queue residence must not consume the readiness window. Allow one
            // bounded reconnect retry while preserving the absolute command fence.
            admission.network_deadline(self.timeouts.network_wait)
        };
        // Subscribe before checking readiness or enqueueing a head request.
        let changed = connection.snapshot_watch();
        let live = connection.snapshot().state == NetworkingState::Live;
        if attachment_enable {
            admission.set_readiness_pending(!live);
        }
        if !live {
            let non_blocking_poll = command.request.method == "message.receive"
                && (command.request.sdk_api == "agent"
                    || command
                        .request
                        .body
                        .get("non_blocking")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false));
            if non_blocking_poll {
                return Err(connection.pending());
            }
            tracing::debug!(
                admitted_elapsed_ms = admission.admitted_at.elapsed().as_millis(),
                readiness_remaining_ms =
                    deadline.saturating_duration_since(Instant::now()).as_millis(),
                "command awaiting account reconnect"
            );
            #[cfg(test)]
            if let Some(gate) = &self.state.config.test_network_command_gate {
                gate.waiting.notify_one();
            }
            return if Instant::now() >= deadline {
                Err(connection.pending())
            } else {
                Ok(Some(NetworkWait {
                    deadline,
                    changed,
                    _demand: None,
                    #[cfg(test)]
                    _live_waiter: Some(connection.test_live_waiter()),
                }))
            };
        }
        let since = admission.network_started();
        self.refuse_ineligible_explicit_send(command)?;
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Ok(None);
        };
        let roots = head_refresh::stale_roots_since(account, &command.request, Some(since))?;
        if let Some(error) = account.head_refresh.take_demanded_foreign(&roots, since) {
            return Err(error);
        }
        if roots.is_empty() {
            return Ok(None);
        }
        if Instant::now() >= deadline {
            return Err(head_refresh::pending(account));
        }
        for root in roots {
            if !account.head_refresh.enqueue(root) {
                return Err(head_refresh::pending(account));
            }
        }
        Ok(Some(NetworkWait {
            deadline,
            changed,
            _demand: Some(HeadDemand::arm(&self.command_waiting)),
            #[cfg(test)]
            _live_waiter: None,
        }))
    }

    fn network_connection(
        &self,
        command: &AccountCommand,
    ) -> Result<Option<ConnectionHandle>, SdkError> {
        let Some(account) = self.state.accounts.get(&self.id) else {
            return Ok(None);
        };
        if !crate::bus::method_table::account_requires_network(&command.request, account) {
            return Ok(None);
        }
        if account.client.account_db()?.authority_refresh_pending()? {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        let intent = MutationIntent::new(&command.request)?;
        if intent.lookup(account.client.account_db()?)?.is_some()
            || command.request.method == "object.fetch"
        {
            return Ok(None);
        }
        if intent.key.is_none()
            && command.request.method == "object.put.finish"
            && crate::bus::dispatch::object::lookup_finish_receipt(account, &command.request)?
                .is_some()
        {
            return Ok(None);
        }
        account.connection.clone().map(Some).ok_or(SdkError::NetworkingPending)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    use serde_json::json;

    use crate::LocalBusConfig;
    use crate::bus::connection_manager::{SessionConnector, SessionFuture};
    use crate::bus::protocol::LocalBusFrame;
    use crate::bus::state::LocalBusConnectionState;
    use crate::bus::supervisor::Supervisor;
    use crate::gateway::{GatewaySessionConfig, GatewaySessionEngine};

    struct PendingOfflineConnector;
    impl SessionConnector for PendingOfflineConnector {
        fn connect(
            &self,
            _config: GatewaySessionConfig,
            _deadline: tokio::time::Instant,
        ) -> SessionFuture<'_, GatewaySessionEngine> {
            Box::pin(std::future::pending())
        }
    }

    #[test]
    fn non_blocking_and_agent_message_receive_fail_fast_offline_without_parking_account_actor()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let dir = tempfile::tempdir()?;
            let mut config = LocalBusConfig::new(dir.path().join("rfd.sock"), dir.path());
            config.test_suppress_receive_timers = true;
            config.test_session_connector = Some(Arc::new(PendingOfflineConnector));

            let account_id = "offline-poll-fast-fail".to_owned();
            let init_dir = dir.path().to_path_buf();
            let supervisor = Supervisor::from_initializers(
                &config,
                vec![(
                    account_id.clone(),
                    Box::new(move |_index| {
                        let mut acc = crate::bus::runtime_tests::account(
                            &init_dir,
                            "offline-poll-fast-fail",
                            None,
                            Arc::new(AtomicBool::new(false)),
                        )?;
                        acc.engine = None;
                        crate::bus::runtime_tests::graft_explicit_native_root(
                            &mut acc.client,
                            "offline-poll-fast-fail",
                        )?;
                        Ok(acc)
                    }),
                )],
                Some(account_id.clone()),
            )?;

            let (tx, _rx) = tokio::sync::mpsc::channel(16);
            let conn_state = LocalBusConnectionState::new(1, tx);

            // 1. `sdk_api == "agent"` (used by `ramflux-agent-host`) fast-refuses
            //    `NetworkingPending` in < 200 ms instead of parking in `command_park::WAITING`.
            let t_agent = Instant::now();
            let agent_frame = LocalBusFrame::request(
                "req-agent-poll",
                Some(account_id.clone()),
                "agent",
                "message.receive",
                json!({ "limit": 32, "auto_fetch_attachments": false }),
            );
            let agent_res = supervisor.request(agent_frame, &conn_state).await;
            let agent_err = agent_res.err().ok_or("expected NetworkingPending refusal")?;
            assert_eq!(
                crate::bus::io::local_bus_error_code(&agent_err),
                "NetworkingPending",
                "sdk_api=agent message.receive must fast-refuse NetworkingPending: {agent_err}"
            );
            assert!(
                t_agent.elapsed() < Duration::from_millis(500),
                "sdk_api=agent message.receive must not park offline (took {:?})",
                t_agent.elapsed()
            );

            // 2. `non_blocking: true` also fast-refuses `NetworkingPending` without parking!
            let t_nb = Instant::now();
            let nb_frame = LocalBusFrame::request(
                "req-nb-poll",
                Some(account_id.clone()),
                "v1",
                "message.receive",
                json!({ "limit": 32, "non_blocking": true }),
            );
            let nb_res = supervisor.request(nb_frame, &conn_state).await;
            let nb_err = nb_res.err().ok_or("expected NetworkingPending refusal")?;
            assert_eq!(
                crate::bus::io::local_bus_error_code(&nb_err),
                "NetworkingPending",
                "non_blocking=true message.receive must fast-refuse NetworkingPending: {nb_err}"
            );
            assert!(t_nb.elapsed() < Duration::from_millis(500));

            // 3. Negative control: ordinary foreground `sdk_api == "v1"` without `non_blocking`
            //    preserves the reconnect wait window until its deadline expires.
            let now_ms = crate::push_keyset::unix_millis_now().unwrap_or(1_780_000_000_000);
            let mut fg_frame = LocalBusFrame::request(
                "req-fg-poll",
                Some(account_id),
                "v1",
                "message.receive",
                json!({ "limit": 32 }),
            );
            fg_frame.deadline_ms = Some(now_ms.saturating_add(160));
            let t_fg = Instant::now();
            let fg_res = supervisor.request(fg_frame, &conn_state).await;
            assert!(fg_res.is_err());
            assert!(
                t_fg.elapsed() >= Duration::from_millis(80),
                "ordinary foreground message.receive must still wait for reconnect readiness (took {:?})",
                t_fg.elapsed()
            );

            Ok(())
        })
    }
}
