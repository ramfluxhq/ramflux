// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native admission and private unlock keep courier work behind the account's live boundary.
use super::*;
use crate::custody::tests::{Root, TestVault, input, mark_live, words};

#[tokio::test]
async fn courier_native_private_unlock_starts_after_admission_and_preserves_pending_jobs() -> Case {
    LocalSet::new()
        .run_until(Box::pin(async {
            let root = Root::new()?;
            let vault = Arc::new(TestVault::default());
            let now = crate::custody::network_now()?;
            let mut ceremony =
                crate::custody::CreationCeremony::begin(&root.0, input("sender"), now)?;
            let phrase = ceremony.show_once()?;
            let positions = ceremony.hidden_challenge()?;
            ceremony.confirm_with_passphrase(
                &words(&phrase, positions)?,
                vault.as_ref(),
                now,
                b"246813",
            )?;
            let (_commands, receiver) = mpsc::channel(1);
            let (_stop, shutdown) = watch::channel(false);
            let (events, mut batches) = mpsc::channel::<EventBatch>(8);
            tokio::task::spawn_local(async move {
                while let Some(batch) = batches.recv().await {
                    let _ = batch.accepted.send(());
                }
            });
            let mut config = LocalBusConfig::new(root.0.join("bus.sock"), &root.0);
            config.custody_vault = Some(vault);
            let mut runtime = sender_runtime(config, receiver, events, shutdown);
            private_unlock(&mut runtime).await?;
            assert!(runtime.courier.is_none(), "pending native data must not start preparation");
            let account =
                runtime.state.accounts.get_mut("sender").ok_or("native account missing")?;
            account
                .client
                .account_db()?
                .persist_actor_state("task/ack/pending", &json!({"pending":true}))?;
            assert_eq!(task_courier_queue::manifest_requests(account)?.len(), 0);
            assert!(
                account.client.account_db()?.actor_state_exists("task/ack/pending")?,
                "pending restore data must not be quarantined before admission"
            );
            // Model the authoritative admission checkpoint; this test does not impersonate a gateway.
            mark_live(&root.0, "sender", now)?;
            account.client.born_v3_account =
                Some(Box::new(crate::custody::load_account(&root.0, "sender", now)?));
            account.activation_pending = false;
            private_unlock(&mut runtime).await?;
            assert!(
                runtime.courier.is_some(),
                "private native unlock must start admitted courier work"
            );
            assert!(
                runtime
                    .state
                    .accounts
                    .get("sender")
                    .ok_or("account missing")?
                    .task_courier_wake
                    .is_some()
            );
            runtime.stop_courier().await;
            runtime.close_readers().await;
            runtime.state.accounts.clear();
            Ok(())
        }))
        .await
}

fn sender_runtime(
    config: LocalBusConfig,
    receiver: mpsc::Receiver<AccountCommand>,
    events: mpsc::Sender<EventBatch>,
    shutdown: watch::Receiver<bool>,
) -> AccountRuntime {
    let (_lifecycle_sender, lifecycle) = mpsc::channel(4);
    let (_preempt_sender, preempt) = watch::channel(0);
    let (connection_sender, connection_work) =
        crate::bus::connection_manager::WorkSender::channel_with_urgent(2);
    let (head_completion_sender, head_rx) = crate::bus::connection_manager::WorkSender::channel(1);
    AccountRuntime {
        attachment_sends: crate::bus::account_runtime::attachment_sends::AttachmentSends::default(),
        send_flights: crate::bus::account_runtime::send_flights::Flights::default(),
        timeouts: crate::bus::runtime_limits::RuntimeTimeouts::default(),
        id: "sender".into(),
        state: LocalBusDaemonState {
            account_index: None,
            config,
            nodes: crate::node::NodeStore::default(),
            accounts: BTreeMap::new(),
            active_account_id: None,
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        },
        receiver,
        lifecycle,
        preempt,
        journal_wake: watch::channel(0_u64).0,
        command_waiting: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        connection_sender,
        connection_work,
        head_completion_sender,
        head_rx,
        deferred: std::collections::VecDeque::new(),
        ledger: None,
        publications: std::collections::VecDeque::new(),
        ready_commands: crate::bus::account_runtime::ready_commands::Queue::default(),
        resume_receive_until: None,
        groups: None,
        transient: crate::bus::account_runtime::TransientHost::default(),
        pairing: crate::bus::account_runtime::pairing_calls::Calls::default(),
        username: crate::bus::account_runtime::username_calls::Calls::default(),
        open_cost: crate::bus::account_runtime::open_cost_calls::Calls::default(),
        transfers: crate::bus::account_runtime::uploads::Transfers::start(),
        readers: Arc::new(Mutex::new(None)),
        events,
        shutdown,
        courier: None,
        courier_events: None,
        receive_gate_hook: None,
        networking_expiry_pending: None,
        networking_expiry_warned: false,
        networking_observation_warned: false,
    }
}

async fn private_unlock(runtime: &mut AccountRuntime) -> Case {
    let (reply, response) = oneshot::channel();
    let (outbound, _) = mpsc::channel(1);
    let command = AccountCommand {
        admission: None,
        private: Some(crate::bus::actor::PrivateCommand::NativeUnlock {
            secret: crate::bus::native_account::NativeUnlockSecret::Code(zeroize::Zeroizing::new(
                "246813".into(),
            )),
            home_node_id: None,
            reply,
        }),
        request: LocalBusFrame::request(
            "native-unlock",
            Some("sender".into()),
            "account",
            "account.unlock",
            json!({}),
        ),
        connection_id: 1,
        topics: BTreeSet::new(),
        attended: true,
        nodes: None,
        outbound: outbound.into(),
        reply: None,
    };
    assert!(!runtime.apply(command).await?);
    response.await??;
    Ok(())
}
