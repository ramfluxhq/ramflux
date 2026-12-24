// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::expect_used, clippy::panic)]

//! Courier regressions through the real account actor and preparation signal loop.

use super::*;
use crate::bus::{
    task_courier::{Outcome, Preparation, TaskCourier},
    task_courier_queue,
};
use crate::client::task::{
    approval,
    carrier::Carrier,
    control::{Ack, AckJob, ForwardJob},
};
use prost::Message as _;
use ramflux_protocol::{NeedsMe, TaskDecision, TaskEvent, TaskEventBody, TaskResolve, TaskStart};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;
#[path = "task_courier_fixture.rs"]
mod fixture;
use fixture::{Case, Fixture};

#[derive(Debug)]
pub(super) enum CourierEvent {
    Requested,
    Item { key: String, attempts: u32, charged: bool },
    Finished,
}
impl CourierEvent {
    pub(super) fn from_outcome(
        outcome: &Outcome,
        account: Option<&LocalBusAccountState>,
    ) -> Result<Self, SdkError> {
        Ok(match outcome {
            Outcome::Requested { .. } => Self::Requested,
            Outcome::Finished => Self::Finished,
            Outcome::Item { item, preparation } => {
                let attempts = account
                    .map(|account| task_courier_queue::load(account, &item.key))
                    .transpose()?
                    .flatten()
                    .map_or(0, |(job, _)| job.attempts());
                Self::Item {
                    key: item.key.clone(),
                    attempts,
                    charged: matches!(preparation, Preparation::Charged(_)),
                }
            }
        })
    }
}

fn carrier(account: &LocalBusAccountState, conversation: &str, task: &str) -> Case<Carrier> {
    let scope: String = account
        .client
        .account_db()?
        .load_actor_state(if conversation == "stalled" {
            "fixture/stalled-conversation"
        } else {
            "fixture/direct-conversation"
        })?
        .ok_or("canonical task scope")?;
    let assignee = if conversation == "stalled" { "stalled-peer" } else { "peer" };
    let conversation = scope.as_str();
    Ok(account.client.sign_task_event(
        TaskEvent::new(
            conversation.into(),
            TaskEventBody::Start(TaskStart {
                task_id: task.into(),
                conversation_id: conversation.into(),
                requester: "sender".into(),
                assignee: assignee.into(),
                text: "courier regression".into(),
                constraints: None,
            }),
            sdk_device_signed_fields("device-sender", ""),
        )?,
        format!("{task}-start"),
        None,
    )?)
}

async fn real_time_watchdog<T>(future: impl std::future::Future<Output = Case<T>>) -> Case<T> {
    let (cancel, cancelled) = std::sync::mpsc::channel::<()>();
    let (expired, deadline) = oneshot::channel();
    std::thread::spawn(move || {
        if matches!(
            cancelled.recv_timeout(Duration::from_secs(20)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            let _ = expired.send(());
        }
    });
    tokio::select! {
        result = future => {
            drop(cancel);
            result
        }
        _ = deadline => panic!("task courier real-time hang guard expired"),
    }
}

fn ack(account: &LocalBusAccountState, key: &str, carrier: &Carrier) -> Case {
    let task_id = prepare_ack_task(account, carrier)?;
    let resolution = TaskResolve {
        task_id,
        base_revision: 2,
        step_id: "step".into(),
        target: NeedsMe::Approval { grant_id: "grant".into() },
        decision_id: "decision".into(),
        decision: TaskDecision::Resume,
    };
    let original = account.client.sign_task_event(
        TaskEvent::new(
            carrier.conversation_id.clone(),
            TaskEventBody::Resolve(resolution.clone()),
            sdk_device_signed_fields("device-sender", ""),
        )?,
        format!("{}-resolved", carrier.message_id),
        None,
    )?;
    let carrier = &original;
    let mut ack = Ack {
        carrier_base64: ramflux_protocol::encode_base64url(carrier.bytes()?),
        certificate: crate::client::task::certificate::Certificate {
            conversation_id: carrier.conversation_id.clone(),
            resolution: resolution.clone(),
            assignee: "sender".into(),
            issuer_device: "device-sender".into(),
            issued_at: now_unix_timestamp(),
            phase: crate::client::task::certificate::Phase::Committed,
            committed_version: Some(3),
            carrier_hash: Some(crate::client::task::certificate::carrier_hash(carrier)?),
            decision_key: "decision".into(),
            evidence_hash: "evidence".into(),
            signature: String::new(),
        },
        manifests: Vec::new(),
        signer_principal: "sender".into(),
        signer_device: "device-sender".into(),
        signature: String::new(),
    };
    let encoded = account.client.encode_generated_task_certificate(
        &ramflux_protocol::message::TaskCertificate::try_from(&ack.certificate)?,
    )?;
    ack.certificate.signature =
        ramflux_protocol::message::TaskCertificate::decode(encoded.as_slice())?.signature;
    let encoded =
        account.client.encode_generated_task_control(ramflux_protocol::message::TaskControl {
            value: Some(ramflux_protocol::message::task_control::Value::Ack(
                ramflux_protocol::message::TaskControlAck { value: Some(ack.to_generated()?) },
            )),
        })?;
    let generated = ramflux_protocol::message::TaskControl::decode(encoded.as_slice())?;
    let Some(ramflux_protocol::message::task_control::Value::Ack(value)) = generated.value else {
        return Err("signed Task acknowledgement missing".into());
    };
    ack.signature = value.value.ok_or("signed Task acknowledgement body")?.signature;
    account.client.account_db()?.persist_actor_state(
        key,
        &AckJob { ack, attempts: 0, next_at: 0, created_at: now_unix_timestamp() },
    )?;
    Ok(())
}

fn prepare_ack_task(account: &LocalBusAccountState, carrier: &Carrier) -> Case<String> {
    let task_id = format!("{}-ack", carrier.event()?.event().task_id());
    let start = account.client.sign_task_event(
        TaskEvent::new(
            carrier.conversation_id.clone(),
            TaskEventBody::Start(TaskStart {
                task_id: task_id.clone(),
                conversation_id: carrier.conversation_id.clone(),
                requester: "sender".into(),
                assignee: "sender".into(),
                text: "ack fixture".into(),
                constraints: None,
            }),
            sdk_device_signed_fields("device-sender", ""),
        )?,
        format!("{task_id}-start"),
        None,
    )?;
    project_fixture_task(account, &start)?;
    let update = account.client.sign_task_event(
        TaskEvent::new(
            carrier.conversation_id.clone(),
            TaskEventBody::Update(ramflux_protocol::TaskUpdate {
                task_id: task_id.clone(),
                version: 2,
                state: ramflux_protocol::TaskStatus::NeedsMe,
                steps: vec![ramflux_protocol::TaskStep {
                    id: "step".into(),
                    title: "approve".into(),
                    state: ramflux_protocol::TaskStatus::NeedsMe,
                    needs_me: Some(NeedsMe::Approval { grant_id: "grant".into() }),
                }],
                result_ref: None,
                result_summary: None,
            }),
            sdk_device_signed_fields("device-sender", ""),
        )?,
        format!("{task_id}-update"),
        None,
    )?;
    project_fixture_task(account, &update)?;
    Ok(task_id)
}

fn project_fixture_task(account: &LocalBusAccountState, carrier: &Carrier) -> Case {
    account.client.project_task_message(
        &crate::client::task::Delivery {
            conversation: &carrier.conversation_id,
            message: &carrier.message_id,
            principal: &carrier.principal_id,
            device: &carrier.device_id,
            at: now_unix_timestamp(),
        },
        &carrier.bytes()?,
    )?;
    Ok(())
}

fn forward(account: &LocalBusAccountState, key: &str, carrier: &Carrier) -> Case {
    use crate::client::task::Delivery;
    account.client.project_task_message(
        &Delivery {
            conversation: &carrier.conversation_id,
            message: &carrier.message_id,
            principal: &carrier.principal_id,
            device: &carrier.device_id,
            at: now_unix_timestamp(),
        },
        &carrier.bytes()?,
    )?;
    account.client.account_db()?.delete_task_state(&crate::client::task::scoped(
        "forward",
        &carrier.conversation_id,
        carrier.event()?.event().task_id(),
    )?)?;
    account.client.account_db()?.persist_actor_state(
        key,
        &ForwardJob {
            conversation_id: carrier.conversation_id.clone(),
            task_id: carrier.event()?.event().task_id().into(),
            attempts: 0,
            next_at: 0,
            created_at: now_unix_timestamp(),
        },
    )?;
    Ok(())
}

pub(super) fn runtime(
    account: LocalBusAccountState,
    root: &Path,
) -> (
    AccountRuntime,
    mpsc::Sender<AccountCommand>,
    watch::Sender<bool>,
    mpsc::UnboundedReceiver<CourierEvent>,
) {
    let (sender, receiver) = mpsc::channel(64);
    let (stop, shutdown) = watch::channel(false);
    let (events, mut batches) = mpsc::channel::<EventBatch>(64);
    tokio::task::spawn_local(async move {
        while let Some(batch) = batches.recv().await {
            let _ = batch.accepted.send(());
        }
    });
    let (observations, observed) = mpsc::unbounded_channel();
    let (lifecycle_sender, lifecycle) = mpsc::channel(4);
    let (preempt_sender, preempt) = watch::channel(0);
    let (connection_sender, connection_work) =
        crate::bus::connection_manager::WorkSender::channel_with_urgent(2);
    let (head_completion_sender, head_rx) = crate::bus::connection_manager::WorkSender::channel(1);
    let mut control_shutdown = shutdown.clone();
    tokio::task::spawn_local(async move {
        let _signals = (lifecycle_sender, preempt_sender);
        let _ = control_shutdown.changed().await;
    });
    let runtime = AccountRuntime {
        attachment_sends: crate::bus::account_runtime::attachment_sends::AttachmentSends::default(),
        send_flights: crate::bus::account_runtime::send_flights::Flights::default(),
        timeouts: crate::bus::runtime_limits::RuntimeTimeouts::default(),
        id: "sender".into(),
        state: LocalBusDaemonState {
            account_index: None,
            config: LocalBusConfig::new(root.join("bus.sock"), root),
            nodes: crate::node::NodeStore::default(),
            accounts: BTreeMap::from([("sender".into(), account)]),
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
        transfers: super::uploads::Transfers::start(),
        readers: Arc::new(Mutex::new(None)),
        events,
        shutdown,
        courier: Some(TaskCourier::start()),
        courier_events: Some(observations),
        receive_gate_hook: None,
        networking_expiry_pending: None,
        networking_expiry_warned: false,
        networking_observation_warned: false,
    };
    (runtime, sender, stop, observed)
}

async fn command(sender: &mpsc::Sender<AccountCommand>, method: &str, body: Value) -> Case<Value> {
    let (reply, received) = oneshot::channel();
    let (outbound, _) = mpsc::channel(1);
    sender
        .send(AccountCommand {
            admission: None,
            private: None,
            request: LocalBusFrame::request(method, Some("sender".into()), "test", method, body),
            connection_id: 1,
            topics: BTreeSet::new(),
            attended: true,
            nodes: None,
            outbound: outbound.into(),
            reply: Some(reply),
        })
        .await?;
    Ok(tokio::time::timeout(Duration::from_secs(15), received)
        .await
        .expect("account command hang guard expired")??
        .body)
}

async fn next(events: &mut mpsc::UnboundedReceiver<CourierEvent>) -> Case<CourierEvent> {
    Ok(tokio::time::timeout(Duration::from_secs(15), events.recv())
        .await
        .expect("courier event hang guard expired")
        .ok_or("actor stopped during courier work")?)
}

async fn pass(
    events: &mut mpsc::UnboundedReceiver<CourierEvent>,
) -> Case<Vec<(String, u32, bool)>> {
    let mut requested = false;
    let mut items = Vec::new();
    loop {
        match next(events).await? {
            CourierEvent::Requested => {
                assert!(!requested, "next courier pass started before Finished");
                requested = true;
            }
            CourierEvent::Item { key, attempts, charged } => {
                assert!(requested, "courier item arrived before Requested");
                items.push((key, attempts, charged));
            }
            CourierEvent::Finished => {
                assert!(requested, "courier pass finished before Requested");
                return Ok(items);
            }
        }
    }
}

async fn serving(runtime: &mut AccountRuntime) -> Result<(), SdkError> {
    let (ready, _) = std::sync::mpsc::sync_channel(1);
    let result = runtime.serve(ready).await;
    runtime.ledger = None;
    runtime.stop_courier().await;
    runtime.close_readers().await;
    result
}

#[tokio::test]
async fn r6_dead_rows_are_quarantined_and_actor_delivers_dm_and_call_after_restart() -> Case {
    LocalSet::new()
        .run_until(Box::pin(async {
            let _guard = crate::bus::dispatch::task_transport::manifest_test_lock().lock().await;
            let mut fixture = Box::pin(Fixture::new("courier-dead-rows-r6")).await?;
            let healthy = carrier(&fixture.source, "healthy", "healthy-task")?;
            ack(&fixture.source, "task/ack/healthy", &healthy)?;
            forward(&fixture.source, "task/forward/healthy", &healthy)?;
            intervention(&fixture.source, &fixture.peer)?;
            // A valid decision packet exercises the third queue's real submission path.
            let packet = fixture.source.client.sign_task_approval(approval::Payload::Decision {
                request: approval_request(&fixture.source)?,
                approved: false,
                grant_signature: None,
            })?;
            fixture.source.client.account_db()?.persist_actor_state(
                "task/approval_decision_out/healthy",
                &approval::Job { packet, attempts: 0, next_at: 0 },
            )?;
            for key in
                ["task/approval_decision_out/000-bad", "task/ack/000-bad", "task/forward/000-bad"]
            {
                fixture
                    .source
                    .client
                    .account_db()?
                    .persist_actor_state(key, &json!({"invalid_legacy_row":true}))?;
            }
            let call_id = fixture.inbound().await?;
            let conversation = fixture::direct_conversation(&fixture.source.client)?;
            let inbound = std::mem::take(&mut fixture.gateway.lock().map_err(|_| "gateway")?.inbox);
            let Fixture { root, source, peer, sibling, gateway, .. } = fixture;
            let (mut actor, sender, stop, mut events) = runtime(source, &root.join("source"));
            if let Some(courier) = actor.courier.take() {
                courier.stop().await;
            }
            actor.courier = Some(TaskCourier::start());
            let driver = async {
                let _shutdown = Shutdown(stop.clone());
                let mut sent = BTreeSet::new();
                for _ in 0..4 {
                    if sent.len() == 3 {
                        break;
                    }
                    for (key, attempts, charged) in pass(&mut events).await? {
                        assert!(!charged, "healthy item was charged: {key}");
                        assert_eq!(attempts, 0);
                        sent.insert(key);
                    }
                    command(&sender, "identity.directory", json!({"limit":16})).await?;
                }
                assert_eq!(sent.len(), 3, "valid queue rows did not continue after quarantine");
                gateway.lock().map_err(|_| "gateway")?.inbox.extend(inbound);
                inbound_delivered(&sender, &call_id, &conversation).await?;
                stop.send(true)?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (served, result) = tokio::join!(serving(&mut actor), driver);
            served?;
            result?;
            let account = actor.state.accounts.get("sender").ok_or("account")?;
            let db = account.client.account_db()?;
            assert_eq!(db.load_actor_state::<u64>("task/courier_dead_count")?, Some(3));
            let dead =
                db.task_record_page::<Value>("task/courier_dead/", "task/courier_dead/", 16)?;
            assert_eq!(dead.len(), 3);
            assert!(dead.iter().all(|(_, row)| row.as_object().is_some_and(|row| row.len() == 2
                && row.contains_key("id")
                && row.contains_key("reason"))));
            assert!(gateway.lock().map_err(|_| "gateway")?.sent.len() >= 3);
            let mut reopened = actor.state.accounts.remove("sender").ok_or("account")?;
            // Close and reload the database from disk with the retained native vault. The
            // reopen rebinds the pairing admission to the new database, so read the config after it.
            crate::client::native_test_support::bus::reopen_account(&mut reopened, "sender")?;
            let config = reopened.gateway_config.clone();
            reopened.engine = None;
            reopened.install_test_session(GatewaySessionEngine::connect(config).await?);
            let (mut restarted, sender, stop, mut events) = runtime(reopened, &root.join("source"));
            let driver = async {
                let _shutdown = Shutdown(stop.clone());
                pass(&mut events).await?;
                command(&sender, "identity.directory", json!({"limit":16})).await?;
                stop.send(true)?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (served, result) = tokio::join!(serving(&mut restarted), driver);
            served?;
            result?;
            drop(restarted);
            drop(actor);
            drop(peer);
            drop(sibling);
            std::fs::remove_dir_all(root)?;
            Ok(())
        }))
        .await
}

fn approval_request(account: &LocalBusAccountState) -> Case<Box<approval::Request>> {
    let conversation = fixture::direct_conversation(&account.client)?;
    let binding = account.client.task_approval_binding(
        &conversation,
        "healthy-task",
        "step",
        &NeedsMe::Approval { grant_id: "grant".into() },
    )?;
    let expires_at = now_unix_timestamp() + 300;
    Ok(Box::new(approval::Request {
        binding: binding.clone(),
        approval: LocalMcpApprovalRecord {
            approval_id: "approval".into(),
            server_id: "shell".into(),
            tool_name: "run".into(),
            capability: McpCapability::RunShell,
            risk_level: RiskLevel::High,
            tool_scope: None,
            confirmation_mode: "remote_app".into(),
            expires_at,
            status: "pending".into(),
            details: json!({}),
        },
        grant_body: LocalMcpGrantSigningBody {
            task_binding: Some(binding),
            approval_id: "approval".into(),
            grant_id: "grant".into(),
            server_id: "shell".into(),
            tool_name: "run".into(),
            tool_scope: None,
            capability: McpCapability::RunShell,
            registry_hash: "registry".into(),
            tool_manifest_set_hash: "manifest".into(),
            full_delegation: false,
            single_use: true,
            arguments_hash: None,
            expires_at,
        },
    }))
}

async fn stall(
    account: &LocalBusAccountState,
) -> Case<(
    tokio::task::JoinHandle<()>,
    mpsc::Receiver<()>,
    crate::client::recipient_home::TestPublicBase,
)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let db = account.client.account_db()?;
    let mut identity = db.client_record("identity", "stalled-peer")?.ok_or("stalled identity")?;
    identity["home_node_id"] = json!("stall-node");
    identity["node"] = json!({
        "url": "https://stall-node",
        "key_fingerprint": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    });
    db.persist_client_record("identity", "stalled-peer", &identity)?;
    let scope: String =
        db.load_actor_state("fixture/stalled-conversation")?.ok_or("stalled scope")?;
    let mut row = db.client_record("conversation", &scope)?.ok_or("stalled conversation")?;
    row["direct_route"] = json!({"federation":{"recipient_prekey_url":"invalid://must-not-fetch"}});
    db.persist_client_record("conversation", &scope, &row)?;
    let base = crate::client::recipient_home::install_test_public_base("stall-node", &url);
    let (entered, received) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            sockets.push(socket);
            let _ = entered.send(()).await;
        }
    });
    Ok((task, received, base))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn r6_real_preparation_charges_only_the_stalled_item_and_keeps_healthy_attempts_zero() -> Case
{
    // cfg(test) mutex serializes the process-wide manifest worker cap. The 20s hang
    // guard covers the stall body only; waiting here must not count against it.
    let _guard = crate::bus::dispatch::task_transport::manifest_test_lock().lock().await;
    LocalSet::new()
        .run_until(Box::pin(async {
            let fixture =
                bounded(150, Box::pin(Fixture::with_stalled("courier-independent-items-r6")))
                    .await?;
            real_time_watchdog(Box::pin(async move {
                let healthy = carrier(&fixture.source, "healthy", "healthy-task")?;
                let slow = carrier(&fixture.source, "stalled", "slow-task")?;
                ack(&fixture.source, "task/ack/000-stalled", &slow)?;
                ack(&fixture.source, "task/ack/100-healthy", &healthy)?;
                forward(&fixture.source, "task/forward/healthy", &healthy)?;
                let (stalled, mut entered, _base) = stall(&fixture.source).await?;
                let root = fixture.root.clone();
                let gateway = fixture.gateway.clone();
                let (mut actor, _sender, stop, mut events) =
                    runtime(fixture.source, &root.join("source"));
                let (delivery_committed, mut deliveries_applied) = mpsc::channel(16);
                actor
                    .state
                    .accounts
                    .get_mut("sender")
                    .ok_or("delivery completion barrier")?
                    .test_task_deliveries_applied = Some(delivery_committed);
                // Use the default five-second deadline on the real manifest-fetch path.
                if let Some(courier) = actor.courier.take() {
                    courier.stop().await;
                }
                actor.courier = Some(TaskCourier::start());
                let driver = async {
                    let _shutdown = Shutdown(stop.clone());
                    tokio::time::timeout(Duration::from_secs(10), entered.recv())
                        .await
                        .expect("stalled manifest request hang guard expired")
                        .ok_or("manifest never stalled")?;
                    // The request is now held in the loopback server. Advance Tokio's clock to
                    // the courier deadline instead of making this test depend on five wall seconds.
                    tokio::time::pause();
                    assert!(matches!(events.recv().await, Some(CourierEvent::Requested)));
                    let mut rows = Vec::with_capacity(3);
                    for _ in 0..2 {
                        match events.recv().await.ok_or("courier stopped before healthy items")? {
                            CourierEvent::Item { key, attempts, charged } => {
                                assert_ne!(key, "task/ack/000-stalled");
                                assert_eq!(attempts, 0);
                                assert!(!charged);
                                rows.push((key, attempts, charged));
                            }
                            event => {
                                panic!("healthy item expected before deadline, got {event:?}")
                            }
                        }
                    }
                    tokio::time::advance(Duration::from_secs(5)).await;
                    match events.recv().await.ok_or("courier stopped before stalled item")? {
                        CourierEvent::Item { key, attempts, charged } => {
                            rows.push((key, attempts, charged));
                        }
                        event => panic!("stalled item expected after deadline, got {event:?}"),
                    }
                    assert!(matches!(events.recv().await, Some(CourierEvent::Finished)));
                    tokio::time::resume();
                    assert_eq!(rows.len(), 3, "{rows:?}");
                    assert!(rows.iter().any(|(key, attempts, charged)| {
                        key == "task/ack/000-stalled" && *attempts == 0 && *charged
                    }));
                    assert!(
                        rows.iter()
                            .filter(|(key, _, _)| key != "task/ack/000-stalled")
                            .all(|(_, attempts, charged)| *attempts == 0 && !charged)
                    );
                    assert!(
                        rows.iter()
                            .position(|(key, _, _)| key == "task/ack/000-stalled")
                            .is_some_and(|index| index == 2),
                        "healthy results must be returned before the stalled deadline: {rows:?}"
                    );
                    // Repeated stalled outcomes cannot stand in for either healthy item's commit.
                    tokio::time::timeout(Duration::from_secs(15), async {
                        let mut pending = BTreeSet::from([
                            "task/ack/000-stalled".to_owned(),
                            "task/ack/100-healthy".to_owned(),
                            "task/forward/healthy".to_owned(),
                        ]);
                        while !pending.is_empty() {
                            let key = deliveries_applied
                                .recv()
                                .await
                                .ok_or("delivery observer closed")?;
                            pending.remove(&key);
                        }
                        Ok::<_, Box<dyn std::error::Error>>(())
                    })
                    .await
                    .expect("courier delivery-commit hang guard expired")?;
                    stop.send(true)?;
                    Ok::<_, Box<dyn std::error::Error>>(())
                };
                let (served, result) = tokio::join!(serving(&mut actor), driver);
                stalled.abort();
                let _ = stalled.await;
                served?;
                result?;
                let account = actor.state.accounts.get("sender").ok_or("account")?;
                let db = account.client.account_db()?;
                let slow: AckJob =
                    db.load_actor_state("task/ack/000-stalled")?.ok_or("stalled job")?;
                assert_eq!(slow.attempts, 1);
                assert!(!db.actor_state_exists("task/ack/100-healthy")?);
                assert!(!db.actor_state_exists("task/forward/healthy")?);
                let failures = db.task_record_page::<Value>(
                    "task/courier_failure/",
                    "task/courier_failure/",
                    16,
                )?;
                assert_eq!(
                    failures.len(),
                    1,
                    "healthy items must never receive shared failure bookkeeping"
                );
                assert_eq!(failures[0].1["id"], "task/ack/000-stalled");
                assert!(failures[0].1["start"].as_i64().is_some_and(|at| slow.next_at >= at + 2));
                let sent = &gateway.lock().map_err(|_| "gateway")?.sent;
                assert!(
                    sent.iter().any(|e| e.target_delivery_id == fixture.peer.target_delivery_id),
                    "healthy peer submission must use its certified destination"
                );
                assert!(
                    sent.iter().any(|e| e.target_delivery_id == fixture.sibling.target_delivery_id),
                    "healthy own copy must use its certified destination"
                );
                drop(actor);
                drop(fixture.peer);
                drop(fixture.sibling);
                std::fs::remove_dir_all(root)?;
                Ok(())
            }))
            .await
        }))
        .await
}

/// Wall-clock deadline for a whole real-component scenario, fixtures included: the scenario
/// future is dropped on expiry, so its temporary directories go before the runner's kill window.
pub(super) async fn bounded<T>(seconds: u64, scenario: impl Future<Output = Case<T>>) -> Case<T> {
    tokio::time::timeout(Duration::from_secs(seconds), scenario)
        .await
        .map_err(|_| format!("scenario exceeded its {seconds} s deadline"))?
}

async fn lock_during_fresh_preparation(
    sender: &mpsc::Sender<AccountCommand>,
    events: &mut mpsc::UnboundedReceiver<CourierEvent>,
    entered: &mut mpsc::Receiver<()>,
    deadline: &watch::Sender<Duration>,
    pass_control: &watch::Sender<u64>,
) -> Case {
    // The twentieth command can already have started pass 21. Retire it first.
    pass(events).await?;
    while entered.try_recv().is_ok() {}
    while events.try_recv().is_ok() {}
    // The final manifest request must outlive the lock's hang guard.
    deadline.send(Duration::from_secs(60))?;
    pass_control.send(22)?;
    command(sender, "identity.directory", json!({"limit":16})).await?;
    assert!(matches!(next(events).await?, CourierEvent::Requested));
    tokio::time::timeout(Duration::from_secs(10), entered.recv())
        .await?
        .ok_or("fresh preparation never reached the stalled server")?;
    assert_pass_unfinished(events, "before lock");
    tokio::time::timeout(Duration::from_secs(3), command(sender, "account.lock", json!({})))
        .await
        .map_err(|_| "lock hang guard expired while preparation remained stalled")??;
    assert_pass_unfinished(events, "after lock");
    Ok(())
}

/// The fresh pass is stalled in its manifest request, so it cannot finish and no stalled
/// item can report a result. Healthy forwards of the same pass keep progressing and report
/// as they complete, at a pace that depends on the machine, so they are not a violation.
fn assert_pass_unfinished(events: &mut mpsc::UnboundedReceiver<CourierEvent>, when: &str) {
    while let Ok(event) = events.try_recv() {
        match event {
            CourierEvent::Item { key, .. } if key.starts_with("task/forward/healthy-") => {}
            other => {
                panic!("fresh pass reported {other:?} {when}: its preparation is still stalled")
            }
        }
    }
}

#[tokio::test]
async fn r6_twenty_busy_actor_passes_keep_one_gateway_session_deliver_inbound_and_lock() -> Case {
    let queued = std::time::Instant::now();
    let _guard = tokio::time::timeout(
        Duration::from_secs(600),
        crate::bus::dispatch::task_transport::manifest_test_lock().lock(),
    )
    .await
    .map_err(|_| format!("manifest lock queue deadline; queue={:?} work=0s", queued.elapsed()))?;
    let queue = queued.elapsed();
    LocalSet::new()
        .run_until(Box::pin(async {
            let setup_started = std::time::Instant::now();
            let fixture = tokio::time::timeout(
                Duration::from_secs(150),
                Box::pin(Fixture::with_stalled("courier-session-ownership-r6")),
            )
            .await
            .map_err(|_| format!("courier fixture setup deadline; queue={queue:?} setup={:?} work=0s", setup_started.elapsed()))??;
            let setup = setup_started.elapsed();
            let started = std::time::Instant::now();
            let result = bounded(
                150,
                Box::pin(r6_twenty_busy_actor_passes_keep_one_gateway_session_deliver_inbound_and_lock_body(fixture)),
            ).await;
            let work = started.elapsed();
            eprintln!("twenty courier passes queue={queue:?} setup={setup:?} work={work:?}");
            result.map_err(|error| format!("{error}; queue={queue:?} setup={setup:?} work={work:?}").into())
        }))
        .await
}

async fn r6_twenty_busy_actor_passes_keep_one_gateway_session_deliver_inbound_and_lock_body(
    mut fixture: Fixture,
) -> Case {
    let slow = carrier(&fixture.source, "stalled", "slow-task")?;
    let healthy = carrier(&fixture.source, "healthy", "healthy-task")?;
    for index in 0..44 {
        ack(&fixture.source, &format!("task/ack/stalled-{index:02}"), &slow)?;
    }
    for index in 0..20 {
        forward(&fixture.source, &format!("task/forward/healthy-{index:02}"), &healthy)?;
    }
    let call_id = fixture.inbound().await?;
    let conversation = fixture::direct_conversation(&fixture.source.client)?;
    let (stalled, mut entered, _base) = stall(&fixture.source).await?;
    let root = fixture.root.clone();
    let gateway = fixture.gateway.clone();
    let (mut actor, sender, stop, mut events) = runtime(fixture.source, &root.join("source"));
    if let Some(courier) = actor.courier.take() {
        courier.stop().await;
    }
    let courier = TaskCourier::with_limits(Duration::from_millis(750), 4);
    let deadline_control = courier.test_deadline_control();
    let pass_control = courier.test_pass_control();
    // Background delivery wakeups cannot begin the final pass during queue drain.
    pass_control.send(21)?;
    actor.courier = Some(courier);
    let driver = async {
        let _shutdown = Shutdown(stop.clone());
        tokio::time::timeout(Duration::from_secs(10), entered.recv())
            .await?
            .ok_or("manifest never stalled")?;
        let mut charged = 0;
        let mut finished = 0;
        while finished < 20 {
            let rows = pass(&mut events).await?;
            charged += rows.iter().filter(|(_, _, charged)| *charged).count();
            finished += 1;
            let (sessions, protocol_errors) = {
                let gateway = gateway.lock().map_err(|_| "gateway")?;
                (gateway.sessions.get("device-sender").copied(), gateway.protocol_errors.clone())
            };
            assert_eq!(
                sessions,
                Some(1),
                "gateway session reopened on pass {finished}; protocol errors: {protocol_errors:?}"
            );
            // Each command executes in the live actor and signals the preparation loop.
            command(&sender, "identity.directory", json!({"limit":16})).await?;
            if finished == 2 {
                inbound_delivered(&sender, &call_id, &conversation).await?;
            }
        }
        assert!(charged >= 20, "courier passes did not contain stalled work");
        lock_during_fresh_preparation(
            &sender,
            &mut events,
            &mut entered,
            &deadline_control,
            &pass_control,
        )
        .await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (served, result) = tokio::join!(serving(&mut actor), driver);
    stalled.abort();
    let _ = stalled.await;
    served?;
    result?;
    assert!(actor.state.accounts.is_empty());
    assert!(
        gateway
            .lock()
            .map_err(|_| "gateway")?
            .sent
            .iter()
            .any(|envelope| envelope.target_delivery_id == fixture.sibling.target_delivery_id),
        "healthy forwarding did not progress during stalled courier passes"
    );
    assert_eq!(gateway.lock().map_err(|_| "gateway")?.sessions.get("device-sender"), Some(&1));
    drop(actor);
    drop(fixture.peer);
    drop(fixture.sibling);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn r6_hundred_ack_backlog_drains_through_signal_loop_with_a_per_pass_bound() -> Case {
    bounded(
        150,
        Box::pin(r6_hundred_ack_backlog_drains_through_signal_loop_with_a_per_pass_bound_body()),
    )
    .await
}

async fn r6_hundred_ack_backlog_drains_through_signal_loop_with_a_per_pass_bound_body() -> Case {
    LocalSet::new()
        .run_until(Box::pin(async {
            let _guard = crate::bus::dispatch::task_transport::manifest_test_lock().lock().await;
            let fixture = Box::pin(Fixture::new("courier-backlog-r6")).await?;
            let c = carrier(&fixture.source, "healthy", "backlog-task")?;
            for index in 0..100 {
                ack(&fixture.source, &format!("task/ack/{index:03}"), &c)?;
            }
            let completion_reader = fixture.source.client.account_db()?.open_reader()?;
            let root = fixture.root.clone();
            let gateway = fixture.gateway.clone();
            let (mut actor, _sender, stop, mut events) =
                runtime(fixture.source, &root.join("source"));
            if let Some(courier) = actor.courier.take() {
                courier.stop().await;
            }
            actor.courier = Some(TaskCourier::start());
            let driver = async {
                let _shutdown = Shutdown(stop.clone());
                let mut prepared = BTreeSet::new();
                let mut passes = 0;
                let mut full_passes = 0;
                let mut stale = 0;
                while prepared.len() < 100 {
                    let rows = pass(&mut events).await?;
                    assert!(rows.len() <= 2, "ack preparation exceeded two items per pass");
                    assert!(rows.iter().all(|(_, attempts, charged)| *attempts == 0 && !charged));
                    if rows.len() == 2 {
                        full_passes += 1;
                    }
                    let previous = prepared.len();
                    for (key, _, _) in rows {
                        prepared.insert(key);
                    }
                    stale = if prepared.len() > previous { 0 } else { stale + 1 };
                    assert!(stale <= 100, "no new ACK prepared in 100 passes");
                    passes += 1;
                }
                assert!(full_passes > 0, "no courier pass prepared two ACKs");
                assert!(passes >= 50, "100 distinct ACKs require at least 50 bounded passes");
                assert_eq!(
                    prepared,
                    (0..100).map(|index| format!("task/ack/{index:03}")).collect()
                );
                // Requested -> at most two Items -> Finished bounds preparation work.
                // Pending deliveries may be prepared again before their durable removal.
                // Independent sends may still be queued: observe durable completion before stop.
                await_ack_commits(
                    &completion_reader,
                    &gateway,
                    &fixture.peer.target_delivery_id,
                    100,
                )
                .await?;
                stop.send(true)?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (served, result) = tokio::join!(serving(&mut actor), driver);
            served?;
            result?;
            assert_eq!(
                actor.state.accounts["sender"]
                    .client
                    .account_db()?
                    .task_state_usage("task/ack/")?
                    .0,
                0
            );
            assert_eq!(
                gateway
                    .lock()
                    .map_err(|_| "gateway")?
                    .sent
                    .iter()
                    .filter(|e| e.target_delivery_id == fixture.peer.target_delivery_id)
                    .count(),
                100
            );
            drop(actor);
            drop(fixture.peer);
            drop(fixture.sibling);
            std::fs::remove_dir_all(root)?;
            Ok(())
        }))
        .await
}

fn intervention(account: &LocalBusAccountState, peer: &LocalBusAccountState) -> Case {
    let conversation = fixture::direct_conversation(&account.client)?;
    let update = peer.client.sign_task_event(
        TaskEvent::new(
            conversation.clone(),
            TaskEventBody::Update(ramflux_protocol::TaskUpdate {
                task_id: "healthy-task".into(),
                version: 2,
                state: ramflux_protocol::TaskStatus::NeedsMe,
                steps: vec![ramflux_protocol::TaskStep {
                    id: "step".into(),
                    title: "Run".into(),
                    state: ramflux_protocol::TaskStatus::NeedsMe,
                    needs_me: Some(NeedsMe::Approval { grant_id: "grant".into() }),
                }],
                result_ref: None,
                result_summary: None,
            }),
            sdk_device_signed_fields("device-peer", ""),
        )?,
        "intervention".into(),
        None,
    )?;
    let result = account
        .client
        .project_task_message(
            &crate::client::task::Delivery {
                conversation: &conversation,
                message: &update.message_id,
                principal: "peer",
                device: "device-peer",
                at: now_unix_timestamp(),
            },
            &update.bytes()?,
        )?
        .ok_or("intervention projection")?;
    assert!(result.accepted, "{:?}", result.reject);
    account.client.account_db()?.delete_task_state(&crate::client::task::scoped(
        "forward",
        &conversation,
        "healthy-task",
    )?)?;
    Ok(())
}

#[tokio::test]
async fn r6_application_error_charges_one_forward_and_account_keeps_serving() -> Case {
    LocalSet::new()
        .run_until(Box::pin(async {
            let _guard = crate::bus::dispatch::task_transport::manifest_test_lock().lock().await;
            let fixture = Box::pin(Fixture::new("courier-application-error-r6")).await?;
            let healthy = carrier(&fixture.source, "healthy", "healthy-task")?;
            ack(&fixture.source, "task/ack/healthy", &healthy)?;
            fixture.source.client.account_db()?.persist_actor_state(
                "task/forward/bad-history",
                &ForwardJob {
                    conversation_id: "healthy".into(),
                    task_id: "broken-task".into(),
                    attempts: 0,
                    next_at: 0,
                    created_at: now_unix_timestamp(),
                },
            )?;
            // A decodable job whose failure occurs only in the actor-owned application path.
            let history = crate::client::task::scoped("history", "healthy", "broken-task")?;
            fixture
                .source
                .client
                .account_db()?
                .persist_actor_state(&history, &json!({"events":false}))?;
            let completion_reader = fixture.source.client.account_db()?.open_reader()?;
            let gateway = fixture.gateway.clone();
            let root = fixture.root.clone();
            let (mut actor, sender, stop, mut events) =
                runtime(fixture.source, &root.join("source"));
            let driver = async {
                let _shutdown = Shutdown(stop.clone());
                let rows = pass(&mut events).await?;
                assert_eq!(rows.len(), 2);
                command(&sender, "identity.directory", json!({"limit":16})).await?;
                // Preparation completion does not stop its independent healthy delivery.
                await_ack_commits(
                    &completion_reader,
                    &gateway,
                    &fixture.peer.target_delivery_id,
                    1,
                )
                .await?;
                stop.send(true)?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (served, result) = tokio::join!(serving(&mut actor), driver);
            served?;
            result?;
            let db = actor.state.accounts["sender"].client.account_db()?;
            let failed: ForwardJob =
                db.load_actor_state("task/forward/bad-history")?.ok_or("failed forward")?;
            assert_eq!(failed.attempts, 1);
            assert!(!db.actor_state_exists("task/ack/healthy")?);
            let failures =
                db.task_record_page::<Value>("task/courier_failure/", "task/courier_failure/", 16)?;
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].1["reason"], "application");
            let charged_at = failures[0].1["start"].as_i64().ok_or("charge timestamp")?;
            assert_eq!(failed.next_at, charged_at + 2);
            drop(actor);
            drop(fixture.peer);
            drop(fixture.sibling);
            std::fs::remove_dir_all(root)?;
            Ok(())
        }))
        .await
}

struct Shutdown(watch::Sender<bool>);
impl Drop for Shutdown {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

#[test]
fn r6_only_explicit_account_stop_errors_escape_item_isolation() {
    use crate::bus::task_courier_queue::stop_class;
    assert!(stop_class(&SdkError::AccountDbNotUnlocked));
    assert!(stop_class(&SdkError::IdentityRootMissing));
    assert!(stop_class(&SdkError::Storage(StorageError::AccountKeyMismatch)));
    assert!(!stop_class(&SdkError::Io(std::io::Error::other("transient I/O"))));
    assert!(!stop_class(&SdkError::TaskManifestWorkerCapacity));
    assert!(!stop_class(&SdkError::InboundRejected("item-local".into())));
    let error = serde_json::from_value::<AckJob>(json!({})).err();
    assert!(error.is_some_and(|error| !stop_class(&SdkError::Json(error))));
}

async fn inbound_delivered(
    sender: &mpsc::Sender<AccountCommand>,
    call_id: &str,
    conversation: &str,
) -> Case {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let calls = command(sender, "call.list", json!({})).await?;
        let messages = command(
            sender,
            "message.read",
            json!({"conversation_id":conversation,"read_model":true}),
        )
        .await?;
        let dm = messages["messages"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["text"] == "courier stays responsive"));
        if dm && calls["calls"][0]["call_id"] == call_id {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("inbound delivery did not continue: {calls}; {messages}").into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[path = "task_courier_native.rs"]
mod native;
#[cfg(feature = "durability-test-hooks")]
#[path = "task_courier_refusal.rs"]
mod refusal;

#[path = "courier_priority_r2.rs"]
mod priority_r2;
async fn await_ack_commits(
    reader: &ramflux_storage::AccountDb,
    gateway: &Arc<Mutex<fixture::Gateway>>,
    target: &str,
    expected: usize,
) -> Case {
    let mut remaining = reader.task_state_usage("task/ack/")?.0;
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let current = reader.task_state_usage("task/ack/")?.0;
        if current < remaining {
            deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        }
        remaining = current;
        if remaining == 0 {
            assert_eq!(
                gateway
                    .lock()
                    .map_err(|_| "gateway")?
                    .sent
                    .iter()
                    .filter(|entry| entry.target_delivery_id == target)
                    .count(),
                expected
            );
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(
                format!("ACK delivery made no progress for 30s; remaining {remaining}").into()
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[path = "receive_ack.rs"]
mod receive_ack;
#[path = "receive_resync.rs"]
mod receive_resync;

#[path = "receive_source.rs"]
mod receive_source;

#[path = "receive_own_copy.rs"]
mod receive_own_copy;

#[path = "receive_w0.rs"]
mod receive_w0;

#[path = "lifecycle_fence.rs"]
mod lifecycle_fence;

#[path = "wa_actor.rs"]
mod wa_actor;

#[path = "receive_settle_arm.rs"]
mod receive_settle_arm;

#[path = "receive_ws.rs"]
mod receive_ws;

#[path = "receive_hold.rs"]
mod receive_hold;
#[path = "receive_incarnation.rs"]
mod receive_incarnation;

#[path = "receive_failure.rs"]
mod receive_failure;

#[path = "receive_history.rs"]
mod receive_history;

#[path = "courier_independence.rs"]
mod courier_independence;

#[tokio::test]
async fn ordinary_commands_are_served_while_courier_checkpoints_loop() -> Case {
    LocalSet::new()
        .run_until(Box::pin(async {
            let fixture = Box::pin(Fixture::new("courier-command-fairness")).await?;
            let (mut actor, sender, stop, _events) =
                runtime(fixture.source, &fixture.root.join("source"));
            let writer = actor.connection_sender.clone();
            let producer = tokio::task::spawn_local(async move {
                loop {
                    if writer
                        .send(crate::bus::connection_manager::AccountWork::ReceiveObservation {
                            generation: 0,
                            event: crate::bus::connection_manager::ConnectionEvent::AttemptFailed {
                                reason: "checkpoint-loop".into(),
                                retry_after_ms: None,
                                generation: 0,
                            },
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let driver = async {
                for _ in 0..16 {
                    tokio::time::timeout(
                        Duration::from_secs(1),
                        command(&sender, "identity.directory", json!({"limit":16})),
                    )
                    .await??;
                    assert!(!producer.is_finished());
                }
                producer.abort();
                let _ = producer.await;
                stop.send(true)?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (served, result) = tokio::join!(serving(&mut actor), driver);
            served?;
            result
        }))
        .await
}
