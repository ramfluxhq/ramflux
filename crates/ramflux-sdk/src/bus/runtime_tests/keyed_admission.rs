// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A pre-effect network refusal leaves a key available for an admitted retry.

use super::*;
use crate::bus::{
    connection_manager::{ConnectionHandle, SessionConnector, SessionFuture, tests::SessionIo},
    mutation_intent::MutationIntent,
    runtime_limits::RuntimeTimeouts,
};
use serde_json::json;
use std::sync::{Mutex, atomic::AtomicBool};
use tokio::sync::Notify;

type Case<T = ()> = Result<T, Box<dyn std::error::Error>>;
struct Connector {
    engine: Mutex<Option<GatewaySessionEngine>>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}
impl SessionConnector for Connector {
    fn connect(
        &self,
        _config: GatewaySessionConfig,
        _deadline: tokio::time::Instant,
    ) -> SessionFuture<'_, GatewaySessionEngine> {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            self.engine
                .lock()
                .map_err(|_| SdkError::GatewaySessionNotEstablished)?
                .take()
                .ok_or(SdkError::GatewaySessionNotEstablished)
        })
    }
}
struct Fixture {
    actor: AccountActor,
    connection: ConnectionHandle,
    io: SessionIo,
    release: Arc<Notify>,
    reader: AccountDb,
    router: tokio::task::JoinHandle<()>,
    root: ramflux_test_support::TestPath,
}
fn command() -> AccountCommand {
    let (outbound, _) = mpsc::channel(1);
    let mut request = LocalBusFrame::request(
        "keyed",
        Some("alice".into()),
        "test",
        "message.ack",
        json!({"envelope_id":"key-after-admit","receiver_device_id":"device-alice","received_at":1}),
    );
    request.operation_id = Some("key-after-admit".into());
    AccountCommand {
        admission: None,
        private: None,
        request,
        connection_id: 1,
        topics: BTreeSet::new(),
        attended: true,
        nodes: None,
        outbound: outbound.into(),
        reply: None,
    }
}
async fn fixture() -> Case<Fixture> {
    let root = crate::bus::runtime_tests::root("keyed-admission");
    let loaded = root.clone();
    let index = AccountIndex::open(&root)?;
    let (events, mut batches) = mpsc::channel::<EventBatch>(64);
    let router = tokio::task::spawn_local(async move {
        while let Some(batch) = batches.recv().await {
            let _ = batch.accepted.send(());
        }
    });
    let (ready, installed) = oneshot::channel();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let limits = RuntimeTimeouts {
        network_wait: Duration::from_secs(5),
        ..RuntimeTimeouts::held_for_test()
    };
    let initial_limits = limits.clone();
    let initial_entered = Arc::clone(&entered);
    let initial_release = Arc::clone(&release);
    let actor = AccountActor::start_local(
        "alice".into(),
        LocalBusConfig::new(root.join("bus.sock"), &root),
        crate::node::NodeStore::default(),
        index,
        events,
        ActorOptions {
            timeouts: limits,
            initial: Some(Box::new(move |_| {
                let mut account = crate::bus::runtime_tests::account(
                    &loaded,
                    "alice",
                    None,
                    Arc::new(AtomicBool::new(false)),
                )?;
                crate::bus::runtime_tests::graft_explicit_native_root(
                    &mut account.client,
                    "alice",
                )?;
                // The seeded engine keeps the identity captured before the native root.
                // ACK checks both, so the session must present the grafted device.
                account.gateway_config.source_identity =
                    Some(account.client.owned_device_identity()?);
                let reader = account.client.account_db()?.open_reader()?;
                let (engine, io) = crate::bus::connection_manager::tests::seeded_engine(
                    account.gateway_config.clone(),
                    &initial_limits,
                );
                let connection = ConnectionHandle::start_with(
                    account.gateway_config.clone(),
                    None,
                    initial_limits,
                    Arc::new(Connector {
                        engine: Mutex::new(Some(engine)),
                        entered: initial_entered,
                        release: initial_release,
                    }),
                    None,
                    None,
                );
                account.engine = None;
                account.connection = Some(connection.clone());
                let _ = ready.send((connection, io, reader));
                Ok(account)
            })),
        },
    )
    .await?;
    let (connection, io, reader) = installed.await?;
    entered.notified().await;
    Ok(Fixture { actor, connection, io, release, reader, router, root })
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn keyed_network_refusal_leaves_no_receipt_and_the_same_intent_succeeds_after_admission()
-> Case {
    LocalSet::new()
        .run_until(Box::pin(crate::bus::connection_manager::tests::watchdog(Box::pin(case()))))
        .await
}
async fn case() -> Case {
    let clock = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let Fixture { root: _root, actor, connection, mut io, release, reader, router } =
        fixture().await?;
    let owner = actor.clone();
    let refused = tokio::task::spawn_local(async move { owner.request(command()).await });
    while connection.test_live_waiters() == 0 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(10)).await;
    let error = refused.await?.err().ok_or("offline request succeeded")?;
    assert_eq!(crate::bus::io::local_bus_error_code(&error), "NetworkingPending");
    assert!(
        MutationIntent::new(&command().request)?.lookup(&reader)?.is_none(),
        "a pure refusal must not reserve the key"
    );
    release.notify_one();
    connection.require_live(Duration::from_secs(600)).await?;
    let owner = actor.clone();
    let first = tokio::task::spawn_local(async move { owner.request(command()).await });
    assert!(matches!(io.output.recv().await, Some(GatewayClientFrame::Ack { .. })));
    let owner = actor.clone();
    let replay = tokio::task::spawn_local(async move { owner.request(command()).await });
    let cursor = GatewayCursor {
        target_delivery_id: "target".into(),
        inbox_seq: 1,
        last_envelope_id: Some("key-after-admit".into()),
        acked_envelope_ids: vec!["key-after-admit".into()],
        nacked_envelope_ids: BTreeMap::new(),
    };
    io.input.send(serde_json::to_vec(&GatewayServerFrame::Ack { cursor: cursor.clone() })?)?;
    io.input.send(serde_json::to_vec(&GatewayServerFrame::Cursor { cursor: Some(cursor) })?)?;
    let result = first.await??;
    assert_eq!(replay.await??.body, result.body);
    assert_eq!(MutationIntent::new(&command().request)?.lookup(&reader)?, Some(result.body));
    assert!(
        io.output.try_recv().is_err(),
        "same-key requests must produce exactly one wire effect"
    );
    actor.stop().await?;
    drop(actor);
    drop(connection);
    drop(reader);
    router.await?;
    clock.abort();
    Ok(())
}

#[test]
fn import_begin_reconciles_completed_receipts_before_replaying_a_missing_handle() -> Case {
    let temp = tempfile::tempdir()?;
    let account = crate::bus::runtime_tests::account(
        temp.path(),
        "import-replay",
        None,
        Arc::new(AtomicBool::new(false)),
    )?;
    let db = account.client.account_db()?;
    let mut begin = LocalBusFrame::request(
        "resume-import",
        Some("import-replay".into()),
        "attachment",
        "attachment.import.begin",
        json!({"message_id":"received-media","index":0,"operation_id":"resume-import"}),
    );
    begin.operation_id = Some("resume-import".into());
    let intent = MutationIntent::new(&begin)?;
    let live = intent.enter("import-replay")?;
    assert!(
        intent.enter("import-replay").is_err(),
        "import reconciliation must still serialize a live frame operation key"
    );
    assert!(intent.reserve(db)?.is_none(), "first import admission must reserve its frame key");
    let original = json!({"import_id":"missing-after-restart","generation":1,"state":"pending","accepted_through":0});
    db.complete_operation("resume-import", &original)?;
    drop(live);
    let status = LocalBusFrame::request(
        "status-after-restart",
        Some("import-replay".into()),
        "attachment",
        "attachment.import.status",
        json!({"import_id":"missing-after-restart"}),
    );
    let error = crate::attachment_send::read_import(&account.client, &status, &|| Ok(()))
        .expect_err("a durable begin receipt alone cannot recreate an in-memory import handle");
    assert!(
        matches!(error, SdkError::LocalBusRefused { code, .. } if code == "not_grantee"),
        "a missing handle must retain the existing status refusal"
    );
    let reader = db.open_reader()?;
    assert!(
        intent.lookup(&reader)?.is_none(),
        "a completed begin receipt must reach import admission to reconcile the missing handle"
    );
    assert!(
        intent.reserve(db)?.is_none(),
        "reservation must also reach import admission instead of returning the stale begin reply"
    );
    let mut changed = begin.clone();
    changed.body["index"] = json!(1);
    assert!(
        matches!(
            MutationIntent::new(&changed)?.lookup(db),
            Err(SdkError::Storage(StorageError::EventIdConflict(_)))
        ),
        "import replay must still reject a different intent on the same frame key"
    );
    db.complete_operation("resume-import", &json!({"object_erased":true}))?;
    assert!(
        matches!(intent.lookup(db), Err(SdkError::ObjectErased)),
        "an erasure receipt must refuse before import reconciliation"
    );
    Ok(())
}

#[test]
fn missing_import_reads_obey_only_the_callers_durable_message_fence() -> Case {
    use crate::attachment_send::import_journal::{self, ImportPhase, ImportRecord};

    let temp = tempfile::tempdir()?;
    let account = crate::bus::runtime_tests::account(
        temp.path(),
        "durable-import-fence",
        None,
        Arc::new(AtomicBool::new(false)),
    )?;
    let db = account.client.account_db()?;
    let record = ImportRecord {
        import_id: "reaped-import-fence".into(),
        generation: 1,
        message_id: "deleted-import-message".into(),
        index: 0,
        operation_id: "durable-import-fence".into(),
        plaintext_length: 1,
        expires_at: u64::MAX,
        phase: ImportPhase::Ready,
        revision: 1,
        verified: vec![true],
        failure: None,
    };
    import_journal::save_record(db, &record)?;
    let frames = ["attachment.import.read", "attachment.import.status"].map(|method| {
        LocalBusFrame::request(
            "durable-import-fence",
            Some(db.local_account_id.clone()),
            "attachment",
            method,
            json!({"import_id":record.import_id,"generation":1,"offset":0,"max_bytes":1}),
        )
    });
    let read = |request: &LocalBusFrame| {
        crate::attachment_send::read_import(&account.client, request, &|| Ok(()))
    };
    for request in &frames {
        let error = read(request).expect_err("a journal record cannot replace a live handle");
        assert!(
            matches!(error, SdkError::LocalBusRefused { code, .. } if code == "not_grantee"),
            "an unfenced record must not grant bytes or a status handle"
        );
    }
    db.persist_client_record("attachment-tombstone", &record.message_id, &json!({"revoked_at":1}))?;
    for mut request in frames {
        let error = read(&request).expect_err("the durable deletion fence must refuse a cold read");
        assert!(
            matches!(error, SdkError::LocalBusRefused { code, .. } if code == "attachment_deleted"),
            "reaping or restarting must not erase a known import's deletion outcome"
        );
        request.account_id = Some("another-account".into());
        let error = read(&request).expect_err("another account cannot use the import record");
        assert!(
            matches!(error, SdkError::LocalBusRefused { code, .. } if code == "not_grantee"),
            "a foreign account must not observe the local import's durable fence"
        );
        request.account_id = Some(db.local_account_id.clone());
        request.body["import_id"] = json!("never-admitted-import");
        let error = read(&request).expect_err("a deletion elsewhere cannot grant an import record");
        assert!(
            matches!(error, SdkError::LocalBusRefused { code, .. } if code == "not_grantee"),
            "an unknown import must retain not_grantee after another message was deleted"
        );
    }
    Ok(())
}
