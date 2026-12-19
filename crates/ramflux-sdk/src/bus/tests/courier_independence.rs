// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A receipt's owned network phase can hang or fail while real receive and sibling copy advance.

use super::fixture::{Case, Fixture, GatewayHold};
use super::receive_ack::{Started, command, controls, start_connecting};
use crate::bus::delivery_receipts::test_hooks::{Hook, Registration, register};
use crate::prelude::*;
use serde_json::{Value, json};
use std::cell::Cell;
use std::sync::{Arc, Mutex};
use std::time::Instant;

struct StageTiming {
    started: Instant,
    stage: Cell<(&'static str, Instant)>,
}
impl StageTiming {
    fn new() -> Self {
        let started = Instant::now();
        Self { started, stage: Cell::new(("fixture", started)) }
    }
    fn enter(&self, stage: &'static str) {
        self.stage.set((stage, Instant::now()));
    }
    fn context(&self) -> String {
        let (stage, entered) = self.stage.get();
        format!(
            "stage={stage} stage_elapsed={:?} elapsed={:?}",
            entered.elapsed(),
            self.started.elapsed()
        )
    }
}

async fn timed_case(erase: bool) -> Case {
    let timing = StageTiming::new();
    let rig = super::bounded(150, Box::pin(rig(&timing)))
        .await
        .map_err(|error| format!("{error}; {}", timing.context()))?;
    let result =
        crate::bus::connection_manager::tests::watchdog(Box::pin(case(erase, rig, &timing))).await;
    result.map_err(|error| format!("{error}; {}", timing.context()).into())
}

struct Rig {
    started: Started,
    reader: AccountDb,
    gateway: Arc<Mutex<super::fixture::Gateway>>,
    hook: Arc<Hook>,
    _registration: Registration,
    receive_hold: Arc<GatewayHold>,
    later: Vec<GatewayInboxEntry>,
    later_message: String,
    peer_root: String,
    message: String,
    wire: String,
}
async fn rig(timing: &StageTiming) -> Case<Rig> {
    let mut fixture = Box::pin(Fixture::new("courier-receipt-independence")).await?;
    timing.enter("fixture-inbound");
    fixture.inbound().await?;
    let entry = fixture.gateway.lock().map_err(|_| "gateway")?.inbox[0].clone();
    let (route, _) = fixture
        .source
        .client
        .preview_inbound_route(&entry, "device-sender")?
        .ok_or("direct route")?;
    let wire = entry.envelope.envelope_id.clone();
    let (registration, hook) = register(wire.clone());
    timing.enter("fixture-later-inbound");
    fixture.inbound().await?;
    let receive_hold = Arc::new(GatewayHold::default());
    let later = {
        let mut gateway = fixture.gateway.lock().map_err(|_| "gateway")?;
        gateway.ack_hold = Some(Arc::clone(&receive_hold));
        let mut later = gateway.inbox.split_off(2);
        for entry in &mut later {
            entry.inbox_seq += 2;
        }
        later
    };
    let later_message = fixture
        .source
        .client
        .preview_inbound_route(&later[0], "device-sender")?
        .ok_or("later direct route")?
        .0
        .message_id;
    let peer_root = fixture.peer.client.owned_device_identity()?.root_commitment().to_owned();
    let reader = fixture.source.client.account_db()?.open_reader()?;
    let gateway = Arc::clone(&fixture.gateway);
    timing.enter("actor-start");
    let started = Box::pin(start_connecting(fixture)).await?;
    Ok(Rig {
        started,
        reader,
        gateway,
        hook,
        _registration: registration,
        receive_hold,
        later,
        later_message,
        peer_root,
        message: route.message_id,
        wire,
    })
}
async fn send(started: &Started, peer: &str, id: &str) -> Case<String> {
    let response = started.actor.request(command("message.submit",json!({
        "conversation_id":started.conversation,"message_id":id,"envelope_id":id,
        "source_principal_id":"sender","sender_id":"device-sender",
        "recipient_device_id":"device-peer","recipient_principal_commitment":peer,
        "target_delivery_id":ramflux_protocol::qualified_device_id(peer, "device-peer")?,"encrypted_body_base64":"",
        "plaintext_body_base64":ramflux_protocol::encode_base64url(b"other couriers keep progressing"),
        "created_at":now_unix_timestamp(),"ttl":600,
    }))).await?;
    Ok(response.body["message_id"].as_str().ok_or("allocated message identity")?.into())
}
fn receipt(reader: &AccountDb, wire: &str) -> Case<Option<(String, Value)>> {
    for key in reader.actor_state_keys(crate::client::delivery_receipts::PREFIX)? {
        if let Some(row) = reader.load_actor_state::<Value>(&key)?
            && row["wire_message"] == wire
        {
            return Ok(Some((key, row)));
        }
    }
    Ok(None)
}
/// Own-authored sends no longer ride a separate own-device copy courier: the sibling is a leaf of
/// the same DM group, so one submitted application message reaches it (option A, `10889fd25`).
/// The independence evidence is therefore that the outgoing message itself reaches the gateway
/// while the receipt's network phase is held.
async fn progress(rig: &Rig, baseline: usize) -> Case {
    let peer_target = ramflux_protocol::qualified_device_id(&rig.peer_root, "device-peer")?;
    let snapshot = || -> Case<(usize, bool, bool)> {
        let (acked, submitted) = {
            let gateway = rig.gateway.lock().map_err(|_| "gateway")?;
            (
                gateway.acked.len(),
                gateway
                    .sent
                    .iter()
                    .skip(baseline)
                    .any(|sent| sent.target_delivery_id == peer_target),
            )
        };
        let stored = rig
            .reader
            .direct_message_by_id(&rig.later_message)?
            .is_some_and(|message| !message.deleted);
        Ok((acked, submitted, stored))
    };
    // The same bound as the sibling waits of this case: the three conditions are polled, never
    // slept for. A cold DM group, the later receive range and the ACK flush all complete on a
    // loaded runner well inside it (about 0.3 s on an idle one).
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (acked, submitted, stored) = snapshot()?;
            if acked >= 3 && submitted && stored {
                return Ok::<_, Box<dyn std::error::Error>>(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| {
        snapshot().map_or_else(
            |error| format!("progress: {error}"),
            |(acked, submitted, stored)| {
                let journal = rig.reader.journal_bounds().and_then(|bounds| {
                    rig.reader.journal_after(bounds.head_seq.saturating_sub(16), 16)
                });
                format!(
                    "progress: acked={acked} submitted={submitted} stored={stored} later={} journal={journal:?}",
                    rig.later_message
                )
            },
        )
    })?
}
#[tokio::test(flavor = "current_thread")]
async fn couriers_are_independent_when_receipt_network_hangs_then_fails() -> Case {
    LocalSet::new().run_until(Box::pin(timed_case(false))).await
}
#[tokio::test(flavor = "current_thread")]
async fn stale_receipt_apply_drops_a_network_result_after_its_message_is_deleted() -> Case {
    LocalSet::new().run_until(Box::pin(timed_case(true))).await
}
async fn case(erase: bool, mut rig: Rig, timing: &StageTiming) -> Case {
    timing.enter("receipt-network-enter");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !rig.hook.has_entered() {
            let notified = rig.hook.entered.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if rig.hook.has_entered() {
                break;
            }
            notified.await;
        }
    })
    .await
    .map_err(|_| "receipt network did not enter")?;
    timing.enter("inbox-ack-enter");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !rig.receive_hold.seen.load(std::sync::atomic::Ordering::SeqCst) {
            let notified = rig.receive_hold.entered.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if rig.receive_hold.seen.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            notified.await;
        }
    })
    .await
    .map_err(|_| {
        format!(
            "inbox ACK did not enter hold (seen={} acked={})",
            rig.receive_hold.seen.load(std::sync::atomic::Ordering::SeqCst),
            rig.gateway.lock().map_or(0, |g| g.acked.len())
        )
    })?;
    let (key, before) = receipt(&rig.reader, &rig.wire)?.ok_or("prepared receipt")?;
    // Receive and send share one MLS group here, so a seal can land between an entry's preview and
    // its apply. The activated ledger reopens such an entry at once; the inactive path waits for a
    // maintenance tick, which this case holds for its whole run.
    assert_eq!(
        rig.reader.receive_activation()?,
        ramflux_storage::ReceiveActivation::Activated,
        "the case must run on the receive path a connected client uses; {}",
        timing.context()
    );
    // The held ACK batch keeps the receive run open until the new range is injected.
    assert_eq!(
        rig.gateway.lock().map_err(|_| "gateway")?.acked.len(),
        0,
        "initial-range ACK left its hold; {}",
        timing.context()
    );
    // The new inbox range and outbound command arrive only after the receipt is held.
    rig.gateway.lock().map_err(|_| "gateway")?.inbox.extend(std::mem::take(&mut rig.later));
    if let Some(handle) = rig.started.actor.connection_for_test() {
        handle.redrive_receive();
    }
    rig.receive_hold.release.notify_one();
    timing.enter("controls");
    controls(&rig.started.actor).await?;
    let baseline = rig.gateway.lock().map_err(|_| "gateway")?.sent.len();
    timing.enter("submit-outgoing");
    send(&rig.started, &rig.peer_root, &format!("{}-outgoing", rig.wire)).await?;
    timing.enter("receive-and-submit-progress");
    progress(&rig, baseline).await?;
    assert!(
        !rig.hook.has_applied(),
        "receipt must remain held while other work completes; {}",
        timing.context()
    );
    finish_case(rig, erase, &key, &before, timing).await
}
async fn finish_case(
    rig: Rig,
    erase: bool,
    key: &str,
    before: &Value,
    timing: &StageTiming,
) -> Case {
    if erase {
        timing.enter("delete-local-message");
        rig.started.actor.request(command("message.delete",json!({
            "conversation_id":rig.started.conversation,"message_id":rig.message,"delete_scope":"local",
            "operation_id":format!("{}-delete",rig.wire),
        }))).await?;
        assert!(
            receipt(&rig.reader, &rig.wire)?.is_none(),
            "deleted receipt still exists; {}",
            timing.context()
        );
    }
    timing.enter("receipt-apply");
    rig.hook.release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !rig.hook.has_applied() {
            let notified = rig.hook.applied_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if rig.hook.has_applied() {
                break;
            }
            notified.await;
        }
    })
    .await?;
    timing.enter("receipt-result-check");
    if erase {
        assert!(
            rig.reader.load_actor_state::<Value>(key)?.is_none(),
            "stale receipt result must not recreate its deleted row; {}",
            timing.context()
        );
    } else {
        let failed = rig.reader.load_actor_state::<Value>(key)?.ok_or("retry receipt")?;
        assert_eq!(
            failed["attempts"].as_u64(),
            before["attempts"].as_u64().map(|n| n + 1),
            "receipt failure must add one attempt; {}",
            timing.context()
        );
        assert!(
            failed["next_at"].as_i64().is_some_and(|at| at > now_unix_timestamp()),
            "receipt failure must schedule retry; {}",
            timing.context()
        );
        timing.enter("controls-after-failure");
        controls(&rig.started.actor).await?;
        timing.enter("submit-after-failure");
        send(&rig.started, &rig.peer_root, &format!("{}-after-failure", rig.wire)).await?;
    }
    timing.enter("actor-stop");
    rig.started.actor.stop().await?;
    let root = rig.started.root.clone();
    drop(rig.started.actor);
    timing.enter("router-join");
    rig.started.router.await?;
    drop(rig.reader);
    timing.enter("cleanup");
    std::fs::remove_dir_all(root)?;
    Ok(())
}
