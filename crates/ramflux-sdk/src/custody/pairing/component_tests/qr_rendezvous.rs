// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! End-to-end joiner-initiated QR rendezvous component tests (happy path, SAS, refusals, rollback).
use super::*;
use crate::custody::pairing::recipient::tests::{DiskVault, Phrase};
use crate::custody::pairing::rendezvous::{
    cancel_join_qr, open_join_qr, peek_delivered_for_accept, status_join_qr,
    take_delivered_for_accept,
};
use crate::custody::pairing::{
    LocalPairingParticipant, PairingActor, PairingConfig, PairingIdentity, PairingTransport,
    pairing_event_stream,
};
use crate::node::{NodeGateway, NodePinSource, NodeProfile, NodeRelay, NodeStore};
use ramflux_protocol::custody::pairing::local_dto::{
    Approve, Begin, BeginResult, Confirm, Join, JoinQr, JoinQrAccept, JoinQrCancel, JoinQrStatus,
    LocalEvent, Outcome, RendezvousEvent, StatusRequest,
};
use ramflux_protocol::custody::pairing::qr_rendezvous::{JOIN_QR_PREFIX, QrRendezvousPayload};
use ramflux_protocol::custody::pairing::relay::{
    Claim, Claimed, Close, Closed, Poll, Polled, RendezvousDeliver, RendezvousDelivered, Send, Sent,
};
use ramflux_protocol::encode_base64url;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

const ORIGIN: &str = "https://relay.example:443";

type StepResult<T> = Result<T, Box<dyn std::error::Error>>;

fn relay_node_store(now: u64, node_key: String) -> NodeStore {
    let mut profiles = BTreeMap::new();
    let node_profile = NodeProfile {
        discovery_url: ORIGIN.into(),
        node_id: "relay-node".into(),
        node_public_key: node_key,
        pin_source: NodePinSource::Invitation,
        ca_cert_pem: String::new(),
        gateway: NodeGateway {
            quic_addr: "127.0.0.1:443".into(),
            tcp_addr: "127.0.0.1:443".into(),
            server_name: "ramflux-gateway".into(),
        },
        relay: NodeRelay {
            quic_addr: "127.0.0.1:17447".into(),
            server_name: "ramflux-relay".into(),
        },
        key_package_http_url: String::new(),
        signaling_turn_addr: String::new(),
        protocol_versions: Vec::new(),
        client_capabilities: vec!["device_pairing_v2".into()],
        discovered_at: now,
        expires_at: now + 86_400,
        enabled: true,
        builtin: false,
        safety_warnings: BTreeSet::new(),
    };
    profiles.insert(node_profile.node_id.clone(), node_profile);
    NodeStore { profiles, default_node_id: Some("relay-node".into()), ..Default::default() }
}

fn test_begin(now: u64, rendezvous_qr: Option<String>) -> Begin {
    Begin {
        schema: "ramflux.pairing.Begin.v2".into(),
        version: 2,
        capabilities: vec!["group".into(), "message".into(), "register".into(), "sync".into()],
        lease_not_before: now,
        lease_expires_at: now + 604_800,
        display_name: "Primary".into(),
        device_label: None,
        platform: None,
        rendezvous_qr,
    }
}

#[tokio::test(start_paused = true)]
async fn joiner_qr_rendezvous_end_to_end_with_attended_setup_reaches_completed() -> TestResult {
    let hold = ClockHold::new();
    let result = crate::bus::credentials::contract_tests::deadline(Box::pin(run_e2e())).await;
    hold.finish().await?;
    result
}

async fn open_and_deliver_qr(
    rig: &mut Rig,
    joiner_root: &Path,
    account_id: &str,
    config: &PairingConfig,
    nodes: &NodeStore,
) -> StepResult<(BeginResult, Join)> {
    let opened = open_join_qr(
        joiner_root,
        account_id,
        &JoinQr {
            schema: "ramflux.pairing.JoinQr.v2".into(),
            version: 2,
            node_origin: ORIGIN.into(),
        },
        config,
        nodes,
        rig.relay.clone(),
    )
    .await?;
    let Outcome::Rendezvous { value: ready } = opened.outcome else {
        return Err("test: expected RendezvousReady outcome".into());
    };
    assert!(ready.qr_payload.starts_with(JOIN_QR_PREFIX), "test: missing QR prefix");
    assert_eq!(ready.node_origin, ORIGIN);

    let events = pairing_event_stream(joiner_root, account_id)?;
    let (floor, head) = events.bounds()?;
    let initial_page = events.page(floor)?;
    assert_eq!(initial_page.len(), 1, "test: expected initial waiting event");
    assert!(matches!(
        &initial_page[0].1,
        LocalEvent::Rendezvous { outcome: RendezvousEvent::Rendezvous { value }, .. }
            if value.state == "waiting" && value.rendezvous_id == ready.rendezvous_id
    ));

    let begun = rig.primary.begin(test_begin(rig.now, Some(ready.qr_payload))).await?;
    let Outcome::Begin { value: begun } = begun.outcome else {
        return Err("test: expected BeginResult outcome".into());
    };
    let status = status_join_qr(
        joiner_root,
        account_id,
        &JoinQrStatus {
            schema: "ramflux.pairing.JoinQrStatus.v2".into(),
            version: 2,
            rendezvous_id: ready.rendezvous_id.clone(),
        },
    )
    .await?;
    let Outcome::RendezvousStatus { value: status } = status.outcome else {
        return Err("test: expected RendezvousStatus outcome".into());
    };
    assert_eq!(status.state, "delivered", "test: slot must report delivered");
    let next_page = events.page(head)?;
    assert!(
        next_page.iter().any(|(_, ev)| matches!(
            ev,
            LocalEvent::Rendezvous { outcome: RendezvousEvent::Rendezvous { value }, .. }
                if value.state == "delivered" && value.rendezvous_id == ready.rendezvous_id
        )),
        "test: delivered event must be emitted on shared event stream"
    );

    let accept = JoinQrAccept {
        schema: "ramflux.pairing.JoinQrAccept.v2".into(),
        version: 2,
        rendezvous_id: ready.rendezvous_id,
        display_name: "QR Joiner".into(),
        device_label: None,
        platform: None,
    };
    peek_delivered_for_accept(joiner_root, account_id, &accept)?;
    let (join, _profile) = take_delivered_for_accept(joiner_root, account_id, &accept)?;
    assert!(
        peek_delivered_for_accept(joiner_root, account_id, &accept).is_err(),
        "test: delivered slot must be single-consume"
    );
    Ok((*begun, join))
}

fn build_qr_joiner(
    rig: &Rig,
    joiner_root: &Path,
    account_id: &str,
    config: PairingConfig,
    join: Join,
) -> StepResult<PairingActor> {
    let participant_joiner = Arc::new(LocalPairingParticipant {
        root: joiner_root.to_path_buf(),
        account_id: account_id.into(),
        vault: Arc::new(DiskVault::open(joiner_root.join("branch-vault"))?),
        provider: Arc::new(Phrase::setup(b"752913")),
        db: Mutex::new(None),
        persist: rig.node.clone(),
        query: rig.node.clone(),
    });
    let mut joiner = PairingActor::new(
        PairingIdentity {
            account_id: account_id.into(),
            local_ref: ramflux_protocol::custody::DeviceRef {
                account_anchor: String::new(),
                device_id: "uncommitted".into(),
                device_epoch: 1,
            },
            master_public_key: None,
            base_record_hash: encode_base64url([0; 32]),
            base_epoch: 1,
            is_primary: false,
        },
        None,
        rig.relay.clone(),
        config,
    );
    joiner.set_participant(participant_joiner);
    joiner.set_pending_qr_join(join);
    Ok(joiner)
}

async fn drive_joiner_to_sas(
    rig: &mut Rig,
    joiner: &mut PairingActor,
    operation_id: &str,
) -> StepResult<String> {
    rig.clock.advance_ms(1001);
    let _ = rig.primary.sync_relay().await?;
    rig.clock.advance_ms(1001);
    let pending_join = joiner.take_pending_qr_join()?;
    let _ = joiner.join_attended(pending_join).await?;
    for _ in 0..8 {
        rig.clock.advance_ms(1001);
        let _ = rig.primary.sync_relay().await?;
        let _ = joiner.sync_relay().await?;
        if rig.primary.displayed_transcript().is_ok() && joiner.displayed_transcript().is_ok() {
            break;
        }
    }
    let th = rig.primary.displayed_transcript()?;
    assert_eq!(th, joiner.displayed_transcript()?, "test: QR SAS transcript mismatch");
    let sas_update = rig
        .primary
        .status(&StatusRequest {
            schema: "ramflux.pairing.StatusRequest.v2".into(),
            version: 2,
            operation_id: operation_id.to_owned(),
            generation: rig.primary.actor_generation(),
        })
        .await?;
    let Outcome::Update { value: sas_state } = sas_update.outcome else {
        return Err("test: missing primary sas update".into());
    };
    assert_eq!(
        sas_state.emoji_indices.as_ref().map(Vec::len),
        Some(7),
        "test: expected 7 SAS emoji indices"
    );
    Ok(th)
}

async fn accept_and_finish_sas(
    rig: &mut Rig,
    joiner: &mut PairingActor,
    operation_id: String,
    th: String,
) -> TestResult {
    for actor in [&mut rig.primary, joiner] {
        rig.clock.advance_ms(1001);
        actor
            .confirm(&Confirm {
                schema: "ramflux.pairing.Confirm.v2".into(),
                version: 2,
                operation_id: operation_id.clone(),
                generation: actor.actor_generation(),
                transcript_hash: th.clone(),
                r#match: true,
            })
            .await?;
    }
    for _ in 0..24 {
        rig.clock.advance_ms(1001);
        let p = phase(rig.primary.sync_relay().await?)?;
        let _ = joiner.sync_relay().await?;
        if p == "proposal_pending" {
            break;
        }
    }
    rig.clock.advance_ms(1001);
    rig.primary
        .approve(&Approve {
            schema: "ramflux.pairing.Approve.v2".into(),
            version: 2,
            operation_id,
            generation: rig.primary.actor_generation(),
            transcript_hash: th,
            proposal_hash: rig.primary.displayed_proposal()?,
            approved: true,
        })
        .await?;
    for _ in 0..24 {
        rig.clock.advance_ms(1001);
        let p = phase(rig.primary.sync_relay().await?)?;
        let j = phase(joiner.sync_relay().await?)?;
        if p == "completed" && j == "completed" {
            return Ok(());
        }
    }
    Err("test: QR rendezvous ceremony did not reach completed".into())
}

async fn assert_primary_cancel_cycles_retire_live(rig: &mut Rig) -> TestResult {
    for _ in 0..3 {
        let begun_cycle = rig.primary.begin(test_begin(rig.now, None)).await?;
        let Outcome::Begin { value: begun_cycle } = begun_cycle.outcome else {
            return Err("test: expected BeginResult on cancel cycle".into());
        };
        rig.primary
            .cancel(&ramflux_protocol::custody::pairing::local_dto::Cancel {
                schema: "ramflux.pairing.Cancel.v2".into(),
                version: 2,
                operation_id: begun_cycle.operation_id,
                generation: rig.primary.actor_generation(),
            })
            .await?;
    }
    rig.clock.advance_ms(10_001);
    let slot = rig.participant_a.db.lock().map_err(|_| "test: participant_a mutex")?;
    let db = slot.as_ref().ok_or("test: participant_a db")?;
    assert!(
        db.pairing_live_rows()?.is_empty(),
        "test: cancelled ordinary ceremonies must be retired from pairing_live"
    );
    assert_eq!(
        db.pairing_terminal_rows()?.len(),
        3,
        "test: cancelled ordinary ceremonies must record terminal cleanup rows"
    );
    Ok(())
}

fn assert_cancelled_recipient_cleaned(joiner_root: &Path, account_id: &str) -> TestResult {
    assert!(
        !crate::custody::account_exists(joiner_root, account_id)?,
        "test: cancelling unpublished new recipient must remove custody_accounts directory"
    );
    assert!(
        !joiner_root.join("accounts").join(account_id).exists(),
        "test: cancelling unpublished new recipient must remove accounts directory"
    );
    assert!(
        !joiner_root.join("vault").join(format!("{account_id}.key")).exists(),
        "test: cancelling unpublished new recipient must remove file vault secret"
    );
    assert_eq!(
        std::fs::read_dir(joiner_root.join("branch-vault"))?.count(),
        0,
        "test: cancelling unpublished new recipient must remove staged vault entries"
    );
    assert_eq!(
        crate::bus::pairing::home_node::load_pending_home_node(joiner_root, account_id)?,
        None,
        "test: cancelling unpublished new recipient must clear pending home node"
    );
    assert!(
        matches!(
            ramflux_storage::AccountIndex::open(joiner_root)?.account(account_id),
            Err(ramflux_storage::StorageError::AccountNotFound(_))
        ),
        "test: cancelling unpublished new recipient must release AccountIndex reservation"
    );
    Ok(())
}

fn assert_empty_pending_preserves_existing_index(
    joiner_root: &Path,
    anchor: &str,
    vault: &DiskVault,
) -> TestResult {
    let existing_id = "existing-guarded";
    ramflux_storage::AccountIndex::open(joiner_root)?.reserve_account(existing_id, anchor)?;
    crate::bus::pairing::home_node::save_pending_home_node(
        joiner_root,
        existing_id,
        "keep.example",
    )?;
    crate::custody::pairing::recipient::cleanup_unpublished_new_recipient(
        joiner_root,
        existing_id,
        &encode_base64url([0xdd; 32]),
        anchor,
        vault,
    )?;
    assert!(
        ramflux_storage::AccountIndex::open(joiner_root)?.account(existing_id).is_ok(),
        "test: empty-pending cleanup must never remove an existing AccountIndex row"
    );
    assert_eq!(
        crate::bus::pairing::home_node::load_pending_home_node(joiner_root, existing_id)?
            .as_deref(),
        Some("keep.example"),
        "test: empty-pending cleanup must preserve pending home node when AccountIndex row exists"
    );
    Ok(())
}

fn seed_crashed_live_cap_rows(
    rig: &Rig,
    template: &ramflux_protocol::custody::Envelope<
        ramflux_protocol::custody::pairing::native::Invitation,
    >,
) -> TestResult {
    let base_gen = {
        let slot = rig.participant_a.db.lock().map_err(|_| "test: participant_a mutex")?;
        let db = slot.as_ref().ok_or("test: participant_a db")?;
        db.pairing_floor()?.map_or(1, |row| row.next_generation)
    };
    let make_invite = |tag: u8| -> StepResult<_> {
        let mut body = template.body.clone();
        body.request_id = encode_base64url([tag; 32]);
        body.invitation_id = encode_base64url([tag.wrapping_add(0x40); 32]);
        body.issuer_seq = u64::from(tag);
        let signature = ramflux_crypto::sign_canonical_bytes_with_seed(
            &ramflux_protocol::custody::pairing::native::invitation_signing_bytes(&body)?,
            [7; 32],
        );
        Ok(ramflux_protocol::custody::Envelope { body, signature })
    };
    for offset in 0..3_u64 {
        let tag = u8::try_from(0x21 + offset)?;
        rig.participant_a.record_invitation(&make_invite(tag)?, base_gen + offset)?;
    }
    assert!(
        matches!(
            rig.participant_a.record_invitation(&make_invite(0x29)?, base_gen + 3),
            Err(SdkError::PairingCode("Busy"))
        ),
        "test: hitting LIVE_CAP = 3 must map to typed PairingCode(\"Busy\")"
    );
    let slot = rig.participant_a.db.lock().map_err(|_| "test: participant_a mutex")?;
    let db = slot.as_ref().ok_or("test: participant_a db")?;
    assert_eq!(
        db.pairing_live_rows()?.len(),
        3,
        "test: simulated legacy crash must populate LIVE_CAP = 3 rows before self-heal"
    );
    Ok(())
}

async fn run_e2e() -> TestResult {
    let mut rig = Box::pin(Rig::open()).await?;
    let node_key = ramflux_crypto::public_key_base64url_from_seed(&[7; 32]);
    rig.primary.set_home_node(node_key.clone(), Some(ORIGIN.into()));

    let nodes = relay_node_store(rig.now, node_key);
    let config = PairingConfig { enabled: true, extra_root_ca_pem: None };
    let joiner_root = tempfile::tempdir()?;
    let account_id = "qr-joiner";

    Box::pin(assert_primary_cancel_cycles_retire_live(&mut rig)).await?;

    let (aborted, aborted_join) =
        Box::pin(open_and_deliver_qr(&mut rig, joiner_root.path(), account_id, &config, &nodes))
            .await?;
    crate::bus::pairing::home_node::save_pending_home_node(
        joiner_root.path(),
        account_id,
        "relay.example",
    )?;
    let mut first_joiner =
        build_qr_joiner(&rig, joiner_root.path(), account_id, config.clone(), aborted_join)?;
    let _ =
        Box::pin(drive_joiner_to_sas(&mut rig, &mut first_joiner, &aborted.operation_id)).await?;
    assert!(
        crate::custody::account_exists(joiner_root.path(), account_id)?,
        "test: staged new recipient must reserve custody directory before cancel"
    );
    assert!(
        std::fs::read_dir(joiner_root.path().join("branch-vault"))?.count() >= 2,
        "test: staged new recipient must populate branch and device-unlock vault items"
    );
    let template_invite = aborted.invite_token.invitation.clone();
    let anchor = &template_invite.body.account_anchor;
    let guarded_vault = DiskVault::open(joiner_root.path().join("branch-vault"))?;
    crate::custody::pairing::recipient::cleanup_unpublished_new_recipient(
        joiner_root.path(),
        account_id,
        &encode_base64url([0xee; 32]),
        anchor,
        &guarded_vault,
    )?;
    assert!(
        crate::custody::account_exists(joiner_root.path(), account_id)?,
        "test: mismatched expected_operation_id must not discard staged recipient"
    );
    first_joiner
        .cancel(&ramflux_protocol::custody::pairing::local_dto::Cancel {
            schema: "ramflux.pairing.Cancel.v2".into(),
            version: 2,
            operation_id: aborted.operation_id.clone(),
            generation: first_joiner.actor_generation(),
        })
        .await?;
    rig.primary
        .cancel(&ramflux_protocol::custody::pairing::local_dto::Cancel {
            schema: "ramflux.pairing.Cancel.v2".into(),
            version: 2,
            operation_id: aborted.operation_id,
            generation: rig.primary.actor_generation(),
        })
        .await?;
    {
        let slot = rig.participant_a.db.lock().map_err(|_| "test: participant_a mutex")?;
        let db = slot.as_ref().ok_or("test: participant_a db")?;
        assert!(
            db.pairing_live_rows()?.is_empty(),
            "test: 4th cancelled begin must leave pairing_live empty"
        );
        assert_eq!(
            db.pairing_terminal_rows()?.len(),
            4,
            "test: 4th cancelled begin must record 4th terminal row"
        );
    }
    assert_cancelled_recipient_cleaned(joiner_root.path(), account_id)?;
    drop(first_joiner);
    assert_empty_pending_preserves_existing_index(joiner_root.path(), anchor, &guarded_vault)?;
    seed_crashed_live_cap_rows(&rig, &template_invite)?;

    let (begun, join) =
        Box::pin(open_and_deliver_qr(&mut rig, joiner_root.path(), account_id, &config, &nodes))
            .await?;
    let mut joiner = build_qr_joiner(&rig, joiner_root.path(), account_id, config, join)?;
    let th = Box::pin(drive_joiner_to_sas(&mut rig, &mut joiner, &begun.operation_id)).await?;
    Box::pin(accept_and_finish_sas(&mut rig, &mut joiner, begun.operation_id, th)).await
}

#[tokio::test(start_paused = true)]
async fn sponsor_begin_rejects_node_mismatch_without_leaving_busy() -> TestResult {
    let hold = ClockHold::new();
    let result = crate::bus::credentials::contract_tests::deadline(Box::pin(async {
        let mut rig = Box::pin(Rig::open()).await?;
        let node_key = ramflux_crypto::public_key_base64url_from_seed(&[7; 32]);
        rig.primary.set_home_node(node_key.clone(), Some(ORIGIN.into()));

        let wrong_nk_qr = QrRendezvousPayload {
            exp: rig.now + 180,
            jpk: encode_base64url([4; 32]),
            nk: encode_base64url([99; 32]),
            o: ORIGIN.into(),
            rid: encode_base64url([5; 32]),
            v: 2,
        }
        .encode_qr()?;
        assert!(matches!(
            rig.primary.begin(test_begin(rig.now, Some(wrong_nk_qr))).await,
            Err(SdkError::PairingCode("NodeMismatch"))
        ));

        let wrong_origin_qr = QrRendezvousPayload {
            exp: rig.now + 180,
            jpk: encode_base64url([4; 32]),
            nk: node_key,
            o: "https://other.example:8443".into(),
            rid: encode_base64url([5; 32]),
            v: 2,
        }
        .encode_qr()?;
        assert!(matches!(
            rig.primary.begin(test_begin(rig.now, Some(wrong_origin_qr))).await,
            Err(SdkError::PairingCode("NodeMismatch"))
        ));

        let ok = rig.primary.begin(test_begin(rig.now, None)).await?;
        assert!(matches!(ok.outcome, Outcome::Begin { .. }));
        Ok(())
    }))
    .await;
    hold.finish().await?;
    result
}

struct FailingDeliverRelay {
    inner: Arc<dyn PairingTransport>,
    calls: AtomicUsize,
}

impl PairingTransport for FailingDeliverRelay {
    fn claim(
        &self,
        origin: String,
        claim: Claim,
    ) -> Pin<Box<dyn Future<Output = Result<Claimed, SdkError>> + std::marker::Send>> {
        self.inner.claim(origin, claim)
    }
    fn send(
        &self,
        origin: String,
        send: Send,
    ) -> Pin<Box<dyn Future<Output = Result<Sent, SdkError>> + std::marker::Send>> {
        self.inner.send(origin, send)
    }
    fn poll(
        &self,
        origin: String,
        poll: Poll,
    ) -> Pin<Box<dyn Future<Output = Result<Polled, SdkError>> + std::marker::Send>> {
        self.inner.poll(origin, poll)
    }
    fn close(
        &self,
        origin: String,
        close: Close,
    ) -> Pin<Box<dyn Future<Output = Result<Closed, SdkError>> + std::marker::Send>> {
        self.inner.close(origin, close)
    }
    fn rendezvous_deliver(
        &self,
        _origin: String,
        _deliver: RendezvousDeliver,
    ) -> Pin<Box<dyn Future<Output = Result<RendezvousDelivered, SdkError>> + std::marker::Send>>
    {
        let attempt = self.calls.fetch_add(1, Ordering::AcqRel);
        let code = if attempt == 0 { "Replay" } else { "Expired" };
        Box::pin(async move { Err(SdkError::PairingCode(code)) })
    }
}

#[tokio::test(start_paused = true)]
async fn sponsor_begin_rolls_back_ceremony_on_relay_deliver_failure() -> TestResult {
    let hold = ClockHold::new();
    let result = crate::bus::credentials::contract_tests::deadline(Box::pin(async {
        let mut rig = Box::pin(Rig::open()).await?;
        let node_key = ramflux_crypto::public_key_base64url_from_seed(&[7; 32]);
        let failing_relay =
            Arc::new(FailingDeliverRelay { inner: rig.relay.clone(), calls: AtomicUsize::new(0) });
        rig.primary.wrap_transport_for_test(|_| failing_relay.clone());
        rig.primary.set_home_node(node_key.clone(), Some(ORIGIN.into()));

        let qr = QrRendezvousPayload {
            exp: rig.now + 180,
            jpk: encode_base64url([4; 32]),
            nk: node_key,
            o: ORIGIN.into(),
            rid: encode_base64url([5; 32]),
            v: 2,
        }
        .encode_qr()?;

        assert!(matches!(
            rig.primary.begin(test_begin(rig.now, Some(qr.clone()))).await,
            Err(SdkError::PairingCode("Replay"))
        ));
        assert!(matches!(
            rig.primary.begin(test_begin(rig.now, Some(qr))).await,
            Err(SdkError::PairingCode("Expired"))
        ));
        let ok = rig.primary.begin(test_begin(rig.now, None)).await?;
        assert!(matches!(ok.outcome, Outcome::Begin { .. }));
        Ok(())
    }))
    .await;
    hold.finish().await?;
    result
}

#[tokio::test(start_paused = true)]
async fn joiner_cancel_wipes_slot_and_subsequent_accept_fails() -> TestResult {
    let hold = ClockHold::new();
    let result = crate::bus::credentials::contract_tests::deadline(Box::pin(async {
        let mut rig = Box::pin(Rig::open()).await?;
        let node_key = ramflux_crypto::public_key_base64url_from_seed(&[7; 32]);
        rig.primary.set_home_node(node_key.clone(), Some(ORIGIN.into()));
        let nodes = relay_node_store(rig.now, node_key);
        let config = PairingConfig { enabled: true, extra_root_ca_pem: None };
        let joiner_root = tempfile::tempdir()?;
        let account_id = "qr-cancel-joiner";

        let opened = open_join_qr(
            joiner_root.path(),
            account_id,
            &JoinQr {
                schema: "ramflux.pairing.JoinQr.v2".into(),
                version: 2,
                node_origin: ORIGIN.into(),
            },
            &config,
            &nodes,
            rig.relay.clone(),
        )
        .await?;
        let Outcome::Rendezvous { value: ready } = opened.outcome else {
            return Err("test: expected RendezvousReady".into());
        };
        let _ = rig.primary.begin(test_begin(rig.now, Some(ready.qr_payload))).await?;
        let status = status_join_qr(
            joiner_root.path(),
            account_id,
            &JoinQrStatus {
                schema: "ramflux.pairing.JoinQrStatus.v2".into(),
                version: 2,
                rendezvous_id: ready.rendezvous_id.clone(),
            },
        )
        .await?;
        assert!(matches!(
            status.outcome,
            Outcome::RendezvousStatus { value } if value.state == "delivered"
        ));

        let cancelled = cancel_join_qr(
            joiner_root.path(),
            account_id,
            &JoinQrCancel {
                schema: "ramflux.pairing.JoinQrCancel.v2".into(),
                version: 2,
                rendezvous_id: ready.rendezvous_id.clone(),
            },
        )
        .await?;
        assert!(matches!(
            cancelled.outcome,
            Outcome::RendezvousStatus { value } if value.state == "cancelled"
        ));

        let accept = JoinQrAccept {
            schema: "ramflux.pairing.JoinQrAccept.v2".into(),
            version: 2,
            rendezvous_id: ready.rendezvous_id,
            display_name: "Cancelled".into(),
            device_label: None,
            platform: None,
        };
        assert!(matches!(
            peek_delivered_for_accept(joiner_root.path(), account_id, &accept),
            Err(SdkError::PairingCode("NotFound"))
        ));
        assert!(matches!(
            take_delivered_for_accept(joiner_root.path(), account_id, &accept),
            Err(SdkError::PairingCode("NotFound"))
        ));
        Ok(())
    }))
    .await;
    hold.finish().await?;
    result
}
