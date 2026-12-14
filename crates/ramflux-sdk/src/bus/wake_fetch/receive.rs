// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded receive using the ordinary fenced W1/W2 and durable WA intent owners.

use crate::bus::connection_manager::{ReceiveEntry, ReceiveTurn};
use crate::bus::contact_backpressure::Backpressure;
use crate::bus::push_receiver::ack_batch::SourceWa;
use crate::bus::push_receiver::apply::{self, ApplyLoss, ApplyOutcome, ApplyPage, ApplyPoint};
use crate::bus::push_receiver::apply_w1;
use crate::bus::push_receiver::executor::LedgerExecutor;
use crate::bus::state::LocalBusAccountState;
use crate::gateway::push_point::PointReply;
use crate::gateway::push_resume::{PageReply, ResumePage};
use crate::{GatewayInboxEntry, GatewaySessionEngine, SdkError};
use ramflux_storage::ReceiveAckApply;
use std::collections::BTreeSet;

// No handle replacement is possible while this synchronous host owns the S14 lease.
const GENERATION: u64 = 0;
const MAX_WAKE_PAGES: usize = 4;
// Each page has at most PAGE_LIMIT entries plus point fetches and final coverage reconciliation.
const MAX_PAGE_STEPS: usize = super::PAGE_LIMIT * 2 + 2;

pub(super) async fn run(
    account: &mut LocalBusAccountState,
) -> Result<Vec<GatewayInboxEntry>, SdkError> {
    let db = account.client.account_db()?;
    let _owner =
        LedgerExecutor::bind_standalone(format!("{}:{}", db.path.display(), db.local_account_id))?;
    let incarnation = engine(account)?
        .mode
        .push_incarnation()
        .ok_or_else(|| {
            SdkError::GatewaySessionRejected("wake receive requires a negotiated inbox".into())
        })?
        .to_owned();
    account
        .client
        .first_activate_receive_ledger(&account.target_delivery_id, Some(&incarnation))?;
    if let Some(turn) = account.client.prepare_receive_epoch(
        &account.target_delivery_id,
        &incarnation,
        GENERATION,
    )? {
        let page = resume(account, 0).await?;
        account.client.reset_receive_epoch(&turn, &incarnation, &page, GENERATION)?;
    }
    // A previous process may have committed W1 and died before sending or settling WA.
    flush_acks(account).await?;
    let mut collected_entries = Vec::new();
    let mut seen_seqs = BTreeSet::new();
    for _ in 0..MAX_WAKE_PAGES {
        let turn = capture(account)?;
        let prev_cursor = turn.cursor;
        let page = resume(account, turn.cursor).await?;
        if page.entries.len() > super::PAGE_LIMIT {
            return Err(SdkError::GatewaySessionRejected(
                "wake page exceeds requested limit".into(),
            ));
        }
        let mut page_entries = Vec::new();
        let result = apply_page(account, &page, turn, &mut page_entries).await;
        // Even a later per-entry refusal must not discard earlier committed ACK intents.
        // Cancellation here retains them for the next wake/app receive pass.
        flush_acks(account).await?;
        result?;
        for entry in page_entries {
            if seen_seqs.insert(entry.inbox_seq) {
                collected_entries.push(entry);
            }
        }
        if (!page.more && page.oversize_next.is_none()) || capture(account)?.cursor == prev_cursor {
            break;
        }
    }
    Ok(collected_entries)
}

fn engine(account: &mut LocalBusAccountState) -> Result<&mut GatewaySessionEngine, SdkError> {
    account.engine.as_mut().ok_or(SdkError::GatewaySessionNotEstablished)
}

fn capture(account: &LocalBusAccountState) -> Result<ReceiveTurn, SdkError> {
    apply_w1::capture_turn(account.client.account_db()?, GENERATION, &account.target_delivery_id)
}

async fn resume(account: &mut LocalBusAccountState, after: u64) -> Result<ResumePage, SdkError> {
    let eng = engine(account)?;
    match eng.resume_page(after, super::PAGE_LIMIT).await? {
        PageReply::Page(page) => {
            let _ = eng.take_pending_deliveries();
            Ok(*page)
        }
        PageReply::Refused(reason) => Err(SdkError::GatewaySessionRejected(reason.as_str().into())),
    }
}

async fn apply_page(
    account: &mut LocalBusAccountState,
    page: &ResumePage,
    mut turn: ReceiveTurn,
    collected: &mut Vec<GatewayInboxEntry>,
) -> Result<(), SdkError> {
    let start_cursor = turn.cursor;
    let mut point_entries = Vec::new();
    let mut backpressure =
        Box::new(Backpressure::load(&account.client, crate::time::now_unix_timestamp())?);
    for _ in 0..MAX_PAGE_STEPS {
        apply_w1::refresh_cursor(account.client.account_db()?, &mut turn)?;
        match reconcile(account, page, &turn)? {
            ApplyOutcome::Covered { .. } | ApplyOutcome::AlreadyCovered { .. } => {
                collected.extend(
                    page.entries
                        .iter()
                        .filter(|row| row.entry.inbox_seq > start_cursor)
                        .map(|row| row.entry.clone()),
                );
                collected.extend(point_entries);
                collected.sort_by_key(|entry| entry.inbox_seq);
                collected.dedup_by_key(|entry| entry.inbox_seq);
                return Ok(());
            }
            ApplyOutcome::NeedStage { sequence, cursor } => {
                turn.cursor = cursor;
                let entry =
                    page.entries.iter().find(|row| row.entry.inbox_seq == sequence).ok_or_else(
                        || SdkError::InboundPending("wake page needs retained input".into()),
                    )?;
                let prepared = ReceiveEntry {
                    entry: entry.entry.clone(),
                    retry_key: None,
                    replay: false,
                    turn: Some(turn.clone()),
                };
                let (_, next) = Box::pin(apply_w1::apply_page(
                    account,
                    &turn,
                    &|| GENERATION,
                    prepared,
                    None,
                    backpressure,
                ))
                .await?;
                backpressure = next;
                // Replies stay in their durable outboxes; this host never runs a courier.
                let _ = apply_w1::take_pair_reply();
            }
            ApplyOutcome::NeedFetch { after } => {
                turn.cursor = after;
                backpressure = cover_point(
                    account,
                    &mut turn,
                    after.saturating_add(1),
                    backpressure,
                    &mut point_entries,
                )
                .await?;
            }
            ApplyOutcome::NeedPoint { seq, cursor } => {
                turn.cursor = cursor;
                backpressure =
                    cover_point(account, &mut turn, seq, backpressure, &mut point_entries).await?;
            }
            ApplyOutcome::Paused { .. } => {
                return Err(SdkError::InboundPending(
                    "wake page requires further receive work".into(),
                ));
            }
        }
    }
    Err(SdkError::InboundPending("wake page did not reach durable coverage".into()))
}

async fn cover_point(
    account: &mut LocalBusAccountState,
    turn: &mut ReceiveTurn,
    seq: u64,
    backpressure: Box<Backpressure>,
    point_entries: &mut Vec<GatewayInboxEntry>,
) -> Result<Box<Backpressure>, SdkError> {
    let reply = {
        let eng = engine(account)?;
        let reply = eng.fetch_entry(seq).await?;
        let _ = eng.take_pending_deliveries();
        reply
    };
    let fetched = match &reply {
        PointReply::Entry(record) => Some(record.entry.clone()),
        _ => None,
    };
    match apply_fetched_point(account, turn, seq, &reply)? {
        ApplyOutcome::NeedStage { sequence, cursor } if sequence == seq => {
            turn.cursor = cursor;
            let Some(entry) = fetched else {
                return Err(SdkError::InboundRejected(
                    "receive point need-stage missing entry".into(),
                ));
            };
            let prepared = ReceiveEntry {
                entry: entry.clone(),
                retry_key: None,
                replay: false,
                turn: Some(turn.clone()),
            };
            let (_, next) = Box::pin(apply_w1::apply_page(
                account,
                turn,
                &|| GENERATION,
                prepared,
                None,
                backpressure,
            ))
            .await?;
            let _ = apply_w1::take_pair_reply();
            apply_w1::refresh_cursor(account.client.account_db()?, turn)?;
            point_entries.push(entry);
            Ok(next)
        }
        ApplyOutcome::Covered { cursor } | ApplyOutcome::AlreadyCovered { cursor } => {
            turn.cursor = cursor;
            Ok(backpressure)
        }
        ApplyOutcome::Paused { .. }
        | ApplyOutcome::NeedStage { .. }
        | ApplyOutcome::NeedPoint { .. }
        | ApplyOutcome::NeedFetch { .. } => {
            Err(SdkError::InboundPending("wake page requires further receive work".into()))
        }
    }
}

fn apply_fetched_point(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    seq: u64,
    reply: &PointReply,
) -> Result<ApplyOutcome, SdkError> {
    let target = turn.target.clone();
    let incarnation = turn.incarnation.clone();
    let point = match reply {
        PointReply::Entry(record) => ApplyPoint::Entry {
            seq: record.entry.inbox_seq,
            target: &target,
            incarnation: &incarnation,
        },
        PointReply::TooLarge { retain_until } => {
            ApplyPoint::TooLarge { seq, retain_until: *retain_until, incarnation: &incarnation }
        }
        PointReply::Gone { observed_issued_inbox_seq, reason } => ApplyPoint::Gone {
            seq,
            observed_issued: *observed_issued_inbox_seq,
            reason: reason.as_str(),
            incarnation: &incarnation,
        },
        PointReply::Refused(reason) => {
            return Err(SdkError::GatewaySessionRejected(format!(
                "fetch_entry refused: {}",
                reason.as_str()
            )));
        }
    };
    let outcome = apply::apply_point(
        account.client.account_db()?,
        turn.expected(),
        GENERATION,
        seq,
        point,
    )
    .map_err(|error| match error {
        apply::ApplyError::Protocol(text) => SdkError::InboundRejected(text.into()),
        apply::ApplyError::Storage(error) => error.into(),
    })?;
    apply_w1::map_page_outcome(outcome, seq)
}

fn reconcile(
    account: &LocalBusAccountState,
    page: &ResumePage,
    turn: &ReceiveTurn,
) -> Result<ApplyOutcome, SdkError> {
    let sequences: Vec<_> = page.entries.iter().map(|row| row.entry.inbox_seq).collect();
    let losses: Vec<_> = page
        .known_losses
        .iter()
        .map(|loss| ApplyLoss {
            from_seq: loss.from_seq,
            to_seq: loss.to_seq,
            reason: loss.reason.as_str(),
        })
        .collect();
    apply::apply_page(
        account.client.account_db()?,
        turn.expected(),
        GENERATION,
        ApplyPage {
            target: &turn.target,
            incarnation: &turn.incarnation,
            after: page.after_inbox_seq,
            covered: page.covered_through_seq,
            issued: page.issued_inbox_seq,
            settled: page.settled_through_seq,
            entries: &sequences,
            known_losses: &losses,
            oversize_next: page.oversize_next,
            more: page.more,
        },
    )
    .map_err(|error| match error {
        apply::ApplyError::Protocol(text) => SdkError::InboundRejected(text.into()),
        apply::ApplyError::Storage(error) => error.into(),
    })
}

async fn flush_acks(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    let turn = capture(account)?;
    let wa = SourceWa { expected: turn.expected(), generation: GENERATION };
    let sequences =
        wa.select(account.client.account_db()?, crate::time::now_unix_timestamp(), true)?;
    if sequences.is_empty() {
        return Ok(());
    }
    let batch = engine(account)?.ack_batch(sequences.clone()).await;
    let failed =
        batch.is_err() || matches!(batch, Ok(crate::gateway::push_point::BatchReply::Refused(_)));
    let results = crate::bus::connection_manager::receive::map_batch_results(&sequences, batch);
    wa.apply(
        account.client.account_db()?,
        ReceiveAckApply {
            incarnation: &turn.incarnation,
            sequences: &sequences,
            results: &results,
            now: crate::time::now_unix_timestamp(),
        },
    )?;
    if failed {
        return Err(SdkError::InboundPending("wake ACK outcome is uncertain".into()));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::bus::runtime_tests;
    use crate::gateway::session_push::{IncarnationId, SessionMode};
    use ramflux_node_core as n;
    use ramflux_transport::{
        GatewaySessionFrameSink, GatewaySessionFrameSource, TransportError,
    };
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::{Arc, Mutex, atomic::AtomicBool};
    use std::time::Duration;

    const INCARNATION: &str = "0123456789abcdef0123456789abcdef";
    const TEST_TIMEOUT: Duration = Duration::from_secs(30);

    type FrameFuture<'a, T> =
        std::pin::Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

    #[derive(Clone)]
    enum PointMode {
        Entry,
        Gone,
    }

    struct WakeGateway {
        issued: u64,
        oversize: BTreeSet<u64>,
        point_modes: BTreeMap<u64, PointMode>,
        outbox: VecDeque<Vec<u8>>,
        fetched_seqs: Arc<Mutex<Vec<u64>>>,
        acked_seqs: Arc<Mutex<Vec<u64>>>,
        resume_afters: Arc<Mutex<Vec<u64>>>,
    }

    impl WakeGateway {
        fn new(
            issued: u64,
            oversize: BTreeSet<u64>,
            point_modes: BTreeMap<u64, PointMode>,
        ) -> Self {
            Self {
                issued,
                oversize,
                point_modes,
                outbox: VecDeque::new(),
                fetched_seqs: Arc::new(Mutex::new(Vec::new())),
                acked_seqs: Arc::new(Mutex::new(Vec::new())),
                resume_afters: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn push_frame(&mut self, frame: &n::SessionPushServerFrame) -> Result<(), TransportError> {
            let bytes =
                serde_json::to_vec(frame).map_err(|error| TransportError::Quic(error.to_string()))?;
            self.outbox.push_back(bytes);
            Ok(())
        }
    }

    impl GatewaySessionFrameSink for WakeGateway {
        fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
            Box::pin(async move {
                let value: serde_json::Value = serde_json::from_slice(frame)
                    .map_err(|error| TransportError::Quic(error.to_string()))?;
                match value["frame_type"].as_str() {
                    Some("resume") => {
                        let after = value["resume"]["after_inbox_seq"].as_u64().unwrap_or(0);
                        let limit = value["resume"]["limit"].as_u64().unwrap_or(32);
                        self.resume_afters.lock().expect("test: resume lock").push(after);
                        let mut entries = Vec::new();
                        let mut covered = after.min(self.issued);
                        let mut oversize_next = None;
                        let end = after.saturating_add(limit).min(self.issued);
                        for seq in after.saturating_add(1)..=end {
                            if self.oversize.contains(&seq) {
                                oversize_next = Some(seq);
                                break;
                            }
                            entries.push(node_record(seq));
                            covered = seq;
                        }
                        self.push_frame(&n::SessionPushServerFrame::ResumePage {
                            target_delivery_id: "target".into(),
                            incarnation_id: INCARNATION.into(),
                            after_inbox_seq: after,
                            covered_through_seq: covered,
                            issued_inbox_seq: self.issued,
                            settled_through_seq: 0,
                            entries,
                            known_losses: Vec::new(),
                            oversize_next,
                            more: covered < self.issued,
                        })?;
                    }
                    Some("fetch_entry") => {
                        let seq = value["inbox_seq"].as_u64().unwrap_or(0);
                        self.fetched_seqs.lock().expect("test: fetch lock").push(seq);
                        match self.point_modes.get(&seq).cloned().unwrap_or(PointMode::Entry) {
                            PointMode::Entry => {
                                self.push_frame(&n::SessionPushServerFrame::Entry {
                                    incarnation_id: INCARNATION.into(),
                                    record: Box::new(node_record(seq)),
                                })?;
                            }
                            PointMode::Gone => {
                                self.push_frame(&n::SessionPushServerFrame::EntryGone {
                                    incarnation_id: INCARNATION.into(),
                                    inbox_seq: seq,
                                    observed_issued_inbox_seq: self.issued,
                                    reason: n::EntryGoneReason::AckWindowOverflow,
                                })?;
                            }
                        }
                    }
                    Some("ack_batch") => {
                        let seqs: Vec<u64> = value["inbox_seqs"]
                            .as_array()
                            .expect("test: ack_batch seqs")
                            .iter()
                            .map(|item| item.as_u64().expect("test: ack seq u64"))
                            .collect();
                        self.acked_seqs
                            .lock()
                            .expect("test: ack lock")
                            .extend(seqs.iter().copied());
                        let last = seqs.last().copied().unwrap_or(0);
                        let results = seqs
                            .iter()
                            .map(|seq| n::SessionAckResult {
                                inbox_seq: *seq,
                                outcome: n::SessionAckOutcome::Acked,
                                reason: None,
                            })
                            .collect();
                        self.push_frame(&n::SessionPushServerFrame::AckBatch {
                            incarnation_id: INCARNATION.into(),
                            cursor: n::InboxCursorResponse {
                                target_delivery_id: "target".into(),
                                inbox_seq: last,
                                last_envelope_id: None,
                                acked_envelope_ids: Vec::new(),
                                nacked_envelope_ids: BTreeMap::new(),
                            },
                            results,
                        })?;
                    }
                    _ => {}
                }
                Ok(())
            })
        }

        fn finish(&mut self) -> Result<(), TransportError> {
            Ok(())
        }
    }

    impl GatewaySessionFrameSource for WakeGateway {
        fn recv_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
            let next = self.outbox.pop_front();
            Box::pin(async move {
                if let Some(bytes) = next { Ok(bytes) } else { std::future::pending().await }
            })
        }
    }

    fn test_envelope(seq: u64) -> ramflux_protocol::Envelope {
        let payload = ramflux_protocol::encode_base64url(b"wake-fetch-test-payload");
        serde_json::from_value(serde_json::json!({
            "schema": "ramflux.envelope.v2",
            "version": 2,
            "domain": "ramflux.envelope.v2",
            "signing_key_id": "key",
            "signature_alg": "ed25519",
            "signature": "sig",
            "envelope_id": format!("env-{seq}"),
            "source_principal_id": "source",
            "source_device_id": "device",
            "target_delivery_id": "target",
            "delivery_class": "opaque_event",
            "priority": "normal",
            "ttl": 86_400,
            "created_at": crate::time::now_unix_timestamp(),
            "encrypted_payload": payload,
            "payload_hash": ramflux_crypto::blake3_256_base64url(
                ramflux_protocol::domain::ENVELOPE,
                payload.as_bytes(),
            ),
            "delivery_mode": "durable",
            "collapse_tag": ramflux_protocol::encode_base64url([0x22; 32]),
            "report_commitment": ramflux_protocol::encode_base64url([0x33; 32]),
            "ext": {
                "source_root_commitment": ramflux_protocol::encode_base64url([0x11; 32]),
            },
        }))
        .expect("test: build envelope")
    }

    fn node_record(seq: u64) -> n::PageEntryRecord {
        n::PageEntryRecord {
            entry: n::InboxEntry {
                inbox_seq: seq,
                target_delivery_id: "target".into(),
                envelope: test_envelope(seq),
            },
            retain_until: 9_001,
        }
    }

    fn sdk_record(seq: u64) -> crate::gateway::session_push::PageEntryRecord {
        crate::gateway::session_push::PageEntryRecord {
            entry: GatewayInboxEntry {
                forwarded: false,
                inbox_seq: seq,
                target_delivery_id: "target".into(),
                envelope: test_envelope(seq),
            },
            retain_until: 9_001,
        }
    }

    struct Harness {
        _root: tempfile::TempDir,
        account: LocalBusAccountState,
        fetched_seqs: Arc<Mutex<Vec<u64>>>,
        acked_seqs: Arc<Mutex<Vec<u64>>>,
        resume_afters: Arc<Mutex<Vec<u64>>>,
    }

    fn setup(
        issued: u64,
        oversize: BTreeSet<u64>,
        point_modes: BTreeMap<u64, PointMode>,
    ) -> Harness {
        let root = tempfile::tempdir().expect("test: tempdir");
        let mut account =
            runtime_tests::account(root.path(), "acct", None, Arc::new(AtomicBool::new(false)))
                .expect("test: account");
        let gateway = WakeGateway::new(issued, oversize, point_modes);
        let fetched_seqs = Arc::clone(&gateway.fetched_seqs);
        let acked_seqs = Arc::clone(&gateway.acked_seqs);
        let resume_afters = Arc::clone(&gateway.resume_afters);
        let mut engine = GatewaySessionEngine::with_test_transport(
            account.gateway_config.clone(),
            Box::new(gateway),
        );
        engine.mode = SessionMode::Push {
            incarnation: IncarnationId::try_from(INCARNATION.to_owned())
                .expect("test: incarnation"),
        };
        account.engine = Some(engine);
        Harness { _root: root, account, fetched_seqs, acked_seqs, resume_afters }
    }

    #[tokio::test(start_paused = true)]
    async fn multi_page_drain_collects_and_acks_beyond_one_page() {
        let mut h = setup(35, BTreeSet::new(), BTreeMap::new());
        let entries = tokio::time::timeout(TEST_TIMEOUT, run(&mut h.account))
            .await
            .expect("test: wake_fetch run timed out")
            .expect("test: multi-page wake_fetch failed");
        let seqs: Vec<u64> = entries.iter().map(|entry| entry.inbox_seq).collect();
        let expected: Vec<u64> = (1..=35).collect();
        assert_eq!(seqs, expected, "multi-page drain must return entries 1..=35 in order");
        assert_eq!(
            *h.resume_afters.lock().expect("test: resume lock"),
            vec![0, 32],
            "multi-page drain must resume after 0 then 32"
        );
        assert_eq!(
            *h.acked_seqs.lock().expect("test: ack lock"),
            expected,
            "multi-page drain must flush ACKs for all 35 entries"
        );
        let cursor = capture(&h.account).expect("test: capture cursor").cursor;
        assert_eq!(cursor, 35, "cursor must advance to 35 after 2-page drain");
    }

    #[tokio::test(start_paused = true)]
    async fn oversize_need_point_fetches_and_projects_oversize_entry() {
        let mut h = setup(35, BTreeSet::from([33]), BTreeMap::new());
        let entries = tokio::time::timeout(TEST_TIMEOUT, run(&mut h.account))
            .await
            .expect("test: wake_fetch run timed out")
            .expect("test: oversize wake_fetch failed");
        let seqs: Vec<u64> = entries.iter().map(|entry| entry.inbox_seq).collect();
        let expected: Vec<u64> = (1..=35).collect();
        assert_eq!(seqs, expected, "oversize point fetch must include seq 33 in order");
        assert_eq!(
            *h.fetched_seqs.lock().expect("test: fetch lock"),
            vec![33],
            "fetch_entry must be called for oversize seq 33"
        );
        assert_eq!(
            *h.acked_seqs.lock().expect("test: ack lock"),
            expected,
            "all 35 entries including oversize seq 33 must be ACKed"
        );
        let cursor = capture(&h.account).expect("test: capture cursor").cursor;
        assert_eq!(cursor, 35, "cursor must advance through seq 35");
    }

    #[tokio::test(start_paused = true)]
    async fn oversize_gone_and_max_wake_pages_bound_are_enforced() {
        let total = u64::try_from(MAX_WAKE_PAGES * super::super::PAGE_LIMIT + 10)
            .expect("test: bounded count");
        let mut modes = BTreeMap::new();
        modes.insert(3, PointMode::Gone);
        let mut h = setup(total, BTreeSet::from([3]), modes);
        let entries = tokio::time::timeout(TEST_TIMEOUT, run(&mut h.account))
            .await
            .expect("test: wake_fetch run timed out")
            .expect("test: bounded wake_fetch failed");
        assert_eq!(
            *h.fetched_seqs.lock().expect("test: fetch lock"),
            vec![3],
            "fetch_entry must be called for gone seq 3"
        );
        assert!(
            !entries.iter().any(|entry| entry.inbox_seq == 3),
            "gone entry 3 must not appear as fetched delivery"
        );
        assert_eq!(
            h.resume_afters.lock().expect("test: resume lock").len(),
            MAX_WAKE_PAGES,
            "wake_fetch must stop after MAX_WAKE_PAGES pages"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn need_fetch_fetches_missing_prefix_before_page_entries() {
        let mut h = setup(2, BTreeSet::new(), BTreeMap::new());
        let incarnation = IncarnationId::try_from(INCARNATION.to_owned())
            .expect("test: incarnation");
        h.account
            .client
            .first_activate_receive_ledger(
                &h.account.target_delivery_id,
                Some(incarnation.as_str()),
            )
            .expect("test: activate receive ledger");
        let db = h.account.client.account_db().expect("test: db");
        let _owner = LedgerExecutor::bind_standalone(format!(
            "{}:{}",
            db.path.display(),
            db.local_account_id
        ))
        .expect("test: bind executor");
        let turn = capture(&h.account).expect("test: capture turn");
        let page = ResumePage {
            after_inbox_seq: 1,
            covered_through_seq: 2,
            issued_inbox_seq: 2,
            settled_through_seq: 0,
            entries: vec![sdk_record(2)],
            known_losses: Vec::new(),
            oversize_next: None,
            more: false,
        };
        let mut collected = Vec::new();
        tokio::time::timeout(
            TEST_TIMEOUT,
            apply_page(&mut h.account, &page, turn, &mut collected),
        )
        .await
        .expect("test: apply_page timed out")
        .expect("test: NeedFetch apply_page failed");
        let seqs: Vec<u64> = collected.iter().map(|entry| entry.inbox_seq).collect();
        assert_eq!(seqs, vec![1, 2], "NeedFetch must fetch seq 1 before staging seq 2");
        assert_eq!(
            *h.fetched_seqs.lock().expect("test: fetch lock"),
            vec![1],
            "NeedFetch must call fetch_entry(1)"
        );
    }
}
