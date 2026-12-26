// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Commit-first handoff from account outboxes to the subscription router.

use std::cell::Cell;

use crate::prelude::*;
use tokio::sync::oneshot;

thread_local! {
    static OUTBOX_YIELD: Cell<u32> = const { Cell::new(0) };
}

/// Background outbox drains yield between commits while this guard is alive.
pub(super) struct OutboxYield;

impl OutboxYield {
    pub(super) fn enter() -> Self {
        OUTBOX_YIELD.with(|cell| cell.set(cell.get().saturating_add(1)));
        Self
    }
}

impl Drop for OutboxYield {
    fn drop(&mut self) {
        OUTBOX_YIELD.with(|cell| cell.set(cell.get().saturating_sub(1)));
    }
}

fn outbox_yield_enabled() -> bool {
    OUTBOX_YIELD.with(Cell::get) > 0
}

pub(super) struct EventBatch {
    pub events: Vec<LocalBusFrame>,
    pub access: Option<super::app_lock_fence::Token>,
    pub accepted: oneshot::Sender<()>,
    pub remote_deleted: Option<String>,
}

pub(super) fn is_transient(frame: &LocalBusFrame) -> bool {
    frame.method == ramflux_protocol::message::TRANSIENT_TOPIC && frame.seq == Some(0)
}

pub(super) fn broadcast(
    subscribers: &mut BTreeMap<u64, LocalBusSubscriber>,
    events: &[LocalBusFrame],
) {
    for event in events {
        subscribers.retain(|_, subscriber| {
            if event.account_id.as_deref() == Some(&subscriber.account_id)
                && subscriber.topics.contains(&event.method)
            {
                // Transient traffic leaves room for a durable event and its lagged notice.
                if is_transient(event) && subscriber.outbound.capacity() <= 2 {
                    return !subscriber.outbound.is_closed();
                }
                if !is_transient(event) && signals_lag() && subscriber.outbound.capacity() <= 1 {
                    // The reserved final slot carries the lag notice. The subscriber then
                    // resumes from the durable journal instead of silently missing an event.
                    lagged(subscriber, event);
                    return false;
                }
                match subscriber.outbound.try_send(event.clone()).map_err(|error| *error) {
                    Ok(()) => true,
                    Err(mpsc::error::TrySendError::Full(_)) if is_transient(event) => true,
                    Err(mpsc::error::TrySendError::Full(_)) if signals_lag() => {
                        lagged(subscriber, event);
                        false
                    }
                    Err(_) => false,
                }
            } else {
                true
            }
        });
    }
}

/// Unified message events never drop a slow subscriber silently.
fn signals_lag() -> bool {
    true
}

/// Final frame of an overflowing subscription. Committed events stay in the durable journal;
/// the consumer resubscribes from its applied cursor or takes a new snapshot.
fn lagged(subscriber: &LocalBusSubscriber, event: &LocalBusFrame) {
    let mut frame = event.clone();
    frame.kind = LocalBusFrameKind::Event;
    "stream".clone_into(&mut frame.sdk_api);
    "stream.lagged".clone_into(&mut frame.method);
    frame.seq = None;
    frame.body = serde_json::json!({
        "last_delivered_seq": serde_json::Value::Null,
        "dropped_frame_id": event.frame_id,
        "dropped_topic": event.method,
    });
    subscriber.outbound.signal_lag(frame);
}

enum PageEnd {
    Drained,
    /// One page journaled; true when it was the last page the caller asked for, which then
    /// also ran the decision acknowledgement and the retention pass in its transaction.
    Page(bool, Option<oneshot::Receiver<()>>),
    Paused(Option<oneshot::Receiver<()>>),
}

pub(super) async fn publish(
    client: &RamfluxClient,
    account_id: &str,
    request: &LocalBusFrame,
    networking_expiry: Option<(i64, &LocalBusFrame)>,
    sender: &mpsc::Sender<EventBatch>,
) -> Result<(), SdkError> {
    client.expire_surface_pending()?;
    loop {
        match publish_one_page(client, account_id, request, networking_expiry, sender, None)? {
            PageEnd::Drained => return Ok(()),
            PageEnd::Paused(accepted) => {
                confirm_handoff(accepted).await?;
                return Err(SdkError::WriterPause);
            }
            PageEnd::Page(_, accepted) => confirm_handoff(accepted).await?,
        }
    }
}

/// Queues durably journaled output without waiting for router acceptance.
pub(super) fn publish_queued(
    client: &RamfluxClient,
    account_id: &str,
    request: &LocalBusFrame,
    networking_expiry: Option<(i64, &LocalBusFrame)>,
    sender: &mpsc::Sender<EventBatch>,
) -> Result<(), SdkError> {
    client.expire_surface_pending()?;
    loop {
        match publish_one_page(client, account_id, request, networking_expiry, sender, None)? {
            PageEnd::Drained => return Ok(()),
            PageEnd::Paused(_) => return Err(SdkError::WriterPause),
            PageEnd::Page(..) => {}
        }
    }
}

async fn confirm_handoff(accepted: Option<oneshot::Receiver<()>>) -> Result<(), SdkError> {
    if let Some(accepted) = accepted {
        accepted.await.map_err(|_| closed())?;
    }
    Ok(())
}

/// Journals the pending outbox entries up to `through` (at most one page) in one transaction;
/// the actor polls its mailbox before the next page. Returns true when no entry up to
/// `through` is left: the last page ran the decision acknowledgement and the retention pass in
/// its own transaction.
pub(super) fn publish_through(
    client: &RamfluxClient,
    account_id: &str,
    request: &LocalBusFrame,
    networking_expiry: Option<(i64, &LocalBusFrame)>,
    sender: &mpsc::Sender<EventBatch>,
    through: i64,
) -> Result<bool, SdkError> {
    match publish_one_page(client, account_id, request, networking_expiry, sender, Some(through))? {
        PageEnd::Paused(_) => Err(SdkError::WriterPause),
        PageEnd::Drained => {
            let db = client.account_db()?;
            acknowledge_decision(db, request)?;
            super::journal::retention(db)?;
            Ok(true)
        }
        PageEnd::Page(last, _) => Ok(last),
    }
}

/// Outbox entries journaled in one writer transaction. A page is one commit, so its length
/// bounds how long a queued command can wait behind it.
const JOURNAL_PAGE: u32 = 64;

fn publish_one_page(
    client: &RamfluxClient,
    account_id: &str,
    request: &LocalBusFrame,
    networking_expiry: Option<(i64, &LocalBusFrame)>,
    sender: &mpsc::Sender<EventBatch>,
    through: Option<i64>,
) -> Result<PageEnd, SdkError> {
    let db = client.account_db()?;
    let mut entries = db.pending_outbox(JOURNAL_PAGE)?;
    let fetched = entries.len();
    if let Some(through) = through {
        entries.retain(|entry| entry.sequence <= through);
    }
    let Some(last) = entries.last() else {
        return Ok(PageEnd::Drained);
    };
    // A drain finishes every page; a command's prefix finishes with the page that reaches it.
    let last_page = through.is_none_or(|through| {
        last.sequence >= through
            || entries.len() < fetched
            || fetched < usize::try_from(JOURNAL_PAGE).unwrap_or(usize::MAX)
    });
    let page_started = tokio::time::Instant::now();
    let page = OutboxPage { request, networking_expiry, entries: &entries, finish: last_page };
    let (events, paused) = journal_entries(client, db, account_id, &page)?;
    let durable_ms = elapsed_ms(page_started);
    let (deferred, accepted) = if events.is_empty() {
        (false, None)
    } else {
        let fences = super::app_lock_fence::Fences::for_root(client.account_index()?.root())?;
        let access = fences.token(Some(account_id))?;
        let (deferred, accepted) = handoff(sender, events, access)?;
        (deferred, Some(accepted))
    };
    tracing::debug!(
        phase = "outbox_publish",
        method = %request.method,
        entries = entries.len(),
        durable_ms,
        handoff_ms = elapsed_ms(page_started).saturating_sub(durable_ms),
        deferred,
        paused,
        "account command phase"
    );
    if paused {
        return Ok(PageEnd::Paused(accepted));
    }
    Ok(PageEnd::Page(last_page, accepted))
}

/// One outbox page and what its transaction also runs.
struct OutboxPage<'a> {
    request: &'a LocalBusFrame,
    networking_expiry: Option<(i64, &'a LocalBusFrame)>,
    entries: &'a [ramflux_storage::AccountOutboxEntry],
    /// The page ends its caller's publication: the decision acknowledgement and the retention
    /// pass run in the same transaction instead of committing on their own.
    finish: bool,
}

/// Journals `entries` in one writer transaction. A pause before it begins journals nothing.
fn journal_entries(
    client: &RamfluxClient,
    db: &ramflux_storage::AccountDb,
    account_id: &str,
    page: &OutboxPage<'_>,
) -> Result<(Vec<LocalBusFrame>, bool), SdkError> {
    let _pause = outbox_yield_enabled().then(ramflux_storage::writer_budget::PauseScope::enter);
    let journaled = db.write_transaction(|| {
        let mut events = Vec::with_capacity(page.entries.len());
        for entry in page.entries {
            events.push(journal_entry(
                client,
                db,
                account_id,
                page.request,
                page.networking_expiry,
                entry,
            )?);
        }
        if page.finish {
            acknowledge_decision(db, page.request)?;
            super::journal::retention(db)?;
        }
        Ok::<_, SdkError>(events)
    });
    match journaled {
        Ok(events) => Ok((events, false)),
        Err(SdkError::WriterPause) => Ok((Vec::new(), true)),
        Err(error) => Err(error),
    }
}

fn journal_entry(
    client: &RamfluxClient,
    db: &ramflux_storage::AccountDb,
    account_id: &str,
    request: &LocalBusFrame,
    networking_expiry: Option<(i64, &LocalBusFrame)>,
    entry: &ramflux_storage::AccountOutboxEntry,
) -> Result<LocalBusFrame, SdkError> {
    if entry.table_name == "direct_message_projection"
        && let (Some(conversation), Some(message)) =
            (entry.keys["conversation_id"].as_str(), entry.keys["message_id"].as_str())
    {
        client.project_deferred_surface(conversation, message)?;
    }
    let mut projected = super::journal::project(client, entry)?;
    let mut live_mls: Option<(String, serde_json::Value)> = None;
    if entry.table_name == "runtime_actor_state"
        && let Some(kind) = entry.keys.get("state_kind").and_then(serde_json::Value::as_str)
        && let Some((topic, _)) = super::dispatch::conversation_security::event_kind(kind)
        && let Some(body) = super::dispatch::conversation_security::load_event(client, kind)?
    {
        projected.push((topic.to_owned(), body.clone(), None));
        live_mls = Some((topic.to_owned(), body));
    }
    if entry.table_name == "runtime_actor_state"
        && let Some(key) = entry.keys.get("state_kind").and_then(serde_json::Value::as_str)
        && key.starts_with("mls-group-event/")
        && let Some(event) = crate::mls::group::load_event(client, key)?
    {
        let body = event;
        projected.push(("group.event".to_owned(), body.clone(), None));
        live_mls = Some(("group.event".to_owned(), body));
    }
    let stored_events = db.journal_outbox(entry.sequence, &projected, now_unix_timestamp())?;
    // Expiry retries keep runtime correlation without changing command acknowledgements.
    let attribution = if let Some((_, expiry)) =
        networking_expiry.filter(|(sequence, _)| *sequence == entry.sequence)
    {
        expiry
    } else {
        request
    };
    if let Some((topic, body)) = &live_mls
        && topic == "group.event"
    {
        if let Some(stored) =
            stored_events.into_iter().find(|event| &event.topic == topic && &event.body == body)
        {
            return Ok(super::journal::frame(attribution, account_id, stored));
        }
        if let Some(stored) = db.latest_journal_event(topic)?
            && &stored.body == body
        {
            return Ok(super::journal::frame(attribution, account_id, stored));
        }
    }
    let mut frame = local_bus_event(
        attribution,
        account_id,
        "account",
        "state.changed",
        serde_json::to_value(entry)?,
    );
    frame.frame_id = format!("outbox_{}", entry.sequence);
    if let Some((topic, body)) = live_mls {
        frame.method = topic;
        frame.body = body;
    }
    Ok(frame)
}

/// Journals one page of pending outbox entries inside the caller's writer transaction and runs
/// the decision acknowledgement in it, so the caller's reply waits for that one commit; the
/// caller runs the retention pass in the same transaction. Returns the page's events; the caller hands them to the subscription router
/// with [`hand_off_committed`] once its transaction committed. Entries past the page stay
/// pending for the reply's ordinary publication.
///
/// # Errors
/// Storage errors; the caller's transaction then rolls back.
pub(super) fn journal_page_in_transaction(
    client: &RamfluxClient,
    account_id: &str,
    request: &LocalBusFrame,
) -> Result<Vec<LocalBusFrame>, SdkError> {
    let db = client.account_db()?;
    // A command runs after every networking-expiry entry was journaled (the runtime defers it
    // until then), so these entries take the command's attribution.
    let entries = db.pending_outbox(JOURNAL_PAGE)?;
    let mut events = Vec::with_capacity(entries.len());
    for entry in &entries {
        events.push(journal_entry(client, db, account_id, request, None, entry)?);
    }
    acknowledge_decision(db, request)?;
    Ok(events)
}

/// Queues the events of a committed journal page for the subscription router without waiting
/// for it.
///
/// # Errors
/// An app-lock fence that refuses the account, or a stopped router.
pub(super) fn hand_off_committed(
    client: &RamfluxClient,
    account_id: &str,
    sender: &mpsc::Sender<EventBatch>,
    events: Vec<LocalBusFrame>,
) -> Result<(), SdkError> {
    if events.is_empty() {
        return Ok(());
    }
    let fences = super::app_lock_fence::Fences::for_root(client.account_index()?.root())?;
    let access = fences.token(Some(account_id))?;
    handoff(sender, events, access).map(|_| ())
}

pub(super) fn acknowledge_decision(
    db: &ramflux_storage::AccountDb,
    request: &LocalBusFrame,
) -> Result<(), SdkError> {
    let Some(subject) = decision_subject(request) else {
        return Ok(());
    };
    db.acknowledge_journal_subject(subject)?;
    Ok(())
}

fn decision_subject(request: &LocalBusFrame) -> Option<&str> {
    if !matches!(request.method.as_str(), "contact.verify" | "grant.approve" | "grant.deny") {
        return None;
    }
    request
        .body
        .get("contact_identity_commitment")
        .or_else(|| request.body.get("approval_id"))
        .or_else(|| {
            request.body.get("expected").and_then(|expected| {
                expected
                    .get("contactIdentityCommitment")
                    .or_else(|| expected.get("contact_identity_commitment"))
            })
        })
        .and_then(serde_json::Value::as_str)
}

fn closed() -> SdkError {
    SdkError::LocalBus("subscription router stopped before outbox acceptance".to_owned())
}

/// Queues a durable outbox page for the subscription router without waiting for it.
fn handoff(
    sender: &mpsc::Sender<EventBatch>,
    events: Vec<LocalBusFrame>,
    access: super::app_lock_fence::Token,
) -> Result<(bool, oneshot::Receiver<()>), SdkError> {
    let (accepted, done) = oneshot::channel();
    match sender.try_send(EventBatch {
        events,
        access: Some(access),
        accepted,
        remote_deleted: None,
    }) {
        Ok(()) => Ok((false, done)),
        Err(mpsc::error::TrySendError::Full(batch)) => {
            let sender = sender.clone();
            tokio::spawn(async move {
                let _ = sender.send(batch).await;
            });
            Ok((true, done))
        }
        Err(mpsc::error::TrySendError::Closed(_)) => Err(closed()),
    }
}

fn elapsed_ms(started: tokio::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Inserts `at` on a nested group event. The engine payload is not flattened.
pub(crate) fn stamp_group_event(event: &impl serde::Serialize, at_ms: u64) -> serde_json::Value {
    let Ok(mut body) = serde_json::to_value(event) else {
        return serde_json::json!({ "at": at_ms });
    };
    if let Some(map) = body.as_object_mut() {
        map.insert("at".to_owned(), serde_json::Value::from(at_ms));
    }
    body
}

#[cfg(test)]
mod transient_tests {
    use super::*;

    #[test]
    fn transient_overflow_keeps_subscriber_and_durable_slot() -> Result<(), SdkError> {
        let (tx, mut rx) = mpsc::channel(3);
        let mut subscribers = BTreeMap::from([(
            1,
            LocalBusSubscriber {
                account_id: "a".into(),
                topics: BTreeSet::from([
                    ramflux_protocol::message::TRANSIENT_TOPIC.into(),
                    "message.received".into(),
                ]),
                outbound: tx.into(),
            },
        )]);
        let mut frame = LocalBusFrame::request(
            "",
            Some("a".into()),
            "message",
            ramflux_protocol::message::TRANSIENT_TOPIC,
            serde_json::json!({}),
        );
        frame.kind = LocalBusFrameKind::Event;
        frame.seq = Some(0);
        broadcast(&mut subscribers, &[frame.clone(), frame.clone(), frame]);
        assert_eq!(subscribers.len(), 1);
        let mut durable = LocalBusFrame::request(
            "",
            Some("a".into()),
            "message",
            "message.received",
            serde_json::json!({}),
        );
        durable.kind = LocalBusFrameKind::Event;
        durable.seq = Some(40);
        broadcast(&mut subscribers, &[durable]);
        assert_eq!(subscribers.len(), 1);
        assert_eq!(rx.try_recv().map_err(|_| closed())?.seq, Some(0));
        assert_eq!(rx.try_recv().map_err(|_| closed())?.seq, Some(40));
        assert!(rx.try_recv().is_err());
        drop(rx);
        let mut closed_frame = LocalBusFrame::request(
            "",
            Some("a".into()),
            "message",
            ramflux_protocol::message::TRANSIENT_TOPIC,
            serde_json::json!({}),
        );
        closed_frame.seq = Some(0);
        broadcast(&mut subscribers, &[closed_frame]);
        assert!(subscribers.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod lag_tests {
    use super::*;

    fn subscriber(tx: mpsc::Sender<LocalBusFrame>) -> BTreeMap<u64, LocalBusSubscriber> {
        BTreeMap::from([(
            1,
            LocalBusSubscriber {
                account_id: "a".into(),
                topics: BTreeSet::from(["state.changed".into()]),
                outbound: tx.into(),
            },
        )])
    }

    fn durable(sequence: u64) -> LocalBusFrame {
        let mut frame = LocalBusFrame::request(
            "",
            Some("a".into()),
            "account",
            "state.changed",
            serde_json::json!({}),
        );
        frame.kind = LocalBusFrameKind::Event;
        frame.frame_id = format!("outbox_{sequence}");
        frame
    }

    #[test]
    fn unified_overflow_ends_with_a_lag_notice_instead_of_a_silent_drop() -> Result<(), SdkError> {
        let (tx, mut rx) = mpsc::channel(3);
        let mut subscribers = subscriber(tx);
        broadcast(&mut subscribers, &[durable(1), durable(2), durable(3), durable(4)]);
        assert!(subscribers.is_empty(), "an overflowing subscriber must resubscribe");
        assert_eq!(rx.try_recv().map_err(|_| closed())?.frame_id, "outbox_1");
        assert_eq!(rx.try_recv().map_err(|_| closed())?.frame_id, "outbox_2");
        let notice = rx.try_recv().map_err(|_| closed())?;
        assert_eq!((notice.sdk_api.as_str(), notice.method.as_str()), ("stream", "stream.lagged"));
        assert_eq!(notice.body["dropped_frame_id"], "outbox_3");
        assert_eq!(notice.body["dropped_topic"], "state.changed");
        assert!(notice.body["last_delivered_seq"].is_null());
        assert!(rx.try_recv().is_err(), "nothing follows the lag notice");
        Ok(())
    }

    #[test]
    fn dormant_generation_keeps_the_existing_overflow_behaviour() -> Result<(), SdkError> {
        let (tx, mut rx) = mpsc::channel(2);
        let mut subscribers = subscriber(tx);
        broadcast(&mut subscribers, &[durable(1), durable(2), durable(3)]);
        assert!(subscribers.is_empty());
        assert_eq!(rx.try_recv().map_err(|_| closed())?.frame_id, "outbox_1");
        assert_eq!(rx.try_recv().map_err(|_| closed())?.frame_id, "outbox_2");
        assert!(rx.try_recv().is_err());
        Ok(())
    }
}
