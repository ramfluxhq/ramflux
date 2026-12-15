// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Snapshot-based journal replay and bounded live tailing independent of the account writer.
mod lifecycle;
use crate::prelude::*;
pub(super) use lifecycle::StreamReaders;
use ramflux_storage::{JournalBounds, JournalEvent};

#[derive(serde::Deserialize)]
struct Subscribe {
    topics: BTreeSet<String>,
    since_seq: Option<u64>,
}

pub(super) fn read(db: &AccountDb, request: &LocalBusFrame) -> Result<serde_json::Value, SdkError> {
    let bounds = db.journal_bounds()?;
    let cursor = request
        .body
        .get("since_seq")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(bounds.head_seq);
    let resync = cursor < bounds.pruned_through || cursor > bounds.head_seq;
    let mut events = if resync { Vec::new() } else { db.journal_after(cursor, 128)? };
    let next_cursor = events.last().map_or(cursor, |event| event.seq);
    if request.body.get("backup_jobs_authorized").and_then(serde_json::Value::as_bool) != Some(true)
    {
        events.retain(|event| event.topic != crate::backup::BACKUP_JOB_TOPIC);
    }
    let mut page = serde_json::json!({"bounds":bounds,"cursor":cursor,"next_cursor":next_cursor,"resync_required":resync,"events":events});
    // The subscribe acknowledgement needs one coherent snapshot; live pages only read the journal.
    if request.method == "bus.subscribe" {
        page["status"] = super::sync_status::read(db)?;
    }
    Ok(page)
}

pub(super) async fn start(
    readers: StreamReaders,
    request: LocalBusFrame,
    outbound: super::outbound::LocalBusOutbound,
) -> Result<Option<tokio::task::JoinHandle<()>>, SdkError> {
    let body: Subscribe = serde_json::from_value(request.body.clone())?;
    if body.topics.len() > 64
        || body.topics.iter().any(|topic| topic.is_empty() || topic.len() > 128)
    {
        return Err(SdkError::LocalBus("invalid subscription topics".to_owned()));
    }
    let mut query = request.clone();
    query.body = serde_json::json!({"since_seq":body.since_seq});
    let first = readers.request(query.clone()).await?;
    let bounds: JournalBounds = serde_json::from_value(first["bounds"].clone())?;
    if first["resync_required"] == true {
        outbound.send(resync(&request, &bounds)).await.map_err(|_| closed())?;
        return Ok(None);
    }
    let cursor = body.since_seq.unwrap_or(bounds.head_seq);
    // Queue the acknowledgement before the first replay event on this same FIFO.
    let mut acknowledgement = first["status"].clone();
    acknowledgement["subscribed"] = serde_json::json!(true);
    acknowledgement["head_seq"] = serde_json::json!(bounds.head_seq);
    acknowledgement["floor_seq"] = serde_json::json!(bounds.floor_seq);
    outbound.send(local_bus_response(&request, acknowledgement)).await.map_err(|_| closed())?;
    "stream.read".clone_into(&mut query.method);
    Ok(Some(tokio::task::spawn_local(async move {
        let _ = tail(readers, query, request, outbound, body.topics, cursor).await;
    })))
}

pub(super) struct JournalFollow {
    readers: StreamReaders,
    query: LocalBusFrame,
    request: LocalBusFrame,
    outbound: super::outbound::LocalBusOutbound,
    topics: BTreeSet<String>,
    cursor: u64,
}

/// Journal cursor for an opener that sends its own acknowledgement.
/// `None` means `resync_required` was already sent.
pub(super) async fn prepare_follow(
    readers: StreamReaders,
    request: &LocalBusFrame,
    outbound: &super::outbound::LocalBusOutbound,
) -> Result<Option<JournalFollow>, SdkError> {
    let body: Subscribe = serde_json::from_value(request.body.clone())?;
    if body.topics.len() > 64
        || body.topics.iter().any(|topic| topic.is_empty() || topic.len() > 128)
    {
        return Err(SdkError::LocalBus("invalid subscription topics".to_owned()));
    }
    let mut query = request.clone();
    // The opener keeps its public method; every internal page is a reader query.
    "stream.read".clone_into(&mut query.method);
    query.body = serde_json::json!({"since_seq": body.since_seq});
    let first = readers.request(query.clone()).await?;
    let bounds: JournalBounds = serde_json::from_value(first["bounds"].clone())?;
    if first["resync_required"] == true {
        outbound.send(resync(request, &bounds)).await.map_err(|_| closed())?;
        return Ok(None);
    }
    let cursor = body.since_seq.unwrap_or(bounds.head_seq);
    Ok(Some(JournalFollow {
        readers,
        query,
        request: request.clone(),
        outbound: outbound.clone(),
        topics: body.topics,
        cursor,
    }))
}

pub(super) fn spawn_tail(follow: JournalFollow) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let _ = tail(
            follow.readers,
            follow.query,
            follow.request,
            follow.outbound,
            follow.topics,
            follow.cursor,
        )
        .await;
    })
}

fn resync(request: &LocalBusFrame, bounds: &JournalBounds) -> LocalBusFrame {
    let mut error = local_bus_error(request, &SdkError::LocalBus("resync_required".to_owned()));
    error.body = serde_json::json!({"floor_seq": bounds.floor_seq, "head_seq": bounds.head_seq});
    if let Some(body) = &mut error.error {
        "resync_required".clone_into(&mut body.code);
    }
    error
}

async fn tail(
    readers: StreamReaders,
    mut query: LocalBusFrame,
    request: LocalBusFrame,
    outbound: super::outbound::LocalBusOutbound,
    topics: BTreeSet<String>,
    mut cursor: u64,
) -> Result<(), SdkError> {
    let mut delivered = cursor;
    let mut wake = readers.subscribe_journal();
    loop {
        let _ = wake.borrow_and_update();
        query.body = serde_json::json!({"since_seq":cursor});
        let Ok(page) = readers.request(query.clone()).await else {
            lagged(&outbound, &request, delivered);
            return Ok(());
        };
        if page["resync_required"] == true {
            lagged(&outbound, &request, delivered);
            return Ok(());
        }
        let events: Vec<JournalEvent> = serde_json::from_value(page["events"].clone())?;
        let empty = events.is_empty();
        for event in events {
            cursor = event.seq;
            if event.topic == "group.event" || topics.contains(&event.topic) || topics.contains("*")
            {
                // Leave a slot for the final lagged frame; never block the writer or grow a queue.
                if outbound.capacity() <= 1 {
                    lagged(&outbound, &request, delivered);
                    return Ok(());
                }
                let seq = event.seq;
                let account = request.account_id.as_deref().ok_or_else(closed)?;
                if outbound.try_send(super::journal::frame(&request, account, event)).is_err() {
                    lagged(&outbound, &request, delivered);
                    return Ok(());
                }
                delivered = seq;
            }
        }
        // A page containing only hidden topics must still advance its journal cursor.
        cursor = page.get("next_cursor").and_then(serde_json::Value::as_u64).unwrap_or(cursor);
        if empty {
            tokio::select! {
                () = outbound.closed() => return Ok(()),
                _ = wake.changed() => {},
                () = tokio::time::sleep(Duration::from_secs(2)) => {},
            }
        }
    }
}

pub(super) fn lagged(
    outbound: &super::outbound::LocalBusOutbound,
    request: &LocalBusFrame,
    seq: u64,
) {
    let frame = local_bus_event(
        request,
        request.account_id.as_deref().unwrap_or_default(),
        "stream",
        "stream.lagged",
        serde_json::json!({"last_delivered_seq":seq}),
    );
    outbound.signal_lag(frame);
}

/// Terminal subscription notice after its authenticated access was revoked.
/// The original event payload is never copied into this control frame.
pub(crate) fn access_revoked(request: &LocalBusFrame) -> LocalBusFrame {
    let mut frame = super::io::local_bus_error(request, &super::app_lock_fence::locked());
    frame.kind = LocalBusFrameKind::Event;
    frame.sdk_api = "stream".into();
    frame.method = "stream.lagged".into();
    frame.seq = None;
    frame.body = serde_json::json!({
        "last_delivered_seq": null,
        "reason": "app_locked",
        "terminal": true,
        "resubscribe": true,
    });
    frame
}

fn closed() -> SdkError {
    SdkError::LocalBus("subscription closed".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_fresh_journal_and_the_last_pruned_cursor_resume_without_missing_events()
    -> Result<(), SdkError> {
        let root = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "ramflux-stream-cursor-{}-{}",
                std::process::id(),
                SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |t| t.as_nanos())
            ));
        let mut client = RamfluxClient::new();
        client.open_account_index(&root)?;
        client.create_account("a", "a")?;
        client.unlock_account("a", b"secret")?;
        let db = client.account_db()?;
        let mut query = LocalBusFrame::request(
            "read",
            Some("a".into()),
            "stream",
            "stream.read",
            serde_json::json!({"since_seq":0}),
        );
        assert_eq!(read(db, &query)?["resync_required"], false);
        for n in 1..=4 {
            db.append_journal(
                &format!("e:{n}"),
                "message.received",
                &serde_json::json!({"id":n}),
                1,
                None,
            )?;
        }
        let page = read(db, &query)?;
        assert_eq!(page["resync_required"], false, "nothing was pruned");
        assert_eq!(page["events"].as_array().map(Vec::len), Some(4));
        db.retain_journal(1, 2, 100)?;
        query.body = serde_json::json!({"since_seq":2});
        let page = read(db, &query)?;
        assert_eq!(page["resync_required"], false, "cursor equals last discarded event");
        assert_eq!(page["events"][0]["seq"], 3);
        query.body = serde_json::json!({"since_seq":1});
        assert_eq!(read(db, &query)?["resync_required"], true);
        query.body = serde_json::json!({"since_seq":5});
        assert_eq!(read(db, &query)?["resync_required"], true);
        db.retain_journal(1, 0, 100)?;
        query.body = serde_json::json!({"since_seq":4});
        assert_eq!(read(db, &query)?["resync_required"], false);
        query.body = serde_json::json!({"since_seq":3});
        assert_eq!(read(db, &query)?["resync_required"], true);
        drop(client);
        Ok(())
    }
}
