// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Read-only view of one `conversation.send` operation.
//!
//! The call reads prepare rows and the send journal. It does not open a gateway,
//! retry the send, or write either store. The journal shape is owned by the send
//! record in `attachment_send::send_journal`; this module only decodes it.

use crate::attachment_send::send_journal::{self, SendPhase};
use crate::attachment_send::{Phase, Row, Store};
use crate::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_OPERATION_ID: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    operation_id: String,
}

/// Decode view of the shared send receipt. New fields are required: an older
/// record must not decode as "nothing was sent".
#[derive(Debug, Deserialize)]
struct JournalView {
    #[serde(default)]
    completed: bool,
    #[serde(default)]
    phase: SendPhase,
    /// Decoded so an old receipt cannot omit it. Never copied into the status body.
    #[allow(dead_code)]
    client_message_id: String,
    prepare_ids: Vec<String>,
    message_id: Option<String>,
    deliveries: Vec<JournalDelivery>,
    cancelled: bool,
}

#[derive(Debug, Deserialize)]
struct JournalDelivery {
    state: String,
}

/// Answers `conversation.send.status`.
///
/// # Errors
/// `not_found` when this account has neither prepare rows nor a send journal for the
/// operation. `operation_id_required` when the id is empty or longer than 256 bytes.
/// `send_receipt_shape` when a journal exists but is not the current receipt.
/// Storage and prepare-read errors pass through.
pub(super) fn status(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: Body = serde_json::from_value(request.body.clone())?;
    if body.operation_id.is_empty() || body.operation_id.len() > MAX_OPERATION_ID {
        return Err(invalid(
            "conversation.send.status requires operation_id",
            "operation_id_required",
        ));
    }
    let account_id = request_account_id(request)?;
    let account = super::daemon::local_bus_account(state, account_id)?;
    let parent = {
        let db = account.client.account_db()?;
        db.path.parent().map(std::path::Path::to_path_buf).ok_or(SdkError::AccountDbNotUnlocked)?
    };
    let scanned = match Store::open_if_present(&parent, account_id)? {
        Some(store) => store.rows_for_operation(&body.operation_id)?,
        None => Vec::new(),
    };
    let raw = account
        .client
        .account_db()?
        .load_actor_state::<Value>(&send_journal::key(&body.operation_id))?;
    let record = match raw {
        None => None,
        Some(value) => Some(JournalView::deserialize(value).map_err(|_| receipt_shape())?),
    };
    let view = project(&scanned, record.as_ref()).ok_or_else(not_found)?;
    Ok(super::daemon::local_bus_ok(view))
}

/// Projects prepare rows and the optional send journal into the status body.
///
/// `None` means the operation is unknown.
///
/// Phase mapping (`attachment_send::meta::Phase` → operation `phase`):
/// - `Accepting`, `Accepted`, `Reserved`, `Sealing`, `Bound`, `Uploading` → `uncommitted`
/// - `Committed` → `committed`
/// - `Granted` → `granted`
/// - `Admitted` → `admitted`
/// - `Cleaning` → `cleaning` unless a target was `submitted` or a row is `Fenced`
/// - `Fenced` → `failed` (wins over every other row)
/// - any delivery `state` `submitted` → `completed`
///
/// `delivered` is that same `submitted` fact. It is not `journal.completed`.
/// `effects` is `none` only when every delivery is `planned` or there are none,
/// and the journal phase has not reached `Delivering` or `Sent`;
/// `unknown` when any target is `submitting`, `failed`, or unrecognized;
/// `submitted` when a target is `submitted` and none of those uncertain states appear.
/// `delivered: false` with `effects: "unknown"` is not proof that nothing was sent.
/// `message_id` is the journal event id, never `client_message_id`.
/// Attachment order is `prepare_ids` when a journal exists.
#[must_use]
fn project(scanned: &[Row], record: Option<&JournalView>) -> Option<Value> {
    if scanned.is_empty() && record.is_none() {
        return None;
    }
    let selected = selected_rows(scanned, record);
    let present: Vec<&Row> = selected.iter().filter_map(|row| *row).collect();
    let deliveries = match record {
        Some(record) => record.deliveries.as_slice(),
        None => &[],
    };
    let delivered = any_submitted(deliveries);
    let phase = operation_phase(&present, delivered);
    let message_id = record.and_then(|record| record.message_id.clone());
    Some(json!({
        "phase": phase,
        "delivered": delivered,
        "effects": effects(record),
        "cancelled": record.is_some_and(|record| record.cancelled),
        "message_id": message_id,
        "attachments": selected.iter().enumerate().map(|(index, row)| json!({
            "index": index,
            "prepare_state": row.map(|row| prepare_state(&row.phase)),
        })).collect::<Vec<_>>(),
    }))
}

fn selected_rows<'a>(scanned: &'a [Row], record: Option<&JournalView>) -> Vec<Option<&'a Row>> {
    let Some(record) = record else {
        return scanned.iter().map(Some).collect();
    };
    record.prepare_ids.iter().map(|id| scanned.iter().find(|row| row.prepare_id == *id)).collect()
}

/// Least-advanced open phase. A fenced row wins. A submitted target completes the rest.
fn operation_phase(rows: &[&Row], delivered: bool) -> &'static str {
    if rows.iter().any(|row| row.phase == Phase::Fenced) {
        return "failed";
    }
    if delivered {
        return "completed";
    }
    if rows.iter().any(|row| row.phase == Phase::Cleaning) {
        return "cleaning";
    }
    least_open(rows)
}

fn least_open(rows: &[&Row]) -> &'static str {
    let mut least: Option<OpenStep> = None;
    for row in rows {
        let step = open_step(&row.phase);
        least = Some(match least {
            Some(current) if current <= step => current,
            _ => step,
        });
    }
    match least {
        Some(OpenStep::Uncommitted) | None => "uncommitted",
        Some(OpenStep::Committed) => "committed",
        Some(OpenStep::Granted) => "granted",
        Some(OpenStep::Admitted) => "admitted",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OpenStep {
    Uncommitted,
    Committed,
    Granted,
    Admitted,
}

fn open_step(phase: &Phase) -> OpenStep {
    match phase {
        Phase::Accepting
        | Phase::Accepted
        | Phase::Reserved
        | Phase::Sealing
        | Phase::Bound
        | Phase::Uploading => OpenStep::Uncommitted,
        Phase::Committed => OpenStep::Committed,
        Phase::Granted => OpenStep::Granted,
        Phase::Admitted | Phase::Cleaning | Phase::Fenced => OpenStep::Admitted,
    }
}

fn any_submitted(deliveries: &[JournalDelivery]) -> bool {
    deliveries.iter().any(|delivery| delivery.state == "submitted")
}

/// `none` is the only value that proves no submission started.
fn effects(record: Option<&JournalView>) -> &'static str {
    let Some(record) = record else {
        return "none";
    };
    let mut submitted = false;
    let mut uncertain = false;
    for delivery in &record.deliveries {
        match delivery.state.as_str() {
            "planned" => {}
            "submitted" => submitted = true,
            _ => uncertain = true,
        }
    }
    if uncertain {
        return "unknown";
    }
    if submitted {
        return "submitted";
    }
    if record.completed || matches!(record.phase, SendPhase::Delivering | SendPhase::Sent) {
        "unknown"
    } else {
        "none"
    }
}

/// Wire name of one prepare row. This is `attachments[].prepare_state`.
fn prepare_state(phase: &Phase) -> &'static str {
    match phase {
        Phase::Accepting => "accepting",
        Phase::Accepted => "accepted",
        Phase::Reserved => "reserved",
        Phase::Sealing => "sealing",
        Phase::Bound => "bound",
        Phase::Uploading => "uploading",
        Phase::Committed => "committed",
        Phase::Granted => "granted",
        Phase::Admitted => "admitted",
        Phase::Cleaning => "cleaning",
        Phase::Fenced => "fenced",
    }
}

fn not_found() -> SdkError {
    reason(crate::bindings::GeneratedErrorCode::TargetNotFound, "not_found")
}

fn receipt_shape() -> SdkError {
    reason(crate::bindings::GeneratedErrorCode::InvalidArgument, "send_receipt_shape")
}

fn invalid(message: &str, reason_code: &'static str) -> SdkError {
    let error = crate::bindings::AdapterError::new(
        crate::bindings::GeneratedErrorCode::InvalidArgument,
        message,
    );
    crate::bindings::AdapterError {
        details: crate::bindings::ErrorDetails::Reason { reason: reason_code.into() },
        ..error
    }
    .into()
}

fn reason(code: crate::bindings::GeneratedErrorCode, reason_code: &str) -> SdkError {
    let error = crate::bindings::AdapterError::new(code, reason_code);
    crate::bindings::AdapterError {
        details: crate::bindings::ErrorDetails::Reason { reason: reason_code.into() },
        ..error
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachment_send::{Intent, Recipient};
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::path::Path;

    fn store(root: &Path) -> Store {
        Store::open(root, "acct-1", [7_u8; 32]).expect("test: open prepare store")
    }

    fn write_row(store: &Store, operation: &str, prepare: &str, phase: Phase) {
        let intent = Intent {
            account: "acct-1",
            operation_id: operation,
            recipient: Recipient::Dm { peer: "peer-1".into() },
            file_name: "note.bin",
            mime: "application/octet-stream",
        };
        let mut row = Row::fresh(intent, prepare.into(), 1_700_000_000);
        row.phase = phase;
        row.message_id = Some("row-message".into());
        std::fs::create_dir_all(store.prepare_root().join(prepare))
            .expect("test: prepare directory");
        store.save_row(&row).expect("test: save prepare row");
    }

    fn snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut files = BTreeMap::new();
        let entries = std::fs::read_dir(root).expect("test: read prepare root");
        for entry in entries {
            let entry = entry.expect("test: directory entry");
            let path = entry.path();
            if path.is_dir() {
                let meta = path.join("meta.json");
                if meta.is_file() {
                    files.insert(
                        meta.strip_prefix(root).expect("test: relative meta").display().to_string(),
                        read_file(&meta),
                    );
                }
            } else if path.is_file() {
                files.insert(
                    path.strip_prefix(root).expect("test: relative file").display().to_string(),
                    read_file(&path),
                );
            }
        }
        files
    }

    fn read_file(path: &Path) -> Vec<u8> {
        let file = std::fs::File::open(path).expect("test: open snapshot file");
        let mut bytes = Vec::new();
        file.take(1 << 20).read_to_end(&mut bytes).expect("test: read snapshot file");
        bytes
    }

    fn assert_phase(
        phase: Phase,
        record: Option<&JournalView>,
        expect: &str,
        delivered: bool,
        effects: &str,
    ) {
        let root = tempfile::tempdir().expect("test: tempdir");
        let store = store(root.path());
        write_row(&store, "op-1", "prepare-a", phase);
        let before = snapshot(store.prepare_root());
        let rows = store.rows_for_operation("op-1").expect("test: read rows");
        let body = project(&rows, record).expect("test: known operation");
        assert_eq!(body["phase"].as_str(), Some(expect), "operation phase {expect}");
        assert_eq!(body["delivered"].as_bool(), Some(delivered), "delivered bit for {expect}");
        assert_eq!(body["effects"].as_str(), Some(effects), "effects for {expect}");
        assert_eq!(
            snapshot(store.prepare_root()),
            before,
            "status read must not change prepare bytes",
        );
    }

    fn journal(state: &str, message_id: Option<&str>) -> JournalView {
        JournalView {
            completed: false,
            phase: if state == "planned" { SendPhase::Preparing } else { SendPhase::Delivering },
            client_message_id: "client-message".into(),
            prepare_ids: vec!["prepare-a".into()],
            message_id: message_id.map(str::to_owned),
            deliveries: vec![JournalDelivery { state: state.into() }],
            cancelled: false,
        }
    }

    #[test]
    fn status_projects_uncommitted_from_an_uploading_row() {
        assert_phase(Phase::Uploading, None, "uncommitted", false, "none");
    }

    #[test]
    fn status_projects_committed_from_a_committed_row() {
        assert_phase(Phase::Committed, None, "committed", false, "none");
    }

    #[test]
    fn status_projects_granted_from_a_granted_row() {
        assert_phase(Phase::Granted, None, "granted", false, "none");
    }

    #[test]
    fn status_projects_admitted_from_an_admitted_row() {
        assert_phase(Phase::Admitted, None, "admitted", false, "none");
    }

    #[test]
    fn status_projects_cleaning_from_a_cleaning_row() {
        assert_phase(Phase::Cleaning, None, "cleaning", false, "none");
    }

    #[test]
    fn status_projects_failed_from_a_fenced_row() {
        assert_phase(Phase::Fenced, None, "failed", false, "none");
    }

    #[test]
    fn status_projects_completed_only_for_a_submitted_target() {
        let record = journal("submitted", Some("event-9"));
        assert_phase(Phase::Admitted, Some(&record), "completed", true, "submitted");
    }

    #[test]
    fn submitting_target_is_not_proof_of_no_delivery() {
        let record = journal("submitting", Some("event-9"));
        assert_phase(Phase::Committed, Some(&record), "committed", false, "unknown");
    }

    #[test]
    fn failed_target_is_not_proof_of_no_delivery() {
        let record = journal("failed", Some("event-9"));
        assert_phase(Phase::Granted, Some(&record), "granted", false, "unknown");
    }

    #[test]
    fn planned_targets_prove_submission_has_not_started() {
        let record = journal("planned", None);
        assert_phase(Phase::Uploading, Some(&record), "uncommitted", false, "none");
    }

    #[test]
    fn status_message_id_is_the_journal_event_id() {
        let root = tempfile::tempdir().expect("test: tempdir");
        let store = store(root.path());
        write_row(&store, "op-1", "prepare-a", Phase::Admitted);
        let rows = store.rows_for_operation("op-1").expect("test: read rows");
        let record = journal("submitted", Some("event-9"));
        let body = project(&rows, Some(&record)).expect("test: delivered operation");
        assert_eq!(
            body["message_id"].as_str(),
            Some("event-9"),
            "row id must not replace the event id"
        );
        assert_ne!(body["message_id"].as_str(), Some("client-message"));
        assert_ne!(body["message_id"].as_str(), Some("row-message"));
    }

    #[test]
    fn status_of_an_unknown_operation_is_absent() {
        let root = tempfile::tempdir().expect("test: tempdir");
        let store = store(root.path());
        let rows = store.rows_for_operation("missing").expect("test: empty read");
        assert!(project(&rows, None).is_none(), "no row and no journal is not_found");
        assert!(
            Store::open_if_present(root.path().join("empty").as_path(), "acct-1")
                .expect("test: absent directory")
                .is_none(),
            "a missing prepare directory is not created",
        );
        assert!(!root.path().join("empty").join("attachment-prepares").exists());
    }

    #[test]
    fn old_receipt_shape_does_not_decode_as_unsent() {
        let old = json!({
            "fingerprint": "fp",
            "expires_at": 10,
            "completed": false,
            "phase": "reserved",
            "paused": false
        });
        assert!(
            JournalView::deserialize(old).is_err(),
            "an old receipt must not default to effects none"
        );
    }
}
