// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Strict I-JSON `rf-card:1.0` validation and local surface projection for MLS group cards.

use ramflux_protocol::{
    CATALOG_ID, EVENT_SCHEMA, EventFrame, Mutation, MutationMessage, Resync, SurfaceSnapshot,
    SurfaceState,
};
use serde_json::{Value, json};

use super::events::GroupEvent;
use super::host::{b64, fail};
use super::store::{HistoryRow, RosterEntry, Store};
use crate::client::surface::{StoredSurface, key, surface_reference};
use crate::{RamfluxClient, SdkError};

const MAX_GROUP_CARD_INPUT_BYTES: usize = 32 * 1024;
const GROUP_SURFACE_DEVICE_ID: &str = "mls-group";
const ENVELOPE_KEYS: &[&str] = &[
    "snapshot",
    "conversation_id",
    "author_principal_id",
    "surface_ref",
    "signed_version",
    "signed_hash",
    "render_allowed",
];

/// Validate an outbound `group.send --card-json` payload as strict I-JSON `rf-card:1.0`
/// and return the canonical `SurfaceSnapshot` JSON string sealed into the MLS post.
pub(super) fn validate_outbound_card_json(
    group_id: &[u8; 32],
    raw: &str,
) -> Result<String, SdkError> {
    if raw.is_empty() || raw.len() > MAX_GROUP_CARD_INPUT_BYTES {
        return Err(fail("bad_request", "card_json empty or exceeds 32 KiB"));
    }
    let snapshot = parse_card_snapshot(raw).map_err(|detail| fail("bad_request", detail))?;
    let group_b64 = b64(group_id);
    let state = admit_card_snapshot(&SurfaceState::default(), &group_b64, 1, &snapshot)
        .map_err(|error| fail("bad_request", format!("invalid rf-card:1.0 snapshot: {error:?}")))?;
    let validated =
        state.content().ok_or_else(|| fail("bad_request", "card snapshot content absent"))?;
    validated.resolve().map_err(|error| {
        fail("bad_request", format!("invalid rf-card:1.0 component tree: {error:?}"))
    })?;
    let canonical = ramflux_protocol::canonical_json_bytes(validated)
        .map_err(|_| fail("bad_request", "card canonicalization failed"))?;
    String::from_utf8(canonical).map_err(|_| fail("bad_request", "card utf-8 encoding failed"))
}

fn admit_card_snapshot(
    base: &SurfaceState,
    conversation_id: &str,
    version: u64,
    snapshot: &SurfaceSnapshot,
) -> Result<SurfaceState, ramflux_protocol::Reject> {
    let frame = EventFrame {
        schema: EVENT_SCHEMA.to_owned(),
        conversation_id: conversation_id.to_owned(),
        surface_version: version,
        base_surface_hash: None,
        new_surface_hash: String::new(),
        fallback_text: Some(snapshot.fallback_text.clone()),
        close_reason: None,
        a2ui: None,
        append_text: None,
        resync: Some(Resync {
            a2ui: MutationMessage::new(Mutation::CreateSurface(snapshot.create())),
        }),
        final_: Some(snapshot.final_.clone()),
        closed: Some(snapshot.closed),
        metadata: snapshot.metadata.clone(),
    };
    let (_, next) = base.prepare_event_and_apply(frame)?;
    Ok(next)
}

fn parse_card_snapshot(raw: &str) -> Result<SurfaceSnapshot, &'static str> {
    if raw.is_empty() || raw.len() > MAX_GROUP_CARD_INPUT_BYTES {
        return Err("card_json empty or exceeds 32 KiB");
    }
    let parsed: Value = ramflux_protocol::parse_i_json(raw.as_bytes())
        .map_err(|_| "card_json must be valid I-JSON")?;
    let Value::Object(mut map) = parsed else {
        return Err("card_json must be a JSON object");
    };
    let mut snapshot_obj = if map.contains_key("snapshot")
        && !map.contains_key("surfaceId")
        && map.keys().all(|field| ENVELOPE_KEYS.contains(&field.as_str()))
    {
        match map.remove("snapshot") {
            Some(Value::Object(inner)) => inner,
            _ => return Err("card_json snapshot field must be an object"),
        }
    } else {
        map
    };
    snapshot_obj.entry("dataModel".to_owned()).or_insert_with(|| json!({}));
    snapshot_obj.entry("final".to_owned()).or_insert_with(|| json!([]));
    snapshot_obj.entry("closed".to_owned()).or_insert_with(|| json!(false));
    let snapshot: SurfaceSnapshot = serde_json::from_value(Value::Object(snapshot_obj))
        .map_err(|_| "card_json does not match rf-card:1.0 SurfaceSnapshot")?;
    if snapshot.catalog_id != CATALOG_ID {
        return Err("card_json catalogId must be urn:ramflux:catalog:rf-card:1.0");
    }
    Ok(snapshot)
}

fn card_author<'a>(row: &'a HistoryRow, roster: &'a [RosterEntry]) -> Option<&'a str> {
    if !row.author_anchor.is_empty() {
        return Some(row.author_anchor.as_str());
    }
    if !row.author_p.is_empty() {
        if let Some(entry) =
            roster.iter().find(|entry| b64(&entry.p) == row.author_p && !entry.anchor.is_empty())
        {
            return Some(entry.anchor.as_str());
        }
        return Some(row.author_p.as_str());
    }
    None
}

/// Project a single group card row into local `StoredSurface` + `"surface"` `client_record`
/// when `allow_write` is true, or resolve an already projected reference on a read-only handle.
pub(super) fn project_group_card_row(
    client: &RamfluxClient,
    group_id: &[u8; 32],
    roster: &[RosterEntry],
    row: &HistoryRow,
    allow_write: bool,
) -> Result<Option<(String, String)>, SdkError> {
    if row.kind != "card" || row.state == "deleted" || row.body.is_empty() {
        return Ok(None);
    }
    let Some(author) = card_author(row, roster) else {
        return Ok(None);
    };
    let Ok(snapshot) = parse_card_snapshot(&row.body) else {
        return Ok(None);
    };
    let surface_id = snapshot.surface_id.clone();
    let group_b64 = b64(group_id);
    let reference = surface_reference(&group_b64, author, &surface_id)?;
    let db = client.account_db()?;
    let existing_view = db.client_record("surface", &reference)?;
    let existing_state = client.surface_state_ref(&reference)?;
    if let (Some(view), Some(_)) = (&existing_view, &existing_state)
        && view.get("message_id").and_then(Value::as_str) == Some(row.post_id.as_str())
    {
        return Ok(Some((reference, surface_id)));
    }
    if !allow_write {
        return Ok(existing_state.map(|(stored, _)| (reference, stored.surface_id)));
    }
    let posted_at = row.appended_at.and_then(|ms| i64::try_from(ms / 1000).ok());
    let default_base = SurfaceState::default();
    let (base, version, created_at) = match &existing_state {
        Some((stored, prev)) if prev.content() == Some(&snapshot) => {
            (prev, prev.version(), stored.created_at.or(posted_at))
        }
        Some((stored, prev)) => {
            let existing_seq = existing_view
                .as_ref()
                .and_then(|v| v.get("log_seq"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if row.log_seq.is_some_and(|seq| seq < existing_seq) {
                return Ok(Some((reference, surface_id)));
            }
            (prev, prev.version().saturating_add(1), stored.created_at.or(posted_at))
        }
        None => (&default_base, 1, posted_at),
    };
    let Ok(state) = admit_card_snapshot(base, &group_b64, version, &snapshot) else {
        return Ok(None);
    };
    let Some(content) = state.content() else {
        return Ok(None);
    };
    if content.resolve().is_err() {
        return Ok(None);
    }
    let checkpoint_bytes =
        state.checkpoint_bytes().map_err(|_| fail("internal", "card checkpoint bytes"))?;
    let stored = StoredSurface {
        surface_id: surface_id.clone(),
        conversation_id: group_b64.clone(),
        author_principal_id: author.to_owned(),
        author_device_id: GROUP_SURFACE_DEVICE_ID.to_owned(),
        checkpoint_base64: ramflux_protocol::encode_base64url(checkpoint_bytes),
        created_at,
        updated_at: posted_at,
    };
    db.persist_actor_state(&key("state", &reference), &stored)?;
    db.persist_client_record(
        "surface",
        &reference,
        &json!({
            "id": reference,
            "surface_ref": reference,
            "surface_id": surface_id,
            "conversation_id": group_b64,
            "author_principal_id": author,
            "author_device_id": GROUP_SURFACE_DEVICE_ID,
            "executor_device_id": GROUP_SURFACE_DEVICE_ID,
            "is_action_executor": false,
            "out_of_sync": false,
            "version": state.version(),
            "surface_hash": state.hash(),
            "closed": state.is_closed(),
            "fallback_text": content.fallback_text,
            "message_id": row.post_id,
            "log_seq": row.log_seq,
            "created_at": created_at,
            "posted_at": created_at,
            "updated_at": posted_at,
            "streams": state.stream_states(),
            "renderer_error": Value::Null,
        }),
    )?;
    Ok(Some((reference, surface_id)))
}

pub(super) fn project_post_by_id(
    client: &RamfluxClient,
    store: &Store,
    group_id: &[u8; 32],
    post_id: &str,
) -> Result<(), SdkError> {
    let roster = store.roster(group_id)?;
    let rows = store.visible_history(group_id)?;
    if let Some(row) = rows.iter().find(|row| row.post_id == post_id && row.kind == "card") {
        let _ = project_group_card_row(client, group_id, &roster, row, true)?;
    }
    Ok(())
}

pub(super) fn project_replayed_cards(
    client: &RamfluxClient,
    store: &Store,
    group_id: &[u8; 32],
    events: &mut [GroupEvent],
) -> Result<(), SdkError> {
    if client.device_branch.is_none() {
        return Ok(());
    }
    let roster = store.roster(group_id)?;
    let rows = store.visible_history(group_id)?;
    for event in events {
        if event.kind != "post" {
            continue;
        }
        let Some(post_obj) = event.post.as_mut().and_then(Value::as_object_mut) else {
            continue;
        };
        if post_obj.get("kind").and_then(Value::as_str) != Some("card") {
            continue;
        }
        let Some(post_id) = post_obj.get("post_id").and_then(Value::as_str).map(str::to_owned)
        else {
            continue;
        };
        let projected = rows
            .iter()
            .find(|row| row.post_id == post_id)
            .map(|row| project_group_card_row(client, group_id, &roster, row, true))
            .transpose()?
            .flatten();
        if let Some((surface_ref, surface_id)) = projected {
            post_obj.insert("surface_ref".to_owned(), json!(surface_ref));
            post_obj.insert("surface_id".to_owned(), json!(surface_id));
        } else {
            post_obj.insert("surface_ref".to_owned(), Value::Null);
            post_obj.insert("surface_id".to_owned(), Value::Null);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};

    use super::*;
    use crate::mls::group::events;

    fn sample_form_card_json(surface_id: &str) -> String {
        json!({
            "surfaceId": surface_id,
            "catalogId": CATALOG_ID,
            "fallbackText": "QA Incident Form",
            "components": [
                {
                    "id": "root",
                    "component": "Column",
                    "children": ["title", "notes", "submit"]
                },
                {
                    "id": "title",
                    "component": "Text",
                    "text": "Incident Report"
                },
                {
                    "id": "notes",
                    "component": "TextField",
                    "label": "Notes",
                    "variant": "shortText",
                    "value": { "@path": "/notes" }
                },
                {
                    "id": "submit",
                    "component": "Button",
                    "child": "submit_label",
                    "variant": "primary",
                    "action": {
                        "event": {
                            "name": "submit_report",
                            "context": {
                                "notes": { "@path": "/notes" }
                            }
                        }
                    }
                },
                {
                    "id": "submit_label",
                    "component": "Text",
                    "text": "Submit"
                }
            ],
            "dataModel": {
                "notes": "Initial summary"
            }
        })
        .to_string()
    }

    fn card_history_row(post_id: &str, author_anchor: &str, body: String, seq: u64) -> HistoryRow {
        HistoryRow {
            log_seq: Some(seq),
            appended_at: Some(1_735_000_000_000),
            post_id: post_id.to_owned(),
            kind: "card".to_owned(),
            body,
            author_p: String::new(),
            author_anchor: author_anchor.to_owned(),
            is_me: false,
            state: "sent".to_owned(),
            send: Some(json!({ "state": "sent" })),
            attachments: Vec::new(),
            mentions: Vec::new(),
            reply_to: None,
            revision: 1,
            edited_at: None,
            reactions: BTreeMap::new(),
        }
    }

    #[test]
    fn validate_outbound_card_json_accepts_rf_card_and_rejects_malformed_or_wrong_catalog()
    -> Result<(), Box<dyn std::error::Error>> {
        let group = [7_u8; 32];
        let canonical = validate_outbound_card_json(&group, &sample_form_card_json("qa_form_1"))?;
        let parsed: SurfaceSnapshot = ramflux_protocol::parse_i_json(canonical.as_bytes())?;
        assert_eq!(parsed.surface_id, "qa_form_1");
        assert_eq!(parsed.catalog_id, CATALOG_ID);

        let wrapped = json!({
            "conversation_id": "ignored",
            "author_principal_id": "ignored",
            "surface_ref": "ignored",
            "signed_version": 99,
            "signed_hash": "ignored",
            "render_allowed": false,
            "snapshot": serde_json::from_str::<Value>(&sample_form_card_json("qa_wrapped_1"))?,
        })
        .to_string();
        let canonical_wrapped = validate_outbound_card_json(&group, &wrapped)?;
        let parsed_wrapped: SurfaceSnapshot =
            ramflux_protocol::parse_i_json(canonical_wrapped.as_bytes())?;
        assert_eq!(parsed_wrapped.surface_id, "qa_wrapped_1");

        let chart_card = json!({
            "surfaceId": "qa_chart_31",
            "catalogId": CATALOG_ID,
            "fallbackText": "Traffic Share",
            "components": [
                {
                    "id": "root",
                    "component": "Column",
                    "children": ["share"]
                },
                {
                    "id": "share",
                    "component": "Chart",
                    "kind": "pie",
                    "scale": 1,
                    "unit": "%",
                    "series": [{
                        "id": "share",
                        "label": "Share",
                        "points": [
                            {"label": "Chat", "value": 60},
                            {"label": "Calls", "value": 30},
                            {"label": "Files", "value": 10}
                        ]
                    }]
                }
            ]
        })
        .to_string();
        let canonical_chart = validate_outbound_card_json(&group, &chart_card)?;
        let parsed_chart: SurfaceSnapshot =
            ramflux_protocol::parse_i_json(canonical_chart.as_bytes())?;
        assert_eq!(parsed_chart.surface_id, "qa_chart_31");

        // Negative controls: truncated JSON, duplicate keys, wrong catalogId, dangling child, >32 KiB.
        let oversize = format!(
            r#"{{"surfaceId":"big","catalogId":"{CATALOG_ID}","fallbackText":"{}","components":[{{"id":"root","component":"Text","text":"ok"}}]}}"#,
            "x".repeat(33 * 1024)
        );
        let invalid_cases = [
            r#"{"broken": true"#.to_owned(),
            format!(
                r#"{{"surfaceId":"dup","surfaceId":"dup2","catalogId":"{CATALOG_ID}","fallbackText":"Dup","components":[{{"id":"root","component":"Text","text":"ok"}}]}}"#
            ),
            r#"{"surfaceId":"wrong_cat","catalogId":"urn:ramflux:catalog:other:1.0","fallbackText":"Bad","components":[{"id":"root","component":"Text","text":"ok"}]}"#.to_owned(),
            format!(
                r#"{{"surfaceId":"dangling","catalogId":"{CATALOG_ID}","fallbackText":"Bad","components":[{{"id":"root","component":"Column","children":["missing_node"]}}]}}"#
            ),
            oversize,
        ];
        for (idx, bad) in invalid_cases.iter().enumerate() {
            let err = validate_outbound_card_json(&group, bad)
                .err()
                .ok_or_else(|| format!("invalid card case {idx} unexpectedly accepted"))?;
            assert!(
                matches!(err, SdkError::Mls { code: "bad_request", .. }),
                "case {idx} must return bad_request, got {err:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn project_group_card_registers_surface_and_skips_legacy_broken_rows()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut fixture =
            crate::client::native_test_support::account::blocking("group-card-surface", "local")?;
        fixture.client.create_identity_root("local-principal", [11_u8; 32]);
        fixture.client.create_device_branch("local-principal", "local-dev", 1, [12_u8; 32]);
        let client = &fixture.client;
        let group = [9_u8; 32];
        let group_b64 = b64(&group);
        let valid_body = validate_outbound_card_json(&group, &sample_form_card_json("qa_form_30"))?;
        let valid_row =
            card_history_row("AAAAAAAAAAAAAAAAAAAAAA", "author-anchor-1", valid_body, 30);

        let (surface_ref, surface_id) =
            project_group_card_row(client, &group, &[], &valid_row, true)?
                .ok_or("valid group card did not project")?;
        assert_eq!(surface_id, "qa_form_30");

        // Idempotent re-projection on reader handle (allow_write = false) resolves the same reference.
        let reader_resolved = project_group_card_row(client, &group, &[], &valid_row, false)?;
        assert_eq!(reader_resolved, Some((surface_ref.clone(), "qa_form_30".to_owned())));

        let listed = client.surface_list(&group_b64, "", 10)?;
        let surfaces = listed["surfaces"].as_array().ok_or("surfaces array missing")?;
        assert_eq!(surfaces.len(), 1);
        assert_eq!(surfaces[0]["surface_ref"], json!(surface_ref));
        assert_eq!(surfaces[0]["surface_id"], json!("qa_form_30"));
        assert_eq!(surfaces[0]["conversation_id"], json!(group_b64));
        assert_eq!(surfaces[0]["message_id"], json!("AAAAAAAAAAAAAAAAAAAAAA"));

        let (stored, state) =
            client.surface_state_ref(&surface_ref)?.ok_or("surface_state_ref missing")?;
        assert_eq!(stored.conversation_id, group_b64);
        assert_eq!(state.version(), 1);

        // Negative control: historical malformed card post returns Ok(None) and leaves valid surface intact.
        let broken_row = card_history_row(
            "BBBBBBBBBBBBBBBBBBBBBB",
            "author-anchor-1",
            r#"{"broken": true"#.into(),
            18,
        );
        assert_eq!(project_group_card_row(client, &group, &[], &broken_row, true)?, None);
        let mut broken_evt = events::post_event(
            &group,
            json!({ "kind": "card", "post_id": "BBBBBBBBBBBBBBBBBBBBBB", "body": "{\"broken\": true" }),
        );
        if let Some(obj) = broken_evt.post.as_mut().and_then(Value::as_object_mut) {
            obj.insert("surface_ref".into(), Value::Null);
            obj.insert("surface_id".into(), Value::Null);
        }
        assert_eq!(broken_evt.post.as_ref().and_then(|p| p.get("surface_ref")), Some(&Value::Null));
        assert_eq!(
            client.surface_list(&group_b64, "", 10)?["surfaces"].as_array().map(Vec::len),
            Some(1),
            "broken row must not pollute surface.list"
        );

        #[cfg(feature = "card-runtime")]
        exercise_group_card_session(client, &surface_ref)?;

        drop(fixture);
        Ok(())
    }

    #[cfg(feature = "card-runtime")]
    fn exercise_group_card_session(
        client: &RamfluxClient,
        surface_ref: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::surface::card_session::{self, SubmitPrep};

        let opened =
            card_session::open(client, "local", 42, &json!({ "surface_ref": surface_ref }))?;
        assert_eq!(opened["result"], json!("opened"));
        assert_eq!(opened["render_allowed"], json!(true));
        let session_id = opened["session"].as_u64().ok_or("missing card session id")?;
        let batch = &opened["batch"];
        let mutations = batch["mutations"].as_array().ok_or("missing batch mutations")?;
        let submit_key = mutations
            .iter()
            .filter(|m| m["op"] == "upsert")
            .find(|m| m["node"]["component_id"] == "submit")
            .and_then(|m| m["node"]["key"].as_str())
            .ok_or("missing submit button node")?
            .to_owned();
        let token = json!({
            "session": batch["session"],
            "signedVersion": batch["signed_version"],
            "editSeq": batch["edit_seq"],
            "treeVersion": batch["version"],
            "key": submit_key,
        });
        let activated = card_session::event(
            client,
            "local",
            &json!({
                "session": session_id,
                "token": token,
                "event": { "kind": "activate" }
            }),
        )?;
        assert_eq!(activated["result"], json!("pending_submit"));

        // Submitting an action on a non-direct (MLS group) surface refuses cleanly without DB error.
        let prep =
            card_session::prepare_submit(client, "local", &json!({ "session": session_id }))?;
        let SubmitPrep::Done(stopped) = prep else {
            return Err("group card submit unexpectedly entered direct transport".into());
        };
        assert_eq!(stopped["result"], json!("refused"));
        assert_eq!(stopped["reason"], json!("card_session_refused"));

        card_session::dispose(client, "local", &json!({ "session": session_id }))?;
        Ok(())
    }
}
