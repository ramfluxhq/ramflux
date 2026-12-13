// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::*;
use ramflux_protocol::{
    CATALOG_ID, DisplayLocale, MAX_COMPONENTS, MAX_STATE_BYTES, ResolvedActionKind,
    ResolvedSurface, SurfaceAction, SurfaceDrafts, SurfaceSnapshot, SurfaceState, text_safety,
};
use serde_json::{Value, json};

fn create_card(mut extra: Value) -> SurfaceSnapshot {
    let map = extra.as_object_mut().expect("test: object params");
    map.entry("surface_id").or_insert_with(|| json!("card-1"));
    map.entry("turn_id").or_insert_with(|| json!("turn-1"));
    map.entry("op").or_insert_with(|| json!("create"));
    let staged = stage("reply.surface", &extra).expect("test: card must stage");
    let StagedCard::Create(snapshot) = staged else {
        panic!("test: expected Create staged card");
    };
    assert_valid_rf_card(&snapshot);
    snapshot
}

fn assert_valid_rf_card(snapshot: &SurfaceSnapshot) -> (SurfaceState, ResolvedSurface) {
    assert_eq!(snapshot.catalog_id, CATALOG_ID, "catalog id must pin rf-card 1.0");
    assert!(
        text_safety::free_text_is_safe(&snapshot.fallback_text),
        "fallback text must pass free_text_is_safe"
    );
    assert!(
        snapshot.components.len() <= MAX_COMPONENTS,
        "component count {} exceeds MAX_COMPONENTS",
        snapshot.components.len()
    );
    assert!(
        snapshot.data_model.get("reply").is_some_and(Value::is_string),
        "data_model /reply must remain a string for stream_append compatibility"
    );
    let encoded = serde_json::to_vec(snapshot).expect("test: serialize snapshot");
    assert!(
        encoded.len() <= MAX_STATE_BYTES,
        "serialized snapshot {} exceeds MAX_STATE_BYTES",
        encoded.len()
    );
    let state = SurfaceState::from_authorized_snapshot("conv-1", 1, snapshot.clone())
        .expect("test: snapshot must pass protocol rf-card 1.0 validation");
    let resolved = snapshot
        .resolve_for_locale(&SurfaceDrafts::new(), DisplayLocale::parse("en"))
        .expect("test: snapshot must resolve for locale");
    Intent::CreateSurface(snapshot.clone())
        .frame("conv-1", &SurfaceState::default())
        .expect("test: CreateSurface frame must prepare cleanly");
    for node in &resolved.nodes {
        if let Some(text) = node.properties.get("text").and_then(Value::as_str) {
            assert!(
                text_safety::free_text_is_safe(text),
                "resolved node {} text must pass free_text_is_safe",
                node.id
            );
        }
    }
    (state, resolved)
}

fn components_of<'a>(snapshot: &'a SurfaceSnapshot, kind: &str) -> Vec<&'a Value> {
    snapshot
        .components
        .iter()
        .filter(|c| c.get("component").and_then(Value::as_str) == Some(kind))
        .collect()
}

#[test]
fn backward_compat_without_blocks_renders_reply_and_human_labeled_actions() {
    let snapshot = create_card(json!({
        "surface_id": "prx:card/42",
        "fallback_text": "Deploy release 1.2?",
        "actions": [
            {"id": "approve_now", "label": "Approve", "variant": "primary"},
            {"id": "cancel_run", "title": "Cancel", "style": "danger"},
            {"id": "fallback_id"},
            {"id": "bad id!"}
        ]
    }));
    assert_eq!(
        prx_surface_id(&snapshot, "unused"),
        "prx:card/42",
        "original PRX surface id must roundtrip via data_model"
    );
    assert!(
        snapshot.components.iter().any(|c| {
            c.get("id").and_then(Value::as_str) == Some("reply")
                && c.pointer("/text/@path").and_then(Value::as_str) == Some("/reply")
        }),
        "missing blocks must preserve /reply binding"
    );
    let buttons = components_of(&snapshot, "Button");
    assert_eq!(buttons.len(), 3, "invalid action id must be skipped while keeping valid ones");
    assert_eq!(
        buttons[0].get("variant").and_then(Value::as_str),
        Some("primary"),
        "primary action variant must map to Button variant"
    );
    assert_eq!(
        buttons[1].get("variant").and_then(Value::as_str),
        Some("danger"),
        "danger action style must map to Button variant"
    );
    assert!(buttons[2].get("variant").is_none(), "default button omits explicit variant");
    let labels: Vec<&str> = ["label0", "label1", "label2"]
        .into_iter()
        .map(|id| {
            snapshot
                .components
                .iter()
                .find(|c| c.get("id").and_then(Value::as_str) == Some(id))
                .and_then(|c| c.get("text"))
                .and_then(Value::as_str)
                .expect("test: button label text")
        })
        .collect();
    assert_eq!(
        labels,
        vec!["Approve", "Cancel", "fallback_id"],
        "action labels must prefer label, then title, then id fallback"
    );
    let rows = components_of(&snapshot, "Row");
    assert_eq!(rows.len(), 1, "multiple actions should group into an actions Row");
}

#[test]
fn empty_blocks_array_preserves_reply_and_stream_append_and_close_and_mirrors() {
    let snapshot = create_card(json!({
        "fallback_text": "Waiting for output",
        "blocks": []
    }));
    assert!(
        snapshot.components.iter().any(|c| c.get("id").and_then(Value::as_str) == Some("reply")),
        "empty blocks array must fall back to /reply Text"
    );
    let append = stage(
        "reply.surface",
        &json!({
            "surface_id": "card-1",
            "turn_id": "turn-1",
            "op": "stream_append",
            "text_delta": " more text",
            "final": true
        }),
    );
    assert!(
        matches!(
            append,
            Some(StagedCard::Append { ref path, ref delta, final_: true, .. })
                if path == "/reply" && delta == " more text"
        ),
        "stream_append must preserve /reply path and final flag"
    );
    let closed = stage(
        "reply.surface",
        &json!({"surface_id": "card-1", "turn_id": "turn-1", "op": "close"}),
    );
    assert!(matches!(closed, Some(StagedCard::Close { .. })), "close op must stage Close");
    assert!(
        stage(
            "reply.surface",
            &json!({"surface_id": "stream-turn-1", "turn_id": "turn-1", "op": "create"})
        )
        .is_none(),
        "stream mirrors must be ignored"
    );
    assert!(
        stage(
            "reply.surface",
            &json!({"surface_id": "final-turn-1", "turn_id": "turn-1", "op": "create"})
        )
        .is_none(),
        "final mirrors must be ignored"
    );
}

#[test]
fn maps_text_heading_code_callout_divider_kv_and_list_blocks() {
    let snapshot = create_card(json!({
        "blocks": [
            {"type": "heading", "data": {"text": "Release Summary", "level": 2, "subtitle": "v0.2.9"}},
            {"type": "markdown", "data": {"text": "All **checks** passed."}},
            {"type": "divider"},
            {"type": "code", "data": {"language": "rust", "title": "snippet.rs", "code": "fn main() {\n\tprintln!(\"ok\");\n}"}},
            {"type": "callout", "data": {"tone": "warning", "title": "Heads up", "message": "Restart required."}},
            {"type": "key_value", "data": {"title": "Build", "items": [
                {"key": "Commit", "value": "f9a9ba3"},
                {"key": "Passed", "value": true}
            ]}},
            {"type": "list", "data": {"items": ["First", "Second", "Third"]}}
        ]
    }));
    assert!(!components_of(&snapshot, "Divider").is_empty(), "divider block must map to Divider");
    assert!(!components_of(&snapshot, "Card").is_empty(), "code/callout blocks must use Card");
    assert!(!components_of(&snapshot, "Icon").is_empty(), "callout must map tone to Icon");
    assert_eq!(components_of(&snapshot, "Table").len(), 1, "key_value block must map to Table");
    assert_eq!(components_of(&snapshot, "List").len(), 1, "small list block must map to List");
    let kv_table = components_of(&snapshot, "Table")[0];
    assert_eq!(
        kv_table.pointer("/rows/0/cells/0").and_then(Value::as_str),
        Some("Commit"),
        "key_value table must preserve key cells"
    );
    assert_eq!(
        kv_table.pointer("/rows/1/cells/1").and_then(Value::as_bool),
        Some(true),
        "key_value table must preserve typed boolean cells"
    );
    let icon = components_of(&snapshot, "Icon")[0];
    assert_eq!(
        icon.get("name").and_then(Value::as_str),
        Some("warning"),
        "warning callout tone must map to warning icon"
    );
    // Verify tabs in code block were sanitized cleanly to spaces (free_text_is_safe rejects \t).
    assert!(
        components_of(&snapshot, "Text").iter().any(|t| {
            t.get("text")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("```rust") && s.contains("  println!"))
        }),
        "code block must expand tabs and emit fenced markdown"
    );
}

#[test]
fn maps_table_chart_and_task_blocks_strictly_to_rf_card_schema() {
    let snapshot = create_card(json!({
        "blocks": [
            {
                "type": "table",
                "data": {
                    "title": "Services",
                    "columns": [
                        {"key": "svc", "label": "Service", "align": "left"},
                        {"key": "svc", "label": "Latency", "align": "right"},
                        {"key": "ok", "label": "Healthy", "align": "center"}
                    ],
                    "rows": [
                        {"key": "dup", "cells": ["rfd", 12.5, true]},
                        {"key": "dup", "cells": ["relay"]}
                    ]
                }
            },
            {
                "type": "chart",
                "data": {
                    "kind": "line",
                    "unit": "ms",
                    "series": [{
                        "id": "p50",
                        "label": "P50",
                        "tone": 1,
                        "points": [{"label": "Mon", "value": 12.5}, {"label": "Tue", "value": 14.25}]
                    }]
                }
            },
            {
                "type": "chart",
                "data": {
                    "kind": "pie",
                    "unit": "%",
                    "series": [{
                        "id": "bad",
                        "label": "Neg",
                        "points": [{"label": "A", "value": -5}, {"label": "B", "value": 10}]
                    }]
                }
            },
            {
                "type": "task",
                "data": {
                    "title": "Deploy",
                    "status": "in_progress",
                    "progress": 0.5,
                    "steps": [
                        {"id": "s1", "text": "Build", "done": true},
                        {"id": "s2", "text": "Verify", "status": "running", "detail": "Smoke checks"}
                    ]
                }
            }
        ]
    }));
    let tables = components_of(&snapshot, "Table");
    assert_eq!(tables.len(), 1, "table block must map to Table");
    assert_eq!(
        tables[0].pointer("/rows/0/cells/1").and_then(Value::as_str),
        Some("12.5"),
        "float table cell must convert safely to string"
    );
    assert_eq!(
        tables[0].pointer("/rows/1/cells").and_then(Value::as_array).map(Vec::len),
        Some(3),
        "short table rows must pad to rectangular column width"
    );

    let charts = components_of(&snapshot, "Chart");
    assert_eq!(charts.len(), 2, "both chart blocks must map to Chart");
    let line_chart = charts
        .iter()
        .find(|c| c.get("kind").and_then(Value::as_str) == Some("line"))
        .expect("test: line chart");
    assert_eq!(
        line_chart.get("scale").and_then(Value::as_i64),
        Some(100),
        "fractional chart points should auto-scale to 100"
    );
    assert_eq!(
        line_chart.pointer("/series/0/points/0/value").and_then(Value::as_i64),
        Some(1250),
        "12.5 scaled by 100 must equal 1250"
    );
    assert!(
        charts.iter().any(|c| c.get("kind").and_then(Value::as_str) == Some("bar")),
        "pie chart with negative values must degrade to bar to satisfy rf-card schema"
    );

    let tasks = components_of(&snapshot, "Task");
    assert_eq!(tasks.len(), 1, "task block must map to Task");
    assert_eq!(tasks[0].get("status").and_then(Value::as_str), Some("running"));
    assert_eq!(tasks[0].get("progress").and_then(Value::as_u64), Some(50));
}

#[test]
fn maps_metric_status_tabs_image_link_and_patch_replace_blocks() {
    let snapshot = create_card(json!({
        "blocks": [
            {
                "type": "metrics",
                "data": {
                    "items": [{"label": "RPS", "value": 420, "unit": "req/s", "delta": "+12%"}]
                }
            },
            {
                "type": "badge",
                "data": {"label": "Healthy", "tone": "success", "detail": "All green"}
            },
            {
                "type": "tabs",
                "data": {"tabs": [
                    {"title": "Summary", "text": "Overview text"},
                    {"title": "Details", "text": "Detail text"}
                ]}
            },
            {
                "type": "image",
                "data": {
                    "description": "Architecture diagram",
                    "attachment": {
                        "object_id": "obj-42",
                        "manifest_digest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    },
                    "fit": "contain",
                    "variant": "largeFeature"
                }
            },
            {
                "type": "image",
                "data": {"description": "External image", "url": "https://example.com/x.png"}
            },
            {"type": "link", "data": {"label": "Docs", "url": "https://example.com/docs"}},
            {"type": "link", "data": {"label": "Local", "url": "http://127.0.0.1/admin"}}
        ]
    }));
    assert_eq!(components_of(&snapshot, "Table").len(), 1, "metrics block maps to Table");
    assert_eq!(components_of(&snapshot, "Tabs").len(), 1, "tabs block maps to Tabs");
    assert_eq!(
        components_of(&snapshot, "Image").len(),
        1,
        "only attachment-backed image must emit Image; URL image must degrade to Text"
    );
    let buttons = components_of(&snapshot, "Button");
    assert_eq!(
        buttons.len(),
        1,
        "only validated https link must emit openUrl Button; localhost http must degrade to Text"
    );
    assert_eq!(
        buttons[0].pointer("/action/functionCall/@call").and_then(Value::as_str),
        Some("openUrl")
    );
    let patched = stage(
        "reply.surface",
        &json!({
            "surface_id": "card-1",
            "turn_id": "turn-1",
            "op": "patch",
            "blocks": [{"type": "progress", "data": {"title": "Sync", "current": 3, "total": 4}}]
        }),
    );
    let Some(StagedCard::Replace(replaced)) = patched else {
        panic!("test: patch op must stage Replace");
    };
    assert_valid_rf_card(&replaced);
    assert_eq!(
        components_of(&replaced, "Task")[0].get("progress").and_then(Value::as_u64),
        Some(75),
        "progress current/total must compute 75%"
    );
}

fn sample_form_snapshot() -> SurfaceSnapshot {
    create_card(json!({
        "surface_id": "form-card-7",
        "fallback_text": "Configure deployment",
        "blocks": [
            {
                "type": "input",
                "data": {"name": "env_name", "label": "Environment", "placeholder": "staging", "value": "qa"}
            },
            {
                "type": "text_field",
                "data": {"name": "secret_note", "label": "Note", "variant": "obscured", "value": "notes"}
            },
            {"type": "toggle", "data": {"name": "dry_run", "label": "Dry run", "value": true}},
            {
                "type": "choice",
                "data": {
                    "name": "region",
                    "label": "Region",
                    "displayStyle": "chips",
                    "value": ["us_east", "nonexistent"],
                    "options": [
                        {"value": "us_east", "label": "US East", "description": "Primary", "variant": "primary"},
                        {"value": "eu_west", "label": "EU West"}
                    ]
                }
            },
            {
                "type": "checklist",
                "data": {
                    "name": "checks",
                    "label": "Pre-flight",
                    "interactive": true,
                    "options": [
                        {"value": "backup", "label": "Backup DB", "checked": true},
                        {"value": "notify", "label": "Notify team", "checked": false}
                    ]
                }
            },
            {
                "type": "slider",
                "data": {"name": "replicas", "label": "Replicas", "min": 1, "max": 10, "value": 99}
            },
            {
                "type": "date",
                "data": {
                    "name": "release_date",
                    "label": "Release date",
                    "min": "2026-01-01",
                    "max": "2027-01-01",
                    "value": "2026-12-13"
                }
            }
        ],
        "actions": [
            {"id": "apply_plan", "label": "Apply Plan", "variant": "primary"},
            {"id": "open_docs", "kind": "link", "label": "Docs", "url": "https://example.com/guide"}
        ]
    }))
}

#[test]
fn interactive_form_blocks_bind_inputs_and_roundtrip_signed_action_validation() {
    let snapshot = sample_form_snapshot();
    assert_eq!(components_of(&snapshot, "TextField").len(), 2, "input blocks map to TextField");
    assert!(
        components_of(&snapshot, "TextField")
            .iter()
            .all(|tf| tf.get("variant").and_then(Value::as_str) != Some("obscured")),
        "obscured TextField variant must never be emitted"
    );
    assert_eq!(
        components_of(&snapshot, "CheckBox")[0].get("variant").and_then(Value::as_str),
        Some("toggle")
    );
    assert_eq!(components_of(&snapshot, "ChoicePicker").len(), 2, "choices map to ChoicePicker");
    assert_eq!(
        snapshot.data_model.get("replicas").and_then(Value::as_i64),
        Some(10),
        "slider initial value must clamp to max"
    );
    assert_eq!(components_of(&snapshot, "DateTimeInput").len(), 1, "date maps to DateTimeInput");

    let (state, _) = assert_valid_rf_card(&snapshot);
    let mut drafts = SurfaceDrafts::new();
    drafts.insert("/env_name".into(), json!("production"));
    drafts.insert("/dry_run".into(), json!(false));
    drafts.insert("/region".into(), json!(["eu_west"]));
    drafts.insert("/checks".into(), json!(["backup", "notify"]));
    drafts.insert("/replicas".into(), json!(4));
    drafts.insert("/release_date".into(), json!("2026-12-20"));

    let resolved = snapshot
        .resolve_for_locale(&drafts, DisplayLocale::parse("en"))
        .expect("test: resolve form with drafts");
    let submit = resolved
        .actions
        .iter()
        .find(|a| matches!(&a.kind, ResolvedActionKind::Event { name, .. } if name == "apply_plan"))
        .expect("test: apply_plan action must exist");
    let frame = resolved
        .action_frame(&state, submit, "2026-12-13T19:30:00Z")
        .expect("test: build signed action frame");
    let wire = frame.wire_bytes().expect("test: canonical wire bytes");
    let action = SurfaceAction::from_wire_bytes(&wire).expect("test: parse wire action");
    state.validate_action(&action).expect("test: author validates submitted form action");

    let outbound = action_params(
        &action,
        "principal-1",
        "device-1",
        &prx_surface_id(&snapshot, action.surface_id()),
        Some("turn-1"),
        "msg-1",
    );
    assert_eq!(outbound["surface_id"], "form-card-7");
    assert_eq!(outbound["action_id"], "apply_plan");
    assert_eq!(outbound["values"]["decision"], "apply_plan");
    assert_eq!(outbound["values"]["env_name"], "production");
    assert_eq!(outbound["values"]["dry_run"], false);
    assert_eq!(outbound["values"]["region"], json!(["eu_west"]));
    assert_eq!(outbound["values"]["replicas"], 4);
    assert_eq!(outbound["values"]["release_date"], "2026-12-20");
}

#[test]
fn degrades_unknown_unsafe_and_oversized_blocks_within_rf_card_budgets() {
    // Unknown block + hostile bidi/control chars.
    let hostile = create_card(json!({
        "blocks": [
            {"type": "custom_widget_v99", "data": {"summary": "Hello \u{202e}spoof\u{0000}world\r\nnext"}},
            {"type": "unknown_raw", "data": {"alpha": 1, "beta": "two"}}
        ],
        "actions": [
            {"id": "ack", "label": "Confirm \u{202e}evil"}
        ]
    }));
    let texts = components_of(&hostile, "Text");
    assert!(
        texts.iter().any(|t| {
            t.get("text")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("Hello spoofworld") && !s.contains('\u{202e}'))
        }),
        "unknown block must degrade to sanitized Text without bidi or NUL"
    );

    // Maximum allowed blocks (32) + maximum allowed actions (16): must stay <= 32 components.
    let many_blocks: Vec<Value> = (0..MAX_BLOCKS)
        .map(|i| json!({"type": "callout", "data": {"tone": "info", "title": format!("Item {i}"), "message": format!("Body {i}")}}))
        .collect();
    let many_actions: Vec<Value> = (0..MAX_ACTIONS)
        .map(|i| json!({"id": format!("act_{i}"), "label": format!("Action {i}")}))
        .collect();
    let max_card = create_card(json!({
        "fallback_text": "Dense card",
        "blocks": many_blocks,
        "actions": many_actions
    }));
    assert!(
        max_card.components.len() <= MAX_COMPONENTS,
        "32 blocks + 16 actions must still respect MAX_COMPONENTS=32"
    );
    assert!(
        !components_of(&max_card, "Button").is_empty(),
        "dense card must preserve action buttons"
    );

    // Oversized blocks exceeding MAX_STATE_BYTES (16 KiB) must gracefully degrade to valid compact snapshot.
    let huge_text = "x".repeat(2500);
    let huge_blocks: Vec<Value> = (0..12)
        .map(|i| json!({"type": "text", "data": {"text": format!("Block {i}: {huge_text}")}}))
        .collect();
    let degraded = create_card(json!({
        "fallback_text": "Compact fallback summary",
        "blocks": huge_blocks,
        "actions": [{"id": "ok", "label": "OK"}]
    }));
    assert_eq!(
        degraded.fallback_text, "Compact fallback summary",
        "oversized card must degrade cleanly with fallback text intact"
    );
    assert_eq!(components_of(&degraded, "Button").len(), 1, "degraded card keeps actions");

    // Over-limit blocks (> 32) or actions (> 16) are refused by stage().
    let too_many_blocks = vec![json!({"type": "text", "data": {"text": "x"}}); MAX_BLOCKS + 1];
    assert!(
        stage(
            "reply.surface",
            &json!({"surface_id": "c1", "turn_id": "t1", "op": "create", "blocks": too_many_blocks})
        )
        .is_none(),
        "more than MAX_BLOCKS must be rejected"
    );
    let too_many_actions: Vec<Value> =
        (0..=MAX_ACTIONS).map(|i| json!({"id": format!("a{i}")})).collect();
    assert!(
        stage(
            "reply.surface",
            &json!({"surface_id": "c1", "turn_id": "t1", "op": "create", "actions": too_many_actions})
        )
        .is_none(),
        "more than MAX_ACTIONS must be rejected"
    );
}
