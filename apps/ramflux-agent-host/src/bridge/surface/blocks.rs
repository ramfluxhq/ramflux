// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Maps PRX `reply.surface` blocks and actions into valid `rf-card` catalog `1.0` components.

use ramflux_protocol::{
    CATALOG_ID, MAX_COMPONENTS, MAX_CONTEXT_ENTRIES, MAX_DELTA_BYTES, MAX_SAFE_JSON_INTEGER,
    SurfaceSnapshot, text_safety, validate_identifier, validate_url,
};
use serde_json::{Map, Number, Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;

const MAX_TEXT_BYTES: usize = 3072;
const MAX_LABEL_BYTES: usize = 160;
const MAX_CELL_BYTES: usize = 256;
const MAX_FALLBACK_BYTES: usize = 1024;
const MAX_TABLE_COLUMNS: usize = 6;
const MAX_TABLE_ROWS: usize = 16;
const MAX_CHART_SERIES: usize = 6;
const MAX_CHART_POINTS: usize = 32;
const MAX_CHART_SCALE: i64 = 1_000_000;
const MAX_TASK_STEPS: usize = 16;
const MAX_CHOICE_OPTIONS: usize = 16;
const MAX_TABS: usize = 6;
const MAX_LIST_CHILDREN: usize = 6;
const MAX_PRX_SURFACE_ID_BYTES: usize = 1024;
const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Parsed action declaration from `params["actions"]`.
struct ActionSpec {
    id: Option<String>,
    label: String,
    variant: Option<&'static str>,
    user_message: Option<String>,
    open_url: Option<String>,
    extra_context: Map<String, Value>,
}

/// View over a PRX block that checks nested `data` first, then outer block properties.
struct BlockView<'a> {
    outer: &'a Map<String, Value>,
    data: Option<&'a Map<String, Value>>,
}

impl<'a> BlockView<'a> {
    fn new(value: &'a Value) -> Option<Self> {
        let outer = value.as_object()?;
        let data = outer.get("data").and_then(Value::as_object);
        Some(Self { outer, data })
    }

    fn kind(&self) -> Option<&'a str> {
        self.outer
            .get("type")
            .or_else(|| self.outer.get("kind"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|kind| !kind.is_empty())
    }

    fn get(&self, key: &str) -> Option<&'a Value> {
        self.data.and_then(|map| map.get(key)).or_else(|| self.outer.get(key))
    }

    fn str_any(&self, keys: &[&str]) -> Option<&'a str> {
        keys.iter().find_map(|key| self.get(key).and_then(Value::as_str))
    }

    fn bool_any(&self, keys: &[&str]) -> Option<bool> {
        keys.iter().find_map(|key| self.get(key).and_then(Value::as_bool))
    }

    fn array_any(&self, keys: &[&str]) -> Option<&'a [Value]> {
        keys.iter().find_map(|key| self.get(key).and_then(Value::as_array).map(Vec::as_slice))
    }
}

/// Builds a strictly bounded `rf-card` catalog `1.0` snapshot from PRX `reply.surface` params.
pub(super) fn build_rich_snapshot(
    raw_id: &str,
    safe_surface_id: &str,
    fallback: String,
    blocks: &[Value],
    actions: &[Value],
) -> SurfaceSnapshot {
    let parsed_actions = parse_actions(actions);
    // Reserve 1 component for root, at least 1 for body content, and 2 per emitted button.
    let max_emitted_actions = parsed_actions.len().min((MAX_COMPONENTS.saturating_sub(2)) / 2);
    let action_slots = max_emitted_actions.saturating_mul(2);
    let mut builder = SurfaceBuilder::new(raw_id, &fallback, 1 + action_slots);

    let total_blocks = blocks.len();
    for (index, block) in blocks.iter().enumerate() {
        builder.add_block(index, index + 1 < total_blocks, block);
    }
    builder.flush_overflow();

    if builder.root_children.is_empty() {
        builder.add_reply_text(&fallback);
    }

    builder.add_actions(parsed_actions.get(..max_emitted_actions).unwrap_or(&[]));
    builder.finish(safe_surface_id, fallback)
}

/// Builds the compact `/reply` + actions snapshot used when `blocks` is absent/empty or as a
/// budget-overflow degradation target.
pub(super) fn build_compact_snapshot(
    raw_id: &str,
    safe_surface_id: &str,
    fallback: String,
    actions: &[Value],
) -> SurfaceSnapshot {
    let parsed_actions = parse_actions(actions);
    let max_emitted_actions = parsed_actions.len().min((MAX_COMPONENTS.saturating_sub(2)) / 2);
    let mut builder = SurfaceBuilder::new(raw_id, &fallback, 1 + max_emitted_actions * 2);
    builder.add_reply_text(&fallback);
    builder.add_actions(parsed_actions.get(..max_emitted_actions).unwrap_or(&[]));
    builder.finish(safe_surface_id, fallback)
}

/// Extracts readable fallback text from a slice of PRX blocks when `fallback_text` is absent.
pub(super) fn extract_block_fallback(blocks: &[Value]) -> Option<String> {
    let mut parts = Vec::new();
    let mut total = 0_usize;
    for block in blocks {
        let Some(view) = BlockView::new(block) else { continue };
        let piece = view
            .str_any(&["text", "markdown", "message", "title", "label", "content", "body", "code"])
            .map(|text| sanitize_text(text, MAX_FALLBACK_BYTES))
            .filter(|text| !text.trim().is_empty());
        if let Some(piece) = piece {
            let add_len = piece.len().saturating_add(usize::from(!parts.is_empty()));
            if total.saturating_add(add_len) > MAX_FALLBACK_BYTES {
                if parts.is_empty() {
                    parts.push(truncate_utf8(&piece, MAX_FALLBACK_BYTES).to_owned());
                }
                break;
            }
            total = total.saturating_add(add_len);
            parts.push(piece);
            if parts.len() >= 3 {
                break;
            }
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join("\n");
    text_safety::free_text_is_safe(&joined).then_some(joined)
}

/// Sanitizes arbitrary untrusted text so it always satisfies `text_safety::free_text_is_safe`.
pub(super) fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n").replace('\t', "  ");
    let mut out = String::with_capacity(normalized.len().min(max_bytes));
    let mut buf = [0_u8; 4];
    for ch in normalized.chars() {
        let s = ch.encode_utf8(&mut buf);
        if !text_safety::free_text_is_safe(s) {
            continue;
        }
        if out.len().saturating_add(s.len()) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let collapsed = raw.replace(['\r', '\n', '\t'], " ");
    sanitize_text(collapsed.trim(), max_bytes)
}

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

struct SurfaceBuilder {
    components: Vec<Value>,
    root_children: Vec<String>,
    data_model: Map<String, Value>,
    input_bindings: Vec<(String, String)>,
    used_input_keys: BTreeSet<String>,
    next_id: usize,
    reserved_components: usize,
    reply_bound: bool,
    overflow_lines: Vec<String>,
}

impl SurfaceBuilder {
    fn new(raw_id: &str, fallback: &str, reserved_components: usize) -> Self {
        let mut data_model = Map::new();
        data_model.insert("reply".into(), Value::String(fallback.to_owned()));
        if !raw_id.is_empty() && raw_id.len() <= MAX_PRX_SURFACE_ID_BYTES {
            data_model.insert("prx_surface_id".into(), Value::String(raw_id.to_owned()));
        }
        let mut used_input_keys = BTreeSet::new();
        used_input_keys.insert("reply".into());
        used_input_keys.insert("prx_surface_id".into());
        used_input_keys.insert("decision".into());
        Self {
            components: Vec::new(),
            root_children: Vec::new(),
            data_model,
            input_bindings: Vec::new(),
            used_input_keys,
            next_id: 0,
            reserved_components,
            reply_bound: false,
            overflow_lines: Vec::new(),
        }
    }

    fn remaining_budget(&self) -> usize {
        MAX_COMPONENTS
            .saturating_sub(self.components.len().saturating_add(self.reserved_components))
    }

    /// Components available for a new block while keeping 1 slot free for an overflow summary
    /// if overflow lines have already started accumulating.
    fn block_budget(&self) -> usize {
        let overflow_reserve = usize::from(!self.overflow_lines.is_empty());
        self.remaining_budget().saturating_sub(overflow_reserve)
    }

    fn fresh_id(&mut self) -> String {
        let id = format!("b{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn push_component(&mut self, component: Value) {
        self.components.push(component);
    }

    fn push_root_component(&mut self, id: String, component: Value) {
        self.root_children.push(id);
        self.components.push(component);
    }

    fn add_reply_text(&mut self, text: &str) {
        self.data_model.insert("reply".into(), Value::String(text.to_owned()));
        self.reply_bound = true;
        self.push_root_component(
            "reply".into(),
            json!({"id": "reply", "component": "Text", "text": {"@path": "/reply"}}),
        );
    }

    fn push_text_root(&mut self, text: String, variant: Option<&str>) {
        if text.trim().is_empty() {
            return;
        }
        if self.block_budget() < 1 {
            self.overflow_lines.push(text);
            return;
        }
        let id = self.fresh_id();
        let mut obj = Map::new();
        obj.insert("id".into(), Value::String(id.clone()));
        obj.insert("component".into(), Value::String("Text".into()));
        obj.insert("text".into(), Value::String(text));
        if let Some(v) = variant {
            obj.insert("variant".into(), Value::String(v.into()));
        }
        self.push_root_component(id, Value::Object(obj));
    }

    fn add_overflow_or_text(&mut self, text: String) {
        if text.trim().is_empty() {
            return;
        }
        if self.block_budget() >= 2 {
            self.push_text_root(text, None);
        } else {
            self.overflow_lines.push(text);
        }
    }

    fn flush_overflow(&mut self) {
        if self.overflow_lines.is_empty() {
            return;
        }
        let joined = truncate_utf8(&self.overflow_lines.join("\n\n"), MAX_TEXT_BYTES).to_owned();
        if joined.trim().is_empty() {
            return;
        }
        if self.remaining_budget() >= 1 {
            let id = self.fresh_id();
            self.push_root_component(
                id.clone(),
                json!({"id": id, "component": "Text", "text": joined}),
            );
        }
    }

    fn alloc_input_key(&mut self, candidate: Option<&str>, index: usize) -> String {
        let base = candidate
            .map(sanitize_identifier_base)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("field_{index}"));
        if validate_identifier(&base).is_ok() && self.used_input_keys.insert(base.clone()) {
            return base;
        }
        for suffix in 0..1000_usize {
            let candidate_id = format!("{}_{suffix}", truncate_utf8(&base, 56));
            if validate_identifier(&candidate_id).is_ok()
                && self.used_input_keys.insert(candidate_id.clone())
            {
                return candidate_id;
            }
        }
        let fallback = format!("f_{index}_{}", self.next_id);
        self.used_input_keys.insert(fallback.clone());
        fallback
    }

    fn add_block(&mut self, index: usize, has_more: bool, block: &Value) {
        let Some(view) = BlockView::new(block) else {
            if let Some(text) = block.as_str() {
                let clean = sanitize_text(text, MAX_TEXT_BYTES);
                self.add_overflow_or_text(clean);
            }
            return;
        };
        let kind = view.kind().unwrap_or("text").to_ascii_lowercase();
        let min_needed = 1 + usize::from(has_more);
        if self.block_budget() < min_needed
            && !matches!(kind.as_str(), "divider" | "separator" | "hr")
        {
            let summary = summarize_block(&kind, &view, block);
            if !summary.trim().is_empty() {
                self.overflow_lines.push(summary);
            }
            return;
        }
        // Keep 1 slot free for trailing overflow whenever more blocks follow.
        let extra_reserve = usize::from(has_more);
        self.reserved_components = self.reserved_components.saturating_add(extra_reserve);
        self.dispatch_block(index, &kind, &view, block);
        self.reserved_components = self.reserved_components.saturating_sub(extra_reserve);
    }

    fn dispatch_block(&mut self, index: usize, kind: &str, view: &BlockView<'_>, block: &Value) {
        match kind {
            "text" | "markdown" | "md" | "paragraph" | "p" | "caption" | "subtext" | "footnote" => {
                self.map_text(kind, view);
            }
            "heading" | "header" | "title" | "section_title" => self.map_heading(view),
            "code" | "code_block" | "codeblock" | "pre" => self.map_code(view),
            "callout" | "alert" | "notice" | "banner" | "quote" | "info" | "warning" => {
                self.map_callout(kind, view);
            }
            "divider" | "separator" | "hr" => self.map_divider(view),
            "key_value" | "kv" | "keyvalue" | "metadata" | "facts" | "properties"
            | "definition_list" => self.map_key_value(view),
            "list" | "bullet_list" | "ordered_list" | "bullets" | "items" => {
                self.map_list(kind, view);
            }
            "table" | "data_table" | "grid" => self.map_table(view),
            "chart" | "graph" | "plot" | "sparkline" => self.map_chart(kind, view),
            "task" | "tasks" | "steps" | "step_list" | "plan" | "workflow" | "timeline"
            | "progress" => self.map_task(index, kind, view),
            "checklist" => self.map_checklist(index, view),
            "choice" | "choices" | "choice_picker" | "choicepicker" | "select" | "multi_select"
            | "multiselect" | "radio" | "radio_group" | "picker" => {
                self.map_choice(index, kind, view);
            }
            "input" | "text_field" | "textfield" | "field" | "text_input" | "textarea"
            | "text_area" | "number_input" => self.map_text_field(index, kind, view),
            "toggle" | "checkbox" | "check_box" | "switch" | "boolean" => {
                self.map_checkbox(index, kind, view);
            }
            "slider" | "range" => self.map_slider(index, view),
            "date" | "time" | "datetime" | "date_time" | "date_input" | "date_time_input"
            | "datetime_input" => self.map_date_time(index, kind, view),
            "metric" | "metrics" | "kpi" | "stat" | "stats" => self.map_metric(view),
            "status" | "badge" | "badges" | "pill" | "tag" | "tags" => self.map_status(view),
            "tabs" => self.map_tabs(view),
            "image" | "img" => self.map_image(view),
            "link" | "button" => self.map_inline_action(view),
            _ => {
                let summary = summarize_block(kind, view, block);
                self.add_overflow_or_text(summary);
            }
        }
    }

    fn map_text(&mut self, kind: &str, view: &BlockView<'_>) {
        let Some(raw) = view.str_any(&["text", "markdown", "content", "body", "value"]) else {
            return;
        };
        let text = sanitize_text(raw, MAX_TEXT_BYTES);
        if text.trim().is_empty() {
            return;
        }
        let is_caption = matches!(kind, "caption" | "subtext" | "footnote")
            || matches!(
                view.str_any(&["variant", "style"]).map(str::to_ascii_lowercase).as_deref(),
                Some("caption" | "muted" | "subtext" | "footnote")
            );
        if !is_caption && !self.reply_bound && self.block_budget() >= 1 {
            self.add_reply_text(&text);
            return;
        }
        self.push_text_root(text, is_caption.then_some("caption"));
    }

    fn map_heading(&mut self, view: &BlockView<'_>) {
        let Some(raw) = view.str_any(&["text", "title", "label", "content", "value"]) else {
            return;
        };
        let title = sanitize_single_line(raw, MAX_LABEL_BYTES * 2);
        if title.is_empty() {
            return;
        }
        let level = view.get("level").and_then(Value::as_u64).unwrap_or(2).clamp(1, 6);
        let hashes = match level {
            1 => "#",
            2 => "##",
            3 => "###",
            4 => "####",
            5 => "#####",
            _ => "######",
        };
        let heading = format!("{hashes} {title}");
        let subtitle = view
            .str_any(&["subtitle", "description", "caption"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES * 2))
            .filter(|s| !s.is_empty());
        if let Some(sub) = subtitle {
            if self.block_budget() >= 2 {
                self.push_text_root(heading, None);
                self.push_text_root(sub, Some("caption"));
            } else {
                self.push_text_root(format!("{heading}\n{sub}"), None);
            }
        } else {
            self.push_text_root(heading, None);
        }
    }

    fn map_code(&mut self, view: &BlockView<'_>) {
        let Some(raw) = view.str_any(&["code", "text", "content", "value"]) else {
            return;
        };
        let code = sanitize_text(raw, MAX_TEXT_BYTES.saturating_sub(64));
        if code.trim().is_empty() {
            return;
        }
        let lang = view.str_any(&["language", "lang"]).map_or_default(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '#'))
                .take(24)
                .collect::<String>()
        });
        let fence = if code.contains("```") { "````" } else { "```" };
        let title = view
            .str_any(&["title", "filename", "path", "label"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty());
        let formatted = match title {
            Some(name) => format!("**{name}**\n{fence}{lang}\n{code}\n{fence}"),
            None => format!("{fence}{lang}\n{code}\n{fence}"),
        };
        if self.block_budget() >= 2 {
            let text_id = self.fresh_id();
            let card_id = self.fresh_id();
            self.push_component(json!({"id": text_id, "component": "Text", "text": formatted}));
            self.push_root_component(
                card_id.clone(),
                json!({"id": card_id, "component": "Card", "child": text_id}),
            );
        } else {
            self.push_text_root(formatted, None);
        }
    }

    fn map_callout(&mut self, kind: &str, view: &BlockView<'_>) {
        let title = view
            .str_any(&["title", "heading", "label"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty());
        let body = view
            .str_any(&["text", "message", "body", "content", "description", "value"])
            .map(|s| sanitize_text(s, MAX_TEXT_BYTES))
            .filter(|s| !s.trim().is_empty());
        let combined = match (title, body) {
            (Some(t), Some(b)) => format!("**{t}**\n{b}"),
            (Some(t), None) => format!("**{t}**"),
            (None, Some(b)) => b,
            (None, None) => return,
        };
        let tone = view.str_any(&["tone", "severity", "variant", "level"]).unwrap_or(kind);
        let icon = tone_icon(tone);
        if self.block_budget() >= 4 {
            let icon_id = self.fresh_id();
            let text_id = self.fresh_id();
            let row_id = self.fresh_id();
            let card_id = self.fresh_id();
            self.push_component(json!({"id": icon_id, "component": "Icon", "name": icon}));
            self.push_component(json!({"id": text_id, "component": "Text", "text": combined}));
            self.push_component(json!({
                "id": row_id,
                "component": "Row",
                "align": "start",
                "children": [icon_id, text_id]
            }));
            self.push_root_component(
                card_id.clone(),
                json!({"id": card_id, "component": "Card", "child": row_id}),
            );
        } else if self.block_budget() >= 2 {
            let text_id = self.fresh_id();
            let card_id = self.fresh_id();
            self.push_component(json!({"id": text_id, "component": "Text", "text": combined}));
            self.push_root_component(
                card_id.clone(),
                json!({"id": card_id, "component": "Card", "child": text_id}),
            );
        } else {
            self.push_text_root(combined, None);
        }
    }

    fn map_divider(&mut self, view: &BlockView<'_>) {
        if self.block_budget() < 1 {
            return;
        }
        let axis = match view.str_any(&["axis", "orientation"]).map(str::to_ascii_lowercase) {
            Some(a) if a == "vertical" => "vertical",
            _ => "horizontal",
        };
        let id = self.fresh_id();
        self.push_root_component(
            id.clone(),
            json!({"id": id, "component": "Divider", "axis": axis}),
        );
    }

    fn map_key_value(&mut self, view: &BlockView<'_>) {
        let mut pairs: Vec<(String, Value)> = Vec::new();
        if let Some(items) = view.array_any(&["items", "entries", "pairs", "fields"]) {
            for item in items {
                if let Some(obj) = item.as_object() {
                    let key = obj
                        .get("key")
                        .or_else(|| obj.get("label"))
                        .or_else(|| obj.get("name"))
                        .and_then(Value::as_str)
                        .map_or_default(|s| sanitize_single_line(s, MAX_LABEL_BYTES));
                    let val = obj
                        .get("value")
                        .or_else(|| obj.get("text"))
                        .map_or_else(|| Value::String(String::new()), sanitize_table_cell);
                    if !key.is_empty() {
                        pairs.push((key, val));
                    }
                }
            }
        } else if let Some(map) =
            view.get("values").or_else(|| view.get("map")).and_then(Value::as_object)
        {
            for (k, v) in map {
                let key = sanitize_single_line(k, MAX_LABEL_BYTES);
                if !key.is_empty() {
                    pairs.push((key, sanitize_table_cell(v)));
                }
            }
        } else if let Some(key) = view.str_any(&["key", "label", "name"]) {
            let clean_key = sanitize_single_line(key, MAX_LABEL_BYTES);
            let val = view
                .get("value")
                .or_else(|| view.get("text"))
                .map_or_else(|| Value::String(String::new()), sanitize_table_cell);
            if !clean_key.is_empty() {
                pairs.push((clean_key, val));
            }
        }
        if pairs.is_empty() {
            if let Some(title) = view.str_any(&["title", "text"]) {
                self.push_text_root(sanitize_text(title, MAX_TEXT_BYTES), None);
            }
            return;
        }
        let key_header = view
            .str_any(&["key_label", "keyLabel", "title"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Field".into());
        let val_header = view
            .str_any(&["value_label", "valueLabel"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Value".into());
        let mut rows = Vec::new();
        let overflow = pairs.len().saturating_sub(MAX_TABLE_ROWS);
        let limit = if overflow > 0 { MAX_TABLE_ROWS.saturating_sub(1) } else { MAX_TABLE_ROWS };
        for (idx, (k, v)) in pairs.into_iter().take(limit).enumerate() {
            rows.push(json!({"key": format!("r{idx}"), "cells": [k, v]}));
        }
        if overflow > 0 {
            rows.push(json!({"key": "r_more", "cells": ["...", format!("+{overflow} more")]}));
        }
        let id = self.fresh_id();
        self.push_root_component(
            id.clone(),
            json!({
                "id": id,
                "component": "Table",
                "columns": [
                    {"key": "key", "label": key_header, "align": "start"},
                    {"key": "value", "label": val_header, "align": "start"}
                ],
                "rows": rows
            }),
        );
    }

    fn map_list(&mut self, kind: &str, view: &BlockView<'_>) {
        let Some(items) = view.array_any(&["items", "entries", "values"]) else {
            if let Some(text) = view.str_any(&["text", "title"]) {
                self.push_text_root(sanitize_text(text, MAX_TEXT_BYTES), None);
            }
            return;
        };
        let ordered =
            kind == "ordered_list" || view.bool_any(&["ordered", "numbered"]).unwrap_or(false);
        let rendered: Vec<String> = items
            .iter()
            .filter_map(|item| {
                if let Some(s) = item.as_str() {
                    let clean = sanitize_single_line(s, MAX_CELL_BYTES * 2);
                    return (!clean.is_empty()).then_some(clean);
                }
                let obj = item.as_object()?;
                let primary = obj
                    .get("text")
                    .or_else(|| obj.get("label"))
                    .or_else(|| obj.get("title"))
                    .and_then(Value::as_str)
                    .map(|s| sanitize_single_line(s, MAX_CELL_BYTES * 2))?;
                if primary.is_empty() {
                    return None;
                }
                let detail = obj
                    .get("detail")
                    .or_else(|| obj.get("description"))
                    .or_else(|| obj.get("value"))
                    .and_then(Value::as_str)
                    .map(|s| sanitize_single_line(s, MAX_CELL_BYTES))
                    .filter(|s| !s.is_empty());
                Some(match detail {
                    Some(d) => format!("{primary} — {d}"),
                    None => primary,
                })
            })
            .collect();
        if rendered.is_empty() {
            return;
        }
        let title = view
            .str_any(&["title", "label"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty());
        let direction = match view.str_any(&["direction"]).map(str::to_ascii_lowercase) {
            Some(d) if d == "horizontal" => "horizontal",
            _ => "vertical",
        };
        let needed = rendered.len().saturating_add(1).saturating_add(usize::from(title.is_some()));
        if !ordered && rendered.len() <= MAX_LIST_CHILDREN && self.block_budget() >= needed + 2 {
            if let Some(heading) = title {
                self.push_text_root(format!("**{heading}**"), None);
            }
            let mut child_ids = Vec::with_capacity(rendered.len());
            for item_text in rendered {
                let cid = self.fresh_id();
                self.push_component(json!({"id": cid, "component": "Text", "text": item_text}));
                child_ids.push(cid);
            }
            let list_id = self.fresh_id();
            self.push_root_component(
                list_id.clone(),
                json!({
                    "id": list_id,
                    "component": "List",
                    "direction": direction,
                    "children": child_ids
                }),
            );
            return;
        }
        let mut md = String::new();
        if let Some(heading) = title {
            let _ = writeln!(md, "**{heading}**");
        }
        for (idx, item) in rendered.iter().enumerate() {
            if ordered {
                let _ = writeln!(md, "{}. {item}", idx.saturating_add(1));
            } else {
                let _ = writeln!(md, "- {item}");
            }
        }
        let clean = truncate_utf8(md.trim_end(), MAX_TEXT_BYTES).to_owned();
        self.push_text_root(clean, None);
    }

    fn map_table(&mut self, view: &BlockView<'_>) {
        let mut columns = parse_table_columns(view);
        let raw_rows = view.array_any(&["rows", "data", "records"]).unwrap_or(&[]);
        if columns.is_empty()
            && let Some(first_map) = raw_rows.first().and_then(Value::as_object)
        {
            for key in first_map.keys().take(MAX_TABLE_COLUMNS) {
                let clean = sanitize_single_line(key, MAX_LABEL_BYTES);
                if !clean.is_empty() {
                    columns.push(TableColumn { key: clean.clone(), label: clean, align: None });
                }
            }
        }
        if columns.is_empty() {
            if let Some(title) = view.str_any(&["title", "caption", "text"]) {
                self.push_text_root(sanitize_text(title, MAX_TEXT_BYTES), None);
            }
            return;
        }
        let col_count = columns.len();
        let mut seen_row_keys = BTreeSet::new();
        let mut rows = Vec::new();
        for (idx, row) in raw_rows.iter().take(MAX_TABLE_ROWS).enumerate() {
            let (raw_key, cells) = extract_table_row(row, &columns);
            let mut key = raw_key
                .map(|k| sanitize_single_line(k, 64))
                .filter(|k| !k.is_empty())
                .unwrap_or_else(|| format!("r{idx}"));
            if !seen_row_keys.insert(key.clone()) {
                key = format!("r{idx}_{}", seen_row_keys.len());
                seen_row_keys.insert(key.clone());
            }
            let mut rectangular = Vec::with_capacity(col_count);
            for cell in cells.into_iter().take(col_count) {
                rectangular.push(sanitize_table_cell(&cell));
            }
            while rectangular.len() < col_count {
                rectangular.push(Value::String(String::new()));
            }
            rows.push(json!({"key": key, "cells": rectangular}));
        }
        if let Some(title) = view
            .str_any(&["title", "caption"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            && self.block_budget() >= 2
        {
            self.push_text_root(format!("**{title}**"), None);
        }
        let col_values: Vec<Value> = columns
            .into_iter()
            .map(|col| {
                let mut map = Map::new();
                map.insert("key".into(), Value::String(col.key));
                map.insert("label".into(), Value::String(col.label));
                if let Some(align) = col.align {
                    map.insert("align".into(), Value::String(align.into()));
                }
                Value::Object(map)
            })
            .collect();
        let id = self.fresh_id();
        self.push_root_component(
            id.clone(),
            json!({
                "id": id,
                "component": "Table",
                "columns": col_values,
                "rows": rows
            }),
        );
    }

    fn map_chart(&mut self, block_kind: &str, view: &BlockView<'_>) {
        let mut chart_kind = match view
            .str_any(&["kind", "chart_type", "chartType", "style"])
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("line" | "area" | "sparkline") => "line",
            Some("bar" | "column" | "histogram") => "bar",
            Some("pie") => "pie",
            Some("donut" | "doughnut") => "donut",
            _ if block_kind == "sparkline" => "line",
            _ => "bar",
        };
        let unit = view.str_any(&["unit", "units"]).map_or_default(|s| sanitize_single_line(s, 32));
        let explicit_scale = view.get("scale").and_then(json_i64);
        let raw_series = extract_raw_chart_series(view);
        if raw_series.is_empty() {
            if let Some(title) = view.str_any(&["title", "label", "text"]) {
                self.push_text_root(sanitize_text(title, MAX_TEXT_BYTES), None);
            }
            return;
        }
        let needs_fraction_scale = explicit_scale.is_none()
            && raw_series
                .iter()
                .flat_map(|s| s.points.iter())
                .any(|(_, num)| num.as_i64().is_none() && num.as_u64().is_none());
        let scale = explicit_scale
            .unwrap_or(if needs_fraction_scale { 100 } else { 1 })
            .clamp(1, MAX_CHART_SCALE);

        let mut built_series = Vec::new();
        let mut has_negative = false;
        let max_series = if matches!(chart_kind, "pie" | "donut") { 1 } else { MAX_CHART_SERIES };
        for (idx, series) in raw_series.into_iter().take(max_series).enumerate() {
            let mut points = Vec::new();
            for (p_idx, (label, num)) in
                series.points.into_iter().take(MAX_CHART_POINTS).enumerate()
            {
                let value = parse_scaled_int(&num, scale).unwrap_or(0);
                if value < 0 {
                    has_negative = true;
                }
                let clean_label = sanitize_single_line(&label, 64);
                let final_label =
                    if clean_label.is_empty() { format!("{}", p_idx + 1) } else { clean_label };
                points.push(json!({"label": final_label, "value": value}));
            }
            let sid = sanitize_single_line(&series.id, 64);
            let slabel = sanitize_single_line(&series.label, MAX_LABEL_BYTES);
            let mut s_obj = Map::new();
            s_obj.insert(
                "id".into(),
                Value::String(if sid.is_empty() { format!("s{idx}") } else { sid }),
            );
            s_obj.insert(
                "label".into(),
                Value::String(if slabel.is_empty() {
                    format!("Series {}", idx + 1)
                } else {
                    slabel
                }),
            );
            if let Some(tone) = series.tone
                && (1..=6).contains(&tone)
            {
                s_obj.insert("tone".into(), Value::Number(tone.into()));
            }
            s_obj.insert("points".into(), Value::Array(points));
            built_series.push(Value::Object(s_obj));
        }
        if matches!(chart_kind, "pie" | "donut") && has_negative {
            // rf-card forbids negative values in pie/donut charts; degrade kind to bar cleanly.
            chart_kind = "bar";
        }
        if let Some(title) = view
            .str_any(&["title", "label"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            && self.block_budget() >= 2
        {
            self.push_text_root(format!("**{title}**"), None);
        }
        let id = self.fresh_id();
        self.push_root_component(
            id.clone(),
            json!({
                "id": id,
                "component": "Chart",
                "kind": chart_kind,
                "unit": unit,
                "scale": scale,
                "series": built_series
            }),
        );
    }

    fn map_task(&mut self, index: usize, kind: &str, view: &BlockView<'_>) {
        let default_title = if kind == "progress" { "Progress" } else { "Task" };
        let title = view
            .str_any(&["title", "label", "name", "text"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_title.into());
        let task_ref = view
            .str_any(&["taskRef", "task_ref", "task_id", "id"])
            .map(|s| sanitize_single_line(s, 128))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("task-{index}"));
        let requester = view
            .str_any(&["requester", "from"])
            .map(|s| sanitize_single_line(s, 128))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "User".into());
        let owner = view
            .str_any(&["owner", "assignee", "agent"])
            .map(|s| sanitize_single_line(s, 128))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Agent".into());

        let mut steps = Vec::new();
        let mut completed_steps = 0_usize;
        if let Some(raw_steps) = view.array_any(&["steps", "items", "tasks", "phases"]) {
            for (s_idx, step) in raw_steps.iter().take(MAX_TASK_STEPS).enumerate() {
                if let Some(parsed) = parse_task_step(s_idx, step) {
                    if parsed.get("status").and_then(Value::as_str) == Some("completed") {
                        completed_steps = completed_steps.saturating_add(1);
                    }
                    steps.push(parsed);
                }
            }
        }
        let progress = extract_progress(view, steps.len(), completed_steps);
        let status = view.str_any(&["status", "state"]).map_or_else(
            || match progress {
                Some(100) => "completed",
                Some(1..=99) => "running",
                _ => "pending",
            },
            normalize_task_status,
        );
        let id = self.fresh_id();
        let mut obj = Map::new();
        obj.insert("id".into(), Value::String(id.clone()));
        obj.insert("component".into(), Value::String("Task".into()));
        obj.insert("title".into(), Value::String(title));
        obj.insert("taskRef".into(), Value::String(task_ref));
        obj.insert("requester".into(), Value::String(requester));
        obj.insert("owner".into(), Value::String(owner));
        obj.insert("status".into(), Value::String(status.into()));
        if let Some(pct) = progress {
            obj.insert("progress".into(), Value::Number(pct.into()));
        }
        obj.insert("steps".into(), Value::Array(steps));
        self.push_root_component(id, Value::Object(obj));
    }

    fn map_checklist(&mut self, index: usize, view: &BlockView<'_>) {
        let interactive = view.bool_any(&["interactive", "selectable"]).unwrap_or(false)
            || view.str_any(&["name", "field"]).is_some();
        if interactive {
            self.map_choice(index, "multi_select", view);
        } else {
            self.map_task(index, "checklist", view);
        }
    }

    fn map_choice(&mut self, index: usize, kind: &str, view: &BlockView<'_>) {
        let Some(raw_options) = view.array_any(&["options", "choices", "items"]) else {
            if let Some(text) = view.str_any(&["label", "title", "text"]) {
                self.push_text_root(sanitize_text(text, MAX_TEXT_BYTES), None);
            }
            return;
        };
        let (options, seen_values, checked_values) = parse_choice_options(raw_options);
        if options.is_empty() {
            if let Some(text) = view.str_any(&["label", "title", "text"]) {
                self.push_text_root(sanitize_text(text, MAX_TEXT_BYTES), None);
            }
            return;
        }
        let multi = matches!(kind, "multi_select" | "multiselect")
            || view.bool_any(&["multiple", "multi"]).unwrap_or(false)
            || matches!(
                view.str_any(&["variant", "selection"]).map(str::to_ascii_lowercase).as_deref(),
                Some("multipleselection" | "multiple" | "multi")
            );
        let variant = if multi { "multipleSelection" } else { "mutuallyExclusive" };
        let display_style = match view
            .str_any(&["displayStyle", "display_style", "style"])
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("chips" | "pills" | "tags") => "chips",
            _ => "checkbox",
        };
        let initial = select_initial_choices(view, &seen_values, checked_values, multi);

        let field_key = self.alloc_input_key(view.str_any(&["name", "field", "key", "id"]), index);
        let pointer = format!("/{field_key}");
        self.data_model.insert(field_key.clone(), Value::Array(initial));
        self.input_bindings.push((field_key, pointer.clone()));

        let id = self.fresh_id();
        let mut obj = Map::new();
        obj.insert("id".into(), Value::String(id.clone()));
        obj.insert("component".into(), Value::String("ChoicePicker".into()));
        if let Some(label) = view
            .str_any(&["label", "title", "prompt"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
        {
            obj.insert("label".into(), Value::String(label));
        }
        obj.insert("variant".into(), Value::String(variant.into()));
        obj.insert("displayStyle".into(), Value::String(display_style.into()));
        if view.bool_any(&["filterable", "searchable"]).unwrap_or(false) {
            obj.insert("filterable".into(), Value::Bool(true));
        }
        obj.insert("options".into(), Value::Array(options));
        obj.insert("value".into(), json!({"@path": pointer}));
        self.push_root_component(id, Value::Object(obj));
    }

    fn map_text_field(&mut self, index: usize, kind: &str, view: &BlockView<'_>) {
        let field_key = self.alloc_input_key(view.str_any(&["name", "field", "key", "id"]), index);
        let label = view
            .str_any(&["label", "title", "prompt"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| field_key.clone());
        let initial =
            view.get("value").or_else(|| view.get("default")).map_or_default(|v| match v {
                Value::String(s) => sanitize_text(s, MAX_DELTA_BYTES),
                Value::Number(n) => sanitize_single_line(&n.to_string(), MAX_DELTA_BYTES),
                _ => String::new(),
            });
        // rf-card rejects variant="obscured"; coerce only into supported variants.
        let variant = if matches!(kind, "textarea" | "text_area")
            || view.bool_any(&["multiline"]).unwrap_or(false)
            || matches!(
                view.str_any(&["variant", "input_type", "inputType"])
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("longtext" | "long_text" | "multiline" | "textarea")
            ) {
            "longText"
        } else if kind == "number_input"
            || matches!(
                view.str_any(&["variant", "input_type", "inputType"])
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("number" | "numeric" | "integer")
            )
        {
            "number"
        } else {
            "shortText"
        };
        let pointer = format!("/{field_key}");
        self.data_model.insert(field_key.clone(), Value::String(initial));
        self.input_bindings.push((field_key, pointer.clone()));

        let id = self.fresh_id();
        let mut obj = Map::new();
        obj.insert("id".into(), Value::String(id.clone()));
        obj.insert("component".into(), Value::String("TextField".into()));
        obj.insert("label".into(), Value::String(label));
        obj.insert("variant".into(), Value::String(variant.into()));
        if let Some(placeholder) = view
            .str_any(&["placeholder", "hint"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
        {
            obj.insert("placeholder".into(), Value::String(placeholder));
        }
        obj.insert("value".into(), json!({"@path": pointer}));
        self.push_root_component(id, Value::Object(obj));
    }

    fn map_checkbox(&mut self, index: usize, kind: &str, view: &BlockView<'_>) {
        let field_key = self.alloc_input_key(view.str_any(&["name", "field", "key", "id"]), index);
        let label = view
            .str_any(&["label", "title", "text"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| field_key.clone());
        let initial = view.bool_any(&["value", "checked", "default"]).unwrap_or(false);
        let variant = if matches!(kind, "toggle" | "switch")
            || matches!(
                view.str_any(&["variant", "style"]).map(str::to_ascii_lowercase).as_deref(),
                Some("toggle" | "switch")
            ) {
            "toggle"
        } else {
            "checkbox"
        };
        let pointer = format!("/{field_key}");
        self.data_model.insert(field_key.clone(), Value::Bool(initial));
        self.input_bindings.push((field_key, pointer.clone()));

        let id = self.fresh_id();
        self.push_root_component(
            id.clone(),
            json!({
                "id": id,
                "component": "CheckBox",
                "label": label,
                "variant": variant,
                "value": {"@path": pointer}
            }),
        );
    }

    fn map_slider(&mut self, index: usize, view: &BlockView<'_>) {
        let min = view.get("min").and_then(json_i64).unwrap_or(0);
        let max = view.get("max").and_then(json_i64).unwrap_or(100);
        if max <= min {
            if let Some(label) = view.str_any(&["label", "title", "text"]) {
                self.push_text_root(sanitize_text(label, MAX_TEXT_BYTES), None);
            }
            return;
        }
        let initial = view
            .get("value")
            .or_else(|| view.get("default"))
            .and_then(json_i64)
            .unwrap_or(min)
            .clamp(min, max);
        let field_key = self.alloc_input_key(view.str_any(&["name", "field", "key", "id"]), index);
        let pointer = format!("/{field_key}");
        self.data_model.insert(field_key.clone(), Value::Number(initial.into()));
        self.input_bindings.push((field_key, pointer.clone()));

        let id = self.fresh_id();
        let mut obj = Map::new();
        obj.insert("id".into(), Value::String(id.clone()));
        obj.insert("component".into(), Value::String("Slider".into()));
        if let Some(label) = view
            .str_any(&["label", "title"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
        {
            obj.insert("label".into(), Value::String(label));
        }
        obj.insert("min".into(), Value::Number(min.into()));
        obj.insert("max".into(), Value::Number(max.into()));
        if let Some(steps) = view.get("steps").or_else(|| view.get("step")).and_then(json_i64)
            && steps >= 1
        {
            obj.insert("steps".into(), Value::Number(steps.into()));
        }
        obj.insert("value".into(), json!({"@path": pointer}));
        self.push_root_component(id, Value::Object(obj));
    }

    fn map_date_time(&mut self, index: usize, kind: &str, view: &BlockView<'_>) {
        let mut enable_date = view.bool_any(&["enableDate", "enable_date"]).unwrap_or(matches!(
            kind,
            "date" | "datetime" | "date_time" | "date_input" | "date_time_input" | "datetime_input"
        ));
        let enable_time = view.bool_any(&["enableTime", "enable_time"]).unwrap_or(matches!(
            kind,
            "time" | "datetime" | "date_time" | "date_time_input" | "datetime_input"
        ));
        if !enable_date && !enable_time {
            enable_date = true;
        }
        let min_bound = view
            .str_any(&["min"])
            .and_then(|s| parse_schema_temporal(s, enable_date, enable_time).map(|t| (s, t)));
        let max_bound = view
            .str_any(&["max"])
            .and_then(|s| parse_schema_temporal(s, enable_date, enable_time).map(|t| (s, t)));
        let bounds_ok =
            !matches!((min_bound, max_bound), (Some((_, lo)), Some((_, hi))) if lo > hi);
        let initial = view
            .str_any(&["value", "default"])
            .filter(|s| {
                let Some(ts) = parse_temporal_value(s, enable_date, enable_time) else {
                    return false;
                };
                if !bounds_ok {
                    return true;
                }
                let above_min = min_bound.is_none_or(|(_, lo)| ts >= lo);
                let below_max = max_bound.is_none_or(|(_, hi)| ts <= hi);
                above_min && below_max
            })
            .unwrap_or("")
            .to_owned();

        let field_key = self.alloc_input_key(view.str_any(&["name", "field", "key", "id"]), index);
        let pointer = format!("/{field_key}");
        self.data_model.insert(field_key.clone(), Value::String(initial));
        self.input_bindings.push((field_key, pointer.clone()));

        let id = self.fresh_id();
        let mut obj = Map::new();
        obj.insert("id".into(), Value::String(id.clone()));
        obj.insert("component".into(), Value::String("DateTimeInput".into()));
        if let Some(label) = view
            .str_any(&["label", "title"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
        {
            obj.insert("label".into(), Value::String(label));
        }
        obj.insert("enableDate".into(), Value::Bool(enable_date));
        obj.insert("enableTime".into(), Value::Bool(enable_time));
        if bounds_ok {
            if let Some((min_str, _)) = min_bound {
                obj.insert("min".into(), Value::String(min_str.to_owned()));
            }
            if let Some((max_str, _)) = max_bound {
                obj.insert("max".into(), Value::String(max_str.to_owned()));
            }
        }
        obj.insert("value".into(), json!({"@path": pointer}));
        self.push_root_component(id, Value::Object(obj));
    }

    fn map_metric(&mut self, view: &BlockView<'_>) {
        if let Some(items) = view.array_any(&["items", "metrics", "stats"])
            && self.map_metrics_table(items)
        {
            return;
        }
        let label = view
            .str_any(&["label", "title", "name"])
            .map_or_default(|s| sanitize_single_line(s, MAX_LABEL_BYTES));
        let value = format_metric_value(view.get("value"), view.str_any(&["unit"]));
        let delta = view
            .str_any(&["delta", "change", "caption"])
            .map(|s| sanitize_single_line(s, 64))
            .filter(|s| !s.is_empty());
        if label.is_empty() && value.is_empty() {
            return;
        }
        let headline = match delta {
            Some(d) => format!("**{value}** ({d})"),
            None => format!("**{value}**"),
        };
        if !label.is_empty() && self.block_budget() >= 4 {
            let label_id = self.fresh_id();
            let val_id = self.fresh_id();
            let col_id = self.fresh_id();
            let card_id = self.fresh_id();
            self.push_component(
                json!({"id": label_id, "component": "Text", "variant": "caption", "text": label}),
            );
            self.push_component(json!({"id": val_id, "component": "Text", "text": headline}));
            self.push_component(json!({
                "id": col_id,
                "component": "Column",
                "children": [label_id, val_id]
            }));
            self.push_root_component(
                card_id.clone(),
                json!({"id": card_id, "component": "Card", "child": col_id}),
            );
        } else {
            let text = if label.is_empty() { headline } else { format!("{label}: {headline}") };
            self.push_text_root(text, None);
        }
    }

    fn map_metrics_table(&mut self, items: &[Value]) -> bool {
        let mut has_delta = false;
        let mut parsed = Vec::new();
        for item in items.iter().take(MAX_TABLE_ROWS) {
            let Some(obj) = item.as_object() else { continue };
            let label = obj
                .get("label")
                .or_else(|| obj.get("name"))
                .or_else(|| obj.get("title"))
                .and_then(Value::as_str)
                .map_or_default(|s| sanitize_single_line(s, MAX_LABEL_BYTES));
            if label.is_empty() {
                continue;
            }
            let value =
                format_metric_value(obj.get("value"), obj.get("unit").and_then(Value::as_str));
            let delta = obj
                .get("delta")
                .or_else(|| obj.get("change"))
                .and_then(Value::as_str)
                .map(|s| sanitize_single_line(s, 64))
                .filter(|s| !s.is_empty());
            if delta.is_some() {
                has_delta = true;
            }
            parsed.push((label, value, delta));
        }
        if parsed.is_empty() {
            return false;
        }
        let mut columns = vec![
            json!({"key": "metric", "label": "Metric", "align": "start"}),
            json!({"key": "value", "label": "Value", "align": "end"}),
        ];
        if has_delta {
            columns.push(json!({"key": "delta", "label": "Change", "align": "end"}));
        }
        let rows: Vec<Value> = parsed
            .into_iter()
            .enumerate()
            .map(|(idx, (label, value, delta))| {
                let mut cells = vec![Value::String(label), Value::String(value)];
                if has_delta {
                    cells.push(Value::String(delta.unwrap_or_default()));
                }
                json!({"key": format!("m{idx}"), "cells": cells})
            })
            .collect();
        let id = self.fresh_id();
        self.push_root_component(
            id.clone(),
            json!({"id": id, "component": "Table", "columns": columns, "rows": rows}),
        );
        true
    }

    fn map_status(&mut self, view: &BlockView<'_>) {
        if let Some(items) = view.array_any(&["items", "tags", "badges"]) {
            let labels: Vec<String> = items
                .iter()
                .take(16)
                .filter_map(|item| {
                    item.as_str()
                        .or_else(|| {
                            item.as_object().and_then(|o| {
                                o.get("label").or_else(|| o.get("text")).and_then(Value::as_str)
                            })
                        })
                        .map(|s| sanitize_single_line(s, 64))
                        .filter(|s| !s.is_empty())
                })
                .collect();
            if !labels.is_empty() {
                self.push_text_root(labels.join(" · "), Some("caption"));
                return;
            }
        }
        let label = view
            .str_any(&["label", "text", "status", "value", "title"])
            .map_or_default(|s| sanitize_single_line(s, MAX_LABEL_BYTES));
        if label.is_empty() {
            return;
        }
        let detail = view
            .str_any(&["detail", "description", "message"])
            .map(|s| sanitize_single_line(s, MAX_CELL_BYTES))
            .filter(|s| !s.is_empty());
        let text = match detail {
            Some(d) => format!("**{label}** — {d}"),
            None => format!("**{label}**"),
        };
        let tone =
            view.str_any(&["tone", "level", "severity", "variant", "status"]).unwrap_or(&label);
        if self.block_budget() >= 3 {
            let icon_id = self.fresh_id();
            let text_id = self.fresh_id();
            let row_id = self.fresh_id();
            self.push_component(
                json!({"id": icon_id, "component": "Icon", "name": tone_icon(tone)}),
            );
            self.push_component(json!({"id": text_id, "component": "Text", "text": text}));
            self.push_root_component(
                row_id.clone(),
                json!({
                    "id": row_id,
                    "component": "Row",
                    "align": "center",
                    "children": [icon_id, text_id]
                }),
            );
        } else {
            self.push_text_root(text, Some("caption"));
        }
    }

    fn map_tabs(&mut self, view: &BlockView<'_>) {
        let Some(raw_tabs) = view.array_any(&["tabs", "items"]) else {
            return;
        };
        let mut parsed = Vec::new();
        for tab in raw_tabs.iter().take(MAX_TABS) {
            let Some(obj) = tab.as_object() else { continue };
            let title = obj
                .get("title")
                .or_else(|| obj.get("label"))
                .and_then(Value::as_str)
                .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
                .filter(|s| !s.is_empty());
            let body = obj
                .get("text")
                .or_else(|| obj.get("content"))
                .or_else(|| obj.get("body"))
                .and_then(Value::as_str)
                .map(|s| sanitize_text(s, MAX_TEXT_BYTES))
                .filter(|s| !s.trim().is_empty());
            if let (Some(t), Some(b)) = (title, body) {
                parsed.push((t, b));
            }
        }
        if parsed.is_empty() {
            return;
        }
        let needed = parsed.len().saturating_add(1);
        if self.block_budget() >= needed {
            let mut tab_defs = Vec::with_capacity(parsed.len());
            for (title, body) in parsed {
                let cid = self.fresh_id();
                self.push_component(json!({"id": cid, "component": "Text", "text": body}));
                tab_defs.push(json!({"title": title, "child": cid}));
            }
            let tabs_id = self.fresh_id();
            self.push_root_component(
                tabs_id.clone(),
                json!({"id": tabs_id, "component": "Tabs", "tabs": tab_defs}),
            );
        } else {
            let combined = parsed
                .into_iter()
                .map(|(t, b)| format!("**{t}**\n{b}"))
                .collect::<Vec<_>>()
                .join("\n\n");
            self.push_text_root(truncate_utf8(&combined, MAX_TEXT_BYTES).to_owned(), None);
        }
    }

    fn map_image(&mut self, view: &BlockView<'_>) {
        let description = view
            .str_any(&["description", "alt", "caption", "title"])
            .map(|s| sanitize_single_line(s, MAX_CELL_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Image".into());
        let attachment = view.get("attachment").and_then(Value::as_object);
        let object_id = attachment
            .and_then(|a| a.get("object_id"))
            .or_else(|| view.get("object_id"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && id.len() <= 254 && text_safety::single_line_is_safe(id));
        let manifest_digest = attachment
            .and_then(|a| a.get("manifest_digest"))
            .or_else(|| view.get("manifest_digest"))
            .and_then(Value::as_str)
            .filter(|d| is_base64url_digest32(d));
        if let (Some(oid), Some(digest)) = (object_id, manifest_digest)
            && self.block_budget() >= 1
        {
            let fit = match view.str_any(&["fit"]).map(str::to_ascii_lowercase).as_deref() {
                Some("contain") => "contain",
                Some("cover") => "cover",
                Some("none") => "none",
                Some("scaledown" | "scale_down") => "scaleDown",
                _ => "fill",
            };
            let variant = match view.str_any(&["variant"]).map(str::to_ascii_lowercase).as_deref() {
                Some("icon") => "icon",
                Some("avatar") => "avatar",
                Some("smallfeature" | "small_feature") => "smallFeature",
                Some("largefeature" | "large_feature") => "largeFeature",
                Some("header") => "header",
                _ => "mediumFeature",
            };
            let id = self.fresh_id();
            self.push_root_component(
                id.clone(),
                json!({
                    "id": id,
                    "component": "Image",
                    "attachment": {"object_id": oid, "manifest_digest": digest},
                    "description": description,
                    "fit": fit,
                    "variant": variant
                }),
            );
            return;
        }
        self.push_text_root(format!("[Image: {description}]"), Some("caption"));
    }

    fn map_inline_action(&mut self, view: &BlockView<'_>) {
        let label = view
            .str_any(&["label", "title", "text"])
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty());
        if let Some(raw_url) = view.str_any(&["url", "href"]) {
            if let Ok(valid_url) = validate_url(raw_url)
                && self.block_budget() >= 2
            {
                let text = label.unwrap_or_else(|| valid_url.clone());
                let variant = view
                    .str_any(&["variant", "style"])
                    .and_then(normalize_button_variant)
                    .unwrap_or("borderless");
                let label_id = self.fresh_id();
                let btn_id = self.fresh_id();
                self.push_component(json!({"id": label_id, "component": "Text", "text": text}));
                self.push_root_component(
                    btn_id.clone(),
                    json!({
                        "id": btn_id,
                        "component": "Button",
                        "child": label_id,
                        "variant": variant,
                        "action": {"functionCall": {"@call": "openUrl", "args": {"url": valid_url}}}
                    }),
                );
                return;
            }
            let fallback = match label {
                Some(l) => format!("{l}: {}", sanitize_single_line(raw_url, MAX_CELL_BYTES)),
                None => sanitize_single_line(raw_url, MAX_CELL_BYTES),
            };
            self.push_text_root(fallback, Some("caption"));
            return;
        }
        if let Some(action_id) = view.str_any(&["action_id", "id"])
            && validate_identifier(action_id).is_ok()
            && self.block_budget() >= 2
        {
            let text = label.unwrap_or_else(|| action_id.to_owned());
            let label_id = self.fresh_id();
            let btn_id = self.fresh_id();
            self.push_component(json!({"id": label_id, "component": "Text", "text": text}));
            let mut btn = Map::new();
            btn.insert("id".into(), Value::String(btn_id.clone()));
            btn.insert("component".into(), Value::String("Button".into()));
            btn.insert("child".into(), Value::String(label_id));
            if let Some(variant) =
                view.str_any(&["variant", "style"]).and_then(normalize_button_variant)
            {
                btn.insert("variant".into(), Value::String(variant.into()));
            }
            btn.insert(
                "action".into(),
                json!({"event": {"name": action_id, "context": {"decision": action_id}}}),
            );
            self.push_root_component(btn_id, Value::Object(btn));
            return;
        }
        if let Some(text) = label {
            self.push_text_root(text, None);
        }
    }

    fn add_actions(&mut self, actions: &[ActionSpec]) {
        if actions.is_empty() {
            return;
        }
        let mut button_ids = Vec::with_capacity(actions.len());
        for (index, spec) in actions.iter().enumerate() {
            // 1 is always held for root; each button needs 2 components.
            if self.components.len().saturating_add(3) > MAX_COMPONENTS {
                break;
            }
            let button_id = format!("choice{index}");
            let label_id = format!("label{index}");
            let action_value = if let Some(url) = &spec.open_url {
                json!({"functionCall": {"@call": "openUrl", "args": {"url": url}}})
            } else if let Some(name) = &spec.id {
                let mut context = Map::new();
                context.insert("decision".into(), Value::String(name.clone()));
                for (field_key, pointer) in &self.input_bindings {
                    if context.len() >= MAX_CONTEXT_ENTRIES {
                        break;
                    }
                    if !context.contains_key(field_key) {
                        context.insert(field_key.clone(), json!({"@path": pointer}));
                    }
                }
                for (k, v) in &spec.extra_context {
                    if context.len() >= MAX_CONTEXT_ENTRIES {
                        break;
                    }
                    if !context.contains_key(k) {
                        context.insert(k.clone(), v.clone());
                    }
                }
                let mut event = Map::new();
                event.insert("name".into(), Value::String(name.clone()));
                event.insert("context".into(), Value::Object(context));
                if let Some(msg) = &spec.user_message {
                    event.insert("userMessage".into(), Value::String(msg.clone()));
                }
                json!({"event": event})
            } else {
                continue;
            };
            let mut button = Map::new();
            button.insert("id".into(), Value::String(button_id.clone()));
            button.insert("component".into(), Value::String("Button".into()));
            button.insert("child".into(), Value::String(label_id.clone()));
            if let Some(variant) = spec.variant {
                button.insert("variant".into(), Value::String(variant.into()));
            }
            button.insert("action".into(), action_value);
            self.push_component(Value::Object(button));
            self.push_component(json!({"id": label_id, "component": "Text", "text": spec.label}));
            button_ids.push(button_id);
        }
        if button_ids.len() >= 2 && self.components.len().saturating_add(2) <= MAX_COMPONENTS {
            let row_id = "actions".to_owned();
            self.push_root_component(
                row_id.clone(),
                json!({
                    "id": row_id,
                    "component": "Row",
                    "justify": "start",
                    "children": button_ids
                }),
            );
        } else {
            self.root_children.extend(button_ids);
        }
    }

    fn finish(mut self, safe_surface_id: &str, fallback: String) -> SurfaceSnapshot {
        self.components.push(json!({
            "id": "root",
            "component": "Column",
            "children": self.root_children
        }));
        self.components.sort_by(|a, b| {
            a.get("id").and_then(Value::as_str).cmp(&b.get("id").and_then(Value::as_str))
        });
        SurfaceSnapshot {
            surface_id: safe_surface_id.to_owned(),
            catalog_id: CATALOG_ID.into(),
            fallback_text: fallback,
            metadata: None,
            components: self.components,
            data_model: Value::Object(self.data_model),
            final_: Vec::new(),
            closed: false,
        }
    }
}

fn parse_actions(raw_actions: &[Value]) -> Vec<ActionSpec> {
    let mut out = Vec::new();
    for action in raw_actions {
        let Some(obj) = action.as_object() else { continue };
        let kind = obj
            .get("kind")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let raw_url = obj.get("url").or_else(|| obj.get("href")).and_then(Value::as_str);
        let open_url = if matches!(kind.as_deref(), Some("open_url" | "link" | "url"))
            || obj.get("id").is_none()
        {
            raw_url.and_then(|u| validate_url(u).ok())
        } else {
            None
        };
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .filter(|name| validate_identifier(name).is_ok())
            .map(str::to_owned);
        if id.is_none() && open_url.is_none() {
            continue;
        }
        let label = obj
            .get("label")
            .or_else(|| obj.get("title"))
            .or_else(|| obj.get("text"))
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            .or_else(|| id.clone())
            .or_else(|| open_url.clone())
            .unwrap_or_else(|| "Action".into());
        let variant = obj
            .get("variant")
            .or_else(|| obj.get("style"))
            .or_else(|| obj.get("emphasis"))
            .or_else(|| obj.get("tone"))
            .or_else(|| obj.get("kind"))
            .and_then(Value::as_str)
            .and_then(normalize_button_variant);
        let user_message = obj
            .get("userMessage")
            .or_else(|| obj.get("user_message"))
            .and_then(Value::as_str)
            .map(|s| sanitize_single_line(s, MAX_CELL_BYTES))
            .filter(|s| !s.is_empty());
        let mut extra_context = Map::new();
        if let Some(ctx) =
            obj.get("context").or_else(|| obj.get("payload")).and_then(Value::as_object)
        {
            for (k, v) in ctx {
                if extra_context.len() >= MAX_CONTEXT_ENTRIES {
                    break;
                }
                if validate_identifier(k).is_ok()
                    && let Some(safe_val) = sanitize_literal_value(v, 0)
                {
                    extra_context.insert(k.clone(), safe_val);
                }
            }
        }
        out.push(ActionSpec { id, label, variant, user_message, open_url, extra_context });
    }
    out
}

fn normalize_button_variant(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "primary" | "accent" | "cta" => Some("primary"),
        "danger" | "destructive" | "error" | "critical" => Some("danger"),
        "borderless" | "ghost" | "link" | "text" | "tertiary" => Some("borderless"),
        _ => None,
    }
}

fn parse_choice_options(raw_options: &[Value]) -> (Vec<Value>, BTreeSet<String>, Vec<String>) {
    let mut seen_values = BTreeSet::new();
    let mut options = Vec::new();
    let mut checked_values = Vec::new();
    for (opt_idx, raw) in raw_options.iter().take(MAX_CHOICE_OPTIONS).enumerate() {
        if let Some(s) = raw.as_str() {
            let clean = sanitize_single_line(s, MAX_LABEL_BYTES);
            if !clean.is_empty() && seen_values.insert(clean.clone()) {
                options.push(json!({"label": clean, "value": clean}));
            }
            continue;
        }
        let Some(obj) = raw.as_object() else { continue };
        let label = obj
            .get("label")
            .or_else(|| obj.get("title"))
            .or_else(|| obj.get("text"))
            .or_else(|| obj.get("value"))
            .and_then(Value::as_str)
            .map_or_default(|s| sanitize_single_line(s, MAX_LABEL_BYTES));
        let value = obj
            .get("value")
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .map(|s| sanitize_single_line(s, MAX_LABEL_BYTES))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if label.is_empty() { format!("opt_{opt_idx}") } else { label.clone() }
            });
        let final_label = if label.is_empty() { value.clone() } else { label };
        if !seen_values.insert(value.clone()) {
            continue;
        }
        if obj
            .get("checked")
            .or_else(|| obj.get("selected"))
            .or_else(|| obj.get("done"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            checked_values.push(value.clone());
        }
        let mut opt_map = Map::new();
        opt_map.insert("label".into(), Value::String(final_label));
        opt_map.insert("value".into(), Value::String(value));
        if let Some(desc) = obj
            .get("description")
            .or_else(|| obj.get("detail"))
            .and_then(Value::as_str)
            .map(|s| sanitize_single_line(s, MAX_CELL_BYTES))
            .filter(|s| !s.is_empty())
        {
            opt_map.insert("description".into(), Value::String(desc));
        }
        if let Some(variant) = obj
            .get("variant")
            .or_else(|| obj.get("style"))
            .and_then(Value::as_str)
            .and_then(normalize_option_variant)
        {
            opt_map.insert("variant".into(), Value::String(variant.into()));
        }
        options.push(Value::Object(opt_map));
    }
    (options, seen_values, checked_values)
}

fn select_initial_choices(
    view: &BlockView<'_>,
    seen_values: &BTreeSet<String>,
    checked_values: Vec<String>,
    multi: bool,
) -> Vec<Value> {
    let mut initial = Vec::new();
    let mut initial_seen = BTreeSet::new();
    if let Some(selected) =
        view.get("value").or_else(|| view.get("selected")).or_else(|| view.get("default"))
    {
        if let Some(s) = selected.as_str() {
            let clean = sanitize_single_line(s, MAX_LABEL_BYTES);
            if seen_values.contains(&clean) && initial_seen.insert(clean.clone()) {
                initial.push(Value::String(clean));
            }
        } else if let Some(arr) = selected.as_array() {
            for v in arr {
                if let Some(s) = v.as_str() {
                    let clean = sanitize_single_line(s, MAX_LABEL_BYTES);
                    if seen_values.contains(&clean) && initial_seen.insert(clean.clone()) {
                        initial.push(Value::String(clean));
                    }
                }
            }
        }
    } else {
        for s in checked_values {
            if initial_seen.insert(s.clone()) {
                initial.push(Value::String(s));
            }
        }
    }
    if !multi && initial.len() > 1 {
        initial.truncate(1);
    }
    initial
}

fn normalize_option_variant(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "primary" | "accent" => Some("primary"),
        "danger" | "destructive" | "error" => Some("danger"),
        "default" => Some("default"),
        _ => None,
    }
}

fn tone_icon(tone: &str) -> &'static str {
    match tone.trim().to_ascii_lowercase().as_str() {
        "warning" | "warn" | "caution" | "pending" => "warning",
        "error" | "danger" | "critical" | "failed" | "refused" | "blocked" => "error",
        "success" | "ok" | "done" | "completed" | "pass" | "healthy" => "check",
        _ => "info",
    }
}

fn normalize_task_status(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "delivered" | "sent" | "assigned" => "delivered",
        "running" | "in_progress" | "in-progress" | "active" | "working" | "started" => "running",
        "completed" | "complete" | "done" | "succeeded" | "success" | "ok" | "finished" => {
            "completed"
        }
        "refused" | "failed" | "error" | "rejected" | "denied" | "blocked" => "refused",
        "cancelled" | "canceled" | "aborted" | "skipped" => "cancelled",
        _ => "pending",
    }
}

fn parse_task_step(index: usize, step: &Value) -> Option<Value> {
    if let Some(s) = step.as_str() {
        let text = sanitize_single_line(s, MAX_CELL_BYTES);
        if text.is_empty() {
            return None;
        }
        return Some(json!({"id": format!("s{index}"), "text": text, "status": "pending"}));
    }
    let obj = step.as_object()?;
    let text = obj
        .get("text")
        .or_else(|| obj.get("title"))
        .or_else(|| obj.get("label"))
        .and_then(Value::as_str)
        .map(|s| sanitize_single_line(s, MAX_CELL_BYTES))
        .filter(|s| !s.is_empty())?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .map(|s| sanitize_single_line(s, 64))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("s{index}"));
    let status =
        obj.get("status").or_else(|| obj.get("state")).and_then(Value::as_str).map_or_else(
            || {
                if obj
                    .get("done")
                    .or_else(|| obj.get("checked"))
                    .or_else(|| obj.get("completed"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    "completed"
                } else {
                    "pending"
                }
            },
            normalize_task_status,
        );
    let mut map = Map::new();
    map.insert("id".into(), Value::String(id));
    map.insert("text".into(), Value::String(text));
    map.insert("status".into(), Value::String(status.into()));
    if let Some(detail) = obj
        .get("detail")
        .or_else(|| obj.get("description"))
        .and_then(Value::as_str)
        .map(|s| sanitize_single_line(s, MAX_CELL_BYTES))
        .filter(|s| !s.is_empty())
    {
        map.insert("detail".into(), Value::String(detail));
    }
    Some(Value::Object(map))
}

fn extract_progress(
    view: &BlockView<'_>,
    total_steps: usize,
    completed_steps: usize,
) -> Option<u64> {
    if let Some(raw) = view.get("progress").or_else(|| view.get("percent")) {
        if let Some(n) = raw.as_u64() {
            return Some(n.min(100));
        }
        if let Some(num) = raw.as_number() {
            if let Some(scaled) = parse_scaled_int(num, 100)
                && (0..=100).contains(&scaled)
            {
                return u64::try_from(scaled).ok();
            }
            if let Some(whole) = parse_scaled_int(num, 1) {
                return u64::try_from(whole.clamp(0, 100)).ok();
            }
        }
    }
    if let (Some(current), Some(total)) = (
        view.get("current").or_else(|| view.get("value")).and_then(json_i64),
        view.get("total").or_else(|| view.get("max")).and_then(json_i64),
    ) && total > 0
    {
        let pct = (i128::from(current.max(0)).saturating_mul(100)) / i128::from(total);
        return u64::try_from(pct.clamp(0, 100)).ok();
    }
    if let Some(pct) = completed_steps.saturating_mul(100).checked_div(total_steps) {
        return u64::try_from(pct.min(100)).ok();
    }
    None
}

struct TableColumn {
    key: String,
    label: String,
    align: Option<&'static str>,
}

fn parse_table_columns(view: &BlockView<'_>) -> Vec<TableColumn> {
    let Some(raw) = view.array_any(&["columns", "headers"]) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut cols = Vec::new();
    for (idx, col) in raw.iter().take(MAX_TABLE_COLUMNS).enumerate() {
        let (raw_key, label, align) = if let Some(s) = col.as_str() {
            let clean = sanitize_single_line(s, MAX_LABEL_BYTES);
            (clean.clone(), clean, None)
        } else if let Some(obj) = col.as_object() {
            let label = obj
                .get("label")
                .or_else(|| obj.get("title"))
                .or_else(|| obj.get("name"))
                .or_else(|| obj.get("key"))
                .and_then(Value::as_str)
                .map_or_default(|s| sanitize_single_line(s, MAX_LABEL_BYTES));
            let key = obj
                .get("key")
                .or_else(|| obj.get("id"))
                .or_else(|| obj.get("field"))
                .and_then(Value::as_str)
                .map_or_else(|| label.clone(), |s| sanitize_single_line(s, 64));
            let align = obj.get("align").and_then(Value::as_str).and_then(|a| {
                match a.trim().to_ascii_lowercase().as_str() {
                    "start" | "left" => Some("start"),
                    "center" => Some("center"),
                    "end" | "right" => Some("end"),
                    _ => None,
                }
            });
            (key, label, align)
        } else {
            continue;
        };
        let mut key = if raw_key.is_empty() { format!("c{idx}") } else { raw_key };
        if !seen.insert(key.clone()) {
            key = format!("c{idx}_{}", seen.len());
            seen.insert(key.clone());
        }
        let final_label = if label.is_empty() { key.clone() } else { label };
        cols.push(TableColumn { key, label: final_label, align });
    }
    cols
}

fn extract_table_row<'a>(row: &'a Value, columns: &[TableColumn]) -> (Option<&'a str>, Vec<Value>) {
    if let Some(arr) = row.as_array() {
        return (None, arr.clone());
    }
    if let Some(obj) = row.as_object() {
        let key = obj.get("key").or_else(|| obj.get("id")).and_then(Value::as_str);
        if let Some(cells) = obj.get("cells").and_then(Value::as_array) {
            return (key, cells.clone());
        }
        let cells =
            columns.iter().map(|col| obj.get(&col.key).cloned().unwrap_or(Value::Null)).collect();
        return (key, cells);
    }
    (None, vec![row.clone()])
}

fn sanitize_table_cell(value: &Value) -> Value {
    match value {
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64()
                && (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i)
            {
                return Value::Number(i.into());
            }
            if let Some(u) = n.as_u64()
                && u <= MAX_SAFE_JSON_INTEGER
            {
                return Value::Number(u.into());
            }
            Value::String(sanitize_single_line(&n.to_string(), MAX_CELL_BYTES))
        }
        Value::String(s) => Value::String(sanitize_single_line(s, MAX_CELL_BYTES)),
        Value::Null => Value::String(String::new()),
        Value::Array(_) | Value::Object(_) => {
            Value::String(sanitize_single_line(&value.to_string(), MAX_CELL_BYTES))
        }
    }
}

struct RawChartSeries {
    id: String,
    label: String,
    tone: Option<u64>,
    points: Vec<(String, Number)>,
}

fn extract_raw_chart_series(view: &BlockView<'_>) -> Vec<RawChartSeries> {
    let top_labels = view.array_any(&["labels", "categories"]);
    if let Some(series_arr) = view.array_any(&["series", "datasets"]) {
        let mut out = Vec::new();
        for (idx, item) in series_arr.iter().enumerate() {
            let Some(obj) = item.as_object() else { continue };
            let id = obj
                .get("id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("s{idx}"), str::to_owned);
            let label = obj
                .get("label")
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .map_or_else(|| format!("Series {}", idx + 1), str::to_owned);
            let tone = obj.get("tone").and_then(Value::as_u64);
            let raw_pts = obj
                .get("points")
                .or_else(|| obj.get("data"))
                .or_else(|| obj.get("values"))
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            let points = extract_chart_points(raw_pts, top_labels);
            out.push(RawChartSeries { id, label, tone, points });
        }
        return out;
    }
    if let Some(raw_pts) = view.array_any(&["points", "data", "values"]) {
        let points = extract_chart_points(raw_pts, top_labels);
        if !points.is_empty() {
            let label =
                view.str_any(&["series_label", "title", "label"]).unwrap_or("Series 1").to_owned();
            return vec![RawChartSeries { id: "s0".into(), label, tone: None, points }];
        }
    }
    Vec::new()
}

fn extract_chart_points(raw_pts: &[Value], top_labels: Option<&[Value]>) -> Vec<(String, Number)> {
    let mut points = Vec::new();
    for (idx, pt) in raw_pts.iter().enumerate() {
        if let Some(num) = pt.as_number() {
            let label = top_labels
                .and_then(|labels| labels.get(idx))
                .and_then(Value::as_str)
                .map_or_else(|| format!("{}", idx + 1), str::to_owned);
            points.push((label, num.clone()));
            continue;
        }
        if let Some(arr) = pt.as_array()
            && let (Some(l), Some(n)) =
                (arr.first().and_then(Value::as_str), arr.get(1).and_then(Value::as_number))
        {
            points.push((l.to_owned(), n.clone()));
            continue;
        }
        if let Some(obj) = pt.as_object()
            && let Some(n) = obj.get("value").or_else(|| obj.get("y")).and_then(Value::as_number)
        {
            let label = obj
                .get("label")
                .or_else(|| obj.get("x"))
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .map_or_else(|| format!("{}", idx + 1), str::to_owned);
            points.push((label, n.clone()));
        }
    }
    points
}

fn format_metric_value(value: Option<&Value>, unit: Option<&str>) -> String {
    let val_str = match value {
        Some(Value::String(s)) => sanitize_single_line(s, 64),
        Some(Value::Number(n)) => sanitize_single_line(&n.to_string(), 64),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    };
    let clean_unit = unit.map_or_default(|u| sanitize_single_line(u, 24));
    if val_str.is_empty() {
        return String::new();
    }
    if clean_unit.is_empty() {
        val_str
    } else if clean_unit.starts_with('%') {
        format!("{val_str}{clean_unit}")
    } else {
        format!("{val_str} {clean_unit}")
    }
}

fn summarize_block(kind: &str, view: &BlockView<'_>, raw: &Value) -> String {
    if let Some(text) = view.str_any(&[
        "text",
        "markdown",
        "message",
        "content",
        "body",
        "summary",
        "description",
        "fallback_text",
        "title",
        "label",
    ]) {
        let clean = sanitize_text(text, MAX_TEXT_BYTES);
        if !clean.trim().is_empty() {
            return clean;
        }
    }
    let snippet = sanitize_single_line(&raw.to_string(), 256);
    if snippet.is_empty() {
        String::new()
    } else {
        format!("[{}] {snippet}", sanitize_single_line(kind, 32))
    }
}

fn sanitize_identifier_base(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else if matches!(ch, '-' | '.' | ' ' | '/') {
            out.push('_');
        }
    }
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, 'f');
    }
    if matches!(out.as_str(), "__proto__" | "prototype" | "constructor") {
        out.insert_str(0, "f_");
    }
    out
}

fn sanitize_literal_value(value: &Value, depth: usize) -> Option<Value> {
    if depth > 4 {
        return None;
    }
    match value {
        Value::Null | Value::Bool(_) => Some(value.clone()),
        Value::String(s) => Some(Value::String(sanitize_text(s, MAX_CELL_BYTES))),
        Value::Number(n) => {
            if let Some(i) = n.as_i64()
                && (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i)
            {
                return Some(Value::Number(i.into()));
            }
            if let Some(u) = n.as_u64()
                && u <= MAX_SAFE_JSON_INTEGER
            {
                return Some(Value::Number(u.into()));
            }
            None
        }
        Value::Array(arr) => {
            let items: Vec<Value> =
                arr.iter().take(16).filter_map(|v| sanitize_literal_value(v, depth + 1)).collect();
            Some(Value::Array(items))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map.iter().take(16) {
                if k.starts_with('@')
                    || matches!(k.as_str(), "__proto__" | "prototype" | "constructor")
                {
                    continue;
                }
                if let Some(safe) = sanitize_literal_value(v, depth + 1) {
                    out.insert(k.clone(), safe);
                }
            }
            Some(Value::Object(out))
        }
    }
}

fn json_i64(value: &Value) -> Option<i64> {
    let num = value.as_number()?;
    parse_scaled_int(num, 1)
}

/// Converts a JSON number multiplied by integer `scale` into a JS-safe `i64` without float casts.
fn parse_scaled_int(num: &Number, scale: i64) -> Option<i64> {
    let scale128 = i128::from(scale);
    if let Some(i) = num.as_i64() {
        let scaled = i128::from(i).saturating_mul(scale128);
        return i64::try_from(scaled.clamp(i128::from(-MAX_SAFE_INT), i128::from(MAX_SAFE_INT)))
            .ok();
    }
    if let Some(u) = num.as_u64() {
        let scaled = i128::from(u).saturating_mul(scale128);
        return i64::try_from(scaled.clamp(i128::from(-MAX_SAFE_INT), i128::from(MAX_SAFE_INT)))
            .ok();
    }
    let text = num.to_string();
    if text.contains(['e', 'E']) {
        return None;
    }
    let (negative, unsigned) =
        text.strip_prefix('-').map_or((false, text.as_str()), |rest| (true, rest));
    let (int_str, frac_str) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let int_part: i128 = if int_str.is_empty() { 0 } else { int_str.parse().ok()? };
    let mut frac_val: i128 = 0;
    let mut denom: i128 = 1;
    for byte in frac_str.bytes().take(9) {
        if !byte.is_ascii_digit() {
            return None;
        }
        frac_val = frac_val.saturating_mul(10).saturating_add(i128::from(byte - b'0'));
        denom = denom.saturating_mul(10);
    }
    let frac_scaled = (frac_val.saturating_mul(scale128).saturating_add(denom / 2)) / denom;
    let total = int_part.saturating_mul(scale128).saturating_add(frac_scaled);
    let signed = if negative { -total } else { total };
    i64::try_from(signed.clamp(i128::from(-MAX_SAFE_INT), i128::from(MAX_SAFE_INT))).ok()
}

fn parse_temporal_value(text: &str, date: bool, time_on: bool) -> Option<i128> {
    use time::format_description::well_known::Iso8601;
    match (date, time_on) {
        (true, true) => time::OffsetDateTime::parse(text, &Iso8601::PARSING)
            .ok()
            .or_else(|| {
                time::PrimitiveDateTime::parse(text, &Iso8601::PARSING)
                    .ok()
                    .map(time::PrimitiveDateTime::assume_utc)
            })
            .map(time::OffsetDateTime::unix_timestamp_nanos),
        (true, false) if !text.contains('T') => time::Date::parse(text, &Iso8601::DATE)
            .ok()
            .map(|d| d.midnight().assume_utc().unix_timestamp_nanos()),
        (false, true) if !text.contains('T') => {
            let datetime = format!("1970-01-01T{text}");
            time::OffsetDateTime::parse(&datetime, &Iso8601::PARSING)
                .ok()
                .or_else(|| {
                    time::Time::parse(text, &Iso8601::TIME)
                        .ok()
                        .map(|t| time::OffsetDateTime::UNIX_EPOCH.replace_time(t))
                })
                .map(time::OffsetDateTime::unix_timestamp_nanos)
        }
        _ => None,
    }
}

/// Stricter check for `DateTimeInput` `min`/`max`, which also undergo JSON Schema RFC 3339 checks.
fn parse_schema_temporal(text: &str, date: bool, time_on: bool) -> Option<i128> {
    use time::format_description::well_known::{Iso8601, Rfc3339};
    match (date, time_on) {
        (true, true) => time::OffsetDateTime::parse(text, &Rfc3339)
            .ok()
            .map(time::OffsetDateTime::unix_timestamp_nanos),
        (true, false) if !text.contains('T') => time::Date::parse(text, &Iso8601::DATE)
            .ok()
            .map(|d| d.midnight().assume_utc().unix_timestamp_nanos()),
        (false, true) if !text.contains('T') => {
            let datetime = format!("1970-01-01T{text}");
            time::OffsetDateTime::parse(&datetime, &Rfc3339)
                .ok()
                .map(time::OffsetDateTime::unix_timestamp_nanos)
        }
        _ => None,
    }
}

fn is_base64url_digest32(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
