// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Display names for roster rows and the profile post that carries `self_name`.

use serde_json::json;
use unicode_normalization::UnicodeNormalization;

use super::Parts;
use super::commit::{self, require_member};
use super::host::fail;
use super::post;
use super::store::RosterEntry;
use crate::SdkError;

const NAME_MAX: usize = 64;
const FAN_GAP_MS: u64 = 10 * 60 * 1000;

pub(crate) struct ResolvedDisplay {
    pub display: Option<String>,
    pub display_source: Option<&'static str>,
}

/// NFC, strip C0/C1 and the bidi overrides, then cap at 64 bytes. Empty is absent.
pub(crate) fn clean_self_name(raw: &str) -> Result<Option<String>, SdkError> {
    let cleaned: String = raw.nfc().filter(|ch| !forbidden(*ch)).collect();
    if cleaned.is_empty() {
        return Ok(None);
    }
    if cleaned.len() > NAME_MAX {
        return Err(fail("bad_request", "self_name exceeds 64 bytes"));
    }
    Ok(Some(cleaned))
}

fn forbidden(ch: char) -> bool {
    let code = u32::from(ch);
    code <= 0x1F
        || (0x7F..=0x9F).contains(&code)
        || (0x202A..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
}

/// Contact name, else `self_name`, else absent. The caller's own row is the local profile.
pub(crate) fn resolve_display(
    contact_name: Option<&str>,
    self_name: Option<&str>,
    is_me: bool,
) -> ResolvedDisplay {
    if is_me {
        return named(self_name, "self");
    }
    if let Some(name) = filled(contact_name) {
        return ResolvedDisplay { display: Some(name.to_owned()), display_source: Some("contact") };
    }
    named(self_name, "self")
}

fn named(name: Option<&str>, source: &'static str) -> ResolvedDisplay {
    match filled(name) {
        Some(text) => {
            ResolvedDisplay { display: Some(text.to_owned()), display_source: Some(source) }
        }
        None => ResolvedDisplay { display: None, display_source: None },
    }
}

fn filled(name: Option<&str>) -> Option<&str> {
    name.filter(|text| !text.is_empty())
}

pub(crate) fn profile_post_body(self_name: &str) -> Vec<u8> {
    json!({ "kind": "profile", "self_name": self_name }).to_string().into_bytes()
}

pub(crate) fn our_p(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// One profile post per group whose stored name differs, at most once per 10 minutes.
pub(crate) async fn fan_self_name(
    parts: &Parts<'_>,
    name: &str,
    now_ms: u64,
) -> Result<(), SdkError> {
    let cleaned = clean_self_name(name)?;
    // An empty string on the profile wire clears the optional roster name.
    let wire_name = cleaned.as_deref().unwrap_or_default();
    for id in parts.store.index_ids()? {
        let Some(group) = parts.store.group(&id)? else {
            continue;
        };
        if !group.member || group.removed {
            continue;
        }
        let mine = our_p(&group.owner_seed);
        let mut rows = parts.store.roster(&id)?;
        let current = rows.iter().find(|row| row.p == mine).and_then(|row| row.self_name.clone());
        let mut stamp = parts.store.fan(&id)?;
        if current.as_deref() == cleaned.as_deref()
            && stamp.pending.as_deref().is_none_or(|pending| pending == wire_name)
        {
            continue;
        }
        // Keep the publication intent durable before updating the local cache.
        stamp.pending = Some(wire_name.to_owned());
        parts.store.put_fan(&id, &stamp)?;
        remember_name(&mut rows, &mine, wire_name, &group.mention_key);
        parts.store.put_roster(&id, &rows)?;
        if stamp.last_post_ms != 0 && now_ms.saturating_sub(stamp.last_post_ms) < FAN_GAP_MS {
            continue;
        }
        if post_profile(parts, &id, wire_name, now_ms).await.is_ok() {
            stamp.last_post_ms = now_ms;
            stamp.pending = None;
            parts.store.put_fan(&id, &stamp)?;
        }
    }
    Ok(())
}

/// Flush a name that was coalesced inside the 10-minute window.
pub(crate) async fn flush_pending(parts: &Parts<'_>, group_id: &[u8; 32], now_ms: u64) {
    let Ok(stamp) = parts.store.fan(group_id) else {
        return;
    };
    let Some(name) = stamp.pending.clone() else {
        return;
    };
    if stamp.last_post_ms != 0 && now_ms.saturating_sub(stamp.last_post_ms) < FAN_GAP_MS {
        return;
    }
    let Ok(group) = commit::load_group(parts.store, group_id) else { return };
    if require_member(&group).is_err() {
        return;
    }
    let mine = our_p(&group.owner_seed);
    let Ok(mut rows) = parts.store.roster(group_id) else { return };
    let cached = rows.iter().find(|row| row.p == mine).and_then(|row| row.self_name.as_deref());
    if cached != (!name.is_empty()).then_some(name.as_str()) {
        remember_name(&mut rows, &mine, &name, &group.mention_key);
        if parts.store.put_roster(group_id, &rows).is_err() {
            return;
        }
    }
    if post_profile(parts, group_id, &name, now_ms).await.is_err() {
        return;
    }
    let mut stamp = stamp;
    stamp.last_post_ms = now_ms;
    stamp.pending = None;
    let _ = parts.store.put_fan(group_id, &stamp);
}

async fn post_profile(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    name: &str,
    now_ms: u64,
) -> Result<(), SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    let state = post::submit_application(parts, group_id, &profile_post_body(name), now_ms).await?;
    match state {
        super::SendState::Failed { reason } => Err(fail("internal", reason)),
        super::SendState::RateLimited { .. } => Err(fail("rate_limited", "post")),
        _ => Ok(()),
    }
}

fn remember_name(rows: &mut Vec<RosterEntry>, p: &[u8; 32], name: &str, mention: &[u8; 32]) {
    let self_name = (!name.is_empty()).then(|| name.to_owned());
    if let Some(row) = rows.iter_mut().find(|row| row.p == *p) {
        row.self_name = self_name;
        return;
    }
    rows.push(RosterEntry {
        p: *p,
        anchor: String::new(),
        self_name,
        role: 0,
        ai_flag: 0,
        mention_key: *mention,
        devices: Vec::new(),
        leaf: None,
    });
}
