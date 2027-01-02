// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-key history erase retries in the existing account operation journal.

use super::{stable_key, write_json};
use crate::{RamfluxClient, SdkError};
use ramflux_prx_client::{ApiCode, PrxClient, PrxError};
use ramflux_storage::AccountDb;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

#[path = "history_plan.rs"]
mod plan;
use plan::Plan;
#[path = "history_events.rs"]
mod events;
use events::journal_events;

const KIND: &str = "prx.history.erase";
const MAX_ATTEMPTS: u8 = 8;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    conversation_id: String,
    cycle: u64,
    pending: bool,
    attempts: u8,
    next_at: i64,
    plan: Option<Plan>,
    receipt: Option<Value>,
}

fn identity(conversation: &str) -> (String, String) {
    let key = format!("prx-history-erase/{}", stable_key("rf-hist-", conversation));
    let fingerprint = ramflux_crypto::blake3_256_base64url(KIND, conversation.as_bytes());
    (key, fingerprint)
}

fn decode_record(value: Value) -> Result<Progress, SdkError> {
    let record: Progress = serde_json::from_value(value)?;
    if record.conversation_id.is_empty()
        || record.conversation_id.len() > 512
        || record.cycle == 0
        || record.attempts > MAX_ATTEMPTS
        || record.receipt.as_ref().is_some_and(|receipt| !receipt.is_array())
        || (record.plan.is_some() && record.receipt.is_some())
    {
        return Err(SdkError::PrxCall("prx_rejected"));
    }
    Ok(record)
}

fn save(db: &AccountDb, key: &str, record: &Progress) -> Result<(), SdkError> {
    let value = serde_json::to_value(record)?;
    if serde_json::to_vec(&value)?.len() > 1 << 20 {
        return Err(SdkError::PrxCall("prx_rejected"));
    }
    db.join_write(|| {
        db.complete_operation(key, &value)?;
        journal_events(db, key, record)
    })?;
    crate::bus::retain_events(db)
}

fn enqueue(db: &AccountDb, conversation: &str) -> Result<(String, Progress), SdkError> {
    if conversation.is_empty() || conversation.len() > 512 {
        return Err(SdkError::PrxCall("prx_rejected"));
    }
    let (key, fingerprint) = identity(conversation);
    db.join_write(|| {
        if let Some(value) = db.reserve_operation(&key, &fingerprint, KIND)? {
            let mut record = decode_record(value)?;
            if record.conversation_id != conversation {
                return Err(SdkError::PrxCall("prx_rejected"));
            }
            if record.pending || record.receipt.is_some() {
                return Ok((key, record));
            }
            // A later explicit delete may try again after a prior best-effort refusal.
            // A daemon restart never resets a pending job's attempt budget.
            record.cycle = record.cycle.checked_add(1).ok_or(SdkError::PrxCall("prx_rejected"))?;
            record.pending = true;
            record.attempts = 0;
            record.next_at = crate::time::now_unix_timestamp();
            save(db, &key, &record)?;
            return Ok((key, record));
        }
        let record = Progress {
            conversation_id: conversation.into(),
            cycle: 1,
            pending: true,
            attempts: 0,
            next_at: crate::time::now_unix_timestamp(),
            plan: None,
            receipt: None,
        };
        save(db, &key, &record)?;
        Ok((key, record))
    })
}

/// A local delete remains committed even when PRX or the journal is unavailable.
pub(crate) async fn erase_if_configured(
    prx: Option<&PrxClient>,
    owner: &RamfluxClient,
    root: &Path,
    conversation: &str,
) {
    let (Some(prx), Ok(db)) = (prx, owner.account_db()) else { return };
    let Ok((key, mut record)) = enqueue(db, conversation) else { return };
    let _ = attempt(prx, db, root, &key, &mut record).await;
}

/// Drives at most one journaled erase per maintenance pass, including after reopening.
/// `true` keeps ordinary maintenance scheduled while a retry is waiting for its due time.
///
/// # Errors
/// Returns a journal access, progress decoding or fingerprint-binding error.
pub(crate) async fn resume_history_erases(
    prx: Option<&PrxClient>,
    owner: &RamfluxClient,
    root: &Path,
) -> Result<bool, SdkError> {
    let (Some(prx), Ok(db)) = (prx, owner.account_db()) else { return Ok(false) };
    let Some((key, value)) = db.pending_operation_responses(KIND, 1)?.into_iter().next() else {
        return Ok(false);
    };
    let mut record = decode_record(value)?;
    let (expected, fingerprint) = identity(&record.conversation_id);
    if key != expected
        || !matches!(
            db.lookup_operation(&key, &fingerprint)?,
            ramflux_storage::OperationLookup::Completed(_)
        )
    {
        return Err(SdkError::PrxCall("prx_rejected"));
    }
    attempt(prx, db, root, &key, &mut record).await?;
    Ok(record.pending)
}

fn delay(attempts: u8) -> i64 {
    1_i64 << u32::from(attempts.saturating_sub(1).min(3))
}

async fn attempt(
    prx: &PrxClient,
    db: &AccountDb,
    root: &Path,
    key: &str,
    record: &mut Progress,
) -> Result<(), SdkError> {
    if !record.pending {
        return Ok(());
    }
    if let Some(receipt) = record.plan.as_ref().and_then(Plan::receipt) {
        save(db, key, record)?;
        record.receipt = Some(receipt);
        record.plan = None;
        save(db, key, record)?;
    }
    if record.receipt.is_some() {
        return finish_receipt(db, root, key, record);
    }
    if record.next_at > crate::time::now_unix_timestamp() {
        return Ok(());
    }
    if record.attempts >= MAX_ATTEMPTS {
        record.pending = false;
        return save(db, key, record);
    }
    record.attempts = record.attempts.saturating_add(1);
    record.next_at = crate::time::now_unix_timestamp().saturating_add(delay(record.attempts));
    // Persist before sending: interruption or restart reuses the key and remaining budget.
    save(db, key, record)?;
    let result = tokio::time::timeout(REQUEST_TIMEOUT, erase_session(prx, db, key, record)).await;
    match result {
        Ok(Ok(receipt)) => {
            record.receipt = Some(receipt);
            record.plan = None;
            save(db, key, record)?;
            return finish_receipt(db, root, key, record);
        }
        Ok(Err(EraseFailure::Remote(PrxError::Api {
            status: 503,
            code: ApiCode::HistoryPending,
            ..
        }))) => {
            record.pending = record.attempts < MAX_ATTEMPTS;
            record.next_at =
                crate::time::now_unix_timestamp().saturating_add(delay(record.attempts));
        }
        Ok(Err(EraseFailure::Local(error))) => return Err(error),
        // No retries for timeouts, transport failures, rate limiting or other PRX errors.
        _ => record.pending = false,
    }
    save(db, key, record)
}

fn finish_receipt(
    db: &AccountDb,
    root: &Path,
    key: &str,
    record: &mut Progress,
) -> Result<(), SdkError> {
    if let Some(receipt) = &record.receipt {
        let _ = write_json(root, "history", &record.conversation_id, receipt);
    }
    record.pending = false;
    save(db, key, record)
}

enum EraseFailure {
    Remote(PrxError),
    Local(SdkError),
}

async fn erase_session(
    prx: &PrxClient,
    db: &AccountDb,
    key: &str,
    record: &mut Progress,
) -> Result<Value, EraseFailure> {
    let caps = prx.capabilities().await.map_err(EraseFailure::Remote)?;
    plan::require_capabilities(&caps).map_err(EraseFailure::Remote)?;
    if record.plan.is_none() {
        record.plan = Some(
            Plan::create(prx, &caps, &record.conversation_id)
                .await
                .map_err(EraseFailure::Remote)?,
        );
        save(db, key, record).map_err(EraseFailure::Local)?;
    }
    let prefix = stable_key("rf-hist-", &record.conversation_id);
    loop {
        let plan = record
            .plan
            .as_mut()
            .ok_or_else(|| EraseFailure::Local(SdkError::PrxCall("prx_rejected")))?;
        if !plan
            .advance(prx, &caps, &record.conversation_id, &prefix)
            .await
            .map_err(EraseFailure::Remote)?
        {
            return plan
                .receipt()
                .ok_or_else(|| EraseFailure::Local(SdkError::PrxCall("prx_rejected")));
        }
        // Pin every incarnation before DELETE, and every receipt before the next scope.
        save(db, key, record).map_err(EraseFailure::Local)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::people::native_person;
    use crate::prx_history::HISTORY_ERASE_TOPIC;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const UUID: &str = "5f1c2a3e-8b4d-4c6a-9e7f-0a1b2c3d4e5f";

    async fn spawn_mock_prx(
        unknown_session: String,
        broken_session: String,
    ) -> Result<(String, tokio::task::JoinHandle<Vec<String>>), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let mut seen_paths = Vec::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let Ok(read) = stream.read(&mut buf).await else { break };
                if read == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..read]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                seen_paths.push(format!("{method} {path}"));
                let (status, body) = if path == "/api/capabilities" {
                    (
                        "200 OK",
                        json!({
                            "prx_version": "0.1.0",
                            "commit": "unknown",
                            "api": 1,
                            "capabilities": [
                                "history_erase_v1",
                                "targeted_agents_v1",
                                "agent_main_readback_v1",
                                "agent_crud_v1"
                            ],
                            "available": []
                        })
                        .to_string(),
                    )
                } else if path == format!("/api/sessions/{unknown_session}/messages") {
                    (
                        "404 Not Found",
                        json!({"error":{"code":"session_unknown","message":"unknown session"}})
                            .to_string(),
                    )
                } else if path == format!("/api/sessions/{broken_session}/messages") {
                    (
                        "500 Internal Server Error",
                        json!({"error":{"code":"storage_unavailable","message":"sqlite io"}})
                            .to_string(),
                    )
                } else if method == "GET" && path.ends_with("/messages") {
                    (
                        "200 OK",
                        json!([{"role":"user","content":"hi","timestamp":"2026-12-24T00:00:00Z","agent":"main"}])
                            .to_string(),
                    )
                } else if method == "GET" && path == "/api/agents/main" {
                    (
                        "200 OK",
                        json!({
                            "name": "main",
                            "incarnation": UUID,
                            "revision": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                            "config": {
                                "provider": "openai",
                                "model": "gpt-5",
                                "autonomy": "full",
                                "tools": ["*"]
                            }
                        })
                        .to_string(),
                    )
                } else if method == "DELETE" && path.ends_with("/agents/main/history") {
                    let seg = path
                        .strip_prefix("/api/sessions/")
                        .and_then(|s| s.strip_suffix("/agents/main/history"))
                        .unwrap_or("");
                    (
                        "200 OK",
                        json!({
                            "status": "erased",
                            "scope": {"session": seg, "agent": "main", "incarnation": UUID},
                            "erase_id": UUID,
                            "generation": 1,
                            "remaining": 0,
                            "incarnation": UUID
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", json!({"error":{"code":"not_found"}}).to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            seen_paths
        });
        Ok((format!("http://{addr}"), handle))
    }

    #[test]
    fn agent_dm_everyone_erase_maps_colon_conversation_id_and_converges_completed()
    -> Result<(), Box<dyn std::error::Error>> {
        let owner = native_person("prx-erase-owner", "primary")?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async move {
            let root = ramflux_test_support::TestPath::new()
                .expect("test: root")
                .child(format!("prx-erase-{}", std::process::id()));
            std::fs::create_dir_all(&root)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
            }
            let token_path = root.join("prx.token");
            std::fs::write(&token_path, "secret-prx-bearer-token-123456\n")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))?;
            }

            let dm_live = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
            let dm_bridge_wiped = "dm:bridgeWipedAlreadyIn577msConversationId";
            let dm_broken = "dm:brokenServerStorageFailureConversation";

            let mapped_live = stable_key("rf-", dm_live);
            let mapped_wiped = stable_key("rf-", dm_bridge_wiped);
            let mapped_broken = stable_key("rf-", dm_broken);

            let (base_url, server_handle) =
                spawn_mock_prx(mapped_wiped.clone(), mapped_broken).await?;
            let prx = PrxClient::new(&ramflux_prx_client::ClientConfig::new(&base_url, &token_path))?;

            // Positive 1: colon-prefixed `dm:<anchor>` maps to `rf-<32hex>` and emits `completed`.
            erase_if_configured(Some(&prx), &owner.client, &root, dm_live).await;
            // Positive 2: already-erased bridge session (`404 session_unknown`) converges to `completed`.
            erase_if_configured(Some(&prx), &owner.client, &root, dm_bridge_wiped).await;
            // Negative control: genuine PRX 500 failure must still emit `failed_final`.
            erase_if_configured(Some(&prx), &owner.client, &root, dm_broken).await;

            server_handle.abort();
            let events = owner
                .client
                .account_db()?
                .journal_after(0, 128)?
                .into_iter()
                .filter(|row| row.topic == HISTORY_ERASE_TOPIC)
                .collect::<Vec<_>>();

            let state_for = |conv: &str| -> Option<String> {
                events
                    .iter()
                    .rfind(|row| row.body["conversation_id"].as_str() == Some(conv))
                    .and_then(|row| row.body["state"].as_str().map(str::to_owned))
            };
            assert_eq!(
                state_for(dm_live).as_deref(),
                Some("completed"),
                "dm:<anchor> caller-keyed PRX erase must map session key and emit completed"
            );
            assert!(
                mapped_live.starts_with("rf-") && !mapped_live.contains(':'),
                "mapped session key must satisfy PRX path grammar"
            );
            assert_eq!(
                state_for(dm_bridge_wiped).as_deref(),
                Some("completed"),
                "404 session_unknown after bridge wipe must converge to completed instead of failed_final"
            );
            assert_eq!(
                state_for(dm_broken).as_deref(),
                Some("failed_final"),
                "negative control: genuine PRX 500 error must still emit failed_final"
            );
            Ok(())
        })
    }
}
