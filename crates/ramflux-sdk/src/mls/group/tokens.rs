// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! POPRF posting token buckets without daily or first-day user limits.

#![allow(clippy::too_many_arguments)]

use std::path::Path;

use ramflux_crypto::large_group::{
    LgReader, LgWriter, SignedReq, TokenBucket, TokenSecret, begin_token_batch_sized,
    finish_token_batch,
};

use super::host::{fail, finish_dec, random_bytes, read_fixed};
use super::session::{ident_call, reply_bytes, status_code};
use super::store::{GroupRow, Store, TokenPart, Wallet};
use crate::SdkError;

pub(crate) fn bucket_name(bucket: TokenBucket) -> &'static str {
    match bucket {
        TokenBucket::Post => "post",
        TokenBucket::Commit => "commit",
        TokenBucket::Open => "open",
    }
}

pub(crate) fn limited(bucket: TokenBucket, retry_after_s: Option<u64>) -> SdkError {
    match retry_after_s {
        Some(seconds) => fail("rate_limited", format!("{}:{seconds}", bucket_name(bucket))),
        None => fail("rate_limited", bucket_name(bucket)),
    }
}

fn count_u32(count: usize) -> Result<u32, SdkError> {
    u32::try_from(count).map_err(|_| fail("bad_request", "token count"))
}

fn list(wallet: &mut Wallet, bucket: TokenBucket) -> &mut Vec<TokenPart> {
    match bucket {
        TokenBucket::Post => &mut wallet.post,
        TokenBucket::Commit => &mut wallet.commit,
        TokenBucket::Open => &mut wallet.open,
    }
}

fn add_spent(wallet: &mut Wallet, bucket: TokenBucket, n: u32) {
    match bucket {
        TokenBucket::Post => wallet.spent_post = wallet.spent_post.saturating_add(n),
        TokenBucket::Commit => wallet.spent_commit = wallet.spent_commit.saturating_add(n),
        TokenBucket::Open => {}
    }
}

pub(super) const fn can_spend(
    _store: &Store,
    _group: &GroupRow,
    _count: u32,
    _now_ms: u64,
) -> bool {
    true
}

pub(crate) struct TakenTokens {
    pub secrets: Vec<TokenSecret>,
    /// Maximum single host `"tokens"` RPC round-trip duration observed during this call, or `None`
    /// when the wallet satisfied the request locally without contacting the host.
    pub max_rpc_elapsed_ms: Option<u64>,
}

pub(crate) fn settle_token_reply_timing(
    store: &Store,
    row: &mut GroupRow,
    max_rpc_elapsed_ms: Option<u64>,
    now_ms: u64,
) -> Result<bool, SdkError> {
    let Some(elapsed_ms) = max_rpc_elapsed_ms else {
        return Ok(false);
    };
    if ramflux_crypto::large_group::late_reply(0, elapsed_ms) {
        super::presentation::raise_host_unusual(store, row, "late_reply", now_ms)?;
        Ok(true)
    } else {
        let _ = super::presentation::maybe_heal_host_unusual(store, row, now_ms, true)?;
        Ok(false)
    }
}

fn persist_settled_token_timing(
    store: &Store,
    group_id: &[u8; 32],
    max_rpc_elapsed_ms: Option<u64>,
    now_ms: u64,
) -> Result<(), SdkError> {
    if let Some(elapsed_ms) = max_rpc_elapsed_ms
        && let Some(mut fresh) = store.group(group_id)?
    {
        store.project(|pending| {
            let _ = settle_token_reply_timing(pending, &mut fresh, Some(elapsed_ms), now_ms)?;
            pending.put_group_progress(&fresh)
        })?;
    }
    Ok(())
}

pub(crate) async fn take(
    store: &Store,
    group: &GroupRow,
    data_root: &Path,
    bucket: TokenBucket,
    count: usize,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<Vec<TokenSecret>, SdkError> {
    let taken = take_timed(store, group, data_root, bucket, count, now_ms, seed).await?;
    persist_settled_token_timing(store, &group.group_id, taken.max_rpc_elapsed_ms, now_ms)?;
    Ok(taken.secrets)
}

pub(crate) async fn take_timed(
    store: &Store,
    group: &GroupRow,
    data_root: &Path,
    bucket: TokenBucket,
    count: usize,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<TakenTokens, SdkError> {
    let max_rpc_elapsed_ms =
        reserve_timed(store, group, data_root, bucket, count, now_ms, seed).await?;
    if count == 0 {
        return Ok(TakenTokens { secrets: Vec::new(), max_rpc_elapsed_ms });
    }
    let secrets = consume_reserved(store, group, bucket, count, now_ms)?;
    Ok(TakenTokens { secrets, max_rpc_elapsed_ms })
}

pub(super) async fn reserve(
    store: &Store,
    group: &GroupRow,
    data_root: &Path,
    bucket: TokenBucket,
    count: usize,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<(), SdkError> {
    let max_rpc_elapsed_ms =
        reserve_timed(store, group, data_root, bucket, count, now_ms, seed).await?;
    persist_settled_token_timing(store, &group.group_id, max_rpc_elapsed_ms, now_ms)
}

async fn reserve_timed(
    store: &Store,
    group: &GroupRow,
    data_root: &Path,
    bucket: TokenBucket,
    count: usize,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<Option<u64>, SdkError> {
    if bucket != TokenBucket::Open {
        super::ownership::require_active(&super::commit::load_group(store, &group.group_id)?)?;
    }
    if count == 0 {
        return Ok(None);
    }
    let mut wallet = store.wallet(&group.group_id)?;
    if wallet.te != group.te {
        wallet.te = group.te;
        wallet.post.clear();
        wallet.commit.clear();
        wallet.open.clear();
    }
    let mut max_rpc_elapsed_ms = None;
    match ensure(
        store,
        group,
        data_root,
        &mut wallet,
        bucket,
        count,
        now_ms,
        seed,
        &mut max_rpc_elapsed_ms,
    )
    .await
    {
        Err(SdkError::Mls { code: "token_epoch_stale", .. }) => {
            let current = super::commit::load_group(store, &group.group_id)?;
            wallet.te = current.te;
            wallet.post.clear();
            wallet.commit.clear();
            wallet.open.clear();
            ensure(
                store,
                &current,
                data_root,
                &mut wallet,
                bucket,
                count,
                now_ms,
                seed,
                &mut max_rpc_elapsed_ms,
            )
            .await?;
        }
        result => result?,
    }
    if bucket != TokenBucket::Open {
        super::ownership::require_active(&super::commit::load_group(store, &group.group_id)?)?;
    }
    store.put_wallet(&group.group_id, &wallet)?;
    Ok(max_rpc_elapsed_ms)
}

pub(super) fn consume_reserved(
    store: &Store,
    group: &GroupRow,
    bucket: TokenBucket,
    count: usize,
    _now_ms: u64,
) -> Result<Vec<TokenSecret>, SdkError> {
    let current = if bucket == TokenBucket::Open {
        store.group(&group.group_id)?.unwrap_or_else(|| group.clone())
    } else {
        super::commit::load_group(store, &group.group_id)?
    };
    if bucket != TokenBucket::Open {
        super::ownership::require_active(&current)?;
    }
    let mut wallet = store.wallet(&group.group_id)?;
    let width = count_u32(count)?;
    if wallet.te != current.te || list(&mut wallet, bucket).len() < count {
        return Err(limited(bucket, None));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let part = list(&mut wallet, bucket).pop().ok_or_else(|| limited(bucket, None))?;
        out.push(TokenSecret::from_parts(part.te, bucket, part.input, part.output));
    }
    add_spent(&mut wallet, bucket, width);
    store.put_wallet(&group.group_id, &wallet)?;
    Ok(out)
}

async fn ensure(
    store: &Store,
    group: &GroupRow,
    data_root: &Path,
    wallet: &mut Wallet,
    bucket: TokenBucket,
    count: usize,
    now_ms: u64,
    seed: &[u8; 32],
    max_rpc_elapsed_ms: &mut Option<u64>,
) -> Result<(), SdkError> {
    while list(wallet, bucket).len() < count {
        let need = count - list(wallet, bucket).len();
        issue(store, group, data_root, wallet, bucket, need, now_ms, seed, max_rpc_elapsed_ms)
            .await?;
        store.put_wallet(&group.group_id, wallet)?;
    }
    Ok(())
}

async fn issue(
    store: &Store,
    group: &GroupRow,
    data_root: &Path,
    wallet: &mut Wallet,
    bucket: TokenBucket,
    count: usize,
    _now_ms: u64,
    seed: &[u8; 32],
    max_rpc_elapsed_ms: &mut Option<u64>,
) -> Result<(), SdkError> {
    let count = count.min(bucket.batch_max());
    if count == 0 {
        return Ok(());
    }
    let request = begin_token_batch_sized(bucket, count)
        .map_err(|error| fail("internal", error.to_string()))?;
    let request_id: [u8; 16] = random_bytes()?;
    let mut body = LgWriter::default();
    body.u32(group.te).u8(bucket.code()).fixed(&request_id).u32(count_u32(count)?);
    for element in &request.blinded {
        body.fixed(element);
    }
    let signed = SignedReq::sign("tokens", &group.group_id, seed, body.finish());
    let rpc_started = std::time::Instant::now();
    let reply =
        ident_call(&group.host_node_id, data_root, group.group_id, "tokens", &signed.encode())
            .await?;
    let rpc_elapsed_ms = u64::try_from(rpc_started.elapsed().as_millis())
        .map_err(|_| fail("internal", "token response elapsed time"))?;
    *max_rpc_elapsed_ms =
        Some(max_rpc_elapsed_ms.map_or(rpc_elapsed_ms, |prev| prev.max(rpc_elapsed_ms)));
    if reply.status == "token_epoch_stale" {
        let te = reply.te.ok_or_else(|| fail("bad_request", "missing current token epoch"))?;
        if te <= group.te {
            return Err(fail("policy_rejected", "token epoch rollback"));
        }
        let mut current = super::commit::load_group(store, &group.group_id)?;
        current.te = te;
        store.put_group_progress(&current)?;
        return Err(fail("token_epoch_stale", "token epoch refreshed"));
    }
    if reply.status != "ok" {
        tracing::debug!(group_id = %super::host::b64(&group.group_id), bucket = bucket_name(bucket), status = %reply.status, "group token issuance refused");
        return Err(issuance_refusal(bucket, &reply.status));
    }
    let bytes = reply_bytes(&reply)?;
    let proof_at = bytes.len().checked_sub(64).ok_or_else(|| fail("bad_request", "token reply"))?;
    if proof_at == 0 || !proof_at.is_multiple_of(32) {
        return Err(fail("bad_request", "token reply length"));
    }
    let mut dec = LgReader::new(&bytes);
    let mut evaluated = Vec::with_capacity(proof_at / 32);
    for _ in 0..proof_at / 32 {
        evaluated.push(read_fixed(&mut dec)?);
    }
    let proof = read_fixed::<64>(&mut dec)?;
    finish_dec(&dec)?;
    let secrets = finish_token_batch(
        &request,
        &evaluated,
        &proof,
        &group.token_root_pk,
        &group.group_id,
        group.te,
    )
    .map_err(|error| fail("internal", error.to_string()))?;
    for secret in secrets {
        let (te, bucket, input, output) = secret.to_parts();
        list(wallet, bucket).push(TokenPart { te, bucket: bucket.code(), input, output });
    }
    Ok(())
}

// Preserve source-gate provenance so the existing post retry keeps its durable row.
fn issuance_refusal(bucket: TokenBucket, status: &str) -> SdkError {
    let code = status_code(status);
    if code == "rate_limited" && status != "rate_limited" {
        return limited(bucket, None);
    }
    fail(code, status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_refusal_is_retryable_while_wallet_refusals_keep_their_bucket() {
        for bucket in [TokenBucket::Open, TokenBucket::Post, TokenBucket::Commit] {
            let source = issuance_refusal(bucket, "rate_limited");
            assert!(
                super::super::pacing::is_gateway_refusal(&source),
                "source refusal must reach the post retry path"
            );
            for status in ["quota", "paced"] {
                let wallet = issuance_refusal(bucket, status);
                assert!(
                    !super::super::pacing::is_gateway_refusal(&wallet),
                    "host wallet refusal must retain its classification"
                );
                assert!(
                    matches!(wallet, SdkError::Mls { code: "rate_limited", detail } if detail == bucket_name(bucket)),
                    "host refusal must identify the wallet"
                );
            }
        }
    }

    fn seeded_token_group(group_id: [u8; 32], created_at_ms: u64) -> GroupRow {
        GroupRow {
            group_id,
            name: "Token Timing Group".to_owned(),
            description: String::new(),
            host_node_id: "node.test".to_owned(),
            approval: false,
            created_at_ms,
            joined_at_ms: created_at_ms,
            owner_seed: [11_u8; 32],
            owner_p: [12_u8; 32],
            authority_hash: group_id,
            ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
            dissolved_seq: None,
            join_pk: vec![13_u8; 32],
            join_sk: [14_u8; 32],
            mention_key: [15_u8; 32],
            epoch: 1,
            log_seq: 8,
            applied_seq: 8,
            te: 3,
            floor_seq: 1,
            leaf_count: 3,
            own_leaf: 0,
            admin: true,
            read_log_seq: 8,
            genesis: Vec::new(),
            token_root_pk: [16_u8; 32],
            warnings: Vec::new(),
            open_per_day: 0,
            open_spent: 0,
            member: true,
            removed: false,
            last_commit_ms: 0,
        }
    }

    #[test]
    fn fast_token_reply_hours_into_epoch_never_flags_late_reply_and_stalled_reply_does()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture =
            crate::client::native_test_support::account::blocking("group-token-timing", "local")?;
        let client = &fixture.client;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = super::super::GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let group_id = [61_u8; 32];
        let roll_at = 1_700_000_000_000;
        let mut group = seeded_token_group(group_id, roll_at);
        store.put_group(&group)?;

        // Seed privacy with a roll from 5 hours ago (well past the former 180 s false-positive cutoff).
        let mut privacy = store.privacy(&group_id)?;
        super::super::post::draw_u(&mut privacy, roll_at, group.te)?;
        store.put_privacy(&group_id, &privacy)?;
        let five_hours_later = roll_at + 5 * 60 * 60 * 1000;

        // 1. Negative control: 50 ms host token reply 5 hours into the epoch must NOT raise late_reply.
        let late_50ms = settle_token_reply_timing(&store, &mut group, Some(50), five_hours_later)?;
        store.put_group_progress(&group)?;
        assert!(!late_50ms, "50 ms token reply hours into an epoch must not flag late_reply");
        assert!(
            !super::super::presentation::has_host_unusual(
                &store.group(&group_id)?.expect("test: group row"),
            ),
            "50 ms token reply must leave group warnings free of host_unusual"
        );

        // 2. Boundary negative control: exact 30,000 ms reply is still within SKEW_MS budget.
        let late_boundary = settle_token_reply_timing(
            &store,
            &mut group,
            Some(ramflux_crypto::large_group::SKEW_MS),
            five_hours_later + 1_000,
        )?;
        assert!(!late_boundary, "30 s boundary token reply must not flag late_reply");

        // 3. Positive sensitivity control: 30,001 ms stalled token reply MUST raise late_reply.
        let stalled_at = five_hours_later + 2_000;
        let late_stalled = settle_token_reply_timing(
            &store,
            &mut group,
            Some(ramflux_crypto::large_group::SKEW_MS + 1),
            stalled_at,
        )?;
        store.put_group_progress(&group)?;
        assert!(late_stalled, "30,001 ms stalled token reply must flag late_reply");
        let stored = store.group(&group_id)?.expect("test: group row");
        assert!(
            stored.warnings.iter().any(|w| {
                w.code == "host_unusual" && w.params == serde_json::json!({ "kind": "late_reply" })
            }),
            "stalled token reply must persist host_unusual(late_reply)"
        );
        store.clear_publications(&group_id)?;

        // 4. Cached wallet hit (`None` RPC elapsed) and same-instant fast RPC must NOT erase a warning raised at `stalled_at`.
        let cached_hit = settle_token_reply_timing(&store, &mut group, None, stalled_at + 500)?;
        assert!(!cached_hit, "local wallet hit does not contact host");
        let same_turn_fast = settle_token_reply_timing(&store, &mut group, Some(40), stalled_at)?;
        assert!(!same_turn_fast, "fast token reply does not raise late_reply");
        assert!(
            super::super::presentation::has_host_unusual(&group),
            "same-turn fast token reply at identical now_ms must not erase the just-raised warning"
        );

        // 5. Self-heal control: subsequent fast 40 ms host token batch at a strictly later timestamp clears host_unusual.
        persist_settled_token_timing(&store, &group_id, Some(40), stalled_at + 5_000)?;
        group = store.group(&group_id)?.expect("test: group row");
        assert!(
            !super::super::presentation::has_host_unusual(&group),
            "subsequent fast token issuance must self-heal host_unusual"
        );
        let pubs: Vec<_> = store
            .publications(&group_id)?
            .into_iter()
            .filter(|p| p.event.kind == "warning")
            .collect();
        assert_eq!(pubs.len(), 1, "expected cleared warning publication");
        assert_eq!(
            pubs[0].event.body,
            Some(serde_json::json!({
                "code": "host_unusual",
                "params": { "kind": "late_reply" },
                "cleared": true
            })),
            "token self-heal must emit cleared=true warning event"
        );

        // 6. Two-phase reserve persistence control: `persist_settled_token_timing` persists late_reply onto stored GroupRow.
        store.clear_publications(&group_id)?;
        persist_settled_token_timing(
            &store,
            &group_id,
            Some(ramflux_crypto::large_group::SKEW_MS + 5),
            stalled_at + 10_000,
        )?;
        assert!(
            super::super::presentation::has_host_unusual(
                &store.group(&group_id)?.expect("test: group row"),
            ),
            "two-phase token reserve timing settlement must persist late_reply"
        );
        Ok(())
    }
}
