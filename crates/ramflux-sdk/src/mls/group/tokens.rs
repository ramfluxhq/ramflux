// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Posting token buckets. Open quota is stored and shown; it is not a local refusal.

#![allow(clippy::too_many_arguments)]

use std::path::Path;

use ramflux_crypto::large_group::{
    LgReader, LgWriter, SignedReq, TokenBucket, TokenSecret, begin_token_batch_sized,
    finish_token_batch,
};

use super::host::{
    OPEN_PER_DAY_PLACEHOLDER, fail, finish_dec, first_day, random_bytes, read_fixed,
};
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

fn spent(wallet: &Wallet, bucket: TokenBucket) -> u32 {
    match bucket {
        TokenBucket::Post => wallet.spent_post,
        TokenBucket::Commit => wallet.spent_commit,
        TokenBucket::Open => 0,
    }
}

fn add_spent(wallet: &mut Wallet, bucket: TokenBucket, n: u32) {
    match bucket {
        TokenBucket::Post => wallet.spent_post = wallet.spent_post.saturating_add(n),
        TokenBucket::Commit => wallet.spent_commit = wallet.spent_commit.saturating_add(n),
        TokenBucket::Open => {}
    }
}

fn limit_of(bucket: TokenBucket, group: &GroupRow, now_ms: u64) -> u32 {
    let quota = bucket.quota(OPEN_PER_DAY_PLACEHOLDER);
    let is_owner = super::display::our_p(&group.owner_seed) == group.owner_p;
    if !is_owner && first_day(group.joined_at_ms, now_ms) { quota.first_day } else { quota.per_day }
}

fn roll_day(wallet: &mut Wallet, now_ms: u64) {
    if wallet.day_start_ms == 0 {
        wallet.day_start_ms = now_ms;
        return;
    }
    if now_ms.saturating_sub(wallet.day_start_ms) >= 24 * 60 * 60 * 1000 {
        wallet.day_start_ms = now_ms;
        wallet.spent_post = 0;
        wallet.spent_commit = 0;
    }
}

pub(super) fn can_spend(
    store: &Store,
    group: &GroupRow,
    count: u32,
    now_ms: u64,
) -> Result<bool, SdkError> {
    Ok(commit_balance(store, group, now_ms)?.1 >= count)
}

pub(super) fn commit_balance(
    store: &Store,
    group: &GroupRow,
    now_ms: u64,
) -> Result<(u32, u32), SdkError> {
    let mut wallet = store.wallet(&group.group_id)?;
    roll_day(&mut wallet, now_ms);
    let limit = limit_of(TokenBucket::Commit, group, now_ms);
    Ok((limit, limit.saturating_sub(wallet.spent_commit)))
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
    reserve(store, group, data_root, bucket, count, now_ms, seed).await?;
    if count == 0 {
        return Ok(Vec::new());
    }
    consume_reserved(store, group, bucket, count, now_ms)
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
    if bucket != TokenBucket::Open {
        super::ownership::require_active(&super::commit::load_group(store, &group.group_id)?)?;
    }
    if count == 0 {
        return Ok(());
    }
    let mut wallet = store.wallet(&group.group_id)?;
    roll_day(&mut wallet, now_ms);
    if wallet.te != group.te {
        wallet.te = group.te;
        wallet.post.clear();
        wallet.commit.clear();
        wallet.open.clear();
    }
    let cap = limit_of(bucket, group, now_ms);
    let width = count_u32(count)?;
    if bucket != TokenBucket::Open {
        let used = spent(&wallet, bucket);
        if used.saturating_add(width) > cap {
            return Err(limited(bucket, None));
        }
    }
    match ensure(store, group, data_root, &mut wallet, bucket, count, now_ms, seed).await {
        Err(SdkError::Mls { code: "token_epoch_stale", .. }) => {
            let current = super::commit::load_group(store, &group.group_id)?;
            wallet.te = current.te;
            wallet.post.clear();
            wallet.commit.clear();
            wallet.open.clear();
            ensure(store, &current, data_root, &mut wallet, bucket, count, now_ms, seed).await?;
        }
        result => result?,
    }
    if bucket != TokenBucket::Open {
        super::ownership::require_active(&super::commit::load_group(store, &group.group_id)?)?;
    }
    store.put_wallet(&group.group_id, &wallet)
}

pub(super) fn consume_reserved(
    store: &Store,
    group: &GroupRow,
    bucket: TokenBucket,
    count: usize,
    now_ms: u64,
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
    roll_day(&mut wallet, now_ms);
    let width = count_u32(count)?;
    if wallet.te != current.te
        || (bucket != TokenBucket::Open
            && spent(&wallet, bucket).saturating_add(width) > limit_of(bucket, &current, now_ms))
        || list(&mut wallet, bucket).len() < count
    {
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
) -> Result<(), SdkError> {
    let have = list(wallet, bucket).len();
    if have >= count {
        return Ok(());
    }
    let need = count - have;
    issue(store, group, data_root, wallet, bucket, need, now_ms, seed).await?;
    store.put_wallet(&group.group_id, wallet)?;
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
    let reply =
        ident_call(&group.host_node_id, data_root, group.group_id, "tokens", &signed.encode())
            .await?;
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

pub(crate) fn quota_view(group: &GroupRow, wallet: &Wallet, now_ms: u64) -> QuotaView {
    QuotaView {
        post_limit: limit_of(TokenBucket::Post, group, now_ms),
        post_spent: wallet.spent_post,
        post_first_day: TokenBucket::Post.quota(OPEN_PER_DAY_PLACEHOLDER).first_day,
        commit_limit: limit_of(TokenBucket::Commit, group, now_ms),
        commit_spent: wallet.spent_commit,
        commit_first_day: TokenBucket::Commit.quota(OPEN_PER_DAY_PLACEHOLDER).first_day,
        open_per_day: group.open_per_day,
        open_first_day: OPEN_PER_DAY_PLACEHOLDER.div_ceil(3),
    }
}

pub(crate) struct QuotaView {
    pub post_limit: u32,
    pub post_spent: u32,
    pub post_first_day: u32,
    pub commit_limit: u32,
    pub commit_spent: u32,
    pub commit_first_day: u32,
    pub open_per_day: u32,
    pub open_first_day: u32,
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

    #[test]
    fn group_owner_uses_full_daily_quota_on_day_one_while_joiners_stay_on_first_day_cap() {
        let owner_seed = [9_u8; 32];
        let owner_p = super::super::display::our_p(&owner_seed);
        let mut group = GroupRow {
            group_id: [1_u8; 32],
            name: "QA-Group-01".into(),
            host_node_id: "vd2.example.org".into(),
            approval: true,
            created_at_ms: 10_000,
            joined_at_ms: 10_000,
            owner_seed,
            owner_p,
            authority_hash: [1_u8; 32],
            ban_set_hash: [2_u8; 32],
            dissolved_seq: None,
            join_pk: vec![3_u8; 32],
            join_sk: [4_u8; 32],
            mention_key: [5_u8; 32],
            epoch: 1,
            log_seq: 1,
            applied_seq: 1,
            te: 1,
            floor_seq: 0,
            leaf_count: 1,
            own_leaf: 0,
            admin: true,
            read_log_seq: 1,
            genesis: Vec::new(),
            token_root_pk: [6_u8; 32],
            warnings: Vec::new(),
            open_per_day: OPEN_PER_DAY_PLACEHOLDER,
            open_spent: 0,
            member: true,
            removed: false,
            last_commit_ms: 10_000,
        };
        assert_eq!(limit_of(TokenBucket::Commit, &group, 20_000), 96);

        // Negative control: a non-owner leaf within 24h keeps the 16-token first-day probation cap.
        group.owner_p = [0xAA; 32];
        assert_eq!(limit_of(TokenBucket::Commit, &group, 20_000), 16);
    }
}
