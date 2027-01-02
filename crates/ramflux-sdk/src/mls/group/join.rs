// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Invite, own-device and rejoin. `join_key_stale` is an internal re-seal, never a result.

#![allow(clippy::too_many_arguments)]

use ed25519_dalek::{Signer, SigningKey};
use openmls_traits::types::HpkeCiphertext;
use ramflux_crypto::custody::{DeviceChainCapability, HybridVerifyingKey, verify_device_chain};
use ramflux_crypto::large_group::{
    JoinKind, JoinRequest, LgReader, LgWriter, TokenBucket, invite_proof_message, join_bind,
    join_proof_sign, key_ack_sign, key_ack_verify,
};
use ramflux_mls::{GroupKind, Mls};
use ramflux_protocol::domain::LG_JOIN_V1;
use serde_json::{Value, json};

use super::host::{
    b64, fail, finish_dec, join_attempt_allowed, put_var, read_fixed, read_var, roster_plain,
    split_key_ack,
};
use super::session::{ident_call, reply_bytes, status_code};
use super::store::{GroupRow, PendingRow, Store};
use super::tokens::take;
use crate::SdkError;
use crate::mls::kv_adapter::SqlMlsKv;

pub(super) const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const PENDING_CAP: usize = 100;
const RETRY_AFTER_S: u64 = 10;

pub(crate) fn refused(reason: &str, params: Value) -> super::JoinOutcome {
    super::JoinOutcome::Refused { reason: reason.to_owned(), params }
}

pub(crate) fn pending_outcome(row: &PendingRow) -> super::JoinOutcome {
    super::JoinOutcome::Pending {
        request_id: row.request_id.clone(),
        reason: row.reason.clone(),
        expires_at: row.expires_at,
    }
}

fn retry_params(secs: Option<u64>) -> Value {
    secs.map_or(Value::Null, |retry| json!({ "retry_after_s": retry }))
}

struct IdentityMaterial {
    anchor: String,
    device_id: String,
    device_epoch: u64,
    device_set_epoch: u64,
    signer: Box<dyn ramflux_mls::DeviceCertSigner>,
    signing_pk: Box<[u8; ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES]>,
    chain: Vec<u8>,
    ai_flag: u8,
}

fn identity_of(client: &crate::RamfluxClient) -> Result<IdentityMaterial, SdkError> {
    let identity = client
        .mls_device_identity()?
        .ok_or_else(|| fail("internal", "the account has no device identity"))?;
    let kind = ramflux_crypto::custody::device_chain_principal_kind(&identity.device_chain)
        .map_err(|error| fail("internal", error.to_string()))?;
    Ok(IdentityMaterial {
        anchor: identity.account_anchor,
        device_id: identity.device_id,
        device_epoch: identity.device_epoch,
        device_set_epoch: identity.device_set_epoch,
        signer: identity.signer,
        signing_pk: identity.device_signing_pk,
        chain: identity.device_chain,
        ai_flag: u8::from(kind != ramflux_protocol::PrincipalKind::Human),
    })
}

fn credential_bytes(id: &IdentityMaterial, p: &[u8; 32]) -> Result<Vec<u8>, SdkError> {
    let message = ramflux_mls::credential::device::cert_message(
        ramflux_mls::DEFAULT_SUITE_CODE,
        p,
        &id.anchor,
        &id.device_id,
        id.device_epoch,
    );
    let signature = id.signer.sign_cert(&message).map_err(SdkError::from)?;
    let mut enc = LgWriter::default();
    enc.u8(ramflux_mls::CREDENTIAL_VERSION);
    put_var(&mut enc, id.anchor.as_bytes());
    put_var(&mut enc, id.device_id.as_bytes());
    enc.u64(id.device_epoch).u64(id.device_set_epoch).fixed(&*id.signing_pk).fixed(&*signature);
    Ok(enc.finish())
}

fn seal(join_pk: &[u8], plain: &[u8]) -> Result<Vec<u8>, SdkError> {
    let sealed = super::join_key::seal(join_pk, LG_JOIN_V1.as_bytes(), &[], plain)
        .map_err(|error| fail("internal", format!("hpke seal {error:?}")))?;
    let mut enc = LgWriter::default();
    put_var(&mut enc, sealed.kem_output.as_slice());
    put_var(&mut enc, sealed.ciphertext.as_slice());
    Ok(enc.finish())
}

pub(crate) fn open_sealed(join_sk: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, SdkError> {
    let mut dec = LgReader::new(sealed);
    let kem = read_var(&mut dec, ramflux_crypto::large_group::MAX_JOIN_PK_BYTES)?.to_vec();
    let ct = read_var(&mut dec, 64 * 1024)?.to_vec();
    finish_dec(&dec)?;
    let input = HpkeCiphertext { kem_output: kem.into(), ciphertext: ct.into() };
    super::join_key::open(join_sk, LG_JOIN_V1.as_bytes(), &[], &input)
        .map_err(|error| fail("bad_request", format!("hpke open {error:?}")))
}

pub(crate) struct OpenedRoster {
    pub p: [u8; 32],
    pub credential: Vec<u8>,
    pub device_chain: Vec<u8>,
    pub ai_flag: u8,
    pub role: u8,
    pub mention_key: [u8; 32],
    pub self_name: Option<String>,
    pub member_proof: Vec<u8>,
    pub key_ack: [u8; 64],
}

pub(crate) fn parse_opened(plain: &[u8]) -> Result<OpenedRoster, SdkError> {
    let (body, ack) =
        split_key_ack(plain).ok_or_else(|| fail("bad_request", "roster truncated"))?;
    let mut dec = LgReader::new(body);
    let p = read_fixed::<32>(&mut dec)?;
    let credential = read_var(&mut dec, ramflux_mls::MAX_CREDENTIAL_BYTES)?.to_vec();
    let device_chain =
        read_var(&mut dec, ramflux_crypto::custody::MAX_DEVICE_CHAIN_BYTES)?.to_vec();
    let ai_flag = dec.u8().map_err(|error| fail("bad_request", error.to_string()))?;
    let role = dec.u8().map_err(|error| fail("bad_request", error.to_string()))?;
    let mention_key = read_fixed::<32>(&mut dec)?;
    let name = read_var(&mut dec, 64)?;
    let self_name = if name.is_empty() {
        None
    } else {
        Some(String::from_utf8(name.to_vec()).map_err(|_| fail("bad_request", "self_name"))?)
    };
    let member_proof = read_var(&mut dec, 64)?.to_vec();
    finish_dec(&dec)?;
    Ok(OpenedRoster {
        p,
        credential,
        device_chain,
        ai_flag,
        role,
        mention_key,
        self_name,
        member_proof,
        key_ack: *ack,
    })
}

pub(crate) fn roster_checks(
    group_id: &[u8; 32],
    roster: &OpenedRoster,
    join_pk_id: &[u8; 32],
) -> Result<(), SdkError> {
    key_ack_verify(&roster.p, group_id, join_pk_id, &roster.key_ack)
        .map_err(|error| fail("host_unusual", error.to_string()))?;
    let mut dec = LgReader::new(&roster.credential);
    if dec.u8().map_err(|error| fail("bad_request", error.to_string()))?
        != ramflux_mls::CREDENTIAL_VERSION
    {
        return Err(fail("credential_rejected", "group roster credential version"));
    }
    let anchor = read_var(&mut dec, 256)?;
    let device = read_var(&mut dec, 256)?;
    let epoch = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
    let _device_set_epoch = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
    let pk =
        Box::new(read_fixed::<{ ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES }>(&mut dec)?);
    let signature =
        Box::new(read_fixed::<{ ramflux_protocol::custody::HYBRID_SIGNATURE_BYTES }>(&mut dec)?);
    let anchor = std::str::from_utf8(anchor).map_err(|_| fail("bad_request", "anchor"))?;
    let device = std::str::from_utf8(device).map_err(|_| fail("bad_request", "device"))?;
    let message = ramflux_mls::credential::device::cert_message(
        ramflux_mls::DEFAULT_SUITE_CODE,
        &roster.p,
        anchor,
        device,
        epoch,
    );
    HybridVerifyingKey::from_bytes(&*pk)
        .map_err(|_| fail("credential_rejected", "device signing key"))?
        .verify(&message, &*signature)
        .map_err(|_| {
            fail("credential_rejected", "device certificate does not bind this group pseudonym")
        })?;
    let verified = verify_device_chain(
        &roster.device_chain,
        anchor,
        device,
        epoch,
        &pk,
        DeviceChainCapability::Group,
    )
    .map_err(|error| fail("host_unusual", error.to_string()))?;
    if roster.ai_flag != u8::from(verified.principal_kind != ramflux_protocol::PrincipalKind::Human)
    {
        return Err(fail("policy_rejected", "roster principal kind"));
    }
    finish_dec(&dec)?;
    Ok(())
}

struct Minted {
    p: [u8; 32],
    seed: [u8; 32],
    key_package: Vec<u8>,
}

fn leaf_secret(
    store_kv: &ramflux_storage::MlsKvStore,
    public: &[u8],
) -> Result<[u8; 32], SdkError> {
    let raw = store_kv
        .get(ramflux_mls::RF_LABEL_LEAF_SIG, public)
        .map_err(super::host::storage_err)?
        .ok_or_else(|| fail("internal", "leaf signing key is missing"))?;
    raw.as_slice().try_into().map_err(|_| fail("internal", "leaf secret length"))
}

pub(crate) fn fresh_join_key() -> Result<(Vec<u8>, [u8; 32]), SdkError> {
    super::join_key::fresh()
}

fn invite_auth(
    invite_sk: &[u8; 32],
    gid: &[u8; 32],
    p: &[u8; 32],
    join_pk_id: &[u8; 32],
    invite_id: &[u8; 16],
) -> Vec<u8> {
    let sig = SigningKey::from_bytes(invite_sk)
        .sign(&invite_proof_message(gid, p, join_pk_id))
        .to_bytes();
    let mut auth = invite_id.to_vec();
    auth.extend_from_slice(&sig);
    auth
}

async fn post_join(
    endpoint: &str,
    root: &std::path::Path,
    group_id: [u8; 32],
    member: bool,
    body: &[u8],
    seed: Option<&[u8; 32]>,
    store: &Store,
    group: Option<&GroupRow>,
    now_ms: u64,
) -> Result<crate::gateway::GroupHostReply, SdkError> {
    if member {
        let group = group.ok_or_else(|| fail("not_member", "group"))?;
        let seed = seed.ok_or_else(|| fail("internal", "member seed"))?;
        return super::session::member_op(
            endpoint,
            super::session::MemberContext { root, store },
            group_id,
            "join",
            body,
            || super::commit::open_frame(store, group, root, now_ms, seed),
        )
        .await;
    }
    ident_call(endpoint, root, group_id, "join", body).await
}

type JoinPlain<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, SdkError>;

async fn send_attempts(
    endpoint: &str,
    root: &std::path::Path,
    group_id: [u8; 32],
    member: bool,
    kind: JoinKind,
    key_package: &[u8],
    auth_of: impl Fn(&[u8; 32]) -> Vec<u8>,
    mut join_pk: Vec<u8>,
    plain_of: JoinPlain<'_>,
    seed: Option<&[u8; 32]>,
    store: &Store,
    group: Option<&GroupRow>,
    now_ms: u64,
    ticket: &mut PendingRow,
) -> Result<crate::gateway::GroupHostReply, SdkError> {
    let mut used = 0_u8;
    let reply_hpke_pk = super::join_key::public_of(&ticket.reply_hpke_sk)?;
    if join_pk.is_empty() {
        join_pk =
            probe_join_key(endpoint, root, group_id, kind, key_package, &auth_of, ticket, now_ms)
                .await?;
    }
    loop {
        if !join_attempt_allowed(used) {
            return Err(fail("rate_limited", format!("commit:{RETRY_AFTER_S}")));
        }
        used = used.saturating_add(1);
        let plain = plain_of(&join_pk)?;
        let sealed = seal(&join_pk, &plain)?;
        let join_pk_id = *blake3::hash(&join_pk).as_bytes();
        let mut request = JoinRequest {
            kind,
            key_package: key_package.to_vec(),
            auth: Vec::new(),
            join_pk_id,
            sealed,
            request_nonce: ticket.request_nonce,
            reply_hpke_pk: reply_hpke_pk.clone(),
            request_signature: [0; 64],
        };
        request.sign(&group_id, &ticket.seed);
        if kind.token_bucket().is_some() {
            let bind = join_bind(&request);
            let group = group.ok_or_else(|| fail("not_member", "group"))?;
            let owner = seed.ok_or_else(|| fail("internal", "seed"))?;
            let mut secrets =
                take(store, group, root, TokenBucket::Commit, 1, now_ms, owner).await?;
            let secret = secrets.pop().ok_or_else(|| fail("rate_limited", "commit"))?;
            request.auth = secret.bind(&bind).to_bytes().to_vec();
        } else {
            request.auth = auth_of(&join_pk_id);
        }
        ticket.last_submit_ms = now_ms;
        ticket.request_hash = request.request_hash(&group_id);
        ticket.submission = request.encode();
        if !matches!(save_pending(store, ticket.clone())?, super::JoinOutcome::Pending { .. }) {
            return Err(fail("rate_limited", "pending join capacity"));
        }
        let reply = post_join(
            endpoint,
            root,
            group_id,
            member,
            &request.encode(),
            seed,
            store,
            group,
            now_ms,
        )
        .await?;
        if reply.status == "join_key_stale"
            && let Some(next) = reply.join_pk.as_deref()
        {
            join_pk = stale_join_key(next)?;
            continue;
        }
        rate_limit_reply(&reply, now_ms)?;
        return Ok(reply);
    }
}

fn stale_join_key(text: &str) -> Result<Vec<u8>, SdkError> {
    let key = super::host::b64_bytes(text)?;
    if key.is_empty() || key.len() > ramflux_crypto::large_group::MAX_JOIN_PK_BYTES {
        return Err(fail("bad_request", "join key length"));
    }
    Ok(key)
}

fn rate_limit_reply(reply: &crate::gateway::GroupHostReply, now_ms: u64) -> Result<(), SdkError> {
    if reply.status == "join_rate_limited" || reply.status == "quota" {
        let detail = match reply.retry_at_ms {
            Some(at) => {
                let secs = at.saturating_sub(now_ms).div_ceil(1000);
                format!("commit:{secs}")
            }
            None => "commit".to_owned(),
        };
        return Err(fail("rate_limited", detail));
    }
    Ok(())
}

/// An invite link carries no join key (an X-Wing key does not fit the 512-byte link), so the
/// first invite request names no key: the host checks the invite row and proof, then answers
/// `join_key_stale` with the current key, exactly as for a key rotated after the link was made.
/// Nothing is stored and no invite use is counted; the probe is not a join attempt.
async fn probe_join_key(
    endpoint: &str,
    root: &std::path::Path,
    group_id: [u8; 32],
    kind: JoinKind,
    key_package: &[u8],
    auth_of: &impl Fn(&[u8; 32]) -> Vec<u8>,
    ticket: &PendingRow,
    now_ms: u64,
) -> Result<Vec<u8>, SdkError> {
    if kind != JoinKind::Invite {
        return Err(fail("internal", "only an invite join starts without a join key"));
    }
    let unknown = [0_u8; 32];
    let mut request = JoinRequest {
        kind,
        key_package: key_package.to_vec(),
        auth: auth_of(&unknown),
        join_pk_id: unknown,
        sealed: Vec::new(),
        request_nonce: ticket.request_nonce,
        reply_hpke_pk: super::join_key::public_of(&ticket.reply_hpke_sk)?,
        request_signature: [0; 64],
    };
    request.sign(&group_id, &ticket.seed);
    let reply = ident_call(endpoint, root, group_id, "join", &request.encode()).await?;
    if reply.status == "join_key_stale"
        && let Some(next) = reply.join_pk.as_deref()
    {
        return stale_join_key(next);
    }
    rate_limit_reply(&reply, now_ms)?;
    if reply.status == "ok" {
        return Err(fail("internal", "the host accepted a join without a key"));
    }
    Err(fail(status_code(&reply.status), reply.status))
}

fn save_pending(store: &Store, row: PendingRow) -> Result<super::JoinOutcome, SdkError> {
    store.project(|pending| {
        let mut rows = pending.pending()?;
        rows.retain(|item| item.group_id != row.group_id);
        if rows.len() >= PENDING_CAP {
            return Ok(refused("rate_limited", Value::Null));
        }
        let outcome = pending_outcome(&row);
        super::join_operation::bind_pending(pending, &row)?;
        rows.push(row);
        pending.put_pending(&rows)?;
        Ok(outcome)
    })
}

pub(crate) async fn join_invite(
    client: &crate::RamfluxClient,
    mls: &Mls<SqlMlsKv>,
    store: &Store,
    link: &str,
    now_ms: u64,
) -> Result<super::JoinOutcome, SdkError> {
    let parts = match super::host::parse_invite_link(link) {
        Ok(parts) => parts,
        Err(error) => return Ok(outcome_err(&error, "link_invalid")),
    };
    if parts.expires_at <= now_ms {
        return Ok(refused("invite_expired", json!({ "expired_at": parts.expires_at })));
    }
    if let Some(group) = store.group(&parts.group_id)?
        && group.member
        && !group.removed
    {
        return Ok(refused("already_member", json!({ "group_id": b64(&parts.group_id) })));
    }
    let existing =
        store.pending()?.into_iter().find(|row| row.link == link && row.group_id == parts.group_id);
    if let Some(mut row) = existing {
        super::join_operation::attach(store, &mut row, link)?;
        return save_pending(store, row);
    }
    if store.pending()?.len() >= PENDING_CAP {
        return Ok(refused("rate_limited", Value::Null));
    }
    let root = data_root(client)?;
    let minted = mint_with_store(mls, store)?;
    let id = identity_of(client)?;
    let cred = credential_bytes(&id, &minted.p)?;
    let chain = id.chain.clone();
    let ai = id.ai_flag;
    let mention = super::host::random_bytes::<32>()?;
    let self_name = local_name_bytes(client);
    let p = minted.p;
    let seed = minted.seed;
    let gid = parts.group_id;
    let invite_sk = parts.invite_sk;
    let invite_id = parts.invite_id;
    let plain_of = move |join_pk: &[u8]| {
        let ack = key_ack_sign(&seed, &gid, blake3::hash(join_pk).as_bytes());
        Ok(roster_plain(
            &p,
            &cred,
            &chain,
            ai,
            super::host::ROLE_MEMBER,
            &mention,
            &self_name,
            &[],
            &ack,
        ))
    };
    let mut ticket = fresh_pending(
        &minted,
        parts.group_id,
        parts.host_node_id.clone(),
        link.to_owned(),
        mention,
        now_ms,
    )?;
    super::join_operation::attach(store, &mut ticket, link)?;
    let reply = match send_attempts(
        &parts.host_node_id,
        &root,
        parts.group_id,
        false,
        JoinKind::Invite,
        &minted.key_package,
        |join_pk_id| invite_auth(&invite_sk, &gid, &p, join_pk_id, &invite_id),
        Vec::new(),
        &plain_of,
        None,
        store,
        None,
        now_ms,
        &mut ticket,
    )
    .await
    {
        Ok(reply) => reply,
        Err(error) => {
            return if store.pending()?.iter().any(|p| p.request_id == ticket.request_id) {
                Ok(pending_outcome(&ticket))
            } else {
                Ok(outcome_err(&error, "internal"))
            };
        }
    };
    if reply.status != "ok" {
        return Ok(pending_outcome(&ticket));
    }
    Ok(pending_outcome(&ticket))
}

fn mint_with_store(mls: &Mls<SqlMlsKv>, store: &Store) -> Result<Minted, SdkError> {
    let output = mls
        .key_package(GroupKind::Group, false)
        .map_err(SdkError::from)?
        .commit_plain()
        .map_err(super::host::kv_err)?;
    let seed = leaf_secret(kv_of(store), &output.leaf_sig_pk)?;
    Ok(Minted { p: output.leaf_sig_pk, seed, key_package: output.bytes })
}

fn kv_of(store: &Store) -> &ramflux_storage::MlsKvStore {
    store.kv_handle()
}

pub(crate) fn data_root(client: &crate::RamfluxClient) -> Result<std::path::PathBuf, SdkError> {
    let account =
        client.born_v3_account.as_ref().ok_or_else(|| fail("internal", "no open account"))?;
    Ok(account.data_root()?.to_path_buf())
}

fn outcome_err(error: &SdkError, fallback: &str) -> super::JoinOutcome {
    match error {
        SdkError::Mls { code: "rate_limited", detail } => {
            let secs = detail.split(':').nth(1).and_then(|text| text.parse().ok());
            refused("rate_limited", retry_params(secs))
        }
        SdkError::Mls { code, .. } if *code == "link_invalid" || *code == "invite_expired" => {
            refused(code, Value::Null)
        }
        SdkError::Mls { code, .. } => refused(code, Value::Null),
        other if super::session::is_host_unreachable(other) => {
            refused("host_unreachable", retry_params(super::session::unreachable_retry_s(other)))
        }
        _ => refused(fallback, json!({ "host_code": error.to_string() })),
    }
}

pub(crate) async fn join_member_kind(
    client: &crate::RamfluxClient,
    mls: &Mls<SqlMlsKv>,
    store: &Store,
    group_id: &[u8; 32],
    kind: JoinKind,
    now_ms: u64,
) -> Result<super::JoinOutcome, SdkError> {
    let Some(group) = store.group(group_id)? else {
        return Ok(refused("not_member", json!({ "group_id": b64(group_id) })));
    };
    if group.removed {
        return Ok(refused("not_member", json!({ "group_id": b64(group_id) })));
    }
    let root = data_root(client)?;
    if let Some(row) = store.pending()?.into_iter().find(|row| row.group_id == *group_id) {
        return Ok(pending_outcome(&row));
    }
    // The separately stored leaf signer survives loss of the MLS tree.
    let old_seed = group.owner_seed;
    let minted = mint_with_store(mls, store)?;
    let id = identity_of(client)?;
    let cred = credential_bytes(&id, &minted.p)?;
    let chain = id.chain.clone();
    let proof = join_proof_sign(&old_seed, &minted.p).to_vec();
    let ai_flag = id.ai_flag;
    let mention = group.mention_key;
    let self_name = local_name_bytes(client);
    let p = minted.p;
    let seed = minted.seed;
    let gid = *group_id;
    let plain_of = move |join_pk: &[u8]| {
        let join_pk_id = *blake3::hash(join_pk).as_bytes();
        let ack = key_ack_sign(&seed, &gid, &join_pk_id);
        Ok(roster_plain(
            &p,
            &cred,
            &chain,
            ai_flag,
            super::host::ROLE_MEMBER,
            &mention,
            &self_name,
            &proof,
            &ack,
        ))
    };
    let mut ticket = fresh_pending(
        &minted,
        *group_id,
        group.host_node_id.clone(),
        String::new(),
        mention,
        now_ms,
    )?;
    let reply = match send_attempts(
        &group.host_node_id,
        &root,
        *group_id,
        true,
        kind,
        &minted.key_package,
        |_| Vec::new(),
        group.join_pk.clone(),
        &plain_of,
        Some(&group.owner_seed),
        store,
        Some(&group),
        now_ms,
        &mut ticket,
    )
    .await
    {
        Ok(reply) => reply,
        Err(error) => {
            return if store.pending()?.iter().any(|p| p.request_id == ticket.request_id) {
                Ok(pending_outcome(&ticket))
            } else {
                Ok(outcome_err(&error, "internal"))
            };
        }
    };
    if reply.status != "ok" {
        return Ok(pending_outcome(&ticket));
    }
    Ok(pending_outcome(&ticket))
}

pub(crate) async fn welcome_poll(
    client: &crate::RamfluxClient,
    mls: &Mls<SqlMlsKv>,
    store: &Store,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<super::JoinOutcome, SdkError> {
    let Some(row) = store.pending()?.into_iter().find(|row| &row.group_id == group_id) else {
        if store.group(group_id)?.is_some_and(|group| group.member && !group.removed) {
            return Ok(super::JoinOutcome::Joined { group_id: *group_id });
        }
        return Ok(refused("not_found", Value::Null));
    };
    let root = data_root(client)?;
    let result = Box::pin(super::join_result::poll(client, store, &row, now_ms)).await?;
    let bytes = match result {
        super::join_result::Poll::Pending => return Ok(pending_outcome(&row)),
        super::join_result::Poll::Terminal(outcome) => return Ok(outcome),
        super::join_result::Poll::Welcome(bytes) => bytes,
    };
    let (mut group, commit_seq, blob_ref, total, size) =
        welcome_bootstrap(store, &row, &bytes, now_ms)?;
    let welcome = fetch_welcome(store, &group, &root, &row, blob_ref, total, size, now_ms).await?;
    let page = read_add_page(store, &group, &root, &row, commit_seq, now_ms).await?;
    let accepted = page
        .entries
        .iter()
        .find(|entry| {
            entry.seq == commit_seq
                && entry.envelope.header.kind == ramflux_crypto::large_group::EnvKind::Commit
                && entry.envelope.header.welcome_ref == Some(blob_ref)
                && entry
                    .envelope
                    .header
                    .added_p
                    .iter()
                    .zip(&entry.envelope.header.added_nonces)
                    .any(|(p, nonce)| *p == row.p && *nonce == row.request_nonce)
        })
        .ok_or_else(|| fail("policy_rejected", "Welcome does not match its accepted Add"))?;
    let replacement_join_key = accepted.envelope.header.join_pk_new.clone();
    let genesis = ramflux_crypto::large_group::Genesis::decode(&page.genesis)
        .map_err(|error| fail("bad_request", error.to_string()))?;
    if genesis.group_id() != *group_id || page.genesis != group.genesis {
        return Err(fail("bad_request", "Welcome group binding"));
    }
    group.genesis.clone_from(&page.genesis);
    let authority = super::authority::state(
        &group,
        &page.admin_chain,
        Some(accepted.envelope.header.authority_hash),
    )?;
    group.owner_p = authority.owner_p;
    group.authority_hash = authority.hash;
    group.ban_set_hash = accepted.envelope.header.ban_set_hash;
    group.owner_seed = row.seed;
    let staged = mls.join_group(&welcome, &page.genesis).map_err(SdkError::from)?;
    let joined = staged.output();
    if joined.group_id != group_id.to_vec() {
        return Err(fail("bad_request", "Welcome group id"));
    }
    group.member = true;
    group.removed = false;
    group.genesis = page.genesis;
    group.applied_seq = commit_seq;
    group.log_seq = page.last_seq;
    group.read_log_seq = commit_seq;
    group.epoch = joined.epoch;
    group.te = page.te;
    group.leaf_count = u32::try_from(joined.leaves).map_err(|_| fail("internal", "leaf count"))?;
    group.own_leaf = joined
        .members
        .iter()
        .find_map(|member| (member.pseudonym_pk == Some(row.p)).then_some(member.leaf))
        .ok_or_else(|| fail("bad_request", "Welcome lacks own leaf"))?;
    group.token_root_pk = genesis.token_root_pk;
    group.approval = genesis.approval;
    super::settings::restore(store, &mut group)?;
    group.created_at_ms = genesis.created_at;
    group.join_pk = replacement_join_key.unwrap_or(genesis.join_pk_0);
    group.join_sk = [0; 32];
    super::authority::verify_head(&group, accepted)?;
    super::presentation::sync_stored_warnings(store, &mut group)?;
    let checkpoint = store.staging();
    checkpoint.write("rf/lg/admin-chain", group_id, &page.admin_chain)?;
    checkpoint.write("rf/lg/head-cursor", group_id, &(accepted.seq, accepted.head))?;
    checkpoint.write("rf/lg/admin-chain", group_id, &page.admin_chain)?;
    checkpoint.put_group_progress(&group)?;
    checkpoint.put_retired(group_id, &[])?;
    super::ban_policy::barrier(&checkpoint, group_id)?;
    super::roster::reset(&checkpoint, group_id)?;
    client.account_db()?.join_write(|| {
        super::join_result::finish(
            client,
            &checkpoint,
            &row,
            &super::JoinOutcome::Joined { group_id: *group_id },
        )?;
        checkpoint.commit_staged(mls, group_id, staged)
    })?;
    Ok(super::JoinOutcome::Joined { group_id: *group_id })
}

fn welcome_bootstrap(
    store: &Store,
    row: &PendingRow,
    bytes: &[u8],
    now_ms: u64,
) -> Result<(GroupRow, u64, [u8; 32], u32, u64), SdkError> {
    let group_id = &row.group_id;
    let mut dec = LgReader::new(bytes);
    let commit_seq = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
    let blob_ref = read_fixed::<32>(&mut dec)?;
    let total = dec.u32().map_err(|error| fail("bad_request", error.to_string()))?;
    let size = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
    if size == 0 || size > 16 * 1024 * 1024 || total != super::host::chunk_count(size)? {
        return Err(fail("bad_request", "Welcome bounds"));
    }
    let bootstrap = read_var(&mut dec, 16 * 1024)?.to_vec();
    let te = dec.u32().map_err(|error| fail("bad_request", error.to_string()))?;
    finish_dec(&dec)?;
    let genesis = ramflux_crypto::large_group::Genesis::decode(&bootstrap)
        .map_err(|error| fail("bad_request", error.to_string()))?;
    if genesis.group_id() != *group_id || genesis.host_node_id != row.host_node_id {
        return Err(fail("policy_rejected", "Welcome genesis binding"));
    }
    let existing = store.group(group_id)?;
    let fresh = existing.is_none();
    let mut group = existing.unwrap_or_else(|| placeholder_group(row, now_ms));
    group.genesis = bootstrap;
    group.token_root_pk = genesis.token_root_pk;
    group.te = te;
    group.created_at_ms = genesis.created_at;
    group.joined_at_ms = now_ms;
    group.owner_p = genesis.owner_p_pub;
    group.owner_seed = row.seed;
    group.mention_key = row.mention_key;
    group.admin = false;
    if fresh {
        store.put_group(&group)?;
    } else {
        super::presentation::clear_warning(&mut group, "rejoin_needed");
        super::presentation::clear_warning(&mut group, "undecryptable");
        super::presentation::clear_warning(&mut group, "head_commit_rejected");
        let _ = super::presentation::clear_host_unusual(store, &mut group)?;
        super::unconfirmed::clear(store, &mut group)?;
        store.put_group_progress(&group)?;
    }
    Ok((group, commit_seq, blob_ref, total, size))
}

async fn fetch_welcome(
    store: &Store,
    group: &GroupRow,
    root: &std::path::Path,
    row: &PendingRow,
    blob_ref: [u8; 32],
    total: u32,
    size: u64,
    now_ms: u64,
) -> Result<Vec<u8>, SdkError> {
    let group_id = &row.group_id;
    let mut welcome = Vec::new();
    for idx in 0..total {
        let mut body = LgWriter::default();
        body.fixed(&blob_ref).u32(idx);
        let chunk = super::session::member_op(
            &row.host_node_id,
            super::session::MemberContext { root, store },
            *group_id,
            "blob.get",
            &body.finish(),
            || super::commit::open_frame(store, group, root, now_ms, &row.seed),
        )
        .await?;
        if chunk.status != "ok" {
            return Err(fail(super::session::status_code(&chunk.status), chunk.status));
        }
        let bytes = reply_bytes(&chunk)?;
        if bytes.len() > super::host::CHUNK_BYTES
            || u64::try_from(welcome.len().saturating_add(bytes.len())).unwrap_or(u64::MAX) > size
        {
            return Err(fail("bad_request", "Welcome chunk bounds"));
        }
        welcome.extend_from_slice(&bytes);
    }
    if u64::try_from(welcome.len()).ok() != Some(size)
        || blake3::hash(&welcome).as_bytes() != &blob_ref
    {
        return Err(fail("bad_request", "Welcome content address"));
    }
    Ok(welcome)
}

fn placeholder_group(row: &PendingRow, now_ms: u64) -> GroupRow {
    GroupRow {
        group_id: row.group_id,
        name: String::new(),
        description: String::new(),
        host_node_id: row.host_node_id.clone(),
        approval: true,
        created_at_ms: now_ms,
        joined_at_ms: now_ms,
        owner_seed: row.seed,
        owner_p: row.p,
        authority_hash: row.group_id,
        ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&row.group_id),
        dissolved_seq: None,
        join_pk: Vec::new(),
        join_sk: [0; 32],
        mention_key: row.mention_key,
        epoch: 0,
        log_seq: 0,
        applied_seq: 0,
        te: 0,
        floor_seq: 0,
        leaf_count: 1,
        own_leaf: 0,
        admin: false,
        read_log_seq: 0,
        genesis: Vec::new(),
        token_root_pk: [0; 32],
        warnings: Vec::new(),
        open_per_day: 0,
        open_spent: 0,
        member: false,
        removed: false,
        last_commit_ms: 0,
    }
}

pub(crate) struct LocalMaterial {
    pub anchor: String,
}

pub(crate) fn local_material(client: &crate::RamfluxClient) -> Result<LocalMaterial, SdkError> {
    let id = identity_of(client)?;
    Ok(LocalMaterial { anchor: id.anchor })
}

fn local_name_bytes(client: &crate::RamfluxClient) -> Vec<u8> {
    let Some(account) = client.born_v3_account.as_ref() else {
        return Vec::new();
    };
    let raw = account.record().body.profile.display_name.clone();
    match super::display::clean_self_name(&raw) {
        Ok(Some(name)) => name.into_bytes(),
        _ => Vec::new(),
    }
}

pub(crate) fn credential_anchor(credential: &[u8]) -> Result<String, SdkError> {
    let mut dec = LgReader::new(credential);
    if dec.u8().map_err(|error| fail("bad_request", error.to_string()))?
        != ramflux_mls::CREDENTIAL_VERSION
    {
        return Err(fail("credential_rejected", "group roster credential version"));
    }
    let raw = read_var(&mut dec, 256)?;
    String::from_utf8(raw.to_vec()).map_err(|_| fail("bad_request", "anchor"))
}

pub(crate) fn credential_device(credential: &[u8]) -> Result<String, SdkError> {
    let mut dec = LgReader::new(credential);
    if dec.u8().map_err(|error| fail("bad_request", error.to_string()))?
        != ramflux_mls::CREDENTIAL_VERSION
    {
        return Err(fail("credential_rejected", "group roster credential version"));
    }
    let _anchor = read_var(&mut dec, 256)?;
    let raw = read_var(&mut dec, 256)?;
    String::from_utf8(raw.to_vec()).map_err(|_| fail("bad_request", "device"))
}

pub(super) fn roster_entry(opened: &OpenedRoster) -> Result<super::store::RosterEntry, SdkError> {
    Ok(super::store::RosterEntry {
        p: opened.p,
        anchor: credential_anchor(&opened.credential)?,
        devices: vec![credential_device(&opened.credential)?],
        self_name: opened.self_name.clone(),
        role: opened.role,
        ai_flag: opened.ai_flag,
        mention_key: opened.mention_key,
        leaf: None,
    })
}

pub(crate) fn remember_roster(
    store: &Store,
    group_id: &[u8; 32],
    opened: &OpenedRoster,
) -> Result<(), SdkError> {
    let mut entry = roster_entry(opened)?;
    let mut rows = store.roster(group_id)?;
    if let Some(row) = rows.iter_mut().find(|row| row.p == opened.p) {
        entry.leaf = row.leaf;
        *row = entry;
    } else {
        rows.push(entry);
    }
    store.put_roster(group_id, &rows)
}

pub(super) fn local_roster(
    client: &crate::RamfluxClient,
    group: &GroupRow,
) -> Result<OpenedRoster, SdkError> {
    let id = identity_of(client)?;
    let p = super::display::our_p(&group.owner_seed);
    Ok(OpenedRoster {
        p,
        credential: credential_bytes(&id, &p)?,
        device_chain: id.chain,
        ai_flag: id.ai_flag,
        role: super::host::ROLE_OWNER,
        mention_key: group.mention_key,
        self_name: String::from_utf8(local_name_bytes(client)).ok().filter(|name| !name.is_empty()),
        member_proof: Vec::new(),
        key_ack: key_ack_sign(
            &group.owner_seed,
            &group.group_id,
            blake3::hash(&group.join_pk).as_bytes(),
        ),
    })
}

pub(super) fn prepare_device(
    client: &crate::RamfluxClient,
    mls: &Mls<SqlMlsKv>,
    store: &Store,
    group_id: [u8; 32],
    host: &str,
    join_pk: &[u8],
    now_ms: u64,
) -> Result<Value, SdkError> {
    if host.is_empty() || host.len() > 256 {
        return Err(fail("bad_request", "host node"));
    }
    let held = store.pending()?.into_iter().find(|row| row.group_id == group_id);
    if let Some(row) = &held {
        require_device_preparation(store, row, host, join_pk)?;
        if row.expires_at <= now_ms {
            return Err(fail("request_expired", "device preparation"));
        }
    }
    let minted = if let Some(row) = &held {
        Minted { p: row.p, seed: row.seed, key_package: row.key_package.clone() }
    } else {
        mint_with_store(mls, store)?
    };
    let id = identity_of(client)?;
    let mention_key = if let Some(row) = &held {
        row.mention_key
    } else {
        store.group(&group_id)?.map_or_else(super::host::random_bytes, |row| Ok(row.mention_key))?
    };
    let entry = OpenedRoster {
        p: minted.p,
        credential: credential_bytes(&id, &minted.p)?,
        device_chain: id.chain,
        ai_flag: id.ai_flag,
        role: super::host::ROLE_MEMBER,
        mention_key,
        self_name: String::from_utf8(local_name_bytes(client)).ok().filter(|name| !name.is_empty()),
        member_proof: Vec::new(),
        key_ack: key_ack_sign(&minted.seed, &group_id, blake3::hash(join_pk).as_bytes()),
    };
    let response = json!({ "p": b64(&minted.p), "key_package": b64(&minted.key_package),
        "roster": b64(&super::roster::raw(&entry)), "group_id": b64(&group_id) });
    let ticket = if let Some(row) = held {
        row
    } else {
        fresh_pending(&minted, group_id, host.to_owned(), String::new(), mention_key, now_ms)?
    };
    let outcome = store.project(|pending| {
        pending.write(
            "rf/lg/device-preparation-binding",
            &group_id,
            &(host.to_owned(), *blake3::hash(join_pk).as_bytes(), ticket.request_id.clone()),
        )?;
        save_pending(pending, ticket)
    })?;

    if let super::JoinOutcome::Refused { reason, .. } = outcome {
        return Err(fail("queue_full", reason));
    }
    Ok(response)
}

/// Source authorizes the own-device proof; the target then seals and signs its exact request.
pub(super) fn prepare_device_proof(
    group: &GroupRow,
    key_package: &[u8],
    mut opened: OpenedRoster,
) -> Result<Value, SdkError> {
    roster_checks(&group.group_id, &opened, blake3::hash(&group.join_pk).as_bytes())?;
    if ramflux_mls::key_package_signature_key(key_package).map_err(SdkError::from)? != opened.p {
        return Err(fail("policy_rejected", "device KeyPackage pseudonym"));
    }
    opened.member_proof = join_proof_sign(&group.owner_seed, &opened.p).to_vec();
    Ok(
        json!({"state":"needs_target_signature","group_id":b64(&group.group_id),"roster":b64(&super::roster::raw(&opened)),"join_pk":b64(&group.join_pk)}),
    )
}

pub(super) fn sign_device_request(
    client: &crate::RamfluxClient,
    store: &Store,
    gid: &[u8; 32],
    join_pk: &[u8],
    raw: &[u8],
) -> Result<Value, SdkError> {
    let mut row = store
        .pending()?
        .into_iter()
        .find(|r| r.group_id == *gid)
        .ok_or_else(|| fail("request_not_found", "device preparation"))?;
    require_device_preparation(store, &row, &row.host_node_id, join_pk)?;
    let opened = parse_opened(raw)?;
    let identity = identity_of(client)?;
    if opened.p != row.p
        || opened.credential != credential_bytes(&identity, &row.p)?
        || opened.device_chain != identity.chain
        || opened.mention_key != row.mention_key
        || opened.role != super::host::ROLE_MEMBER
        || opened.ai_flag != identity.ai_flag
        || opened.member_proof.len() != 64
    {
        return Err(fail("policy_rejected", "device request changed target identity"));
    }
    roster_checks(gid, &opened, blake3::hash(join_pk).as_bytes())?;
    let input_hash = *blake3::hash(raw).as_bytes();
    if !row.submission.is_empty() {
        if store.read::<[u8; 32]>("rf/lg/device-join-plaintext", gid)? != Some(input_hash) {
            return Err(fail("operation_conflict", "device join input changed"));
        }
        return Ok(json!({"state":"signed","join_request":b64(&row.submission)}));
    }
    let mut request = JoinRequest {
        kind: JoinKind::OwnDevice,
        key_package: row.key_package.clone(),
        auth: vec![0; 68],
        join_pk_id: *blake3::hash(join_pk).as_bytes(),
        sealed: seal(join_pk, raw)?,
        request_nonce: row.request_nonce,
        reply_hpke_pk: super::join_key::public_of(&row.reply_hpke_sk)?,
        request_signature: [0; 64],
    };
    request.sign(gid, &row.seed);
    row.request_hash = request.request_hash(gid);
    row.submission = request.encode();
    let transaction = store.staging();
    transaction.write("rf/lg/device-join-plaintext", gid, &input_hash)?;
    save_pending(&transaction, row.clone())?;
    transaction.commit_projection()?;
    Ok(json!({"state":"signed","join_request":b64(&row.submission)}))
}

pub(super) async fn submit_signed_device(
    parts: &super::Parts<'_>,
    group: &GroupRow,
    mut request: JoinRequest,
    expected: &OpenedRoster,
    now: u64,
) -> Result<(), SdkError> {
    let p = ramflux_mls::key_package_signature_key(&request.key_package).map_err(SdkError::from)?;
    request
        .verify(&group.group_id, &p)
        .map_err(|_| fail("policy_rejected", "device request signature"))?;
    if request.kind != JoinKind::OwnDevice
        || request.join_pk_id != *blake3::hash(&group.join_pk).as_bytes()
    {
        return Err(fail("policy_rejected", "device request scope"));
    }
    let opened = parse_opened(&open_sealed(&group.join_sk, &request.sealed)?)?;
    roster_checks(&group.group_id, &opened, &request.join_pk_id)?;
    if opened.p != p
        || opened.p != expected.p
        || opened.credential != expected.credential
        || opened.device_chain != expected.device_chain
        || opened.mention_key != expected.mention_key
        || opened.role != super::host::ROLE_MEMBER
    {
        return Err(fail("policy_rejected", "device sealed target identity"));
    }
    let proof: [u8; 64] = opened
        .member_proof
        .as_slice()
        .try_into()
        .map_err(|_| fail("policy_rejected", "device proof"))?;
    ramflux_crypto::large_group::join_proof_verify(
        &super::display::our_p(&group.owner_seed),
        &p,
        &proof,
    )
    .map_err(|_| fail("policy_rejected", "device source proof"))?;
    let mut tokens =
        take(parts.store, group, &parts.root, TokenBucket::Commit, 1, now, &group.owner_seed)
            .await?;
    request.auth = tokens
        .pop()
        .ok_or_else(|| fail("rate_limited", "commit"))?
        .bind(&join_bind(&request))
        .to_bytes()
        .to_vec();
    let reply = post_join(
        &group.host_node_id,
        &parts.root,
        group.group_id,
        true,
        &request.encode(),
        Some(&group.owner_seed),
        parts.store,
        Some(group),
        now,
    )
    .await?;
    if reply.status != "ok" {
        return Err(fail(status_code(&reply.status), reply.status));
    }
    Ok(())
}

fn fresh_pending(
    minted: &Minted,
    group_id: [u8; 32],
    host_node_id: String,
    link: String,
    mention_key: [u8; 32],
    now: u64,
) -> Result<PendingRow, SdkError> {
    let request_id = format!("{:032x}", u128::from_be_bytes(super::host::random_bytes::<16>()?));
    Ok(PendingRow {
        request_id,
        join_operations: Vec::new(),
        cancel_operations: Vec::new(),
        group_id,
        host_node_id,
        reason: "awaiting_member_online".to_owned(),
        requested_at: now,
        expires_at: now.saturating_add(DAY_MS),
        p: minted.p,
        seed: minted.seed,
        key_package: minted.key_package.clone(),
        link,
        mention_key,
        request_nonce: super::host::random_bytes()?,
        reply_hpke_sk: super::host::random_bytes()?,
        request_hash: [0; 32],
        submission: Vec::new(),
        last_submit_ms: now,
        phase: super::store::JoinPhase::AwaitingResult,
        cancel_id: None,
        cancel_bytes: Vec::new(),
        desired_reason: None,
        verified_note_hash: None,
        verified_set_hash: None,
        verified_head_seq: None,
    })
}

async fn read_add_page(
    store: &Store,
    group: &GroupRow,
    root: &std::path::Path,
    row: &PendingRow,
    commit_seq: u64,
    now_ms: u64,
) -> Result<ramflux_crypto::large_group::ReadReply, SdkError> {
    let read_body =
        ramflux_crypto::large_group::ReadRequest { from_seq: commit_seq, limit: 1 }.encode();
    let read = super::session::member_op(
        &row.host_node_id,
        super::session::MemberContext { root, store },
        group.group_id,
        "read",
        &read_body,
        || super::commit::open_frame(store, group, root, now_ms, &row.seed),
    )
    .await?;
    if read.status != "ok" {
        return Err(fail(status_code(&read.status), read.status));
    }
    ramflux_crypto::large_group::ReadReply::decode(&reply_bytes(&read)?)
        .map_err(|error| fail("bad_request", error.to_string()))
}

fn require_device_preparation(
    store: &Store,
    row: &PendingRow,
    host: &str,
    join_pk: &[u8],
) -> Result<(), SdkError> {
    let binding: Option<(String, [u8; 32], String)> =
        store.read("rf/lg/device-preparation-binding", &row.group_id)?;
    if binding != Some((host.to_owned(), *blake3::hash(join_pk).as_bytes(), row.request_id.clone()))
        || row.host_node_id != host
    {
        return Err(fail("operation_conflict", "device preparation host or join key changed"));
    }
    Ok(())
}

pub(super) fn expire_device_preparation(
    store: &Store,
    id: &[u8; 32],
    host: &str,
    join_pk: &[u8],
) -> Result<(), SdkError> {
    let mut rows = store.pending()?;
    if let Some(row) = rows.iter().find(|row| row.group_id == *id) {
        let binding: Option<(String, [u8; 32], String)> =
            store.read("rf/lg/device-preparation-binding", id)?;
        if binding
            == Some((host.to_owned(), *blake3::hash(join_pk).as_bytes(), row.request_id.clone()))
            && row.host_node_id == host
        {
            rows.retain(|row| row.group_id != *id);
            store.put_pending(&rows)?;
        }
    }
    Ok(())
}

/// A new authenticated exchange may resume the same native request and Welcome keys.
/// Keeping its nonce, hash and private `KeyPackage` state prevents a second native Add.
pub(super) fn resume_device_preparation(
    store: &Store,
    id: &[u8; 32],
    host: &str,
    join_pk: &[u8],
    expires_at: u64,
) -> Result<(), SdkError> {
    let mut rows = store.pending()?;
    if let Some(row) = rows.iter_mut().find(|row| row.group_id == *id) {
        require_device_preparation(store, row, host, join_pk)?;
        row.expires_at = row.expires_at.max(expires_at);
        store.put_pending(&rows)?;
    }
    Ok(())
}
