// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Durable private join outcomes. Availability failures and notes never become a refusal.
use super::{
    GroupEngine, JoinOutcome, Parts, commit, events, host, join, session,
    store::{JoinPhase, PendingRow, Store},
};
use crate::SdkError;
use openmls_traits::{crypto::OpenMlsCrypto, types::HpkeCiphertext};
use ramflux_crypto::large_group::join_decision::{
    JOIN_RESULT_INFO, JoinDecision, JoinNoteBody, JoinNotePlain, JoinOutcomeReceipt, JoinPollReply,
    NOTE_BYTES, NOTE_PLAIN_BYTES, PrivateJoinResult,
};
use ramflux_crypto::large_group::{
    AuthorityLink, AuthorityState, EnvAuth, EnvKind, Genesis, LgReader, LgWriter, Lifecycle,
    SignedReq, host_head_verify, next_head, verify_envelope_sig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) const TERMINAL: &str = "rf/lg/join-terminal";
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Terminal {
    pub(super) group_id: [u8; 32],
    pub(super) outcome: JoinOutcome,
    join_operations: Vec<String>,
    cancel_operations: Vec<String>,
    receipt_hash: [u8; 32],
}
pub(super) enum Poll {
    Pending,
    Terminal(JoinOutcome),
    Welcome(Vec<u8>),
}
fn invalid(e: impl std::fmt::Display) -> SdkError {
    host::fail("policy_rejected", e.to_string())
}
fn key(row: &PendingRow) -> [u8; 32] {
    let mut e = LgWriter::new(b"rf-lg-terminal-join-v1");
    e.fixed(&row.group_id).fixed(&row.p).fixed(&row.request_nonce).var(b"join_result");
    *blake3::hash(&e.finish()).as_bytes()
}
fn save(store: &Store, row: &PendingRow) -> Result<(), SdkError> {
    let mut rows = store.pending()?;
    let old = rows
        .iter_mut()
        .find(|r| r.request_id == row.request_id)
        .ok_or_else(|| host::fail("request_not_found", &row.request_id))?;
    *old = row.clone();
    store.put_pending(&rows)
}

pub(super) fn finish(
    client: &crate::RamfluxClient,
    store: &Store,
    row: &PendingRow,
    outcome: &JoinOutcome,
) -> Result<(), SdkError> {
    let identity = key(row);
    if store.read::<Terminal>(TERMINAL, &identity)?.is_some() {
        return Ok(());
    }
    super::join_operation::complete(client, store, row, outcome)?;
    bound_results(store, row)?;
    let receipt_hash = store
        .read("rf/lg/join-receipt-hash", &identity)?
        .ok_or_else(|| invalid("terminal join receipt missing"))?;
    let mut pending = store.pending()?;
    pending.retain(|r| r.request_id != row.request_id);
    store.put_pending(&pending)?;
    let body = match outcome {
        JoinOutcome::Joined { group_id } => {
            json!({"request_id":row.request_id,"group_id":host::b64(group_id),"state":"joined"})
        }
        JoinOutcome::Refused { reason, params } => {
            json!({"request_id":row.request_id,"group_id":host::b64(&row.group_id),"state":"refused","reason":reason,"params":params})
        }
        JoinOutcome::Pending { .. } => {
            return Err(invalid("pending is not a terminal join outcome"));
        }
    };
    store.write(
        TERMINAL,
        &identity,
        &Terminal {
            group_id: row.group_id,
            outcome: outcome.clone(),
            join_operations: row.join_operations.clone(),
            cancel_operations: row.cancel_operations.clone(),
            receipt_hash,
        },
    )?;
    store.write("rf/lg/join-terminal-request", row.request_id.as_bytes(), &identity)?;
    let event = events::body_event("join_result", &row.group_id, body);
    let event_identity = blake3::Hash::from(identity).to_hex().to_string();
    store.queue_event_named(&row.group_id, event.clone(), event_identity.clone())?;
    super::lifecycle::persist_event(client, &event, Some(event_identity))?;
    if row.link.is_empty()
        && matches!(outcome,JoinOutcome::Refused{reason,..} if reason=="request_expired")
        && let Some(mut group) = store.group(&row.group_id)?
    {
        super::presentation::warning(
            &mut group,
            "rejoin_needed",
            json!({"reason":"welcome_expired"}),
        );
        store.put_group_progress(&group)?;
    }
    super::presentation::join_waiting(store, &row.group_id, false)
}

pub(super) fn authority(
    genesis: &[u8],
    chain: &[Vec<u8>],
    at: Option<[u8; 32]>,
) -> Result<AuthorityState, SdkError> {
    let genesis = Genesis::decode(genesis).map_err(invalid)?;
    let gid = genesis.group_id();
    if chain.len() > 64 {
        return Err(invalid("join authority bound"));
    }
    let mut state = AuthorityState::new(gid, genesis.owner_p_pub);
    if at == Some(state.hash) {
        return Ok(state);
    }
    for raw in chain {
        state.advance(&gid, &AuthorityLink::decode(raw).map_err(invalid)?).map_err(invalid)?;
        if at == Some(state.hash) {
            return Ok(state);
        }
    }
    if at.is_some_and(|hash| hash != state.hash) {
        return Err(invalid("unknown join authority prefix"));
    }
    Ok(state)
}
#[must_use]
pub(super) fn aad(gid: &[u8; 32], p: &[u8; 32], nonce: &[u8; 16], id: &[u8; 16]) -> Vec<u8> {
    let mut e = LgWriter::default();
    e.fixed(gid).fixed(p).fixed(nonce).fixed(id);
    e.finish()
}
pub(super) fn seal(pk: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, SdkError> {
    let crypto = crate::mls::process_crypto()?;
    let sealed = OpenMlsCrypto::hpke_seal(
        crypto.crypto(),
        join::hpke_config(),
        pk,
        JOIN_RESULT_INFO,
        aad,
        plain,
    )
    .map_err(|_| invalid("private result seal"))?;
    if sealed.kem_output.as_slice().len() != 32 {
        return Err(invalid("private result KEM size"));
    }
    let mut result = sealed.kem_output.as_slice().to_vec();
    result.extend_from_slice(sealed.ciphertext.as_slice());
    Ok(result)
}
fn open(sk: &[u8; 32], aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>, SdkError> {
    if bytes.len() < 48 || bytes.len() > NOTE_BYTES {
        return Err(invalid("private result size"));
    }
    let input = HpkeCiphertext {
        kem_output: bytes.get(..32).ok_or_else(|| invalid("KEM"))?.to_vec().into(),
        ciphertext: bytes.get(32..).ok_or_else(|| invalid("ciphertext"))?.to_vec().into(),
    };
    let crypto = crate::mls::process_crypto()?;
    OpenMlsCrypto::hpke_open(
        crypto.crypto(),
        join::hpke_config(),
        &input,
        sk,
        JOIN_RESULT_INFO,
        aad,
    )
    .map_err(|_| invalid("private result authentication"))
}
fn verify_receipt(
    row: &PendingRow,
    genesis: &Genesis,
    receipt: &JoinOutcomeReceipt,
) -> Result<(), SdkError> {
    receipt.verify(&genesis.host_head_pk).map_err(invalid)?;
    if receipt.group_id != row.group_id
        || receipt.pending_p != row.p
        || receipt.request_nonce != row.request_nonce
        || receipt.request_hash != row.request_hash
    {
        return Err(invalid("join outcome request binding"));
    }
    Ok(())
}
fn verify_closed(row: &PendingRow, poll: &JoinPollReply, seq: u64) -> Result<(), SdkError> {
    let proof = ramflux_crypto::large_group::ReadReply::decode(&poll.closure).map_err(invalid)?;
    if proof.genesis != poll.genesis || proof.last_seq != seq {
        return Err(invalid("closed join group binding"));
    }
    let entry = proof.closure.ok_or_else(|| invalid("closed join certificate missing"))?;
    let genesis = Genesis::decode(&poll.genesis).map_err(invalid)?;
    let prefix =
        authority(&poll.genesis, &proof.admin_chain, Some(entry.envelope.header.authority_hash))?;
    host_head_verify(&genesis.host_head_pk, &row.group_id, seq, &entry.head, &entry.host_sig)
        .map_err(invalid)?;
    let h = &entry.envelope.header;
    if entry.seq != seq
        || h.group_id != row.group_id
        || h.kind != EnvKind::State
        || !matches!(h.lifecycle, Lifecycle::Dissolve { .. })
        || next_head(&entry.previous_head, seq, &entry.entry_hash()) != entry.head
    {
        return Err(invalid("closed join certificate"));
    }
    let EnvAuth::AdminSig(signature) = &h.auth else {
        return Err(invalid("closed join owner signature"));
    };
    verify_envelope_sig(&prefix.owner_p, h, &entry.envelope.payload, signature).map_err(invalid)
}
fn refusal(
    row: &PendingRow,
    poll: &JoinPollReply,
    receipt: &JoinOutcomeReceipt,
) -> Result<Option<JoinOutcome>, SdkError> {
    let reason = match &receipt.decision {
        JoinDecision::Joined { .. } => return Ok(None),
        JoinDecision::Cancelled { cancel_id } => {
            if row.cancel_id != Some(*cancel_id) {
                return Err(invalid("join cancel identity"));
            }
            row.desired_reason.as_deref().unwrap_or("cancelled")
        }
        JoinDecision::Expired { expired_at } => {
            if *expired_at < row.requested_at {
                return Err(invalid("join expiry receipt"));
            }
            "request_expired"
        }
        JoinDecision::Dissolved { log_seq } => {
            verify_closed(row, poll, *log_seq)?;
            "group_dissolved"
        }
        JoinDecision::Refused { issuer_p, authority_hash, encrypted_reply } => {
            let prefix = authority(&poll.genesis, &poll.authority, Some(*authority_hash))?;
            if prefix.role(issuer_p) == 0 {
                return Err(invalid("private refusal authority"));
            }
            let plain = open(
                &row.reply_hpke_sk,
                &aad(&row.group_id, &row.p, &row.request_nonce, &receipt.decision_id),
                encrypted_reply,
            )?;
            let signed = SignedReq::decode(&plain).map_err(invalid)?;
            signed.verify("join.result").map_err(invalid)?;
            let result = PrivateJoinResult::decode(&signed.body).map_err(invalid)?;
            if signed.gid != row.group_id
                || signed.p != *issuer_p
                || result.pending_p != row.p
                || result.request_nonce != row.request_nonce
                || result.decision_id != receipt.decision_id
                || result.authority_hash != *authority_hash
            {
                return Err(invalid("private refusal binding"));
            }
            if result.reason == 1 { "declined" } else { "banned" }
        }
    };
    let params = match receipt.decision {
        JoinDecision::Expired { expired_at } => json!({"expired_at":expired_at}),
        JoinDecision::Dissolved { log_seq } => {
            json!({"group_id":host::b64(&row.group_id),"log_seq":log_seq})
        }
        _ => json!({}),
    };
    Ok(Some(JoinOutcome::Refused { reason: reason.to_owned(), params }))
}
async fn resend(
    client: &crate::RamfluxClient,
    store: &Store,
    row: &PendingRow,
    now: u64,
) -> Result<(), SdkError> {
    if row.submission.is_empty()
        || now >= row.expires_at
        || now.saturating_sub(row.last_submit_ms) < 10_000
    {
        return Ok(());
    }
    let request =
        ramflux_crypto::large_group::JoinRequest::decode(&row.submission).map_err(invalid)?;
    // Own-device requests need the source leaf's fresh authorization and commit token.
    // Only the durable device-exchange driver may submit or retry them.
    if request.kind == ramflux_crypto::large_group::JoinKind::OwnDevice {
        return Ok(());
    }
    let mut pending = row.clone();
    pending.last_submit_ms = now;
    save(store, &pending)?;
    let root = join::data_root(client)?;
    let response = if request.kind.member_queue() {
        let Some(group) = store.group(&row.group_id)? else {
            return Ok(());
        };
        session::member_op(
            &row.host_node_id,
            session::MemberContext { root: &root, store },
            row.group_id,
            "join",
            &row.submission,
            || commit::open_frame(store, &group, &root, now, &group.owner_seed),
        )
        .await
    } else {
        session::ident_call(&row.host_node_id, &root, row.group_id, "join", &row.submission).await
    };
    // Every outcome is reconciled by the uniform signed poll, including a lost submission reply.
    let _ = response;
    Ok(())
}
pub(super) async fn poll(
    client: &crate::RamfluxClient,
    store: &Store,
    row: &PendingRow,
    now: u64,
) -> Result<Poll, SdkError> {
    if let Some(done) = store.read::<Terminal>(TERMINAL, &key(row))? {
        return Ok(Poll::Terminal(done.outcome));
    }
    let mut resumed = row.clone();
    if resumed.phase == JoinPhase::NoteVerified {
        request_cancel(store, &mut resumed, "banned")?;
    }
    let row = &resumed;
    let root = join::data_root(client)?;
    if matches!(row.phase, JoinPhase::CancelRequested | JoinPhase::Reconciling) {
        let mut pending = row.clone();
        pending.phase = JoinPhase::Reconciling;
        save(store, &pending)?;
        // No terminal publication until a signed winner is verified below.
        let _ = session::ident_call(
            &row.host_node_id,
            &root,
            row.group_id,
            "join.cancel",
            &row.cancel_bytes,
        )
        .await;
    } else {
        resend(client, store, row, now).await?;
    }
    let nonce = host::random_bytes::<16>()?;
    let mut body = LgWriter::default();
    body.fixed(&row.request_nonce).fixed(&nonce);
    let request = SignedReq::sign("welcome.get", &row.group_id, &row.seed, body.finish());
    let response = session::ident_call(
        &row.host_node_id,
        &root,
        row.group_id,
        "welcome.get",
        &request.encode(),
    )
    .await?;
    if let Some(done) = store.read::<Terminal>(TERMINAL, &key(row))? {
        return Ok(Poll::Terminal(done.outcome));
    }
    if response.status == "not_found" {
        if now.saturating_sub(row.requested_at) >= 7 * 24 * 60 * 60 * 1000 {
            return Err(host::fail(
                "join_outcome_unavailable",
                "request decision retention elapsed",
            ));
        }
        return Ok(Poll::Pending);
    }
    if response.status != "ok" {
        return Err(host::fail(session::status_code(&response.status), response.status));
    }
    let reply = JoinPollReply::decode(&session::reply_bytes(&response)?).map_err(invalid)?;
    let genesis = Genesis::decode(&reply.genesis).map_err(invalid)?;
    if genesis.group_id() != row.group_id {
        return Err(invalid("join poll genesis"));
    }
    reply.active.verify(&genesis.host_head_pk, &row.group_id, &nonce).map_err(invalid)?;
    let _ = authority(&reply.genesis, &reply.authority, None)?;
    let Some(receipt) = &reply.receipt else {
        inspect_notes(client, store, row, &reply, &nonce)?;
        return Ok(Poll::Pending);
    };
    verify_receipt(row, &genesis, receipt)?;
    store.write(
        "rf/lg/join-receipt-hash",
        &key(row),
        blake3::hash(&receipt.encode()).as_bytes(),
    )?;
    if let Some(outcome) = refusal(row, &reply, receipt)? {
        client.account_db()?.join_write(|| {
            let transaction = store.staging();
            finish(client, &transaction, row, &outcome)?;
            transaction.commit_projection()
        })?;
        return Ok(Poll::Terminal(outcome));
    }
    let JoinDecision::Joined { commit_seq, welcome_ref, .. } = &receipt.decision else {
        return Err(invalid("join winner"));
    };
    if reply.welcome.is_empty() {
        return Err(host::fail("rejoin_needed", "welcome_expired"));
    }
    let mut d = LgReader::new(&reply.welcome);
    if d.u64().map_err(invalid)? != *commit_seq || d.fixed::<32>().map_err(invalid)? != *welcome_ref
    {
        return Err(invalid("join Welcome receipt binding"));
    }
    Ok(Poll::Welcome(reply.welcome))
}
fn inspect_notes(
    client: &crate::RamfluxClient,
    store: &Store,
    row: &PendingRow,
    reply: &JoinPollReply,
    poll_nonce: &[u8; 16],
) -> Result<(), SdkError> {
    let own_anchor = client.own_account_anchor()?;
    for (id, cipher) in &reply.notes {
        let Ok(plain) =
            open(&row.reply_hpke_sk, &aad(&row.group_id, &row.p, &row.request_nonce, id), cipher)
        else {
            continue;
        };
        if plain.len() != NOTE_PLAIN_BYTES {
            continue;
        }
        let mut d = LgReader::new(&plain);
        let Ok(raw) = d.var(NOTE_PLAIN_BYTES) else {
            continue;
        };
        if plain
            .get(4usize.saturating_add(raw.len())..)
            .is_none_or(|padding| padding.iter().any(|b| *b != 0))
        {
            continue;
        }
        let Ok(note) = JoinNotePlain::decode(raw) else {
            continue;
        };
        if note.group_id != row.group_id
            || note.pending_p != row.p
            || note.request_nonce != row.request_nonce
            || note.note_id != *id
        {
            continue;
        }
        let JoinNoteBody::BanEvidence { receipt, credential_binding } = note.body else {
            continue;
        };
        let Ok(receipt) = ramflux_crypto::large_group::BanReceipt::decode(&receipt) else {
            continue;
        };
        let evidence = ramflux_crypto::large_group::BanEvidence { receipt, credential_binding };
        if !matches!(
            super::ban_policy::verify_evidence(
                &reply.genesis,
                &reply.authority,
                &evidence,
                &reply.active,
                poll_nonce,
                &own_anchor,
            ),
            Ok(true)
        ) {
            continue;
        }
        if store.read::<Terminal>(TERMINAL, &key(row))?.is_some() {
            return Ok(());
        }
        let Some(mut pending) = store.pending()?.into_iter().find(|pending| {
            pending.group_id == row.group_id
                && pending.p == row.p
                && pending.request_nonce == row.request_nonce
                && pending.request_hash == row.request_hash
        }) else {
            return Ok(());
        };
        if matches!(pending.phase, JoinPhase::CancelRequested | JoinPhase::Reconciling) {
            return Ok(());
        }
        pending.phase = JoinPhase::NoteVerified;
        pending.verified_note_hash = Some(*blake3::hash(raw).as_bytes());
        pending.verified_set_hash = Some(reply.active.set_hash);
        pending.verified_head_seq = Some(reply.active.head_seq);
        save(store, &pending)?;
        // This second durable boundary fixes the cancel id/bytes. A restart after the first
        // boundary resumes NoteVerified above; neither boundary deletes the KeyPackage.
        let transaction = store.staging();
        request_cancel(&transaction, &mut pending, "banned")?;
        transaction.commit_projection()?;
        return Ok(());
    }
    Ok(())
}

/// Persist one signed cancellation for this exact request. Ban policy calls this only after proof validation.
pub(super) fn request_cancel(
    store: &Store,
    row: &mut PendingRow,
    reason: &str,
) -> Result<(), SdkError> {
    if !matches!(reason, "cancelled" | "banned") {
        return Err(invalid("join cancel reason"));
    }
    if reason == "banned"
        && (row.phase != JoinPhase::NoteVerified
            || row.verified_note_hash.is_none()
            || row.verified_set_hash.is_none()
            || row.verified_head_seq.is_none())
    {
        return Err(invalid("ban cancellation requires verified note/set state"));
    }
    if row.cancel_id.is_none() {
        let id = host::random_bytes::<16>()?;
        let mut body = LgWriter::default();
        body.fixed(&row.request_nonce).fixed(&id).fixed(&row.request_hash);
        row.cancel_id = Some(id);
        row.cancel_bytes =
            SignedReq::sign("join.cancel", &row.group_id, &row.seed, body.finish()).encode();
        row.desired_reason = Some(reason.to_owned());
        row.phase = JoinPhase::CancelRequested;
    }
    save(store, row)
}
impl GroupEngine<'_> {
    pub(crate) async fn cancel_join(
        &self,
        request_id: &str,
        operation: &str,
        deadline: u64,
        now: u64,
    ) -> Result<Value, SdkError> {
        if operation.is_empty() || operation.len() > 256 {
            return Err(host::fail("bad_request", "operation_id"));
        }
        let store = self.store_handle()?;
        let op_key = blake3::hash(operation.as_bytes());
        if let Some(previous) =
            store.read::<String>("rf/lg/join-cancel-operations", op_key.as_bytes())?
            && previous != request_id
        {
            return Err(host::fail("operation_conflict", "cancel operation input changed"));
        }
        if let Some(identity) =
            store.read::<[u8; 32]>("rf/lg/join-terminal-request", request_id.as_bytes())?
            && let Some(done) = store.read::<Terminal>(TERMINAL, &identity)?
        {
            return Ok(cancel_value(request_id, &done.outcome, &done.group_id));
        }
        let mut row = store
            .pending()?
            .into_iter()
            .find(|r| r.request_id == request_id)
            .ok_or_else(|| host::fail("request_not_found", request_id))?;
        if deadline <= now || deadline > now.saturating_add(30_000) {
            return Err(host::fail("bad_request", "cancel deadline"));
        }
        let transaction = store.staging();
        transaction.write(
            "rf/lg/join-cancel-operations",
            op_key.as_bytes(),
            &request_id.to_owned(),
        )?;
        if !row.cancel_operations.iter().any(|op| op == operation) {
            if row.cancel_operations.len() >= 32 {
                return Err(host::fail("rate_limited", "cancel operation aliases"));
            }
            row.cancel_operations.push(operation.to_owned());
        }
        request_cancel(&transaction, &mut row, "cancelled")?;
        transaction.commit_projection()?;
        let current =
            crate::push_keyset::unix_millis_now().ok_or_else(|| invalid("cancel clock"))?;
        let wait = deadline.saturating_sub(current);
        if wait == 0 {
            return Ok(json!({"state":"pending","request_id":request_id}));
        }
        match tokio::time::timeout(
            std::time::Duration::from_millis(wait),
            self.welcome_poll(&row.group_id, now),
        )
        .await
        {
            Ok(Ok(outcome)) => Ok(cancel_value(request_id, &outcome, &row.group_id)),
            Ok(Err(error)) if !session::is_host_unreachable(&error) => Err(error),
            _ => Ok(json!({"state":"pending","request_id":request_id})),
        }
    }
}
pub(super) fn cancel_value(request_id: &str, outcome: &JoinOutcome, group_id: &[u8; 32]) -> Value {
    match outcome {
        JoinOutcome::Joined { group_id } => {
            json!({"state":"joined","group_id":host::b64(group_id)})
        }
        JoinOutcome::Refused { reason, .. } if reason == "cancelled" => {
            json!({"state":"cancelled","request_id":request_id})
        }
        JoinOutcome::Refused { reason, params } => {
            json!({"state":"refused","group_id":host::b64(group_id),"reason":reason,"params":params})
        }
        JoinOutcome::Pending { .. } => json!({"state":"pending","request_id":request_id}),
    }
}

pub(super) fn inspection_id(
    p: &[u8; 32],
    nonce: &[u8; 16],
    authority: &[u8; 32],
    bans: &[u8; 32],
) -> [u8; 32] {
    let mut e = LgWriter::new(b"rf-lg-join-note-view-v1");
    e.fixed(p).fixed(nonce).fixed(authority).fixed(bans);
    *blake3::hash(&e.finish()).as_bytes()
}

pub(super) fn retire_inspection(
    store: &Store,
    group_id: &[u8; 32],
    id: &[u8; 32],
    terminal: bool,
) -> Result<(), SdkError> {
    let mut key = group_id.to_vec();
    key.extend_from_slice(id);
    if let Some(raw) = store.read::<Vec<u8>>("rf/lg/join-note-prepared", &key)? {
        let note = JoinNotePlain::decode(&raw).map_err(invalid)?;
        let mut submission = group_id.to_vec();
        submission.extend_from_slice(&note.note_id);
        store.remove("rf/lg/join-note-submission", &submission)?;
    }
    store.remove("rf/lg/join-note-prepared", &key)?;
    if terminal {
        let mut attempts: Vec<([u8; 32], u64)> =
            store.read("rf/lg/join-note-attempts", group_id)?.unwrap_or_default();
        attempts.retain(|(old, _)| old != id);
        store.write("rf/lg/join-note-attempts", group_id, &attempts)?;
    }
    Ok(())
}

pub(super) async fn emit_inspection_note(
    parts: &Parts<'_>,
    group: &super::store::GroupRow,
    row: &commit::QueuedJoin,
    opened: &join::OpenedRoster,
    now: u64,
) -> Result<(), SdkError> {
    if group.approval && !group.admin && super::display::our_p(&group.owner_seed) != group.owner_p {
        return Ok(());
    }
    let id = inspection_id(&row.p, &row.request_nonce, &group.authority_hash, &group.ban_set_hash);
    let mut attempts: Vec<([u8; 32], u64)> =
        parts.store.read("rf/lg/join-note-attempts", &group.group_id)?.unwrap_or_default();
    attempts.retain(|(_, at)| now.saturating_sub(*at) < 24 * 60 * 60 * 1000);
    if attempts.iter().any(|(old, _)| *old == id) {
        return Ok(());
    }
    if attempts.len() >= 2000 {
        return Err(host::fail("rate_limited", "inspection attempts"));
    }
    let body = match super::ban_policy::evidence_for(parts.store, group, opened)? {
        Some(evidence) => JoinNoteBody::BanEvidence {
            receipt: evidence.receipt.encode().map_err(invalid)?,
            credential_binding: evidence.credential_binding,
        },
        None => JoinNoteBody::Eligibility { hint: 2 },
    };
    let mut prepared_key = group.group_id.to_vec();
    prepared_key.extend_from_slice(&id);
    if let Some(raw) = parts.store.read::<Vec<u8>>("rf/lg/join-note-prepared", &prepared_key)? {
        let note = JoinNotePlain::decode(&raw).map_err(invalid)?;
        emit_note(parts, group, row, &note, now).await?;
        attempts.push((id, now));
        return parts.store.write("rf/lg/join-note-attempts", &group.group_id, &attempts);
    }
    let note_id = host::random_bytes()?;
    let note = JoinNotePlain {
        group_id: group.group_id,
        pending_p: row.p,
        request_nonce: row.request_nonce,
        note_id,
        body,
    };
    parts.store.write(
        "rf/lg/join-note-prepared",
        &prepared_key,
        &note.encode().map_err(invalid)?,
    )?;
    emit_note(parts, group, row, &note, now).await?;
    attempts.push((id, now));
    parts.store.write("rf/lg/join-note-attempts", &group.group_id, &attempts)
}
pub(super) async fn emit_note(
    parts: &Parts<'_>,
    group: &super::store::GroupRow,
    row: &commit::QueuedJoin,
    note: &JoinNotePlain,
    now: u64,
) -> Result<(), SdkError> {
    let mut key = group.group_id.to_vec();
    key.extend_from_slice(&note.note_id);
    let submission =
        if let Some(saved) = parts.store.read::<Vec<u8>>("rf/lg/join-note-submission", &key)? {
            saved
        } else {
            let raw = note.encode().map_err(invalid)?;
            let mut padded = LgWriter::default();
            padded.var(&raw);
            let mut plain = padded.finish();
            if plain.len() > NOTE_PLAIN_BYTES {
                return Err(invalid("note evidence size"));
            }
            plain.resize(NOTE_PLAIN_BYTES, 0);
            let cipher = seal(
                &row.reply_hpke_pk,
                &aad(&group.group_id, &row.p, &row.request_nonce, &note.note_id),
                &plain,
            )?;
            if cipher.len() != NOTE_BYTES {
                return Err(invalid("fixed note size"));
            }
            let mut body = LgWriter::default();
            body.fixed(&row.p).fixed(&row.request_nonce).fixed(&note.note_id).var(&cipher);
            let mut tokens = super::tokens::take(
                parts.store,
                group,
                &parts.root,
                ramflux_crypto::large_group::TokenBucket::Commit,
                1,
                now,
                &group.owner_seed,
            )
            .await?;
            let secret = tokens.pop().ok_or_else(|| host::fail("rate_limited", "commit"))?;
            let bind =
                ramflux_crypto::large_group::op_bind("join.note", &group.group_id, &body.finish());
            let mut body = LgWriter::default();
            body.fixed(&row.p)
                .fixed(&row.request_nonce)
                .fixed(&note.note_id)
                .var(&cipher)
                .fixed(&secret.bind(&bind).to_bytes());
            let submission = body.finish();
            parts.store.write("rf/lg/join-note-submission", &key, &submission)?;
            submission
        };
    let response = session::member_op(
        &group.host_node_id,
        session::MemberContext { root: &parts.root, store: parts.store },
        group.group_id,
        "join.note",
        &submission,
        || commit::open_frame(parts.store, group, &parts.root, now, &group.owner_seed),
    )
    .await?;
    if response.status != "ok" {
        return Err(host::fail(session::status_code(&response.status), response.status));
    }
    Ok(())
}

fn bound_results(store: &Store, row: &PendingRow) -> Result<(), SdkError> {
    let mut records: Vec<([u8; 32], String, u64)> =
        store.read("rf/lg/join-terminal-index", b"all")?.unwrap_or_default();
    let now =
        crate::push_keyset::unix_millis_now().ok_or_else(|| invalid("terminal join clock"))?;
    for (id, request, at) in &records {
        if now.saturating_sub(*at) >= 7 * 24 * 60 * 60 * 1000 {
            if let Some(done) = store.read::<Terminal>(TERMINAL, id)? {
                for operation in done.join_operations {
                    store.remove(
                        super::join_operation::OPERATIONS,
                        blake3::hash(operation.as_bytes()).as_bytes(),
                    )?;
                }
                for operation in done.cancel_operations {
                    store.remove(
                        "rf/lg/join-cancel-operations",
                        blake3::hash(operation.as_bytes()).as_bytes(),
                    )?;
                }
            }
            store.remove(TERMINAL, id)?;
            store.remove("rf/lg/join-terminal-request", request.as_bytes())?;
            store.remove("rf/lg/join-receipt-hash", id)?;
        }
    }
    records.retain(|(_, _, at)| now.saturating_sub(*at) < 7 * 24 * 60 * 60 * 1000);
    if records.len() >= 2000 {
        return Err(host::fail("rate_limited", "join terminal retention budget"));
    }
    records.push((key(row), row.request_id.clone(), now));
    store.write("rf/lg/join-terminal-index", b"all", &records)
}
