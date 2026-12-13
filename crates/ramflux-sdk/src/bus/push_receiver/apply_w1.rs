// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated `ApplyPage` → W1 adapters for durable receive admission.
#![allow(dead_code)]

use super::apply::{self, ApplyOutcome, ApplyPoint, cover_held_in, cover_terminal_in};
use super::expiry_hold;
use crate::bus::account_runtime::lifecycle_fence;
use crate::bus::connection_manager::{ReceiveApplied, ReceiveEntry, ReceiveTurn};
use crate::bus::contact_backpressure::Backpressure;
use crate::bus::state::LocalBusAccountState;
use crate::bus::sync_driver::source::PreparedSource;
use crate::bus::sync_driver::source::failure::SourceFailure;
use crate::client::application_outbox::{Admit, AdmitRequest, ApplicationOutbox};
use crate::client::inbox_failure::{
    MlsDisposition, SENDER_LEASE_EXPIRED, deterministic, expired_lease_policy,
    is_sender_lease_expired, is_sender_withdrawn, verified_failure_policy, wire_signature_error,
};
use crate::client::reply_outbox::{MARKER, ReplyOutbox};
use crate::prelude::*;
use ramflux_protocol::Envelope;
use ramflux_storage::{
    AccountDb, MISSING_EPOCH, ProjectionStore, ReceiveActivation, ReceiveCoverResult,
    ReceiveExpectation, ReceiveFailure, ReceiveFailureKind, ReceiveGap, ReceiveStage,
    ReceiveStageResult, ReceiveTransaction, StorageError,
};

/// Bounded redrive of `LegacyBindingChanged` before a typed give-up.
const BINDING_ATTEMPTS: u32 = 3;
/// Reopen a conflicted preview before later entries can advance the sender ratchet.
const RECEIVE_SNAPSHOT_ATTEMPTS: u32 = 3;
const BINDING_GIVE_UP: &str = "legacy binding changed after 3 attempts";
const COVERED_BELOW: &str = "receive page covered below sequence";

thread_local! {
    static PAIR_REPLY: std::cell::RefCell<Option<Envelope>> = const { std::cell::RefCell::new(None) };
}

fn stash_pair_reply(reply: Option<Envelope>) {
    PAIR_REPLY.with(|cell| *cell.borrow_mut() = reply);
}

/// Pair-reset reply produced by the last successful [`apply_page`]. Connection apply submits it.
pub(crate) fn take_pair_reply() -> Option<Envelope> {
    PAIR_REPLY.with(|cell| cell.borrow_mut().take())
}

/// True when the P24b1 discriminator is Activated. Activated without an epoch is Integrity.
pub(crate) fn is_active(db: &AccountDb, target: &str) -> Result<bool, SdkError> {
    match db.receive_activation()? {
        ReceiveActivation::Inactive => Ok(false),
        ReceiveActivation::Activated => {
            if db.receive_epoch(target)?.is_none() {
                return Err(StorageError::Integrity(MISSING_EPOCH).into());
            }
            Ok(true)
        }
    }
}

/// Activated receive is the actor `ApplyPage` path. Standalone `sync_driver::run` must not bind.
pub(crate) fn account_is_active(account: &LocalBusAccountState) -> Result<bool, SdkError> {
    is_active(account.client.account_db()?, &account.target_delivery_id)
}

/// Same key as [`super::executor::LedgerExecutor::bind_actor`]. Skip standalone while it is held.
pub(crate) fn receive_executor_bound(account: &LocalBusAccountState) -> Result<bool, SdkError> {
    let db = account.client.account_db()?;
    let key = format!("{}:{}", db.path.display(), db.local_account_id);
    Ok(super::executor::LedgerExecutor::is_bound(&key))
}

/// Prepare-time coordinates for one `ApplyPage`: message generation plus DB cursor/E/erase.
pub(crate) fn capture_turn(
    db: &AccountDb,
    generation: u64,
    target: &str,
) -> Result<ReceiveTurn, SdkError> {
    let incarnation = db.receive_epoch(target)?.ok_or(StorageError::Integrity(MISSING_EPOCH))?;
    Ok(ReceiveTurn {
        target: target.to_owned(),
        incarnation,
        cursor: read_cursor(db, target)?,
        generation,
        erasure_generation: db.privacy_erasure_generation()?,
        compat: false,
    })
}

/// W1 + W2 for one `ApplyPage` entry. A non-held W1 writes the terminal cover in the
/// same fenced transaction (receipt bind, ACK intent, C). Held W1 keeps the held cover.
/// ACK emission is the actor `AckFlush` arm (`SourceWa`).
///
/// `turn` is the prepare-time expectation. `handle_generation` is read at each commit
/// (after any await) from S2/handle state.
pub(crate) async fn apply_page(
    account: &mut LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    mut prepared: ReceiveEntry,
    source: PreparedSource,
    mut backpressure: Box<Backpressure>,
) -> Result<ReceiveApplied, SdkError> {
    let mut turn = turn.clone();
    turn.compat = account.bound_session_mode().is_some_and(|mode| !mode.is_push());
    refresh_cursor(account.client.account_db()?, &mut turn)?;
    let mut source = source.map(|prepared| *prepared).transpose();
    if source.is_err() {
        // Preparation happens before W0. Failure settlement needs the same
        // staged receipt as ordinary W1; it cannot cover an unstaged sequence.
        let opened = admit_open(account, &mut turn, handle_generation(), &mut prepared)?;
        if !opened.cover || opened.retained {
            // A covered or retained input is owned by its durable receipt. The
            // captured error described the network copy, so re-prepare locally.
            source = Ok(None);
        }
    }
    let source = match source {
        Ok(source) => source,
        Err(error) if crate::bus::contact_backpressure::deferred(&prepared.entry, &error) => {
            hold_contact_capacity(account, &turn, handle_generation, &prepared, &mut backpressure)?;
            return Ok((None, backpressure));
        }
        Err(SdkError::ContactRequestCapacity(_)) => {
            admit_mapped(
                account,
                &turn,
                handle_generation,
                &prepared,
                SdkError::InboundRejected("deferred contact root capacity exhausted".into()),
            )?;
            return Ok((None, backpressure));
        }
        Err(SdkError::PairRecoveryRequired) => {
            settle_pair_recovery(account, &turn, handle_generation, &prepared)?;
            return Ok((None, backpressure));
        }
        Err(error) => {
            // A classified per-entry refusal must not pin the cursor. The caller
            // (`receive.rs` apply) aborts the whole pass on `Err`, so Deliver frames
            // after this inbox sequence never project.
            if let Err(error) = admit_mapped(account, &turn, handle_generation, &prepared, error) {
                tracing::warn!(
                    %error,
                    inbox_seq = prepared.entry.inbox_seq,
                    "receive entry blocked the pass"
                );
                return Err(error);
            }
            return Ok((None, backpressure));
        }
    };
    apply_loaded(
        account,
        handle_generation,
        crate::bus::account_runtime::writer_slice::ApplyResume {
            turn,
            prepared,
            source,
            backpressure,
            attempts: 0,
        },
    )
    .await
}

/// Continues one page after a writer pause. The stashed source skips the prepare transpose.
pub(crate) async fn resume_apply_page(
    account: &mut LocalBusAccountState,
    resume: crate::bus::account_runtime::writer_slice::ApplyResume,
    handle_generation: &dyn Fn() -> u64,
) -> Result<ReceiveApplied, SdkError> {
    apply_loaded(account, handle_generation, resume).await
}

async fn apply_loaded(
    account: &mut LocalBusAccountState,
    handle_generation: &dyn Fn() -> u64,
    mut page: crate::bus::account_runtime::writer_slice::ApplyResume,
) -> Result<ReceiveApplied, SdkError> {
    // Reload the durable cursor. A yield before the cover commit repeats prepare;
    // a committed cover short-circuits on the next pass.
    page.turn.compat = account.bound_session_mode().is_some_and(|mode| !mode.is_push());
    refresh_cursor(account.client.account_db()?, &mut page.turn)?;
    #[cfg(test)]
    BINDING_TRIES.with(|cell| cell.set(page.attempts));
    loop {
        match Box::pin(apply_once(
            account,
            &mut page.turn,
            handle_generation,
            &mut page.prepared,
            &mut page.source,
            &mut page.backpressure,
        ))
        .await
        {
            Err(SdkError::LegacyBindingChanged) => note_binding_changed(&mut page.attempts)?,
            Err(SdkError::PairRecoveryRequired) => {
                settle_pair_recovery(account, &page.turn, handle_generation, &page.prepared)?;
                break;
            }
            Err(error @ SdkError::WriterPause) => {
                crate::bus::account_runtime::writer_slice::stash_apply(page);
                return Err(error);
            }
            Err(error) if crate::client::recipient_home::pinned_receive_code(&error).is_some() => {
                admit_mapped(account, &page.turn, handle_generation, &page.prepared, error)?;
                break;
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    inbox_seq = page.prepared.entry.inbox_seq,
                    "receive entry blocked the pass"
                );
                return Err(error);
            }
            Ok(reply) => {
                stash_pair_reply(reply);
                break;
            }
        }
    }
    Ok((None, page.backpressure))
}

/// Publish durable application-outbox rows into RAM after a production `ApplyPage`.
pub(crate) fn replay_projected(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    crate::client::application_outbox::replay(
        account.client.account_db()?,
        &mut account.pending_deliveries,
    )
}

async fn apply_once(
    account: &mut LocalBusAccountState,
    turn: &mut ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &mut ReceiveEntry,
    source: &mut Option<crate::client::routed::PreparedInbound>,
    backpressure: &mut Backpressure,
) -> Result<Option<Envelope>, SdkError> {
    #[cfg(test)]
    cross_await().await;
    let sequence = prepared.entry.inbox_seq;
    let opened = admit_open(account, turn, handle_generation(), prepared)?;
    if opened.retained {
        // `source` was prepared from the conflicting network copy. W1 must
        // decode the admitted work row, not that copy.
        *source = None;
    }
    let cover = opened.cover;
    if !cover && !open_already_covered(account, turn, handle_generation, prepared, backpressure)? {
        return Ok(None);
    }
    // A parked head stays held. Re-applying it would charge the retry budget
    // before the refresh that decides `retry_exhausted`.
    if !cover {
        let key = account.client.inbox_admission_key(&prepared.entry)?;
        if crate::bus::couriers::head_refresh::inbound::head_waiting(account, &key) {
            return Ok(None);
        }
        // A trusted entry held to its wire expiry is retried at most once per interval.
        if expiry_hold::resting(&key, now_unix_timestamp()) {
            return Ok(None);
        }
    }
    let entry = &prepared.entry;
    #[cfg(test)]
    if take_manifest_wait() {
        manifest_await().await;
    }
    let classification = classified_kind(account, entry, prepared.retry_key.as_deref());
    let (kind, classified_pending) = classification?;
    #[cfg(test)]
    after_classify(account.client.account_db()?);
    match kind {
        Kind::Routed => {
            Box::pin(apply_routed_or_defer(
                account,
                turn,
                handle_generation,
                prepared,
                source.take(),
                cover,
                classified_pending,
                backpressure,
            ))
            .await
        }
        Kind::PolicyFailure(kind, code, hold) => {
            let key = account.client.inbox_admission_key(entry)?;
            admit_failure(
                account,
                turn,
                handle_generation,
                entry,
                sequence,
                &key,
                (kind, code, hold),
            )?;
            if code == "head_changed" {
                crate::bus::couriers::head_refresh::inbound::arm(account, &key);
            }
            Ok(None)
        }
        Kind::Projection => {
            project_committed(account, turn, handle_generation, prepared, cover)?;
            Ok(None)
        }
        Kind::TerminalReply => {
            settle_reply_terminal(account, turn, handle_generation, entry, sequence)?;
            Ok(None)
        }
    }
}

fn classified_kind(
    account: &LocalBusAccountState,
    entry: &GatewayInboxEntry,
    retry_key: Option<&str>,
) -> Result<(Kind, Option<SdkError>), SdkError> {
    match classify(account, entry, retry_key) {
        Ok(kind) => Ok((kind, None)),
        Err(error) => {
            if crate::client::routed::decode(&entry.envelope).is_ok() && directory_pending(&error) {
                Ok((Kind::Routed, Some(error)))
            } else {
                match failure_of(account, &error, entry)? {
                    Some((kind, code, hold)) => Ok((Kind::PolicyFailure(kind, code, hold), None)),
                    None => Err(error),
                }
            }
        }
    }
}

/// Open/decrypt outside the fence; persist + terminal (or held) cover in the same fenced tx.
/// Directory/head misses become a held retry plus retain, not a page abort.
#[allow(
    clippy::too_many_arguments,
    reason = "joins classify-pending root with the routed W1 deferral"
)]
async fn apply_routed_or_defer(
    account: &mut LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &ReceiveEntry,
    source: Option<crate::client::routed::PreparedInbound>,
    cover: bool,
    classified_pending: Option<SdkError>,
    backpressure: &mut Backpressure,
) -> Result<Option<Envelope>, SdkError> {
    // W0 `source::request` skips a duplicate contact root before any manifest fetch.
    // Standalone W1 has no Writer prepare, so the same cut lives here.
    if backpressure.duplicate(&prepared.entry) {
        return admit_mapped(
            account,
            turn,
            handle_generation,
            prepared,
            SdkError::InboundRejected("deferred contact root capacity exhausted".into()),
        );
    }
    // The check previews the entry; its failure is this entry's, not the pass's.
    let bootstrap = match account.client.contact_bootstrap_required(&prepared.entry) {
        Ok(bootstrap) => bootstrap,
        Err(error) => return admit_mapped(account, turn, handle_generation, prepared, error),
    };
    if bootstrap {
        // W0 `source::request` quarantines `contact_candidate_manifest_request`
        // errors (sender rate-limit, closed root, malformed) before any fetch.
        // Global/account pressure still identifies the requester (one fetch) so
        // overflow roots can be recorded; rescans skip W1 via `saturated()`.
        if let Err(error) = account.client.contact_candidate_manifest_request(&prepared.entry) {
            return admit_mapped(account, turn, handle_generation, prepared, error);
        }
    }
    match Box::pin(apply_routed_with_snapshot_retry(
        account,
        turn,
        handle_generation,
        prepared,
        source,
        cover,
    ))
    .await
    {
        Ok(reply) => {
            backpressure.completed(&account.client, &prepared.entry)?;
            Ok(reply)
        }
        Err(SdkError::StorageCapacity { source_anchor, .. }) => {
            run_fenced(account.client.account_db()?, handle_generation(), turn, |tx, _| {
                account.client.record_generated_capacity(
                    &prepared.entry,
                    &source_anchor,
                    now_unix_timestamp(),
                )?;
                cover_w1_outcome(tx, prepared.entry.inbox_seq, true, &[], turn.compat)?;
                Ok(())
            })?;
            Ok(None)
        }
        Err(error) if directory_pending(&error) => {
            defer_routed_pending(
                account,
                turn,
                handle_generation,
                &prepared.entry,
                retain_error(classified_pending, error),
            )?;
            Ok(None)
        }
        Err(error) if crate::bus::contact_backpressure::deferred(&prepared.entry, &error) => {
            hold_contact_capacity(account, turn, handle_generation, prepared, backpressure)
        }
        Err(SdkError::ContactRequestCapacity(_)) => admit_mapped(
            account,
            turn,
            handle_generation,
            prepared,
            SdkError::InboundRejected("deferred contact root capacity exhausted".into()),
        ),
        Err(error) => admit_mapped(account, turn, handle_generation, prepared, error),
    }
}

async fn apply_routed_with_snapshot_retry(
    account: &mut LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &ReceiveEntry,
    mut source: Option<crate::client::routed::PreparedInbound>,
    cover: bool,
) -> Result<Option<Envelope>, SdkError> {
    for attempt in 0..RECEIVE_SNAPSHOT_ATTEMPTS {
        match Box::pin(apply_routed_w1(
            account,
            turn,
            handle_generation,
            prepared,
            source.take(),
            cover,
        ))
        .await
        {
            Err(SdkError::ReceiveSnapshotChanged) => {
                tracing::debug!(
                    inbox_seq = prepared.entry.inbox_seq,
                    attempt,
                    "MLS receive preview conflicted; repeating authenticated preparation"
                );
            }
            outcome => return outcome,
        }
    }
    Err(SdkError::InboundPending("MLS receive snapshot retry budget exhausted".into()))
}

/// First envelope of a deferred contact root: record the durable floor and held-cover
/// without ACK so the gateway keeps the ciphertext. Duplicate seqs of the same root
/// dead-letter as `routing_rejected` (W0 `quarantine_failure` after `record` returns
/// false). Replay skips a second cover: C already advanced on the live pass.
fn hold_contact_capacity(
    account: &mut LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &ReceiveEntry,
    backpressure: &mut Backpressure,
) -> Result<Option<Envelope>, SdkError> {
    if backpressure.record(&account.client, &prepared.entry, now_unix_timestamp())? {
        if !prepared.replay {
            run_fenced(
                account.client.account_db()?,
                handle_generation(),
                turn,
                |tx, _expected| {
                    cover_w1_outcome(tx, prepared.entry.inbox_seq, true, &[], turn.compat)?;
                    Ok(())
                },
            )?;
        }
        return Ok(None);
    }
    admit_mapped(
        account,
        turn,
        handle_generation,
        prepared,
        SdkError::InboundRejected("deferred contact root capacity exhausted".into()),
    )
}

fn admit_mapped(
    account: &mut LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &ReceiveEntry,
    error: SdkError,
) -> Result<Option<Envelope>, SdkError> {
    tracing::debug!(inbox_seq = prepared.entry.inbox_seq, %error, "receive refusal classified");
    match failure_of(account, &error, &prepared.entry)? {
        Some((kind, code, hold)) => {
            let key = account.client.inbox_admission_key(&prepared.entry)?;
            let refresh = code == "head_changed";
            admit_failure(
                account,
                turn,
                handle_generation,
                &prepared.entry,
                prepared.entry.inbox_seq,
                &key,
                (kind, code, hold),
            )?;
            if refresh {
                crate::bus::couriers::head_refresh::inbound::arm(account, &key);
            }
            // Source preparation can miss a fresh own/sender head before routed W1 runs.
            // Retain its exact dependency too, so a verified refresh grants a replay attempt.
            crate::bus::couriers::head_refresh::inbound::retain(
                account,
                &prepared.entry,
                &key,
                &error,
            )?;
            Ok(None)
        }
        None => Err(error),
    }
}

/// Prefer a classify miss that already names the blocked root over a later
/// directory `InboundPending` (which `retain` cannot key).
fn retain_error(classified: Option<SdkError>, applied: SdkError) -> SdkError {
    match classified {
        Some(error) if retain_root(&error).is_some() => error,
        _ => applied,
    }
}

fn retain_root(error: &SdkError) -> Option<&str> {
    match error {
        SdkError::DirectoryAuthorityUnavailable { root, .. }
        | SdkError::SenderManifestRequired { root }
        | SdkError::FreshHeadRequired { root } => Some(root.as_str()),
        _ => None,
    }
}

fn directory_pending(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::DirectoryAuthorityUnavailable { .. }
            | SdkError::InboundPending(_)
            | SdkError::ReceiveSnapshotChanged
            | SdkError::SenderManifestRequired { .. }
            | SdkError::FreshHeadRequired { .. }
    )
}

fn defer_routed_pending(
    account: &mut LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    entry: &GatewayInboxEntry,
    error: SdkError,
) -> Result<(), SdkError> {
    tracing::debug!(inbox_seq = entry.inbox_seq, %error, "receive dependency retained");
    let (kind, code, hold) = match failure_of(account, &error, entry)? {
        Some(failure) => failure,
        None if directory_pending(&error) => {
            (ReceiveFailureKind::Retryable, "inbound_pending", Hold::Bounded)
        }
        None => return Err(error),
    };
    let computed = account.client.inbox_admission_key(entry)?;
    let key = staged_admission_key(account, turn, handle_generation(), entry.inbox_seq, &computed)?;
    let already = account.client.account_db()?.has_inbox_retry(&key)?;
    admit_failure(
        account,
        turn,
        handle_generation,
        entry,
        entry.inbox_seq,
        &key,
        (kind, code, hold),
    )?;
    if crate::client::generated_history_not_ready(&error) {
        // A history page waits for its prerequisite up to the envelope's own expiry; the page
        // level age check refuses it visibly first. Idempotent and run on every pass, so a
        // crash after the admission cannot leave the generic 600 s hold.
        let wire_expiry = entry.envelope.created_at.saturating_add(i64::from(entry.envelope.ttl));
        let db = account.client.account_db()?;
        db.write_transaction(|| {
            db.extend_trusted_inbox_hold(&key, wire_expiry).map_err(SdkError::from)
        })?;
    }
    // Leftover persist-without-cover re-opens W1. Skip only while the first
    // root is still blocking; a granted/cancelled attempt must re-retain so
    // group.receive waits again if the head is stale.
    if already && crate::bus::couriers::head_refresh::inbound::blocking(account, &key) {
        return Ok(());
    }
    crate::bus::couriers::head_refresh::inbound::retain(account, entry, &key, &error)?;
    Ok(())
}

fn staged_admission_key(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    generation: u64,
    sequence: u64,
    computed: &str,
) -> Result<String, SdkError> {
    Ok(account.client.account_db()?.receive_transaction(
        turn.expected(),
        generation,
        |tx| match tx.work_admission_key(sequence)? {
            Some(existing) => Ok(existing),
            None => Ok(computed.to_owned()),
        },
    )?)
}

async fn apply_routed_w1(
    account: &mut LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &ReceiveEntry,
    source: Option<crate::client::routed::PreparedInbound>,
    cover: bool,
) -> Result<Option<Envelope>, SdkError> {
    let pool = account.relay_quic_pool()?;
    let generation = handle_generation();
    if account.connection.is_some() {
        let mut engine = account.live_session_client()?;
        // Fill directory coordinates without switching the live transport kind
        // (test injectors stay on Injected; a TcpTls overlay would talk HTTP
        // to a directory fixture and lose the typed FreshHeadRequired).
        if engine.config.tcp_gateway_addr.is_none()
            && account.gateway_config.tcp_gateway_addr.is_some()
        {
            engine.config.tcp_gateway_addr = account.gateway_config.tcp_gateway_addr;
            engine.config.ca_cert.clone_from(&account.gateway_config.ca_cert);
            engine.config.server_name.clone_from(&account.gateway_config.server_name);
        }
        let result =
            join_routed_w1(account, &mut engine, &pool, turn, generation, prepared, source, cover)
                .await;
        account.apply_session_metadata(engine);
        return result;
    }
    let seed_directory = account.gateway_config.tcp_gateway_addr.is_some()
        || account.engine.as_ref().is_some_and(|engine| engine.config.tcp_gateway_addr.is_some());
    if !seed_directory {
        return account.live_session_client().map(|_| None);
    }
    let mut engine = account.engine.take().ok_or(SdkError::GatewaySessionNotEstablished)?;
    let result =
        join_routed_w1(account, &mut engine, &pool, turn, generation, prepared, source, cover)
            .await;
    account.engine = Some(engine);
    result
}

#[allow(
    clippy::too_many_arguments,
    reason = "joins the live session or seed engine onto one W1 persist"
)]
async fn join_routed_w1(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    pool: &ramflux_transport::RelayQuicPool,
    turn: &ReceiveTurn,
    generation: u64,
    prepared: &ReceiveEntry,
    source: Option<crate::client::routed::PreparedInbound>,
    cover: bool,
) -> Result<Option<Envelope>, SdkError> {
    let sequence = prepared.entry.inbox_seq;
    let entry = &prepared.entry;
    let delivery = account
        .client
        .apply_routed_entry_joining(engine, pool, entry, source.map(Ok), |client, write| {
            run_fenced(client.account_db()?, generation, turn, |tx, expected| match write {
                crate::client::routed::JoinedW1::Project(ctx) => {
                    client.record_inbound_device_observation(entry)?;
                    let (projected, admitted, held) =
                        client.commit_routed_w1_in(tx, sequence, ctx)?;
                    project_if_committed(tx, client, entry, sequence, expected)?;
                    cover_or_retire_retry(tx, sequence, held, turn, cover)?;
                    Ok((projected, admitted))
                }
                crate::client::routed::JoinedW1::Cover => {
                    client.record_inbound_device_observation(entry)?;
                    project_if_committed(tx, client, entry, sequence, expected)?;
                    cover_or_retire_retry(tx, sequence, false, turn, cover)?;
                    Ok((None, Vec::new()))
                }
                crate::client::routed::JoinedW1::Welcome { bytes, from_own, peers } => {
                    tx.require_open_input(sequence)?;
                    crate::bus::dispatch::conversation_security::commit_welcome(
                        client, bytes, from_own, peers,
                    )?;
                    cover_or_retire_retry(tx, sequence, false, turn, cover)?;
                    Ok((None, Vec::new()))
                }
                crate::client::routed::JoinedW1::ContactBootstrap { entry, manifest, local } => {
                    tx.require_open_input(sequence)?;
                    client.commit_contact_request_bootstrap_in(entry, manifest, local)?;
                    cover_or_retire_retry(tx, sequence, false, turn, cover)?;
                    Ok((None, Vec::new()))
                }
            })
        })
        .await?;
    Ok(delivery.pair_reply)
}

fn cover_or_retire_retry(
    tx: &ReceiveTransaction<'_>,
    sequence: u64,
    held: bool,
    turn: &ReceiveTurn,
    cover: bool,
) -> Result<(), SdkError> {
    if cover {
        return cover_w1_outcome(tx, sequence, held, &[], turn.compat);
    }
    if held {
        return Ok(());
    }
    let Some(key) = tx.work_admission_key(sequence)? else {
        return Ok(());
    };
    tx.account().remove_inbox_retry(&key)?;
    if turn.compat {
        return Ok(());
    }
    // The entry was covered as held earlier (sequence at or below C) and its retained
    // dependency now succeeded. Terminal settlement is what creates the ACK intent and
    // releases the retained work: without it the gateway never learns the entry was applied.
    match tx.settle(ramflux_storage::ReceiveSettle {
        sequence,
        kind: ramflux_storage::ReceiveSettleKind::Terminal,
    })? {
        ramflux_storage::ReceiveSettleResult::Settled => {
            ReplyOutbox::prune_marker_in(tx, &key)?;
            Ok(())
        }
        ramflux_storage::ReceiveSettleResult::Held => Ok(()),
        ramflux_storage::ReceiveSettleResult::Paused => {
            Err(StorageError::Integrity("retained retry settle paused").into())
        }
    }
}

/// `AlreadyCovered` of a held contact floor still runs W1 once admission is
/// open: C advanced on the live hold, and the durable floor owns redrive.
/// W0 `saturated` on replay skips W1 while capacity is still closed (a second
/// Held/Terminal cover of seq <= C is Integrity).
fn open_already_covered(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &ReceiveEntry,
    backpressure: &mut Backpressure,
) -> Result<bool, SdkError> {
    let entry = &prepared.entry;
    if held_retry_open(account, turn, handle_generation(), entry.inbox_seq, prepared)? {
        return Ok(true);
    }
    if account.client.generated_capacity_held(entry)? {
        return Ok(true);
    }
    if !backpressure.holds(entry) {
        return Ok(false);
    }
    let now = now_unix_timestamp();
    if !account.client.contact_admission_capacity(None, now)? {
        let _ = backpressure.saturated(&account.client, entry, now)?;
        return Ok(false);
    }
    Ok(true)
}

fn held_retry_open(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    generation: u64,
    sequence: u64,
    prepared: &ReceiveEntry,
) -> Result<bool, SdkError> {
    let db = account.client.account_db()?;
    if let Some(key) = &prepared.retry_key
        && db.has_inbox_retry(key)?
    {
        return Ok(true);
    }
    Ok(db.receive_transaction(turn.expected(), generation, |tx| {
        match tx.work_admission_key(sequence)? {
            Some(key) => tx.account().has_inbox_retry(&key),
            None => Ok(false),
        }
    })?)
}

#[allow(
    clippy::too_many_arguments,
    reason = "failure admission keeps the live key, policy, and cover together"
)]
fn admit_failure(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    entry: &GatewayInboxEntry,
    sequence: u64,
    computed: &str,
    (kind, error_code, hold): (ReceiveFailureKind, &'static str, Hold),
) -> Result<(), SdkError> {
    let json = serde_json::to_vec(entry)?;
    let at = now_unix_timestamp();
    // The verified sender policy, exactly as live retry admission builds it. A sender whose
    // lease ran out cannot be verified for use; its own policy names it for the budget only.
    let lease_hold = if error_code == SENDER_LEASE_EXPIRED {
        expired_lease_policy(&account.client, entry, at)?
    } else {
        None
    };
    let upgrade = lease_hold.is_some();
    let policy = match lease_hold {
        Some(policy) => policy,
        None => {
            verified_failure_policy(&account.client, &account.gateway_config.device_id, entry, at)?
        }
    };
    // A trusted source's parked entry waits up to the envelope's own expiry, as a history page
    // does; an untrusted source keeps the generic bound.
    let to_expiry = matches!(kind, ReceiveFailureKind::Retryable)
        && matches!(hold, Hold::ToExpiry)
        && policy.trusted();
    let wire_expiry = entry.envelope.created_at.saturating_add(i64::from(entry.envelope.ttl));
    let resting =
        run_fenced(account.client.account_db()?, handle_generation(), turn, |tx, expected| {
            let _ = expected;
            let work = tx.work_admission_key(sequence)?;
            let retained = work.is_some();
            let key = work.unwrap_or_else(|| computed.to_owned());
            // Leftover persist-without-cover re-opens held W1; a still-retryable
            // outcome must keep the original backoff. Re-deferring from wall-clock
            // `now` would make the row due immediately on the next group.receive.
            let waiting = tx.account().has_inbox_retry(&key)?;
            let client = &account.client;
            let ended = waiting
                && retained
                && (matches!(hold, Hold::Ended)
                    || expiry_hold::sender_ended(tx, client, entry, &key, kind)?);
            if ended || !waiting {
                account.client.commit_generated_refusal_pair(
                    entry,
                    &account.gateway_config.device_id,
                    error_code,
                )?;
            }
            if ended {
                expiry_hold::settle_ended(tx, sequence, &key, at)?;
                return Ok(None);
            }
            if !waiting {
                match SourceFailure::admit_in(
                    tx,
                    ReceiveFailure {
                        sequence,
                        admission_key: &key,
                        entry: &json,
                        kind,
                        error_code,
                        at,
                        policy: policy.policy(),
                    },
                )? {
                    ramflux_storage::ReceiveFailureResult::Held => {}
                    ramflux_storage::ReceiveFailureResult::Rejected => {
                        ReplyOutbox::prune_marker_in(tx, &key)?;
                        return Ok(None);
                    }
                }
            }
            // Idempotent and repeated on every failed attempt, in the admission transaction, so a
            // crash cannot leave the generic 600 s hold behind.
            if to_expiry {
                // An earlier unrelated failure can have parked this entry as unverified.
                if upgrade {
                    tx.account().set_verified_inbox_failure_policy(&key, &json, policy.policy())?;
                }
                expiry_hold::raise(tx, &key, wire_expiry, at)?;
                if tx.account().has_inbox_retry(&key)? {
                    return Ok(Some(key));
                }
            }
            let rest = waiting && expiry_hold::rests(tx, client, entry, &key, kind, at)?;
            Ok(rest.then_some(key))
        })?;
    if let Some(key) = resting {
        expiry_hold::rest(&key, at);
    }
    Ok(())
}

enum Kind {
    Routed,
    PolicyFailure(ReceiveFailureKind, &'static str, Hold),
    Projection,
    TerminalReply,
}

fn classify(
    account: &LocalBusAccountState,
    entry: &GatewayInboxEntry,
    retry_key: Option<&str>,
) -> Result<Kind, SdkError> {
    #[cfg(test)]
    if let Some(error) = take_classify_error() {
        return Err(error);
    }
    #[cfg(test)]
    if take_projection() {
        return Ok(Kind::Projection);
    }
    #[cfg(test)]
    if take_terminal_reply() {
        return Ok(Kind::TerminalReply);
    }
    if let Some(kind) = settled_routed_kind(account, entry, retry_key)? {
        return Ok(kind);
    }
    if crate::client::routed::decode(&entry.envelope).is_ok() {
        return Ok(Kind::Routed);
    }
    Err(SdkError::GeneratedRefused {
        code: crate::GeneratedRefusalCode::Content,
        reason: "retired or malformed application carrier".into(),
    })
}

/// An authenticated entry that an earlier routed commit already settled. A transferred
/// reply marker ranks above a pending projection: W0 then only needs its terminal cover
/// (the projection already transferred with the reply). A committed receipt without a
/// marker means only the application projection is still owed. Missing identity or an
/// incomplete sender cache is nothing settled yet; every other key-derivation error
/// (including storage) propagates.
fn settled_routed_kind(
    account: &LocalBusAccountState,
    entry: &GatewayInboxEntry,
    retry_key: Option<&str>,
) -> Result<Option<Kind>, SdkError> {
    account.client.validate_routed_receipt_or_ciphertext(entry)?;
    // A recovery Welcome can name a new device absent from the cached sender roster.
    // Its routed preparation fetches and authenticates fresh authority before joining;
    // deriving an application receipt here would reject it against that stale roster.
    if crate::bus::dispatch::conversation_security::stranger_welcome_bytes(
        &entry.envelope.encrypted_payload,
    )
    .is_some()
    {
        return Ok(None);
    }
    let auth_key = match account.client.retained_committed_receipt_key(entry)? {
        Some(key) => key,
        None => {
            if let Some(key) = retry_key {
                key.to_owned()
            } else {
                match projection_key(&account.client, entry) {
                    Ok(key) => key,
                    // Incomplete cache / stale head: nothing is settled yet. Fall through to
                    // decode (routed W1) or sender-key hold. DirectoryAuthorityUnavailable
                    // still propagates so the settled-key probe stays a typed miss.
                    Err(
                        SdkError::InboundPending(_)
                        | SdkError::FreshHeadRequired { .. }
                        | SdkError::SenderManifestRequired { .. },
                    ) => {
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    };
    let db = account.client.account_db()?;
    if db.actor_state_exists(&format!("{MARKER}{auth_key}"))? {
        return Ok(Some(Kind::TerminalReply));
    }
    if db.load_actor_state::<crate::client::routed::Committed>(&auth_key)?.is_some() {
        return Ok(Some(Kind::Projection));
    }
    Ok(None)
}

/// How long a parked entry may wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hold {
    /// The generic failure-policy bound.
    Bounded,
    /// Up to the envelope's wire expiry when the source is trusted (accepted contact, own
    /// device); an untrusted source keeps the generic bound.
    ToExpiry,
    /// No longer: a verified signed record ended the sender's device.
    Ended,
}

type Failure = (ReceiveFailureKind, &'static str, Hold);

/// Maps a classification or W1-apply error to a failure-policy admission; `None` holds the
/// pass. Only a local condition holds it (session, storage, lock, writer, network
/// registration; a dummy signature must not rewrite `GatewaySessionNotEstablished`).
/// Shares live `quarantine_failure`'s wire-signature, `deterministic()` and oversized-retry
/// mapping. A known sender device whose lease ran out waits for its renewal. A sender
/// authority the directory cannot establish (`identity authority:`) and
/// an unclassified error park, held to the wire expiry for a trusted source. Other
/// `InboundRejected` admits as `routing_rejected`; `InboundPending` and parking MLS codes
/// stay retryable under the generic bound; MLS codes that can never open settle.
fn failure_of(
    account: &LocalBusAccountState,
    error: &SdkError,
    entry: &GatewayInboxEntry,
) -> Result<Option<Failure>, SdkError> {
    if let Some(code) = crate::client::recipient_home::pinned_receive_code(error) {
        tracing::warn!(
            reason_code = code,
            inbox_seq = entry.inbox_seq,
            %error,
            "pinned home blocked this entry; the receive pass continues"
        );
        return Ok(Some((ReceiveFailureKind::Retryable, code, Hold::Bounded)));
    }
    if matches!(error, SdkError::IdentityRootMissing) || local_refusal(error) {
        return Ok(None);
    }
    // The sender's primary can still renew the lease: wait for a manifest that authorizes the
    // device again, at most to the wire expiry. Outside the root's share the refusal is final.
    if is_sender_lease_expired(error) {
        if expired_lease_policy(&account.client, entry, now_unix_timestamp())?.is_none() {
            return Ok(Some((
                ReceiveFailureKind::Deterministic,
                "routing_rejected",
                Hold::Bounded,
            )));
        }
        tracing::info!(
            reason_code = SENDER_LEASE_EXPIRED,
            inbox_seq = entry.inbox_seq,
            "entry waits for its sender's lease renewal"
        );
        return Ok(parked(entry, Hold::ToExpiry)?.map(|(kind, code, hold)| match kind {
            ReceiveFailureKind::Retryable => (kind, SENDER_LEASE_EXPIRED, hold),
            _ => (kind, code, hold),
        }));
    }
    // A sender authority the directory cannot establish stays typed (never dead-lettered as a
    // wire-signature fault) but no longer holds the pass: it waits under the retry policy.
    if identity_absence(error) {
        return parked(entry, Hold::ToExpiry);
    }
    // Immutable malformed signature bytes cannot become valid after a directory refresh.
    let wire = wire_signature_error(entry);
    let error = wire.as_ref().unwrap_or(error);
    if matches!(error, SdkError::PairingCode("HeadChanged")) {
        let key = account.client.inbox_admission_key(entry)?;
        if crate::bus::couriers::head_refresh::inbound::head_changed_final(account, &key, entry)? {
            return Ok(Some((ReceiveFailureKind::Exhausted, "retry_exhausted", Hold::Bounded)));
        }
        tracing::warn!(
            reason_code = "head_changed",
            inbox_seq = entry.inbox_seq,
            "stale observation parked; the receive pass continues"
        );
        return Ok(Some((ReceiveFailureKind::Retryable, "head_changed", Hold::Bounded)));
    }
    if let Some(code) = deterministic(error) {
        let hold = if is_sender_withdrawn(error) { Hold::Ended } else { Hold::Bounded };
        return Ok(Some((ReceiveFailureKind::Deterministic, code, hold)));
    }
    if crate::bus::sync_driver::inbound_failure_kind(error) == "InboundPending" {
        return parked(entry, Hold::Bounded);
    }
    if let SdkError::Mls { code, .. } = error.directory_source() {
        return match crate::client::inbox_failure::mls_disposition(code) {
            MlsDisposition::Local => Ok(None),
            MlsDisposition::Settle => Ok(Some(settled_mls(code, entry, "mls entry settled"))),
            MlsDisposition::Park if *code == "no_group" && closed_sender(account, entry)? => {
                // The same refusal the closed-request check gives this sender's entries.
                Ok(Some(settled_mls(code, entry, "mls entry from a closed sender settled")))
            }
            MlsDisposition::Park => parked(entry, Hold::Bounded),
        };
    }
    // Only a local condition may hold the pass. Anything else came with the entry: park it
    // so the entries behind it still apply.
    if local_condition(error) {
        return Ok(None);
    }
    tracing::warn!(
        inbox_seq = entry.inbox_seq,
        %error,
        "unclassified receive failure parked; the receive pass continues"
    );
    parked(entry, Hold::ToExpiry)
}

fn parked(entry: &GatewayInboxEntry, hold: Hold) -> Result<Option<Failure>, SdkError> {
    if serde_json::to_vec(entry)?.len() > 1024 * 1024 {
        return Ok(Some((ReceiveFailureKind::Deterministic, "oversized_retry", Hold::Bounded)));
    }
    Ok(Some((ReceiveFailureKind::Retryable, "inbound_pending", hold)))
}

fn settled_mls(code: &str, entry: &GatewayInboxEntry, what: &'static str) -> Failure {
    tracing::info!(
        reason_code = "routing_rejected",
        mls_code = code,
        inbox_seq = entry.inbox_seq,
        "{what}"
    );
    (ReceiveFailureKind::Deterministic, "routing_rejected", Hold::Bounded)
}

/// Blocked, declined or fenced sender: its entries are refused, never parked. A local
/// failure while reading the sender is returned so the pass holds; only a sender reference
/// that cannot be parsed settles.
fn closed_sender(
    account: &LocalBusAccountState,
    entry: &GatewayInboxEntry,
) -> Result<bool, SdkError> {
    let client = &account.client;
    let root = match client
        .inbound_device_reference(entry)
        .and_then(|reference| Ok(ramflux_protocol::parse_qualified_device_id(&reference)?))
    {
        Ok(Some((root, _))) => root,
        Ok(None) => return Ok(false),
        Err(error @ (SdkError::InboundRejected(_) | SdkError::Protocol(_))) => {
            tracing::debug!(inbox_seq = entry.inbox_seq, %error, "unparseable sender reference");
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    if client.friend_rejection_reason(&root)?.is_some() {
        return Ok(true);
    }
    match client.contact_request_admission(entry) {
        Ok(()) | Err(SdkError::InboundPending(_)) => Ok(false),
        Err(SdkError::InboundRejected(_)) => Ok(true),
        Err(error) => Err(error),
    }
}

/// The device itself is not ready (session, store, lock, writer, network registration,
/// custody, local bus, local worker capacity). Every other variant comes with the entry.
fn local_condition(error: &SdkError) -> bool {
    match error {
        SdkError::LifecycleShared(inner) => local_condition(inner),
        SdkError::DirectoryAuthorityUnavailable { source, .. } => {
            local_condition(source) || local_refusal(source)
        }
        SdkError::Crypto(ramflux_crypto::CryptoError::RandomUnavailable(_)) => true,
        _ => matches!(
            error,
            SdkError::Io(_)
                | SdkError::Sync(_)
                | SdkError::WriterPause
                | SdkError::PriorityWriterAccess
                | SdkError::AccountCommandBackpressure
                | SdkError::GatewayWriterBusy
                | SdkError::ReceiveEpochReconcile(_)
                | SdkError::OperationReconciliationRequired(_)
                | SdkError::DataRootInUse
                // The erase fence refused a commit that raced a local privacy erasure.
                | SdkError::ObjectErased
                | SdkError::AccountIndexNotOpen
                | SdkError::AccountNotOpen(_)
                | SdkError::AccountRestorePending(_)
                | SdkError::RestoreSetupRequired
                | SdkError::NetworkingPending
                | SdkError::NetworkingPendingContext { .. }
                | SdkError::NoNodeSelected
                | SdkError::NodeUnreachable { .. }
                | SdkError::NodeTimeout { .. }
                | SdkError::GatewaySessionRejected(_)
                | SdkError::InvalidGatewayCursor(_)
                | SdkError::PushRouteRefused(_)
                | SdkError::OwnDeviceAuthorizationRefreshFailed(_)
                | SdkError::CustodyNetwork(_)
                | SdkError::CustodyCapacity { .. }
                | SdkError::CustodyAdmission { .. }
                | SdkError::CustodyForkFenced
                | SdkError::CustodyVaultUnavailable
                | SdkError::CustodyVault(_)
                | SdkError::CustodyRandomUnavailable
                | SdkError::LocalBusRefused { .. }
                | SdkError::LocalBusPermissionDenied
                | SdkError::PrxCall(_)
                | SdkError::TaskManifestWorkerCapacity
                | SdkError::TaskDeliveryTimeout
                | SdkError::TaskForwardWorkerCapacity
        ),
    }
}

/// Whether W1 should run, and whether the admitted work row replaced the network copy.
struct Opened {
    cover: bool,
    retained: bool,
}

/// Reconcile the single-entry page. `NeedStage` writes W0 using the cursor returned
/// after any gap-prefix cover. `Covered`/`AlreadyCovered` with C >= seq skip W1.
/// A cover that leaves C behind seq is a plan bug.
fn admit_open(
    account: &mut LocalBusAccountState,
    turn: &mut ReceiveTurn,
    generation: u64,
    prepared: &mut ReceiveEntry,
) -> Result<Opened, SdkError> {
    let sequence = prepared.entry.inbox_seq;
    match reconcile_entry(account.client.account_db()?, turn, generation, sequence)? {
        ApplyOutcome::NeedStage { sequence: need, cursor } if need == sequence => {
            turn.cursor = cursor;
            stage_open(account, turn, generation, prepared)
        }
        ApplyOutcome::NeedStage { .. } => {
            Err(SdkError::InboundRejected("receive page need-stage mismatch".into()))
        }
        ApplyOutcome::Covered { cursor } | ApplyOutcome::AlreadyCovered { cursor } => {
            map_page_outcome(
                if cursor < sequence {
                    ApplyOutcome::Covered { cursor }
                } else {
                    ApplyOutcome::AlreadyCovered { cursor }
                },
                sequence,
            )?;
            Ok(Opened { cover: false, retained: false })
        }
        ApplyOutcome::NeedPoint { .. } | ApplyOutcome::NeedFetch { .. } => Err(SdkError::Storage(
            StorageError::Integrity("receive admission cannot fetch a point from reconcile"),
        )),
        ApplyOutcome::Paused { .. } => Ok(Opened { cover: false, retained: false }),
    }
}

/// Maps a durable page outcome onto one sequence. `Covered`/`AlreadyCovered` with
/// `cursor < sequence` is Integrity `COVERED_BELOW`.
pub(crate) fn map_page_outcome(
    outcome: ApplyOutcome,
    sequence: u64,
) -> Result<ApplyOutcome, SdkError> {
    match outcome {
        ApplyOutcome::Covered { cursor } | ApplyOutcome::AlreadyCovered { cursor }
            if cursor < sequence =>
        {
            Err(SdkError::Storage(StorageError::Integrity(COVERED_BELOW)))
        }
        other => Ok(other),
    }
}

async fn fetch_and_cover_point(
    account: &mut LocalBusAccountState,
    turn: &mut ReceiveTurn,
    generation: u64,
    seq: u64,
) -> Result<(), SdkError> {
    let reply = fetch_entry_reply(account, seq).await?;
    let target = turn.target.clone();
    let incarnation = turn.incarnation.clone();
    let point = match &reply {
        crate::gateway::push_point::PointReply::Entry(record) => ApplyPoint::Entry {
            seq: record.entry.inbox_seq,
            target: &target,
            incarnation: &incarnation,
        },
        crate::gateway::push_point::PointReply::TooLarge { retain_until } => {
            ApplyPoint::TooLarge { seq, retain_until: *retain_until, incarnation: &incarnation }
        }
        crate::gateway::push_point::PointReply::Gone { observed_issued_inbox_seq, reason } => {
            ApplyPoint::Gone {
                seq,
                observed_issued: *observed_issued_inbox_seq,
                reason: reason.as_str(),
                incarnation: &incarnation,
            }
        }
        crate::gateway::push_point::PointReply::Refused(reason) => {
            return Err(SdkError::GatewaySessionRejected(format!(
                "fetch_entry refused: {}",
                reason.as_str()
            )));
        }
    };
    let db = account.client.account_db()?;
    match apply::apply_point(db, turn.expected(), generation, seq, point) {
        Ok(outcome) => {
            let outcome = map_page_outcome(outcome, seq)?;
            if let ApplyOutcome::Covered { cursor }
            | ApplyOutcome::AlreadyCovered { cursor }
            | ApplyOutcome::Paused { cursor }
            | ApplyOutcome::NeedStage { cursor, .. }
            | ApplyOutcome::NeedPoint { cursor, .. } = outcome
            {
                turn.cursor = cursor;
            }
            Ok(())
        }
        Err(apply::ApplyError::Protocol(text)) => Err(SdkError::InboundRejected(text.into())),
        Err(apply::ApplyError::Storage(error)) => Err(error.into()),
    }
}

async fn fetch_entry_reply(
    account: &mut LocalBusAccountState,
    seq: u64,
) -> Result<crate::gateway::push_point::PointReply, SdkError> {
    #[cfg(test)]
    if let Some(reply) = take_point_reply() {
        return Ok(reply);
    }
    let timeout = account.timeouts.call;
    if let Some(handle) = account.connection.clone() {
        return handle
            .call(
                move |engine| Box::pin(engine.fetch_entry(seq)),
                tokio::time::Instant::now() + timeout,
            )
            .await;
    }
    if let Some(engine) = account.engine.as_mut() {
        return engine.fetch_entry(seq).await;
    }
    Err(SdkError::NetworkingPending)
}

/// Drop a leftover inbox retry whose sequence is already on C. The planted key
/// is required: `work_admission_key` is gone after the first terminal cleanup.
fn retire_retry_in(tx: &ReceiveTransaction<'_>, prepared: &ReceiveEntry) -> Result<(), SdkError> {
    if let Some(key) = &prepared.retry_key {
        tx.account().remove_inbox_retry(key)?;
    }
    if let Some(key) = tx.work_admission_key(prepared.entry.inbox_seq)? {
        tx.account().remove_inbox_retry(&key)?;
    }
    Ok(())
}

fn projection_auth_key(
    client: &RamfluxClient,
    entry: &GatewayInboxEntry,
) -> Result<String, SdkError> {
    match client.retained_committed_receipt_key(entry) {
        Ok(Some(key)) => Ok(key),
        Err(SdkError::InboundRejected(reason))
            if reason.starts_with("envelope id reused with a different authenticated payload") =>
        {
            Err(SdkError::InboundRejected(reason))
        }
        Ok(None) | Err(_) => projection_key(client, entry),
    }
}

/// Application projection for a committed receipt. A leftover of already-applied
/// W0 ciphertext has no open W1 receipt (C may already include the seq, or
/// migration imported nothing); skip Terminal cover in that case and retire
/// the planted retry so standalone can ACK.
fn project_committed(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &ReceiveEntry,
    cover: bool,
) -> Result<(), SdkError> {
    let entry = &prepared.entry;
    let sequence = entry.inbox_seq;
    let client = &account.client;
    let key = projection_auth_key(client, entry)?;
    run_fenced(client.account_db()?, handle_generation(), turn, |tx, expected| {
        let open = match tx.require_open_input(sequence) {
            Ok(()) => true,
            Err(StorageError::Integrity("source effect requires staged receive work")) => false,
            Err(error) => return Err(error.into()),
        };
        if open {
            project_with_key(tx, client, entry, sequence, expected, &key)?;
            if cover {
                match cover_w1_outcome(tx, sequence, false, &[], turn.compat) {
                    Err(SdkError::Storage(StorageError::Integrity(
                        "receive cover requires a receipt" | "receive cover interval outside page",
                    ))) => {}
                    other => other?,
                }
            }
        }
        retire_retry_in(tx, prepared)?;
        Ok(false)
    })?;
    Ok(())
}

pub(super) fn project_if_committed(
    tx: &ReceiveTransaction<'_>,
    client: &RamfluxClient,
    entry: &GatewayInboxEntry,
    sequence: u64,
    expected: ReceiveExpectation<'_>,
) -> Result<(), SdkError> {
    client.bind_received_own_copy_in(tx, entry, expected)?;
    let auth_key = projection_auth_key(client, entry)?;
    if tx.account().load_actor_state::<crate::client::routed::Committed>(&auth_key)?.is_none() {
        return Ok(());
    }
    project_with_key(tx, client, entry, sequence, expected, &auth_key)
}

/// The authenticated admission key; derivation failure is an error, never a fallback key.
fn projection_key(client: &RamfluxClient, entry: &GatewayInboxEntry) -> Result<String, SdkError> {
    #[cfg(test)]
    if let Some(error) = PROJECTION_ERROR.with(std::cell::RefCell::take) {
        return Err(error);
    }
    #[cfg(test)]
    if let Some(key) = PROJECTION_KEY.with(std::cell::RefCell::take) {
        return Ok(key);
    }
    client.authenticated_committed_key(
        crate::client::identity_authority::HeadUse::NewAuthorization,
        entry,
    )
}

/// Identity-absence is nothing owed on own-copy / legacy-DM success and on the
/// settled-routed probe. Local and directory failures must not be swallowed.
fn identity_absence(error: &SdkError) -> bool {
    matches!(error, SdkError::IdentityRootMissing)
        || matches!(error, SdkError::InboundRejected(reason) if reason.starts_with("identity authority:"))
}

/// Session, storage, and contact-capacity refusals stay typed. Wire-signature
/// classification must not turn them into `routing_rejected` / `schema_invalid`.
fn local_refusal(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::GatewaySessionNotEstablished
            | SdkError::ContactRequestCapacity(_)
            | SdkError::Storage(_)
            | SdkError::LocalBus(_)
            | SdkError::Transport(_)
            | SdkError::LegacyBindingChanged
            | SdkError::PairRecoveryRequired
            | SdkError::AccountDbNotUnlocked
    )
}

fn project_with_key(
    tx: &ReceiveTransaction<'_>,
    client: &RamfluxClient,
    entry: &GatewayInboxEntry,
    sequence: u64,
    expected: ReceiveExpectation<'_>,
    auth_key: &str,
) -> Result<(), SdkError> {
    let gate = ApplicationOutbox { expected, generation: expected.generation };
    match gate.admit_in(tx, &AdmitRequest { sequence, auth_key, entry, client })? {
        Admit::Admitted | Admit::Duplicate | Admit::OutboxFull => Ok(()),
    }
}

fn settle_reply_terminal(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    entry: &GatewayInboxEntry,
    sequence: u64,
) -> Result<(), SdkError> {
    let key = account.client.inbox_admission_key(entry)?;
    let gate = ReplyOutbox { expected: turn.expected(), generation: handle_generation() };
    gate.settle_terminal(account.client.account_db()?, sequence, &key)
}

fn stage_open(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    generation: u64,
    prepared: &mut ReceiveEntry,
) -> Result<Opened, SdkError> {
    let json = serde_json::to_vec(&prepared.entry)?;
    let sequence = prepared.entry.inbox_seq;
    if account.client.account_db()?.receive_staged_matches(
        &turn.target,
        &turn.incarnation,
        sequence,
        &json,
    )? {
        return Ok(Opened { cover: true, retained: false });
    }
    let key = match &prepared.retry_key {
        Some(key) => key.clone(),
        None => account.client.inbox_admission_key(&prepared.entry)?,
    };
    let incoming = prepared.entry.clone();
    let retain_until = now_unix_timestamp() + 300;
    let first_seen = now_unix_timestamp();
    let opened =
        run_fenced(account.client.account_db()?, generation, turn, |tx, expected| {
            match tx.stage(ReceiveStage {
                target: expected.target,
                incarnation: expected.incarnation,
                sequence,
                entry_json: &json,
                admission_key: &key,
                retain_until,
                first_seen,
            })? {
                ReceiveStageResult::Staged | ReceiveStageResult::Existing => {
                    Ok(StageOpen::Continue(Opened { cover: true, retained: false }))
                }
                ReceiveStageResult::Erased => {
                    Ok(StageOpen::Continue(Opened { cover: false, retained: false }))
                }
                ReceiveStageResult::Conflict { .. } => {
                    let admitted = admitted_work_entry(tx, sequence)?;
                    if authority_stamp_only(&admitted, &incoming)? {
                        Ok(StageOpen::Retain(Box::new(admitted)))
                    } else {
                        Err(SdkError::InboundRejected("receive stage conflict".into()))
                    }
                }
                ReceiveStageResult::PausedWork
                | ReceiveStageResult::PausedBytes
                | ReceiveStageResult::PausedIntents => {
                    Err(SdkError::InboundRejected("receive stage paused".into()))
                }
            }
        })?;
    match opened {
        StageOpen::Continue(opened) => Ok(opened),
        StageOpen::Retain(entry) => {
            prepared.entry = *entry;
            Ok(Opened { cover: true, retained: true })
        }
    }
}

/// Resume may stamp `source_device_authority` onto a second encoding of an inbox
/// sequence that W0 already admitted. The stored copy stays the input.
/// Any other difference is a typed conflict: the admitted bytes stay, and the
/// caller must not settle that coordinate from the conflicting copy.
fn authority_stamp_only(
    stored: &GatewayInboxEntry,
    incoming: &GatewayInboxEntry,
) -> Result<bool, SdkError> {
    let mut admitted = stored.clone();
    let mut presented = incoming.clone();
    admitted.envelope.ext.ext.remove("source_device_authority");
    presented.envelope.ext.ext.remove("source_device_authority");
    let left = ramflux_protocol::canonical_json_bytes(&admitted)
        .map_err(|_| SdkError::InboundRejected("receive stage conflict".into()))?;
    let right = ramflux_protocol::canonical_json_bytes(&presented)
        .map_err(|_| SdkError::InboundRejected("receive stage conflict".into()))?;
    Ok(left == right)
}

fn admitted_work_entry(
    tx: &ReceiveTransaction<'_>,
    sequence: u64,
) -> Result<GatewayInboxEntry, SdkError> {
    let inputs = tx.recovery_inputs()?;
    let Some(input) = inputs.into_iter().find(|row| row.sequence == sequence) else {
        return Err(SdkError::InboundRejected("receive stage conflict".into()));
    };
    let entry: GatewayInboxEntry = serde_json::from_slice(&input.entry_json)
        .map_err(|_| SdkError::InboundRejected("receive stage conflict".into()))?;
    if entry.inbox_seq != sequence {
        return Err(SdkError::InboundRejected("receive stage conflict".into()));
    }
    Ok(entry)
}

enum StageOpen {
    Continue(Opened),
    Retain(Box<GatewayInboxEntry>),
}

/// A pair that cannot open this entry never pins the cursor. A sender the pair-reset policy
/// allows (contact, own device, pending reset) gets the durable reset and the entry is covered.
/// Any other sender (a removed or unknown contact) gets a typed, recorded refusal: no key churn
/// is started for it, the entry is covered terminally and the next entries apply.
fn settle_pair_recovery(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: &dyn Fn() -> u64,
    prepared: &ReceiveEntry,
) -> Result<(), SdkError> {
    if account.client.pair_recovery_permitted(&prepared.entry)? {
        recover_own_copy(account, turn, handle_generation(), &prepared.entry)?;
    } else {
        let key = account.client.inbox_admission_key(&prepared.entry)?;
        admit_failure(
            account,
            turn,
            handle_generation,
            &prepared.entry,
            prepared.entry.inbox_seq,
            &key,
            (ReceiveFailureKind::Deterministic, "pair_recovery_unavailable", Hold::Bounded),
        )?;
    }
    stash_pair_reply(None);
    Ok(())
}

fn recover_own_copy(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    handle_generation: u64,
    entry: &GatewayInboxEntry,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    run_fenced(db, handle_generation, turn, |tx, expected| {
        account.client.recover_own_copy_w1_in(
            tx,
            entry,
            expected,
            entry.inbox_seq,
            now_unix_timestamp(),
        )?;
        cover_w1_outcome(tx, entry.inbox_seq, false, &[], turn.compat)?;
        Ok(false)
    })?;
    Ok(())
}

fn run_fenced<T>(
    db: &AccountDb,
    handle_generation: u64,
    turn: &ReceiveTurn,
    write: impl FnOnce(&ReceiveTransaction<'_>, ReceiveExpectation<'_>) -> Result<T, SdkError>,
) -> Result<T, SdkError> {
    let expected = turn.expected();
    let mut outcome = None;
    let fenced =
        lifecycle_fence::commit(db, handle_generation, expected, |tx| match write(tx, expected) {
            Ok(value) => {
                #[cfg(test)]
                if let Some(hook) = BEFORE_COMMIT_HOOK.with(std::cell::Cell::take) {
                    hook(tx.account());
                }
                #[cfg(test)]
                if let Some(text) = BEFORE_COMMIT.with(std::cell::Cell::take) {
                    outcome = Some(Err(SdkError::Storage(StorageError::Integrity(text))));
                    return Err(StorageError::Integrity(text));
                }
                outcome = Some(Ok(value));
                Ok(())
            }
            Err(error) => {
                outcome = Some(Err(error));
                Err(StorageError::Integrity("apply page w1 failed"))
            }
        });
    match (fenced, outcome) {
        (_, Some(Err(error))) => Err(error),
        (Err(error), _) => Err(error.into()),
        (Ok(()), Some(Ok(value))) => Ok(value),
        (Ok(()), None) => Err(SdkError::LocalBus("apply page w1 did not run".into())),
    }
}

fn cover_w1_outcome(
    tx: &ReceiveTransaction<'_>,
    sequence: u64,
    held: bool,
    gaps: &[ReceiveGap<'_>],
    compat: bool,
) -> Result<(), SdkError> {
    #[cfg(test)]
    if let Some(text) = AFTER_W1_CUT.with(std::cell::Cell::take) {
        return Err(SdkError::Storage(StorageError::Integrity(text)));
    }
    let covered = if held {
        cover_held_in(tx, sequence, gaps)?
    } else if compat {
        super::compat::CompatExecutor {
            expected: ramflux_storage::ReceiveExpectation {
                target: "",
                incarnation: "",
                cursor: 0,
                generation: 0,
                erasure_generation: 0,
            },
            generation: 0,
        }
        .admit_in(tx, &super::compat::AdmitRequest { sequence, now: now_unix_timestamp() })?
    } else {
        cover_terminal_in(tx, sequence, gaps)?
    };
    match covered {
        ReceiveCoverResult::Covered => {}
        ReceiveCoverResult::Paused if held => return Ok(()),
        ReceiveCoverResult::Paused => {
            return Err(SdkError::InboundRejected("receive terminal cover paused".into()));
        }
    }
    // Compat keeps ledger work until WA; the inbox retry is only the W1 deferral.
    if !held && let Some(key) = tx.work_admission_key(sequence)? {
        tx.account().remove_inbox_retry(&key)?;
    }
    Ok(())
}

/// Validate/reconcile the single-entry page before W1. `NeedStage` is the live sequence
/// this adapter must process; any other outcome is already covered or not this entry.
pub(crate) fn reconcile_entry(
    db: &AccountDb,
    turn: &ReceiveTurn,
    generation: u64,
    sequence: u64,
) -> Result<ApplyOutcome, SdkError> {
    #[cfg(test)]
    if FORCE_COVERED_BELOW.with(std::cell::Cell::take) {
        return Ok(ApplyOutcome::Covered { cursor: sequence.saturating_sub(1) });
    }
    #[cfg(test)]
    if FORCE_NEED_POINT.with(std::cell::Cell::take) {
        return Ok(ApplyOutcome::NeedPoint { seq: sequence, cursor: turn.cursor });
    }
    let entries = [sequence];
    let covered = sequence.max(turn.cursor);
    let page = apply::ApplyPage {
        target: &turn.target,
        incarnation: &turn.incarnation,
        after: turn.cursor,
        covered,
        issued: covered,
        settled: 0,
        entries: if sequence > turn.cursor { &entries } else { &[] },
        known_losses: &[],
        oversize_next: None,
        more: false,
    };
    match apply::apply_page(db, turn.expected(), generation, page) {
        Ok(outcome) => map_page_outcome(outcome, sequence),
        Err(apply::ApplyError::Protocol(text)) => Err(SdkError::InboundRejected(text.into())),
        Err(apply::ApplyError::Storage(error)) => Err(error.into()),
    }
}

fn note_binding_changed(attempts: &mut u32) -> Result<(), SdkError> {
    *attempts += 1;
    #[cfg(test)]
    BINDING_TRIES.with(|cell| cell.set(*attempts));
    if *attempts >= BINDING_ATTEMPTS {
        Err(SdkError::InboundRejected(BINDING_GIVE_UP.into()))
    } else {
        Ok(())
    }
}

/// Keep prepare-time E/erase/generation and reread C so a prior cover in this pass can commit.
pub(crate) fn refresh_cursor(db: &AccountDb, turn: &mut ReceiveTurn) -> Result<(), SdkError> {
    turn.cursor = read_cursor(db, &turn.target)?;
    Ok(())
}

pub(crate) fn read_cursor(db: &AccountDb, target: &str) -> Result<u64, SdkError> {
    Ok(db
        .projection_checkpoint(&format!("gateway_receive_cursor:{target}"))?
        .map_or(Ok(0), |s| s.parse::<u64>().map_err(|_| StorageError::AuthorizationRejected))?)
}

#[cfg(test)]
thread_local! {
    static CROSS_AWAIT: std::cell::Cell<Option<fn()>> = const { std::cell::Cell::new(None) };
    static AFTER_CLASSIFY: std::cell::Cell<Option<fn(&AccountDb)>> = const { std::cell::Cell::new(None) };
    static BINDING_TRIES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static FORCE_COVERED_BELOW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FORCE_NEED_POINT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static POINT_REPLY: std::cell::RefCell<Option<crate::gateway::push_point::PointReply>> =
        const { std::cell::RefCell::new(None) };
    static PROJECTION_KEY: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
    static PROJECTION_ERROR: std::cell::RefCell<Option<SdkError>> =
        const { std::cell::RefCell::new(None) };
    static CLASSIFY_ERROR: std::cell::RefCell<Option<SdkError>> =
        const { std::cell::RefCell::new(None) };
    static PROJECTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TERMINAL_REPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static MANIFEST_WAIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SKIP_FETCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static MANIFEST_AWAIT: std::cell::Cell<Option<fn()>> = const { std::cell::Cell::new(None) };
    static BEFORE_COMMIT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static BEFORE_COMMIT_HOOK: std::cell::Cell<Option<fn(&AccountDb)>> =
        const { std::cell::Cell::new(None) };
    static AFTER_W1_CUT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn binding_attempts() -> u32 {
    BINDING_TRIES.with(std::cell::Cell::get)
}

#[cfg(test)]
async fn cross_await() {
    tokio::task::yield_now().await;
    if let Some(hook) = CROSS_AWAIT.with(std::cell::Cell::take) {
        hook();
    }
}

#[cfg(test)]
fn after_classify(db: &AccountDb) {
    if let Some(hook) = AFTER_CLASSIFY.with(std::cell::Cell::take) {
        hook(db);
    }
}

#[cfg(test)]
pub(crate) fn set_cross_await(hook: fn()) {
    CROSS_AWAIT.with(|cell| cell.set(Some(hook)));
}

#[cfg(test)]
pub(crate) fn set_after_classify(hook: fn(&AccountDb)) {
    AFTER_CLASSIFY.with(|cell| cell.set(Some(hook)));
}

#[cfg(test)]
pub(crate) const fn binding_give_up() -> &'static str {
    BINDING_GIVE_UP
}

#[cfg(test)]
pub(crate) const fn covered_below() -> &'static str {
    COVERED_BELOW
}

#[cfg(test)]
pub(crate) fn force_covered_below() {
    FORCE_COVERED_BELOW.with(|cell| cell.set(true));
}

#[cfg(test)]
pub(crate) fn force_need_point() {
    FORCE_NEED_POINT.with(|cell| cell.set(true));
}

#[cfg(test)]
pub(crate) fn queue_point_reply(reply: crate::gateway::push_point::PointReply) {
    POINT_REPLY.with(|cell| cell.replace(Some(reply)));
}

#[cfg(test)]
fn take_point_reply() -> Option<crate::gateway::push_point::PointReply> {
    POINT_REPLY.with(std::cell::RefCell::take)
}

#[cfg(test)]
pub(crate) fn queue_projection() {
    PROJECTION.with(|cell| cell.set(true));
}

#[cfg(test)]
fn take_projection() -> bool {
    PROJECTION.with(std::cell::Cell::take)
}

#[cfg(test)]
pub(crate) fn queue_terminal_reply() {
    TERMINAL_REPLY.with(|cell| cell.set(true));
}

#[cfg(test)]
fn take_terminal_reply() -> bool {
    TERMINAL_REPLY.with(std::cell::Cell::take)
}

/// Injects the classification error that production `failure_of` then maps for real.
/// `Exhausted` injects `ReplayMismatch`, which classifies as Deterministic
/// `replay_mismatch`; no test drives a true exhausted-retry policy through this hook.
#[cfg(test)]
pub(crate) fn queue_policy_kind(kind: ReceiveFailureKind) {
    let error = match kind {
        ReceiveFailureKind::Retryable => SdkError::InboundPending("directory miss".into()),
        ReceiveFailureKind::Deterministic => {
            SdkError::Crypto(ramflux_crypto::CryptoError::VerifyFailed)
        }
        ReceiveFailureKind::Exhausted => SdkError::ReplayMismatch,
    };
    CLASSIFY_ERROR.with(|cell| cell.replace(Some(error)));
}

/// Stands in for the identity authority's answer only; admission itself is the real path.
#[cfg(test)]
pub(crate) fn set_projection_key(key: &str) {
    PROJECTION_KEY.with(|cell| cell.replace(Some(key.to_owned())));
}

/// Injects a key-derivation error into both nothing-owed arms.
#[cfg(test)]
pub(crate) fn set_projection_error(error: SdkError) {
    PROJECTION_ERROR.with(|cell| cell.replace(Some(error)));
}

#[cfg(test)]
fn take_classify_error() -> Option<SdkError> {
    CLASSIFY_ERROR.with(std::cell::RefCell::take)
}

#[cfg(test)]
pub(crate) fn queue_manifest_wait() {
    MANIFEST_WAIT.with(|cell| cell.set(true));
    SKIP_FETCH.with(|cell| cell.set(true));
}

#[cfg(test)]
fn take_manifest_wait() -> bool {
    MANIFEST_WAIT.with(std::cell::Cell::take)
}

#[cfg(test)]
fn skip_manifest_fetch() -> bool {
    SKIP_FETCH.with(std::cell::Cell::take)
}

#[cfg(test)]
async fn manifest_await() {
    tokio::task::yield_now().await;
    if let Some(hook) = MANIFEST_AWAIT.with(std::cell::Cell::take) {
        hook();
    }
}

#[cfg(test)]
pub(crate) fn set_manifest_await(hook: fn()) {
    MANIFEST_AWAIT.with(|cell| cell.set(Some(hook)));
}

#[cfg(test)]
pub(crate) fn set_before_commit(text: &'static str) {
    BEFORE_COMMIT.with(|cell| cell.set(Some(text)));
}

#[cfg(test)]
pub(crate) fn set_before_commit_hook(hook: fn(&AccountDb)) {
    BEFORE_COMMIT_HOOK.with(|cell| cell.set(Some(hook)));
}

#[cfg(test)]
pub(crate) fn set_after_w1_cut(text: &'static str) {
    AFTER_W1_CUT.with(|cell| cell.set(Some(text)));
}

#[cfg(test)]
pub(crate) const fn after_w1_cut() -> &'static str {
    "receive w1-cover cut"
}

#[cfg(test)]
pub(crate) const fn failure_before_commit() -> &'static str {
    "source failure before-commit"
}

#[cfg(test)]
pub(crate) fn retry_binding_until(
    mut attempt: impl FnMut() -> Result<(), SdkError>,
) -> Result<(), SdkError> {
    let mut attempts = 0;
    loop {
        match attempt() {
            Err(SdkError::LegacyBindingChanged) => note_binding_changed(&mut attempts)?,
            other => return other,
        }
    }
}

/// Awaits once (the same yield the manifest fetch uses), then commits `write` under the fence.
#[cfg(test)]
pub(crate) async fn commit_after_await(
    db: &AccountDb,
    turn: &ReceiveTurn,
    handle_generation: impl Fn() -> u64,
    write: impl FnOnce(&ReceiveTransaction<'_>, ReceiveExpectation<'_>) -> Result<bool, SdkError>,
) -> Result<bool, SdkError> {
    cross_await().await;
    run_fenced(db, handle_generation(), turn, write)
}
