// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated native send admission into the existing durable opaque inbox.
use crate::{
    InboxEntry, RouterCore, RouterRedbStore, RouterSubmitOutcome, envelope_replay_tuple_key,
};
use ramflux_crypto::{RootQualifiedDeviceRef, custody::VerifiedRecord};
use ramflux_protocol::custody::{CustodyRefusal, CustodyServerFrame, CustodySession};
fn invalid(_: impl std::fmt::Display) -> CustodyRefusal {
    CustodyRefusal::InvalidInput
}

fn candidate_size_preflight(envelope: &ramflux_protocol::Envelope) -> Result<(), CustodyRefusal> {
    ramflux_protocol::message::outer::refuse_live_bridge(envelope).map_err(map_outer_profile)?;
    let sizes = ramflux_protocol::message::outer::IngressSizes::measure_wire(envelope, 0, &[], &[])
        .map_err(map_outer_profile)?;
    ramflux_protocol::message::outer::check_ingress_caps(sizes).map_err(map_outer_profile)
}

fn map_outer_profile(error: ramflux_protocol::message::outer::OuterProfileError) -> CustodyRefusal {
    use ramflux_protocol::message::outer::OuterProfileError;
    match error {
        OuterProfileError::PayloadTooLarge => CustodyRefusal::PayloadTooLarge,
        _ => CustodyRefusal::InvalidInput,
    }
}
#[derive(Clone, Copy)]
pub(crate) struct DeliveryAuthority<'a> {
    pub authority: &'a VerifiedRecord,
    pub session: &'a CustodySession,
    pub source: &'a RootQualifiedDeviceRef,
}
pub(crate) fn submit(
    router: &RouterCore,
    store: &RouterRedbStore,
    credentials: DeliveryAuthority<'_>,
    envelope: ramflux_protocol::Envelope,
    send_cost: Option<&ramflux_protocol::send_cost::SendCost>,
    now: u64,
) -> Result<CustodyServerFrame, CustodyRefusal> {
    ramflux_protocol::ephemeral::require_durable(&envelope)
        .map_err(|_| CustodyRefusal::InvalidInput)?;
    preflight(&envelope)?;
    let DeliveryAuthority { source, .. } = credentials;
    verify_sender(credentials, &envelope, now)?;
    let lease = acquire_submission(router, store, source, &envelope, now)?;
    if store
        .custody_prekey(&envelope.target_delivery_id)
        .map_err(|_| CustodyRefusal::PersistenceUnavailable)?
        .is_none()
    {
        return Err(CustodyRefusal::AuthorityUnavailable);
    }
    let retry_owner = match store
        .admit_sender_retry(source, &envelope, i64::try_from(now).map_err(invalid)?)
        .map_err(|error| crate::sender_retry::custody_refusal(&error))?
    {
        crate::sender_retry::RetryAdmission::Owner(owner) => owner,
        retry => {
            drop(lease);
            let assignment = match retry {
                crate::sender_retry::RetryAdmission::Accepted(assignment) => assignment,
                crate::sender_retry::RetryAdmission::Waiting(waiter) => waiter
                    .resolved_blocking()
                    .map_err(|error| crate::sender_retry::custody_refusal(&error))?,
                crate::sender_retry::RetryAdmission::Owner(_) => {
                    return Err(CustodyRefusal::PersistenceUnavailable);
                }
            };
            crate::publication::await_sender_retry(
                &store
                    .publication_core()
                    .map_err(|error| crate::sender_retry::custody_refusal(&error))?,
                assignment,
            )
            .map_err(|error| crate::sender_retry::custody_refusal(&error))?;
            return Ok(CustodyServerFrame::Submitted {
                envelope_id: envelope.envelope_id,
                outcome: "offline_queued".into(),
            });
        }
    };
    retry_owner
        .bind(&envelope.target_delivery_id)
        .map_err(|error| crate::sender_retry::custody_refusal(&error))?;
    router
        .prepare_publication_target(store, &envelope.target_delivery_id)
        .map_err(|_| CustodyRefusal::PersistenceUnavailable)?;
    let _policy_admission =
        acquire_open_admission(router, store, source, &envelope, send_cost, now)?;
    let replay = envelope_replay_tuple_key(source, &envelope);
    let expiry = envelope
        .created_at
        .checked_add(i64::from(envelope.ttl))
        .ok_or(CustodyRefusal::InvalidInput)?;
    let id = envelope.envelope_id.clone();
    let outcome = router.submit_envelope_at(source, envelope, i64::try_from(now).map_err(invalid)?);
    let (entry, status) = match outcome {
        RouterSubmitOutcome::Online(delivery) => (
            InboxEntry {
                inbox_seq: delivery.inbox_seq,
                target_delivery_id: delivery.target_delivery_id,
                envelope: delivery.envelope,
            },
            "online",
        ),
        RouterSubmitOutcome::OfflineQueued(queued) => (queued.entry, "offline_queued"),
        RouterSubmitOutcome::RejectedDeleted { .. } => return Err(CustodyRefusal::AccountDeleted),
        RouterSubmitOutcome::RejectedSecurity { reason, .. } => {
            if reason == "payload_too_large" {
                return Err(CustodyRefusal::PayloadTooLarge);
            }
            return Err(crate::sender_retry::refusal_from_reason(&reason)
                .as_ref()
                .map_or(CustodyRefusal::InvalidInput, crate::sender_retry::custody_refusal));
        }
        _ => return Err(CustodyRefusal::InvalidInput),
    };
    if let Err(error) = store.record_leased_submission(
        &replay,
        expiry,
        Some(&entry),
        Some(source.root_commitment()),
        Some(lease),
    ) {
        if crate::publication::proved_non_write() {
            return Err(CustodyRefusal::AbortedRetrySafe);
        }
        tracing::error!(%error,"custody inbox persistence failed after acceptance; terminating to avoid a state fork");
        std::process::abort();
    }
    retry_owner.accepted_entry(
        store,
        source.root_commitment(),
        &entry,
        i64::try_from(now).unwrap_or(i64::MAX),
    );
    Ok(CustodyServerFrame::Submitted { envelope_id: id, outcome: status.into() })
}

fn acquire_open_admission<'a>(
    router: &RouterCore,
    store: &'a RouterRedbStore,
    source: &RootQualifiedDeviceRef,
    envelope: &ramflux_protocol::Envelope,
    send_cost: Option<&ramflux_protocol::send_cost::SendCost>,
    now: u64,
) -> Result<std::sync::RwLockReadGuard<'a, ()>, CustodyRefusal> {
    let admission =
        store.open_account_admission().map_err(|_| CustodyRefusal::PersistenceUnavailable)?;
    if let Some(reason) = router
        .open_account_refusal(store, source, envelope, send_cost, now)
        .map_err(|_| CustodyRefusal::PersistenceUnavailable)?
    {
        return Err(match reason {
            "recipient_blocked" => CustodyRefusal::RecipientBlocked,
            "reach_closed" => CustodyRefusal::ReachClosed,
            "send_cost_required" => CustodyRefusal::SendCostRequired,
            "send_cost_rejected" => CustodyRefusal::SendCostRejected,
            _ => CustodyRefusal::RecipientPolicyUnavailable,
        });
    }
    Ok(admission)
}

fn verify_sender(
    credentials: DeliveryAuthority<'_>,
    envelope: &ramflux_protocol::Envelope,
    now: u64,
) -> Result<(), CustodyRefusal> {
    let DeliveryAuthority { authority, session, source } = credentials;
    let cert = authority.authorize(&session.device_ref, "message", now).map_err(invalid)?;
    if envelope.source_device_id != session.device_ref.device_id
        || envelope.source_principal_id != authority.envelope().body.principal_id
        || envelope.ext.ext.get("source_root_commitment").and_then(serde_json::Value::as_str)
            != Some(source.root_commitment())
        || envelope.schema != ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA
        || envelope.domain != ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA
        || envelope.version != 2
    {
        return Err(CustodyRefusal::InvalidInput);
    }
    ramflux_protocol::verify_envelope_sender_signature(envelope, &cert.branch_signing_public_key)
        .map_err(invalid)?;
    Ok(())
}

fn acquire_submission(
    router: &RouterCore,
    store: &RouterRedbStore,
    source: &RootQualifiedDeviceRef,
    envelope: &ramflux_protocol::Envelope,
    now: u64,
) -> Result<crate::SubmissionLease, CustodyRefusal> {
    if router.is_custody_anchor_deleted(source.root_commitment()) {
        return Err(CustodyRefusal::AccountDeleted);
    }
    match router.fenced_submit_outcome(store, envelope, now) {
        Ok(Some(RouterSubmitOutcome::RejectedDeleted { .. })) => {
            return Err(CustodyRefusal::AccountDeleted);
        }
        Ok(Some(_)) => return Err(CustodyRefusal::RecipientUnreachable),
        Ok(None) => {}
        Err(_) => return Err(CustodyRefusal::PersistenceUnavailable),
    }
    match store.acquire_submission(&envelope.target_delivery_id) {
        Ok(lease) => Ok(lease),
        Err(crate::NodeCoreError::HomeMigration(reason)) => {
            let response = router
                .migration_submission_refusal(store, envelope, reason, now)
                .map_err(|_| CustodyRefusal::PersistenceUnavailable)?;
            Err(CustodyRefusal::HomeMigration { reason, nack: response.nack.map(Box::new) })
        }
        Err(_) => Err(CustodyRefusal::PersistenceUnavailable),
    }
}

fn preflight(envelope: &ramflux_protocol::Envelope) -> Result<(), CustodyRefusal> {
    crate::check_entry_bound(envelope).map_err(|error| match error {
        crate::NodeCoreError::PayloadTooLarge => CustodyRefusal::PayloadTooLarge,
        _ => CustodyRefusal::InvalidInput,
    })?;
    candidate_size_preflight(envelope)
}
