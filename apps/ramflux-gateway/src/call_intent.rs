// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Verify a caller-signed `CallIntentV1` before the gateway admits it.

use ramflux_protocol::{
    CallIntentAction, DeliveryClass, GATEWAY_CALL_INTENT_AUDIENCE, SignedCallIntentV1,
    call_intent_digest, call_intent_signing_bytes,
};

use crate::state::GatewaySessionRuntime;

/// Checked start digest. Cancel returns the digest carried on the cancel body.
pub(crate) struct VerifiedIntent {
    pub(crate) start_digest: String,
}

pub(crate) struct CallCompletion {
    pub(crate) decision: ramflux_protocol::CallResolution,
    pub(crate) cancellation: Option<(SignedCallIntentV1, String, String)>,
}

pub(crate) fn complete_resolution(
    context: &crate::state::GatewayQuicContext,
    runtime: &GatewaySessionRuntime,
    submit: &ramflux_node_core::GatewaySubmitFrame,
) -> Result<CallCompletion, ramflux_node_core::NodeCoreError> {
    let now = ramflux_node_core::now_unix_seconds();
    let call_context = submit.call_context.as_deref().ok_or_else(|| {
        ramflux_node_core::NodeCoreError::InvalidConfiguration("call resolution refused".into())
    })?;
    let request_expires_at = u64::try_from(submit.signed_request.expires_at)
        .map_err(|_| ramflux_node_core::send_authority::SendAuthorityError::Invalid)?;
    let lookup = ramflux_node_core::WakeOwnerLookup {
        owner_device: runtime.source_identity.storage_key(),
        owner_epoch: runtime.device_epoch,
        wake_id: submit.wake_id.as_deref(),
        call_ref: submit.call_ref.as_deref(),
        now,
    };
    let wake_id = if submit.call_intent.is_none() {
        context.store.validate_call_owner_context(&lookup, call_context)?;
        if let Some(action) = submit.call_terminal.as_deref() {
            context.store.apply_owner_terminal_with_expiry(&lookup, action, request_expires_at)?
        } else {
            context.store.admit_call_context_request(
                call_context,
                lookup.owner_device,
                lookup.owner_epoch,
                request_expires_at,
                now,
            )?;
            None
        }
    } else {
        None
    };
    let decision = context.store.resolve_call_context(
        call_context,
        lookup.owner_device,
        lookup.owner_epoch,
        now,
    )?;
    let cancellation = if let Some(wake_id) = wake_id {
        context.store.resolve_wake_for_owner(&lookup)?.and_then(|resolved| {
            ramflux_protocol::call_intent_digest(&resolved.signed_start)
                .ok()
                .map(|digest| (resolved.signed_start, digest, wake_id))
        })
    } else {
        None
    };
    Ok(CallCompletion { decision, cancellation })
}

/// Authenticate every call field, including nulls, before admitting its replay key.
pub(crate) fn authenticated_submit_body(
    runtime: &GatewaySessionRuntime,
    submit: &ramflux_node_core::GatewaySubmitFrame,
) -> anyhow::Result<serde_json::Value> {
    let call = submit.call_intent.is_some()
        || submit.call_ref.is_some()
        || submit.wake_id.is_some()
        || submit.call_terminal.is_some()
        || submit.call_context.is_some();
    if !call {
        return Ok(serde_json::to_value(&submit.envelope)?);
    }
    let context =
        submit.call_context.as_deref().ok_or_else(|| anyhow::anyhow!("call_context_missing"))?;
    context.validate()?;
    if runtime.call_session_generation.as_ref() != Some(&context.session_generation)
        || context.session_id != runtime.session_id
        || context.request_id != submit.signed_request.request_id
        || context.envelope_id != submit.envelope.envelope_id
        || submit.call_ref.as_ref() != Some(&context.call_ref)
    {
        anyhow::bail!("call_context_mismatch");
    }
    if let Some(intent) = submit.call_intent.as_deref() {
        if (intent.body.action == CallIntentAction::Start
            && (submit.call_terminal.is_some() || submit.wake_id.is_some()))
            || (intent.body.action == CallIntentAction::Cancel
                && submit.call_terminal.as_deref().is_some_and(|action| action != "end"))
        {
            anyhow::bail!("contradictory call action");
        }
        let digest = match intent.body.action {
            CallIntentAction::Start => call_intent_digest(intent)?,
            CallIntentAction::Cancel => intent
                .body
                .start_digest
                .clone()
                .ok_or_else(|| anyhow::anyhow!("call_start_missing"))?,
        };
        if digest != context.start_digest || intent.body.call_ref != context.call_ref {
            anyhow::bail!("call_start_mismatch");
        }
    }
    Ok(serde_json::to_value(ramflux_protocol::CallSubmitBody {
        envelope: &submit.envelope,
        call_intent: submit.call_intent.as_deref(),
        wake_id: submit.wake_id.as_deref(),
        call_ref: &context.call_ref,
        call_terminal: submit.call_terminal.as_deref(),
        call_context: context,
    })?)
}

/// Scalar verification inputs so callers without an `Envelope` parameter can still verify intents.
pub(crate) struct IntentVerifyInput<'a> {
    pub(crate) branch_public_key: &'a str,
    pub(crate) source_identity: &'a str,
    pub(crate) source_epoch: u64,
    pub(crate) envelope_id: &'a str,
    pub(crate) target_delivery_id: &'a str,
    pub(crate) delivery_class: DeliveryClass,
    pub(crate) envelope_created_at: i64,
    pub(crate) envelope_ttl: u32,
    pub(crate) encrypted_payload_len: usize,
    pub(crate) target_owner_epoch: u64,
    pub(crate) owner_device: &'a str,
}

/// Verify the signature, audience, session bind, and envelope bind.
///
/// # Errors
/// Returns an error when the intent is forged, expired, or not a one-to-one call
/// for this envelope.
pub(crate) fn verify_submission(
    runtime: &GatewaySessionRuntime,
    envelope: &ramflux_protocol::Envelope,
    signed: &SignedCallIntentV1,
    target_owner_epoch: u64,
    owner_device: &str,
    now: u64,
) -> anyhow::Result<VerifiedIntent> {
    let input = IntentVerifyInput {
        branch_public_key: &runtime.branch_public_key,
        source_identity: runtime.source_identity.storage_key(),
        source_epoch: runtime.device_epoch,
        envelope_id: &envelope.envelope_id,
        target_delivery_id: &envelope.target_delivery_id,
        delivery_class: envelope.delivery_class.clone(),
        envelope_created_at: envelope.created_at,
        envelope_ttl: envelope.ttl,
        encrypted_payload_len: envelope.encrypted_payload.len(),
        target_owner_epoch,
        owner_device,
    };
    verify_intent_fields(&input, signed, now)
}

/// Verify a signed call intent against explicit scalar metadata.
///
/// # Errors
/// Returns an error when the intent is forged, expired, or does not match the bound metadata.
pub(crate) fn verify_intent_fields(
    input: &IntentVerifyInput<'_>,
    signed: &SignedCallIntentV1,
    now: u64,
) -> anyhow::Result<VerifiedIntent> {
    if input.encrypted_payload_len > 32768
        || ramflux_protocol::canonical_json_bytes(signed)?.len() > 12288
    {
        anyhow::bail!("call intent rejected");
    }
    // Generated Call controls use the generation-one Message envelope.
    if input.delivery_class != DeliveryClass::Message {
        anyhow::bail!("call intent rejected");
    }
    signed.body.validate_shape().map_err(|_source| anyhow::anyhow!("call intent rejected"))?;
    signed.body.validate_times(now).map_err(|_source| anyhow::anyhow!("call intent rejected"))?;
    let source_created = u64::try_from(input.envelope_created_at).unwrap_or(u64::MAX);
    let source_expires = source_created.saturating_add(u64::from(input.envelope_ttl));
    let start = matches!(signed.body.action, CallIntentAction::Start);
    let (expected_alg, expected_key_id) = if input.branch_public_key.len()
        == ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BASE64URL_LEN
    {
        let vk =
            ramflux_crypto::custody::HybridVerifyingKey::from_base64url(input.branch_public_key)
                .map_err(|_source| anyhow::anyhow!("call intent rejected"))?;
        (
            ramflux_protocol::WakeSignatureAlg::Ed25519MlDsa65,
            ramflux_crypto::device_signing_key_commitment(vk.as_bytes()),
        )
    } else {
        (ramflux_protocol::WakeSignatureAlg::Ed25519, input.branch_public_key.to_owned())
    };
    if signed.body.audience != GATEWAY_CALL_INTENT_AUDIENCE
        || signed.body.signature_alg != expected_alg
        || signed.body.signing_key_id != expected_key_id
        || signed.body.sender_device != input.source_identity
        || signed.body.sender_epoch != input.source_epoch
        || signed.body.target_delivery_id != input.target_delivery_id
        || signed.body.target_epoch != input.target_owner_epoch
        || signed.body.target_device != input.owner_device
        || (start && signed.body.created_at != source_created)
        || (start && signed.body.expires_at > source_expires)
    {
        anyhow::bail!("call intent rejected");
    }
    let bytes = call_intent_signing_bytes(&signed.body)
        .map_err(|_source| anyhow::anyhow!("call intent rejected"))?;
    ramflux_crypto::verify_device_transport_signature(
        &bytes,
        &signed.signature,
        input.branch_public_key,
    )
    .map_err(|_source| anyhow::anyhow!("call intent rejected"))?;
    let start_digest = match signed.body.action {
        CallIntentAction::Start => {
            if signed.body.source_event_id != input.envelope_id {
                anyhow::bail!("call intent rejected");
            }
            call_intent_digest(signed).map_err(|_source| anyhow::anyhow!("call intent rejected"))?
        }
        CallIntentAction::Cancel => signed
            .body
            .start_digest
            .clone()
            .ok_or_else(|| anyhow::anyhow!("call intent rejected"))?,
    };
    Ok(VerifiedIntent { start_digest })
}
