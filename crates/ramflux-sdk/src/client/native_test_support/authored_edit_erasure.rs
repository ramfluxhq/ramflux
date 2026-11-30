// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Missing-target Delete retires only the authenticated author's parked Edit and its containers.
use super::*;
use ramflux_protocol::message as g;

pub(super) async fn retire_and_refuse_redelivery(
    source: &Fixture,
    target: &mut Fixture,
    original: &g::EventIdentity,
    replay: ramflux_protocol::Envelope,
    item: &g::HistoryItem,
) -> TestResult {
    let owner = ramflux_protocol::encode_base64url(&original.id);
    target.client.delete_direct_message(
        &original.conversation_id,
        &owner,
        "local",
        &ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
    )?;
    assert_retired(target, &owner)?;
    let before =
        target.client.generated_message_changes(&original.conversation_id, 0, 100)?.next_after;
    target.receive(replay.clone(), 4).await?;
    let entry = crate::GatewayInboxEntry {
        envelope: replay,
        forwarded: false,
        inbox_seq: 4,
        target_delivery_id: target.config.target_delivery_id.clone(),
    };
    assert!(
        !target.client.apply_generated_history_edit(&entry, item)?,
        "even independently valid history must not resurrect a locally erased Edit"
    );
    assert_retired(target, &owner)?;
    assert_eq!(
        target
            .client
            .generated_message_changes(&original.conversation_id, before, 100)?
            .changes
            .len(),
        0,
        "history replay after deletion must not publish a new row"
    );
    assert_eq!(
        target.client.own_account_anchor()?,
        source.client.own_account_anchor()?,
        "the replay must exercise genuine same-account history authorization"
    );
    Ok(())
}

fn assert_retired(target: &Fixture, owner: &str) -> TestResult {
    let db = target.client.account_db()?;
    assert_eq!(db.actor_state_keys(&format!("routed/pending-edit/{owner}/"))?.len(), 0);
    assert_eq!(db.actor_state_keys(&format!("routed/own-sent-attestation/{owner}/"))?.len(), 0);
    assert_eq!(db.unsupported_raw_quota(None)?.raw_bytes, 0);
    assert!(db.message_content(owner)?.is_none());
    Ok(())
}

pub(super) async fn deliver_sent(
    source: &Fixture,
    target: &mut Fixture,
    sent: g::OwnSentMessage,
) -> TestResult<ramflux_protocol::Envelope> {
    let now = crate::time::now_unix_timestamp();
    let conversation = sent.context.as_ref().ok_or("context")?.conversation_id.clone();
    let control = crate::client::generated_control::control_from_payload(
        g::control::Payload::OwnMessageCopy(g::OwnMessageCopy {
            source: Some(qualified(source)?),
            target: Some(qualified(target)?),
            created_at: now,
            expires_at: now + 300,
            payload: Some(g::own_message_copy::Payload::Sent(sent)),
        }),
    )?;
    let identity = source.client.allocate_generated_identity(
        &conversation,
        crate::client::generated_identity::now_ms(),
        true,
    )?;
    let exact = RamfluxClient::encode_generated_inner(
        identity,
        &g::Content { value: Some(g::content::Value::Control(control)) },
    )?;
    let envelope = source.seal_inner_to(target, &exact)?;
    target.receive(envelope.clone(), 4).await?;
    Ok(envelope)
}

fn qualified(fixture: &Fixture) -> TestResult<g::QualifiedDevice> {
    let identity = fixture.client.owned_device_identity()?;
    let record =
        fixture.client.account_db()?.client_device_record(&identity)?.ok_or("current device")?;
    Ok(g::QualifiedDevice {
        account_anchor: identity.root_commitment().into(),
        device_id: identity.device_id().into(),
        device_epoch: record["device_epoch"].as_u64().ok_or("current epoch")?,
    })
}
