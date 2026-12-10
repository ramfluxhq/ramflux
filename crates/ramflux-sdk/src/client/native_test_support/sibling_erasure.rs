// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![cfg(test)]

//! Current history import and post-Add author Delete preserve every sibling erasure footprint.
use super::{Fixture, TestResult};
use crate::GatewayDirectMessage;
use prost::Message as _;
use ramflux_protocol::message as g;

pub(crate) async fn exercise(deletion_first: bool, copies: usize) -> TestResult {
    assert!((1..=2).contains(&copies), "test: copy sources are bounded to two siblings");
    let mut source = Fixture::new("sibling-erasure-source").await?;
    let mut peer = Fixture::new("sibling-erasure-peer").await?;
    source.accept_peer(&peer)?;
    peer.accept_peer(&source)?;
    let conversation = g::dm_scope::derive(
        &source.client.own_account_anchor()?,
        &peer.client.own_account_anchor()?,
    )?;
    let (original, _, captured) =
        authored_capture(&source, &mut peer, &conversation, "sibling-erasure-original").await?;
    let mut target = source.enroll_sibling("sibling-erasure-target", "target").await?;
    let mut forwarder = source.enroll_sibling("sibling-erasure-forwarder", "forwarder").await?;
    for fixture in [&mut target, &mut forwarder] {
        fixture.manifest = source.manifest.clone();
        fixture.client.persist_observed_identity_directory_now(&source.manifest)?;
        fixture.client.persist_observed_identity_directory_now(&peer.manifest)?;
    }
    peer.client.persist_observed_identity_directory_now(&source.manifest)?;
    super::mls::add_dm_cohort(
        &source.client,
        &[&peer.client],
        &[&target.client, &forwarder.client],
    )?;
    target
        .client
        .receive_generated_own_contact(&super::authored::authored_contact(&source, &peer)?)?;
    captured.assert_refused(&target, &peer.client.own_account_anchor()?)?;
    captured.assert_refused(&forwarder, &peer.client.own_account_anchor()?)?;
    let owner = original.message_id.clone();
    if !deletion_first {
        deliver_copies(&source, &forwarder, &target, &captured, copies)?;
        assert_eq!(
            target.client.generated_message_view_page(&conversation, None, 10)?.messages.len(),
            1,
            "history from two genuine siblings shares one logical event"
        );
    }
    Box::pin(super::late_history::delete_from_author(
        &source,
        &peer,
        &mut target,
        &conversation,
        &owner,
    ))
    .await?;
    assert_erased(&target, &conversation, &owner)?;
    deliver_copies(&source, &forwarder, &target, &captured, copies)?;
    assert_erased(&target, &conversation, &owner)?;
    let id = target.client.account_db()?.local_account_id.clone();
    target.client.active_account_db = None;
    target.client.unlock_account(&id, b"native sibling data passphrase")?;
    target.client.initialize_born_v3_branch(&target.config.device_id, target.vault.clone()).await?;
    assert_erased(&target, &conversation, &owner)?;
    assert!(
        !captured.import(&source, &target)?,
        "reopened history import must retain the author Delete fence"
    );
    assert_erased(&target, &conversation, &owner)?;
    Ok(())
}

pub(crate) async fn authored(
    source: &Fixture,
    peer: &mut Fixture,
    conversation: &str,
    operation: &str,
) -> TestResult<(g::OwnSentMessage, GatewayDirectMessage)> {
    let (sent, message, _) = authored_full(source, peer, conversation, operation).await?;
    Ok((sent, message))
}

pub(crate) async fn authored_capture(
    source: &Fixture,
    peer: &mut Fixture,
    conversation: &str,
    operation: &str,
) -> TestResult<(g::OwnSentMessage, GatewayDirectMessage, super::late_history::Captured)> {
    let (sent, message, envelope) = authored_full(source, peer, conversation, operation).await?;
    let item = peer
        .client
        .export_generated_history_item(&ramflux_protocol::decode_base64url(&sent.message_id)?)?;
    Ok((sent, message, super::late_history::Captured { envelope, item }))
}

async fn authored_full(
    source: &Fixture,
    peer: &mut Fixture,
    conversation: &str,
    operation: &str,
) -> TestResult<(g::OwnSentMessage, GatewayDirectMessage, ramflux_protocol::Envelope)> {
    let mut message = GatewayDirectMessage {
        conversation_id: conversation.into(),
        message_id: operation.into(),
        envelope_id: format!("{operation}-wire"),
        source_principal_id: source.config.principal_id.clone(),
        sender_id: source.config.device_id.clone(),
        recipient_device_id: Some(peer.config.device_id.clone()),
        recipient_principal_commitment: Some(peer.client.own_account_anchor()?),
        target_delivery_id: peer.config.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: crate::time::now_unix_timestamp(),
        ttl: 300,
    };
    let prepared = source.client.prepare_authored_message(
        &mut message,
        &g::Message { text: "SIBLING_DELETION_BODY_CANARY".into(), ..Default::default() },
    )?;
    let envelope = source.seal_inner_to_with_id(peer, &prepared.wire, &message.envelope_id)?;
    source.client.project_authored_message(&message, &prepared.exact, &[])?;
    peer.receive(envelope.clone(), 1).await?;
    // The retired authored courier kept an `own-history/capture` row; the retained original
    // evidence now lives under `routed/origin-evidence` and is exported as a history item.
    let owner = ramflux_protocol::decode_base64url(&message.message_id)?;
    let item = source.client.export_generated_history_item(&owner)?;
    let sent = g::OwnSentMessage {
        envelope_id: message.envelope_id.clone(),
        message_id: message.message_id.clone(),
        sender_id: message.sender_id.clone(),
        exact_inner: item.exact_inner,
        ..Default::default()
    };
    Ok((sent, message, envelope))
}

fn deliver_copies(
    source: &Fixture,
    forwarder: &Fixture,
    target: &Fixture,
    captured: &super::late_history::Captured,
    copies: usize,
) -> TestResult {
    let owner = g::Inner::decode(captured.item.exact_inner.as_slice())?
        .identity
        .ok_or("original identity")?
        .id;
    let owner = ramflux_protocol::encode_base64url(&owner);
    for sender in [source, forwarder].into_iter().take(copies) {
        captured.import(sender, target)?;
        if target.client.direct_message_by_id(&owner)?.is_some_and(|row| !row.deleted) {
            target.client.account_db()?.persist_message_actor_state(
                &owner,
                &format!("owncopy-test/erase-canary/{}", sender.config.device_id),
                &serde_json::json!({"body":"SIBLING_DELETION_BODY_CANARY"}),
            )?;
        } else {
            assert!(
                !captured.import(sender, target)?,
                "every sibling's valid history must respect erasure"
            );
        }
    }
    Ok(())
}

fn assert_erased(target: &Fixture, conversation: &str, owner: &str) -> TestResult {
    let db = target.client.account_db()?;
    if let Some(row) = target.client.direct_message_by_id(owner)? {
        assert!(row.deleted, "a sibling tombstone must erase the shared logical row");
        assert!(row.sender_id.is_empty() && row.encrypted_body.is_empty());
    }
    assert!(db.message_content(owner)?.is_none(), "the original body must remain erased");
    assert!(target.client.message_origin(conversation, owner)?.is_none());
    for prefix in
        ["owncopy-test/erase-canary/".into(), format!("routed/own-sent-attestation/{owner}/")]
    {
        assert_eq!(db.actor_state_usage(&prefix)?.0, 0, "erased footprint retained {prefix}");
    }
    let page = target.client.generated_message_view_page(conversation, None, 10)?;
    assert!(page.messages.iter().all(|row| row.state == "tombstone" && row.text.is_none()));
    Ok(())
}

pub(crate) async fn contact(
    source: &Fixture,
    peer: &Fixture,
    target: &mut Fixture,
    conversation: &str,
) -> TestResult {
    super::authored_edit::deliver_contact(source, peer, target, conversation).await
}

#[tokio::test(flavor = "current_thread")]
async fn sibling_history_tombstone_erases_a_live_own_copy_and_its_footprint() -> TestResult {
    super::watchdog::within(Box::pin(exercise(false, 1))).await?
}

#[tokio::test(flavor = "current_thread")]
async fn sibling_history_tombstone_prevents_a_late_own_copy_from_reviving_content() -> TestResult {
    super::watchdog::within(Box::pin(exercise(true, 1))).await?
}

#[tokio::test(flavor = "current_thread")]
async fn sibling_history_tombstone_erases_each_live_copy_of_the_same_original() -> TestResult {
    super::watchdog::within(Box::pin(exercise(false, 2))).await?
}
