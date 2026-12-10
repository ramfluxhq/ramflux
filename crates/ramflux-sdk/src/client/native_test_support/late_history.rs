// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![cfg(test)]

//! Late siblings import independently verified history, never pre-Add message secrets.

use super::{Fixture, TestResult};
use crate::{GatewayInboxEntry, RamfluxClient};
use prost::Message as _;
use ramflux_protocol::message as g;

pub(crate) struct Captured {
    pub envelope: ramflux_protocol::Envelope,
    pub item: g::HistoryItem,
}

pub(super) fn capture(
    source: &Fixture,
    peer: &Fixture,
    conversation: &str,
    owner: &str,
    exact: &[u8],
) -> TestResult<Captured> {
    peer.client.persist_observed_identity_directory_now(&source.manifest)?;
    let envelope =
        super::authored::capture_before_enrollment(source, peer, conversation, owner, exact)?;
    evidence(peer, envelope)
}

/// Extract evidence only after the original recipient actually decrypts the original seal.
pub(super) fn evidence(
    peer: &Fixture,
    envelope: ramflux_protocol::Envelope,
) -> TestResult<Captured> {
    let entry = GatewayInboxEntry {
        envelope: envelope.clone(),
        forwarded: false,
        inbox_seq: 1,
        target_delivery_id: peer.config.target_delivery_id.clone(),
    };
    let opened = peer.client.open_routed(&entry, &peer.config.device_id)?;
    let origin =
        peer.client.capture_retained_origin(&opened, &entry)?.ok_or("original evidence")?;
    let item = g::HistoryItem {
        exact_inner: opened.body.to_vec(),
        source_evidence: Some(origin.evidence),
        ..Default::default()
    };
    Ok(Captured { envelope, item })
}

impl Captured {
    /// Add the real late leaf AFTER capture, then demand a cryptographic refusal of old bytes.
    pub(crate) fn admit_and_refuse(
        &self,
        source: &Fixture,
        peer: &Fixture,
        target: &Fixture,
    ) -> TestResult {
        peer.client.persist_observed_identity_directory_now(&source.manifest)?;
        target.client.persist_observed_identity_directory_now(&peer.manifest)?;
        target
            .client
            .receive_generated_own_contact(&super::authored::authored_contact(source, peer)?)?;
        super::mls::add_dm_cohort(&source.client, &[&peer.client], &[&target.client])?;
        self.assert_refused(target, &peer.client.own_account_anchor()?)
    }

    pub(crate) fn assert_refused(&self, target: &Fixture, peer: &str) -> TestResult {
        let packet = crate::client::routed::decode(&self.envelope)?;
        let ciphertext = &packet.ciphertext.ciphertext;
        let header = crate::mls::channel::outer_header(ciphertext)?;
        let runtime = crate::mls::MlsRuntime::open_for(&target.client, &[peer])?;
        let status = runtime.mls().status(&header.group_id)?;
        assert!(status.epoch > header.epoch, "late leaf must join after the original epoch");
        assert!(
            status
                .members
                .iter()
                .any(|m| m.device_id.as_deref() == Some(target.config.device_id.as_str())),
            "refusal must be tested on a joined leaf, not a missing group"
        );
        let refused = runtime.mls().receive(ciphertext);
        assert!(
            matches!(
                refused,
                Err(ramflux_mls::MlsError::WrongEpoch | ramflux_mls::MlsError::DecryptFailed)
            ),
            "a joined late sibling must reject the original pre-Add ciphertext"
        );
        Ok(())
    }

    pub(crate) fn import(&self, source: &Fixture, target: &Fixture) -> TestResult<bool> {
        RamfluxClient::verify_history_message_origin(&self.item)?;
        Ok(target.client.import_generated_history_message(
            &source.client.owned_device_identity()?,
            &self.item,
        )?)
    }
}

/// Send a current, digest-checked history page on the post-enrollment self group.
pub(super) async fn deliver_page(
    source: &Fixture,
    target: &mut Fixture,
    conversation: &str,
    items: Vec<g::HistoryItem>,
) -> TestResult<ramflux_protocol::Envelope> {
    assert!(
        !items.is_empty() && items.len() <= 2,
        "late-history fixture page has at most two items"
    );
    let transfer = ramflux_crypto::random_32()?;
    let encoded: Vec<_> = items.iter().map(g::HistoryItem::encode_to_vec).collect();
    let exact: Vec<_> = encoded.iter().map(Vec::as_slice).collect();
    let page = g::HistoryPage {
        transfer_id: transfer.to_vec(),
        page: 0,
        previous_page_digest: vec![0; 32],
        page_digest: g::history_chain::digest(&transfer, 0, &[0; 32], &exact)?.to_vec(),
        items,
    };
    let control = crate::client::generated_control::control_from_payload(
        g::control::Payload::OwnHistory(page),
    )?;
    let identity = source.client.allocate_generated_identity(
        conversation,
        crate::client::generated_identity::now_ms(),
        false,
    )?;
    let body = RamfluxClient::encode_generated_inner(
        identity,
        &g::Content { value: Some(g::content::Value::Control(control)) },
    )?;
    let envelope = source.seal_inner_to(target, &body)?;
    target.receive(envelope.clone(), 1).await?;
    Ok(envelope)
}

/// Seal an authorized post-Add Delete once and deliver its current DM copy to a sibling.
pub(crate) async fn delete_from_author(
    source: &Fixture,
    peer: &Fixture,
    target: &mut Fixture,
    conversation: &str,
    owner: &str,
) -> TestResult {
    let draft = source.client.authored_delete_draft(conversation, owner, None)?;
    let mut message = crate::GatewayDirectMessage {
        conversation_id: conversation.into(),
        message_id: draft.operation.clone(),
        envelope_id: ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
        source_principal_id: source.config.principal_id.clone(),
        sender_id: source.config.device_id.clone(),
        recipient_device_id: Some(peer.config.device_id.clone()),
        recipient_principal_commitment: Some(peer.client.own_account_anchor()?),
        target_delivery_id: peer.config.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: crate::time::now_unix_timestamp(),
        ttl: source.client.content_ttl()?,
    };
    let prepared = source.client.prepare_authored_content(&mut message, &draft.content)?;
    let original = source.seal_inner_to_with_id(peer, &prepared.wire, &message.envelope_id)?;
    source.client.project_authored_message(&message, &prepared.exact, &[])?;
    let copy = source.seal_inner_to(target, &prepared.wire)?;
    assert_eq!(
        crate::client::routed::decode(&original)?.ciphertext.ciphertext,
        crate::client::routed::decode(&copy)?.ciphertext.ciphertext,
        "post-Add author Delete must reuse the current original DM ciphertext"
    );
    target.receive(copy, 2).await?;
    Ok(())
}
