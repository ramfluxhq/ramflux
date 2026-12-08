// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Late siblings refuse pre-Add ciphertext and incomplete Edit history, then import real evidence.
use super::*;
use crate::GatewayInboxEntry;
use prost::Message as _;
use ramflux_protocol::message as g;

#[tokio::test(flavor = "current_thread")]
async fn own_authored_current_edit_for_later_third_sibling_stays_pending_without_original_metadata()
-> TestResult {
    super::watchdog::within(async {
        let mut source = Fixture::new("authored-edit-source").await?;
        let peer = Fixture::new("authored-edit-peer").await?;
        let own = source.client.own_account_anchor()?;
        let remote = peer.client.own_account_anchor()?;
        let conversation = g::dm_scope::derive(&own, &remote)?;
        source.client.persist_observed_identity_directory_now(&peer.manifest)?;
        source.client.establish_friend_link("authored-link", &own, &remote)?;
        source
            .client
            .receive_generated_own_contact(&super::authored::authored_contact(&source, &peer)?)?;
        let original = source.client.allocate_generated_identity(
            &conversation,
            crate::client::generated_identity::now_ms(),
            false,
        )?;
        let message = RamfluxClient::encode_generated_inner(
            original.clone(),
            &g::Content {
                value: Some(g::content::Value::Message(g::Message {
                    text: "pre-enrollment original".into(),
                    ..Default::default()
                })),
            },
        )?;
        let owner = ramflux_protocol::encode_base64url(&original.id);
        let captured =
            super::late_history::capture(&source, &peer, &conversation, &owner, &message)?;
        let original_entry = GatewayInboxEntry {
            envelope: captured.envelope.clone(),
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: peer.config.target_delivery_id.clone(),
        };
        source.client.capture_generated_original_header(&original_entry, &message)?;
        let exact = encoded_edit(&source, &original, &message)?;
        let edited = super::late_history::evidence(&peer, source.seal_inner_to(&peer, &exact)?)?;
        let proof = captured.item.source_evidence.as_ref().ok_or("original proof")?;
        let item = g::HistoryItem {
            exact_inner: exact.clone(),
            source_evidence: edited.item.source_evidence.clone(),
            exact_original_identity: g::original_header::exact_identity(&message)?.to_vec(),
            original_metadata_evidence: Some(g::HistoryOriginalMetadataEvidence {
                canonical_sender_envelope: proof.canonical_sender_envelope.clone(),
                source_authority: proof.source_authority.clone(),
                layer: g::validation::scan_inner(&message)?.layer,
            }),
            tombstone: None,
        };
        source.client.verify_generated_edited_history_item(&item)?;
        let mut second = source.enroll_sibling("edited-second", "second").await?;
        let _ = Box::pin(deliver_edited_history(
            &source,
            &peer,
            &mut second,
            &captured,
            &edited,
            &item,
        ))
        .await?;
        // Completing history for B grants no pre-Add secrets to a subsequently enrolled C.
        let mut third = source.enroll_sibling("edited-third", "third").await?;
        let replay =
            Box::pin(deliver_edited_history(&source, &peer, &mut third, &captured, &edited, &item))
                .await?;
        assert_eq!(
            third.client.generated_message_view_page(&conversation, None, 10)?.messages.len(),
            1,
            "only the independently evidenced current Edit may be imported"
        );
        Box::pin(super::authored_edit_erasure::retire_and_refuse_redelivery(
            &source, &mut third, &peer, &original, replay, &item,
        ))
        .await?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn accepted_own_authored_edit_retains_its_original_evidence_for_enrollment_history()
-> TestResult {
    super::watchdog::within(async {
        let source = Fixture::new("authored-edit-retain-source").await?;
        let peer = Fixture::new("authored-edit-retain-peer").await?;
        let own = source.client.own_account_anchor()?;
        let remote = peer.client.own_account_anchor()?;
        let conversation = g::dm_scope::derive(&own, &remote)?;
        source.client.persist_observed_identity_directory_now(&peer.manifest)?;
        source.client.establish_friend_link("authored-link", &own, &remote)?;
        source
            .client
            .receive_generated_own_contact(&super::authored::authored_contact(&source, &peer)?)?;
        let original = source.client.allocate_generated_identity(
            &conversation,
            crate::client::generated_identity::now_ms(),
            false,
        )?;
        let message = RamfluxClient::encode_generated_inner(
            original.clone(),
            &g::Content {
                value: Some(g::content::Value::Message(g::Message {
                    text: "original before an authored edit".into(),
                    ..Default::default()
                })),
            },
        )?;
        let owner = ramflux_protocol::encode_base64url(&original.id);
        super::late_history::capture(&source, &peer, &conversation, &owner, &message)?;
        let exact = encoded_edit(&source, &original, &message)?;
        let envelope = source.seal_inner_to(&peer, &exact)?;
        let entry = GatewayInboxEntry {
            envelope,
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: peer.config.target_delivery_id.clone(),
        };
        let local = source.client.owned_device_identity()?;
        assert!(source.client.apply_generated_edit_authorized(
            crate::client::message_mutations::EditContext {
                entry: &entry,
                source: &local,
                imported: None,
                own_sent: false,
                author_submit: true,
            },
            &conversation,
            &exact,
            None,
        )?);
        let item = source.client.export_generated_history_item(&original.id)?;
        assert_eq!(item.exact_inner, exact, "the enrolled device receives the current Edit");
        assert_eq!(
            source.client.verify_generated_edited_history_item(&item)?.id,
            original.id,
            "the Edit carries the original header and its own sender evidence"
        );
        Ok(())
    })
    .await?
}

async fn deliver_edited_history(
    source: &Fixture,
    peer: &Fixture,
    target: &mut Fixture,
    original: &super::late_history::Captured,
    edited: &super::late_history::Captured,
    item: &g::HistoryItem,
) -> TestResult<ramflux_protocol::Envelope> {
    let owner = ramflux_protocol::encode_base64url(
        &g::original_header::decode_identity(&item.exact_original_identity)?.id,
    );
    original.admit_and_refuse(source, peer, target)?;
    edited.assert_refused(target, &peer.client.own_account_anchor()?)?;
    let mut missing = item.clone();
    missing.original_metadata_evidence = None;
    assert!(
        matches!(
            target.client.verify_generated_edited_history_item(&missing),
            Err(crate::SdkError::HistoryEvidence(
                g::original_header::EvidenceError::OriginEvidenceMissing
            ))
        ),
        "a current Edit without independent original metadata must remain refused"
    );
    assert!(
        target.client.account_db()?.message_content(&owner)?.is_none(),
        "joining the DM and refusing incomplete history must not reveal the original body"
    );
    let envelope = Box::pin(super::late_history::deliver_page(
        source,
        target,
        &g::Inner::decode(item.exact_inner.as_slice())?
            .identity
            .ok_or("Edit identity")?
            .conversation_id,
        vec![missing, item.clone()],
    ))
    .await?;
    assert_eq!(
        target.client.account_db()?.message_content(&owner)?,
        Some(item.exact_inner.clone()),
        "the current history path must import the evidenced Edit without the retired original body"
    );
    let key =
        format!("routed/history-transfer/{}", source.client.owned_device_identity()?.storage_key());
    let state: serde_json::Value =
        target.client.account_db()?.load_actor_state(&key)?.ok_or("history cursor")?;
    assert_eq!(
        state["refusals"].as_array().ok_or("refusals")?.len(),
        1,
        "history must retain the incomplete item's typed refusal while importing the valid item"
    );
    assert_eq!(
        state["refusals"][0]["code"], "OriginEvidenceMissing",
        "missing original metadata must not turn into a generic or successful import"
    );
    Ok(envelope)
}

pub(super) async fn deliver_contact(
    source: &Fixture,
    peer: &Fixture,
    target: &mut Fixture,
    conversation: &str,
) -> TestResult {
    let control = crate::client::generated_control::control_from_payload(
        g::control::Payload::OwnContactSync(super::authored::authored_contact(source, peer)?),
    )?;
    let identity = source.client.allocate_generated_identity(
        conversation,
        crate::client::generated_identity::now_ms(),
        true,
    )?;
    let exact = RamfluxClient::encode_generated_inner(
        identity,
        &g::Content { value: Some(g::content::Value::Control(control)) },
    )?;
    target.receive(source.seal_inner_to(target, &exact)?, 1).await
}

pub(super) fn encoded_edit(
    source: &Fixture,
    original: &g::EventIdentity,
    message: &[u8],
) -> TestResult<Vec<u8>> {
    let target = g::MessageRef {
        id: original.id.clone(),
        conversation_id: original.conversation_id.clone(),
        author_anchor: source.client.own_account_anchor()?,
    };
    let digest = crate::client::message_mutations::previous_content_digest(&target, message)?;
    let identity = source.client.allocate_generated_identity(
        &original.conversation_id,
        crate::client::generated_identity::now_ms(),
        false,
    )?;
    let exact = RamfluxClient::encode_generated_inner(
        identity,
        &g::Content {
            value: Some(g::content::Value::Edit(g::Edit {
                target: Some(target),
                revision: 1,
                previous_content_digest: digest.to_vec(),
                replacement: Some(g::Message {
                    text: "current authored Edit".into(),
                    ..Default::default()
                }),
            })),
        },
    )?;
    Ok(exact)
}
