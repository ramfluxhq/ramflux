// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Missing-target Delete retires only the authenticated author's parked Edit and its containers.
use super::*;
use ramflux_protocol::message as g;

pub(super) async fn retire_and_refuse_redelivery(
    source: &Fixture,
    target: &mut Fixture,
    peer: &Fixture,
    original: &g::EventIdentity,
    replay: ramflux_protocol::Envelope,
    item: &g::HistoryItem,
) -> TestResult {
    let owner = ramflux_protocol::encode_base64url(&original.id);
    Box::pin(super::late_history::delete_from_author(
        source,
        peer,
        target,
        &original.conversation_id,
        &owner,
    ))
    .await?;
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
