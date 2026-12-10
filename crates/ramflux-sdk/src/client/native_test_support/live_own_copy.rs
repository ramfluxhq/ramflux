// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pre-Add ciphertext stays unreadable; late siblings use authenticated history import.
use super::late_history::Captured;
use super::*;
use ramflux_protocol::message as g;

#[tokio::test(flavor = "current_thread")]
async fn native_live_own_copy_uses_generated_outer_and_retains_the_enclosing_control_proof()
-> TestResult {
    super::watchdog::within(exercise(false)).await?
}

pub(crate) async fn exercise(erase: bool) -> TestResult {
    Box::pin(exercise_order(erase, false)).await
}

pub(crate) async fn exercise_order(erase: bool, history_first: bool) -> TestResult {
    let mut source = Fixture::new("live-copy-source").await?;
    let peer = Fixture::new("live-copy-peer").await?;
    let conversation = g::dm_scope::derive(
        &source.client.own_account_anchor()?,
        &peer.client.own_account_anchor()?,
    )?;
    source.client.persist_observed_identity_directory_now(&peer.manifest)?;
    source.client.establish_friend_link(
        "authored-link",
        &source.client.own_account_anchor()?,
        &peer.client.own_account_anchor()?,
    )?;
    source
        .client
        .receive_generated_own_contact(&super::authored::authored_contact(&source, &peer)?)?;
    let identity = source.client.allocate_generated_identity(
        &conversation,
        crate::client::generated_identity::now_ms(),
        false,
    )?;
    let owner = ramflux_protocol::encode_base64url(&identity.id);
    let exact = RamfluxClient::encode_generated_inner(
        identity,
        &g::Content {
            value: Some(g::content::Value::Message(g::Message {
                text: "live own-copy body".into(),
                ..Default::default()
            })),
        },
    )?;
    let captured = super::late_history::capture(&source, &peer, &conversation, &owner, &exact)?;
    let sibling = source.enroll_sibling("live-copy-sibling", "sibling").await?;
    captured.admit_and_refuse(&source, &peer, &sibling)?;
    assert!(
        sibling.client.account_db()?.message_content(&owner)?.is_none(),
        "joining the DM must not import pre-join plaintext"
    );
    assert!(
        captured.import(&source, &sibling)?,
        "history import must install the original content"
    );
    captured.assert_refused(&sibling, &peer.client.own_account_anchor()?)?;
    assert_eq!(
        sibling.client.account_db()?.message_content(&owner)?,
        Some(exact.clone()),
        "history import must preserve the exact authenticated original"
    );
    assert_eq!(
        sibling.client.account_db()?.actor_state_usage(crate::client::delivery_receipts::PREFIX)?.0,
        0,
        "same-account history must not send a peer receipt"
    );
    assert_eq!(
        sibling.client.message_origin(&conversation, &owner)?.ok_or("history provenance")?["direction"],
        "outgoing",
        "the original author stays the owner, not the forwarding sibling"
    );
    assert_eq!(
        sibling
            .client
            .export_generated_history_item(&ramflux_protocol::decode_base64url(&owner)?)?,
        captured.item,
        "history must retain the actual original proof without a sibling attestation"
    );
    if erase && history_first {
        return erase_and_replay(&source, &sibling, &peer, &conversation, &owner, &captured);
    }
    let before = sibling.client.generated_message_changes(&conversation, 0, 100)?.next_after;
    source.restart_authored_source().await?;
    assert!(
        !captured.import(&source, &sibling)?,
        "reopened-source history must import exactly once"
    );
    captured.assert_refused(&sibling, &peer.client.own_account_anchor()?)?;
    assert_eq!(
        sibling.client.generated_message_changes(&conversation, before, 100)?.changes.len(),
        0,
        "a duplicate import must not publish a second message change"
    );
    if erase {
        erase_and_replay(&source, &sibling, &peer, &conversation, &owner, &captured)?;
    }
    Ok(())
}

fn erase_and_replay(
    source: &Fixture,
    sibling: &Fixture,
    peer: &Fixture,
    conversation: &str,
    owner: &str,
    captured: &Captured,
) -> TestResult {
    sibling.client.delete_direct_message(
        conversation,
        owner,
        "local",
        &ramflux_protocol::hash_base64url("ramflux.test.local-delete.v1", b"history-import"),
    )?;
    assert!(
        sibling.client.account_db()?.message_content(owner)?.is_none(),
        "local deletion must remove imported plaintext"
    );
    assert!(
        sibling.client.message_origin(conversation, owner)?.is_none(),
        "local deletion must remove imported origin metadata"
    );
    let before = sibling.client.generated_message_changes(conversation, 0, 100)?.next_after;
    captured.assert_refused(sibling, &peer.client.own_account_anchor()?)?;
    assert!(!captured.import(source, sibling)?, "history replay must respect the deletion fence");
    let view = sibling.client.generated_message_detail(conversation, owner)?.message;
    assert_eq!(view.state, "tombstone", "history replay must preserve local deletion");
    assert!(view.text.is_none(), "erased history text must stay absent");
    assert_eq!(
        sibling.client.generated_message_changes(conversation, before, 100)?.changes.len(),
        0,
        "refused history replay must not allocate a message change"
    );
    assert!(
        sibling
            .client
            .account_db()?
            .actor_state_keys(&format!("routed/origin-evidence/{owner}"))?
            .is_empty(),
        "erasure must remove the imported original proof"
    );
    assert!(
        sibling.client.account_db()?.unsupported_raw_quota(None)?.raw_bytes == 0,
        "erasure must remove imported raw proof copies"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn history_import_then_delete_then_live_copy_keeps_the_original_tombstone() -> TestResult {
    super::watchdog::within(Box::pin(exercise_order(true, true))).await?
}

#[tokio::test(flavor = "current_thread")]
async fn a_late_live_copy_reuses_history_and_preserves_account_deletion() -> TestResult {
    super::watchdog::within(Box::pin(exercise_order(false, true))).await?
}
