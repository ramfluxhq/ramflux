// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Real routed peer DM erasure, replay, quarantine and reopen coverage. The own-device leg moved
//! to the history-page tests: own-authored history no longer travels as a re-sealed DM copy.
use super::*;
use crate::bus::sync_driver;

#[tokio::test(flavor = "current_thread")]
async fn generic_message_copy_scan_covers_peer_dm_replay_and_restart() -> TestResult {
    Box::pin(case()).await
}

async fn case() -> TestResult {
    eprintln!("erasure matrix start");
    let root = runtime_tests::root("generic-erasure");
    let a = Spec::new(&root, "private-source-principal", 41);
    let mut b = Spec::new(&root, "recipient-principal", 51);
    b.root = root.join("recipient");
    b.device = "recipient-device".into();
    let peer = b.clone();
    let mail: Shared = Arc::new(Mutex::default());
    fixture::seed_pair(&a, &peer)?;
    let mut source = a.account(None, mail.clone())?;
    let mut recipient = peer.account(None, mail.clone())?;
    let body = "private-dm-content";
    let conversation = a.conversation(&peer)?;
    let message = {
        let mut sender = source.session_client().await?;
        let operation = "kept-projection-id";
        a.send_text(&source.client, &mut sender, a.message(&peer, operation), body.as_bytes())
            .await?;
        a.event(operation)?
    };
    let entry = mail
        .lock()
        .map_err(|_| "mailbox")?
        .messages
        .iter()
        .rev()
        .find(|entry| entry.target_delivery_id == recipient.target_delivery_id)
        .cloned()
        .ok_or("routed delivery")?;
    let mut receiver = recipient.session_client().await?;
    let pool = ramflux_transport::RelayQuicPool::new(
        ramflux_transport::RelayQuicPoolConfig::functional_default()?,
    );
    sync_driver::process(&mut recipient, &mut receiver, &pool, &entry).await?;
    let raw = super::erasure_audit::open(&b, &recipient.client)?;
    let identities = super::erasure_audit::identities(&raw)?;
    let mut forbidden = super::erasure_audit::forbidden(&raw, &entry, &a.identity()?)?;
    forbidden.push(body.into());
    drop(raw);
    let members = super::erasure_audit::group_members(
        &recipient.client,
        a.identity()?.root_commitment(),
        &entry.envelope.source_principal_id,
    )?;
    recipient.client.delete_direct_message(
        &conversation,
        &message,
        "local",
        &ramflux_protocol::encode_base64url([66; 32]),
    )?;
    assert_eq!(
        recipient.client.account_db()?.direct_message_by_id(&message)?.map(|row| row.is_own),
        Some(false),
        "peer message row"
    );
    let erased = Erased {
        spec: &b,
        entry: &entry,
        forbidden: &forbidden,
        identities: &identities,
        members: &members,
        message: &message,
        label: "peer".into(),
    };
    Box::pin(replay_erased(&mut recipient, &mut receiver, &pool, &erased)).await?;
    drop(recipient);
    drop(source);
    std::fs::remove_dir_all(root)?;
    eprintln!("erasure matrix passed");
    Ok(())
}

/// Source of the replay and quarantine checks after the local erase.
struct Erased<'a> {
    spec: &'a Spec,
    entry: &'a GatewayInboxEntry,
    forbidden: &'a [String],
    identities: &'a super::erasure_audit::IdentitySnapshot,
    members: &'a std::collections::BTreeSet<String>,
    message: &'a str,
    label: String,
}
async fn replay_erased(
    recipient: &mut LocalBusAccountState,
    receiver: &mut impl crate::GatewaySessionAccess,
    pool: &ramflux_transport::RelayQuicPool,
    erased: &Erased<'_>,
) -> TestResult {
    for reopen in [false, true] {
        if reopen {
            drop(recipient.client.active_account_db.take());
            recipient.client.unlock_account(&erased.spec.principal, b"receipt-test")?;
        }
        let raw = super::erasure_audit::open(erased.spec, &recipient.client)?;
        assert_eq!(*erased.identities, super::erasure_audit::identities(&raw)?);
        super::erasure_audit::assert_erased(
            &raw,
            erased.forbidden,
            erased.message,
            erased.members,
        )?;
        drop(raw);
        let before = recipient.client.account_db()?.journal_after(0, 1024)?.len();
        sync_driver::process(recipient, receiver, pool, erased.entry).await?;
        sync_driver::quarantine_failure(
            &recipient.client,
            &erased.spec.device,
            erased.entry,
            "unused",
            &SdkError::InboundRejected("duplicate".into()),
            now_unix_timestamp(),
        )?;
        assert_eq!(before, recipient.client.account_db()?.journal_after(0, 1024)?.len());
        quarantine_changed(recipient, receiver, pool, erased.entry, &erased.spec.device).await?;
        let raw = super::erasure_audit::open(erased.spec, &recipient.client)?;
        super::erasure_audit::assert_erased(
            &raw,
            erased.forbidden,
            erased.message,
            erased.members,
        )?;
        drop(raw);
        // No-resurrection: the redelivered envelope neither revives the row nor its plaintext.
        assert!(
            recipient.client.account_db()?.message_is_deleted(erased.message)?,
            "redelivery resurrected the erased message: {}",
            erased.label
        );
        assert!(
            recipient
                .client
                .account_db()?
                .direct_message_by_id(erased.message)?
                .is_some_and(|row| row.deleted),
            "the erased projection row came back: {}",
            erased.label
        );
        // Clear only opaque failures so the next exact replay assertion checks new writes.
        assert_eq!(recipient.client.account_db()?.message_content(erased.message)?, None);
    }
    Ok(())
}

async fn quarantine_changed(
    recipient: &mut LocalBusAccountState,
    receiver: &mut impl crate::GatewaySessionAccess,
    pool: &ramflux_transport::RelayQuicPool,
    entry: &GatewayInboxEntry,
    device: &str,
) -> TestResult {
    let mut changed = entry.clone();
    changed.envelope.signed.signature = "invalid-signature".into();
    let error = sync_driver::process(recipient, receiver, pool, &changed)
        .await
        .err()
        .ok_or("invalid entry accepted")?;
    let key = recipient.client.inbox_admission_key(&changed)?;
    assert!(sync_driver::quarantine_failure(
        &recipient.client,
        device,
        &changed,
        &key,
        &error,
        now_unix_timestamp(),
    )?);
    Ok(())
}
