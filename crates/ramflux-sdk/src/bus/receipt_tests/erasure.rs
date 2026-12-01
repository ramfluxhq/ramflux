// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Routed replay admission through the receiving daemon after message deletion.
use super::*;
use crate::bus::sync_driver;
use crate::client::identity_authority::HeadUse::NewAuthorization;

#[tokio::test(flavor = "current_thread")]
async fn deleted_routed_replay_is_acked_without_decrypt_retry_or_identity_dead_letter() -> TestResult
{
    let root = runtime_tests::root("deleted-routed-replay");
    let a = Spec::new(&root, "privacy-source-principal", 41);
    let b = Spec::new(&root, "privacy-recipient-principal", 51);
    let mail: Shared = Arc::new(Mutex::default());
    fixture::seed_pair(&a, &b)?;
    let mut source = a.account(None, mail.clone())?;
    let mut sender = source.session_client().await?;
    let entry = a
        .send_text(
            &source.client,
            &mut sender,
            a.message(&b, "privacy-envelope-id"),
            b"private body",
        )
        .await?;
    let conversation = a.conversation(&b)?;
    let logical = a.event("privacy-envelope-id")?;
    let mut recipient = b.account(None, mail.clone())?;
    let mut receiver = recipient.session_client().await?;
    let pool = ramflux_transport::RelayQuicPool::new(
        ramflux_transport::RelayQuicPoolConfig::functional_default()?,
    );
    sync_driver::process(&mut recipient, &mut receiver, &pool, &entry).await?;
    let committed = recipient.client.authenticated_committed_key(NewAuthorization, &entry)?;
    let marker = recipient
        .client
        .account_db()?
        .routed_seen_key(&ramflux_protocol::canonical_json_bytes(&entry.envelope)?)?;
    assert_eq!(
        recipient.client.account_db()?.load_actor_state::<serde_json::Value>(&marker)?,
        Some(json!({"payload_hash":entry.envelope.payload_hash}))
    );
    let raw = super::erasure_audit::open(&b, &recipient.client)?;
    let identities = super::erasure_audit::identities(&raw)?;
    let mut forbidden = super::erasure_audit::dictionary(&raw, &entry.envelope.envelope_id)?;
    forbidden.extend([
        a.identity()?.root_commitment().to_owned(),
        entry.envelope.source_principal_id.clone(),
        entry.envelope.source_device_id.clone(),
        entry.envelope.envelope_id.clone(),
        committed.clone(),
    ]);
    drop(raw);
    let members = super::erasure_audit::group_members(
        &recipient.client,
        a.identity()?.root_commitment(),
        &entry.envelope.source_principal_id,
    )?;
    recipient.client.delete_direct_message(
        &conversation,
        &logical,
        "local",
        &ramflux_protocol::encode_base64url([65; 32]),
    )?;
    assert!(!recipient.client.account_db()?.actor_state_exists(&committed)?);
    let raw = super::erasure_audit::open(&b, &recipient.client)?;
    assert_eq!(identities, super::erasure_audit::identities(&raw)?);
    super::erasure_audit::assert_erased(&raw, &forbidden, &logical, &members)?;
    drop(raw);
    for restart in [false, true] {
        if restart {
            drop(recipient);
            recipient = b.account(None, mail.clone())?;
            receiver = recipient.session_client().await?;
        }
        // The replay check must not need any retained identity/authority evidence.
        let raw = super::erasure_audit::open(&b, &recipient.client)?;
        super::erasure_audit::assert_erased(&raw, &forbidden, &logical, &members)?;
        drop(raw);
        sync_driver::process(&mut recipient, &mut receiver, &pool, &entry).await?;
        maybe_legacy_ack(&mut recipient, &mut receiver, &entry).await?;
        assert!(!recipient.client.account_db()?.has_inbox_retry(&committed)?);
        assert!(
            recipient.client.account_db()?.latest_journal_event("message.undeliverable")?.is_none()
        );
        assert_eq!(recipient.client.account_db()?.message_content(&logical)?, None);
    }
    maybe_assert_legacy_mailbox_ack(
        &recipient,
        &mail,
        b.identity()?.storage_key(),
        &entry.envelope.envelope_id,
    )?;
    // Different bytes miss the marker and go through the normal authenticated/decryption path.
    let changed = a
        .send_text(
            &source.client,
            &mut sender,
            a.message(&b, "privacy-other-envelope"),
            b"different body",
        )
        .await?;
    let mut conflict = changed;
    conflict.envelope.envelope_id = entry.envelope.envelope_id.clone();
    sign_conflict(&source.client, &mut conflict)?;
    assert_conflict_quarantine(&mut recipient, &mut receiver, &pool, conflict, &committed, &marker)
        .await?;
    evict_identity_evidence(&recipient.client)?;
    assert!(recipient.client.authenticated_committed_key(NewAuthorization, &entry).is_err());
    sync_driver::process(&mut recipient, &mut receiver, &pool, &entry).await?;
    let raw = super::erasure_audit::open(&b, &recipient.client)?;
    super::erasure_audit::assert_erased(&raw, &forbidden, &logical, &members)?;
    drop(raw);
    drop(recipient);
    drop(source);
    Ok(())
}

async fn maybe_legacy_ack(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    entry: &GatewayInboxEntry,
) -> TestResult {
    if crate::bus::push_receiver::apply_w1::account_is_active(account)? {
        return Ok(());
    }
    account.client.ack_gateway_entry(engine, entry, now_unix_timestamp()).await?;
    Ok(())
}

fn maybe_assert_legacy_mailbox_ack(
    account: &LocalBusAccountState,
    mail: &Shared,
    device: &str,
    envelope_id: &str,
) -> TestResult {
    if crate::bus::push_receiver::apply_w1::account_is_active(account)? {
        return Ok(());
    }
    assert!(
        mail.lock()
            .map_err(|_| "mailbox")?
            .acked
            .contains(&(device.to_owned(), envelope_id.to_owned()))
    );
    Ok(())
}

fn evict_identity_evidence(client: &RamfluxClient) -> TestResult {
    // This explicit fixture eviction follows the deletion invariance assertion above.
    // Replays must work even when no signed set, manifest or directory evidence remains.
    let db = client.account_db()?;
    for prefix in ["identity/", "directory/device/", "directory/identity/"] {
        loop {
            let keys = db.actor_state_key_page(prefix, 128)?;
            if keys.is_empty() {
                break;
            }
            for key in keys {
                db.remove_actor_state(&key)?;
            }
        }
    }
    Ok(())
}

fn sign_conflict(source: &RamfluxClient, conflict: &mut GatewayInboxEntry) -> TestResult {
    let branch = source.device_branch.as_ref().ok_or("source branch")?;
    conflict.envelope.signed.signature = ramflux_crypto::sign_canonical_bytes_with_device_branch(
        &ramflux_protocol::envelope_sender_signed_bytes(&conflict.envelope)?,
        branch,
    );
    Ok(())
}

async fn assert_conflict_quarantine(
    recipient: &mut LocalBusAccountState,
    receiver: &mut impl crate::GatewaySessionAccess,
    pool: &ramflux_transport::RelayQuicPool,
    mut conflict: GatewayInboxEntry,
    committed: &str,
    _marker: &str,
) -> TestResult {
    let error = sync_driver::process(recipient, receiver, pool, &conflict)
        .await
        .err()
        .ok_or("replay accepted")?;
    assert!(!matches!(error, SdkError::ReplayMismatch));
    assert!(sync_driver::quarantine_failure(
        &recipient.client,
        &receiver.config().device_id,
        &conflict,
        committed,
        &error,
        now_unix_timestamp()
    )?);
    assert!(
        recipient.client.account_db()?.latest_journal_event("message.undeliverable")?.is_some()
    );
    assert!(!recipient.client.account_db()?.has_inbox_retry(committed)?);
    assert!(!recipient.client.account_db()?.actor_state_exists(committed)?);
    // No source or envelope is written to the failure journal even for an invalid signature.
    conflict.envelope.signed.signature = "invalid".into();
    let unverified = recipient.client.inbox_admission_key(&conflict)?;
    assert!(unverified.starts_with("inbox/unverified/"));
    sync_driver::quarantine_failure(
        &recipient.client,
        &receiver.config().device_id,
        &conflict,
        &unverified,
        &SdkError::InboundRejected("invalid signature".into()),
        now_unix_timestamp(),
    )?;
    let db = recipient.client.account_db()?;
    let mut owner = db
        .client_record("identity", &conflict.envelope.source_principal_id)?
        .ok_or("source identity")?;
    owner["contact_identity_commitment"] = json!(ramflux_protocol::encode_base64url([0x71; 32]));
    db.persist_client_record("identity", &conflict.envelope.source_principal_id, &owner)?;
    assert!(recipient.client.inbound_device_reference(&conflict).is_err());
    let replaced = recipient.client.inbox_admission_key(&conflict)?;
    assert!(replaced.starts_with("inbox/unverified/"));
    sync_driver::quarantine_failure(
        &recipient.client,
        &receiver.config().device_id,
        &conflict,
        &replaced,
        &SdkError::InboundRejected("current root replaced".into()),
        now_unix_timestamp(),
    )?;
    sync_driver::process(recipient, receiver, pool, &conflict)
        .await
        .err()
        .ok_or("modified entry accepted")?;
    assert_failure_journal(
        &recipient.client,
        &[
            &conflict.envelope.source_principal_id,
            &conflict.envelope.source_device_id,
            &conflict.envelope.envelope_id,
            committed,
        ],
        2,
    )?;
    Ok(())
}

fn assert_failure_journal(client: &RamfluxClient, forbidden: &[&str], count: usize) -> TestResult {
    let journal = client.account_db()?.journal_after(0, 128)?;
    let failures: Vec<_> = journal.iter().filter(|e| e.topic == "message.undeliverable").collect();
    assert_eq!(failures.len(), count);
    for event in failures {
        let json = serde_json::to_string(event)?;
        for value in forbidden {
            assert!(!json.contains(value), "identity retained in failure journal: {value}");
        }
        assert!(event.body["marker"].as_str().is_some_and(|key| key.starts_with("routed/seen/")));
    }
    Ok(())
}
