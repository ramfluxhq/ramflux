// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Native authority, real pair crypto and SQLite; no transport delivery claim.
use super::*;
use crate::client::native_test_support::{Fixture as Native, TestResult};
use crate::typing::TypingReceiver;
use prost::Message as _;
use ramflux_protocol::message as g;
use std::time::Instant;

fn draft(a: &Native, b: &Native, id: &str, ttl: u32) -> TestResult<GatewayDirectMessage> {
    Ok(GatewayDirectMessage {
        conversation_id: g::dm_scope::derive(
            &a.client.own_account_anchor()?,
            &b.client.own_account_anchor()?,
        )?,
        message_id: id.into(),
        envelope_id: id.into(),
        source_principal_id: a.manifest.principal_id.clone(),
        sender_id: "primary".into(),
        recipient_device_id: Some("primary".into()),
        recipient_principal_commitment: Some(b.client.own_account_anchor()?),
        target_delivery_id: b.client.owned_device_identity()?.storage_key().into(),
        encrypted_body: Vec::new(),
        created_at: crate::time::now_unix_timestamp(),
        ttl,
    })
}
fn next_identity(a: &Native, conversation: &str) -> TestResult<g::EventIdentity> {
    Ok(a.client
        .account_db()?
        .write_transaction(|| a.client.allocate_generated_identity(conversation, 1000, false))?)
}
async fn establish(a: &Native, b: &mut Native, id: &str) -> TestResult {
    let mut message = draft(a, b, id, 300)?;
    let identity = next_identity(a, &message.conversation_id)?;
    message.message_id = ramflux_protocol::encode_base64url(&identity.id);
    let body = RamfluxClient::encode_generated_inner(
        identity,
        &g::Content {
            value: Some(g::content::Value::Message(g::Message {
                text: "bootstrap".into(),
                ..Default::default()
            })),
        },
    )?;
    a.client.persist_observed_identity_directory_now(&b.manifest)?;
    b.client.persist_observed_identity_directory_now(&a.manifest)?;
    crate::client::native_test_support::mls::ensure_dm(&a.client, &b.client, 0)?;
    let source = a.client.owned_device_identity()?;
    let remote = b.client.owned_device_identity()?;
    let (_session, _header, _bundle) =
        if let Some((session, header, bundle)) = a.client.sendable_pair(&source, &remote)? {
            (session, header, bundle)
        } else {
            a.client.new_send_pair(
                &source,
                &message,
                b.client.load_x3dh_private_state(&remote)?.bundle,
            )?
        };
    let sealed = a.client.seal_routed_with_route(
        &message,
        &body,
        Route::direct(),
        SealPair { local: "primary", remote: remote.storage_key() },
    )?;
    message.encrypted_body = serde_json::to_vec(&sealed.packet)?;
    let mut envelope = gateway_direct_message_envelope_sealed(
        &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&a.config)?,
        &message,
        None,
        sealed.committed_a0.as_deref(),
    )?;
    crate::dm::add_message_metadata_commitment(
        &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&a.config)?,
        &mut envelope,
        sealed.metadata_commitment,
    )?;
    let entry = GatewayInboxEntry {
        forwarded: false,
        inbox_seq: 1,
        target_delivery_id: message.target_delivery_id,
        envelope,
    };
    let mut engine =
        GatewaySessionEngine::with_test_transport(b.config.clone(), Box::new(NoNetwork));
    let pool = ramflux_transport::RelayQuicPool::new(
        ramflux_transport::RelayQuicPoolConfig::functional_default()?,
    );
    b.client.apply_routed_entry(&mut engine, &pool, &entry).await?;
    Ok(())
}
pub(crate) async fn native_pair() -> TestResult<(Native, Native)> {
    let mut a = Native::new("ephemeral-source").await?;
    let mut b = Native::new("ephemeral-receiver").await?;
    // Install the fixture's completed current-directory results. These endpoint tests
    // make no claim about the network lookup or freshness transport itself.
    a.client.persist_observed_identity_directory_now(&b.manifest)?;
    b.client.persist_observed_identity_directory_now(&a.manifest)?;
    for (receiver, sender) in [(&a, &b), (&b, &a)] {
        receiver.client.establish_friend_link(
            "native-ephemeral-link",
            &sender.client.own_account_anchor()?,
            &receiver.client.own_account_anchor()?,
        )?;
    }
    Box::pin(establish(&a, &mut b, "native-bootstrap")).await?;
    Box::pin(establish(&b, &mut a, "native-reply")).await?;
    Ok((a, b))
}
fn seal_raw(
    a: &Native,
    b: &Native,
    message: &GatewayDirectMessage,
    raw: &[u8],
) -> TestResult<ramflux_protocol::Envelope> {
    let source = a.client.owned_device_identity()?;
    let remote = b.client.owned_device_identity()?;
    let mut engine =
        GatewaySessionEngine::with_test_transport(a.config.clone(), Box::new(NoNetwork));
    Ok(a.client.account_db()?.write_transaction(|| {
        a.client.seal_ephemeral_inner(&mut engine, message, &source, &remote, raw)
    })?)
}
fn allowed_receiver_state(b: &Native, a: &Native) -> TestResult<Vec<String>> {
    let local = b.client.owned_device_identity()?;
    let remote = a.client.owned_device_identity()?;
    let id = b.client.sendable_pair(&local, &remote)?.ok_or("pair")?.0.session_id;
    Ok(vec![format!("dm-pair/session/{id}")])
}

#[tokio::test(flavor = "current_thread")]
async fn ephemeral_inner_author_epoch_must_match_verified_peer() -> TestResult {
    let (a, b) = Box::pin(native_pair()).await?;
    let message = draft(&a, &b, "wrong-inner-epoch", 5)?;
    let source = a.client.owned_device_identity()?;
    let raw = g::Inner {
        layer: g::registry::COMPILED_LAYER,
        kind: 7,
        identity: Some(g::EventIdentity {
            id: ramflux_crypto::random_32()?.to_vec(),
            conversation_id: message.conversation_id.clone(),
            author: Some(g::QualifiedDevice {
                account_anchor: source.root_commitment().into(),
                device_id: source.device_id().into(),
                device_epoch: 2,
            }),
            ..Default::default()
        }),
        body: g::Typing { active: true, expires_at: u64::try_from(message.created_at + 5)? }
            .encode_to_vec(),
    }
    .encode_to_vec();
    let envelope = seal_raw(&a, &b, &message, &raw)?;
    let before = b.client.account_db()?.test_table_fingerprints(&[])?;
    let mut receiver = TypingReceiver::default();
    assert!(
        receiver
            .receive(
                &b.client,
                &envelope,
                "primary",
                u64::try_from(message.created_at)? * 1000,
                Instant::now()
            )
            .is_err()
    );
    assert_tables_unchanged(&b.client, &[], &before)?;
    assert_eq!(receiver.drain_updates().len(), 0);
    let mut forged = g::Inner::decode(raw.as_slice())?;
    forged.kind = 900;
    forged.body = vec![0xff];
    let identity = forged.identity.as_mut().ok_or("identity")?;
    identity.author.as_mut().ok_or("author")?.device_epoch = 1;
    identity.device_sequence = 2;
    identity.id = vec![77; 32];
    let mut message = message;
    message.envelope_id = "wrong-inner-id".into();
    let envelope = seal_raw(&a, &b, &message, &forged.encode_to_vec())?;
    assert!(
        receiver
            .receive(
                &b.client,
                &envelope,
                "primary",
                u64::try_from(message.created_at)? * 1000,
                Instant::now()
            )
            .is_err()
    );
    assert_tables_unchanged(&b.client, &[], &before)?;
    Ok(())
}

fn assert_tables_unchanged(
    client: &RamfluxClient,
    allowed: &[String],
    expected: &std::collections::BTreeMap<String, Vec<[u8; 32]>>,
) -> TestResult {
    let actual = client.account_db()?.test_table_fingerprints(allowed)?;
    let keys = actual.keys().chain(expected.keys()).collect::<std::collections::BTreeSet<_>>();
    let changed =
        keys.into_iter().filter(|key| actual.get(*key) != expected.get(*key)).collect::<Vec<_>>();
    assert_eq!(changed, Vec::<&String>::new(), "unexpected persistent table changes");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn typing_missing_negotiated_echo_refuses_before_ratchet_or_allowance_write() -> TestResult {
    let (a, b) = Box::pin(native_pair()).await?;
    let mut config = a.config.clone();
    config.capability_scope.push(ramflux_protocol::ephemeral::GATEWAY_EPHEMERAL_CAPABILITY.into());
    let mut engine = GatewaySessionEngine::with_test_transport(config, Box::new(NoNetwork));
    let before = a.client.account_db()?.test_table_fingerprints(&[])?;
    assert!(
        a.client.prepare_typing_delivery(&mut engine, &draft(&a, &b, "no-echo", 5)?, true).is_err()
    );
    assert_tables_unchanged(&a.client, &[], &before)?;
    assert_eq!(engine.wire_writes, 0);
    Ok(())
}

pub(crate) fn native_typing_delivery(
    a: &Native,
    b: &Native,
) -> TestResult<(ramflux_protocol::Envelope, Vec<String>)> {
    let mut config = a.config.clone();
    config.capability_scope.push(ramflux_protocol::ephemeral::GATEWAY_EPHEMERAL_CAPABILITY.into());
    let mut engine = GatewaySessionEngine::with_test_transport(config, Box::new(NoNetwork));
    engine.ephemeral_negotiated = true;
    let message = draft(a, b, "native-host-typing", 5)?;
    Ok((
        a.client.prepare_typing_delivery(&mut engine, &message, true)?,
        allowed_receiver_state(b, a)?,
    ))
}
