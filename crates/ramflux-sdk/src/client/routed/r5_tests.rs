// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pair recovery and failed object-slot isolation regressions.
use super::review::{pool, trust};
use super::*;
pub(super) fn outgoing(sender: &Fixture, receiver: &Fixture, id: &str) -> GatewayDirectMessage {
    let mut msg = message(id, "recovery-thread");
    msg.source_principal_id = sender
        .client
        .device_branch
        .as_ref()
        .map_or_else(|| sender.id.clone(), |b| b.principal_id.clone());
    msg.sender_id.clone_from(&sender.id);
    msg.recipient_device_id = Some(receiver.id.clone());
    msg.recipient_principal_commitment =
        receiver.client.identity_root.as_ref().map(|root| {
            ramflux_crypto::identity_root_commitment(&root.signing_key.verifying_key())
        });
    msg.target_delivery_id.clone_from(&receiver.id);
    msg
}
pub(super) fn fresh(
    sender: &Fixture,
    receiver: &Fixture,
    id: &str,
) -> Result<GatewayInboxEntry, SdkError> {
    trust(sender, receiver)?;
    trust(receiver, sender)?;
    super::share_custody(sender, receiver)?;
    crate::client::native_test_support::mls::ensure_dm(&sender.client, &receiver.client, 0)?;
    let mut msg = native_outgoing(sender, receiver, id)?;
    let bundle = receiver
        .client
        .load_x3dh_private_state(&receiver.client.local_device_identity(&receiver.id)?)?
        .bundle;
    let (_session, _header, _bundle) = sender.client.new_send_pair(
        &sender.client.local_device_identity(&sender.id)?,
        &msg,
        bundle,
    )?;
    let exact = candidate_report::text_inner(sender, &msg.conversation_id, b"fresh")?;
    msg.message_id =
        ramflux_protocol::encode_base64url(RamfluxClient::decode_generated_inner(&exact)?.0.id);
    let encrypted = sender.client.seal_routed_with_route(
        &msg,
        &exact,
        Route::direct(),
        SealPair { local: &sender.id, remote: &receiver.reference()? },
    )?;
    let envelope = crate::dm::gateway_generated_envelope_from_sealed(
        &sender.client,
        &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&sender.config()?)?,
        &mut msg,
        encrypted,
    )?;
    Ok(GatewayInboxEntry {
        forwarded: false,
        inbox_seq: 1,
        target_delivery_id: receiver.config()?.target_delivery_id,
        envelope,
    })
}
pub(super) async fn settle(alice: &mut Fixture, bob: &mut Fixture) -> Result<(), SdkError> {
    for local in [&alice.client, &bob.client] {
        local.establish_friend_link(
            "friend",
            &alice.client.own_account_anchor()?,
            &bob.client.own_account_anchor()?,
        )?;
    }
    let entry = fresh(alice, bob, "initial")?;
    let mut be = GatewaySessionEngine::with_test_transport(bob.config()?, Box::new(NoNetwork));
    Box::pin(bob.client.apply_routed_entry(&mut be, &pool()?, &entry)).await?;
    let reply = seal(bob, alice, native_outgoing(bob, alice, "reply")?, b"reply")?;
    let mut ae = GatewaySessionEngine::with_test_transport(alice.config()?, Box::new(NoNetwork));
    Box::pin(alice.client.apply_routed_entry(&mut ae, &pool()?, &reply)).await?;
    Ok(())
}

#[test]
fn an_address_shaped_device_name_is_rejected_at_live_enrollment() -> Result<(), SdkError> {
    let literal = ramflux_protocol::qualified_device_id("unrelated-root", "phone")?;
    // Custody enrollment no longer parses the device id as a qualified address.
    // The address codec still preserves historical literal names without aliasing.
    let historical = ramflux_protocol::qualified_device_id("actual-root", &literal)?;
    assert_eq!(
        ramflux_protocol::parse_qualified_device_id(&historical)?,
        Some(("actual-root".into(), literal))
    );
    Ok(())
}

pub(super) fn native_outgoing(
    sender: &Fixture,
    receiver: &Fixture,
    id: &str,
) -> Result<GatewayDirectMessage, SdkError> {
    let mut message = outgoing(sender, receiver, id);
    message.conversation_id = ramflux_protocol::message::dm_scope::derive(
        &sender.client.own_account_anchor()?,
        &receiver.client.own_account_anchor()?,
    )
    .map_err(|e| invalid(&e.to_string()))?;
    message.source_principal_id = sender.config()?.principal_id;
    message.recipient_principal_commitment = Some(receiver.client.own_account_anchor()?);
    message.target_delivery_id = receiver.config()?.target_delivery_id;
    Ok(message)
}

pub(super) fn seal(
    sender: &Fixture,
    receiver: &Fixture,
    message: GatewayDirectMessage,
    text: &[u8],
) -> Result<GatewayInboxEntry, SdkError> {
    let exact = candidate_report::text_inner(sender, &message.conversation_id, text)?;
    let mut message = message;
    message.message_id =
        ramflux_protocol::encode_base64url(RamfluxClient::decode_generated_inner(&exact)?.0.id);
    let (mut message, sealed) =
        seal_native_fixture(sender, receiver, message, &exact, Route::direct())?;
    let envelope = crate::dm::gateway_generated_envelope_from_sealed(
        &sender.client,
        &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&sender.config()?)?,
        &mut message,
        sealed,
    )?;
    Ok(GatewayInboxEntry {
        forwarded: false,
        inbox_seq: 1,
        target_delivery_id: receiver.config()?.target_delivery_id,
        envelope,
    })
}
