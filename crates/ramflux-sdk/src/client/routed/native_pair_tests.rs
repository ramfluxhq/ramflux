// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Generated Inner size and bidirectional native pair invariants.
use super::assert_compact_frame_admitted;
use crate::client::native_test_support::{Fixture, TestResult, watchdog};
use crate::{GatewayInboxEntry, RamfluxClient, SdkError};
use ramflux_protocol::message as g;

pub(super) fn text(source: &Fixture, target: &Fixture, body: &str) -> TestResult<Vec<u8>> {
    let scope = g::dm_scope::derive(
        &source.client.own_account_anchor()?,
        &target.client.own_account_anchor()?,
    )?;
    let identity = source.client.allocate_generated_identity(
        &scope,
        crate::client::generated_identity::now_ms(),
        false,
    )?;
    Ok(RamfluxClient::encode_generated_inner(
        identity,
        &g::Content {
            value: Some(g::content::Value::Message(g::Message {
                text: body.into(),
                ..Default::default()
            })),
        },
    )?)
}

pub(super) fn entry(
    source: &Fixture,
    target: &Fixture,
    exact: &[u8],
) -> TestResult<GatewayInboxEntry> {
    Ok(GatewayInboxEntry {
        envelope: source.seal_inner_to(target, exact)?,
        forwarded: false,
        inbox_seq: 1,
        target_delivery_id: target.config.target_delivery_id.clone(),
    })
}

fn persist_opened(
    target: &Fixture,
    _source: &Fixture,
    packet: &GatewayInboxEntry,
) -> TestResult<String> {
    let opened = target.client.open_routed_in(packet, &target.config.device_id, true)?;
    if let Ok(decoded) = super::super::decode(&packet.envelope) {
        crate::client::native_test_support::mls::forget_opened(&decoded.ciphertext.ciphertext);
    }
    Ok(ramflux_protocol::encode_base64url(&opened.group_id))
}

#[tokio::test(flavor = "current_thread")]
async fn real_wire_size_preflight_accepts_maximum_generated_text() -> TestResult {
    watchdog::within(async {
        let source = Fixture::new("size-source").await?;
        let target = Fixture::new("size-target").await?;
        source.accept_peer(&target)?;
        target.accept_peer(&source)?;
        let exact = text(&source, &target, &"Z".repeat(g::validation::MAX_TEXT_BYTES))?;
        let packet = entry(&source, &target, &exact)?;
        assert_compact_frame_admitted(&packet)?;
        let opened = target.client.open_routed(&packet, &target.config.device_id)?;
        assert_eq!(opened.body.as_slice(), exact);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn over_cap_seal_leaves_pair_session_byte_identical() -> TestResult {
    watchdog::within(async {
        let source = Fixture::new("over-cap-source").await?;
        let target = Fixture::new("over-cap-target").await?;
        source.accept_peer(&target)?;
        target.accept_peer(&source)?;
        entry(&source, &target, &text(&source, &target, "establish")?)?;
        let local = source.client.owned_device_identity()?;
        let remote = target.client.owned_device_identity()?;
        let before = source.client.persisted_pair_snapshot(&local, &remote)?;
        let mut exact = text(&source, &target, "oversize")?;
        prost::encoding::bytes::encode(500, &vec![0; g::outer::MAX_INNER_BYTES], &mut exact);
        assert!(exact.len() > g::outer::MAX_INNER_BYTES);
        let error = source.seal_inner_to(&target, &exact).err().ok_or("oversize accepted")?;
        assert!(
            matches!(error.downcast_ref::<SdkError>(), Some(SdkError::PayloadTooLarge)),
            "{error}"
        );
        assert_eq!(source.client.persisted_pair_snapshot(&local, &remote)?, before);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn device_pair_session_reuses_canonical_scope_and_rejects_replay_and_tampering() -> TestResult
{
    watchdog::within(async {
        let source = Fixture::new("pair-source").await?;
        let target = Fixture::new("pair-target").await?;
        source.accept_peer(&target)?;
        target.accept_peer(&source)?;
        let first = entry(&source, &target, &text(&source, &target, "one")?)?;
        let session = persist_opened(&target, &source, &first)?;
        assert!(target.client.open_routed(&first, &target.config.device_id).is_err());
        let exact = text(&source, &target, "two")?;
        let second = entry(&source, &target, &exact)?;
        let opened = target.client.open_routed(&second, &target.config.device_id)?;
        assert_eq!(ramflux_protocol::encode_base64url(&opened.group_id), session);
        assert_eq!(opened.body.as_slice(), exact);
        let mut tampered = second.clone();
        tampered.envelope.envelope_id = "different-envelope".into();
        assert!(target.client.open_routed(&tampered, &target.config.device_id).is_err());
        let mut tampered = second.clone();
        let mut payload = ramflux_protocol::decode_base64url(&tampered.envelope.encrypted_payload)?;
        *payload.last_mut().ok_or("empty payload")? ^= 1;
        tampered.envelope.encrypted_payload = ramflux_protocol::encode_base64url(payload);
        assert!(target.client.open_routed(&tampered, &target.config.device_id).is_err());
        assert_eq!(persist_opened(&target, &source, &second)?, session);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn device_pair_session_supports_reply_direction() -> TestResult {
    watchdog::within(async {
        let source = Fixture::new("reply-source").await?;
        let target = Fixture::new("reply-target").await?;
        source.accept_peer(&target)?;
        target.accept_peer(&source)?;
        let first = entry(&source, &target, &text(&source, &target, "hello")?)?;
        let session = persist_opened(&target, &source, &first)?;
        let exact = text(&target, &source, "reply body")?;
        let reply = entry(&target, &source, &exact)?;
        let opened = source.client.open_routed(&reply, &source.config.device_id)?;
        assert_eq!(ramflux_protocol::encode_base64url(&opened.group_id), session);
        assert_eq!(opened.body.as_slice(), exact);
        Ok(())
    })
    .await?
}
