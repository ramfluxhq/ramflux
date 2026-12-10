// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated live outgoing copies preserve source identity without explicit history sync.
use super::*;
use crate::bus::runtime_tests;
use std::sync::Arc;
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn same_root_ordinary_dm_refuses_before_submission_or_projection() -> TestResult {
    let root = runtime_tests::root("own-original-pair");
    let mut source = crate::client::native_test_support::Fixture::blocking_with_principal_at(
        ramflux_test_support::TestPath::new()?,
        "sender",
        "device-sender",
        "sender",
    )?
    .into_bus();
    let (sibling, config, _receiver, directory) =
        super::own_tests::sibling_fixture(&root, &mut source).await?;
    let captured = Arc::default();
    let gateway = super::fixture::RecordingGateway::new(Arc::clone(&captured));
    let own = Arc::clone(&gateway.own);
    let mut engine = GatewaySessionEngine::with_test_transport(config, Box::new(gateway));
    let result = source
        .client
        .send_plaintext_direct_message_via_gateway(
            &mut engine,
            GatewayDirectMessage {
                conversation_id: "self-thread".into(),
                message_id: "self-message".into(),
                envelope_id: "self-envelope".into(),
                source_principal_id: "sender".into(),
                sender_id: "device-sender".into(),
                recipient_device_id: Some("device-sibling".into()),
                recipient_principal_commitment: Some(source.principal_commitment.clone()),
                target_delivery_id: sibling.client.owned_device_identity()?.storage_key().into(),
                encrypted_body: Vec::new(),
                created_at: now_unix_timestamp(),
                ttl: 300,
            },
            b"self pair text",
        )
        .await;
    let error = result.err().ok_or("ordinary same-root DM must refuse")?;
    assert!(
        error.to_string().contains("invalid ordinary DM root pair"),
        "same-root traffic requires OwnMessageCopy: {error}"
    );
    assert!(captured.lock().map_err(|_| "captured")?.is_empty());
    assert!(own.lock().map_err(|_| "own packets")?.is_empty());
    assert_eq!(source.client.direct_messages("self-thread")?.len(), 0);
    assert_eq!(sibling.client.direct_messages("self-thread")?.len(), 0);
    directory.abort();
    Ok(())
}
