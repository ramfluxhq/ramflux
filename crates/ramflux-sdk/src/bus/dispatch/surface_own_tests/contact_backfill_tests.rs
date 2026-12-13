// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Slow peer directory fetches survive cancellation budgets and parked contacts reach siblings.
use super::*;

#[tokio::test]
async fn slow_contact_manifest_persists_and_is_delivered_to_sibling() -> TestResult {
    Box::pin(slow_contact(false)).await
}

#[tokio::test]
async fn parked_contact_is_retried_after_schedule_and_delivered_from_slow_gateway() -> TestResult {
    Box::pin(slow_contact(true)).await
}

fn assert_block_sync_queued(queued: &[serde_json::Value]) {
    assert_eq!(queued.len(), 1);
    assert!(
        queued[0]["intent"]["conversation"]
            .as_str()
            .is_some_and(|id| id.starts_with("block-sync:"))
    );
}

async fn slow_contact(park: bool) -> TestResult {
    let root = runtime_tests::root(if park { "parked-slow-contact" } else { "slow-contact" });
    let mut source = crate::client::native_test_support::Fixture::blocking_with_principal_at(
        ramflux_test_support::TestPath::new()?,
        "sender",
        "device-sender",
        "sender",
    )?
    .into_bus();
    let (mut sibling, config, receiver, directory, peer) =
        sibling_fixture_with_peer(&root, &mut source, false).await?;
    let peer_identity = peer.client.owned_device_identity()?;
    let manifest: crate::prekey::SdkDeviceManifestResponse = source
        .client
        .account_db()?
        .load_actor_state(&format!("identity/manifest-root/{}", peer_identity.root_commitment()))?
        .ok_or("fixture manifest")?;
    let peer_root = &manifest.principal_commitment;
    let key = format!("identity/manifest-root/{peer_root}");
    source.client.account_db()?.remove_actor_state(&key)?;
    sibling.client.account_db()?.remove_actor_state(&key)?;
    let now = now_unix_timestamp();
    source.client.account_db()?.persist_actor_state("own-contact/last-refresh", &now)?;
    let (slow_config, server) = crate::bus::own_contact_backfill::tests::slow_directory(
        &root,
        config.clone(),
        manifest.clone(),
    )
    .await?;
    source.engine = None;
    source.gateway_config = slow_config;
    assert_eq!(crate::bus::own_contact_backfill::drive(&source).await?, 0);
    assert_eq!(crate::bus::own_contact_backfill::drive(&source).await?, 0);
    if park {
        // Setup can cross a clock tick: use the deadline persisted by the scheduler.
        let progress: serde_json::Value = source
            .client
            .account_db()?
            .load_actor_state("own-contact/backfill")?
            .ok_or("progress")?;
        let retry_start =
            progress["missing"]["next_at"].as_i64().ok_or("missing manifest retry deadline")?;
        // Consume the normal five exponentially spaced attempts without publishing a manifest.
        for offset in [0, 5, 15, 35, 75] {
            let at = retry_start + offset;
            assert_eq!(source.client.claim_contact_backfill_refresh(at - 1)?, None);
            assert_eq!(source.client.claim_contact_backfill_refresh(at)?, Some(peer_root.clone()));
        }
        assert_eq!(crate::bus::own_contact_backfill::drive(&source).await?, 0);
        assert_eq!(source.client.account_db()?.actor_state_usage("own-contact/parked/")?.0, 1);
        assert_eq!(crate::bus::own_contact_backfill::drive(&source).await?, 0);
        assert_block_sync_queued(
            &source.client.account_db()?.list_actor_states("own-device/send/")?,
        );
        // Advance the durable retry deadline, without changing roster or directory state.
        let mut progress: serde_json::Value = source
            .client
            .account_db()?
            .load_actor_state("own-contact/backfill")?
            .ok_or("progress")?;
        progress["retry_at"] = serde_json::json!(now - 1);
        source.client.account_db()?.persist_actor_state("own-contact/backfill", &progress)?;
        assert_eq!(crate::bus::own_contact_backfill::drive(&source).await?, 0);
        assert_eq!(crate::bus::own_contact_backfill::drive(&source).await?, 0);
    }
    let result = crate::bus::own_contact_backfill::drive(&source).await;
    if result.is_err() {
        server.abort();
    }
    assert_eq!(result?, 1);
    // A fast fixture can supply the same manifest; require this slow server to have served it.
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    let persisted: crate::prekey::SdkDeviceManifestResponse =
        source.client.account_db()?.load_actor_state(&key)?.ok_or("slow manifest missing")?;
    assert_eq!(persisted.principal_commitment, *peer_root);
    assert_eq!(source.client.account_db()?.actor_state_usage("own-contact/parked/")?.0, 0);
    let gateway = fresh_sibling_gateway(&source.client, &sibling.client)?;
    let own = Arc::clone(&gateway.own);
    source
        .install_test_session(GatewaySessionEngine::with_test_transport(config, Box::new(gateway)));
    assert_eq!(crate::bus::own_device_copy::flush(&mut source).await?, 2);
    let packet = super::last_recorded_copy(&own)?;
    assert!(
        crate::client::native_test_support::bus::receive_copy(
            &mut sibling.client,
            &receiver,
            &entry(packet, 1)
        )
        .await?
    );
    assert_eq!(sibling.client.account_db()?.friend_link("surface-peer")?.state, "accepted");
    assert!(sibling.client.account_db()?.actor_state_exists(&key)?);
    directory.abort();
    drop((source, sibling, peer));
    std::fs::remove_dir_all(root)?;
    Ok(())
}
