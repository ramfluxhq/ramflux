// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Delivery-confirmed context, independent target retries and exact committed replay coverage.
use super::*;
#[path = "retry.rs"]
mod retry;
use crate::client::surface::{ControlKind, SurfaceControl};

fn due(client: &RamfluxClient) -> Result<(), SdkError> {
    let db = client.account_db()?;
    for key in db.actor_state_key_page("own-device/send/", 256)? {
        let mut work: Value = db
            .load_actor_state(&key)?
            .ok_or_else(|| SdkError::LocalBus("copy work disappeared".into()))?;
        work["next_at"] = json!(0);
        if let Some(targets) = work["targets"].as_array_mut() {
            for target in targets {
                target["next_at"] = json!(0);
            }
        }
        db.persist_actor_state(&key, &work)?;
    }
    Ok(())
}

fn addressed_device(envelope: &ramflux_protocol::Envelope) -> Option<String> {
    ramflux_protocol::parse_qualified_device_id(&envelope.target_delivery_id)
        .ok()
        .flatten()
        .map(|(_, device)| device)
}

fn context(bytes: &[u8]) -> Result<SurfaceControl, SdkError> {
    SurfaceControl::decode(bytes)?.ok_or_else(|| SdkError::LocalBus("typed Surface missing".into()))
}

#[tokio::test]
async fn context_marker_requires_confirmation_and_failure_restores_context() -> TestResult {
    let root = runtime_tests::root("context-confirmation");
    let mut source = crate::client::native_test_support::Fixture::blocking_with_principal_at(
        ramflux_test_support::TestPath::new()?,
        "sender",
        "device-sender",
        "sender",
    )?
    .into_bus();
    let (mut sibling, config, receiver, directory) = sibling_fixture(&root, &mut source).await?;
    let create = super::super::dm_tests::create_carrier(&source.client)?;
    assert!(source.client.queue_surface_own_copy(&create, None)?);
    let db = source.client.account_db()?;
    assert_eq!(db.actor_state_usage("surface/own_context_announced/")?.0, 0);
    assert_eq!(db.actor_state_usage("own-device/context-delivered/")?.0, 0);
    let mut failed = super::super::fixture::RecordingGateway::new(Arc::default());
    failed.fail_own_ack = true;
    let own = Arc::clone(&failed.own);
    source.install_test_session(GatewaySessionEngine::with_test_transport(
        config.clone(),
        Box::new(failed),
    ));
    assert_eq!(crate::bus::own_device_copy::flush(&mut source).await?, 0);
    assert_eq!(
        source.client.account_db()?.actor_state_usage("own-device/context-delivered/")?.0,
        0
    );
    let first = own.lock().unwrap_or_else(std::sync::PoisonError::into_inner)[0].clone();
    assert!(
        crate::client::native_test_support::bus::receive_copy(
            &mut sibling.client,
            &receiver,
            &entry(first, 1)
        )
        .await?
    );
    due(&source.client)?;
    let mut healthy = super::super::fixture::RecordingGateway::new(Arc::default());
    healthy.own = own;
    source.install_test_session(GatewaySessionEngine::with_test_transport(
        config.clone(),
        Box::new(healthy),
    ));
    assert_eq!(crate::bus::own_device_copy::flush(&mut source).await?, 1);
    assert_eq!(
        source.client.account_db()?.actor_state_usage("own-device/context-delivered/")?.0,
        1
    );

    // A confirmed context is reusable, but a failed subsequent fanout invalidates its marker.
    assert_eq!(send(&mut source, &create).await?["delivery_state"], "submitted");
    let next = append(&source.client, &create, 2)?;
    let mut failed = super::super::fixture::RecordingGateway::new(Arc::default());
    failed.fail_own_ack = true;
    source
        .install_test_session(GatewaySessionEngine::with_test_transport(config, Box::new(failed)));
    assert_eq!(send(&mut source, &next).await?["own_device_copy_state"], "pending");
    assert_eq!(
        source.client.account_db()?.actor_state_usage("own-device/context-delivered/")?.0,
        0
    );
    let key = source.client.account_db()?.actor_state_key_page("own-device/send/", 1)?.remove(0);
    let pending: Value = source.client.account_db()?.load_actor_state(&key)?.ok_or("pending")?;
    assert_eq!(pending["context_delivery"]["included"], false);
    directory.abort();
    drop(sibling);
    drop(source);
    Ok(())
}

#[tokio::test]
async fn confirmed_context_is_scoped_to_the_prepared_active_target_set() -> TestResult {
    let root = runtime_tests::root("context-target-set");
    let mut source = crate::client::native_test_support::Fixture::blocking_with_principal_at(
        ramflux_test_support::TestPath::new()?,
        "sender",
        "device-sender",
        "sender",
    )?
    .into_bus();
    let (sibling, _, _, directory) = sibling_fixture(&root, &mut source).await?;
    let carrier = super::super::dm_tests::create_carrier(&source.client)?;
    let body = source.client.surface_control_packet(&carrier, ControlKind::Own, None)?.bytes()?;
    let targets = vec!["active-sibling".to_owned()];
    let (first, delivery) = source.client.prepare_own_surface_context(&body, &targets)?;
    assert!(context(&first)?.context.is_some());
    let delivery = delivery.ok_or("context delivery")?;
    assert!(
        context(&source.client.prepare_own_surface_context(&body, &targets)?.0)?.context.is_some()
    );
    source.client.finish_own_surface_context(&delivery, true)?;
    assert!(
        context(&source.client.prepare_own_surface_context(&body, &targets)?.0)?.context.is_none()
    );
    let changed = vec!["active-sibling".into(), "new-sibling".into()];
    assert!(
        context(&source.client.prepare_own_surface_context(&body, &changed)?.0)?.context.is_some()
    );
    source.client.finish_own_surface_context(&delivery, false)?;
    assert!(
        context(&source.client.prepare_own_surface_context(&body, &targets)?.0)?.context.is_some()
    );
    directory.abort();
    drop(sibling);
    drop(source);
    Ok(())
}

#[tokio::test]
async fn a_dead_prepared_target_is_parked_while_a_live_sibling_gets_the_next_copy() -> TestResult {
    let root = runtime_tests::root("own-target-parking");
    let mut source = crate::client::native_test_support::Fixture::blocking_with_principal_at(
        ramflux_test_support::TestPath::new()?,
        "sender",
        "device-sender",
        "sender",
    )?
    .into_bus();
    let (mut sibling, config, receiver, directory) = sibling_fixture(&root, &mut source).await?;
    let create = super::super::dm_tests::create_carrier(&source.client)?;
    let mut failed = super::super::fixture::RecordingGateway::new(Arc::default());
    failed.fail_own_ack = true;
    source.install_test_session(GatewaySessionEngine::with_test_transport(
        config.clone(),
        Box::new(failed),
    ));
    assert_eq!(send(&mut source, &create).await?["own_device_copy_state"], "pending");
    let key = source.client.account_db()?.actor_state_key_page("own-device/send/", 1)?.remove(0);
    let mut work: Value = source.client.account_db()?.load_actor_state(&key)?.ok_or("prepared")?;
    // Model a target revoked after preparation. The healthy copy remains real ciphertext.
    let generated = work["generated"].as_array_mut().ok_or("generated")?;
    let mut dead = generated.first().cloned().ok_or("generated copy")?;
    let (anchor, _) = ramflux_protocol::parse_qualified_device_id(
        dead["envelope"]["target_delivery_id"].as_str().ok_or("target")?,
    )?
    .ok_or("qualified target")?;
    dead["device"] = json!("dead-sibling");
    dead["envelope"]["target_delivery_id"] =
        json!(ramflux_protocol::qualified_device_id(&anchor, "dead-sibling")?);
    generated.push(dead);
    work["targets"] = json!([]);
    work["next_at"] = json!(0);
    source.client.account_db()?.persist_actor_state(&key, &work)?;
    let mut partial = super::super::fixture::RecordingGateway::new(Arc::default());
    partial.fail_own_target = Some("dead-sibling".into());
    let own = Arc::clone(&partial.own);
    source
        .install_test_session(GatewaySessionEngine::with_test_transport(config, Box::new(partial)));
    let attempted_at = now_unix_timestamp();
    assert_eq!(crate::bus::own_device_copy::flush(&mut source).await?, 0);
    let mut parked: Value = source.client.account_db()?.load_actor_state(&key)?.ok_or("parked")?;
    for target in parked["targets"].as_array_mut().ok_or("targets")? {
        if target["device"] == "dead-sibling" {
            assert!(target["next_at"].as_i64().is_some_and(|at| at > attempted_at));
            target["next_at"] = json!(now_unix_timestamp() + 60);
        }
    }
    source.client.account_db()?.persist_actor_state(&key, &parked)?;
    let next = append(&source.client, &create, 2)?;
    assert_eq!(send(&mut source, &next).await?["own_device_copy_state"], "submitted");
    // Every sibling target is its own submission: split the captures by addressed device.
    let (live, dead): (Vec<_>, Vec<_>) = own
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .into_iter()
        .partition(|envelope| addressed_device(envelope).as_deref() == Some("device-sibling"));
    assert_eq!(live.len(), 2, "the live sibling gets the first copy and the next copy");
    assert_eq!(dead.len(), 1, "backed-off target must not be retried while the later copy runs");
    for (index, envelope) in live.into_iter().enumerate() {
        assert!(
            crate::client::native_test_support::bus::receive_copy(
                &mut sibling.client,
                &receiver,
                &entry(envelope, index as u64 + 1)
            )
            .await?
        );
    }
    assert_eq!(sibling.client.surface_get("surface", 0, None)?["version"], 2);
    let parked: Value = source.client.account_db()?.load_actor_state(&key)?.ok_or("parked")?;
    let targets = parked["targets"].as_array().ok_or("targets")?;
    assert!(
        targets
            .iter()
            .any(|target| target["device"] == "device-sibling" && target["acknowledged"] == true)
    );
    assert!(targets.iter().any(|target| target["device"] == "dead-sibling"
        && target["acknowledged"] == false
        && target["next_at"].as_i64().is_some_and(|at| at > attempted_at)));
    // The failed target was never delivered: the gateway nacked it, so the sibling holds only
    // the live copies and the dead target carries no ACK.
    assert_eq!(
        targets.iter().filter(|target| target["acknowledged"] == true).count(),
        1,
        "only the live sibling is acknowledged"
    );
    retry::exhaust_parked_target(&mut source, &key, &own).await?;
    directory.abort();
    drop(sibling);
    drop(source);
    Ok(())
}

#[tokio::test]
async fn a_slow_failure_parks_the_target_from_completion_instead_of_attempt_start() -> TestResult {
    let root = runtime_tests::root("own-copy-slow-failure");
    let mut source = crate::client::native_test_support::Fixture::blocking_with_principal_at(
        ramflux_test_support::TestPath::new()?,
        "sender",
        "device-sender",
        "sender",
    )?
    .into_bus();
    let (sibling, config, _, directory) = sibling_fixture(&root, &mut source).await?;
    let mut gateway = super::super::fixture::RecordingGateway::new(Arc::default());
    gateway.fail_own_ack = true;
    gateway.own_delay = Duration::from_secs(3);
    let completed = Arc::clone(&gateway.own_completed_at);
    source
        .install_test_session(GatewaySessionEngine::with_test_transport(config, Box::new(gateway)));
    let create = super::super::dm_tests::create_carrier(&source.client)?;
    assert_eq!(send(&mut source, &create).await?["own_device_copy_state"], "pending");
    let completed_at = completed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .ok_or("RPC completion")?;
    let db = source.client.account_db()?;
    let key = db.actor_state_key_page("own-device/send/", 1)?.remove(0);
    let work: Value = db.load_actor_state(&key)?.ok_or("pending copy")?;
    for target in work["targets"].as_array().ok_or("targets")? {
        assert_eq!(target["attempts"], 1);
        let next = target["next_at"].as_i64().ok_or("next_at")?;
        assert!(
            next >= completed_at + 2,
            "backoff elapsed during I/O: next={next}, completed={completed_at}"
        );
    }
    directory.abort();
    drop(sibling);
    drop(source);
    Ok(())
}
