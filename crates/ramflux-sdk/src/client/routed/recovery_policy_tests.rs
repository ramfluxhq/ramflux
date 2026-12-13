// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Reset budget, relationship lifecycle, manual-recovery and mixed-bootstrap regressions.
use super::r5::{fresh, settle};
use super::review::pool;
use super::*;

#[tokio::test]
async fn reset_attempts_never_exceed_ten_in_a_rolling_day() -> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        reset_attempts_never_exceed_ten_in_a_rolling_day_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact admission exceeded its watchdog"))?
}

async fn reset_attempts_never_exceed_ten_in_a_rolling_day_body() -> Result<(), SdkError> {
    let mut alice = Fixture::native("alice", 41).await?;
    let mut bob = Fixture::native("bob", 61).await?;
    settle(&mut alice, &mut bob).await?;
    let at = now_unix_timestamp();
    for n in 0..10 {
        assert!(bob.client.begin_pair_recovery(
            &bob.client.local_device_identity("bob")?,
            &bob.client.device_identity(&fixture_peer_reference(&bob.client, "alice")?)?,
            at + n * 301
        )?);
    }
    assert!(!bob.client.begin_pair_recovery(
        &bob.client.local_device_identity("bob")?,
        &bob.client.device_identity(&fixture_peer_reference(&bob.client, "alice")?)?,
        at + 3010
    )?);
    let events = bob.client.account_db()?.journal_after(0, 128)?;
    assert!(events.iter().any(|event| event.body["reason"] == "daily_budget"));
    assert!(bob.client.begin_pair_recovery(
        &bob.client.local_device_identity("bob")?,
        &bob.client.device_identity(&fixture_peer_reference(&bob.client, "alice")?)?,
        at + 86400
    )?);
    Ok(())
}

#[tokio::test]
async fn session_replacements_prune_nonsecret_flags_and_tombstones_to_the_archive_bound()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        session_replacements_prune_nonsecret_flags_and_tombstones_to_the_archive_bound_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact admission exceeded its watchdog"))?
}

async fn session_replacements_prune_nonsecret_flags_and_tombstones_to_the_archive_bound_body()
-> Result<(), SdkError> {
    let mut alice = Fixture::native("alice", 41).await?;
    let mut bob = Fixture::native("bob", 61).await?;
    settle(&mut alice, &mut bob).await?;
    let mut be = GatewaySessionEngine::with_test_transport(bob.config()?, Box::new(NoNetwork));
    for n in 0..40 {
        let next = fresh(&alice, &bob, &format!("bounded-{n}"))?;
        bob.client.apply_routed_entry(&mut be, &pool()?, &next).await?;
    }
    let db = bob.client.account_db()?;
    assert!(db.list_actor_states::<serde_json::Value>("dm-pair/retired/")?.len() <= 8);
    for kind in ["confirmed", "local", "settled", "reset"] {
        assert!(db.list_actor_states::<serde_json::Value>(&format!("dm-pair/{kind}/"))?.len() <= 9);
    }
    Ok(())
}
