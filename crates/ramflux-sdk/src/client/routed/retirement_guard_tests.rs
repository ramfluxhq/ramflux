// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated bootstrap replay guard survives bounded tombstones and manual erasure.
use super::r5::{fresh, settle};
use super::review::pool;
use super::*;

#[tokio::test]
async fn receive_high_water_and_sender_sequence_survive_account_reopen() -> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        receive_high_water_and_sender_sequence_survive_account_reopen_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact admission exceeded its watchdog"))?
}

async fn receive_high_water_and_sender_sequence_survive_account_reopen_body() -> Result<(), SdkError>
{
    let mut alice = Fixture::native("alice", 41).await?;
    let mut bob = Fixture::native("bob", 61).await?;
    settle(&mut alice, &mut bob).await?;
    let held = fresh(&alice, &bob, "before-reopen-held")?;
    let later = fresh(&alice, &bob, "before-reopen-accepted")?;
    let mut engine = GatewaySessionEngine::with_test_transport(bob.config()?, Box::new(NoNetwork));
    bob.client.apply_routed_entry(&mut engine, &pool()?, &later).await?;
    for fixture in [&mut bob, &mut alice] {
        fixture.client.active_account_db = None;
        fixture.client.unlock_account(&fixture.id, b"native fixture data passphrase")?;
        let vault = fixture
            .native
            .as_ref()
            .ok_or_else(|| invalid("test: native reopen vault"))?
            .vault
            .clone();
        fixture.client.initialize_born_v3_branch(&fixture.id, vault).await?;
    }
    // An unreceived MLS message stays openable. Pair high-water no longer rejects it.
    bob.client.open_routed(&held, "bob")?;
    let next = fresh(&alice, &bob, "after-reopen")?;
    bob.client.apply_routed_entry(&mut engine, &pool()?, &next).await?;
    Ok(())
}
