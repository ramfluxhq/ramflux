// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Automatic restore/upgrade recovery regressions.
use super::r5::fresh;
use super::*;
pub(super) fn manifest(f: &Fixture) -> Result<crate::prekey::SdkDeviceManifestResponse, SdkError> {
    f.manifest()
}
#[tokio::test(flavor = "current_thread")]
async fn replay_watermarks_cannot_be_poisoned_by_another_principal_reusing_a_device_id()
-> Result<(), SdkError> {
    let alice = Fixture::native("alice", 41).await?;
    let bob = Fixture::native("bob", 61).await?;
    let entry = fresh(&alice, &bob, "scoped-watermark")?;
    let pair = RamfluxClient::pair_key(
        &bob.client.owned_device_identity()?,
        &alice.client.owned_device_identity()?,
    )?;
    bob.client
        .account_db()?
        .persist_actor_state(&format!("{pair}/bootstrap-high-water"), &9_007_199_254_740_991_u64)?;
    let opened = bob.client.open_routed(&entry, "bob")?;
    assert_eq!(
        RamfluxClient::decode_generated_inner(&opened.body)?.0.conversation_id,
        super::r5::native_outgoing(&alice, &bob, "scope")?.conversation_id
    );
    Ok(())
}
