// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! New-device restriction ordering, retry cursor and bounded history export regressions.
use super::*;
type TestResult = Result<(), Box<dyn std::error::Error>>;
use crate::client::native_test_support::Fixture;
#[tokio::test(flavor = "current_thread")]
async fn removed_and_blocked_contacts_arrive_before_acceptances_and_cannot_be_resurrected()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut own_fixture = Fixture::named("bob", "bob", "primary").await?;
        let sibling_fixture = own_fixture.enroll_sibling("sibling", "second").await?;
        let peer_fixture = Fixture::named("alice", "alice", "shared").await?;
        let own = &own_fixture.client;
        let sibling = &sibling_fixture.client;
        let manifest = peer_fixture.manifest.clone();
        let own_root = own.owned_device_identity()?.root_commitment().to_owned();
        own.persist_identity_directory(&manifest)?;
        for (id, mode) in
            [("a-accepted", "accepted"), ("z-removed", "removed"), ("zz-blocked", "blocked")]
        {
            own.establish_friend_link(id, &own_root, &manifest.principal_commitment)?;
            if mode == "removed" {
                own.remove_friend_link(id, "own_devices")?;
            } else if mode == "blocked" {
                own.block_friend_link(id)?;
            }
        }
        for n in 0..16 {
            own.establish_friend_link(
                &format!("early-accepted-{n:02}"),
                &own_root,
                &manifest.principal_commitment,
            )?;
        }
        // A completed r8 acceptance-only cursor must restart to propagate restrictions after upgrade.
        own.account_db()?.persist_actor_state(
            "own-contact/backfill",
            &serde_json::json!({"epoch":2,"cursor":"zzz","complete":true}),
        )?;
        assert_eq!(own.stage_contact_backfill_batch()?, 2);
        assert_eq!(own.stage_contact_backfill_batch()?, 4);
        let work = own.account_db()?.list_actor_states::<serde_json::Value>("own-device/send/")?;
        // block-decision sync also queues one full-set broadcast. Contact order is the assertion.
        let mut staged = work
            .iter()
            .filter(|job| {
                !job["intent"]["conversation"]
                    .as_str()
                    .is_some_and(|conversation| conversation.starts_with("block-sync:"))
            })
            .map(|job| {
                Ok((
                    job["intent"]["sequence"].as_u64().ok_or("seq")?,
                    ramflux_protocol::decode_base64url(
                        job["intent"]["body"].as_str().ok_or("body")?,
                    )?,
                ))
            })
            .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
        staged.sort_by_key(|(seq, _)| *seq);
        assert_eq!(staged.len(), 6);
        assert!(is_tombstone_packet(&staged[0].1));
        assert!(is_tombstone_packet(&staged[1].1));
        assert!(!is_tombstone_packet(&staged[2].1));
        let history = own.own_history_contacts()?;
        assert!(is_tombstone_packet(&ramflux_protocol::decode_base64url(&history[0])?));
        for packet in &history {
            sibling.receive_own_contact(&ramflux_protocol::decode_base64url(packet)?)?;
        }
        assert_eq!(sibling.account_db()?.friend_link("z-removed")?.state, "removed");
        assert!(sibling.account_db()?.friend_link("zz-blocked")?.blocked);
        // A delayed old acceptance for the removed relationship cannot undo a learned restriction.
        let mut link = own.account_db()?.friend_link("z-removed")?;
        link.state = "accepted".into();
        link.capability_revoked_at = None;
        link.remove_scope = None;
        let delayed = Contact { manifest, link }.bytes()?;
        sibling.receive_own_contact(&delayed)?;
        assert_eq!(sibling.account_db()?.friend_link("z-removed")?.state, "removed");
        Ok(())
    })
    .await?
}
#[tokio::test(flavor = "current_thread")]
async fn missing_peer_manifest_leaves_cursor_retryable_until_authority_arrives() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut own_fixture = Fixture::named("bob", "bob", "primary").await?;
        let _sibling_fixture = own_fixture.enroll_sibling("sibling", "second").await?;
        let peer_fixture = Fixture::named("alice", "alice", "shared").await?;
        let own = &own_fixture.client;
        let manifest = peer_fixture.manifest.clone();
        own.establish_friend_link(
            "missing",
            own.owned_device_identity()?.root_commitment(),
            &manifest.principal_commitment,
        )?;
        assert_eq!(own.stage_contact_backfill_batch()?, 0);
        assert_eq!(own.stage_contact_backfill_batch()?, 0);
        let before = own
            .account_db()?
            .load_actor_state::<Backfill>("own-contact/backfill")?
            .ok_or("progress")?;
        assert_eq!(before.cursor, "");
        assert!(!before.complete);
        assert_eq!(
            own.pending_contact_backfill_root()?,
            Some(manifest.principal_commitment.clone())
        );
        own.persist_identity_directory(&manifest)?;
        assert_eq!(own.stage_contact_backfill_batch()?, 1);
        assert_eq!(own.stage_contact_backfill_batch()?, 0);
        let contact_jobs = own
            .account_db()?
            .list_actor_states::<serde_json::Value>("own-device/send/")?
            .into_iter()
            .filter(|job| job["intent"]["conversation"] == "own-contact")
            .count();
        assert_eq!(contact_jobs, 1, "contact backfill must stage exactly one contact job");
        Ok(())
    })
    .await?
}
#[tokio::test(flavor = "current_thread")]
async fn every_restricted_contact_is_restored_across_authenticated_authority_pages() -> TestResult {
    use crate::client::native_test_support::Fixture;
    const CONTACTS: u32 = 1100;
    let mut source = Fixture::with_device("restricted-contacts-source", "source").await?;
    let target = source.enroll_sibling("restricted-contacts-target", "target").await?;
    let root = source.client.own_account_anchor()?;
    for n in 0..CONTACTS {
        let id = format!("link-{n:04}");
        source.client.account_db()?.establish_friend_link(
            &id,
            &root,
            &ramflux_protocol::hash_base64url("backup-peer", &n.to_be_bytes()),
        )?;
        source.client.account_db()?.block_friend_link(&id, 1_800_000_000)?;
    }
    let packets = source.client.own_history_contacts()?;
    assert_eq!(packets.len(), usize::try_from(CONTACTS)?, "every restriction must be exported");
    for packet in &packets {
        let body = ramflux_protocol::decode_base64url(packet)?;
        let outcome = target.client.receive_own_contact_outcome(&body)?;
        assert!(matches!(outcome, OwnContactReceiveOutcome::TombstoneApplied), "{outcome:?}");
    }
    let links = target.client.account_db()?.friend_links()?;
    assert_eq!(links.len(), usize::try_from(CONTACTS)?);
    assert!(links.iter().all(|link| link.blocked));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unreachable_contact_manifest_is_throttled_then_parked_without_blocking_later_links()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut own_fixture = Fixture::named("bob", "bob", "primary").await?;
        let _sibling_fixture = own_fixture.enroll_sibling("sibling", "second").await?;
        let peer_fixture = Fixture::named("alice", "alice", "shared").await?;
        let own = &own_fixture.client;
        let manifest = peer_fixture.manifest.clone();
        own.persist_identity_directory(&manifest)?;
        own.establish_friend_link(
            "a-unavailable",
            own.owned_device_identity()?.root_commitment(),
            "unavailable-root",
        )?;
        own.establish_friend_link(
            "z-deliverable",
            own.owned_device_identity()?.root_commitment(),
            &manifest.principal_commitment,
        )?;
        own.stage_contact_backfill_batch_at(100)?;
        own.stage_contact_backfill_batch_at(100)?;
        for (at, next) in [(100, 105), (105, 115), (115, 135), (135, 175), (175, 255)] {
            assert_eq!(own.claim_contact_backfill_refresh(at)?, Some("unavailable-root".into()));
            assert_eq!(own.claim_contact_backfill_refresh(at)?, None);
            assert_eq!(own.claim_contact_backfill_refresh(next - 1)?, None);
        }
        assert_eq!(own.stage_contact_backfill_batch_at(175)?, 1);
        assert_eq!(own.claim_contact_backfill_refresh(999)?, None);
        let parked =
            own.account_db()?.list_actor_states::<serde_json::Value>("own-contact/parked/")?;
        assert_eq!(parked.len(), 1);
        assert_eq!(parked[0]["reason"], "manifest_retry_exhausted");
        assert_eq!(parked[0]["attempts"], 5);
        let contact_jobs = own
            .account_db()?
            .list_actor_states::<serde_json::Value>("own-device/send/")?
            .into_iter()
            .filter(|job| job["intent"]["conversation"] == "own-contact")
            .count();
        assert_eq!(contact_jobs, 1, "contact backfill must stage exactly one contact job");
        Ok(())
    })
    .await?
}
