// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! An unblock restores the consent a link had before its block and never creates consent.
use super::AccountDb;
use crate::{AccountDbKey, AccountIndex};
type TestResult = Result<(), Box<dyn std::error::Error>>;

fn account(
    label: &str,
) -> Result<(ramflux_test_support::TestPath, AccountIndex, AccountDb), Box<dyn std::error::Error>> {
    let root = ramflux_test_support::TestPath::new()?.child(format!(
        "consent-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()
    ));
    let index = AccountIndex::open(&root)?;
    index.create_account("a", "root")?;
    let db = AccountDb::open(&index, "a", &AccountDbKey::generate()?)?;
    Ok((root, index, db))
}

#[test]
fn unblocking_an_accepted_contact_restores_the_contact() -> TestResult {
    let (_root, _index, db) = account("accepted")?;
    db.establish_friend_link("link", "own", "peer")?;
    db.block_friend_link("link", 10)?;
    db.block_friend_link("link", 11)?;

    let link = db.unblock_friend_link("link", 12)?;

    assert_eq!(link.state, "accepted");
    assert!(!link.blocked);
    assert!(link.capability_revoked_at.is_none());
    Ok(())
}

#[test]
fn unblocking_a_blocked_stranger_request_grants_no_consent() -> TestResult {
    let (_root, _index, db) = account("stranger")?;
    db.record_pending_friend_link("link", "peer", "own", 10)?;
    db.block_friend_link("link", 11)?;

    let link = db.unblock_friend_link("link", 12)?;

    assert_eq!(link.state, "rejected");
    assert!(!link.blocked);
    assert!(db.friend_link_for_peer("peer")?.is_some_and(|link| link.state != "accepted"));
    Ok(())
}

#[test]
fn unblocking_a_link_that_is_not_blocked_keeps_its_state() -> TestResult {
    let (_root, _index, db) = account("not-blocked")?;
    db.record_pending_friend_link("link", "peer", "own", 10)?;
    db.reject_friend_link("link", 11)?;

    let link = db.unblock_friend_link("link", 12)?;

    assert_eq!(link.state, "rejected");
    Ok(())
}

#[test]
fn a_new_block_after_an_unblock_records_the_current_consent() -> TestResult {
    let (_root, _index, db) = account("reblock")?;
    db.record_pending_friend_link("link", "peer", "own", 10)?;
    db.block_friend_link("link", 11)?;
    db.unblock_friend_link("link", 12)?;
    db.establish_friend_link("other", "peer", "own")?;
    db.block_friend_link("other", 13)?;

    let restored = db.unblock_friend_link("other", 14)?;

    assert_eq!(restored.state, "accepted");
    assert_eq!(db.friend_link("link")?.state, "rejected");
    Ok(())
}

#[test]
fn unblocking_without_a_pre_block_record_grants_no_consent() -> TestResult {
    let (_root, _index, db) = account("no-record")?;
    db.establish_friend_link("link", "own", "peer")?;
    db.block_friend_link("link", 10)?;
    db.remove_actor_state("contact/pre-block-state/link")?;

    let link = db.unblock_friend_link("link", 11)?;

    assert_eq!(link.state, "rejected");
    assert!(!link.blocked);
    Ok(())
}

#[test]
fn unblocking_with_a_garbled_pre_block_record_grants_no_consent() -> TestResult {
    let (_root, _index, db) = account("garbled-record")?;
    db.establish_friend_link("link", "own", "peer")?;
    db.block_friend_link("link", 10)?;
    db.connection.execute(
        "UPDATE runtime_actor_state SET state_json=x'7b' WHERE state_kind='contact/pre-block-state/link'",
        [],
    )?;

    let link = db.unblock_friend_link("link", 11)?;

    assert_eq!(link.state, "rejected");
    Ok(())
}
