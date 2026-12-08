// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Journal bounds hold from local maintenance alone, and a check that is not due writes nothing.
use super::{WhenNotDue, retention_at};
use ramflux_storage::{AccountDb, AccountDbKey, AccountIndex};
use serde_json::json;
use std::time::{Duration, Instant};

const AGE: i64 = 604_800;

fn wal_bytes(db: &AccountDb) -> u64 {
    let mut wal = db.path.clone().into_os_string();
    wal.push("-wal");
    std::fs::metadata(wal).map_or(0, |metadata| metadata.len())
}

fn retained(db: &AccountDb, seq: u64) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(db.journal_after(seq.saturating_sub(1), 1)?.first().is_some_and(|event| event.seq == seq))
}

#[test]
fn maintenance_check_runs_the_age_bound_without_publication_and_skips_writes_when_not_due()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let index = AccountIndex::open(root.path())?;
    index.create_account("idle", &ramflux_protocol::encode_base64url([1; 32]))?;
    let db = AccountDb::open(&index, "idle", &AccountDbKey::generate()?)?;
    let at = 1_000_000;
    let old = db.append_journal("retention-test/old", "test.event", &json!({}), at, None)?;
    let start = Instant::now();
    // The first check for a database file is due; the event is still young.
    assert!(retention_at(&db, start, at + 10, WhenNotDue::Nothing)?);
    assert!(retained(&db, old.seq)?);

    // Nothing grew and the hour has not passed: no pass, no write, even though the event is
    // now past the age bound.
    let late = at + AGE + 1;
    let wal = wal_bytes(&db);
    let bounds = db.journal_bounds()?;
    assert!(!retention_at(&db, start + Duration::from_secs(60), late, WhenNotDue::Nothing)?);
    assert_eq!(wal_bytes(&db), wal);
    assert_eq!(db.journal_bounds()?, bounds);
    assert!(retained(&db, old.seq)?);

    // An hour later, with no publication and no growth, the check prunes the aged event.
    assert!(retention_at(&db, start + Duration::from_secs(3601), late, WhenNotDue::Nothing)?);
    assert!(!retained(&db, old.seq)?);
    assert!(db.journal_bounds()?.pruned_through >= old.seq);

    // Growth below the batch threshold waits for the 30 s interval.
    let young = db.append_journal("retention-test/young", "test.event", &json!({}), late, None)?;
    assert!(!retention_at(&db, start + Duration::from_secs(3610), late, WhenNotDue::Nothing)?);
    assert!(retention_at(&db, start + Duration::from_secs(3632), late, WhenNotDue::Nothing)?);
    assert!(retained(&db, young.seq)?);
    Ok(())
}
