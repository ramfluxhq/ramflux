// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account write-entry regression tests for SQLite writer-lock acquisition.

use super::AccountDb;
use crate::{AccountDbKey, AccountIndex, StorageError};
use std::path::Path;
use std::sync::mpsc::SyncSender;

fn second_writer(root: &Path) -> Result<AccountDb, StorageError> {
    let index = AccountIndex::open(root)?;
    AccountDb::open(&index, "acct", &AccountDbKey::derive("acct", b"storage-test-secret"))
}

fn hold_writer(
    db: AccountDb,
    ready: SyncSender<()>,
) -> std::thread::JoinHandle<Result<(), StorageError>> {
    std::thread::spawn(move || {
        let transaction = db.connection.immediate_transaction()?;
        ready.send(()).map_err(|_| StorageError::AuthorizationRejected)?;
        std::thread::sleep(std::time::Duration::from_millis(250));
        transaction.commit()?;
        Ok(())
    })
}

#[test]
fn surface_transaction_waits_for_a_competing_writer_before_reading() -> Result<(), StorageError> {
    let (root, contender) = crate::tests::test_db("surface-immediate-writer")?;
    let holder = second_writer(&root)?;
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let worker = hold_writer(holder, ready_tx);
    ready_rx.recv().map_err(|_| StorageError::AuthorizationRejected)?;

    contender.surface_transaction(|| {
        let _: i64 = contender.connection.query_row(
            "SELECT count(*) FROM runtime_actor_state",
            [],
            |row| row.get(0),
        )?;
        contender.connection.execute(
            "INSERT INTO runtime_actor_state(state_kind,state_json) VALUES('surface/test','{}')",
            [],
        )?;
        Ok::<(), StorageError>(())
    })?;

    worker.join().map_err(|_| StorageError::AuthorizationRejected)??;
    drop(contender);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn contact_consent_waits_for_a_competing_writer_before_reading() -> Result<(), StorageError> {
    let (root, contender) = crate::tests::test_db("contact-consent-immediate-writer")?;
    contender.fence_contact_request("contact-root", "declined", 100)?;
    let holder = second_writer(&root)?;
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let worker = hold_writer(holder, ready_tx);
    ready_rx.recv().map_err(|_| StorageError::AuthorizationRejected)?;

    contender.clear_contact_request_fence("contact-root", Some("declined"))?;
    assert_eq!(contender.retained_contact_request_fence("contact-root")?, None);

    worker.join().map_err(|_| StorageError::AuthorizationRejected)??;
    drop(contender);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn backup_reader_nested_snapshot_keeps_outer_snapshot_pinned() -> Result<(), StorageError> {
    let (root, writer) = crate::tests::test_db("backup-reader-nesting")?;
    let reader = writer.open_backup_reader()?;
    assert!(reader.is_query_only()?);
    assert!(!reader.connection.is_autocommit()?);
    reader.read_snapshot(|| {
        let _: i64 =
            reader
                .connection
                .query_row("SELECT count(*) FROM runtime_actor_state", [], |row| row.get(0))?;
        Ok::<(), StorageError>(())
    })?;
    assert!(!reader.connection.is_autocommit()?);
    assert!(reader.write_transaction(|| Ok::<(), StorageError>(())).is_err());
    drop(reader);
    drop(writer);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn journal_observer_fires_only_after_committed_journal_inserts() -> Result<(), StorageError> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let (root, db) = crate::tests::test_db("journal-observer")?;
    let notifications = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&notifications);
    db.set_journal_observer(Some(Arc::new(move || {
        observed.fetch_add(1, Ordering::AcqRel);
    })));

    // Non-journal writes do not wake journal subscribers.
    db.write_transaction(|| {
        db.connection.execute(
            "INSERT INTO runtime_actor_state(state_kind,state_json) VALUES('obs/non-journal','{}')",
            [],
        )?;
        Ok::<(), StorageError>(())
    })?;
    assert_eq!(notifications.load(Ordering::Acquire), 0);

    // Rolled-back transactions never fire the observer.
    let rolled_back: Result<(), StorageError> = db.write_transaction(|| {
        db.insert_journal("obs:rollback", "message.created", &serde_json::json!({}), 10, None)?;
        Err(StorageError::AuthorizationRejected)
    });
    assert!(rolled_back.is_err());
    assert_eq!(notifications.load(Ordering::Acquire), 0);

    // Committed journal inserts fire once per committed transaction.
    db.append_journal("obs:commit-1", "message.created", &serde_json::json!({}), 11, None)?;
    assert_eq!(notifications.load(Ordering::Acquire), 1);

    // Idempotent duplicate source_key inserts no new row and does not fire.
    db.append_journal("obs:commit-1", "message.created", &serde_json::json!({}), 12, None)?;
    assert_eq!(notifications.load(Ordering::Acquire), 1);

    // Clearing the observer stops notifications.
    db.set_journal_observer(None);
    db.append_journal("obs:commit-2", "message.created", &serde_json::json!({}), 13, None)?;
    assert_eq!(notifications.load(Ordering::Acquire), 1);

    drop(db);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn journal_observer_defers_nested_savepoints_until_outer_commit() -> Result<(), StorageError> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let (root, db) = crate::tests::test_db("journal-observer-nested")?;
    let notifications = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&notifications);
    db.set_journal_observer(Some(Arc::new(move || {
        observed.fetch_add(1, Ordering::AcqRel);
    })));

    // 1. Nested journal write + subsequent non-journal savepoint defer wakeup to outer commit.
    db.write_transaction(|| {
        db.write_transaction(|| {
            db.insert_journal(
                "obs:nested-1",
                "account.networking.changed",
                &serde_json::json!({}),
                20,
                None,
            )?;
            Ok::<(), StorageError>(())
        })?;
        assert_eq!(
            notifications.load(Ordering::Acquire),
            0,
            "nested journal savepoint must not fire observer before outer WAL commit",
        );

        db.write_transaction(|| {
            db.connection.execute(
                "INSERT INTO runtime_actor_state(state_kind,state_json) VALUES('obs/nested-non-journal','{}')",
                [],
            )?;
            Ok::<(), StorageError>(())
        })?;
        assert_eq!(
            notifications.load(Ordering::Acquire),
            0,
            "nested non-journal savepoint must not fire observer before outer WAL commit",
        );
        Ok::<(), StorageError>(())
    })?;
    assert_eq!(
        notifications.load(Ordering::Acquire),
        1,
        "outer commit must fire once and preserve journal_dirty across non-journal savepoints",
    );

    // 2. Rolled-back nested journal write restores prior_dirty == false.
    db.write_transaction(|| {
        let inner: Result<(), StorageError> = db.write_transaction(|| {
            db.insert_journal(
                "obs:nested-rollback",
                "message.created",
                &serde_json::json!({}),
                21,
                None,
            )?;
            Err(StorageError::AuthorizationRejected)
        });
        assert!(inner.is_err(), "nested savepoint returning an error must fail");
        db.connection.execute(
            "INSERT INTO runtime_actor_state(state_kind,state_json) VALUES('obs/outer-survives','{}')",
            [],
        )?;
        Ok::<(), StorageError>(())
    })?;
    assert_eq!(
        notifications.load(Ordering::Acquire),
        1,
        "rolled-back nested journal savepoint must restore prior_dirty == false",
    );

    // 3. Rolled-back nested savepoint preserves outer prior_dirty == true.
    db.write_transaction(|| {
        db.insert_journal(
            "obs:outer-survives",
            "message.created",
            &serde_json::json!({}),
            22,
            None,
        )?;
        let inner: Result<(), StorageError> =
            db.write_transaction(|| Err(StorageError::AuthorizationRejected));
        assert!(inner.is_err(), "nested savepoint returning an error must fail");
        Ok::<(), StorageError>(())
    })?;
    assert_eq!(
        notifications.load(Ordering::Acquire),
        2,
        "rolled-back nested savepoint must preserve outer prior_dirty == true",
    );

    drop(db);
    std::fs::remove_dir_all(root)?;
    Ok(())
}
