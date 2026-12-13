// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable parked-contact scans wake on schedule and verified authority changes.
use super::*;
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test(flavor = "current_thread")]
async fn parked_contact_retry_is_bounded_and_directory_or_roster_changes_wake_it() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        for trigger in ["schedule", "directory", "roster", "upgrade"] {
            let mut own_fixture =
                crate::client::native_test_support::Fixture::named("bob", "bob", "primary").await?;
            let _sibling_fixture = own_fixture.enroll_sibling("sibling", "second").await?;
            let peer_fixture =
                crate::client::native_test_support::Fixture::named("alice", "alice", "shared")
                    .await?;
            let manifest = peer_fixture.manifest.clone();
            let roster = own_fixture.manifest.clone();
            let own = &own_fixture.client;
            own.establish_friend_link(
                "missing",
                own.owned_device_identity()?.root_commitment(),
                &manifest.principal_commitment,
            )?;
            own.stage_contact_backfill_batch_at(100)?;
            own.stage_contact_backfill_batch_at(100)?;
            for at in [100, 105, 115, 135, 175] {
                assert_eq!(
                    own.claim_contact_backfill_refresh(at)?,
                    Some(manifest.principal_commitment.clone())
                );
            }
            assert_eq!(own.stage_contact_backfill_batch_at(175)?, 0);
            let db = own.account_db()?;
            assert_eq!(db.actor_state_usage("own-contact/parked/")?.0, 1);
            let complete =
                db.load_actor_state::<Backfill>("own-contact/backfill")?.ok_or("progress")?;
            assert!(complete.complete);
            assert_eq!(complete.retry_at, 475);
            // Identical own-directory refreshes must not defeat the parked retry delay.
            own.persist_observed_identity_directory_now(&roster)?;
            assert_eq!(own.stage_contact_backfill_batch_at(474)?, 0);
            assert!(
                db.load_actor_state::<Backfill>("own-contact/backfill")?
                    .ok_or("progress")?
                    .complete
            );
            if trigger == "roster" {
                let _third_fixture = own_fixture.enroll_sibling("third", "third").await?;
            }
            let own = &own_fixture.client;
            let db = own.account_db()?;
            let at = match trigger {
                "schedule" => 475,
                "directory" => {
                    own.persist_observed_identity_directory_now(&manifest)?;
                    200
                }
                "roster" => 200,
                _ => {
                    // A pre-retry implementation may have completed permanently with old parked rows.
                    db.persist_actor_state(
                        "own-contact/backfill",
                        &serde_json::json!({
                            "schema_version":1,"epoch":2,"cursor":"missing","complete":true,
                            "restrictions_done":true
                        }),
                    )?;
                    200
                }
            };
            assert_eq!(own.stage_contact_backfill_batch_at(at)?, 0);
            if trigger == "directory" {
                assert_eq!(own.stage_contact_backfill_batch_at(at)?, 1);
                assert_eq!(db.actor_state_usage("own-contact/parked/")?.0, 0);
            } else {
                assert_eq!(own.stage_contact_backfill_batch_at(at)?, 0);
                assert_eq!(
                    own.claim_contact_backfill_refresh(at)?,
                    Some(manifest.principal_commitment.clone())
                );
                assert_eq!(own.claim_contact_backfill_refresh(at)?, None);
            }
        }
        Ok(())
    })
    .await?
}
