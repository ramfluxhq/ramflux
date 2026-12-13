// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Display warnings and authentication failures remain local to their public record.
use super::*;
use serde_json::{Value, json};
#[tokio::test]
async fn contact_and_identity_warn_about_confusable_names_without_rejecting_non_latin_names()
-> TestResult {
    let alice = crate::client::native_test_support::Fixture::headless("alice", "Alice").await?;
    let impostor = crate::client::native_test_support::Fixture::headless("other", "Alіce").await?;
    let reader = crate::client::native_test_support::Fixture::new("reader").await?;
    reader.client.persist_observed_identity_directory_now(&alice.manifest)?;
    reader.client.persist_observed_identity_directory_now(&impostor.manifest)?;
    let contact = reader.client.contact_entry("other")?;
    assert_eq!(contact["kind_verified"], true);
    assert_eq!(contact["display_name_confusable_with"], "alice");
    assert_eq!(contact["mixed_script"], true);
    // The stored public name is what the warning reads. A signed-profile epoch
    // rewrite is not how a born directory changes that name.
    for name in ["ALICE", "alice", "John 田中", "東京"] {
        let db = reader.client.account_db()?;
        let mut stored = db.client_record("identity", "other")?.ok_or("row")?;
        stored["display_name"] = json!(name);
        db.persist_client_record("identity", "other", &stored)?;
        let row = reader.client.contact_entry("other")?;
        assert_eq!(row["display_name"], name);
        assert_eq!(row["kind_verified"], true);
        match name {
            "ALICE" | "alice" => assert_eq!(row["display_name_confusable_with"], "alice"),
            "John 田中" => assert_eq!(row["mixed_script"], false),
            "東京" => {
                assert_eq!(row["display_name_confusable_with"], Value::Null);
                assert_eq!(row["mixed_script"], false);
            }
            _ => return Err("name".into()),
        }
    }
    Ok(())
}
#[tokio::test(flavor = "current_thread")]
async fn authenticated_public_rename_emits_one_contact_change_with_old_and_new_names() -> TestResult
{
    crate::client::native_test_support::watchdog::within(async {
        let owner =
            crate::client::native_test_support::Fixture::named("owner", "owner", "phone").await?;
        let reader = crate::client::native_test_support::Fixture::new("reader").await?;
        let old = native_profile(&owner, &owner.manifest, "Old Name")?;
        reader.client.persist_observed_identity_directory_now(&old)?;
        let db = reader.client.account_db()?;
        let before = db.journal_bounds()?.head_seq;
        let renamed = native_profile(&owner, &old, "New Name")?;
        reader.client.persist_observed_identity_directory_now(&renamed)?;
        reader.client.persist_observed_identity_directory_now(&renamed)?;
        let rows = db.journal_after(before, 100)?;
        let events = rows
            .iter()
            .filter(|event| {
                event.topic == "contact.changed" && event.body["reason"] == "public_profile_renamed"
            })
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "one verified custody rename must emit one contact change");
        let event = events.first().ok_or("test: rename event")?;
        assert_eq!(event.body["old_display_name"], "Old Name");
        assert_eq!(event.body["new_display_name"], "New Name");
        assert_eq!(event.body["principal_id"], "owner");
        Ok(())
    })
    .await?
}

fn native_profile(
    owner: &crate::client::native_test_support::Fixture,
    manifest: &crate::SdkDeviceManifestResponse,
    name: &str,
) -> Result<crate::SdkDeviceManifestResponse, Box<dyn std::error::Error>> {
    let mut native = manifest.custody.as_deref().ok_or("test: custody manifest")?.clone();
    let primary = owner.vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let mut body = native.publication.record.body.clone();
    body.previous_record_hash =
        Some(ramflux_protocol::custody::object_hash(&native.publication.record)?);
    body.device_set_epoch += 1;
    body.profile.display_name = name.into();
    native.publication.record = primary.sign_record(body)?;
    Ok(crate::SdkDeviceManifestResponse::from_native(native)?)
}

fn corrupt_native_profile(reader: &RamfluxClient, root: &str) -> TestResult {
    let key = format!("identity/custody/{root}");
    let db = reader.account_db()?;
    let mut record = db.load_actor_state::<Value>(&key)?.ok_or("test: retained custody record")?;
    record["publication"]["record"]["body"]["profile"]["display_name"] = json!("Forged");
    db.persist_actor_state(&key, &record)?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn profile_reads_verify_once_per_full_record_and_do_not_reuse_same_epoch_substitutions()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let owner =
            crate::client::native_test_support::Fixture::named("owner", "owner", "phone").await?;
        let reader = crate::client::native_test_support::Fixture::new("reader").await?;
        reader.client.persist_observed_identity_directory_now(&owner.manifest)?;
        reader.client.with_profile_read_scope(|| -> TestResult {
            assert!(reader.client.read_profile_facts("owner").is_some());
            assert_eq!(reader.client.profile_read_verifications(), 1);
            corrupt_native_profile(&reader.client, &owner.manifest.principal_commitment)?;
            assert!(
                reader
                    .client
                    .current_custody_authority(
                        &owner.manifest.principal_commitment,
                        crate::custody::network_now()?
                    )
                    .is_err(),
                "the current custody authority must reject the same-epoch substitution"
            );
            assert!(reader.client.read_profile_facts("owner").is_none());
            assert!(reader.client.read_profile_facts("owner").is_none());
            assert_eq!(
                reader.client.profile_read_verifications(),
                1,
                "invalid custody must be refused before materializing or reusing profile facts"
            );
            Ok(())
        })?;
        assert_eq!(reader.client.profile_read_verifications(), 0, "cache ends at request boundary");
        Ok(())
    })
    .await?
}
#[tokio::test(flavor = "current_thread")]
async fn corrupt_profile_unverifies_only_that_actor_and_preserves_other_directory_and_task_rows()
-> TestResult {
    crate::client::native_test_support::watchdog::within(async {
    let owner = crate::client::native_test_support::Fixture::named("owner", "owner", "phone").await?;
    let other = crate::client::native_test_support::Fixture::named("other", "other", "phone").await?;
    let reader = crate::client::native_test_support::Fixture::new("reader").await?;
    reader.client.persist_observed_identity_directory_now(&owner.manifest)?;
    reader.client.persist_observed_identity_directory_now(&other.manifest)?;
    let db = reader.client.account_db()?;
    corrupt_native_profile(&reader.client, &owner.manifest.principal_commitment)?;
    assert!(reader.client.read_profile_facts("owner").is_none());
    assert!(reader.client.read_profile_facts("other").is_some());
    db.persist_actor_state(&crate::client::task::scoped("view","thread","task")?,&json!({"task_id":"task","conversation_id":"thread","state":"active","actors":{"requester":{"principal_id":"owner","device_id":"phone","actor_kind_verified":true},"assignee":{"principal_id":"other","device_id":"phone","actor_kind_verified":false}}}))?;
    for view in [
        reader.client.task_get(Some("thread"), "task")?,
        reader.client.task_list("thread", None, "", 10)?["tasks"][0].clone(),
    ] {
        assert_eq!(view["actors"]["requester"]["actor_kind_verified"], false);
        assert_eq!(view["actors"]["assignee"]["actor_kind_verified"], true);
        assert_eq!(view["actors"]["assignee"]["actor_kind"], "human");
    }
    Ok(())
    }).await?
}
#[tokio::test]
async fn confusable_name_lookup_includes_contacts_after_the_storage_page_limit() -> TestResult {
    let reader = crate::client::native_test_support::Fixture::new("reader").await?;
    let owner = crate::client::native_test_support::Fixture::headless("owner", "Alіce").await?;
    let db = reader.client.account_db()?;
    for index in 0..110 {
        let id = format!("a-{index:03}");
        db.persist_client_record(
            "identity",
            &id,
            &json!({"principal_id":id,"display_name":format!("Other {index}")}),
        )?;
    }
    db.persist_client_record(
        "identity",
        "z-alice",
        &json!({"principal_id":"z-alice","display_name":"Alice"}),
    )?;
    reader.client.persist_observed_identity_directory_now(&owner.manifest)?;
    assert_eq!(reader.client.contact_entry("owner")?["display_name_confusable_with"], "z-alice");
    Ok(())
}
