// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Producer and courier-plan rows for outgoing own-root history.
use super::producer::{Cursor, MAX_PAGE_ITEMS, Outgoing, RESTART_AFTER_IDLE_SECS};
use super::*;
use crate::client::native_test_support::{Fixture, TestResult};

#[tokio::test]
async fn history_chain_restart_reexports_prefix_and_starts_at_page_zero() -> TestResult {
    let own = Fixture::new("history-producer-restart").await?;
    let mut row = Outgoing::new(&own.client.owned_device_identity()?, 1)?;
    let first = row.transfer_id.clone();
    assert_eq!(first.len(), 32);
    assert!(!row.chain_expired(i64::MAX), "page zero never needs a restart");
    row.next_page = 3;
    row.last_digest = vec![9; 32];
    row.last_submit_at = 100;
    row.cursor = Some(Cursor { conversation: "c".into(), created_at: 7, message: "m".into() });
    assert!(!row.chain_expired(100 + RESTART_AFTER_IDLE_SECS - 1));
    assert!(row.chain_expired(100 + RESTART_AFTER_IDLE_SECS));
    row.restart_chain()?;
    assert_eq!((row.next_page, row.last_digest.clone()), (0, vec![0; 32]));
    assert_ne!(row.transfer_id, first, "a restarted chain never reuses its transfer id");
    assert!(row.cursor.is_none(), "gateway acceptance never proves an imported prefix");
    assert!(row.in_flight.is_none());
    Ok(())
}

#[tokio::test]
async fn history_staging_refuses_the_local_device_and_a_foreign_root() -> TestResult {
    let own = Fixture::new("history-producer-own").await?;
    let peer = Fixture::new("history-producer-peer").await?;
    assert_eq!(
        own.client.history_target_epoch(&peer.client.owned_device_identity()?)?,
        None,
        "a foreign root is excluded before any history target lookup"
    );
    assert!(
        own.client.stage_generated_history_transfer(&own.client.owned_device_identity()?).is_err(),
        "a device never transfers history to itself"
    );
    assert!(
        own.client.stage_generated_history_transfer(&peer.client.owned_device_identity()?).is_err(),
        "history pages never leave the account root"
    );
    assert_eq!(own.client.account_db()?.actor_state_keys("history-out/")?, Vec::<String>::new());
    assert_eq!(own.client.start_generated_history_transfers()?, 0, "no sibling, no transfer");
    Ok(())
}

#[tokio::test]
async fn history_producer_finishes_an_empty_store_without_a_page() -> TestResult {
    let own = Fixture::new("history-producer-empty").await?;
    assert!(own.client.build_generated_history_page(&[1; 32], 0, &[0; 32], None)?.is_none());
    Ok(())
}

#[tokio::test]
async fn history_producer_skips_rows_without_first_hand_evidence() -> TestResult {
    let own = Fixture::new("history-producer-skip").await?;
    let id = ramflux_protocol::encode_base64url([7; 32]);
    own.client.send_direct_message("legacy", &id, "alice", b"no retained origin")?;
    let built = own
        .client
        .build_generated_history_page(&[1; 32], 0, &[0; 32], None)?
        .ok_or("the skipped row must still advance the cursor")?;
    assert!(built.page.items.is_empty(), "a row without origin evidence is never forwarded");
    assert_eq!(built.owners.len(), 0);
    assert_eq!(built.skipped, 1);
    assert_eq!(built.after.message, id);
    assert!(
        own.client
            .build_generated_history_page(&[1; 32], 0, &[0; 32], Some(&built.after))?
            .is_none(),
        "the cursor is strictly increasing"
    );
    Ok(())
}

#[tokio::test]
async fn history_courier_has_no_work_without_retained_history() -> TestResult {
    let own = Fixture::new("history-producer-dormant").await?;
    assert!(own.client.prepare_generated_history_delivery(&own.config)?.is_none());
    Ok(())
}

#[test]
fn history_page_digest_binds_transfer_page_previous_and_exact_items() -> TestResult {
    use prost::Message as _;
    let item = g::HistoryItem { exact_inner: vec![1, 2, 3], ..Default::default() }.encode_to_vec();
    let base = g::history_chain::digest(&[1; 32], 0, &[0; 32], &[&item])?;
    assert_ne!(base, g::history_chain::digest(&[2; 32], 0, &[0; 32], &[&item])?);
    assert_ne!(base, g::history_chain::digest(&[1; 32], 1, &[0; 32], &[&item])?);
    assert_ne!(base, g::history_chain::digest(&[1; 32], 0, &[3; 32], &[&item])?);
    assert_ne!(base, g::history_chain::digest(&[1; 32], 0, &[0; 32], &[&item, &item])?);
    let over = vec![item.as_slice(); MAX_PAGE_ITEMS + 1];
    assert!(g::history_chain::digest(&[1; 32], 0, &[0; 32], &over).is_err());
    Ok(())
}

#[tokio::test]
async fn history_cached_page_is_erased_with_any_carried_owner() -> TestResult {
    let own = Fixture::new("history-producer-erase").await?;
    own.client.send_direct_message("c", "first", "alice", b"a")?;
    own.client.send_direct_message("c", "second", "alice", b"b")?;
    let db = own.client.account_db()?;
    let key = super::producer::page_key("sibling");
    db.write_transaction(|| {
        db.persist_actor_state(&key, &serde_json::json!({"sealed": "page"}))?;
        db.bind_message_container_reference("first", &key)?;
        db.bind_message_container_reference("second", &key)?;
        Ok::<_, SdkError>(())
    })?;
    assert!(db.actor_state_exists(&key)?);
    db.delete_direct_message("c", "second", "local", "erase-second")?;
    assert!(
        !db.actor_state_exists(&key)?,
        "erasing any carried owner invalidates the whole cached page"
    );
    Ok(())
}

/// The secret material of the live MLS message ratchet of the DM group (C1 replaced the retired
/// double-ratchet pair snapshot): every 32-byte window of the stored `MessageSecrets` value that
/// is neither a structural run (fewer than 8 distinct byte values) nor printable ASCII (the
/// group context inside the row carries the public conversation id, which history may hold; a
/// random 32-byte secret is printable with probability below 1e-13). Bounded by the row size.
fn live_ratchet_secrets(
    local: &RamfluxClient,
    remote: &RamfluxClient,
) -> TestResult<Vec<[u8; 32]>> {
    use ramflux_mls::MlsKv as _;
    const MAX_ROW_BYTES: usize = 1 << 20;
    let key = crate::client::native_test_support::ratchet_guard::dm_ratchet_key(local, remote)?;
    let kv = crate::mls::SqlMlsKv::new(local.account_db()?.mls_kv());
    let value = kv.get("MessageSecrets", &key)?.ok_or("stored MessageSecrets row")?;
    let value = value.get(..value.len().min(MAX_ROW_BYTES)).ok_or("bounded ratchet row")?;
    let mut secrets = Vec::new();
    for window in value.windows(32) {
        let distinct = window.iter().collect::<std::collections::BTreeSet<_>>().len();
        if distinct >= 8 && !window.iter().all(u8::is_ascii_graphic) {
            secrets.push(<[u8; 32]>::try_from(window).map_err(|_| "ratchet window width")?);
        }
    }
    Ok(secrets)
}

fn holds_bytes(haystack: &[u8], needle: &[u8; 32]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Exact-bytes secrets of the DM group's current epoch: the stored `EpochSecrets` row (it holds the
/// exporter and encryption secrets, scanned with the same window rule as the message ratchet) and
/// values the group exports from its current exporter secret. An export is exactly the bytes a
/// leaking history page would have to carry to expose the exporter secret's output.
fn current_epoch_secrets(
    local: &RamfluxClient,
    remote: &RamfluxClient,
) -> TestResult<Vec<[u8; 32]>> {
    use crate::mls::order::{ConvStore, Scope};
    use ramflux_mls::MlsKv as _;
    const MAX_ROW_BYTES: usize = 1 << 20;
    let remote_anchor = remote.own_account_anchor()?;
    let scope = Scope::dm(&local.own_account_anchor()?, &remote_anchor)?;
    let kv = crate::mls::SqlMlsKv::new(local.account_db()?.mls_kv());
    let state = ConvStore::new(&kv).get(&scope.conversation_id)?.ok_or("established DM group")?;
    let key = ramflux_mls::message_secrets_row_key(&state.group_id)?;
    let row = kv.get("EpochSecrets", &key)?.ok_or("stored EpochSecrets row")?;
    let row = row.get(..row.len().min(MAX_ROW_BYTES)).ok_or("bounded epoch row")?;
    let mut secrets = Vec::new();
    for window in row.windows(32) {
        let distinct = window.iter().collect::<std::collections::BTreeSet<_>>().len();
        if distinct >= 8 && !window.iter().all(u8::is_ascii_graphic) {
            secrets.push(<[u8; 32]>::try_from(window).map_err(|_| "epoch window width")?);
        }
    }
    let runtime = crate::mls::MlsRuntime::open_for(local, &[remote_anchor.as_str()])?;
    for label in ["ramflux history guard exporter a", "ramflux history guard exporter b"] {
        let exported = runtime.mls().export(&state.group_id, label, b"history", 32)?;
        secrets.push(<[u8; 32]>::try_from(exported.as_slice()).map_err(|_| "exporter width")?);
    }
    Ok(secrets)
}

/// Rule 14: live ratchet secrets are never part of an own-device history export. The page is
/// built from a real first-hand receive, so the store holds the live MLS ratchet for that peer.
#[tokio::test]
async fn history_export_never_contains_live_pair_secrets() -> TestResult {
    use prost::Message as _;
    let mut source = Fixture::new("history-secret-source").await?;
    let peer = Fixture::new("history-secret-peer").await?;
    let (original, retained, _) = Box::pin(
        crate::client::native_test_support::history::receive_first_hand(&mut source, &peer),
    )
    .await?;
    let secrets = live_ratchet_secrets(&source.client, &peer.client)?;
    assert!(
        secrets.len() >= 3,
        "the receive must leave a live MLS ratchet holding secret material: {}",
        secrets.len()
    );
    let epoch = current_epoch_secrets(&source.client, &peer.client)?;
    assert!(
        epoch.len() >= 3,
        "the DM group must hold epoch secret material and a derivable exporter output: {}",
        epoch.len()
    );
    let secrets = [secrets, epoch].concat();
    let control = [vec![0xa5; 7], secrets[0].to_vec(), vec![0x5a; 7]].concat();
    assert!(holds_bytes(&control, &secrets[0]), "the byte scan must find a planted secret");

    let built = source
        .client
        .build_generated_history_page(&[1; 32], 0, &[0; 32], None)?
        .ok_or("the first-hand row must produce a history page")?;
    assert_eq!(built.page.items.len(), 1, "the export must carry the first-hand message");
    assert_eq!(built.page.items[0], retained, "the item is the exact retained evidence");
    assert_eq!(built.owners, vec![ramflux_protocol::encode_base64url(&original.id)]);
    let (_, inner) = source.client.encode_generated_history_page(&built)?;
    let mut produced = vec![built.page.encode_to_vec(), inner];
    produced.extend(built.page.items.iter().map(prost::Message::encode_to_vec));
    for (index, bytes) in produced.iter().enumerate() {
        assert!(!bytes.is_empty(), "produced history bytes {index} must not be empty");
        for secret in &secrets {
            assert!(
                !holds_bytes(bytes, secret),
                "a live pair secret appears in produced history bytes {index}"
            );
        }
    }
    Ok(())
}
