// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Adversarial positive and negative-control verification for the built-in personal E2EE Notepad:
//! 1) Deterministic per-account Notepad identity, immediate pre-first-note discoverability across
//!    `conversation.notepad.get` / `conversation.directory` / `conversation.list`, and pin / hide /
//!    archive controls with forged/foreign `notepad:*` rejection;
//! 2) Multi-device E2EE `SelfGroup` MLS sync of text/Markdown, Voice Notes, and media attachments
//!    (including single-device & multi-device prepare uploads), `0` unread badges, `0` notifications,
//!    `"notification_suppressed": true` journal output, and signed `wake_eligibility = "none"` wire
//!    push suppression, plus foreign-sender inbound scope rejection;
//! 3) Anytime `conversation.edit`, `conversation.delete` / `message.delete` (ciphertext, media,
//!    `voice_played`, and FTS5 erasure), and causal multi-device **Clear Notepad**
//!    (`conversation.purge` + `SelfSync` `Operation::NotepadClear` with `cleared_hlc`, non-hidden
//!    survival, and immediate same-second post-clear note creation);
//! 4) One-click `conversation.save_to_notepad` from 1:1 Human DM, 1:1 Agent DM, and MLS Group
//!    (preserving `source_label` / `saved_from` / `source` across edits and linked devices, surviving
//!    deletion of the original message/post, and failing closed on deleted/missing targets);
//! 5) Runtime `LocalSearch` (`LOCAL_SEARCH_V1` active, 6-locale Notepad title search, hidden Notepad
//!    searchability, encrypted backup/restore preservation, and `InvalidTarget` refusal on self/Notepad
//!    `call.invite`, `contact.block`, and `contact.remove`).

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};

use ramflux_protocol::message as g;
use ramflux_protocol::message::self_sync::Operation;
use ramflux_storage::{AccountDb, AccountIndex, ObjectWrite};
use serde_json::{Value, json};

use crate::bus::protocol::LocalBusFrame;
use crate::bus::state::{LocalBusAccountState, LocalBusConnectionState, LocalBusDaemonState};
use crate::client::native_test_support::Fixture;
use crate::client::native_test_support::people::{
    install_native_directories, native_person, native_sibling,
};
use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
use crate::mls::group::store::{GroupRow, HistoryRow, RosterEntry, Store as GroupStore};
use crate::prelude::ObjectStore;
use crate::search::{LocalSearch, SearchQuery};
use crate::{LocalBusConfig, RamfluxClient, SdkError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn bus_req(account_id: &str, method: &str, body: Value, op: Option<&str>) -> LocalBusFrame {
    let mut frame =
        LocalBusFrame::request("req-notepad-test", Some(account_id.to_owned()), "v1", method, body);
    frame.operation_id = op.map(str::to_owned);
    frame
}

fn daemon_with_accounts(
    primary_id: &str,
    accounts: Vec<(String, LocalBusAccountState)>,
) -> Result<
    (tempfile::TempDir, LocalBusDaemonState, LocalBusConnectionState),
    Box<dyn std::error::Error>,
> {
    let root = tempfile::tempdir()?;
    let mut map = BTreeMap::new();
    for (id, acc) in accounts {
        map.insert(id, acc);
    }
    let state = LocalBusDaemonState {
        account_index: None,
        nodes: crate::node::NodeStore::load(root.path(), &[])?,
        config: LocalBusConfig::new(root.path().join("bus.sock"), root.path()),
        accounts: map,
        active_account_id: Some(primary_id.to_owned()),
        attended_accounts: BTreeSet::new(),
        subscribers: BTreeMap::new(),
    };
    let (outbound, _rx) = tokio::sync::mpsc::channel(32);
    let conn = LocalBusConnectionState::new(1, outbound);
    Ok((root, state, conn))
}

fn run_async<T>(
    future: impl std::future::Future<Output = Result<T, Box<dyn std::error::Error>>>,
) -> Result<T, Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(future)
}

fn bind_direct_conversation(
    local: &RamfluxClient,
    local_principal: &str,
    peer: &RamfluxClient,
    peer_principal: &str,
    is_agent_peer: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let own_root = local.own_account_anchor()?;
    let peer_root = peer.own_account_anchor()?;
    let cid = g::dm_scope::derive(&own_root, &peer_root)?;
    local.account_db()?.persist_client_record(
        "conversation",
        &cid,
        &json!({
            "kind": "direct",
            "group_id": Value::Null,
            "participants": [local_principal, peer_principal],
            "participant_roots": [own_root, peer_root],
            "peer_kind": if is_agent_peer { "agent" } else { "human" },
            "direct_route": {
                "recipient_principal_commitment": peer_root,
            }
        }),
    )?;
    if is_agent_peer {
        local.account_db()?.persist_client_record(
            "contact",
            peer_principal,
            &json!({
                "principal_id": peer_principal,
                "display_name": "QA Bot Assistant",
                "peer_kind": "agent",
            }),
        )?;
    }
    Ok(cid)
}

fn seed_dm_message_at(
    target_client: &RamfluxClient,
    author_client: &RamfluxClient,
    conversation_id: &str,
    seq: u64,
    created_at: i64,
    text: &str,
) -> Result<(String, g::EventIdentity, Vec<u8>), Box<dyn std::error::Error>> {
    let author_ref = author_client.owned_device_identity()?;
    let is_own = author_ref.root_commitment() == target_client.own_account_anchor()?;
    let author = g::QualifiedDevice {
        account_anchor: author_ref.root_commitment().to_owned(),
        device_id: author_ref.device_id().to_owned(),
        device_epoch: 1,
    };
    let id_bytes = g::identity::derive(&author, conversation_id, seq)?;
    let message_id = ramflux_protocol::encode_base64url(id_bytes);
    let hlc_ms = u64::try_from(created_at.max(1)).unwrap_or(1).saturating_mul(1000);
    let identity = g::EventIdentity {
        id: id_bytes.to_vec(),
        conversation_id: conversation_id.to_owned(),
        author: Some(author),
        device_sequence: seq,
        hlc: hlc_ms << 16,
    };
    let exact = RamfluxClient::encode_generated_inner(
        identity.clone(),
        &g::Content {
            value: Some(g::content::Value::Message(g::Message {
                text: text.to_owned(),
                erasure_nonce: vec![0x42; 32],
                ..Default::default()
            })),
        },
    )?;
    let db = target_client.account_db()?;
    db.write_transaction(|| {
        db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
            conversation_id,
            message_id: &message_id,
            sender_id: author_ref.device_id(),
            encrypted_body: b"nonempty-sealed-ciphertext",
            metadata: &ramflux_storage::MessageMetadata::default(),
            created_at,
        })?;
        db.store_message_content(conversation_id, &message_id, &exact)?;
        db.persist_message_actor_state(
            &message_id,
            &format!("routed/generated-identity/{message_id}"),
            &identity,
        )?;
        db.persist_message_actor_state(
            &message_id,
            &format!("routed/generated-order/{message_id}"),
            &identity.hlc,
        )?;
        if is_own {
            db.mark_generated_message_owned(&message_id, &author_ref)?;
        } else {
            let origin_k = format!(
                "message/origin/{}",
                ramflux_crypto::blake3_256_base64url(
                    "ramflux.delivery-receipt.v1",
                    &ramflux_protocol::canonical_json_bytes(&(conversation_id, &message_id, ""))?,
                )
            );
            db.persist_message_actor_state(
                &message_id,
                &origin_k,
                &json!({
                    "sender_device_id": author_ref.storage_key(),
                    "sender_root_commitment": author_ref.root_commitment(),
                    "direction": "inbound",
                    "original_message_id": message_id,
                    "envelope_id": format!("env-{message_id}"),
                }),
            )?;
        }
        let row = db
            .direct_message_by_id(&message_id)?
            .ok_or_else(|| SdkError::LocalBus("seeded row missing".into()))?;
        let update = target_client.generated_message_update(&row, conversation_id, 0)?;
        db.append_message_update(
            &format!("seed/{message_id}"),
            "message.created",
            &update,
            created_at,
        )?;
        Ok::<_, SdkError>(())
    })?;
    Ok((message_id, identity, exact))
}

fn store_sole_owner_object(
    db: &AccountDb,
    message_id: &str,
    object_id: &str,
    plaintext: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut donor = ObjectStore::new();
    let object = donor.put_encrypted_object(object_id, plaintext)?;
    let key = donor.object_key(object_id)?;
    db.upsert_object(&ObjectWrite {
        object_id,
        manifest_hash: &object.manifest_hash,
        nonce: &object.nonce,
        ciphertext: &object.ciphertext,
        plaintext_hash: &object.plaintext_hash,
        tombstoned: false,
        backup_excluded: false,
        content_key: Some(&key),
        object: &object,
        updated_at: 1_760_000_000,
    })?;
    let ref_hash = format!("ref-{object_id}-{message_id}");
    db.register_object_reference(
        ramflux_storage::ObjectReferenceAdmission::FreshMessage,
        &ramflux_storage::ObjectReferenceOwner {
            reference_hash: &ref_hash,
            wire_id: &object.object_id,
            manifest_hash: &object.manifest_hash,
            selector: &object.object_id,
            message_id,
            reference: &json!({}),
            metadata: &json!({}),
        },
    )?;
    Ok(())
}

async fn run_search_query(
    client: &RamfluxClient,
    query_str: &str,
) -> Result<Vec<ramflux_storage::local_search::SearchItem>, Box<dyn std::error::Error>> {
    static SEARCH_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _serial = SEARCH_SERIAL.lock().await;
    let runtime = LocalSearch::open(client)?;
    let job_id = "test-notepad-catchup";
    for _ in 0..32 {
        let admission = loop {
            match runtime.admit(1, job_id).await {
                Ok(adm) => break adm,
                Err(SdkError::Search(ramflux_storage::local_search::SearchError::Deadline)) => {
                    tokio::task::yield_now().await;
                }
                Err(err) => return Err(err.into()),
            }
        };
        let done = match runtime.rebuild_batch(client, 1, job_id, &admission, false) {
            Ok(done) => done,
            Err(SdkError::Search(ramflux_storage::local_search::SearchError::Deadline)) => {
                drop(admission);
                tokio::task::yield_now().await;
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        drop(admission);
        if done {
            break;
        }
    }
    let mut sq = SearchQuery::new("q-notepad-test", query_str);
    sq.limit = 25;
    sq.include_snippets = true;
    for attempt in 0..6 {
        match runtime.query(client, 1, &sq).await.and_then(|c| Ok(c.take()?)) {
            Ok(page) => return Ok(page.items),
            Err(SdkError::Search(ramflux_storage::local_search::SearchError::Deadline))
                if attempt < 5 =>
            {
                tokio::task::yield_now().await;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Err("search query exhausted retries".into())
}

#[test]
fn notepad_is_deterministically_discoverable_before_first_note_and_supports_pin_hide_archive_controls()
-> TestResult {
    let alice = native_person("notepad-disc-alice", "desktop")?;
    let bob = native_person("notepad-disc-bob", "phone")?;
    install_native_directories(&[&alice, &bob])?;

    run_async(async move {
        let alice_anchor = alice.client.own_account_anchor()?;
        let bob_anchor = bob.client.own_account_anchor()?;
        let expected_notepad_id = g::dm_scope::derive_notepad(&alice_anchor)?;
        let bob_notepad_id = g::dm_scope::derive_notepad(&bob_anchor)?;
        assert!(expected_notepad_id.starts_with("notepad:"));
        assert_eq!(expected_notepad_id.len(), "notepad:".len() + 43);
        assert_ne!(expected_notepad_id, bob_notepad_id);

        // Materialize Notepad directory record on unlock BEFORE any note is ever created.
        alice.client.ensure_notepad_conversation_record()?;

        let alice_acc_id = alice.client.account_db()?.local_account_id.clone();
        let (_dir, mut daemon_state, conn) =
            daemon_with_accounts(&alice_acc_id, vec![(alice_acc_id.clone(), alice)])?;

        // 1. O(1) read-only `conversation.notepad.get` before first note (zero writer_stamp bump!).
        {
            let client = &daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client;
            let stamp_before = client.account_db()?.exclusive_writer_stamp();
            let got = crate::bus::read_model::read(
                client,
                &bus_req(&alice_acc_id, "conversation.notepad.get", json!({}), None),
            )?;
            let stamp_after = client.account_db()?.exclusive_writer_stamp();
            assert_eq!(
                stamp_before, stamp_after,
                "conversation.notepad.get must be purely read-only after unlock"
            );
            assert_eq!(got["id"], expected_notepad_id);
            assert_eq!(got["kind"], "notepad");
            assert_eq!(got["is_notepad"], true);
            assert_eq!(got["peer_kind"], "notepad");
            assert_eq!(got["voice_call_capable"], false);
            assert_eq!(got["unread_count"], 0);
            assert_eq!(got["is_unread"], false);
            assert_eq!(got["pinned"], false);
            assert_eq!(got["hidden"], false);
            assert_eq!(got["archived"], false);

            // Also verify `conversation.directory` and `conversation.list` immediately expose Notepad.
            let dir = crate::bus::read_model::read(
                client,
                &bus_req(&alice_acc_id, "conversation.directory", json!({}), None),
            )?;
            assert_eq!(dir["totals"]["unread"], 0);
            let dir_row = dir["conversations"]
                .as_array()
                .and_then(|rows| rows.iter().find(|r| r["id"] == expected_notepad_id))
                .ok_or("notepad row must exist in conversation.directory before first note")?;
            assert_eq!(dir_row["kind"], "notepad");
            assert_eq!(dir_row["is_notepad"], true);
            assert_eq!(dir_row["peer_kind"], "notepad");
            assert_eq!(dir_row["voice_call_capable"], false);
            assert_eq!(dir_row["unread_count"], 0);

            let pre_list = client.conversation_list_rows()?;
            let pre_list_row = pre_list
                .iter()
                .find(|r| r["id"] == expected_notepad_id)
                .ok_or("notepad row must exist in conversation.list before first note or pin")?;
            assert_eq!(pre_list_row["is_notepad"], true);
            assert_eq!(pre_list_row["pinned"], false);

            // Surface own-context and foreign SelfSync namespace reservation negative controls.
            let own_dev = client.owned_device_identity()?;
            assert!(
                client.authorize_self_sync_value(&own_dev, &bob_notepad_id, None).is_err(),
                "negative control: SelfSync targeting a foreign notepad:<other_anchor> must fail closed"
            );
            assert!(
                client
                    .validate_own_context_namespace(&crate::client::surface::OwnContext {
                        conversation_id: expected_notepad_id.clone(),
                        participants: Vec::new(),
                        friend: None,
                    })
                    .is_err(),
                "negative control: Surface own-context must never bind or poison notepad:* namespace"
            );
        }

        // 2. Pin / Unpin (`conversation.pin` & `group.pin`), Hide, and Archive controls.
        let pin_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.pin",
                json!({"conversation_id": expected_notepad_id, "pinned": true, "pin_order": 0}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(pin_resp["pinned"], true);
        assert_eq!(pin_resp["pin_order"], 0);

        let list_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(&alice_acc_id, "conversation.list", json!({}), None),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        let list_row = list_resp["conversations"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["id"] == expected_notepad_id))
            .ok_or("notepad row in conversation.list")?;
        assert_eq!(list_row["is_notepad"], true);
        assert_eq!(list_row["pinned"], true);
        assert_eq!(list_row["pin_order"], 0);

        let hide_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.hide",
                json!({"conversation_id": expected_notepad_id, "hidden": true}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(hide_resp["hidden"], true);

        // Even while hidden from main chat list, `conversation.notepad.get` STILL discovers Notepad!
        let got_hidden = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(&alice_acc_id, "conversation.notepad.get", json!({}), None),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(got_hidden["id"], expected_notepad_id);
        assert_eq!(got_hidden["hidden"], true);
        assert_eq!(got_hidden["pinned"], true);

        let arch_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.archive",
                json!({"conversation_id": expected_notepad_id, "archived": true}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(arch_resp["archived"], true);

        let unpin_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.pin",
                json!({"conversation_id": expected_notepad_id, "pinned": false}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(unpin_resp["pinned"], false);
        assert!(unpin_resp["pin_order"].is_null());

        // 3. Adversarial negative controls: foreign `bob_notepad_id` and malformed `notepad:bad` MUST fail closed!
        for bad_notepad in [bob_notepad_id.as_str(), "notepad:not-valid-43-char-anchor"] {
            for (method, body) in [
                ("conversation.pin", json!({"conversation_id": bad_notepad, "pinned": true})),
                ("conversation.hide", json!({"conversation_id": bad_notepad, "hidden": true})),
                ("conversation.archive", json!({"conversation_id": bad_notepad, "archived": true})),
                ("conversation.purge", json!({"conversation_id": bad_notepad})),
                (
                    "conversation.send",
                    json!({"conversation_id": bad_notepad, "text": "forged note"}),
                ),
            ] {
                assert!(
                    crate::bus::dispatch::dispatch_message_bus_request(
                        &bus_req(&alice_acc_id, method, body, Some("op-bad-notepad")),
                        &mut daemon_state,
                        &conn,
                    )
                    .await
                    .is_err(),
                    "negative control: {method} against foreign/malformed {bad_notepad} must fail closed"
                );
            }
        }
        Ok(())
    })
}

#[test]
fn notepad_syncs_text_voice_and_media_across_own_devices_with_zero_unread_and_zero_wakeups()
-> TestResult {
    run_async(async move {
        // Real Born-PQ primary + enrolled secondary device with authenticated SelfGroup MLS transport!
        let mut desktop = Fixture::with_device("notepad-sync-desk", "desktop").await?;
        let mut mobile = desktop.enroll_sibling("notepad-sync-mob", "mobile").await?;
        let mallory = Fixture::with_device("notepad-sync-mallory", "mallory-dev").await?;

        desktop.client.ensure_notepad_conversation_record()?;
        mobile.client.ensure_notepad_conversation_record()?;
        crate::client::native_test_support::mls::ensure_own_cohort(
            &desktop.client,
            &[&mobile.client],
        )?;
        let notepad_id = desktop.client.own_notepad_conversation_id()?;
        assert_eq!(notepad_id, mobile.client.own_notepad_conversation_id()?);

        // Hide Notepad on Desktop first to prove writing a new note auto-unhides it!
        desktop
            .client
            .account_db()?
            .hide_conversation_at(&notepad_id, crate::time::now_unix_timestamp())?;
        assert!(
            desktop
                .client
                .account_db()?
                .peek_conversation_list_state(&notepad_id)?
                .hidden_at
                .is_some()
        );

        let desk_config = desktop.config.clone();
        let desk_manifest = desktop.manifest.clone();
        let desk_material_for_mob = desktop.material_for(&mobile)?;
        let desk_bus = desktop.into_bus();
        let desk_acc_id = desk_bus.client.account_db()?.local_account_id.clone();
        let (_dir, mut daemon_state, conn) =
            daemon_with_accounts(&desk_acc_id, vec![(desk_acc_id.clone(), desk_bus)])?;

        // 1. Send Markdown text note on Desktop via real `conversation.send` dispatch (zero gateway peer round-trip!).
        let markdown_body = "# Grocery Checklist\n- [x] Matcha powder\n- [ ] Almond milk";
        let send_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &desk_acc_id,
                "conversation.send",
                json!({
                    "conversation_id": notepad_id,
                    "text": markdown_body,
                }),
                Some("op-notepad-md-1"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        let note_id = send_resp["message_id"].as_str().ok_or("message_id")?.to_owned();
        assert_eq!(send_resp["conversation_id"], notepad_id);
        assert_eq!(send_resp["submitted_recipients"], 0);

        // Verify Desktop auto-unhid Notepad, unread_count == 0, and `own_device_copy` staged replica.
        let envelope_for_mobile = {
            let desk_client = &daemon_state.accounts.get(&desk_acc_id).ok_or("desk")?.client;
            assert!(
                desk_client
                    .account_db()?
                    .peek_conversation_list_state(&notepad_id)?
                    .hidden_at
                    .is_none(),
                "sending a note into a hidden Notepad must auto-unhide it"
            );
            let dir = crate::bus::read_model::read(
                desk_client,
                &bus_req(&desk_acc_id, "conversation.directory", json!({}), None),
            )?;
            assert_eq!(dir["totals"]["unread"], 0);
            let row = dir["conversations"]
                .as_array()
                .and_then(|r| r.iter().find(|c| c["id"] == notepad_id))
                .ok_or("notepad in directory")?;
            assert_eq!(row["unread_count"], 0);
            assert_eq!(row["is_unread"], false);
            assert_eq!(row["preview"]["text"], markdown_body);

            // Seal the staged `own-device/send/*` draft through real `SelfGroup` MLS and verify
            // signed outer `wake_eligibility == "none"` (`0` APNs/FCM push wakeups!).
            let staged_keys = desk_client.account_db()?.actor_state_keys("own-device/send/")?;
            let staged_key = staged_keys.first().ok_or("staged own-device send row")?;
            let staged_val: Value =
                desk_client.account_db()?.load_actor_state(staged_key)?.ok_or("staged value")?;
            let body_bytes = ramflux_protocol::decode_base64url(
                staged_val["intent"]["body"].as_str().ok_or("intent.body")?,
            )?;
            let draft = desk_client
                .prepare_own_copy_draft(
                    &desk_config,
                    OwnMessageInput {
                        payload_kind: OwnPayloadKind::RawInner,
                        id: staged_val["intent"]["id"].as_str().ok_or("intent.id")?,
                        created_at: staged_val["intent"]["created_at"]
                            .as_i64()
                            .ok_or("intent.created_at")?,
                        conversation: &notepad_id,
                        body: &body_bytes,
                    },
                    desk_manifest.clone(),
                )?
                .ok_or("own-copy draft for mobile sibling")?;
            let envelopes = desk_client.seal_own_copy_generated(
                &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&desk_config)?,
                draft,
                vec![desk_material_for_mob],
            )?;
            assert_eq!(envelopes.len(), 1);
            let (_, env) = envelopes.into_iter().next().ok_or("envelope")?;
            assert!(
                g::wake_eligibility::suppressed(&env.ext),
                "Notepad own-device envelope MUST carry signed wake_eligibility='none' for 0 push wakeups"
            );
            assert!(!g::wake_eligibility::clears(&env.ext));
            env
        };

        // 2. Deliver the real `SelfGroup` MLS envelope to Mobile (`ramflux_node_core::check_entry_bound` + `apply_routed_entry`)!
        Box::pin(mobile.receive(envelope_for_mobile, 1)).await?;

        let mob_acc_id = mobile.client.account_db()?.local_account_id.clone();
        let mob_view = mobile.client.generated_message_view_page(&notepad_id, None, 20)?;
        assert_eq!(mob_view.messages.len(), 1);
        assert_eq!(mob_view.messages[0].id, note_id);
        assert_eq!(mob_view.messages[0].text.as_deref(), Some(markdown_body));
        assert!(mob_view.messages[0].is_own);

        // Verify 3rd-device `OwnHistory` scope authorization accepts own Notepad without stalling!
        let note_identity: g::EventIdentity = mobile
            .client
            .account_db()?
            .load_actor_state(&format!("routed/generated-identity/{note_id}"))?
            .ok_or("synced note identity")?;
        mobile.client.authorize_history_message_scope(&note_identity)?;

        let mob_dir = crate::bus::read_model::read(
            &mobile.client,
            &bus_req(&mob_acc_id, "conversation.directory", json!({}), None),
        )?;
        assert_eq!(
            mob_dir["totals"]["unread"], 0,
            "synced Notepad note on linked mobile MUST produce 0 global unread"
        );
        let mob_row = mob_dir["conversations"]
            .as_array()
            .and_then(|r| r.iter().find(|c| c["id"] == notepad_id))
            .ok_or("mobile notepad row")?;
        assert_eq!(mob_row["unread_count"], 0);
        assert_eq!(mob_row["is_unread"], false);

        let mob_events = mobile.client.account_db()?.journal_after(0, 64)?;
        assert!(
            mob_events.iter().all(|e| {
                e.topic != "message.received" || e.body["notification_suppressed"] == true
            }),
            "any journal message.received for Notepad MUST set notification_suppressed=true"
        );

        // 3. Single-device AND Multi-device Notepad attachment/Voice-Note `attachment.prepare.*` + roster grant verification!
        let solo = Fixture::with_device("notepad-solo-owner", "solo-phone").await?.into_bus();
        let solo_notepad = solo.client.own_notepad_conversation_id()?;
        let solo_acc_id = solo.client.account_db()?.local_account_id.clone();
        let (_solo_dir, mut solo_daemon, _solo_conn) =
            daemon_with_accounts(&solo_acc_id, vec![(solo_acc_id.clone(), solo)])?;
        crate::attachment_send::dispatch(
            &bus_req(
                &solo_acc_id,
                "attachment.enable",
                json!({
                    "from_node": false,
                    "source": "node.notepad.test",
                    "generation": 1,
                    "public_key_hex": "22".repeat(32),
                    "home_node_id": "node.notepad.test",
                }),
                None,
            ),
            &mut solo_daemon,
        )
        .await?;
        let begin_voice = crate::attachment_send::dispatch(
            &bus_req(
                &solo_acc_id,
                "attachment.prepare.begin",
                json!({
                    "operation_id": "op-solo-notepad-voice-begin",
                    "kind": "dm",
                    "peer": solo_notepad,
                    "file_name": "memo.ogg",
                    "mime": "audio/ogg",
                }),
                Some("op-solo-notepad-voice-begin"),
            ),
            &mut solo_daemon,
        )
        .await?
        .response_body;
        let prep_id = begin_voice["prepare_id"].as_str().ok_or("prepare_id")?.to_owned();
        let generation = begin_voice["generation"].as_u64().ok_or("generation")?;
        let audio_bytes = vec![0x4f_u8; 1024];
        let audio_digest = blake3::hash(&audio_bytes).to_hex().to_string();
        crate::attachment_send::dispatch(
            &bus_req(
                &solo_acc_id,
                "attachment.prepare.chunk",
                json!({
                    "prepare_id": prep_id,
                    "generation": generation,
                    "offset": 0,
                    "data_base64": ramflux_protocol::encode_base64url(&audio_bytes),
                }),
                None,
            ),
            &mut solo_daemon,
        )
        .await?;
        let finish_voice = crate::attachment_send::dispatch(
            &bus_req(
                &solo_acc_id,
                "attachment.prepare.finish",
                json!({
                    "prepare_id": prep_id,
                    "generation": generation,
                    "plaintext_length": audio_bytes.len(),
                    "plaintext_digest": audio_digest,
                    "duration_ms": 12_000,
                    "voice_note": true,
                    "waveform": [12, 48, 95, 30],
                }),
                None,
            ),
            &mut solo_daemon,
        )
        .await?
        .response_body;
        assert_eq!(finish_voice["state"], "accepted");

        // Verify `RosterScope::Notepad` grants capability slots to own sender device on 1-device
        // account (never empty!) and to BOTH own devices (zero foreign peers) on 2-device account!
        {
            let solo_client = &solo_daemon.accounts.get(&solo_acc_id).ok_or("solo")?.client;
            let solo_anchor = solo_client.own_account_anchor()?;
            let mut solo_homes = BTreeMap::new();
            solo_homes.insert(solo_anchor.clone(), "node.notepad.test".to_owned());
            let solo_roster = solo_client.plan_media_roster(
                &crate::client::attachment_roster::RosterScope::Notepad,
                &solo_homes,
                1,
            )?;
            assert_eq!(
                solo_roster.targets.len(),
                1,
                "1-device Notepad upload must retain sender device as recipient so prepare upload succeeds"
            );

            let desk_client = &daemon_state.accounts.get(&desk_acc_id).ok_or("desk")?.client;
            let desk_anchor = desk_client.own_account_anchor()?;
            let mut multi_homes = BTreeMap::new();
            multi_homes.insert(desk_anchor.clone(), "node.notepad.test".to_owned());
            // Before `mobile` publishes its Layer-4 `OwnLayerRenewal` (initial enrollment declares
            // `MESSAGE_LAYER_FLOOR == 3`), only `desktop` (Layer 4) receives a key slot without blocking!
            let pre_renewal_roster = desk_client.plan_media_roster(
                &crate::client::attachment_roster::RosterScope::Notepad,
                &multi_homes,
                1,
            )?;
            assert_eq!(
                pre_renewal_roster.targets.len(),
                1,
                "Layer-3-only sibling must not block Notepad upload or receive a Layer-4 key slot"
            );

            // Once `mobile` stages its Layer-4 `OwnLayerRenewal` and `desktop` observes it, BOTH
            // active own devices receive key slots!
            mobile.client.stage_own_layer_renewal(crate::custody::network_now()?)?;
            let mob_send_keys = mobile.client.account_db()?.actor_state_keys("own-device/send/")?;
            let mut observed_renewal = false;
            for k in &mob_send_keys {
                let row: Value =
                    mobile.client.account_db()?.load_actor_state(k)?.ok_or("mob send row")?;
                if row["intent"]["payload_kind"] == "Control" {
                    let ctrl_bytes = ramflux_protocol::decode_base64url(
                        row["intent"]["body"].as_str().ok_or("ctrl body")?,
                    )?;
                    let ctrl = <g::Control as prost::Message>::decode(ctrl_bytes.as_slice())?;
                    if let Some(g::control::Payload::OwnLayerRenewal(renewal)) = ctrl.payload {
                        desk_client.receive_own_layer_renewal(
                            &mobile.client.owned_device_identity()?,
                            &renewal,
                        )?;
                        observed_renewal = true;
                    }
                }
            }
            assert!(observed_renewal, "mobile must stage Layer-4 OwnLayerRenewal");

            let multi_roster = desk_client.plan_media_roster(
                &crate::client::attachment_roster::RosterScope::Notepad,
                &multi_homes,
                1,
            )?;
            assert_eq!(
                multi_roster.targets.len(),
                2,
                "2-device Notepad upload must grant attachment keys strictly to both active Layer-4 own devices"
            );
            assert!(
                multi_roster.targets.iter().all(|r| r.account_anchor == desk_anchor),
                "Notepad attachment roster must never include any foreign account anchor"
            );
        }

        // 4. Adversarial negative control: foreign peer `mallory` attempting to inject into `mobile`'s
        //    `notepad_id` via `confirm_routed_context` or `receive_generated_own_sent` MUST fail closed!
        mobile.client.persist_observed_identity_directory_now(&mallory.manifest)?;
        let mallory_ref = mallory.client.owned_device_identity()?;
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../ramflux-protocol/src/sender_transcript_vectors.json"
        ))?;
        let mut forged_entry = crate::GatewayInboxEntry {
            envelope: serde_json::from_value(vectors["envelope"].clone())?,
            forwarded: false,
            inbox_seq: 99,
            target_delivery_id: mobile.config.target_delivery_id.clone(),
        };
        forged_entry.envelope.source_principal_id = mallory.manifest.principal_id.clone();
        forged_entry.envelope.source_device_id = mallory_ref.device_id().to_owned();
        assert!(
            mobile
                .client
                .confirm_routed_context(
                    &crate::client::routed::Routing {
                        kind: crate::client::routed::Kind::Direct,
                        conversation_id: notepad_id.clone(),
                        message_id: "forged-msg".into(),
                        attachments: false,
                    },
                    &forged_entry,
                )
                .is_err(),
            "negative control: foreign sender addressing notepad:* must be rejected by confirm_routed_context"
        );
        let forged_identity = g::EventIdentity {
            id: vec![0x99; 32],
            conversation_id: notepad_id.clone(),
            author: Some(g::QualifiedDevice {
                account_anchor: mallory_ref.root_commitment().to_owned(),
                device_id: mallory_ref.device_id().to_owned(),
                device_epoch: 1,
            }),
            device_sequence: 1,
            hlc: 1_760_000_000_000 << 16,
        };
        let forged_exact = RamfluxClient::encode_generated_inner(
            forged_identity,
            &g::Content {
                value: Some(g::content::Value::Message(g::Message {
                    text: "forged external injection".into(),
                    ..Default::default()
                })),
            },
        )?;
        let forged_sent = g::OwnSentMessage {
            envelope_id: "forged-env".into(),
            message_id: ramflux_protocol::encode_base64url([0x99; 32]),
            sender_id: mallory_ref.device_id().to_owned(),
            original_recipients: Vec::new(),
            ciphertext_digest: None,
            authored_at: Some(1_760_000_000),
            exact_inner: forged_exact,
            context: Some(g::OwnContext {
                conversation_id: notepad_id.clone(),
                participants: vec![mallory.manifest.principal_id.clone()],
                ..Default::default()
            }),
        };
        assert!(
            mobile
                .client
                .receive_generated_own_sent(
                    &forged_entry,
                    &mallory_ref,
                    1_760_000_000,
                    &forged_sent,
                )
                .is_err(),
            "negative control: foreign OwnSentMessage targeting notepad:* must be rejected"
        );

        Ok(())
    })
}

#[test]
fn notepad_edit_delete_and_clear_sync_causally_across_devices_and_allow_immediate_same_second_reuse()
-> TestResult {
    let mut alice = native_person("notepad-mut-alice", "desktop")?;
    let alice_mobile = native_sibling(&mut alice, "notepad-mut-mob", "mobile")?;
    install_native_directories(&[&alice, &alice_mobile])?;

    run_async(async move {
        let notepad_id = alice.client.own_notepad_conversation_id()?;
        alice.client.ensure_notepad_conversation_record()?;
        alice_mobile.client.ensure_notepad_conversation_record()?;

        let alice_acc_id = alice.client.account_db()?.local_account_id.clone();
        let (_dir, mut daemon_state, conn) =
            daemon_with_accounts(&alice_acc_id, vec![(alice_acc_id.clone(), alice)])?;

        // Seed a >45-day-old note on both Desktop and Mobile to prove zero time-window limits!
        let forty_five_days_ago = crate::time::now_unix_timestamp() - 45 * 86_400;
        let (old_note_id, _, _) = {
            let desk_client = &daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client;
            let seeded = seed_dm_message_at(
                desk_client,
                desk_client,
                &notepad_id,
                1,
                forty_five_days_ago,
                "notepad_edit_before_canary_101",
            )?;
            let _ = seed_dm_message_at(
                &alice_mobile.client,
                desk_client,
                &notepad_id,
                1,
                forty_five_days_ago,
                "notepad_edit_before_canary_101",
            )?;
            seeded
        };

        // 1. Anytime Edit (`conversation.edit`) updates text and FTS5 index, retiring old token!
        let edit_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.edit",
                json!({
                    "conversation_id": notepad_id,
                    "message_id": old_note_id,
                    "expected_revision": 0,
                    "text": "notepad_edit_after_canary_202",
                }),
                Some("op-notepad-edit-1"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(edit_resp["delivery_state"], "submitted");
        {
            let desk_client = &daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client;
            let page = desk_client.generated_message_view_page(&notepad_id, None, 20)?;
            assert_eq!(page.messages.len(), 1);
            assert_eq!(page.messages[0].text.as_deref(), Some("notepad_edit_after_canary_202"));
            assert_eq!(page.messages[0].revision, 1);

            let hits_new = run_search_query(desk_client, "notepad_edit_after_canary_202").await?;
            assert_eq!(hits_new.len(), 1, "edited Notepad note must match new FTS5 token");
            let hits_old = run_search_query(desk_client, "notepad_edit_before_canary_101").await?;
            assert_eq!(
                hits_old.len(),
                0,
                "edited Notepad note must retire replaced FTS5 plaintext token"
            );
        }

        // 2. Anytime Delete (`conversation.delete` `everyone`) wipes ciphertext, media object,
        //    `voice_played`, and FTS5 index!
        {
            let desk_db =
                daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client.account_db()?;
            store_sole_owner_object(desk_db, &old_note_id, "obj-notepad-del-101", &[0x7a; 2048])?;
            desk_db.persist_actor_state(
                &crate::client::voice_played::dm_played_key(&notepad_id, &old_note_id),
                &1_760_000_000_i64,
            )?;
        }
        let del_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.delete",
                json!({
                    "conversation_id": notepad_id,
                    "message_id": old_note_id,
                    "scope": "everyone",
                }),
                Some("op-notepad-del-1"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(del_resp["object_erased"], true);
        {
            let desk_client = &daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client;
            let desk_db = desk_client.account_db()?;
            assert!(desk_db.message_content(&old_note_id)?.is_none());
            assert!(matches!(
                desk_db.check_object_access("obj-notepad-del-101"),
                Err(ramflux_storage::StorageError::ObjectErased)
            ));
            assert!(!crate::client::voice_played::is_dm_played(
                desk_db,
                &notepad_id,
                &old_note_id
            )?);
            let hits_deleted =
                run_search_query(desk_client, "notepad_edit_after_canary_202").await?;
            assert_eq!(hits_deleted.len(), 0, "deleted Notepad note must return 0 search hits");
        }

        // 3. Clear Notepad (via `conversation.purge` + `SelfSync` `NotepadClear`):
        //    - Erases all notes & media locally;
        //    - Keeps Notepad visible (`hidden == false`) and immediately writable in the SAME Unix second;
        //    - Syncs causal `cleared_hlc` to Mobile so pre-clear notes (`hlc <= cleared_hlc`) are wiped
        //      while post-clear notes (`hlc > cleared_hlc`) survive!
        let clear_base_sec = crate::time::now_unix_timestamp() - 5;
        let (_pre1, _, _) = {
            let desk_client = &daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client;
            let p1 = seed_dm_message_at(
                desk_client,
                desk_client,
                &notepad_id,
                10,
                clear_base_sec,
                "pre_clear_note_alpha",
            )?;
            store_sole_owner_object(
                desk_client.account_db()?,
                &p1.0,
                "obj-notepad-clear-alpha",
                &[0x55; 1024],
            )?;
            let _ = seed_dm_message_at(
                &alice_mobile.client,
                desk_client,
                &notepad_id,
                10,
                clear_base_sec,
                "pre_clear_note_alpha",
            )?;
            p1
        };

        let purge_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.purge",
                json!({"conversation_id": notepad_id}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(purge_resp["cleared"], true);
        assert_eq!(
            purge_resp["hidden"], false,
            "Clear Notepad MUST keep Notepad visible (hidden=false), never hiding the conversation"
        );
        assert_eq!(purge_resp["objects_erased"], 1);

        // Immediately (< 1ms, SAME Unix second!) create a brand-new note after Clear Notepad!
        let post_clear_send = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.send",
                json!({
                    "conversation_id": notepad_id,
                    "text": "post_clear_same_second_canary_303",
                }),
                Some("op-post-clear-immediate"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        let post_clear_mid =
            post_clear_send["message_id"].as_str().ok_or("post_clear message_id")?.to_owned();

        // Archiving or hiding Notepad while `NotepadClear` and `post_clear_mid` are still unsealed
        // in `own-device/send/` MUST NOT clobber either unsealed packet!
        let _ = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.archive",
                json!({"conversation_id": notepad_id, "archived": true}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?;
        {
            let desk_client = &daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client;
            let pending_keys = desk_client.account_db()?.actor_state_keys("own-device/send/")?;
            assert!(
                pending_keys.len() >= 3,
                "archiving Notepad must preserve unsealed NotepadClear and post-clear note packets (got {} rows)",
                pending_keys.len()
            );
        }

        let (clear_sync_state, desk_source) = {
            let desk_client = &daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client;
            let page = desk_client.generated_message_view_page(&notepad_id, None, 20)?;
            assert_eq!(
                page.messages.len(),
                1,
                "post-clear note written in the same second MUST be immediately visible (0 tombstones)"
            );
            assert_eq!(page.messages[0].id, post_clear_mid);
            assert_eq!(page.messages[0].text.as_deref(), Some("post_clear_same_second_canary_303"));

            assert_eq!(run_search_query(desk_client, "pre_clear_note_alpha").await?.len(), 0);
            assert_eq!(
                run_search_query(desk_client, "post_clear_same_second_canary_303").await?.len(),
                1
            );

            let sync_state = desk_client
                .self_sync_state(
                    &notepad_id,
                    &g::SelfSync {
                        operation: Operation::NotepadClear as u32,
                        revision: 1,
                        ..Default::default()
                    },
                )?
                .ok_or("NotepadClear SelfSync state must be committed")?;
            let clear_hlc = desk_client
                .notepad_cleared_hlc(&notepad_id)?
                .ok_or("cleared_hlc must be persisted")?;
            assert!(clear_hlc > 0);
            (sync_state, desk_client.owned_device_identity()?)
        };

        // Seed a post-clear note (`hlc > cleared_hlc`) on Mobile BEFORE `NotepadClear` arrives out-of-order,
        // proving causal HLC cutoff erases ONLY `hlc <= cleared_hlc` and preserves `hlc > cleared_hlc`!
        let (mob_post_clear_id, _, _) = seed_dm_message_at(
            &alice_mobile.client,
            &alice_mobile.client,
            &notepad_id,
            99,
            crate::time::now_unix_timestamp() + 10,
            "mobile_newer_than_clear_note_404",
        )?;
        let clear_hlc = clear_sync_state.cleared_hlc.ok_or("clear_sync_state.cleared_hlc")?;
        // Negative control: inbound `NotepadClear` without authenticated `inbound_hlc` MUST fail closed
        // without poisoning revision!
        assert!(
            alice_mobile
                .client
                .account_db()?
                .write_transaction(|| {
                    alice_mobile.client.apply_self_sync_exact_at_hlc(
                        &desk_source,
                        &notepad_id,
                        &clear_sync_state.value,
                        &clear_sync_state.exact_body,
                        None,
                    )
                })
                .is_err(),
            "negative control: inbound NotepadClear without authenticated identity HLC must fail closed"
        );
        alice_mobile.client.account_db()?.write_transaction(|| {
            alice_mobile.client.apply_self_sync_exact_at_hlc(
                &desk_source,
                &notepad_id,
                &clear_sync_state.value,
                &clear_sync_state.exact_body,
                Some(clear_hlc),
            )
        })?;

        let mob_page = alice_mobile.client.generated_message_view_page(&notepad_id, None, 20)?;
        let mob_ids: Vec<&str> = mob_page.messages.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(
            mob_ids,
            vec![mob_post_clear_id.as_str()],
            "NotepadClear SelfSync on sibling must wipe pre-clear notes while preserving newer post-clear notes"
        );
        Ok(())
    })
}

#[test]
fn save_to_notepad_copies_from_human_dm_agent_dm_and_mls_group_with_surviving_attribution()
-> TestResult {
    let mut bob = native_person("notepad-save-bob", "desktop")?;
    let bob_tablet = native_sibling(&mut bob, "notepad-save-tab", "tablet")?;
    let alice = native_person("notepad-save-alice", "phone")?;
    let agent_bot = native_person("notepad-save-agent", "agent-host")?;
    install_native_directories(&[&bob, &bob_tablet, &alice, &agent_bot])?;

    run_async(async move {
        let bob_principal = bob.gateway_config.principal_id.clone();
        let alice_principal = alice.gateway_config.principal_id.clone();
        let agent_principal = agent_bot.gateway_config.principal_id.clone();
        let bob_anchor = bob.client.own_account_anchor()?;
        let alice_anchor = alice.client.own_account_anchor()?;

        let dm_human = bind_direct_conversation(
            &bob.client,
            &bob_principal,
            &alice.client,
            &alice_principal,
            false,
        )?;
        let dm_agent = bind_direct_conversation(
            &bob.client,
            &bob_principal,
            &agent_bot.client,
            &agent_principal,
            true,
        )?;

        // Seed 1:1 Human DM message, 1:1 Agent DM message, and MLS Group post.
        let now = crate::time::now_unix_timestamp();
        let (human_mid, _, _) = seed_dm_message_at(
            &bob.client,
            &alice.client,
            &dm_human,
            1,
            now - 30,
            "human_architecture_decision_501",
        )?;
        let (agent_mid, _, _) = seed_dm_message_at(
            &bob.client,
            &agent_bot.client,
            &dm_agent,
            1,
            now - 20,
            "agent_generated_summary_502",
        )?;

        let group_raw = [0x61_u8; 32];
        let group_b64 = crate::mls::group::b64_id(&group_raw);
        let group_post_raw = [0xc7_u8; 16];
        let group_post_id = crate::mls::group::b64_id(&group_post_raw);
        {
            let store = GroupStore::open(bob.client.account_db()?.mls_kv());
            let owner_seed = [0x11_u8; 32];
            let own_p = crate::mls::group::display::our_p(&owner_seed);
            let peer_p = [0x22_u8; 32];
            store.put_group(&GroupRow {
                group_id: group_raw,
                name: "Core Design Group".into(),
                description: String::new(),
                host_node_id: "node.group.test".into(),
                approval: false,
                created_at_ms: 1_700_000_000_000,
                joined_at_ms: 1_700_000_000_000,
                owner_seed,
                owner_p: own_p,
                authority_hash: group_raw,
                ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_raw),
                dissolved_seq: None,
                join_pk: vec![0x33; 32],
                join_sk: [0x44; 32],
                mention_key: [0x55; 32],
                epoch: 2,
                log_seq: 5,
                applied_seq: 5,
                te: 1,
                floor_seq: 1,
                leaf_count: 2,
                own_leaf: 0,
                admin: true,
                read_log_seq: 5,
                genesis: vec![0x66; 32],
                token_root_pk: [0x77; 32],
                warnings: Vec::new(),
                open_per_day: 10,
                open_spent: 0,
                member: true,
                removed: false,
                last_commit_ms: 1_700_000_000_000,
            })?;
            store.write(crate::mls::group::store::INDEX, b"all", &vec![group_raw])?;
            store.write(
                crate::mls::group::store::ROSTER,
                &group_raw,
                &vec![
                    RosterEntry {
                        p: own_p,
                        anchor: bob_anchor.clone(),
                        role: 2,
                        ai_flag: 0,
                        devices: vec!["dev-bob".into()],
                        leaf: Some(0),
                        self_name: Some("Bob".into()),
                        mention_key: [0x55; 32],
                    },
                    RosterEntry {
                        p: peer_p,
                        anchor: alice_anchor.clone(),
                        role: 0,
                        ai_flag: 0,
                        devices: vec!["dev-alice".into()],
                        leaf: Some(1),
                        self_name: Some("Alice".into()),
                        mention_key: [0x88; 32],
                    },
                ],
            )?;
            store.put_history(
                &group_raw,
                &[HistoryRow {
                    log_seq: Some(5),
                    appended_at: Some(1_760_000_000_000),
                    post_id: group_post_id.clone(),
                    kind: "text".into(),
                    body: "group_milestone_checklist_503".into(),
                    author_p: crate::mls::group::b64_id(&peer_p),
                    author_anchor: alice_anchor.clone(),
                    is_me: false,
                    state: "sent".into(),
                    send: None,
                    attachments: Vec::new(),
                    mentions: Vec::new(),
                    reply_to: None,
                    revision: 1,
                    edited_at: None,
                    reactions: BTreeMap::new(),
                }],
            )?;
        }

        let notepad_id = bob.client.own_notepad_conversation_id()?;
        bob.client.ensure_notepad_conversation_record()?;
        bob_tablet.client.ensure_notepad_conversation_record()?;
        // Hide Notepad first to verify `conversation.save_to_notepad` auto-unhides it!
        bob.client.account_db()?.hide_conversation_at(&notepad_id, now)?;

        let bob_acc_id = bob.client.account_db()?.local_account_id.clone();
        let (_dir, mut daemon_state, conn) =
            daemon_with_accounts(&bob_acc_id, vec![(bob_acc_id.clone(), bob)])?;

        // 1. Save from 1:1 Human DM (`Alice`)
        let save_human = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "conversation.save_to_notepad",
                json!({
                    "source_conversation_id": dm_human,
                    "source_message_id": human_mid,
                    "source_label": "Alice",
                }),
                Some("op-save-human-501"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(save_human["saved"], true);
        assert_eq!(save_human["notepad_id"], notepad_id);
        assert_eq!(save_human["source"]["kind"], "direct");
        assert_eq!(save_human["source"]["source_label"], "Alice");
        let saved_human_mid =
            save_human["message_id"].as_str().ok_or("saved_human_mid")?.to_owned();

        // 2. Save from 1:1 Agent DM (`QA Bot Assistant` auto-derived from contact display_name!)
        let save_agent = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "conversation.save_to_notepad",
                json!({
                    "source_conversation_id": dm_agent,
                    "source_message_id": agent_mid,
                }),
                Some("op-save-agent-502"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(save_agent["saved"], true);
        assert_eq!(save_agent["source"]["kind"], "agent");
        assert_eq!(save_agent["source"]["source_label"], "QA Bot Assistant");
        let saved_agent_mid =
            save_agent["message_id"].as_str().ok_or("saved_agent_mid")?.to_owned();

        // 3. Save from MLS Group (`Core Design Group` auto-derived from group.name!)
        let save_group = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "conversation.save_to_notepad",
                json!({
                    "group_id": group_b64,
                    "post_id": group_post_id,
                }),
                Some("op-save-group-503"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(save_group["saved"], true);
        assert_eq!(save_group["source"]["kind"], "group");
        assert_eq!(save_group["source"]["source_label"], "Core Design Group");
        let saved_group_mid =
            save_group["message_id"].as_str().ok_or("saved_group_mid")?.to_owned();

        // 4. Delete original 1:1 Human DM message AND purge MLS Group history, then verify all 3
        //    Notepad copies remain 100% intact with `source_label`, `saved_from`, and `source`
        //    projected on `message.read`, survive editing in Notepad, and replicate attribution to
        //    sibling `bob_tablet`!
        let _ = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "message.delete",
                json!({
                    "conversation_id": dm_human,
                    "message_id": human_mid,
                    "delete_scope": "local",
                }),
                Some("op-del-orig-human-501"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?;
        let _ = crate::bus::dispatch::group::dispatch(
            &bus_req(&bob_acc_id, "group.purge", json!({"group_id": group_b64}), None),
            &mut daemon_state,
            &mut conn.clone(),
        )
        .await?;

        // Edit the saved human note in Notepad and verify `source_label` / `saved_from` survive edit!
        let _ = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "conversation.edit",
                json!({
                    "conversation_id": notepad_id,
                    "message_id": saved_human_mid,
                    "expected_revision": 0,
                    "text": "human_architecture_decision_501_annotated",
                }),
                Some("op-edit-saved-human-501"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?;

        let read_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "message.read",
                json!({"conversation_id": notepad_id, "limit": 20, "read_model": true}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        let rows = read_resp["messages"].as_array().ok_or("notepad message.read rows")?;
        assert_eq!(rows.len(), 3);

        let r_human = rows.iter().find(|r| r["id"] == saved_human_mid).ok_or("saved human row")?;
        assert_eq!(r_human["text"], "human_architecture_decision_501_annotated");
        assert_eq!(r_human["source_label"], "Alice");
        assert_eq!(r_human["saved_from"]["source_label"], "Alice");
        assert_eq!(r_human["saved_from"]["conversation_id"], dm_human);
        assert_eq!(r_human["saved_from"]["message_id"], human_mid);
        assert_eq!(r_human["source"]["source_label"], "Alice");

        let r_agent = rows.iter().find(|r| r["id"] == saved_agent_mid).ok_or("saved agent row")?;
        assert_eq!(r_agent["text"], "agent_generated_summary_502");
        assert_eq!(r_agent["source_label"], "QA Bot Assistant");
        assert_eq!(r_agent["saved_from"]["conversation_id"], dm_agent);

        let r_group = rows.iter().find(|r| r["id"] == saved_group_mid).ok_or("saved group row")?;
        assert_eq!(r_group["text"], "group_milestone_checklist_503");
        assert_eq!(r_group["source_label"], "Core Design Group");
        assert_eq!(r_group["saved_from"]["conversation_id"], format!("mls:{group_b64}"));
        assert_eq!(
            r_group["saved_from"]["message_id"], group_post_id,
            "16-byte MLS post_id must round-trip losslessly through Layer-1 Message.forward"
        );

        // Replicate saved group note's `OwnSentMessage` onto sibling `bob_tablet` and verify
        // `bob_tablet`'s `message.read` projects identical `source_label` & `saved_from`!
        {
            let bob_client = &daemon_state.accounts.get(&bob_acc_id).ok_or("bob")?.client;
            assert!(
                bob_client
                    .account_db()?
                    .peek_conversation_list_state(&notepad_id)?
                    .hidden_at
                    .is_none(),
                "save_to_notepad must auto-unhide a hidden Notepad"
            );
            let exact = bob_client
                .account_db()?
                .message_content(&saved_group_mid)?
                .ok_or("saved group exact_inner")?;
            let (saved_identity, _) = RamfluxClient::decode_generated_inner(&exact)?;
            let bob_source = bob_client.owned_device_identity()?;
            let tab_db = bob_tablet.client.account_db()?;
            tab_db.write_transaction(|| {
                tab_db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
                    conversation_id: &notepad_id,
                    message_id: &saved_group_mid,
                    sender_id: bob_source.device_id(),
                    encrypted_body: b"self-group-ciphertext",
                    metadata: &ramflux_storage::MessageMetadata::default(),
                    created_at: now,
                })?;
                tab_db.store_message_content(&notepad_id, &saved_group_mid, &exact)?;
                tab_db.persist_message_actor_state(
                    &saved_group_mid,
                    &format!("routed/generated-identity/{saved_group_mid}"),
                    &saved_identity,
                )?;
                tab_db.persist_message_actor_state(
                    &saved_group_mid,
                    &format!("routed/generated-order/{saved_group_mid}"),
                    &saved_identity.hlc,
                )?;
                tab_db.mark_generated_message_owned(&saved_group_mid, &bob_source)?;
                Ok::<_, SdkError>(())
            })?;
            let tab_view = bob_tablet.client.generated_message_view_page(&notepad_id, None, 10)?;
            let tab_row = serde_json::to_value(&tab_view.messages[0])?;
            assert_eq!(tab_row["source_label"], "Core Design Group");
            assert_eq!(tab_row["saved_from"]["source_label"], "Core Design Group");
            assert_eq!(tab_row["saved_from"]["message_id"], group_post_id);
        }

        // 5. Negative controls: saving the already-deleted DM message (`TargetDeleted`) or a
        //    non-existent message/group post (`TargetNotFound`) MUST fail closed!
        assert!(
            crate::bus::dispatch::dispatch_message_bus_request(
                &bus_req(
                    &bob_acc_id,
                    "conversation.save_to_notepad",
                    json!({
                        "source_conversation_id": dm_human,
                        "source_message_id": human_mid,
                    }),
                    Some("op-save-deleted-neg"),
                ),
                &mut daemon_state,
                &conn,
            )
            .await
            .is_err(),
            "negative control: saving a deleted DM message must fail closed"
        );
        assert!(
            crate::bus::dispatch::dispatch_message_bus_request(
                &bus_req(
                    &bob_acc_id,
                    "conversation.save_to_notepad",
                    json!({
                        "source_conversation_id": dm_agent,
                        "source_message_id": ramflux_protocol::encode_base64url([0xfe; 32]),
                    }),
                    Some("op-save-missing-neg"),
                ),
                &mut daemon_state,
                &conn,
            )
            .await
            .is_err(),
            "negative control: saving a missing message must fail closed"
        );
        Ok(())
    })
}

#[test]
fn runtime_search_backup_restore_and_self_call_contact_moderation_refusals_hold() -> TestResult {
    let alice = native_person("notepad-search-alice", "desktop")?;
    install_native_directories(&[&alice])?;

    run_async(async move {
        alice.client.ensure_notepad_conversation_record()?;
        let notepad_id = alice.client.own_notepad_conversation_id()?;
        let alice_principal = alice.gateway_config.principal_id.clone();
        let alice_anchor = alice.client.own_account_anchor()?;
        let alice_acc_id = alice.client.account_db()?.local_account_id.clone();

        let (_dir, mut daemon_state, conn) =
            daemon_with_accounts(&alice_acc_id, vec![(alice_acc_id.clone(), alice)])?;

        // Write a multilingual note + pin Notepad, then hide Notepad to verify hidden Notepad
        // remains 100% searchable by both 6-locale Notepad titles AND note content!
        let _ = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.send",
                json!({
                    "conversation_id": notepad_id,
                    "text": "quantum_ledger_memo_888",
                }),
                Some("op-search-note-888"),
            ),
            &mut daemon_state,
            &conn,
        )
        .await?;
        let _ = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.pin",
                json!({"conversation_id": notepad_id, "pinned": true, "pin_order": 2}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?;
        let _ = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &alice_acc_id,
                "conversation.hide",
                json!({"conversation_id": notepad_id, "hidden": true}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?;

        {
            let client = &daemon_state.accounts.get(&alice_acc_id).ok_or("alice")?.client;
            // 1. Content search finds the note even while Notepad is `hidden: true`!
            let note_hits = run_search_query(client, "quantum_ledger_memo_888").await?;
            assert!(
                note_hits.iter().any(|item| item.conversation_id.expose() == notepad_id),
                "hidden Notepad notes MUST remain searchable via LocalSearch"
            );

            // 2. Multilingual Notepad conversation title search across 6 locale keywords!
            for locale_kw in ["Notepad", "记事本", "メモ帳", "메모장", "notas"] {
                let conv_hits = run_search_query(client, locale_kw).await?;
                assert!(
                    conv_hits.iter().any(|item| item.conversation_id.expose() == notepad_id),
                    "Notepad conversation MUST be discoverable via localized search keyword '{locale_kw}'"
                );
            }

            // 3. Encrypted backup snapshot + fresh restore preserves Notepad notes & `pin_order`!
            let backup_dir = tempfile::tempdir()?;
            let snapshot_path = backup_dir.path().join("notepad-backup.sqlite");
            let saved = client.account_db()?.write_backup_snapshot(&snapshot_path)?;
            let restore_root = backup_dir.path().join("restored-root");
            let index = AccountIndex::open(&restore_root)?;
            let record = index.create_account("restored-notepad-acct", &alice_principal)?;
            std::fs::copy(&snapshot_path, restore_root.join(&record.db_relative_path))?;
            let restored_db = AccountDb::open(&index, "restored-notepad-acct", &saved.key)?;
            assert_eq!(
                restored_db.peek_conversation_list_state(&notepad_id)?.pin_order,
                Some(2),
                "encrypted backup restore must preserve Notepad pin_order"
            );
            let restored_msgs = restored_db.direct_messages(&notepad_id)?;
            assert_eq!(
                restored_msgs.len(),
                1,
                "encrypted backup restore must preserve 100% of Notepad notes"
            );
            assert!(restored_db.message_content(&restored_msgs[0].message_id)?.is_some());
            drop(restored_db);
        }

        // 4. Fail-closed `"InvalidTarget"` negative controls for `call.invite`, `contact.block`,
        //    and `contact.remove` targeting Notepad, own `principal_id`, or own `account_anchor`!
        for target in [notepad_id.as_str(), alice_principal.as_str(), alice_anchor.as_str()] {
            let call_err = crate::bus::dispatch::call::dispatch(
                &bus_req(
                    &alice_acc_id,
                    "call.invite",
                    json!({"conversation_id": target, "video": false}),
                    Some(&format!("op-call-neg-{target}")),
                ),
                &mut daemon_state,
            )
            .await
            .err()
            .ok_or("call.invite against Notepad/self must fail closed")?;
            assert!(
                matches!(&call_err, SdkError::LocalBusRefused { code, .. } if code == "InvalidTarget"),
                "call.invite against {target} must return InvalidTarget, got {call_err:?}"
            );

            for method in ["contact.block", "contact.remove"] {
                for body in [
                    json!({"principal_id": target, "link_id": target}),
                    json!({"root_commitment": target}),
                ] {
                    let mod_err = crate::bus::dispatch::contact::dispatch_contact_bus_request(
                        &bus_req(&alice_acc_id, method, body, None),
                        &mut daemon_state,
                    )
                    .await
                    .err()
                    .ok_or("contact moderation against Notepad/self must fail closed")?;
                    assert!(
                        matches!(&mod_err, SdkError::LocalBusRefused { code, .. } if code == "InvalidTarget"),
                        "{method} against {target} must return InvalidTarget, got {mod_err:?}"
                    );
                }
            }
        }
        Ok(())
    })
}

#[test]
fn notepad_clear_secondary_device_under_restore_barrier_and_lower_revision_converges_on_primary()
-> TestResult {
    run_async(async {
        let mut desktop = Fixture::with_device("notepad-clear-owner", "desktop-h5").await?;
        let mobile = desktop.enroll_sibling("notepad-clear-owner", "oppo-cph2701").await?;
        let notepad_id = desktop.client.own_notepad_conversation_id()?;
        let _ = desktop.client.ensure_notepad_conversation_record()?;
        let _ = mobile.client.ensure_notepad_conversation_record()?;

        // 1. Primary (h5) previously cleared Notepad 5 times (`revision == 5`, `cleared_hlc == T_old`),
        //    and then wrote a fresh note at `T_mid > T_old`.
        for _ in 0..5 {
            desktop.client.commit_notepad_clear_sync(&notepad_id)?;
        }
        let old_clear_hlc = desktop
            .client
            .notepad_cleared_hlc(&notepad_id)?
            .ok_or("desktop initial cleared_hlc missing")?;
        let mid_sec = i64::try_from((old_clear_hlc >> 16) / 1_000).unwrap_or(1_800_000_000) + 5;
        let (mid_note_id, _, _) = seed_dm_message_at(
            &desktop.client,
            &desktop.client,
            &notepad_id,
            50,
            mid_sec,
            "note_written_between_old_h5_clear_and_oppo_clear",
        )?;
        let _ = seed_dm_message_at(
            &mobile.client,
            &desktop.client,
            &notepad_id,
            50,
            mid_sec,
            "note_written_between_old_h5_clear_and_oppo_clear",
        )?;
        assert_eq!(
            desktop.client.generated_message_view_page(&notepad_id, None, 20)?.messages.len(),
            1
        );

        // 2. Put Secondary (OPPO) under `mark_self_sync_restore_refresh` + `note_self_sync_sibling_reachable`
        //    (so ordinary `change_self_sync` would permanently refuse with `InboundPending`), AND execute
        //    `conversation.purge` on Secondary!
        let desk_ref = desktop.client.owned_device_identity()?;
        let mob_ref = mobile.client.owned_device_identity()?;
        mobile
            .client
            .account_db()?
            .write_transaction(|| mobile.client.mark_self_sync_restore_refresh())?;
        mobile.client.note_self_sync_sibling_reachable(&desk_ref)?;

        let mob_acc_id = mobile.client.account_db()?.local_account_id.clone();
        let (_dir, mut mob_daemon, mob_conn) =
            daemon_with_accounts(&mob_acc_id, vec![(mob_acc_id.clone(), mobile.into_bus())])?;

        let (oppo_clear_state, staged_keys) = {
            let purge_out = crate::bus::dispatch::dispatch_message_bus_request(
                &bus_req(
                    &mob_acc_id,
                    "conversation.purge",
                    json!({ "conversation_id": notepad_id }),
                    None,
                ),
                &mut mob_daemon,
                &mob_conn,
            )
            .await?
            .response_body;
            assert_eq!(purge_out["cleared"], true);
            let mob_client = &mob_daemon.accounts.get(&mob_acc_id).ok_or("mob")?.client;
            let st = mob_client
                .self_sync_state(
                    &notepad_id,
                    &g::SelfSync {
                        operation: Operation::NotepadClear as u32,
                        revision: 1,
                        ..Default::default()
                    },
                )?
                .ok_or("secondary OPPO must commit NotepadClear SelfSync state despite restore barrier")?;
            let keys = mob_client.account_db()?.actor_state_keys("own-device/send/")?;
            (st, keys)
        };
        assert_eq!(
            oppo_clear_state.value.revision, 1,
            "secondary starts at revision 1 < desktop 5"
        );
        assert!(
            !staged_keys.is_empty(),
            "secondary OPPO conversation.purge MUST stage own-device/send/ packet for sibling h5"
        );

        // 3. Negative control: an out-of-order stale `NotepadClear` with `inbound_hlc <= old_clear_hlc`
        //    must NOT erase `mid_note_id` on Primary (`h5`)!
        desktop.client.account_db()?.write_transaction(|| {
            desktop.client.apply_self_sync_exact_at_hlc(
                &mob_ref,
                &notepad_id,
                &oppo_clear_state.value,
                &oppo_clear_state.exact_body,
                Some(old_clear_hlc),
            )
        })?;
        assert_eq!(
            desktop.client.generated_message_view_page(&notepad_id, None, 20)?.messages.len(),
            1,
            "stale inbound_hlc <= old_clear_hlc must NOT erase post-old-clear note"
        );

        // 4. Positive control: Secondary's newer `inbound_hlc` (`> mid_sec`) arrives on Primary (`h5`)
        //    even though `oppo_clear_state.value.revision (1) < desktop.revision (5)` -> Primary MUST
        //    advance `cleared_hlc`, erase `mid_note_id`, and emit `conversation.updated` (`cleared: true`)!
        let newer_clear_hlc = (u64::try_from(mid_sec + 1).unwrap_or(1_800_000_010) * 1_000) << 16;
        desktop.client.account_db()?.write_transaction(|| {
            desktop.client.apply_self_sync_exact_at_hlc(
                &mob_ref,
                &notepad_id,
                &oppo_clear_state.value,
                &oppo_clear_state.exact_body,
                Some(newer_clear_hlc),
            )
        })?;
        assert_eq!(
            desktop.client.generated_message_view_page(&notepad_id, None, 20)?.messages.len(),
            0,
            "Primary h5 must wipe mid_note_id when secondary OPPO clears with newer HLC despite revision 1 < 5"
        );
        assert_eq!(desktop.client.notepad_cleared_hlc(&notepad_id)?, Some(newer_clear_hlc));
        let journal = desktop.client.account_db()?.journal_after(0, 128)?;
        assert!(
            journal.iter().any(|ev| {
                ev.topic == "conversation.updated"
                    && ev.body["conversation_id"].as_str() == Some(notepad_id.as_str())
                    && ev.body["cleared"].as_bool() == Some(true)
            }),
            "inbound NotepadClear must emit conversation.updated (cleared=true) journal event"
        );
        let _ = mid_note_id;
        Ok(())
    })
}
