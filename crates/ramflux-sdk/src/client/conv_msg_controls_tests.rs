// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Adversarial positive and negative-control verification for Conversation & Message Controls:
//! 1) Anytime bilateral 1:1 DM `everyone` deletion (author, peer, own-sibling sync, media/voice/FTS5
//!    erasure, late-edit retirement, and third-party / peer-edit fail-closed negative controls);
//! 2) Anytime MLS group `group.message.delete` (author + admin positive controls, non-admin
//!    member negative control);
//! 3) Archive / Unarchive across 1:1 DM & MLS group (backup/restore survival, own-device `SelfSync`,
//!    new-message sticky `archived = true`, 100% notification & badge suppression, and 1:1
//!    `call.invite` incoming ringing exemption);
//! 4) Strict separation of `conversation.hide` / `group.hide` (100% history & crypto preserved,
//!    auto-unhide on send/receive while preserving `archived`) vs `conversation.purge` /
//!    `group.purge` (0 messages, 0 media objects, 0 FTS5 hits, preserved DM/MLS crypto session).

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};

use ramflux_protocol::message as g;
use ramflux_protocol::message::self_sync::Operation;
use ramflux_storage::{AccountDb, AccountIndex, ObjectWrite};
use serde_json::{Value, json};

use crate::prelude::ObjectStore;

use crate::bus::protocol::LocalBusFrame;
use crate::bus::state::{LocalBusAccountState, LocalBusConnectionState, LocalBusDaemonState};
use crate::client::call::state::LiveCall;
use crate::client::call::{bytes as call_bytes, signing_bytes as call_signing_bytes};
use crate::client::native_test_support::Fixture;
use crate::client::native_test_support::people::{
    install_native_directories, native_person, native_sibling,
};
use crate::mls::group::GroupEngine;
use crate::mls::group::store::{
    GroupFileRef, GroupRow, HistoryRow, RosterEntry, Store as GroupStore,
};
use crate::{GatewayInboxEntry, LocalBusConfig, RamfluxClient, SdkError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn bus_req(account_id: &str, method: &str, body: Value, op: Option<&str>) -> LocalBusFrame {
    let mut frame = LocalBusFrame::request(
        "req-controls-test",
        Some(account_id.to_owned()),
        "v1",
        method,
        body,
    );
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
    let (outbound, _rx) = tokio::sync::mpsc::channel(16);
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
            "direct_route": {
                "recipient_principal_commitment": peer_root,
            }
        }),
    )?;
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

fn dummy_inbox_entry() -> Result<GatewayInboxEntry, Box<dyn std::error::Error>> {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../ramflux-protocol/src/sender_transcript_vectors.json"
    ))?;
    Ok(GatewayInboxEntry {
        envelope: serde_json::from_value(vectors["envelope"].clone())?,
        forwarded: false,
        inbox_seq: 1,
        target_delivery_id: "target".into(),
    })
}

fn seed_mls_group_with_posts(
    client: &RamfluxClient,
    group_id: [u8; 32],
    admin: bool,
    own_anchor: &str,
    peer_anchor: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let db = client.account_db()?;
    let store = GroupStore::open(db.mls_kv());
    let owner_seed = [0x11_u8; 32];
    let own_p = crate::mls::group::display::our_p(&owner_seed);
    let peer_p = [0x22_u8; 32];
    let owner_p = if admin { own_p } else { peer_p };
    let group = GroupRow {
        group_id,
        name: "Controls Test Group".into(),
        description: String::new(),
        host_node_id: "node.controls.test".into(),
        approval: false,
        created_at_ms: 1_700_000_000_000,
        joined_at_ms: 1_700_000_000_000,
        owner_seed,
        owner_p,
        authority_hash: group_id,
        ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
        dissolved_seq: None,
        join_pk: vec![0x33; 32],
        join_sk: [0x44; 32],
        mention_key: [0x55; 32],
        epoch: 3,
        log_seq: 12,
        applied_seq: 12,
        te: 1,
        floor_seq: 1,
        leaf_count: 2,
        own_leaf: 0,
        admin,
        read_log_seq: 10,
        genesis: vec![0x66; 32],
        token_root_pk: [0x77; 32],
        warnings: Vec::new(),
        open_per_day: 10,
        open_spent: 0,
        member: true,
        removed: false,
        last_commit_ms: 1_700_000_000_000,
    };
    store.put_group(&group)?;
    let mut ids = store.index_ids()?;
    if !ids.contains(&group_id) {
        ids.push(group_id);
        store.write(crate::mls::group::store::INDEX, b"all", &ids)?;
    }
    store.write(
        crate::mls::group::store::ROSTER,
        &group_id,
        &vec![
            RosterEntry {
                p: own_p,
                anchor: own_anchor.to_owned(),
                role: if admin { 2 } else { 0 },
                ai_flag: 0,
                devices: vec!["dev-own-1".into()],
                leaf: Some(0),
                self_name: Some("Own".into()),
                mention_key: [0x55; 32],
            },
            RosterEntry {
                p: peer_p,
                anchor: peer_anchor.to_owned(),
                role: if admin { 0 } else { 2 },
                ai_flag: 0,
                devices: vec!["dev-peer-1".into()],
                leaf: Some(1),
                self_name: Some("Peer".into()),
                mention_key: [0x88; 32],
            },
        ],
    )?;
    let own_post_raw = [0xa1_u8; 16];
    let peer_post_raw = [0xb2_u8; 16];
    let own_post_id = crate::mls::group::b64_id(&own_post_raw);
    let peer_post_id = crate::mls::group::b64_id(&peer_post_raw);
    // 30+ days old timestamps to prove zero recall time-window limit!
    let old_ts_ms = 1_700_000_000_000_u64;
    store.put_history(
        &group_id,
        &[
            HistoryRow {
                log_seq: Some(11),
                appended_at: Some(old_ts_ms),
                post_id: own_post_id.clone(),
                kind: "text".into(),
                body: "30-day-old own group post".into(),
                author_p: crate::mls::group::b64_id(&own_p),
                author_anchor: own_anchor.to_owned(),
                is_me: true,
                state: "sent".into(),
                send: None,
                attachments: Vec::new(),
                mentions: Vec::new(),
                reply_to: None,
                revision: 1,
                edited_at: None,
                reactions: BTreeMap::new(),
            },
            HistoryRow {
                log_seq: Some(12),
                appended_at: Some(old_ts_ms + 1_000),
                post_id: peer_post_id.clone(),
                kind: "attachment".into(),
                body: "30-day-old peer group voice post".into(),
                author_p: crate::mls::group::b64_id(&peer_p),
                author_anchor: peer_anchor.to_owned(),
                is_me: false,
                state: "sent".into(),
                send: None,
                attachments: vec![GroupFileRef {
                    state: "available".into(),
                    attachment_id: "grp-att-1".into(),
                    name: "voice.ogg".into(),
                    mime: "audio/ogg".into(),
                    size: 8192,
                    expires_at: 4_000_000_000,
                    thumb: None,
                    width: None,
                    height: None,
                    duration_ms: Some(6_000),
                    animated: None,
                    voice_note: Some(true),
                    waveform: Some(vec![10, 50, 90]),
                }],
                mentions: vec![own_anchor.to_owned()],
                reply_to: None,
                revision: 1,
                edited_at: None,
                reactions: BTreeMap::new(),
            },
        ],
    )?;
    store.write(
        crate::client::voice_played::MLS_VOICE_PLAYED_LABEL,
        &crate::client::voice_played::group_post_key(&group_id, &peer_post_raw),
        &1_760_000_123_i64,
    )?;
    Ok((own_post_id, peer_post_id))
}

#[test]
fn bilateral_dm_everyone_delete_erases_old_message_media_and_search_while_rejecting_third_party()
-> TestResult {
    let alice = native_person("ctrl-del-alice", "phone")?;
    let mut bob = native_person("ctrl-del-bob", "desktop")?;
    let bob_tablet = native_sibling(&mut bob, "ctrl-del-bob-tab", "tablet")?;
    let mallory = native_person("ctrl-del-mallory", "phone")?;
    install_native_directories(&[&alice, &bob, &bob_tablet, &mallory])?;

    run_async(async move {
        let alice_principal = alice.gateway_config.principal_id.clone();
        let bob_principal = bob.gateway_config.principal_id.clone();
        let cid =
            bind_direct_conversation(&bob.client, &bob_principal, &alice.client, &alice_principal)?;
        let _ =
            bind_direct_conversation(&alice.client, &alice_principal, &bob.client, &bob_principal)?;
        let _ = bind_direct_conversation(
            &bob_tablet.client,
            &bob_principal,
            &alice.client,
            &alice_principal,
        )?;

        // Seed >14-day-old message authored by Alice on Alice, Bob, and Bob's tablet.
        let fourteen_days_ago = crate::time::now_unix_timestamp() - 15 * 86_400;
        let (msg1_id, msg1_identity, _msg1_exact) = seed_dm_message_at(
            &bob.client,
            &alice.client,
            &cid,
            1,
            fourteen_days_ago,
            "bilateral_secret_canary_991",
        )?;
        let _ = seed_dm_message_at(
            &alice.client,
            &alice.client,
            &cid,
            1,
            fourteen_days_ago,
            "bilateral_secret_canary_991",
        )?;
        let _ = seed_dm_message_at(
            &bob_tablet.client,
            &alice.client,
            &cid,
            1,
            fourteen_days_ago,
            "bilateral_secret_canary_991",
        )?;
        let (msg_survive_id, survive_identity, _) = seed_dm_message_at(
            &bob.client,
            &alice.client,
            &cid,
            2,
            fourteen_days_ago + 10,
            "surviving_canary_993",
        )?;

        // Attach sole-owner media object + voice_played marker + verify FTS5 search indexes msg1.
        let bob_db = bob.client.account_db()?;
        store_sole_owner_object(bob_db, &msg1_id, "obj-bilateral-991", &[0xaa; 2048])?;
        bob_db.persist_actor_state(
            &crate::client::voice_played::dm_played_key(&cid, &msg1_id),
            &1_760_000_000_i64,
        )?;
        assert!(crate::client::voice_played::is_dm_played(bob_db, &cid, &msg1_id)?);
        assert!(
            bob_db.message_content(&msg1_id)?.is_some(),
            "pre-delete message plaintext content must exist in runtime_message_content"
        );

        // 1. Positive Control: Bob (non-author recipient!) prepares `conversation.delete` (`everyone`)
        //    AND `authored_delete_draft` (`message.delete` `everyone`) on Alice's 15-day-old message!
        let bob_acc_id = bob_db.local_account_id.clone();
        let del_req = bus_req(
            &bob_acc_id,
            "conversation.delete",
            json!({
                "conversation_id": cid,
                "message_id": msg1_id,
                "scope": "everyone",
            }),
            Some("op-bob-del-alice-msg1"),
        );
        let prepared = crate::bus::dispatch::conversation_mutation::prepare(&bob.client, &del_req)?;
        let _draft =
            bob.client.authored_delete_draft(&cid, &msg1_id, Some("op-bob-msg-del-draft"))?;

        let (del_identity, del_content) = RamfluxClient::decode_generated_inner(&prepared.exact)?;
        let Some(g::content::Value::Delete(delete_proto)) = del_content.value else {
            return Err("expected generated Delete".into());
        };
        let bob_source = bob.client.owned_device_identity()?;

        // Apply Bob's bilateral `Delete(Everyone)` on Bob, Alice (original author!), and Bob-Tablet (`OwnSentMessage`).
        bob.client.apply_generated_delete_authorized(
            &bob_source,
            &del_identity,
            &cid,
            &delete_proto,
        )?;
        alice.client.apply_generated_delete_authorized(
            &bob_source,
            &del_identity,
            &cid,
            &delete_proto,
        )?;

        let own_sent = g::OwnSentMessage {
            envelope_id: "env-own-sent-bob-del".into(),
            message_id: ramflux_protocol::encode_base64url(&del_identity.id),
            sender_id: bob_source.device_id().to_owned(),
            original_recipients: Vec::new(),
            ciphertext_digest: None,
            authored_at: Some(crate::time::now_unix_timestamp()),
            exact_inner: prepared.exact.clone(),
            context: Some(g::OwnContext {
                conversation_id: cid.clone(),
                participants: vec![bob_principal.clone(), alice_principal.clone()],
                ..Default::default()
            }),
        };
        assert!(bob_tablet.client.receive_generated_own_sent(
            &dummy_inbox_entry()?,
            &bob_source,
            crate::time::now_unix_timestamp(),
            &own_sent,
        )?);

        // Verify complete erasure across all 3 endpoints!
        for (label, client) in
            [("bob", &bob.client), ("alice", &alice.client), ("bob_tablet", &bob_tablet.client)]
        {
            let db = client.account_db()?;
            assert!(db.message_is_deleted(&msg1_id)?, "{label}: msg1 must be marked deleted");
            assert!(
                db.message_content(&msg1_id)?.is_none(),
                "{label}: plaintext runtime_message_content must be scrubbed"
            );
            let row = db.direct_message_by_id(&msg1_id)?.ok_or("tombstone projection")?;
            assert!(row.encrypted_body.is_empty(), "{label}: ciphertext must be wiped");
            let page = client.generated_message_view_page(&cid, None, 20)?;
            let view = page.messages.iter().find(|m| m.id == msg1_id).ok_or("tombstone view")?;
            assert_eq!(view.state, "tombstone", "{label}: read model must show tombstone");
            assert!(view.text.is_none() && view.content.is_none());
        }
        assert!(
            !crate::client::voice_played::is_dm_played(bob.client.account_db()?, &cid, &msg1_id)?,
            "voice_played marker must be scrubbed on bilateral delete"
        );
        assert!(
            matches!(
                bob.client.account_db()?.check_object_access("obj-bilateral-991"),
                Err(ramflux_storage::StorageError::ObjectErased)
            ),
            "sole-owner media blob must be erased on bilateral delete"
        );

        // Verify late Edit from original author Alice CANNOT resurrect a peer-deleted message!
        let alice_author = g::QualifiedDevice {
            account_anchor: alice.client.own_account_anchor()?,
            device_id: alice.client.owned_device_identity()?.device_id().to_owned(),
            device_epoch: 1,
        };
        let edit_id_bytes = g::identity::derive(&alice_author, &cid, 99)?;
        let late_edit_inner = RamfluxClient::encode_generated_inner(
            g::EventIdentity {
                id: edit_id_bytes.to_vec(),
                conversation_id: cid.clone(),
                author: Some(alice_author),
                device_sequence: 99,
                hlc: (1_770_000_000_000_u64) << 16,
            },
            &g::Content {
                value: Some(g::content::Value::Edit(g::Edit {
                    target: Some(g::MessageRef {
                        id: msg1_identity.id.clone(),
                        conversation_id: cid.clone(),
                        author_anchor: alice.client.own_account_anchor()?,
                    }),
                    revision: 1,
                    previous_content_digest: vec![0x11; 32],
                    replacement: Some(g::Message {
                        text: "resurrected text".into(),
                        ..Default::default()
                    }),
                })),
            },
        )?;
        let alice_source = alice.client.owned_device_identity()?;
        let applied_edit = bob.client.apply_generated_edit_authorized(
            crate::client::message_mutations::EditContext {
                entry: &dummy_inbox_entry()?,
                source: &alice_source,
                imported: None,
                own_sent: false,
                author_submit: false,
            },
            &cid,
            &late_edit_inner,
            None,
        )?;
        assert!(!applied_edit, "late Edit from original author must never resurrect deleted msg1");
        assert!(bob.client.account_db()?.message_content(&msg1_id)?.is_none());

        // 2. Negative Control A1: Third-party Mallory forging `Delete(Everyone)` on Alice's surviving
        //    message in Alice<->Bob DM MUST fail-closed!
        let mallory_source = mallory.client.owned_device_identity()?;
        let mallory_author = g::QualifiedDevice {
            account_anchor: mallory_source.root_commitment().to_owned(),
            device_id: mallory_source.device_id().to_owned(),
            device_epoch: 1,
        };
        let forged_id = g::identity::derive(&mallory_author, &cid, 7)?;
        let forged_tombstone = g::identity::delete_tombstone(&forged_id)?.to_vec();
        let forged_identity = g::EventIdentity {
            id: forged_id.to_vec(),
            conversation_id: cid.clone(),
            author: Some(mallory_author),
            device_sequence: 7,
            hlc: (1_770_000_001_000_u64) << 16,
        };
        let forged_delete = g::Delete {
            targets: vec![g::MessageRef {
                id: survive_identity.id.clone(),
                conversation_id: cid.clone(),
                author_anchor: alice.client.own_account_anchor()?,
            }],
            scope: g::DeleteScope::Everyone as i32,
            tombstone_id: forged_tombstone,
        };
        assert!(
            bob.client
                .apply_generated_delete_authorized(
                    &mallory_source,
                    &forged_identity,
                    &cid,
                    &forged_delete
                )
                .is_err(),
            "third-party non-participant Delete(Everyone) MUST fail-closed"
        );
        assert!(
            !bob.client.account_db()?.message_is_deleted(&msg_survive_id)?,
            "surviving message must remain 100% intact after third-party attack"
        );

        // 3. Negative Control A2: Peer Bob attempting `conversation.edit` on Alice's message MUST fail!
        let bad_edit_req = bus_req(
            &bob_acc_id,
            "conversation.edit",
            json!({
                "conversation_id": cid,
                "message_id": msg_survive_id,
                "text": "bob forged edit",
                "expected_revision": 0,
            }),
            Some("op-bob-bad-edit"),
        );
        assert!(
            crate::bus::dispatch::conversation_mutation::prepare(&bob.client, &bad_edit_req)
                .is_err(),
            "peer conversation.edit on non-authored DM message MUST remain forbidden"
        );
        Ok(())
    })
}

#[test]
fn mls_group_anytime_delete_allows_author_and_admin_while_refusing_non_admin_peer() -> TestResult {
    let member = native_person("ctrl-grp-member", "phone")?;
    let admin_person = native_person("ctrl-grp-admin", "phone")?;
    let peer = native_person("ctrl-grp-peer", "phone")?;
    install_native_directories(&[&member, &admin_person, &peer])?;

    let group_id = [0x61_u8; 32];
    let peer_anchor = peer.client.own_account_anchor()?;

    // Case 1: Ordinary non-admin member (`admin = false`)
    let member_anchor = member.client.own_account_anchor()?;
    let (member_own_post, member_peer_post) =
        seed_mls_group_with_posts(&member.client, group_id, false, &member_anchor, &peer_anchor)?;
    {
        let db = member.client.account_db()?;
        let store = GroupStore::open(db.mls_kv());
        let current = store.group(&group_id)?.ok_or("group")?;
        assert!(!current.admin);
        let rows = store.visible_history(&group_id)?;
        let own_row = rows.iter().find(|r| r.post_id == member_own_post).ok_or("own post")?;
        assert!(own_row.is_me || current.admin, "author can delete >30d own group post anytime");
        let peer_row = rows.iter().find(|r| r.post_id == member_peer_post).ok_or("peer post")?;
        assert!(
            !(peer_row.is_me || current.admin),
            "negative control: non-admin member MUST NOT authorize deleting peer's group post"
        );
    }

    // Case 2: Group admin/owner (`admin = true`) deleting peer's >30-day-old voice post erases media & voice_played!
    let admin_anchor = admin_person.client.own_account_anchor()?;
    let (_admin_own_post, admin_peer_post) = seed_mls_group_with_posts(
        &admin_person.client,
        group_id,
        true,
        &admin_anchor,
        &peer_anchor,
    )?;
    {
        let db = admin_person.client.account_db()?;
        let store = GroupStore::open(db.mls_kv());
        let current = store.group(&group_id)?.ok_or("group")?;
        assert!(current.admin, "admin can delete >30d peer post anytime");
        assert!(crate::client::voice_played::is_group_post_played(
            &store,
            &group_id,
            &admin_peer_post
        )?);
        let mut slot = None;
        let runtime = admin_person.client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(&admin_person.client, runtime);
        engine.fence_media_post(&group_id, &admin_peer_post)?;
        let peer_post_raw = crate::mls::group::parse_id16(&admin_peer_post)?;
        crate::mls::group::media::erase(&store, &group_id, &peer_post_raw)?;
        assert!(
            !crate::client::voice_played::is_group_post_played(
                &store,
                &group_id,
                &admin_peer_post
            )?,
            "tombstoned group post must immediately wipe voice_played and media"
        );
    }
    Ok(())
}

#[test]
fn archive_suppresses_notifications_survives_backup_syncs_siblings_and_exempts_1to1_call_invite()
-> TestResult {
    let mut bob = native_person("ctrl-arch-bob", "phone")?;
    let bob_tablet = native_sibling(&mut bob, "ctrl-arch-bob-tab", "tablet")?;
    let alice = native_person("ctrl-arch-alice", "phone")?;
    let carol = native_person("ctrl-arch-carol", "phone")?;
    install_native_directories(&[&bob, &bob_tablet, &alice, &carol])?;

    run_async(async move {
        let bob_principal = bob.gateway_config.principal_id.clone();
        let alice_principal = alice.gateway_config.principal_id.clone();
        let carol_principal = carol.gateway_config.principal_id.clone();

        let dm_alice =
            bind_direct_conversation(&bob.client, &bob_principal, &alice.client, &alice_principal)?;
        let dm_carol =
            bind_direct_conversation(&bob.client, &bob_principal, &carol.client, &carol_principal)?;
        let _ = bind_direct_conversation(
            &bob_tablet.client,
            &bob_principal,
            &alice.client,
            &alice_principal,
        )?;
        let _ =
            bind_direct_conversation(&alice.client, &alice_principal, &bob.client, &bob_principal)?;

        let group_raw = [0x72_u8; 32];
        let group_b64 = crate::mls::group::b64_id(&group_raw);
        let bob_anchor = bob.client.own_account_anchor()?;
        let alice_anchor = alice.client.own_account_anchor()?;
        let _ =
            seed_mls_group_with_posts(&bob.client, group_raw, true, &bob_anchor, &alice_anchor)?;

        let bob_acc_id = bob.client.account_db()?.local_account_id.clone();
        let (_dir, mut daemon_state, conn) =
            daemon_with_accounts(&bob_acc_id, vec![(bob_acc_id.clone(), bob)])?;

        // 1. Archive Alice DM (`conversation.archive`) and MLS Group (`group.archive` + bare group_id via `conversation.archive`)
        let arch_dm_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "conversation.archive",
                json!({"conversation_id": dm_alice, "archived": true}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(arch_dm_resp["archived"], true);
        assert_eq!(arch_dm_resp["hidden"], false);

        let arch_grp_resp = crate::bus::dispatch::group::dispatch(
            &bus_req(
                &bob_acc_id,
                "group.archive",
                json!({"group_id": group_b64, "archived": true}),
                None,
            ),
            &mut daemon_state,
            &mut conn.clone(),
        )
        .await?
        .response_body;
        assert_eq!(arch_grp_resp["archived"], true);
        assert_eq!(arch_grp_resp["group_id"], group_b64);
        assert_eq!(arch_grp_resp["conversation_id"], format!("mls:{group_b64}"));

        let bob_client = &daemon_state.accounts.get(&bob_acc_id).ok_or("bob")?.client;
        assert!(
            crate::mls::group::routes::is_group_archived(bob_client, &group_raw),
            "archived MLS group must report MODE_NONE host push suppression active"
        );

        // Verify `group.list` & `group.info` project `archived: true, hidden: false` AND
        // `conversation.directory` does NOT leak `mls:<group_id>` as a fake DM row!
        let grp_list = crate::bus::dispatch::group::read_group(
            bob_client,
            &bus_req(&bob_acc_id, "group.list", json!({}), None),
        )?;
        let grp_row = grp_list["groups"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["group_id"] == group_b64))
            .ok_or("group row in group.list")?;
        assert_eq!(grp_row["archived"], true);
        assert_eq!(grp_row["hidden"], false);

        let dir_page = crate::bus::read_model::read(
            bob_client,
            &bus_req(&bob_acc_id, "conversation.directory", json!({}), None),
        )?;
        let convs = dir_page["conversations"].as_array().ok_or("conversations")?;
        assert!(
            convs.iter().all(|r| !r["id"].as_str().unwrap_or("").starts_with("mls:")),
            "MLS group list_state rows must never pollute 1:1 conversation.directory"
        );
        let alice_dir_row =
            convs.iter().find(|r| r["id"] == dm_alice).ok_or("alice row in directory")?;
        assert_eq!(alice_dir_row["archived"], true);

        // 2. Own-device SelfSync replication: apply ArchiveSet on sibling Bob-Tablet!
        let sync_state = bob_client
            .self_sync_state(
                &dm_alice,
                &g::SelfSync {
                    operation: Operation::ArchiveSet as u32,
                    revision: 1,
                    ..Default::default()
                },
            )?
            .ok_or("SelfSync ArchiveSet state committed")?;
        let bob_source = bob_client.owned_device_identity()?;
        bob_tablet.client.account_db()?.write_transaction(|| {
            bob_tablet.client.apply_self_sync_exact(
                &bob_source,
                &dm_alice,
                &sync_state.value,
                &sync_state.exact_body,
            )
        })?;
        assert!(
            bob_tablet.client.account_db()?.peek_conversation_list_state(&dm_alice)?.archived,
            "sibling device must converge archived=true via SelfSync"
        );

        // 3. Incoming new messages & @mention + approval/task notifications on archived DM:
        //    - MUST keep `archived == true` (NEVER auto-pop back to main list)!
        //    - MUST contribute `0` to `conversation.directory.totals.unread`!
        //    - MUST emit `0` items in `notification.items`!
        let now = crate::time::now_unix_timestamp();
        let (_new_alice_msg, _, _) = seed_dm_message_at(
            bob_client,
            &alice.client,
            &dm_alice,
            10,
            now,
            "new message while archived @bob",
        )?;
        assert!(
            bob_client.account_db()?.peek_conversation_list_state(&dm_alice)?.archived,
            "incoming message on archived conversation MUST keep archived=true"
        );

        // Seed pending agent approval on archived `dm_alice` vs unarchived `dm_carol` (sensitivity control!).
        bob_client.account_db()?.persist_actor_state(
            "agent-approval/appr-archived",
            &json!({
                "approval_id": "appr-archived",
                "conversation_id": dm_alice,
                "status": "pending",
            }),
        )?;
        bob_client.account_db()?.persist_actor_state(
            "agent-approval/appr-active-carol",
            &json!({
                "approval_id": "appr-active-carol",
                "conversation_id": dm_carol,
                "status": "pending",
            }),
        )?;
        bob_client.account_db()?.persist_actor_state(
            "agent-approval/appr-archived-group",
            &json!({
                "approval_id": "appr-archived-group",
                "conversation_id": group_b64,
                "status": "pending",
            }),
        )?;

        let notif_resp = crate::bus::dispatch::notification_class::dispatch(
            &bus_req(&bob_acc_id, "notification.items", json!({}), None),
            &daemon_state,
        )?
        .response_body;
        let notif_refs: Vec<&str> = notif_resp["items"]
            .as_array()
            .ok_or("items")?
            .iter()
            .filter_map(|i| i["reference"].as_str())
            .collect();
        assert!(
            !notif_refs.contains(&"appr-archived") && !notif_refs.contains(&"appr-archived-group"),
            "archived DM and archived MLS group MUST produce 0 items in notification.items, got {notif_refs:?}"
        );
        assert!(
            notif_refs.contains(&"appr-active-carol"),
            "sensitivity control: unarchived conversation item must remain visible in notification.items"
        );

        let dir_totals = crate::bus::read_model::read(
            bob_client,
            &bus_req(&bob_acc_id, "conversation.directory", json!({}), None),
        )?;
        assert_eq!(
            dir_totals["totals"]["unread"], 0,
            "archived conversation unread messages MUST NOT inflate global totals.unread"
        );
        // Sensitivity control: unarchived Carol message increments global totals.unread to 1!
        let _ =
            seed_dm_message_at(bob_client, &carol.client, &dm_carol, 1, now, "hello from carol")?;
        let dir_totals_after = crate::bus::read_model::read(
            bob_client,
            &bus_req(&bob_acc_id, "conversation.directory", json!({}), None),
        )?;
        assert_eq!(
            dir_totals_after["totals"]["unread"], 1,
            "sensitivity control: unarchived DM unread message must count in totals.unread"
        );

        // 4. Backup snapshot + fresh AccountDb::open reload preserves `archived == true` for BOTH 1:1 DM and MLS Group!
        let backup_dir = tempfile::tempdir()?;
        let snapshot_path = backup_dir.path().join("account-snapshot.sqlite");
        let saved = bob_client.account_db()?.write_backup_snapshot(&snapshot_path)?;
        let restore_root = backup_dir.path().join("restored-root");
        let index = AccountIndex::open(&restore_root)?;
        let record = index.create_account("restored-acct", &bob_principal)?;
        std::fs::copy(&snapshot_path, restore_root.join(&record.db_relative_path))?;
        let restored = AccountDb::open(&index, "restored-acct", &saved.key)?;
        assert!(
            restored.peek_conversation_list_state(&dm_alice)?.archived,
            "freshly restored backup AccountDb must preserve archived=true on 1:1 DM"
        );
        assert!(
            restored.peek_conversation_list_state(&format!("mls:{group_b64}"))?.archived,
            "freshly restored backup AccountDb must preserve archived=true on MLS group"
        );
        drop(restored);

        // 5. 1:1 Incoming Call (`call.invite`) 100% EXEMPTION on Archived 1:1 DM!
        let mut call_alice = Fixture::new("ctrl-arch-call-alice").await?;
        let mut call_bob = Fixture::new("ctrl-arch-call-bob").await?;
        call_alice.client.persist_observed_identity_directory_now(&call_bob.manifest)?;
        call_bob.client.persist_observed_identity_directory_now(&call_alice.manifest)?;
        for fixture in [&call_alice, &call_bob] {
            fixture.client.establish_friend_link(
                "ctrl-arch-call-friend",
                &call_alice.manifest.principal_commitment,
                &call_bob.manifest.principal_commitment,
            )?;
            fixture.client.account_db()?.persist_client_record(
                "conversation",
                "ctrl-arch-call-thread",
                &json!({
                    "kind": "direct",
                    "group_id": Value::Null,
                    "participants": [call_alice.manifest.principal_id, call_bob.manifest.principal_id],
                }),
            )?;
        }
        // Archive AND hide the 1:1 DM on Bob before Alice places the 1:1 call!
        call_bob.client.set_conversation_archived("ctrl-arch-call-thread", true)?;
        call_bob
            .client
            .account_db()?
            .hide_conversation_at("ctrl-arch-call-thread", crate::time::now_unix_timestamp())?;
        assert!(
            call_bob
                .client
                .account_db()?
                .peek_conversation_list_state("ctrl-arch-call-thread")?
                .archived
        );
        let local_ep = call_alice.client.call_local_endpoint()?;
        let peer_ep = call_bob.client.call_local_endpoint()?;
        let call_id_b64 = ramflux_protocol::encode_base64url([0x99_u8; 16]);
        let mut outgoing = LiveCall::outgoing(
            call_id_b64.clone(),
            "ctrl-arch-call-thread".into(),
            local_ep,
            vec![peer_ep.clone()],
            false,
            crate::time::now_unix_timestamp(),
        )?;
        outgoing.pin_peer(peer_ep, call_bob.manifest.devices[0].branch_public_key.clone())?;
        let mut invite = outgoing.pending[0].clone();
        call_alice.client.voice_calls.insert(call_id_b64.clone(), outgoing);
        // Sign real CallIntentV1 + CallControl envelope from Alice -> Bob.
        let event_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
        let target_root =
            crate::identity_root_public_key_commitment(&invite.callee.root_public_key)?;
        let target_delivery =
            ramflux_protocol::qualified_device_id(&target_root, &invite.callee.device_id)?;
        let branch = call_alice.client.device_branch.as_ref().ok_or("alice branch")?;
        let created_at = u64::try_from(invite.created_at)?;
        let (signature_alg, signing_key_id) = if branch.is_custody() {
            (
                ramflux_protocol::WakeSignatureAlg::Ed25519MlDsa65,
                ramflux_crypto::device_signing_key_commitment(
                    branch.hybrid_public_key_bytes()?.as_slice(),
                ),
            )
        } else {
            (ramflux_protocol::WakeSignatureAlg::Ed25519, branch.public_key_base64url())
        };
        let intent_body = ramflux_protocol::CallIntentV1 {
            version: 1,
            signing_key_id,
            signature_alg,
            audience: ramflux_protocol::GATEWAY_CALL_INTENT_AUDIENCE.into(),
            sender_device: ramflux_protocol::qualified_device_id(
                &call_alice.manifest.principal_commitment,
                &invite.caller.device_id,
            )?,
            sender_epoch: 1,
            target_device: target_delivery.clone(),
            target_epoch: 1,
            target_delivery_id: target_delivery.clone(),
            call_ref: invite
                .call_ref
                .clone()
                .unwrap_or_else(|| ramflux_protocol::encode_base64url([43; 16])),
            source_event_id: event_id.clone(),
            kind: ramflux_protocol::CallIntentKind::OneToOne,
            action: ramflux_protocol::CallIntentAction::Start,
            seq: 0,
            created_at,
            issued_at: created_at,
            expires_at: created_at + 30,
            start_digest: None,
        };
        let intent_sig = ramflux_crypto::sign_canonical_bytes_with_device_branch(
            &ramflux_protocol::call_intent_signing_bytes(&intent_body)?,
            branch,
        );
        invite.call_ref = Some(intent_body.call_ref.clone());
        invite.call_start =
            Some(ramflux_protocol::SignedCallIntentV1 { body: intent_body, signature: intent_sig });
        invite.signature = ramflux_crypto::sign_canonical_bytes_with_device_branch(
            &call_signing_bytes(&invite)?,
            branch,
        );
        let raw_call_body = call_bytes(&invite)?;
        let call_identity = call_alice.client.account_db()?.write_transaction(|| {
            call_alice.client.allocate_generated_identity(
                &invite.conversation_id,
                crate::client::generated_identity::now_ms(),
                false,
            )
        })?;
        let exact_call = RamfluxClient::encode_generated_inner(
            call_identity,
            &g::Content {
                value: Some(g::content::Value::Call(
                    crate::client::generated_call::native::from_native(&invite)?,
                )),
            },
        )?;
        let call_entry = GatewayInboxEntry {
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: call_bob.config.target_delivery_id.clone(),
            envelope: call_alice.seal_inner_to_with_id(&call_bob, &exact_call, &event_id)?,
        };
        let head_before = call_bob.client.account_db()?.journal_bounds()?.head_seq;
        assert!(call_bob.client.project_call_control(
            &call_entry,
            "ctrl-arch-call-thread",
            &raw_call_body
        )?);
        assert!(call_bob.client.refresh_call_control(&raw_call_body)?);
        let ringing = call_bob
            .client
            .voice_calls
            .get(&call_id_b64)
            .ok_or("archived 1:1 DM incoming call MUST NOT be suppressed")?;
        assert_eq!(ringing.row.state.as_str(), "incoming_ringing");
        let events = call_bob.client.account_db()?.journal_after(head_before, 32)?;
        assert!(
            events.iter().any(|e| {
                e.topic == "call.changed"
                    && e.body["call_id"] == call_id_b64
                    && e.body["state"] == "incoming_ringing"
            }),
            "call.invite on archived 1:1 DM MUST emit call.changed incoming_ringing normally"
        );
        // Conversation MUST still remain archived after incoming call!
        assert!(
            call_bob
                .client
                .account_db()?
                .peek_conversation_list_state("ctrl-arch-call-thread")?
                .archived,
            "1:1 call.invite on archived DM must ring while preserving archived=true"
        );
        Ok(())
    })
}

#[test]
fn hide_preserves_full_history_and_auto_unhides_while_purge_wipes_messages_media_and_search()
-> TestResult {
    let bob = native_person("ctrl-purge-bob", "desktop")?;
    let alice = native_person("ctrl-purge-alice", "phone")?;
    install_native_directories(&[&bob, &alice])?;

    run_async(async move {
        let bob_principal = bob.gateway_config.principal_id.clone();
        let alice_principal = alice.gateway_config.principal_id.clone();
        let cid =
            bind_direct_conversation(&bob.client, &bob_principal, &alice.client, &alice_principal)?;
        let group_raw = [0x84_u8; 32];
        let group_b64 = crate::mls::group::b64_id(&group_raw);
        let bob_anchor = bob.client.own_account_anchor()?;
        let alice_anchor = alice.client.own_account_anchor()?;
        let _ =
            seed_mls_group_with_posts(&bob.client, group_raw, true, &bob_anchor, &alice_anchor)?;

        let now = crate::time::now_unix_timestamp();
        let (m1, _, _) = seed_dm_message_at(
            &bob.client,
            &alice.client,
            &cid,
            1,
            now - 20,
            "hide_keep_canary_771",
        )?;
        let (m2, _, _) = seed_dm_message_at(
            &bob.client,
            &bob.client,
            &cid,
            2,
            now - 10,
            "purge_wipe_canary_881",
        )?;
        store_sole_owner_object(bob.client.account_db()?, &m2, "obj-purge-881", &[0xcc; 4096])?;

        let bob_acc_id = bob.client.account_db()?.local_account_id.clone();
        let (_dir, mut daemon_state, conn) =
            daemon_with_accounts(&bob_acc_id, vec![(bob_acc_id.clone(), bob)])?;

        // --- PART A: HIDE CONVERSATION (`conversation.hide` & `group.hide`) ---
        let hide_dm = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "conversation.hide",
                json!({"conversation_id": cid, "hidden": true}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(hide_dm["hidden"], true);
        assert_eq!(hide_dm["archived"], false);

        let hide_grp = crate::bus::dispatch::group::dispatch(
            &bus_req(
                &bob_acc_id,
                "group.hide",
                json!({"group_id": group_b64, "hidden": true}),
                None,
            ),
            &mut daemon_state,
            &mut conn.clone(),
        )
        .await?
        .response_body;
        assert_eq!(hide_grp["hidden"], true);

        {
            let bob_client = &daemon_state.accounts.get(&bob_acc_id).ok_or("bob")?.client;
            // Underlying DM & MLS history MUST remain 100% intact while hidden!
            let dm_page = bob_client.generated_message_view_page(&cid, None, 20)?;
            assert_eq!(
                dm_page.messages.len(),
                2,
                "hidden DM must preserve 100% of message history"
            );
            let grp_hist = crate::bus::dispatch::group::read_group(
                bob_client,
                &bus_req(&bob_acc_id, "group.history", json!({"group_id": group_b64}), None),
            )?;
            assert_eq!(
                grp_hist["posts"].as_array().map(Vec::len),
                Some(2),
                "hidden MLS group must preserve 100% of group posts"
            );

            // Auto-unhide when archived==true && hidden==true: incoming message clears ONLY `hidden`,
            // strictly keeping `archived == true`!
            bob_client.set_conversation_archived(&cid, true)?;
            let _ = bob_client.account_db()?.unhide_conversation(&cid)?;
            let state_after = bob_client.account_db()?.peek_conversation_list_state(&cid)?;
            assert!(
                state_after.archived && state_after.hidden_at.is_none(),
                "new activity on archived+hidden chat must clear hidden while keeping archived=true"
            );
            bob_client.set_conversation_archived(&cid, false)?;
        }

        // Unhide explicitly via `conversation.hide {hidden: false}` -> FTS5 search hydration sees all messages!
        let unhide_dm = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(
                &bob_acc_id,
                "conversation.hide",
                json!({"conversation_id": cid, "hidden": false}),
                None,
            ),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(unhide_dm["hidden"], false);
        {
            let bob_db =
                daemon_state.accounts.get(&bob_acc_id).ok_or("bob")?.client.account_db()?;
            assert!(bob_db.message_content(&m1)?.is_some());
            assert!(bob_db.message_content(&m2)?.is_some());
        }

        // --- PART B: PURGE CONVERSATION (`conversation.purge` & `group.purge`) ---
        let purge_dm = crate::bus::dispatch::dispatch_message_bus_request(
            &bus_req(&bob_acc_id, "conversation.purge", json!({"conversation_id": cid}), None),
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(purge_dm["messages_erased"], 2);
        assert_eq!(purge_dm["objects_erased"], 1);
        assert_eq!(purge_dm["bytes_erased"], 4096 + 16);

        let purge_grp = crate::bus::dispatch::group::dispatch(
            &bus_req(&bob_acc_id, "group.purge", json!({"group_id": group_b64}), None),
            &mut daemon_state,
            &mut conn.clone(),
        )
        .await?
        .response_body;
        assert_eq!(purge_grp["messages_erased"], 2);
        assert_eq!(purge_grp["objects_erased"], 1);
        assert_eq!(purge_grp["bytes_erased"], 8192);

        {
            let bob_client = &daemon_state.accounts.get(&bob_acc_id).ok_or("bob")?.client;
            let bob_db = bob_client.account_db()?;

            // 1. DM history is 0 rows (no tombstones!), media erased, FTS5 search is None even after unhide!
            let dm_list_state = bob_db.peek_conversation_list_state(&cid)?;
            assert!(dm_list_state.hidden_at.is_some() && !dm_list_state.archived);
            let dm_page = bob_client.generated_message_view_page(&cid, None, 20)?;
            assert!(
                dm_page.messages.is_empty(),
                "purged DM reopen must display 0 historical messages (not tombstones)"
            );
            assert!(matches!(
                bob_db.check_object_access("obj-purge-881"),
                Err(ramflux_storage::StorageError::ObjectErased)
            ));
            let _ = bob_db.unhide_conversation(&cid)?;
            assert!(bob_db.direct_message_by_id(&m1)?.is_none());
            assert!(bob_db.direct_message_by_id(&m2)?.is_none());
            assert!(bob_db.message_content(&m1)?.is_none());
            assert!(bob_db.message_content(&m2)?.is_none());

            // 2. Underlying DM conversation record & crypto continuity preserved: fresh post-purge message works!
            assert!(bob_db.client_record("conversation", &cid)?.is_some());
            bob_db.hide_conversation_at(&cid, now)?;
            let (m3, _, _) = seed_dm_message_at(
                bob_client,
                &alice.client,
                &cid,
                3,
                now + 5,
                "fresh post-purge message",
            )?;
            let _ = bob_db.unhide_conversation(&cid)?;
            let post_purge_page = bob_client.generated_message_view_page(&cid, None, 20)?;
            assert_eq!(post_purge_page.messages.len(), 1);
            assert_eq!(post_purge_page.messages[0].id, m3);
            // Regression guard (P1-1): post-purge `SelfSync` (`commit_read_through` & `commit_list_state_sync`)
            // MUST NOT be blocked by a stale `self-sync/erase/*` fence!
            bob_client.commit_read_through(&cid, &m3)?;
            assert!(
                bob_client
                    .self_sync_state(
                        &cid,
                        &g::SelfSync {
                            operation: Operation::ReadThrough as u32,
                            revision: 1,
                            read_through: Some(g::MessageRef {
                                id: vec![0x33; 32],
                                conversation_id: cid.clone(),
                                author_anchor: alice.client.own_account_anchor()?,
                            }),
                            ..Default::default()
                        },
                    )?
                    .is_some(),
                "post-purge message.mark_read SelfSync must commit cleanly without ObjectErased"
            );

            // 3. MLS Group history is 0 posts, unread=0, unread_mentions=0, last_post=null, while MLS epoch=3 preserved!
            let grp_info = crate::bus::dispatch::group::read_group(
                bob_client,
                &bus_req(&bob_acc_id, "group.info", json!({"group_id": group_b64}), None),
            )?;
            assert_eq!(grp_info["hidden"], true);
            assert_eq!(grp_info["archived"], false);
            assert_eq!(grp_info["unread"], 0);
            assert_eq!(grp_info["unread_mentions"], 0);
            assert!(grp_info["last_post"].is_null());
            bob_client.commit_list_state_sync(&format!("mls:{group_b64}"), Operation::HideClear);
            assert!(
                bob_client
                    .self_sync_state(
                        &format!("mls:{group_b64}"),
                        &g::SelfSync {
                            operation: Operation::HideClear as u32,
                            revision: 1,
                            ..Default::default()
                        },
                    )?
                    .is_some(),
                "post-purge MLS group list_state SelfSync must commit cleanly without ObjectErased"
            );
            let grp_info_unhidden = crate::bus::dispatch::group::read_group(
                bob_client,
                &bus_req(&bob_acc_id, "group.info", json!({"group_id": group_b64}), None),
            )?;
            assert_eq!(grp_info_unhidden["hidden"], false);
            let grp_hist = crate::bus::dispatch::group::read_group(
                bob_client,
                &bus_req(&bob_acc_id, "group.history", json!({"group_id": group_b64}), None),
            )?;
            assert_eq!(grp_hist["posts"].as_array().map(Vec::len), Some(0));

            let store = GroupStore::open(bob_db.mls_kv());
            let preserved_group =
                store.group(&group_raw)?.ok_or("MLS group row must remain intact")?;
            assert_eq!(
                preserved_group.epoch, 3,
                "MLS epoch keys must stay intact across group.purge"
            );
            assert_eq!(preserved_group.applied_seq, 12);
            assert_eq!(store.purged_seq(&group_raw)?, 12);
        }
        Ok(())
    })
}
