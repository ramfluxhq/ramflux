// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Module gate rows for the unified read model.
//! Ciphertext, sender authority, the committed binding and pair crypto are real; the node entry
//! check runs before every apply. The process-level rows live in `apps/rf/tests`.
use super::*;

fn text(value: &str) -> g::content::Value {
    g::content::Value::Message(g::Message { text: value.into(), ..Default::default() })
}

fn view<'a>(
    views: &'a [crate::typed_read_model::MessageView],
    id: &[u8],
) -> Result<&'a crate::typed_read_model::MessageView, SdkError> {
    let id = ramflux_protocol::encode_base64url(id);
    views.iter().find(|view| view.id == id).ok_or_else(|| invalid("view missing"))
}

fn assert_detail_and_missing_ids(
    client: &RamfluxClient,
    target_id: &str,
    sequence: u64,
) -> Result<(), SdkError> {
    let detail = client.generated_message_detail("c", target_id)?;
    assert_eq!(detail.message.text.as_deref(), Some("edited one"));
    assert_eq!(detail.message.journal_sequence, sequence);
    let missing = ramflux_protocol::encode_base64url([9_u8; 32]);
    for (id, code) in [
        (missing.as_str(), crate::bindings::GeneratedErrorCode::TargetNotFound),
        ("short", crate::bindings::GeneratedErrorCode::InvalidArgument),
    ] {
        let error = client.generated_message_detail("c", id).err().ok_or_else(|| invalid("id"))?;
        assert_eq!(crate::bindings::AdapterError::from_sdk(&error).code, code as i32);
    }

    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn read_model_serves_page_changes_and_detail_from_the_durable_store() -> Result<(), SdkError>
{
    let (a, mut b) = pair(211, 213).await?;
    commit_content(&a, &mut b, "target", text("first body zq")).await?;
    let target = g::MessageRef {
        id: generated_identity(&a, "target")?.id,
        conversation_id: "c".into(),
        author_anchor: a.client.own_account_anchor()?,
    };
    let target_id = ramflux_protocol::encode_base64url(&target.id);
    let original = b
        .client
        .account_db()?
        .message_content(&target_id)?
        .ok_or_else(|| invalid("original missing"))?;
    let digest = crate::client::message_mutations::previous_content_digest(&target, &original)?;
    commit_content(&a, &mut b, "edit-one", edit(&target, 1, digest, "edited one")).await?;
    commit_content(
        &a,
        &mut b,
        "react",
        g::content::Value::Reaction(g::Reaction {
            target: Some(target.clone()),
            token: "👍".into(),
            operation_id: Vec::new(),
            remove: false,
        }),
    )
    .await?;
    let unknown = unknown_inner(&a, "unknown-wire")?;
    let unknown_id = g::Inner::decode(unknown.as_slice())
        .map_err(|_| invalid("Inner"))?
        .identity
        .ok_or_else(|| invalid("identity"))?
        .id;
    let unknown_entry = seal(&a, &b, message("unknown-wire", "c"), &unknown)?;
    apply(&mut b, &unknown_entry).await?;

    let page = b.client.generated_message_view_page("c", None, 100)?;
    assert_eq!(page.schema, crate::typed_read_model::READ_MODEL_SCHEMA);
    assert_eq!(page.messages.len(), 2, "Edit and Reaction are state of the target, not rows");
    let edited = view(&page.messages, &target.id)?;
    assert_eq!(
        (edited.state, edited.kind, edited.text.as_deref(), edited.revision, edited.edited),
        ("content", "message", Some("edited one"), 1, true)
    );
    assert_eq!(
        (edited.reactions.len(), edited.reactions[0].token.as_str(), edited.reactions[0].count),
        (1, "👍", 1)
    );
    assert_eq!(edited.reactions[0].actors.len(), 1, "a reaction names its signed author");
    assert!(!edited.is_own && edited.erasure.is_none() && edited.unsupported.is_none());
    let placeholder = view(&page.messages, &unknown_id)?;
    assert_eq!((placeholder.state, placeholder.kind), ("unsupported", "unsupported"));
    assert!(placeholder.content.is_none() && placeholder.text.is_none());
    assert_eq!(placeholder.unsupported.as_ref().map(|view| view.kind), Some(900));
    let encoded = serde_json::to_string(&page)?;
    assert!(!encoded.contains("first body zq"), "replaced body leaked into the read model");

    assert_detail_and_missing_ids(&b.client, &target_id, edited.journal_sequence)?;

    let snapshot = b.client.generated_message_changes("c", 0, 100)?;
    assert_eq!(snapshot.changes.len(), 2);
    assert!(!snapshot.more);
    assert!(
        snapshot
            .changes
            .windows(2)
            .all(|pair| pair[0].journal_sequence <= pair[1].journal_sequence)
    );
    assert_eq!(snapshot.next_after, snapshot.snapshot_sequence);
    let idle = b.client.generated_message_changes("c", snapshot.next_after, 100)?;
    assert!(idle.changes.is_empty() && !idle.more);
    assert_eq!(idle.next_after, snapshot.next_after);

    commit_content(
        &a,
        &mut b,
        "delete",
        g::content::Value::Delete(g::Delete {
            targets: vec![target.clone()],
            scope: g::DeleteScope::Everyone as i32,
            tombstone_id: Vec::new(),
        }),
    )
    .await?;
    let erased = b.client.generated_message_changes("c", snapshot.next_after, 100)?;
    assert_eq!(erased.changes.len(), 1, "only the deleted row changed after the cursor");
    let tombstone = view(&erased.changes, &target.id)?;
    assert_eq!((tombstone.state, tombstone.kind), ("tombstone", "tombstone"));
    assert_eq!(tombstone.erasure.as_ref().map(|erasure| erasure.scope), Some("everyone"));
    assert!(tombstone.text.is_none() && tombstone.content.is_none());
    assert!(tombstone.reactions.is_empty() && tombstone.receipts.is_empty());
    assert_eq!((tombstone.revision, tombstone.edited), (0, false));
    let encoded = serde_json::to_string(&erased)?;
    assert!(!encoded.contains("edited one") && !encoded.contains("👍"));
    assert!(erased.next_after > snapshot.next_after);

    assert_cursor_bounds(&b.client, erased.snapshot_sequence)?;
    Ok(())
}

/// Regression for the delivery-page loss: more unread rows than the old 64-entry page are all
/// served, in commit order, by durable change batches alone.
#[tokio::test(flavor = "current_thread")]
async fn durable_changes_serve_a_backlog_larger_than_the_delivery_page() -> Result<(), SdkError> {
    let (a, mut b) = pair(215, 217).await?;
    let total = 70_usize;
    for index in 0..total {
        commit_content(&a, &mut b, &format!("bulk-{index}"), text(&format!("body {index}")))
            .await?;
    }
    let mut cursor = 0;
    let mut seen = std::collections::BTreeSet::new();
    let mut batches = 0;
    loop {
        let batch = b.client.generated_message_changes("c", cursor, 32)?;
        assert!(batch.next_after >= cursor, "cursor moved backwards");
        for change in &batch.changes {
            assert!(cursor == 0 || change.journal_sequence > cursor);
            assert!(seen.insert(change.id.clone()), "row delivered twice");
        }
        cursor = batch.next_after;
        batches += 1;
        if !batch.more {
            break;
        }
        assert!(batches < 16, "change batches do not terminate");
    }
    assert_eq!(seen.len(), total, "a committed message was not served");
    assert!(batches >= 3);
    for index in [0, 63, 64, total - 1] {
        let id = ramflux_protocol::encode_base64url(
            generated_identity(&a, &format!("bulk-{index}"))?.id,
        );
        assert_eq!(
            b.client.generated_message_detail("c", &id)?.message.text,
            Some(format!("body {index}"))
        );
    }
    Ok(())
}

/// Tampered committed-binding row: an entry whose bound outer fields were altered is refused
/// and nothing reaches the read model. Calibration: the untouched entry is served.
#[tokio::test(flavor = "current_thread")]
async fn tampered_committed_binding_is_refused_and_never_served() -> Result<(), SdkError> {
    let (a, mut b) = pair(219, 221).await?;
    commit_content(&a, &mut b, "calibration", text("calibration body")).await?;
    assert_eq!(b.client.generated_message_changes("c", 0, 100)?.changes.len(), 1);

    let raw = RamfluxClient::encode_generated_inner(
        generated_identity(&a, "tampered")?,
        &g::Content { value: Some(text("must never be served")) },
    )?;
    let entry = seal(&a, &b, message("tampered", "c"), &raw)?;
    let mut variants = Vec::new();
    let mut changed = entry.clone();
    changed.envelope.payload_hash = ramflux_protocol::encode_base64url([0x5a_u8; 32]);
    variants.push(("payload hash", changed));
    let mut changed = entry.clone();
    changed.envelope.collapse_tag = Some(ramflux_protocol::encode_base64url([0_u8; 32]));
    variants.push(("collapse tag", changed));
    let mut changed = entry.clone();
    changed.envelope.delivery_mode = Some("ephemeral".into());
    variants.push(("delivery mode", changed));
    for (name, tampered) in variants {
        assert!(apply(&mut b, &tampered).await.is_err(), "tampered {name} was accepted");
        let served = b.client.generated_message_changes("c", 0, 100)?;
        assert_eq!(served.changes.len(), 1, "tampered {name} reached the read model");
        assert!(!serde_json::to_string(&served)?.contains("must never be served"));
        assert_eq!(b.client.generated_message_view_page("c", None, 100)?.messages.len(), 1);
    }
    Ok(())
}

fn assert_cursor_bounds(client: &RamfluxClient, sequence: u64) -> Result<(), SdkError> {
    let future = client.generated_message_changes("c", sequence + 1_000, 100);
    let error = future.err().ok_or_else(|| invalid("future cursor accepted"))?;
    assert_eq!(
        crate::bindings::AdapterError::from_sdk(&error).code,
        crate::bindings::GeneratedErrorCode::ResyncRequired as i32
    );
    for limit in [0, 101] {
        assert!(client.generated_message_changes("c", 0, limit).is_err());
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn read_model_splits_the_hlc_so_the_whole_view_stays_inside_the_ingress_guard()
-> Result<(), SdkError> {
    let (a, mut b) = pair(221, 223).await?;
    commit_content(&a, &mut b, "target", text("hlc body")).await?;
    let identity = generated_identity(&a, "target")?;
    let target_id = ramflux_protocol::encode_base64url(&identity.id);
    let detail = b.client.generated_message_detail("c", &target_id)?;
    let json = serde_json::to_vec(&detail)?;
    let value: serde_json::Value = serde_json::from_slice(&json)?;
    let message = &value["message"];
    assert!(message.get("hlc").is_none(), "the packed hlc field must not be emitted");
    assert_eq!(message["hlc_ms"], identity.hlc >> 16);
    assert_eq!(message["hlc_logical"], identity.hlc & 0xffff);
    ramflux_protocol::validate_i_json_bytes(&json)?;
    assert_eq!(
        message["device_sequence"],
        format!("{:020}", identity.device_sequence),
        "device_sequence is a zero-padded 20-digit decimal string"
    );
    assert!(
        message["hlc_ms"].as_u64().is_some_and(|ms| ms < 1 << 53),
        "the millisecond part must stay inside the I-JSON safe range"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn sibling_unsupported_projection_marks_is_own_and_keeps_unread_at_zero_while_peer_counts_unread()
-> Result<(), SdkError> {
    let a = Box::pin(Fixture::native("alice", 227)).await?;
    let mut b = Box::pin(Fixture::native("bob", 229)).await?;
    let b_sibling = {
        let Some(native) = b.native.as_mut() else {
            return Err(invalid("primary native fixture missing"));
        };
        std::mem::swap(&mut b.client, &mut native.client);
        let enrolled = Box::pin(native.enroll_sibling("bob_desktop", "bob_desktop_5")).await;
        std::mem::swap(&mut b.client, &mut native.client);
        let mut sibling_native =
            enrolled.map_err(|error| invalid(&format!("enroll_sibling failed: {error}")))?;
        let sibling_client = std::mem::take(&mut sibling_native.client);
        Fixture {
            root: sibling_native.root.0.clone(),
            client: sibling_client,
            id: "bob_desktop_5".to_owned(),
            native: Some(Box::new(sibling_native)),
        }
    };

    let a_manifest = a.manifest()?;
    let b_manifest = b.manifest()?;
    for local in [&b, &b_sibling] {
        local.client.persist_observed_identity_directory_now(&b_manifest)?;
        local.client.persist_observed_identity_directory_now(&a_manifest)?;
        local.client.establish_friend_link(
            "link",
            &local.client.own_account_anchor()?,
            &a.client.own_account_anchor()?,
        )?;
        let decoded = g::NativeDeviceManifest::decode(
            local.client.encode_generated_task_manifest(&a_manifest)?.as_slice(),
        )
        .map_err(|_| invalid("native peer manifest"))?;
        let link = local.client.account_db()?.friend_link("link")?;
        local.client.receive_generated_own_contact(&g::OwnContactSync {
            manifest: Some(decoded),
            link: Some(g::FriendLinkRecord {
                link_id: link.link_id,
                requester_id: link.requester_id,
                target_id: link.target_id,
                state: link.state,
                remove_scope: link.remove_scope,
                blocked: link.blocked,
                capability_revoked_at: link.capability_revoked_at,
            }),
            ..Default::default()
        })?;
    }
    a.client.persist_observed_identity_directory_now(&b_manifest)?;
    a.client.establish_friend_link(
        "link",
        &a.client.own_account_anchor()?,
        &b.client.own_account_anchor()?,
    )?;
    let decoded_b = g::NativeDeviceManifest::decode(
        a.client.encode_generated_task_manifest(&b_manifest)?.as_slice(),
    )
    .map_err(|_| invalid("native bob manifest"))?;
    let link_a = a.client.account_db()?.friend_link("link")?;
    a.client.receive_generated_own_contact(&g::OwnContactSync {
        manifest: Some(decoded_b),
        link: Some(g::FriendLinkRecord {
            link_id: link_a.link_id,
            requester_id: link_a.requester_id,
            target_id: link_a.target_id,
            state: link_a.state,
            remove_scope: link_a.remove_scope,
            blocked: link_a.blocked,
            capability_revoked_at: link_a.capability_revoked_at,
        }),
        ..Default::default()
    })?;

    crate::client::native_test_support::mls::ensure_dm_cohort(
        &b.client,
        &[&b_sibling.client, &a.client],
    )?;

    let dm = g::dm_scope::derive(&a.client.own_account_anchor()?, &b.client.own_account_anchor()?)
        .map_err(|_| invalid("derive canonical dm scope"))?;
    let b_reader = b.client.owned_device_identity()?;

    // 1. Negative control: peer unsupported generated frame increments unread to 1 and is_own=false.
    let peer_author = {
        let src = a.client.owned_device_identity()?;
        g::QualifiedDevice {
            account_anchor: src.root_commitment().into(),
            device_id: src.device_id().into(),
            device_epoch: 1,
        }
    };
    let peer_identity = g::EventIdentity {
        id: g::identity::derive(&peer_author, &dm, 11)
            .map_err(|_| invalid("derive peer identity"))?
            .to_vec(),
        conversation_id: dm.clone(),
        author: Some(peer_author),
        device_sequence: 11,
        hlc: 100 << 16,
    };
    let peer_msg_id = ramflux_protocol::encode_base64url(&peer_identity.id);
    let peer_unknown = g::Inner {
        layer: g::registry::PROFILE_FLOOR,
        kind: 900,
        identity: Some(peer_identity),
        body: vec![0xff, 0x00, 0x80],
    }
    .encode_to_vec();
    let mut peer_outbound = message(&peer_msg_id, &dm);
    peer_outbound.source_principal_id = a.config()?.principal_id;
    peer_outbound.sender_id = a.id.clone();
    peer_outbound.created_at = 1_000;
    let peer_entry = seal(&a, &b, peer_outbound, &peer_unknown)?;
    apply(&mut b, &peer_entry).await?;

    let peer_row = b
        .client
        .account_db()?
        .direct_message_by_id(&peer_msg_id)?
        .ok_or_else(|| invalid("peer unsupported row missing"))?;
    assert!(!peer_row.is_own, "negative control: peer unsupported frame must stay is_own = false");
    assert_eq!(b.client.account_db()?.client_conversation_totals(Some(&b_reader))?.unread, 1);

    // Mark conversation read through peer_msg_id -> unread becomes 0.
    b.client.account_db()?.mark_read(&dm, &b_reader, &peer_msg_id)?;
    assert_eq!(b.client.account_db()?.client_conversation_totals(Some(&b_reader))?.unread, 0);

    // 2. Positive control A: own-account sibling device sends a future-layer unsupported Task
    // frame (`kind = 10`, `Route::control()` over self-group, matching task_transport) in the
    // same DM after the read cursor -> must mark `is_own = true` and keep `unread = 0`!
    let sibling_author = {
        let src = b_sibling.client.owned_device_identity()?;
        g::QualifiedDevice {
            account_anchor: src.root_commitment().into(),
            device_id: src.device_id().into(),
            device_epoch: 1,
        }
    };
    let sibling_task_identity = g::EventIdentity {
        id: g::identity::derive(&sibling_author, &dm, 12)
            .map_err(|_| invalid("derive sibling task identity"))?
            .to_vec(),
        conversation_id: dm.clone(),
        author: Some(sibling_author.clone()),
        device_sequence: 12,
        hlc: 200 << 16,
    };
    let sibling_task_msg_id = ramflux_protocol::encode_base64url(&sibling_task_identity.id);
    let sibling_task_unknown = g::Inner {
        layer: g::registry::COMPILED_LAYER + 1,
        kind: 10,
        identity: Some(sibling_task_identity),
        body: g::Task { payload: Some(g::task::Payload::Control(g::TaskControl::default())) }
            .encode_to_vec(),
    }
    .encode_to_vec();
    let mut sibling_task_outbound = message(&sibling_task_msg_id, &dm);
    sibling_task_outbound.source_principal_id = b_sibling.config()?.principal_id;
    sibling_task_outbound.sender_id = b_sibling.id.clone();
    sibling_task_outbound.recipient_device_id = Some(b.id.clone());
    sibling_task_outbound.created_at = 2_000;
    let sibling_task_entry =
        seal_as(&b_sibling, &b, sibling_task_outbound, &sibling_task_unknown, Route::control())?;
    apply(&mut b, &sibling_task_entry).await?;

    // 3. Positive control B: own-account sibling device sends a future-layer unsupported
    // TaskApproval frame (`kind = 10`, `Route::control()` over self-group) -> must ALSO mark
    // `is_own = true` and keep `unread = 0`!
    let sibling_kind_identity = g::EventIdentity {
        id: g::identity::derive(&sibling_author, &dm, 13)
            .map_err(|_| invalid("derive sibling approval identity"))?
            .to_vec(),
        conversation_id: dm.clone(),
        author: Some(sibling_author),
        device_sequence: 13,
        hlc: 300 << 16,
    };
    let sibling_msg_id = ramflux_protocol::encode_base64url(&sibling_kind_identity.id);
    let sibling_unknown = g::Inner {
        layer: g::registry::COMPILED_LAYER + 1,
        kind: 10,
        identity: Some(sibling_kind_identity),
        body: g::Task {
            payload: Some(g::task::Payload::Approval(g::TaskApprovalPacket::default())),
        }
        .encode_to_vec(),
    }
    .encode_to_vec();
    let mut sibling_outbound = message(&sibling_msg_id, &dm);
    sibling_outbound.source_principal_id = b_sibling.config()?.principal_id;
    sibling_outbound.sender_id = b_sibling.id.clone();
    sibling_outbound.recipient_device_id = Some(b.id.clone());
    sibling_outbound.created_at = 3_000;
    let sibling_entry =
        seal_as(&b_sibling, &b, sibling_outbound, &sibling_unknown, Route::control())?;
    apply(&mut b, &sibling_entry).await?;

    let sibling_task_row = b
        .client
        .account_db()?
        .direct_message_by_id(&sibling_task_msg_id)?
        .ok_or_else(|| invalid("sibling task unsupported row missing"))?;
    assert!(
        sibling_task_row.is_own,
        "own-account sibling unsupported Task frame must be marked is_own = true"
    );

    let sibling_row = b
        .client
        .account_db()?
        .direct_message_by_id(&sibling_msg_id)?
        .ok_or_else(|| invalid("sibling unsupported row missing"))?;
    assert!(
        sibling_row.is_own,
        "own-account sibling unsupported frame must be marked is_own = true"
    );
    let page = b.client.generated_message_view_page(&dm, None, 100)?;
    let sibling_view = page
        .messages
        .iter()
        .find(|item| item.id == sibling_msg_id)
        .ok_or_else(|| invalid("sibling unsupported view missing"))?;
    assert!(sibling_view.is_own, "read-model view of sibling unsupported frame must be is_own");
    assert_eq!(
        b.client.account_db()?.client_conversation_totals(Some(&b_reader))?.unread,
        0,
        "sibling unsupported frame after read cursor must not increment unread total"
    );
    assert_eq!(
        b.client.account_db()?.client_conversation_metadata(&dm, Some(&b_reader))?["unread_count"],
        0,
        "conversation metadata unread_count must remain 0 after sibling unsupported frame"
    );
    assert_eq!(
        b.client
            .account_db()?
            .conversation_read_position(&dm, Some(&b_reader))?
            .first_unread_message_id,
        None
    );

    // 3. Positive control B: peer (`a`, `source != own_account_anchor`) sends a trailing identity-less
    // future-layer `KIND_CONTROL = 8` (`operation = 11` / `CONTROL_A2I`) frame in the DM after the
    // read cursor -> must retain `raw_inner_copy`, MUST NOT create a `direct_message_projection` or
    // `routed/unsupported/` ghost row, MUST keep `latest_visible_message` on `sibling_msg_id`, and
    // MUST keep `unread_count` at 0!
    let raw_before = b.client.account_db()?.unsupported_raw_quota(None)?.owners;
    let peer_ctrl_author = {
        let src = a.client.owned_device_identity()?;
        g::QualifiedDevice {
            account_anchor: src.root_commitment().into(),
            device_id: src.device_id().into(),
            device_epoch: 1,
        }
    };
    let peer_ctrl_identity = g::EventIdentity {
        id: g::identity::derive(&peer_ctrl_author, &dm, 14)
            .map_err(|_| invalid("derive peer control identity"))?
            .to_vec(),
        conversation_id: dm.clone(),
        author: Some(peer_ctrl_author),
        device_sequence: 14,
        hlc: 400 << 16,
    };
    let peer_ctrl_msg_id = ramflux_protocol::encode_base64url(&peer_ctrl_identity.id);
    let peer_a2i_control = g::Inner {
        layer: g::registry::COMPILED_LAYER + 1,
        kind: 8,
        identity: Some(peer_ctrl_identity),
        body: g::Control { operation: 99, payload: None }.encode_to_vec(),
    }
    .encode_to_vec();
    let mut peer_ctrl_outbound = message(&peer_ctrl_msg_id, &dm);
    peer_ctrl_outbound.source_principal_id = a.config()?.principal_id;
    peer_ctrl_outbound.sender_id = a.id.clone();
    peer_ctrl_outbound.created_at = 5_000;
    let peer_ctrl_entry = seal(&a, &b, peer_ctrl_outbound, &peer_a2i_control)?;
    apply(&mut b, &peer_ctrl_entry).await?;

    let db = b.client.account_db()?;
    assert!(
        db.unsupported_raw_quota(None)?.owners > raw_before,
        "peer unsupported KIND_CONTROL frame must still retain its raw_inner_copy"
    );
    assert!(
        db.direct_message_by_id(&peer_ctrl_msg_id)?.is_none(),
        "peer KIND_CONTROL=8 (operation=11) frame must never enter direct_message_projection"
    );
    assert!(
        !db.actor_state_exists(&format!("routed/unsupported/{peer_ctrl_msg_id}"))?,
        "peer non-chat KIND_CONTROL=8 frame must not publish a chat unsupported view"
    );
    assert_eq!(
        db.latest_visible_message(&dm)?.map(|(id, _)| id),
        Some(sibling_msg_id),
        "trailing peer KIND_CONTROL=8 frame must not clobber last visible chat preview"
    );
    assert_eq!(db.client_conversation_totals(Some(&b_reader))?.unread, 0);
    assert_eq!(db.client_conversation_metadata(&dm, Some(&b_reader))?["unread_count"], 0);
    assert!(!db.conversation_projection(&dm, Some(&b_reader))?.is_unread);
    Ok(())
}
