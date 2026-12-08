// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::*;

fn commitment(principal: &str) -> String {
    let seed = if principal == "alice" {
        [0x31; 32]
    } else {
        ramflux_crypto::blake3_256("ramflux.test.read_model.root.v1", principal.as_bytes())
    };
    let root = ramflux_crypto::create_identity_root(principal, seed);
    ramflux_crypto::identity_root_commitment(&root.signing_key.verifying_key())
}

struct Fixture {
    client: RamfluxClient,
    _directory: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Result<Self, SdkError> {
        let directory = tempfile::Builder::new().prefix("ramflux-read-model-").tempdir()?;
        let root = directory.path().to_path_buf();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| SdkError::LocalBus(error.to_string()))?;
        let born = runtime.block_on(crate::bus::runtime_tests::born_account(
            &root,
            "local-alice",
            "alice",
            "alice-phone",
            b"native fixture data passphrase",
            "alice-phone",
        ))?;
        let anchor = born.manifest.principal_commitment.clone();
        let mut state = born.state;
        let client = std::mem::replace(&mut state.client, RamfluxClient::new());
        drop(state);
        client.account_db()?.persist_client_record(
            "self",
            "account",
            &json!({"principal_id":"alice","device_id":"alice-phone"}),
        )?;
        client.account_db()?.persist_client_record(
            "identity",
            "alice",
            &json!({"id":"alice","principal_id":"alice","contact_identity_commitment":anchor,"devices":[{"id":"alice-phone"}],"kind":"human","is_self":true}),
        )?;
        Ok(Self { client, _directory: directory })
    }
    fn read(&self, method: &str, body: Value) -> Result<Value, SdkError> {
        read(
            &self.client,
            &LocalBusFrame::request("read", Some("local-alice".to_owned()), "client", method, body),
        )
    }
}

#[test]
fn empty_directories_and_self_identity_are_readable() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    for (method, field) in [
        ("conversation.directory", "conversations"),
        ("object.directory", "objects"),
        ("group.list", "groups"),
        ("mcp.server.list", "servers"),
        ("mcp.approval.list", "approvals"),
    ] {
        let value = f.read(method, json!({}))?;
        assert_eq!(value[field], json!([]));
        assert!(value["next_cursor"].is_null());
    }
    let identities = f.read("identity.directory", json!({}))?;
    assert_eq!(identities["identities"][0]["principal_id"], "alice");
    Ok(())
}

#[test]
fn direct_and_distinct_group_conversation_ids_join_public_routes() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    let db = f.client.account_db()?;
    db.send_direct_message("dm", "message", "alice-phone", b"secret-payload")?;
    db.persist_client_record("conversation","dm",&json!({"kind":"direct","title":"Bob","participants":["alice","bob"],"direct_route":{"recipient_principal_commitment":commitment("bob"),"recipient_device_ids":["bob-phone","bob-laptop"],"target_delivery_id":"deliver-bob"}}))?;
    f.client.create_group("group", "alice-phone")?;
    db.persist_client_record("group", "group", &json!({"conversation_id":"group-thread"}))?;
    db.persist_client_record(
        "conversation",
        "group-thread",
        &json!({"kind":"group","group_id":"group","participants":["alice","bob"]}),
    )?;
    let value = f.read("conversation.directory", json!({}))?;
    assert_eq!(value["conversations"][0]["direct_route"]["target_delivery_id"], "deliver-bob");
    assert_eq!(value["conversations"][0]["self_principal_id"], "alice");
    assert_eq!(value["conversations"][1]["id"], "group-thread");
    assert_eq!(value["conversations"][1]["group_id"], "group");
    assert_eq!(f.read("group.list", json!({}))?["groups"][0]["conversation_id"], "group-thread");
    assert!(!serde_json::to_string(&value)?.contains("secret-payload"));
    Ok(())
}

#[test]
fn object_pages_never_serialize_content_keys_or_ciphertext_and_are_scope_bound()
-> Result<(), SdkError> {
    let mut f = Fixture::new()?;
    for id in ["a", "b", "c"] {
        f.client.put_encrypted_object(id, b"private object bytes")?;
    }
    let db = f.client.account_db()?;
    db.persist_client_record("object","a",&json!({"name":"attachment.txt","size":20,"mime":"text/plain","direction":"outgoing","owner":"alice","conversation_id":"dm","message_id":"msg","ciphertext":"forbidden","object_content_key":"forbidden"}))?;
    let first = f.read("object.directory", json!({"limit":2}))?;
    let encoded = serde_json::to_string(&first)?;
    for forbidden in [
        "ciphertext",
        "object_content_key",
        "plaintext",
        "nonce",
        "forbidden",
        "private object bytes",
    ] {
        assert!(!encoded.contains(forbidden), "serialized {forbidden}");
    }
    assert_eq!(first["objects"][0]["name"], "attachment.txt");
    assert_eq!(first["objects"].as_array().map(Vec::len), Some(2));
    let cursor = first["next_cursor"].clone();
    let second = f.read("object.directory", json!({"limit":2,"cursor":cursor}))?;
    assert_eq!(second["objects"][0]["id"], "c");
    assert!(second["next_cursor"].is_null());
    assert!(f.read("identity.directory", json!({"cursor":first["next_cursor"]})).is_err());
    for limit in [0, 101] {
        assert!(f.read("object.directory", json!({"limit":limit})).is_err());
    }
    assert!(f.read("object.directory", json!({"cursor":"bad"})).is_err());
    Ok(())
}

#[test]
fn large_metadata_pages_stop_before_frame_cap_without_losing_rows() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    for id in ["a", "b", "c"] {
        f.client.account_db()?.persist_client_record(
            "identity",
            id,
            &json!({"id":id,"principal_id":id,"contact_identity_commitment":commitment(id),"display_name":"x".repeat(280_000)}),
        )?;
    }
    let first = f.read("identity.directory", json!({"limit":100}))?;
    let frame = LocalBusFrame::request(
        "size",
        Some("local-alice".to_owned()),
        "client",
        "identity.directory",
        json!({}),
    );
    assert!(
        super::super::io::encode_local_bus_frame(&local_bus_response(&frame, first.clone()))?.len()
            < super::super::io::MAX_LOCAL_BUS_FRAME_BYTES
    );
    assert!(first["next_cursor"].is_string());
    let next = f.read("identity.directory", json!({"limit":100,"cursor":first["next_cursor"]}))?;
    assert_ne!(first["identities"][0]["id"], next["identities"][0]["id"]);
    Ok(())
}

#[test]
fn multi_device_identity_safety_and_approval_context_are_explicit() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    let db = f.client.account_db()?;
    db.persist_client_record("identity","bob",&json!({"id":"bob","principal_id":"bob","contact_identity_commitment":commitment("bob"),"devices":[{"id":"phone","signing_public_key":"pk","target_delivery_id":"target"},{"id":"laptop"}],"safety_number":"123456"}))?;
    db.persist_client_record("approval","approval",&json!({"id":"approval","approval_id":"approval","status":"pending","conversation_id":"dm","context_id":"task"}))?;
    let value = f.read("identity.directory", json!({}))?;
    assert_eq!(value["identities"][1]["devices"].as_array().map(Vec::len), Some(2));
    assert_eq!(value["identities"][1]["safety_number_available"], true);
    let approval = f.read("mcp.approval.list", json!({}))?;
    assert_eq!(approval["approvals"][0]["conversation_id"], "dm");
    db.persist_client_record("approval", "approval", &json!({"id":"approval","status":"denied"}))?;
    assert_eq!(f.read("mcp.approval.list", json!({}))?["approvals"], json!([]));
    Ok(())
}

#[test]
fn server_health_is_unknown_until_observed_and_not_inferred_from_tools() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    let db = f.client.account_db()?;
    db.upsert_mcp_tool(&McpToolWrite {
        tool_manifest_hash: "hash",
        server_id: "server",
        tool_name: "tool",
        required_capability: "echo",
        risk_level: "low",
        manifest: &json!({}),
        updated_at: 1,
    })?;
    let value = f.read("mcp.server.list", json!({}))?;
    assert_eq!(value["servers"], json!(["server"]));
    assert!(value["server_details"][0]["reachable"].is_null());
    assert!(value["server_details"][0]["last_check"].is_null());
    assert_eq!(value["server_details"][0]["health_source"], "not_checked");
    Ok(())
}

#[test]
fn remote_attachments_are_listed_with_public_fetch_status_only() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    let db = f.client.account_db()?;
    db.persist_actor_state(
        "attachment/reference/remote",
        &json!({"access_grant":"PRIVATE_GRANT","key_slot":"PRIVATE_SLOT"}),
    )?;
    db.persist_client_record("object", "remote", &json!({"owner":"peer","size":42,"conversation_id":"dm","message_id":"message","manifest_hash":"hash","plaintext_hash":"plain-hash","access_grant":"PRIVATE_GRANT","key_slot":"PRIVATE_SLOT"}))?;
    let listed = f.read("object.directory", json!({"limit":1}))?;
    assert_eq!(listed["objects"][0]["id"], "remote");
    assert_eq!(listed["objects"][0]["transfer_state"], "not_fetched");
    assert_eq!(listed["objects"][0]["size"], 42);
    for state in ["failed", "retrying", "available"] {
        db.persist_actor_state("attachment/fetch/remote", &json!({"object_id":"remote","operation_id":"fetch-op","transfer_state":state,"last_error":if state=="failed" {Some("attachment transport failed")} else {None},"attempts":2}))?;
        let listed = f.read("object.directory", json!({}))?;
        assert_eq!(listed["objects"][0]["transfer_state"], state);
        assert!(!listed.to_string().contains("PRIVATE_"));
        assert!(!listed.to_string().contains("key_slot"));
        assert!(!listed.to_string().contains("access_grant"));
        if state == "failed" {
            assert_eq!(listed["objects"][0]["last_error"], "attachment transport failed");
        }
    }
    Ok(())
}

#[test]
fn identity_directory_exposes_manual_pair_recovery_without_private_state() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    let db = f.client.account_db()?;
    let reference = ramflux_protocol::qualified_device_id(&commitment("bob"), "bob-phone")?;
    db.persist_client_record(
        "device",
        "bob-phone",
        &json!({"principal_id":"bob", "principal_commitment":commitment("bob")}),
    )?;
    db.persist_client_record(
        "device",
        "bob-phone",
        &json!({"principal_id":"mallory", "principal_commitment":commitment("mallory")}),
    )?;
    db.persist_client_record(
        "identity",
        "bob",
        &json!({"principal_id":"bob","contact_identity_commitment":commitment("bob"),"devices":[{"id":"bob-phone"}]}),
    )?;
    db.persist_actor_state("dm-pair/test/manual",&json!({"local_device_id":"alice-phone","device_id":reference,"state":"needs_manual_recovery","at":10}))?;
    // Unscoped historical work cannot acquire the sole live name's root or poison attribution.
    db.persist_actor_state("dm-pair/orphan/manual", &json!({"local_device_id":"alice-phone", "device_id":"bob-phone", "state":"needs_manual_recovery", "at":9}))?;
    let result = f.read("identity.directory", json!({}))?;
    let bob = result["identities"]
        .as_array()
        .ok_or_else(|| SdkError::LocalBus("identities".into()))?
        .iter()
        .find(|row| row["principal_id"] == "bob")
        .ok_or_else(|| SdkError::LocalBus("bob".into()))?;
    assert_eq!(bob["pair_recovery"][0]["state"], "needs_manual_recovery");
    assert_eq!(bob["pair_recovery"].as_array().map(Vec::len), Some(1));
    assert_eq!(bob["pair_recovery"][0]["device_id"], reference);
    Ok(())
}

#[test]
fn pinned_member_safety_changes_are_visible_in_group_list() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    f.client.create_group("group", "alice-phone")?;
    let change =
        json!({"state":"key_changed","device_id":"bob","reason":"pinned_group_member_key_changed"});
    f.client.account_db()?.persist_client_record(
        "group",
        "group",
        &json!({"safety_change":change}),
    )?;
    let row = f.read("group.list", json!({}))?;
    assert_eq!(row["groups"][0]["safety_change"], change);
    Ok(())
}

#[test]
fn ambiguous_legacy_sender_names_do_not_block_directory_reads_or_select_a_root()
-> Result<(), SdkError> {
    let f = Fixture::new()?;
    let db = f.client.account_db()?;
    for (root, principal) in [(commitment("mallory"), "mallory"), (commitment("bob"), "bob")] {
        db.persist_client_record(
            "device",
            "shared",
            &json!({"device_id":"shared","principal_commitment":root,"principal_id":principal}),
        )?;
    }
    db.send_direct_message("legacy", "message", "shared", b"stored history")?;
    let rows = f.read("conversation.directory", json!({}))?;
    assert_eq!(rows["conversations"][0]["participants"], json!(["alice"]));
    f.client.create_group("unresolved", "alice-phone")?;
    // Historical memberships can predate root-bound pins. Display them as unresolved.
    db.add_group_member("unresolved", "shared", "member")?;
    let group = f.client.group_device_metadata("unresolved", "shared")?;
    assert!(group.is_none());
    assert!(
        crate::bus::group_delivery::directory(&f.client, "unresolved")?
            .iter()
            .any(|route| route["member_id"] == "shared" && route["delivery_target_known"] == false)
    );
    Ok(())
}

#[test]
fn historical_sender_with_only_a_foreign_live_name_stays_unattributed() -> Result<(), SdkError> {
    let f = Fixture::new()?;
    let db = f.client.account_db()?;
    // The original sender has been removed; the sole live row belongs to a different root.
    db.persist_client_record("device", "shared", &json!({"device_id":"shared", "principal_commitment":commitment("mallory"), "principal_id":"mallory"}))?;
    db.send_direct_message("legacy", "old-message", "shared", b"original history")?;
    let rows = f.read("conversation.directory", json!({}))?;
    assert_eq!(rows["conversations"][0]["participants"], json!(["alice"]));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn r5_paginated_and_legacy_group_lists_expose_the_current_signed_name() -> Result<(), SdkError>
{
    use crate::client::native_test_support::Fixture as Native;
    let owner = Box::pin(Native::with_device("owner", "owner-phone"))
        .await
        .map_err(|error| invalid(&error.to_string()))?
        .into_bus();
    let peer = Box::pin(Native::with_device("peer", "peer-phone"))
        .await
        .map_err(|error| invalid(&error.to_string()))?
        .into_bus();
    for holder in [&owner, &peer] {
        for source in [&owner, &peer] {
            holder.client.persist_observed_identity_directory_now(&native_manifest(source)?)?;
        }
    }
    peer.client.establish_friend_link(
        "owner-contact",
        &peer.client.own_account_anchor()?,
        &owner.client.own_account_anchor()?,
    )?;
    owner.client.fixture_group_create(
        "g",
        "group-thread",
        Some("Initial".into()),
        "owner-phone",
    )?;
    let initial = owner.client.fixture_group_change(
        "g",
        "owner-phone",
        ramflux_protocol::GroupStateChange::Add {
            member: peer.client.fixture_group_actor("peer-phone")?.identity,
            role: ramflux_protocol::SharedGroupRole::Member,
        },
    )?;
    peer.client.fixture_accept_group_state(&initial, "peer-phone")?;
    let state = owner.client.fixture_group_change(
        "g",
        "owner-phone",
        ramflux_protocol::GroupStateChange::SetName { name: "Reviewed checklist".into() },
    )?;
    peer.client.fixture_accept_group_state(&state, "peer-phone")?;
    for client in [&owner.client, &peer.client] {
        for body in [json!({}), json!({"limit":1})] {
            let listed = read(
                client,
                &LocalBusFrame::request("read", Some("acct".into()), "client", "group.list", body),
            )?;
            assert_eq!(listed["groups"][0]["name"], "Reviewed checklist");
            assert_eq!(listed["groups"][0]["name_epoch"], state.view().name_epoch);
        }
        let directory = read(
            client,
            &LocalBusFrame::request(
                "read",
                Some("acct".into()),
                "client",
                "conversation.directory",
                json!({}),
            ),
        )?;
        let row = directory["conversations"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == "group-thread"))
            .ok_or_else(|| invalid("group conversation absent"))?;
        assert_eq!(row["title"], "Reviewed checklist");
    }
    Ok(())
}
/// Manifest that a native fixture account published for itself.
fn native_manifest(
    account: &crate::bus::state::LocalBusAccountState,
) -> Result<crate::prekey::SdkDeviceManifestResponse, SdkError> {
    account
        .client
        .native_bus_fixture
        .as_ref()
        .map(|material| material.manifest.clone())
        .ok_or(SdkError::CustodySetupInvalid)
}
