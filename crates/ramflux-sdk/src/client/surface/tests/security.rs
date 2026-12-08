// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
use super::*;

#[tokio::test]
async fn invalid_signatures_never_reserve_another_senders_receipt() -> TestResult {
    let f = Fixture::new().await?;
    let good = carrier(
        &f.author,
        PayloadKind::Event,
        "reserved",
        &event(1, C::CreateSurface(snapshot()))?,
    )?;
    let mut forged = good.clone();
    forged.signature = "invalid".into();
    assert!(!project(&f.human, &forged, "forged")?.accepted);
    let receipt = super::super::receipt_key(&forged)?;
    assert!(f.human.account_db()?.load_actor_state::<Value>(&receipt)?.is_none());
    assert!(project(&f.human, &good, "real")?.accepted);
    Ok(())
}
#[tokio::test]
async fn deferred_group_sender_principal_comes_from_the_verified_device_record() -> TestResult {
    let f = Fixture::new().await?;
    f.author.persist_root_verified_directory(&f.human.local_own_copy_manifest()?)?;
    f.author.create_group("g", f.author.owned_device_identity()?.storage_key())?;
    f.author.add_group_member("g", f.human.owned_device_identity()?.storage_key(), "member")?;
    f.author.account_db()?.persist_client_record(
        "conversation",
        "thread",
        &json!({"kind":"group","group_id":"g"}),
    )?;
    let mut forged = carrier(
        &f.human,
        PayloadKind::Event,
        "reserved",
        &event(1, C::CreateSurface(snapshot()))?,
    )?;
    forged.sender_principal_id = "author".into();
    f.author.send_direct_message("thread", "deferred-forgery", "human-device", b"encrypted")?;
    f.author.account_db()?.store_message_content("thread", "deferred-forgery", &forged.bytes()?)?;
    f.author.project_deferred_surface("thread", "deferred-forgery")?;
    let receipt = super::super::receipt_key(&forged)?;
    assert!(f.author.account_db()?.load_actor_state::<Value>(&receipt)?.is_none());
    assert_eq!(f.author.surface_list("thread", "", 100)?["surfaces"], json!([]));
    let real = carrier(
        &f.author,
        PayloadKind::Event,
        "reserved",
        &event(1, C::CreateSurface(snapshot()))?,
    )?;
    assert!(project(&f.author, &real, "real")?.accepted);
    Ok(())
}
fn signed_in(
    sender: &RamfluxClient,
    author: &str,
    conversation: &str,
    message: &str,
    fallback: &str,
) -> Result<Carrier, SdkError> {
    let mut content = snapshot();
    content.fallback_text = fallback.into();
    let raw = super::super::test_support::create_frame(conversation, &content)?.wire_bytes()?;
    let mut signed =
        carrier(sender, PayloadKind::Event, message, &event(1, C::CreateSurface(snapshot()))?)?;
    signed.author_principal_id = author.into();
    signed.conversation_id = conversation.into();
    signed.wire_base64 = ramflux_protocol::encode_base64url(raw);
    sender.sign_surface_carrier(signed)
}
fn project_in(client: &RamfluxClient, signed: &Carrier) -> Result<Outcome, SdkError> {
    client
        .project_surface_message(
            &signed.conversation_id,
            &signed.message_id,
            super::super::SurfaceSender {
                principal: &signed.sender_principal_id,
                device: &signed.sender_device_id,
                envelope_id: &signed.message_id,
                expires_at: None,
                group_epoch: None,
            },
            &signed.bytes()?,
            false,
        )?
        .ok_or_else(|| super::super::invalid("surface"))
}
#[tokio::test]
async fn equal_ids_are_independent_across_conversations_and_authors() -> TestResult {
    let f = Fixture::new().await?;
    let a = signed_in(&f.author, "author", "thread", "a", "Author in thread")?;
    let b = signed_in(&f.human, "human", "thread", "b", "Human in thread")?;
    let c = signed_in(&f.author, "author", "another-thread", "c", "Author elsewhere")?;
    for signed in [&a, &b, &c] {
        assert!(project_in(&f.human, signed)?.accepted);
    }
    assert!(f.human.surface_get("s", 0, None).is_err(), "ambiguous id requires a scope");
    let mut references = std::collections::BTreeSet::new();
    for (signed, text) in
        [(&a, "Author in thread"), (&b, "Human in thread"), (&c, "Author elsewhere")]
    {
        let reference = f
            .human
            .resolve_surface_reference(
                "s",
                Some(&signed.conversation_id),
                Some(&signed.author_principal_id),
            )?
            .ok_or("reference")?;
        references.insert(reference.clone());
        let view = f.human.surface_get_ref(&reference, 0, None)?;
        assert_eq!(view["snapshot"]["fallbackText"], text);
        assert_eq!(view["author_principal_id"], signed.author_principal_id);
    }
    assert_eq!(references.len(), 3);
    assert_eq!(
        f.human.surface_list("thread", "", 100)?["surfaces"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        f.human.surface_list("another-thread", "", 100)?["surfaces"].as_array().map(Vec::len),
        Some(1)
    );
    Ok(())
}
#[tokio::test]
async fn bad_carriers_never_change_an_authors_view_or_create_stub_surfaces() -> TestResult {
    let f = Fixture::new().await?;
    create(&f)?;
    let before = f.human.surface_get("s", 0, None)?;
    let bad = carrier(
        &f.human,
        PayloadKind::Event,
        "non-author",
        &event(2, C::DeleteSurface(DeleteSurface { surface_id: "s".into() }))?,
    )?;
    assert!(!project(&f.human, &bad, "bad")?.accepted);
    assert_eq!(f.human.surface_get("s", 0, None)?, before);
    let other = signed_in(&f.human, "human", "thread", "unknown", "Nothing")?;
    let mut unknown = other.to_generated()?;
    unknown.surface_id = "absent".into();
    let bytes = prost::Message::encode_to_vec(&unknown);
    assert!(
        project_bytes(&f.human, &other, "unknown", &bytes).is_err(),
        "mismatched typed surface identity must be refused"
    );
    assert_eq!(
        f.human.surface_list("thread", "", 100)?["surfaces"].as_array().map(Vec::len),
        Some(1)
    );
    Ok(())
}
#[tokio::test]
async fn checkpoint_cannot_restore_under_another_row_or_inconsistent_view() -> TestResult {
    let f = Fixture::new().await?;
    create(&f)?;
    let reference = f
        .human
        .resolve_surface_reference("s", Some("thread"), Some("author"))?
        .ok_or("reference")?;
    let state_key = key("state", &reference);
    let record: super::super::StoredSurface =
        f.human.account_db()?.load_actor_state(&state_key)?.ok_or("record")?;
    let bytes = ramflux_protocol::decode_base64url(&record.checkpoint_base64)?;
    for (field, value) in [
        ("conversation_id", json!("other")),
        (
            "content",
            serde_json::to_value({
                let mut c = snapshot();
                c.surface_id = "other".into();
                c
            })?,
        ),
    ] {
        let mut checkpoint: Value = serde_json::from_slice(&bytes)?;
        checkpoint[field] = value;
        let mut corrupt = record.clone();
        corrupt.checkpoint_base64 =
            ramflux_protocol::encode_base64url(serde_json::to_vec(&checkpoint)?);
        f.human.account_db()?.persist_actor_state(&state_key, &corrupt)?;
        assert!(f.human.surface_state_ref(&reference).is_err());
    }
    f.human.account_db()?.persist_actor_state(&state_key, &record)?;
    let mut view = f.human.account_db()?.client_record("surface", &reference)?.ok_or("view")?;
    view["version"] = json!(99);
    f.human.account_db()?.persist_client_record("surface", &reference, &view)?;
    assert!(f.human.surface_state_ref(&reference).is_err());
    Ok(())
}

#[tokio::test]
async fn retry_keeps_the_signed_snapshot_after_the_authored_version_has_advanced() -> TestResult {
    let f = Fixture::new().await?;
    let mut first =
        carrier(&f.author, PayloadKind::Event, "stable", &event(1, C::CreateSurface(snapshot()))?)?;

    first = f.author.sign_surface_carrier(first)?;
    f.author.account_db()?.surface_transaction(|| {
        project(&f.author, &first, "first")?;
        f.author.retain_authored_surface(&first)
    })?;
    let next = carrier(
        &f.author,
        PayloadKind::Event,
        "next",
        &event(2, C::DeleteSurface(DeleteSurface { surface_id: "s".into() }))?,
    )?;
    project(&f.author, &next, "next")?;
    let mut candidate = first.clone();
    candidate.snapshot = None;
    candidate.signature = String::new();
    let retried = f.author.reuse_authored_surface(&candidate)?.ok_or("retained carrier")?;
    assert_eq!(retried.bytes()?, first.bytes()?);
    assert!(f.author.surface_delivery_receipt(&retried)?.ok_or("receipt")?.accepted);
    candidate.wire_base64 = next.wire_base64;
    assert!(f.author.reuse_authored_surface(&candidate).is_err());
    Ok(())
}

#[tokio::test]
async fn colliding_peer_names_do_not_block_the_original_surface_signer() -> TestResult {
    let f = Fixture::new().await?;
    let outsider_fixture = Box::pin(crate::client::native_test_support::Fixture::with_principal(
        "outsider",
        f.author.owned_device_identity()?.device_id(),
        "outsider",
    ))
    .await?;
    let outsider = &outsider_fixture.client;
    f.human.persist_observed_identity_directory_now(&outsider_fixture.manifest)?;
    let good =
        carrier(&f.author, PayloadKind::Event, "honest", &event(1, C::CreateSurface(snapshot()))?)?;
    f.human.verify_surface_carrier(
        &good,
        "author",
        f.author.owned_device_identity()?.device_id(),
    )?;
    assert!(project(&f.human, &good, "honest")?.accepted);
    let other = carrier(
        outsider,
        PayloadKind::Event,
        "outsider",
        &event(1, C::CreateSurface(snapshot()))?,
    )?;
    f.human.verify_surface_carrier(
        &other,
        "outsider",
        f.author.owned_device_identity()?.device_id(),
    )?;
    assert!(
        !project(&f.human, &other, "outsider")?.accepted,
        "a colliding peer device name must not authorize another principal's surface"
    );
    assert!(
        f.human.surface_state_scoped("thread", "outsider", "s")?.is_none(),
        "a colliding peer device name must not grant renderer authority"
    );
    Ok(())
}

#[tokio::test]
async fn peer_authored_cards_render_and_outsiders_cannot_call_rpc() -> TestResult {
    let f = Fixture::new().await?;
    let outsider_fixture = Box::pin(crate::client::native_test_support::Fixture::with_principal(
        "outsider",
        "outsider-device",
        "outsider",
    ))
    .await?;
    let outsider = &outsider_fixture.client;
    f.human.persist_observed_identity_directory_now(&outsider_fixture.manifest)?;
    let event = signed_in(outsider, "outsider", "thread", "foreign-create", "Plain fallback")?;
    assert!(
        project(&f.human, &event, "foreign")?.accepted,
        "an authenticated peer card is projected"
    );
    assert!(
        !f.human.surface_author_is_own_agent("outsider")?,
        "a verified peer root is not creator-registry authority"
    );
    let view = f.human.surface_get("s", 0, None)?;
    assert_eq!(view["render_allowed"], json!(true), "a verified peer card renders");
    assert!(view["snapshot"].is_object(), "a verified peer snapshot is readable");
    assert!(
        f.human.surface_list("thread", "", 100)?["surfaces"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()),
        "a verified peer card is renderer state"
    );
    assert_eq!(
        f.human.surface_message_fallback("foreign")?.ok_or("fallback")?.1,
        super::super::fallback::render("outsider", "Plain fallback"),
        "peer fallback uses the same terminal-safe quoting"
    );
    let frame = ramflux_protocol::RpcFrame {
        schema: ramflux_protocol::RPC_SCHEMA.into(),
        conversation_id: "thread".into(),
        surface_id: "~rpc".into(),
        known_version: 0,
        known_hash: None,
        function_call_id: Some("foreign-call".into()),
        rejected_version: None,
        a2ui: json!({"version":"1.0","callRendererFunction":{"functionCallId":"foreign-call","callFunction":{"@call":"unknownFunction","catalogId":CATALOG_ID,"args":{}}}}),
    };
    let branch = outsider.device_branch.as_ref().ok_or("outsider branch")?;
    let call = outsider.sign_surface_carrier(Carrier {
        payload_kind: PayloadKind::FunctionCall,
        surface_id: "~rpc".into(),
        message_id: "foreign-call".into(),
        sender_principal_id: "outsider".into(),
        sender_device_id: branch.device_id.clone(),
        author_principal_id: "outsider".into(),
        wire_base64: ramflux_protocol::encode_base64url(
            frame.wire_bytes(ramflux_protocol::RpcKind::FunctionCall)?,
        ),
        signature: String::new(),
        ..event.clone()
    })?;
    let refused = project(&f.human, &call, "foreign-call");
    assert!(
        refused.is_err_and(|error| {
            error.to_string().contains("surface direct conversation membership mismatch")
        }),
        "a caller outside the conversation is refused by the membership gate"
    );
    assert_eq!(
        f.human.account_db()?.actor_state_usage("surface/rpc-response/")?.0,
        0,
        "an unbound call does not queue a response"
    );
    Ok(())
}

#[tokio::test]
async fn same_root_history_cannot_bootstrap_a_foreign_author_renderer_checkpoint() -> TestResult {
    let f = Fixture::new().await?;
    create(&f)?;
    let before = f.human.surface_list("thread", "", 100)?;
    let mut checkpoint = serde_json::to_value(
        f.author
            .own_surface_history_export(None)?
            .checkpoints
            .first()
            .ok_or("author checkpoint")?,
    )?;
    checkpoint["record"]["author_principal_id"] = json!("foreign-agent");
    checkpoint["record"]["author_device_id"] = json!("foreign-device");
    f.human.import_owned_surface_checkpoints(&[serde_json::from_value(checkpoint)?])?;
    assert_eq!(
        f.human.surface_list("thread", "", 100)?,
        before,
        "authenticated same-root history cannot replace local creator-registry authority"
    );
    assert!(
        f.human.surface_state_scoped("thread", "foreign-agent", "s")?.is_none(),
        "foreign checkpoints cannot install signed-base state"
    );
    Ok(())
}
