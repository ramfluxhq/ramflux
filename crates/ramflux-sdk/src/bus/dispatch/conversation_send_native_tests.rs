// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Public conversation sends retain generated r4 media and qualified event ids through retry.
use super::*;
use crate::client::native_test_support::{
    TestResult, activation_send::tests::media_pair, directory::Directory, peer_control_send,
    watchdog,
};
use ramflux_protocol::message as g;

fn expire_add_hold(
    client: &RamfluxClient,
    request: &LocalBusFrame,
    message: &str,
    scope: &str,
) -> TestResult {
    let operation = request.operation_id.as_deref().ok_or("test: operation missing")?;
    assert!(
        super::super::conversation_pending::wait_for_device_add(client, request, message, scope)?,
        "first admission must hold the whole fanout"
    );
    let wait_key = super::super::conversation_pending::device_add_key(operation);
    let db = client.account_db()?;
    let mut wait = db.load_actor_state::<Value>(&wait_key)?.ok_or("test: Add wait missing")?;
    let deadline = wait["until"].as_i64().ok_or("test: Add deadline missing")?;
    assert!(
        deadline
            <= now_unix_timestamp()
                .saturating_add(super::super::conversation_pending::DEVICE_ADD_HOLD_SECS),
        "the durable hold must use the short bound"
    );
    // Advance the persisted deadline without sleeping or ever adding the missing device.
    wait["until"] = json!(now_unix_timestamp().saturating_sub(1));
    db.persist_actor_state(&wait_key, &wait)?;
    assert!(
        !super::super::conversation_pending::wait_for_device_add(client, request, message, scope)?,
        "retry must not reset the expired hold"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn expired_device_add_hold_delivers_to_member_without_caching_failure() -> TestResult {
    watchdog::within(async {
        let (mut source, mut target, _) = Box::pin(media_pair()).await?;
        let root = target.client.own_account_anchor()?;
        let principal = source.config.principal_id.clone();
        let sender = source.config.device_id.clone();
        let scope = g::dm_scope::derive(&source.client.own_account_anchor()?, &root)?;
        let directory =
            Directory::new(vec![source.manifest.clone(), target.manifest.clone()]).await?;
        let (mut engine, captured) = peer_control_send::engine_capture(&source, &target, false)?;
        directory.configure_session(&mut engine.config);
        let thread = json!({"id":scope,"kind":"direct","group_id":null,
            "participants":[principal,target.config.principal_id],
            "participant_roots":[source.client.own_account_anchor()?,root]});
        source.client.account_db()?.persist_client_record("conversation", &scope, &thread)?;
        let own = source.client.own_account_anchor()?;
        let mut account =
            LocalBusAccountState::new(std::mem::take(&mut source.client), engine, own);
        account.client.account_db()?.install_receive_ledger_schema()?;
        let mut request = LocalBusFrame::request(
            "expiry",
            Some("activation-source".into()),
            "conversation",
            "conversation.send",
            json!({"conversation_id":scope,"text":"after hold"}),
        );
        request.operation_id = Some("expiry-operation".into());
        let operation = "expiry-operation";
        reserve_intent(&account.client, operation, &request.body)?;
        let message = send_reconcile::client_message_id("activation-source", operation)?;
        expire_add_hold(&account.client, &request, &message, &scope)?;
        let mut devices = target.manifest.devices.clone();
        let mut missing = devices.first().cloned().ok_or("test: primary manifest missing")?;
        // The preflight's output models one published device not admitted to MLS. Only the
        // actual member proceeds into crypto and the real gateway/receive components below.
        missing.device_id = "pending-add-device".into();
        devices.push(missing);
        let targets = DirectTargets {
            root,
            devices,
            missing: std::collections::BTreeSet::from(["pending-add-device".into()]),
        };
        let intent: Intent = serde_json::from_value(request.body.clone())?;
        let content = RamfluxClient::attachment_message_content("after hold", &[])?;
        let _guard = send_reconcile::enter(&mut account.client, operation, &message);
        let send = DirectSend {
            message: &message,
            principal: &principal,
            sender: &sender,
            targets: &targets,
            content: &content,
        };
        let (deliveries, _) = Box::pin(send_direct(&mut account, &intent, &send)).await?;
        let sending = Sending {
            operation,
            message_id: &message,
            thread: &thread,
            principal: &principal,
            account_id: "activation-source",
        };
        let reply = finish_delivery(&account.client, &intent, &sending, &deliveries)?.response_body;
        assert_eq!(reply["delivery_state"], "pending", "missing Add is never a failed send");
        assert!(
            reply["deliveries"].as_array().is_some_and(|rows| rows
                .iter()
                .any(|row| row["target"] == "pending-add-device"
                    && row["state"] == "pending"
                    && row["error_code"] == "NetworkingPending")),
            "missing target must stay non-terminal"
        );
        assert!(
            send_reconcile::replay(&account.client, operation)?.is_none(),
            "pending result must not be cached as final"
        );
        let packets = captured.lock().map_err(|_| "capture poisoned")?.clone();
        let [packet] = packets.as_slice() else {
            return Err("test: exactly one primary submission required".into());
        };
        target.receive(packet.clone(), 1).await?;
        let event = reply["message_id"].as_str().ok_or("test: event not allocated")?;
        let detail = target.client.generated_message_detail(&scope, event)?;
        assert_eq!(
            detail.message.text.as_deref(),
            Some("after hold"),
            "primary must receive despite the absent Add"
        );
        let (retry, _) = Box::pin(send_direct(&mut account, &intent, &send)).await?;
        assert_eq!(retry, deliveries, "retry must retain submitted and pending target outcomes");
        assert_eq!(
            captured.lock().map_err(|_| "capture poisoned")?.len(),
            1,
            "retry must not resend to the primary"
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn native_conversation_media_send_returns_real_event_and_replays_stored_result() -> TestResult
{
    watchdog::within(async {
        let (mut source, mut target, content) = Box::pin(media_pair()).await?;
        let scope = g::dm_scope::derive(&source.client.own_account_anchor()?, &target.client.own_account_anchor()?)?;
        let directory = Directory::new(vec![source.manifest.clone(), target.manifest.clone()]).await?;
        let (mut engine, captured) = peer_control_send::engine_capture(&source, &target, false)?;
        directory.configure_session(&mut engine.config);
        source.client.account_db()?.persist_client_record("conversation", &scope, &json!({
            "id":scope,"kind":"direct","group_id":null,
            "participants":[source.config.principal_id,target.config.principal_id],
            "participant_roots":[source.client.own_account_anchor()?,target.client.own_account_anchor()?],
        }))?;
        let root = source.client.own_account_anchor()?;
        let mut account = LocalBusAccountState::new(std::mem::take(&mut source.client), engine, root);
        account.client.account_db()?.install_receive_ledger_schema()?;
        let before = account.client.account_db()?.durable_rows_for_test()?;
        let retired = LocalBusFrame::request("retired-conversation-attachment", Some("activation-source".into()), "conversation", "conversation.send", json!({
            "conversation_id":scope,"text":"retired input",
            "attachments":[{"mime":0,"relay_endpoint":[],"grant":"invalid"}]
        }));
        assert!(matches!(Box::pin(send_account(&retired, &mut account)).await,
            Err(SdkError::GeneratedRefused { code: crate::GeneratedRefusalCode::Content, .. })),
            "retired input must refuse Content before decoding old metadata or requiring an operation token");
        assert!(account.client.account_db()?.durable_rows_for_test()? == before,
            "retired input allocated or persisted state");
        assert_eq!(captured.lock().map_err(|_| "capture poisoned")?.len(), 0);
        let mut request = LocalBusFrame::request("conversation-media", Some("activation-source".into()), "conversation", "conversation.send", json!({"conversation_id":scope,"text":content.text,"media":content.media}));
        request.operation_id = Some("media-operation".into());
        let first = Box::pin(send_account(&request, &mut account)).await?.response_body;
        let event = first["message_id"].as_str().ok_or("allocated event absent")?.to_owned();
        assert_eq!(first["delivery_state"], "submitted", "{first}");
        assert_ne!(first["message_id"], first["client_message_id"]);
        let retry = Box::pin(send_account(&request, &mut account)).await?.response_body;
        assert_eq!(retry, first, "completed operation must replay the entire stored result");
        let packets = captured.lock().map_err(|_| "capture poisoned")?.clone();
        let [original] = packets.as_slice() else { return Err("completed retry must not submit another gateway packet".into()); };
        target.receive(original.clone(), 1).await?;
        target.receive(original.clone(), 1).await?;
        let detail = target.client.generated_message_detail(&scope, &event)?;
        assert_eq!(detail.message.text.as_deref(), Some(content.text.as_str()));
        let exact = target.client.account_db()?.message_content(&event)?.ok_or("stored Inner")?;
        let (_, decoded) = RamfluxClient::decode_generated_inner(&exact)?;
        let Some(g::content::Value::Message(actual)) = decoded.value else { return Err("Message missing".into()); };
        assert_eq!(actual.media, content.media);
        assert_eq!(target.client.direct_messages(&scope)?.len(), 1);
        assert_eq!(account.client.direct_messages(&scope)?.len(), 1);
        Ok(())
    }).await?
}

#[tokio::test(flavor = "current_thread")]
async fn direct_send_reuses_the_targets_manifest_in_the_submit_gate() -> TestResult {
    watchdog::within(async {
        let (mut source, target, _) = Box::pin(media_pair()).await?;
        // Production seals a content send against a freshly fetched authority; keep that fetch.
        source.client.scaffold_seal_without_fetch.set(false);
        let own = source.client.own_account_anchor()?;
        let root = target.client.own_account_anchor()?;
        let scope = g::dm_scope::derive(&own, &root)?;
        let directory =
            Directory::new(vec![source.manifest.clone(), target.manifest.clone()]).await?;
        let (mut engine, captured) = peer_control_send::engine_capture(&source, &target, false)?;
        directory.configure_session(&mut engine.config);
        source.client.account_db()?.persist_client_record(
            "conversation",
            &scope,
            &json!({
                "id":scope,"kind":"direct","group_id":null,
                "participants":[source.config.principal_id,target.config.principal_id],
                "participant_roots":[own,root],
            }),
        )?;
        let mut account =
            LocalBusAccountState::new(std::mem::take(&mut source.client), engine, own);
        account.client.account_db()?.install_receive_ledger_schema()?;
        let mut request = LocalBusFrame::request(
            "manifest-reuse",
            Some("activation-source".into()),
            "conversation",
            "conversation.send",
            json!({"conversation_id":scope,"text":"one fetch for the gate"}),
        );
        request.operation_id = Some("manifest-reuse-operation".into());
        let reply = Box::pin(send_account(&request, &mut account)).await?.response_body;
        assert_eq!(reply["delivery_state"], "submitted", "{reply}");
        assert_eq!(captured.lock().map_err(|_| "capture poisoned")?.len(), 1);
        // The one fetch is the send's target roster. The submit gate checks the roster's device
        // and the seal's authority gate reuses the same verified manifest inside its window.
        assert_eq!(
            directory.requests_for(&root)?,
            1,
            "the submit and seal gates must reuse the manifest the send already verified"
        );
        Ok(())
    })
    .await?
}
