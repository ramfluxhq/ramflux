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

#[tokio::test(flavor = "current_thread")]
async fn fast_accept_preseal_delete_cancels_queued_send_atomically_across_message_and_conversation_apis()
-> TestResult {
    watchdog::within(async {
        let (mut source, target, _) = Box::pin(media_pair()).await?;
        let (own, root) = (source.client.own_account_anchor()?, target.client.own_account_anchor()?);
        let scope = g::dm_scope::derive(&own, &root)?;
        let directory = Directory::new(vec![source.manifest.clone(), target.manifest.clone()]).await?;
        let (mut engine, captured) = peer_control_send::engine_capture(&source, &target, false)?;
        directory.configure_session(&mut engine.config);
        source.client.account_db()?.persist_client_record("conversation", &scope, &json!({
            "id": scope, "kind": "direct", "group_id": null,
            "participants": [source.config.principal_id, target.config.principal_id],
            "participant_roots": [own, root],
        }))?;
        let mut account = LocalBusAccountState::new(std::mem::take(&mut source.client), engine, own);
        account.client.account_db()?.install_receive_ledger_schema()?;
        account.send_flight.enabled = true;
        for (idx, api) in ["message.delete", "conversation.delete"].into_iter().enumerate() {
            let mut req = LocalBusFrame::request(
                format!("fast-{idx}"),
                Some("activation-source".into()),
                "conversation",
                "conversation.send",
                json!({"conversation_id": scope, "text": format!("cancel-{idx}")}),
            );
            req.operation_id = Some(format!("fast-preseal-{idx}"));
            let accepted = acceptable(&req, &account)?.ok_or("test: fast-acceptable")?;
            let (resp, queued) = accept_writes(&account, &req, &accepted, Sweep::AfterReply)?;
            let queued = queued.ok_or("test: Queued row expected")?;
            let cid = resp["client_message_id"].as_str().ok_or("test: cid")?.to_owned();
            assert!(resp["message_id"].is_null());

            if api == "message.delete" {
                let del = LocalBusFrame::request(
                    "del-msg",
                    Some("activation-source".into()),
                    "message",
                    "message.delete",
                    json!({"conversation_id": scope, "message_id": cid, "delete_scope": "everyone", "operation_id": "op-mdel"}),
                );
                let out = Box::pin(crate::bus::dispatch::message_delete::dispatch(&del, &mut account))
                    .await?
                    .response_body;
                assert_eq!(out["submitted_recipients"], 0);
            } else {
                let mut bad = LocalBusFrame::request(
                    "del-bad",
                    Some("activation-source".into()),
                    "conversation",
                    "conversation.delete",
                    json!({"conversation_id": scope, "message_id": cid, "scope": "bogus"}),
                );
                bad.operation_id = Some("op-cdel-bad".into());
                assert!(
                    Box::pin(crate::bus::dispatch::conversation_mutation::execute(&bad, &mut account))
                        .await
                        .is_err(),
                    "invalid scope must fail closed before mutating Queued"
                );
                assert!(
                    crate::bus::dispatch::conversation_flight::in_flight(&account, &queued.operation)?
                        .is_some(),
                    "failed validation must leave Queued intact"
                );
                let mut good = LocalBusFrame::request(
                    "del-conv",
                    Some("activation-source".into()),
                    "conversation",
                    "conversation.delete",
                    json!({"conversation_id": scope, "message_id": cid, "scope": "everyone"}),
                );
                good.operation_id = Some("op-cdel-good".into());
                let first = Box::pin(crate::bus::dispatch::conversation_mutation::execute(&good, &mut account))
                    .await?
                    .response_body;
                let replay = Box::pin(crate::bus::dispatch::conversation_mutation::execute(&good, &mut account))
                    .await?
                    .response_body;
                assert_eq!(replay, first, "conversation.delete pre-seal receipt must replay cleanly");
            }
            assert!(matches!(
                crate::bus::dispatch::conversation_flight::seal_queued(&mut account, &queued).await?,
                crate::bus::dispatch::conversation_flight::Sealed::Gone
            ));
        }
        assert_eq!(captured.lock().map_err(|_| "capture poisoned")?.len(), 0);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn fast_accept_flight_window_binds_client_message_id_resolves_alias_mutations_and_fences_midflight_delete()
-> TestResult {
    watchdog::within(async {
        let (mut source, mut target, _) = Box::pin(media_pair()).await?;
        let (own, root) = (source.client.own_account_anchor()?, target.client.own_account_anchor()?);
        let scope = g::dm_scope::derive(&own, &root)?;
        let directory = Directory::new(vec![source.manifest.clone(), target.manifest.clone()]).await?;
        let (mut engine, captured) = peer_control_send::engine_capture(&source, &target, false)?;
        directory.configure_session(&mut engine.config);
        source.client.account_db()?.persist_client_record("conversation", &scope, &json!({
            "id": scope, "kind": "direct", "group_id": null,
            "participants": [source.config.principal_id, target.config.principal_id],
            "participant_roots": [own, root],
        }))?;
        let mut account = LocalBusAccountState::new(std::mem::take(&mut source.client), engine, own);
        account.client.account_db()?.install_receive_ledger_schema()?;
        account.send_flight.enabled = true;
        let mut req1 = LocalBusFrame::request(
            "fast-1",
            Some("activation-source".into()),
            "conversation",
            "conversation.send",
            json!({"conversation_id": scope, "text": "hello flight window"}),
        );
        req1.operation_id = Some("fast-dual-bubble".into());
        let accepted1 = acceptable(&req1, &account)?.ok_or("test: fast-acceptable")?;
        let (resp1, queued1) = accept_writes(&account, &req1, &accepted1, Sweep::AfterReply)?;
        let queued1 = queued1.ok_or("test: Queued row expected")?;
        let c1 = resp1["client_message_id"].as_str().ok_or("test: C1")?.to_owned();

        crate::bus::dispatch::conversation_flight::seal_queued(&mut account, &queued1).await?;
        let mut outbox1 = std::mem::take(&mut account.send_flight.staged)
            .pop()
            .ok_or("test: staged Outbox missing")?;
        let m1 = outbox1.response["message_id"].as_str().ok_or("test: M1")?.to_owned();
        assert_ne!(m1, c1);

        let send_event = account
            .client
            .account_db()?
            .journal_after(0, 128)?
            .into_iter()
            .rev()
            .find(|ev| {
                ev.topic == "conversation.send.changed"
                    && ev.body["operation_id"] == outbox1.operation
            })
            .ok_or("test: stage conversation.send.changed journal event missing")?
            .body;
        assert_eq!((&send_event["client_message_id"], &send_event["message_id"]), (&json!(c1), &json!(m1)));
        let page = account.client.generated_message_view_page(&scope, None, 10)?;
        assert_eq!(page.messages.len(), 1, "read model must have 1 row (zero dual-bubble)");
        assert_eq!((&page.messages[0].id, page.messages[0].client_message_id.as_deref()), (&m1, Some(c1.as_str())));

        for (method, extra) in [
            ("conversation.reply", json!({"text": "reply via C1"})),
            ("conversation.react", json!({"token": "👍"})),
            ("conversation.edit", json!({"text": "edited via C1", "expected_revision": 0})),
        ] {
            let mut body = json!({"conversation_id": scope, "message_id": c1});
            if let (Some(dst), Some(src)) = (body.as_object_mut(), extra.as_object()) {
                dst.extend(src.clone());
            }
            let mut mut_req = LocalBusFrame::request(method, Some("activation-source".into()), "conversation", method, body);
            mut_req.operation_id = Some(format!("alias-{method}"));
            let prepared =
                crate::bus::dispatch::conversation_mutation::prepare(&account.client, &mut_req)?;
            assert!(prepared.exact.len() > 16, "{method} by client_message_id C1 must encode Inner");
        }

        assert!(crate::bus::dispatch::conversation_flight::submittable(&account.client, &mut outbox1)?);
        let del = LocalBusFrame::request(
            "del-midflight",
            Some("activation-source".into()),
            "message",
            "message.delete",
            json!({"conversation_id": scope, "message_id": c1, "delete_scope": "local", "operation_id": "op-del-mid"}),
        );
        Box::pin(crate::bus::dispatch::message_delete::dispatch(&del, &mut account)).await?;
        assert!(!crate::bus::dispatch::conversation_flight::submittable(&account.client, &mut outbox1)?);
        let _ = crate::bus::dispatch::conversation_flight::land(&mut account, &outbox1, vec![Ok(())], Vec::new())?;

        let mut req2 = LocalBusFrame::request(
            "fast-2",
            Some("activation-source".into()),
            "conversation",
            "conversation.send",
            json!({"conversation_id": scope, "text": "control live send"}),
        );
        req2.operation_id = Some("fast-control-live".into());
        let accepted2 = acceptable(&req2, &account)?.ok_or("test: control acceptable")?;
        let (_, queued2) = accept_writes(&account, &req2, &accepted2, Sweep::AfterReply)?;
        crate::bus::dispatch::conversation_flight::seal_queued(&mut account, &queued2.ok_or("test: q2")?).await?;
        let mut outbox2 = std::mem::take(&mut account.send_flight.staged).pop().ok_or("test: ob2")?;
        assert!(crate::bus::dispatch::conversation_flight::submittable(&account.client, &mut outbox2)?);
        let m2 = outbox2.response["message_id"].as_str().ok_or("test: M2")?.to_owned();
        let session = account.session_client().await?;
        let landed = crate::bus::dispatch::conversation_flight::submit(outbox2, vec![session]).await;
        crate::bus::dispatch::conversation_flight::land(&mut account, &landed.outbox, landed.peers, landed.engines)?;
        let packets = captured.lock().map_err(|_| "capture poisoned")?.clone();
        assert_eq!(packets.len(), 1);
        target.receive(packets[0].clone(), 1).await?;
        assert_eq!(target.client.generated_message_detail(&scope, &m2)?.message.text.as_deref(), Some("control live send"));
        Ok(())
    })
    .await?
}
