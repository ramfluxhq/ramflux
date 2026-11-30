// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Group refusal contracts through the production bus dispatcher.
use super::*;
use crate::client::identity_authority::HeadUse;
use crate::client::native_test_support::{Fixture, TestResult};
use serde_json::json;

fn daemon(account: LocalBusAccountState, root: &std::path::Path) -> LocalBusDaemonState {
    LocalBusDaemonState {
        account_index: None,
        nodes: crate::node::NodeStore::default(),
        config: LocalBusConfig::new(root.join("bus.sock"), root.join("bus-data")),
        accounts: BTreeMap::from([("owner".into(), account)]),
        active_account_id: Some("owner".into()),
        attended_accounts: BTreeSet::new(),
        subscribers: BTreeMap::new(),
    }
}

async fn request(
    state: &mut LocalBusDaemonState,
    body: serde_json::Value,
) -> Result<LocalBusDispatchResult, SdkError> {
    let frame = LocalBusFrame::request(
        "rename",
        Some("owner".into()),
        "ramflux.sdk.v1",
        "group.name.set",
        body,
    );
    let (outbound, _receiver) = mpsc::channel(8);
    let mut connection = LocalBusConnectionState::new(1, outbound);
    Box::pin(crate::bus::daemon::dispatch_local_bus_request(&frame, state, &mut connection)).await
}

fn install_lease(
    account: &mut LocalBusAccountState,
    root: &std::path::Path,
    primary: &ramflux_crypto::custody::SelfSigningKey,
    expired: bool,
) -> TestResult {
    let now = crate::custody::network_now()?;
    let native = account.client.born_v3_account.as_ref().ok_or("native account")?;
    let id = native.local_account_id().to_owned();
    if expired {
        let expiry = native.record().body.devices[0]
            .branch_certificate
            .as_ref()
            .ok_or("branch")?
            .body
            .expires_at
            .checked_add(301)
            .ok_or("test: expiry overflow")?;
        crate::time::FixedClock::advance_to(i64::try_from(expiry)?);
        account.client.born_v3_account =
            Some(Box::new(crate::custody::load_account(root, &id, expiry)?));
        return Ok(());
    }
    let current = ramflux_crypto::custody::verify_record(native.record(), now, None, None)?;
    let (_, revision) =
        ramflux_protocol::custody::decode_epoch(native.record().body.device_set_epoch)?;
    let authority = ramflux_protocol::custody::CustodyAuthority {
        publication: ramflux_protocol::custody::Publication {
            record: primary.renew_branches(
                &current,
                now,
                revision.checked_add(1).ok_or("test: revision overflow")?,
            )?,
            compacted_ids: None,
        },
        custodian_publication: None,
    };
    crate::custody::accept_publication(root, &id, &authority, now)?;
    account.client.born_v3_account = Some(Box::new(crate::custody::load_account(root, &id, now)?));
    Ok(())
}

#[tokio::test]
async fn native_group_lease_refusal_is_typed_over_bus_and_fresh_authority_clears_it() -> TestResult
{
    crate::client::native_test_support::watchdog::within(
        native_group_lease_refusal_is_typed_over_bus_and_fresh_authority_clears_it_body(),
    )
    .await?
}
async fn native_group_lease_refusal_is_typed_over_bus_and_fresh_authority_clears_it_body()
-> TestResult {
    let _clock = crate::time::FixedClock::set(i64::try_from(crate::custody::network_now()?)?);
    let fixture = Fixture::with_device("lease-owner", "owner-device").await?;
    let primary = fixture.vault.primary_for_public_key(
        &fixture
            .manifest
            .custody
            .as_ref()
            .ok_or("custody")?
            .publication
            .record
            .body
            .master_certificate
            .body
            .self_signing_public_key,
    )?;
    fixture.client.shared_group_create_with_primary(
        "group",
        "thread",
        None,
        &fixture.config.target_delivery_id,
        Some(&primary),
    )?;
    let mut account = LocalBusAccountState::disconnected(
        fixture.client,
        fixture.config,
        fixture.manifest.principal_commitment,
    );
    let mut setup =
        LocalBusConfig::new(fixture.root.0.join("bus.sock"), fixture.root.0.to_path_buf());
    setup.custody_vault = Some(fixture.vault);
    account.native_setup = Some(setup);
    let mut state = daemon(account, &fixture.root.0);
    install_lease(
        state.accounts.get_mut("owner").ok_or("owner")?,
        &fixture.root.0,
        &primary,
        true,
    )?;
    let result = Box::pin(request(&mut state, json!({"group_id":"group","name":"Renewed"}))).await;
    let error = result.err().ok_or("expired lease accepted")?;
    assert!(matches!(error, SdkError::Crypto(CryptoError::GroupLeaseUnavailable)));
    let wire = crate::bus::io::local_bus_error_body(&error);
    assert_eq!(wire.code, "GroupLeaseUnavailable");
    assert!(wire.message.contains("refresh branch authority"));
    install_lease(
        state.accounts.get_mut("owner").ok_or("owner")?,
        &fixture.root.0,
        &primary,
        false,
    )?;
    assert_eq!(
        Box::pin(request(&mut state, json!({"group_id":"group","name":"Renewed"})))
            .await?
            .response_body["name"],
        "Renewed"
    );
    Ok(())
}

#[tokio::test]
async fn group_bus_generic_refusals_preserve_legacy_codes_and_type_only_native_accounts()
-> TestResult {
    crate::client::native_test_support::watchdog::within(
        group_bus_generic_refusals_preserve_legacy_codes_and_type_only_native_accounts_body(),
    )
    .await?
}
async fn group_bus_generic_refusals_preserve_legacy_codes_and_type_only_native_accounts_body()
-> TestResult {
    let fixture = Fixture::new("native-refusal").await?;
    let root = fixture.root.0.clone();
    let primary = fixture.vault.primary_for_public_key(
        &fixture
            .manifest
            .custody
            .as_ref()
            .ok_or("custody")?
            .publication
            .record
            .body
            .master_certificate
            .body
            .self_signing_public_key,
    )?;
    fixture.client.shared_group_create_with_primary(
        "group",
        "thread",
        None,
        &fixture.config.target_delivery_id,
        Some(&primary),
    )?;
    let native = LocalBusAccountState::disconnected(
        fixture.client,
        fixture.config,
        fixture.manifest.principal_commitment,
    );
    for (account, expected) in [(native, "GroupRenameRefused")] {
        let mut state = daemon(account, &root);
        let error = Box::pin(request(
            &mut state,
            json!({"group_id":"group","name":"Denied","actor_id":"foreign-device"}),
        ))
        .await
        .err()
        .ok_or("invalid group rename accepted")?;
        assert_eq!(crate::bus::io::local_bus_error_body(&error).code, expected);
    }
    Ok(())
}

async fn read_group(
    state: &mut LocalBusDaemonState,
    method: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let frame = LocalBusFrame::request(
        method,
        Some("owner".into()),
        "ramflux.sdk.v1",
        method,
        json!({"group_id":"group","conversation_id":"thread","limit":32}),
    );
    let (outbound, _receiver) = mpsc::channel(8);
    let mut connection = LocalBusConnectionState::new(1, outbound);
    let mut result =
        Box::pin(crate::bus::daemon::dispatch_local_bus_request(&frame, state, &mut connection))
            .await?;
    if method == "group.read" {
        assert_eq!(
            result.response_body["durable_reader"], "message.read",
            "receive must direct callers to the durable generated reader"
        );
        let account =
            state.accounts.get("owner").ok_or_else(|| SdkError::LocalBus("test owner".into()))?;
        result.response_body = super::history::read(&account.client, &frame)?;
    }
    Ok(result)
}

pub(crate) async fn renamed_group_fixture() -> TestResult<(Fixture, Fixture, GatewayInboxEntry)> {
    use ramflux_protocol::group_state::GroupStateChange;
    let alice = Fixture::with_device("freshness-alice", "alice-device").await?;
    let bob = Fixture::with_device("freshness-bob", "bob-device").await?;
    alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
    bob.client.persist_observed_identity_directory_now(&alice.manifest)?;
    let primary = bob
        .client
        .born_v3_account
        .as_ref()
        .ok_or("native Bob")?
        .group_primary(bob.vault.as_ref())?;
    bob.client.shared_group_create_with_primary(
        "group",
        "thread",
        Some("Before".into()),
        &bob.config.target_delivery_id,
        Some(&primary),
    )?;
    let joined = bob.client.shared_group_change_with_primary(
        "group",
        &bob.config.target_delivery_id,
        GroupStateChange::Add {
            member: alice.client.owned_group_actor(&alice.config.target_delivery_id)?.identity,
            role: ramflux_protocol::SharedGroupRole::Member,
        },
        Some(&primary),
    )?;
    alice.client.accept_shared_group_state(&joined, &alice.config.target_delivery_id)?;
    let renamed = bob.client.shared_group_change_with_primary(
        "group",
        &bob.config.target_delivery_id,
        GroupStateChange::SetName { name: "After".into() },
        Some(&primary),
    )?;
    alice.client.accept_shared_group_state(&renamed, &alice.config.target_delivery_id)?;
    let distribution = bob.client.export_group_sender_key_distribution("group", "bob-device")?;
    alice.client.import_group_sender_key_distribution(&distribution)?;
    let entry = group_entry(&alice, &bob, "after-rename", 1)?;
    Ok((alice, bob, entry))
}

fn group_entry(
    alice: &Fixture,
    bob: &Fixture,
    id: &str,
    sequence: u64,
) -> TestResult<GatewayInboxEntry> {
    routed_entry(alice, bob, id, sequence, crate::client::routed::Route::group_message("group"))
}

fn routed_entry(
    alice: &Fixture,
    bob: &Fixture,
    id: &str,
    sequence: u64,
    route: crate::client::routed::Route,
) -> TestResult<GatewayInboxEntry> {
    let mut message = GatewayDirectMessage {
        conversation_id: "thread".into(),
        message_id: id.into(),
        envelope_id: id.into(),
        source_principal_id: bob.config.principal_id.clone(),
        sender_id: "bob-device".into(),
        recipient_device_id: Some("alice-device".into()),
        recipient_principal_commitment: Some(alice.manifest.principal_commitment.clone()),
        target_delivery_id: alice.config.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: now_unix_timestamp(),
        ttl: 3600,
    };
    if route.group_id.is_none() {
        message.conversation_id = ramflux_protocol::message::dm_scope::derive(
            &bob.client.own_account_anchor()?,
            &alice.client.own_account_anchor()?,
        )?;
    }
    let prepared = bob.client.prepare_authored_message(
        &mut message,
        route.group_id.as_deref(),
        &ramflux_protocol::message::Message { text: "after rename".into(), ..Default::default() },
    )?;
    let sealed = bob.client.seal_generated_routed_prepared(
        &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&bob.config)?,
        &message,
        &prepared.wire,
        route,
        crate::client::routed::SendMaterial {
            manifest: None,
            bundle: Some(
                alice
                    .client
                    .load_x3dh_private_state(&alice.client.owned_device_identity()?)?
                    .bundle,
            ),
        },
    )?;
    let entry = GatewayInboxEntry {
        forwarded: false,
        inbox_seq: sequence,
        target_delivery_id: alice.config.target_delivery_id.clone(),
        envelope: crate::dm::gateway_generated_envelope_from_sealed(
            &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&bob.config)?,
            &mut message,
            sealed,
        )?,
    };
    Ok(entry)
}

fn assert_freshness_refusal<T>(result: &Result<T, SdkError>) {
    assert!(
        matches!(result, Err(SdkError::FreshHeadRequired { .. })),
        "{:?}",
        result.as_ref().err()
    );
}

fn install_gateway(account: &mut LocalBusAccountState, entries: Vec<GatewayInboxEntry>) {
    let mut gateway = crate::bus::dispatch::surface_transport::fixture::RecordingGateway::new(
        std::sync::Arc::default(),
    );
    gateway.inbox = entries;
    gateway.ack_target = account.gateway_config.target_delivery_id.clone();
    account.install_test_session(GatewaySessionEngine::with_test_transport(
        account.gateway_config.clone(),
        Box::new(gateway),
    ));
}

#[tokio::test]
async fn owner_failure_chain_is_characterised() -> TestResult {
    crate::client::native_test_support::watchdog::within(owner_failure_chain_is_characterised_body()).await?
}
async fn owner_failure_chain_is_characterised_body() -> TestResult {
    let (alice, bob, entry) = renamed_group_fixture().await?;
    let mut account = LocalBusAccountState::disconnected(
        alice.client,
        alice.config,
        alice.manifest.principal_commitment.clone(),
    );
    install_gateway(&mut account, vec![entry.clone()]);
    let mut state = daemon(account, &alice.root.0);
    let received = read_group(&mut state, "group.read").await?;
    assert_eq!(received.response_body["messages"][0]["text"], "after rename");
    let account = state.accounts.get_mut("owner").ok_or("Alice")?;
    let messages = account.client.direct_chat_messages("thread")?;
    assert_eq!(messages.len(), 1);
    assert_eq!(
        account
            .client
            .generated_message_detail(
                "thread",
                &messages.first().ok_or("received group message")?.message_id
            )?
            .message
            .text
            .as_deref(),
        Some("after rename")
    );
    assert_eq!(
        account.pending_deliveries.len(),
        1,
        "one admitted entry remains in bounded ACK work"
    );
    assert_eq!(account.client.account_db()?.unrouted_count()?, 0);
    let key = account.client.inbox_admission_key(&entry)?;
    assert!(!account.client.account_db()?.has_inbox_retry(&key)?);
    // Isolate a stale local head: the stored projection authenticates Bob, not Alice.
    *account.client.native_head_freshness.borrow_mut() =
        crate::client::identity_authority::NativeHeadFreshness::default();
    account.client.persist_observed_identity_directory_now(&bob.manifest)?;
    assert_freshness_refusal(
        &account
            .client
            .require_current_device_authorization(&account.client.owned_device_identity()?),
    );
    {
        let method = "group.read";
        assert_eq!(
            read_group(&mut state, method).await?.response_body["messages"][0]["text"],
            "after rename"
        );
    }
    // Both stale and peer-only stale display actual admitted content without a fetch.
    for local_fresh in [false, true] {
        let account = state.accounts.get_mut("owner").ok_or("Alice")?;
        *account.client.native_head_freshness.borrow_mut() =
            crate::client::identity_authority::NativeHeadFreshness::default();
        if local_fresh {
            account.client.persist_observed_identity_directory_now(&alice.manifest)?;
        }
        assert_freshness_refusal(
            &account.client.committed_routing(HeadUse::NewAuthorization, &entry),
        );
        {
            let method = "group.read";
            assert_eq!(
                read_group(&mut state, method).await?.response_body["messages"][0]["text"],
                "after rename"
            );
        }
    }
    let account = state.accounts.get_mut("owner").ok_or("Alice")?;
    assert_eq!(account.client.direct_chat_messages("thread")?.len(), 1);
    assert_eq!(
        account
            .client
            .generated_message_detail(
                "thread",
                &messages.first().ok_or("received group message")?.message_id
            )?
            .message
            .text
            .as_deref(),
        Some("after rename")
    );
    Ok(())
}

fn assert_retry_retained(
    account: &LocalBusAccountState,
    key: &str,
    service: &[(String, Vec<u8>)],
) -> TestResult {
    let db = account.client.account_db()?;
    assert_eq!(account.client.direct_chat_messages("thread")?.len(), 0);
    assert_eq!(
        account.client.service_projection_pin("thread")?,
        service,
        "a pending entry must not write a service row"
    );
    assert_eq!(db.unrouted_count()?, 0);
    assert!(db.has_inbox_retry(key)?);
    assert!(!db.journal_after(0, 100)?.iter().any(|event| event.topic == "message.undeliverable"));
    Ok(())
}

async fn assert_first_pass_admitted(
    account: &mut LocalBusAccountState,
    key: &str,
    at: i64,
) -> TestResult {
    let messages = account.client.direct_chat_messages("thread")?;
    assert_eq!(messages.len(), 1, "served peer manifest must admit on the first pass");
    assert_eq!(
        account
            .client
            .generated_message_detail(
                "thread",
                &messages.first().ok_or("received group message")?.message_id
            )?
            .message
            .text
            .as_deref(),
        Some("after rename")
    );
    assert!(!account.client.account_db()?.has_inbox_retry(key)?);
    assert_eq!(account.client.account_db()?.unrouted_count()?, 0);
    crate::bus::sync_driver::run_at(account, at + 1).await?;
    assert_eq!(account.client.direct_chat_messages("thread")?.len(), 1);
    Ok(())
}

async fn assert_deferred_reason(
    account: &mut LocalBusAccountState,
    entry: &GatewayInboxEntry,
    unavailable: bool,
) -> TestResult {
    // Replay the same production admission leg without changing the retained retry/backoff.
    let mut engine = account.session_client().await?;
    let pool = account.relay_quic_pool()?;
    let result = account.client.apply_routed_entry(&mut engine, &pool, entry).await;
    account.apply_session_metadata(engine);
    if unavailable {
        let error = result.err().ok_or("unavailable directory unexpectedly admitted")?;
        assert!(error.to_string().contains("404"), "{error}");
        assert!(account.client.inbound_device_manifest_request(entry)?.is_some());
    } else {
        assert_freshness_refusal(&result);
        assert!(account.client.inbound_device_manifest_request(entry)?.is_none());
        assert_freshness_refusal(
            &account
                .client
                .require_current_device_authorization(&account.client.owned_device_identity()?),
        );
    }
    Ok(())
}

fn refuse_unverified_refresh(
    account: &mut LocalBusAccountState,
    dependency: &crate::SdkDeviceManifestResponse,
    service: &[(String, Vec<u8>)],
) -> TestResult {
    let refresh = crate::bus::couriers::head_refresh::test_apply;
    let root = &dependency.principal_commitment;
    assert!(
        refresh(account, root, std::time::Instant::now(), Err(SdkError::NetworkingPending))
            .is_err()
    );
    let old = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(301))
        .ok_or("clock")?;
    assert!(!refresh(account, root, old, Ok(dependency.clone()))?);
    let mut invalid = dependency.clone();
    invalid.principal_id = "invalid-authority".into();
    assert!(refresh(account, root, std::time::Instant::now(), Ok(invalid)).is_err());
    assert_eq!(
        account.client.service_projection_pin("thread")?,
        service,
        "an invalid refresh must not write a service row"
    );
    assert!(
        account.client.direct_chat_messages("thread")?.is_empty(),
        "an invalid refresh must not apply the chat row"
    );
    Ok(())
}

async fn verify_refresh_redrive(
    account: &mut LocalBusAccountState,
    manifests: (&crate::SdkDeviceManifestResponse, &crate::SdkDeviceManifestResponse),
    flags: (bool, bool, bool),
    retained: (&str, &[(String, Vec<u8>)]),
    delivery: (usize, i64),
    unrelated: &GatewayInboxEntry,
) -> TestResult {
    let (count, at) = delivery;
    let (key, service) = retained;
    let (alice, bob) = manifests;
    let (local_fresh, peer_fresh, serve_peer) = flags;
    let handle = account.connection.as_ref().ok_or("connection")?.clone();
    let refresh = crate::bus::couriers::head_refresh::test_apply;
    let dependency = if !peer_fresh && !serve_peer { bob } else { alice };
    refuse_unverified_refresh(account, dependency, service)?;
    assert!(!crate::bus::couriers::head_refresh::inbound::eligible(account, key));
    let unrelated_key = account.client.inbox_admission_key(unrelated)?;
    assert_eq!(
        account.client.account_db()?.defer_inbox_entry(
            &unrelated_key,
            &serde_json::to_vec(unrelated)?,
            at,
        )?,
        1
    );
    crate::bus::couriers::head_refresh::inbound::retain(
        account,
        unrelated,
        &unrelated_key,
        &SdkError::InboundPending("sender key not yet available".into()),
    )?;
    if !local_fresh {
        assert!(refresh(
            account,
            &alice.principal_commitment,
            std::time::Instant::now(),
            Ok(alice.clone())
        )?);
        if !peer_fresh && !serve_peer {
            assert!(
                !crate::bus::couriers::head_refresh::inbound::eligible(account, key),
                "peer dependency remains"
            );
            assert_retry_retained(account, key, service)?;
        }
    }
    if !peer_fresh && !serve_peer {
        assert!(refresh(
            account,
            &bob.principal_commitment,
            std::time::Instant::now(),
            Ok(bob.clone())
        )?);
    }
    assert!(crate::bus::couriers::head_refresh::inbound::eligible(account, key));
    assert!(handle.resync_needed(), "existing receive courier must be notified");
    assert!(!crate::bus::couriers::head_refresh::inbound::eligible(account, &unrelated_key));
    assert!(!account.client.account_db()?.inbox_retry_ready(&unrelated_key, at + 1)?);
    assert!(account.client.account_db()?.inbox_retry_ready(&unrelated_key, at + 2)?);
    // Run the existing receive loop with a one-hour tick; only the refresh wake can drive it.
    crate::bus::connection_manager::receive::test_redrive(account, "thread", count).await?;
    assert!(!crate::bus::couriers::head_refresh::inbound::eligible(account, &unrelated_key));
    assert!(!account.client.account_db()?.inbox_retry_ready(&unrelated_key, at + 1)?);
    assert!(account.client.account_db()?.inbox_retry_ready(&unrelated_key, at + 2)?);
    assert_eq!(
        account.client.account_db()?.defer_inbox_entry(
            &unrelated_key,
            &serde_json::to_vec(unrelated)?,
            at,
        )?,
        2,
        "refresh/redrive must not consume an unrelated attempt"
    );
    assert_eq!(account.client.direct_chat_messages("thread")?.len(), count);
    assert_eq!(
        account.client.service_projection_pin("thread")?,
        service,
        "admitting the chat must not add a service row"
    );
    assert!(!account.client.account_db()?.has_inbox_retry(key)?);
    assert_eq!(
        account.pending_deliveries.iter().map(|entry| entry.inbox_seq).collect::<Vec<_>>(),
        (1..=u64::try_from(count)?).collect::<Vec<_>>(),
        "redrive keeps one ACK-work entry per admitted sequence"
    );
    assert_eq!(account.client.account_db()?.unrouted_count()?, 0);
    Ok(())
}

fn assert_verified_service_page(
    messages: &serde_json::Value,
    service: &[(String, Vec<u8>)],
) -> TestResult {
    let rows = messages.as_array().ok_or("messages")?;
    let mut ids = Vec::new();
    let mut chats = 0usize;
    for row in rows {
        if row["kind"] == "service" {
            ids.push(row["id"].as_str().ok_or("service id")?.to_owned());
        } else {
            chats += 1;
        }
    }
    ids.sort();
    let mut expected: Vec<String> = service.iter().map(|(id, _)| id.clone()).collect();
    expected.sort();
    assert_eq!(ids, expected, "pending reads must keep the verified service ids");
    assert_eq!(chats, 0, "opaque retry must not project a chat row");
    Ok(())
}

fn chat_page(messages: &serde_json::Value) -> TestResult<Vec<&serde_json::Value>> {
    let rows = messages.as_array().ok_or("messages")?;
    Ok(rows.iter().filter(|row| row["kind"] != "service").collect())
}

async fn assert_wait_scope(
    state: &mut LocalBusDaemonState,
    opaque: bool,
    service: &[(String, Vec<u8>)],
) -> TestResult {
    {
        let method = "group.read";
        let result = read_group(state, method).await;
        if opaque {
            // A directory failure precedes private-route decoding. Opaque retries
            // remain background work and cannot hold an assumed group RPC.
            let body = result?.response_body;
            assert_verified_service_page(&body["messages"], service)?;
            let account = state.accounts.get("owner").ok_or("Alice")?;
            assert_eq!(
                account.client.service_projection_pin("thread")?,
                service,
                "opaque retry must not write a service row"
            );
        } else {
            let error = result.err().ok_or("known group dependency must remain pending")?;
            let wire = crate::bus::io::local_bus_error_body(&error);
            assert_eq!(wire.code, "NetworkingPending");
            assert!(wire.retry_after_ms.is_some());
            assert!(wire.details.as_ref().ok_or("details")?.get("networking").is_some());
        }
    }
    Ok(())
}

async fn characterise_gateway_admission(
    local_fresh: bool,
    peer_fresh: bool,
    serve_peer: bool,
) -> TestResult {
    Box::pin(admission_case((local_fresh, peer_fresh, serve_peer), false)).await
}

async fn admission_case(flags: (bool, bool, bool), duplicate_redelivery: bool) -> TestResult {
    let (local_fresh, peer_fresh, serve_peer) = flags;
    let (alice, bob, entry) = renamed_group_fixture().await?;
    let unrelated = group_entry(&alice, &bob, "unrelated-backoff", 3)?;
    let second = if !local_fresh && !peer_fresh && !serve_peer {
        Some(group_entry(&alice, &bob, "second-after-rename", 2)?)
    } else {
        None
    };
    let count = 1 + usize::from(second.is_some());
    let manifests = if serve_peer {
        BTreeMap::from([(
            bob.manifest.principal_commitment.clone(),
            serde_json::to_value(&bob.manifest)?,
        )])
    } else {
        BTreeMap::new()
    };
    let (address, directory) =
        crate::bus::dispatch::surface_transport::fixture::directory(&alice.root.0, manifests)
            .await?;
    let mut config = alice.config;
    config.transport_kind = crate::GatewaySessionTransportKind::TcpTls;
    config.gateway_addr = address;
    config.tcp_gateway_addr = Some(address);
    config.server_name = "test-gateway".into();
    config.ca_cert = alice.root.0.join("ca.pem");
    let mut account = LocalBusAccountState::disconnected(
        alice.client,
        config,
        alice.manifest.principal_commitment.clone(),
    );
    *account.client.native_head_freshness.borrow_mut() =
        crate::client::identity_authority::NativeHeadFreshness::default();
    if local_fresh {
        account.client.persist_observed_identity_directory_now(&alice.manifest)?;
    }
    if peer_fresh {
        account.client.persist_observed_identity_directory_now(&bob.manifest)?;
    }
    let service_pin = account.client.service_projection_pin("thread")?;
    assert!(
        service_pin.len() >= 2,
        "the fixture's accepted add and rename are the service baseline"
    );
    for (identity, fresh) in [
        (account.client.owned_device_identity()?, local_fresh),
        (bob.client.owned_device_identity()?, peer_fresh),
    ] {
        let result = account.client.require_current_device_authorization(&identity);
        if fresh {
            result?;
        } else {
            assert_freshness_refusal(&result);
        }
    }
    assert_eq!(
        account.client.inbound_device_manifest_request(&entry)?,
        (!peer_fresh).then(|| bob.manifest.principal_commitment.clone())
    );
    let key = account.client.inbox_admission_key(&entry)?;
    let entries = std::iter::once(entry.clone()).chain(second).collect();
    install_gateway(&mut account, entries);
    // Same driver and quarantine path as the bus; only its existing receive clock is injected.
    let at = now_unix_timestamp() + 60;
    crate::bus::sync_driver::run_at(&mut account, at).await?;
    if serve_peer && local_fresh {
        assert_first_pass_admitted(&mut account, &key, at).await?;
        assert_eq!(account.client.service_projection_pin("thread")?, service_pin);
        directory.abort();
        return Ok(());
    }
    assert_retry_retained(&account, &key, &service_pin)?;
    assert_deferred_reason(&mut account, &entry, !peer_fresh && !serve_peer).await?;
    assert_eq!(account.client.account_db()?.due_inbox_retry_rows(at + 1)?.len(), 0);
    assert_eq!(account.client.account_db()?.due_inbox_retry_rows(at + 2)?.len(), count);
    let mut state = daemon(account, &alice.root.0);
    assert_wait_scope(&mut state, !peer_fresh && !serve_peer, &service_pin).await?;
    let account = state.accounts.get_mut("owner").ok_or("Alice")?;
    assert_retry_retained(account, &key, &service_pin)?;
    verify_refresh_redrive(
        account,
        (&alice.manifest, &bob.manifest),
        (local_fresh, peer_fresh, serve_peer),
        (&key, &service_pin),
        (count, at),
        &unrelated,
    )
    .await?;
    assert_admitted_chat(&mut state, count, duplicate_redelivery, entry, at, &key).await?;
    directory.abort();
    Ok(())
}

async fn assert_admitted_chat(
    state: &mut LocalBusDaemonState,
    count: usize,
    duplicate_redelivery: bool,
    entry: GatewayInboxEntry,
    at: i64,
    key: &str,
) -> TestResult {
    let received = read_group(state, "group.read").await?;
    assert_eq!(received.response_body["messages"][0]["text"], "after rename");
    assert_eq!(
        state.accounts.get("owner").ok_or("Alice")?.client.direct_chat_messages("thread")?.len(),
        count
    );
    if duplicate_redelivery {
        let account = state.accounts.get_mut("owner").ok_or("Alice")?;
        review::assert_duplicate_after_refresh(account, entry, count, at, key).await?;
    }
    Ok(())
}

#[tokio::test]
async fn stale_local_head_gateway_admission_is_deferred_until_retry_due() -> TestResult {
    crate::client::native_test_support::watchdog::within(
        stale_local_head_gateway_admission_is_deferred_until_retry_due_body(),
    )
    .await?
}
async fn stale_local_head_gateway_admission_is_deferred_until_retry_due_body() -> TestResult {
    Box::pin(characterise_gateway_admission(false, true, false)).await
}

#[tokio::test]
async fn stale_peer_head_after_rename_gateway_admission_is_deferred_until_retry_due() -> TestResult
{
    crate::client::native_test_support::watchdog::within(
        stale_peer_head_after_rename_gateway_admission_is_deferred_until_retry_due_body(),
    )
    .await?
}
async fn stale_peer_head_after_rename_gateway_admission_is_deferred_until_retry_due_body()
-> TestResult {
    Box::pin(characterise_gateway_admission(true, false, false)).await
}

#[tokio::test]
async fn both_stale_heads_gateway_admission_is_deferred_until_retry_due() -> TestResult {
    crate::client::native_test_support::watchdog::within(
        both_stale_heads_gateway_admission_is_deferred_until_retry_due_body(),
    )
    .await?
}
async fn both_stale_heads_gateway_admission_is_deferred_until_retry_due_body() -> TestResult {
    Box::pin(characterise_gateway_admission(false, false, false)).await
}

#[tokio::test]
async fn stale_peer_head_with_served_manifest_is_admitted_on_first_pass() -> TestResult {
    crate::client::native_test_support::watchdog::within(
        stale_peer_head_with_served_manifest_is_admitted_on_first_pass_body(),
    )
    .await?
}
async fn stale_peer_head_with_served_manifest_is_admitted_on_first_pass_body() -> TestResult {
    Box::pin(characterise_gateway_admission(true, false, true)).await
}

#[tokio::test]
async fn both_stale_heads_with_served_peer_manifest_defer_on_local_head() -> TestResult {
    crate::client::native_test_support::watchdog::within(
        both_stale_heads_with_served_peer_manifest_defer_on_local_head_body(),
    )
    .await?
}
async fn both_stale_heads_with_served_peer_manifest_defer_on_local_head_body() -> TestResult {
    Box::pin(characterise_gateway_admission(false, false, true)).await
}

#[tokio::test]
async fn stale_head_new_inbound_stays_pending_until_verified_refresh() -> TestResult {
    crate::client::native_test_support::watchdog::within(
        stale_head_new_inbound_stays_pending_until_verified_refresh_body(),
    )
    .await?
}
async fn stale_head_new_inbound_stays_pending_until_verified_refresh_body() -> TestResult {
    let (alice, bob, entry) = renamed_group_fixture().await?;
    let (address, directory) =
        crate::bus::dispatch::surface_transport::fixture::directory(&alice.root.0, BTreeMap::new())
            .await?;
    let mut config = alice.config;
    config.transport_kind = crate::GatewaySessionTransportKind::TcpTls;
    config.gateway_addr = address;
    config.tcp_gateway_addr = Some(address);
    config.server_name = "test-gateway".into();
    config.ca_cert = alice.root.0.join("ca.pem");
    let mut account = LocalBusAccountState::disconnected(
        alice.client,
        config,
        alice.manifest.principal_commitment.clone(),
    );
    *account.client.native_head_freshness.borrow_mut() =
        crate::client::identity_authority::NativeHeadFreshness::default();
    account.client.persist_observed_identity_directory_now(&alice.manifest)?;
    let key = account.client.inbox_admission_key(&entry)?;
    let service_pin = account.client.service_projection_pin("thread")?;
    install_gateway(&mut account, vec![entry]);
    let at = now_unix_timestamp() + 60;
    crate::bus::sync_driver::run_at(&mut account, at).await?;
    assert_retry_retained(&account, &key, &service_pin)?;
    let old = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(301))
        .ok_or("clock")?;
    account.client.persist_fetched_identity_directory_at(&bob.manifest, old)?;
    let mut invalid = bob.manifest.clone();
    invalid.principal_id = "invalid-authority".into();
    assert!(account.client.persist_observed_identity_directory_now(&invalid).is_err());
    crate::bus::sync_driver::run_at(&mut account, at + 2).await?;
    assert_retry_retained(&account, &key, &service_pin)?;
    let handle = account.connection.as_ref().ok_or("connection")?.clone();
    crate::bus::couriers::head_refresh::test_apply(
        &mut account,
        &bob.manifest.principal_commitment,
        std::time::Instant::now(),
        Ok(bob.manifest.clone()),
    )?;
    assert!(handle.resync_needed());
    crate::bus::sync_driver::run_at(&mut account, at + 3).await?;

    assert_eq!(account.client.direct_chat_messages("thread")?.len(), 1);
    assert_eq!(account.client.service_projection_pin("thread")?, service_pin);
    assert!(!account.client.account_db()?.has_inbox_retry(&key)?);
    directory.abort();
    Ok(())
}

#[tokio::test]
async fn stored_group_history_after_rename_with_expired_head_succeeds() -> TestResult {
    crate::client::native_test_support::watchdog::within(
        stored_group_history_after_rename_with_expired_head_succeeds_body(),
    )
    .await?
}
async fn stored_group_history_after_rename_with_expired_head_succeeds_body() -> TestResult {
    let (alice, _bob, entry) = renamed_group_fixture().await?;
    let mut account = LocalBusAccountState::disconnected(
        alice.client,
        alice.config,
        alice.manifest.principal_commitment,
    );
    install_gateway(&mut account, vec![entry]);
    let mut state = daemon(account, &alice.root.0);
    read_group(&mut state, "group.read").await?;
    let account = state.accounts.get_mut("owner").ok_or("Alice")?;
    account.engine = None;
    *account.client.native_head_freshness.borrow_mut() =
        crate::client::identity_authority::NativeHeadFreshness::default();
    assert!(crate::bus::readers::is_reader_request("group.history"));
    let result = read_group(&mut state, "group.history").await?.response_body;
    assert_eq!(result["metadata"]["name"], "After");
    assert_eq!(result["metadata"]["member_roster"].as_array().ok_or("roster")?.len(), 2);
    assert_eq!(result["messages"][0]["text"], "after rename");
    let frame = LocalBusFrame::request(
        "offline-reader",
        Some("owner".into()),
        "ramflux.sdk.v1",
        "group.history",
        json!({"group_id":"group","conversation_id":"thread","limit":32}),
    );
    assert_eq!(crate::bus::readers::read_account(&state, "owner", &frame)?, result);
    assert!(state.accounts.get("owner").ok_or("Alice")?.engine.is_none());
    Ok(())
}

#[tokio::test]
async fn historical_read_keeps_admitted_origin_without_reauthorizing_revoked_sender() -> TestResult
{
    crate::client::native_test_support::watchdog::within(
        historical_read_keeps_admitted_origin_without_reauthorizing_revoked_sender_body(),
    )
    .await?
}
async fn historical_read_keeps_admitted_origin_without_reauthorizing_revoked_sender_body()
-> TestResult {
    let (alice, bob, entry) = renamed_group_fixture().await?;
    let mut account = LocalBusAccountState::disconnected(
        alice.client,
        alice.config,
        alice.manifest.principal_commitment,
    );
    install_gateway(&mut account, vec![entry.clone()]);
    let mut state = daemon(account, &alice.root.0);
    read_group(&mut state, "group.read").await?;
    let account = state.accounts.get_mut("owner").ok_or("Alice")?;
    *account.client.native_head_freshness.borrow_mut() =
        crate::client::identity_authority::NativeHeadFreshness::default();
    let source = bob.client.owned_device_identity()?;
    account
        .client
        .account_db()?
        .persist_actor_state(&RamfluxClient::device_revocation_key(&source), &true)?;
    assert!(
        account.client.committed_routing(HeadUse::NewAuthorization, &entry).is_err(),
        "revocation must refuse new sender authority even when retained historical content remains readable"
    );
    for method in ["group.history", "group.read"] {
        let history = read_group(&mut state, method).await?.response_body;
        let rows = chat_page(&history["messages"])?;
        let [row] = rows.as_slice() else {
            return Err("one admitted native history row".into());
        };
        assert_eq!(
            row["text"], "after rename",
            "historical display must retain admitted content across source revocation"
        );
        assert_eq!(
            row["author"]["account_anchor"],
            source.root_commitment(),
            "historical author remains the immutable admitted root, without current authorization"
        );
        assert!(
            row.get("sender_verification").is_none(),
            "the generated reader must not manufacture a current authority label"
        );
    }
    let account = state.accounts.get_mut("owner").ok_or("Alice")?;
    let messages = account.client.direct_chat_messages("thread")?;
    let [message] = messages.as_slice() else {
        return Err("admitted message".into());
    };
    account.client.delete_direct_message(
        "thread",
        &message.message_id,
        "local",
        &ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
    )?;
    for method in ["group.history", "group.read"] {
        let body = read_group(&mut state, method).await?.response_body;
        let rows = chat_page(&body["messages"])?;
        let [row] = rows.as_slice() else {
            return Err("one content-free tombstone".into());
        };
        assert_eq!(
            row["state"], "tombstone",
            "erased group history must retain only the typed tombstone"
        );
        assert!(
            row["text"].is_null() && row["content"].is_null(),
            "erased group history must not expose retained body bytes"
        );
    }
    Ok(())
}

#[tokio::test]
async fn unidentified_group_rows_never_gain_native_origin_or_displace_admitted_history()
-> TestResult {
    crate::client::native_test_support::watchdog::within(
        unidentified_group_rows_never_gain_native_origin_or_displace_admitted_history_body(),
    )
    .await?
}
async fn unidentified_group_rows_never_gain_native_origin_or_displace_admitted_history_body()
-> TestResult {
    let (alice, bob, entry) = renamed_group_fixture().await?;
    let mut account = LocalBusAccountState::disconnected(
        alice.client,
        alice.config,
        alice.manifest.principal_commitment,
    );
    install_gateway(&mut account, vec![entry]);
    let mut state = daemon(account, &alice.root.0);
    read_group(&mut state, "group.read").await?;
    let account = state.accounts.get_mut("owner").ok_or("Alice")?;
    account.engine = None;
    for (id, sender, content) in [
        ("own-primary", "alice-device", "healthy primary"),
        ("own-sibling", "alice-sibling-device", "second device"),
    ] {
        account.client.send_direct_message("thread", id, sender, b"unbound stored bytes")?;
        account.client.account_db()?.store_message_content("thread", id, content.as_bytes())?;
    }
    let source = bob.client.owned_device_identity()?;
    account
        .client
        .account_db()?
        .persist_actor_state(&RamfluxClient::device_revocation_key(&source), &true)?;
    *account.client.native_head_freshness.borrow_mut() =
        crate::client::identity_authority::NativeHeadFreshness::default();
    let frame = LocalBusFrame::request(
        "mixed-history",
        Some("owner".into()),
        "group",
        "group.history",
        json!({"group_id":"group","conversation_id":"thread","limit":32}),
    );
    let body = read_group(&mut state, "group.history").await?.response_body;
    assert_eq!(
        crate::bus::readers::read_account(&state, "owner", &frame)?,
        body,
        "account reader and bus dispatch must use one generated history contract"
    );
    let rows = chat_page(&body["messages"])?;
    let [row] = rows.as_slice() else {
        return Err("only the admitted generated row may be projected".into());
    };
    assert_eq!(
        row["text"], "after rename",
        "unidentified raw rows must not hide admitted native content"
    );
    assert_eq!(
        row["author"]["account_anchor"],
        source.root_commitment(),
        "the historical author comes from authenticated identity, never a bare device label"
    );
    assert_ne!(
        row["id"], "own-primary",
        "an unbound local-looking row cannot invent native origin"
    );
    assert_ne!(row["id"], "own-sibling", "a raw sibling label cannot invent native origin");
    assert!(
        state.accounts.get("owner").ok_or("Alice")?.engine.is_none(),
        "stored group history must remain offline"
    );
    Ok(())
}

#[tokio::test]
async fn opaque_inbound_after_rename_refreshes_in_background_then_applies() -> TestResult {
    crate::client::native_test_support::watchdog::within(
        opaque_inbound_after_rename_refreshes_in_background_then_applies_body(),
    )
    .await?
}
async fn opaque_inbound_after_rename_refreshes_in_background_then_applies_body() -> TestResult {
    Box::pin(characterise_gateway_admission(true, false, false)).await
}

#[tokio::test]
async fn parked_inbound_is_applied_after_refresh_once() -> TestResult {
    crate::client::native_test_support::watchdog::within(
        parked_inbound_is_applied_after_refresh_once_body(),
    )
    .await?
}
async fn parked_inbound_is_applied_after_refresh_once_body() -> TestResult {
    Box::pin(admission_case((false, false, false), true)).await
}

mod review;

mod follow_up;
