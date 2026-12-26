// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! LAN locator import keeps profile pins, verified discovery, and typed bus refusals.
use super::*;

#[tokio::test]
async fn cf02_lan_http_card_export_and_import_resolve_with_a_pinned_key_and_reject_a_fingerprint_change()
-> Result<(), SdkError> {
    // Explicit fixture transport maps the synthetic LAN literal to a local origin.
    // Production proxy policy is tested independently; environment proxies are never mutated.
    let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
    let bind = reservation.local_addr()?.to_string();
    drop(reservation);
    let client = reqwest::Client::builder()
        .proxy(
            reqwest::Proxy::all(format!("http://{bind}"))
                .map_err(|error| SdkError::LocalBus(error.to_string()))?,
        )
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|error| SdkError::LocalBus(error.to_string()))?;
    crate::node::DISCOVERY_CLIENT.scope(client, Box::pin(lan_round_trip(&bind))).await
}
async fn lan_round_trip(bind: &str) -> Result<(), SdkError> {
    let mut a = crate::client::native_test_support::Fixture::named("alice", "alice", "alice")
        .await
        .map_err(|error| invalid(&error.to_string()))?;
    let mut b = crate::client::native_test_support::Fixture::named("bob", "bob", "bob")
        .await
        .map_err(|error| invalid(&error.to_string()))?;
    let directory =
        Directory::from_records(&a.root.0, vec![a.manifest.clone(), b.manifest.clone()]).await?;
    let origin = Origin::bound(&directory, "contact.test", bind, Some("192.168.42.7")).await?;
    let wrong = mismatched_native_card(&a, &origin)?;
    let vault = a.vault.clone();
    let mut s = born_card_state(&mut a, &mut b, &directory)?;
    s.config.custody_vault = Some(vault);
    install_native_home(&origin, &mut s, "alice")?;
    install_native_home(&origin, &mut s, "bob")?;
    let exported = call(&mut s, "alice", "contact.card.export", json!({})).await?;
    let text = exported["card"].as_str().ok_or_else(|| invalid("card"))?;
    let card = crate::parse_contact_card(text, now_unix_timestamp())?;
    assert_eq!(card.node.url, origin.url);
    assert_eq!(
        card.node.key_fingerprint,
        crate::contact_node_fingerprint(&origin.record.node_public_key)?
    );
    let error = call(&mut s, "bob", "contact.add", json!({"card":wrong}))
        .await
        .err()
        .ok_or_else(|| invalid("wrong fingerprint accepted"))?;
    assert_eq!(
        crate::bus::io::local_bus_error_body(&error).reason_code.as_deref(),
        Some("node_fingerprint_mismatch")
    );
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);
    let added = call(&mut s, "bob", "contact.add", json!({"card":text})).await?;
    assert_eq!(added["contact"]["principal_id"], "alice");
    assert_eq!(added["contact"]["reachable"], true);
    assert_eq!(added["contact"]["root_commitment"], card.root_commitment);
    assert_eq!(origin.requests.load(Ordering::SeqCst), 1);
    Ok(())
}

fn public_http_card(
    state: &LocalBusDaemonState,
    vault: &crate::custody::tests::TestVault,
    fingerprint: &str,
) -> Result<String, SdkError> {
    let account = state.accounts.get("alice").ok_or_else(|| invalid("alice"))?;
    let born = account.client.born_v3_account.as_ref().ok_or_else(|| invalid("native account"))?;
    let now = crate::custody::network_now()?;
    let record = born.record();
    let signed = born.sign_contact_card(
        vault,
        ramflux_protocol::custody::ContactCardV3 {
            reach: None,
            version: 3,
            principal_id: record.body.principal_id.clone(),
            account_anchor: record.body.account_anchor.clone(),
            master_public_key: record.body.master_certificate.body.master_public_key.clone(),
            master_certificate: record.body.master_certificate.clone(),
            authority_head_hash: ramflux_protocol::custody::object_hash(record)?,
            authority_epoch: record.body.device_set_epoch,
            devices: record.body.devices.clone(),
            node_url: "http://203.0.113.7".into(),
            node_key_fingerprint: fingerprint.into(),
            display_name: record.body.profile.display_name.clone(),
            issued_at: now,
            expires_at: now.saturating_add(7 * 24 * 60 * 60),
        },
        now,
    )?;
    // encode() rejects this URL before a card exists. Format the signed body directly
    // so import reaches the same transport check.
    let encoded =
        ramflux_protocol::encode_base64url(ramflux_protocol::canonical_json_bytes(&signed)?);
    Ok(format!("ramflux-card:v3:{encoded}"))
}

#[tokio::test]
async fn cf02_export_and_import_refuse_public_http_with_a_distinct_bus_reason()
-> Result<(), SdkError> {
    let mut a = crate::client::native_test_support::Fixture::named("alice", "alice", "alice")
        .await
        .map_err(|error| invalid(&error.to_string()))?;
    let mut b = crate::client::native_test_support::Fixture::named("bob", "bob", "bob")
        .await
        .map_err(|error| invalid(&error.to_string()))?;
    let directory =
        Directory::from_records(&a.root.0, vec![a.manifest.clone(), b.manifest.clone()]).await?;
    let origin = Origin::new(&directory).await?;
    let vault = a.vault.clone();
    let fingerprint = crate::contact_node_fingerprint(&origin.record.node_public_key)?;
    let mut s = born_card_state(&mut a, &mut b, &directory)?;
    s.config.custody_vault = Some(vault.clone());
    install_native_home(&origin, &mut s, "alice")?;
    install_native_home(&origin, &mut s, "bob")?;
    let node = origin.record.node_id.clone();
    s.nodes.profiles.get_mut(&node).ok_or_else(|| invalid("profile"))?.discovery_url =
        "http://203.0.113.7".into();
    let text = public_http_card(&s, vault.as_ref(), &fingerprint)?;
    for (account, method, body) in
        [("alice", "contact.card.export", json!({})), ("bob", "contact.add", json!({"card":text}))]
    {
        let error = call(&mut s, account, method, body)
            .await
            .err()
            .ok_or_else(|| invalid("public HTTP accepted"))?;
        let wire = crate::bus::io::local_bus_error_body(&error);
        assert_eq!(wire.code, "ValidationFailed");
        assert_eq!(wire.reason_code.as_deref(), Some("home_insecure_transport"));
    }
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn cf02_missing_and_stale_home_profiles_have_distinct_export_and_import_bus_reasons()
-> Result<(), SdkError> {
    let mut a = crate::client::native_test_support::Fixture::named("alice", "alice", "alice")
        .await
        .map_err(|error| invalid(&error.to_string()))?;
    let mut b = crate::client::native_test_support::Fixture::named("bob", "bob", "bob")
        .await
        .map_err(|error| invalid(&error.to_string()))?;
    let directory =
        Directory::from_records(&a.root.0, vec![a.manifest.clone(), b.manifest.clone()]).await?;
    let origin = Origin::new(&directory).await?;
    let vault = a.vault.clone();
    let mut s = born_card_state(&mut a, &mut b, &directory)?;
    s.config.custody_vault = Some(vault);
    install_native_home(&origin, &mut s, "alice")?;
    install_native_home(&origin, &mut s, "bob")?;
    let exported = call(&mut s, "alice", "contact.card.export", json!({})).await?;
    let node = origin.record.node_id.clone();
    let profile = s.nodes.profiles.remove(&node).ok_or_else(|| invalid("profile"))?;
    for reason in ["home_profile_missing", "home_profile_stale"] {
        if reason == "home_profile_stale" {
            let mut stale = profile.clone();
            stale.expires_at = 1;
            stale.safety_warnings.insert("key_changed".into());
            s.nodes.profiles.insert(stale.node_id.clone(), stale);
        }
        for (id, method, body) in [
            ("alice", "contact.card.export", json!({})),
            ("bob", "contact.add", json!({"card":exported["card"]})),
        ] {
            let error = call(&mut s, id, method, body)
                .await
                .err()
                .ok_or_else(|| invalid("unusable home accepted"))?;
            assert_eq!(
                crate::bus::io::local_bus_error_body(&error).reason_code.as_deref(),
                Some(reason)
            );
        }
    }
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);

    // An expired profile without safety warnings attempts verified renewal against the pinned
    // home discovery endpoint, and still fails closed with `home_profile_stale` when unreachable.
    drop(origin);
    let mut unrefreshable = profile;
    unrefreshable.expires_at = 1;
    s.nodes.profiles.insert(unrefreshable.node_id.clone(), unrefreshable);
    for (id, method, body) in [
        ("alice", "contact.card.export", json!({})),
        ("bob", "contact.add", json!({"card":exported["card"]})),
    ] {
        let error = call(&mut s, id, method, body)
            .await
            .err()
            .ok_or_else(|| invalid("expired unrefreshable home accepted"))?;
        assert_eq!(
            crate::bus::io::local_bus_error_body(&error).reason_code.as_deref(),
            Some("home_profile_stale")
        );
    }
    Ok(())
}

#[tokio::test]
async fn cf02_registration_rate_limit_keeps_its_typed_bus_reason_and_retry_hint()
-> Result<(), SdkError> {
    let mut a = Fixture::new("alice", 21)?;
    let mut b = Fixture::new("bob", 31)?;
    let directory = Directory::new(&a, &b).await?;
    let mut s = state(&mut a, &mut b, &directory)?;
    let account = s.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?;
    // Born-v3 accounts refuse the legacy registration builder. The live gateway call is
    // `register_identity`; the directory fixture answers it with the rate-limit rejection.
    let request = crate::prekey::SdkIdentityRegisterRequest {
        device_set: None,
        root_public_key: account.principal_commitment.clone(),
        principal_commitment: account.principal_commitment.clone(),
        branch_public_key: "branch".into(),
        proof: ramflux_crypto::BranchProofDocument {
            proof_id: "rate-limit".into(),
            principal_id: "alice".into(),
            device_id: "alice".into(),
            device_epoch: 1,
            audience: "ramflux-node".into(),
            capability_scope: vec!["device.delivery.bind".into()],
            issued_at: now_unix_timestamp(),
            expires_at: now_unix_timestamp().saturating_add(60),
            signature: "sig".into(),
            key_binding: None,
        },
        target_delivery_id: account.target_delivery_id.clone(),
        gateway_id: "ramflux-gateway".into(),
        session_id: "test".into(),
        push_alias_hash: None,
        now: now_unix_timestamp(),
        registration_pow: None,
        source_ip_hash: None,
    };
    let mut engine = account.engine.take().ok_or_else(|| invalid("registration engine"))?;
    let error = engine
        .register_identity(request)
        .await
        .err()
        .ok_or_else(|| invalid("registration accepted"))?;
    account.install_test_session(engine);
    let wire = crate::bus::io::local_bus_error_body(&error);
    assert_eq!(wire.code, "Unavailable");
    assert_eq!(wire.reason_code.as_deref(), Some("rate_limited"));
    assert_eq!(wire.retry_after_ms, Some(60000));
    Ok(())
}
