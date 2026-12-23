// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Principal routing labels have one authenticated owner across registration profiles.

use super::*;
use ramflux_crypto::custody::{
    GenesisInput, MasterKey, RecoveryPhrase, SelfSigningKey, create_genesis,
};
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(super) fn native(principal: &str, seed: u8) -> TestResult<crate::CustodyPublication> {
    native_at(principal, seed, 1_760_000_000)
}
fn native_at(principal: &str, seed: u8, now: u64) -> TestResult<crate::CustodyPublication> {
    let master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[seed; 32])?)?;
    let primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([seed + 1; 32]));
    let branch =
        ramflux_crypto::create_custody_device_branch(principal, "primary", 1, [seed + 2; 32]);
    let agreement = ramflux_crypto::X25519KeyPair::from_seed([seed + 3; 32]);
    let record = create_genesis(
        &master,
        &primary,
        &branch,
        &agreement,
        GenesisInput {
            principal_kind: ramflux_protocol::PrincipalKind::Human,
            display_name: "Human".into(),
            issued_at: now,
            master_cert_id: ramflux_protocol::encode_base64url([seed + 4; 32]),
            branch_cert_id: ramflux_protocol::encode_base64url([seed + 5; 32]),
            external_human_primary: None,
        },
    )?;
    Ok(crate::CustodyPublication { record, compacted_ids: None })
}
fn native_with_message_layer(
    principal: &str,
    seed: u8,
    now: u64,
) -> TestResult<(crate::CustodyPublication, ramflux_protocol::custody::SignedLayerDeclaration)> {
    let mut publication = native_at(principal, seed, now)?;
    let branch =
        ramflux_crypto::create_custody_device_branch(principal, "primary", 1, [seed + 2; 32]);
    let declaration = ramflux_protocol::custody::LayerDeclaration {
        device: ramflux_protocol::custody::DeviceRef {
            account_anchor: publication.record.body.account_anchor.clone(),
            device_id: "primary".into(),
            device_epoch: 1,
        },
        max_layer: ramflux_protocol::custody::MESSAGE_LAYER_FLOOR,
        declaration_sequence: 1,
        issued_at: now,
        expires_at: now + ramflux_protocol::custody::MAX_LAYER_DECLARATION_VALIDITY_SECONDS,
    };
    let declaration_bytes = ramflux_protocol::custody::signing_bytes(
        ramflux_protocol::domain::CUSTODY_MESSAGE_LAYER_DECLARATION,
        &declaration,
    )?;
    let signed = ramflux_protocol::custody::SignedLayerDeclaration {
        declaration,
        branch_signature: branch.sign_hybrid(&declaration_bytes)?,
    };
    let primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([seed + 1; 32]));
    let mut body = publication.record.body.clone();
    body.devices[0].message_layer = Some(signed.clone());
    publication.record = primary.sign_record(body)?;
    Ok((publication, signed))
}
fn assert_layer_manifest_round_trip(
    manifest: &ramflux_protocol::custody::CustodyManifest,
    expected: &ramflux_protocol::custody::SignedLayerDeclaration,
) -> TestResult {
    let encoded = ramflux_protocol::canonical_json_bytes(manifest)?;
    let decoded: ramflux_protocol::custody::CustodyManifest = ramflux_protocol::custody::decode(
        &encoded,
        ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES,
    )?;
    assert_eq!(ramflux_protocol::canonical_json_bytes(&decoded)?, encoded);
    assert_eq!(decoded.devices[0].message_layer.as_ref(), Some(expected));
    Ok(())
}

#[test]
fn custody_principal_owner_is_first_authenticated_root_and_survives_restart() -> TestResult {
    let path = temp_store_path("custody-principal-ownership")?;
    let first = native("alice", 10)?;
    let second = native("alice", 20)?;
    let now = first.record.body.issued_at;
    assert_ne!(first.record.body.account_anchor, second.record.body.account_anchor);
    {
        let store = RouterRedbStore::open_without_wal(&path)?;
        let router = RouterCore::new();
        store.bootstrap_router(&router)?;
        router.publish_custody_record(&first, now, &store)?;
        assert!(matches!(
            router.publish_custody_record(&second, now, &store),
            Err(NodeCoreError::PrincipalIdTaken)
        ));
    }
    {
        let store = RouterRedbStore::open_without_wal(&path)?;
        let router = store.load_router()?.ok_or("router")?;
        assert!(matches!(
            router.publish_custody_record(&second, now, &store),
            Err(NodeCoreError::PrincipalIdTaken)
        ));
        assert_eq!(router.publish_custody_record(&first, now, &store)?, first.record);
        assert!(router.custody_record(&second.record.body.account_anchor, now)?.is_none());
    }
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn unauthenticated_custody_publication_cannot_reserve_a_principal() -> TestResult {
    let mut registry = IdentityRegistry::default();
    let mut forged = native("alice", 10)?;
    forged.record.signature = ramflux_protocol::encode_base64url([0; 64]);
    assert!(registry.observe_custody(&forged, forged.record.body.issued_at).is_err());
    let valid = native("alice", 20)?;
    registry.observe_custody(&valid, valid.record.body.issued_at)?;
    Ok(())
}

#[test]
fn custody_and_current_registration_profiles_cannot_take_each_others_principal() -> TestResult {
    let router = RouterCore::new();
    let legacy = registration_request(&router, "alice", "phone", 91, None, "source")?;
    let born = native("alice", 10)?;
    let mut legacy_first = IdentityRegistry::default();
    legacy_first.register_identity(&legacy)?;
    assert!(matches!(
        legacy_first.observe_custody(&born, born.record.body.issued_at),
        Err(NodeCoreError::PrincipalIdTaken)
    ));
    let mut native_first = IdentityRegistry::default();
    native_first.observe_custody(&born, born.record.body.issued_at)?;
    assert!(matches!(
        native_first.register_identity(&legacy),
        Err(NodeCoreError::PrincipalIdTaken)
    ));
    Ok(())
}

#[test]
fn custody_publication_prefix_budget_and_incremental_head_survive_restart() -> TestResult {
    let path = temp_store_path("custody-publication-budget")?;
    let now = 1_760_000_000;
    let source = "192.0.2.1".parse()?;
    let first = native("budget-0", 10)?;
    {
        let mut store = RouterRedbStore::open_without_wal(&path)?;
        store.set_custody_budgets_for_test(Some(8), None);
        let router = RouterCore::new();
        store.bootstrap_router(&router)?;
        router.publish_custody_record_from(&first, now, &store, source)?;
        let incremental_writes = store.custody_publication_write_count();
        let writes = store.identity_registry_write_count();
        router.publish_custody_record_from(&first, now, &store, source)?;
        assert_eq!(store.identity_registry_write_count(), writes);
        assert_eq!(store.custody_publication_write_count(), incremental_writes);
        for n in 1..8 {
            router.publish_custody_record_from(
                &native(&format!("budget-{n}"), 10 + n)?,
                now + u64::from(n) * 60,
                &store,
                source,
            )?;
        }
        assert!(matches!(
            router.publish_custody_record_from(
                &native("over-prefix", 30)?,
                now + 8 * 60,
                &store,
                "192.0.2.99".parse()?
            ),
            Err(NodeCoreError::CustodyDailyCapacity(ramflux_protocol::custody::CapacityHint {
                scope: ramflux_protocol::custody::CapacityScope::PrefixDaily,
                resets_at_unix,
            })) if resets_at_unix == (now / 86_400 + 1) * 86_400
        ));
        router.publish_custody_record_from(
            &native("another-prefix", 40)?,
            now + 8 * 60,
            &store,
            "198.51.100.1".parse()?,
        )?;
    }
    {
        let mut store = RouterRedbStore::open_without_wal(&path)?;
        store.set_custody_budgets_for_test(Some(8), None);
        let router = store.load_router()?.ok_or("missing router")?;
        assert_eq!(
            router.custody_record(&first.record.body.account_anchor, now)?,
            Some(first.clone())
        );
        assert!(matches!(
            router.publish_custody_record_from(&native("after-restart", 50)?, now, &store, source),
            Err(NodeCoreError::Capacity { .. })
        ));
        router.publish_custody_record_from(&first, now, &store, source)?;
        router.publish_custody_record_from(
            &native("next-day", 60)?,
            now + 86_400,
            &store,
            source,
        )?;
    }
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn custody_global_principal_rate_is_shared_across_prefixes_and_durable() -> TestResult {
    let path = temp_store_path("custody-global-principal-rate")?;
    let now = 1_760_000_000;
    {
        let mut store = RouterRedbStore::open_without_wal(&path)?;
        store.set_custody_budgets_for_test(None, Some(16));
        let router = RouterCore::new();
        store.bootstrap_router(&router)?;
        for n in 0_u8..8 {
            let source = std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                0x2001,
                0xdb8,
                u16::from(n),
                0,
                0,
                0,
                0,
                1,
            ));
            router.publish_custody_record_from(
                &native(&format!("global-{n}"), 100 + n)?,
                now,
                &store,
                source,
            )?;
        }
    }
    {
        let mut store = RouterRedbStore::open_without_wal(&path)?;
        store.set_custody_budgets_for_test(None, Some(16));
        let router = store.load_router()?.ok_or("router")?;
        let honest = native("global-honest", 130)?;
        router.publish_custody_record_from(&honest, now, &store, "203.0.113.1".parse()?)?;
        for n in 0_u8..7 {
            router.publish_custody_record_from(
                &native(&format!("global-fill-{n}"), 140 + n)?,
                now,
                &store,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16 + n, 0, 1)),
            )?;
        }
        let over = native("global-over", 160)?;
        assert!(matches!(
            router.publish_custody_record_from(&over, now, &store, "198.51.100.1".parse()?),
            Err(NodeCoreError::Capacity { .. })
        ));
        router.publish_custody_record_from(&over, now + 60, &store, "198.51.100.1".parse()?)?;
    }
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn custody_rows_do_not_grow_or_deep_clone_the_legacy_registry_snapshot() -> TestResult {
    let path = temp_store_path("custody-snapshot-isolation")?;
    let store = RouterRedbStore::open_without_wal(&path)?;
    let router = RouterCore::new();
    store.bootstrap_router(&router)?;
    let before = serde_json::to_vec(&router.mvp1_identities_snapshot())?;
    for n in 0_u8..8 {
        router.publish_custody_record_from(
            &native(&format!("snapshot-{n}"), 10 + n)?,
            1_760_000_000,
            &store,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, n, 0, 1)),
        )?;
    }
    let snapshot = router.mvp1_identities_snapshot();
    assert_eq!(serde_json::to_vec(&snapshot)?, before);
    let candidate = snapshot.clone();
    assert!(std::sync::Arc::ptr_eq(&snapshot.custody, &candidate.custody));

    let request =
        registration_request(&router, "legacy-after-custody", "phone", 4101, None, "source")?;
    let writes = store.identity_registry_write_count();
    router.register_identity_durable(&request, &store)?;
    assert_eq!(store.identity_registry_write_count(), writes + 1);
    let serialized = serde_json::to_vec(&router.mvp1_identities_snapshot())?;
    assert!(serialized.windows(b"snapshot-".len()).all(|window| window != b"snapshot-"));

    drop(store);
    let store = RouterRedbStore::open_without_wal(&path)?;
    let restored = store.load_router()?.ok_or("router")?;
    assert!(
        restored
            .custody_record(&native("snapshot-0", 10)?.record.body.account_anchor, 1_760_000_000)?
            .is_some()
    );
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn custody_ownership_survives_scoped_legacy_admission_and_journal_replay() -> TestResult {
    let path = temp_store_path("custody-scoped-registration-owner")?;
    let publication = native("alice", 10)?;
    {
        let store = RouterRedbStore::open_without_wal(&path)?;
        let router = RouterCore::new();
        store.bootstrap_router(&router)?;
        router.publish_custody_record(&publication, publication.record.body.issued_at, &store)?;
        let conflicting = registration_request(&router, "alice", "phone", 91, None, "source-a")?;
        let before = store.identity_registry_write_count();
        assert!(matches!(
            router.register_identity_durable(&conflicting, &store),
            Err(NodeCoreError::PrincipalIdTaken)
        ));
        assert_eq!(store.identity_registry_write_count(), before);
        let independent = registration_request(&router, "bob", "phone", 92, None, "source-b")?;
        router.register_identity_durable(&independent, &store)?;
    }
    {
        let store = RouterRedbStore::open_without_wal(&path)?;
        let router = store.load_router()?.ok_or("router")?;
        let conflicting = registration_request(&router, "alice", "phone", 93, None, "source-c")?;
        assert!(matches!(
            router.register_identity_durable(&conflicting, &store),
            Err(NodeCoreError::PrincipalIdTaken)
        ));
        assert!(
            router
                .custody_record(
                    &publication.record.body.account_anchor,
                    publication.record.body.issued_at
                )?
                .is_some()
        );
    }
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn custody_ordinary_directory_uses_native_authority_and_current_signed_prekeys() -> TestResult {
    let path = temp_store_path("custody-ordinary-directory")?;
    let now = crate::now_unix_seconds();
    let (publication, signed_declaration) = native_with_message_layer("ordinary-alice", 10, now)?;
    let branch =
        ramflux_crypto::create_custody_device_branch("ordinary-alice", "primary", 1, [12; 32]);
    let agreement = ramflux_crypto::X25519KeyPair::from_seed([13; 32]);
    let signed = ramflux_crypto::X25519KeyPair::from_seed([99; 32]);
    let bundle = ramflux_crypto::create_custody_prekey_bundle(
        &branch, &agreement, "signed-1", &signed, None, None,
    )?;
    let address =
        ramflux_protocol::qualified_device_id(&publication.record.body.account_anchor, "primary")?;
    {
        let store = RouterRedbStore::open_without_wal(&path)?;
        let router = RouterCore::new();
        store.bootstrap_router(&router)?;
        let mut invalid = publication.clone();
        invalid.record.body.devices[0]
            .message_layer
            .as_mut()
            .ok_or("layer declaration")?
            .branch_signature = ramflux_protocol::encode_base64url(
            [0; ramflux_protocol::custody::HYBRID_SIGNATURE_BYTES],
        );
        invalid.record.body.section_hashes =
            ramflux_protocol::custody::section_hashes(&invalid.record.body)?;
        invalid.record.signature = ramflux_crypto::custody::HybridSigningKey::from_seed(&[11; 32])?
            .try_sign_base64url(&ramflux_protocol::custody::signing_bytes(
                ramflux_protocol::domain::SIGNED_DEVICE_SET_V3,
                &invalid.record.body,
            )?)?;
        assert!(matches!(
            router.publish_custody_record(&invalid, now, &store),
            Err(NodeCoreError::ItestHttp(reason))
                if reason == "identity authority rejected: message-layer branch signature verification failed"
        ));
        router.publish_custody_record(&publication, now, &store)?;
        let response = router.mvp1_device_auth_key_checked(&address)?.ok_or("native auth key")?;
        assert!(response.custody_authority.is_some());
        assert!(response.signed_device_set.is_none());
        assert!(response.root_public_key.is_none());
        let identity = response.authenticated_device_identity_for("message", now)?;
        assert_eq!(identity.storage_key(), address);
        let mut mixed = response;
        mixed.root_public_key =
            Some(publication.record.body.master_certificate.body.master_public_key.clone());
        assert!(mixed.authenticated_device_identity_for("message", now).is_err());
        let request =
            crate::PrekeyPublishRequest { device_id: "primary".into(), bundle: bundle.clone() };
        assert!(router.publish_custody_prekey(&request, now, &store)?.is_some());
        let fetched = router.custody_prekey_response(&address, now, &store)?.ok_or("prekey")?;
        assert_eq!(fetched.bundle, Some(bundle.clone()));
        let manifest = router
            .custody_manifest(&publication.record.body.account_anchor, now, &store)?
            .ok_or("manifest")?;
        assert_eq!(manifest.publication.record, publication.record);
        assert_eq!(manifest.devices.len(), 1);
        assert_eq!(manifest.devices[0].target_delivery_id, address);
        assert_eq!(manifest.devices[0].message_layer.as_ref(), Some(&signed_declaration));
        assert_layer_manifest_round_trip(&manifest, &signed_declaration)?;
        router.upsert_session(crate::SessionDescriptor {
            target_delivery_id: address.clone(),
            device_id: "primary".into(),
            gateway_id: "gateway".into(),
            session_id: "session".into(),
            device_epoch: 1,
            session_seq: now,
            last_cursor: None,
            push_alias_hash: None,
            lifecycle: crate::SessionLifecycle::Live,
        })?;
        let lookup = crate::PrincipalLookupRequest {
            principal_id: "ordinary-alice".into(),
            session_id: "session".into(),
            requester_device_id: "primary".into(),
            target_delivery_id: address.clone(),
            gateway_id: "gateway".into(),
            source: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        };
        let found = router.authenticated_principal_lookup(&lookup, now, &store)?;
        assert!(found.reason_code.is_none());
        let found = found.manifest.ok_or("authenticated native manifest")?;
        assert!(found.signed_device_set.is_none());
        assert_eq!(found.devices, Vec::<crate::mvp1_registry::DeviceManifestEntry>::new());
        assert_eq!(*found.custody.ok_or("native evidence")?, manifest);
        let mut forged = request;
        forged.bundle.device_identity_ed25519_public =
            ramflux_crypto::fixture_public_key_base64url();
        assert!(router.publish_custody_prekey(&forged, now, &store).is_err());
        assert_eq!(
            router.custody_prekey_response(&address, now, &store)?.ok_or("retained prekey")?.bundle,
            Some(bundle)
        );
    }
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn native_registered_envelope_uses_current_custody_without_a_legacy_device_set() -> TestResult {
    let now = crate::now_unix_seconds();
    let seed = 60;
    let publication = native_at("native-envelope-alice", seed, now)?;
    let path = temp_store_path("native-envelope-authority")?;
    let store = RouterRedbStore::open_without_wal(&path)?;
    let router = RouterCore::new();
    store.bootstrap_router(&router)?;
    router.publish_custody_record(&publication, now, &store)?;
    let branch = ramflux_crypto::create_custody_device_branch(
        "native-envelope-alice",
        "primary",
        1,
        [seed + 2; 32],
    );
    let mut envelope =
        envelope("native-envelope", "recipient", ramflux_protocol::DeliveryClass::Message);
    envelope.source_principal_id = branch.principal_id.clone();
    envelope.source_device_id = branch.device_id.clone();
    envelope.ext.ext.insert(
        "source_root_commitment".into(),
        serde_json::json!(publication.record.body.account_anchor),
    );
    envelope.signed.signature =
        ramflux_crypto::sign_protocol_object_with_device_branch(&branch, &envelope)?;
    let expected =
        ramflux_protocol::qualified_device_id(&publication.record.body.account_anchor, "primary")?;
    assert_eq!(router.authenticated_envelope_source(&envelope)?.storage_key(), expected);
    assert_eq!(
        router.authenticated_envelope_source_durable(&envelope, &store)?.storage_key(),
        expected
    );
    router.refresh_registered_envelope_authority(&mut envelope)?;
    let authority: crate::DeviceAuthKeyResponse =
        serde_json::from_value(envelope.ext.ext["source_device_authority"].clone())?;
    assert!(authority.custody_authority.is_some());
    assert!(authority.signed_device_set.is_none());
    assert!(authority.root_public_key.is_none());
    let mut forged = envelope.clone();
    forged.source_principal_id = "other-principal".into();
    assert!(router.authenticated_envelope_source(&forged).is_err());
    forged = envelope.clone();
    forged.signed.signature = ramflux_protocol::encode_base64url([0; 64]);
    assert!(router.authenticated_envelope_source_durable(&forged, &store).is_err());
    let primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([seed + 1; 32]));
    let verified = ramflux_crypto::custody::verify_record(&publication.record, now, None, None)?;
    let revoked = primary.revoke_device(&verified, "primary", now + 1)?;
    router.publish_custody_record(
        &crate::CustodyPublication { record: revoked, compacted_ids: None },
        now + 1,
        &store,
    )?;
    assert!(router.authenticated_envelope_source(&envelope).is_err());
    drop(router);
    let reopened = store.load_router()?.ok_or("router missing")?;
    assert!(reopened.authenticated_envelope_source_durable(&envelope, &store).is_err());
    Ok(())
}

#[test]
fn forwarded_unregistered_at_b_v3_sender_is_admitted_via_native_foreign_authority() -> TestResult {
    let now = crate::now_unix_seconds();
    let seed = 70;
    let publication = native_at("foreign-native-sender", seed, now)?;
    let a_path = temp_store_path("native-forward-a")?;
    let b_path = temp_store_path("native-forward-b")?;
    let a_store = RouterRedbStore::open_without_wal(&a_path)?;
    let b_store = RouterRedbStore::open_without_wal(&b_path)?;
    let a = RouterCore::new();
    let b = RouterCore::new();
    b_store.bootstrap_router(&b)?;
    a.publish_custody_record(&publication, now, &a_store)?;
    let branch = ramflux_crypto::create_custody_device_branch(
        "foreign-native-sender",
        "primary",
        1,
        [seed + 2; 32],
    );
    let mut message =
        envelope("native-forward", "recipient", ramflux_protocol::DeliveryClass::Message);
    message.source_principal_id = branch.principal_id.clone();
    message.source_device_id = branch.device_id.clone();
    message.ext.ext.insert(
        "source_root_commitment".into(),
        serde_json::json!(publication.record.body.account_anchor),
    );
    message.signed.signature =
        ramflux_crypto::sign_protocol_object_with_device_branch(&branch, &message)?;
    a.refresh_registered_envelope_authority(&mut message)?;
    let bytes = serde_json::to_vec(&message)?;
    assert!(b.custody_record(&publication.record.body.account_anchor, now)?.is_none());
    assert!(
        b.authenticated_envelope_source_from(
            &message,
            Some(&b_store),
            crate::RouterEnvelopeOrigin::Gateway
        )
        .is_err()
    );
    let source = b.authenticated_native_forwarded_source_with_floors(
        &message,
        &[],
        &b_store,
        crate::RouterEnvelopeOrigin::Federation,
        "node-a",
    )?;
    assert_eq!(source.root_commitment(), publication.record.body.account_anchor);
    assert_eq!(serde_json::to_vec(&message)?, bytes);
    drop(b_store);
    let b_store = RouterRedbStore::open_without_wal(&b_path)?;
    let reopened = b_store.load_router()?.unwrap_or_else(RouterCore::new);
    assert_eq!(
        reopened.authenticated_native_forwarded_source_with_floors(
            &message,
            &[],
            &b_store,
            crate::RouterEnvelopeOrigin::Federation,
            "node-a",
        )?,
        source
    );
    drop((a, b, reopened, a_store, b_store));
    std::fs::remove_file(a_path)?;
    std::fs::remove_file(b_path)?;
    Ok(())
}

#[test]
fn forwarded_evidence_with_newer_revocation_or_fork_floor_persists_floor_and_refuses_stale_sender()
-> TestResult {
    let now = crate::now_unix_seconds();
    let seed = 80;
    let publication = native_at("forwarded-floors", seed, now)?;
    let a_path = temp_store_path("floor-a")?;
    let b_path = temp_store_path("floor-b")?;
    let a_store = RouterRedbStore::open_without_wal(&a_path)?;
    let b_store = RouterRedbStore::open_without_wal(&b_path)?;
    let a = RouterCore::new();
    let b = RouterCore::new();
    b_store.bootstrap_router(&b)?;
    a.publish_custody_record(&publication, now, &a_store)?;
    let branch = ramflux_crypto::create_custody_device_branch(
        "forwarded-floors",
        "primary",
        1,
        [seed + 2; 32],
    );
    let mut message =
        envelope("native-floors", "recipient", ramflux_protocol::DeliveryClass::Message);
    message.source_principal_id = branch.principal_id.clone();
    message.source_device_id = branch.device_id.clone();
    message.ext.ext.insert(
        "source_root_commitment".into(),
        serde_json::json!(publication.record.body.account_anchor),
    );
    message.signed.signature =
        ramflux_crypto::sign_protocol_object_with_device_branch(&branch, &message)?;
    a.refresh_registered_envelope_authority(&mut message)?;
    let origin = crate::RouterEnvelopeOrigin::Federation;
    let authenticate =
        |router: &RouterCore, floors: &[crate::CustodyPublication], store: &RouterRedbStore| {
            router.authenticated_native_forwarded_source_with_floors(
                &message, floors, store, origin, "node-a",
            )
        };
    // Positive arm: the same signed sender is admitted before observing newer evidence.
    authenticate(&b, &[], &b_store)?;
    let primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([seed + 1; 32]));
    let verified = ramflux_crypto::custody::verify_record(&publication.record, now, None, None)?;
    let revoked = crate::CustodyPublication {
        record: primary.revoke_device(&verified, "primary", now)?,
        compacted_ids: None,
    };
    assert!(authenticate(&b, std::slice::from_ref(&revoked), &b_store).is_err());
    drop(b_store);
    let b_store = RouterRedbStore::open_without_wal(&b_path)?;
    let reopened = b_store.load_router()?.unwrap_or_else(RouterCore::new);
    assert_eq!(
        b_store
            .foreign_custody_state(&publication.record.body.account_anchor)?
            .map(|s| s.publication),
        Some(revoked.clone())
    );
    assert!(authenticate(&reopened, &[], &b_store).is_err());
    let mut conflict = revoked.record.body.clone();
    conflict.profile.display_name = "Conflicting name".into();
    let conflict =
        crate::CustodyPublication { record: primary.sign_record(conflict)?, compacted_ids: None };
    assert!(matches!(
        authenticate(&reopened, &[conflict], &b_store),
        Err(NodeCoreError::CustodyConflict { .. })
    ));
    drop(b_store);
    let b_store = RouterRedbStore::open_without_wal(&b_path)?;
    let reopened = b_store.load_router()?.unwrap_or_else(RouterCore::new);
    let state = b_store
        .foreign_custody_state(&publication.record.body.account_anchor)?
        .ok_or("foreign state")?;
    assert!(
        state
            .pins
            .conflict_evidence(
                &publication.record.body.account_anchor,
                revoked.record.body.master_certificate.body.range_index
            )
            .is_some()
    );
    assert!(authenticate(&reopened, &[], &b_store).is_err());
    drop((a, b, reopened, a_store, b_store));
    std::fs::remove_file(a_path)?;
    std::fs::remove_file(b_path)?;
    Ok(())
}

fn eight_device_born_pq_publication(
    principal: &str,
    seed: u8,
    now: u64,
) -> TestResult<(crate::CustodyPublication, ramflux_crypto::DeviceBranch)> {
    let (mut publication, _) = native_with_message_layer(principal, seed, now)?;
    let primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([seed + 1; 32]));
    let primary_branch =
        ramflux_crypto::create_custody_device_branch(principal, "primary", 1, [seed + 2; 32]);
    let template = publication
        .record
        .body
        .devices
        .first()
        .and_then(|d| d.branch_certificate.as_ref())
        .ok_or("primary branch cert")?
        .body
        .clone();
    for idx in 1..ramflux_protocol::custody::MAX_ACTIVE_DEVICES {
        let dev_seed = seed.wrapping_add(10).wrapping_add(u8::try_from(idx)?);
        let device_id = format!("sibling-{idx}");
        let branch =
            ramflux_crypto::create_custody_device_branch(principal, &device_id, 1, [dev_seed; 32]);
        let agreement = ramflux_crypto::X25519KeyPair::from_seed([dev_seed.wrapping_add(40); 32]);
        let mut cert_body = template.clone();
        cert_body.device_id = device_id;
        cert_body.device_epoch = 1;
        cert_body.branch_signing_public_key = branch.public_key_base64url();
        cert_body.agreement_identity_public_key =
            ramflux_protocol::encode_base64url(agreement.public);
        cert_body.capabilities =
            vec!["group".into(), "message".into(), "register".into(), "sync".into()];
        cert_body.cert_id = ramflux_protocol::encode_base64url([dev_seed.wrapping_add(80); 32]);
        let certified = primary.certify_branch(cert_body)?;
        let layer = ramflux_crypto::custody::sign_enrollment_layer(&branch, &certified.body)?;
        let verified =
            ramflux_crypto::custody::verify_record(&publication.record, now, None, None)?;
        publication.record = primary.enroll_device(&verified, certified, layer, now)?;
    }
    Ok((publication, primary_branch))
}

#[test]
fn eight_device_born_pq_registered_envelope_passes_entry_bound_and_resume_page() -> TestResult {
    let now = crate::now_unix_seconds();
    let (publication, branch) = eight_device_born_pq_publication("eight-dev-alice", 70, now)?;
    assert_eq!(publication.record.body.devices.len(), 8);
    let path = temp_store_path("eight-device-born-pq-entry-bound")?;
    let store = RouterRedbStore::open_without_wal(&path)?;
    let router = RouterCore::new();
    store.bootstrap_router(&router)?;
    router.publish_custody_record(&publication, now, &store)?;

    let anchor = publication.record.body.account_anchor.clone();
    let target = ramflux_protocol::qualified_device_id(&anchor, "sibling-7")?;
    let sidecar = serde_json::to_vec(&serde_json::json!({
        "schema": "ramflux.sdk.dm_x3dh_envelope.v2",
        "version": 2,
        "x3dh": null,
        "ciphertext": { "ciphertext": [], "canonical_header_bytes": [] }
    }))?;
    // 192 KiB compact payload matches a 7/8-device Born-PQ SelfGroup MLS Welcome frame.
    let compact = ramflux_protocol::message::outer::encode_compact_cryptobox(
        &vec![0x5a_u8; 192 * 1024],
        &sidecar,
    )?;
    let encrypted_payload = ramflux_protocol::encode_base64url(&compact);
    let payload_hash = ramflux_crypto::blake3_256_base64url(
        ramflux_protocol::domain::ENVELOPE,
        encrypted_payload.as_bytes(),
    );
    let mut welcome_env =
        envelope("eight-dev-welcome", &target, ramflux_protocol::DeliveryClass::Message);
    welcome_env.schema = ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned();
    welcome_env.version = 2;
    welcome_env.domain = ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned();
    welcome_env.source_principal_id = branch.principal_id.clone();
    welcome_env.source_device_id = branch.device_id.clone();
    welcome_env.created_at = i64::try_from(now)?;
    welcome_env.encrypted_payload = encrypted_payload;
    welcome_env.payload_hash = payload_hash;
    welcome_env.delivery_mode = Some("durable".into());
    welcome_env.collapse_tag = Some(ramflux_protocol::encode_base64url([0x11_u8; 32]));
    welcome_env.report_commitment = Some(ramflux_protocol::encode_base64url([0x22_u8; 32]));
    welcome_env.ext.ext.insert("source_root_commitment".into(), serde_json::json!(anchor));
    welcome_env.signed.signature =
        ramflux_crypto::sign_protocol_object_with_device_branch(&branch, &welcome_env)?;

    let source = router.authenticated_envelope_source_durable(&welcome_env, &store)?;
    router.refresh_registered_envelope_authority(&mut welcome_env)?;
    let sizes =
        ramflux_protocol::message::outer::IngressSizes::measure_wire(&welcome_env, 0, &[], &[])?;
    assert!(
        sizes.outer_metadata_bytes > 64 * 1024,
        "8-device Born-PQ source_device_authority must exceed the retired 64 KiB cap: {}",
        sizes.outer_metadata_bytes
    );
    assert!(
        sizes.outer_metadata_bytes <= ramflux_protocol::message::outer::MAX_OUTER_METADATA_BYTES
    );
    crate::check_entry_bound(&welcome_env)?;

    let outcome = router.submit_envelope_at(&source, welcome_env.clone(), i64::try_from(now)?);
    assert!(
        matches!(outcome, crate::RouterSubmitOutcome::OfflineQueued(_)),
        "8-device Born-PQ Welcome envelope must be admitted, got {outcome:?}"
    );
    let page = router.resume_page(&target, 0, 16, i64::try_from(now)?)?;
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.oversize_next, None);

    // Negative control: exceeding MAX_OUTER_METADATA_BYTES by 1+ bytes must still fail closed.
    let mut over = welcome_env;
    let pad_len = ramflux_protocol::message::outer::MAX_OUTER_METADATA_BYTES
        .saturating_sub(sizes.outer_metadata_bytes)
        .saturating_add(16);
    over.ext.ext.insert("pad".into(), serde_json::Value::String("p".repeat(pad_len)));
    assert!(matches!(crate::check_entry_bound(&over), Err(NodeCoreError::PayloadTooLarge)));
    assert!(matches!(
        router.submit_envelope_at(&source, over, i64::try_from(now)?),
        crate::RouterSubmitOutcome::RejectedSecurity { ref reason, .. }
            if reason == "payload_too_large"
    ));

    drop((router, store));
    std::fs::remove_file(path)?;
    Ok(())
}
