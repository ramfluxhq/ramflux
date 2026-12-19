// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::too_many_lines, clippy::too_many_arguments)]

//! Unit tests for `CustodyService` mobile-only `AccountDelete`, durable outbox retries,
//! post-delete `AccountDeleted` fencing, and secondary `SelfRevokeBranch`.

use super::*;
use crate::{
    AccountDeleteCoordinator, FederationAccountDeleteRequest, FederationAccountDeleteResponse,
    GatewayPurgeSessionsRequest, GatewayPurgeSessionsResponse, NodeCoreError,
    NotifyAccountDeleteRequest, NotifyAccountDeleteResponse,
};
use ed25519_dalek::SigningKey;
use ramflux_crypto::custody::{
    AccountDeleteAuthoritySigner, GenesisInput, HybridSigningKey, MasterKey, RecoveryPhrase,
    SelfSigningKey, branch_exporter_hash, create_genesis, create_mobile_primary_genesis,
    sign_account_delete_authorization, sign_branch_proof_v3, sign_enrollment_layer,
    sign_node_identity_record, sign_proxy_acceptance, verify_node_account_delete_receipt,
    verify_node_identity_record, verify_record,
};
use ramflux_protocol::{
    PrincipalKind,
    custody::{
        AccountDeleteAuthorityKind, AccountDeleteAuthorizationBodyV1, BindingMode,
        BranchCertificate, BranchChallenge, BranchProofV3, CentralAccountDeleteReceiptBodyV1,
        CentralSyncState, CustodyMeshRequest, CustodyProofAction, CustodyRefusal,
        CustodyServerFrame, CustodySessionAction, DeviceRef, LINKED_SECONDARY_BRANCH_CAPABILITIES,
        NodeIdentityRecord, ProxyKey, Publication, PurgeRouteItem, ReceiptKeyStatus,
        RelayAcceptance, custody_action_hash, object_hash,
    },
    encode_base64url,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const NOW: u64 = 1_760_000_000;

struct MockCoordinator {
    fail_notify: AtomicBool,
    fail_federation: AtomicBool,
    notify_calls: AtomicUsize,
    gateway_calls: AtomicUsize,
    relay_calls: AtomicUsize,
    federation_calls: AtomicUsize,
    last_retired_owners: Mutex<Vec<String>>,
    last_federation_push_count: AtomicUsize,
    routes_to_return: Vec<PurgeRouteItem>,
}

impl MockCoordinator {
    fn new(fail_federation_initially: bool) -> Self {
        Self {
            fail_notify: AtomicBool::new(false),
            fail_federation: AtomicBool::new(fail_federation_initially),
            notify_calls: AtomicUsize::new(0),
            gateway_calls: AtomicUsize::new(0),
            relay_calls: AtomicUsize::new(0),
            federation_calls: AtomicUsize::new(0),
            last_retired_owners: Mutex::new(Vec::new()),
            last_federation_push_count: AtomicUsize::new(0),
            routes_to_return: vec![PurgeRouteItem {
                rt: encode_base64url([91; 16]),
                st: "sealed_push_tok_1".into(),
            }],
        }
    }
}

impl AccountDeleteCoordinator for MockCoordinator {
    fn notify_purge(
        &self,
        _request: &NotifyAccountDeleteRequest,
    ) -> Result<NotifyAccountDeleteResponse, NodeCoreError> {
        self.notify_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_notify.load(Ordering::SeqCst) {
            return Err(NodeCoreError::ItestHttp("notify mesh temporarily closed".into()));
        }
        Ok(NotifyAccountDeleteResponse { routes: self.routes_to_return.clone() })
    }

    fn gateway_purge_sessions(
        &self,
        _request: &GatewayPurgeSessionsRequest,
    ) -> Result<GatewayPurgeSessionsResponse, NodeCoreError> {
        self.gateway_calls.fetch_add(1, Ordering::SeqCst);
        Ok(GatewayPurgeSessionsResponse { closed_sessions: 1, purged_sessions: 1 })
    }

    fn relay_retire_owners(&self, account_anchors: &[String]) -> Result<(), NodeCoreError> {
        self.relay_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_retired_owners.lock().expect("test: lock") = account_anchors.to_vec();
        Ok(())
    }

    fn federation_sync(
        &self,
        request: &FederationAccountDeleteRequest,
    ) -> Result<FederationAccountDeleteResponse, NodeCoreError> {
        self.federation_calls.fetch_add(1, Ordering::SeqCst);
        if request.need_push {
            self.last_federation_push_count.store(request.routes.len(), Ordering::SeqCst);
        }
        if self.fail_federation.load(Ordering::SeqCst) {
            return Err(NodeCoreError::ItestHttp("central unreachable".into()));
        }
        let receipt = if let Some(auth) = &request.authorization {
            let center_key = SigningKey::from_bytes(&[55; 32]);
            Some(
                ramflux_crypto::custody::sign_central_account_delete_receipt(
                    &center_key,
                    "centre-k1",
                    CentralAccountDeleteReceiptBodyV1 {
                        centre_id: "central.ramflux.org".into(),
                        operation_id: auth.body.operation_id.clone(),
                        account_anchor: auth.body.account_anchor.clone(),
                        directory_epoch: 1,
                        username_vacated: false,
                        cooldown_until: None,
                        deleted_at: NOW,
                        witness_seq: 7,
                    },
                )
                .expect("test: sign central receipt"),
            )
        } else {
            None
        };
        Ok(FederationAccountDeleteResponse {
            username_receipt: receipt,
            username_done: true,
            push_done: true,
            central_configured: true,
            error: None,
        })
    }
}

fn build_node() -> TestResult<(VerifiedNodeRecord, SigningKey, String)> {
    let root = SigningKey::from_bytes(&[8; 32]);
    let proxy = SigningKey::from_bytes(&[9; 32]);
    let node_pub = encode_base64url(root.verifying_key().to_bytes());
    let record = sign_node_identity_record(
        &root,
        NodeIdentityRecord {
            schema: ramflux_protocol::domain::CUSTODY_NODE_RECORD.into(),
            version: 1,
            node_id: "node".into(),
            node_signing_public_key: node_pub.clone(),
            client_tls_certificate_sha256: None,
            epoch: 1,
            previous_record_hash: None,
            issued_at: NOW,
            receipt_keys: Vec::new(),
            revoked_receipt_key_ids: Vec::new(),
            proxy_keys: vec![ProxyKey {
                key_id: encode_base64url([10; 32]),
                public_key: encode_base64url(proxy.verifying_key().to_bytes()),
                not_before: NOW - 1,
                sign_until: NOW + 1_000,
                overlap_until: NOW + 606_000,
                status: ReceiptKeyStatus::Active,
                proxy_id: "gateway".into(),
                audiences: vec!["node".into()],
            }],
            revoked_proxy_key_ids: Vec::new(),
            channel_binding_modes: vec![BindingMode::HomeRelayReceipt],
        },
    )?;
    Ok((verify_node_identity_record(&record, "node", &node_pub, NOW)?, proxy, node_pub))
}

fn issue_challenge_and_proof(
    service: &CustodyService,
    router: &RouterCore,
    store: &RouterRedbStore,
    proxy: &SigningKey,
    node: &VerifiedNodeRecord,
    record: &Envelope<ramflux_protocol::custody::DeviceSet>,
    branch: &ramflux_crypto::DeviceBranch,
    device_ref: &DeviceRef,
    proof_action: &CustodyProofAction,
    conn_seed: u8,
) -> TestResult<(Envelope<BranchProofV3>, Envelope<RelayAcceptance>, String)> {
    let connection_id = encode_base64url([conn_seed; 32]);
    let ch_frame = service.mesh(
        router,
        store,
        CustodyMeshRequest::Challenge {
            device_ref: device_ref.clone(),
            action: proof_action.clone(),
            binding_mode: BindingMode::HomeRelayReceipt,
            client_source: "198.51.100.10".into(),
            connection_id: connection_id.clone(),
        },
        "ramflux-gateway",
        NOW,
    );
    let CustodyServerFrame::Challenge { challenge } = ch_frame else {
        return Err(format!("expected Challenge, got {ch_frame:?}").into());
    };
    sign_proof_for_challenge(
        proxy,
        node,
        record,
        branch,
        device_ref,
        proof_action,
        &challenge,
        conn_seed,
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_proof_for_challenge(
    proxy: &SigningKey,
    node: &VerifiedNodeRecord,
    record: &Envelope<ramflux_protocol::custody::DeviceSet>,
    branch: &ramflux_crypto::DeviceBranch,
    device_ref: &DeviceRef,
    action: &CustodyProofAction,
    challenge: &BranchChallenge,
    conn_seed: u8,
) -> TestResult<(Envelope<BranchProofV3>, Envelope<RelayAcceptance>, String)> {
    let connection_id = encode_base64url([conn_seed; 32]);
    let cert = record
        .body
        .devices
        .iter()
        .find(|d| d.device_id == device_ref.device_id && d.device_epoch == device_ref.device_epoch)
        .and_then(|d| d.branch_certificate.as_ref())
        .ok_or("missing branch cert")?;
    let binding = branch_exporter_hash(&[conn_seed; 32]);
    let proof = sign_branch_proof_v3(
        branch,
        BranchProofV3 {
            schema: ramflux_protocol::domain::BRANCH_PROOF_V3.into(),
            version: 3,
            device_ref: device_ref.clone(),
            certificate_hash: object_hash(cert)?,
            record_hash: object_hash(record)?,
            proof_id: encode_base64url(ramflux_crypto::random_32()?),
            challenge_nonce: challenge.challenge_nonce.clone(),
            action_hash: custody_action_hash(action)?,
            audience: "node".into(),
            binding_mode: BindingMode::HomeRelayReceipt,
            transport_binding: binding.clone(),
            issued_at: NOW,
            expires_at: NOW + 60,
        },
    )?;
    let receipt = sign_proxy_acceptance(
        proxy,
        node,
        &proof,
        &binding,
        encode_base64url(ramflux_crypto::random_32()?),
        NOW,
    )?;
    Ok((proof, receipt, connection_id))
}

#[test]
fn custody_account_delete_enforces_mobile_only_stale_epoch_outbox_retry_and_fences() -> TestResult {
    let path = ramflux_test_support::TestPath::new()
        .expect("test: fixture dir")
        .child(format!("custody-accdel-{}.redb", encode_base64url(ramflux_crypto::random_32()?)));
    let store = RouterRedbStore::open_without_wal(&path)?;
    let router = RouterCore::new();
    store.bootstrap_router(&router)?;
    let (node, proxy, node_pub) = build_node()?;
    let mock = Arc::new(MockCoordinator::new(true));
    let service = CustodyService::new(node.clone(), false, &store, NOW)?
        .with_account_delete_coordinator(mock.clone());

    // 1. Desktop/non-mobile primary (5 capabilities, no mobile_account_delete) -> MobilePrimaryRequired!
    let d_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[11; 32])?)?;
    let d_ssk = SelfSigningKey::from_vault_seed(&Zeroizing::new([12; 32]));
    let d_branch = ramflux_crypto::create_custody_device_branch("desk_user", "desk", 1, [13; 32]);
    let d_agree = ramflux_crypto::X25519KeyPair::from_seed([14; 32]);
    let d_rec = create_genesis(
        &d_master,
        &d_ssk,
        &d_branch,
        &d_agree,
        GenesisInput {
            principal_kind: PrincipalKind::Human,
            display_name: "Desktop".into(),
            issued_at: NOW,
            master_cert_id: encode_base64url([15; 32]),
            branch_cert_id: encode_base64url([16; 32]),
            external_human_primary: None,
        },
    )?;
    let desk_ref = DeviceRef {
        account_anchor: d_rec.body.account_anchor.clone(),
        device_id: "desk".into(),
        device_epoch: 1,
    };
    let d_body = AccountDeleteAuthorizationBodyV1 {
        operation_id: "op_desk_refused_01".into(),
        account_anchor: d_rec.body.account_anchor.clone(),
        anchor_version: 2,
        home_node_id: "node".into(),
        home_node_public_key: node_pub.clone(),
        issuer_device_ref: desk_ref.clone(),
        device_set_epoch: d_rec.body.device_set_epoch,
        custody_record_hash: object_hash(&d_rec)?,
        authority_kind: AccountDeleteAuthorityKind::SelfSigning,
        release_username: true,
        retire_owned_agents: true,
        issued_at: NOW,
        expires_at: NOW + 300,
    };
    let d_transcript = ramflux_protocol::custody::signing_bytes(
        ramflux_protocol::domain::ACCOUNT_DELETE_AUTHORIZATION,
        &d_body,
    )?;
    let d_authority_sig =
        HybridSigningKey::from_seed(&d_ssk.vault_seed())?.try_sign_base64url(&d_transcript)?;
    let d_forged = ramflux_protocol::custody::AccountDeleteAuthorizationV1 {
        schema: ramflux_protocol::custody::ACCOUNT_DELETE_AUTHORIZATION_SCHEMA.into(),
        version: 1,
        body: d_body,
        custody_publication: Publication { record: d_rec.clone(), compacted_ids: None },
        authority_signature: d_authority_sig,
        primary_branch_signature: d_branch.sign_hybrid(&d_transcript)?,
    };
    let d_act = CustodyProofAction::AccountDelete { authorization: Box::new(d_forged.clone()) };
    let (d_proof, d_receipt, d_conn) = issue_challenge_and_proof(
        &service, &router, &store, &proxy, &node, &d_rec, &d_branch, &desk_ref, &d_act, 21,
    )?;
    let d_resp = service.mesh(
        &router,
        &store,
        CustodyMeshRequest::DeleteAccount {
            authorization: Box::new(d_forged),
            proof: Box::new(d_proof),
            receipt: Some(Box::new(d_receipt)),
            connection_id: d_conn,
        },
        "ramflux-gateway",
        NOW,
    );
    assert_eq!(
        d_resp,
        CustodyServerFrame::Refused {
            code: CustodyRefusal::MobilePrimaryRequired,
            capacity: None,
            retry: None,
        }
    );

    // 2. Mobile primary with secondary device at epoch 2: test SelfRevokeBranch, StaleAuthorityEpoch,
    //    and full AccountDelete + outbox retry + post-delete fencing.
    let m_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[31; 32])?)?;
    let m_ssk = SelfSigningKey::from_vault_seed(&Zeroizing::new([32; 32]));
    let m_branch =
        ramflux_crypto::create_custody_device_branch("mob_user", "phone_primary", 1, [33; 32]);
    let m_agree = ramflux_crypto::X25519KeyPair::from_seed([34; 32]);
    let m_rec1 = create_mobile_primary_genesis(
        &m_master,
        &m_ssk,
        &m_branch,
        &m_agree,
        GenesisInput {
            principal_kind: PrincipalKind::Human,
            display_name: "Mobile".into(),
            issued_at: NOW,
            master_cert_id: encode_base64url([35; 32]),
            branch_cert_id: encode_base64url([36; 32]),
            external_human_primary: None,
        },
    )?;
    let anchor = m_rec1.body.account_anchor.clone();
    let primary_ref = DeviceRef {
        account_anchor: anchor.clone(),
        device_id: "phone_primary".into(),
        device_epoch: 1,
    };

    // Add a linked companion device at the next epoch (5 capabilities only).
    let m_rec1_verified = verify_record(&m_rec1, NOW, None, None)?;
    let sec_branch =
        ramflux_crypto::create_custody_device_branch("mob_user", "companion_pad", 1, [37; 32]);
    let sec_agree = ramflux_crypto::X25519KeyPair::from_seed([38; 32]);
    let sec_cert_body = BranchCertificate {
        schema: ramflux_protocol::domain::CUSTODY_BRANCH_CERTIFICATE.into(),
        version: 1,
        account_anchor: anchor.clone(),
        master_certificate_hash: object_hash(&m_rec1.body.master_certificate)?,
        device_id: "companion_pad".into(),
        device_epoch: 1,
        principal_kind: PrincipalKind::Human,
        branch_signing_public_key: sec_branch.hybrid_public_key()?,
        agreement_identity_public_key: encode_base64url(sec_agree.public),
        capabilities: LINKED_SECONDARY_BRANCH_CAPABILITIES
            .iter()
            .map(|c| (*c).to_owned())
            .collect(),
        not_before: NOW,
        expires_at: NOW + 86_400,
        cert_id: encode_base64url([39; 32]),
    };
    let sec_layer = sign_enrollment_layer(&sec_branch, &sec_cert_body)?;
    let m_rec2 = m_ssk.enroll_device(
        &m_rec1_verified,
        m_ssk.certify_branch(sec_cert_body)?,
        sec_layer,
        NOW,
    )?;
    let pub2 = crate::CustodyPublication { record: m_rec2.clone(), compacted_ids: None };
    router.publish_custody_record(&pub2, NOW, &store)?;

    // Register secondary and verify primary cannot SelfRevokeBranch while secondary CAN SelfRevokeBranch!
    let sec_ref = DeviceRef {
        account_anchor: anchor.clone(),
        device_id: "companion_pad".into(),
        device_epoch: 1,
    };
    let reg_sec_action = CustodyProofAction::Register { prekey_bundle: serde_json::Value::Null };
    let (p_reg_s, r_reg_s, c_reg_s) = issue_challenge_and_proof(
        &service,
        &router,
        &store,
        &proxy,
        &node,
        &m_rec2,
        &sec_branch,
        &sec_ref,
        &reg_sec_action,
        41,
    )?;
    assert!(matches!(
        service.mesh(
            &router,
            &store,
            CustodyMeshRequest::Prove {
                action: reg_sec_action,
                proof: Box::new(p_reg_s),
                receipt: Some(Box::new(r_reg_s)),
                connection_id: c_reg_s,
            },
            "ramflux-gateway",
            NOW,
        ),
        CustodyServerFrame::Registered { .. }
    ));

    let (p_self_prim, r_self_prim, c_self_prim) = issue_challenge_and_proof(
        &service,
        &router,
        &store,
        &proxy,
        &node,
        &m_rec2,
        &m_branch,
        &primary_ref,
        &CustodyProofAction::SelfRevokeBranch,
        42,
    )?;
    assert_eq!(
        service.mesh(
            &router,
            &store,
            CustodyMeshRequest::Prove {
                action: CustodyProofAction::SelfRevokeBranch,
                proof: Box::new(p_self_prim),
                receipt: Some(Box::new(r_self_prim)),
                connection_id: c_self_prim,
            },
            "ramflux-gateway",
            NOW,
        ),
        CustodyServerFrame::Refused {
            code: CustodyRefusal::BindingRefused,
            capacity: None,
            retry: None,
        }
    );

    let (p_self_sec, r_self_sec, c_self_sec) = issue_challenge_and_proof(
        &service,
        &router,
        &store,
        &proxy,
        &node,
        &m_rec2,
        &sec_branch,
        &sec_ref,
        &CustodyProofAction::SelfRevokeBranch,
        43,
    )?;
    assert_eq!(
        service.mesh(
            &router,
            &store,
            CustodyMeshRequest::Prove {
                action: CustodyProofAction::SelfRevokeBranch,
                proof: Box::new(p_self_sec),
                receipt: Some(Box::new(r_self_sec)),
                connection_id: c_self_sec,
            },
            "ramflux-gateway",
            NOW,
        ),
        CustodyServerFrame::BranchSelfRevoked { device_ref: sec_ref.clone() }
    );
    let sec_delivery = ramflux_protocol::qualified_device_id(&anchor, "companion_pad")?;
    assert!(!store.custody_registered(&sec_delivery)?);
    assert!(store.is_device_self_revoked(&sec_delivery, 1)?);

    // Self-revoked secondary cannot re-register or open a session at the same device_epoch.
    let reg_sec_again = CustodyProofAction::Register { prekey_bundle: serde_json::Value::Null };
    let (p_reg_again, r_reg_again, c_reg_again) = issue_challenge_and_proof(
        &service,
        &router,
        &store,
        &proxy,
        &node,
        &m_rec2,
        &sec_branch,
        &sec_ref,
        &reg_sec_again,
        200,
    )?;
    assert_eq!(
        service.mesh(
            &router,
            &store,
            CustodyMeshRequest::Prove {
                action: reg_sec_again,
                proof: Box::new(p_reg_again),
                receipt: Some(Box::new(r_reg_again)),
                connection_id: c_reg_again,
            },
            "ramflux-gateway",
            NOW,
        ),
        CustodyServerFrame::Refused {
            code: CustodyRefusal::BindingRefused,
            capacity: None,
            retry: None,
        }
    );

    // Stale epoch 1 delete authorization against stored epoch 2 -> StaleAuthorityEpoch!
    let stale_auth = sign_account_delete_authorization(
        AccountDeleteAuthoritySigner::SelfSigning(&m_ssk),
        &m_branch,
        AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_stale_epoch_01".into(),
            account_anchor: anchor.clone(),
            anchor_version: 2,
            home_node_id: "node".into(),
            home_node_public_key: node_pub.clone(),
            issuer_device_ref: primary_ref.clone(),
            device_set_epoch: m_rec1.body.device_set_epoch,
            custody_record_hash: object_hash(&m_rec1)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: NOW,
            expires_at: NOW + 300,
        },
        Publication { record: m_rec1.clone(), compacted_ids: None },
        NOW,
    )?;
    let stale_act =
        CustodyProofAction::AccountDelete { authorization: Box::new(stale_auth.clone()) };
    let (p_stale, r_stale, c_stale) = issue_challenge_and_proof(
        &service,
        &router,
        &store,
        &proxy,
        &node,
        &m_rec1,
        &m_branch,
        &primary_ref,
        &stale_act,
        44,
    )?;
    assert_eq!(
        service.mesh(
            &router,
            &store,
            CustodyMeshRequest::DeleteAccount {
                authorization: Box::new(stale_auth),
                proof: Box::new(p_stale),
                receipt: Some(Box::new(r_stale)),
                connection_id: c_stale,
            },
            "ramflux-gateway",
            NOW,
        ),
        CustodyServerFrame::Refused {
            code: CustodyRefusal::StaleAuthorityEpoch,
            capacity: None,
            retry: None,
        }
    );

    // Valid epoch 2 AccountDelete while federation_sync is offline -> commits tombstone + QueuedDurable outbox!
    let valid_auth = sign_account_delete_authorization(
        AccountDeleteAuthoritySigner::SelfSigning(&m_ssk),
        &m_branch,
        AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_valid_delete_02".into(),
            account_anchor: anchor.clone(),
            anchor_version: 2,
            home_node_id: "node".into(),
            home_node_public_key: node_pub.clone(),
            issuer_device_ref: primary_ref.clone(),
            device_set_epoch: m_rec2.body.device_set_epoch,
            custody_record_hash: object_hash(&m_rec2)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: NOW,
            expires_at: NOW + 300,
        },
        Publication { record: m_rec2.clone(), compacted_ids: None },
        NOW,
    )?;
    let del_action =
        CustodyProofAction::AccountDelete { authorization: Box::new(valid_auth.clone()) };
    let (p_del, r_del, c_del) = issue_challenge_and_proof(
        &service,
        &router,
        &store,
        &proxy,
        &node,
        &m_rec2,
        &m_branch,
        &primary_ref,
        &del_action,
        45,
    )?;
    let del_frame = service.mesh(
        &router,
        &store,
        CustodyMeshRequest::DeleteAccount {
            authorization: Box::new(valid_auth.clone()),
            proof: Box::new(p_del),
            receipt: Some(Box::new(r_del)),
            connection_id: c_del,
        },
        "ramflux-gateway",
        NOW,
    );
    let CustodyServerFrame::AccountDeleted { receipt: queued_receipt } = del_frame else {
        panic!("expected CustodyServerFrame::AccountDeleted, got {del_frame:?}");
    };
    verify_node_account_delete_receipt(&queued_receipt, "node", &node_pub)?;
    assert_eq!(queued_receipt.body.central_sync_state, CentralSyncState::QueuedDurable);
    assert_eq!(queued_receipt.body.purged_push_route_count, 1);
    assert!(router.is_custody_anchor_deleted(&anchor));
    assert!(store.is_account_deleted_in_db(&anchor)?);
    assert_eq!(*mock.last_retired_owners.lock().expect("test: lock"), vec![anchor.clone()]);

    // Outbox retry tick succeeds once federation comes back online -> upgrades tombstone to Completed!
    mock.fail_federation.store(false, Ordering::SeqCst);
    assert_eq!(service.account_delete_outbox_tick(&router, &store, NOW + 10, 16)?, 1);
    assert_eq!(store.due_account_delete_outbox(NOW + 100, 16)?.len(), 0);

    // Idempotent retry of AccountDelete returns upgraded Completed receipt!
    let (p_idem, r_idem, c_idem) = issue_challenge_and_proof(
        &service,
        &router,
        &store,
        &proxy,
        &node,
        &m_rec2,
        &m_branch,
        &primary_ref,
        &del_action,
        46,
    )?;
    let idem_frame = service.mesh(
        &router,
        &store,
        CustodyMeshRequest::DeleteAccount {
            authorization: Box::new(valid_auth),
            proof: Box::new(p_idem),
            receipt: Some(Box::new(r_idem)),
            connection_id: c_idem,
        },
        "ramflux-gateway",
        NOW,
    );
    let CustodyServerFrame::AccountDeleted { receipt: completed_receipt } = idem_frame else {
        panic!("expected idempotent AccountDeleted");
    };
    verify_node_account_delete_receipt(&completed_receipt, "node", &node_pub)?;
    assert_eq!(completed_receipt.body.central_sync_state, CentralSyncState::Completed);

    // All non-delete Custody actions and store reload fence the deleted anchor with AccountDeleted!
    assert_eq!(
        service.mesh(
            &router,
            &store,
            CustodyMeshRequest::Challenge {
                device_ref: primary_ref,
                action: CustodyProofAction::OpenSession,
                binding_mode: BindingMode::HomeRelayReceipt,
                client_source: "198.51.100.10".into(),
                connection_id: encode_base64url([47; 32]),
            },
            "ramflux-gateway",
            NOW,
        ),
        CustodyServerFrame::Refused {
            code: CustodyRefusal::AccountDeleted,
            capacity: None,
            retry: None,
        }
    );

    let reloaded = store.load_router()?.ok_or("reloaded router")?;
    assert!(reloaded.is_custody_anchor_deleted(&anchor));
    assert!(matches!(
        reloaded.publish_custody_record(&pub2, NOW, &store),
        Err(NodeCoreError::AccountDeleted)
    ));
    let _ = LookupActionProbe(CustodySessionAction::Close);
    Ok(())
}

#[test]
fn transient_notify_purge_failure_queues_durable_outbox_and_flushes_routes_on_tick() -> TestResult {
    let path = ramflux_test_support::TestPath::new().expect("test: fixture dir").child(format!(
        "custody-accdel-notify-retry-{}.redb",
        encode_base64url(ramflux_crypto::random_32()?)
    ));
    let store = RouterRedbStore::open_without_wal(&path)?;
    let router = RouterCore::new();
    store.bootstrap_router(&router)?;
    let (node, proxy, node_pub) = build_node()?;
    let mock = Arc::new(MockCoordinator::new(false));
    mock.fail_notify.store(true, Ordering::SeqCst);
    let service = CustodyService::new(node.clone(), false, &store, NOW)?
        .with_account_delete_coordinator(mock.clone());

    let m_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[71; 32])?)?;
    let m_ssk = SelfSigningKey::from_vault_seed(&Zeroizing::new([72; 32]));
    let m_branch = ramflux_crypto::create_custody_device_branch("mob_retry", "mob1", 1, [73; 32]);
    let m_agree = ramflux_crypto::X25519KeyPair::from_seed([74; 32]);
    let m_rec = create_mobile_primary_genesis(
        &m_master,
        &m_ssk,
        &m_branch,
        &m_agree,
        GenesisInput {
            principal_kind: PrincipalKind::Human,
            display_name: "Mobile Retry".into(),
            issued_at: NOW,
            master_cert_id: encode_base64url([75; 32]),
            branch_cert_id: encode_base64url([76; 32]),
            external_human_primary: None,
        },
    )?;
    let router_pub = crate::CustodyPublication { record: m_rec.clone(), compacted_ids: None };
    let _ = router.publish_custody_record(&router_pub, NOW, &store)?;
    let pub_init = Publication { record: m_rec.clone(), compacted_ids: None };
    let anchor = m_rec.body.account_anchor.clone();
    let primary_ref =
        DeviceRef { account_anchor: anchor.clone(), device_id: "mob1".into(), device_epoch: 1 };

    let auth = sign_account_delete_authorization(
        AccountDeleteAuthoritySigner::SelfSigning(&m_ssk),
        &m_branch,
        AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_notify_retry_01".into(),
            account_anchor: anchor.clone(),
            anchor_version: 2,
            home_node_id: "node".into(),
            home_node_public_key: node_pub.clone(),
            issuer_device_ref: primary_ref.clone(),
            device_set_epoch: m_rec.body.device_set_epoch,
            custody_record_hash: object_hash(&m_rec)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: NOW,
            expires_at: NOW + 300,
        },
        pub_init,
        NOW,
    )?;
    let action = CustodyProofAction::AccountDelete { authorization: Box::new(auth.clone()) };
    let (proof, receipt, conn) = issue_challenge_and_proof(
        &service,
        &router,
        &store,
        &proxy,
        &node,
        &m_rec,
        &m_branch,
        &primary_ref,
        &action,
        61,
    )?;
    let frame = service.mesh(
        &router,
        &store,
        CustodyMeshRequest::DeleteAccount {
            authorization: Box::new(auth),
            proof: Box::new(proof),
            receipt: Some(Box::new(receipt)),
            connection_id: conn,
        },
        "ramflux-gateway",
        NOW,
    );
    let CustodyServerFrame::AccountDeleted { receipt: initial_receipt } = frame else {
        panic!("expected AccountDeleted, got {frame:?}");
    };
    assert_eq!(initial_receipt.body.central_sync_state, CentralSyncState::QueuedDurable);
    assert_eq!(initial_receipt.body.purged_push_route_count, 0);
    assert_eq!(store.due_account_delete_outbox(NOW + 10, 16)?.len(), 1);
    assert!(store.due_account_delete_outbox(NOW + 10, 16)?[0].need_notify_purge);

    // While notify remains down, outbox tick keeps the entry queued with backoff.
    assert_eq!(service.account_delete_outbox_tick(&router, &store, NOW + 10, 16)?, 0);
    assert_eq!(store.due_account_delete_outbox(NOW + 100, 16)?.len(), 1);

    // Once notify recovers, outbox tick harvests local routes and forwards purge_routes to Central!
    mock.fail_notify.store(false, Ordering::SeqCst);
    assert_eq!(service.account_delete_outbox_tick(&router, &store, NOW + 100, 16)?, 1);
    assert_eq!(store.due_account_delete_outbox(NOW + 500, 16)?.len(), 0);
    assert_eq!(mock.last_federation_push_count.load(Ordering::SeqCst), 1);
    let tombstone = store.deleted_account_tombstone(&anchor)?.ok_or("tombstone")?;
    let final_receipt = tombstone.receipt.ok_or("final receipt")?;
    verify_node_account_delete_receipt(&final_receipt, "node", &node_pub)?;
    assert_eq!(final_receipt.body.central_sync_state, CentralSyncState::Completed);
    assert_eq!(final_receipt.body.purged_push_route_count, 1);
    Ok(())
}

#[test]
fn ordinary_device_manifest_and_principal_lookup_return_none_after_account_delete() -> TestResult {
    let now = crate::now_unix_seconds();
    let path = ramflux_test_support::TestPath::new().expect("test: fixture dir").child(format!(
        "custody-accdel-dir-none-{}.redb",
        encode_base64url(ramflux_crypto::random_32()?)
    ));
    let store = RouterRedbStore::open_without_wal(&path)?;
    let router = RouterCore::new();
    store.bootstrap_router(&router)?;
    let root = SigningKey::from_bytes(&[8; 32]);
    let proxy = SigningKey::from_bytes(&[9; 32]);
    let node_pub = encode_base64url(root.verifying_key().to_bytes());
    let node_env = sign_node_identity_record(
        &root,
        NodeIdentityRecord {
            schema: ramflux_protocol::domain::CUSTODY_NODE_RECORD.into(),
            version: 1,
            node_id: "node".into(),
            node_signing_public_key: node_pub.clone(),
            client_tls_certificate_sha256: None,
            epoch: 1,
            previous_record_hash: None,
            issued_at: now,
            receipt_keys: Vec::new(),
            revoked_receipt_key_ids: Vec::new(),
            proxy_keys: vec![ProxyKey {
                key_id: encode_base64url([10; 32]),
                public_key: encode_base64url(proxy.verifying_key().to_bytes()),
                not_before: now - 1,
                sign_until: now + 1_000,
                overlap_until: now + 606_000,
                status: ReceiptKeyStatus::Active,
                proxy_id: "gateway".into(),
                audiences: vec!["node".into()],
            }],
            revoked_proxy_key_ids: Vec::new(),
            channel_binding_modes: vec![BindingMode::HomeRelayReceipt],
        },
    )?;
    let node = verify_node_identity_record(&node_env, "node", &node_pub, now)?;
    let service = CustodyService::new(node.clone(), false, &store, now)?;

    // Alive observer account so we can perform an authenticated_principal_lookup.
    let obs_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[81; 32])?)?;
    let obs_ssk = SelfSigningKey::from_vault_seed(&Zeroizing::new([82; 32]));
    let obs_branch =
        ramflux_crypto::create_custody_device_branch("observer_user", "device_peer", 1, [83; 32]);
    let obs_agree = ramflux_crypto::X25519KeyPair::from_seed([84; 32]);
    let obs_record = create_mobile_primary_genesis(
        &obs_master,
        &obs_ssk,
        &obs_branch,
        &obs_agree,
        GenesisInput {
            principal_kind: PrincipalKind::Human,
            display_name: "Observer".into(),
            issued_at: now,
            master_cert_id: encode_base64url([85; 32]),
            branch_cert_id: encode_base64url([86; 32]),
            external_human_primary: None,
        },
    )?;
    let obs_anchor = obs_record.body.account_anchor.clone();
    let _ = router.publish_custody_record(
        &crate::CustodyPublication { record: obs_record.clone(), compacted_ids: None },
        now,
        &store,
    )?;
    let obs_delivery = ramflux_protocol::qualified_device_id(&obs_anchor, "device_peer")?;
    router.upsert_session(crate::SessionDescriptor {
        target_delivery_id: obs_delivery.clone(),
        device_id: "device_peer".into(),
        gateway_id: "ramflux-gateway".into(),
        session_id: "peer-session-01".into(),
        device_epoch: 1,
        session_seq: now,
        last_cursor: None,
        push_alias_hash: None,
        lifecycle: crate::SessionLifecycle::Live,
    })?;

    // Target mobile account to delete.
    let m_master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[91; 32])?)?;
    let m_ssk = SelfSigningKey::from_vault_seed(&Zeroizing::new([92; 32]));
    let m_branch =
        ramflux_crypto::create_custody_device_branch("target_user", "device_target", 1, [93; 32]);
    let m_agree = ramflux_crypto::X25519KeyPair::from_seed([94; 32]);
    let m_rec = create_mobile_primary_genesis(
        &m_master,
        &m_ssk,
        &m_branch,
        &m_agree,
        GenesisInput {
            principal_kind: PrincipalKind::Human,
            display_name: "Target".into(),
            issued_at: now,
            master_cert_id: encode_base64url([95; 32]),
            branch_cert_id: encode_base64url([96; 32]),
            external_human_primary: None,
        },
    )?;
    let anchor = m_rec.body.account_anchor.clone();
    let principal_id = m_rec.body.principal_id.clone();
    let primary_ref = DeviceRef {
        account_anchor: anchor.clone(),
        device_id: "device_target".into(),
        device_epoch: 1,
    };
    let _ = router.publish_custody_record(
        &crate::CustodyPublication { record: m_rec.clone(), compacted_ids: None },
        now,
        &store,
    )?;
    let pub_init = Publication { record: m_rec.clone(), compacted_ids: None };

    // Before deletion: both ordinary_device_manifest and authenticated_principal_lookup return Some.
    assert!(router.ordinary_device_manifest(&anchor, now, &store)?.is_some());
    let lookup_req = crate::PrincipalLookupRequest {
        principal_id,
        session_id: "peer-session-01".into(),
        requester_device_id: "device_peer".into(),
        target_delivery_id: obs_delivery,
        gateway_id: "ramflux-gateway".into(),
        source: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    };
    let before = router.authenticated_principal_lookup(&lookup_req, now, &store)?;
    assert!(before.reason_code.is_none());
    assert!(before.manifest.is_some());

    // Delete target account.
    let auth = sign_account_delete_authorization(
        AccountDeleteAuthoritySigner::SelfSigning(&m_ssk),
        &m_branch,
        AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_dir_none_01".into(),
            account_anchor: anchor.clone(),
            anchor_version: 2,
            home_node_id: "node".into(),
            home_node_public_key: node_pub,
            issuer_device_ref: primary_ref.clone(),
            device_set_epoch: m_rec.body.device_set_epoch,
            custody_record_hash: object_hash(&m_rec)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: now,
            expires_at: now + 300,
        },
        pub_init,
        now,
    )?;
    let del_act = CustodyProofAction::AccountDelete { authorization: Box::new(auth.clone()) };
    let conn_id = encode_base64url([76; 32]);
    let ch_frame = service.mesh(
        &router,
        &store,
        CustodyMeshRequest::Challenge {
            device_ref: primary_ref.clone(),
            action: del_act.clone(),
            binding_mode: BindingMode::HomeRelayReceipt,
            client_source: "198.51.100.10".into(),
            connection_id: conn_id.clone(),
        },
        "ramflux-gateway",
        now,
    );
    let CustodyServerFrame::Challenge { challenge } = ch_frame else {
        return Err(format!("expected Challenge, got {ch_frame:?}").into());
    };
    let cert = m_rec
        .body
        .devices
        .first()
        .and_then(|d| d.branch_certificate.as_ref())
        .ok_or("missing branch cert")?;
    let binding = branch_exporter_hash(&[76; 32]);
    let p_del = sign_branch_proof_v3(
        &m_branch,
        BranchProofV3 {
            schema: ramflux_protocol::domain::BRANCH_PROOF_V3.into(),
            version: 3,
            device_ref: primary_ref,
            certificate_hash: object_hash(cert)?,
            record_hash: object_hash(&m_rec)?,
            proof_id: encode_base64url(ramflux_crypto::random_32()?),
            challenge_nonce: challenge.challenge_nonce,
            action_hash: custody_action_hash(&del_act)?,
            audience: "node".into(),
            binding_mode: BindingMode::HomeRelayReceipt,
            transport_binding: binding.clone(),
            issued_at: now,
            expires_at: now + 60,
        },
    )?;
    let r_del = sign_proxy_acceptance(
        &proxy,
        &node,
        &p_del,
        &binding,
        encode_base64url(ramflux_crypto::random_32()?),
        now,
    )?;
    assert!(matches!(
        service.mesh(
            &router,
            &store,
            CustodyMeshRequest::DeleteAccount {
                authorization: Box::new(auth),
                proof: Box::new(p_del),
                receipt: Some(Box::new(r_del)),
                connection_id: conn_id,
            },
            "ramflux-gateway",
            now,
        ),
        CustodyServerFrame::AccountDeleted { .. }
    ));

    // After deletion: both directory endpoints cleanly return Ok(None), never HTTP 500 / stream abort.
    assert!(router.ordinary_device_manifest(&anchor, now, &store)?.is_none());
    let after = router.authenticated_principal_lookup(&lookup_req, now, &store)?;
    assert!(after.reason_code.is_none());
    assert!(after.manifest.is_none());

    // Negative control: a non-deleted native account whose record fails verification or is missing
    // without an authoritative deletion tombstone still fails closed (`Err`), never `Ok(None)`.
    assert!(
        router.ordinary_device_manifest(&obs_anchor, now.saturating_sub(10_000), &store).is_err(),
        "not-yet-valid non-deleted native authority must fail closed"
    );
    Arc::make_mut(
        &mut router
            .control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mvp1_identities
            .custody,
    )
    .records
    .remove(&obs_anchor);
    assert!(!router.is_custody_anchor_deleted(&obs_anchor));
    assert!(
        router.ordinary_device_manifest(&obs_anchor, now, &store).is_err(),
        "missing non-deleted native authority must still fail closed"
    );
    Ok(())
}

struct LookupActionProbe(#[allow(dead_code)] CustodySessionAction);
