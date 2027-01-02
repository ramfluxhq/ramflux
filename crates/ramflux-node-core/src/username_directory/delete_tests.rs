// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::too_many_lines, clippy::too_many_arguments)]

//! Unit tests for mobile-only account deletion in the Central Username Directory:
//! - Active `epoch >= 1` username vacating into a `HoldRow` + custom `delete_hold_seconds` cleanup;
//! - `epoch == 0` nameless/profileless account tombstoning without modifying frozen `codec.rs`;
//! - `PrimaryProjection::counts().deleted_tombstones` tracking across commits and restarts;
//! - PII-free `DirectoryRequest::Status` tombstoned anchor response;
//! - Rejection of non-mobile-primary delete authorizations (`SignatureInvalid`);
//! - `HomeDirectory::abort_and_tombstone` outbox cancellation.

use super::*;
use ed25519_dalek::SigningKey;
use ramflux_crypto::custody::{
    AccountDeleteAuthoritySigner, GenesisInput, HybridSigningKey, HybridVerifyingKey, MasterKey,
    RecoveryPhrase, SelfSigningKey, create_genesis, create_mobile_primary_genesis,
    sign_account_delete_authorization, sign_node_identity_record,
    verify_central_account_delete_receipt, verify_node_identity_record, verify_record,
};
use ramflux_protocol::{
    PrincipalKind,
    custody::{
        AccountDeleteAuthorityKind, AccountDeleteAuthorizationBodyV1, BindingMode, DeviceRef,
        NodeIdentityRecord, Publication, object_hash,
    },
    encode_base64url,
    home_migration::HomeDeclarationV1,
    username_directory as w,
};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use zeroize::Zeroizing;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const WALL: u64 = 1_800_000_000;
const HOME_NODE: &str = "home.example";
const CENTER_ID: &str = "center.example";

struct TestClock {
    wall: AtomicU64,
    mono: AtomicU64,
}

impl TestClock {
    fn new(wall: u64) -> Self {
        Self { wall: AtomicU64::new(wall), mono: AtomicU64::new(1) }
    }

    fn advance(&self, seconds: u64) {
        self.wall.fetch_add(seconds, Ordering::SeqCst);
        self.mono.fetch_add(seconds * 1_000, Ordering::SeqCst);
    }
}

impl CheckpointClock for TestClock {
    fn now(&self) -> CheckpointTime {
        CheckpointTime {
            wall: self.wall.load(Ordering::SeqCst),
            monotonic: self.mono.load(Ordering::SeqCst),
        }
    }
}

struct AccountFixture {
    master: MasterKey,
    self_signing: SelfSigningKey,
    primary_branch: ramflux_crypto::DeviceBranch,
    publication: crate::CustodyPublication,
    reporter: VerifiedReporter,
    home_node_key_b64: String,
}

fn build_account_fixture(seed: u8, mobile_primary: bool, now: u64) -> TestResult<AccountFixture> {
    let master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[seed; 32])?)?;
    let self_signing = SelfSigningKey::from_vault_seed(&Zeroizing::new([seed.wrapping_add(1); 32]));
    let principal = format!("user_{seed}");
    let primary_branch = ramflux_crypto::create_custody_device_branch(
        &principal,
        "mobile_primary",
        1,
        [seed.wrapping_add(2); 32],
    );
    let agreement = ramflux_crypto::X25519KeyPair::from_seed([seed.wrapping_add(3); 32]);
    let input = GenesisInput {
        principal_kind: PrincipalKind::Human,
        display_name: "Alice".into(),
        issued_at: now,
        master_cert_id: encode_base64url([seed.wrapping_add(4); 32]),
        branch_cert_id: encode_base64url([seed.wrapping_add(5); 32]),
        external_human_primary: None,
    };
    let record = if mobile_primary {
        create_mobile_primary_genesis(&master, &self_signing, &primary_branch, &agreement, input)?
    } else {
        create_genesis(&master, &self_signing, &primary_branch, &agreement, input)?
    };
    let publication = crate::CustodyPublication { record, compacted_ids: None };
    let verified_rec = verify_record(&publication.record, now, None, None)?;

    let node_seed = [41_u8; 32];
    let node_key = SigningKey::from_bytes(&node_seed);
    let home_node_key_b64 = encode_base64url(node_key.verifying_key().to_bytes());
    let node_record = sign_node_identity_record(
        &node_key,
        NodeIdentityRecord {
            schema: ramflux_protocol::domain::CUSTODY_NODE_RECORD.into(),
            version: 1,
            node_id: HOME_NODE.into(),
            node_signing_public_key: home_node_key_b64.clone(),
            client_tls_certificate_sha256: None,
            epoch: 1,
            previous_record_hash: None,
            issued_at: now,
            receipt_keys: Vec::new(),
            revoked_receipt_key_ids: Vec::new(),
            proxy_keys: Vec::new(),
            revoked_proxy_key_ids: Vec::new(),
            channel_binding_modes: vec![BindingMode::HomeRelayReceipt],
        },
    )?;
    let _verified_node =
        verify_node_identity_record(&node_record, HOME_NODE, &home_node_key_b64, now)?;
    let migration_node = crate::MigrationNode::new(
        node_record,
        node_seed,
        crate::MigrationEndpoints {
            gateway_tcp_addr: "127.0.0.1:9443".into(),
            federation_endpoint: "127.0.0.1:9444".into(),
            discovery_hash: encode_base64url([42; 32]),
            server_record_hash: encode_base64url([43; 32]),
        },
        now,
    )?;

    let router_path = ramflux_test_support::TestPath::new()
        .expect("test: fixture dir")
        .child(format!("rf-del-home-{}.redb", encode_base64url(ramflux_crypto::random_32()?)));
    let store = crate::RouterRedbStore::open_without_wal(&router_path)?;
    let router = crate::RouterCore::new();
    store.bootstrap_router(&router)?;
    router.publish_custody_record(&publication, now, &store)?;
    let delivery = ramflux_protocol::qualified_device_id(
        &publication.record.body.account_anchor,
        "mobile_primary",
    )?;
    store.record_custody_prekey(&delivery, &serde_json::json!({}))?;
    let declaration = self_signing.sign_home_declaration(
        HomeDeclarationV1 {
            version: 1,
            principal_id: publication.record.body.principal_id.clone(),
            account_anchor: publication.record.body.account_anchor.clone(),
            home_node: HOME_NODE.into(),
            created_at: now,
            nonce: encode_base64url([seed.wrapping_add(8); 32]),
        },
        &verified_rec,
        now,
    )?;
    router.ensure_home_genesis(&store, &migration_node, &declaration, now)?;
    let resolve = store.resolve_migration_home(
        &publication.record.body.account_anchor,
        None,
        ramflux_protocol::home_migration::MAX_CHAIN_RECORDS,
    )?;
    let verified_home =
        ramflux_crypto::home_migration::verify_home_chain(&resolve, &resolve.home, now)?;

    let service = sign_home_service(
        &node_key,
        HomeServiceAddress {
            version: 1,
            node: HOME_NODE.into(),
            public_key: home_node_key_b64.clone(),
            origin: "https://home.example:8443".into(),
            tls_server_name: HOME_NODE.into(),
            ca_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
            issued_at: now,
            expires_at: now + 3_600,
        },
    )?;

    let reporter = VerifiedReporter {
        root: publication.record.body.account_anchor.clone(),
        home: HOME_NODE.into(),
        master: HybridVerifyingKey::from_base64url(&master.public_key())?,
        history: verified_home,
        nonce: encode_base64url([seed.wrapping_add(9); 32]),
        expires_at: now + 300,
        service,
        reach: None,
    };

    Ok(AccountFixture {
        master,
        self_signing,
        primary_branch,
        publication,
        reporter,
        home_node_key_b64,
    })
}

fn init_primary(
    authority: &mut DirectoryAuthority,
    path: &std::path::Path,
    writer: &WriterIdentity,
) -> Result<PrimaryProjection> {
    let mut primary = PrimaryProjection::create(path, writer.clone())?;
    let w_head = authority.head();
    primary.begin_rebuild(&w_head)?;
    primary.copy_image_page(&w_head, ImagePage { rows: Vec::new(), next: None })?;
    let p_head = primary.finish_rebuild(&w_head)?;
    authority.primary_applied(writer, &p_head)?;
    Ok(primary)
}

fn sync_primary(
    authority: &mut DirectoryAuthority,
    primary: &mut PrimaryProjection,
    writer: &WriterIdentity,
) -> Result<()> {
    while let Some(group) = authority.recovery_group(writer, &primary.head()?)? {
        primary.apply_records(&group.records, group.batch.as_ref())?;
    }
    let p_head = primary.head()?;
    authority.primary_applied(writer, &p_head)
}

#[test]
fn directory_delete_account_vacates_active_username_holds_and_tracks_tombstones() -> TestResult {
    let dir = ramflux_test_support::TestPath::new()
        .expect("test: fixture dir")
        .child(format!("rf-dir-del-{}", encode_base64url(ramflux_crypto::random_32()?)));
    std::fs::create_dir(&dir)?;
    let clock = Arc::new(TestClock::new(WALL));
    let witness = CheckpointWitness::initialize(
        &PathBuf::from(&dir).join("witness.redb"),
        CENTER_ID,
        1,
        clock.clone(),
    )?;
    let mut authority = DirectoryAuthority::new(witness)?;
    authority.set_delete_hold_seconds(120)?;
    let writer = authority.acquire()?;
    let mut primary =
        init_primary(&mut authority, &PathBuf::from(&dir).join("primary.redb"), &writer)?;

    let acct = build_account_fixture(21, true, WALL)?;
    let profile_body = w::IdentityProfileV2Body {
        schema: ramflux_protocol::domain::IDENTITY_PROFILE_V2.into(),
        principal_id: acct.publication.record.body.principal_id.clone(),
        principal_commitment: acct.reporter.root.clone(),
        kind: w::ProfileKind::Human,
        display_name: "Alice".into(),
        bio: String::new(),
        avatar: None,
        epoch: 1,
    };
    let profile = acct.master.sign_username_profile(profile_body)?;
    let profile_hash = ramflux_crypto::username_directory::profile_hash_v2(&profile)?;
    let binding = acct.master.sign_username_binding(w::UsernameBindingBody {
        name: "alice_mobile".into(),
        node: HOME_NODE.into(),
        principal_commitment: acct.reporter.root.clone(),
        epoch: 1,
    })?;
    let claim_op = acct.master.sign_username_operation(w::UsernameOperationBody {
        action: w::Action::Claim,
        operation_id: encode_base64url([31; 32]),
        principal_commitment: acct.reporter.root.clone(),
        expected_epoch: 0,
        next_epoch: 1,
        expected_profile: w::ProfileRef { version: 0, epoch: 0, hash: None },
        profile: w::ProfileRef { version: 2, epoch: 1, hash: Some(profile_hash) },
        old_name: None,
        binding: Some(binding),
        discoverable: true,
        issued_at: WALL - 5,
        expires_at: WALL + 295,
    })?;

    authority.mutate(&writer, &acct.reporter, MutationPhase::Reserve, &claim_op, Some(&profile))?;
    sync_primary(&mut authority, &mut primary, &writer)?;
    authority.mutate(&writer, &acct.reporter, MutationPhase::Commit, &claim_op, Some(&profile))?;
    sync_primary(&mut authority, &mut primary, &writer)?;
    assert_eq!(
        primary.counts()?,
        DirectoryCounts { active_names: 1, held_names: 0, root_slots: 1, deleted_tombstones: 0 }
    );

    let auth = sign_account_delete_authorization(
        AccountDeleteAuthoritySigner::SelfSigning(&acct.self_signing),
        &acct.primary_branch,
        AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_delete_alice_0001".into(),
            account_anchor: acct.reporter.root.clone(),
            anchor_version: 2,
            home_node_id: HOME_NODE.into(),
            home_node_public_key: acct.home_node_key_b64.clone(),
            issuer_device_ref: DeviceRef {
                account_anchor: acct.reporter.root.clone(),
                device_id: "mobile_primary".into(),
                device_epoch: 1,
            },
            device_set_epoch: acct.publication.record.body.device_set_epoch,
            custody_record_hash: object_hash(&acct.publication.record)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: WALL,
            expires_at: WALL + 300,
        },
        Publication { record: acct.publication.record.clone(), compacted_ids: None },
        WALL,
    )?;

    authority.delete_account(&writer, &acct.reporter, &auth, WALL)?;
    sync_primary(&mut authority, &mut primary, &writer)?;
    assert_eq!(
        primary.counts()?,
        DirectoryCounts { active_names: 0, held_names: 1, root_slots: 1, deleted_tombstones: 1 }
    );

    let center_signer = SigningKey::from_bytes(&[77; 32]);
    let center_pub = encode_base64url(center_signer.verifying_key().to_bytes());
    let channel = encode_base64url([88; 32]);
    let call_id = authority.admit_call(
        &writer,
        ServingCall {
            root: acct.reporter.root.clone(),
            home: HOME_NODE.into(),
            channel: channel.clone(),
            request: DirectoryRequest::DeleteAccount {
                authorization: Box::new(auth.clone()),
                node_tombstone_committed_at: WALL,
            },
        },
    )?;
    authority.prepare_response(&writer, &call_id, &channel, &center_signer)?;
    let mut resp_bytes = Vec::new();
    let done = authority.fence.write_step(
        ServingState {
            identity: &writer,
            head: &authority.head(),
            time: authority.witness.sample_time()?,
        },
        &call_id,
        &channel,
        |chunk| {
            resp_bytes.extend_from_slice(chunk);
            Ok(chunk.len())
        },
    )?;
    assert!(done);
    let decoded_resp: AuthorityResponse = serde_json::from_slice(&resp_bytes)?;
    let AuthorityResponse::AccountDeleted { receipt } = decoded_resp else {
        panic!("expected AuthorityResponse::AccountDeleted");
    };
    verify_central_account_delete_receipt(&receipt, CENTER_ID, &center_pub)?;
    assert!(receipt.body.username_vacated);
    assert_eq!(receipt.body.cooldown_until, Some(WALL + 120));
    assert_eq!(receipt.body.directory_epoch, 2);

    // Status on tombstoned root exposes zero plaintext username/PII while reporting tombstone metadata.
    let status_call = authority.admit_call(
        &writer,
        ServingCall {
            root: acct.reporter.root.clone(),
            home: HOME_NODE.into(),
            channel: channel.clone(),
            request: DirectoryRequest::Status { operation_id: None },
        },
    )?;
    authority.prepare_response(&writer, &status_call, &channel, &center_signer)?;
    let mut status_bytes = Vec::new();
    let status_done = authority.fence.write_step(
        ServingState {
            identity: &writer,
            head: &authority.head(),
            time: authority.witness.sample_time()?,
        },
        &status_call,
        &channel,
        |chunk| {
            status_bytes.extend_from_slice(chunk);
            Ok(chunk.len())
        },
    )?;
    assert!(status_done);
    let status_str = std::str::from_utf8(&status_bytes)?;
    assert!(!status_str.contains("alice_mobile"), "Status must not leak vacated username PII");
    let status_resp: AuthorityResponse = serde_json::from_slice(&status_bytes)?;
    let AuthorityResponse::Receipt {
        deleted,
        deleted_at,
        directory_epoch,
        hold_active,
        hold_until,
        ..
    } = status_resp
    else {
        panic!("expected AuthorityResponse::Receipt for Status");
    };
    assert_eq!(deleted, Some(true));
    assert_eq!(deleted_at, Some(WALL));
    assert_eq!(directory_epoch, Some(2));
    assert_eq!(hold_active, Some(true));
    assert_eq!(hold_until, Some(WALL + 120));

    // Advance past custom 120s delete_hold_seconds and verify cleanup_next releases the hold early.
    for _ in 0..25 {
        clock.advance(5);
        authority.renew(&writer)?;
    }
    let mut cleaned = 0;
    while authority.cleanup_next(&writer)? {
        sync_primary(&mut authority, &mut primary, &writer)?;
        cleaned += 1;
        assert!(cleaned <= 8, "bounded due items at hold expiry");
    }
    assert!(cleaned >= 2, "expected Hold and HomeHoldCredit due items to drain");
    assert_eq!(
        primary.counts()?,
        DirectoryCounts { active_names: 0, held_names: 0, root_slots: 1, deleted_tombstones: 1 }
    );
    Ok(())
}

#[test]
fn directory_delete_account_tombstones_nameless_epoch_zero_and_rejects_non_mobile() -> TestResult {
    let dir = ramflux_test_support::TestPath::new()
        .expect("test: fixture dir")
        .child(format!("rf-dir-del0-{}", encode_base64url(ramflux_crypto::random_32()?)));
    std::fs::create_dir(&dir)?;
    let clock = Arc::new(TestClock::new(WALL));
    let witness = CheckpointWitness::initialize(
        &PathBuf::from(&dir).join("witness.redb"),
        CENTER_ID,
        1,
        clock,
    )?;
    let mut authority = DirectoryAuthority::new(witness)?;
    let writer = authority.acquire()?;
    let mut primary =
        init_primary(&mut authority, &PathBuf::from(&dir).join("primary.redb"), &writer)?;

    // Non-mobile primary (5 capabilities) cannot mint a valid delete authorization.
    let non_mobile = build_account_fixture(51, false, WALL)?;
    let bad_body = AccountDeleteAuthorizationBodyV1 {
        operation_id: "op_non_mobile_0001".into(),
        account_anchor: non_mobile.reporter.root.clone(),
        anchor_version: 2,
        home_node_id: HOME_NODE.into(),
        home_node_public_key: non_mobile.home_node_key_b64.clone(),
        issuer_device_ref: DeviceRef {
            account_anchor: non_mobile.reporter.root.clone(),
            device_id: "mobile_primary".into(),
            device_epoch: 1,
        },
        device_set_epoch: non_mobile.publication.record.body.device_set_epoch,
        custody_record_hash: object_hash(&non_mobile.publication.record)?,
        authority_kind: AccountDeleteAuthorityKind::SelfSigning,
        release_username: true,
        retire_owned_agents: true,
        issued_at: WALL,
        expires_at: WALL + 300,
    };
    let transcript = ramflux_protocol::custody::signing_bytes(
        ramflux_protocol::domain::ACCOUNT_DELETE_AUTHORIZATION,
        &bad_body,
    )?;
    let forged_auth_sig = HybridSigningKey::from_seed(&non_mobile.self_signing.vault_seed())?
        .try_sign_base64url(&transcript)?;
    let forged_non_mobile = ramflux_protocol::custody::AccountDeleteAuthorizationV1 {
        schema: ramflux_protocol::custody::ACCOUNT_DELETE_AUTHORIZATION_SCHEMA.into(),
        version: 1,
        body: bad_body,
        custody_publication: Publication {
            record: non_mobile.publication.record.clone(),
            compacted_ids: None,
        },
        authority_signature: forged_auth_sig,
        primary_branch_signature: non_mobile.primary_branch.sign_hybrid(&transcript)?,
    };
    assert!(matches!(
        authority.delete_account(&writer, &non_mobile.reporter, &forged_non_mobile, WALL),
        Err(CheckpointError::Directory(w::DirectoryCode::SignatureInvalid))
    ));

    // Mobile primary with epoch == 0 (never claimed a username) tombstones cleanly.
    let nameless = build_account_fixture(61, true, WALL)?;
    let auth = sign_account_delete_authorization(
        AccountDeleteAuthoritySigner::Master(&nameless.master),
        &nameless.primary_branch,
        AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_nameless_0001".into(),
            account_anchor: nameless.reporter.root.clone(),
            anchor_version: 2,
            home_node_id: HOME_NODE.into(),
            home_node_public_key: nameless.home_node_key_b64.clone(),
            issuer_device_ref: DeviceRef {
                account_anchor: nameless.reporter.root.clone(),
                device_id: "mobile_primary".into(),
                device_epoch: 1,
            },
            device_set_epoch: nameless.publication.record.body.device_set_epoch,
            custody_record_hash: object_hash(&nameless.publication.record)?,
            authority_kind: AccountDeleteAuthorityKind::Master,
            release_username: true,
            retire_owned_agents: true,
            issued_at: WALL,
            expires_at: WALL + 300,
        },
        Publication { record: nameless.publication.record.clone(), compacted_ids: None },
        WALL,
    )?;
    let head1 = authority.delete_account(&writer, &nameless.reporter, &auth, WALL)?;
    sync_primary(&mut authority, &mut primary, &writer)?;
    // Idempotent second call does not advance witness head or increment counts twice.
    let head2 = authority.delete_account(&writer, &nameless.reporter, &auth, WALL)?;
    assert_eq!(head1, head2);
    assert_eq!(
        primary.counts()?,
        DirectoryCounts { active_names: 0, held_names: 0, root_slots: 1, deleted_tombstones: 1 }
    );

    // HomeDirectory::abort_and_tombstone cancels queued outbox work.
    let ca_file = PathBuf::from(&dir).join("center-ca.pem");
    std::fs::write(&ca_file, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")?;
    let center_pin = CenterPin {
        url: "https://center.example:8443".into(),
        id: CENTER_ID.into(),
        public_key: encode_base64url([71; 32]),
        tls_server_name: CENTER_ID.into(),
        ca_file,
        generation: 1,
    };
    let home_dir =
        HomeDirectory::initialize(&PathBuf::from(&dir).join("home.redb"), HOME_NODE, center_pin)?;
    let prof = nameless.master.sign_username_profile(w::IdentityProfileV2Body {
        schema: ramflux_protocol::domain::IDENTITY_PROFILE_V2.into(),
        principal_id: nameless.publication.record.body.principal_id.clone(),
        principal_commitment: nameless.reporter.root.clone(),
        kind: w::ProfileKind::Human,
        display_name: "Alice".into(),
        bio: String::new(),
        avatar: None,
        epoch: 1,
    })?;
    let prof_hash = ramflux_crypto::username_directory::profile_hash_v2(&prof)?;
    let op = nameless.master.sign_username_operation(w::UsernameOperationBody {
        action: w::Action::ProfileUpdate,
        operation_id: encode_base64url([72; 32]),
        principal_commitment: nameless.reporter.root.clone(),
        expected_epoch: 0,
        next_epoch: 1,
        expected_profile: w::ProfileRef { version: 0, epoch: 0, hash: None },
        profile: w::ProfileRef { version: 2, epoch: 1, hash: Some(prof_hash) },
        old_name: None,
        binding: None,
        discoverable: false,
        issued_at: WALL - 5,
        expires_at: WALL + 295,
    })?;
    let master_vk = HybridVerifyingKey::from_base64url(&nameless.master.public_key())?;
    home_dir.begin(&master_vk, op, Some(prof), WALL)?;
    assert!(home_dir.intent(&nameless.reporter.root)?.is_some());
    home_dir.abort_and_tombstone(&nameless.reporter.root)?;
    assert!(home_dir.intent(&nameless.reporter.root)?.is_none());
    Ok(())
}

fn claim_active_name(
    authority: &mut DirectoryAuthority,
    primary: &mut PrimaryProjection,
    writer: &WriterIdentity,
    acct: &AccountFixture,
    name: &str,
    op_seed: u8,
    now: u64,
) -> Result<()> {
    let profile = acct.master.sign_username_profile(w::IdentityProfileV2Body {
        schema: ramflux_protocol::domain::IDENTITY_PROFILE_V2.into(),
        principal_id: acct.publication.record.body.principal_id.clone(),
        principal_commitment: acct.reporter.root.clone(),
        kind: w::ProfileKind::Human,
        display_name: "Alice".into(),
        bio: String::new(),
        avatar: None,
        epoch: 1,
    })?;
    let profile_hash = ramflux_crypto::username_directory::profile_hash_v2(&profile)?;
    let binding = acct.master.sign_username_binding(w::UsernameBindingBody {
        name: name.into(),
        node: HOME_NODE.into(),
        principal_commitment: acct.reporter.root.clone(),
        epoch: 1,
    })?;
    let op = acct.master.sign_username_operation(w::UsernameOperationBody {
        action: w::Action::Claim,
        operation_id: encode_base64url([op_seed; 32]),
        principal_commitment: acct.reporter.root.clone(),
        expected_epoch: 0,
        next_epoch: 1,
        expected_profile: w::ProfileRef { version: 0, epoch: 0, hash: None },
        profile: w::ProfileRef { version: 2, epoch: 1, hash: Some(profile_hash) },
        old_name: None,
        binding: Some(binding),
        discoverable: true,
        issued_at: now - 5,
        expires_at: now + 295,
    })?;
    authority.mutate(writer, &acct.reporter, MutationPhase::Reserve, &op, Some(&profile))?;
    sync_primary(authority, primary, writer)?;
    authority.mutate(writer, &acct.reporter, MutationPhase::Commit, &op, Some(&profile))?;
    sync_primary(authority, primary, writer)
}

#[test]
fn directory_delete_interleaved_reserve_after_home_credit_cleanup_never_double_debits() -> TestResult
{
    let dir = ramflux_test_support::TestPath::new()
        .expect("test: fixture dir")
        .child(format!("rf-dir-interleave-{}", encode_base64url(ramflux_crypto::random_32()?)));
    std::fs::create_dir(&dir)?;
    let clock = Arc::new(TestClock::new(WALL));
    let witness = CheckpointWitness::initialize(
        &PathBuf::from(&dir).join("witness.redb"),
        CENTER_ID,
        1,
        clock.clone(),
    )?;
    let mut authority = DirectoryAuthority::new(witness)?;
    let writer = authority.acquire()?;
    let mut primary =
        init_primary(&mut authority, &PathBuf::from(&dir).join("primary.redb"), &writer)?;

    let acct1 = build_account_fixture(61, true, WALL)?;
    let acct2 = build_account_fixture(81, true, WALL)?;
    claim_active_name(&mut authority, &mut primary, &writer, &acct1, "alice_interleave", 91, WALL)?;
    claim_active_name(&mut authority, &mut primary, &writer, &acct2, "bob_longer_hold", 92, WALL)?;

    authority.set_delete_hold_seconds(200)?;
    let auth2 = sign_account_delete_authorization(
        AccountDeleteAuthoritySigner::SelfSigning(&acct2.self_signing),
        &acct2.primary_branch,
        AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_delete_bob_interleave".into(),
            account_anchor: acct2.reporter.root.clone(),
            anchor_version: 2,
            home_node_id: HOME_NODE.into(),
            home_node_public_key: acct2.home_node_key_b64.clone(),
            issuer_device_ref: DeviceRef {
                account_anchor: acct2.reporter.root.clone(),
                device_id: "mobile_primary".into(),
                device_epoch: 1,
            },
            device_set_epoch: acct2.publication.record.body.device_set_epoch,
            custody_record_hash: object_hash(&acct2.publication.record)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: WALL,
            expires_at: WALL + 300,
        },
        Publication { record: acct2.publication.record.clone(), compacted_ids: None },
        WALL,
    )?;
    authority.delete_account(&writer, &acct2.reporter, &auth2, WALL)?;
    sync_primary(&mut authority, &mut primary, &writer)?;

    authority.set_delete_hold_seconds(120)?;
    let auth1 = sign_account_delete_authorization(
        AccountDeleteAuthoritySigner::SelfSigning(&acct1.self_signing),
        &acct1.primary_branch,
        AccountDeleteAuthorizationBodyV1 {
            operation_id: "op_delete_alice_interleave".into(),
            account_anchor: acct1.reporter.root.clone(),
            anchor_version: 2,
            home_node_id: HOME_NODE.into(),
            home_node_public_key: acct1.home_node_key_b64.clone(),
            issuer_device_ref: DeviceRef {
                account_anchor: acct1.reporter.root.clone(),
                device_id: "mobile_primary".into(),
                device_epoch: 1,
            },
            device_set_epoch: acct1.publication.record.body.device_set_epoch,
            custody_record_hash: object_hash(&acct1.publication.record)?,
            authority_kind: AccountDeleteAuthorityKind::SelfSigning,
            release_username: true,
            retire_owned_agents: true,
            issued_at: WALL,
            expires_at: WALL + 300,
        },
        Publication { record: acct1.publication.record.clone(), compacted_ids: None },
        WALL,
    )?;
    authority.delete_account(&writer, &acct1.reporter, &auth1, WALL)?;
    sync_primary(&mut authority, &mut primary, &writer)?;
    assert_eq!(
        primary.counts()?,
        DirectoryCounts { active_names: 0, held_names: 2, root_slots: 2, deleted_tombstones: 2 }
    );

    // Advance past acct1's 120s hold (to WALL + 125) while acct2's 200s hold remains active.
    for _ in 0..25 {
        clock.advance(5);
        authority.renew(&writer)?;
    }
    // Single cleanup_next drains DueKey::HomeHoldCredit ('h' < 'k') while HoldRow + DueKey::Hold
    // for alice_interleave remain in IMAGE.
    assert!(authority.cleanup_next(&writer)?);
    sync_primary(&mut authority, &mut primary, &writer)?;

    // Interleave a public Reserve + Commit re-claiming alice_interleave before cleanup_next #2.
    let acct3 = build_account_fixture(101, true, WALL + 125)?;
    claim_active_name(
        &mut authority,
        &mut primary,
        &writer,
        &acct3,
        "alice_interleave",
        93,
        WALL + 125,
    )?;
    assert_eq!(
        primary.counts()?,
        DirectoryCounts { active_names: 1, held_names: 1, root_slots: 3, deleted_tombstones: 2 }
    );

    // Advance past acct2's 200s hold (to WALL + 225) and verify cleanup_next drains cleanly
    // without HomeHoldCredit counter underflow.
    for _ in 0..20 {
        clock.advance(5);
        authority.renew(&writer)?;
    }
    let mut drained = 0;
    while authority.cleanup_next(&writer)? {
        sync_primary(&mut authority, &mut primary, &writer)?;
        drained += 1;
        assert!(drained <= 12, "bounded due items");
    }
    assert!(drained >= 2);
    assert_eq!(
        primary.counts()?,
        DirectoryCounts { active_names: 1, held_names: 0, root_slots: 3, deleted_tombstones: 2 }
    );
    Ok(())
}
