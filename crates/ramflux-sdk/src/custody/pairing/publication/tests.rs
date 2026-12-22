// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Named P09 publication tests. Real `AccountDb`, real authority files, real node persist.
use super::{
    HeadKind, HeadWrite, NodeHeadPersist, PublishedHead, acknowledge_as_responder, publish_head,
};
use crate::SdkError;
use crate::client::native_test_support::Fixture;
use crate::custody::load_account;
use ramflux_crypto::custody::SelfSigningKey;
use ramflux_node_core::{CustodyPublication, RouterCore, RouterRedbStore};
use ramflux_protocol::custody::{Device, DeviceRef, Envelope, Publication, object_hash};
use ramflux_protocol::encode_base64url;
use ramflux_storage::{AccountDb, HeadRow};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct RouterPersist {
    router: RouterCore,
    store: RouterRedbStore,
}

impl RouterPersist {
    fn open(dir: &Path) -> TestResult<Arc<Self>> {
        let path = dir.join("router.redb");
        let store = RouterRedbStore::open_without_wal(&path)?;
        let router = RouterCore::new();
        store.bootstrap_router(&router)?;
        Ok(Arc::new(Self { router, store }))
    }
}

impl NodeHeadPersist for RouterPersist {
    fn persist_head(&self, publication: &Publication, now: u64) -> Result<String, SdkError> {
        let body = CustodyPublication {
            record: publication.record.clone(),
            compacted_ids: publication.compacted_ids.clone(),
        };
        let published = self
            .router
            .publish_custody_record(&body, now, &self.store)
            .map_err(|error| SdkError::LocalBus(error.to_string()))?;
        object_hash(&published).map_err(SdkError::from)
    }
}

impl NodeHeadPersist for Arc<RouterPersist> {
    fn persist_head(&self, publication: &Publication, now: u64) -> Result<String, SdkError> {
        self.as_ref().persist_head(publication, now)
    }
}

struct LossyPersist {
    inner: Arc<RouterPersist>,
    fail_once: AtomicBool,
}

#[tokio::test]
async fn pairing_async_submission_retains_exact_head_before_network_and_on_retry() -> TestResult {
    let harness = Harness::open("async-head-submission").await?;
    let now = Harness::now()?;
    enroll_sibling(&harness, now)?;
    let before = object_hash(harness.account(now)?.record())?;
    let write = revoke_write(&harness, "sibling", now + 1)?;
    let prepared = super::prepare_head_submission(
        &harness.db,
        harness.root(),
        harness.fixture.vault.as_ref(),
        &write,
    )?;
    let durable = held_head(&harness)?;
    assert_eq!(durable.state, "submitted", "cancellation cannot precede the submit fence");
    assert_eq!(durable.candidate_hash, object_hash(&prepared.record)?);
    assert_eq!(object_hash(harness.account(now + 1)?.record())?, before);
    let node_before = harness
        .persist
        .router
        .custody_record(&prepared.record.body.account_anchor, now + 1)?
        .ok_or("node record")?;
    assert_eq!(object_hash(&node_before.record)?, before, "preparation is not publication");
    assert!(harness.db.try_lock().is_ok(), "no DB lock crosses the native send");
    let lock = crate::custody::pairing::activate::authority_lock(harness.root(), &harness.id)?;
    drop(lock);
    // The asynchronous frontend may disappear here. Re-entry uses exactly the submitted row.
    let retry = super::prepare_head_submission(
        &harness.db,
        harness.root(),
        harness.fixture.vault.as_ref(),
        &write,
    )?;
    assert_eq!(object_hash(&retry.record)?, durable.candidate_hash);
    assert_busy(&harness, &profile_write(&harness, "Cannot replace submitted revoke", now + 1)?)?;
    let acknowledged = publish_head(
        &harness.db,
        harness.root(),
        harness.fixture.vault.as_ref(),
        &write,
        harness.persist.as_ref(),
    )?;
    assert_eq!(acknowledged.record_hash, durable.candidate_hash);
    assert!(harness.db.lock().map_err(|_| "db")?.pairing_head()?.is_none());
    let node_after = harness
        .persist
        .router
        .custody_record(&prepared.record.body.account_anchor, now + 1)?
        .ok_or("published record")?;
    assert_eq!(object_hash(&node_after.record)?, durable.candidate_hash);
    assert_eq!(
        node_after
            .record
            .body
            .devices
            .iter()
            .find(|d| d.device_id == "sibling")
            .ok_or("sibling")?
            .status,
        ramflux_protocol::DeviceSetStatus::Revoked
    );
    Ok(())
}

#[tokio::test]
async fn pairing_head_update_is_durable_before_network_and_reconciles_same_hash() -> TestResult {
    struct InspectingPersist<'a> {
        db: &'a Mutex<AccountDb>,
        root: &'a Path,
        account_id: &'a str,
        inner: &'a RouterPersist,
        lose_reply: AtomicBool,
    }
    impl NodeHeadPersist for InspectingPersist<'_> {
        fn persist_head(&self, publication: &Publication, now: u64) -> Result<String, SdkError> {
            let head = self
                .db
                .lock()
                .map_err(|_| SdkError::PairingCode("Busy"))?
                .pairing_head()?
                .ok_or(SdkError::PairingField("state"))?;
            assert_eq!(head.kind, "head_update");
            assert_eq!(head.state, "submitted");
            assert_eq!(head.candidate_hash, object_hash(&publication.record)?);
            // This is the real production callback: no authority lock may span network work.
            let lock =
                crate::custody::pairing::activate::authority_lock(self.root, self.account_id)?;
            drop(lock);
            let hash = self.inner.persist_head(publication, now)?;
            if self.lose_reply.swap(false, Ordering::SeqCst) {
                return Err(SdkError::PairingCode("PublicationPending"));
            }
            Ok(hash)
        }
    }
    let harness = Harness::open("head-update-fence").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    let write = profile_write(&harness, "Journaled profile", now + 1)?;
    let persist = InspectingPersist {
        db: &harness.db,
        root: harness.root(),
        account_id: &harness.id,
        inner: harness.persist.as_ref(),
        lose_reply: AtomicBool::new(true),
    };
    assert!(matches!(
        publish_head(&harness.db, harness.root(), harness.fixture.vault.as_ref(), &write, &persist),
        Err(SdkError::PairingCode("PublicationPending"))
    ));
    let uncertain = held_head(&harness)?;
    let other = profile_write(&harness, "Cannot bypass uncertain head", now + 1)?;
    assert_busy(&harness, &other)?;
    let published = publish_head(
        &harness.db,
        harness.root(),
        harness.fixture.vault.as_ref(),
        &write,
        &persist,
    )?;
    assert_eq!(published.record_hash, uncertain.candidate_hash);
    assert_eq!(harness.account(now + 1)?.record().body.profile.display_name, "Journaled profile");
    assert!(harness.db.lock().map_err(|_| "db")?.pairing_head()?.is_none());
    Ok(())
}

impl NodeHeadPersist for LossyPersist {
    fn persist_head(&self, publication: &Publication, now: u64) -> Result<String, SdkError> {
        let hash = self.inner.persist_head(publication, now)?;
        if self.fail_once.swap(false, Ordering::SeqCst) {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        Ok(hash)
    }
}

struct Harness {
    id: String,
    db: Mutex<AccountDb>,
    fixture: Fixture,
    persist: Arc<RouterPersist>,
    _router_root: tempfile::TempDir,
}

impl Harness {
    async fn open(id: &str) -> TestResult<Self> {
        let mut fixture = Fixture::new(id).await?;
        let db = Mutex::new(
            fixture.client.active_account_db.take().ok_or("test: selected native writer")?,
        );
        let router_root = tempfile::tempdir()?;
        let persist = RouterPersist::open(router_root.path())?;
        Ok(Self { id: id.into(), fixture, db, persist, _router_root: router_root })
    }

    fn root(&self) -> &Path {
        &self.fixture.root.0
    }

    fn now() -> TestResult<u64> {
        Ok(crate::custody::network_now()?)
    }

    fn account(&self, now: u64) -> TestResult<crate::custody::BornAccount> {
        Ok(load_account(self.root(), &self.id, now)?)
    }

    fn primary(&self, now: u64) -> TestResult<SelfSigningKey> {
        let account = self.account(now)?;
        Ok(self.fixture.vault.primary_for_public_key(
            &account.record().body.master_certificate.body.self_signing_public_key,
        )?)
    }

    fn publisher(&self, now: u64) -> TestResult<DeviceRef> {
        Ok(self.account(now)?.record().body.master_certificate.body.primary_device_ref.clone())
    }

    fn vault_refs(&self, now: u64) -> TestResult<(String, String)> {
        let account = self.account(now)?;
        Ok((account.branch_vault_ref().to_owned(), account.primary_vault_ref().to_owned()))
    }
}

fn b32() -> TestResult<String> {
    Ok(encode_base64url(ramflux_crypto::random_32()?))
}

fn certify(
    harness: &Harness,
    device_id: &str,
    now: u64,
) -> TestResult<(
    DeviceRef,
    Envelope<ramflux_protocol::custody::BranchCertificate>,
    ramflux_protocol::custody::SignedLayerDeclaration,
)> {
    let account = harness.account(now)?;
    let primary = harness.primary(now)?;
    let branch = ramflux_crypto::create_custody_device_branch(
        &account.record().body.principal_id,
        device_id,
        1,
        ramflux_crypto::random_32()?,
    );
    let agreement = ramflux_crypto::X25519KeyPair::from_seed(ramflux_crypto::random_32()?);
    let mut certificate = account
        .record()
        .body
        .devices
        .iter()
        .find_map(|device| device.branch_certificate.as_ref().map(|envelope| envelope.body.clone()))
        .ok_or("certificate")?;
    certificate.device_id = device_id.into();
    certificate.device_epoch = 1;
    certificate.capabilities = ramflux_protocol::custody::LINKED_SECONDARY_BRANCH_CAPABILITIES
        .into_iter()
        .map(str::to_owned)
        .collect();
    certificate.branch_signing_public_key = branch.hybrid_public_key()?;
    certificate.agreement_identity_public_key = encode_base64url(agreement.public);
    certificate.cert_id = encode_base64url(ramflux_crypto::random_32()?);
    let message_layer = ramflux_crypto::custody::sign_enrollment_layer(&branch, &certificate)?;
    let certified = primary.certify_branch(certificate)?;
    let reference = DeviceRef {
        account_anchor: account.record().body.account_anchor.clone(),
        device_id: device_id.into(),
        device_epoch: 1,
    };
    Ok((reference, certified, message_layer))
}

fn enroll_write(
    harness: &Harness,
    device_id: &str,
    now: u64,
) -> TestResult<(HeadWrite, DeviceRef)> {
    let publisher = harness.publisher(now)?;
    let (recipient, certificate, message_layer) = certify(harness, device_id, now)?;
    let (branch_vault_ref, primary_vault_ref) = harness.vault_refs(now)?;
    Ok((
        HeadWrite {
            account_id: harness.id.clone(),
            operation_id: b32()?,
            invitation_id: Some(b32()?),
            generation: 1,
            issuer_seq: 1,
            local_seq: 1,
            kind: HeadKind::Enroll,
            publisher_ref: publisher.clone(),
            local_ref: publisher,
            recipient_ref: Some(recipient.clone()),
            revoked_id: None,
            certificate: Some(certificate),
            message_layer: Some(message_layer),
            display_name: None,
            now,
            branch_vault_ref,
            data_vault_ref: "data".into(),
            primary_vault_ref: Some(primary_vault_ref),
        },
        recipient,
    ))
}

fn profile_write(harness: &Harness, name: &str, now: u64) -> TestResult<HeadWrite> {
    let publisher = harness.publisher(now)?;
    let (branch_vault_ref, primary_vault_ref) = harness.vault_refs(now)?;
    Ok(HeadWrite {
        account_id: harness.id.clone(),
        operation_id: b32()?,
        invitation_id: None,
        generation: 1,
        issuer_seq: 1,
        local_seq: 1,
        kind: HeadKind::Profile,
        publisher_ref: publisher.clone(),
        local_ref: publisher,
        recipient_ref: None,
        revoked_id: None,
        certificate: None,
        message_layer: None,
        display_name: Some(name.into()),
        now,
        branch_vault_ref,
        data_vault_ref: "data".into(),
        primary_vault_ref: Some(primary_vault_ref),
    })
}

fn revoke_write(harness: &Harness, device_id: &str, now: u64) -> TestResult<HeadWrite> {
    let publisher = harness.publisher(now)?;
    let (branch_vault_ref, primary_vault_ref) = harness.vault_refs(now)?;
    Ok(HeadWrite {
        account_id: harness.id.clone(),
        operation_id: b32()?,
        invitation_id: None,
        generation: 1,
        issuer_seq: 1,
        local_seq: 1,
        kind: HeadKind::Revoke,
        publisher_ref: publisher.clone(),
        local_ref: publisher,
        recipient_ref: None,
        revoked_id: Some(device_id.into()),
        certificate: None,
        message_layer: None,
        display_name: None,
        now,
        branch_vault_ref,
        data_vault_ref: "data".into(),
        primary_vault_ref: Some(primary_vault_ref),
    })
}

fn persist_current(harness: &Harness, now: u64) -> TestResult<String> {
    let account = harness.account(now)?;
    let publication = Publication { record: account.record().clone(), compacted_ids: None };
    Ok(harness.persist.persist_head(&publication, now)?)
}

fn enroll_sibling(harness: &Harness, now: u64) -> TestResult<Vec<Device>> {
    let account = harness.account(now)?;
    let primary = harness.primary(now)?;
    let (_ref, certificate, message_layer) = certify(harness, "sibling", now)?;
    let record = primary.enroll_device(account.verified(), certificate, message_layer, now)?;
    let authority = ramflux_protocol::custody::CustodyAuthority {
        publication: Publication { record: record.clone(), compacted_ids: None },
        custodian_publication: None,
    };
    crate::custody::accept_publication(harness.root(), &harness.id, &authority, now)?;
    persist_current(harness, now)?;
    Ok(load_account(harness.root(), &harness.id, now)?.record().body.devices.clone())
}

#[tokio::test]
async fn pairing_enroll_preserves_every_existing_device() -> TestResult {
    let harness = Harness::open("p09enroll").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    let before = enroll_sibling(&harness, now)?;
    let (mut write, recipient) = enroll_write(&harness, "joined", now.saturating_add(1))?;
    let lossy =
        LossyPersist { inner: Arc::clone(&harness.persist), fail_once: AtomicBool::new(true) };
    match publish_head(&harness.db, harness.root(), harness.fixture.vault.as_ref(), &write, &lossy)
    {
        Err(SdkError::PairingCode("PublicationPending")) => {}
        other => return Err(format!("expected response loss, got {other:?}").into()),
    }
    write.now = now.saturating_add(2);
    let published =
        publish_head(&harness.db, harness.root(), harness.fixture.vault.as_ref(), &write, &lossy)?;
    assert_eq!(published.record_hash, object_hash(&published.record)?);
    let after = harness.account(write.now)?.record().body.devices.clone();
    preserve_existing(&before, &after, &recipient.device_id)?;
    assert_eq!(published.record.body.devices, after);
    assert!(harness.db.lock().map_err(|_| "db")?.pairing_head()?.is_none());
    Ok(())
}

fn preserve_existing(before: &[Device], after: &[Device], extra: &str) -> TestResult {
    for old in before {
        let found = after.iter().find(|device| device.device_id == old.device_id).ok_or("kept")?;
        if found != old {
            return Err(format!("device {} mutated", old.device_id).into());
        }
    }
    if !after.iter().any(|device| device.device_id == extra) {
        return Err("enrolled device missing".into());
    }
    Ok(())
}

#[tokio::test]
async fn pairing_concurrent_head_writers_do_not_fork() -> TestResult {
    let harness = Harness::open("p09race").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    enroll_sibling(&harness, now)?;
    let base = harness.account(now)?.record().clone();
    let enroll = enroll_write(&harness, "third", now.saturating_add(1))?;
    let profile = profile_write(&harness, "Renamed Human", now.saturating_add(1))?;
    let revoke = revoke_write(&harness, "sibling", now.saturating_add(1))?;
    let published = race_three(&harness, enroll.0, profile, revoke)?;
    assert_linear_chain(&base, &published)?;
    Ok(())
}

fn race_three(
    harness: &Harness,
    enroll: HeadWrite,
    profile: HeadWrite,
    revoke: HeadWrite,
) -> TestResult<Vec<PublishedHead>> {
    let db = &harness.db;
    let root = harness.root();
    let vault = &harness.fixture.vault;
    let persist = &harness.persist;
    let results = Mutex::new(Vec::new());
    let errors = Mutex::new(Vec::new());
    let results_ref = &results;
    let errors_ref = &errors;
    std::thread::scope(|scope| {
        for write in [enroll, profile, revoke] {
            scope.spawn(move || {
                match publish_head(db, root, vault.as_ref(), &write, persist.as_ref()) {
                    Ok(published) => {
                        if let Ok(mut held) = results_ref.lock() {
                            held.push(published);
                        }
                    }
                    Err(error) => {
                        if let Ok(mut held) = errors_ref.lock() {
                            held.push(error.to_string());
                        }
                    }
                }
            });
        }
    });
    let failures = errors.lock().map_err(|_| "errors")?;
    if !failures.is_empty() {
        return Err(format!("writer failures {failures:?}").into());
    }
    let mut published = results.lock().map_err(|_| "results")?.clone();
    if published.len() != 3 {
        return Err(format!("writers {}", published.len()).into());
    }
    published.sort_by_key(|head| head.epoch);
    Ok(published)
}

fn assert_linear_chain(
    base: &Envelope<ramflux_protocol::custody::DeviceSet>,
    heads: &[PublishedHead],
) -> TestResult {
    let mut previous = object_hash(base)?;
    let mut epoch = base.body.device_set_epoch;
    let mut seen = Vec::new();
    for head in heads {
        if seen.contains(&head.epoch) {
            return Err(format!("forked epoch {}", head.epoch).into());
        }
        seen.push(head.epoch);
        if head.epoch <= epoch {
            return Err(format!("epoch {} after {epoch}", head.epoch).into());
        }
        if head.record.body.previous_record_hash.as_deref() != Some(previous.as_str()) {
            return Err("previous_record_hash chain broken".into());
        }
        if object_hash(&head.record)? != head.record_hash {
            return Err("Published hash mismatch".into());
        }
        previous = head.record_hash.clone();
        epoch = head.epoch;
    }
    Ok(())
}

#[tokio::test]
async fn pairing_publisher_cannot_skip_submitted() -> TestResult {
    let harness = Harness::open("p09skip").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    let (write, _) = enroll_write(&harness, "skip", now.saturating_add(1))?;
    seed_prepared(&harness, &write)?;
    let publisher = write.publisher_ref.clone();
    match acknowledge_as_responder(&harness.db, &publisher) {
        Err(SdkError::PairingField("submitted_required")) => Ok(()),
        other => Err(format!("publisher skip submitted: {other:?}").into()),
    }
}

#[tokio::test]
async fn pairing_responder_skips_submitted() -> TestResult {
    let harness = Harness::open("p09resp").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    let (write, recipient) = enroll_write(&harness, "resp", now.saturating_add(1))?;
    seed_prepared(&harness, &write)?;
    acknowledge_as_responder(&harness.db, &recipient)?;
    let head = harness.db.lock().map_err(|_| "db")?.pairing_head()?.ok_or("head")?;
    assert_eq!(head.state, "acknowledged");
    Ok(())
}

#[tokio::test]
async fn pairing_terminal_transition_deletes_head() -> TestResult {
    let harness = Harness::open("p09term").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    enroll_sibling(&harness, now)?;
    let (write, _) = enroll_write(&harness, "term", now.saturating_add(1))?;
    let published = publish_head(
        &harness.db,
        harness.root(),
        harness.fixture.vault.as_ref(),
        &write,
        harness.persist.as_ref(),
    )?;
    assert_eq!(published.record_hash.len(), 43);
    let db = harness.db.lock().map_err(|_| "db")?;
    if db.pairing_head()?.is_some() {
        return Err("head survived terminal".into());
    }
    let terminals = db.pairing_terminal_rows()?;
    if terminals.len() != 1 || terminals[0].outcome != "completed" {
        return Err(format!("terminal {terminals:?}").into());
    }
    Ok(())
}

#[tokio::test]
async fn pairing_publish_refuses_foreign_pending_head() -> TestResult {
    let harness = Harness::open("p09fence").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    enroll_sibling(&harness, now)?;
    let (seed, _) = enroll_write(&harness, "held", now.saturating_add(1))?;
    seed_prepared(&harness, &seed)?;
    let before_head = held_head(&harness)?;
    let before_record = harness.account(now)?.record().clone();
    let profile = profile_write(&harness, "Renamed Human", now.saturating_add(1))?;
    let revoke = revoke_write(&harness, "sibling", now.saturating_add(1))?;
    let (enroll, _) = enroll_write(&harness, "other", now.saturating_add(1))?;
    assert_busy(&harness, &profile)?;
    assert_busy(&harness, &revoke)?;
    assert_busy(&harness, &enroll)?;
    assert_eq!(held_head(&harness)?, before_head);
    assert_eq!(harness.account(now)?.record(), &before_record);
    Ok(())
}

#[tokio::test]
async fn pairing_non_primary_cannot_submit_stored_head() -> TestResult {
    let harness = Harness::open("p09stored").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    let (mut write, recipient) = enroll_write(&harness, "stolen", now.saturating_add(1))?;
    seed_prepared(&harness, &write)?;
    write.publisher_ref = recipient.clone();
    write.local_ref = recipient;
    match publish_head(
        &harness.db,
        harness.root(),
        harness.fixture.vault.as_ref(),
        &write,
        harness.persist.as_ref(),
    ) {
        Err(SdkError::PairingCode("PrimaryRequired")) => Ok(()),
        other => Err(format!("non-primary submit: {other:?}").into()),
    }
}

#[tokio::test]
async fn pairing_non_primary_cannot_resume_submitted_head_before_persist() -> TestResult {
    struct CountPersist(std::sync::atomic::AtomicUsize);
    impl NodeHeadPersist for CountPersist {
        fn persist_head(&self, _: &Publication, _: u64) -> Result<String, SdkError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(SdkError::PairingCode("PublicationPending"))
        }
    }
    let harness = Harness::open("p18submitted").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    let (mut write, recipient) = enroll_write(&harness, "stolen-submitted", now + 1)?;
    seed_prepared(&harness, &write)?;
    let mut head = held_head(&harness)?;
    head.state = "submitted".into();
    harness.db.lock().map_err(|_| "db")?.put_pairing_head(&head)?;
    write.publisher_ref = recipient.clone();
    write.local_ref = recipient;
    let persist = CountPersist(std::sync::atomic::AtomicUsize::new(0));
    assert!(matches!(
        publish_head(&harness.db, harness.root(), harness.fixture.vault.as_ref(), &write, &persist),
        Err(SdkError::PairingCode("PrimaryRequired"))
    ));
    assert_eq!(persist.0.load(Ordering::SeqCst), 0);
    assert_eq!(held_head(&harness)?, head);
    Ok(())
}

#[tokio::test]
async fn pairing_resume_refuses_kind_mismatch() -> TestResult {
    let harness = Harness::open("p09kind").await?;
    let now = Harness::now()?;
    persist_current(&harness, now)?;
    let (seed, _) = enroll_write(&harness, "kind", now.saturating_add(1))?;
    seed_prepared(&harness, &seed)?;
    let mut profile = profile_write(&harness, "Renamed Human", now.saturating_add(1))?;
    profile.operation_id = seed.operation_id.clone();
    profile.invitation_id = seed.invitation_id.clone();
    // A foreign writer kind must be rejected before touching primary credentials.
    let reference = harness.account(now)?.primary_vault_ref().to_owned();
    crate::custody::PrimaryVault::delete(harness.fixture.vault.as_ref(), &reference)?;
    assert_busy(&harness, &profile)?;
    Ok(())
}

fn held_head(harness: &Harness) -> TestResult<HeadRow> {
    Ok(harness.db.lock().map_err(|_| "db")?.pairing_head()?.ok_or("head")?)
}

fn assert_busy(harness: &Harness, write: &HeadWrite) -> TestResult {
    match publish_head(
        &harness.db,
        harness.root(),
        harness.fixture.vault.as_ref(),
        write,
        harness.persist.as_ref(),
    ) {
        Err(SdkError::PairingCode("Busy")) => Ok(()),
        other => Err(format!("expected Busy, got {other:?}").into()),
    }
}

fn seed_prepared(harness: &Harness, write: &HeadWrite) -> TestResult {
    let account = harness.account(write.now)?;
    let primary = harness.primary(write.now)?;
    let certificate = write.certificate.clone().ok_or("certificate")?;
    let message_layer = write.message_layer.clone().ok_or("message layer")?;
    let record =
        primary.enroll_device(account.verified(), certificate, message_layer, write.now)?;
    let publication = Publication { record: record.clone(), compacted_ids: None };
    let row = HeadRow {
        account_id: write.account_id.clone(),
        operation_id: write.operation_id.clone(),
        invitation_id: write.invitation_id.clone(),
        generation: write.generation,
        kind: "enroll".into(),
        base_record_hash: object_hash(account.record())?,
        base_epoch: account.record().body.device_set_epoch,
        publisher_ref: ramflux_protocol::canonical_json_bytes(&write.publisher_ref)?,
        candidate: ramflux_protocol::canonical_json_bytes(&publication)?,
        candidate_hash: object_hash(&record)?,
        state: "prepared".into(),
        ack: None,
        recipient_ref: Some(ramflux_protocol::canonical_json_bytes(
            write.recipient_ref.as_ref().ok_or("recipient")?,
        )?),
        revoked_ref: None,
        created_at: write.now,
    };
    harness.db.lock().map_err(|_| "db")?.put_pairing_head(&row)?;
    Ok(())
}

#[test]
fn pairing_head_fence_blocks_foreign_operation() {
    assert!(crate::custody::pending_head_fence_blocks(Some("op-a"), "op-b"));
    assert!(!crate::custody::pending_head_fence_blocks(Some("op-a"), "op-a"));
    assert!(!crate::custody::pending_head_fence_blocks(None, "op-a"));
}

#[tokio::test]
async fn pairing_prepare_head_submission_refuses_ninth_active_device() -> TestResult {
    let harness = Harness::open("p09cap8").await?;
    let mut now = Harness::now()?;
    persist_current(&harness, now)?;
    while harness
        .account(now)?
        .record()
        .body
        .devices
        .iter()
        .filter(|d| d.status == ramflux_protocol::DeviceSetStatus::Active)
        .count()
        < ramflux_protocol::custody::MAX_ACTIVE_DEVICES
    {
        now = now.saturating_add(1);
        let name = format!("sibling-{now}");
        let account = harness.account(now)?;
        let primary = harness.primary(now)?;
        let (_ref, certificate, message_layer) = certify(&harness, &name, now)?;
        let record = primary.enroll_device(account.verified(), certificate, message_layer, now)?;
        let authority = ramflux_protocol::custody::CustodyAuthority {
            publication: Publication { record, compacted_ids: None },
            custodian_publication: None,
        };
        crate::custody::accept_publication(harness.root(), &harness.id, &authority, now)?;
        persist_current(&harness, now)?;
    }
    let (write, _) = enroll_write(&harness, "ninth-device", now.saturating_add(1))?;
    let refused = super::prepare_head_submission(
        &harness.db,
        harness.root(),
        harness.fixture.vault.as_ref(),
        &write,
    );
    assert!(
        matches!(refused, Err(SdkError::PairingCode("DeviceLimitReached"))),
        "expected DeviceLimitReached at 8 active devices, got {refused:?}"
    );
    assert!(
        harness.db.lock().map_err(|_| "db")?.pairing_head()?.is_none(),
        "refused ninth-device enrollment must not commit a durable pairing head"
    );
    Ok(())
}
