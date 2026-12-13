// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
use super::super::{
    cleanup::observer,
    durability::recording::{Op, RecordingOps},
    test_proc::{in_child, run_in_child},
};
use super::*;
use std::{os::unix::fs::PermissionsExt, path::Path};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const BODY: &str = "custody::vault::linux::primary::tests::";

// Every test below takes the realm lock in its own process (`run_in_child`): a fork by another
// test thread must never be able to inherit a held flock description (P03 fork-window race).
#[test]
fn linux_vault_owned_buffers_clear_on_all_exits() -> TestResult {
    run_in_child(&format!("{BODY}owned_buffers_body"))
}
#[test]
fn linux_vault_primary_delete_reconciles_absence_durably() -> TestResult {
    run_in_child(&format!("{BODY}delete_reconcile_body"))
}
#[derive(Clone, Copy, Debug)]
enum Want {
    Corrupt,
    Unit,
    Random,
}
fn matches_want(error: &SdkError, want: Want) -> bool {
    match want {
        Want::Corrupt => matches!(error, SdkError::CustodyVault(CustodyVaultReason::Corrupt)),
        Want::Unit => matches!(error, SdkError::CustodyVaultUnavailable),
        Want::Random => matches!(error, SdkError::CustodyRandomUnavailable),
    }
}
/// Independent literal table: (variant, wanted at Insert, Read, `HandleOpen`). A new codec variant
/// breaks `variant_index` (exhaustive) and the count assertion, forcing a row here.
#[test]
fn linux_vault_codec_reasons_cover_every_context() {
    use Want::{Corrupt, Random, Unit};
    use codec::Error as E;
    const TABLE: [(E, Want, Want, Want); 12] = [
        (E::RecordSize, Unit, Corrupt, Unit),
        (E::Magic, Unit, Corrupt, Unit),
        (E::Version, Unit, Corrupt, Unit),
        (E::Realm, Unit, Corrupt, Unit),
        (E::Kind, Unit, Corrupt, Unit),
        (E::Combination, Unit, Corrupt, Unit),
        (E::Generation, Unit, Corrupt, Unit),
        (E::Length, Unit, Corrupt, Unit),
        (E::Account, Unit, Corrupt, Unit),
        (E::Reference, Unit, Corrupt, Unit),
        (E::Authentication, Unit, Corrupt, Unit),
        (E::Random, Random, Random, Random),
    ];
    fn variant_index(error: E) -> usize {
        match error {
            E::RecordSize => 0,
            E::Magic => 1,
            E::Version => 2,
            E::Realm => 3,
            E::Kind => 4,
            E::Combination => 5,
            E::Generation => 6,
            E::Length => 7,
            E::Account => 8,
            E::Reference => 9,
            E::Authentication => 10,
            E::Random => 11,
        }
    }
    assert_eq!(TABLE.len(), 12, "codec::Error has 12 variants");
    let mut seen = [false; 12];
    for (error, insert, read, open) in TABLE {
        seen[variant_index(error)] = true;
        for (context, want) in [
            (CodecContext::Insert, insert),
            (CodecContext::Read, read),
            (CodecContext::HandleOpen, open),
        ] {
            let got = codec_error(context, error);
            assert!(matches_want(&got, want), "{error:?} in {context:?}: {got:?}, want {want:?}");
        }
        // Record(v) delegates to the Read column.
        let record = files_error(files::Error::Record(error));
        assert!(matches_want(&record, read), "Record({error:?}): {record:?}, want {read:?}");
    }
    assert!(seen.iter().all(|s| *s), "every codec variant has a row");
}
#[test]
fn linux_vault_insert_randomness_failure_is_random_unavailable() -> TestResult {
    run_in_child(&format!("{BODY}insert_random_body"))
}
#[test]
fn linux_vault_flipped_tag_reads_as_corrupt() -> TestResult {
    run_in_child(&format!("{BODY}flipped_tag_body"))
}
/// Every internal source maps to its own bounded reason; each row is isolated.
#[test]
fn linux_vault_errors_map_to_bounded_reasons() {
    use super::super::init::LinuxVaultInitError as I;
    use files::Error as F;
    use rustix::io::Errno;
    fn reason_of(error: &SdkError) -> Option<CustodyVaultReason> {
        match error {
            SdkError::CustodyVault(reason) => Some(*reason),
            _ => None,
        }
    }
    fn init(error: I) -> Option<CustodyVaultReason> {
        reason_of(&init_error(error))
    }
    fn file(error: F) -> Option<CustodyVaultReason> {
        reason_of(&files_error(error))
    }
    use CustodyVaultReason as R;
    assert_eq!(init(I::Missing), Some(R::Missing), "init Missing");
    assert_eq!(file(F::Missing), Some(R::Missing), "files Missing");
    assert_eq!(init(I::Pending), Some(R::InitPending), "init Pending");
    assert_eq!(init(I::Corrupt), Some(R::Corrupt), "init Corrupt");
    assert_eq!(init(I::Length), Some(R::Corrupt), "init Length");
    assert_eq!(init(I::Realm), Some(R::Corrupt), "init Realm");
    assert_eq!(file(F::Generation), Some(R::Corrupt), "files Generation");
    assert_eq!(file(F::Record(codec::Error::Authentication)), Some(R::Corrupt), "files Record");
    #[cfg(test)]
    assert!(
        matches!(files_error(F::Replacement), SdkError::CustodyVaultUnavailable),
        "Replacement"
    );
    assert_eq!(init(I::Metadata), Some(R::Permission), "init Metadata");
    assert_eq!(file(F::Path), Some(R::Permission), "files Path");
    assert_eq!(file(F::Metadata), Some(R::Permission), "files Metadata");
    assert_eq!(init(I::from(Errno::ACCESS)), Some(R::Permission), "init EACCES");
    assert_eq!(init(I::from(Errno::PERM)), Some(R::Permission), "init EPERM");
    assert_eq!(file(F::from(Errno::ACCESS)), Some(R::Permission), "files EACCES");
    assert_eq!(file(F::from(Errno::PERM)), Some(R::Permission), "files EPERM");
    assert_eq!(init(I::Provider), Some(R::Locked), "init Provider");
    assert_eq!(init(I::Timeout), Some(R::Locked), "init Timeout");
    assert_eq!(init(I::Busy), Some(R::Busy), "init Busy");
    assert_eq!(file(F::Busy), Some(R::Busy), "files Busy");
    assert_eq!(init(I::Mode), Some(R::ModeMismatch), "init Mode");
    // Unchanged unit variant and the existing randomness error.
    assert!(matches!(init_error(I::Io), SdkError::CustodyVaultUnavailable), "init Io");
    assert!(
        matches!(init_error(I::Cancelled), SdkError::CustodyVaultUnavailable),
        "init Cancelled"
    );
    assert!(matches!(files_error(F::Io), SdkError::CustodyVaultUnavailable), "files Io");
    assert!(matches!(files_error(F::Exists), SdkError::CustodyVaultUnavailable), "files Exists");
    assert!(matches!(files_error(F::Full), SdkError::CustodyVaultUnavailable), "files Full");
    assert!(matches!(init_error(I::Random), SdkError::CustodyRandomUnavailable), "init Random");
}
#[test]
fn linux_vault_primary_open_builds_stores_in_a_slot_owning_worker() -> TestResult {
    run_in_child(&format!("{BODY}open_worker_body"))
}

fn provider_in(
    root: &Path,
    reference: &str,
) -> Result<LinuxPrimaryVault, Box<dyn std::error::Error>> {
    let mut provider = LinuxPrimaryVault {
        realms: std::array::from_fn(|_| None),
        reference: reference.into(),
        class: "test",
        role: LinuxVaultRole::AttendedPrimary,
    };
    for (i, realm) in provider.realms.iter_mut().enumerate() {
        let mut key = Secret::new("p06-owned-kek");
        key.bytes_mut().fill(9);
        *realm = Some(Realm {
            store: files::Store::open(root, "account", u8::try_from(i + 1)?, [1; 16], [2; 16])?,
            key,
        });
    }
    Ok(provider)
}
fn private_root() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(root)
}

#[test]
fn delete_reconcile_body() -> TestResult {
    if !in_child() {
        return Ok(());
    }
    let root = private_root()?;
    let reference = ramflux_protocol::encode_base64url([7; 32]);
    let branch = format!("branch:{reference}");
    let provider = provider_in(root.path(), &reference)?;
    provider.store_branch(&branch, &Zeroizing::new([4; 64]))?;
    let entry = root.path().join("account/2").join(&branch);
    assert!(entry.exists());
    // Normal delete: unlink, then the parent fsync.
    let ops = RecordingOps::new(None);
    provider.realms[1].as_ref().ok_or("device realm")?.delete_with(&branch, 2, &ops)?;
    assert_eq!(*ops.log.borrow(), [Op::Unlink, Op::DirSync]);
    // Unlink succeeds but the parent fsync fails: the failure is reported, the entry is gone.
    provider.store_branch(&branch, &Zeroizing::new([4; 64]))?;
    let failing = RecordingOps::new(Some(Op::DirSync));
    assert!(matches!(
        provider.realms[1].as_ref().ok_or("device realm")?.delete_with(&branch, 2, &failing),
        Err(SdkError::CustodyVaultUnavailable)
    ));
    assert_eq!(*failing.log.borrow(), [Op::Unlink, Op::DirSync]);
    assert!(!entry.exists(), "the unlink itself happened");
    // Retry: absence is reconciled with a real parent fsync before success is reported.
    let retry = RecordingOps::new(None);
    provider.realms[1].as_ref().ok_or("device realm")?.delete_with(&branch, 2, &retry)?;
    assert_eq!(*retry.log.borrow(), [Op::DirSync], "absence is made durable, not assumed");
    // A failing reconcile fsync is an error, never a silent success.
    let failing_retry = RecordingOps::new(Some(Op::DirSync));
    assert!(matches!(
        provider.realms[1].as_ref().ok_or("device realm")?.delete_with(&branch, 2, &failing_retry),
        Err(SdkError::CustodyVaultUnavailable)
    ));
    Ok(())
}

#[test]
fn open_worker_body() -> TestResult {
    if !in_child() {
        return Ok(());
    }
    let root = private_root()?;
    let mut material = init::Material {
        vault_id: [1; 16],
        key_ids: [[2; 16]; 3],
        keys: std::array::from_fn(|_| None),
    };
    for key in &mut material.keys {
        *key = Some(Secret::new("p06-owned-kek"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let realms = runtime.block_on(build_realms(root.path().into(), "account".into(), material))?;
    assert!(realms.iter().all(Option::is_some));
    let worker = test_seam::open_thread(root.path()).ok_or("stores were not built by a worker")?;
    assert_ne!(worker, std::thread::current().id(), "stores must not be built on the async caller");
    // The cap applies to the worker: with every slot held the open is refused.
    let held: Vec<_> = (0..4).map(|_| init::Slot::acquire()).collect::<Result<Vec<_>, _>>()?;
    let refused = tempfile::tempdir()?;
    let again = init::Material {
        vault_id: [1; 16],
        key_ids: [[2; 16]; 3],
        keys: std::array::from_fn(|_| Some(Secret::new("p06-owned-kek"))),
    };
    assert!(matches!(
        runtime.block_on(build_realms(refused.path().into(), "account".into(), again)),
        Err(SdkError::CustodyVault(CustodyVaultReason::Busy))
    ));
    drop(held);
    Ok(())
}

#[test]
fn owned_buffers_body() -> TestResult {
    if !in_child() {
        return Ok(());
    }
    let root = private_root()?;
    let reference = ramflux_protocol::encode_base64url([7; 32]);
    let branch = format!("branch:{reference}");
    let device =
        DeviceRef { account_anchor: "anchor".into(), device_id: "desktop".into(), device_epoch: 1 };
    let mut provider = LinuxPrimaryVault {
        realms: std::array::from_fn(|_| None),
        reference: reference.clone(),
        class: "test",
        role: LinuxVaultRole::AttendedPrimary,
    };
    let _session = observer::begin(&["p06-primary-seed", "p06-branch-seed", "p06-owned-kek"]);
    for (i, realm) in provider.realms.iter_mut().enumerate() {
        let mut key = Secret::new("p06-owned-kek");
        key.bytes_mut().fill(9);
        *realm = Some(Realm {
            store: files::Store::open(
                root.path(),
                "account",
                u8::try_from(i + 1)?,
                [1; 16],
                [2; 16],
            )?,
            key,
        });
    }
    let key = SelfSigningKey::from_vault_seed(&Zeroizing::new([3; 32]));
    provider.store_new(&reference, &key)?;
    assert_eq!(provider.load_primary(&reference)?.public_key(), key.public_key());
    provider.store_branch(&branch, &Zeroizing::new([4; 64]))?;
    drop(provider.load_branch(&branch, "principal", &device)?);
    let mut bad_device = device;
    bad_device.device_epoch = 0;
    assert!(matches!(
        provider.load_branch(&branch, "principal", &bad_device),
        Err(SdkError::CustodySetupInvalid)
    ));
    assert!(matches!(provider.store_new(&reference, &key), Err(SdkError::CustodyVaultUnavailable)));
    // Authentication failure after actual readback allocation.
    provider.realms[0].as_mut().ok_or("primary realm")?.key.bytes_mut().fill(8);
    assert!(matches!(
        provider.load_primary(&reference),
        Err(SdkError::CustodyVault(CustodyVaultReason::Corrupt))
    ));
    let pending = format!("agent-provisioning:{reference}");
    provider.store_provisioning_secret(&pending, b"data-secret")?;
    provider.role = LinuxVaultRole::DataOnly;
    assert!(matches!(
        provider.load_provisioning_secret(&pending),
        Err(SdkError::CustodyVault(CustodyVaultReason::PrimaryUnavailable))
    ));
    // Synchronous adapters have no suspension point; releasing the handle clears retained KEKs.
    drop(provider);
    let observations = observer::take();
    for label in ["p06-primary-seed", "p06-branch-seed", "p06-owned-kek"] {
        assert!(observations.iter().any(|o| o.label == label), "missing {label}");
    }
    for observation in observations {
        assert!(observation.bytes.iter().all(|b| *b == 0), "P06 uncleared {}", observation.label);
    }
    Ok(())
}

#[test]
fn insert_random_body() -> TestResult {
    if !in_child() {
        return Ok(());
    }
    let root = private_root()?;
    let reference = ramflux_protocol::encode_base64url([7; 32]);
    let provider = provider_in(root.path(), &reference)?;
    let realm = provider.realms[0].as_ref().ok_or("primary realm")?;
    // The nonce RNG fails inside the real insert path.
    let outcome = realm.insert_with(&reference, 1, &[5; 32], |binding, key, input| {
        codec::seal_random(binding, key, input, |_| Err(codec::Error::Random))
    });
    assert!(matches!(outcome, Err(SdkError::CustodyRandomUnavailable)), "{outcome:?}");
    assert!(!root.path().join("account/1").join(&reference).exists(), "nothing was written");
    // Control: the real RNG inserts, and a second insert is the unit collision.
    realm.insert(&reference, 1, &[5; 32])?;
    assert!(matches!(
        realm.insert(&reference, 1, &[5; 32]),
        Err(SdkError::CustodyVaultUnavailable)
    ));
    Ok(())
}
#[test]
fn flipped_tag_body() -> TestResult {
    if !in_child() {
        return Ok(());
    }
    let root = private_root()?;
    let reference = ramflux_protocol::encode_base64url([7; 32]);
    let provider = provider_in(root.path(), &reference)?;
    let key = ramflux_crypto::custody::SelfSigningKey::from_vault_seed(&Zeroizing::new([3; 32]));
    provider.store_new(&reference, &key)?;
    let entry = root.path().join("account/1").join(&reference);
    let mut record = std::fs::read(&entry)?;
    let last = record.len() - 1;
    record[last] ^= 1;
    std::fs::write(&entry, &record)?;
    assert!(matches!(
        provider.load_primary(&reference),
        Err(SdkError::CustodyVault(CustodyVaultReason::Corrupt))
    ));
    Ok(())
}

/// Source guard: the injectable sealer is test-only. `insert_with` may appear in production
/// sources only as the `cfg(test)` definition, and `insert_inner` stays private.
#[test]
fn linux_vault_insert_sealer_seam_is_test_only() -> TestResult {
    fn walk(dir: &Path, hits: &mut Vec<String>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                walk(&path, hits)?;
            } else if path.extension().is_some_and(|e| e == "rs")
                && !path.ends_with("custody/vault/linux/primary/tests.rs")
                && std::fs::read_to_string(&path)?.contains(".insert_with(")
            {
                hits.push(path.display().to_string());
            }
        }
        Ok(())
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let primary = std::fs::read_to_string(dir.join("custody/vault/linux/primary.rs"))?;
    let at = primary.find("pub(super) fn insert_with(").ok_or("insert_with definition")?;
    assert!(primary[..at].trim_end().ends_with("#[cfg(test)]"), "insert_with must be cfg(test)");
    assert_eq!(primary.matches(" insert_with(").count(), 1, "no production caller of insert_with");
    assert!(!primary.contains("pub(super) fn insert_inner"), "insert_inner must stay private");
    let mut hits = Vec::new();
    walk(&dir, &mut hits)?;
    assert!(hits.is_empty(), "insert_with callers outside the test module: {hits:?}");
    Ok(())
}

#[test]
fn linux_vault_agent_master_history_body() -> TestResult {
    run_in_child(&format!("{BODY}agent_master_body"))
}

fn agent_master_request(
    master: &MasterKey,
    self_key: &str,
    range: u64,
    previous: Option<Envelope<MasterCertificate>>,
    issued_at: u64,
) -> Result<AgentMasterRequest, Box<dyn std::error::Error>> {
    let purpose = if previous.is_some() {
        ramflux_crypto::custody::AgentMasterPurpose::Rebind
    } else {
        ramflux_crypto::custody::AgentMasterPurpose::Create
    };
    Ok(AgentMasterRequest {
        purpose,
        anchor: ramflux_crypto::custody::master_anchor(master)?,
        principal_id: "agent-principal-1".into(),
        principal_kind: ramflux_protocol::PrincipalKind::HeadlessAi,
        cert_id: ramflux_protocol::encode_base64url([7_u8; 32]),
        self_signing_public_key: self_key.into(),
        external_ref: DeviceRef {
            account_anchor: ramflux_protocol::encode_base64url([9_u8; 32]),
            device_id: "phone".into(),
            device_epoch: 1,
        },
        range,
        previous,
        issued_at,
    })
}

#[test]
fn agent_master_body() -> TestResult {
    use ramflux_protocol::custody::object_hash;
    if !in_child() {
        return Ok(());
    }
    let root = private_root()?;
    let provider = provider_in(root.path(), &ramflux_protocol::encode_base64url([7; 32]))?;
    let id = ramflux_protocol::encode_base64url([9_u8; 32]);
    let reference = format!("agent-master:{id}");
    let cert_1 = format!("agent-master-cert:{id}:1");
    let cert_2 = format!("agent-master-cert:{id}:2");
    let realm_1 = root.path().join("account/1");
    let master = MasterKey::generate()?;
    let self_key = SelfSigningKey::generate()?.public_key();
    provider.store_agent_master(&reference, &master)?;
    assert!(provider.store_agent_master(&reference, &master).is_err(), "the seed is insert-only");
    assert!(realm_1.join(&reference).exists(), "the seed is a primary-realm entry");
    let genesis = provider.certify_agent_master(
        &reference,
        agent_master_request(&master, &self_key, 1, None, 1_000)?,
    )?;
    assert!(realm_1.join(&cert_1).exists(), "the genesis hash is recorded");
    let retry = provider.certify_agent_master(
        &reference,
        agent_master_request(&master, &self_key, 1, None, 1_000)?,
    )?;
    assert_eq!(
        object_hash(&genesis)?,
        object_hash(&retry)?,
        "a retry returns the recorded genesis"
    );
    assert!(
        provider
            .certify_agent_master(
                &reference,
                agent_master_request(&master, &self_key, 1, None, 1_001)?
            )
            .is_err(),
        "a different genesis for the recorded range refuses"
    );
    let rebound = provider.certify_agent_master(
        &reference,
        agent_master_request(&master, &self_key, 2, Some(genesis.clone()), 2_000)?,
    )?;
    assert!(realm_1.join(&cert_2).exists(), "the rebind hash is recorded");
    let rebind_retry = provider.certify_agent_master(
        &reference,
        agent_master_request(&master, &self_key, 2, Some(genesis.clone()), 2_000)?,
    )?;
    assert_eq!(object_hash(&rebound)?, object_hash(&rebind_retry)?, "a rebind retry is identical");
    assert!(
        provider
            .certify_agent_master(
                &reference,
                agent_master_request(&master, &self_key, 2, Some(genesis), 2_001)?,
            )
            .is_err(),
        "a different rebind for the recorded range refuses"
    );
    let mut data_only = provider_in(root.path(), &ramflux_protocol::encode_base64url([7; 32]))?;
    data_only.role = LinuxVaultRole::DataOnly;
    assert!(
        matches!(
            data_only.delete_agent_master(&reference, 2),
            Err(SdkError::CustodyVault(CustodyVaultReason::PrimaryUnavailable))
        ),
        "a data-only handle never touches agent master items"
    );
    provider.delete_agent_master(&reference, 2)?;
    for item in [&reference, &cert_1, &cert_2] {
        assert!(!realm_1.join(item).exists(), "{item} is removed");
    }
    assert!(
        provider
            .certify_agent_master(
                &reference,
                agent_master_request(&master, &self_key, 1, None, 1_000)?
            )
            .is_err(),
        "a deleted master refuses"
    );
    Ok(())
}
