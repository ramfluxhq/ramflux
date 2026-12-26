// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Disk-stamped public-authority cache avoiding repeated ~200 KB Born-PQ JSON decoding,
//! `AccountIndex` SQLite worker thread spawns, and ML-DSA-65 verification when on-disk authority,
//! index headers, recovery state, and pairing markers are unchanged.
use super::{BornAccount, MAX_STORED_AUTHORITY_BYTES, StoredAuthority, directory, invalid};
use crate::SdkError;
use crate::custody::pairing::{full_generation, install_store};
use ramflux_crypto::custody::{VerifiedRecord, verify_record};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_INDEX_WAL_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
struct AccountIndexStamp {
    sqlite_len: u64,
    sqlite_header: [u8; 100],
    wal: Option<(u64, [u8; 32])>,
}

impl AccountIndexStamp {
    fn capture(root: &Path) -> Result<Option<Self>, SdkError> {
        let db_path = root.join(ramflux_storage::ACCOUNT_INDEX_FILE);
        if !db_path.try_exists()? {
            return Ok(None);
        }
        let journal_path = root.join(format!("{}-journal", ramflux_storage::ACCOUNT_INDEX_FILE));
        if journal_path.try_exists()? {
            return Ok(None);
        }
        let mut db_file = fs::File::open(&db_path)?;
        let sqlite_len = db_file.metadata()?.len();
        let mut sqlite_header = [0_u8; 100];
        if sqlite_len < 100 || db_file.read_exact(&mut sqlite_header).is_err() {
            return Ok(None);
        }
        let wal_path = root.join(format!("{}-wal", ramflux_storage::ACCOUNT_INDEX_FILE));
        let wal = match fs::File::open(&wal_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Ok(None),
            Ok(wal_file) => {
                let wal_len = match wal_file.metadata() {
                    Ok(meta) => meta.len(),
                    Err(_) => return Ok(None),
                };
                if wal_len > MAX_INDEX_WAL_BYTES {
                    return Ok(None);
                }
                let mut reader = wal_file.take(MAX_INDEX_WAL_BYTES + 1);
                let mut hasher = blake3::Hasher::new();
                let mut total = 0_u64;
                let mut chunk = [0_u8; 16 * 1024];
                loop {
                    let read = match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(read) => read,
                        Err(_) => return Ok(None),
                    };
                    total = total.saturating_add(read as u64);
                    if total > MAX_INDEX_WAL_BYTES {
                        return Ok(None);
                    }
                    if let Some(slice) = chunk.get(..read) {
                        hasher.update(slice);
                    }
                }
                Some((total, *hasher.finalize().as_bytes()))
            }
        };
        Ok(Some(Self { sqlite_len, sqlite_header, wal }))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DiskAuthorityStamp {
    index: AccountIndexStamp,
    installed_hash: Option<[u8; 32]>,
    custodian_authority_hash: Option<(String, [u8; 32])>,
}

impl DiskAuthorityStamp {
    fn capture(
        root: &Path,
        id: &str,
        custodian_id: Option<&str>,
    ) -> Result<Option<Self>, SdkError> {
        let dir = directory(root, id)?;
        if dir.join("recovery.json").try_exists()? {
            return Ok(None);
        }
        let Some(index) = AccountIndexStamp::capture(root)? else {
            return Ok(None);
        };
        let install_dir = dir.join("pairing-install");
        let installed_hash = if install_dir.try_exists()? {
            for entry in fs::read_dir(&install_dir)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name == "installed.json" || !name.ends_with(".json") || name.starts_with('.') {
                    continue;
                }
                return Ok(None);
            }
            let installed_path = install_dir.join("installed.json");
            match fs::File::open(&installed_path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
                Ok(file) => {
                    let mut bytes = Vec::new();
                    let cap =
                        u64::try_from(install_store::LIMIT.saturating_add(1)).unwrap_or(u64::MAX);
                    file.take(cap).read_to_end(&mut bytes)?;
                    if bytes.len() > install_store::LIMIT {
                        return Ok(None);
                    }
                    Some(*blake3::hash(&bytes).as_bytes())
                }
            }
        } else {
            None
        };
        let custodian_authority_hash = match custodian_id {
            None => None,
            Some(cid) => {
                let cdir = directory(root, cid)?;
                if cdir.join("recovery.json").try_exists()? {
                    return Ok(None);
                }
                let Ok(file) = fs::File::open(cdir.join("authority.json")) else {
                    return Ok(None);
                };
                let mut bytes = Vec::new();
                file.take((MAX_STORED_AUTHORITY_BYTES + 1) as u64).read_to_end(&mut bytes)?;
                if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
                    return Err(invalid());
                }
                Some((cid.to_owned(), *blake3::hash(&bytes).as_bytes()))
            }
        };
        Ok(Some(Self { index, installed_hash, custodian_authority_hash }))
    }
}

struct VerifiedEntry {
    at: u64,
    valid_until: u64,
    fingerprint: [u8; 32],
    record: VerifiedRecord,
}

struct DiskEntry {
    root: PathBuf,
    account_id: String,
    authority_hash: [u8; 32],
    verified_at: u64,
    valid_until: u64,
    disk_stamp: DiskAuthorityStamp,
    account: BornAccount,
    record_object_hash: String,
}

#[derive(Default)]
pub(crate) struct PublicAuthorityCache {
    verified: Option<Box<VerifiedEntry>>,
    disk: Option<Box<DiskEntry>>,
    #[cfg(test)]
    disk_hits: u64,
    #[cfg(test)]
    disk_misses: u64,
}

#[derive(Clone, Copy)]
pub(super) struct DiskCacheWrite<'a> {
    pub root: &'a Path,
    pub id: &'a str,
    pub authority_bytes: &'a [u8],
    pub now: u64,
    pub human: Option<&'a VerifiedRecord>,
    pub account: &'a BornAccount,
    pub record_object_hash: &'a str,
}

impl PublicAuthorityCache {
    pub(super) fn try_load_cached(
        &mut self,
        root: &Path,
        id: &str,
        authority_bytes: &[u8],
        now: u64,
    ) -> Result<Option<(BornAccount, String)>, SdkError> {
        let authority_hash = *blake3::hash(authority_bytes).as_bytes();
        let Some(entry) = self.disk.as_ref() else {
            return Ok(None);
        };
        if entry.root != root
            || entry.account_id != id
            || entry.authority_hash != authority_hash
            || now < entry.verified_at
            || now > entry.valid_until
        {
            return Ok(None);
        }
        let custodian_id =
            entry.disk_stamp.custodian_authority_hash.as_ref().map(|(cid, _)| cid.as_str());
        let Some(live_stamp) = DiskAuthorityStamp::capture(root, id, custodian_id)? else {
            return Ok(None);
        };
        if live_stamp != entry.disk_stamp {
            return Ok(None);
        }
        let account = entry.account.clone();
        let hash = entry.record_object_hash.clone();
        #[cfg(test)]
        {
            self.disk_hits = self.disk_hits.saturating_add(1);
        }
        let _ = account.networking_view(now);
        Ok(Some((account, hash)))
    }

    pub(super) fn remember_disk(&mut self, input: DiskCacheWrite<'_>) -> Result<(), SdkError> {
        let DiskCacheWrite { root, id, authority_bytes, now, human, account, record_object_hash } =
            input;
        #[cfg(test)]
        {
            self.disk_misses = self.disk_misses.saturating_add(1);
        }
        if let Some(installed) = install_store::read_installed(root, id)?
            && (installed.full_transfer.is_some()
                || full_generation::has_selected_full_generation(root, id)?)
        {
            self.disk = None;
            return Ok(());
        }
        let external_custodian_id = if account.stored.custodian_publication.is_some() {
            None
        } else {
            account.stored.custodian_account_id.as_deref()
        };
        let Some(disk_stamp) = DiskAuthorityStamp::capture(root, id, external_custodian_id)? else {
            self.disk = None;
            return Ok(());
        };
        let valid_until = valid_until_for(&account.stored, human, now)?;
        self.disk = Some(Box::new(DiskEntry {
            root: root.to_path_buf(),
            account_id: id.to_owned(),
            authority_hash: *blake3::hash(authority_bytes).as_bytes(),
            verified_at: now,
            valid_until,
            disk_stamp,
            account: account.clone(),
            record_object_hash: record_object_hash.to_owned(),
        }));
        Ok(())
    }

    pub(super) fn verify(
        &mut self,
        stored: &StoredAuthority,
        human: Option<&VerifiedRecord>,
        at: u64,
    ) -> Result<VerifiedRecord, SdkError> {
        let bytes = serde_json::to_vec(&(stored, human.map(VerifiedRecord::envelope)))?;
        let fingerprint = *blake3::hash(&bytes).as_bytes();
        if let Some(record) = self.get(at, &fingerprint) {
            return Ok(record);
        }
        let verified = verify_record(&stored.record, at, stored.compacted_ids.as_deref(), human)?;
        let valid_until = valid_until_for(stored, human, at)?;
        self.verified = Some(Box::new(VerifiedEntry {
            at,
            valid_until,
            fingerprint,
            record: verified.clone(),
        }));
        Ok(verified)
    }

    fn get(&self, at: u64, fingerprint: &[u8; 32]) -> Option<VerifiedRecord> {
        let entry = self.verified.as_ref()?;
        (at >= entry.at && at <= entry.valid_until && &entry.fingerprint == fingerprint)
            .then(|| entry.record.clone())
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> (u64, u64) {
        (self.disk_hits, self.disk_misses)
    }

    #[cfg(test)]
    pub(crate) fn reset_stats(&mut self) {
        self.disk_hits = 0;
        self.disk_misses = 0;
    }

    #[cfg(test)]
    pub(crate) fn clear_for_test(&mut self) {
        self.verified = None;
        self.disk = None;
        self.disk_hits = 0;
        self.disk_misses = 0;
    }
}

fn valid_until_for(
    stored: &StoredAuthority,
    human: Option<&VerifiedRecord>,
    at: u64,
) -> Result<u64, SdkError> {
    let master = &stored.record.body.master_certificate.body;
    if master.custody_kind == ramflux_protocol::custody::CustodyKind::ExternalHuman
        && let Some(human_record) = human
    {
        return Ok(human_record
            .authorization_deadline(&master.primary_device_ref, "register", at)?
            .min(ramflux_protocol::MAX_SAFE_JSON_INTEGER));
    }
    Ok(ramflux_protocol::MAX_SAFE_JSON_INTEGER)
}
