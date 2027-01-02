// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded signature- and parse-work reuse for verified public authority records across valid
//! monotonic timestamps and unchanged `AccountDb` writer generations.
use ramflux_crypto::custody::{AuthorityPins, VerifiedRecord};
use ramflux_storage::WriterStamp;
use std::collections::BTreeMap;

const MAX_AUTHORITIES: usize = 32;

pub(crate) struct CachedAuthority {
    pub writer_stamp: Option<WriterStamp>,
    pub raw_hash: [u8; 32],
    pub pins: AuthorityPins,
    pub custodian: Option<(String, String)>,
    pub verified_at: u64,
    pub valid_until: u64,
    pub record_object_hash: String,
    pub record: VerifiedRecord,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct AuthorityCacheStats {
    pub l1_hits: u64,
    pub l2_hits: u64,
    pub parses: u64,
    pub verifications: u64,
}

#[derive(Default)]
pub(crate) struct VerifiedAuthorityCache {
    authorities: BTreeMap<String, CachedAuthority>,
    own_manifest: Option<[u8; 32]>,
    unrevoked_stamp: Option<WriterStamp>,
    unrevoked_devices: std::collections::BTreeSet<String>,
    device_rows_stamp: Option<WriterStamp>,
    verified_device_epochs: BTreeMap<String, (u64, String)>,
    #[cfg(test)]
    stats: AuthorityCacheStats,
}

impl VerifiedAuthorityCache {
    pub(crate) fn own_manifest_verified(&self, fingerprint: &[u8; 32]) -> bool {
        self.own_manifest.as_ref() == Some(fingerprint)
    }

    pub(crate) fn remember_own_manifest(&mut self, fingerprint: [u8; 32]) {
        self.own_manifest = Some(fingerprint);
    }

    pub(crate) fn device_known_unrevoked(&self, stamp: WriterStamp, rev_key: &str) -> bool {
        self.unrevoked_stamp == Some(stamp) && self.unrevoked_devices.contains(rev_key)
    }

    pub(crate) fn remember_device_unrevoked(&mut self, stamp: WriterStamp, rev_key: String) {
        if self.unrevoked_stamp != Some(stamp) {
            self.unrevoked_stamp = Some(stamp);
            self.unrevoked_devices.clear();
        }
        if self.unrevoked_devices.len() < 64 {
            self.unrevoked_devices.insert(rev_key);
        }
    }

    pub(crate) fn verified_device_epoch(
        &self,
        stamp: WriterStamp,
        storage_key: &str,
        authority_signature: &str,
    ) -> Option<u64> {
        if self.device_rows_stamp != Some(stamp) {
            return None;
        }
        let (epoch, sig) = self.verified_device_epochs.get(storage_key)?;
        (sig == authority_signature).then_some(*epoch)
    }

    pub(crate) fn remember_verified_device_epoch(
        &mut self,
        stamp: WriterStamp,
        storage_key: String,
        device_epoch: u64,
        authority_signature: String,
    ) {
        if self.device_rows_stamp != Some(stamp) {
            self.device_rows_stamp = Some(stamp);
            self.verified_device_epochs.clear();
        }
        if self.verified_device_epochs.len() < 64 {
            self.verified_device_epochs.insert(storage_key, (device_epoch, authority_signature));
        }
    }

    pub(crate) fn entry(&self, anchor: &str) -> Option<&CachedAuthority> {
        self.authorities.get(anchor)
    }

    pub(crate) fn refresh_writer_stamp(&mut self, anchor: &str, writer_stamp: Option<WriterStamp>) {
        if let Some(entry) = self.authorities.get_mut(anchor) {
            entry.writer_stamp = writer_stamp;
        }
    }

    pub(crate) fn remove(&mut self, anchor: &str) {
        self.authorities.remove(anchor);
    }

    pub(crate) fn object_hash_for(&self, anchor: &str, record: &VerifiedRecord) -> Option<String> {
        let entry = self.authorities.get(anchor)?;
        let expected = entry.record.envelope();
        let actual = record.envelope();
        (expected.signature == actual.signature
            && expected.body.device_set_epoch == actual.body.device_set_epoch
            && expected.body.account_anchor == actual.body.account_anchor)
            .then(|| entry.record_object_hash.clone())
    }

    pub(crate) fn remember(&mut self, anchor: &str, cached: CachedAuthority) {
        if !self.authorities.contains_key(anchor)
            && self.authorities.len() >= MAX_AUTHORITIES
            && let Some(victim) = self.authorities.keys().next().cloned()
        {
            self.authorities.remove(&victim);
        }
        self.authorities.insert(anchor.into(), cached);
    }

    #[cfg(test)]
    pub(crate) fn note_l1_hit(&mut self) {
        self.stats.l1_hits = self.stats.l1_hits.saturating_add(1);
    }

    #[cfg(test)]
    pub(crate) fn note_l2_hit(&mut self) {
        self.stats.l2_hits = self.stats.l2_hits.saturating_add(1);
    }

    #[cfg(test)]
    pub(crate) fn note_parse(&mut self) {
        self.stats.parses = self.stats.parses.saturating_add(1);
    }

    #[cfg(test)]
    pub(crate) fn note_verification(&mut self) {
        self.stats.verifications = self.stats.verifications.saturating_add(1);
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> AuthorityCacheStats {
        self.stats
    }

    #[cfg(test)]
    pub(crate) fn reset_stats(&mut self) {
        self.stats = AuthorityCacheStats::default();
    }

    #[cfg(test)]
    pub(crate) fn clear_for_test(&mut self) {
        self.authorities.clear();
        self.own_manifest = None;
        self.unrevoked_stamp = None;
        self.unrevoked_devices.clear();
        self.device_rows_stamp = None;
        self.verified_device_epochs.clear();
        self.stats = AuthorityCacheStats::default();
    }
}
