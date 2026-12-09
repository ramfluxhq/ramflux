// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Monotonic current-head observations are process-local and never restored with account data.
use crate::client::identity_authority::HeadUse;
use crate::{RamfluxClient, SdkError, prekey::SdkDeviceManifestResponse};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
const MAX_HEADS: usize = 512;
const FRESH_FOR: Duration = Duration::from_secs(300);
/// How far a sender's clock may lag behind ours before an envelope looks older than it is.
const SENDER_CLOCK_LAG_SECS: i64 = 60;
#[derive(Default)]
pub(crate) struct NativeHeadFreshness {
    heads: BTreeMap<String, (String, Instant)>,
    /// A root became current that was not (absent, other head or expired). Work that refused
    /// with `FreshHeadRequired` can proceed now; the account runtime wakes the couriers once.
    newly_fresh: bool,
}
impl NativeHeadFreshness {
    pub(crate) fn observation(&self, root: &str) -> Option<Instant> {
        self.heads.get(root).map(|(_, at)| *at)
    }
    /// True when a completed network fetch of this root began at or after `since`. A new send
    /// authorization asks for this, so an observation made before the command was admitted
    /// (even seconds earlier) can never authorize it.
    pub(crate) fn observed_since(&self, root: &str, since: Instant) -> bool {
        self.heads.get(root).is_some_and(|(_, at)| *at >= since)
    }
    fn remember(&mut self, root: &str, hash: String, at: Instant) {
        if self.heads.get(root).is_some_and(|(seen, observed)| seen == &hash && *observed > at) {
            return;
        }
        let now = Instant::now();
        let became_fresh = !self.contains(root, &hash, now)
            && now.checked_duration_since(at).is_some_and(|age| age <= FRESH_FOR);
        if !self.heads.contains_key(root) && self.heads.len() >= MAX_HEADS {
            let oldest =
                self.heads.iter().min_by_key(|(_, (_, at))| *at).map(|(root, _)| root.clone());
            if let Some(oldest) = oldest {
                self.heads.remove(&oldest);
            }
        }
        self.heads.insert(root.to_owned(), (hash, at));
        self.newly_fresh |= became_fresh;
    }
    fn contains(&self, root: &str, hash: &str, now: Instant) -> bool {
        self.heads.get(root).is_some_and(|(observed, at)| {
            observed == hash && now.checked_duration_since(*at).is_some_and(|age| age <= FRESH_FOR)
        })
    }
}
impl RamfluxClient {
    /// Applies a directory manifest. Only a manifest stamped with the instant its network fetch
    /// began renews the process-local send-authorization clock, and only from that instant, so
    /// a queued result never looks newer than the authorization it is applied to. A manifest
    /// without a stamp (inbound, cached, archived or caller-supplied) is evidence only; there
    /// is no fallback to the time of application.
    pub(crate) fn persist_fetched_identity_directory(
        &self,
        manifest: &SdkDeviceManifestResponse,
    ) -> Result<(), SdkError> {
        match manifest.fetched_after.0 {
            Some(began) => self.persist_fetched_identity_directory_at(manifest, began),
            None => self.persist_identity_directory(manifest),
        }
    }

    /// Test and fixture seam: treats a locally built manifest as fetched just now.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn persist_observed_identity_directory_now(
        &self,
        manifest: &SdkDeviceManifestResponse,
    ) -> Result<(), SdkError> {
        self.persist_fetched_identity_directory_at(manifest, Instant::now())
    }

    /// A prepared network result retains its conservative fetch-time lower bound while queued.
    /// Caller-supplied, cached or archived manifests must not use this freshness-bearing helper.
    pub(crate) fn persist_fetched_identity_directory_at(
        &self,
        manifest: &SdkDeviceManifestResponse,
        observed_at: Instant,
    ) -> Result<(), SdkError> {
        self.persist_identity_directory(manifest)?;
        if let Some(native) = &manifest.custody {
            let hash = ramflux_protocol::custody::object_hash(&native.publication.record)?;
            self.native_head_freshness.borrow_mut().remember(
                &manifest.principal_commitment,
                hash,
                observed_at,
            );
        }
        Ok(())
    }

    /// True once after any root became current since the last call (see `newly_fresh`).
    pub(crate) fn take_newly_fresh_head(&self) -> bool {
        std::mem::take(&mut self.native_head_freshness.borrow_mut().newly_fresh)
    }

    /// True when a completed network fetch of `root`'s head began after an envelope authored at
    /// `created_at` (sender clock, Unix seconds) plus the tolerated sender clock lag, or after
    /// now when that instant is still in the future. A device such a head does not name was not
    /// an active member when the envelope was sent.
    pub(crate) fn custody_head_observed_after(&self, root: &str, created_at: i64) -> bool {
        let now = crate::time::now_unix_timestamp();
        let authored = created_at.saturating_add(SENDER_CLOCK_LAG_SECS).min(now);
        let age = u64::try_from(now.saturating_sub(authored)).unwrap_or(0);
        let freshness = self.native_head_freshness.borrow();
        match Instant::now().checked_sub(Duration::from_secs(age)) {
            Some(since) => freshness.observed_since(root, since),
            // The instant predates this process; every observation it holds is later.
            None => freshness.observation(root).is_some(),
        }
    }

    pub(crate) fn invalidate_changed_custody_head(&self, root: &str, hash: &str) {
        {
            let mut cache = self.native_head_freshness.borrow_mut();
            if cache.heads.get(root).is_some_and(|(old, _)| old != hash) {
                cache.heads.remove(root);
            }
        }
        self.forget_device_manifest_on_head(root, hash);
    }
    pub(crate) fn require_fresh_custody_head(
        &self,
        purpose: HeadUse,
        root: &str,
        record: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
    ) -> Result<(), SdkError> {
        let hash = ramflux_protocol::custody::object_hash(record)?;
        if purpose == HeadUse::HistoricalRead
            || self.native_head_freshness.borrow().contains(root, &hash, Instant::now())
        {
            Ok(())
        } else {
            Err(SdkError::FreshHeadRequired { root: root.to_owned() })
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn prepared_courier_current_head_clock_retains_fetch_age()
    -> crate::client::native_test_support::TestResult {
        use crate::client::native_test_support::Fixture;
        let local = Fixture::new("courier-freshness-local").await?;
        let remote = Fixture::new("courier-freshness-remote").await?;
        let old =
            Instant::now().checked_sub(FRESH_FOR + Duration::from_secs(1)).ok_or("clock range")?;
        let native = remote.manifest.custody.as_ref().ok_or("native manifest missing")?;
        let root = &remote.manifest.principal_commitment;
        local.client.persist_fetched_identity_directory_at(&remote.manifest, old)?;
        assert!(
            local
                .client
                .require_fresh_custody_head(
                    HeadUse::NewAuthorization,
                    root,
                    &native.publication.record
                )
                .is_err(),
            "queued public evidence cannot renew the directory permission clock"
        );
        local.client.persist_observed_identity_directory_now(&remote.manifest)?;
        local.client.persist_fetched_identity_directory_at(&remote.manifest, old)?;
        assert!(
            local
                .client
                .require_fresh_custody_head(
                    HeadUse::NewAuthorization,
                    root,
                    &native.publication.record
                )
                .is_ok(),
            "an older queued copy cannot overwrite a newer network observation"
        );
        Ok(())
    }

    #[test]
    fn freshness_is_exact_monotonic_bounded_and_not_recreated_from_an_old_head() {
        let mut cache = NativeHeadFreshness::default();
        let now = Instant::now();
        cache.remember("root", "head".into(), now);
        assert!(cache.contains("root", "head", now + FRESH_FOR));
        assert!(!cache.contains("root", "head", now + FRESH_FOR + Duration::from_nanos(1)));
        assert!(!cache.contains("root", "replacement", now));
        cache.remember("future", "head".into(), now + Duration::from_secs(1));
        assert!(!cache.contains("future", "head", now));
        assert!(!NativeHeadFreshness::default().contains("root", "head", now));
        for index in 0..MAX_HEADS {
            cache.remember(&format!("root-{index}"), "head".into(), now + Duration::from_secs(1));
        }
        assert_eq!(cache.heads.len(), MAX_HEADS);
        assert!(!cache.contains("root", "head", now));
    }
}
