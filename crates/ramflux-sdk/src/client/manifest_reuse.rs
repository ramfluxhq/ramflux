// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Short reuse of a verified device manifest on the send path.
//!
//! A send needs the recipient's verified device manifest at several steps: the target list, the
//! submit gate, the seal-time authority gate, the attachment roster and call signaling. Each step
//! used to open its own directory request. A manifest that was fetched and verified for a root
//! through one directory origin now serves every later step of every send for at most
//! [`REUSE_FOR`], keyed by that root and origin.
//!
//! The 60 second bound is the revocation window of a send. A device revoked at its home can
//! still be addressed by this client for up to 60 seconds after the last verified fetch, unless
//! one of these drops the entry first:
//! - a delivery refusal that names an unknown or revoked recipient device;
//! - a different authority head observed for the root (head refresh, inbound authority, an own
//!   publication);
//! - an explicit contact or device change on this account.
//!
//! A peer device that the DM group already holds does not wait for the window: the DM send path
//! refetches a kept manifest whenever the group roster holds a peer device it does not list.
//!
//! The entries are process memory only: they are never persisted, and a restart starts empty.

use crate::client::foreign_manifest::SenderManifestOrigin;
use crate::prelude::*;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How long a verified manifest may be reused. This is the send revocation window.
pub(crate) const REUSE_FOR: Duration = Duration::from_secs(60);
/// Roots kept at once. A send touches one peer root and the own root.
const MAX_ROOTS: usize = 128;

/// Bus methods that change a contact or a device of this account. Each one drops every entry.
const CHANGE_METHODS: &[&str] = &[
    "contact.accept",
    "contact.add",
    "contact.block",
    "contact.card.import",
    "contact.decline",
    "contact.reject",
    "contact.remove",
    "contact.requests.decline",
    "contact.trust.accept_change",
    "contact.unblock",
    "contact.verify",
    "device.pair.approve",
    "device.pair.confirm",
    "device.refresh",
    "device.revoke",
    "device.transfer.confirm",
];

/// Delivery error codes that name a recipient device the node does not accept.
const REFUSAL_CODES: &[&str] = &["recipient_policy_unavailable", "recipient_unreachable"];

struct Entry {
    origin: SenderManifestOrigin,
    head: Option<String>,
    verified_at: Instant,
    manifest: SdkDeviceManifestResponse,
    agreed_dm_group: Option<(String, String)>,
}

impl Entry {
    fn usable(&self, origin: &SenderManifestOrigin, now: Instant) -> bool {
        &self.origin == origin
            && now.checked_duration_since(self.verified_at).is_some_and(|age| age <= REUSE_FOR)
    }
}

/// Verified manifests by root. See the module documentation for the bound and the invalidations.
#[derive(Default)]
pub(crate) struct ManifestReuse {
    entries: BTreeMap<String, Entry>,
}

impl ManifestReuse {
    fn get(
        &self,
        root: &str,
        origin: &SenderManifestOrigin,
        now: Instant,
    ) -> Option<SdkDeviceManifestResponse> {
        self.entries.get(root).filter(|entry| entry.usable(origin, now)).map(|e| e.manifest.clone())
    }

    fn usable(&self, root: &str, origin: &SenderManifestOrigin, now: Instant) -> bool {
        self.entries.get(root).is_some_and(|entry| entry.usable(origin, now))
    }

    fn insert(&mut self, root: &str, entry: Entry, now: Instant) {
        if self.entries.get(root).is_some_and(|old| old.verified_at > entry.verified_at) {
            return;
        }
        if !self.entries.contains_key(root) && self.entries.len() >= MAX_ROOTS {
            self.entries.retain(|_, old| {
                now.checked_duration_since(old.verified_at).is_some_and(|age| age <= REUSE_FOR)
            });
            if self.entries.len() >= MAX_ROOTS {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, old)| old.verified_at)
                    .map(|(root, _)| root.clone());
                if let Some(oldest) = oldest {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(root.to_owned(), entry);
    }

    fn forget(&mut self, root: &str) -> bool {
        self.entries.remove(root).is_some()
    }

    fn forget_changed_head(&mut self, root: &str, head: &str) -> bool {
        if self.entries.get(root).is_some_and(|entry| entry.head.as_deref() != Some(head)) {
            self.entries.remove(root);
            return true;
        }
        false
    }

    fn clear(&mut self) -> bool {
        let had = !self.entries.is_empty();
        self.entries.clear();
        had
    }
}

fn head_of(manifest: &SdkDeviceManifestResponse) -> Result<Option<String>, SdkError> {
    manifest
        .custody
        .as_ref()
        .map(|native| ramflux_protocol::custody::object_hash(&native.publication.record))
        .transpose()
        .map_err(Into::into)
}

impl RamfluxClient {
    /// Verified manifest of `root` for a send step: the reusable entry for the root's current
    /// origin, else one fresh fetch that is verified, accepted and kept for later steps.
    ///
    /// # Errors
    /// Returns an error when the origin, the fetch, the verification or the cache write fails.
    pub(crate) async fn send_device_manifest(
        &self,
        gateway: &GatewaySessionConfig,
        root: &str,
        source: &str,
    ) -> Result<SdkDeviceManifestResponse, SdkError> {
        self.device_manifest_for_send(gateway, root, source).await.map(|(manifest, _)| manifest)
    }

    /// [`Self::send_device_manifest`], and whether the manifest was a kept one.
    ///
    /// # Errors
    /// Returns an error when the origin, the fetch, the verification or the cache write fails.
    pub(crate) async fn device_manifest_for_send(
        &self,
        gateway: &GatewaySessionConfig,
        root: &str,
        source: &str,
    ) -> Result<(SdkDeviceManifestResponse, bool), SdkError> {
        let origin = self.pinned_manifest_origin(root)?;
        if let Some(manifest) = self.reusable_device_manifest(root, &origin) {
            if self.cached_roster(root)?.is_none() {
                let manifest = self.accept_fetched_device_manifest(manifest, root, source)?;
                return Ok((manifest, true));
            }
            return Ok((manifest, true));
        }
        let manifest = self.cache_verified_device_manifest(gateway, root, source).await?;
        Ok((manifest, false))
    }

    /// The kept manifest of `root` fetched through `origin`, if it is still inside the window.
    /// The authority checks run again on it; a manifest that no longer passes them is dropped.
    pub(crate) fn reusable_device_manifest(
        &self,
        root: &str,
        origin: &SenderManifestOrigin,
    ) -> Option<SdkDeviceManifestResponse> {
        let manifest = self.manifest_reuse.borrow().get(root, origin, Instant::now())?;
        if let Err(error) =
            crate::client::identity_authority::verify_manifest_authority(&manifest, root)
        {
            tracing::debug!(%error, step = "manifest_reuse", "kept manifest no longer verifies");
            self.manifest_reuse.borrow_mut().forget(root);
            return None;
        }
        tracing::debug!(step = "manifest_reuse", "verified manifest reused");
        Some(manifest)
    }

    /// True when a kept manifest of `root` for its current origin is inside the window.
    pub(crate) fn device_manifest_reusable(&self, root: &str) -> bool {
        match self.pinned_manifest_origin(root) {
            Ok(origin) => self.manifest_reuse.borrow().usable(root, &origin, Instant::now()),
            Err(_) => false,
        }
    }

    /// Keeps a manifest the caller fetched through `origin` and verified for `root`. The window
    /// starts when its fetch began, or now for a manifest without a fetch stamp.
    pub(crate) fn keep_verified_manifest(
        &self,
        root: &str,
        origin: SenderManifestOrigin,
        manifest: &SdkDeviceManifestResponse,
    ) {
        if manifest.principal_commitment != root {
            return;
        }
        let head = match head_of(manifest) {
            Ok(head) => head,
            Err(error) => {
                tracing::debug!(%error, step = "manifest_reuse", "manifest head unreadable; not kept");
                return;
            }
        };
        let now = Instant::now();
        let verified_at = manifest.fetched_after.0.unwrap_or(now);
        let entry =
            Entry { origin, head, verified_at, manifest: manifest.clone(), agreed_dm_group: None };
        self.manifest_reuse.borrow_mut().insert(root, entry, now);
    }

    /// True when the usable kept manifest of `root` already verified agreement with
    /// `conversation` at the exact serialized MLS DM group fingerprint `fingerprint`.
    pub(crate) fn manifest_agrees_with_dm_group(
        &self,
        root: &str,
        conversation: &str,
        fingerprint: &str,
    ) -> bool {
        let Ok(origin) = self.pinned_manifest_origin(root) else {
            return false;
        };
        self.manifest_reuse.borrow().entries.get(root).is_some_and(|entry| {
            entry.usable(&origin, Instant::now())
                && entry
                    .agreed_dm_group
                    .as_ref()
                    .is_some_and(|(conv, fp)| conv == conversation && fp == fingerprint)
        })
    }

    /// Records that the currently kept manifest of `root` agrees with `conversation`
    /// at the serialized MLS DM group fingerprint `fingerprint`.
    pub(crate) fn note_manifest_agreed_dm_group(
        &self,
        root: &str,
        conversation: &str,
        fingerprint: String,
    ) {
        if let Some(entry) = self.manifest_reuse.borrow_mut().entries.get_mut(root) {
            entry.agreed_dm_group = Some((conversation.to_owned(), fingerprint));
        }
    }

    /// Drops the kept manifest of `root`.
    pub(crate) fn forget_device_manifest(&self, root: &str, reason: &'static str) {
        if self.manifest_reuse.borrow_mut().forget(root) {
            tracing::debug!(step = "manifest_reuse", reason, "kept manifest dropped");
        }
    }

    /// Drops the kept manifest of `root` when it carries another authority head than `head`.
    pub(crate) fn forget_device_manifest_on_head(&self, root: &str, head: &str) {
        if self.manifest_reuse.borrow_mut().forget_changed_head(root, head) {
            tracing::debug!(
                step = "manifest_reuse",
                reason = "head_changed",
                "kept manifest dropped"
            );
        }
    }

    /// Drops every kept manifest.
    pub(crate) fn forget_device_manifests(&self, reason: &'static str) {
        if self.manifest_reuse.borrow_mut().clear() {
            tracing::debug!(step = "manifest_reuse", reason, "kept manifests dropped");
        }
    }

    /// Drops the kept manifest of `root` when a delivery to it was refused for its device.
    pub(crate) fn forget_device_manifest_on_refusal(&self, root: &str, error: &SdkError) {
        if refusal_names_device(error) {
            self.forget_device_manifest(root, "delivery_refused");
        }
    }
}

/// True for a delivery error that names an unknown or revoked recipient device.
pub(crate) fn refusal_names_device(error: &SdkError) -> bool {
    let code = crate::bus::io::local_bus_error_code(error);
    REFUSAL_CODES.contains(&code)
        || matches!(error, SdkError::LocalBus(reason) if reason.contains("not in verified manifest"))
        || matches!(error, SdkError::InboundPending(reason) if reason == "MLS recipient awaits its Add")
}

/// True for a bus method that changes a contact or a device of the account.
pub(crate) fn changes_contacts_or_devices(method: &str) -> bool {
    CHANGE_METHODS.contains(&method)
}
