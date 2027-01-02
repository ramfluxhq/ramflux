// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Born-v3 publication and durable mode fencing, separate from legacy enrollment.
use crate::{IdentityRegistry, NodeCoreError, RouterCore, RouterRedbStore};
use ramflux_crypto::custody::{
    AuthorityPins, CustodyConflictEvidence, PinOutcome, VerifiedRecord, verify_record,
};
use ramflux_protocol::custody::{DeviceSet, Envelope};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

pub(crate) mod agent_fence;
pub(crate) mod agent_publish;
pub(crate) use agent_publish::AgentPublishInput;
mod directory;
mod forwarded;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustodyRegistry {
    pins: AuthorityPins,
    pub(crate) records: BTreeMap<String, CustodyPublication>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) account_pins: BTreeMap<String, AuthorityPins>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) principals: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) deleted_anchors: BTreeMap<String, crate::DeletedAccountTombstoneV1>,
}
impl CustodyRegistry {
    fn pins_for(&self, anchor: &str) -> AuthorityPins {
        self.account_pins.get(anchor).cloned().unwrap_or_else(|| self.pins.for_account(anchor))
    }
    fn require_current(&self, record: &VerifiedRecord) -> Result<(), ramflux_crypto::CryptoError> {
        self.account_pins
            .get(&record.envelope().body.account_anchor)
            .unwrap_or(&self.pins)
            .require_current(record)
    }
    pub(crate) fn permits_legacy(&self, anchor: &str) -> bool {
        !self.deleted_anchors.contains_key(anchor)
            && !self.account_pins.contains_key(anchor)
            && self.pins.permits_legacy(anchor)
    }
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.records.is_empty() && self.principals.is_empty() && self.deleted_anchors.is_empty()
    }
    fn conflict_evidence(&self, anchor: &str, range: u64) -> Option<&CustodyConflictEvidence> {
        self.account_pins.get(anchor).unwrap_or(&self.pins).conflict_evidence(anchor, range)
    }
}
/// Full signed authority plus the bounded cumulative membership evidence, when present.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyPublication {
    pub record: Envelope<DeviceSet>,
    pub compacted_ids: Option<Vec<String>>,
}
impl CustodyPublication {
    /// Decode original I-JSON bytes, preserving mandatory null and duplicate-key checks.
    /// # Errors
    /// Rejects oversized, ambiguous or noncanonical typed input.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, NodeCoreError> {
        ramflux_protocol::custody::decode(
            bytes,
            ramflux_protocol::custody::MAX_RECORD_BYTES
                + ramflux_protocol::custody::MAX_REVOKED_LIST_BYTES,
        )
        .map_err(|e| reject(&e.to_string()))
    }
}
fn reject(message: &str) -> NodeCoreError {
    NodeCoreError::ItestHttp(message.into())
}
fn crypto(error: &ramflux_crypto::CryptoError) -> NodeCoreError {
    reject(&error.to_string())
}

/// A headless first birth or a changed custodian primary needs `AgentPublish`.
/// An unchanged republish extends the lease only while the stored host pair is active.
fn refuse_inoperable_headless(
    registry: &IdentityRegistry,
    store: &RouterRedbStore,
    publication: &CustodyPublication,
    now: u64,
) -> Result<(), NodeCoreError> {
    let body = &publication.record.body;
    if body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi {
        return Ok(());
    }
    let anchor = &body.account_anchor;
    let changed = registry.custody.records.get(anchor).is_none_or(|old| {
        old.record.body.master_certificate.body.primary_device_ref
            != body.master_certificate.body.primary_device_ref
    });
    if changed {
        return Err(NodeCoreError::AgentAuthorizationRequired);
    }
    agent_fence::require_operable(registry, store, anchor, now)
}
impl IdentityRegistry {
    fn verify_custody(
        &self,
        publication: &CustodyPublication,
        now: u64,
    ) -> Result<VerifiedRecord, NodeCoreError> {
        let certificate = &publication.record.body.master_certificate.body;
        if self.custody.deleted_anchors.contains_key(&publication.record.body.account_anchor) {
            return Err(NodeCoreError::AccountDeleted);
        }
        let human =
            if certificate.custody_kind == ramflux_protocol::custody::CustodyKind::ExternalHuman {
                if self
                    .custody
                    .deleted_anchors
                    .contains_key(&certificate.primary_device_ref.account_anchor)
                {
                    return Err(NodeCoreError::AccountDeleted);
                }
                let custodian = self
                    .custody
                    .records
                    .get(&certificate.primary_device_ref.account_anchor)
                    .ok_or_else(|| reject("current human custodian authority unavailable"))?;
                let verified =
                    verify_record(&custodian.record, now, custodian.compacted_ids.as_deref(), None)
                        .map_err(|error| crypto(&error))?;
                self.custody.require_current(&verified).map_err(|error| crypto(&error))?;
                Some(verified)
            } else {
                None
            };
        verify_record(
            &publication.record,
            now,
            publication.compacted_ids.as_deref(),
            human.as_ref(),
        )
        .map_err(|error| crypto(&error))
    }
    #[cfg(test)]
    pub(crate) fn observe_custody(
        &mut self,
        publication: &CustodyPublication,
        now: u64,
    ) -> Result<PinOutcome, NodeCoreError> {
        let anchor = &publication.record.body.account_anchor;
        if self.custody.deleted_anchors.contains_key(anchor) {
            return Err(NodeCoreError::AccountDeleted);
        }
        if self.signed_device_sets.contains_key(anchor)
            || self.root_public_keys_by_commitment.contains_key(anchor)
        {
            return Err(reject("legacy-to-custody migration is not enabled"));
        }
        let verified = self.verify_custody(publication, now)?;
        let body = &publication.record.body;
        let master = &body.master_certificate.body.master_public_key;
        self.check_principal_root_ownership(&body.principal_id, master)?;
        let mut pins = self.custody.pins_for(anchor);
        let previous = self.custody.records.get(anchor).map(|entry| &entry.record);
        let pruned_before = pins.pruned_evidence(anchor);
        let outcome =
            pins.observe_with_previous(&verified, previous).map_err(|error| crypto(&error))?;
        log_pruned_evidence(anchor, pruned_before, pins.pruned_evidence(anchor));
        let custody = Arc::make_mut(&mut self.custody);
        custody.account_pins.insert(anchor.clone(), pins);
        custody.principals.entry(body.principal_id.clone()).or_insert_with(|| master.clone());
        if outcome == PinOutcome::Advanced {
            if verified.capacity_pressure().any() {
                tracing::warn!(
                    "custody authority reached eighty percent capacity; prioritize revocations"
                );
                tracing::debug!(account_anchor = %anchor, "custody authority capacity ids");
            }
            custody.records.insert(anchor.clone(), publication.clone());
        }
        if let PinOutcome::Fenced(alert) = &outcome {
            log_conflict(alert);
        }
        Ok(outcome)
    }
}
fn require_publish_base(
    outcome: &PinOutcome,
    previous: Option<&Envelope<DeviceSet>>,
    publication: &CustodyPublication,
) -> Result<(), NodeCoreError> {
    // Preserve same-epoch conflict evidence before checking a newer write's base.
    if *outcome == PinOutcome::Advanced
        && let Some(previous) = previous
    {
        let same_master =
            previous.body.master_certificate == publication.record.body.master_certificate;
        if same_master
            && publication.record.body.master_certificate.body.custody_kind
                == ramflux_protocol::custody::CustodyKind::LocalHuman
        {
            let current_hash = ramflux_protocol::custody::object_hash(previous)
                .map_err(|e| reject(&e.to_string()))?;
            if publication.record.body.previous_record_hash.as_deref()
                != Some(current_hash.as_str())
            {
                return Err(NodeCoreError::CustodyHeadChanged);
            }
            if ramflux_crypto::custody::verify_branch_extensions(previous, &publication.record)
                .map_err(|e| crypto(&e))?
            {
                ramflux_crypto::custody::verify_branch_renewal_only(previous, &publication.record)
                    .map_err(|e| crypto(&e))?;
            }
        }
    }
    Ok(())
}
impl RouterCore {
    /// True when `anchor` is an account homed on this node: a custody record or a registered
    /// root. The `dm_order` orderer of a group is the home of its smaller anchor.
    #[must_use]
    pub fn homes_anchor(&self, anchor: &str) -> bool {
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let identities = &control.mvp1_identities;
        identities.custody.records.contains_key(anchor)
            || identities.root_public_keys_by_commitment.contains_key(anchor)
    }

    pub(crate) fn custody_anchor_known(&self, anchor: &str) -> bool {
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let custody = &control.mvp1_identities.custody;
        custody.records.contains_key(anchor) || custody.deleted_anchors.contains_key(anchor)
    }

    #[must_use]
    pub fn is_custody_anchor_deleted(&self, anchor: &str) -> bool {
        self.control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mvp1_identities
            .custody
            .deleted_anchors
            .contains_key(anchor)
    }

    #[must_use]
    pub fn deleted_account_tombstone(
        &self,
        anchor: &str,
    ) -> Option<crate::DeletedAccountTombstoneV1> {
        self.control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mvp1_identities
            .custody
            .deleted_anchors
            .get(anchor)
            .cloned()
    }

    pub(crate) fn check_account_delete_continuity(
        &self,
        anchor: &str,
        authorization: &ramflux_protocol::custody::AccountDeleteAuthorizationV1,
        verified: &VerifiedRecord,
    ) -> Result<bool, ramflux_protocol::custody::CustodyRefusal> {
        use ramflux_protocol::custody::CustodyRefusal;
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &control.mvp1_identities;
        if registry.signed_device_sets.contains_key(anchor)
            || registry.root_public_keys_by_commitment.contains_key(anchor)
        {
            return Err(CustodyRefusal::InvalidInput);
        }
        let body = &verified.envelope().body;
        registry
            .check_principal_root_ownership(
                &body.principal_id,
                &body.master_certificate.body.master_public_key,
            )
            .map_err(|_| CustodyRefusal::PrincipalIdTaken)?;
        let Some(stored) = registry.custody.records.get(anchor) else {
            return Ok(false);
        };
        if stored.record.body.principal_id != body.principal_id {
            return Err(CustodyRefusal::BindingRefused);
        }
        if authorization.body.device_set_epoch < stored.record.body.device_set_epoch {
            return Err(CustodyRefusal::StaleAuthorityEpoch);
        }
        if authorization.body.device_set_epoch == stored.record.body.device_set_epoch {
            let stored_hash = ramflux_protocol::custody::object_hash(&stored.record)
                .map_err(|_| CustodyRefusal::InvalidInput)?;
            if stored_hash != authorization.body.custody_record_hash {
                return Err(CustodyRefusal::StaleAuthorityEpoch);
            }
        }
        let mut pins = registry.custody.pins_for(anchor);
        match pins.observe_with_previous(verified, Some(&stored.record)) {
            Ok(PinOutcome::Advanced | PinOutcome::Unchanged) => Ok(true),
            Ok(PinOutcome::Fenced(_)) | Err(_) => Err(CustodyRefusal::StaleAuthorityEpoch),
        }
    }

    pub(crate) fn stored_custody_epoch_and_targets(
        &self,
        anchor: &str,
    ) -> (Option<u64>, Vec<String>) {
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(stored) = control.mvp1_identities.custody.records.get(anchor) else {
            return (None, Vec::new());
        };
        let targets = stored
            .record
            .body
            .devices
            .iter()
            .filter_map(|d| ramflux_protocol::qualified_device_id(anchor, &d.device_id).ok())
            .collect();
        (Some(stored.record.body.device_set_epoch), targets)
    }

    /// Return the first complete authenticated conflict pair retained for a fenced range.
    #[must_use]
    pub fn custody_conflict_evidence(
        &self,
        anchor: &str,
        range: u64,
    ) -> Option<CustodyConflictEvidence> {
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        control.mvp1_identities.custody.conflict_evidence(anchor, range).cloned()
    }
    /// Verify and persist head/mode pins atomically, including valid equivocation fences.
    /// # Errors
    /// Rejects invalid/stale/migrated authority or durable write failures.
    pub fn publish_custody_record(
        &self,
        publication: &CustodyPublication,
        now: u64,
        store: &RouterRedbStore,
    ) -> Result<Envelope<DeviceSet>, NodeCoreError> {
        self.publish_custody_record_from(
            publication,
            now,
            store,
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )
    }
    /// Publish with durable network-prefix and node-wide new-principal admission.
    /// # Errors
    /// Rejects bad authority, ownership conflicts, exhausted budgets and durable failures.
    pub fn publish_custody_record_from(
        &self,
        publication: &CustodyPublication,
        now: u64,
        store: &RouterRedbStore,
        source: std::net::IpAddr,
    ) -> Result<Envelope<DeviceSet>, NodeCoreError> {
        // Share the existing logical root writer lease with home cutover. No control mutex
        // or database transaction is retained during notification RPCs. This closes the
        // durable-commit/cache-apply gap for competing human heads, including fork evidence.
        let _root = if publication.record.body.master_certificate.body.custody_kind
            == ramflux_protocol::custody::CustodyKind::LocalHuman
        {
            Some(store.migration_root_barrier(&publication.record.body.account_anchor).map_err(
                |error| match error {
                    NodeCoreError::HomeMigration(
                        ramflux_protocol::home_migration::Refusal::MigrationInProgress,
                    ) => NodeCoreError::Capacity { resource: "custody publication writer" },
                    error => error,
                },
            )?)
        } else {
            None
        };
        for _ in 0..3 {
            match self.publish_custody_once(publication, now, store, source) {
                Err(NodeCoreError::SendAuthority(
                    crate::send_authority::SendAuthorityError::Conflict,
                )) => {
                    if let Some(state) =
                        store.custody_account_state(&publication.record.body.account_anchor)?
                    {
                        let mut control =
                            self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        let registry = &mut control.mvp1_identities;
                        let pins =
                            registry.custody.pins_for(&publication.record.body.account_anchor);
                        if state
                            .pins
                            .require_floor(&pins, &publication.record.body.account_anchor)
                            .is_ok()
                        {
                            registry.apply_custody_account(
                                publication.record.body.account_anchor.clone(),
                                state,
                            )?;
                        }
                    }
                }
                result => return result,
            }
        }
        Err(NodeCoreError::Capacity { resource: "custody publication changed" })
    }
    #[allow(clippy::too_many_lines, reason = "serialized custody publication and pin observation")]
    fn publish_custody_once(
        &self,
        publication: &CustodyPublication,
        now: u64,
        store: &RouterRedbStore,
        source: std::net::IpAddr,
    ) -> Result<Envelope<DeviceSet>, NodeCoreError> {
        let mut control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &mut control.mvp1_identities;
        let anchor = &publication.record.body.account_anchor;
        if registry.custody.deleted_anchors.contains_key(anchor) {
            return Err(NodeCoreError::AccountDeleted);
        }
        if registry.signed_device_sets.contains_key(anchor)
            || registry.root_public_keys_by_commitment.contains_key(anchor)
        {
            return Err(reject("legacy-to-custody migration is not enabled"));
        }
        if store.home_migration_blocks_recovery(anchor)?
            && let Some(old) = registry.custody.records.get(anchor)
            && ramflux_protocol::custody::object_hash(&old.record.body.master_certificate)
                .map_err(|e| reject(&e.to_string()))?
                != ramflux_protocol::custody::object_hash(
                    &publication.record.body.master_certificate,
                )
                .map_err(|e| reject(&e.to_string()))?
        {
            return Err(NodeCoreError::HomeMigration(
                ramflux_protocol::home_migration::Refusal::MigrationInProgress,
            ));
        }
        let verified = registry.verify_custody(publication, now)?;
        let body = &publication.record.body;
        registry.check_principal_root_ownership(
            &body.principal_id,
            &body.master_certificate.body.master_public_key,
        )?;
        refuse_inoperable_headless(registry, store, publication, now)?;
        let expected =
            registry.custody.records.get(anchor).map(|publication| CustodyAccountState {
                publication: publication.clone(),
                pins: registry.custody.pins_for(anchor),
            });
        let mut pins = registry.custody.pins_for(anchor);
        let previous = registry.custody.records.get(anchor).map(|entry| &entry.record);
        let pruned_before = pins.pruned_evidence(anchor);
        let outcome =
            pins.observe_with_previous(&verified, previous).map_err(|error| crypto(&error))?;
        require_publish_base(&outcome, previous, publication)?;
        if outcome == PinOutcome::Unchanged {
            return Ok(publication.record.clone());
        }
        let accepted = if matches!(outcome, PinOutcome::Fenced(_)) {
            registry
                .custody
                .records
                .get(anchor)
                .cloned()
                .ok_or_else(|| reject("fenced head unavailable"))?
        } else {
            publication.clone()
        };
        log_pruned_evidence(anchor, pruned_before, pins.pruned_evidence(anchor));
        let state = CustodyAccountState { publication: accepted, pins };
        let is_new = !registry.custody.records.contains_key(anchor);
        if is_new && registry.custody.records.len() >= 65_536 {
            crate::custody_budget_log::refuse(
                "account_count",
                registry.custody.records.len(),
                65_536,
                ramflux_protocol::custody::CustodyRefusal::Capacity,
                None,
            );
            return Err(crate::NodeCoreError::Capacity { resource: "custody account count" });
        }
        if verified.capacity_pressure().any() {
            tracing::warn!(
                "custody authority reached eighty percent capacity; prioritize revocations"
            );
            tracing::debug!(account_anchor=%anchor, "custody authority capacity ids");
        }
        drop(control);
        store.record_custody_account(crate::router_store::CustodyAccountWrite {
            anchor,
            state: &state,
            expected: expected.as_ref(),
            is_new,
            source,
            now,
        })?;
        let mut control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &mut control.mvp1_identities;
        // Another already-committed publication may have advanced the in-memory view.
        let current = registry.custody.records.get(anchor).map(|publication| CustodyAccountState {
            publication: publication.clone(),
            pins: registry.custody.pins_for(anchor),
        });
        if current == expected || current.as_ref() == Some(&state) {
            registry.apply_custody_account(anchor.clone(), state)?;
        }
        // Native custody does not change the legacy delivery-key migration read snapshot.
        if let PinOutcome::Fenced(alert) = outcome {
            log_conflict(&alert);
            return Err(NodeCoreError::CustodyConflict { alert: Box::new(alert) });
        }
        Ok(publication.record.clone())
    }
    /// Return only the current unfenced head, rechecking signatures and leases at use time.
    /// # Errors
    /// Rejects fenced or malformed persisted authority.
    pub fn custody_record(
        &self,
        anchor: &str,
        now: u64,
    ) -> Result<Option<CustodyPublication>, NodeCoreError> {
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &control.mvp1_identities;
        let Some(publication) = registry.custody.records.get(anchor) else {
            return Ok(None);
        };
        let verified = registry.verify_custody(publication, now)?;
        registry.custody.require_current(&verified).map_err(|error| crypto(&error))?;
        Ok(Some(publication.clone()))
    }
}

impl RouterCore {
    pub(crate) fn verify_custody_possession_authority(
        &self,
        publication: &CustodyPublication,
        now: u64,
        require_current: bool,
    ) -> Result<VerifiedRecord, NodeCoreError> {
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &control.mvp1_identities;
        let verified = registry.verify_custody(publication, now)?;
        if require_current {
            registry.custody.require_current(&verified).map_err(|error| crypto(&error))?;
        }
        Ok(verified)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustodyAccountState {
    pub publication: CustodyPublication,
    pub pins: AuthorityPins,
}
impl IdentityRegistry {
    pub(crate) fn apply_custody_account(
        &mut self,
        anchor: String,
        state: CustodyAccountState,
    ) -> Result<(), NodeCoreError> {
        let body = &state.publication.record.body;
        if anchor != body.account_anchor {
            return Err(reject("custody durable account key mismatch"));
        }
        self.check_principal_root_ownership(
            &body.principal_id,
            &body.master_certificate.body.master_public_key,
        )?;
        let custody = Arc::make_mut(&mut self.custody);
        custody
            .principals
            .entry(body.principal_id.clone())
            .or_insert_with(|| body.master_certificate.body.master_public_key.clone());
        custody.account_pins.insert(anchor.clone(), state.pins);
        custody.records.insert(anchor, state.publication);
        Ok(())
    }

    pub(crate) fn apply_deleted_account_tombstone(
        &mut self,
        anchor: String,
        tombstone: crate::DeletedAccountTombstoneV1,
    ) -> Result<(), NodeCoreError> {
        if anchor != tombstone.account_anchor {
            return Err(reject("custody durable tombstone key mismatch"));
        }
        let custody = Arc::make_mut(&mut self.custody);
        custody.records.remove(&anchor);
        custody.deleted_anchors.insert(anchor, tombstone);
        Ok(())
    }
}

impl RouterCore {
    /// Loan the node's own verified, durably pinned current native head for one bounded
    /// data-relay decision. Authenticate the role token before this call. The callback
    /// must not perform network or bulk disk I/O while holding the native authority owner.
    /// # Errors
    /// Refuses absent, stale, forked or unavailable native authority with `HeadChanged`.
    pub fn with_current_pairing_authority<T>(
        &self,
        anchor: &str,
        now: u64,
        work: impl FnOnce(&VerifiedRecord) -> Result<T, crate::pairing_relay::PairingRelayError>,
    ) -> Result<T, crate::pairing_relay::PairingRelayError> {
        self.with_migration_authority(anchor, now, |verified, _| Ok(work(verified)))
            .map_err(|_| crate::pairing_relay::PairingRelayError::HeadChanged)?
    }

    pub(crate) fn with_migration_authority<T>(
        &self,
        anchor: &str,
        now: u64,
        work: impl FnOnce(&VerifiedRecord, &CustodyPublication) -> Result<T, NodeCoreError>,
    ) -> Result<T, NodeCoreError> {
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &control.mvp1_identities;
        let publication = registry
            .custody
            .records
            .get(anchor)
            .ok_or_else(|| reject("migration local authority unavailable"))?;
        let verified = registry.verify_custody(publication, now)?;
        registry.custody.require_current(&verified).map_err(|e| crypto(&e))?;
        // Hold the same authority lock through the durable home transition.
        work(&verified, publication)
    }
}

fn log_pruned_evidence(anchor: &str, before: u64, after: u64) {
    if after > before {
        tracing::warn!(
            dropped = after - before,
            "dropped older custody conflict evidence to enforce retention bounds"
        );
        tracing::debug!(account_anchor = %anchor, "dropped custody conflict evidence ids");
    }
}

fn log_conflict(alert: &ramflux_crypto::custody::CustodyConflictAlert) {
    tracing::error!(
        account_anchor = %alert.account_anchor,
        range_index = alert.range_index,
        conflict_kind = ?alert.kind,
        accepted_record_hash = %alert.accepted_record_hash,
        conflicting_record_hash = %alert.conflicting_record_hash,
        "custody authority conflict requires operator review and a new master certificate"
    );
}

impl RouterCore {
    /// Import only A-attested authority together with B's admission, never on a failed prepare.
    /// The caller must verify the admitted A pin and attestation before entering this boundary.
    /// # Errors
    /// Rejects stale/forked/mixed-mode authority, ownership conflicts and failed reservations.
    #[allow(clippy::too_many_lines, reason = "serialized destination home migration admission")]
    pub fn admit_home_migration(
        &self,
        store: &RouterRedbStore,
        node: &crate::MigrationNode,
        admission: crate::MigrationAdmission<'_>,
        now: u64,
    ) -> Result<
        ramflux_protocol::home_migration::Signed<ramflux_protocol::home_migration::Offer>,
        NodeCoreError,
    > {
        let crate::MigrationAdmission { publication, prepare: input, source } = admission;
        let _root = store.migration_root_barrier(&publication.record.body.account_anchor)?;
        let mut control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &mut control.mvp1_identities;
        let body = &publication.record.body;
        let anchor = &body.account_anchor;
        if registry.signed_device_sets.contains_key(anchor)
            || registry.root_public_keys_by_commitment.contains_key(anchor)
        {
            return Err(reject("legacy-to-custody migration is not enabled"));
        }
        if store.home_migration_blocks_recovery(anchor)?
            && let Some(old) = registry.custody.records.get(anchor)
            && ramflux_protocol::custody::object_hash(&old.record.body.master_certificate)
                .map_err(|e| reject(&e.to_string()))?
                != ramflux_protocol::custody::object_hash(&body.master_certificate)
                    .map_err(|e| reject(&e.to_string()))?
        {
            return Err(NodeCoreError::HomeMigration(
                ramflux_protocol::home_migration::Refusal::MigrationInProgress,
            ));
        }
        let verified = registry.verify_custody(publication, now)?;
        registry.check_principal_root_ownership(
            &body.principal_id,
            &body.master_certificate.body.master_public_key,
        )?;
        let expected =
            registry.custody.records.get(anchor).map(|publication| CustodyAccountState {
                publication: publication.clone(),
                pins: registry.custody.pins_for(anchor),
            });
        let mut pins = registry.custody.pins_for(anchor);
        let previous = registry.custody.records.get(anchor).map(|entry| &entry.record);
        let pruned_before = pins.pruned_evidence(anchor);
        let outcome = pins.observe_with_previous(&verified, previous).map_err(|e| crypto(&e))?;
        log_pruned_evidence(anchor, pruned_before, pins.pruned_evidence(anchor));
        if let PinOutcome::Fenced(alert) = outcome {
            let accepted = registry
                .custody
                .records
                .get(anchor)
                .cloned()
                .ok_or_else(|| reject("fenced head unavailable"))?;
            let state = CustodyAccountState { publication: accepted, pins };
            drop(control);
            store.record_custody_account(crate::router_store::CustodyAccountWrite {
                anchor,
                state: &state,
                expected: expected.as_ref(),
                is_new: false,
                source,
                now,
            })?;
            let mut control =
                self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            control.mvp1_identities.apply_custody_account(anchor.clone(), state)?;
            log_conflict(&alert);
            return Err(NodeCoreError::CustodyConflict { alert: Box::new(alert) });
        }
        let is_new = !registry.custody.records.contains_key(anchor);
        if is_new && registry.custody.records.len() >= 65_536 {
            return Err(NodeCoreError::Capacity { resource: "custody account count" });
        }
        let state = CustodyAccountState { publication: publication.clone(), pins };
        if outcome != PinOutcome::Unchanged {
            store.prune_custody_history(now)?;
        }
        drop(control);
        let prepared = if outcome == PinOutcome::Unchanged {
            Vec::new()
        } else {
            store.prepare_notify_owner(&state, now)?
        };
        let tx = store.begin_write().map_err(|e| reject(&e.to_string()))?;
        let offer = crate::home_migration_store::destination::prepare_in_transaction(
            &tx, node, input, &verified, now,
        )?;
        if outcome != PinOutcome::Unchanged {
            store.record_custody_account_in_tx(
                &tx,
                crate::router_store::CustodyAccountWrite {
                    anchor,
                    state: &state,
                    expected: expected.as_ref(),
                    is_new,
                    source,
                    now,
                },
            )?;
        }
        let committed = RouterRedbStore::commit_notify_owner(&tx, &prepared)?;
        crate::home_migration_store::commit_transition(store, tx)?;
        store.publish_notify_owner(&prepared, &committed)?;
        store.refresh_migration_root(anchor)?;
        if outcome != PinOutcome::Unchanged {
            store.observe_custody_publication_commit();
            self.install_committed_custody(anchor, state, expected.as_ref())?;
        }
        Ok(offer)
    }
    fn install_committed_custody(
        &self,
        anchor: &str,
        state: CustodyAccountState,
        expected: Option<&CustodyAccountState>,
    ) -> Result<(), NodeCoreError> {
        let mut control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &mut control.mvp1_identities;
        let current = registry.custody.records.get(anchor).map(|publication| CustodyAccountState {
            publication: publication.clone(),
            pins: registry.custody.pins_for(anchor),
        });
        if current.as_ref() == expected || current.as_ref() == Some(&state) {
            registry.apply_custody_account(anchor.to_owned(), state)?;
        }
        Ok(())
    }
}

impl RouterCore {
    pub(crate) fn verify_migration_possession_authority(
        &self,
        publication: &CustodyPublication,
        now: u64,
    ) -> Result<VerifiedRecord, NodeCoreError> {
        let control = self.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = &control.mvp1_identities;
        let verified = registry.verify_custody(publication, now)?;
        if verified.envelope().body.principal_kind != ramflux_protocol::PrincipalKind::Human
            || verified.envelope().body.master_certificate.body.custody_kind
                != ramflux_protocol::custody::CustodyKind::LocalHuman
        {
            return Err(NodeCoreError::HomeMigration(
                ramflux_protocol::home_migration::Refusal::CustodyApprovalRequired,
            ));
        }
        let mut pins = registry.custody.pins_for(&publication.record.body.account_anchor);
        let previous = registry
            .custody
            .records
            .get(&publication.record.body.account_anchor)
            .map(|entry| &entry.record);
        if let PinOutcome::Fenced(alert) =
            pins.observe_with_previous(&verified, previous).map_err(|e| crypto(&e))?
        {
            log_conflict(&alert);
            return Err(NodeCoreError::CustodyConflict { alert: Box::new(alert) });
        }
        Ok(verified)
    }
}
