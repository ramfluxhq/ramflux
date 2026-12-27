// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Candidate dm/group/own recipient target selection (S10a P05).
//!
//! Activated producers select current native cohorts and refuse unsupported content layers.
use crate::client::identity_authority::VerifiedLayerRoster;
use crate::prekey::SdkDeviceManifestResponse;
use crate::{RamfluxClient, SdkError};
use ramflux_crypto::custody::VerifiedRecord;
use ramflux_protocol::message::KindId;
use ramflux_protocol::message::registry::{COMPILED_LAYER, PROFILE_FLOOR, kind_binding};
use serde_json::json;
use std::collections::BTreeSet;

/// Fixed local retry hint for a layer refusal. It reveals nothing about the peer and promises
/// no completion deadline.
pub(crate) const RETRY_AFTER_MS: u64 = 1000;

/// Send fan-out that applies the same fresh-cohort rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FanoutScope {
    Dm,
    OwnCopy,
}

/// Verified declaration fields used for above-floor selection.
///
/// Fields stay private so a fresh view cannot be built from unverified bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LayerView {
    max_layer: u32,
    valid_from: u64,
    valid_until: u64,
}

impl LayerView {
    fn from_window((max_layer, valid_from, valid_until): (u32, u64, u64)) -> Self {
        Self { max_layer, valid_from, valid_until }
    }

    /// Inclusive selection window across the active `"message"` branch certificate lease once
    /// `declaration.issued_at <= now`; P04 already enforced layer bounds and the 24 h declaration
    /// signature window at custody verification time.
    #[must_use]
    fn is_fresh(self, now: u64) -> bool {
        self.valid_from <= now && now <= self.valid_until
    }
}

/// One recipient device plus an optional current verified declaration.
///
/// A declaration is present only when the constructor received a [`VerifiedLayerRoster`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TargetDevice {
    account_anchor: String,
    device_id: String,
    device_epoch: u64,
    declaration: Option<LayerView>,
}

impl TargetDevice {
    /// Device without a verified declaration (legacy, missing, or refused authority).
    fn without_declaration(account_anchor: String, device_id: String, device_epoch: u64) -> Self {
        Self { account_anchor, device_id, device_epoch, declaration: None }
    }

    /// Layer and epoch come only from a P04-verified roster (plus optional verified own-sibling
    /// branch renewal when the primary is offline). Unverified bytes never enter.
    fn from_verified_roster(
        root: &str,
        device_id: &str,
        roster: Option<&VerifiedLayerRoster>,
        now: u64,
        observed_sibling: Option<(u32, u64, u64)>,
    ) -> Self {
        let Some(roster) = roster else {
            return Self::without_declaration(root.to_owned(), device_id.to_owned(), 0);
        };
        let device = roster.device(device_id);
        let endorsed =
            roster.authorize_message_device(device_id, now).and_then(|auth| auth.endorsed_layer);
        let merged = match (endorsed, observed_sibling) {
            (Some(end), Some(obs)) if obs.0 >= end.0 => Some(obs),
            (Some(end), _) => Some(end),
            (None, Some(obs)) => Some(obs),
            (None, None) => None,
        };
        Self {
            account_anchor: root.to_owned(),
            device_id: device_id.to_owned(),
            device_epoch: device.map_or(0, |row| row.device_epoch),
            declaration: merged.map(LayerView::from_window),
        }
    }

    fn key(&self) -> TargetKey {
        TargetKey {
            account_anchor: self.account_anchor.clone(),
            device_id: self.device_id().to_owned(),
            device_epoch: self.device_epoch(),
        }
    }

    #[must_use]
    pub(crate) fn device_id(&self) -> &str {
        &self.device_id
    }

    #[must_use]
    pub(crate) fn device_epoch(&self) -> u64 {
        self.device_epoch
    }
}

/// Stable identity for one device in a representation.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct TargetKey {
    pub account_anchor: String,
    pub device_id: String,
    pub device_epoch: u64,
}

/// Signed membership/epoch snapshot used for the pre-send recheck.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MembershipSnapshot {
    pub epoch: u64,
    pub devices: BTreeSet<TargetKey>,
}

/// Inputs for one logical event's candidate fan-out.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SelectionRequest {
    pub scope: FanoutScope,
    pub kind: KindId,
    pub logical_event_id: String,
    pub now_unix: u64,
    pub source_compiled_support: u32,
    pub source: TargetDevice,
    pub targets: Vec<TargetDevice>,
    pub membership: MembershipSnapshot,
    pub variant_counter_high_water: u64,
}

/// How one representation is encoded. Structural kinds have no text arm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Encoding {
    Typed { kind: KindId, layer: u32 },
    PeerUpgradeRequired,
}

/// One distinct plaintext/ciphertext variant of a logical event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Representation {
    pub variant_counter: u64,
    pub selected_layer: u32,
    pub encoding: Encoding,
    pub targets: BTreeSet<TargetKey>,
}

/// Candidate assignment: shared logical id, isolated stale-F variants.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SelectionPlan {
    pub logical_event_id: String,
    pub scope: FanoutScope,
    pub membership: MembershipSnapshot,
    pub fresh_cohort_layer: Option<u32>,
    pub representations: Vec<Representation>,
    pub variant_counter_high_water: u64,
}

/// Map a kind onto an admitted layer. Never substitutes text for a control.
/// # Errors
/// Rejects the unspecified kind id.
pub(crate) fn encoding_for(kind: KindId, selected_layer: u32) -> Result<Encoding, SdkError> {
    if kind == KindId::KindUnspecified {
        return Err(invalid_kind());
    }
    let number = u32::try_from(i32::from(kind)).map_err(|_| invalid_kind())?;
    let Some(binding) = kind_binding(number) else {
        return Err(invalid_kind());
    };
    if selected_layer < PROFILE_FLOOR || selected_layer < binding.first_layer {
        return Ok(Encoding::PeerUpgradeRequired);
    }
    Ok(Encoding::Typed { kind, layer: selected_layer })
}

/// Partition fresh vs stale targets and assign distinct variant counters.
/// # Errors
/// Refuses a compiled maximum below the admitted floor, or an unspecified kind.
#[must_use = "selection must be retained until submit or rebuilt"]
pub(crate) fn select(request: &SelectionRequest) -> Result<SelectionPlan, SdkError> {
    if request.source_compiled_support < PROFILE_FLOOR {
        return Err(peer_upgrade());
    }
    encoding_for(request.kind, PROFILE_FLOOR)?;
    let compiled = request.source_compiled_support.min(COMPILED_LAYER);
    let source_cap = request
        .source
        .declaration
        .filter(|view| view.is_fresh(request.now_unix))
        .map_or(compiled, |view| compiled.min(view.max_layer).max(PROFILE_FLOOR));
    let (fresh, stale) = partition_targets(&request.targets, request.now_unix, source_cap);
    let fresh_cohort_layer = fresh.iter().map(|(_, layer)| *layer).min();
    let mut representations = Vec::new();
    let mut counter = request.variant_counter_high_water;
    if let Some(layer) = fresh_cohort_layer {
        let targets = fresh.into_iter().map(|(key, _)| key).collect();
        push_representation(&mut representations, &mut counter, request.kind, layer, targets)?;
    }
    if !stale.is_empty() {
        push_representation(
            &mut representations,
            &mut counter,
            request.kind,
            PROFILE_FLOOR,
            stale,
        )?;
    }
    Ok(SelectionPlan {
        logical_event_id: request.logical_event_id.clone(),
        scope: request.scope,
        membership: request.membership.clone(),
        fresh_cohort_layer,
        representations,
        variant_counter_high_water: counter,
    })
}

/// Rebuild unsubmitted variants when membership or declarations change.
/// # Errors
/// Propagates [`select`] failures after a membership or declaration change.
#[must_use = "rebuilt plans replace the unsubmitted assignment"]
pub(crate) fn recheck(
    plan: &SelectionPlan,
    request: &SelectionRequest,
) -> Result<SelectionPlan, SdkError> {
    let mut probe = request.clone();
    plan.logical_event_id.clone_into(&mut probe.logical_event_id);
    probe.variant_counter_high_water = 0;
    let probed = select(&probe)?;
    if assignment_equal(plan, &probed) {
        return Ok(plan.clone());
    }
    probe.variant_counter_high_water = plan.variant_counter_high_water;
    select(&probe)
}

fn partition_targets(
    targets: &[TargetDevice],
    now: u64,
    source_cap: u32,
) -> (Vec<(TargetKey, u32)>, BTreeSet<TargetKey>) {
    let mut fresh = Vec::new();
    let mut stale = BTreeSet::new();
    for target in targets {
        match target.declaration.filter(|view| view.is_fresh(now)) {
            Some(view) => {
                let layer = view.max_layer.min(source_cap).max(PROFILE_FLOOR);
                fresh.push((target.key(), layer));
            }
            None => {
                stale.insert(target.key());
            }
        }
    }
    (fresh, stale)
}

fn push_representation(
    representations: &mut Vec<Representation>,
    counter: &mut u64,
    kind: KindId,
    layer: u32,
    targets: BTreeSet<TargetKey>,
) -> Result<(), SdkError> {
    *counter = counter.checked_add(1).ok_or_else(counter_overflow)?;
    representations.push(Representation {
        variant_counter: *counter,
        selected_layer: layer,
        encoding: encoding_for(kind, layer)?,
        targets,
    });
    Ok(())
}

fn assignment_equal(left: &SelectionPlan, right: &SelectionPlan) -> bool {
    let fingerprint = |plan: &SelectionPlan| {
        plan.representations
            .iter()
            .map(|row| (row.selected_layer, row.encoding, row.targets.clone()))
            .collect::<Vec<_>>()
    };
    left.logical_event_id == right.logical_event_id
        && left.scope == right.scope
        && left.membership == right.membership
        && fingerprint(left) == fingerprint(right)
}

pub(crate) fn require_layer(plan: Option<SelectionPlan>, required: u32) -> Result<(), SdkError> {
    if let Some(plan) = plan
        && plan.representations.iter().all(|row| {
            row.selected_layer >= required && matches!(row.encoding, Encoding::Typed { .. })
        })
    {
        return Ok(());
    }
    Err(SdkError::LocalBusRefused {
        code: "PeerUpgradeRequired".into(),
        message: format!(
            "content requires a verified message layer {required}; no representation fallback is permitted"
        ),
        body: Box::new(json!({"required_layer":required,"retry_after_ms":RETRY_AFTER_MS})),
    })
}

fn peer_upgrade() -> SdkError {
    SdkError::LocalBusRefused {
        code: "PeerUpgradeRequired".into(),
        message: "admitted clients must support the profile floor".into(),
        body: Box::new(json!({})),
    }
}

fn invalid_kind() -> SdkError {
    SdkError::LocalBusRefused {
        code: "ValidationFailed".into(),
        message: "message kind is not a supported constructor".into(),
        body: Box::new(json!({})),
    }
}

fn counter_overflow() -> SdkError {
    SdkError::LocalBusRefused {
        code: "ValidationFailed".into(),
        message: "variant counter overflow".into(),
        body: Box::new(json!({})),
    }
}

fn unix_now() -> Result<u64, SdkError> {
    u64::try_from(crate::time::now_unix_timestamp()).map_err(|_| SdkError::CustodySetupInvalid)
}

/// Map a live send route onto the inner kind used for candidate encoding.
#[must_use]
pub(crate) fn kind_id_for_route(kind: &crate::client::routed::Kind) -> KindId {
    match kind {
        crate::client::routed::Kind::Control => KindId::KindControl,
        crate::client::routed::Kind::Receipt => KindId::KindReceipt,
        crate::client::routed::Kind::Direct => KindId::KindMessage,
    }
}

/// Select, then re-read membership and recheck so a submit-time change rebuilds counters.
fn select_with_current_membership(
    build: impl Fn() -> Result<SelectionRequest, SdkError>,
) -> Result<SelectionPlan, SdkError> {
    let plan = select(&build()?)?;
    recheck(&plan, &build()?)
}

impl RamfluxClient {
    /// Run candidate selection only when the live profile is message schema v1.
    ///
    /// The request closure is skipped while the gate is off so live send bytes
    /// stay unchanged. When the gate is on, membership is read twice: once to
    /// select, then again so [`recheck`] sees the current roster.
    /// # Errors
    /// Propagates request construction or [`select`] failures when the gate is on.
    pub(crate) fn candidate_target_plan(
        build: impl Fn() -> Result<SelectionRequest, SdkError>,
    ) -> Result<Option<SelectionPlan>, SdkError> {
        Ok(Some(select_with_current_membership(build)?))
    }

    /// DM layer gate. A refusal also asks for the recipient's current manifest, so a declaration
    /// published after the cached copy was fetched becomes visible without a send-time fetch.
    pub(crate) fn require_dm_layer(
        &self,
        message: &crate::GatewayDirectMessage,
        plan: Option<SelectionPlan>,
        required: u32,
    ) -> Result<(), SdkError> {
        let result = require_layer(plan, required);
        if result.is_err()
            && let Ok(recipient) = Self::qualified_recipient(message)
            && let Ok(Some((root, _))) = ramflux_protocol::parse_qualified_device_id(&recipient)
        {
            self.manifest_demand.request(&root);
        }
        result
    }

    /// Checks whether one same-root sibling has a fresh verified message-layer declaration at or
    /// above `required_layer`, matching the per-target gate enforced during own-copy sealing.
    pub(crate) fn own_sibling_supports_layer(
        &self,
        root: &str,
        source_device_id: &str,
        sibling_device_id: &str,
        kind: KindId,
        required_layer: u32,
    ) -> Result<bool, SdkError> {
        if required_layer <= PROFILE_FLOOR {
            return Ok(true);
        }
        #[cfg(test)]
        if Self::allows_invalid_header_fixture() {
            return Ok(true);
        }
        let plan = Self::candidate_target_plan(|| {
            self.pair_selection_request(
                FanoutScope::Dm,
                kind,
                "own-copy-layer-probe",
                (root, source_device_id),
                (root, sibling_device_id),
            )
        })?;
        match require_layer(plan, required_layer) {
            Ok(()) => Ok(true),
            Err(SdkError::LocalBusRefused { ref code, .. }) if code == "PeerUpgradeRequired" => {
                self.manifest_demand.request(root);
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Returns `true` when `sibling_device_id` is explicitly revoked in the current custody record.
    pub(crate) fn own_sibling_is_revoked(
        &self,
        root: &str,
        sibling_device_id: &str,
    ) -> Result<bool, SdkError> {
        let now = unix_now()?;
        Ok(self
            .current_custody_authority(root, now)?
            .is_some_and(|verified| verified.revoked_ids().contains(sibling_device_id)))
    }

    pub(crate) fn dm_selection_request(
        &self,
        message: &crate::GatewayDirectMessage,
        kind: KindId,
    ) -> Result<SelectionRequest, SdkError> {
        let local = self.owned_device_identity()?;
        let recipient = Self::qualified_recipient(message)?;
        let (root, device) =
            ramflux_protocol::parse_qualified_device_id(&recipient)?.ok_or_else(|| {
                crate::client::identity_authority::invalid("recipient device required")
            })?;
        self.pair_selection_request(
            FanoutScope::Dm,
            kind,
            &message.message_id,
            (local.root_commitment(), local.device_id()),
            (&root, &device),
        )
    }

    #[cfg(test)]
    pub(crate) fn own_copy_selection_request(
        logical_event_id: &str,
        source_device_id: &str,
        manifest: &SdkDeviceManifestResponse,
        kind: KindId,
    ) -> Result<SelectionRequest, SdkError> {
        Self::build_own_copy_selection_request(
            None,
            logical_event_id,
            source_device_id,
            manifest,
            kind,
        )
    }

    pub(crate) fn own_copy_selection_request_for_client(
        &self,
        logical_event_id: &str,
        source_device_id: &str,
        manifest: &SdkDeviceManifestResponse,
        kind: KindId,
    ) -> Result<SelectionRequest, SdkError> {
        Self::build_own_copy_selection_request(
            Some(self),
            logical_event_id,
            source_device_id,
            manifest,
            kind,
        )
    }

    fn build_own_copy_selection_request(
        client: Option<&Self>,
        logical_event_id: &str,
        source_device_id: &str,
        manifest: &SdkDeviceManifestResponse,
        kind: KindId,
    ) -> Result<SelectionRequest, SdkError> {
        let now = unix_now()?;
        let roster = VerifiedLayerRoster::verify(manifest, now).ok();
        let root = manifest.principal_commitment.as_str();
        let observed_for = |device_id: &str| {
            client.zip(roster.as_ref()).and_then(|(c, verified)| {
                c.observed_own_sibling_layer_window(verified, device_id, now)
            })
        };
        let source = TargetDevice::from_verified_roster(
            root,
            source_device_id,
            roster.as_ref(),
            now,
            observed_for(source_device_id),
        );
        let targets = manifest
            .devices
            .iter()
            .filter(|device| device.device_id != source_device_id)
            .map(|device| {
                TargetDevice::from_verified_roster(
                    root,
                    &device.device_id,
                    roster.as_ref(),
                    now,
                    observed_for(&device.device_id),
                )
            })
            .collect::<Vec<_>>();
        let mut devices = BTreeSet::from([source.key()]);
        devices.extend(targets.iter().map(TargetDevice::key));
        Ok(SelectionRequest {
            scope: FanoutScope::OwnCopy,
            kind,
            logical_event_id: logical_event_id.to_owned(),
            now_unix: now,
            source_compiled_support: COMPILED_LAYER,
            source,
            targets,
            membership: MembershipSnapshot { epoch: 0, devices },
            variant_counter_high_water: 0,
        })
    }

    fn pair_selection_request(
        &self,
        scope: FanoutScope,
        kind: KindId,
        logical_event_id: &str,
        source: (&str, &str),
        target: (&str, &str),
    ) -> Result<SelectionRequest, SdkError> {
        let now = unix_now()?;
        let source = self.cached_target(source.0, source.1, now)?;
        let target = self.cached_target(target.0, target.1, now)?;
        let membership =
            MembershipSnapshot { epoch: 0, devices: BTreeSet::from([source.key(), target.key()]) };
        Ok(SelectionRequest {
            scope,
            kind,
            logical_event_id: logical_event_id.to_owned(),
            now_unix: now,
            source_compiled_support: COMPILED_LAYER,
            source,
            targets: vec![target],
            membership,
            variant_counter_high_water: 0,
        })
    }

    fn cached_target(
        &self,
        root: &str,
        device_id: &str,
        now: u64,
    ) -> Result<TargetDevice, SdkError> {
        let roster = self.cached_roster(root)?;
        let observed = roster
            .as_ref()
            .and_then(|verified| self.observed_own_sibling_layer_window(verified, device_id, now));
        Ok(TargetDevice::from_verified_roster(root, device_id, roster.as_ref(), now, observed))
    }

    /// A refused cache is stale for that member's layer plan.
    pub(crate) fn cached_roster(
        &self,
        root: &str,
    ) -> Result<Option<VerifiedLayerRoster>, SdkError> {
        let now = unix_now()?;
        match self.current_custody_authority(root, now) {
            Ok(Some(verified)) => Ok(Some(VerifiedLayerRoster::from_verified(verified))),
            Err(error) => roster_from_authority_result(Err(error)),
            Ok(None) => {
                if let Some(born) = self
                    .born_v3_account
                    .as_deref()
                    .filter(|born| born.record().body.account_anchor == root)
                    && !born.authority_blocked()
                    && !born.branch_pending()
                    && born.record().body.master_certificate.body.custody_kind
                        == ramflux_protocol::custody::CustodyKind::LocalHuman
                    && let Ok(verified) =
                        ramflux_crypto::custody::verify_record(born.record(), now, None, None)
                {
                    return Ok(Some(VerifiedLayerRoster::from_verified(verified)));
                }
                Ok(None)
            }
        }
    }
}

fn is_storage_or_io(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Storage(_)
            | SdkError::Io(_)
            | SdkError::AccountDbNotUnlocked
            | SdkError::AccountNotOpen(_)
            | SdkError::AccountIndexNotOpen
    )
}

pub(crate) fn roster_from_authority_result(
    result: Result<Option<VerifiedRecord>, SdkError>,
) -> Result<Option<VerifiedLayerRoster>, SdkError> {
    match result {
        Ok(record) => Ok(record.map(VerifiedLayerRoster::from_verified)),
        Err(error) if is_storage_or_io(&error) || matches!(error, SdkError::CustodyForkFenced) => {
            Err(error)
        }
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
#[path = "target_selection_tests.rs"]
mod tests;
