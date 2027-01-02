// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-master branch lease extension without changing device identity or capabilities.
use super::{SelfSigningKey, VerifiedRecord, validate::reject};
use crate::CryptoError;
use ramflux_protocol::{
    DeviceSetStatus, PrincipalKind,
    custody::{
        self, BranchCertificate, CAPABILITY_MOBILE_ACCOUNT_DELETE, DeviceSet, Envelope,
        MigrationState, decode_epoch,
    },
};

/// The bounded lead preserves useful progress even for short branch leases.
#[must_use]
pub fn branch_renewal_due(certificate: &BranchCertificate, now: u64) -> bool {
    let duration = certificate.expires_at.saturating_sub(certificate.not_before);
    let lead = (duration / 4).clamp(1, 604_800);
    now >= certificate.expires_at.saturating_sub(lead)
}

/// Validate lease changes, including authenticated observations that skip heads.
/// Reissuing a certificate with unchanged lease dates is an ordinary authority transition.
/// # Errors
/// Rejects lease rollback or extensions with changed keys/capabilities, reused IDs or duration.
pub fn verify_branch_extensions(
    previous: &Envelope<DeviceSet>,
    next: &Envelope<DeviceSet>,
) -> Result<bool, CryptoError> {
    if previous.body.master_certificate.body.custody_kind != custody::CustodyKind::LocalHuman
        || previous.body.master_certificate != next.body.master_certificate
    {
        return Ok(false);
    }
    let mut changed = false;
    for old in &previous.body.devices {
        let Some(new) = next
            .body
            .devices
            .iter()
            .find(|new| new.device_id == old.device_id && new.device_epoch == old.device_epoch)
        else {
            continue;
        };
        let (Some(before), Some(after)) = (&old.branch_certificate, &new.branch_certificate) else {
            continue;
        };
        if before == after {
            continue;
        }
        // A signed capability update can replace a certificate without renewing its lease.
        if verify_capability_reissue(&before.body, &after.body)? {
            continue;
        }
        if old.status != DeviceSetStatus::Active
            || new.status != DeviceSetStatus::Active
            || old.migration_state != MigrationState::Native
            || new.migration_state != MigrationState::Native
        {
            return Err(reject("branch renewal requires active native device"));
        }
        let mut normalized = after.body.clone();
        normalized.not_before = before.body.not_before;
        normalized.expires_at = before.body.expires_at;
        normalized.cert_id.clone_from(&before.body.cert_id);
        let duration = before
            .body
            .expires_at
            .checked_sub(before.body.not_before)
            .ok_or_else(|| reject("branch lease duration"))?;
        if normalized != before.body
            || duration == 0
            || duration > custody::MAX_BRANCH_LEASE_SECONDS
            || after.body.expires_at.checked_sub(after.body.not_before) != Some(duration)
            || after.body.not_before < before.body.not_before
            || after.body.expires_at <= before.body.expires_at
            || after.body.cert_id == before.body.cert_id
        {
            return Err(reject("non-monotonic branch lease renewal"));
        }
        changed = true;
    }
    Ok(changed)
}

// An ordinary reissue may change capabilities and its signed certificate ID only.
// Equal lease dates must never bypass the certificate's immutable identity checks.
pub(super) fn verify_capability_reissue(
    before: &BranchCertificate,
    after: &BranchCertificate,
) -> Result<bool, CryptoError> {
    if before.not_before != after.not_before || before.expires_at != after.expires_at {
        return Ok(false);
    }
    let mut fixed = after.clone();
    fixed.capabilities.clone_from(&before.capabilities);
    fixed.cert_id.clone_from(&before.cert_id);
    if fixed != *before {
        return Err(reject("branch certificate identity changed"));
    }
    Ok(true)
}

/// Enforce the closed renewal-only publication vocabulary on the actual current head.
/// # Errors
/// Rejects unrelated head mutations or a declaration signed for another device.
pub fn verify_branch_renewal_only(
    previous: &Envelope<DeviceSet>,
    next: &Envelope<DeviceSet>,
) -> Result<(), CryptoError> {
    if !verify_branch_extensions(previous, next)? {
        return Err(reject("branch renewal has no extension"));
    }
    let mut normalized = next.body.clone();
    normalized.device_set_epoch = previous.body.device_set_epoch;
    normalized.previous_record_hash.clone_from(&previous.body.previous_record_hash);
    normalized.issued_at = previous.body.issued_at;
    normalized.section_hashes = previous.body.section_hashes.clone();
    for new in &mut normalized.devices {
        let old = previous
            .body
            .devices
            .iter()
            .find(|old| old.device_id == new.device_id && old.device_epoch == new.device_epoch)
            .ok_or_else(|| reject("branch renewal changed roster"))?;
        if old.branch_certificate != new.branch_certificate {
            let (Some(before), Some(after)) = (&old.branch_certificate, &new.branch_certificate)
            else {
                return Err(reject("branch renewal changed certificate ownership"));
            };
            if verify_capability_reissue(&before.body, &after.body)? {
                return Err(reject("branch renewal changed certificate without extension"));
            }
            if new.message_layer != old.message_layer
                && new.message_layer.is_some()
                && new.device_id
                    != previous.body.master_certificate.body.primary_device_ref.device_id
            {
                return Err(reject("branch renewal replaced secondary declaration"));
            }
            new.branch_certificate.clone_from(&old.branch_certificate);
            new.message_layer.clone_from(&old.message_layer);
        }
    }
    if normalized != previous.body {
        return Err(reject("branch renewal changed unrelated authority"));
    }
    Ok(())
}

impl SelfSigningKey {
    /// Upgrade the active local human primary device's branch certificate in place to add
    /// [`CAPABILITY_MOBILE_ACCOUNT_DELETE`], keeping its lease window and device identity intact.
    ///
    /// # Errors
    /// Rejects non-human custody, missing/inactive primary branch, already-present capability,
    /// rollback time, or exhausted revision.
    pub fn upgrade_mobile_primary_delete_capability(
        &self,
        current: &VerifiedRecord,
        now: u64,
    ) -> Result<Envelope<DeviceSet>, CryptoError> {
        let revision = decode_epoch(current.envelope().body.device_set_epoch)?
            .1
            .checked_add(1)
            .ok_or_else(|| reject("custody revision exhausted"))?;
        self.upgrade_mobile_primary_delete_capability_at_revision(current, now, revision)
    }

    /// Upgrade the active local human primary device's branch certificate at a reserved revision.
    ///
    /// # Errors
    /// Rejects non-human custody, missing/inactive primary branch, already-present capability,
    /// rollback time, or invalid revision.
    pub fn upgrade_mobile_primary_delete_capability_at_revision(
        &self,
        current: &VerifiedRecord,
        now: u64,
        revision: u64,
    ) -> Result<Envelope<DeviceSet>, CryptoError> {
        let old = current.envelope();
        if old.body.principal_kind != PrincipalKind::Human
            || old.body.master_certificate.body.custody_kind != custody::CustodyKind::LocalHuman
        {
            return Err(reject("mobile account delete upgrade requires local human custody"));
        }
        let primary_ref = &old.body.master_certificate.body.primary_device_ref;
        let mut body = Self::next_body_at_revision(current, now, revision)?;
        let device = body
            .devices
            .iter_mut()
            .find(|d| {
                d.device_id == primary_ref.device_id
                    && d.device_epoch == primary_ref.device_epoch
                    && d.status == DeviceSetStatus::Active
                    && d.migration_state == MigrationState::Native
            })
            .ok_or_else(|| {
                reject("mobile account delete upgrade requires active primary branch")
            })?;
        let certificate = device
            .branch_certificate
            .as_ref()
            .ok_or_else(|| reject("mobile account delete upgrade missing primary certificate"))?;
        let mut branch = certificate.body.clone();
        if branch.capabilities.iter().any(|cap| cap == CAPABILITY_MOBILE_ACCOUNT_DELETE) {
            return Err(reject("primary branch already has mobile_account_delete"));
        }
        branch.capabilities.push(CAPABILITY_MOBILE_ACCOUNT_DELETE.to_owned());
        branch.capabilities.sort();
        branch.cert_id = ramflux_protocol::encode_base64url(crate::random_32()?);
        device.branch_certificate = Some(self.certify_branch(branch)?);
        self.sign_record(body)
    }

    /// Renew all due active native branches in one head at an already durably reserved revision.
    /// Secondary declarations are preserved only when wholly inside the extended lease.
    /// # Errors
    /// Rejects non-human custody, an exhausted revision, rollback time or invalid leases.
    pub fn renew_branches(
        &self,
        current: &VerifiedRecord,
        now: u64,
        revision: u64,
    ) -> Result<Envelope<DeviceSet>, CryptoError> {
        let old = current.envelope();
        if old.body.master_certificate.body.custody_kind != custody::CustodyKind::LocalHuman {
            return Err(reject("branch renewal requires local human custody"));
        }
        let mut body = Self::next_body_at_revision(current, now, revision)?;
        let mut changed = false;
        for device in &mut body.devices {
            if device.status != DeviceSetStatus::Active
                || device.migration_state != MigrationState::Native
            {
                continue;
            }
            let Some(certificate) = &device.branch_certificate else { continue };
            if !branch_renewal_due(&certificate.body, now) {
                continue;
            }
            let mut branch = certificate.body.clone();
            let duration = branch
                .expires_at
                .checked_sub(branch.not_before)
                .filter(|d| *d > 0 && *d <= custody::MAX_BRANCH_LEASE_SECONDS)
                .ok_or_else(|| reject("branch lease duration"))?;
            let overlapping =
                device.message_layer.as_ref().map(|signed| &signed.declaration).filter(|d| {
                    d.expires_at > now
                        && d.issued_at >= branch.not_before
                        && d.issued_at.checked_add(duration).is_some_and(|end| {
                            end > branch.expires_at && end > now && d.expires_at <= end
                        })
                });
            let start = overlapping.map_or(now, |d| d.issued_at);
            let end = start.checked_add(duration).ok_or_else(|| reject("branch lease overflow"))?;
            if start < branch.not_before || end <= branch.expires_at {
                return Err(reject("branch lease made no progress"));
            }
            if overlapping.is_none() {
                device.message_layer = None;
            }
            branch.not_before = start;
            branch.expires_at = end;
            branch.cert_id = ramflux_protocol::encode_base64url(crate::random_32()?);
            device.branch_certificate = Some(self.certify_branch(branch)?);
            changed = true;
        }
        if !changed {
            return Err(reject("no branch renewal due"));
        }
        self.sign_record(body)
    }
}
