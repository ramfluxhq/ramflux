// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-owned renewal maintenance runs before ordinary session admission and drops on preempt.
use super::AccountRuntime;
use crate::{SdkError, custody};
use ramflux_protocol::custody::{CustodyAuthority, object_hash};
use std::time::{Duration, Instant};

pub(crate) const STATUS_KEY: &str = "branch-lease/status";
const STEP: Duration = Duration::from_secs(30);
#[derive(Default)]
pub(crate) struct State {
    next: Option<Instant>,
    failures: u32,
    retry_floor: Option<Instant>,
    signal: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    observed: u64,
}
impl State {
    fn signaled(&self) -> bool {
        self.signal.as_ref().is_some_and(|signal| {
            signal.load(std::sync::atomic::Ordering::Acquire) != self.observed
        })
    }
    fn ready(&self) -> bool {
        self.retry_floor.is_none_or(|next| next <= Instant::now())
            && (self.signaled() || self.next.is_none_or(|next| next <= Instant::now()))
    }
    pub(crate) fn remaining(&self) -> Duration {
        if let Some(next) = self.retry_floor
            && next > Instant::now()
        {
            return next.saturating_duration_since(Instant::now()).min(Duration::from_secs(3600));
        }
        if self.signaled() {
            return Duration::ZERO;
        }
        self.next
            .map_or(Duration::ZERO, |next| next.saturating_duration_since(Instant::now()))
            .min(Duration::from_secs(3600))
    }
    pub(crate) fn wake(&mut self) {
        self.next = None;
    }
    fn bind(
        &mut self,
        root: &std::path::Path,
        id: &str,
        db: &ramflux_storage::AccountDb,
    ) -> Result<(), SdkError> {
        if self.signal.is_none() {
            self.signal = Some(custody::pairing::lease_wake::signal(root, id)?);
            if let Some(saved) = load_status(db)?
                && saved.reason.is_some()
            {
                let delay = saved
                    .retry_at
                    .saturating_sub(custody::network_now()?.saturating_mul(1000))
                    .min(172_800_000);
                if delay > 0 {
                    self.retry_floor = Some(Instant::now() + Duration::from_millis(delay));
                }
            }
        }
        Ok(())
    }
    fn begin(&mut self) {
        self.observed =
            self.signal.as_ref().map_or(0, |s| s.load(std::sync::atomic::Ordering::Acquire));
        // Overwritten on normal completion/defer/failure; bounds immediate re-entry if preempted.
        self.next = Some(Instant::now() + Duration::from_secs(2));
    }
    fn failed(&mut self, error: &SdkError) -> u64 {
        self.failures = self.failures.saturating_add(1);
        let seconds = 30_u64.saturating_mul(1 << self.failures.saturating_sub(1).min(5)).min(900);
        let jitter = ramflux_crypto::random_32()
            .ok()
            .and_then(|bytes| bytes.first().copied())
            .map_or(0, |byte| u64::from(byte) * seconds / 1280);
        let mut delay = Duration::from_secs(seconds + jitter).max(
            error.retry_hint().map_or(Duration::ZERO, |hint| {
                Duration::from_millis(u64::from(hint.retry_after_ms))
            }),
        );
        if let Ok(now) = custody::network_now()
            && let Some(hint) =
                error.capacity_hint().filter(|hint| custody::capacity_hint::valid(*hint, now))
        {
            delay = delay.max(Duration::from_secs(hint.resets_at_unix.saturating_sub(now)));
        }
        self.next = Some(Instant::now() + delay);
        self.retry_floor = self.next;
        delay.as_millis().try_into().unwrap_or(u64::MAX)
    }
    fn deferred(&mut self) {
        // Another writer or an older directory response is not a failed renewal.
        self.next = Some(Instant::now() + STEP);
        self.retry_floor = None;
    }
    fn succeeded(&mut self, delay: u64) {
        self.failures = 0;
        self.retry_floor = None;
        self.next = Some(Instant::now() + Duration::from_secs(delay.clamp(1, 3600)));
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Status {
    pub reason: Option<String>,
    pub retry_at: u64,
}
fn load_status(db: &ramflux_storage::AccountDb) -> Result<Option<Status>, SdkError> {
    let Some(bytes) = db.branch_lease_status_bytes()? else { return Ok(None) };
    let status: Status = ramflux_protocol::parse_i_json(&bytes)?;
    if status.retry_at > ramflux_protocol::MAX_SAFE_JSON_INTEGER
        || status.reason.as_deref().is_some_and(|reason| {
            !matches!(
                reason,
                "branch_lease_expired"
                    | "primary_unavailable"
                    | "vault_unavailable"
                    | "publication_pending"
                    | "head_changed"
                    | "authority_conflict"
                    | "clock_unavailable"
                    | "capacity"
                    | "state_incomplete"
            )
        })
    {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    Ok(Some(status))
}
fn note(
    account: &crate::bus::state::LocalBusAccountState,
    reason: Option<&str>,
    delay_ms: u64,
    now: u64,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    if reason.is_none() && delay_ms == 0 && db.branch_lease_status_bytes()?.is_none() {
        // Current lease health is derived from authority; no failure record needs clearing.
        return Ok(());
    }
    db.persist_actor_state(
        STATUS_KEY,
        &Status {
            reason: reason.map(str::to_owned),
            // No retry is scheduled on success; stable bytes keep idle sweeps write-free.
            retry_at: if delay_ms == 0 {
                0
            } else {
                now.saturating_mul(1000)
                    .saturating_add(delay_ms)
                    .min(ramflux_protocol::MAX_SAFE_JSON_INTEGER)
            },
        },
    )?;
    Ok(())
}
fn reason(error: &SdkError) -> &'static str {
    match error {
        SdkError::CustodyVaultUnavailable => "vault_unavailable",
        SdkError::PairingCode("ClockUnavailable") => "clock_unavailable",
        SdkError::PairingCode("Capacity") => "capacity",
        SdkError::CustodyForkFenced => "authority_conflict",
        SdkError::PairingCode("HeadChanged") => "head_changed",
        SdkError::PairingCode("BranchLeaseExpired") => "branch_lease_expired",
        SdkError::PairingCode("PublicationPending" | "Busy" | "PublishTimeout") => {
            "publication_pending"
        }
        _ if error.capacity_hint().is_some() => "capacity",
        _ => "state_incomplete",
    }
}
fn next_due(account: &custody::BornAccount, now: u64) -> u64 {
    account
        .record()
        .body
        .devices
        .iter()
        .filter(|d| {
            d.status == ramflux_protocol::DeviceSetStatus::Active
                && d.migration_state == ramflux_protocol::custody::MigrationState::Native
        })
        .filter_map(|d| d.branch_certificate.as_ref())
        .map(|c| {
            let lead = (c.body.expires_at.saturating_sub(c.body.not_before) / 4).clamp(1, 604_800);
            c.body.expires_at.saturating_sub(lead).saturating_sub(now).max(1)
        })
        .min()
        .unwrap_or(3600)
        .min(3600)
}
struct Sweep {
    config: crate::GatewaySessionConfig,
    local: crate::GatewayCustodyConfig,
    current: CustodyAuthority,
    drained: Option<custody::pairing::refresh_owner::DrainedRefreshOwner>,
}
enum SweepOutcome {
    Completed(bool),
    Deferred,
}

// None defers to an existing writer or a directory view behind installed authority.
fn publication_priority(
    account: &crate::bus::state::LocalBusAccountState,
    local: &crate::GatewayCustodyConfig,
    current: &CustodyAuthority,
    now: u64,
    mobile_allowed: bool,
) -> Result<Option<bool>, SdkError> {
    let db = account.client.account_db()?;
    let stored = custody::load_data_account(&local.account_root, &local.account_id, now)?;
    // A foreign head is invalid; a stale read merely defers before any session drain.
    if current.publication.record.body.account_anchor != stored.record().body.account_anchor {
        return Err(SdkError::PairingCode("HeadChanged"));
    }
    if current.publication.record.body.device_set_epoch < stored.record().body.device_set_epoch {
        return Ok(None);
    }
    // Existing publications retain priority; do not repeatedly stop their courier merely
    // because an unrelated branch is due. A higher observed head uses guarded supersession.
    {
        if account.pairing_own_sync_blocks_head_renewal()?
            || db.pairing_live_rows()?.iter().any(|live| {
                !matches!(
                    live.phase.as_str(),
                    "completed" | "cancelled" | "expired" | "rejected" | "locally_installed"
                )
            })
        {
            return Ok(None);
        }
        if let Some(head) = db.pairing_head()? {
            let candidate = custody::pairing::publication::decode_head_candidate(&head.candidate)?;
            if candidate.record.body.device_set_epoch
                == current.publication.record.body.device_set_epoch
                && object_hash(&candidate.record)? != object_hash(&current.publication.record)?
            {
                custody::remember_pending_conflict(
                    &local.account_root,
                    &local.account_id,
                    &CustodyAuthority {
                        publication: candidate.clone(),
                        custodian_publication: None,
                    },
                    current,
                    now,
                )?;
                return Err(SdkError::CustodyForkFenced);
            }
            if !matches!(
                head.kind.as_str(),
                "head_update" | "layer_update" | "revoke" | "branch_renewal"
            ) {
                return Ok(None);
            }
            if head.kind != "branch_renewal"
                && head.state != "acknowledged"
                && current.publication.record.body.device_set_epoch
                    <= candidate.record.body.device_set_epoch
                && candidate
                    .record
                    .body
                    .devices
                    .iter()
                    .find(|d| d.device_id == account.gateway_config.device_id)
                    .and_then(|d| d.branch_certificate.as_ref())
                    .is_some_and(|c| c.body.expires_at > now)
            {
                return Ok(None);
            }
        }
    }
    let primary_due = primary_lease_or_upgrade_due(&stored, current, now, mobile_allowed)?;
    Ok(Some(
        db.authority_refresh_pending()?
            || db.pairing_head()?.is_some_and(|head| head.kind == "branch_renewal")
            || custody::pairing::install_store::list_pending(
                &local.account_root,
                &local.account_id,
            )?
            .iter()
            .any(|row| row.install_purpose == "authority_refresh")
            || object_hash(stored.record())? != object_hash(&current.publication.record)?
            || primary_due,
    ))
}

fn primary_lease_or_upgrade_due(
    stored: &custody::BornAccount,
    current: &CustodyAuthority,
    now: u64,
    mobile_allowed: bool,
) -> Result<bool, SdkError> {
    let is_local_primary = !stored.primary_vault_ref().is_empty()
        && current.publication.record.body.master_certificate.body.primary_device_ref.device_id
            == stored.local_device_id()?;
    if !is_local_primary {
        return Ok(false);
    }
    if mobile_allowed
        && custody::primary_lacks_mobile_delete_capability(&current.publication.record)
    {
        return Ok(true);
    }
    Ok(current
        .publication
        .record
        .body
        .devices
        .iter()
        .filter(|d| {
            d.status == ramflux_protocol::DeviceSetStatus::Active
                && d.migration_state == ramflux_protocol::custody::MigrationState::Native
        })
        .filter_map(|d| d.branch_certificate.as_ref())
        .any(|c| ramflux_crypto::custody::branch_renewal_due(&c.body, now)))
}

fn cleanup_ordinary(
    db: &ramflux_storage::AccountDb,
    born: &custody::BornAccount,
    head: Option<&ramflux_storage::HeadRow>,
) -> Result<bool, SdkError> {
    if let Some(head) = head
        && matches!(head.kind.as_str(), "head_update" | "layer_update" | "revoke")
        && head.state == "acknowledged"
        && head.candidate_hash == object_hash(born.record())?
        && let Some(adoption) = db.pairing_adoption()?
        && adoption.operation_id == head.operation_id
        && adoption.record_hash == head.candidate_hash
        && !db.authority_refresh_pending()?
    {
        db.commit_ordinary_head_cleanup(&adoption)?;
        return Ok(true);
    }
    Ok(false)
}
impl AccountRuntime {
    pub(super) async fn drain_authority_refresh(&mut self) {
        self.stop_connection().await;
        self.stop_courier().await;
        self.transfers.stop().await;
        self.username.stop().await;
    }
    pub(super) async fn maintain_branch_lease(&mut self) -> Result<bool, SdkError> {
        let Some(account) = self.state.accounts.get_mut(&self.id) else { return Ok(false) };
        let Some(local) = account.gateway_config.custody.clone() else { return Ok(false) };
        account.branch_lease.bind(
            &local.account_root,
            &local.account_id,
            account.client.account_db()?,
        )?;
        let Some(born) = account.client.born_v3_account.as_deref() else { return Ok(false) };
        if born.record().body.master_certificate.body.custody_kind
            != ramflux_protocol::custody::CustodyKind::LocalHuman
            || !account.branch_lease.ready()
        {
            return Ok(false);
        }
        let config = account.gateway_config.clone();
        let anchor = born.record().body.account_anchor.clone();
        account.branch_lease.begin();
        let outcome = Box::pin(tokio::time::timeout(
            Duration::from_secs(90),
            self.branch_lease_sweep(config, anchor),
        ))
        .await
        .map_err(|_| SdkError::PairingCode("PublishTimeout"))
        .and_then(|result| result);
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return outcome.map(|outcome| matches!(outcome, SweepOutcome::Completed(true)));
        };
        match outcome {
            Ok(SweepOutcome::Deferred) => {
                account.branch_lease.deferred();
                Ok(false)
            }
            Ok(SweepOutcome::Completed(active)) => {
                let now = custody::network_now()?;
                let delay = account
                    .client
                    .born_v3_account
                    .as_deref()
                    .map_or(3600, |born| next_due(born, now));
                let delay = if active { delay } else { delay.max(30) };
                account.branch_lease.succeeded(delay);
                note(account, None, 0, now)?;
                self.start_connection_or_defer();
                self.start_username_delivery();
                Ok(active)
            }
            Err(error)
                if error.custody_refusal()
                    == Some(ramflux_protocol::custody::CustodyRefusal::AccountDeleted) =>
            {
                self.stop_connection().await;
                self.notify_remote_deleted();
                Ok(false)
            }
            Err(error) => {
                let delay = account.branch_lease.failed(&error);
                note(account, Some(reason(&error)), delay, custody::network_now()?)?;
                tracing::debug!(reason = reason(&error), "branch lease maintenance deferred");
                self.start_connection_or_defer();
                self.start_username_delivery();
                Ok(false)
            }
        }
    }
    async fn branch_lease_sweep(
        &mut self,
        config: crate::GatewaySessionConfig,
        anchor: String,
    ) -> Result<SweepOutcome, SdkError> {
        let Some(local) = config.custody.clone() else { return Ok(SweepOutcome::Completed(false)) };
        let response: Option<crate::prekey::SdkDeviceManifestResponse> = tokio::time::timeout(
            STEP,
            crate::prekey::sdk_gateway_get_json(
                &config,
                &format!("/mvp1/device-manifest/{anchor}"),
            ),
        )
        .await
        .map_err(|_| SdkError::PairingCode("PublishTimeout"))??;
        let Some(response) = response else {
            let root = local.account_root.clone();
            let id = local.account_id.clone();
            let pending = tokio::task::spawn_blocking(move || {
                let now = custody::network_now()?;
                Ok::<_, SdkError>(
                    custody::load_account(&root, &id, now)?.state()
                        == custody::CreationState::NetworkingPending,
                )
            })
            .await
            .map_err(|_| SdkError::CustodySetupInvalid)??;
            if !pending && crate::gateway::custody::probe_deleted_anchor(&config, &anchor).await {
                return Err(ramflux_protocol::custody::CustodyRefusal::AccountDeleted.into());
            }
            return Ok(SweepOutcome::Deferred);
        };
        if response.principal_commitment != anchor {
            return Err(SdkError::PairingCode("HeadChanged"));
        }
        let native = response.custody.ok_or(SdkError::CustodyModeDowngrade)?;
        let current = CustodyAuthority {
            publication: native.publication,
            custodian_publication: native.custodian_publication,
        };
        let now = custody::network_now()?;
        let _ = ramflux_crypto::custody::verify_publication(&current, now)?;
        let mobile_allowed = custody::mobile_primary_allowed(&self.state.config);
        let priority = if let Some(account) = self.state.accounts.get(&self.id) {
            publication_priority(account, &local, &current, now, mobile_allowed)?
        } else {
            Some(false)
        };
        let Some(drain) = priority else { return Ok(SweepOutcome::Deferred) };
        if drain {
            self.drain_authority_refresh().await;
        }
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Ok(SweepOutcome::Completed(false));
        };
        let drained = if drain {
            Some(custody::pairing::refresh_owner::DrainedRefreshOwner::after_runtime_drain(
                account,
            )?)
        } else {
            None
        };
        let sweep = Sweep { config, local, current, drained };
        if let Some(result) = self.adopt_native(&sweep)? {
            return Ok(SweepOutcome::Completed(result));
        }
        Box::pin(self.renew_native(sweep)).await.map(SweepOutcome::Completed)
    }
    fn adopt_native(&mut self, sweep: &Sweep) -> Result<Option<bool>, SdkError> {
        let Sweep { local, current, drained, .. } = sweep;
        let now = custody::network_now()?;
        if now < current.publication.record.body.issued_at {
            return Err(SdkError::PairingCode("ClockUnavailable"));
        }
        let verified = ramflux_crypto::custody::verify_publication(current, now)?;
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Err(SdkError::PairingCode("Retired"));
        };
        let born = custody::load_data_account(&local.account_root, &local.account_id, now)?;
        if born.record().body.account_anchor != current.publication.record.body.account_anchor {
            return Err(SdkError::PairingCode("HeadChanged"));
        }
        // Denials/forks continue through the existing durable security owner, before any retry.
        if custody::agent_creation::note_if_verified_revokes(
            &local.account_root,
            &local.account_id,
            &born,
            &verified,
            now,
        )? {
            return Err(SdkError::PairingCode("HeadChanged"));
        }
        if let Err(error) = born.validate_refresh_target(current, now) {
            if matches!(error, SdkError::CustodyForkFenced) {
                custody::accept_publication(&local.account_root, &local.account_id, current, now)?;
            }
            return Err(error);
        }
        let db = account.client.account_db()?;
        let local_device = born.local_device_id()?;
        let device = current
            .publication
            .record
            .body
            .devices
            .iter()
            .find(|d| d.device_id == local_device)
            .ok_or(SdkError::PairingCode("HeadChanged"))?;
        let reference = ramflux_protocol::custody::DeviceRef {
            account_anchor: current.publication.record.body.account_anchor.clone(),
            device_id: local_device.into(),
            device_epoch: device.device_epoch,
        };
        let current_hash = object_hash(&current.publication.record)?;
        let valid = verified.authorize(&reference, "register", now).is_ok();
        if let Some(head) = db.pairing_head()?
            && head.kind == "branch_renewal"
            && head.candidate_hash == current_hash
        {
            custody::pairing::branch_renewal::acknowledge(&local.account_root, db, &current_hash)?;
        }
        let head = db.pairing_head()?;
        if cleanup_ordinary(db, &born, head.as_ref())? {
            return Ok(Some(true));
        }
        let active_slot = db.authority_refresh_pending()?;
        let interrupted =
            !custody::pairing::install_store::list_pending(&local.account_root, &local.account_id)?
                .is_empty();
        if valid
            && (current_hash != object_hash(born.record())?
                || active_slot
                || interrupted
                || head.as_ref().is_some_and(|h| {
                    h.kind == "branch_renewal" && h.candidate_hash == current_hash
                }))
        {
            custody::pairing::refresh_owner::refresh_after_drain(
                &local.account_root,
                db,
                local.vault.as_ref(),
                current,
                now,
                drained.as_ref().ok_or(SdkError::PairingCode("PublicationPending"))?,
            )?;
            account.client.born_v3_account =
                Some(Box::new(custody::load_account(&local.account_root, &local.account_id, now)?));
            return Ok(Some(true));
        }
        if reference != current.publication.record.body.master_certificate.body.primary_device_ref {
            if !valid {
                return Err(SdkError::PairingCode("BranchLeaseExpired"));
            }
            return Ok(Some(false));
        }
        if account.pairing_own_sync_blocks_head_renewal()? {
            return Ok(Some(false));
        }
        Ok(None)
    }
    async fn renew_native(&mut self, sweep: Sweep) -> Result<bool, SdkError> {
        let Sweep { config, local, current, drained } = sweep;
        let now = custody::network_now()?;
        let mobile_allowed = custody::mobile_primary_allowed(&self.state.config);
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Err(SdkError::PairingCode("Retired"));
        };
        let db = account.client.account_db()?;
        let head = db.pairing_head()?;
        let due = current
            .publication
            .record
            .body
            .devices
            .iter()
            .filter(|d| {
                d.status == ramflux_protocol::DeviceSetStatus::Active
                    && d.migration_state == ramflux_protocol::custody::MigrationState::Native
            })
            .filter_map(|d| d.branch_certificate.as_ref())
            .any(|c| ramflux_crypto::custody::branch_renewal_due(&c.body, now));
        let upgrade_due = mobile_allowed
            && current.publication.record.body.master_certificate.body.primary_device_ref.device_id
                == account.gateway_config.device_id
            && custody::primary_lacks_mobile_delete_capability(&current.publication.record);
        if !due && !upgrade_due && head.as_ref().is_none_or(|h| h.kind != "branch_renewal") {
            return Ok(false);
        }
        if now < current.publication.record.body.issued_at {
            return Err(SdkError::PairingCode("ClockUnavailable"));
        }
        let publication = custody::pairing::branch_renewal::prepare(
            &local.account_root,
            db,
            local.vault.as_ref(),
            &custody::pairing::branch_renewal::PrepareOptions {
                current: &current,
                now,
                drained: drained.as_ref().ok_or(SdkError::PairingCode("PublicationPending"))?,
                allow_mobile_upgrade: mobile_allowed,
            },
        )?;
        let hash = object_hash(&publication.record)?;
        custody::pairing::branch_renewal::mark_submitted(db, &hash)?;
        let acknowledged = Box::pin(tokio::time::timeout(
            STEP,
            crate::gateway::publish_branch_renewal(
                config,
                local.vault.clone(),
                publication.clone(),
                current,
            ),
        ))
        .await
        .map_err(|_| SdkError::PairingCode("PublishTimeout"))??;
        if acknowledged != hash {
            return Err(SdkError::PairingCode("HeadChanged"));
        }
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Err(SdkError::PairingCode("Retired"));
        };
        let db = account.client.account_db()?;
        custody::pairing::branch_renewal::acknowledge(&local.account_root, db, &hash)?;
        custody::pairing::refresh_owner::refresh_after_drain(
            &local.account_root,
            db,
            local.vault.as_ref(),
            &CustodyAuthority { publication, custodian_publication: None },
            custody::network_now()?,
            drained.as_ref().ok_or(SdkError::PairingCode("PublicationPending"))?,
        )?;
        account.client.born_v3_account = Some(Box::new(custody::load_account(
            &local.account_root,
            &local.account_id,
            custody::network_now()?,
        )?));
        if due && upgrade_due {
            account.branch_lease.wake();
        }
        Ok(true)
    }
}
/// Optional status uses installed authority and the current local repair fence, never a proposed
/// certificate as ordinary authority. The retry clock is presentation metadata only.
pub(crate) fn status(
    account: &custody::BornAccount,
    db: &ramflux_storage::AccountDb,
    now: u64,
) -> Result<serde_json::Value, SdkError> {
    let id = account.local_device_id()?;
    let device = account.record().body.devices.iter().find(|d| d.device_id == id);
    let installed = custody::pairing::install_store::read_installed(
        db.account_index_root(),
        &db.local_account_id,
    )?;
    let installed_matches = installed.as_ref().map_or(!account.pairing_adoption_required(), |i| {
        i.record_hash.as_deref() == object_hash(account.record()).ok().as_deref()
    });
    let certificate =
        installed_matches.then(|| device.and_then(|d| d.branch_certificate.as_ref())).flatten();
    let saved = load_status(db)?;
    let pending = db.authority_refresh_pending()?
        || db.pairing_head()?.is_some_and(|h| h.kind == "branch_renewal");
    let revoked =
        custody::agent_creation::host_branch_marked(db.account_index_root(), &db.local_account_id);
    let state = if revoked
        || device.is_none_or(|d| d.status != ramflux_protocol::DeviceSetStatus::Active)
    {
        "revoked"
    } else if certificate.is_some_and(|c| now > c.body.expires_at.saturating_add(300)) {
        "expired"
    } else if pending {
        "renewing"
    } else if account.authority_blocked()
        || certificate.is_none_or(|c| now.saturating_add(300) < c.body.not_before)
    {
        "blocked"
    } else if certificate.is_some_and(|c| ramflux_crypto::custody::branch_renewal_due(&c.body, now))
    {
        "due"
    } else {
        "current"
    };
    Ok(
        serde_json::json!({ "state":state, "not_before":certificate.map(|c|c.body.not_before), "expires_at":certificate.map(|c|c.body.expires_at), "primary_device_ref":account.record().body.master_certificate.body.primary_device_ref, "retry_after_ms":saved.as_ref().map_or(0,|s|s.retry_at.saturating_sub(now.saturating_mul(1000))), "last_reason":saved.and_then(|s|s.reason) }),
    )
}

impl super::AccountRuntime {
    pub(super) fn bound_native_receive_deadline(&self, next: &mut tokio::time::Instant) {
        if let Some(account) = self.state.accounts.get(&self.id)
            && account.gateway_config.custody.is_some()
            && account.client.born_v3_account.as_deref().is_some_and(|a| {
                a.record().body.master_certificate.body.custody_kind
                    == ramflux_protocol::custody::CustodyKind::LocalHuman
            })
        {
            *next = (*next).min(tokio::time::Instant::now() + account.branch_lease.remaining());
        }
    }
}
