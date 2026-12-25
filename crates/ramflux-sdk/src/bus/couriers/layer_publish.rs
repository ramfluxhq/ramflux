// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Publication of the primary device's own layer-4 message-layer declaration.
//!
//! One courier pass is Writer Prepare (sync, short, no network) -> off-actor Publish (bounded
//! deadline, no lock, no database handle, no key) -> Writer Apply (conditional on the session).
//! Sends never wait on it: the actor is only held for Prepare and Apply.
use crate::bus::connection_manager::SessionContext;
use crate::bus::couriers::writer::Writer;
use crate::bus::dispatch::device::native_revoke::{NativeAck, observe_published, with_db};
use crate::bus::state::LocalBusAccountState;
use crate::custody::{
    self, DeclarationValidity,
    pairing::{HeadKind, HeadWrite, PairingNative, ProofPairingNative, PublishedHead},
};
use crate::{GatewaySessionConfig, SdkError};
use ramflux_protocol::custody::{
    MAX_MESSAGE_LAYER, Publication, SignedLayerDeclaration, object_hash,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub(crate) const COURIER: &str = "layer-publish";
/// Validity of one declaration this device signs. The node and verifiers accept up to 24 h.
#[cfg(not(feature = "itest-short-layer-lease"))]
pub(crate) const DECLARATION_VALIDITY_SECONDS: u64 = 24 * 60 * 60;
/// Integration lease: 180 s validity, renewed 60 s before expiry (`itest-short-layer-lease`).
#[cfg(feature = "itest-short-layer-lease")]
pub(crate) const DECLARATION_VALIDITY_SECONDS: u64 = 180;
#[cfg(feature = "itest-short-layer-lease")]
const RENEW_LEAD_SECONDS: u64 = 60;
/// A certificate that leaves less than this cannot carry a useful declaration.
#[cfg(not(feature = "itest-short-layer-lease"))]
const MIN_REMAINING_SECONDS: u64 = 2 * 60 * 60;
/// Integration lease: test branch certificates live about an hour, so the bound is short.
#[cfg(feature = "itest-short-layer-lease")]
const MIN_REMAINING_SECONDS: u64 = 60;
const PUBLISH_DEADLINE: Duration = Duration::from_secs(30);
const BACKOFF_BASE: Duration = Duration::from_secs(30);
/// Minimum interval between passive own-head polls while a secondary renewal awaits endorsement.
const SECONDARY_HEAD_POLL_INTERVAL: Duration = Duration::from_secs(15);
/// Account-DB key of the last typed renewal failure; `rf account status` reads it.
pub(crate) const LAST_ERROR_KEY: &str = "layer-publish/last-error";
const BACKOFF_MAX: Duration = Duration::from_mins(15);

/// Per-account retry scheduling. Lives on the writer; never crosses an await.
#[derive(Default)]
pub(crate) struct LayerPublishState {
    retry_after: Option<Instant>,
    failures: u32,
    secondary_head_poll_at: Option<Instant>,
    #[cfg(feature = "test-support")]
    pub(crate) initial_pass_completed: bool,
}

impl LayerPublishState {
    fn backing_off(&self) -> bool {
        self.retry_after.is_some_and(|until| until > Instant::now())
    }
    fn poll_secondary_head_due(&mut self) -> bool {
        let now = Instant::now();
        if self
            .secondary_head_poll_at
            .is_some_and(|last| now.saturating_duration_since(last) < SECONDARY_HEAD_POLL_INTERVAL)
        {
            return false;
        }
        self.secondary_head_poll_at = Some(now);
        true
    }
    fn failed(&mut self) {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(5);
        let base = BACKOFF_BASE.saturating_mul(1 << shift).min(BACKOFF_MAX);
        let jitter = ramflux_crypto::random_32()
            .ok()
            .map_or(0, |bytes| u64::from(bytes[0]) * base.as_secs() / 1280);
        self.retry_after = Some(Instant::now() + base + Duration::from_secs(jitter));
    }
    fn succeeded(&mut self) {
        self.failures = 0;
        self.retry_after = None;
        self.secondary_head_poll_at = None;
    }
}

/// Persist (or clear) the typed failure code. Codes only; never key material.
fn record_error(account: &LocalBusAccountState, code: Option<&str>) {
    if let Ok(db) = account.client.account_db() {
        let value = code.map(str::to_owned);
        if db.persist_actor_state(LAST_ERROR_KEY, &value).is_err() {
            tracing::debug!("layer declaration last error not persisted");
        }
    }
}

/// `rf status` view of the local device's declaration, derived from the verified record plus the
/// last typed renewal failure. Codes only; no key material.
#[must_use]
pub(crate) fn status_view(
    account: &custody::BornAccount,
    now: u64,
    last_error: Option<&str>,
) -> serde_json::Value {
    let declaration = account
        .local_device_id()
        .ok()
        .and_then(|local| {
            account.record().body.devices.iter().find(|device| device.device_id == local)
        })
        .and_then(|device| device.message_layer.as_ref());
    let state = match declaration {
        None => "absent",
        Some(signed) if now >= signed.declaration.expires_at => "expired",
        Some(_) if renewal_due(declaration, now) => "renewing",
        Some(_) => "fresh",
    };
    serde_json::json!({
        "state": state,
        "max_layer": declaration.map(|signed| signed.declaration.max_layer),
        "expires_at": declaration.map(|signed| signed.declaration.expires_at),
        "last_error_code": last_error,
    })
}

fn error_code(error: &SdkError) -> &'static str {
    match error {
        SdkError::PairingCode(code) => code,
        SdkError::NetworkingPending => "NetworkingPending",
        _ => "PublishFailed",
    }
}

/// Stable typed code of the underlying failure. Message text, payloads and key material never
/// reach it; a variant without a stable code reports `Unclassified`.
fn detail_code(error: &SdkError) -> &str {
    match error {
        SdkError::PairingCode(code) => code,
        SdkError::NetworkingPending => "NetworkingPending",
        SdkError::GatewayWriterBusy => "GatewayWriterBusy",
        SdkError::CustodyPublicationFailed => "CustodyPublicationFailed",
        SdkError::CustodyNetwork(code) | SdkError::CustodyAdmission { code, .. } => {
            code.reason_code()
        }
        SdkError::LocalBusRefused { code, .. } => code.as_str(),
        SdkError::NodeUnreachable { source, .. } => detail_code(source),
        SdkError::NodeTimeout { .. } => "NodeTimeout",
        _ => "Unclassified",
    }
}

/// Logs a failed prepare or publish with its stable outer code and the underlying typed code.
/// `last_error_code` keeps the outer code; the detail exists only in this log line.
fn log_failure(stage: &'static str, error: &SdkError) {
    tracing::warn!(
        stage,
        code = error_code(error),
        detail = detail_code(error),
        "layer declaration renewal failed"
    );
}

/// The signed-off exchange for one candidate; all fields are public bytes or handles.
pub(crate) struct Plan {
    publication: Publication,
    expected: String,
    write: HeadWrite,
    config: GatewaySessionConfig,
    vault: Arc<dyn custody::PrimaryVault>,
}

/// Renewal is due when no declaration exists, it is not layer 4, or half of its signed
/// validity has elapsed (60 s before expiry under `itest-short-layer-lease`).
#[must_use]
pub(crate) fn renewal_due(current: Option<&SignedLayerDeclaration>, now: u64) -> bool {
    let Some(signed) = current else { return true };
    let declaration = &signed.declaration;
    if declaration.max_layer != MAX_MESSAGE_LAYER || now >= declaration.expires_at {
        return true;
    }
    now >= renewal_point(declaration.issued_at, declaration.expires_at)
}

/// Time at which a declaration with this lifetime becomes due for renewal.
#[cfg(not(feature = "itest-short-layer-lease"))]
fn renewal_point(issued_at: u64, expires_at: u64) -> u64 {
    let validity = expires_at.saturating_sub(issued_at);
    issued_at.saturating_add(validity / 2)
}

/// Integration lease: renewal is due a fixed lead before expiry.
#[cfg(feature = "itest-short-layer-lease")]
fn renewal_point(issued_at: u64, expires_at: u64) -> u64 {
    expires_at.saturating_sub(RENEW_LEAD_SECONDS).max(issued_at)
}

fn not_ready(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::NetworkingPending
            | SdkError::AccountDbNotUnlocked
            | SdkError::PairingCode("PrimaryRequired" | "Busy" | "PublicationPending")
    )
}

/// Public bytes and handles the off-actor Publish needs; no key, lock or database handle.
pub(crate) struct PublishInput {
    publication: Publication,
    config: GatewaySessionConfig,
    vault: Arc<dyn custody::PrimaryVault>,
}

#[cfg(test)]
impl PublishInput {
    /// The signed public candidate; no key, lock or database handle travels with it.
    pub(crate) fn publication(&self) -> &Publication {
        &self.publication
    }
}

#[cfg(test)]
impl Plan {
    /// Hash of the submitted candidate.
    pub(crate) fn expected(&self) -> &str {
        &self.expected
    }
}

/// One courier pass. Returns whether work was done (the runner then re-polls quickly).
pub(crate) async fn pass(_context: SessionContext, writer: Writer) -> Result<bool, SdkError> {
    #[cfg(feature = "test-support")]
    let initial_writer = writer.clone();
    let outcome = pass_with(writer, publish).await;
    #[cfg(feature = "test-support")]
    initial_writer
        .apply(|account| {
            account.layer_publish.initial_pass_completed = true;
            Ok(())
        })
        .await?;
    outcome
}

pub(crate) async fn pass_with<F, Fut>(writer: Writer, publisher: F) -> Result<bool, SdkError>
where
    F: FnOnce(PublishInput) -> Fut,
    Fut: std::future::Future<Output = Result<String, SdkError>>,
{
    let plan = match writer.apply(prepare).await {
        Ok(plan) => plan,
        Err(error) if not_ready(&error) => return Ok(false),
        Err(error) => {
            log_failure("prepare", &error);
            let code = error_code(&error);
            let _ = writer
                .apply(move |account| {
                    account.layer_publish.failed();
                    record_error(account, Some(code));
                    Ok(())
                })
                .await;
            return Err(error);
        }
    };
    let Some(plan) = plan else { return Ok(false) };
    let input = PublishInput {
        publication: plan.publication.clone(),
        config: plan.config.clone(),
        vault: Arc::clone(&plan.vault),
    };
    let outcome = match tokio::time::timeout(PUBLISH_DEADLINE, publisher(input)).await {
        Ok(result) => result,
        Err(_) => Err(SdkError::PairingCode("PublishTimeout")),
    };
    let result = match outcome {
        Ok(acknowledged) => writer.apply(move |account| apply(account, &plan, acknowledged)).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => Ok(true),
        Err(error) => {
            log_failure("publish", &error);
            let code = error_code(&error);
            let _ = writer
                .apply(move |account| {
                    account.layer_publish.failed();
                    record_error(account, Some(code));
                    Ok(())
                })
                .await;
            Err(error)
        }
    }
}

/// Writer Prepare. Recovery of a pending layer head always runs first, before the due check.
pub(crate) fn prepare(account: &mut LocalBusAccountState) -> Result<Option<Box<Plan>>, SdkError> {
    let Some(config) = account.gateway_config.custody.clone() else { return Ok(None) };
    let Some(born) = account.client.born_v3_account.as_deref() else { return Ok(None) };
    let local = born.local_device_id()?.to_owned();
    let signs_locally = born.signs_own_layer_locally()?;
    if account.layer_publish.backing_off() {
        return Ok(None);
    }
    let now = custody::network_now()?;
    if !signs_locally {
        let was_in_flight = account.client.own_layer_renewal_in_flight()?;
        // Secondary send half: sign and stage the renewal; the own-device outbox delivers it.
        account.client.stage_own_layer_renewal(now)?;
        // While an issued renewal awaits its endorsement, refresh the own directory head on a
        // bounded cadence so courier wakeups after every receive page do not spin own-head I/O.
        if account.client.own_layer_renewal_in_flight()? {
            if !was_in_flight {
                account.layer_publish.secondary_head_poll_at = None;
            }
            if account.layer_publish.poll_secondary_head_due() {
                let own = account.principal_commitment.clone();
                let _ = account.head_refresh.enqueue(own);
            }
        } else {
            account.layer_publish.secondary_head_poll_at = None;
        }
        return Ok(None);
    }
    if let Some(head) = account.client.account_db()?.pairing_head()? {
        if head.kind != "layer_update" {
            return Ok(None);
        }
        if let Some(target) =
            secondary::target_for(account.client.account_db()?, &head.operation_id)?
        {
            return secondary::resume(account, &config, &head, target, now);
        }
        return resume(account, &config, &head, now);
    }
    // Enrollment history is bound to the head that enrolled the device and its fetch/persist
    // steps refuse while another head is in flight: a fresh layer head waits for that job.
    if account.pairing_own_sync_blocks_head_renewal()? {
        return Ok(None);
    }
    let born = account.client.born_v3_account.as_deref().ok_or(SdkError::NetworkingPending)?;
    let record = born.record();
    let device = record
        .body
        .devices
        .iter()
        .find(|device| device.device_id == local)
        .ok_or(SdkError::NetworkingPending)?;
    let certificate_expiry =
        device.branch_certificate.as_ref().ok_or(SdkError::NetworkingPending)?.body.expires_at;
    let hosted_agent = record.body.principal_kind == ramflux_protocol::PrincipalKind::HeadlessAi;
    if !renewal_due(device.message_layer.as_ref(), now) {
        return if hosted_agent {
            Ok(None)
        } else {
            secondary::prepare_next(account, &config, now)
        };
    }
    let issued_at = now.max(record.body.issued_at.saturating_add(1));
    let expires_at = issued_at.saturating_add(DECLARATION_VALIDITY_SECONDS).min(certificate_expiry);
    if expires_at < issued_at.saturating_add(MIN_REMAINING_SECONDS) {
        tracing::warn!("layer declaration renewal blocked: branch certificate too close to expiry");
        record_error(account, Some("LayerRenewalBlocked"));
        // A blocked own renewal must not starve secondary endorsements behind it.
        return if hosted_agent {
            Ok(None)
        } else {
            secondary::prepare_next(account, &config, now)
        };
    }
    if record
        .body
        .devices
        .iter()
        .filter(|d| {
            d.status == ramflux_protocol::DeviceSetStatus::Active
                && d.migration_state == ramflux_protocol::custody::MigrationState::Native
        })
        .filter_map(|d| d.branch_certificate.as_ref())
        .any(|c| ramflux_crypto::custody::branch_renewal_due(&c.body, now))
    {
        return Ok(None);
    }
    let operation_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
    let validity = DeclarationValidity { issued_at, expires_at };
    let write = layer_write(account, &config, operation_id, validity)?;
    submit(account, &config, write)
}

fn layer_write(
    account: &LocalBusAccountState,
    config: &crate::gateway::GatewayCustodyConfig,
    operation_id: String,
    validity: DeclarationValidity,
) -> Result<HeadWrite, SdkError> {
    let born = account.client.born_v3_account.as_deref().ok_or(SdkError::NetworkingPending)?;
    let local = born.local_layer_publisher_ref()?;
    Ok(HeadWrite {
        account_id: config.account_id.clone(),
        operation_id,
        invitation_id: None,
        generation: 1,
        issuer_seq: 0,
        local_seq: 0,
        kind: HeadKind::Layer(validity),
        publisher_ref: local.clone(),
        local_ref: local,
        recipient_ref: None,
        revoked_id: None,
        certificate: None,
        message_layer: None,
        display_name: None,
        now: validity.issued_at,
        branch_vault_ref: born.branch_vault_ref().into(),
        data_vault_ref: ramflux_storage::FileVaultSecretSource::owner_ref(&config.account_id),
        primary_vault_ref: Some(born.primary_vault_ref().into()),
    })
}

/// Prepare and durably mark the exact candidate submitted before any network work.
fn submit(
    account: &mut LocalBusAccountState,
    config: &crate::gateway::GatewayCustodyConfig,
    write: HeadWrite,
) -> Result<Option<Box<Plan>>, SdkError> {
    let publication = custody::pairing::publication::prepare_head_submission_in(
        account.client.account_db()?,
        &config.account_root,
        config.vault.as_ref(),
        &write,
    )?;
    let expected = object_hash(&publication.record)?;
    Ok(Some(Box::new(Plan {
        publication,
        expected,
        write,
        config: account.gateway_config.clone(),
        vault: Arc::clone(&config.vault),
    })))
}

/// Finish whatever step a crash left behind. Acknowledged heads complete locally; prepared or
/// submitted heads resubmit the same bytes (the node is idempotent by hash).
fn resume(
    account: &mut LocalBusAccountState,
    config: &crate::gateway::GatewayCustodyConfig,
    head: &ramflux_storage::HeadRow,
    now: u64,
) -> Result<Option<Box<Plan>>, SdkError> {
    let candidate = custody::pairing::publication::decode_head_candidate(&head.candidate)?;
    let local = account
        .client
        .born_v3_account
        .as_deref()
        .ok_or(SdkError::NetworkingPending)?
        .local_device_id()?
        .to_owned();
    let declared_expiry = candidate
        .record
        .body
        .devices
        .iter()
        .find(|device| device.device_id == local)
        .and_then(|device| device.message_layer.as_ref())
        .map_or(0, |signed| signed.declaration.expires_at);
    if head.state == "prepared"
        && declared_expiry <= now
        && custody::pairing::publication::discard_prepared_layer(
            account.client.account_db()?,
            &config.account_root,
            &config.account_id,
            &head.operation_id,
            &head.candidate_hash,
        )?
    {
        // A candidate that never left this device and is already expired is rebuilt next pass.
        return Ok(None);
    }
    let validity = DeclarationValidity { issued_at: now, expires_at: declared_expiry };
    let write = layer_write(account, config, head.operation_id.clone(), validity)?;
    if head.state == "acknowledged" {
        let hash = head.candidate_hash.clone();
        finish(account, config, &write, hash.clone(), hash)?;
        return Ok(None);
    }
    submit(account, config, write)
}

/// Unlock-time recovery (before admission and before any signing gate): complete the exact
/// acknowledged local installation of a layer head that a crash interrupted, retire its row,
/// settle any other interrupted authority refresh marker, and reload the account so the
/// installed authority is the one the runtime starts from.
///
/// # Errors
/// Installation or storage errors leave the journal row and pending marker untouched for retry.
pub(crate) fn repair_on_unlock(
    client: &mut crate::RamfluxClient,
    root: &std::path::Path,
    account_id: &str,
    vault: &dyn custody::PrimaryVault,
) -> Result<(), SdkError> {
    let drained = custody::pairing::refresh_owner::DrainedRefreshOwner::on_unlock(client)?;
    let db = client.account_db()?;
    let now = custody::network_now()?;
    let mut repaired =
        custody::pairing::refresh_owner::recover(root, db, vault, account_id, now, &drained)?;
    if let Some(head) = db.pairing_head()?
        && head.kind == "layer_update"
        && head.state == "acknowledged"
    {
        let publication = custody::pairing::publication::decode_head_candidate(&head.candidate)?;
        let custodian_publication =
            custody::load_data_account(root, account_id, now)?.custodian_publication(root, now)?;
        let authority =
            ramflux_protocol::custody::CustodyAuthority { publication, custodian_publication };
        custody::pairing::refresh_owner::refresh_after_drain(
            root, db, vault, &authority, now, &drained,
        )?;
        let adoption = db.pairing_adoption()?.ok_or(SdkError::PairingField("record_hash"))?;
        if adoption.operation_id == head.operation_id && adoption.record_hash == head.candidate_hash
        {
            db.commit_ordinary_head_cleanup(&adoption)?;
        }
        repaired = true;
    }
    // An own-head observation that was cut short owns no journal row, only its marker.
    repaired |= custody::pairing::activate::settle_interrupted_refresh(
        root, db, vault, account_id, now, &drained,
    )?;
    if repaired {
        client.born_v3_account =
            Some(Box::new(custody::load_account(client.account_index()?.root(), account_id, now)?));
    }
    Ok(())
}

/// Called by another head writer before it would answer `Busy` on a pending layer head. A head
/// that never left this device is discarded after an atomic recheck; an acknowledged head is
/// completed locally. A submitted head stays: the node may hold it, so the layer courier
/// resubmits the same bytes first.
pub(crate) fn settle_for_other_writer(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    let Some(config) = account.gateway_config.custody.clone() else { return Ok(()) };
    let Some(head) = account.client.account_db()?.pairing_head()? else { return Ok(()) };
    if head.kind == "branch_renewal" && head.state == "prepared" {
        custody::pairing::refresh_owner::retire_prepared_renewal(
            &config.account_root,
            account.client.account_db()?,
            &config.account_id,
            &head.operation_id,
            &head.candidate_hash,
        )?;
        return Ok(());
    }
    if head.kind != "layer_update" {
        return Ok(());
    }
    match head.state.as_str() {
        "prepared" => {
            custody::pairing::publication::discard_prepared_layer(
                account.client.account_db()?,
                &config.account_root,
                &config.account_id,
                &head.operation_id,
                &head.candidate_hash,
            )?;
        }
        "acknowledged" => {
            let now = custody::network_now()?;
            resume(account, &config, &head, now)?;
        }
        _ => {}
    }
    Ok(())
}

async fn publish(input: PublishInput) -> Result<String, SdkError> {
    let network = crate::gateway::proof_network_config(&input.config)?;
    let connection = crate::gateway::connect_proof(network, input.vault, &input.config).await?;
    let native = ProofPairingNative::from_connection(Arc::new(tokio::sync::Mutex::new(connection)));
    native.publish(input.publication).await
}

/// Writer Apply. A stale session never reaches here: the courier checkpoint carries the
/// connection generation and the writer drops it, leaving the `submitted` row for recovery.
fn apply(
    account: &mut LocalBusAccountState,
    plan: &Plan,
    acknowledged: String,
) -> Result<(), SdkError> {
    let config = account.gateway_config.custody.clone().ok_or(SdkError::NetworkingPending)?;
    finish(account, &config, &plan.write, plan.expected.clone(), acknowledged)
}

fn finish(
    account: &mut LocalBusAccountState,
    config: &crate::gateway::GatewayCustodyConfig,
    write: &HeadWrite,
    expected: String,
    acknowledged: String,
) -> Result<(), SdkError> {
    if acknowledged != expected {
        return Err(SdkError::PairingCode("HeadChanged"));
    }
    let receipt = NativeAck { expected, acknowledged };
    let published: PublishedHead = with_db(account, |db| {
        custody::pairing::publish_head(
            db,
            &config.account_root,
            config.vault.as_ref(),
            write,
            &receipt,
        )
    })?;
    observe_published(account, &config.account_root, &published)?;
    if write.kind == HeadKind::SecondaryLayer
        && let Some(device) = write.recipient_ref.as_ref()
    {
        let endorsed = write
            .message_layer
            .as_ref()
            .map_or(0, |signed| signed.declaration.declaration_sequence);
        secondary::complete(account.client.account_db()?, device, endorsed)?;
    }
    let id = account.client.account_db()?.local_account_id.clone();
    account.client.born_v3_account = Some(Box::new(custody::load_account(
        account.client.account_index()?.root(),
        &id,
        custody::network_now()?,
    )?));
    // The own roster carries the new declaration; refresh it through the bounded queue.
    let own = account.principal_commitment.clone();
    let _ = account.head_refresh.enqueue(own);
    account.layer_publish.succeeded();
    record_error(account, None);
    Ok(())
}

mod secondary;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod secondary_poll_tests {
    use super::{LayerPublishState, SECONDARY_HEAD_POLL_INTERVAL};
    use std::time::Duration;

    #[test]
    fn secondary_head_poll_throttles_consecutive_courier_wakes_and_resets_on_completion() {
        let mut state = LayerPublishState::default();
        assert!(state.poll_secondary_head_due(), "initial in-flight renewal must poll own head");
        for _ in 0..16 {
            assert!(
                !state.poll_secondary_head_due(),
                "consecutive courier wakes inside cooldown must not re-enqueue own head"
            );
        }
        // Negative sensitivity control 1: advancing past SECONDARY_HEAD_POLL_INTERVAL re-arms polling.
        state.secondary_head_poll_at = state
            .secondary_head_poll_at
            .and_then(|at| at.checked_sub(SECONDARY_HEAD_POLL_INTERVAL + Duration::from_millis(1)));
        assert!(
            state.poll_secondary_head_due(),
            "elapsed cooldown must allow the next own-head refresh poll"
        );
        // Negative sensitivity control 2: completion resets the poll timestamp immediately.
        assert!(!state.poll_secondary_head_due());
        state.succeeded();
        assert!(state.poll_secondary_head_due());
    }
}
