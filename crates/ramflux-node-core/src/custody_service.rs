// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native custody admission; no legacy proof can enter this service.
use crate::{CustodyPublication, RouterCore, RouterRedbStore, custody_sessions::CustodyLeases};
use ramflux_crypto::{
    RootQualifiedDeviceRef,
    custody::{
        ProofChannel, VerifiedNodeRecord, VerifiedRecord, verify_branch_proof_v3_detailed,
        verify_node_identity_record,
    },
};
use ramflux_protocol::custody::{
    BindingMode, BranchProofV3, CUSTODY_REQUEST_PATH, CustodyClientFrame, CustodyMeshRequest,
    CustodyPeer, CustodyProofAction, CustodyRefusal, CustodyServerFrame, CustodySession,
    CustodySessionAction, DeviceRef, Envelope, Publication, RelayAcceptance, custody_action_hash,
    custody_session_action_hash, decode, object_hash,
};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

/// Actual client-facing connection evidence, supplied only by the TLS listener.
/// No deserializer or forwarded-header constructor exists.
#[derive(Clone, Copy)]
pub struct CustodyTlsContext<'a> {
    pub connection_id: &'a str,
    pub remote_ip: &'a str,
    pub mode: BindingMode,
    pub exporter: Option<[u8; 32]>,
}
enum Origin {
    Proxy,
    ClientTls(Option<String>),
}

mod account_delete;
#[cfg(test)]
mod account_delete_tests;
mod admission;
mod agent_session;
use admission::{ProofAttempt, SessionRequest};
#[derive(Clone, Copy)]
struct Scope<'a> {
    router: &'a RouterCore,
    store: &'a RouterRedbStore,
    peer: &'a str,
    now: u64,
    tick: Instant,
    origin: &'a Origin,
    permit: Option<&'a crate::CustodyIngressPermit>,
}

pub struct CustodyService {
    node: VerifiedNodeRecord,
    audience: String,
    allow_unbound: bool,
    leases: Mutex<CustodyLeases>,
    admission: Mutex<()>,
    migration: Option<crate::HomeMigrationService>,
    username: Option<crate::username_directory::NativeUsernameService>,
    pairing: Option<Arc<Mutex<crate::pairing_relay::PairingRelayStore>>>,
    account_delete_coordinator: Option<Arc<dyn crate::AccountDeleteCoordinator>>,
    account_delete_signer: Option<crate::NodeServiceSigningKey>,
}
pub(crate) struct ProofFailure {
    code: CustodyRefusal,
    capacity: Option<ramflux_protocol::custody::CapacityHint>,
    retry: Option<ramflux_protocol::custody::RetryHint>,
}
impl From<CustodyRefusal> for ProofFailure {
    fn from(code: CustodyRefusal) -> Self {
        Self { code, capacity: None, retry: None }
    }
}
impl From<crate::CustodyAdmissionRefusal> for ProofFailure {
    fn from(refusal: crate::CustodyAdmissionRefusal) -> Self {
        Self { code: refusal.code, capacity: None, retry: refusal.retry }
    }
}
impl ProofFailure {
    pub(crate) fn response(self) -> Result<CustodyServerFrame, CustodyRefusal> {
        if self.capacity.is_some() || self.retry.is_some() {
            Ok(CustodyServerFrame::Refused {
                code: self.code,
                capacity: self.capacity,
                retry: self.retry,
            })
        } else {
            Err(self.code)
        }
    }
}
pub(crate) fn publication_failure(error: crate::NodeCoreError) -> ProofFailure {
    match error {
        crate::NodeCoreError::CustodyDailyCapacity(capacity) => {
            ProofFailure { code: CustodyRefusal::Capacity, capacity: Some(capacity), retry: None }
        }
        crate::NodeCoreError::Capacity { .. } => CustodyRefusal::Capacity.into(),
        crate::NodeCoreError::PrincipalIdTaken => CustodyRefusal::PrincipalIdTaken.into(),
        crate::NodeCoreError::CustodyHeadChanged => CustodyRefusal::UpdateRequired.into(),
        crate::NodeCoreError::AgentAuthorizationRequired => {
            CustodyRefusal::AgentAuthorizationRequired.into()
        }
        crate::NodeCoreError::AccountDeleted => CustodyRefusal::AccountDeleted.into(),
        crate::NodeCoreError::AgentPublishRefused(refusal) => refusal.into(),
        error => persistence(error).into(),
    }
}
fn invalid(_: impl std::fmt::Display) -> CustodyRefusal {
    CustodyRefusal::InvalidInput
}
fn binding_refused(reason: &'static str) -> CustodyRefusal {
    tracing::warn!(stage = "node_prove", reason, "custody node binding refused");
    CustodyRefusal::BindingRefused
}
fn persistence(_: impl std::fmt::Display) -> CustodyRefusal {
    CustodyRefusal::PersistenceUnavailable
}
fn target(reference: &DeviceRef) -> Result<String, CustodyRefusal> {
    ramflux_protocol::qualified_device_id(&reference.account_anchor, &reference.device_id)
        .map_err(invalid)
}
impl CustodyService {
    /// # Errors
    /// Refuses a directory backend for a different node identity.
    pub fn with_username_directory(
        mut self,
        service: crate::username_directory::NativeUsernameService,
    ) -> Result<Self, CustodyRefusal> {
        if !service.matches_node(&self.audience, &self.node.envelope().body.node_signing_public_key)
        {
            return Err(CustodyRefusal::BindingRefused);
        }
        self.username = Some(service);
        Ok(self)
    }

    /// The caller must enforce the authenticated local federation role before this read.
    /// # Errors
    /// Refuses unavailable directory configuration, unknown history or inactive native roots.
    pub fn username_home_history(
        &self,
        router: &crate::RouterCore,
        store: &crate::RouterRedbStore,
        root: &str,
        now: u64,
    ) -> Result<ramflux_protocol::home_migration::ResolveResult, crate::NodeCoreError> {
        self.username
            .as_ref()
            .ok_or_else(|| {
                crate::NodeCoreError::Unauthorized("username directory unavailable".into())
            })?
            .history(router, store, root, now)
    }
    /// Enable only after authenticating the receiving node against an independent pin.
    /// # Errors
    /// Rejects unadvertised no-binding mode and persistence/continuity failures.
    pub fn new(
        node: VerifiedNodeRecord,
        allow_unbound: bool,
        store: &RouterRedbStore,
        now: u64,
    ) -> Result<Self, CustodyRefusal> {
        Self::with_issuance_settings(
            node,
            allow_unbound,
            store,
            now,
            crate::CustodyIssuanceSettings::default(),
        )
    }
    /// Configure validated router-only issuance limits without reading gateway settings.
    /// # Errors
    /// Rejects unadvertised binding modes and persistence/continuity failures.
    pub fn with_issuance_settings(
        node: VerifiedNodeRecord,
        allow_unbound: bool,
        store: &RouterRedbStore,
        now: u64,
        settings: crate::CustodyIssuanceSettings,
    ) -> Result<Self, CustodyRefusal> {
        if allow_unbound
            && !node.envelope().body.channel_binding_modes.contains(&BindingMode::NoChannelBinding)
        {
            return Err(CustodyRefusal::BindingRefused);
        }
        store.observe_custody_node(&node, now).map_err(persistence)?;
        let audience = node.envelope().body.node_id.clone();
        Ok(Self {
            node,
            audience,
            allow_unbound,
            leases: Mutex::new(CustodyLeases::with_issuance_settings(settings)),
            admission: Mutex::new(()),
            migration: None,
            username: None,
            pairing: None,
            account_delete_coordinator: None,
            account_delete_signer: None,
        })
    }

    /// Attach the same-node 7-service account deletion mesh coordinator.
    #[must_use]
    pub fn with_account_delete_coordinator(
        mut self,
        coordinator: Arc<dyn crate::AccountDeleteCoordinator>,
    ) -> Self {
        self.account_delete_coordinator = Some(coordinator);
        self
    }

    /// Attach the local node Ed25519 receipt signer for [`ramflux_protocol::custody::NodeAccountDeleteReceiptV1`].
    /// # Errors
    /// Rejects a signer whose public key disagrees with the verified custody node record.
    pub fn with_account_delete_signer(
        mut self,
        signer: crate::NodeServiceSigningKey,
    ) -> Result<Self, CustodyRefusal> {
        if signer.public_key_base64url() != self.node.envelope().body.node_signing_public_key {
            return Err(CustodyRefusal::BindingRefused);
        }
        self.account_delete_signer = Some(signer);
        Ok(self)
    }
    /// Attach the process-local pairing relay. Issue/Create stay on the verified proof path.
    #[must_use]
    pub fn with_pairing_relay(
        mut self,
        store: Arc<Mutex<crate::pairing_relay::PairingRelayStore>>,
    ) -> Self {
        self.pairing = Some(store);
        self
    }
    /// Production pairing attach: default-off env gate, then one node-owned store.
    /// # Errors
    /// Rejects an invalid pairing opt-in or a store that cannot open.
    pub fn with_pairing_relay_if_enabled(
        self,
        node_seed: zeroize::Zeroizing<[u8; 32]>,
        public_origin: String,
    ) -> Result<Self, crate::NodeCoreError> {
        if !crate::device_pairing_enabled()? {
            return Ok(self);
        }
        let store = crate::pairing_relay::PairingRelayStore::with_seed(
            Arc::new(crate::pairing_relay::NodePairingClock::system()),
            public_origin,
            node_seed,
        )
        .map_err(|error| crate::NodeCoreError::ItestHttp(error.to_string()))?;
        Ok(self.with_pairing_relay(Arc::new(Mutex::new(store))))
    }
    #[must_use]
    pub fn pairing_relay(&self) -> Option<&Arc<Mutex<crate::pairing_relay::PairingRelayStore>>> {
        self.pairing.as_ref()
    }
    /// Independently verified local node identity for data-only pairing relay admission.
    #[must_use]
    pub fn pairing_node(&self) -> &VerifiedNodeRecord {
        &self.node
    }

    /// Attach migration only with the custody listener's independently verified node signer.
    /// # Errors
    /// Rejects a signer for a different node or key.
    pub fn with_home_migration(
        mut self,
        service: crate::HomeMigrationService,
    ) -> Result<Self, CustodyRefusal> {
        if service.node.node_id() != self.audience
            || service.node.public_key() != self.node.envelope().body.node_signing_public_key
        {
            return Err(CustodyRefusal::BindingRefused);
        }
        self.migration = Some(service);
        Ok(self)
    }
    /// Run bounded persisted retry/cleanup work; an idle node performs no database write.
    /// # Errors
    /// Returns local durable failures without converting them into commit or noncommit evidence.
    pub fn home_migration_tick(
        &self,
        store: &crate::RouterRedbStore,
        now: u64,
        limit: usize,
    ) -> Result<usize, crate::NodeCoreError> {
        let Some(service) = &self.migration else {
            return Ok(0);
        };
        if !store.home_migration_work_due(now)? {
            return Ok(0);
        }
        store.cleanup_home_migrations(now)?;
        service.courier_tick(store, now, limit)
    }
    #[must_use]
    pub fn home_migration_enabled(&self) -> bool {
        self.migration.is_some()
    }
    /// Dispatch only the local federation service's authenticated peer envelope.
    /// The peer key is reloaded from local admission policy, never accepted from request JSON.
    /// # Errors
    /// Returns local storage/transport failures while preserving expected protocol refusals.
    pub fn home_migration_peer(
        &self,
        router: &crate::RouterCore,
        store: &crate::RouterRedbStore,
        request: &crate::MigrationPeerRequest,
        now: u64,
    ) -> Result<crate::MigrationPeerReply, crate::NodeCoreError> {
        let received = std::time::Instant::now();
        let result = (|| {
            let service = self.migration.as_ref().ok_or(crate::NodeCoreError::HomeMigration(
                ramflux_protocol::home_migration::Refusal::PeeringUnavailable,
            ))?;
            let deadline = crate::migration_hop_deadline(request.budget_ms, received)?;
            let _permit = service.node.acquire_migration_verification()?;
            let peer = request.call.claimed_peer();
            let key = service.mesh.peer_key(peer, deadline)?;
            crate::migration_hop_budget(deadline)?;
            router.dispatch_migration_peer(
                store,
                &service.node,
                crate::MigrationPeer { node_id: peer, node_key: &key },
                &request.call,
                now.saturating_add(received.elapsed().as_secs()),
            )
        })();
        match result {
            Err(crate::NodeCoreError::HomeMigration(reason)) => {
                Ok(crate::MigrationPeerReply::Refused(reason))
            }
            other => other,
        }
    }
    /// Compare a separately provisioned public listener certificate with signed metadata.
    #[must_use]
    pub fn accepts_public_certificate(&self, hash: &str) -> bool {
        self.node.envelope().body.client_tls_certificate_sha256.as_deref() == Some(hash)
    }
    /// Release disconnected grants without removing consumed nonce/proof markers.
    pub fn disconnect(&self, peer: &str, connection: &str) {
        let _admission = self.admission.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Ok(holder) = holder(peer, connection) {
            self.leases().disconnect(&holder);
        }
    }
    /// Process-local admission counts for the existing integration metrics endpoint.
    #[cfg(feature = "itest-http")]
    #[must_use]
    pub fn budget_snapshot(&self) -> serde_json::Value {
        self.leases().budget_snapshot()
    }
    fn leases(&self) -> std::sync::MutexGuard<'_, CustodyLeases> {
        self.leases.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// Authenticated mesh ingress. `peer` comes from mTLS identity, never request JSON.
    /// # Errors
    /// Failure is represented as a typed refusal frame; no legacy fallback is attempted.
    pub fn mesh(
        &self,
        router: &RouterCore,
        store: &RouterRedbStore,
        request: CustodyMeshRequest,
        peer: &str,
        now: u64,
    ) -> CustodyServerFrame {
        if peer != "ramflux-gateway" {
            return CustodyServerFrame::Refused {
                code: binding_refused("mesh_peer"),
                capacity: None,
                retry: None,
            };
        }
        match self.dispatch(
            request,
            Scope {
                router,
                store,
                peer,
                now,
                tick: Instant::now(),
                origin: &Origin::Proxy,
                permit: None,
            },
        ) {
            Ok(frame) => frame,
            Err(code) => CustodyServerFrame::Refused { code, capacity: None, retry: None },
        }
    }
    fn dispatch(
        &self,
        request: CustodyMeshRequest,
        scope: Scope<'_>,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        if matches!(
            &request,
            CustodyMeshRequest::Request { action: CustodySessionAction::Submit { .. }, .. }
        ) {
            return crate::publication::capture(|| self.dispatch_prepared(request, scope))
                .map_err(persistence)?
                .published_blocking()
                .map_err(persistence)?;
        }
        self.dispatch_prepared(request, scope)
    }

    fn dispatch_prepared(
        &self,
        request: CustodyMeshRequest,
        scope: Scope<'_>,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        let admission = self.admission.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Queueing behind another writer must never extend authentication deadlines.
        let scope = Scope {
            now: scope.now.saturating_add(scope.tick.elapsed().as_secs()),
            tick: Instant::now(),
            ..scope
        };
        self.dispatch_locked(request, scope, admission)
    }
    #[cfg(test)]
    fn dispatch_at(
        &self,
        request: CustodyMeshRequest,
        scope: Scope<'_>,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        let admission = self.admission.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.dispatch_locked(request, scope, admission)
    }
    fn dispatch_locked(
        &self,
        request: CustodyMeshRequest,
        scope: Scope<'_>,
        admission: std::sync::MutexGuard<'_, ()>,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        match request {
            CustodyMeshRequest::Disconnect { connection_id } => {
                self.leases().disconnect(&holder(scope.peer, &connection_id)?);
                Ok(CustodyServerFrame::Closed)
            }
            CustodyMeshRequest::NodeIdentity { record_hash } => {
                let store = scope.store;
                let record = if let Some(hash) = record_hash {
                    store
                        .custody_node_history(&hash)
                        .map_err(persistence)?
                        .ok_or(CustodyRefusal::AuthorityUnavailable)?
                } else {
                    self.node.envelope().clone()
                };
                Ok(CustodyServerFrame::NodeIdentity {
                    record: Box::new(record),
                    audience: self.audience.clone(),
                    binding_mode: BindingMode::HomeRelayReceipt,
                    proxy_key_custody: Some("software".into()),
                })
            }
            request @ CustodyMeshRequest::Challenge { .. } => self.challenge(scope, request),
            CustodyMeshRequest::Prove { action, proof, receipt, connection_id } => {
                self.prove(scope, ProofAttempt { action, proof, receipt, connection_id })
            }
            CustodyMeshRequest::DeleteAccount { authorization, proof, receipt, connection_id } => {
                self.prove(
                    scope,
                    ProofAttempt {
                        action: CustodyProofAction::AccountDelete { authorization },
                        proof,
                        receipt,
                        connection_id,
                    },
                )
            }
            CustodyMeshRequest::Request { session_id, request, action, connection_id } => self
                .request(
                    scope,
                    SessionRequest { session_id, request, action, connection_id },
                    admission,
                ),
            CustodyMeshRequest::RenewNativeSession { session_id, connection_id } => {
                self.renew_native_session(scope, &session_id, &connection_id)
            }
        }
    }
}

fn holder(peer: &str, connection: &str) -> Result<String, CustodyRefusal> {
    let bytes = ramflux_protocol::decode_base64url(connection).map_err(invalid)?;
    if bytes.len() != 32 {
        return Err(binding_refused("connection_length"));
    }
    if ramflux_protocol::encode_base64url(bytes) != connection {
        return Err(binding_refused("connection_encoding"));
    }
    Ok(format!("{peer}/{connection}"))
}
pub(crate) fn validate_bundle(
    authority: &VerifiedRecord,
    reference: &DeviceRef,
    value: &serde_json::Value,
    capability: &str,
    now: u64,
) -> Result<(), CustodyRefusal> {
    let cert = authority.authorize(reference, capability, now).map_err(invalid)?;
    let bytes = ramflux_protocol::canonical_json_bytes(value).map_err(invalid)?;
    let bundle: ramflux_crypto::PrekeyBundle = decode(&bytes, 64 * 1024).map_err(invalid)?;
    if bundle.device_id != reference.device_id
        || bundle.device_epoch != reference.device_epoch
        || bundle.identity_commitment != authority.envelope().body.principal_id
        || bundle.device_identity_ed25519_public != cert.branch_signing_public_key
        || ramflux_protocol::encode_base64url(bundle.device_agreement_x25519_public)
            != cert.agreement_identity_public_key
        || bundle.identity_key != bundle.device_agreement_x25519_public
    {
        return Err(CustodyRefusal::InvalidInput);
    }
    ramflux_crypto::verify_custody_prekey_bundle(&cert.branch_signing_public_key, &bundle)
        .map_err(invalid)
}

impl CustodyService {
    fn require_tls_context(&self, context: &CustodyTlsContext<'_>) -> Result<(), CustodyRefusal> {
        if context.mode == BindingMode::HomeRelayReceipt {
            return Err(binding_refused("tls_receipt_mode"));
        }
        if !self.node.envelope().body.channel_binding_modes.contains(&context.mode) {
            return Err(binding_refused("tls_mode_advertisement"));
        }
        if context.mode == BindingMode::NoChannelBinding && !self.allow_unbound {
            return Err(binding_refused("tls_unbound_disabled"));
        }
        Ok(())
    }

    /// Client-facing TLS ingress. The listener obtains exporter material on the actual stream.
    /// No mesh caller can supply this evidence; no weaker binding fallback is attempted.
    #[must_use]
    pub fn tls(
        &self,
        router: &RouterCore,
        store: &RouterRedbStore,
        frame: CustodyClientFrame,
        context: CustodyTlsContext<'_>,
        now: u64,
    ) -> CustodyServerFrame {
        self.tls_with_permit(router, store, frame, context, (now, None))
    }
    /// Direct ingress with a listener-owned grant fence.
    #[allow(clippy::too_many_lines, reason = "direct TLS custody frame translation table")]
    #[must_use]
    pub fn tls_with_permit(
        &self,
        router: &RouterCore,
        store: &RouterRedbStore,
        frame: CustodyClientFrame,
        context: CustodyTlsContext<'_>,
        grant: (u64, Option<&crate::CustodyIngressPermit>),
    ) -> CustodyServerFrame {
        let (now, permit) = grant;
        let result = (|| {
            self.require_tls_context(&context)?;
            let observed =
                context.exporter.as_ref().map(ramflux_crypto::custody::branch_exporter_hash);
            let request = match frame {
                CustodyClientFrame::GatewayHandoff { .. } => {
                    return Err(CustodyRefusal::Unsupported);
                }
                CustodyClientFrame::CustodyOpen { binding_mode } => {
                    if binding_mode != context.mode {
                        return Err(binding_refused("tls_open_mode"));
                    }
                    if binding_mode == BindingMode::NoChannelBinding {
                        tracing::warn!(
                            peer = context.remote_ip,
                            "custody direct TLS explicitly uses no_channel_binding"
                        );
                    }
                    return Ok(CustodyServerFrame::NodeIdentity {
                        record: Box::new(self.node.envelope().clone()),
                        audience: self.audience.clone(),
                        binding_mode,
                        proxy_key_custody: None,
                    });
                }
                CustodyClientFrame::NodeIdentity { record_hash } => {
                    CustodyMeshRequest::NodeIdentity { record_hash }
                }
                CustodyClientFrame::Challenge { device_ref, action } => {
                    CustodyMeshRequest::Challenge {
                        device_ref,
                        action,
                        binding_mode: context.mode,
                        client_source: context.remote_ip.into(),
                        connection_id: context.connection_id.into(),
                    }
                }
                CustodyClientFrame::Prove { action, proof } => {
                    if proof.body.binding_mode != context.mode {
                        return Err(binding_refused("tls_proof_mode"));
                    }
                    if observed.is_none() {
                        return Err(binding_refused("tls_exporter_missing"));
                    }
                    CustodyMeshRequest::Prove {
                        action,
                        proof,
                        receipt: None,
                        connection_id: context.connection_id.into(),
                    }
                }
                CustodyClientFrame::DeleteAccount { authorization, proof } => {
                    if proof.body.binding_mode != context.mode {
                        return Err(binding_refused("tls_proof_mode"));
                    }
                    if observed.is_none() {
                        return Err(binding_refused("tls_exporter_missing"));
                    }
                    CustodyMeshRequest::DeleteAccount {
                        authorization,
                        proof,
                        receipt: None,
                        connection_id: context.connection_id.into(),
                    }
                }
                CustodyClientFrame::Request { session_id, request, action } => {
                    CustodyMeshRequest::Request {
                        session_id,
                        request,
                        action,
                        connection_id: context.connection_id.into(),
                    }
                }
            };
            self.dispatch(
                request,
                Scope {
                    router,
                    store,
                    peer: "direct-tls",
                    now,
                    tick: Instant::now(),
                    origin: &Origin::ClientTls(observed),
                    permit,
                },
            )
        })();
        match result {
            Ok(frame) => frame,
            Err(code) => CustodyServerFrame::Refused { code, capacity: None, retry: None },
        }
    }
}

impl CustodyService {
    /// Destination signer configured for private forwarded activation.
    #[must_use]
    pub fn migration_node(&self) -> Option<&crate::MigrationNode> {
        self.migration.as_ref().map(|service| service.node.as_ref())
    }
}
