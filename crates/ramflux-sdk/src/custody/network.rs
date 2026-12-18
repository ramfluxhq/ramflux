// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Explicit native transport. Born-v3 accounts never enter legacy gateway authentication.
use super::{BornAccount, BranchCredentials, PrimaryVault, node_pins::NodePins};
use crate::SdkError;
use ramflux_crypto::custody::{branch_exporter_hash, sign_branch_proof_v3};
use ramflux_protocol::custody::{
    AgentPublishReceipt, BindingMode, BranchProofV3, CUSTODY_REQUEST_PATH, CustodyClientFrame,
    CustodyPeer, CustodyProofAction, CustodyRefusal, CustodyServerFrame, CustodySession,
    CustodySessionAction, DeviceRef, MAX_CUSTODY_FRAME_BYTES, custody_session_action_hash, decode,
    object_hash,
};
use ramflux_transport::GatewayTcpTlsStream;
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The saved approval of a headless account, shared so the connection futures stay small (the plan,
/// the decision and the profile would otherwise be copied into every future that holds the
/// authority).
type SharedPublishing = Option<Arc<super::agent_creation::AgentPublishing>>;

/// A lost or unreadable publish reply: the record says `publication_unknown` until the identical
/// `AgentPublish` is answered. Takes owned data, so no connection reference lives across the wait.
async fn mark_publication_unknown(saved: SharedPublishing) -> Result<(), SdkError> {
    let Some(saved) = saved else { return Ok(()) };
    tokio::task::spawn_blocking(move || saved.mark_unknown()).await.map_err(|_| invalid())?
}

/// The account is live and its receipt is verified: the headless approval is complete.
async fn complete_publication(saved: SharedPublishing) -> Result<(), SdkError> {
    let Some(saved) = saved else { return Ok(()) };
    tokio::task::spawn_blocking(move || saved.mark_complete()).await.map_err(|_| invalid())?
}

struct LocalAuthority {
    account: BornAccount,
    device: DeviceRef,
    credentials: BranchCredentials,
    publishing: SharedPublishing,
}
struct OpenTransport<S = GatewayTcpTlsStream> {
    stream: S,
    pins: NodePins,
}
#[derive(Clone)]
pub struct CustodyNetworkConfig {
    /// Weak access to the unlocked DB adoption owner; mandatory after pairing installation.
    pub pairing_admission: Option<Arc<ramflux_storage::PairingAdmissionReader>>,
    pub account_root: PathBuf,
    pub account_id: String,
    pub device_id: String,
    pub gateway_address: SocketAddr,
    pub server_name: String,
    pub ca_certificate: PathBuf,
    /// Existing receiving-node trust anchor; never populated from a discovery response.
    pub node_id: String,
    pub node_public_key: String,
    pub audience: String,
    pub binding_mode: BindingMode,
    pub allow_no_channel_binding: bool,
    pub timeout: Duration,
}
/// Owns a live TLS connection and its session; neither is serializable or backed up.
pub struct CustodyConnection<S = GatewayTcpTlsStream> {
    pub(super) account: BornAccount,
    pairing_admission: Option<Arc<ramflux_storage::PairingAdmissionReader>>,
    pub(super) device: DeviceRef,
    pub(super) credentials: BranchCredentials,
    pub(super) stream: S,
    pub(super) pins: NodePins,
    pub(super) session: Option<CustodySession>,
    pub(super) timeout: Duration,
    /// Saved approval of a headless account (plan, decision, profile); `None` for a human account.
    publishing: SharedPublishing,
    mode: BindingMode,
    audience: String,
    capacity_key: String,
}
pub(crate) fn now() -> Result<u64, SdkError> {
    #[cfg(test)]
    if let Some(frozen) = crate::time::test_clock::frozen() {
        return u64::try_from(frozen).map_err(|_| SdkError::CustodySetupInvalid);
    }
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SdkError::CustodySetupInvalid)?
        .as_secs())
}
fn invalid() -> SdkError {
    SdkError::CustodySetupInvalid
}
fn random() -> Result<String, SdkError> {
    Ok(ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?))
}
pub(super) fn fields() -> ramflux_protocol::SignedFields {
    ramflux_protocol::SignedFields {
        signing_key_id: "custody-branch-v3".into(),
        signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
        signature: String::new(),
    }
}
// Fixed diagnostic labels only: never include proofs, identifiers, keys or exporter bytes.
fn binding_refused(stage: &'static str, reason: &'static str) -> SdkError {
    tracing::warn!(stage, reason, "custody local binding refused");
    CustodyRefusal::BindingRefused.into()
}

impl CustodyConnection<GatewayTcpTlsStream> {
    /// Read this independently configured receiving node's signed identity over a fresh
    /// bounded TLS connection. No account, vault, proof or ordinary session is opened.
    /// Existing durable node pins and predecessor checks still apply.
    /// # Errors
    /// Refuses TLS/pin/identity/binding disagreement, malformed frames or a ten-second timeout.
    pub async fn discover_pairing_node(
        config: CustodyNetworkConfig,
    ) -> Result<ramflux_crypto::custody::VerifiedNodeRecord, SdkError> {
        tokio::time::timeout(Duration::from_secs(10), async {
            if config.binding_mode == BindingMode::NoChannelBinding {
                return Err(binding_refused("discovery", "unbound_discovery"));
            }
            let (_, tls) = ramflux_transport::TcpTlsGatewayClient::connect(
                "0.0.0.0:0".parse().map_err(|_| invalid())?,
                config.gateway_address,
                &config.server_name,
                &config.ca_certificate,
                config.timeout,
            )
            .await?;
            Self::discover_pairing_node_over(config, tls.into_tls_stream()).await
        })
        .await
        .map_err(|_| SdkError::PairingCode("ResumeRequired"))?
    }
    pub(crate) async fn discover_pairing_node_over(
        config: CustodyNetworkConfig,
        stream: GatewayTcpTlsStream,
    ) -> Result<ramflux_crypto::custody::VerifiedNodeRecord, SdkError> {
        if config.binding_mode == BindingMode::NoChannelBinding {
            return Err(binding_refused("discovery_stream", "unbound_discovery"));
        }
        let opened = Self::open_stream(&config, stream).await?;
        let pins = opened.pins;
        drop(opened.stream);
        tokio::task::spawn_blocking(move || pins.current_record(now()?))
            .await
            .map_err(|_| invalid())?
    }

    /// Publish, register and establish a session using the current locally verified v3 record.
    /// A caller that must finish sooner uses [`Self::connect_until`].
    /// # Errors
    /// Rejects missing custody state, keychain failure, node-pin changes, exporter failure and
    /// non-Busy router refusals. Busy retries use fresh TLS/challenges, bounded jittered
    /// backoff and one account-local flight for at most 90 seconds. No legacy or weaker mode is tried.
    pub async fn connect(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
    ) -> Result<Self, SdkError> {
        Box::pin(Self::connect_inner(config, vault, false, None)).await
    }
    pub(crate) async fn connect_for_proof(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
    ) -> Result<Self, SdkError> {
        Box::pin(Self::connect_inner(config, vault, true, None)).await
    }

    /// Same session as [`Self::connect`]. Busy retries stop at `deadline`.
    /// # Errors
    /// Same refusals as [`Self::connect`]. A Busy hint that does not fit `deadline` is returned
    /// immediately instead of sleeping past it.
    pub(crate) async fn connect_until(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
        deadline: tokio::time::Instant,
    ) -> Result<Self, SdkError> {
        Box::pin(Self::connect_inner(config, vault, false, Some(deadline))).await
    }
    /// Stage D R2 (contract 7.5): the rebind publication of a paused agent. The connection is
    /// proof-only and its single proof action is the rebind `AgentPublish`. No `Register` and no
    /// `OpenSession` is sent here. The receipt is compared and saved, and the request becomes
    /// `complete` (binding B), before the caller may activate the agent.
    /// # Errors
    /// Connection and proof refusals. A lost or mismatched reply leaves the publication unknown, so
    /// the next attempt sends the identical `AgentPublish` and the node returns the saved receipt.
    /// Called by the supervisor's advance step (`bus/agent_advance.rs`), and by the tests' steps.
    pub(crate) async fn publish_rebind(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
    ) -> Result<Self, SdkError> {
        let mut connection = Self::connect_for_proof(config, vault).await?;
        let saved = connection.publishing.clone().ok_or_else(invalid)?;
        let action = saved.publish_action(&connection.account().publication());
        let frame = match connection.prove(action).await {
            Ok(frame) => frame,
            Err(error) => {
                if !super::retry::is_busy(&error) {
                    mark_publication_unknown(connection.publishing.clone()).await?;
                }
                return Err(error);
            }
        };
        let CustodyServerFrame::AgentPublished { receipt } = frame else {
            mark_publication_unknown(connection.publishing.clone()).await?;
            return Err(invalid());
        };
        connection.accept_receipt(*receipt).await?;
        complete_publication(connection.publishing.clone()).await?;
        Ok(connection)
    }

    /// One proof of `AgentRetire`. The connection is not registered and opens no session.
    /// # Errors
    /// Connection and proof refusals. A frame other than `AgentRetired` for this anchor refuses.
    pub(crate) async fn prove_agent_retirement(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
        agent_anchor: String,
    ) -> Result<(), SdkError> {
        let mut connection = Box::pin(Self::connect_for_proof(config, vault)).await?;
        let frame = connection
            .prove(CustodyProofAction::AgentRetire { agent_anchor: agent_anchor.clone() })
            .await?;
        match frame {
            CustodyServerFrame::AgentRetired { agent_anchor: retired }
                if retired == agent_anchor =>
            {
                Ok(())
            }
            _ => Err(invalid()),
        }
    }
    async fn connect_inner(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
        proof_only: bool,
        admission_deadline: Option<tokio::time::Instant>,
    ) -> Result<Self, SdkError> {
        let endpoint = (
            config.gateway_address,
            config.server_name.clone(),
            config.ca_certificate.clone(),
            config.timeout,
        );
        let mut retry = super::retry::AdmissionRetry::default();
        if let Some(deadline) = admission_deadline {
            retry.limit(deadline);
        }
        let ((), connection) =
            Box::pin(Self::connect_with_mode(config, vault, &mut retry, proof_only, || async {
                let (_, tls) = ramflux_transport::TcpTlsGatewayClient::connect(
                    "0.0.0.0:0".parse().map_err(|_| invalid())?,
                    endpoint.0,
                    &endpoint.1,
                    &endpoint.2,
                    endpoint.3,
                )
                .await?;
                Ok(((), tls.into_tls_stream()))
            }))
            .await?;
        Ok(connection)
    }
}
impl<S: ramflux_transport::GatewaySessionTransport + Send> CustodyConnection<S> {
    pub(crate) async fn connect_with<T, F, Fut>(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
        retry: &mut super::retry::AdmissionRetry,
        open: F,
    ) -> Result<(T, Self), SdkError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(T, S), SdkError>>,
    {
        Box::pin(Self::connect_with_mode(config, vault, retry, false, open)).await
    }
    pub(crate) async fn connect_with_mode<T, F, Fut>(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
        retry: &mut super::retry::AdmissionRetry,
        proof_only: bool,
        open: F,
    ) -> Result<(T, Self), SdkError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(T, S), SdkError>>,
    {
        let mut budget = retry.begin_attempt().await;
        // Each connection step is boxed: the steps are generic over the opener, so inline they
        // nest into one future that every caller's poll frame copies.
        let result =
            Box::pin(Self::connect_attempt(config, vault, open, &mut budget, proof_only)).await;
        if let Err(error) = &result {
            retry.record(error, tokio::time::Instant::now());
        }
        result
    }
    async fn connect_attempt<T, F, Fut>(
        config: CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
        mut open: F,
        budget: &mut super::retry::Budget,
        proof_only: bool,
    ) -> Result<(T, Self), SdkError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(T, S), SdkError>>,
    {
        if config.binding_mode == BindingMode::NoChannelBinding && !config.allow_no_channel_binding
        {
            return Err(binding_refused("connect", "unbound_disabled"));
        }
        let capacity_key = super::capacity_backoff::key(&config);
        super::capacity_backoff::check(&capacity_key)?;
        let _flight =
            super::retry::single_flight(&config.account_root, &config.account_id, budget).await?;
        super::capacity_backoff::check(&capacity_key)?;
        let result =
            Box::pin(Self::connect_admitted(&config, vault, &mut open, budget, proof_only)).await;
        if let Err(error) = &result {
            super::capacity_backoff::record_error(capacity_key, error);
        }
        result
    }
    async fn connect_admitted<T, F, Fut>(
        config: &CustodyNetworkConfig,
        vault: Arc<dyn PrimaryVault>,
        mut open: F,
        budget: &mut super::retry::Budget,
        proof_only: bool,
    ) -> Result<(T, Self), SdkError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(T, S), SdkError>>,
    {
        let root = config.account_root.clone();
        let account_id = config.account_id.clone();
        let device_id = config.device_id.clone();
        let node_id = config.node_id.clone();
        let node_public_key = config.node_public_key.clone();
        let admission_config = config.clone();
        let authority = Box::pin(budget.attempt(async move {
            tokio::task::spawn_blocking(move || {
                let mut account = super::load_account(&root, &account_id, now()?)?;
                super::pairing::admission::require_network_admission(
                    &admission_config,
                    &account,
                    vault.as_ref(),
                    now()?,
                )?;
                account.bind_capacity_node(&root, &node_id, &node_public_key, now()?)?;
                let (device, credentials) =
                    account.credentials(vault.as_ref(), &device_id, now()?)?;
                let publishing =
                    super::agent_creation::load_publishing(&root, &account)?.map(Arc::new);
                Ok::<_, SdkError>(LocalAuthority { account, device, credentials, publishing })
            })
            .await
            .map_err(|_| invalid())?
        }))
        .await?;
        // A pending account retains the server's reset across daemon restarts.
        super::capacity_hint::check_account(&authority.account, now()?)?;
        let (transport, opened) = Box::pin(Self::open_admitted(config, &mut open, budget)).await?;
        let connection = Self::from_authority(authority, opened, config);
        if proof_only {
            return Ok((transport, connection));
        }
        Box::pin(connection.finish_registration(config, &mut open, budget, transport)).await
    }
    async fn finish_registration<T, F, Fut>(
        mut self,
        config: &CustodyNetworkConfig,
        open: &mut F,
        budget: &mut super::retry::Budget,
        mut transport: T,
    ) -> Result<(T, Self), SdkError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(T, S), SdkError>>,
    {
        let fingerprint = self.registration_fingerprint(config)?;
        let mut actions = self.registration_actions()?;
        let mut restoring = self.account.last_registration_hash() == Some(&fingerprint);
        if restoring {
            actions = vec![CustodyProofAction::OpenSession];
        }
        let mut next = 0;
        loop {
            match Box::pin(budget.attempt(self.register(&actions, &mut next))).await {
                Ok(()) => {
                    self.account.confirm_registration(fingerprint.clone());
                    Box::pin(budget.attempt(self.persist_live(&config.account_root))).await?;
                    complete_publication(self.publishing.clone()).await?;
                    return Ok((transport, self));
                }
                Err(error)
                    if restoring
                        && matches!(
                            error.custody_refusal(),
                            Some(
                                CustodyRefusal::AuthorityUnavailable
                                    | CustodyRefusal::UpdateRequired
                            )
                        ) =>
                {
                    // Only a definite absent/stale registration justifies publication. A Busy,
                    // transport error or failed binding must never multiply proof demand.
                    restoring = false;
                    actions = self.registration_actions()?;
                    next = 0;
                }
                Err(error) if super::retry::is_busy(&error) => {
                    let authority = self.into_authority();
                    // Release the refused endpoint/stream before backoff and use a fresh exporter.
                    drop(transport);
                    budget.pause().await?;
                    let (replacement, opened) =
                        Box::pin(Self::open_admitted(config, open, budget)).await?;
                    transport = replacement;
                    self = Self::from_authority(authority, opened, config);
                }
                Err(error) => return Err(error),
            }
        }
    }
    async fn open_admitted<T, F, Fut>(
        config: &CustodyNetworkConfig,
        open: &mut F,
        budget: &mut super::retry::Budget,
    ) -> Result<(T, OpenTransport<S>), SdkError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(T, S), SdkError>>,
    {
        loop {
            let result = Box::pin(budget.attempt(async {
                let (transport, stream) = Box::pin(open()).await?;
                let opened = Box::pin(Self::open_stream(config, stream)).await?;
                Ok((transport, opened))
            }))
            .await;
            match result {
                Err(error) if super::retry::is_busy(&error) => budget.pause().await?,
                result => return result,
            }
        }
    }
    async fn open_stream(
        config: &CustodyNetworkConfig,
        mut stream: S,
    ) -> Result<OpenTransport<S>, SdkError> {
        let open = CustodyClientFrame::CustodyOpen { binding_mode: config.binding_mode };
        let response = exchange(&mut stream, &open, config.timeout).await?;
        let CustodyServerFrame::NodeIdentity { record, audience, binding_mode, .. } = response
        else {
            return Err(invalid());
        };
        if audience != config.audience
            || binding_mode != config.binding_mode
            || !record.body.channel_binding_modes.contains(&binding_mode)
        {
            return Err(binding_refused("open", "node_scope"));
        }
        if binding_mode == BindingMode::DirectExporter {
            let expected = record
                .body
                .client_tls_certificate_sha256
                .as_deref()
                .ok_or_else(|| binding_refused("open", "certificate_pin_missing"))?;
            stream.verify_custody_certificate_pin(expected)?;
        }
        let pins = super::discovery::authenticate(config, &mut stream, *record).await.inspect_err(
            |error| {
                if matches!(error, SdkError::CustodyNetwork(CustodyRefusal::BindingRefused)) {
                    tracing::warn!(
                        stage = "discovery",
                        reason = "node_history",
                        "custody local binding refused"
                    );
                }
            },
        )?;
        if binding_mode == BindingMode::NoChannelBinding {
            tracing::warn!(node_id=%config.node_id,"custody connection explicitly uses no_channel_binding");
            let log_root = config.account_root.clone();
            tokio::task::spawn_blocking(move || super::node_pins::log_unbound(&log_root))
                .await
                .map_err(|_| invalid())??;
        }
        Ok(OpenTransport { stream, pins })
    }
    fn from_authority(
        authority: LocalAuthority,
        opened: OpenTransport<S>,
        config: &CustodyNetworkConfig,
    ) -> Self {
        Self {
            account: authority.account,
            pairing_admission: config.pairing_admission.clone(),
            device: authority.device,
            credentials: authority.credentials,
            publishing: authority.publishing,
            stream: opened.stream,
            pins: opened.pins,
            session: None,
            timeout: config.timeout,
            mode: config.binding_mode,
            audience: config.audience.clone(),
            capacity_key: super::capacity_backoff::key(config),
        }
    }
    fn into_authority(self) -> LocalAuthority {
        let Self { account, device, credentials, publishing, stream, .. } = self;
        drop(stream);
        LocalAuthority { account, device, credentials, publishing }
    }
    pub(crate) async fn into_gateway_parts(
        mut self,
    ) -> Result<(S, BornAccount, DeviceRef, BranchCredentials), SdkError> {
        let session_id = self.session.take().ok_or(CustodyRefusal::SessionRequired)?.session_id;
        let frame = CustodyClientFrame::GatewayHandoff { session_id };
        self.stream.send_frame(&serde_json::to_vec(&frame)?).await?;
        Ok((self.stream, self.account, self.device, self.credentials))
    }

    fn registration_fingerprint(&self, config: &CustodyNetworkConfig) -> Result<String, SdkError> {
        // Local durable evidence only: every reconnect still proves the new TLS channel.
        object_hash(&serde_json::json!({
            "record_hash": object_hash(self.account.record())?,
            "device": self.device,
            "bundle": self.prekey_bundle()?,
            "node_id": config.node_id,
            "node_public_key": config.node_public_key,
            "audience": self.audience,
        }))
        .map_err(Into::into)
    }

    /// Publish, register, open. A headless account publishes only with its saved approval (the
    /// `AgentPublish` action); without one, registration is refused.
    fn registration_actions(&self) -> Result<Vec<CustodyProofAction>, SdkError> {
        let first = super::agent_creation::first_action(
            self.account.record().body.principal_kind,
            self.publishing.as_deref(),
            &self.account.publication(),
        )?;
        Ok(vec![
            first,
            CustodyProofAction::Register {
                prekey_bundle: serde_json::to_value(self.prekey_bundle()?)?,
            },
            CustodyProofAction::OpenSession,
        ])
    }
    async fn register(
        &mut self,
        actions: &[CustodyProofAction],
        next: &mut usize,
    ) -> Result<(), SdkError> {
        while let Some(action) = actions.get(*next) {
            let publishing = matches!(action, CustodyProofAction::AgentPublish { .. });
            let response = match self.prove(action.clone()).await {
                Ok(response) => response,
                Err(error) => {
                    // A lost or unreadable reply leaves the outcome unknown: the next attempt sends
                    // the identical AgentPublish, and the node returns the saved receipt.
                    if publishing && !super::retry::is_busy(&error) {
                        mark_publication_unknown(self.publishing.clone()).await?;
                    }
                    return Err(error);
                }
            };
            match (action, response) {
                (
                    CustodyProofAction::Publish { .. },
                    CustodyServerFrame::Published { record_hash },
                ) if !publishing && record_hash == object_hash(self.account.record())? => {}
                (
                    CustodyProofAction::AgentPublish { .. },
                    CustodyServerFrame::AgentPublished { receipt },
                ) => {
                    self.accept_receipt(*receipt).await?;
                }
                (
                    CustodyProofAction::Register { .. },
                    CustodyServerFrame::Registered { device_ref, target_delivery_id },
                ) if device_ref == self.device
                    && target_delivery_id
                        == ramflux_protocol::qualified_device_id(
                            &self.device.account_anchor,
                            &self.device.device_id,
                        )? => {}
                (
                    CustodyProofAction::OpenSession,
                    CustodyServerFrame::SessionEstablished { session },
                ) => {
                    if session.device_ref != self.device
                        || session.binding_mode != self.mode
                        || session.record_hash != object_hash(self.account.record())?
                    {
                        return Err(invalid());
                    }
                    self.session = Some(session);
                }
                _ => return Err(invalid()),
            }
            *next += 1;
        }
        Ok(())
    }
    /// Compare the receipt with the stored request and record, then persist it. A mismatch marks the
    /// publication unknown and refuses (nothing is activated).
    async fn accept_receipt(&mut self, receipt: AgentPublishReceipt) -> Result<(), SdkError> {
        let saved = self.publishing.clone().ok_or_else(invalid)?;
        let record = self.account.record().clone();
        tokio::task::spawn_blocking(move || match saved.check_receipt(&receipt, &record) {
            Ok(()) => saved.save_receipt(&receipt),
            Err(error) => {
                saved.mark_unknown()?;
                Err(error)
            }
        })
        .await
        .map_err(|_| invalid())?
    }
    async fn persist_live(&mut self, root: &std::path::Path) -> Result<(), SdkError> {
        let root = root.to_path_buf();
        let mut selected = self.account.clone();
        self.account = tokio::task::spawn_blocking(move || {
            selected.mark_live(&root)?;
            Ok::<_, SdkError>(selected)
        })
        .await
        .map_err(|_| invalid())??;
        Ok(())
    }

    #[must_use]
    pub fn session(&self) -> Option<&CustodySession> {
        self.session.as_ref()
    }
    #[must_use]
    pub fn account(&self) -> &BornAccount {
        &self.account
    }
    /// User-visible warning for explicitly opted-in unbound connections.
    #[must_use]
    pub fn security_warning(&self) -> Option<&'static str> {
        (self.mode == BindingMode::NoChannelBinding)
            .then_some("This connection does not bind account proofs to the TLS channel.")
    }
    pub(super) fn prekey_bundle(&self) -> Result<ramflux_crypto::PrekeyBundle, SdkError> {
        self.credentials.prekey_bundle()
    }
    fn require_open_data_owner(&self) -> Result<(), SdkError> {
        if self.pairing_admission.as_ref().is_some_and(|reader| !reader.is_open()) {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        Ok(())
    }
    fn require_ordinary_data_owner(&self) -> Result<(), SdkError> {
        self.require_open_data_owner()?;
        if let Some(reader) = &self.pairing_admission {
            reader.require_no_refresh()?;
        }
        Ok(())
    }
    pub(crate) async fn prove(
        &mut self,
        action: CustodyProofAction,
    ) -> Result<CustodyServerFrame, SdkError> {
        self.require_ordinary_data_owner()?;
        self.prove_admitted(action).await
    }
    async fn prove_admitted(
        &mut self,
        action: CustodyProofAction,
    ) -> Result<CustodyServerFrame, SdkError> {
        self.require_open_data_owner()?;
        let response = exchange(
            &mut self.stream,
            &CustodyClientFrame::Challenge {
                device_ref: self.device.clone(),
                action: action.clone(),
            },
            self.timeout,
        )
        .await?;
        let CustodyServerFrame::Challenge { challenge } = response else { return Err(invalid()) };
        if challenge.binding_mode != self.mode
            || challenge.audience != self.audience
            || challenge.action_hash != ramflux_protocol::custody::custody_action_hash(&action)?
        {
            return Err(binding_refused("challenge", "challenge_scope"));
        }
        let nonce: [u8; 32] = ramflux_protocol::decode_base64url(&challenge.challenge_nonce)
            .map_err(|_| invalid())?
            .try_into()
            .map_err(|_| invalid())?;
        // Mandatory even when an operator and the client explicitly choose no binding.
        let material = self.stream.custody_exporter(&nonce)?;
        let record = match &action {
            CustodyProofAction::Publish { publication }
            | CustodyProofAction::AgentPublish { publication, .. } => &publication.record,
            CustodyProofAction::AccountDelete { authorization } => {
                &authorization.custody_publication.record
            }
            _ => self.account.record(),
        };
        if record.body.account_anchor != self.device.account_anchor {
            return Err(binding_refused("prove", "account_anchor"));
        }
        let certificate = record
            .body
            .devices
            .iter()
            .find(|device| {
                device.device_id == self.device.device_id
                    && device.device_epoch == self.device.device_epoch
            })
            .and_then(|device| device.branch_certificate.as_ref())
            .ok_or_else(invalid)?;
        if certificate.body.branch_signing_public_key
            != self.credentials.signing.hybrid_public_key()?
        {
            return Err(binding_refused("prove", "branch_key"));
        }
        let issued = now()?;
        let proof = sign_branch_proof_v3(
            &self.credentials.signing,
            BranchProofV3 {
                schema: ramflux_protocol::domain::BRANCH_PROOF_V3.into(),
                version: 3,
                device_ref: self.device.clone(),
                certificate_hash: object_hash(certificate)?,
                record_hash: object_hash(record)?,
                proof_id: random()?,
                challenge_nonce: challenge.challenge_nonce,
                action_hash: challenge.action_hash,
                audience: challenge.audience,
                binding_mode: self.mode,
                transport_binding: branch_exporter_hash(&material),
                issued_at: issued,
                expires_at: challenge.expires_at.min(issued.saturating_add(300)),
            },
        )?;
        exchange(
            &mut self.stream,
            &CustodyClientFrame::Prove { action, proof: Box::new(proof) },
            self.timeout,
        )
        .await
    }
    /// Send an operation with branch possession and the established connection-bound proof hash.
    /// # Errors
    /// Rejects expired/changed authority, disconnect, replay and typed service refusals.
    pub async fn request(
        &mut self,
        action: CustodySessionAction,
    ) -> Result<CustodyServerFrame, SdkError> {
        self.require_ordinary_data_owner()?;
        super::capacity_backoff::check(&self.capacity_key)?;
        let session = self.session.as_ref().ok_or(CustodyRefusal::SessionRequired)?;
        let clock = now()?;
        if clock > session.expires_at {
            return Err(CustodyRefusal::SessionExpired.into());
        }
        let created = i64::try_from(clock).map_err(|_| invalid())?;
        let mut request = ramflux_protocol::SignedRequest {
            schema: "ramflux.signed_request.v1".into(),
            version: 1,
            domain: ramflux_protocol::domain::SIGNED_REQUEST.into(),
            ext: ramflux_protocol::Ext::default(),
            signed: fields(),
            source_device_id: self.device.device_id.clone(),
            request_id: random()?,
            method: ramflux_protocol::HttpMethod::POST,
            path: CUSTODY_REQUEST_PATH.into(),
            device_proof_hash: session.proof_hash.clone(),
            body_hash: custody_session_action_hash(&action)?,
            nonce: random()?,
            created_at: created,
            expires_at: created.checked_add(60).ok_or_else(invalid)?,
        };
        request.signed.signature = ramflux_crypto::sign_protocol_object_with_device_branch(
            &self.credentials.signing,
            &request,
        )?;
        let result = exchange(
            &mut self.stream,
            &CustodyClientFrame::Request {
                session_id: session.session_id.clone(),
                request: Box::new(request),
                action,
            },
            self.timeout,
        )
        .await;
        if let Err(error) = &result {
            super::capacity_backoff::record_error(self.capacity_key.clone(), error);
        }
        result
    }
    /// Fetch and independently validate the peer's current complete authority and prekeys.
    /// # Errors
    /// Rejects stale/fenced heads, substituted keys or an inactive peer branch.
    pub async fn lookup(&mut self, reference: &DeviceRef) -> Result<CustodyPeer, SdkError> {
        let CustodyServerFrame::Peer { peer } =
            self.request(CustodySessionAction::Lookup { device_ref: reference.clone() }).await?
        else {
            return Err(invalid());
        };
        if peer.device_ref != *reference
            || peer.publication.record.body.account_anchor != reference.account_anchor
        {
            return Err(invalid());
        }
        let pins = self.pins.clone();
        let publication = peer.publication.clone();
        let device = reference.clone();
        let bundle = peer.prekey_bundle.clone();
        let custodian = peer.custodian_publication.clone();
        tokio::task::spawn_blocking(move || {
            pins.observe_peer(&publication, &device, &bundle, custodian.as_ref(), now()?)
        })
        .await
        .map_err(|_| invalid())??;
        Ok(*peer)
    }
}
pub(super) async fn exchange<S: ramflux_transport::GatewaySessionTransport + ?Sized>(
    stream: &mut S,
    request: &CustodyClientFrame,
    timeout: Duration,
) -> Result<CustodyServerFrame, SdkError> {
    tokio::time::timeout(timeout, async {
        let bytes = serde_json::to_vec(request)?;
        if bytes.len() > MAX_CUSTODY_FRAME_BYTES {
            return Err(invalid());
        }
        stream.send_frame(&bytes).await?;
        let bytes = stream.recv_custody_frame().await?;
        let response: CustodyServerFrame = decode(&bytes, MAX_CUSTODY_FRAME_BYTES)?;
        if let CustodyServerFrame::Refused { code, capacity, retry } = response {
            if matches!(
                code,
                CustodyRefusal::Capacity | CustodyRefusal::Busy | CustodyRefusal::BindingRefused
            ) {
                let (phase, action) = match request {
                    CustodyClientFrame::CustodyOpen { .. } => ("open", "identity"),
                    CustodyClientFrame::NodeIdentity { .. } => ("identity", "identity"),
                    CustodyClientFrame::Challenge { action, .. } => {
                        ("challenge", proof_action_name(action))
                    }
                    CustodyClientFrame::Prove { action, .. } => {
                        ("prove", proof_action_name(action))
                    }
                    CustodyClientFrame::Request { .. } => ("request", "session"),
                    CustodyClientFrame::GatewayHandoff { .. } => ("handoff", "session"),
                    CustodyClientFrame::DeleteAccount { .. } => {
                        ("delete_account", "account_delete")
                    }
                };
                tracing::warn!(phase, action, refusal = ?code, "custody request refused");
            }
            if code == CustodyRefusal::Capacity
                && let Some(capacity) = capacity
                && let Some(capacity) = super::capacity_hint::accepted(capacity, now()?)
            {
                return Err(SdkError::CustodyCapacity { capacity });
            }
            if let Some(retry) = retry {
                return Err(SdkError::CustodyAdmission { code, retry: retry.clamped() });
            }
            return Err(code.into());
        }
        Ok::<_, SdkError>(response)
    })
    .await
    .map_err(|_| SdkError::NodeTimeout { retry_after_ms: crate::node::NODE_RETRY_AFTER_MS })?
}

fn proof_action_name(action: &CustodyProofAction) -> &'static str {
    match action {
        CustodyProofAction::Publish { .. } => "publish",
        CustodyProofAction::Register { .. } => "register",
        CustodyProofAction::OpenSession => "open_session",
        CustodyProofAction::PairingIssue { .. } => "pairing_issue",
        CustodyProofAction::PairingCreate { .. } => "pairing_create",
        CustodyProofAction::PairingDataLease { .. } => "pairing_data_lease",
        CustodyProofAction::HomeMigration { .. } => "home_migration",
        CustodyProofAction::PrekeyStatus { .. } => "prekey_status",
        CustodyProofAction::RegisterUpdate { .. } => "register_update",
        CustodyProofAction::AgentPublish { .. } => "agent_publish",
        CustodyProofAction::AgentRetire { .. } => "agent_retire",
        CustodyProofAction::AccountDelete { .. } => "account_delete",
        CustodyProofAction::SelfRevokeBranch => "self_revoke_branch",
    }
}

#[cfg(test)]
mod dm_fs_v3_tests {
    #[test]
    fn dm_fs_v3_custody_action_labels() -> Result<(), Box<dyn std::error::Error>> {
        let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../ramflux-protocol/fixtures/dm_fs_v3/custody_vectors.json"
        ))?;
        for row in rows {
            let action: ramflux_protocol::custody::CustodyProofAction =
                serde_json::from_value(row["action"].clone())?;
            assert_eq!(super::proof_action_name(&action), row["action"]["operation"]);
            assert_eq!(action.capability(), "register");
        }
        Ok(())
    }
}

mod account_delete;
mod renewal;
