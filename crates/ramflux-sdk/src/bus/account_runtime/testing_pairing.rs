// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Enrolled native owners exercise the ordinary history writer and authenticated transport.
use super::{AccountSessionHarness, FixtureCapabilities};
use crate::{GatewaySessionConfig, GatewaySessionState, NodeProfile, RamfluxClient, SdkError};

/// Already initialized independent SDK owner and its authenticated node session.
/// No private account, branch or prekey is created or copied by this adapter.
pub struct NativePairingSessionFixture {
    pub client: RamfluxClient,
    pub config: GatewaySessionConfig,
    pub session: GatewaySessionState,
    pub stream: Box<dyn ramflux_transport::GatewaySessionTransport + Send>,
    pub node: NodeProfile,
}
/// Native pairing account whose production session host opens the configured network.
/// There is no injected transport or invented authenticated session state.
pub struct NativePairingNetworkFixture {
    pub client: RamfluxClient,
    pub config: GatewaySessionConfig,
    pub node: NodeProfile,
}
impl NativePairingNetworkFixture {
    /// Borrow only the admission capability of this fixture's actual unlocked writer.
    /// No database, key, or strong writer reference escapes through the reader.
    /// # Errors
    /// Refuses a fixture client without its selected unlocked account database.
    pub fn admission_reader(
        client: &RamfluxClient,
    ) -> Result<std::sync::Arc<ramflux_storage::PairingAdmissionReader>, SdkError> {
        Ok(std::sync::Arc::new(client.account_db()?.pairing_admission_reader()))
    }
}
impl AccountSessionHarness {
    fn pairing_history_client(&self) -> Result<&RamfluxClient, SdkError> {
        Ok(&self
            .runtime
            .state
            .accounts
            .get(&self.runtime.id)
            .ok_or(SdkError::AccountDbNotUnlocked)?
            .client)
    }

    fn history_producer_due(
        &self,
        target: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<bool, SdkError> {
        let client = self.pairing_history_client()?;
        Ok(client.generated_history_transfer_done(target)? != Some(false)
            || client.generated_history_transfer_failure(target)?.is_some())
    }

    fn diagnostic_history(&self, side: &str, event: &str, pass: usize) {
        if std::env::var_os("RAMFLUX_PAIRING_TRACE_STAGES").is_none_or(|value| value != "1") {
            return;
        }
        let wall_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let status = self
            .runtime
            .state
            .accounts
            .get(&self.runtime.id)
            .and_then(|a| a.client.generated_history_status().ok());
        let rows = status.as_ref().and_then(|s| s.get("transfers")).and_then(|s| s.as_array()).map(
            |rows| {
                rows.iter().take(64).map(|row| serde_json::json!({
                "direction":row.get("direction"), "state":row.get("state"),
                "submitted_pages":row.get("submitted_pages"),
                "acknowledged_pages":row.get("acknowledged_pages"),
                "accepted_items":row.get("accepted_items"),
                "pending_pages":row.get("pending_pages"), "refused_pages":row.get("refused_pages")
            })).collect::<Vec<_>>()
            },
        );
        eprintln!(
            "R8_WRITER wall_ms={wall_ms} side={side} event={event} pass={pass} rows={}",
            serde_json::json!(rows)
        );
    }

    /// Attach the enrolled device's actual writer to the production resident host.
    /// # Errors
    /// Refuses uninstalled authority, a foreign node/directory or a mismatched branch.
    pub async fn attach_pairing(fixture: NativePairingSessionFixture) -> Result<Self, SdkError> {
        let NativePairingSessionFixture { client, config, session, stream, node } = fixture;
        let (client, mut config) = Self::pairing_owner(client, config, &node).await?;
        let index = client.account_index()?.clone();
        let branch = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        config.device_branch = Some(std::sync::Arc::new(branch.clone()));
        config.source_identity = Some(client.owned_device_identity()?);
        Box::pin(Self::attach_initialized(
            index,
            client,
            config,
            session,
            stream,
            FixtureCapabilities { incarnation: None, ephemeral: false },
        ))
        .await
    }

    /// Open the ordinary native network host for an enrolled independently owned client.
    /// # Errors
    /// Returns native admission, configured-node, connection or initial receive failures.
    pub async fn connect_pairing(fixture: NativePairingNetworkFixture) -> Result<Self, SdkError> {
        let NativePairingNetworkFixture { client, config, node } = fixture;
        let (client, config) = Self::pairing_owner(client, config, &node).await?;
        let index = client.account_index()?.clone();
        let principal = client.surface_local_root_commitment()?;
        let account = super::super::super::state::LocalBusAccountState::disconnected(
            client, config, principal,
        );
        Box::pin(Self::start_account(index, account)).await
    }

    async fn pairing_owner(
        mut client: RamfluxClient,
        config: GatewaySessionConfig,
        node: &NodeProfile,
    ) -> Result<(RamfluxClient, GatewaySessionConfig), SdkError> {
        let id = client.account_db()?.local_account_id.clone();
        if client.born_v3_account.is_none()
            || !crate::custody::pairing::ordinary_session_admitted(&client, &id)?
            || config.prekey_http_url.as_deref() != Some(node.key_package_http_url.as_str())
        {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        let custody = config.custody.as_ref().ok_or(SdkError::NetworkingPending)?;
        if custody.node_id != node.node_id || custody.node_public_key != node.node_public_key {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        let identity = client.owned_device_identity()?;
        let branch = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        if config.device_id != identity.device_id()
            || config.device_epoch != branch.device_epoch
            || config.target_delivery_id != identity.storage_key()
        {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        let config = config.with_account_identity(&client)?;
        client.node_relay_options =
            Some(node.relay_options(client.account_index()?.root(), &config.principal_id).await?);
        client.first_activate_receive_ledger(&config.target_delivery_id, None)?;
        Ok((client, config))
    }

    /// Run the durable post-enrollment history attempt through its production owner.
    /// # Errors
    /// Returns the ordinary account runtime's storage or session error.
    pub async fn pairing_history_attempt(&mut self) -> Result<bool, SdkError> {
        Box::pin(self.runtime.service_pairing_own_sync()).await
    }

    /// Inspect only message presence in this fixture's independently owned account, through the
    /// generation-1 read model.
    /// # Errors
    /// Returns the actual writer's storage or account error.
    pub fn has_pairing_history(&self, conversation: &str, message: &str) -> Result<bool, SdkError> {
        let account = self
            .runtime
            .state
            .accounts
            .get(&self.runtime.id)
            .ok_or(SdkError::AccountDbNotUnlocked)?;
        Ok(account.client.generated_message_detail(conversation, message).is_ok())
    }

    /// Service the actual writers of this device and its source until an imported message is
    /// readable through the generation-1 read model with the expected text. The history courier
    /// of the source runs on the source's own writer, so both are serviced.
    /// The surrounding real-component test supplies its existing bounded deadline.
    /// # Errors
    /// Refuses a different text or a closed account/session writer.
    pub async fn wait_pairing_history(
        &mut self,
        source: &mut Self,
        conversation: &str,
        message: &str,
        expected: &str,
    ) -> Result<(), SdkError> {
        const MAX_WRITER_STEPS: usize = 4096;
        let target = self.pairing_history_client()?.owned_device_identity()?;
        for pass in 0..MAX_WRITER_STEPS {
            self.diagnostic_history("target", "wait_enter", pass);
            source.diagnostic_history("source", "wait_enter", pass);
            let account = self
                .runtime
                .state
                .accounts
                .get(&self.runtime.id)
                .ok_or(SdkError::AccountDbNotUnlocked)?;
            if let Ok(view) = account.client.generated_message_detail(conversation, message) {
                return if view.message.text.as_deref() == Some(expected) {
                    Ok(())
                } else {
                    Err(SdkError::InboundRejected("paired history text mismatch".into()))
                };
            }
            // Once staged, the native courier owns progress. Keep both writers available
            // instead of refreshing the producer's directory before each checkpoint.
            if source.history_producer_due(&target)? {
                source.diagnostic_history("source", "service_enter", pass);
                Box::pin(source.runtime.service_pairing_own_sync()).await?;
                source.diagnostic_history("source", "service_exit", pass);
            }
            // Either writer may have work; a bounded wait on each keeps both advancing.
            if let Ok(Some(work)) = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                source.runtime.recv_connection_work(),
            )
            .await
            {
                source.diagnostic_history("source", "apply_enter", pass);
                Box::pin(source.runtime.apply_connection_work(work)).await?;
                source.diagnostic_history("source", "apply_exit", pass);
            }
            if let Ok(work) = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                self.runtime.recv_connection_work(),
            )
            .await
            {
                let work = work.ok_or(SdkError::GatewaySessionNotEstablished)?;
                self.diagnostic_history("self", "apply_enter", pass);
                Box::pin(self.runtime.apply_connection_work(work)).await?;
                self.diagnostic_history("self", "apply_exit", pass);
            }
        }
        Err(SdkError::PairingCode("TransferCapacity"))
    }

    /// Whether the account's job ledger still holds an unfinished enrollment history attempt.
    /// # Errors
    /// Returns the actual writer's storage or account error.
    pub fn pairing_history_pending(&self) -> Result<bool, SdkError> {
        let account = self
            .runtime
            .state
            .accounts
            .get(&self.runtime.id)
            .ok_or(SdkError::AccountDbNotUnlocked)?;
        Ok(account
            .client
            .account_db()?
            .next_pairing_own_sync(crate::custody::network_now()?)?
            .is_some())
    }

    /// Service this writer and run the enrollment history job until the job is finished, which
    /// happens only after the enrolled device durably acknowledged every history page.
    /// # Errors
    /// Refuses a job that does not finish within the bounded number of passes.
    pub async fn settle_pairing_history(&mut self, target: &mut Self) -> Result<(), SdkError> {
        const MAX_PASSES: usize = 256;
        let identity = target.pairing_history_client()?.owned_device_identity()?;
        for pass in 0..MAX_PASSES {
            // A pending transfer only finishes on its authenticated receiver ACK (or a
            // terminal failure). Revisit the job after that transition, not every work item.
            if self.history_producer_due(&identity)? {
                self.diagnostic_history("source", "settle_service_enter", pass);
                Box::pin(self.runtime.service_pairing_own_sync()).await?;
                self.diagnostic_history("source", "settle_service_exit", pass);
            }
            target.diagnostic_history("target", "settle", pass);
            if !self.pairing_history_pending()? {
                return Ok(());
            }
            if let Ok(Some(work)) = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                self.runtime.recv_connection_work(),
            )
            .await
            {
                self.diagnostic_history("self", "apply_enter", pass);
                Box::pin(self.runtime.apply_connection_work(work)).await?;
                self.diagnostic_history("self", "apply_exit", pass);
            }
            if let Ok(work) = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                target.runtime.recv_connection_work(),
            )
            .await
            {
                let work = work.ok_or(SdkError::GatewaySessionNotEstablished)?;
                target.diagnostic_history("target", "apply_enter", pass);
                Box::pin(target.runtime.apply_connection_work(work)).await?;
                target.diagnostic_history("target", "apply_exit", pass);
            }
        }
        Err(SdkError::PairingCode("TransferCapacity"))
    }

    /// Pair-session records held by this device (never their secrets).
    /// # Errors
    /// Returns the actual writer's storage or account error.
    pub fn pairing_pair_sessions(&self) -> Result<Vec<String>, SdkError> {
        let account = self
            .runtime
            .state
            .accounts
            .get(&self.runtime.id)
            .ok_or(SdkError::AccountDbNotUnlocked)?;
        Ok(account.client.account_db()?.actor_state_keys("dm-pair/")?)
    }
}
