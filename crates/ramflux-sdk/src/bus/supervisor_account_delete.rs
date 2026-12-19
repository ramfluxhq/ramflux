// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Mobile-only self-service account deletion (`account.delete`, `account.delete_with_recovery`),
//! secondary self-unlink (`device.unlink_self`), passive `remote_deleted` convergence, and
//! unconditional PRX child `headless_ai` cascade erasure.

use super::{ActorResponse, Supervisor, reply};
use crate::bus::io::request_account_id;
use crate::custody::agent_creation::AgentCreationStore;
use crate::custody::pairing::private_credential::RECOVERY_DELETE_CREDENTIAL_ACCOUNT;
use crate::custody::{
    BornAccount, CustodyConnection, CustodyNetworkConfig, CustodyVaultReason, PrimaryVault,
    is_local_human_primary, mobile_client_required, mobile_primary_allowed,
    primary_lacks_mobile_delete_capability,
};
use crate::gateway::{GatewayQuicEndpointConfig, GatewaySessionConfig};
use crate::node::NodeProfile;
use crate::platform::app_lock_clock::Deadline;
use crate::prelude::*;
use ramflux_crypto::custody::{
    AccountDeleteAuthoritySigner, GenesisInput, MasterKey, RecoveryInput, RecoveryPhrase,
    SelfSigningKey, create_mobile_primary_genesis, recover_primary, root_commitment_from_base64url,
    sign_account_delete_authorization, verify_publication,
};
use ramflux_protocol::PrincipalKind;
use ramflux_protocol::custody::{
    AccountDeleteAuthorityKind, AccountDeleteAuthorizationBodyV1, AccountDeleteAuthorizationV1,
    BindingMode, CentralSyncState, CustodyAuthority, CustodyKind, CustodyRefusal, DeviceRef,
    NodeAccountDeleteReceiptV1, Publication, decode_epoch, object_hash,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

const DROP_GROUP_ROUTES_LIMIT: Duration = Duration::from_secs(3);
const DELETE_AUTHORIZATION_TTL_SECS: u64 = 300;
const NETWORK_STEP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeleteAuthMode {
    Reauth,
    RecoveryPhrase,
}

struct AccountDeleteInput {
    auth_mode: DeleteAuthMode,
    release_username: bool,
    retire_owned_agents: bool,
}

struct RecoveryDeleteInput {
    home_node_id: String,
    release_username: bool,
    retire_owned_agents: bool,
}

struct UnlinkSelfInput {
    allow_offline_force_local: bool,
}

struct DeletingAccountGuard<'a> {
    supervisor: &'a Supervisor,
    account_id: String,
    had_suspended_deadline: bool,
}

impl<'a> DeletingAccountGuard<'a> {
    fn enter(supervisor: &'a Supervisor, account_id: &str) -> Result<Self, SdkError> {
        if !supervisor.deleting_accounts.borrow_mut().insert(account_id.to_owned()) {
            return Err(refused_with_retryable(
                "AccountBusy",
                "account_busy",
                "account deletion or unlink is already in progress",
                true,
            ));
        }
        let had_suspended_deadline = supervisor.app_fences.suspend_auto_lock(account_id);
        Ok(Self { supervisor, account_id: account_id.to_owned(), had_suspended_deadline })
    }
}

impl Drop for DeletingAccountGuard<'_> {
    fn drop(&mut self) {
        self.supervisor.deleting_accounts.borrow_mut().remove(&self.account_id);
        if self.had_suspended_deadline
            && self.supervisor.app_fences.has_account(&self.account_id)
            && let Ok(policy) = self.supervisor.index.app_lock_policy(&self.account_id)
            && policy.enabled
            && let Ok(deadline) = Deadline::new(policy.timeout_ms)
        {
            let _ = self.supervisor.app_fences.deadline(&self.account_id, Some(deadline));
            self.supervisor.app_timer_wake.notify_one();
        }
    }
}

struct DeleteAuthorizeContext<'a> {
    request: &'a LocalBusFrame,
    connection: &'a LocalBusConnectionState,
    account_id: &'a str,
    account: &'a BornAccount,
    profile: &'a NodeProfile,
    operation_id: &'a str,
    input: &'a AccountDeleteInput,
}

struct DeleteSigningSpec<'a> {
    authority: AccountDeleteAuthoritySigner<'a>,
    primary_branch: &'a ramflux_crypto::DeviceBranch,
    operation_id: &'a str,
    profile: &'a NodeProfile,
    issuer_ref: &'a DeviceRef,
    publication: Publication,
    release_username: bool,
    retire_owned_agents: bool,
    issued_at: u64,
}

struct OwnedAgentsSnapshot {
    child_accounts: Vec<(String, Option<String>)>,
}

struct TombstonedRecoveryParams<'a> {
    master: &'a MasterKey,
    account_anchor: &'a str,
    temp_device_id: &'a str,
    profile: &'a NodeProfile,
    deadline_ms: Option<u64>,
    now: u64,
}

impl Supervisor {
    pub(super) fn refuse_if_desktop_l1_request(
        &self,
        request: &mut LocalBusFrame,
    ) -> Result<(), SdkError> {
        if !mobile_primary_allowed(&self.config)
            && (matches!(
                request.method.as_str(),
                "account.delete"
                    | "account.delete_with_recovery"
                    | "account.create"
                    | "account.restore.install"
                    | "device.transfer.join"
                    | "device.transfer.prepare"
            ) || request.method.starts_with("account.create.")
                || request.method.starts_with("account.custody.")
                || request.method.starts_with("account.recover."))
        {
            super::super::secrets::wipe(&mut request.body);
            return Err(mobile_client_required());
        }
        Ok(())
    }

    pub(super) fn refuse_if_desktop_l1_transfer(
        &self,
        method: &str,
        actor_absent: bool,
    ) -> Result<(), SdkError> {
        if !mobile_primary_allowed(&self.config)
            && (matches!(method, "device.transfer.join" | "device.transfer.prepare")
                || (actor_absent && method.starts_with("device.transfer.")))
        {
            return Err(mobile_client_required());
        }
        Ok(())
    }

    pub(super) async fn route_delete_or_unlink(
        &self,
        request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        match request.method.as_str() {
            "account.delete" => Box::pin(self.account_delete(request, connection)).await,
            "account.delete_with_recovery" => {
                Box::pin(self.account_delete_with_recovery(request, connection)).await
            }
            _ => Box::pin(self.device_unlink_self(request)).await,
        }
    }

    pub(super) async fn account_delete(
        &self,
        mut request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        if !mobile_primary_allowed(&self.config) {
            super::super::secrets::wipe(&mut request.body);
            return Err(mobile_client_required());
        }
        let id = request_account_id(&request)?.to_owned();
        let parsed = parse_account_delete_input(&mut request.body, &id);
        super::super::secrets::wipe(&mut request.body);
        let input = parsed?;
        let operation_id = resolve_delete_operation_id(request.operation_id.as_deref())?;

        if !self.local_account_present(&id).await? {
            return Err(super::super::account_local::missing());
        }
        let _deleting = DeletingAccountGuard::enter(self, &id)?;

        let mut account = self.load_born_account_blocking(&id).await?;
        if account.record().body.principal_kind != PrincipalKind::Human
            || account.record().body.master_certificate.body.custody_kind != CustodyKind::LocalHuman
        {
            return Err(mobile_client_required());
        }
        if input.auth_mode == DeleteAuthMode::Reauth && !is_local_human_primary(&account) {
            return Err(refused_with_retryable(
                "PairingRefused",
                "primary_mobile_or_recovery_phrase_required",
                "account deletion with account code requires the primary mobile device or 24-word recovery phrase",
                false,
            ));
        }

        let profile = self.resolve_account_home_node(&id, &account).await?;
        let step_timeout = remaining_step_timeout(request.deadline_ms)?;
        self.refresh_account_head_before_delete(&id, &mut account, &profile, step_timeout).await?;

        if input.auth_mode == DeleteAuthMode::Reauth && !is_local_human_primary(&account) {
            return Err(refused_with_retryable(
                "PairingRefused",
                "primary_mobile_or_recovery_phrase_required",
                "account deletion with account code requires the primary mobile device or 24-word recovery phrase",
                false,
            ));
        }

        let auth_ctx = DeleteAuthorizeContext {
            request: &request,
            connection,
            account_id: &id,
            account: &account,
            profile: &profile,
            operation_id: &operation_id,
            input: &input,
        };
        let (issuer_branch, authorization) = match input.auth_mode {
            DeleteAuthMode::Reauth => {
                Box::pin(self.authorize_delete_with_reauth(&auth_ctx)).await?
            }
            DeleteAuthMode::RecoveryPhrase => {
                Box::pin(self.authorize_delete_with_phrase(&auth_ctx)).await?
            }
        };

        // Never clear push routes before DeleteAccount: the Home Node harvests active sealed
        // notify_route_v1 tokens for central purge_routes before committing the tombstone.
        let open_actor = self.accounts.borrow().get(&id).filter(|a| a.is_open()).cloned();
        if let Some(actor) = open_actor {
            let _ = tokio::time::timeout(DROP_GROUP_ROUTES_LIMIT, actor.drop_group_routes()).await;
        }

        let receipt = self
            .execute_delete_custody_stream(
                &profile,
                &id,
                &issuer_branch,
                &authorization,
                request.deadline_ms,
            )
            .await?;

        self.wipe_account_and_owned_agents(
            &id,
            false,
            Some((
                super::super::session_event::SessionState::Deleted,
                super::super::session_event::SessionReason::AccountDeleted,
            )),
        )
        .await?;
        Ok(reply(account_deleted_json(Some(&id), None, &receipt, true)))
    }

    pub(super) async fn account_delete_with_recovery(
        &self,
        mut request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        if !mobile_primary_allowed(&self.config) {
            super::super::secrets::wipe(&mut request.body);
            return Err(mobile_client_required());
        }
        if request.account_id.is_some() {
            super::super::secrets::wipe(&mut request.body);
            return Err(refused_with_retryable(
                "InvalidArgument",
                "invalid_argument",
                "account.delete_with_recovery requires a null account_id header",
                false,
            ));
        }
        let parsed = parse_recovery_delete_input(&request.body);
        super::super::secrets::wipe(&mut request.body);
        let input = parsed?;
        let operation_id = resolve_delete_operation_id(request.operation_id.as_deref())?;
        let profile = self.node_profile(&input.home_node_id).map_err(|_| {
            refused_with_retryable(
                "InvalidArgument",
                "invalid_argument",
                "unknown home_node_id",
                false,
            )
        })?;
        require_trusted_node(&profile)?;

        let phrase_text =
            self.prompt_recovery_phrase_for_delete(&request, connection, None).await?;
        let (master, account_anchor) = parse_phrase_to_master(&phrase_text)?;
        drop(phrase_text);

        let temp_device_id =
            format!("device-{}", ramflux_protocol::encode_base64url(*crate::custody::random()?));
        let manifest = self
            .fetch_recovery_manifest_or_none(
                &profile,
                &account_anchor,
                &temp_device_id,
                request.deadline_ms,
            )
            .await?;

        let now = super::super::custody_setup::now()?;
        let (publication, issuer_ref, issuer_branch, issued_at) = if let Some(manifest) = manifest {
            prepare_active_recovery_delete_publication(
                &master,
                &account_anchor,
                &temp_device_id,
                manifest,
                now,
            )?
        } else {
            let params = TombstonedRecoveryParams {
                master: &master,
                account_anchor: &account_anchor,
                temp_device_id: &temp_device_id,
                profile: &profile,
                deadline_ms: request.deadline_ms,
                now,
            };
            Box::pin(self.prepare_tombstoned_recovery_delete_publication(&params)).await?
        };
        let authorization = sign_delete_authorization(DeleteSigningSpec {
            authority: AccountDeleteAuthoritySigner::Master(&master),
            primary_branch: &issuer_branch,
            operation_id: &operation_id,
            profile: &profile,
            issuer_ref: &issuer_ref,
            publication,
            release_username: input.release_username,
            retire_owned_agents: input.retire_owned_agents,
            issued_at,
        })?;
        drop(master);

        let receipt = self
            .execute_delete_custody_stream(
                &profile,
                RECOVERY_DELETE_CREDENTIAL_ACCOUNT,
                &issuer_branch,
                &authorization,
                request.deadline_ms,
            )
            .await?;

        Ok(reply(account_deleted_json(None, Some(&account_anchor), &receipt, false)))
    }

    pub(super) async fn device_unlink_self(
        &self,
        mut request: LocalBusFrame,
    ) -> Result<ActorResponse, SdkError> {
        let id = request_account_id(&request)?.to_owned();
        let parsed = parse_unlink_self_input(&mut request.body, &id);
        super::super::secrets::wipe(&mut request.body);
        let input = parsed?;
        let operation_id = resolve_delete_operation_id(request.operation_id.as_deref())?;

        if !self.local_account_present(&id).await? {
            return Err(super::super::account_local::missing());
        }
        let mut account = self.load_born_account_blocking(&id).await?;
        let local_device_id = account.local_device_id()?.to_owned();
        if is_local_human_primary(&account)
            || account.record().body.master_certificate.body.primary_device_ref.device_id
                == local_device_id
        {
            return Err(refused_with_retryable(
                "PermissionDenied",
                "primary_device_cannot_unlink_self",
                "the primary mobile device cannot unlink itself; transfer primary custody or delete the account",
                false,
            ));
        }

        let _deleting = DeletingAccountGuard::enter(self, &id)?;
        let remote_revoked = match self
            .try_remote_self_revoke(&id, &mut account, &local_device_id, request.deadline_ms)
            .await
        {
            Ok(revoked) => revoked,
            Err(error) if input.allow_offline_force_local && is_offline_unlink_fallback(&error) => {
                false
            }
            Err(error) => return Err(error),
        };

        self.wipe_account_and_owned_agents(
            &id,
            true,
            Some((
                super::super::session_event::SessionState::Unlinked,
                super::super::session_event::SessionReason::SelfUnlinked,
            )),
        )
        .await?;
        Ok(reply(serde_json::json!({
            "account_id": id,
            "operation_id": operation_id,
            "unlinked": true,
            "remote_revoked": remote_revoked,
            "local_erased": true,
        })))
    }

    pub(in crate::bus) async fn handle_remote_deleted(&self, id: &str) {
        if self.deleting_accounts.borrow().contains(id) {
            return;
        }
        let Ok(present) = self.local_account_present(id).await else {
            return;
        };
        if !present {
            return;
        }
        let Ok(_guard) = DeletingAccountGuard::enter(self, id) else {
            return;
        };
        if let Err(error) = self
            .wipe_account_and_owned_agents(
                id,
                false,
                Some((
                    super::super::session_event::SessionState::RemoteDeleted,
                    super::super::session_event::SessionReason::AccountDeleted,
                )),
            )
            .await
        {
            tracing::warn!(%error, account_id = %id, "passive remote_deleted wipe did not finish");
        }
    }

    pub(super) async fn cascade_wipe_owned_agents(&self, human_id: &str) -> Result<(), SdkError> {
        self.stop_agent_hosts_for(human_id).await?;
        let root = self.config.data_root.clone();
        let vault = super::super::custody_setup::primary_provider(&self.config);
        let human = human_id.to_owned();
        let snapshot = super::super::lifecycle::spawn_blocking(move || {
            discover_and_clear_owned_agent_vault_items(&root, &human, vault.as_ref())
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("agent discovery failed: {error}")))??;

        for (child_id, child_anchor) in snapshot.child_accounts {
            self.stop_agent_hosts_for(&child_id).await?;
            self.best_effort_unbind_prx_agent(&child_id, child_anchor.as_deref()).await;
            self.stop_and_erase_single_account(&child_id, false, None).await?;
        }
        Ok(())
    }

    pub(super) async fn wipe_account_and_owned_agents(
        &self,
        human_id: &str,
        drop_routes_first: bool,
        terminal_session: Option<(
            super::super::session_event::SessionState,
            super::super::session_event::SessionReason,
        )>,
    ) -> Result<(), SdkError> {
        self.cascade_wipe_owned_agents(human_id).await?;
        self.stop_and_erase_single_account(human_id, drop_routes_first, terminal_session).await?;
        self.allow_agent_hosts_for(human_id);
        Ok(())
    }

    async fn stop_and_erase_single_account(
        &self,
        id: &str,
        drop_routes_first: bool,
        terminal_session: Option<(
            super::super::session_event::SessionState,
            super::super::session_event::SessionReason,
        )>,
    ) -> Result<(), SdkError> {
        let existing_actor = self.accounts.borrow().get(id).cloned();
        if let Some(actor) = existing_actor {
            if drop_routes_first && actor.is_open() {
                let _ =
                    tokio::time::timeout(DROP_GROUP_ROUTES_LIMIT, actor.drop_group_routes()).await;
            }
            if let Err(error) = actor.stop().await {
                tracing::warn!(
                    %error,
                    account_id = %id,
                    "account actor stop before erase reported error"
                );
            }
            let _ = self.set_unlocked(id, false).await;
            {
                let mut accounts = self.accounts.borrow_mut();
                if accounts.get(id).is_some_and(|current| current.same(&actor)) {
                    accounts.remove(id);
                }
            }
            self.attended.borrow_mut().retain(|_, account| account != id);
        }
        let _ = self.clear_device_wrap(id).await;
        self.restore_states.borrow_mut().remove(id);
        self.control_accounts.borrow_mut().values_mut().for_each(|accounts| {
            accounts.remove(id);
        });
        let index = self.index.clone();
        let root = self.config.data_root.clone();
        let vault = super::super::custody_setup::primary_provider(&self.config);
        let target = id.to_owned();
        super::super::lifecycle::spawn_blocking(move || {
            super::super::account_local::erase(&index, &root, vault.as_ref(), &target)
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("account erase failed: {error}")))??;
        self.app_fences.forget(id)?;
        // Emit `account.session.changed` after local erase commits (`account.list` is already
        // empty) and strictly before `close_app_subscriptions` queues terminal `stream.lagged`.
        if let Some((state, reason)) = terminal_session {
            self.emit_session_changed(id, state, reason);
        }
        self.close_app_subscriptions(id);
        self.subscribers.borrow_mut().retain(|_, subscriber| subscriber.account_id != id);
        self.allow_agent_hosts_for(id);
        Ok(())
    }

    async fn best_effort_unbind_prx_agent(&self, child_id: &str, child_anchor: Option<&str>) {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let Some(anchor) = child_anchor else { return };
            let Some(settings) = self.agent_host_settings.borrow().clone() else { return };
            let Ok(name) = crate::prx_owner::name_from_anchor(anchor) else { return };
            let client = settings.client.clone();
            let owned_id = child_id.to_owned();
            let _ = tokio::time::timeout(Duration::from_secs(2), async move {
                let Ok(caps) = client.capabilities().await else { return };
                let Ok(current) = client.agent_binding(&caps, &name).await else { return };
                if current.account_id.as_deref() == Some(owned_id.as_str()) {
                    let _ = client.bind_agent_account(&caps, &current, None).await;
                }
            })
            .await;
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            let _ = (child_id, child_anchor);
        }
    }

    async fn local_account_present(&self, id: &str) -> Result<bool, SdkError> {
        if self.accounts.borrow().contains_key(id) {
            return Ok(true);
        }
        let index = self.index.clone();
        let root = self.config.data_root.clone();
        let target = id.to_owned();
        super::super::lifecycle::spawn_blocking(move || {
            super::super::account_local::present(&index, &root, &target)
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("index reader failed: {error}")))?
    }

    async fn load_born_account_blocking(&self, id: &str) -> Result<BornAccount, SdkError> {
        let root = self.config.data_root.clone();
        let target = id.to_owned();
        super::super::lifecycle::spawn_blocking(move || {
            crate::custody::load_data_account(&root, &target, super::super::custody_setup::now()?)
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("custody reader failed: {error}")))?
    }

    async fn resolve_account_home_node(
        &self,
        id: &str,
        account: &BornAccount,
    ) -> Result<NodeProfile, SdkError> {
        let open_actor = self.accounts.borrow().get(id).filter(|a| a.is_open()).cloned();
        if let Some(actor) = open_actor
            && let Ok(Some(node_id)) = actor.agent_home_node().await
            && let Ok(profile) = self.node_profile(&node_id)
        {
            require_trusted_node(&profile)?;
            return Ok(profile);
        }
        if let Some(node_id) =
            super::super::pairing::home_node::load_pending_home_node(&self.config.data_root, id)?
            && let Ok(profile) = self.node_profile(&node_id)
        {
            require_trusted_node(&profile)?;
            return Ok(profile);
        }
        {
            let nodes = self.nodes.borrow();
            if let Some(profile) = nodes
                .profiles
                .values()
                .find(|p| account.matches_networking_node(&p.node_id, &p.node_public_key))
                .cloned()
            {
                require_trusted_node(&profile)?;
                return Ok(profile);
            }
            if let Some(profile) = nodes.selected(None, true)? {
                require_trusted_node(&profile)?;
                return Ok(profile);
            }
            if nodes.profiles.len() == 1
                && let Some(profile) = nodes.profiles.values().next().cloned()
            {
                require_trusted_node(&profile)?;
                return Ok(profile);
            }
        }
        Err(home_node_unreachable("no configured home node is available for this account"))
    }

    async fn refresh_account_head_before_delete(
        &self,
        id: &str,
        account: &mut BornAccount,
        profile: &NodeProfile,
        timeout: Duration,
    ) -> Result<(), SdkError> {
        let local_device_id = account.local_device_id()?.to_owned();
        let anchor = account.record().body.account_anchor.clone();
        let gateway = self
            .build_public_gateway_config(profile, &local_device_id, timeout)
            .await
            .map_err(map_delete_network_error)?;
        let fetched = tokio::time::timeout(
            timeout,
            crate::prekey::sdk_gateway_get_json::<Option<crate::prekey::SdkDeviceManifestResponse>>(
                &gateway,
                &format!("/mvp1/device-manifest/{anchor}"),
            ),
        )
        .await;
        match fetched {
            Ok(Ok(Some(manifest))) => {
                if manifest.principal_commitment != anchor {
                    return Err(SdkError::CustodySetupInvalid);
                }
                if let Some(native) = manifest.custody {
                    let authority = CustodyAuthority {
                        publication: native.publication,
                        custodian_publication: native.custodian_publication,
                    };
                    let now = super::super::custody_setup::now()?;
                    let verified = verify_publication(&authority, now)?;
                    if verified.envelope().body.principal_id == account.record().body.principal_id
                        && verified.envelope().body.device_set_epoch
                            >= account.record().body.device_set_epoch
                    {
                        let root = self.config.data_root.clone();
                        let target = id.to_owned();
                        let refreshed = super::super::lifecycle::spawn_blocking(move || {
                            crate::custody::accept_publication(&root, &target, &authority, now)?;
                            crate::custody::load_data_account(&root, &target, now)
                        })
                        .await
                        .map_err(|e| SdkError::LocalBus(format!("head accept failed: {e}")))??;
                        *account = refreshed;
                    }
                }
                Ok(())
            }
            Ok(Ok(None) | Err(SdkError::GatewaySessionRejected(_))) => Ok(()),
            Ok(Err(error)) => Err(map_delete_network_error(error)),
            Err(_) => Err(home_node_timeout()),
        }
    }

    async fn fetch_recovery_manifest_or_none(
        &self,
        profile: &NodeProfile,
        account_anchor: &str,
        temp_device_id: &str,
        deadline_ms: Option<u64>,
    ) -> Result<Option<crate::prekey::SdkDeviceManifestResponse>, SdkError> {
        let step_timeout = remaining_step_timeout(deadline_ms)?;
        let gateway = self
            .build_public_gateway_config(profile, temp_device_id, step_timeout)
            .await
            .map_err(map_delete_network_error)?;
        let manifest_outcome = run_with_optional_deadline(deadline_ms, async {
            tokio::time::timeout(
                step_timeout,
                crate::prekey::sdk_gateway_get_json::<
                    Option<crate::prekey::SdkDeviceManifestResponse>,
                >(&gateway, &format!("/mvp1/device-manifest/{account_anchor}")),
            )
            .await
            .map_err(|_| home_node_timeout())?
        })
        .await;
        match manifest_outcome {
            Ok(Some(manifest)) => Ok(Some(manifest)),
            Ok(None) | Err(SdkError::GatewaySessionRejected(_)) => Ok(None),
            Err(error) => Err(map_delete_network_error(error)),
        }
    }

    async fn prepare_tombstoned_recovery_delete_publication(
        &self,
        params: &TombstonedRecoveryParams<'_>,
    ) -> Result<(Publication, DeviceRef, ramflux_crypto::DeviceBranch, u64), SdkError> {
        let probe_timeout = remaining_step_timeout(params.deadline_ms)?;
        let probe_net = self
            .build_delete_custody_config(
                params.profile,
                RECOVERY_DELETE_CREDENTIAL_ACCOUNT,
                params.temp_device_id,
                probe_timeout,
            )
            .await
            .map_err(map_delete_network_error)?;
        let tombstoned = run_with_optional_deadline(
            params.deadline_ms,
            CustodyConnection::probe_anchor_deleted_on_node(&probe_net, params.account_anchor),
        )
        .await
        .map_err(map_delete_network_error)?;
        if !tombstoned {
            return Err(refused_with_retryable(
                "AuthFailed",
                "recovery_anchor_not_found",
                "recovery anchor was not found on the selected home node",
                false,
            ));
        }
        let principal_id = format!("principal-{}", params.account_anchor);
        let primary_signing = SelfSigningKey::generate()?;
        let signing_seed = Zeroizing::new(*crate::custody::random()?);
        let agreement_seed = Zeroizing::new(*crate::custody::random()?);
        let branch = ramflux_crypto::create_custody_device_branch(
            &principal_id,
            params.temp_device_id,
            1,
            *signing_seed,
        );
        let agreement = ramflux_crypto::X25519KeyPair::from_seed(*agreement_seed);
        let record = create_mobile_primary_genesis(
            params.master,
            &primary_signing,
            &branch,
            &agreement,
            GenesisInput {
                principal_kind: PrincipalKind::Human,
                display_name: "Deleted Account".into(),
                issued_at: params.now,
                master_cert_id: ramflux_protocol::encode_base64url(*crate::custody::random()?),
                branch_cert_id: ramflux_protocol::encode_base64url(*crate::custody::random()?),
                external_human_primary: None,
            },
        )?;
        let issuer_ref = DeviceRef {
            account_anchor: params.account_anchor.to_owned(),
            device_id: params.temp_device_id.to_owned(),
            device_epoch: 1,
        };
        Ok((Publication { record, compacted_ids: None }, issuer_ref, branch, params.now))
    }

    async fn authorize_delete_with_reauth(
        &self,
        ctx: &DeleteAuthorizeContext<'_>,
    ) -> Result<(ramflux_crypto::DeviceBranch, AccountDeleteAuthorizationV1), SdkError> {
        if !ctx.connection.credential_prompts && !self.credential_callback_registered() {
            return Err(credential_unavailable());
        }
        let Some(call) = super::super::credentials::account_delete_call(
            &self.config.data_root,
            ctx.request,
            ctx.connection,
            false,
        )?
        else {
            return Err(credential_unavailable());
        };
        let secret = super::super::credentials::unlock_secret(
            self.config.data_root.clone(),
            ctx.account_id.to_owned(),
        )
        .await
        .map_err(map_reauth_prompt_error)?;
        call.require_live().map_err(|_| credential_unavailable())?;
        self.verify_account_code_for_delete(ctx.account_id, secret).await?;

        let vault = super::super::custody_setup::primary_provider(&self.config);
        let account_snapshot = ctx.account.clone();
        let profile_snapshot = ctx.profile.clone();
        let op_id = ctx.operation_id.to_owned();
        let release_username = ctx.input.release_username;
        let retire_owned_agents = ctx.input.retire_owned_agents;
        super::super::lifecycle::spawn_blocking(move || {
            let now = super::super::custody_setup::now()?;
            let issued_at = now.max(account_snapshot.record().body.issued_at);
            let primary_ref =
                account_snapshot.record().body.master_certificate.body.primary_device_ref.clone();
            let primary_signing = vault.load_primary(account_snapshot.primary_vault_ref())?;
            let branch_creds = vault.load_branch(
                account_snapshot.branch_vault_ref(),
                &account_snapshot.record().body.principal_id,
                &primary_ref,
            )?;
            let publication = if primary_lacks_mobile_delete_capability(account_snapshot.record()) {
                let upgraded = primary_signing.upgrade_mobile_primary_delete_capability(
                    account_snapshot.verified(),
                    issued_at,
                )?;
                Publication {
                    record: upgraded,
                    compacted_ids: account_snapshot.publication().compacted_ids,
                }
            } else {
                account_snapshot.publication()
            };
            let auth = sign_delete_authorization(DeleteSigningSpec {
                authority: AccountDeleteAuthoritySigner::SelfSigning(&primary_signing),
                primary_branch: &branch_creds.signing,
                operation_id: &op_id,
                profile: &profile_snapshot,
                issuer_ref: &primary_ref,
                publication,
                release_username,
                retire_owned_agents,
                issued_at,
            })?;
            Ok((branch_creds.signing, auth))
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("delete signing worker failed: {error}")))?
    }

    async fn authorize_delete_with_phrase(
        &self,
        ctx: &DeleteAuthorizeContext<'_>,
    ) -> Result<(ramflux_crypto::DeviceBranch, AccountDeleteAuthorizationV1), SdkError> {
        let phrase_text = self
            .prompt_recovery_phrase_for_delete(ctx.request, ctx.connection, Some(ctx.account_id))
            .await?;
        let (master, derived_anchor) = parse_phrase_to_master(&phrase_text)?;
        drop(phrase_text);
        if derived_anchor != ctx.account.record().body.account_anchor
            || master.public_key()
                != ctx.account.record().body.master_certificate.body.master_public_key
        {
            return Err(refused_with_retryable(
                "AuthFailed",
                "wrong_passphrase",
                "recovery phrase does not match this account",
                true,
            ));
        }

        let now = super::super::custody_setup::now()?;
        let issued_at = now.max(ctx.account.record().body.issued_at);
        let highest_range = decode_epoch(ctx.account.record().body.device_set_epoch)?.0;
        let primary_signing = SelfSigningKey::generate()?;
        let replacement_device_id =
            format!("device-{}", ramflux_protocol::encode_base64url(*crate::custody::random()?));
        let signing_seed = Zeroizing::new(*crate::custody::random()?);
        let agreement_seed = Zeroizing::new(*crate::custody::random()?);
        let branch = ramflux_crypto::create_custody_device_branch(
            &ctx.account.record().body.principal_id,
            &replacement_device_id,
            1,
            *signing_seed,
        );
        let agreement = ramflux_crypto::X25519KeyPair::from_seed(*agreement_seed);
        let record = recover_primary(
            &master,
            &primary_signing,
            &branch,
            &agreement,
            ctx.account.verified(),
            RecoveryInput {
                highest_observed_range: highest_range,
                issued_at,
                master_cert_id: ramflux_protocol::encode_base64url(*crate::custody::random()?),
                branch_cert_id: ramflux_protocol::encode_base64url(*crate::custody::random()?),
            },
        )?;
        let issuer_ref = DeviceRef {
            account_anchor: derived_anchor,
            device_id: replacement_device_id,
            device_epoch: 1,
        };
        let publication =
            Publication { record, compacted_ids: ctx.account.publication().compacted_ids };
        let auth = sign_delete_authorization(DeleteSigningSpec {
            authority: AccountDeleteAuthoritySigner::Master(&master),
            primary_branch: &branch,
            operation_id: ctx.operation_id,
            profile: ctx.profile,
            issuer_ref: &issuer_ref,
            publication,
            release_username: ctx.input.release_username,
            retire_owned_agents: ctx.input.retire_owned_agents,
            issued_at,
        })?;
        Ok((branch, auth))
    }

    async fn prompt_recovery_phrase_for_delete(
        &self,
        request: &LocalBusFrame,
        connection: &LocalBusConnectionState,
        account_id: Option<&str>,
    ) -> Result<Zeroizing<String>, SdkError> {
        if !connection.credential_prompts && !self.credential_callback_registered() {
            return Err(credential_unavailable());
        }
        let (call, slot_account) = match account_id {
            Some(id) => (
                super::super::credentials::account_delete_call(
                    &self.config.data_root,
                    request,
                    connection,
                    true,
                )?,
                id.to_owned(),
            ),
            None => (
                super::super::credentials::recovery_delete_call(
                    &self.config.data_root,
                    request,
                    connection,
                )?,
                RECOVERY_DELETE_CREDENTIAL_ACCOUNT.to_owned(),
            ),
        };
        let Some(call) = call else {
            return Err(credential_unavailable());
        };
        let phrase = super::super::credentials::delete_phrase_secret(
            self.config.data_root.clone(),
            slot_account,
        )
        .await
        .map_err(map_reauth_prompt_error)?;
        call.require_live().map_err(|_| credential_unavailable())?;
        Ok(phrase)
    }

    async fn verify_account_code_for_delete(
        &self,
        id: &str,
        secret: Zeroizing<String>,
    ) -> Result<(), SdkError> {
        let open_actor = self.accounts.borrow().get(id).filter(|a| a.is_open()).cloned();
        if let Some(actor) = open_actor {
            return actor
                .unlock_native(super::super::native_account::NativeUnlockSecret::Code(secret), None)
                .await
                .map(|_| ())
                .map_err(normalize_code_verification_error);
        }
        let root = self.config.data_root.clone();
        let vault = super::super::custody_setup::primary_provider(&self.config);
        let target = id.to_owned();
        super::super::lifecycle::spawn_blocking(move || {
            let source = crate::client::device_unlock::DeviceBoundVaultSecret::bind(
                &root,
                vault.as_ref(),
                &target,
                crate::client::device_unlock::DeviceSecret::Load,
            )?;
            crate::client::account::verify_stored_data_secret_with(
                &root,
                &target,
                &source,
                secret.as_bytes(),
            )
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("code verification failed: {error}")))?
        .map_err(normalize_code_verification_error)
    }

    async fn try_remote_self_revoke(
        &self,
        id: &str,
        account: &mut BornAccount,
        local_device_id: &str,
        deadline_ms: Option<u64>,
    ) -> Result<bool, SdkError> {
        let profile = self.resolve_account_home_node(id, account).await?;
        let step_timeout = remaining_step_timeout(deadline_ms)?;
        self.refresh_account_head_before_delete(id, account, &profile, step_timeout).await?;

        if account.verified().revoked_ids().contains(local_device_id) {
            return Ok(true);
        }
        let Some(device_entry) =
            account.record().body.devices.iter().find(|d| d.device_id == local_device_id)
        else {
            return Ok(true);
        };
        if device_entry.status != ramflux_protocol::DeviceSetStatus::Active {
            return Ok(true);
        }
        let device_ref = DeviceRef {
            account_anchor: account.record().body.account_anchor.clone(),
            device_id: local_device_id.to_owned(),
            device_epoch: device_entry.device_epoch,
        };

        let vault = super::super::custody_setup::primary_provider(&self.config);
        let branch_ref = account.branch_vault_ref().to_owned();
        let principal_id = account.record().body.principal_id.clone();
        let device_for_vault = device_ref.clone();
        let branch_creds = super::super::lifecycle::spawn_blocking(move || {
            vault.load_branch(&branch_ref, &principal_id, &device_for_vault)
        })
        .await
        .map_err(|error| SdkError::LocalBus(format!("branch load worker failed: {error}")))??;

        let revoke_timeout = remaining_step_timeout(deadline_ms)?;
        let network = self
            .build_delete_custody_config(&profile, id, local_device_id, revoke_timeout)
            .await
            .map_err(map_delete_network_error)?;
        let record = account.record().clone();
        run_with_optional_deadline(
            deadline_ms,
            CustodyConnection::execute_self_revoke_branch(
                &network,
                &record,
                &device_ref,
                &branch_creds.signing,
            ),
        )
        .await
        .map_err(map_delete_network_error)?;
        Ok(true)
    }

    async fn execute_delete_custody_stream(
        &self,
        profile: &NodeProfile,
        account_id: &str,
        issuer_branch: &ramflux_crypto::DeviceBranch,
        authorization: &AccountDeleteAuthorizationV1,
        deadline_ms: Option<u64>,
    ) -> Result<NodeAccountDeleteReceiptV1, SdkError> {
        let issuer_ref = &authorization.body.issuer_device_ref;
        let delete_timeout = remaining_step_timeout(deadline_ms)?;
        let delete_net = self
            .build_delete_custody_config(profile, account_id, &issuer_ref.device_id, delete_timeout)
            .await
            .map_err(map_delete_network_error)?;
        run_with_optional_deadline(
            deadline_ms,
            CustodyConnection::execute_delete_account(
                &delete_net,
                issuer_ref,
                issuer_branch,
                authorization,
            ),
        )
        .await
        .map_err(map_delete_network_error)
    }

    async fn build_public_gateway_config(
        &self,
        profile: &NodeProfile,
        device_id: &str,
        timeout: Duration,
    ) -> Result<GatewaySessionConfig, SdkError> {
        let unset = std::net::SocketAddr::from(([0, 0, 0, 0], 0));
        let endpoint = GatewayQuicEndpointConfig {
            bind_addr: unset,
            gateway_addr: unset,
            server_name: String::new(),
            ca_cert: std::path::PathBuf::new(),
            principal_id: String::new(),
            device_id: device_id.to_owned(),
            target_delivery_id: String::new(),
            prekey_http_url: None,
        };
        let mut gateway = GatewaySessionConfig::auto(
            profile.gateway_config(&self.config.data_root, endpoint).await?,
        )
        .with_host_network(&self.config)
        .with_tcp_gateway_addr(crate::node::resolve_node_addr(&profile.gateway.tcp_addr).await?);
        gateway.timeout = timeout;
        Ok(gateway)
    }

    async fn build_delete_custody_config(
        &self,
        profile: &NodeProfile,
        account_id: &str,
        device_id: &str,
        timeout: Duration,
    ) -> Result<CustodyNetworkConfig, SdkError> {
        let unset = std::net::SocketAddr::from(([0, 0, 0, 0], 0));
        let endpoint = profile
            .gateway_config(
                &self.config.data_root,
                GatewayQuicEndpointConfig {
                    bind_addr: unset,
                    gateway_addr: unset,
                    server_name: String::new(),
                    ca_cert: std::path::PathBuf::new(),
                    principal_id: String::new(),
                    device_id: device_id.to_owned(),
                    target_delivery_id: String::new(),
                    prekey_http_url: None,
                },
            )
            .await?;
        Ok(CustodyNetworkConfig {
            pairing_admission: None,
            account_root: self.config.data_root.clone(),
            account_id: account_id.to_owned(),
            device_id: device_id.to_owned(),
            gateway_address: crate::node::resolve_node_addr(&profile.gateway.tcp_addr).await?,
            server_name: endpoint.server_name,
            ca_certificate: endpoint.ca_cert,
            node_id: profile.node_id.clone(),
            node_public_key: profile.node_public_key.clone(),
            audience: profile.node_id.clone(),
            binding_mode: delete_binding_mode(self),
            allow_no_channel_binding: false,
            timeout,
        })
    }
}

fn parse_phrase_to_master(phrase_text: &str) -> Result<(MasterKey, String), SdkError> {
    let phrase = RecoveryPhrase::parse(phrase_text).map_err(|_| {
        refused_with_retryable(
            "InvalidArgument",
            "invalid_recovery_phrase",
            "invalid 24-word recovery phrase",
            true,
        )
    })?;
    let master = MasterKey::from_phrase(&phrase)?;
    let anchor = root_commitment_from_base64url(&master.public_key())?;
    Ok((master, anchor))
}

fn delete_binding_mode(supervisor: &Supervisor) -> BindingMode {
    #[cfg(test)]
    {
        supervisor.config.rebind_binding_mode.unwrap_or(BindingMode::HomeRelayReceipt)
    }
    #[cfg(not(test))]
    {
        let _ = supervisor;
        BindingMode::HomeRelayReceipt
    }
}

fn prepare_active_recovery_delete_publication(
    master: &MasterKey,
    account_anchor: &str,
    temp_device_id: &str,
    manifest: crate::prekey::SdkDeviceManifestResponse,
    now: u64,
) -> Result<(Publication, DeviceRef, ramflux_crypto::DeviceBranch, u64), SdkError> {
    if manifest.principal_commitment != account_anchor {
        return Err(SdkError::CustodySetupInvalid);
    }
    let native = manifest.custody.ok_or(SdkError::CustodyModeDowngrade)?;
    let compacted_ids = native.publication.compacted_ids.clone();
    let authority = CustodyAuthority {
        publication: native.publication,
        custodian_publication: native.custodian_publication,
    };
    let verified = verify_publication(&authority, now)?;
    let body = &verified.envelope().body;
    if body.principal_kind != PrincipalKind::Human
        || body.master_certificate.body.custody_kind != CustodyKind::LocalHuman
    {
        return Err(mobile_client_required());
    }
    if body.master_certificate.body.master_public_key != master.public_key() {
        return Err(SdkError::CustodySetupInvalid);
    }
    let highest_range = decode_epoch(body.device_set_epoch)?.0;
    let issued_at = now.max(body.issued_at);
    let primary_signing = SelfSigningKey::generate()?;
    let signing_seed = Zeroizing::new(*crate::custody::random()?);
    let agreement_seed = Zeroizing::new(*crate::custody::random()?);
    let branch = ramflux_crypto::create_custody_device_branch(
        &body.principal_id,
        temp_device_id,
        1,
        *signing_seed,
    );
    let agreement = ramflux_crypto::X25519KeyPair::from_seed(*agreement_seed);
    let record = recover_primary(
        master,
        &primary_signing,
        &branch,
        &agreement,
        &verified,
        RecoveryInput {
            highest_observed_range: highest_range,
            issued_at,
            master_cert_id: ramflux_protocol::encode_base64url(*crate::custody::random()?),
            branch_cert_id: ramflux_protocol::encode_base64url(*crate::custody::random()?),
        },
    )?;
    let issuer_ref = DeviceRef {
        account_anchor: account_anchor.to_owned(),
        device_id: temp_device_id.to_owned(),
        device_epoch: 1,
    };
    Ok((Publication { record, compacted_ids }, issuer_ref, branch, issued_at))
}

fn sign_delete_authorization(
    spec: DeleteSigningSpec<'_>,
) -> Result<AccountDeleteAuthorizationV1, SdkError> {
    let DeleteSigningSpec {
        authority,
        primary_branch,
        operation_id,
        profile,
        issuer_ref,
        publication,
        release_username,
        retire_owned_agents,
        issued_at,
    } = spec;
    let record_hash = object_hash(&publication.record)?;
    let device_set_epoch = publication.record.body.device_set_epoch;
    let account_anchor = publication.record.body.account_anchor.clone();
    let authority_kind = match authority {
        AccountDeleteAuthoritySigner::SelfSigning(_) => AccountDeleteAuthorityKind::SelfSigning,
        AccountDeleteAuthoritySigner::Master(_) => AccountDeleteAuthorityKind::Master,
    };
    let body = AccountDeleteAuthorizationBodyV1 {
        operation_id: operation_id.to_owned(),
        account_anchor,
        anchor_version: 2,
        home_node_id: profile.node_id.clone(),
        home_node_public_key: profile.node_public_key.clone(),
        issuer_device_ref: issuer_ref.clone(),
        device_set_epoch,
        custody_record_hash: record_hash,
        authority_kind,
        release_username,
        retire_owned_agents,
        issued_at,
        expires_at: issued_at.saturating_add(DELETE_AUTHORIZATION_TTL_SECS),
    };
    sign_account_delete_authorization(authority, primary_branch, body, publication, issued_at)
        .map_err(|error| match error {
            ramflux_crypto::custody::AccountDeleteVerifyError::MobilePrimaryRequired => {
                mobile_client_required()
            }
            ramflux_crypto::custody::AccountDeleteVerifyError::Crypto(crypto) => {
                SdkError::Crypto(crypto)
            }
        })
}

fn discover_and_clear_owned_agent_vault_items(
    root: &Path,
    human_id: &str,
    vault: &dyn PrimaryVault,
) -> Result<OwnedAgentsSnapshot, SdkError> {
    let mut child_ids = BTreeSet::new();
    let mut master_refs = BTreeMap::<String, u64>::new();
    let mut other_refs = BTreeSet::<String>::new();

    let creation_dir = root.join("custody_accounts").join(human_id).join("agent_creation");
    if creation_dir.is_dir()
        && let Ok(store) = AgentCreationStore::open(root.to_path_buf(), human_id)
        && let Ok(records) = store.records()
    {
        for record in records {
            if let Some(account_id) = &record.account_id
                && account_id != human_id
                && crate::custody::valid_id(account_id).is_ok()
            {
                child_ids.insert(account_id.clone());
            }
            for reference in &record.vault_refs {
                if reference.starts_with(crate::custody::vault::AGENT_MASTER_PREFIX) {
                    let slot = master_refs.entry(reference.clone()).or_insert(1);
                    *slot = (*slot).max(record.master_range.max(1));
                } else if !reference.is_empty() {
                    other_refs.insert(reference.clone());
                }
            }
        }
    }

    if let Ok(entries) = std::fs::read_dir(root.join("custody_accounts")) {
        for entry in entries.flatten() {
            let Some(candidate) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if candidate == human_id || crate::custody::valid_id(&candidate).is_err() {
                continue;
            }
            if crate::custody::stored_custodian_id(root, &candidate).ok().flatten().as_deref()
                == Some(human_id)
            {
                child_ids.insert(candidate);
            }
        }
    }

    for (reference, last_range) in &master_refs {
        match vault.delete_agent_master(reference, *last_range) {
            Ok(())
            | Err(SdkError::CustodyVault(
                CustodyVaultReason::Missing | CustodyVaultReason::KeyUnavailable,
            )) => {}
            Err(error) => return Err(error),
        }
    }
    for reference in &other_refs {
        match vault.delete(reference) {
            Ok(()) | Err(SdkError::CustodyVault(CustodyVaultReason::Missing)) => {}
            Err(error) => return Err(error),
        }
    }

    let now = super::super::custody_setup::now().unwrap_or(0);
    let child_accounts = child_ids
        .into_iter()
        .map(|child_id| {
            let anchor = crate::custody::load_data_account(root, &child_id, now)
                .ok()
                .map(|acct| acct.record().body.account_anchor.clone());
            (child_id, anchor)
        })
        .collect();
    Ok(OwnedAgentsSnapshot { child_accounts })
}

fn parse_account_delete_input(
    body: &mut serde_json::Value,
    expected_account_id: &str,
) -> Result<AccountDeleteInput, SdkError> {
    let Some(map) = body.as_object_mut() else {
        return Err(confirmation_required());
    };
    if map.keys().any(|key| {
        !matches!(
            key.as_str(),
            "confirmation" | "auth_mode" | "release_username" | "retire_owned_agents"
        )
    }) {
        return Err(invalid_argument("unknown account.delete field"));
    }
    let confirmed = map
        .get("confirmation")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|value| value == expected_account_id);
    if let Some(slot) = map.get_mut("confirmation") {
        super::super::secrets::wipe(slot);
    }
    if !confirmed {
        return Err(confirmation_required());
    }
    let auth_mode = match map.get("auth_mode") {
        None | Some(serde_json::Value::Null) => DeleteAuthMode::Reauth,
        Some(serde_json::Value::String(mode)) if mode == "reauth" => DeleteAuthMode::Reauth,
        Some(serde_json::Value::String(mode)) if mode == "recovery_phrase" => {
            DeleteAuthMode::RecoveryPhrase
        }
        Some(_) => {
            return Err(invalid_argument("auth_mode must be reauth or recovery_phrase"));
        }
    };
    let release_username = optional_bool(map, "release_username", true)?;
    let retire_owned_agents = optional_bool(map, "retire_owned_agents", true)?;
    Ok(AccountDeleteInput { auth_mode, release_username, retire_owned_agents })
}

fn parse_recovery_delete_input(body: &serde_json::Value) -> Result<RecoveryDeleteInput, SdkError> {
    let map = body
        .as_object()
        .ok_or_else(|| invalid_argument("account.delete_with_recovery body must be an object"))?;
    if map.keys().any(|key| {
        !matches!(key.as_str(), "home_node_id" | "release_username" | "retire_owned_agents")
    }) {
        return Err(invalid_argument("unknown account.delete_with_recovery field"));
    }
    let home_node_id = map
        .get("home_node_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty() && id.len() <= 253 && !id.chars().any(char::is_control))
        .ok_or_else(|| invalid_argument("home_node_id is required"))?
        .to_owned();
    let release_username = optional_bool(map, "release_username", true)?;
    let retire_owned_agents = optional_bool(map, "retire_owned_agents", true)?;
    Ok(RecoveryDeleteInput { home_node_id, release_username, retire_owned_agents })
}

fn parse_unlink_self_input(
    body: &mut serde_json::Value,
    expected_account_id: &str,
) -> Result<UnlinkSelfInput, SdkError> {
    let Some(map) = body.as_object_mut() else {
        return Err(confirmation_required());
    };
    if map.keys().any(|key| !matches!(key.as_str(), "confirmation" | "allow_offline_force_local")) {
        return Err(invalid_argument("unknown device.unlink_self field"));
    }
    let confirmed = map
        .get("confirmation")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|value| value == expected_account_id);
    if let Some(slot) = map.get_mut("confirmation") {
        super::super::secrets::wipe(slot);
    }
    if !confirmed {
        return Err(confirmation_required());
    }
    let allow_offline_force_local = optional_bool(map, "allow_offline_force_local", false)?;
    Ok(UnlinkSelfInput { allow_offline_force_local })
}

fn optional_bool(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    default: bool,
) -> Result<bool, SdkError> {
    match map.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(invalid_argument(&format!("{key} must be a boolean"))),
    }
}

fn resolve_delete_operation_id(supplied: Option<&str>) -> Result<String, SdkError> {
    if let Some(op) = supplied {
        if op.is_empty() || op.len() > 128 || op.trim() != op || op.chars().any(char::is_control) {
            return Err(invalid_argument("invalid operation_id"));
        }
        return Ok(op.to_owned());
    }
    Ok(format!("op_{}", ramflux_protocol::encode_base64url(*crate::custody::random()?)))
}

fn require_trusted_node(profile: &NodeProfile) -> Result<(), SdkError> {
    if profile.safety_warnings.contains("key_changed") {
        return Err(refused_with_retryable(
            "AuthFailed",
            "node_key_changed",
            "home node public key changed and requires explicit verification",
            false,
        ));
    }
    Ok(())
}

fn remaining_step_timeout(deadline_ms: Option<u64>) -> Result<Duration, SdkError> {
    let Some(deadline_ms) = deadline_ms else {
        return Ok(NETWORK_STEP_TIMEOUT);
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let remaining_ms = u128::from(deadline_ms).saturating_sub(now_ms);
    if remaining_ms == 0 {
        return Err(home_node_timeout());
    }
    let capped_ms = u64::try_from(remaining_ms).unwrap_or(15_000).clamp(1, 15_000);
    Ok(Duration::from_millis(capped_ms))
}

async fn run_with_optional_deadline<T, F>(
    deadline_ms: Option<u64>,
    future: F,
) -> Result<T, SdkError>
where
    F: std::future::Future<Output = Result<T, SdkError>>,
{
    let Some(deadline_ms) = deadline_ms else {
        return future.await;
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let remaining_ms = u128::from(deadline_ms).saturating_sub(now_ms);
    if remaining_ms == 0 {
        return Err(home_node_timeout());
    }
    let duration = Duration::from_millis(u64::try_from(remaining_ms).unwrap_or(u64::MAX));
    tokio::time::timeout(duration, future).await.map_err(|_| home_node_timeout())?
}

fn account_deleted_json(
    account_id: Option<&str>,
    account_anchor: Option<&str>,
    receipt: &NodeAccountDeleteReceiptV1,
    local_erased: bool,
) -> serde_json::Value {
    let (username_vacated, cooldown_until) =
        match (receipt.body.central_sync_state, receipt.body.central_username_receipt.as_ref()) {
            (CentralSyncState::Completed, Some(central)) => {
                (central.body.username_vacated, central.body.cooldown_until)
            }
            _ => (false, None),
        };
    let mut out = serde_json::Map::new();
    out.insert(
        "account_id".into(),
        account_id.map_or(serde_json::Value::Null, |id| serde_json::Value::String(id.to_owned())),
    );
    if let Some(anchor) = account_anchor {
        out.insert("account_anchor".into(), serde_json::Value::String(anchor.to_owned()));
    }
    out.insert("operation_id".into(), serde_json::Value::String(receipt.body.operation_id.clone()));
    out.insert("deleted".into(), serde_json::Value::Bool(true));
    out.insert("node_deleted".into(), serde_json::Value::Bool(receipt.body.node_deleted));
    out.insert(
        "central_sync_state".into(),
        serde_json::to_value(receipt.body.central_sync_state)
            .unwrap_or_else(|_| serde_json::Value::String("queued_durable".into())),
    );
    out.insert("username_vacated".into(), serde_json::Value::Bool(username_vacated));
    out.insert(
        "cooldown_until".into(),
        cooldown_until.map_or(serde_json::Value::Null, serde_json::Value::from),
    );
    out.insert("local_erased".into(), serde_json::Value::Bool(local_erased));
    serde_json::Value::Object(out)
}

fn map_reauth_prompt_error(error: SdkError) -> SdkError {
    match error {
        SdkError::LocalBusRefused { .. } => normalize_code_verification_error(error),
        SdkError::PairingCode(
            "credential_input_refused" | "VaultUnavailable" | "Retired" | "Cancelled",
        )
        | SdkError::PairingField("credential_reservation") => credential_unavailable(),
        other => other,
    }
}

fn normalize_code_verification_error(error: SdkError) -> SdkError {
    match error {
        SdkError::LocalBusRefused { code, message, mut body } => {
            let reason = body
                .get("reason_code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(code.as_str())
                .to_owned();
            match reason.as_str() {
                "wrong_passphrase" => {
                    if let Some(map) = body.as_object_mut() {
                        map.insert("details".into(), serde_json::json!({"retryable": true}));
                    }
                    SdkError::LocalBusRefused { code: "AuthFailed".into(), message, body }
                }
                "unlock_retry_later" | "UnlockRetryLater" => {
                    if let Some(map) = body.as_object_mut() {
                        map.insert("details".into(), serde_json::json!({"retryable": true}));
                    }
                    SdkError::LocalBusRefused { code: "RateLimited".into(), message, body }
                }
                "unlock_attempts_exhausted" | "UnlockAttemptsExhausted" => {
                    if let Some(map) = body.as_object_mut() {
                        map.insert("details".into(), serde_json::json!({"retryable": false}));
                    }
                    SdkError::LocalBusRefused { code: "PermissionDenied".into(), message, body }
                }
                "credential_unavailable" => credential_unavailable(),
                _ => SdkError::LocalBusRefused { code, message, body },
            }
        }
        other => other,
    }
}

fn map_delete_network_error(error: SdkError) -> SdkError {
    if let Some(refusal) = error.custody_refusal() {
        return match refusal {
            CustodyRefusal::StaleAuthorityEpoch => refused_with_retryable(
                "AuthFailed",
                "stale_authority_epoch",
                "local authority epoch is stale because another device recovered this account",
                false,
            ),
            CustodyRefusal::MobilePrimaryRequired => mobile_client_required(),
            CustodyRefusal::Capacity | CustodyRefusal::Busy => refused_with_retryable(
                "RateLimited",
                "rate_limited",
                "home node rate limited the request; retry shortly",
                true,
            ),
            CustodyRefusal::InvalidInput | CustodyRefusal::BindingRefused => {
                refused_with_retryable(
                    "AuthFailed",
                    "stale_authority_epoch",
                    "home node rejected the custody proof or authority binding",
                    false,
                )
            }
            CustodyRefusal::AuthorityUnavailable | CustodyRefusal::UpdateRequired => {
                home_node_unreachable("home node custody service is temporarily unavailable")
            }
            _ => error,
        };
    }
    match error {
        SdkError::LocalBusRefused { .. } => error,
        SdkError::NodeTimeout { .. } => home_node_timeout(),
        SdkError::Transport(ramflux_transport::TransportError::Io(ref io))
            if io.kind() == std::io::ErrorKind::TimedOut =>
        {
            home_node_timeout()
        }
        SdkError::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut => home_node_timeout(),
        SdkError::Transport(_)
        | SdkError::Io(_)
        | SdkError::NodeUnreachable { .. }
        | SdkError::NetworkingPending
        | SdkError::NetworkingPendingContext { .. }
        | SdkError::NoNodeSelected => {
            home_node_unreachable("home node is unreachable; local account data was preserved")
        }
        other => other,
    }
}

fn is_offline_unlink_fallback(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::LocalBusRefused { body, .. }
            if body.get("reason_code").and_then(serde_json::Value::as_str)
                == Some("home_node_unreachable")
    )
}

fn confirmation_required() -> SdkError {
    refused_with_retryable(
        "InvalidArgument",
        "confirmation_required",
        "confirmation matching the account_id is required",
        false,
    )
}

fn credential_unavailable() -> SdkError {
    refused_with_retryable(
        "AuthFailed",
        "credential_unavailable",
        "credential prompt was cancelled or unavailable",
        true,
    )
}

fn invalid_argument(message: &str) -> SdkError {
    refused_with_retryable("InvalidArgument", "invalid_argument", message, false)
}

fn home_node_unreachable(message: &str) -> SdkError {
    refused_with_retryable("TransportUnavailable", "home_node_unreachable", message, true)
}

pub(in crate::bus) fn home_node_timeout() -> SdkError {
    refused_with_retryable(
        "Timeout",
        "home_node_unreachable",
        "home node did not respond before deadline_ms; local account data was preserved",
        true,
    )
}

fn refused_with_retryable(
    code: &str,
    reason_code: &str,
    message: &str,
    retryable: bool,
) -> SdkError {
    SdkError::LocalBusRefused {
        code: code.to_owned(),
        message: message.to_owned(),
        body: Box::new(serde_json::json!({
            "reason_code": reason_code,
            "details": { "retryable": retryable },
        })),
    }
}
