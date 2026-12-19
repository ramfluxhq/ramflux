// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Home-node `AccountDelete` admission, atomic tombstone commit, 7-service mesh fan-out,
//! durable central synchronization outbox retries, and secondary `SelfRevokeBranch` cleanup.

use super::{
    CustodyRefusal, CustodyServerFrame, CustodyService, Envelope, Scope, VerifiedRecord,
    admission::ProofAttempt, binding_refused, holder, invalid, persistence,
    verify_branch_proof_v3_detailed, verify_node_identity_record,
};
use crate::{
    AccountDeleteCoordinator, AccountDeleteOutboxEntryV1, DeletedAccountTombstoneV1, NodeCoreError,
    RouterCore, RouterRedbStore, router_store::account_delete::AccountDeleteCommitPlan,
};
use ramflux_protocol::custody::{
    AccountDeleteAuthorizationV1, BranchProofV3, CAPABILITY_MOBILE_ACCOUNT_DELETE,
    CentralAccountDeleteReceiptV1, CentralSyncState, DeviceRef, NodeAccountDeleteReceiptBodyV1,
    NodeAccountDeleteReceiptV1,
};
use std::collections::BTreeSet;

struct InitialCentralSyncInput<'a> {
    authorization: &'a AccountDeleteAuthorizationV1,
    committed_at: u64,
    history: Option<ramflux_protocol::home_migration::ResolveResult>,
    routes: Vec<ramflux_protocol::custody::PurgeRouteItem>,
    need_username: bool,
    need_push: bool,
    outbox: Option<&'a mut AccountDeleteOutboxEntryV1>,
}

impl CustodyService {
    pub(super) fn sign_delete_receipt(
        &self,
        router: &RouterCore,
        body: NodeAccountDeleteReceiptBodyV1,
    ) -> Result<NodeAccountDeleteReceiptV1, CustodyRefusal> {
        let expected_pub = &self.node.envelope().body.node_signing_public_key;
        if let Some(signer) = &self.account_delete_signer
            && signer.public_key_base64url() == expected_pub
        {
            return signer.sign_node_account_delete_receipt(body).map_err(persistence);
        }
        if let Some(res) =
            router.sign_account_delete_receipt_if_matching(expected_pub, body.clone())
        {
            return res.map_err(persistence);
        }
        #[cfg(test)]
        {
            let test_signer = crate::NodeServiceSigningKey::from_seed([8; 32]);
            if test_signer.public_key_base64url() == expected_pub {
                return test_signer.sign_node_account_delete_receipt(body).map_err(persistence);
            }
        }
        Err(CustodyRefusal::AuthorityUnavailable)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "serialized admission, atomic tombstone commit, and 7-service fan-out stay in one linear sequence"
    )]
    pub(super) fn prove_account_delete(
        &self,
        scope: Scope<'_>,
        attempt: &ProofAttempt,
        authorization: AccountDeleteAuthorizationV1,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        let ProofAttempt { proof, receipt, connection_id, .. } = attempt;
        let Scope { router, store, peer, now, tick, origin, .. } = scope;
        let holder = holder(peer, connection_id)?;
        let challenge = self.leases().challenge(&proof.body.challenge_nonce, tick)?;
        super::admission::require_proof_challenge(&challenge, attempt, &holder)?;

        let anchor = authorization.body.account_anchor.clone();
        let verified_auth =
            match ramflux_crypto::custody::verify_account_delete_authorization(&authorization, now)
            {
                Ok(verified) => verified,
                Err(ramflux_crypto::custody::AccountDeleteVerifyError::MobilePrimaryRequired) => {
                    self.leases().reject(&proof.body.challenge_nonce);
                    return Err(CustodyRefusal::MobilePrimaryRequired);
                }
                Err(ramflux_crypto::custody::AccountDeleteVerifyError::Crypto(_)) => {
                    self.leases().reject(&proof.body.challenge_nonce);
                    return Err(CustodyRefusal::InvalidInput);
                }
            };

        if authorization.body.home_node_id != self.audience
            || authorization.body.home_node_public_key
                != self.node.envelope().body.node_signing_public_key
            || proof.body.device_ref != authorization.body.issuer_device_ref
        {
            self.leases().reject(&proof.body.challenge_nonce);
            return Err(binding_refused("account_delete_node_or_issuer_binding"));
        }

        let historical = receipt
            .as_ref()
            .map(|receipt| {
                let record = store
                    .custody_node_history(&receipt.body.node_identity_record_hash)
                    .map_err(persistence)?
                    .ok_or(CustodyRefusal::AuthorityUnavailable)?;
                verify_node_identity_record(
                    &record,
                    &self.node.envelope().body.node_id,
                    &self.node.envelope().body.node_signing_public_key,
                    now,
                )
                .map_err(invalid)
            })
            .transpose()?;
        let channel = self.proof_channel(
            proof.body.binding_mode,
            receipt.as_deref(),
            historical.as_ref(),
            origin,
        )?;
        verify_branch_proof_v3_detailed(
            &verified_auth,
            proof,
            &challenge.challenge,
            CAPABILITY_MOBILE_ACCOUNT_DELETE,
            channel,
            now,
        )
        .map_err(|error| binding_refused(error.reason()))?;

        if let Some(tombstone) = router
            .deleted_account_tombstone(&anchor)
            .or_else(|| store.deleted_account_tombstone(&anchor).ok().flatten())
        {
            if authorization.body.authority_kind
                == ramflux_protocol::custody::AccountDeleteAuthorityKind::SelfSigning
                && authorization.body.device_set_epoch < tombstone.final_device_set_epoch
            {
                self.leases().reject(&proof.body.challenge_nonce);
                return Err(CustodyRefusal::StaleAuthorityEpoch);
            }
            if let Some(existing_receipt) = tombstone.receipt {
                if let Err(refusal) = self.leases().consume(
                    &proof.body.challenge_nonce,
                    &proof.body.proof_id,
                    tick + tick.elapsed(),
                ) {
                    return Ok(refusal.into_frame());
                }
                return Ok(CustodyServerFrame::AccountDeleted {
                    receipt: Box::new(existing_receipt),
                });
            }
        }

        let is_known =
            match router.check_account_delete_continuity(&anchor, &authorization, &verified_auth) {
                Ok(known) => known,
                Err(code) => {
                    self.leases().reject(&proof.body.challenge_nonce);
                    return Err(code);
                }
            };

        let source: std::net::IpAddr = challenge.source.parse().map_err(invalid)?;
        if !is_known && let Err(error) = store.check_custody_new_principal_budget(source, now) {
            self.leases().reject(&proof.body.challenge_nonce);
            return super::publication_failure(error).response();
        }
        if let Err(refusal) = self.leases().consume(
            &proof.body.challenge_nonce,
            &proof.body.proof_id,
            tick + tick.elapsed(),
        ) {
            return Ok(refusal.into_frame());
        }

        let execute_delete = || -> Result<CustodyServerFrame, super::ProofFailure> {
            let committed_at = now.saturating_add(tick.elapsed().as_secs());
            let history = store
                .resolve_migration_home(
                    &anchor,
                    None,
                    ramflux_protocol::home_migration::MAX_CHAIN_RECORDS,
                )
                .ok();
            let child_bindings = if authorization.body.retire_owned_agents {
                store.agent_hosts_of(&anchor).map_err(persistence)?
            } else {
                Vec::new()
            };

            let mut retired_set = BTreeSet::new();
            let mut seed_targets = BTreeSet::new();
            for dev in &authorization.custody_publication.record.body.devices {
                if let Ok(t) = ramflux_protocol::qualified_device_id(&anchor, &dev.device_id) {
                    seed_targets.insert(t);
                }
            }
            for t in router.stored_custody_epoch_and_targets(&anchor).1 {
                seed_targets.insert(t);
            }
            for (agent_anchor, binding) in &child_bindings {
                retired_set.insert(agent_anchor.clone());
                if let Ok(t) = ramflux_protocol::qualified_device_id(
                    agent_anchor,
                    &binding.agent_device.device_id,
                ) {
                    seed_targets.insert(t);
                }
                for t in router.stored_custody_epoch_and_targets(agent_anchor).1 {
                    seed_targets.insert(t);
                }
            }
            let retired_agent_anchors: Vec<String> = retired_set.into_iter().collect();
            let retired_agents: Vec<(String, DeviceRef)> = retired_agent_anchors
                .iter()
                .map(|agent| (agent.clone(), authorization.body.issuer_device_ref.clone()))
                .collect();

            let mut all_anchors = Vec::with_capacity(1 + retired_agent_anchors.len());
            all_anchors.push(anchor.clone());
            all_anchors.extend(retired_agent_anchors.iter().cloned());

            let (harvested_routes, need_notify_purge) = if let Some(coordinator) =
                &self.account_delete_coordinator
            {
                match coordinator.notify_purge(&crate::NotifyAccountDeleteRequest {
                    anchors: all_anchors.clone(),
                    device_delivery_ids: Vec::new(),
                }) {
                    Ok(resp) => (resp.routes, false),
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            "notify account-delete purge unavailable; queueing durable notify_purge retry in account_delete_outbox_v1"
                        );
                        (Vec::new(), true)
                    }
                }
            } else {
                (Vec::new(), false)
            };

            let revoked_device_count = u32::try_from(
                authorization
                    .custody_publication
                    .record
                    .body
                    .devices
                    .iter()
                    .filter(|d| d.status == ramflux_protocol::DeviceSetStatus::Active)
                    .count()
                    .max(1),
            )
            .unwrap_or(u32::MAX);
            let purged_push_route_count = u32::try_from(harvested_routes.len()).unwrap_or(u32::MAX);
            let need_username = history.is_some();
            let need_push = !harvested_routes.is_empty();

            let initial_sync_state = if self.account_delete_coordinator.is_some() {
                CentralSyncState::QueuedDurable
            } else {
                CentralSyncState::NotConfigured
            };
            let initial_receipt = self.sign_delete_receipt(
                router,
                NodeAccountDeleteReceiptBodyV1 {
                    operation_id: authorization.body.operation_id.clone(),
                    account_anchor: anchor.clone(),
                    home_node_id: self.audience.clone(),
                    home_node_public_key: self.node.envelope().body.node_signing_public_key.clone(),
                    node_deleted: true,
                    tombstone_committed_at: committed_at,
                    revoked_device_count,
                    retired_agent_anchors: retired_agent_anchors.clone(),
                    purged_push_route_count,
                    central_sync_state: initial_sync_state,
                    central_username_receipt: None,
                },
            )?;

            let mut tombstones = Vec::with_capacity(1 + retired_agent_anchors.len());
            tombstones.push(DeletedAccountTombstoneV1::new(
                anchor.clone(),
                authorization.body.operation_id.clone(),
                committed_at,
                authorization.body.device_set_epoch,
                retired_agent_anchors.clone(),
                Some(initial_receipt.clone()),
            ));
            for agent_anchor in &retired_agent_anchors {
                let (epoch, _) = router.stored_custody_epoch_and_targets(agent_anchor);
                tombstones.push(DeletedAccountTombstoneV1::new(
                    agent_anchor.clone(),
                    authorization.body.operation_id.clone(),
                    committed_at,
                    epoch.unwrap_or(1),
                    Vec::new(),
                    None,
                ));
            }

            let mut outbox_entry =
                self.account_delete_coordinator.as_ref().map(|_| AccountDeleteOutboxEntryV1 {
                    account_anchor: anchor.clone(),
                    operation_id: authorization.body.operation_id.clone(),
                    authorization: authorization.clone(),
                    tombstone_committed_at: committed_at,
                    revoked_device_count,
                    retired_agent_anchors: retired_agent_anchors.clone(),
                    purged_push_route_count,
                    history: history.clone(),
                    reach: None,
                    routes: harvested_routes.clone(),
                    need_username,
                    need_push,
                    need_notify_purge,
                    central_username_receipt: None,
                    attempts: 0,
                    next_retry_at: committed_at,
                });

            let mut updated_registry = router.mvp1_identities_snapshot();
            for tombstone in &tombstones {
                updated_registry
                    .apply_deleted_account_tombstone(
                        tombstone.account_anchor.clone(),
                        tombstone.clone(),
                    )
                    .map_err(persistence)?;
            }
            let seed_vec: Vec<String> = seed_targets.into_iter().collect();
            let wiped_targets = store
                .commit_account_delete(&AccountDeleteCommitPlan {
                    tombstones: &tombstones,
                    retired_agents: &retired_agents,
                    owner_anchor: &anchor,
                    updated_registry: &updated_registry,
                    outbox: outbox_entry.as_ref(),
                    seed_targets: &seed_vec,
                    now: committed_at,
                })
                .map_err(persistence)?;

            router.apply_account_delete_tombstones(&tombstones, &wiped_targets);
            for deleted_anchor in &all_anchors {
                self.leases().evict_anchor(deleted_anchor);
            }
            if let Some(pairing) = &self.pairing
                && let Ok(mut guard) = pairing.lock()
            {
                guard.evict_account(&anchor);
            }

            let Some(coordinator) = &self.account_delete_coordinator else {
                return Ok(CustodyServerFrame::AccountDeleted {
                    receipt: Box::new(initial_receipt),
                });
            };

            let _ = coordinator.gateway_purge_sessions(&crate::GatewayPurgeSessionsRequest {
                anchors: all_anchors.clone(),
                device_delivery_ids: Vec::new(),
                reason: "account_deleted".into(),
                forwarded: false,
            });
            let _ = coordinator.relay_retire_owners(&all_anchors);

            let (mut final_state, central_receipt, mut clear_outbox) =
                Self::attempt_initial_central_sync(
                    coordinator.as_ref(),
                    InitialCentralSyncInput {
                        authorization: &authorization,
                        committed_at,
                        history,
                        routes: harvested_routes,
                        need_username,
                        need_push,
                        outbox: outbox_entry.as_mut(),
                    },
                );
            if need_notify_purge {
                clear_outbox = false;
                final_state = CentralSyncState::QueuedDurable;
                if let Some(entry) = outbox_entry.as_mut()
                    && entry.attempts == 0
                {
                    entry.attempts = 1;
                    entry.next_retry_at = committed_at.saturating_add(5);
                }
            }

            let final_receipt = self.sign_delete_receipt(
                router,
                NodeAccountDeleteReceiptBodyV1 {
                    operation_id: authorization.body.operation_id,
                    account_anchor: anchor.clone(),
                    home_node_id: self.audience.clone(),
                    home_node_public_key: self.node.envelope().body.node_signing_public_key.clone(),
                    node_deleted: true,
                    tombstone_committed_at: committed_at,
                    revoked_device_count,
                    retired_agent_anchors,
                    purged_push_route_count,
                    central_sync_state: final_state,
                    central_username_receipt: central_receipt,
                },
            )?;
            let updated_tombstone = store
                .finalize_account_delete_tombstone(
                    &anchor,
                    &final_receipt,
                    clear_outbox,
                    (!clear_outbox).then_some(outbox_entry.as_ref()).flatten(),
                )
                .map_err(persistence)?;
            router.update_deleted_account_tombstone(updated_tombstone);
            Ok(CustodyServerFrame::AccountDeleted { receipt: Box::new(final_receipt) })
        };

        let result = if let Some(permit) = scope.permit {
            self.finish_listener_grant(permit, &anchor, execute_delete)
        } else {
            execute_delete()
        };
        result.or_else(super::ProofFailure::response)
    }

    fn attempt_initial_central_sync(
        coordinator: &dyn AccountDeleteCoordinator,
        input: InitialCentralSyncInput<'_>,
    ) -> (CentralSyncState, Option<CentralAccountDeleteReceiptV1>, bool) {
        let InitialCentralSyncInput {
            authorization,
            committed_at,
            history,
            routes,
            need_username,
            need_push,
            outbox,
        } = input;
        let sync_result = coordinator.federation_sync(&crate::FederationAccountDeleteRequest {
            batch_id_prefix: authorization.body.operation_id.clone(),
            authorization: Some(authorization.clone()),
            node_tombstone_committed_at: Some(committed_at),
            history,
            reach: None,
            routes,
            need_username,
            need_push,
        });
        match sync_result {
            Ok(fed) => {
                if !fed.central_configured {
                    if let Some(entry) = outbox {
                        entry.need_username = false;
                        entry.need_push = false;
                    }
                    return (CentralSyncState::NotConfigured, None, true);
                }
                let rem_username = need_username && !fed.username_done;
                let rem_push = need_push && !fed.push_done;
                if let Some(entry) = outbox {
                    entry.need_username = rem_username;
                    entry.need_push = rem_push;
                    if fed.username_receipt.is_some() {
                        entry.central_username_receipt.clone_from(&fed.username_receipt);
                    }
                    if rem_username || rem_push {
                        entry.attempts = 1;
                        entry.next_retry_at = committed_at.saturating_add(5);
                    }
                }
                if !rem_username && !rem_push {
                    return (CentralSyncState::Completed, fed.username_receipt, true);
                }
                (CentralSyncState::QueuedDurable, fed.username_receipt, false)
            }
            Err(err) => {
                tracing::warn!(%err, "federation central sync deferred to account_delete_outbox_v1");
                if let Some(entry) = outbox {
                    entry.attempts = 1;
                    entry.next_retry_at = committed_at.saturating_add(5);
                }
                (CentralSyncState::QueuedDurable, None, false)
            }
        }
    }

    pub(super) fn finish_self_revoke_branch(
        &self,
        router: &RouterCore,
        store: &RouterRedbStore,
        authority: &VerifiedRecord,
        proof: &Envelope<BranchProofV3>,
        now: u64,
    ) -> Result<CustodyServerFrame, super::ProofFailure> {
        authority.authorize(&proof.body.device_ref, "register", now).map_err(invalid)?;
        let primary = &authority.envelope().body.master_certificate.body.primary_device_ref;
        if &proof.body.device_ref == primary {
            return Err(binding_refused("primary_cannot_self_revoke").into());
        }
        let delivery = store
            .revoke_single_device(
                &proof.body.device_ref.account_anchor,
                &proof.body.device_ref.device_id,
                proof.body.device_ref.device_epoch,
            )
            .map_err(persistence)?;
        router.wipe_single_device_runtime(&delivery);
        self.leases()
            .close_device(&proof.body.device_ref.account_anchor, &proof.body.device_ref.device_id);

        if let Some(coordinator) = &self.account_delete_coordinator {
            if let Ok(resp) = coordinator.notify_purge(&crate::NotifyAccountDeleteRequest {
                anchors: Vec::new(),
                device_delivery_ids: vec![delivery.clone()],
            }) && !resp.routes.is_empty()
            {
                let _ = coordinator.federation_sync(&crate::FederationAccountDeleteRequest {
                    batch_id_prefix: format!("selfrev-{}", proof.body.proof_id),
                    authorization: None,
                    node_tombstone_committed_at: None,
                    history: None,
                    reach: None,
                    routes: resp.routes,
                    need_username: false,
                    need_push: true,
                });
            }
            let _ = coordinator.gateway_purge_sessions(&crate::GatewayPurgeSessionsRequest {
                anchors: Vec::new(),
                device_delivery_ids: vec![delivery],
                reason: "device_revoked".into(),
                forwarded: false,
            });
        }
        Ok(CustodyServerFrame::BranchSelfRevoked { device_ref: proof.body.device_ref.clone() })
    }

    /// Retry due `account_delete_outbox_v1` entries for Central Username Directory deletion and
    /// Central Push `purge_routes`, upgrading stored tombstones to `Completed` once acknowledged.
    ///
    /// # Errors
    /// Returns durable redb errors if outbox scanning or tombstone finalization fails.
    #[allow(
        clippy::too_many_lines,
        reason = "serialized durable outbox retry and tombstone receipt finalization stay linear"
    )]
    pub fn account_delete_outbox_tick(
        &self,
        router: &RouterCore,
        store: &RouterRedbStore,
        now: u64,
        limit: usize,
    ) -> Result<usize, NodeCoreError> {
        let Some(coordinator) = &self.account_delete_coordinator else {
            return Ok(0);
        };
        let due = store.due_account_delete_outbox(now, limit)?;
        let mut completed = 0_usize;
        for mut entry in due {
            if entry.need_notify_purge {
                let mut all_anchors = Vec::with_capacity(1 + entry.retired_agent_anchors.len());
                all_anchors.push(entry.account_anchor.clone());
                all_anchors.extend(entry.retired_agent_anchors.iter().cloned());
                match coordinator.notify_purge(&crate::NotifyAccountDeleteRequest {
                    anchors: all_anchors,
                    device_delivery_ids: Vec::new(),
                }) {
                    Ok(resp) => {
                        entry.need_notify_purge = false;
                        for route in resp.routes {
                            if !entry.routes.iter().any(|existing| existing.rt == route.rt) {
                                entry.routes.push(route);
                            }
                        }
                        entry.purged_push_route_count =
                            u32::try_from(entry.routes.len()).unwrap_or(u32::MAX);
                        if !entry.routes.is_empty() {
                            entry.need_push = true;
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            "notify account-delete outbox purge still unavailable; deferring"
                        );
                    }
                }
            }
            let result = if !entry.need_username && !entry.need_push && entry.need_notify_purge {
                Err(NodeCoreError::ItestHttp(
                    "waiting for local notify_purge before completing delete outbox".into(),
                ))
            } else {
                coordinator.federation_sync(&crate::FederationAccountDeleteRequest {
                    batch_id_prefix: entry.operation_id.clone(),
                    authorization: entry.need_username.then(|| entry.authorization.clone()),
                    node_tombstone_committed_at: Some(entry.tombstone_committed_at),
                    history: entry.history.clone(),
                    reach: entry.reach.clone(),
                    routes: if entry.need_push { entry.routes.clone() } else { Vec::new() },
                    need_username: entry.need_username,
                    need_push: entry.need_push,
                })
            };
            match result {
                Ok(fed) => {
                    if fed.username_receipt.is_some() {
                        entry.central_username_receipt = fed.username_receipt;
                    }
                    if fed.username_done {
                        entry.need_username = false;
                    }
                    if fed.push_done {
                        entry.need_push = false;
                    }
                    if !entry.need_notify_purge
                        && (!fed.central_configured || (!entry.need_username && !entry.need_push))
                    {
                        let sync_state = if fed.central_configured {
                            CentralSyncState::Completed
                        } else {
                            CentralSyncState::NotConfigured
                        };
                        let receipt = self
                            .sign_delete_receipt(
                                router,
                                NodeAccountDeleteReceiptBodyV1 {
                                    operation_id: entry.operation_id.clone(),
                                    account_anchor: entry.account_anchor.clone(),
                                    home_node_id: self.audience.clone(),
                                    home_node_public_key: self
                                        .node
                                        .envelope()
                                        .body
                                        .node_signing_public_key
                                        .clone(),
                                    node_deleted: true,
                                    tombstone_committed_at: entry.tombstone_committed_at,
                                    revoked_device_count: entry.revoked_device_count,
                                    retired_agent_anchors: entry.retired_agent_anchors.clone(),
                                    purged_push_route_count: entry.purged_push_route_count,
                                    central_sync_state: sync_state,
                                    central_username_receipt: if fed.central_configured {
                                        entry.central_username_receipt.clone()
                                    } else {
                                        None
                                    },
                                },
                            )
                            .map_err(|_| {
                                NodeCoreError::InvalidConfiguration(
                                    "account delete receipt signer unavailable".into(),
                                )
                            })?;
                        let updated = store.finalize_account_delete_tombstone(
                            &entry.account_anchor,
                            &receipt,
                            true,
                            None,
                        )?;
                        router.update_deleted_account_tombstone(updated);
                        completed = completed.saturating_add(1);
                        continue;
                    }
                }
                Err(err) => {
                    tracing::warn!(%err, "account delete outbox retry deferred");
                }
            }

            entry.attempts = entry.attempts.saturating_add(1);
            let shift = entry.attempts.saturating_sub(1).min(6);
            let delay = 5_u64.saturating_mul(1_u64 << shift).min(300);
            entry.next_retry_at = now.saturating_add(delay);
            if let Some(tombstone) = store.deleted_account_tombstone(&entry.account_anchor)?
                && let Some(existing_receipt) = tombstone.receipt
            {
                let _ = store.finalize_account_delete_tombstone(
                    &entry.account_anchor,
                    &existing_receipt,
                    false,
                    Some(&entry),
                )?;
            }
        }
        Ok(completed)
    }
}
