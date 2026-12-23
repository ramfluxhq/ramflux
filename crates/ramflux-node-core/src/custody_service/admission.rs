// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Serialized proof/session admission and operation execution.
use super::{
    BindingMode, BranchProofV3, CUSTODY_REQUEST_PATH, CustodyMeshRequest, CustodyPeer,
    CustodyProofAction, CustodyPublication, CustodyRefusal, CustodyServerFrame, CustodyService,
    CustodySession, CustodySessionAction, Envelope, Origin, ProofChannel, Publication,
    RelayAcceptance, RootQualifiedDeviceRef, Scope, VerifiedRecord, binding_refused,
    custody_action_hash, custody_session_action_hash, holder, invalid, object_hash, persistence,
    target, validate_bundle, verify_branch_proof_v3_detailed, verify_node_identity_record,
};
use ramflux_protocol::custody::DeviceRef;
use ramflux_protocol::custody::pairing::PairingWire;

mod agent_renewal;
mod native_renew;
pub(super) struct ProofAttempt {
    pub action: CustodyProofAction,
    pub proof: Box<Envelope<BranchProofV3>>,
    pub receipt: Option<Box<Envelope<RelayAcceptance>>>,
    pub connection_id: String,
}
pub(super) struct SessionRequest {
    pub session_id: String,
    pub request: Box<ramflux_protocol::SignedRequest>,
    pub action: CustodySessionAction,
    pub connection_id: String,
}
struct Possession<'a> {
    publication: &'a CustodyPublication,
    authority: &'a VerifiedRecord,
    holder: String,
    source: std::net::IpAddr,
}
impl CustodyService {
    pub(super) fn challenge(
        &self,
        scope: Scope<'_>,
        request: CustodyMeshRequest,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        let CustodyMeshRequest::Challenge {
            device_ref,
            action,
            binding_mode,
            client_source,
            connection_id,
        } = request
        else {
            return Err(CustodyRefusal::InvalidInput);
        };
        let Scope { peer, now, tick, origin, .. } = scope;
        if !matches!(action, CustodyProofAction::AccountDelete { .. })
            && scope.router.is_custody_anchor_deleted(&device_ref.account_anchor)
        {
            return Err(CustodyRefusal::AccountDeleted);
        }
        if matches!(action, CustodyProofAction::HomeMigration { .. })
            && (binding_mode == BindingMode::NoChannelBinding || self.migration.is_none())
        {
            return Err(CustodyRefusal::BindingRefused);
        }
        if matches!(
            action,
            CustodyProofAction::PairingIssue { .. }
                | CustodyProofAction::PairingCreate { .. }
                | CustodyProofAction::PairingDataLease { .. }
        ) && self.pairing.is_none()
        {
            return Err(CustodyRefusal::Unsupported);
        }
        if !self.node.envelope().body.channel_binding_modes.contains(&binding_mode) {
            return Err(binding_refused("challenge_mode_advertisement"));
        }
        if binding_mode == BindingMode::NoChannelBinding && !self.allow_unbound {
            return Err(binding_refused("challenge_unbound_disabled"));
        }
        if binding_mode == BindingMode::DirectExporter && matches!(origin, Origin::Proxy) {
            return Err(binding_refused("challenge_direct_at_proxy"));
        } // Mesh is never the client-facing hop.
        let holder = holder(peer, &connection_id)?;
        let device_tag = object_hash(&device_ref).map_err(invalid)?;
        let action_name = match &action {
            CustodyProofAction::Publish { .. } => "publish",
            CustodyProofAction::Register { .. } => "register",
            CustodyProofAction::OpenSession => "open_session",
            _ => "other",
        };
        let challenge = match self.leases().issue(
            crate::custody_sessions::ChallengeIntent {
                device: device_ref,
                action_hash: custody_action_hash(&action).map_err(invalid)?,
                holder,
                source: client_source,
                audience: self.audience.clone(),
                mode: binding_mode,
            },
            now,
            tick,
        ) {
            Ok(challenge) => challenge,
            Err(refusal) => return Ok(refusal.into_frame()),
        };
        tracing::info!(device_tag, action = action_name, "custody challenge issued");
        Ok(CustodyServerFrame::Challenge { challenge })
    }
    pub(super) fn prove(
        &self,
        scope: Scope<'_>,
        attempt: ProofAttempt,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        if let CustodyProofAction::AccountDelete { authorization } = attempt.action.clone() {
            return self.prove_account_delete(scope, &attempt, *authorization);
        }
        if scope.router.is_custody_anchor_deleted(&attempt.proof.body.device_ref.account_anchor) {
            return Err(CustodyRefusal::AccountDeleted);
        }
        let action = if matches!(&attempt.action, CustodyProofAction::PairingIssue { .. }) {
            "pairing_issue"
        } else {
            "other"
        };
        let _span = tracing::info_span!("custody_prove", action).entered();
        let ProofAttempt { ref proof, ref receipt, ref connection_id, .. } = attempt;
        let Scope { router, store, peer, now, tick, origin, .. } = scope;
        let holder = holder(peer, connection_id)?;
        let challenge = self.leases().challenge(&proof.body.challenge_nonce, tick)?;
        require_proof_challenge(&challenge, &attempt, &holder)?;
        let publication = match &attempt.action {
            CustodyProofAction::Publish { publication }
            | CustodyProofAction::AgentPublish { publication, .. }
            | CustodyProofAction::HomeMigration { publication, .. } => CustodyPublication {
                record: publication.record.clone(),
                compacted_ids: publication.compacted_ids.clone(),
            },
            _ => router
                .custody_record(&proof.body.device_ref.account_anchor, now)
                .map_err(invalid)?
                .ok_or(CustodyRefusal::AuthorityUnavailable)?,
        };
        let authority = self.possession_authority(
            router,
            &publication,
            &attempt.action,
            proof.body.binding_mode,
            now,
        )?;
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
            &authority,
            proof,
            &challenge.challenge,
            attempt.action.capability(),
            channel,
            now,
        )
        .map_err(|error| binding_refused(error.reason()))?;
        let source = challenge.source.parse().map_err(invalid)?;
        if matches!(
            attempt.action,
            CustodyProofAction::Publish { .. } | CustodyProofAction::AgentPublish { .. }
        ) && !router.custody_anchor_known(&publication.record.body.account_anchor)
            && let Err(error) = store.check_custody_new_principal_budget(source, now)
        {
            self.leases().reject(&proof.body.challenge_nonce);
            return super::publication_failure(error).response();
        }
        // Refused new-principal budgets cannot fill successful-proof replay storage.
        // No durable write precedes possession and single-use admission.
        if let Err(refusal) = self.leases().consume(
            &proof.body.challenge_nonce,
            &proof.body.proof_id,
            tick + tick.elapsed(),
        ) {
            return Ok(refusal.into_frame());
        }
        self.finish_proof(
            scope,
            attempt,
            Possession { publication: &publication, authority: &authority, holder, source },
        )
    }
    pub(super) fn proof_channel<'a>(
        &'a self,
        mode: BindingMode,
        receipt: Option<&'a Envelope<RelayAcceptance>>,
        historical: Option<&'a ramflux_crypto::custody::VerifiedNodeRecord>,
        origin: &'a Origin,
    ) -> Result<ProofChannel<'a>, CustodyRefusal> {
        Ok(match mode {
            BindingMode::HomeRelayReceipt => ProofChannel::HomeRelayReceipt {
                receipt: receipt.ok_or_else(|| binding_refused("receipt_missing"))?,
                historical_node: historical
                    .ok_or_else(|| binding_refused("receipt_history_missing"))?,
                current_node: &self.node,
            },
            BindingMode::NoChannelBinding => ProofChannel::NoChannelBinding {
                operator_opt_in: self.allow_unbound,
                receiving_node: &self.node,
            },
            BindingMode::DirectExporter => {
                let Origin::ClientTls(Some(actual)) = origin else {
                    return Err(binding_refused("direct_origin_exporter_missing"));
                };
                ProofChannel::DirectExporter { observed_hash: actual, receiving_node: &self.node }
            }
        })
    }
    fn possession_authority(
        &self,
        router: &crate::RouterCore,
        publication: &CustodyPublication,
        action: &CustodyProofAction,
        binding_mode: BindingMode,
        now: u64,
    ) -> Result<VerifiedRecord, CustodyRefusal> {
        let current = !matches!(
            *action,
            CustodyProofAction::Publish { .. } | CustodyProofAction::AgentPublish { .. }
        );
        if matches!(*action, CustodyProofAction::HomeMigration { .. }) {
            if self.migration.is_none() || binding_mode == BindingMode::NoChannelBinding {
                return Err(CustodyRefusal::BindingRefused);
            }
            if ramflux_protocol::canonical_json_bytes(&publication).map_err(invalid)?.len()
                > ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES
            {
                return Err(CustodyRefusal::Capacity);
            }
            if matches!(
                action,
                CustodyProofAction::HomeMigration {
                    purpose: ramflux_protocol::custody::MigrationPurpose::Read,
                    ..
                }
            ) {
                router.verify_custody_possession_authority(publication, now, false).map_err(invalid)
            } else {
                router.verify_migration_possession_authority(publication, now).map_err(invalid)
            }
        } else {
            router.verify_custody_possession_authority(publication, now, current).map_err(invalid)
        }
    }
    fn finish_proof(
        &self,
        scope: Scope<'_>,
        attempt: ProofAttempt,
        possession: Possession<'_>,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        // Keep every publication failure as Err until the listener's grant transaction ends.
        // A hinted refusal is a response frame, but is never successful authentication.
        let result = if let Some(permit) = scope.permit {
            let principal = attempt.proof.body.device_ref.account_anchor.clone();
            self.finish_listener_grant(permit, &principal, || {
                self.finish_admitted_proof(scope, attempt, possession)
            })
        } else {
            self.finish_admitted_proof(scope, attempt, possession)
        };
        result.or_else(super::ProofFailure::response)
    }
    pub(super) fn finish_listener_grant(
        &self,
        permit: &crate::CustodyIngressPermit,
        principal: &str,
        grant: impl FnOnce() -> Result<CustodyServerFrame, super::ProofFailure>,
    ) -> Result<CustodyServerFrame, super::ProofFailure> {
        let mut opened = None;
        match permit.try_grant(principal, || {
            let result = grant();
            if let Ok(CustodyServerFrame::SessionEstablished { session }) = &result {
                opened = Some(session.session_id.clone());
            }
            result
        }) {
            Ok(result) => result,
            Err(refusal) => {
                // Still under service admission: close before any refusal/ACK is returned.
                if let Some(id) = opened {
                    self.leases().close(&id);
                }
                Ok(refusal.into_frame())
            }
        }
    }
    #[allow(clippy::too_many_lines, reason = "centralized admitted custody proof dispatch")]
    fn finish_admitted_proof(
        &self,
        scope: Scope<'_>,
        attempt: ProofAttempt,
        possession: Possession<'_>,
    ) -> Result<CustodyServerFrame, super::ProofFailure> {
        let Possession { publication, authority, holder, source } = possession;
        let Scope { router, store, now, tick, .. } = scope;
        let now = now.saturating_add(tick.elapsed().as_secs());
        let tick = tick + tick.elapsed();
        let proof = attempt.proof;
        let delivery_target = target(&proof.body.device_ref)?;
        if store
            .is_device_self_revoked(&delivery_target, proof.body.device_ref.device_epoch)
            .map_err(persistence)?
        {
            if matches!(attempt.action, CustodyProofAction::SelfRevokeBranch) {
                return Ok(CustodyServerFrame::BranchSelfRevoked {
                    device_ref: proof.body.device_ref,
                });
            }
            return Err(binding_refused("device_self_revoked").into());
        }
        let fence = super::agent_session::FenceCall { router, store, now };
        let _home = if matches!(
            attempt.action,
            CustodyProofAction::Register { .. } | CustodyProofAction::OpenSession
        ) {
            Some(home_operation(scope, &proof.body.device_ref, &proof.body.challenge_nonce, now)?)
        } else {
            None
        };
        match attempt.action {
            CustodyProofAction::PrekeyStatus { .. } | CustodyProofAction::RegisterUpdate { .. } => {
                Err(CustodyRefusal::Unsupported.into())
            }
            CustodyProofAction::PairingIssue { request } => {
                self.finish_pairing_issue(&proof.body.device_ref, authority, *request)
            }
            CustodyProofAction::PairingCreate { request } => {
                self.finish_pairing_create(&proof.body.device_ref, authority, *request)
            }
            CustodyProofAction::PairingDataLease { request } => {
                self.finish_pairing_data_lease(&proof.body.device_ref, authority, &request)
            }
            CustodyProofAction::HomeMigration { control_hash, publication, purpose } => {
                let session = CustodySession {
                    session_id: String::new(),
                    target_delivery_id: target(&proof.body.device_ref)?,
                    device_ref: proof.body.device_ref.clone(),
                    record_hash: proof.body.record_hash.clone(),
                    proof_hash: object_hash(&proof).map_err(invalid)?,
                    binding_mode: proof.body.binding_mode,
                    expires_at: proof.body.expires_at.min(now.saturating_add(30)),
                };
                let session = self.leases().open_migration(
                    session,
                    holder,
                    now,
                    tick,
                    crate::custody_sessions::MigrationGrant {
                        control_hash,
                        purpose,
                        source,
                        publication: *publication,
                    },
                )?;
                Ok(CustodyServerFrame::SessionEstablished { session })
            }
            CustodyProofAction::Publish { .. } => {
                require_renewal_publisher(router, publication, &proof.body.device_ref, now)?;
                self.finish_human_publish(router, store, publication, source, now)
            }
            CustodyProofAction::AgentRetire { agent_anchor } => {
                self.finish_agent_retire(&fence, publication, &proof.body.device_ref, &agent_anchor)
            }
            CustodyProofAction::AgentPublish { agent_profile, plan, authorization, .. } => {
                let input = crate::custody_authority::AgentPublishInput {
                    publication,
                    agent_profile: &agent_profile,
                    plan: &plan,
                    authorization: &authorization,
                };
                agent_publish_frame(router, store, now, source, &input)
            }
            CustodyProofAction::Register { prekey_bundle } => {
                super::agent_session::guard_headless(&fence, publication)?;
                authority.authorize(&proof.body.device_ref, "register", now).map_err(invalid)?;
                let delivery = target(&proof.body.device_ref)?;
                // The evidence is `custody_registered_v1`. A bundle is still recorded when one is
                // sent: the peer lookup answers with it until the prekey frames are deleted (D15).
                if !prekey_bundle.is_null() {
                    validate_bundle(
                        authority,
                        &proof.body.device_ref,
                        &prekey_bundle,
                        "register",
                        now,
                    )?;
                    store.record_custody_prekey(&delivery, &prekey_bundle).map_err(persistence)?;
                }
                store.record_custody_registered(&delivery, now).map_err(persistence)?;
                Ok(CustodyServerFrame::Registered {
                    device_ref: proof.body.device_ref,
                    target_delivery_id: delivery,
                })
            }
            CustodyProofAction::OpenSession => {
                super::agent_session::guard_headless(&fence, publication)?;
                self.finish_open_session(store, authority, &proof, holder, (now, tick))
            }
            CustodyProofAction::SelfRevokeBranch => {
                self.finish_self_revoke_branch(router, store, authority, &proof, now)
            }
            CustodyProofAction::AccountDelete { .. } => Err(CustodyRefusal::InvalidInput.into()),
        }
    }

    fn finish_human_publish(
        &self,
        router: &crate::RouterCore,
        store: &crate::RouterRedbStore,
        publication: &CustodyPublication,
        source: std::net::IpAddr,
        now: u64,
    ) -> Result<CustodyServerFrame, super::ProofFailure> {
        router
            .publish_custody_record_from(publication, now, store, source)
            .map_err(super::publication_failure)?;
        self.suspend_owner_agents(router, store, &publication.record.body.account_anchor, now)?;
        Ok(CustodyServerFrame::Published {
            record_hash: object_hash(&publication.record).map_err(invalid)?,
        })
    }

    fn finish_open_session(
        &self,
        store: &crate::RouterRedbStore,
        authority: &VerifiedRecord,
        proof: &Envelope<BranchProofV3>,
        holder: String,
        (now, tick): (u64, std::time::Instant),
    ) -> Result<CustodyServerFrame, super::ProofFailure> {
        let delivery = target(&proof.body.device_ref)?;
        if !store.custody_registered(&delivery).map_err(persistence)? {
            return Err(CustodyRefusal::AuthorityUnavailable.into());
        }
        authority.authorize(&proof.body.device_ref, "message", now).map_err(invalid)?;
        let session = CustodySession {
            session_id: String::new(),
            target_delivery_id: delivery,
            device_ref: proof.body.device_ref.clone(),
            record_hash: proof.body.record_hash.clone(),
            proof_hash: object_hash(proof).map_err(invalid)?,
            binding_mode: proof.body.binding_mode,
            expires_at: proof
                .body
                .expires_at
                .min(now.saturating_add(crate::NATIVE_SESSION_GRANT_SECONDS)),
        };
        let session = self.leases().open(session, holder, now, tick)?;
        Ok(CustodyServerFrame::SessionEstablished { session })
    }
    fn finish_pairing_data_lease(
        &self,
        device_ref: &DeviceRef,
        authority: &VerifiedRecord,
        request: &ramflux_protocol::custody::pairing::full_transfer::lease::LeaseRequest,
    ) -> Result<CustodyServerFrame, super::ProofFailure> {
        request.validate().map_err(|_| CustodyRefusal::InvalidInput)?;
        require_current_primary(device_ref, authority, &request.grant.source_ref)?;
        let store = self.pairing.as_ref().ok_or(CustodyRefusal::Unsupported)?;
        let mut store = store.lock().map_err(|_| CustodyRefusal::PersistenceUnavailable)?;
        match store.issue_data_lease(request, authority, &self.node) {
            Ok(lease) => Ok(CustodyServerFrame::PairingDataLease { lease: Box::new(lease) }),
            Err(error) => Ok(pairing_failure(error)),
        }
    }

    fn finish_pairing_issue(
        &self,
        device_ref: &DeviceRef,
        authority: &VerifiedRecord,
        mut request: ramflux_protocol::custody::pairing::native::Issue,
    ) -> Result<CustodyServerFrame, super::ProofFailure> {
        request.normalize();
        request.validate().map_err(|_| CustodyRefusal::InvalidInput)?;
        require_current_primary(device_ref, authority, &request.spec.primary_ref)?;
        let store = self.pairing.as_ref().ok_or(CustodyRefusal::Unsupported)?;
        let mut store = store.lock().map_err(|_| CustodyRefusal::PersistenceUnavailable)?;
        match store.issue(request.spec) {
            Ok(issued) => Ok(pairing_frame(
                ramflux_protocol::custody::pairing::native::NativeReply::Issued(Box::new(issued)),
            )),
            Err(error) => Ok(pairing_failure(error)),
        }
    }
    fn finish_pairing_create(
        &self,
        device_ref: &DeviceRef,
        authority: &VerifiedRecord,
        mut request: ramflux_protocol::custody::pairing::native::Create,
    ) -> Result<CustodyServerFrame, super::ProofFailure> {
        request.normalize();
        request.validate().map_err(|_| CustodyRefusal::InvalidInput)?;
        require_current_primary(device_ref, authority, &request.spec.primary_ref)?;
        let store = self.pairing.as_ref().ok_or(CustodyRefusal::Unsupported)?;
        let mut store = store.lock().map_err(|_| CustodyRefusal::PersistenceUnavailable)?;
        match store.create(request) {
            Ok(created) => Ok(pairing_frame(
                ramflux_protocol::custody::pairing::native::NativeReply::Created(Box::new(created)),
            )),
            Err(error) => Ok(pairing_failure(error)),
        }
    }
    #[allow(clippy::too_many_lines, reason = "serialized session request admission")]
    pub(super) fn request(
        &self,
        scope: Scope<'_>,
        attempt: SessionRequest,
        admission: std::sync::MutexGuard<'_, ()>,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        let SessionRequest { ref session_id, ref request, ref action, ref connection_id } = attempt;
        let Scope { router, peer, now, tick, .. } = scope;
        let session =
            self.leases().session(session_id, &holder(peer, connection_id)?, now, tick)?;
        if router.is_custody_anchor_deleted(&session.device_ref.account_anchor) {
            self.leases().close(session_id);
            return Err(CustodyRefusal::AccountDeleted);
        }
        let grant = self.leases().migration_grant(session_id)?;
        let publication = session_publication(router, &session, grant.as_ref(), now)?;
        let authority = authority_for_request(
            router,
            &publication,
            grant.as_ref().map(|grant| grant.purpose),
            now,
        )?;
        let head_changed =
            object_hash(&publication.record).map_err(invalid)? != session.record_hash;
        if grant.is_some() && head_changed {
            return Err(CustodyRefusal::UpdateRequired);
        }
        let cert = authority
            .authorize(
                &session.device_ref,
                grant.as_ref().map_or("message", |grant| grant.purpose.capability()),
                now,
            )
            .map_err(
                |error| if head_changed { CustodyRefusal::UpdateRequired } else { invalid(error) },
            )?;
        let source =
            RootQualifiedDeviceRef::from_custody_record(&authority, &session.device_ref.device_id)
                .map_err(invalid)?;
        accept_session_request(
            request,
            &session,
            action,
            &cert.branch_signing_public_key,
            &source,
            now,
        )?;
        if let Some(grant) = grant {
            let CustodySessionAction::HomeMigration { request: migration } = action else {
                return Err(CustodyRefusal::BindingRefused);
            };
            if !grant.purpose.allows(migration.control.body.action)
                || migration.control.body.requester != session.device_ref
                || migration.control.body.authority_record_hash != session.record_hash
                || ramflux_protocol::home_migration::message_hash(&migration.control)
                    .map_err(invalid)?
                    != grant.control_hash
                || session.binding_mode == BindingMode::NoChannelBinding
            {
                return Err(CustodyRefusal::BindingRefused);
            }
            self.leases().request(session_id, &request.nonce)?;
            self.leases().close(session_id);
            // Consume the one-use grant before releasing admission; peer calls never
            // hold this service-wide mutex across a network exchange.
            drop(admission);
            return self
                .migration
                .as_ref()
                .ok_or(CustodyRefusal::Unsupported)?
                .execute(
                    router,
                    scope.store,
                    *migration.clone(),
                    crate::home_migration_service::MigrationCaller {
                        publication,
                        purpose: grant.purpose,
                        source: grant.source,
                    },
                    now,
                )
                .map(|response| CustodyServerFrame::HomeMigration {
                    response: Box::new(response),
                });
        }
        if matches!(action, CustodySessionAction::HomeMigration { .. }) {
            return Err(CustodyRefusal::BindingRefused);
        }
        self.refuse_suspended_session(router, scope.store, &session, &publication, now)?;
        let _home = if matches!(
            action,
            CustodySessionAction::Ack { .. }
                | CustodySessionAction::Close
                | CustodySessionAction::UsernameDirectory { .. }
        ) {
            None
        } else {
            Some(home_operation(scope, &session.device_ref, &request.nonce, now)?)
        };
        self.leases().request(session_id, &request.nonce)?;
        // Authenticated submit persistence and retry waits use mailbox ownership;
        // they must not retain the service-wide admission lock.
        if matches!(
            action,
            CustodySessionAction::Submit { .. } | CustodySessionAction::UsernameDirectory { .. }
        ) {
            drop(admission);
        }
        self.perform_action(scope, &session, &authority, &source, attempt.action)
    }
    #[allow(clippy::too_many_lines, reason = "centralized session action dispatch")]
    fn perform_action(
        &self,
        scope: Scope<'_>,
        session: &CustodySession,
        authority: &VerifiedRecord,
        source: &RootQualifiedDeviceRef,
        action: CustodySessionAction,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        let Scope { router, store, now, .. } = scope;
        let cert = authority.authorize(&session.device_ref, "message", now).map_err(invalid)?;
        match action {
            CustodySessionAction::UsernameDirectory { request } => {
                if session.binding_mode == BindingMode::NoChannelBinding {
                    return Err(CustodyRefusal::BindingRefused);
                }
                self.username
                    .as_ref()
                    .ok_or(CustodyRefusal::Unsupported)?
                    .execute(router, store, source, *request, now)
                    .map(|response| CustodyServerFrame::UsernameDirectory {
                        response: Box::new(response),
                    })
                    .map_err(persistence)
            }
            CustodySessionAction::HomeMigration { .. } => Err(CustodyRefusal::Unsupported),
            CustodySessionAction::Lookup { device_ref } => {
                if router.is_custody_anchor_deleted(&device_ref.account_anchor) {
                    return Err(CustodyRefusal::AccountDeleted);
                }
                let p = router
                    .custody_record(&device_ref.account_anchor, now)
                    .map_err(invalid)?
                    .ok_or(CustodyRefusal::AuthorityUnavailable)?;
                let a =
                    router.verify_custody_possession_authority(&p, now, true).map_err(invalid)?;
                let delivery = target(&device_ref)?;
                let bundle = store
                    .custody_prekey(&delivery)
                    .map_err(persistence)?
                    .ok_or(CustodyRefusal::AuthorityUnavailable)?;
                validate_bundle(&a, &device_ref, &bundle, "message", now)?;
                let custodian_publication = if p.record.body.master_certificate.body.custody_kind
                    == ramflux_protocol::custody::CustodyKind::ExternalHuman
                {
                    let human_anchor =
                        &p.record.body.master_certificate.body.primary_device_ref.account_anchor;
                    if router.is_custody_anchor_deleted(human_anchor) {
                        return Err(CustodyRefusal::AccountDeleted);
                    }
                    let human = router
                        .custody_record(human_anchor, now)
                        .map_err(invalid)?
                        .ok_or(CustodyRefusal::AuthorityUnavailable)?;
                    Some(Publication { record: human.record, compacted_ids: human.compacted_ids })
                } else {
                    None
                };
                Ok(CustodyServerFrame::Peer {
                    peer: Box::new(CustodyPeer {
                        custodian_publication,
                        publication: Publication {
                            record: p.record,
                            compacted_ids: p.compacted_ids,
                        },
                        device_ref,
                        target_delivery_id: delivery,
                        prekey_bundle: bundle,
                    }),
                })
            }
            CustodySessionAction::Submit { envelope, send_cost } => {
                crate::custody_delivery::submit(
                    router,
                    store,
                    crate::custody_delivery::DeliveryAuthority { authority, session, source },
                    *envelope,
                    send_cost.as_ref(),
                    now,
                )
            }
            CustodySessionAction::Inbox { after_seq, limit } => {
                if limit == 0 || limit > 100 {
                    return Err(CustodyRefusal::InvalidInput);
                }
                let inbox = router
                    .try_mvp1_inbox_at(
                        &session.target_delivery_id,
                        after_seq,
                        limit as usize,
                        i64::try_from(now).map_err(invalid)?,
                    )
                    .map_err(|_| CustodyRefusal::PersistenceUnavailable)?;
                let entries = inbox
                    .entries
                    .iter()
                    .map(serde_json::to_value)
                    .collect::<Result<_, _>>()
                    .map_err(invalid)?;
                Ok(CustodyServerFrame::Inbox { entries })
            }
            CustodySessionAction::Close => {
                self.leases().close(&session.session_id);
                Ok(CustodyServerFrame::Closed)
            }
            CustodySessionAction::Ack { ack } => {
                Self::ack(scope, session, &cert.branch_signing_public_key, &ack)
            }
        }
    }
    fn ack(
        scope: Scope<'_>,
        session: &CustodySession,
        branch_key: &str,
        ack: &ramflux_protocol::Ack,
    ) -> Result<CustodyServerFrame, CustodyRefusal> {
        let Scope { router, store, now, .. } = scope;

        if ack.schema != ramflux_protocol::domain::ACK
            || ack.domain != ramflux_protocol::domain::ACK
            || ack.version != 1
            || ack.receiver_device_id != session.device_ref.device_id
            || ack.received_at.abs_diff(i64::try_from(now).map_err(invalid)?) > 300
        {
            return Err(CustodyRefusal::InvalidInput);
        }
        ramflux_crypto::verify_device_transport_signature(
            &ramflux_protocol::signed_bytes(ack).map_err(invalid)?,
            &ack.signed.signature,
            branch_key,
        )
        .map_err(invalid)?;
        let lease = store.acquire_acknowledgement(&session.target_delivery_id).map_err(
            |error| match error {
                crate::NodeCoreError::HomeMigration(reason) => {
                    CustodyRefusal::HomeMigration { reason, nack: None }
                }
                _ => CustodyRefusal::PersistenceUnavailable,
            },
        )?;
        let cursor =
            router.apply_ack_for_target(&session.target_delivery_id, ack).map_err(|error| {
                match error {
                    crate::NodeCoreError::AckBackpressureRetry => CustodyRefusal::Busy,
                    other => invalid(other),
                }
            })?;
        if let Err(error) = store.record_leased_ack(&cursor, &ack.envelope_id, lease) {
            tracing::error!(%error,"custody ACK persistence failed; terminating to avoid a state fork");
            std::process::abort();
        }
        Ok(CustodyServerFrame::Acked {
            inbox_seq: cursor.last_acknowledged_inbox_seq.ok_or(CustodyRefusal::InvalidInput)?,
        })
    }
}

fn agent_publish_frame(
    router: &crate::RouterCore,
    store: &crate::RouterRedbStore,
    now: u64,
    source: std::net::IpAddr,
    input: &crate::custody_authority::AgentPublishInput<'_>,
) -> Result<CustodyServerFrame, super::ProofFailure> {
    let receipt = router
        .publish_agent_custody_record(input, now, store, source)
        .map_err(super::publication_failure)?;
    Ok(CustodyServerFrame::AgentPublished { receipt: Box::new(receipt) })
}

pub(super) fn require_proof_challenge(
    challenge: &crate::custody_sessions::ChallengeLease,
    attempt: &ProofAttempt,
    holder: &str,
) -> Result<(), CustodyRefusal> {
    let proof = &attempt.proof;
    if challenge.device != proof.body.device_ref {
        return Err(binding_refused("challenge_device"));
    }
    if challenge.action_hash != custody_action_hash(&attempt.action).map_err(invalid)? {
        return Err(binding_refused("challenge_action"));
    }
    if challenge.holder != holder {
        return Err(binding_refused("challenge_holder"));
    }
    Ok(())
}

fn require_current_primary(
    device_ref: &DeviceRef,
    authority: &VerifiedRecord,
    spec_primary: &DeviceRef,
) -> Result<(), CustodyRefusal> {
    let current = &authority.envelope().body.master_certificate.body.primary_device_ref;
    if device_ref != current {
        return Err(binding_refused("proved_device_not_primary"));
    }
    if spec_primary != current {
        return Err(binding_refused("issue_spec_not_primary"));
    }
    Ok(())
}

fn pairing_frame(
    reply: ramflux_protocol::custody::pairing::native::NativeReply,
) -> CustodyServerFrame {
    CustodyServerFrame::Pairing {
        reply: Box::new(ramflux_protocol::custody::pairing::native::PairingReply {
            schema: "ramflux.pairing.PairingReply.v2".into(),
            version: 2,
            reply,
        }),
    }
}

fn pairing_failure(error: crate::pairing_relay::PairingRelayError) -> CustodyServerFrame {
    pairing_frame(ramflux_protocol::custody::pairing::native::NativeReply::Failure(
        ramflux_protocol::custody::pairing::native::Failure {
            schema: "ramflux.pairing.Failure.v2".into(),
            version: 2,
            code: error.code().into(),
            retry_after_ms: match error {
                crate::pairing_relay::PairingRelayError::Busy { retry_after_ms } => {
                    Some(retry_after_ms)
                }
                _ => None,
            },
        },
    ))
}

fn require_renewal_publisher(
    router: &crate::RouterCore,
    publication: &crate::custody_authority::CustodyPublication,
    device: &ramflux_protocol::custody::DeviceRef,
    now: u64,
) -> Result<(), super::ProofFailure> {
    if let Some(current) = router
        .custody_record(&publication.record.body.account_anchor, now)
        .map_err(super::publication_failure)?
        && current.record.body.master_certificate == publication.record.body.master_certificate
        && ramflux_crypto::custody::verify_branch_extensions(&current.record, &publication.record)
            .map_err(invalid)?
    {
        let primary = &current.record.body.master_certificate.body.primary_device_ref;
        if device != primary
            || primary != &publication.record.body.master_certificate.body.primary_device_ref
        {
            return Err(CustodyRefusal::BindingRefused.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod agent_publish_tests;

#[cfg(test)]
mod population_tests;
fn authority_for_request(
    router: &crate::RouterCore,
    publication: &CustodyPublication,
    purpose: Option<ramflux_protocol::custody::MigrationPurpose>,
    now: u64,
) -> Result<VerifiedRecord, CustodyRefusal> {
    match purpose {
        Some(ramflux_protocol::custody::MigrationPurpose::Manage) => {
            router.verify_migration_possession_authority(publication, now).map_err(invalid)
        }
        Some(ramflux_protocol::custody::MigrationPurpose::Read) => {
            router.verify_custody_possession_authority(publication, now, false).map_err(invalid)
        }
        None => router.verify_custody_possession_authority(publication, now, true).map_err(invalid),
    }
}

fn home_refusal(
    router: &crate::RouterCore,
    store: &crate::RouterRedbStore,
    device: &ramflux_protocol::custody::DeviceRef,
    nonce: &str,
    now: u64,
    error: crate::NodeCoreError,
) -> CustodyRefusal {
    match error {
        crate::NodeCoreError::HomeMigration(reason) => router
            .migration_owner_refusal(store, device, nonce, reason, now)
            .unwrap_or(CustodyRefusal::PersistenceUnavailable),
        error => persistence(error),
    }
}

fn accept_session_request(
    request: &ramflux_protocol::SignedRequest,
    session: &CustodySession,
    action: &CustodySessionAction,
    signing_key: &str,
    source: &RootQualifiedDeviceRef,
    now: u64,
) -> Result<(), CustodyRefusal> {
    if request.schema != "ramflux.signed_request.v1"
        || request.domain != ramflux_protocol::domain::SIGNED_REQUEST
        || request.version != 1
        || request.path != CUSTODY_REQUEST_PATH
        || request.method != ramflux_protocol::HttpMethod::POST
        || request.device_proof_hash != session.proof_hash
        || request.body_hash != custody_session_action_hash(action).map_err(invalid)?
        || request.source_device_id != session.device_ref.device_id
    {
        return Err(CustodyRefusal::InvalidInput);
    }
    ramflux_crypto::verify_device_transport_signature(
        &ramflux_protocol::signed_bytes(request).map_err(invalid)?,
        &request.signed.signature,
        signing_key,
    )
    .map_err(invalid)?;
    ramflux_protocol::ReplayGuard::new()
        .check_signed_request(source, request, i64::try_from(now).map_err(invalid)?)
        .map_err(invalid)
}

fn session_publication(
    router: &crate::RouterCore,
    session: &CustodySession,
    grant: Option<&crate::custody_sessions::MigrationGrant>,
    now: u64,
) -> Result<CustodyPublication, CustodyRefusal> {
    if let Some(grant) = grant {
        Ok(CustodyPublication {
            record: grant.publication.record.clone(),
            compacted_ids: grant.publication.compacted_ids.clone(),
        })
    } else {
        router
            .custody_record(&session.device_ref.account_anchor, now)
            .map_err(invalid)?
            .ok_or(CustodyRefusal::AuthorityUnavailable)
    }
}

fn home_operation(
    scope: Scope<'_>,
    device: &ramflux_protocol::custody::DeviceRef,
    nonce: &str,
    now: u64,
) -> Result<crate::SubmissionLease, CustodyRefusal> {
    scope
        .store
        .acquire_home_operation(&device.account_anchor)
        .map_err(|error| home_refusal(scope.router, scope.store, device, nonce, now, error))
}

#[cfg(test)]
mod dm_fs_v3_tests;
