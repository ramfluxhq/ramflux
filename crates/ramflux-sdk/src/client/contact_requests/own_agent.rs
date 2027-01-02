// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Own-agent contact acceptance and card authority.
//!
//! A local agent record is a discovery hint. Acceptance and rendering also require the requester's
//! pinned current publication: `HeadlessAi`, the exact anchor and principal, and a published
//! custodian equal to this owner's current primary. Absent or stale evidence leaves the request
//! pending and the card unrendered.
use crate::prelude::*;
use ramflux_crypto::custody::VerifiedRecord;
use ramflux_protocol::PrincipalKind;
use ramflux_protocol::custody::{CustodyKind, DeviceRef};
use ramflux_storage::ContactRequestRecord;

impl RamfluxClient {
    /// Whether `anchor` is this owner's non-retired agent under its pinned current publication.
    ///
    /// `verify_record` does not bind `profile.custodian`, so both that field and
    /// `primary_device_ref` must equal this owner's current primary.
    ///
    /// # Errors
    /// Returns storage and clock errors. A missing, stale or mismatched publication is `Ok(false)`.
    pub(crate) fn verified_own_agent(
        &self,
        anchor: &str,
        principal: &str,
        now: u64,
    ) -> Result<bool, SdkError> {
        let Some(owner) = self.born_v3_account.as_ref() else {
            return Ok(false);
        };
        let Some(primary) = owner_primary(owner) else {
            return Ok(false);
        };
        let agent = match self.current_custody_authority(anchor, now) {
            Ok(Some(agent)) => agent,
            Ok(None) => return Ok(false),
            Err(error @ SdkError::Storage(_)) => return Err(error),
            Err(error) => {
                tracing::debug!(%error, %anchor, "own-agent publication is not current");
                return Ok(false);
            }
        };
        Ok(publication_is_own_agent(&primary, principal, anchor, &agent)
            && owner.records_own_agent(anchor))
    }

    pub(crate) fn local_device_is_owner_primary(&self) -> bool {
        let Some(owner) = self.born_v3_account.as_ref() else {
            return false;
        };
        let Some(primary) = owner_primary(owner) else {
            return false;
        };
        owner.local_device_id().ok() == Some(primary.device_id.as_str())
    }

    /// Accepts one still-open inbound request when [`Self::verified_own_agent`] holds on the
    /// owner's primary device (the only human device possessing `MasterKey` to sign
    /// `ContactConsentV2`). Secondary human devices learn the accepted contact via own-device sync.
    ///
    /// The record and the publication are read again immediately before the decision. This client
    /// is confined to the account thread, so retirement and this decision do not interleave here.
    /// Expired, blocked, declined and removed contacts are left unchanged.
    ///
    /// # Errors
    /// Returns storage or clock errors from the request row or the acceptance write.
    pub(crate) fn accept_pending_own_agent(
        &self,
        request: &ContactRequestRecord,
    ) -> Result<(), SdkError> {
        if !self.local_device_is_owner_primary() {
            return Ok(());
        }
        let Some(row) =
            self.open_own_agent_request(&request.contact_identity_commitment, &request.request_id)?
        else {
            return Ok(());
        };
        let now = crate::custody::network_now()?;
        if self.verified_own_agent(&row.contact_identity_commitment, &row.principal_id, now)? {
            self.decide_inbound_contact(&row, "accepted")?;
        }
        Ok(())
    }

    /// Reconsiders the single inbound request from `anchor` after its agent record changed.
    ///
    /// # Errors
    /// Returns storage or clock errors. A missing request is not an error.
    pub(crate) fn accept_own_agent_anchor(&self, anchor: &str) -> Result<(), SdkError> {
        let Some(row) = self.account_db()?.contact_request(anchor, "inbound")? else {
            return Ok(());
        };
        self.accept_pending_own_agent(&row)
    }

    /// Reconsiders the bounded pending inbound page. Maintenance calls this at most once a minute.
    ///
    /// # Errors
    /// Returns storage or clock errors from the page or from an acceptance write.
    pub(crate) fn accept_newly_eligible_own_agents(&self) -> Result<(), SdkError> {
        for row in self.account_db()?.pending_contact_requests()? {
            self.accept_pending_own_agent(&row)?;
        }
        let _ = self.reconcile_accepted_custodian_agent_contacts()?;
        Ok(())
    }

    /// Whether `peer_anchor` is an accepted, unblocked, non-retired verified human custodian of
    /// this hosted agent, or this human account's own active `HeadlessAi` agent under its current
    /// pinned publication and local `AgentRecordStore` (fail-closed on missing/retired records).
    ///
    /// # Errors
    /// Returns storage and clock errors; missing, unaccepted, retired, or mismatched records return `Ok(false)`.
    pub(crate) fn verified_custodian_or_own_agent(
        &self,
        peer_anchor: &str,
        now: u64,
    ) -> Result<bool, SdkError> {
        let Some(local) = self.born_v3_account.as_ref() else {
            return Ok(false);
        };
        if local.authority_blocked()
            || peer_anchor.is_empty()
            || !self.friend_link_peer_is_accepted(peer_anchor)?
        {
            return Ok(false);
        }
        match local.record().body.principal_kind {
            PrincipalKind::Human => {
                let Some(primary) = owner_primary(local) else {
                    return Ok(false);
                };
                let agent = match self.current_custody_authority(peer_anchor, now) {
                    Ok(Some(agent)) => agent,
                    Ok(None) => return Ok(false),
                    Err(error @ SdkError::Storage(_)) => return Err(error),
                    Err(error) => {
                        tracing::debug!(%error, %peer_anchor, "own-agent authority unavailable");
                        return Ok(false);
                    }
                };
                let principal = agent.envelope().body.principal_id.as_str();
                Ok(publication_is_own_agent(&primary, principal, peer_anchor, &agent)
                    && local.records_own_agent(peer_anchor))
            }
            PrincipalKind::HeadlessAi => {
                let body = &local.record().body;
                let master = &body.master_certificate.body;
                if master.custody_kind != CustodyKind::ExternalHuman
                    || master.primary_device_ref.account_anchor != peer_anchor
                    || body
                        .profile
                        .custodian
                        .as_ref()
                        .is_none_or(|custodian| custodian.account_anchor != peer_anchor)
                    || !local.cohosted_owner_allows_self(now)
                {
                    return Ok(false);
                }
                let custodian = match self.current_custody_authority(peer_anchor, now) {
                    Ok(Some(custodian)) => custodian,
                    Ok(None) => return Ok(false),
                    Err(error @ SdkError::Storage(_)) => return Err(error),
                    Err(error) => {
                        tracing::debug!(%error, %peer_anchor, "custodian authority unavailable");
                        return Ok(false);
                    }
                };
                Ok(custodian.envelope().body.account_anchor == peer_anchor
                    && custodian.envelope().body.principal_kind == PrincipalKind::Human)
            }
            _ => Ok(false),
        }
    }

    /// Reconciles pre-existing accepted own-Agent / custodian contact state: ensures the direct
    /// conversation exists, replays any parked DM Welcomes, settles unsendable secondary-human
    /// `outbound` `"pending"` rows, and revives any stale refused request intent on the hosted agent.
    ///
    /// # Errors
    /// Returns storage or clock errors.
    pub(crate) fn reconcile_accepted_custodian_agent_peer(
        &self,
        peer_anchor: &str,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        if db.is_query_only()? || !self.friend_link_peer_is_accepted(peer_anchor)? {
            return Ok(false);
        }
        let net_now = crate::custody::network_now()?;
        if !self.verified_custodian_or_own_agent(peer_anchor, net_now)? {
            return Ok(false);
        }
        let Some(authority) = self.current_custody_authority(peer_anchor, net_now)? else {
            return Ok(false);
        };
        let principal_id = authority.envelope().body.principal_id.clone();
        self.ensure_direct_conversation(peer_anchor, &principal_id)?;
        crate::bus::dispatch::conversation_security::replay_admitted_strangers(self)?;
        let now = now_unix_timestamp();
        if !self.signs_contact_consent_locally()? {
            self.settle_secondary_outbound_request(peer_anchor, now)?;
        } else if self
            .born_v3_account
            .as_ref()
            .is_some_and(|born| born.record().body.principal_kind == PrincipalKind::HeadlessAi)
        {
            self.revive_refused_custodian_request(peer_anchor)?;
        }
        Ok(true)
    }

    /// Reconciles all currently accepted verified custodian / own-Agent contacts on this account
    /// and returns their peer anchors.
    ///
    /// # Errors
    /// Returns storage or clock errors.
    pub(crate) fn reconcile_accepted_custodian_agent_contacts(
        &self,
    ) -> Result<Vec<String>, SdkError> {
        if self.account_db()?.is_query_only()? {
            return Ok(Vec::new());
        }
        let Ok(own_root) = self.own_account_anchor() else {
            return Ok(Vec::new());
        };
        let own_principal = self.device_branch.as_ref().map(|b| b.principal_id.as_str());
        let mut anchors = Vec::new();
        for link in self.account_db()?.friend_links()? {
            if link.state != "accepted" || link.blocked || link.capability_revoked_at.is_some() {
                continue;
            }
            let raw_peer = if link.requester_id == own_root
                || own_principal == Some(link.requester_id.as_str())
            {
                link.target_id.as_str()
            } else if link.target_id == own_root || own_principal == Some(link.target_id.as_str()) {
                link.requester_id.as_str()
            } else {
                continue;
            };
            let peer_anchor = if let Some(identity) =
                self.account_db()?.client_record("identity", raw_peer)?
                && let Some(root) = identity["contact_identity_commitment"].as_str()
            {
                root.to_owned()
            } else {
                raw_peer.to_owned()
            };
            if peer_anchor != own_root
                && !anchors.contains(&peer_anchor)
                && self.reconcile_accepted_custodian_agent_peer(&peer_anchor)?
            {
                anchors.push(peer_anchor);
            }
        }
        Ok(anchors)
    }

    /// Settles a hosted agent's `outbound` `"pending"` request row once its signed request has
    /// left the outbox and authenticated traffic arrives from a live device of its named custodian.
    pub(crate) fn settle_custodian_outbound_on_authenticated_traffic(
        &self,
        sender_root: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        if db.is_query_only()?
            || !self.requester_is_named_custodian(sender_root)
            || !self.friend_link_peer_is_accepted(sender_root)?
            || self.has_queued_outbound_request_intent(sender_root)?
        {
            return Ok(());
        }
        let now = now_unix_timestamp();
        if let Some(row) = db.contact_request(sender_root, "outbound")?
            && row.state == "pending"
        {
            db.decide_contact_request(sender_root, "outbound", &row.request_id, "accepted", now)?;
            self.record_outbound_contact_state(sender_root, "accepted", now)?;
        }
        Ok(())
    }

    fn open_own_agent_request(
        &self,
        root: &str,
        request_id: &str,
    ) -> Result<Option<ContactRequestRecord>, SdkError> {
        let db = self.account_db()?;
        let now = now_unix_timestamp();
        let Some(row) = db.contact_request(root, "inbound")? else {
            return Ok(None);
        };
        if row.request_id != request_id || row.state != "pending" || row.expires_at <= now {
            return Ok(None);
        }
        if db.contact_request_fence(root, now)?.is_some() || self.link_closed(&row.link_id)? {
            return Ok(None);
        }
        Ok(Some(row))
    }

    fn link_closed(&self, link_id: &str) -> Result<bool, SdkError> {
        let Some(link) = self.account_db()?.find_friend_link(link_id)? else {
            return Ok(false);
        };
        Ok(link.blocked
            || link.remove_scope.is_some()
            || link.capability_revoked_at.is_some()
            || matches!(link.state.as_str(), "removed" | "rejected" | "blocked"))
    }
}

fn owner_primary(owner: &crate::custody::BornAccount) -> Option<DeviceRef> {
    if owner.authority_blocked() || owner.record().body.principal_kind != PrincipalKind::Human {
        return None;
    }
    let primary = owner.record().body.master_certificate.body.primary_device_ref.clone();
    (primary.account_anchor == owner.record().body.account_anchor).then_some(primary)
}

fn publication_is_own_agent(
    primary: &DeviceRef,
    principal: &str,
    anchor: &str,
    agent: &VerifiedRecord,
) -> bool {
    let body = &agent.envelope().body;
    let master = &body.master_certificate.body;
    body.account_anchor == anchor
        && body.principal_id == principal
        && body.principal_kind == PrincipalKind::HeadlessAi
        && master.custody_kind == CustodyKind::ExternalHuman
        && master.primary_device_ref == *primary
        && body.profile.custodian.as_ref() == Some(primary)
}
