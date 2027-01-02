// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local-only fanout drafts after the independent task manifest preparation stage.

use super::{Mode, Target, check_preparation_budget, delivery_route, invalid, own_payloads};
use crate::client::routed::{SendMaterial, SendMaterialRequest};
use crate::client::task::carrier::Carrier;
use crate::prelude::*;
use serde_json::Value;

pub(crate) struct Draft {
    pub target: Target,
    pub request: SendMaterialRequest,
    config: crate::SealingConfig,
    message: GatewayDirectMessage,
    route: crate::client::routed::Route,
    body: zeroize::Zeroizing<Vec<u8>>,
    #[cfg(test)]
    pub(crate) drift_ttl: bool,
}
impl Draft {
    pub(crate) fn new(
        account: &LocalBusAccountState,
        target: Target,
        conversation: &str,
        body: &[u8],
        route: crate::client::routed::Route,
    ) -> Result<Self, SdkError> {
        let local = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let id = crate::new_surface_message_id()?;
        let mut message = GatewayDirectMessage {
            conversation_id: conversation.into(),
            message_id: id.clone(),
            envelope_id: id,
            source_principal_id: local.principal_id.clone(),
            sender_id: local.device_id.clone(),
            recipient_device_id: Some(target.device.clone()),
            recipient_principal_commitment: Some(target.identity.root_commitment().into()),
            target_delivery_id: target.delivery.clone(),
            encrypted_body: Vec::new(),
            created_at: now_unix_timestamp(),
            ttl: account.client.content_ttl()?,
        };
        let exact = super::prepare_task_inner(&account.client, &mut message, body)?;
        let config = account.sealing_config()?;
        let request = account.client.routed_send_material_request(&config, &message)?;
        Ok(Self {
            target,
            request,
            config,
            message,
            route,
            body: exact,
            #[cfg(test)]
            drift_ttl: false,
        })
    }
    pub(crate) fn seal(
        mut self,
        account: &LocalBusAccountState,
        material: SendMaterial,
    ) -> Result<ramflux_protocol::Envelope, SdkError> {
        let sealed = account.client.seal_routed_prepared(
            &self.config,
            &self.message,
            &self.body,
            self.route,
            material,
        )?;
        #[cfg(test)]
        if self.drift_ttl {
            self.message.ttl = self.message.ttl.saturating_add(1);
        }
        crate::dm::gateway_envelope_from_sealed(
            &account.client,
            &self.config,
            &mut self.message,
            sealed,
            None,
        )
    }
}
pub(in crate::bus) fn own_targets(account: &LocalBusAccountState) -> Result<Vec<Target>, SdkError> {
    let manifest = account
        .task_prepared_manifests
        .get(&account.principal_commitment)
        .ok_or(SdkError::TaskManifestWorkerCapacity)?
        .clone();
    super::own_targets_from_manifest(account, manifest)
}
pub(in crate::bus) fn peers(
    account: &LocalBusAccountState,
    thread: &Value,
) -> Result<Vec<Target>, SdkError> {
    super::require_direct(thread)?;
    let input = super::direct_target_input(account, thread)?;
    let manifest = account
        .task_prepared_manifests
        .get(&input.root)
        .ok_or(SdkError::TaskManifestWorkerCapacity)?
        .clone();
    super::direct_targets_from_manifest(account, thread, manifest)
}
pub(crate) fn controls(
    account: &LocalBusAccountState,
    carrier: &Carrier,
    thread: &Value,
    mode: Mode<'_>,
) -> Result<Vec<Draft>, SdkError> {
    if !account.task_prepared_only {
        return Err(invalid("prepared task transport requires manifest snapshot"));
    }
    if matches!(mode, Mode::Event)
        && matches!(carrier.event()?.event(), ramflux_protocol::TaskEventBody::Resolve(_))
    {
        return Err(invalid("resolve intents do not use Mode::Event forward controls"));
    }
    let own = own_targets(account)?;
    let mut peers = if matches!(mode, Mode::Own) { Vec::new() } else { peers(account, thread)? };
    let body = match &mode {
        Mode::Ack(ack) => {
            crate::client::task::control::Control::Ack(Box::new((*ack).clone())).bytes()?
        }
        Mode::Own | Mode::Event => carrier.bytes()?,
    };
    let (pages, original) = if own.is_empty() {
        (Vec::new(), false)
    } else {
        own_payloads(&account.client, carrier, &body, &mode)?
    };
    crate::client::task::check_delivery_size(body.len())?;
    check_preparation_budget(Some(&pages), own.len(), peers.len(), body.len())?;
    let mut targets = Vec::with_capacity(own.len().saturating_add(peers.len()));
    match mode {
        Mode::Ack(_) => {
            let (origin, remaining_peers): (Vec<_>, Vec<_>) =
                peers.into_iter().partition(|target| target.device == carrier.device_id);
            targets.extend(origin);
            targets.extend(own);
            targets.extend(remaining_peers);
        }
        Mode::Event => {
            super::prioritize_active_event_peers(&account.client, carrier, &mut peers);
            targets.extend(peers);
            targets.extend(own);
        }
        Mode::Own => {
            targets.extend(own);
            targets.extend(peers);
        }
    }
    let mut drafts = Vec::new();
    for target in targets {
        let route = delivery_route(&target, matches!(mode, Mode::Ack(_)), original);
        if target.own {
            for page in &pages {
                drafts.push(Draft::new(
                    account,
                    target.clone(),
                    &carrier.conversation_id,
                    page,
                    route.clone(),
                )?);
            }
        } else {
            drafts.push(Draft::new(account, target, &carrier.conversation_id, &body, route)?);
        }
    }
    Ok(drafts)
}
