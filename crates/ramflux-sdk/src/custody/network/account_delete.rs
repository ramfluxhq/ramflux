// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Channel-bound custody streams for `DeleteAccount`, tombstone probing, and `SelfRevokeBranch`.

use super::{
    BindingMode, BranchProofV3, CustodyClientFrame, CustodyConnection, CustodyNetworkConfig,
    CustodyProofAction, CustodyRefusal, CustodyServerFrame, DeviceRef, GatewayTcpTlsStream,
    binding_refused, branch_exporter_hash, exchange, invalid, now, object_hash, random,
    sign_branch_proof_v3,
};
use crate::SdkError;
use ramflux_protocol::custody::{
    AccountDeleteAuthorizationV1, DeviceSet, Envelope, NodeAccountDeleteReceiptV1,
};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

fn wildcard_bind_for(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv6() {
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
    } else {
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
    }
}

impl<S: ramflux_transport::GatewaySessionTransport + Send> CustodyConnection<S> {
    pub(crate) async fn probe_anchor_deleted_over(
        config: &CustodyNetworkConfig,
        stream: S,
        account_anchor: &str,
    ) -> Result<bool, SdkError> {
        if config.binding_mode == BindingMode::NoChannelBinding && !config.allow_no_channel_binding
        {
            return Err(binding_refused("probe_delete", "unbound_disabled"));
        }
        let opened = Self::open_stream(config, stream).await?;
        let mut stream = opened.stream;
        let probe_ref = DeviceRef {
            account_anchor: account_anchor.to_owned(),
            device_id: "device-probe".into(),
            device_epoch: 1,
        };
        let response = exchange(
            &mut stream,
            &CustodyClientFrame::Challenge {
                device_ref: probe_ref,
                action: CustodyProofAction::OpenSession,
            },
            config.timeout,
        )
        .await;
        match response {
            Ok(CustodyServerFrame::Challenge { .. }) => Ok(false),
            Ok(_) => Err(invalid()),
            Err(error) if error.custody_refusal() == Some(CustodyRefusal::AccountDeleted) => {
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }
}

impl CustodyConnection<GatewayTcpTlsStream> {
    pub(crate) async fn execute_delete_account(
        config: &CustodyNetworkConfig,
        device_ref: &DeviceRef,
        branch_signing: &ramflux_crypto::DeviceBranch,
        authorization: &AccountDeleteAuthorizationV1,
    ) -> Result<NodeAccountDeleteReceiptV1, SdkError> {
        if config.binding_mode == BindingMode::NoChannelBinding && !config.allow_no_channel_binding
        {
            return Err(binding_refused("delete_account", "unbound_disabled"));
        }
        let (_, tls) = ramflux_transport::TcpTlsGatewayClient::connect(
            wildcard_bind_for(config.gateway_address),
            config.gateway_address,
            &config.server_name,
            &config.ca_certificate,
            config.timeout,
        )
        .await?;
        let opened = Self::open_stream(config, tls.into_tls_stream()).await?;
        let mut stream = opened.stream;
        let action =
            CustodyProofAction::AccountDelete { authorization: Box::new(authorization.clone()) };
        let proof = challenge_and_sign_proof(
            &mut stream,
            config,
            device_ref,
            &action,
            &authorization.custody_publication.record,
            branch_signing,
        )
        .await?;
        let response = exchange(
            &mut stream,
            &CustodyClientFrame::DeleteAccount {
                authorization: Box::new(authorization.clone()),
                proof: Box::new(proof),
            },
            config.timeout,
        )
        .await?;
        let CustodyServerFrame::AccountDeleted { receipt } = response else {
            return Err(invalid());
        };
        ramflux_crypto::custody::verify_node_account_delete_receipt(
            &receipt,
            &config.node_id,
            &config.node_public_key,
        )?;
        if receipt.body.account_anchor != authorization.body.account_anchor
            || !receipt.body.node_deleted
        {
            return Err(invalid());
        }
        Ok(*receipt)
    }

    pub(crate) async fn probe_anchor_deleted_on_node(
        config: &CustodyNetworkConfig,
        account_anchor: &str,
    ) -> Result<bool, SdkError> {
        if config.binding_mode == BindingMode::NoChannelBinding && !config.allow_no_channel_binding
        {
            return Err(binding_refused("probe_delete", "unbound_disabled"));
        }
        let (_, tls) = ramflux_transport::TcpTlsGatewayClient::connect(
            wildcard_bind_for(config.gateway_address),
            config.gateway_address,
            &config.server_name,
            &config.ca_certificate,
            config.timeout,
        )
        .await?;
        Self::probe_anchor_deleted_over(config, tls.into_tls_stream(), account_anchor).await
    }

    pub(crate) async fn execute_self_revoke_branch(
        config: &CustodyNetworkConfig,
        record: &Envelope<DeviceSet>,
        device_ref: &DeviceRef,
        branch_signing: &ramflux_crypto::DeviceBranch,
    ) -> Result<(), SdkError> {
        if config.binding_mode == BindingMode::NoChannelBinding && !config.allow_no_channel_binding
        {
            return Err(binding_refused("self_revoke", "unbound_disabled"));
        }
        let (_, tls) = ramflux_transport::TcpTlsGatewayClient::connect(
            wildcard_bind_for(config.gateway_address),
            config.gateway_address,
            &config.server_name,
            &config.ca_certificate,
            config.timeout,
        )
        .await?;
        let opened = Self::open_stream(config, tls.into_tls_stream()).await?;
        let mut stream = opened.stream;
        let action = CustodyProofAction::SelfRevokeBranch;
        let proof = match challenge_and_sign_proof(
            &mut stream,
            config,
            device_ref,
            &action,
            record,
            branch_signing,
        )
        .await
        {
            Ok(proof) => proof,
            Err(error) if error.custody_refusal() == Some(CustodyRefusal::AccountDeleted) => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        match exchange(
            &mut stream,
            &CustodyClientFrame::Prove { action, proof: Box::new(proof) },
            config.timeout,
        )
        .await
        {
            Ok(CustodyServerFrame::BranchSelfRevoked { device_ref: revoked })
                if &revoked == device_ref =>
            {
                Ok(())
            }
            Ok(_) => Err(invalid()),
            Err(error) if error.custody_refusal() == Some(CustodyRefusal::AccountDeleted) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

async fn challenge_and_sign_proof(
    stream: &mut GatewayTcpTlsStream,
    config: &CustodyNetworkConfig,
    device_ref: &DeviceRef,
    action: &CustodyProofAction,
    record: &Envelope<DeviceSet>,
    branch_signing: &ramflux_crypto::DeviceBranch,
) -> Result<ramflux_protocol::custody::Envelope<BranchProofV3>, SdkError> {
    use ramflux_transport::GatewaySessionFrameSink as _;
    let response = exchange(
        stream,
        &CustodyClientFrame::Challenge { device_ref: device_ref.clone(), action: action.clone() },
        config.timeout,
    )
    .await?;
    let CustodyServerFrame::Challenge { challenge } = response else {
        return Err(invalid());
    };
    if challenge.binding_mode != config.binding_mode
        || challenge.audience != config.audience
        || challenge.action_hash != ramflux_protocol::custody::custody_action_hash(action)?
    {
        return Err(binding_refused("challenge", "challenge_scope"));
    }
    let nonce: [u8; 32] = ramflux_protocol::decode_base64url(&challenge.challenge_nonce)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    let material = stream.custody_exporter(&nonce)?;
    if record.body.account_anchor != device_ref.account_anchor {
        return Err(binding_refused("prove", "account_anchor"));
    }
    let certificate = record
        .body
        .devices
        .iter()
        .find(|device| {
            device.device_id == device_ref.device_id
                && device.device_epoch == device_ref.device_epoch
        })
        .and_then(|device| device.branch_certificate.as_ref())
        .ok_or_else(invalid)?;
    if certificate.body.branch_signing_public_key != branch_signing.hybrid_public_key()? {
        return Err(binding_refused("prove", "branch_key"));
    }
    let issued = now()?;
    let proof = sign_branch_proof_v3(
        branch_signing,
        BranchProofV3 {
            schema: ramflux_protocol::domain::BRANCH_PROOF_V3.into(),
            version: 3,
            device_ref: device_ref.clone(),
            certificate_hash: object_hash(certificate)?,
            record_hash: object_hash(record)?,
            proof_id: random()?,
            challenge_nonce: challenge.challenge_nonce,
            action_hash: challenge.action_hash,
            audience: challenge.audience,
            binding_mode: config.binding_mode,
            transport_binding: branch_exporter_hash(&material),
            issued_at: issued,
            expires_at: challenge.expires_at.min(issued.saturating_add(300)),
        },
    )?;
    Ok(proof)
}
