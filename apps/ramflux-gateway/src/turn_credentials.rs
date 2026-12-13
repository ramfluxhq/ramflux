// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated TURN credential dispatch.
//!
//! The client signs an empty body. This session names the account from its root
//! commitment and forwards that attestation to signaling. Credential bytes are
//! not logged.

use ramflux_node_core::GatewayServerFrame;
use ramflux_protocol::{
    TURN_CREDENTIAL_PATH, TurnCredentialFrame, TurnCredentialRefusal, TurnCredentialRequest,
    TurnCredentialResponse, TurnCredentials, TurnRelayRequest,
};

use crate::{GatewayQuicContext, GatewaySendHandle, GatewaySessionRuntime};

const ENDPOINT_ENV: &str = "RAMFLUX_SIGNALING_TURN_CONTROL_ENDPOINT";
const BODY_MAX: usize = 4096;

pub(crate) async fn handle(
    send: &GatewaySendHandle,
    context: &GatewayQuicContext,
    runtime: &GatewaySessionRuntime,
    request: &TurnCredentialFrame,
) -> anyhow::Result<()> {
    let response = issue(context, runtime, request).await;
    let frame = GatewayServerFrame::TurnCredentials { response: Box::new(response) };
    let mut send = send.lock().await;
    ramflux_transport::write_gateway_session_json(&mut **send, &frame).await?;
    Ok(())
}

async fn issue(
    context: &GatewayQuicContext,
    runtime: &GatewaySessionRuntime,
    request: &TurnCredentialFrame,
) -> TurnCredentialResponse {
    if let Err(error) = crate::session::validate_gateway_session_signed_request_async(
        context,
        runtime,
        &request.signed_request,
        "POST",
        TURN_CREDENTIAL_PATH,
        &request.body,
    )
    .await
    {
        tracing::debug!(%error, "TURN credential signature refused");
        return refused(TurnCredentialRefusal::AuthorityRefused);
    }
    let account = runtime.source_identity.root_commitment();
    if !account_commitment(account) {
        tracing::debug!("TURN credential session account refused");
        return refused(TurnCredentialRefusal::AuthorityRefused);
    }
    let Ok(endpoint) = ramflux_node_core::environment::var(ENDPOINT_ENV) else {
        tracing::debug!("TURN credential control endpoint is unset");
        return refused(TurnCredentialRefusal::Unavailable);
    };
    let relay = TurnRelayRequest {
        authenticated_account: account.to_owned(),
        request: TurnCredentialRequest {},
    };
    let tls = context.peers.tls().clone();
    match tokio::task::spawn_blocking(move || forward(&endpoint, &tls, &relay)).await {
        Ok(Ok(credentials)) => TurnCredentialResponse::Issued { credentials },
        Ok(Err(reason)) => refused(reason),
        Err(_) => {
            tracing::debug!("TURN credential forward task failed");
            refused(TurnCredentialRefusal::Unavailable)
        }
    }
}

fn refused(reason: TurnCredentialRefusal) -> TurnCredentialResponse {
    TurnCredentialResponse::Refused { reason }
}

fn account_commitment(account: &str) -> bool {
    account.len() == 43
        && ramflux_protocol::decode_base64url(account).is_ok_and(|bytes| bytes.len() == 32)
}

fn forward(
    endpoint: &str,
    tls: &ramflux_transport::MeshTlsConfig,
    relay: &TurnRelayRequest,
) -> Result<TurnCredentials, TurnCredentialRefusal> {
    let (status, body) = ramflux_transport::mesh_http_post_status_body(
        endpoint,
        TURN_CREDENTIAL_PATH,
        tls,
        "ramflux-signaling",
        relay,
    )
    .map_err(|_| TurnCredentialRefusal::Unavailable)?;
    match status {
        200 => decode_credentials(&body).map_err(|()| TurnCredentialRefusal::Unavailable),
        429 => Err(TurnCredentialRefusal::RateLimited),
        403 => Err(TurnCredentialRefusal::AuthorityRefused),
        _ => Err(TurnCredentialRefusal::Unavailable),
    }
}

fn decode_credentials(body: &[u8]) -> Result<TurnCredentials, ()> {
    if body.is_empty() || body.len() > BODY_MAX {
        return Err(());
    }
    ramflux_protocol::parse_i_json(body).map_err(|_| ())
}
