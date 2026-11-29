// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Native reader hops share admitted-peer pins, authority history and bounded forwarding.

use ramflux_node_core::{
    ATTACHMENT_READER_CAPABILITY, ATTACHMENT_READER_PEER_PATH, ATTACHMENT_READER_REPLY_MAX,
    ATTACHMENT_READER_REQUEST_MAX, ATTACHMENT_READER_SOURCE_PATH, AttachmentCall,
    AttachmentMeshReply, AttachmentReaderEnvelope, AttachmentReaderPeerEnvelope,
    FederationRedbStore, WireBytes,
};
use ramflux_protocol::large_attachment::AttachmentRegistrationReceipt;
use std::time::Instant;

pub(crate) struct Context<'a> {
    pub state: &'a crate::SharedFederationTrustState,
    pub store: &'a FederationRedbStore,
    pub router: &'a crate::RouterMeshClient,
    pub discovery: &'a crate::FederationDiscoverySurface,
}

pub(crate) fn serve(
    stream: &mut ramflux_transport::MeshTlsServerStream,
    context: &Context<'_>,
    peer_uri: Option<&str>,
    path: &str,
    body: &[u8],
    received: Instant,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let guard = std::cell::RefCell::new(None);
    let bound = |deadline| match ramflux_transport::mesh_request_deadline(stream, deadline) {
        Ok(held) => {
            *guard.borrow_mut() = Some(held);
            true
        }
        Err(_) => false,
    };
    let reply = if path == ramflux_node_core::ATTACHMENT_READER_FORWARD_PATH {
        forward(context, peer_uri, body, received, &bound)
    } else {
        peer(context, peer_uri, body, received, &bound)
    };
    ramflux_transport::write_mesh_json_response(stream, "200 OK", &reply).map_err(|error| {
        ramflux_node_core::NodeCoreError::ItestHttp(format!("native reader response: {error}"))
    })
}

pub(crate) fn forward(
    context: &Context<'_>,
    peer_uri: Option<&str>,
    body: &[u8],
    received: Instant,
    bound: &dyn Fn(Instant) -> bool,
) -> AttachmentMeshReply {
    let Some(peer) = peer_uri.and_then(|uri| ramflux_node_core::parse_mesh_spiffe_uri(uri).ok())
    else {
        return refused("authority_unavailable");
    };
    if peer.service_id != "ramflux-router" || peer.node_id != context.discovery.node_id {
        return refused("authority_unavailable");
    }
    forward_checked(context, body, received, bound)
        .unwrap_or_else(|failure| refused(failure.code()))
}

fn forward_checked(
    context: &Context<'_>,
    body: &[u8],
    received: Instant,
    bound: &dyn Fn(Instant) -> bool,
) -> Result<AttachmentMeshReply, Failure> {
    check(body.len() <= ATTACHMENT_READER_REQUEST_MAX)?;
    let request: AttachmentReaderEnvelope = ramflux_protocol::parse_i_json(body)?;
    let deadline = ramflux_node_core::migration_hop_deadline(request.budget_ms, received)?;
    check(bound(deadline) && advertised(context))?;
    let source = ramflux_node_core::attachment_reader_source(&request.call)?;
    let now = crate::now_unix_seconds()?;
    let state = context.state.snapshot()?;
    crate::node_directory::sanction::check_peer(
        &source,
        state.pinned_node_public_key(&source).as_deref(),
        "reader",
    )?;
    let pin = context
        .state
        .attachment_authority()
        .reader_answer(context.store, &state, &source, now)
        .into_pin()
        .map_err(|_| Failure::Unavailable)?;
    let capability = match &request.call {
        AttachmentCall::ReaderAuthority { capability }
        | AttachmentCall::Read { capability, .. } => &capability.0,
        _ => return Err(Failure::Invalid),
    };
    let (authority, generation) = AttachmentRegistrationReceipt::peek_source(capability)?;
    check(generation == pin.generation)?;
    let verify_at = if matches!(request.call, AttachmentCall::ReaderAuthority { .. }) {
        AttachmentRegistrationReceipt::signed_grant(capability)?.grant().issued_at
    } else {
        now
    };
    AttachmentRegistrationReceipt::decode_capability(
        capability, &authority, generation, &pin.key, verify_at,
    )?;
    if matches!(request.call, AttachmentCall::ReaderAuthority { .. }) {
        let answer = ramflux_node_core::AttachmentAuthorityReply {
            source: authority,
            generation,
            signing_public_key: ramflux_protocol::encode_base64url(pin.key),
            home_node_id: source,
        };
        return Ok(AttachmentMeshReply {
            code: None,
            body: WireBytes(serde_json::to_vec(&answer)?),
        });
    }
    drop(state);
    let bytes = serde_json::to_vec(&AttachmentReaderPeerEnvelope {
        sender_node: context.discovery.node_id.clone(),
        budget_ms: ramflux_node_core::migration_hop_budget(deadline)?,
        call: request.call,
    })?;
    check(bytes.len() <= ATTACHMENT_READER_REQUEST_MAX)?;
    let reply = crate::attachment_renewal::peer_post(
        context.state,
        &context.router.tls,
        crate::attachment_renewal::ForwardRequest {
            node: &source,
            path: ATTACHMENT_READER_PEER_PATH,
            body: bytes,
            deadline,
            limits: crate::attachment_renewal::ForwardLimits {
                reply_bytes: ATTACHMENT_READER_REPLY_MAX,
                capability: ATTACHMENT_READER_CAPABILITY,
            },
        },
    )
    .map_err(|_| Failure::Unavailable)?;
    ramflux_node_core::migration_hop_budget(deadline)?;
    Ok(ramflux_protocol::parse_i_json(&reply)?)
}

pub(crate) fn peer(
    context: &Context<'_>,
    peer_uri: Option<&str>,
    body: &[u8],
    received: Instant,
    bound: &dyn Fn(Instant) -> bool,
) -> AttachmentMeshReply {
    peer_checked(context, peer_uri, body, received, bound)
        .unwrap_or_else(|failure| refused(failure.code()))
}

fn peer_checked(
    context: &Context<'_>,
    peer_uri: Option<&str>,
    body: &[u8],
    received: Instant,
    bound: &dyn Fn(Instant) -> bool,
) -> Result<AttachmentMeshReply, Failure> {
    check(body.len() <= ATTACHMENT_READER_REQUEST_MAX && advertised(context))?;
    let identity =
        ramflux_node_core::parse_mesh_spiffe_uri(peer_uri.ok_or_else(|| Failure::Unavailable)?)?;
    check(identity.service_id == "ramflux-federation")?;
    let request: AttachmentReaderPeerEnvelope = ramflux_protocol::parse_i_json(body)?;
    check(request.sender_node == identity.node_id)?;
    let deadline = ramflux_node_core::migration_hop_deadline(request.budget_ms, received)?;
    check(bound(deadline))?;
    let state = context.state.snapshot()?;
    check(
        state.can_deliver_to(&identity.node_id, crate::now_unix_seconds()?)
            && state
                .negotiated_capabilities(&identity.node_id)
                .is_some_and(|caps| caps.contains(ATTACHMENT_READER_CAPABILITY)),
    )?;
    crate::node_directory::sanction::check_peer(
        &identity.node_id,
        state.pinned_node_public_key(&identity.node_id).as_deref(),
        "reader",
    )?;
    check(
        matches!(request.call, AttachmentCall::Read { .. })
            && ramflux_node_core::attachment_reader_source(&request.call)?
                == context.discovery.node_id,
    )?;
    drop(state);
    let body = serde_json::to_vec(&AttachmentReaderEnvelope {
        budget_ms: ramflux_node_core::migration_hop_budget(deadline)?,
        call: request.call,
    })?;
    let reply = crate::attachment_renewal::router_post(
        context.router,
        ATTACHMENT_READER_SOURCE_PATH,
        body,
        deadline,
        ATTACHMENT_READER_REPLY_MAX,
    )
    .map_err(|_| Failure::Unavailable)?;
    ramflux_node_core::migration_hop_budget(deadline)?;
    Ok(ramflux_protocol::parse_i_json(&reply)?)
}

fn advertised(context: &Context<'_>) -> bool {
    context.discovery.attachment_authority.is_some()
        && context.discovery.node_capabilities.iter().any(|cap| cap == ATTACHMENT_READER_CAPABILITY)
}
fn refused(code: &str) -> AttachmentMeshReply {
    AttachmentMeshReply { code: Some(code.to_owned()), body: WireBytes::default() }
}

#[derive(Clone, Copy)]
enum Failure {
    Invalid,
    Unavailable,
}
impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::Invalid => "layout_invalid",
            Self::Unavailable => "authority_unavailable",
        }
    }
}
fn check(allowed: bool) -> Result<(), Failure> {
    if allowed { Ok(()) } else { Err(Failure::Unavailable) }
}
impl From<ramflux_node_core::NodeCoreError> for Failure {
    fn from(_: ramflux_node_core::NodeCoreError) -> Self {
        Self::Unavailable
    }
}
impl From<ramflux_protocol::ProtocolError> for Failure {
    fn from(_: ramflux_protocol::ProtocolError) -> Self {
        Self::Invalid
    }
}
impl From<serde_json::Error> for Failure {
    fn from(_: serde_json::Error) -> Self {
        Self::Invalid
    }
}
impl From<ramflux_protocol::large_attachment::FormatError> for Failure {
    fn from(_: ramflux_protocol::large_attachment::FormatError) -> Self {
        Self::Invalid
    }
}
