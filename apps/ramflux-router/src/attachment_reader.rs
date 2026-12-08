// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Opaque reader routing; owner/device operations stay on their existing gateway surface.

use crate::handlers::MeshResponse;
use ramflux_node_core::{
    ATTACHMENT_READER_HOME_PATH, ATTACHMENT_READER_REQUEST_MAX, ATTACHMENT_READER_SOURCE_PATH,
    AttachmentMeshReply, AttachmentReaderEnvelope, MeshPeerIdentity,
};

pub(crate) fn route(
    request: &ramflux_transport::MeshHttpRequest,
    router: &crate::router_runtime::RouterHandle,
    peer: &MeshPeerIdentity,
) -> anyhow::Result<Option<MeshResponse>> {
    let source = match request.path.as_str() {
        ATTACHMENT_READER_HOME_PATH => false,
        ATTACHMENT_READER_SOURCE_PATH => true,
        _ => return Ok(None),
    };
    let role = if source { "ramflux-federation" } else { "ramflux-gateway" };
    if request.method != "POST" || peer.node_id != router.node_id() || peer.service_id != role {
        return Ok(Some(MeshResponse::text("403 Forbidden", "reader route requires a local peer")));
    }
    let reply = if request.body.len() > ATTACHMENT_READER_REQUEST_MAX {
        refused("layout_invalid")
    } else {
        match ramflux_protocol::parse_i_json::<AttachmentReaderEnvelope>(&request.body) {
            Ok(envelope) => {
                let target = ramflux_node_core::attachment_reader_source(&envelope.call);
                match target {
                    Ok(target) if !source || target == router.node_id() => {
                        let local = target == router.node_id();
                        router
                            .forward_attachment_reader(envelope, local)
                            .unwrap_or_else(|_| refused("authority_unavailable"))
                    }
                    _ => refused("layout_invalid"),
                }
            }
            Err(_) => refused("layout_invalid"),
        }
    };
    Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&reply)?)))
}

fn refused(code: &str) -> AttachmentMeshReply {
    AttachmentMeshReply {
        code: Some(code.to_owned()),
        body: ramflux_node_core::WireBytes::default(),
    }
}
