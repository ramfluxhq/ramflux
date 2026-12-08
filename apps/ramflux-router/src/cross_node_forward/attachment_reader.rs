// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Reader hops reuse the router's configured TLS identity and bounded HTTP client.

use super::Client;
use ramflux_node_core::{
    ATTACHMENT_MESH_PATH, ATTACHMENT_READER_FORWARD_PATH, ATTACHMENT_READER_REPLY_MAX,
    ATTACHMENT_READER_REQUEST_MAX, AttachmentMeshReply, AttachmentMeshRequest,
    AttachmentReaderEnvelope, NodeCoreError,
};
use ramflux_transport::RawMeshPost;

impl Client {
    pub(crate) fn attachment_reader(
        &self,
        envelope: AttachmentReaderEnvelope,
        local_source: bool,
    ) -> Result<AttachmentMeshReply, NodeCoreError> {
        let deadline = ramflux_node_core::migration_hop_deadline(
            envelope.budget_ms,
            std::time::Instant::now(),
        )?;
        let (endpoint, path, server_name, body) = if local_source {
            let endpoint = self.relay_attachment_endpoint.as_deref().ok_or_else(failure)?;
            let body =
                serde_json::to_vec(&AttachmentMeshRequest { requester: None, call: envelope.call })
                    .map_err(|_| failure())?;
            (endpoint, ATTACHMENT_MESH_PATH, "ramflux-relay", body)
        } else {
            let body = serde_json::to_vec(&AttachmentReaderEnvelope {
                budget_ms: ramflux_node_core::migration_hop_budget(deadline)?,
                call: envelope.call,
            })
            .map_err(|_| failure())?;
            (self.endpoint.as_str(), ATTACHMENT_READER_FORWARD_PATH, "ramflux-federation", body)
        };
        if body.len() > ATTACHMENT_READER_REQUEST_MAX {
            return Err(failure());
        }
        let response = self
            .http
            .post_raw(&RawMeshPost {
                endpoint,
                path,
                tls: &self.tls,
                server_name,
                headers: &[],
                body: &body,
                max_response_bytes: ATTACHMENT_READER_REPLY_MAX,
                deadline,
            })
            .map_err(|_| failure())?;
        if response.status != 200 {
            return Err(failure());
        }
        ramflux_node_core::migration_hop_budget(deadline)?;
        ramflux_protocol::parse_i_json(&response.body).map_err(|_| failure())
    }
}

fn failure() -> NodeCoreError {
    NodeCoreError::ItestHttp("native reader unavailable".into())
}
