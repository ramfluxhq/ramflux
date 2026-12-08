// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded opaque reader hops over the existing admitted federation transport.

use crate::AttachmentCall;
use ramflux_protocol::large_attachment::{
    AttachmentAudience, AttachmentRegistrationReceipt, FormatError, ReaderOperation,
};
use serde::{Deserialize, Serialize};

pub const ATTACHMENT_READER_CAPABILITY: &str = "attachment-read.v1";
pub const ATTACHMENT_READER_HOME_PATH: &str = "/r4/attachments/reader/home";
pub const ATTACHMENT_READER_FORWARD_PATH: &str = "/r4/attachments/reader/forward";
pub const ATTACHMENT_READER_PEER_PATH: &str = "/r4/attachments/reader/peer";
pub const ATTACHMENT_READER_SOURCE_PATH: &str = "/r4/attachments/reader/source";
pub const ATTACHMENT_READER_REQUEST_MAX: usize = 16 << 10;
pub const ATTACHMENT_READER_REPLY_MAX: usize = 1 << 20;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentReaderEnvelope {
    pub budget_ms: u64,
    pub call: AttachmentCall,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentReaderPeerEnvelope {
    pub sender_node: String,
    pub budget_ms: u64,
    pub call: AttachmentCall,
}

/// Derives routing from the signed uploader home; no URL or requester identity is accepted.
/// # Errors
/// Refuses device grants, owner calls, malformed capabilities/proofs and out-of-bounds reads.
pub fn attachment_reader_source(call: &AttachmentCall) -> Result<String, FormatError> {
    let capability = match call {
        AttachmentCall::ReaderAuthority { capability } => &capability.0,
        AttachmentCall::Read {
            operation,
            capability,
            object_id,
            manifest_hash,
            index,
            offset,
            length,
            reader_proof,
        } => {
            let proof = reader_proof.as_ref().ok_or(FormatError("opaque reader proof required"))?;
            if proof.proof.0.len() != 152 || proof.signature.0.len() != 64 {
                return Err(FormatError("opaque reader proof length"));
            }
            let object =
                object_id.0.as_slice().try_into().map_err(|_| FormatError("reader object"))?;
            let manifest = manifest_hash
                .0
                .as_slice()
                .try_into()
                .map_err(|_| FormatError("reader manifest"))?;
            ReaderOperation {
                capability: &capability.0,
                object_id: object,
                manifest_hash: manifest,
                right: operation.right(),
                index: *index,
                offset: *offset,
                length: *length,
            }
            .hash()?;
            &capability.0
        }
        _ => return Err(FormatError("opaque reader call required")),
    };
    let grant = AttachmentRegistrationReceipt::signed_grant(capability)?;
    if !matches!(grant.grant().audience, AttachmentAudience::OpaqueKey(_)) {
        return Err(FormatError("opaque audience required"));
    }
    Ok(grant.grant().owner.home_node_id.clone())
}
