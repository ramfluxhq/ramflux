// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Production attachment plane: every owner, registration, read and retirement call is one
//! frame on the account's authenticated gateway session. The gateway names the requester from
//! that session and forwards to the home relay over its mesh identity. The plane holds a
//! handle, never a session, so a worker thread opens a fresh capability per call and a
//! reconnect is picked up on the next call.

use std::time::Duration;

use ramflux_protocol::attachment_wire::{AttachmentCall, AttachmentFrame, WireBytes};
use tokio::runtime::Handle;

use super::connection_manager::{ConnectionHandle, NetworkingState, SessionClient};
use crate::SdkError;
use crate::attachment_send::{
    CODE_AUTHORITY_UNAVAILABLE, OwnerCall, Plane, ReadCall, Refusal, RegisterCall, RetireCall,
    UploadQuery,
};

const CALL_BUDGET: Duration = Duration::from_secs(15);
const PROBE_HEAD_BUDGET: Duration = Duration::from_millis(1_500);

/// Captures enable's admitted session with the command deadline for the Authority call.
pub(crate) async fn authority(
    account: &mut super::state::LocalBusAccountState,
) -> Result<Vec<u8>, SdkError> {
    let mut session = account.live_session_client()?;
    let reply = session
        .attachment_call(AttachmentFrame {
            request_id: request_id()?,
            call: AttachmentCall::Authority,
        })
        .await?;
    match reply.code {
        None => Ok(reply.body.0),
        Some(code) => Err(crate::attachment_send::refusal_for(&code).into()),
    }
}

pub(crate) struct GatewayPlane {
    handle: ConnectionHandle,
    runtime: Handle,
}

impl GatewayPlane {
    /// Captures the current connection and the runtime that blocking workers will drive.
    pub(crate) fn new(handle: ConnectionHandle, runtime: Handle) -> Self {
        Self { handle, runtime }
    }

    fn session_with_budget(&self, budget: Duration) -> Result<SessionClient, SdkError> {
        let snapshot = self.handle.snapshot();
        if snapshot.state != NetworkingState::Live {
            return Err(self.handle.pending());
        }
        let metadata = self.handle.metadata().ok_or(SdkError::GatewaySessionNotEstablished)?;
        if metadata.generation != snapshot.generation {
            return Err(self.handle.pending());
        }
        Ok(SessionClient::new(self.handle.clone(), metadata, tokio::time::Instant::now() + budget))
    }

    /// Runs one call and returns the reply body, or the stable code the relay answered with.
    fn call(&self, call: AttachmentCall) -> Result<Vec<u8>, Refusal> {
        self.call_with_budget(call, CALL_BUDGET)
    }

    fn call_with_budget(&self, call: AttachmentCall, budget: Duration) -> Result<Vec<u8>, Refusal> {
        let request_id = request_id()?;
        let mut session = self.session_with_budget(budget).map_err(|error| {
            tracing::warn!(%error, "attachment plane has no live gateway session");
            Refusal::new(CODE_AUTHORITY_UNAVAILABLE)
        })?;
        let reply = self
            .runtime
            .block_on(session.attachment_call(AttachmentFrame { request_id, call }))
            .map_err(|error| {
                tracing::warn!(%error, "attachment call over the gateway session failed");
                Refusal::new(CODE_AUTHORITY_UNAVAILABLE)
            })?;
        match reply.code {
            None => Ok(reply.body.0),
            Some(code) => Err(crate::attachment_send::refusal_for(&code)),
        }
    }

    fn build_read_call(call: &ReadCall<'_>) -> Result<AttachmentCall, Refusal> {
        let reader_proof = call
            .reader
            .as_ref()
            .map(|reader| {
                let operation = ramflux_protocol::large_attachment::ReaderOperation {
                    capability: call.capability,
                    object_id: call.object_id,
                    manifest_hash: call.manifest_hash,
                    right: call.operation.right(),
                    index: call.index,
                    offset: call.offset,
                    length: call.length,
                };
                let now = crate::attachment_send::unix_now()
                    .map_err(|_| Refusal::new(crate::attachment_send::CODE_LAYOUT_INVALID))?;
                let signed = crate::attachment_renewal::sign_opaque_reader(
                    reader.key,
                    &operation,
                    reader.expires_at,
                    now,
                )
                .map_err(|_| Refusal::new(crate::attachment_send::CODE_LAYOUT_INVALID))?;
                Ok::<_, Refusal>(ramflux_protocol::attachment_wire::AttachmentReaderProof {
                    proof: signed
                        .proof
                        .canonical_bytes()
                        .map_err(|_| Refusal::new(crate::attachment_send::CODE_LAYOUT_INVALID))?
                        .into(),
                    signature: signed.signature.to_vec().into(),
                })
            })
            .transpose()?;
        Ok(AttachmentCall::Read {
            operation: call.operation,
            reader_proof,
            capability: WireBytes(call.capability.to_vec()),
            object_id: WireBytes(call.object_id.to_vec()),
            manifest_hash: WireBytes(call.manifest_hash.to_vec()),
            index: call.index,
            offset: call.offset,
            length: call.length,
        })
    }
}

fn request_id() -> Result<String, Refusal> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Refusal::new(CODE_AUTHORITY_UNAVAILABLE))?;
    Ok(ramflux_protocol::encode_base64url(bytes))
}

impl Plane for GatewayPlane {
    fn upload_status(
        &self,
        query: &UploadQuery,
    ) -> Result<ramflux_protocol::attachment_wire::AttachmentUploadStatus, Refusal> {
        let bytes = self.call(AttachmentCall::UploadStatus {
            upload_id: WireBytes(query.upload_id.to_vec()),
            object_id: WireBytes(query.object_id.to_vec()),
            manifest_hash: WireBytes(query.manifest_hash.to_vec()),
            payload_generation: query.payload_generation,
            index: query.index,
        })?;
        ramflux_protocol::parse_i_json(&bytes)
            .map_err(|_| Refusal::new(crate::attachment_send::CODE_LAYOUT_INVALID))
    }

    fn authority(&self) -> Result<Vec<u8>, Refusal> {
        self.call(AttachmentCall::Authority)
    }

    fn reader_authority(&self, capability: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.call(AttachmentCall::ReaderAuthority { capability: WireBytes(capability.to_vec()) })
    }

    fn owner(&self, call: &OwnerCall<'_>) -> Result<Vec<u8>, Refusal> {
        self.call(AttachmentCall::Owner {
            operation: WireBytes(call.operation.to_vec()),
            body: WireBytes(call.body.to_vec()),
            proof: WireBytes(call.proof.to_vec()),
            signature: WireBytes(call.signature.to_vec()),
        })
    }

    fn register(&self, call: &RegisterCall<'_>) -> Result<Vec<u8>, Refusal> {
        self.call(AttachmentCall::Register {
            upload_id: WireBytes(call.upload_id.to_vec()),
            manifest: WireBytes(call.manifest.to_vec()),
            grant: WireBytes(call.grant.to_vec()),
        })
    }

    fn read(&self, call: &ReadCall<'_>) -> Result<Vec<u8>, Refusal> {
        self.call(Self::build_read_call(call)?)
    }

    fn probe_head(&self, call: &ReadCall<'_>) -> Result<Vec<u8>, Refusal> {
        self.call_with_budget(Self::build_read_call(call)?, PROBE_HEAD_BUDGET)
    }

    fn retire(&self, call: &RetireCall<'_>) -> Result<Vec<u8>, Refusal> {
        self.call(AttachmentCall::Retire {
            retirement: WireBytes(call.retirement.to_vec()),
            signature: WireBytes(call.signature.to_vec()),
        })
    }
}
