// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Eight-KiB notification control ingress and response lifetime admission.

use super::{
    MeshQuicAcceptedBiStream, MeshQuicAcceptedRequest, MeshQuicConnection, MeshQuicServer,
    TransportError, raw_attachment_body,
};
use std::{
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

pub(crate) struct ControlRequest {
    pub(crate) deadline: Instant,
    _admission: tokio::sync::OwnedSemaphorePermit,
}

fn deadline_error() -> TransportError {
    TransportError::Quic("notification control deadline exceeded".into())
}

pub(crate) fn admit() -> Result<ControlRequest, TransportError> {
    static ADMISSION: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let admission = Arc::clone(ADMISSION.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(64))))
        .try_acquire_owned()
        .map_err(|_| TransportError::BackpressureRejected { capacity: 64, in_flight: 64 })?;
    Ok(ControlRequest { deadline, _admission: admission })
}

const AUTHORITY_CONTROL_MAX_BODY_BYTES: usize = 8192;
const ACCOUNT_DELETE_CONTROL_MAX_BODY_BYTES: usize = 64 * 1024;
const NOTIFY_CONTROL_MAX_BODY_BYTES: usize = 256 * 1024;
const CONTROL_FRAME_OVERHEAD_BYTES: usize = 4096;

impl MeshQuicServer {
    /// Accept a stream on a connection dedicated to notification controls.
    /// # Errors
    /// Refuses transport, admission, original byte-cap and five-second read failures.
    pub async fn accept_control_request_on_connection(
        connection: &MeshQuicConnection,
    ) -> Result<MeshQuicAcceptedRequest, TransportError> {
        let stream = Self::accept_bi_on_connection(connection).await?;
        Self::read_control_request_from_bi(stream).await
    }

    /// Decode notification controls before the generic mesh decoder can allocate a large frame.
    /// Internal authority RPCs (`/internal/...`, except `/internal/notify/account-delete` at
    /// 64 KiB) enforce an 8-KiB original-body cap; Born-PQ push-route and wake notification
    /// controls allow up to 256 KiB.
    /// The 64-process admission is retained through the actual response, including cancellation.
    /// # Errors
    /// Refuses oversized or non-I-JSON original bodies, capacity and the absolute deadline.
    pub async fn read_control_request_from_bi(
        stream: MeshQuicAcceptedBiStream,
    ) -> Result<MeshQuicAcceptedRequest, TransportError> {
        let control = admit()?;
        let deadline = control.deadline;
        let MeshQuicAcceptedBiStream { send, mut recv, .. } = stream;
        let frame = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            crate::quic_gateway::read_quic_raw_frame_limited(
                &mut recv,
                NOTIFY_CONTROL_MAX_BODY_BYTES + CONTROL_FRAME_OVERHEAD_BYTES,
            ),
        )
        .await
        .map_err(|_| deadline_error())??;
        let request: crate::GatewayQuicRequest = ramflux_protocol::parse_i_json(&frame)?;
        let body_cap = if request.path == "/internal/notify/account-delete" {
            ACCOUNT_DELETE_CONTROL_MAX_BODY_BYTES
        } else if request.path.starts_with("/internal/") || super::authority_path(&request.path) {
            AUTHORITY_CONTROL_MAX_BODY_BYTES
        } else {
            NOTIFY_CONTROL_MAX_BODY_BYTES
        };
        let raw_body = raw_attachment_body(&frame, body_cap)?;
        Ok(MeshQuicAcceptedRequest {
            request,
            raw_body: Some(raw_body),
            send,
            recv,
            control: Some(control),
        })
    }
}
