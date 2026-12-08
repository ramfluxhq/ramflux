// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Metadata-only group transport diagnostics before bus normalization.

use crate::SdkError;
use ramflux_transport::TransportError;

use std::cell::Cell;
use std::future::Future;
use tokio::time::Instant;

struct Context {
    operation: String,
    deadline: Option<Instant>,
    logged: Cell<bool>,
}

tokio::task_local! { static CONTEXT: Context; }

pub(crate) async fn scope<T>(
    operation: &str,
    deadline: Option<Instant>,
    work: impl Future<Output = T>,
) -> T {
    CONTEXT
        .scope(
            Context { operation: operation.to_owned(), deadline, logged: Cell::new(false) },
            work,
        )
        .await
}

pub(crate) fn active() -> bool {
    CONTEXT.try_with(|_| ()).is_ok()
}

pub(crate) fn phase<T>(
    operation: &str,
    phase: &str,
    attempt: u8,
    work: impl Future<Output = Result<T, SdkError>>,
) -> impl Future<Output = Result<T, SdkError>> {
    let work = Box::pin(work);
    async move {
        let _ = CONTEXT.try_with(|context| context.logged.set(false));
        let started = std::time::Instant::now();
        let result = work.await;
        if let Err(error) = &result
            && !CONTEXT.try_with(|context| context.logged.get()).unwrap_or(false)
        {
            trace(operation, phase, started, attempt, None, error);
        }
        result
    }
}

pub(crate) fn before_normalization(operation: &str, started: std::time::Instant, error: &SdkError) {
    if !CONTEXT.try_with(|context| context.logged.get()).unwrap_or(false) {
        trace(operation, "dispatch", started, 1, None, error);
    }
}

pub(crate) fn trace(
    operation: &str,
    phase: &str,
    started: std::time::Instant,
    attempt: u8,
    remaining_ms: Option<u64>,
    error: &SdkError,
) {
    let (cause, http_status) = match error {
        SdkError::Transport(TransportError::HttpClient(error)) => {
            ("http_client", error.status().map(|status| status.as_u16()))
        }
        SdkError::Transport(TransportError::HttpStatus { status, .. }) => {
            ("http_status", Some(*status))
        }
        SdkError::Transport(TransportError::Tls(_)) => ("tls", None),
        SdkError::Transport(TransportError::Quic(_)) => ("quic", None),
        SdkError::Transport(TransportError::Protocol(_)) => ("protocol", None),
        SdkError::Transport(TransportError::Codec(_)) => ("codec", None),
        SdkError::GatewaySessionRejected(_) => ("gateway_session_rejected", None),
        SdkError::GatewaySessionNotEstablished => ("gateway_session_not_established", None),
        SdkError::Transport(TransportError::Io(error)) => {
            let cause = match error.kind() {
                std::io::ErrorKind::ConnectionReset => "connection_reset",
                std::io::ErrorKind::ConnectionRefused => "connection_refused",
                std::io::ErrorKind::TimedOut => "io_timeout",
                std::io::ErrorKind::UnexpectedEof => "unexpected_eof",
                _ => "io",
            };
            (cause, None)
        }
        SdkError::Transport(_) => ("transport", None),
        SdkError::NodeTimeout { .. } => ("node_timeout", None),
        SdkError::NodeUnreachable { .. } => ("node_unreachable", None),
        SdkError::Mls { code: "host_unreachable", .. } => ("group_timeout", None),
        _ => return,
    };
    let operation = CONTEXT
        .try_with(|context| {
            context.logged.set(true);
            context.operation.clone()
        })
        .unwrap_or_else(|_| operation.to_owned());
    let remaining_ms = CONTEXT
        .try_with(|context| {
            context.deadline.map(|deadline| {
                u64::try_from(deadline.saturating_duration_since(Instant::now()).as_millis())
                    .unwrap_or(u64::MAX)
            })
        })
        .ok()
        .flatten()
        .or(remaining_ms);
    tracing::debug!(
        operation,
        phase,
        elapsed_ms = started.elapsed().as_millis(),
        attempt,
        cause,
        http_status,
        remaining_ms,
        "group transport failure"
    );
}
