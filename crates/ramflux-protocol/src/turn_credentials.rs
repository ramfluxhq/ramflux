// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Reusable TURN REST credentials, returned only over authenticated account control.
use crate::SignedRequest;
use serde::{Deserialize, Serialize};

pub const TURN_CREDENTIAL_TTL_SECONDS: u64 = 3600;
/// Signed client control and gateway-to-signaling mesh method.
pub const TURN_CREDENTIAL_PATH: &str = "/calls/v1/relays";

/// Empty by design: credential issuance is independent of calls and devices.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TurnCredentialRequest {}

/// The gateway verifies the signature and replay protection on its live session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TurnCredentialFrame {
    pub signed_request: SignedRequest,
    pub body: TurnCredentialRequest,
}

/// Gateway-only attestation. The account is the session's root commitment, never
/// a client-supplied field. Credentials themselves are not bound to this identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TurnRelayRequest {
    pub authenticated_account: String,
    pub request: TurnCredentialRequest,
}

/// Maps to `RTCIceServer` (`credentialType=password`). Cache per account until 60
/// seconds before `expires_at`. An ICE restart refetches only after that margin.
/// Clear on lock and sign-out. Never emit in peer control, call events, pushes
/// or diagnostic fields. `Debug` redacts `username` and `credential`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TurnCredentials {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
    pub ttl_seconds: u64,
    pub expires_at: u64,
}

impl std::fmt::Debug for TurnCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TurnCredentials")
            .field("urls", &self.urls)
            .field("username", &"<redacted>")
            .field("credential", &"<redacted>")
            .field("ttl_seconds", &self.ttl_seconds)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Drop for TurnCredentials {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.username.zeroize();
        self.credential.zeroize();
    }
}

/// Why the live session did not receive credentials. The reason names a class, never a secret.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnCredentialRefusal {
    /// The signed request, the session, or the account attestation was refused.
    AuthorityRefused,
    /// The account or the node rate window is exhausted.
    RateLimited,
    /// The issuer or the signaling mesh is unavailable.
    Unavailable,
}

/// Gateway reply on the authenticated session. `Issued` is the only success.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum TurnCredentialResponse {
    /// Fresh TURN REST credentials. Cache until the request-start deadline.
    Issued { credentials: TurnCredentials },
    /// No credentials. The client does not retry a refusal inside the same call.
    Refused { reason: TurnCredentialRefusal },
}
