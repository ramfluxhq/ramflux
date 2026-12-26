// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Coturn TURN REST issuance, independent of call and device lifecycle.
use crate::NodeCoreError;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ramflux_protocol::{TURN_CREDENTIAL_TTL_SECONDS, TurnCredentials, TurnRelayRequest};
use std::{
    collections::BTreeMap,
    io::Read,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_ACCOUNTS: usize = 4096;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const ACCOUNT_REQUESTS_PER_WINDOW: u32 = 600;
const NODE_REQUESTS_PER_WINDOW: u32 = 60_000;

fn refused() -> NodeCoreError {
    NodeCoreError::Unauthorized("TURN credential request refused".into())
}

/// Typed refusal lets the mesh surface return 429 without logging credential data.
#[derive(Debug, thiserror::Error)]
pub enum TurnCredentialError {
    #[error("TURN credential request refused")]
    Unauthorized,
    #[error("TURN credential request rate limited")]
    RateLimited,
    #[error("TURN credential issuer unavailable")]
    Unavailable,
}

struct Window {
    started: Instant,
    requests: u32,
}

/// Bounded account and node-wide admission, shared across all gateway sessions.
/// Restart clears rate windows; credentials are never retained by the service.
#[derive(Default)]
pub struct TurnCredentialService {
    accounts: BTreeMap<String, Window>,
    node: Option<Window>,
}

impl TurnCredentialService {
    /// The caller must authenticate the local gateway's mTLS identity first.
    /// # Errors
    /// Refuses malformed gateway account attestations, exhausted rate/capacity
    /// limits, clock overflow or unavailable credential generation.
    pub fn issue(
        &mut self,
        request: &TurnRelayRequest,
        issuer: &TurnCredentialIssuer,
        now: u64,
    ) -> Result<TurnCredentials, TurnCredentialError> {
        if request.authenticated_account.len() != 43
            || !ramflux_protocol::decode_base64url(&request.authenticated_account)
                .is_ok_and(|bytes| bytes.len() == 32)
        {
            return Err(TurnCredentialError::Unauthorized);
        }
        let instant = Instant::now();
        let node = self.node.get_or_insert(Window { started: instant, requests: 0 });
        if instant.duration_since(node.started) >= RATE_WINDOW {
            *node = Window { started: instant, requests: 0 };
            self.accounts.retain(|_, row| instant.duration_since(row.started) < RATE_WINDOW);
        }
        if node.requests >= NODE_REQUESTS_PER_WINDOW {
            return Err(TurnCredentialError::RateLimited);
        }
        if !self.accounts.contains_key(&request.authenticated_account)
            && self.accounts.len() >= MAX_ACCOUNTS
        {
            return Err(TurnCredentialError::RateLimited);
        }
        let account = self
            .accounts
            .entry(request.authenticated_account.clone())
            .or_insert(Window { started: instant, requests: 0 });
        if instant.duration_since(account.started) >= RATE_WINDOW {
            *account = Window { started: instant, requests: 0 };
        }
        if account.requests >= ACCOUNT_REQUESTS_PER_WINDOW {
            return Err(TurnCredentialError::RateLimited);
        }
        account.requests += 1;
        node.requests += 1;
        issuer.issue(now).map_err(|_| TurnCredentialError::Unavailable)
    }
}

/// Coturn TURN REST API: standard base64 HMAC-SHA1, never the private relay's HMAC-SHA256.
/// The mounted secret is the literal static-auth-secret value in coturn's protected config.
pub struct TurnCredentialIssuer {
    secret: Zeroizing<Vec<u8>>,
    urls: Vec<String>,
}

impl TurnCredentialIssuer {
    /// # Errors
    /// Refuses insecure/nonregular secret files, invalid key material or missing TURN transports.
    pub fn from_file(path: impl AsRef<Path>, urls: Vec<String>) -> Result<Self, NodeCoreError> {
        let path = path.as_ref();
        let metadata = std::fs::symlink_metadata(path).map_err(|_| refused())?;
        if !metadata.is_file() {
            return Err(refused());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if !matches!(metadata.permissions().mode() & 0o777, 0o400 | 0o600 | 0o440 | 0o640) {
                return Err(refused());
            }
        }
        let mut secret = Zeroizing::new(Vec::new());
        std::fs::File::open(path)
            .map_err(|_| refused())?
            .take(258)
            .read_to_end(&mut secret)
            .map_err(|_| refused())?;
        if secret.len() > 257 {
            return Err(refused());
        }
        if secret.last() == Some(&b'\n') {
            secret.pop();
        }
        if !(32..=256).contains(&secret.len()) || !secret.iter().all(u8::is_ascii_graphic) {
            return Err(refused());
        }
        if urls.len() != 3
            || !urls.iter().all(|url| url.len() <= 512 && !url.contains(['\r', '\n', '@', '#']))
            || !urls.iter().any(|url| url.starts_with("turn:") && url.ends_with("?transport=udp"))
            || !urls.iter().any(|url| url.starts_with("turn:") && url.ends_with("?transport=tcp"))
            || !urls.iter().any(|url| url.starts_with("turns:") && url.ends_with("?transport=tcp"))
        {
            return Err(refused());
        }
        Ok(Self { secret, urls })
    }

    fn issue(&self, now: u64) -> Result<TurnCredentials, NodeCoreError> {
        let expires_at = now.checked_add(TURN_CREDENTIAL_TTL_SECONDS).ok_or_else(refused)?;
        let mut nonce = [0_u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| refused())?;
        let username = format!("{expires_at}:{}", ramflux_protocol::encode_base64url(nonce));
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.secret);
        let tag = ring::hmac::sign(&key, username.as_bytes());
        Ok(TurnCredentials {
            urls: self.urls.clone(),
            username,
            credential: STANDARD.encode(tag.as_ref()),
            ttl_seconds: TURN_CREDENTIAL_TTL_SECONDS,
            expires_at,
        })
    }
}
