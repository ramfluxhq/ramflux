// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded HTTP relay codecs for joiner-initiated QR rendezvous.
use super::super::qr_rendezvous::validate_https_origin;
use super::super::{
    Deserialize, PairingWire, Result, Serialize, WireError, b32, budget, header, integer, require,
};
use super::raw;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousOpen {
    pub schema: String,
    pub version: u32,
    pub joiner_ephemeral_pk: String,
}

impl PairingWire for RendezvousOpen {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousOpen")?;
        b32(&self.joiner_ephemeral_pk, "joiner_ephemeral_pk")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousOpened {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
    pub poll_token: String,
    pub node_key: String,
    pub expires_at: u64,
}

impl std::fmt::Debug for RendezvousOpened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RendezvousOpened { redacted }")
    }
}

impl PairingWire for RendezvousOpened {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousOpened")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        b32(&self.poll_token, "poll_token")?;
        b32(&self.node_key, "node_key")?;
        integer(self.expires_at, "expires_at")?;
        require(self.expires_at >= 1, "expires_at")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousDeliver {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
    pub expires_at: u64,
    pub node_origin: String,
    pub sealed_invite: String,
}

impl std::fmt::Debug for RendezvousDeliver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RendezvousDeliver { redacted }")
    }
}

impl PairingWire for RendezvousDeliver {
    const LIMIT: usize = 32_768;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousDeliver")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        integer(self.expires_at, "expires_at")?;
        require(self.expires_at >= 1, "expires_at")?;
        validate_https_origin(&self.node_origin)?;
        raw(&self.sealed_invite, 48, 24_576, "sealed_invite")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousDelivered {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
}

impl PairingWire for RendezvousDelivered {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousDelivered")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousPoll {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
    pub poll_token: String,
}

impl std::fmt::Debug for RendezvousPoll {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RendezvousPoll { redacted }")
    }
}

impl PairingWire for RendezvousPoll {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousPoll")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        b32(&self.poll_token, "poll_token")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousPolled {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
    pub state: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_invite: Option<String>,
}

impl std::fmt::Debug for RendezvousPolled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RendezvousPolled { redacted }")
    }
}

impl PairingWire for RendezvousPolled {
    const LIMIT: usize = 32_768;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousPolled")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        integer(self.expires_at, "expires_at")?;
        require(self.expires_at >= 1, "expires_at")?;
        match self.state.as_str() {
            "waiting" => {
                require(self.node_origin.is_none() && self.sealed_invite.is_none(), "state")?;
            }
            "delivered" => {
                let origin = self.node_origin.as_deref().ok_or(WireError::Field("node_origin"))?;
                validate_https_origin(origin)?;
                let sealed =
                    self.sealed_invite.as_deref().ok_or(WireError::Field("sealed_invite"))?;
                raw(sealed, 48, 24_576, "sealed_invite")?;
            }
            _ => return Err(WireError::Field("state")),
        }
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousClose {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
    pub poll_token: String,
}

impl std::fmt::Debug for RendezvousClose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RendezvousClose { redacted }")
    }
}

impl PairingWire for RendezvousClose {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousClose")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        b32(&self.poll_token, "poll_token")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousClosed {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
}

impl PairingWire for RendezvousClosed {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousClosed")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        budget(self, Self::LIMIT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode_base64url;

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn relay_rendezvous_dtos_redact_secrets_and_enforce_polled_state_invariants() -> TestResult {
        let rid = encode_base64url([1_u8; 32]);
        let token = encode_base64url([2_u8; 32]);
        let nk = encode_base64url([3_u8; 32]);
        let sealed = encode_base64url([4_u8; 64]);

        let opened = RendezvousOpened {
            schema: "ramflux.pairing.RendezvousOpened.v2".into(),
            version: 2,
            rendezvous_id: rid.clone(),
            poll_token: token.clone(),
            node_key: nk,
            expires_at: 1_700_000_180,
        };
        assert_eq!(format!("{opened:?}"), "RendezvousOpened { redacted }");
        opened.validate()?;

        let deliver = RendezvousDeliver {
            schema: "ramflux.pairing.RendezvousDeliver.v2".into(),
            version: 2,
            rendezvous_id: rid.clone(),
            expires_at: 1_700_000_180,
            node_origin: "https://node.example:8443".into(),
            sealed_invite: sealed.clone(),
        };
        assert_eq!(format!("{deliver:?}"), "RendezvousDeliver { redacted }");
        deliver.validate()?;

        let poll = RendezvousPoll {
            schema: "ramflux.pairing.RendezvousPoll.v2".into(),
            version: 2,
            rendezvous_id: rid.clone(),
            poll_token: token.clone(),
        };
        assert_eq!(format!("{poll:?}"), "RendezvousPoll { redacted }");

        let close = RendezvousClose {
            schema: "ramflux.pairing.RendezvousClose.v2".into(),
            version: 2,
            rendezvous_id: rid.clone(),
            poll_token: token,
        };
        assert_eq!(format!("{close:?}"), "RendezvousClose { redacted }");

        let waiting = RendezvousPolled {
            schema: "ramflux.pairing.RendezvousPolled.v2".into(),
            version: 2,
            rendezvous_id: rid.clone(),
            state: "waiting".into(),
            expires_at: 1_700_000_180,
            node_origin: None,
            sealed_invite: None,
        };
        assert_eq!(format!("{waiting:?}"), "RendezvousPolled { redacted }");
        waiting.validate()?;

        let mut bad_waiting = waiting.clone();
        bad_waiting.node_origin = Some("https://node.example".into());
        assert!(bad_waiting.validate().is_err());

        let delivered = RendezvousPolled {
            schema: "ramflux.pairing.RendezvousPolled.v2".into(),
            version: 2,
            rendezvous_id: rid,
            state: "delivered".into(),
            expires_at: 1_700_000_180,
            node_origin: Some("https://node.example:8443".into()),
            sealed_invite: Some(sealed),
        };
        delivered.validate()?;

        let mut bad_delivered = delivered;
        bad_delivered.sealed_invite = None;
        assert!(bad_delivered.validate().is_err());
        Ok(())
    }
}
