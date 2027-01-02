// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local bus DTOs for joiner-initiated QR rendezvous.
use super::super::qr_rendezvous::{
    QrRendezvousPayload, normalize_https_origin, validate_https_origin,
};
use super::{
    Deserialize, PairingWire, Result, Serialize, WireError, b32, budget, device_face, header,
    integer, name, require,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinQr {
    pub schema: String,
    pub version: u32,
    pub node_origin: String,
}

impl PairingWire for JoinQr {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "JoinQr")?;
        normalize_https_origin(&self.node_origin)?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinQrStatus {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
}

impl PairingWire for JoinQrStatus {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "JoinQrStatus")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinQrAccept {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

impl PairingWire for JoinQrAccept {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "JoinQrAccept")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        name(&self.display_name)?;
        device_face(self.device_label.as_ref(), self.platform.as_ref())?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinQrCancel {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
}

impl PairingWire for JoinQrCancel {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "JoinQrCancel")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousReady {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
    pub qr_payload: String,
    pub node_origin: String,
    pub expires_at: u64,
}

impl std::fmt::Debug for RendezvousReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RendezvousReady { redacted }")
    }
}

impl PairingWire for RendezvousReady {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousReady")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        QrRendezvousPayload::parse_qr(&self.qr_payload)
            .map_err(|_| WireError::Field("qr_payload"))?;
        validate_https_origin(&self.node_origin)?;
        integer(self.expires_at, "expires_at")?;
        require(self.expires_at >= 1, "expires_at")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousStatus {
    pub schema: String,
    pub version: u32,
    pub rendezvous_id: String,
    pub state: String,
    pub expires_at: u64,
}

impl PairingWire for RendezvousStatus {
    const LIMIT: usize = 4096;
    fn validate(&self) -> Result<()> {
        header(&self.schema, self.version, "RendezvousStatus")?;
        b32(&self.rendezvous_id, "rendezvous_id")?;
        require(
            matches!(self.state.as_str(), "waiting" | "delivered" | "expired" | "cancelled"),
            "state",
        )?;
        integer(self.expires_at, "expires_at")?;
        require(self.expires_at >= 1, "expires_at")?;
        budget(self, Self::LIMIT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tag", rename_all = "snake_case", deny_unknown_fields)]
pub enum RendezvousEvent {
    Rendezvous { value: Box<RendezvousStatus> },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::pairing::local_dto::{Begin, LocalEvent, LocalResult, Outcome};
    use crate::encode_base64url;

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn rendezvous_local_dtos_validate_methods_redact_debug_and_match_desktop_event_json()
    -> TestResult {
        let rid = encode_base64url([9_u8; 32]);
        let qr = QrRendezvousPayload {
            exp: 1_700_000_180,
            jpk: encode_base64url([3_u8; 32]),
            nk: encode_base64url([1_u8; 32]),
            o: "https://node.example:8443".into(),
            rid: rid.clone(),
            v: 2,
        }
        .encode_qr()?;

        let mut begin = Begin {
            schema: "ramflux.pairing.Begin.v2".into(),
            version: 2,
            capabilities: vec!["sync".into(), "message".into()],
            lease_not_before: 100,
            lease_expires_at: 200,
            display_name: "Primary".into(),
            device_label: None,
            platform: None,
            rendezvous_qr: Some(format!("  {qr}  ")),
        };
        let begin_dbg = format!("{begin:?}");
        assert_eq!(begin_dbg, "Begin { redacted }");
        assert!(!begin_dbg.contains(&qr));
        begin.normalize();
        assert_eq!(begin.rendezvous_qr.as_deref(), Some(format!("  {qr}  ").as_str()));
        begin.validate()?;

        let ready = RendezvousReady {
            schema: "ramflux.pairing.RendezvousReady.v2".into(),
            version: 2,
            rendezvous_id: rid.clone(),
            qr_payload: qr.clone(),
            node_origin: "https://node.example:8443".into(),
            expires_at: 1_700_000_180,
        };
        let ready_dbg = format!("{ready:?}");
        assert_eq!(ready_dbg, "RendezvousReady { redacted }");
        assert!(!ready_dbg.contains(&qr));
        let ready_res = LocalResult {
            schema: "ramflux.pairing.LocalResult.v2".into(),
            version: 2,
            outcome: Outcome::Rendezvous { value: Box::new(ready) },
        };
        ready_res.validate_method("pair.join_qr")?;
        assert!(ready_res.validate_method("pair.join_qr.status").is_err());
        assert!(ready_res.validate_method("pair.begin").is_err());

        let status = RendezvousStatus {
            schema: "ramflux.pairing.RendezvousStatus.v2".into(),
            version: 2,
            rendezvous_id: rid,
            state: "delivered".into(),
            expires_at: 1_700_000_300,
        };
        let status_res = LocalResult {
            schema: "ramflux.pairing.LocalResult.v2".into(),
            version: 2,
            outcome: Outcome::RendezvousStatus { value: Box::new(status.clone()) },
        };
        status_res.validate_method("pair.join_qr.status")?;
        status_res.validate_method("pair.join_qr.cancel")?;
        assert!(status_res.validate_method("pair.join_qr").is_err());
        assert!(status_res.validate_method("pair.join_qr.accept").is_err());

        let event = LocalEvent::Rendezvous {
            schema: "ramflux.pairing.LocalEvent.v2".into(),
            version: 2,
            outcome: RendezvousEvent::Rendezvous { value: Box::new(status) },
        };
        let wire = event.to_wire_bytes()?;
        assert_eq!(LocalEvent::from_wire_bytes(&wire)?, event);
        let json_str = serde_json::to_string(&event)?;
        let parsed_val: serde_json::Value = serde_json::from_str(&json_str)?;
        assert_eq!(parsed_val["schema"], "ramflux.pairing.LocalEvent.v2");
        assert_eq!(parsed_val["version"], 2);
        assert_eq!(parsed_val["outcome"]["tag"], "rendezvous");
        assert_eq!(parsed_val["outcome"]["value"]["schema"], "ramflux.pairing.RendezvousStatus.v2");
        assert_eq!(parsed_val["outcome"]["value"]["state"], "delivered");
        Ok(())
    }
}
