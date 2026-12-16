// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Joiner-initiated QR rendezvous payload, HTTPS origin normalization, and HPKE AAD preimage.
use super::{
    Deserialize, PairingWire, Result, Serialize, WireError, b32, budget, canonical_json_bytes,
    decode_base64url, encode_base64url, integer, require,
};
use std::net::Ipv6Addr;

pub const JOIN_QR_PREFIX: &str = "ramflux-pair-qr-v2:";
const MAX_ORIGIN_BYTES: usize = 256;
const MAX_QR_INPUT_BYTES: usize = 4096;

/// Closed 6-key joiner QR rendezvous payload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrRendezvousPayload {
    pub exp: u64,
    pub jpk: String,
    pub nk: String,
    pub o: String,
    pub rid: String,
    pub v: u32,
}

impl std::fmt::Debug for QrRendezvousPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QrRendezvousPayload { redacted }")
    }
}

/// Validate a canonical HTTPS origin (`https://host[:port]`, no path/query/fragment/userinfo).
/// # Errors
/// Rejects non-HTTPS origins, credentials, paths, queries, fragments, or invalid hosts/ports.
pub fn validate_https_origin(o: &str) -> Result<()> {
    if o.len() > MAX_ORIGIN_BYTES
        || !o.is_ascii()
        || o.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(WireError::Field("node_origin"));
    }
    let Some(authority) = o.strip_prefix("https://") else {
        return Err(WireError::Field("node_origin"));
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return Err(WireError::Field("node_origin"));
    }
    let (host_ok, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((addr, suffix)) = rest.split_once(']') else {
            return Err(WireError::Field("node_origin"));
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return Err(WireError::Field("node_origin"));
        }
        let port = if suffix.is_empty() {
            None
        } else {
            let Some(p) = suffix.strip_prefix(':') else {
                return Err(WireError::Field("node_origin"));
            };
            Some(p)
        };
        (true, port)
    } else {
        let (host, port) =
            authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
        let valid_host = !host.is_empty()
            && host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        (valid_host, port)
    };
    if !host_ok {
        return Err(WireError::Field("node_origin"));
    }
    if let Some(p) = port {
        let valid_port = !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && !p.starts_with('0')
            && p.parse::<u16>().is_ok_and(|port_num| port_num >= 1);
        if !valid_port {
            return Err(WireError::Field("node_origin"));
        }
    }
    Ok(())
}

/// Normalize a user-supplied node origin to canonical `"https://authority"`.
/// # Errors
/// Rejects `"http://"`, empty authority, credentials, or invalid host/port.
pub fn normalize_https_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() || trimmed.len() > MAX_ORIGIN_BYTES {
        return Err(WireError::Field("node_origin"));
    }
    let rest = if let Some(idx) = trimmed.find("://") {
        let scheme = trimmed.get(..idx).ok_or(WireError::Field("node_origin"))?;
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(WireError::Field("node_origin"));
        }
        trimmed.get(idx + 3..).ok_or(WireError::Field("node_origin"))?
    } else {
        trimmed
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(WireError::Field("node_origin"));
    }
    let normalized_authority = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((addr, suffix)) = after_bracket.split_once(']') else {
            return Err(WireError::Field("node_origin"));
        };
        format!("[{}]{}", addr.to_ascii_lowercase(), suffix)
    } else if let Some((host, port)) = authority.split_once(':') {
        format!("{}:{port}", host.to_ascii_lowercase())
    } else {
        authority.to_ascii_lowercase()
    };
    let origin = format!("https://{normalized_authority}");
    validate_https_origin(&origin)?;
    Ok(origin)
}

impl PairingWire for QrRendezvousPayload {
    const LIMIT: usize = 2048;

    fn validate(&self) -> Result<()> {
        require(self.v == 2, "v")?;
        validate_https_origin(&self.o)?;
        b32(&self.nk, "nk")?;
        b32(&self.rid, "rid")?;
        b32(&self.jpk, "jpk")?;
        integer(self.exp, "exp")?;
        require(self.exp >= 1, "exp")?;
        budget(self, Self::LIMIT)
    }
}

impl QrRendezvousPayload {
    /// Encode as `ramflux-pair-qr-v2:<unpadded-base64url(canonical-json)>`.
    /// # Errors
    /// Rejects invalid payload fields or payloads exceeding the byte cap.
    pub fn encode_qr(&self) -> Result<String> {
        let bytes = self.to_wire_bytes()?;
        Ok(format!("{JOIN_QR_PREFIX}{}", encode_base64url(&bytes)))
    }

    /// Parse `ramflux-pair-qr-v2:<b64>` or `ramflux://pair-qr?...` deep links.
    /// # Errors
    /// Rejects whitespace, control chars, non-canonical base64url, non-I-JSON, or invalid fields.
    pub fn parse_qr(raw: &str) -> Result<Self> {
        let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
        require((1..=MAX_QR_INPUT_BYTES).contains(&trimmed.len()), "rendezvous_qr")?;
        require(
            !trimmed
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\x7f'),
            "rendezvous_qr",
        )?;
        let encoded_prefixed = unwrap_qr_input(trimmed)?;
        let encoded =
            encoded_prefixed.strip_prefix(JOIN_QR_PREFIX).ok_or(WireError::Field("rendezvous_qr"))?;
        let decoded = decode_base64url(encoded).map_err(|_| WireError::Field("rendezvous_qr"))?;
        require(
            (2..=Self::LIMIT).contains(&decoded.len()) && encode_base64url(&decoded) == encoded,
            "rendezvous_qr",
        )?;
        crate::validate_i_json_bytes(&decoded).map_err(|_| WireError::Json)?;
        let value: Self = crate::parse_i_json_secret(&decoded).map_err(|_| WireError::Shape)?;
        value.validate()?;
        Ok(value)
    }
}

fn unwrap_qr_input(trimmed: &str) -> Result<String> {
    if let Some(rest) = trimmed.strip_prefix(JOIN_QR_PREFIX) {
        return Ok(format!("{JOIN_QR_PREFIX}{rest}"));
    }
    let Some(after_scheme) = trimmed
        .get(..10)
        .filter(|s| s.eq_ignore_ascii_case("ramflux://"))
        .and_then(|_| trimmed.get(10..))
    else {
        return Err(WireError::Field("rendezvous_qr"));
    };
    let (host_and_path, query) =
        after_scheme.split_once('?').ok_or(WireError::Field("rendezvous_qr"))?;
    let host = host_and_path.strip_suffix('/').unwrap_or(host_and_path);
    if !host.eq_ignore_ascii_case("pair-qr") || query.contains('#') {
        return Err(WireError::Field("rendezvous_qr"));
    }
    let param_raw = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| matches!(*k, "qr" | "payload" | "code" | "data"))
        .map(|(_, v)| v)
        .ok_or(WireError::Field("rendezvous_qr"))?;
    let decoded_param = percent_decode(param_raw)?;
    if decoded_param.starts_with(JOIN_QR_PREFIX) {
        Ok(decoded_param)
    } else {
        Ok(format!("{JOIN_QR_PREFIX}{decoded_param}"))
    }
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex_nibble);
            let lo = bytes.get(i + 2).copied().and_then(hex_nibble);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(WireError::Field("rendezvous_qr"));
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    let s = String::from_utf8(out).map_err(|_| WireError::Field("rendezvous_qr"))?;
    require(
        !s.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\x7f'),
        "rendezvous_qr",
    )?;
    Ok(s)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Serialize)]
struct RendezvousAad<'a> {
    expires_at: u64,
    node_origin: &'a str,
    rendezvous_id: &'a str,
}

/// Canonical AAD bytes binding sealed delivery to `(rendezvous_id, node_origin, expires_at)`.
/// # Errors
/// Rejects invalid `rendezvous_id`, `node_origin`, or `expires_at`.
pub fn rendezvous_aad_bytes(
    rendezvous_id: &str,
    node_origin: &str,
    expires_at: u64,
) -> Result<Vec<u8>> {
    b32(rendezvous_id, "rendezvous_id")?;
    validate_https_origin(node_origin)?;
    integer(expires_at, "expires_at")?;
    require(expires_at >= 1, "expires_at")?;
    let aad = RendezvousAad { expires_at, node_origin, rendezvous_id };
    canonical_json_bytes(&aad).map_err(|_| WireError::Json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn sample_payload() -> QrRendezvousPayload {
        QrRendezvousPayload {
            exp: 1_700_000_180,
            jpk: encode_base64url([3_u8; 32]),
            nk: encode_base64url([1_u8; 32]),
            o: "https://node.example:8443".into(),
            rid: encode_base64url([2_u8; 32]),
            v: 2,
        }
    }

    #[test]
    fn qr_rendezvous_payload_roundtrip_and_deeplink_unwrapping() -> TestResult {
        let payload = sample_payload();
        let qr = payload.encode_qr()?;
        assert!(qr.starts_with(JOIN_QR_PREFIX));
        assert_eq!(QrRendezvousPayload::parse_qr(&qr)?, payload);
        assert_eq!(QrRendezvousPayload::parse_qr(&format!("  {qr}\n\t"))?, payload);

        let b64 = qr.strip_prefix(JOIN_QR_PREFIX).ok_or("missing prefix")?;
        for key in ["qr", "payload", "code", "data"] {
            let link_bare = format!("RAMFLUX://PAIR-QR?foo=1&{key}={b64}");
            assert_eq!(QrRendezvousPayload::parse_qr(&link_bare)?, payload);
            let encoded_prefixed = format!("ramflux-pair-qr-v2%3A{b64}");
            let link_prefixed = format!("ramflux://pair-qr?{key}={encoded_prefixed}");
            assert_eq!(QrRendezvousPayload::parse_qr(&link_prefixed)?, payload);
        }

        let dbg = format!("{payload:?}");
        assert_eq!(dbg, "QrRendezvousPayload { redacted }");
        assert!(!dbg.contains(&payload.rid));
        assert!(!dbg.contains(&payload.nk));
        assert!(!dbg.contains(&payload.jpk));
        assert!(!dbg.contains(&payload.o));
        Ok(())
    }

    #[test]
    fn qr_rendezvous_payload_rejects_malformed_shapes_and_origins() -> TestResult {
        let payload = sample_payload();
        let qr = payload.encode_qr()?;
        let padded = format!("{qr}=");
        assert_eq!(
            QrRendezvousPayload::parse_qr(&padded).err(),
            Some(WireError::Field("rendezvous_qr"))
        );
        assert_eq!(
            QrRendezvousPayload::parse_qr(&format!("{qr} extra")).err(),
            Some(WireError::Field("rendezvous_qr"))
        );
        assert_eq!(
            QrRendezvousPayload::parse_qr("ramflux-pair-qr-v2:not!base64").err(),
            Some(WireError::Field("rendezvous_qr"))
        );

        let mut map = serde_json::to_value(&payload)?;
        map.as_object_mut().ok_or("obj")?.insert("extra".into(), json!(1));
        let extra_b64 = encode_base64url(&canonical_json_bytes(&map)?);
        assert_eq!(
            QrRendezvousPayload::parse_qr(&format!("{JOIN_QR_PREFIX}{extra_b64}")).err(),
            Some(WireError::Shape)
        );

        let mut missing = serde_json::to_value(&payload)?;
        missing.as_object_mut().ok_or("obj")?.remove("jpk");
        let missing_b64 = encode_base64url(&canonical_json_bytes(&missing)?);
        assert_eq!(
            QrRendezvousPayload::parse_qr(&format!("{JOIN_QR_PREFIX}{missing_b64}")).err(),
            Some(WireError::Shape)
        );

        for bad_origin in [
            "",
            "http://node.example",
            "https://",
            "https://user@node.example",
            "https://node.example/",
            "https://node.example/path",
            "https://node.example?a=1",
            "https://node.example#frag",
            "https://node.example:0",
            "https://node.example:65536",
            "https://[::1]:0",
        ] {
            assert_eq!(
                validate_https_origin(bad_origin).err(),
                Some(WireError::Field("node_origin")),
                "bad origin must fail: {bad_origin}"
            );
        }

        assert_eq!(
            normalize_https_origin("  Node.Example:8443/a/b?x=1#f ")?,
            "https://node.example:8443"
        );
        assert_eq!(
            normalize_https_origin("HTTPS://[2001:DB8::1]:8443/")?,
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(
            normalize_https_origin("http://node.example").err(),
            Some(WireError::Field("node_origin"))
        );
        Ok(())
    }
}
