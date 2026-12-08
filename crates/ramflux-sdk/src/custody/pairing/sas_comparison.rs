// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Out-of-band SAS comparison record. A role or transcript from another ceremony refuses.
use crate::SdkError;
use ramflux_protocol::custody::pairing::local_dto::Update;

const SCHEMA: &str = "ramflux.pairing.SasComparison.v1";
const MAX_BYTES: usize = 4096;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    schema: String,
    version: u32,
    operation_id: String,
    generation: u64,
    transcript_hash: String,
    role: String,
    names: Vec<String>,
}

fn invalid() -> SdkError {
    SdkError::PairingCode("InvalidInput")
}

fn names(update: &Update) -> Result<Vec<String>, SdkError> {
    let indices = update.emoji_indices.as_ref().ok_or_else(invalid)?;
    if indices.len() != 7 || !matches!(update.phase.as_str(), "sas_pending" | "mutually_confirmed")
    {
        return Err(invalid());
    }
    indices
        .iter()
        .map(|index| {
            usize::try_from(*index)
                .ok()
                .and_then(|index| ramflux_crypto::custody::pairing::SAS_EMOJI.get(index))
                .map(|(_, name)| (*name).to_owned())
                .ok_or_else(invalid)
        })
        .collect()
}

fn local(update: &Update, role: &str) -> Result<Comparison, SdkError> {
    if !matches!(role, "initiator" | "responder") {
        return Err(invalid());
    }
    Ok(Comparison {
        schema: SCHEMA.into(),
        version: 1,
        operation_id: update.operation_id.clone(),
        generation: update.generation,
        transcript_hash: update.transcript_hash.clone().ok_or_else(invalid)?,
        role: role.into(),
        names: names(update)?,
    })
}

/// Compare a scanned record with the account's current `sas_pending` ceremony.
///
/// # Errors
/// `NotFound` without an actor, `WrongContext` outside `sas_pending`, or `InvalidInput`
/// when the scan is not this ceremony's opposite record.
pub async fn compare_bus(
    root: &std::path::Path,
    account_id: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, SdkError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        operation_id: String,
        generation: u64,
        peer_comparison_b64: String,
    }
    let request: Request =
        serde_json::from_value(body).map_err(|_| SdkError::PairingCode("InvalidInput"))?;
    let status = super::handle_bus(
        root,
        account_id,
        "device.pair.status",
        serde_json::json!({
            "schema": "ramflux.pairing.StatusRequest.v2",
            "version": 2,
            "operation_id": request.operation_id,
            "generation": request.generation,
        }),
    )
    .await?;
    let ramflux_protocol::custody::pairing::local_dto::Outcome::Update { value } = status.outcome
    else {
        return Err(SdkError::PairingCode("WrongContext"));
    };
    if value.phase != "sas_pending" {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    let role = super::ceremony_role(root, account_id).await?;
    let bytes = ramflux_protocol::decode_base64url(&request.peer_comparison_b64)
        .map_err(|_| SdkError::PairingCode("InvalidInput"))?;
    let matched = peer_matches(&value, &role, &bytes)?;
    Ok(serde_json::json!({ "match": matched }))
}

/// Encode the local comparison record. The bytes are what the other device scans.
///
/// # Errors
/// Refuses a phase that is not showing SAS, a bad role, or a record over 4096 bytes.
pub fn encode(update: &Update, role: &str) -> Result<Vec<u8>, SdkError> {
    let bytes =
        ramflux_protocol::canonical_json_bytes(&local(update, role)?).map_err(|_| invalid())?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    Ok(bytes)
}

/// True when the scanned record is the opposite role of this ceremony and the seven names match.
///
/// Generations must each be a safe integer. They are local counters and need not be equal.
///
/// # Errors
/// Refuses extra fields, a foreign ceremony, a bad role, or more than 4096 bytes.
pub fn peer_matches(update: &Update, own_role: &str, bytes: &[u8]) -> Result<bool, SdkError> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    let peer: Comparison = ramflux_protocol::parse_i_json(bytes).map_err(|_| invalid())?;
    let local = local(update, own_role)?;
    if peer.schema != SCHEMA
        || peer.version != 1
        || peer.operation_id != local.operation_id
        || peer.transcript_hash != local.transcript_hash
        || peer.generation == 0
        || peer.generation > ramflux_protocol::MAX_SAFE_JSON_INTEGER
        || peer.names.len() != 7
        || !matches!(
            (own_role, peer.role.as_str()),
            ("initiator", "responder") | ("responder", "initiator")
        )
    {
        return Err(invalid());
    }
    Ok(peer.names == local.names)
}
