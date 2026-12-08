// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use ed25519_dalek::{Signer, SigningKey};
use ramflux_protocol::{Envelope, envelope_sender_signed_bytes};
use serde_json::json;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn envelope() -> TestResult<Envelope> {
    Ok(serde_json::from_value(json!({
        "schema":"ramflux.envelope.v2", "version":2, "domain":"ramflux.envelope.v2",
        "signing_key_id":"device", "signature_alg":"ed25519", "signature":"",
        "envelope_id":"message", "source_principal_id":"sender", "source_device_id":"device",
        "target_delivery_id":"target", "routing_set_id":"routing", "delivery_class":"message", "priority":"normal",
        "ttl":600, "created_at":123, "encrypted_payload":"Y2lwaGVy",
        "payload_hash": ramflux_protocol::hash_base64url(ramflux_protocol::domain::ENVELOPE, b"Y2lwaGVy"),
        "delivery_mode":"durable",
        "collapse_tag": ramflux_protocol::encode_base64url([2_u8; 32]),
        "report_commitment": ramflux_protocol::encode_base64url([3_u8; 32]),
        "ext": {"sender_label":"signed", "source_root_commitment":"signed-root",
            "franking":{"sender_tag":"signed-tag", "franking_tag":"node-tag", "node_id":"node", "accepted_at":124}}
    }))?)
}

fn with_field(envelope: &Envelope, field: &str, value: serde_json::Value) -> TestResult<Envelope> {
    let mut changed = serde_json::to_value(envelope.clone())?;
    *changed.pointer_mut(field).ok_or("named sender field missing")? = value;
    Ok(serde_json::from_value(changed)?)
}

#[test]
fn hop_marker_is_excluded_but_every_sender_canon_field_is_bound() -> TestResult {
    let mut envelope = envelope()?;
    let key = SigningKey::from_bytes(&[42; 32]);
    let signature = key.sign(&envelope_sender_signed_bytes(&envelope)?);
    envelope.signed.signature = ramflux_protocol::encode_base64url(signature.to_bytes());
    for marker in [None, Some(json!(1)), Some(json!(2))] {
        if let Some(marker) = marker {
            envelope.ext.ext.insert("home_node_migration_forward_count".into(), marker);
        }
        key.verifying_key().verify_strict(&envelope_sender_signed_bytes(&envelope)?, &signature)?;
    }
    // Profile fields are refused before any signing bytes exist.
    for (field, value) in [
        ("/schema", json!("changed.schema")),
        ("/version", json!(3)),
        ("/domain", json!("changed.domain")),
    ] {
        let changed = with_field(&envelope, field, value)?;
        assert!(
            matches!(
                envelope_sender_signed_bytes(&changed),
                Err(ramflux_protocol::ProtocolError::SenderTranscriptProfile(rejected)) if field.trim_start_matches('/') == rejected
            ),
            "profile field {field} must be refused with SenderTranscriptProfile"
        );
    }
    // The payload hash is bound to the ciphertext under v2: a tampered hash or a changed
    // ciphertext is a typed PayloadHashMismatch, never signing bytes.
    for (field, value) in [
        ("/payload_hash", json!(ramflux_protocol::encode_base64url([9_u8; 32]))),
        ("/encrypted_payload", json!("Y2hhbmdlZA")),
    ] {
        let changed = with_field(&envelope, field, value)?;
        assert!(
            matches!(
                envelope_sender_signed_bytes(&changed),
                Err(ramflux_protocol::ProtocolError::PayloadHashMismatch)
            ),
            "{field} must be refused with PayloadHashMismatch"
        );
    }
    // This list names sender fields independently of the canon's output keys. Every case
    // changes the actual Envelope, must canonicalize, and must not verify the old signature.
    for (field, value) in [
        ("/envelope_id", json!("changed-message")),
        ("/source_principal_id", json!("changed-sender")),
        ("/source_device_id", json!("changed-device")),
        ("/target_delivery_id", json!("changed-target")),
        ("/routing_set_id", json!("changed-route")),
        ("/routing_set_id", json!(null)),
        ("/delivery_class", json!("notification_wake")),
        ("/priority", json!("high")),
        ("/ttl", json!(601)),
        ("/created_at", json!(124)),
        ("/collapse_tag", json!(ramflux_protocol::encode_base64url([8_u8; 32]))),
        ("/report_commitment", json!(ramflux_protocol::encode_base64url([7_u8; 32]))),
        ("/delivery_mode", json!("ephemeral")),
        ("/ext/sender_label", json!("changed-label")),
        ("/ext/source_root_commitment", json!("changed-root")),
        ("/ext/franking/sender_tag", json!("changed-tag")),
    ] {
        let changed = with_field(&envelope, field, value)?;
        let bytes = envelope_sender_signed_bytes(&changed)
            .map_err(|error| format!("{field} must canonicalize: {error}"))?;
        assert!(
            key.verifying_key().verify_strict(&bytes, &signature).is_err(),
            "unbound sender field {field}"
        );
    }
    Ok(())
}

#[test]
fn appended_authority_and_franking_receipts_preserve_sender_signature() -> TestResult {
    let mut envelope = envelope()?;
    let key = SigningKey::from_bytes(&[42; 32]);
    let signature = key.sign(&envelope_sender_signed_bytes(&envelope)?);
    envelope.ext.ext.insert("source_device_authority".into(), json!({"appended":"evidence"}));
    let receipt = envelope.ext.ext.get_mut("franking").ok_or("missing receipt")?;
    receipt["franking_tag"] = json!("new-node-tag");
    receipt["node_id"] = json!("new-node");
    receipt["accepted_at"] = json!(456);
    key.verifying_key().verify_strict(&envelope_sender_signed_bytes(&envelope)?, &signature)?;
    Ok(())
}
