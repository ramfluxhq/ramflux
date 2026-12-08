// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Signed controls for custody name, transition and compacted-revocation guards.
use super::*;
use crate::CryptoError;
use ramflux_protocol::{DeviceSetStatus, ProtocolError};

const UNSAFE_NAMES: [&str; 5] = ["   ", "a\u{200b}b", "a\u{202e}b", "root~x", "legacy~x"];

fn assert_authority_error<T: std::fmt::Debug>(
    result: &std::result::Result<T, CryptoError>,
    expected: &'static str,
) {
    assert!(
        matches!(result, Err(CryptoError::IdentityAuthority(reason)) if *reason == expected),
        "expected {expected:?}, got {result:?}"
    );
}

fn tombstone(record: &Envelope<DeviceSet>, id: &str) -> Device {
    let mut device = record.body.devices[0].clone();
    device.device_id = id.into();
    device.status = DeviceSetStatus::Revoked;
    device.revoked_at = Some(record.body.issued_at);
    device.branch_certificate = None;
    device.migration_state = MigrationState::Revoked;
    device
}

fn with_checkpoint(mut body: DeviceSet, ids: &[String]) -> Result<DeviceSet> {
    let checkpoint = RevokedCheckpoint {
        schema: domain::CUSTODY_REVOKED_CHECKPOINT.into(),
        version: 1,
        account_anchor: body.account_anchor.clone(),
        master_certificate_hash: object_hash(&body.master_certificate)?,
        device_set_epoch: body.device_set_epoch,
        previous_checkpoint_hash: None,
        list_hash: framed_hash(domain::CUSTODY_REVOKED_LIST, &ids)?,
        count: u64::try_from(ids.len())?,
        compacted_before: body.issued_at - 7_776_000,
        issued_at: body.issued_at,
    };
    // The fixture's primary seed signs the checkpoint under its real wire domain.
    let signature = crate::sign_canonical_bytes_with_seed(
        &signing_bytes(domain::CUSTODY_REVOKED_CHECKPOINT, &checkpoint)?,
        [2; 32],
    );
    body.revoked_device_checkpoint = Some(Envelope { body: checkpoint, signature });
    Ok(body)
}

fn enroll_secondary(
    primary: &SelfSigningKey,
    genesis: &Envelope<DeviceSet>,
) -> Result<Envelope<DeviceSet>> {
    let now = genesis.body.issued_at;
    let current = verify_record(genesis, now, None, None)?;
    let mut branch =
        genesis.body.devices[0].branch_certificate.as_ref().ok_or("branch")?.body.clone();
    branch.device_id = "secondary".into();
    branch.cert_id = encode_base64url([27; 32]);
    let signer = crate::create_device_branch("vector.example", "primary", 1, [3; 32]);
    let message_layer = crate::custody::sign_enrollment_layer(&signer, &branch)?;
    primary
        .enroll_device(&current, primary.certify_branch(branch)?, message_layer, now + 1)
        .map_err(Into::into)
}

#[test]
fn roster_names_reject_blank_invisible_bidi_and_reserved_prefixes() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let mut accepted = Vec::new();
    for name in UNSAFE_NAMES.into_iter().chain(["retired-device"]) {
        let mut body = genesis.body.clone();
        body.devices.push(tombstone(&genesis, name));
        body.devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        // Signing and section validation succeed: only shared name validation rejects it.
        let signed = primary.sign_record(body)?;
        let result = verify_record(&signed, now, None, None);
        if name == "retired-device" {
            result?;
        } else if !matches!(
            result,
            Err(CryptoError::Protocol(
                ProtocolError::InvalidIdentityRecord("invalid or reserved live device name")
                    | ProtocolError::DeviceNameControlCharacter
            ))
        ) {
            accepted.push(format!("{name:?}: {result:?}"));
        }
    }
    assert!(accepted.is_empty(), "name guard did not reject: {accepted:?}");
    Ok(())
}

#[test]
fn compacted_names_reject_blank_invisible_bidi_and_reserved_prefixes() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let mut accepted = Vec::new();
    for name in UNSAFE_NAMES.into_iter().chain(["retired-device"]) {
        let ids = vec![name.to_owned()];
        let signed = primary.sign_record(with_checkpoint(genesis.body.clone(), &ids)?)?;
        let result = verify_record(&signed, now, Some(&ids), None);
        if name == "retired-device" {
            assert!(result?.revoked_ids().contains(name));
        } else if !matches!(
            result,
            Err(CryptoError::Protocol(
                ProtocolError::InvalidIdentityRecord("invalid or reserved live device name")
                    | ProtocolError::DeviceNameControlCharacter
            ))
        ) {
            accepted.push(format!("{name:?}: {result:?}"));
        }
    }
    assert!(accepted.is_empty(), "compacted name guard did not reject: {accepted:?}");
    Ok(())
}

#[test]
fn message_layer_declaration_requires_branch_proof_and_bounded_validity() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let branch = crate::create_device_branch("vector.example", "primary", 1, [3; 32]);
    let device = DeviceRef {
        account_anchor: genesis.body.account_anchor.clone(),
        device_id: "primary".into(),
        device_epoch: 1,
    };
    let sign_declaration = |declaration: LayerDeclaration| -> Result<SignedLayerDeclaration> {
        let bytes = signing_bytes(domain::CUSTODY_MESSAGE_LAYER_DECLARATION, &declaration)?;
        Ok(SignedLayerDeclaration {
            branch_signature: crate::sign_canonical_bytes_with_device_branch(&bytes, &branch),
            declaration,
        })
    };

    let declaration = LayerDeclaration {
        device: device.clone(),
        max_layer: MESSAGE_LAYER_FLOOR,
        declaration_sequence: 1,
        issued_at: now,
        expires_at: now + MAX_LAYER_DECLARATION_VALIDITY_SECONDS,
    };
    let signed = sign_declaration(declaration.clone())?;
    let mut body = genesis.body.clone();
    body.devices[0].message_layer = Some(signed.clone());
    let valid = primary.sign_record(body.clone())?;
    verify_record(&valid, now, None, None)?;

    let mut bad_signature = signed;
    bad_signature.branch_signature = encode_base64url([0; 64]);
    body.devices[0].message_layer = Some(bad_signature);
    assert!(matches!(
        primary.sign_record(body.clone()),
        Err(CryptoError::IdentityAuthority("message-layer branch signature verification failed"))
    ));

    let too_long = sign_declaration(LayerDeclaration {
        expires_at: declaration.expires_at + 1,
        ..declaration.clone()
    })?;
    body.devices[0].message_layer = Some(too_long);
    assert!(matches!(
        primary.sign_record(body.clone()),
        Err(CryptoError::IdentityAuthority("message-layer declaration validity exceeds 24 hours"))
    ));

    let below_floor = sign_declaration(LayerDeclaration {
        max_layer: MESSAGE_LAYER_FLOOR - 1,
        ..declaration.clone()
    })?;
    body.devices[0].message_layer = Some(below_floor);
    assert!(matches!(
        primary.sign_record(body.clone()),
        Err(CryptoError::IdentityAuthority(
            "message-layer declaration below the active floor or unsupported"
        ))
    ));

    let not_yet_endorsed = sign_declaration(LayerDeclaration {
        issued_at: now + 1,
        expires_at: now + MAX_LAYER_DECLARATION_VALIDITY_SECONDS + 1,
        ..declaration.clone()
    })?;
    body.devices[0].message_layer = Some(not_yet_endorsed);
    assert!(matches!(
        primary.sign_record(body.clone()),
        Err(CryptoError::IdentityAuthority(
            "message-layer declaration is newer than its endorsing publication"
        ))
    ));

    let foreign = sign_declaration(LayerDeclaration {
        device: DeviceRef { device_id: "other".into(), ..device },
        ..declaration
    })?;
    body.devices[0].message_layer = Some(foreign);
    assert!(matches!(
        primary.sign_record(body),
        Err(CryptoError::IdentityAuthority("message-layer declaration device binding mismatch"))
    ));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn message_layer_reject_paths_are_isolated_and_exact() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let branch = crate::create_device_branch("vector.example", "primary", 1, [3; 32]);
    let device = DeviceRef {
        account_anchor: genesis.body.account_anchor.clone(),
        device_id: "primary".into(),
        device_epoch: 1,
    };
    let sign_declaration = |declaration: LayerDeclaration| -> Result<SignedLayerDeclaration> {
        let bytes = signing_bytes(domain::CUSTODY_MESSAGE_LAYER_DECLARATION, &declaration)?;
        Ok(SignedLayerDeclaration {
            branch_signature: crate::sign_canonical_bytes_with_device_branch(&bytes, &branch),
            declaration,
        })
    };
    let valid = LayerDeclaration {
        device: device.clone(),
        max_layer: MESSAGE_LAYER_FLOOR,
        declaration_sequence: 1,
        issued_at: now,
        expires_at: now + MAX_LAYER_DECLARATION_VALIDITY_SECONDS,
    };
    let rejects = |declaration: LayerDeclaration,
                   record_issued_at: u64,
                   expected: &'static str|
     -> Result<()> {
        let mut body = genesis.body.clone();
        body.issued_at = record_issued_at;
        body.devices[0].message_layer = Some(sign_declaration(declaration)?);
        assert_authority_error(&primary.sign_record(body), expected);
        Ok(())
    };

    rejects(
        LayerDeclaration { declaration_sequence: 0, ..valid.clone() },
        now,
        "zero custody counter",
    )?;
    rejects(
        LayerDeclaration {
            declaration_sequence: ramflux_protocol::MAX_SAFE_JSON_INTEGER + 1,
            ..valid.clone()
        },
        now,
        "unsafe custody integer",
    )?;
    rejects(
        LayerDeclaration {
            issued_at: ramflux_protocol::MAX_SAFE_JSON_INTEGER + 1,
            ..valid.clone()
        },
        now,
        "unsafe custody integer",
    )?;
    rejects(
        LayerDeclaration {
            expires_at: ramflux_protocol::MAX_SAFE_JSON_INTEGER + 1,
            ..valid.clone()
        },
        now,
        "unsafe custody integer",
    )?;
    rejects(
        LayerDeclaration { issued_at: now + 1, expires_at: now, ..valid.clone() },
        now,
        "message-layer declaration expiry precedes issue time",
    )?;
    rejects(
        LayerDeclaration { expires_at: now, ..valid.clone() },
        now,
        "message-layer declaration validity exceeds 24 hours",
    )?;

    let branch_certificate =
        genesis.body.devices[0].branch_certificate.as_ref().ok_or("branch certificate")?;
    rejects(
        LayerDeclaration {
            issued_at: branch_certificate.body.not_before - 1,
            expires_at: branch_certificate.body.not_before,
            ..valid.clone()
        },
        now,
        "message-layer declaration exceeds branch certificate lease",
    )?;
    rejects(
        LayerDeclaration {
            issued_at: branch_certificate.body.expires_at - 1,
            expires_at: branch_certificate.body.expires_at + 1,
            ..valid.clone()
        },
        branch_certificate.body.expires_at + 1,
        "message-layer declaration exceeds branch certificate lease",
    )?;
    rejects(
        LayerDeclaration { max_layer: MAX_MESSAGE_LAYER + 1, ..valid.clone() },
        now,
        "message-layer declaration below the active floor or unsupported",
    )?;
    rejects(
        LayerDeclaration {
            device: DeviceRef { account_anchor: encode_base64url([93; 32]), ..device.clone() },
            ..valid.clone()
        },
        now,
        "message-layer declaration device binding mismatch",
    )?;
    rejects(
        LayerDeclaration {
            device: DeviceRef { device_epoch: 2, ..device.clone() },
            ..valid.clone()
        },
        now,
        "message-layer declaration device binding mismatch",
    )?;

    let mut malformed = sign_declaration(valid.clone())?;
    malformed.branch_signature = "malformed-signature".into();
    let mut malformed_body = genesis.body.clone();
    malformed_body.devices[0].message_layer = Some(malformed);
    assert_authority_error(
        &primary.sign_record(malformed_body),
        "noncanonical custody binary length",
    );

    // Exact inclusive endpoints: sequence and timestamps remain safe integers, declaration
    // starts at the branch lease start, and its expiry equals both safe-integer and lease end.
    let endpoint = ramflux_protocol::MAX_SAFE_JSON_INTEGER;
    let lease_start = endpoint - MAX_LAYER_DECLARATION_VALIDITY_SECONDS;
    let mut endpoint_body = genesis.body.clone();
    let mut certificate = endpoint_body.devices[0]
        .branch_certificate
        .as_ref()
        .ok_or("branch certificate")?
        .body
        .clone();
    certificate.not_before = lease_start;
    certificate.expires_at = endpoint;
    endpoint_body.devices[0].branch_certificate = Some(primary.certify_branch(certificate)?);
    endpoint_body.issued_at = endpoint;
    endpoint_body.devices[0].message_layer = Some(sign_declaration(LayerDeclaration {
        declaration_sequence: endpoint,
        issued_at: lease_start,
        expires_at: endpoint,
        ..valid
    })?);
    let endpoint_record = primary.sign_record(endpoint_body)?;
    verify_record(&endpoint_record, endpoint, None, None)?;
    Ok(())
}

#[test]
fn compacted_device_cannot_reactivate_in_a_signed_roster() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let ids = vec!["primary".to_owned()];
    let current = verify_record(&genesis, now, None, None)?;
    let revoked = primary.revoke_device(&current, "primary", now + 1)?;
    let revoked = primary.sign_record(with_checkpoint(revoked.body, &ids)?)?;
    let verified = verify_record(&revoked, now + 1, Some(&ids), None)?;
    assert!(verified.revoked_ids().contains("primary"));

    let mut resurrection = revoked.body.clone();
    resurrection.device_set_epoch += 1;
    resurrection.previous_record_hash = Some(object_hash(&revoked)?);
    resurrection.devices = genesis.body.devices;
    let resurrection = primary.sign_record(resurrection)?;
    assert_authority_error(
        &verify_record(&resurrection, now + 1, Some(&ids), None),
        "compacted device cannot reactivate",
    );
    Ok(())
}

#[test]
fn pinned_enrollment_reserve_rejects_a_new_active_device_but_allows_denials() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let secondary = enroll_secondary(&primary, &genesis)?;
    let mut body = genesis.body.clone();
    for i in 1..MAX_ENROLLMENT_ROSTER {
        body.devices.push(tombstone(&genesis, &format!("retired-{i:04}")));
    }
    let full = primary.sign_record(body)?;
    let mut pins = AuthorityPins::default();
    pins.observe(&verify_record(&full, now, None, None)?)?;
    let before = serde_json::to_vec(&pins)?;
    let mut next = full.body.clone();
    next.device_set_epoch += 1;
    next.previous_record_hash = Some(object_hash(&full)?);
    let mut denial = next.clone();
    denial.devices.push(tombstone(&genesis, "retired-extra"));
    let denial = primary.sign_record(denial)?;
    let mut control = pins.clone();
    assert_eq!(control.observe(&verify_record(&denial, now, None, None)?)?, PinOutcome::Advanced);

    next.devices.push(secondary.body.devices[1].clone());
    let next = primary.sign_record(next)?;
    let verified = verify_record(&next, now + 1, None, None)?;
    assert_authority_error(
        &pins.observe(&verified),
        "custody enrollment reserve exhausted; prioritize revocation",
    );
    assert_eq!(serde_json::to_vec(&pins)?, before);
    Ok(())
}

#[test]
fn pinned_device_cannot_disappear_without_revocation() -> Result {
    let (_, primary, genesis) = fixture()?;
    let enrolled = enroll_secondary(&primary, &genesis)?;
    let now = enrolled.body.issued_at;
    let current = verify_record(&enrolled, now, None, None)?;
    let mut pins = AuthorityPins::default();
    pins.observe(&current)?;
    let before = serde_json::to_vec(&pins)?;
    let revoked = primary.revoke_device(&current, "secondary", now + 1)?;
    let mut control = pins.clone();
    assert_eq!(
        control.observe(&verify_record(&revoked, now + 1, None, None)?)?,
        PinOutcome::Advanced
    );

    let mut missing = enrolled.body.clone();
    missing.device_set_epoch += 1;
    missing.previous_record_hash = Some(object_hash(&enrolled)?);
    missing.devices.retain(|device| device.device_id != "secondary");
    let missing = primary.sign_record(missing)?;
    assert_authority_error(
        &pins.observe(&verify_record(&missing, now + 1, None, None)?),
        "custody roster entry disappeared without revocation",
    );
    assert_eq!(serde_json::to_vec(&pins)?, before);
    Ok(())
}

#[test]
fn compacted_checkpoint_preserves_removed_device_denial_and_pins() -> Result {
    let (_, primary, genesis) = fixture()?;
    let enrolled = enroll_secondary(&primary, &genesis)?;
    let now = enrolled.body.issued_at;
    let current = verify_record(&enrolled, now, None, None)?;
    let reference = DeviceRef {
        account_anchor: enrolled.body.account_anchor.clone(),
        device_id: "secondary".into(),
        device_epoch: 1,
    };
    current.authorize(&reference, "register", now)?;
    let revoked = primary.revoke_device(&current, "secondary", now + 1)?;
    let mut pins = AuthorityPins::default();
    pins.observe(&current)?;
    pins.observe(&verify_record(&revoked, now + 1, None, None)?)?;

    let ids = vec!["secondary".to_owned()];
    let mut compacted = revoked.body.clone();
    compacted.device_set_epoch += 1;
    compacted.previous_record_hash = Some(object_hash(&revoked)?);
    compacted.devices.retain(|device| device.device_id != "secondary");
    let compacted = primary.sign_record(with_checkpoint(compacted, &ids)?)?;
    let compacted = verify_record(&compacted, now + 1, Some(&ids), None)?;
    assert_eq!(compacted.revoked_ids(), &std::collections::BTreeSet::from(["secondary".into()]));
    assert_authority_error(
        &compacted.authorize(&reference, "register", now + 1),
        "custody device anchor or revocation mismatch",
    );
    assert_eq!(pins.observe(&compacted)?, PinOutcome::Advanced);
    pins.require_current(&compacted)?;
    Ok(())
}

fn declared_record(
    primary: &SelfSigningKey,
    genesis: &Envelope<DeviceSet>,
) -> Result<Envelope<DeviceSet>> {
    let now = genesis.body.issued_at;
    let branch = crate::create_device_branch("vector.example", "primary", 1, [3; 32]);
    let declaration = LayerDeclaration {
        device: DeviceRef {
            account_anchor: genesis.body.account_anchor.clone(),
            device_id: "primary".into(),
            device_epoch: 1,
        },
        max_layer: MESSAGE_LAYER_FLOOR,
        declaration_sequence: 1,
        issued_at: now,
        expires_at: now + MAX_LAYER_DECLARATION_VALIDITY_SECONDS,
    };
    let bytes = signing_bytes(domain::CUSTODY_MESSAGE_LAYER_DECLARATION, &declaration)?;
    let mut body = genesis.body.clone();
    body.devices[0].message_layer = Some(SignedLayerDeclaration {
        branch_signature: crate::sign_canonical_bytes_with_device_branch(&bytes, &branch),
        declaration,
    });
    let declared = primary.sign_record(body)?;
    verify_record(&declared, now, None, None)?;
    Ok(declared)
}

#[test]
fn revocation_clears_the_device_declaration_and_the_record_still_validates() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let declared = declared_record(&primary, &genesis)?;
    let current = verify_record(&declared, now, None, None)?;
    let revoked = primary.revoke_device(&current, "primary", now + 1)?;
    assert!(revoked.body.devices[0].message_layer.is_none());
    let verified = verify_record(&revoked, now + 1, None, None)?;
    assert!(verified.revoked_ids().contains("primary"));
    Ok(())
}

#[test]
fn recovery_clears_device_declarations_on_superseded_devices() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let declared = declared_record(&primary, &genesis)?;
    let verified = verify_record(&declared, now, None, None)?;
    let master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[0; 32])?)?;
    let replacement = SelfSigningKey::generate()?;
    let branch =
        crate::create_device_branch(&declared.body.principal_id, "replacement", 1, [19; 32]);
    let next = recover_primary(
        &master,
        &replacement,
        &branch,
        &crate::X25519KeyPair::from_seed([20; 32]),
        &verified,
        RecoveryInput {
            highest_observed_range: 8,
            issued_at: now + 1,
            master_cert_id: encode_base64url([21; 32]),
            branch_cert_id: encode_base64url([22; 32]),
        },
    )?;
    assert!(next.body.devices.iter().all(|d| d.message_layer.is_none()));
    let recovered = verify_record(&next, now + 1, None, None)?;
    assert!(recovered.revoked_ids().contains("primary"));
    Ok(())
}

#[test]
fn validate_refuses_a_revoked_device_that_keeps_its_declaration() -> Result {
    let (_, primary, genesis) = fixture()?;
    let now = genesis.body.issued_at;
    let declared = declared_record(&primary, &genesis)?;
    let current = verify_record(&declared, now, None, None)?;
    let revoked = primary.revoke_device(&current, "primary", now + 1)?;
    let mut body = revoked.body.clone();
    body.devices[0].message_layer = declared.body.devices[0].message_layer.clone();
    assert_authority_error(&primary.sign_record(body), "invalid native custody device state");
    Ok(())
}
