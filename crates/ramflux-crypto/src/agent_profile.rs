// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Dormant sidecar signatures, bound to independently refreshed native custody heads.
use crate::custody::{HybridVerifyingKey, SelfSigningKey, VerifiedRecord};
use ramflux_protocol::{
    PrincipalKind,
    agent_profile::{
        AgentProfileEnvelope, AgentProfileError as E, AgentProfileV1, decode_agent_profile,
        encode_agent_profile,
    },
    custody::{CustodyKind, object_hash, signing_bytes},
    domain,
};

fn authority(
    body: &AgentProfileV1,
    agent: &VerifiedRecord,
    human: &VerifiedRecord,
    now: u64,
) -> Result<(), E> {
    // Both arguments must be fresh heads selected under the caller's durable authority pins.
    let custodian = &human.envelope().body;
    if custodian.principal_kind != PrincipalKind::Human
        || custodian.master_certificate.body.custody_kind != CustodyKind::LocalHuman
        || agent.envelope().body.master_certificate.body.primary_device_ref
            != custodian.master_certificate.body.primary_device_ref
    {
        return Err(E::NativeAuthority);
    }
    human
        .authorize(&custodian.master_certificate.body.primary_device_ref, "register", now)
        .map_err(|_| E::NativeAuthority)?;
    let native = &agent.envelope().body;
    if native.principal_kind != PrincipalKind::HeadlessAi
        || native.profile.kind != PrincipalKind::HeadlessAi
        || native.master_certificate.body.custody_kind != CustodyKind::ExternalHuman
    {
        return Err(E::Kind);
    }
    if native.account_anchor != body.agent_anchor {
        return Err(E::AgentAnchor);
    }
    if object_hash(agent.envelope()).map_err(|_| E::NativeAuthority)? != body.agent_custody_hash {
        return Err(E::NativeHead);
    }
    if native.profile.custodian.as_ref() != Some(&body.custodian_primary)
        || body.custodian_anchor != human.envelope().body.account_anchor
        || body.custodian_primary
            != human.envelope().body.master_certificate.body.primary_device_ref
    {
        return Err(E::Custodian);
    }
    Ok(())
}

impl SelfSigningKey {
    /// Sign local metadata using the current certified agent primary, after human consent.
    /// The caller owns consent and fresh durable head selection; no master key is loaded.
    /// # Errors
    /// Rejects malformed metadata, stale/wrong native authority and unrelated signers.
    pub fn sign_agent_profile(
        &self,
        body: AgentProfileV1,
        agent: &VerifiedRecord,
        human: &VerifiedRecord,
        now: u64,
    ) -> Result<AgentProfileEnvelope, E> {
        let body = body.normalize_local()?;
        authority(&body, agent, human, now)?;
        if self.public_key()
            != agent.envelope().body.master_certificate.body.self_signing_public_key
        {
            return Err(E::Signer);
        }
        let bytes = signing_bytes(domain::AGENT_PROFILE, &body).map_err(|_| E::Wire)?;
        let envelope = AgentProfileEnvelope {
            body,
            signature: self.sign_bytes(&bytes).map_err(|_| E::Signature)?,
        };
        encode_agent_profile(&envelope)?;
        Ok(envelope)
    }
}

/// Verify original received bytes against fresh independently selected agent and human heads.
/// # Errors
/// Refuses wire violations, stale native heads, wrong custody or invalid primary signatures.
pub fn verify_agent_profile(
    bytes: &[u8],
    agent: &VerifiedRecord,
    human: &VerifiedRecord,
    now: u64,
) -> Result<AgentProfileEnvelope, E> {
    let envelope = decode_agent_profile(bytes)?;
    authority(&envelope.body, agent, human, now)?;
    let key = HybridVerifyingKey::from_base64url(
        &agent.envelope().body.master_certificate.body.self_signing_public_key,
    )
    .map_err(|_| E::NativeAuthority)?;
    key.verify_base64url(
        &signing_bytes(domain::AGENT_PROFILE, &envelope.body).map_err(|_| E::Wire)?,
        &envelope.signature,
    )
    .map_err(|_| E::Signature)?;
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::{GenesisInput, MasterKey, RecoveryPhrase, create_genesis, verify_record};
    use ramflux_protocol::{
        MAX_SAFE_JSON_INTEGER,
        agent_profile::agent_profile_digest,
        canonical_json_bytes,
        custody::{DeviceSet, Envelope},
        encode_base64url,
    };
    use serde_json::{Value, json};
    use zeroize::Zeroizing;
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
    const NOW: u64 = 1_700_000_000;

    fn genesis(
        seed: u8,
        kind: PrincipalKind,
        custodian: Option<ramflux_protocol::custody::DeviceRef>,
    ) -> Result<(SelfSigningKey, Envelope<DeviceSet>)> {
        let master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[seed; 32])?)?;
        let primary = SelfSigningKey::from_vault_seed(&Zeroizing::new([seed + 2; 32]));
        let branch =
            crate::create_custody_device_branch("vector.example", "primary", 1, [seed + 3; 32]);
        let agreement = crate::X25519KeyPair::from_seed([seed + 4; 32]);
        let record = create_genesis(
            &master,
            &primary,
            &branch,
            &agreement,
            GenesisInput {
                principal_kind: kind,
                display_name: "Vector Human".into(),
                issued_at: NOW,
                master_cert_id: encode_base64url([5; 32]),
                branch_cert_id: encode_base64url([6; 32]),
                external_human_primary: custodian,
            },
        )?;
        Ok((primary, record))
    }

    fn body(agent: &VerifiedRecord, human: &VerifiedRecord) -> Result<AgentProfileV1> {
        Ok(AgentProfileV1 {
            schema: domain::AGENT_PROFILE.into(),
            version: 1,
            agent_anchor: agent.envelope().body.account_anchor.clone(),
            agent_custody_hash: object_hash(agent.envelope())?,
            custodian_anchor: human.envelope().body.account_anchor.clone(),
            custodian_primary: human
                .envelope()
                .body
                .master_certificate
                .body
                .primary_device_ref
                .clone(),
            kind: "headless_ai".into(),
            profile_epoch: 1,
            responsibility: "Research".into(),
            provider: "local".into(),
            model: "model".into(),
            persona_version: 1,
            persona_hash: encode_base64url([7; 32]),
            voice_call_capable: None,
        })
    }

    fn raw_sign(body: AgentProfileV1, signer: &SelfSigningKey) -> Result<AgentProfileEnvelope> {
        let bytes = signing_bytes(domain::AGENT_PROFILE, &body)?;
        Ok(AgentProfileEnvelope { body, signature: signer.sign_bytes(&bytes)? })
    }

    fn refused(value: &Value, expected: E) -> Result {
        assert_eq!(decode_agent_profile(&canonical_json_bytes(value)?), Err(expected));
        Ok(())
    }

    #[test]
    fn agent_profile_sidecar_binds_current_native_authority() -> Result {
        let (human_key, human_record) = genesis(0, PrincipalKind::Human, None)?;
        let human = verify_record(&human_record, NOW, None, None)?;
        let (key, record) = genesis(
            10,
            PrincipalKind::HeadlessAi,
            Some(human_record.body.master_certificate.body.primary_device_ref.clone()),
        )?;
        let agent = verify_record(&record, NOW, None, Some(&human))?;
        let profile = body(&agent, &human)?;
        let signed = key.sign_agent_profile(profile.clone(), &agent, &human, NOW)?;
        let wire = encode_agent_profile(&signed)?;
        assert_eq!(verify_agent_profile(&wire, &agent, &human, NOW)?, signed);
        // Actual successor native head makes the previously valid signed sidecar stale.
        let mut next = record.body.clone();
        next.device_set_epoch += 1;
        next.previous_record_hash = Some(object_hash(&record)?);
        let next = key.sign_record(next)?;
        let next = verify_record(&next, NOW, None, Some(&human))?;
        assert_eq!(verify_agent_profile(&wire, &next, &human, NOW), Err(E::NativeHead));
        let mut stale = profile.clone();
        stale.agent_custody_hash = encode_base64url([8; 32]);
        let stale = raw_sign(stale, &key)?;
        assert_eq!(
            verify_agent_profile(&encode_agent_profile(&stale)?, &agent, &human, NOW),
            Err(E::NativeHead)
        );
        oracle(&signed, &record)?;

        // Every independently signed body field, including every nested reference field.
        let original = serde_json::to_value(&signed)?;
        for (path, replacement, expected) in [
            ("/body/schema", json!("other"), E::Field("schema")),
            ("/body/version", json!(2), E::AgentProfileUpgradeRequired),
            ("/body/agent_anchor", json!(encode_base64url([9; 32])), E::AgentAnchor),
            ("/body/agent_custody_hash", json!(encode_base64url([9; 32])), E::NativeHead),
            ("/body/custodian_anchor", json!(encode_base64url([9; 32])), E::Custodian),
            (
                "/body/custodian_primary/account_anchor",
                json!(encode_base64url([9; 32])),
                E::Custodian,
            ),
            ("/body/custodian_primary/device_id", json!("other"), E::Custodian),
            ("/body/custodian_primary/device_epoch", json!(2), E::Custodian),
            ("/body/kind", json!("human"), E::Field("kind")),
            ("/body/profile_epoch", json!(2), E::Signature),
            ("/body/responsibility", json!("Other"), E::Signature),
            ("/body/provider", json!("other"), E::Signature),
            ("/body/model", json!("other"), E::Signature),
            ("/body/persona_version", json!(2), E::Signature),
            ("/body/persona_hash", json!(encode_base64url([9; 32])), E::Signature),
            (
                "/signature",
                json!(encode_base64url([9; ramflux_protocol::custody::HYBRID_SIGNATURE_BYTES])),
                E::Signature,
            ),
        ] {
            let mut value = original.clone();
            *value.pointer_mut(path).ok_or("tamper path")? = replacement;
            assert_eq!(
                verify_agent_profile(&canonical_json_bytes(&value)?, &agent, &human, NOW),
                Err(expected),
                "{path}"
            );
        }
        assert_eq!(
            human_key.sign_agent_profile(profile.clone(), &agent, &human, NOW),
            Err(E::Signer)
        );
        let wrong_signer = raw_sign(profile.clone(), &human_key)?;
        assert_eq!(
            verify_agent_profile(&encode_agent_profile(&wrong_signer)?, &agent, &human, NOW),
            Err(E::Signature)
        );
        let (_, other_human_record) = genesis(20, PrincipalKind::Human, None)?;
        let other_human = verify_record(&other_human_record, NOW, None, None)?;
        assert_eq!(verify_agent_profile(&wire, &agent, &other_human, NOW), Err(E::NativeAuthority));
        assert_eq!(
            verify_agent_profile(&wire, &agent, &human, NOW + 2_592_301),
            Err(E::NativeAuthority)
        );
        let human_body = body(&human, &human)?;
        assert_eq!(human_key.sign_agent_profile(human_body, &human, &human, NOW), Err(E::Kind));
        let (_, bot_record) = genesis(
            30,
            PrincipalKind::Bot,
            Some(human_record.body.master_certificate.body.primary_device_ref.clone()),
        )?;
        let bot = verify_record(&bot_record, NOW, None, Some(&human))?;
        assert_eq!(verify_agent_profile(&wire, &bot, &human, NOW), Err(E::Kind));

        bounds(&original)?;
        maxima(&key, &agent, &human, &profile)?;
        predecessor_goldens(&human_record)?;
        Ok(())
    }

    fn predecessor_goldens(human_record: &Envelope<DeviceSet>) -> Result {
        // Original native vector remains byte-for-byte identical to its independent predecessor.
        let golden: Value =
            serde_json::from_str(include_str!("../tests/fixtures/custody_v3.json"))?;
        assert_eq!(
            hex::encode(canonical_json_bytes(human_record)?),
            golden["record_canonical_hex"]
        );
        assert_eq!(object_hash(human_record)?, golden["record_hash"]);
        let old: Value = serde_json::from_str(include_str!(
            "../../../scripts/reference/username_directory/wire_vectors.json"
        ))?;
        let old_profile = old["legacy"]["profile"].as_str().ok_or("v1 golden")?;
        let old_native = old["legacy"]["native"].as_str().ok_or("native golden")?;
        let v1: ramflux_protocol::SignedIdentityProfile = serde_json::from_str(old_profile)?;
        assert_eq!(canonical_json_bytes(&v1)?, old_profile.as_bytes());
        assert_eq!(
            ramflux_protocol::identity_profile_signing_bytes(&v1)?,
            old["legacy"]["signing"].as_str().ok_or("v1 transcript")?.as_bytes()
        );
        let native: ramflux_protocol::custody::Profile = serde_json::from_str(old_native)?;
        assert_eq!(canonical_json_bytes(&native)?, old_native.as_bytes());
        let directory = old["valid"]
            .as_array()
            .ok_or("directory corpus")?
            .iter()
            .find(|v| v["type"] == "SignedIdentityProfileV2")
            .ok_or("directory golden")?;
        let bytes = directory["wire"].as_str().ok_or("directory bytes")?.as_bytes();
        let v2: ramflux_protocol::username_directory::SignedIdentityProfileV2 =
            ramflux_protocol::username_directory::decode(bytes)?;
        assert_eq!(ramflux_protocol::username_directory::encode(&v2)?, bytes);

        Ok(())
    }

    fn maxima(
        key: &SelfSigningKey,
        agent: &VerifiedRecord,
        human: &VerifiedRecord,
        profile: &AgentProfileV1,
    ) -> Result {
        let mut maximum = profile.clone();
        maximum.responsibility = "é".repeat(128);
        maximum.provider = "p".repeat(128);
        maximum.model = "m".repeat(128);
        maximum.profile_epoch = MAX_SAFE_JSON_INTEGER;
        maximum.persona_version = MAX_SAFE_JSON_INTEGER;
        let maximum = key.sign_agent_profile(maximum, agent, human, NOW)?;
        assert_eq!(
            verify_agent_profile(&encode_agent_profile(&maximum)?, agent, human, NOW)?,
            maximum
        );
        maximum_native_reference()?;
        let mut local = profile.clone();
        local.responsibility = "e\u{301}".into();
        assert_eq!(key.sign_agent_profile(local, agent, human, NOW)?.body.responsibility, "é");

        Ok(())
    }

    fn maximum_native_reference() -> Result {
        let (human_key, mut human_record) = genesis(0, PrincipalKind::Human, None)?;
        let master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[0; 32])?)?;
        let mut cert = human_record.body.master_certificate.body.clone();
        // Longest all-escape device name a live roster admits: its JSON form must still fit the
        // 256-byte native delivery id (`validate_device_name`), which allows 69 backslashes.
        cert.primary_device_ref.device_id = "\\".repeat(69);
        cert.primary_device_ref.device_epoch = MAX_SAFE_JSON_INTEGER;
        let reference = cert.primary_device_ref.clone();
        human_record.body.master_certificate = master.certify(cert)?;
        let device = human_record.body.devices.first_mut().ok_or("primary roster")?;
        let mut branch = device.branch_certificate.as_ref().ok_or("primary branch")?.body.clone();
        branch.master_certificate_hash = object_hash(&human_record.body.master_certificate)?;
        branch.device_id.clone_from(&reference.device_id);
        branch.device_epoch = reference.device_epoch;
        device.device_id.clone_from(&reference.device_id);
        device.device_epoch = reference.device_epoch;
        device.branch_certificate = Some(human_key.certify_branch(branch)?);
        let human_record = human_key.sign_record(human_record.body)?;
        let human = verify_record(&human_record, NOW, None, None)?;
        let (key, record) = genesis(10, PrincipalKind::HeadlessAi, Some(reference))?;
        let agent = verify_record(&record, NOW, None, Some(&human))?;
        let mut full = body(&agent, &human)?;
        full.responsibility = "\\".repeat(256);
        full.provider = "\\".repeat(128);
        full.model = "\\".repeat(128);
        full.profile_epoch = MAX_SAFE_JSON_INTEGER;
        full.persona_version = MAX_SAFE_JSON_INTEGER;
        let full = key.sign_agent_profile(full, &agent, &human, NOW)?;
        let bytes = encode_agent_profile(&full)?;
        assert!(bytes.len() <= ramflux_protocol::agent_profile::MAX_AGENT_PROFILE_BYTES);
        assert_eq!(verify_agent_profile(&bytes, &agent, &human, NOW)?, full);
        Ok(())
    }

    fn bounds(original: &Value) -> Result {
        for (path, field) in [
            ("/body/profile_epoch", "profile_epoch"),
            ("/body/persona_version", "persona_version"),
            ("/body/custodian_primary/device_epoch", "custodian_primary.device_epoch"),
        ] {
            for bad in [0, MAX_SAFE_JSON_INTEGER + 1] {
                let mut v = original.clone();
                *v.pointer_mut(path).ok_or("counter")? = json!(bad);
                let typed: AgentProfileEnvelope = serde_json::from_value(v.clone())?;
                assert_eq!(typed.body.validate(), Err(E::Field(field)));
                refused(&v, if bad == 0 { E::Field(field) } else { E::Wire })?;
            }
            for good in [1, MAX_SAFE_JSON_INTEGER] {
                let mut v = original.clone();
                *v.pointer_mut(path).ok_or("counter")? = json!(good);
                decode_agent_profile(&canonical_json_bytes(&v)?)?;
            }
        }
        for (path, field) in [
            ("/body/agent_anchor", "agent_anchor"),
            ("/body/agent_custody_hash", "agent_custody_hash"),
            ("/body/custodian_anchor", "custodian_anchor"),
            ("/body/custodian_primary/account_anchor", "custodian_primary.account_anchor"),
            ("/body/persona_hash", "persona_hash"),
            ("/signature", "signature"),
        ] {
            for bad in [
                String::new(),
                "a".repeat(42),
                "!".repeat(43),
                format!("{}=", "a".repeat(43)),
                "a".repeat(87),
            ] {
                let mut v = original.clone();
                *v.pointer_mut(path).ok_or("binary")? = json!(bad);
                refused(&v, E::Field(field))?;
            }
        }
        for (path, field, max) in [
            ("/body/responsibility", "responsibility", 256),
            ("/body/provider", "provider", 128),
            ("/body/model", "model", 128),
            ("/body/custodian_primary/device_id", "custodian_primary.device_id", 256),
        ] {
            for bad in ["x".repeat(max + 1), "x\ny".into(), "x\0y".into()] {
                let mut v = original.clone();
                *v.pointer_mut(path).ok_or("text")? = json!(bad);
                refused(&v, E::Field(field))?;
            }
            for length in [1, max] {
                let mut v = original.clone();
                *v.pointer_mut(path).ok_or("text")? = json!("x".repeat(length));
                decode_agent_profile(&canonical_json_bytes(&v)?)?;
            }
        }
        for (path, bad, field) in [
            ("/body/responsibility", "e\u{301}", "responsibility"),
            ("/body/responsibility", "x\u{202e}", "responsibility"),
            ("/body/provider", "é", "provider"),
            ("/body/model", "é", "model"),
            ("/body/provider", "x\u{7f}", "provider"),
            ("/body/custodian_primary/device_id", "", "custodian_primary.device_id"),
        ] {
            let mut v = original.clone();
            *v.pointer_mut(path).ok_or("text safety")? = json!(bad);
            refused(&v, E::Field(field))?;
        }
        wire_rules(original)?;
        Ok(())
    }

    fn wire_rules(original: &Value) -> Result {
        // Every mandatory field refuses omission and null; every level refuses unknown fields.
        for parent in ["", "/body", "/body/custodian_primary"] {
            let object = original.pointer(parent).and_then(Value::as_object).ok_or("object")?;
            for field in object.keys() {
                for null in [false, true] {
                    let mut v = original.clone();
                    let map =
                        v.pointer_mut(parent).and_then(Value::as_object_mut).ok_or("object")?;
                    if null {
                        map.insert(field.clone(), Value::Null);
                    } else {
                        map.remove(field);
                    }
                    refused(&v, E::Wire)?;
                }
            }
            let mut v = original.clone();
            v.pointer_mut(parent)
                .and_then(Value::as_object_mut)
                .ok_or("object")?
                .insert("unknown".into(), json!(1));
            refused(&v, E::Wire)?;
        }
        let wire = canonical_json_bytes(original)?;
        let mut padded = wire.clone();
        padded.push(b' ');
        assert_eq!(decode_agent_profile(&padded), Err(E::Noncanonical));
        assert_eq!(
            decode_agent_profile(&vec![
                b' ';
                ramflux_protocol::agent_profile::MAX_AGENT_PROFILE_BYTES + 1
            ]),
            Err(E::TooLarge)
        );
        assert_eq!(
            decode_agent_profile(&vec![
                b' ';
                ramflux_protocol::agent_profile::MAX_AGENT_PROFILE_BYTES
            ]),
            Err(E::Wire)
        );
        let text = String::from_utf8(wire)?;
        let duplicate = text.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
        assert_eq!(decode_agent_profile(duplicate.as_bytes()), Err(E::Wire));
        let escaped = text.replacen("Research", "\\u0052esearch", 1);
        assert_eq!(decode_agent_profile(escaped.as_bytes()), Err(E::Noncanonical));
        Ok(())
    }

    // Independent oracle: scripts/reference/agent_profile/oracle.py (CPython 3.14, run with -I).
    // BLAKE3 is the pure-Python primitive pinned at commit 3fde72e (no FFI, not the Rust crate);
    // Ed25519 is PyCA cryptography 46.0.3. The native record and sidecar envelope are built and
    // serialized in Python. Lineage is recorded in scripts/reference/agent_profile/manifest.json.
    // No production serializer/signature/hash helper generates these expected values.
    fn oracle(signed: &AgentProfileEnvelope, record: &Envelope<DeviceSet>) -> Result {
        assert_eq!(object_hash(record)?, "ta90OT3vHRxQ1oxImQfVs_ZZpOFFreb_2jKeet5do-o");
        assert_eq!(signing_bytes(domain::AGENT_PROFILE, &signed.body)?, br#"{"body":{"agent_anchor":"V-z4hf3TlIjEYyBxJiEGQVQSckfLQpp33TIsQGMKHPQ","agent_custody_hash":"ta90OT3vHRxQ1oxImQfVs_ZZpOFFreb_2jKeet5do-o","custodian_anchor":"JXuuT-blCxemgPrM2Byr4QRqLL1ZVK61_qa1AsgFZwM","custodian_primary":{"account_anchor":"JXuuT-blCxemgPrM2Byr4QRqLL1ZVK61_qa1AsgFZwM","device_epoch":1,"device_id":"primary"},"kind":"headless_ai","model":"model","persona_hash":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","persona_version":1,"profile_epoch":1,"provider":"local","responsibility":"Research","schema":"ramflux.agent.profile.v1","version":1},"domain":"ramflux.agent.profile.v1"}"#);
        assert_eq!(
            signed.signature,
            "xb1cleBGf-nQaNCpAOYS1tIbnTG-rIiKiOTZITqRiW_e4fkbz5QZx0Awcu1nV9mRStbbHBlTePcuOSuE4LI8AWyvzYJXVAIqwA_VvLkyxiso0NkxTdZ_gmJcGjcoaBzZvMYp9FtsUiwZiQb8GRZwaw6gCkiLKyLOV-_hXzIWUN-_C_HZ9Yz-R0C_xK_wq9erN_4PRTeFSNFElebcKy5v73XnEK4h2v0d7jycG1wRGcYG0kQ0lt5rb0u_5_xozM-MedDP8SXBqSFTuUvxncQK15_1gJpGHHKd4Vn1r2jm2m4h21zHlkVN-o-71HG1nvwPzwxV5HwMrIUcKHhJfq-GuF_PmqGOSFsJS0Z3cf4NX7J8iqNPc9b2_pTufdhZ_Ufx_NL1qNFhYntC7P2BupnZZgNO9HBtuQPorNS-0izHFfDpmv9YGaeJPGm9p5rQ17tXvHNppqU2MU0Q4J3IQaMI7yTMT7iBD3NuZnvF7EQHHs3xsQuamns-49LADIJ3nTRo2u0Oyf0DDSIaIzzajAIs3nVJ9Ydpic2jvqVTB8xq0IZHPLyK0Jfp82fkfQ9ONWD2gZULOFD0chvj3ks0eITSnjHjg3pc0F4su2OaOvxY9_E_8iVsJ-ZCP8PMfyJtD83hvWacRsma1RGNbjH4HNij9bGt3YoQ1uP6cA0DTkPLr6ADyxbd_rDkmIUATdTGqXuKRaTulZ2o6F2fp12Z5Z5AU0PUbnxz41MRmTqLlZo2X8Kg1Brr-90b4qMIjM06j0nes5HJJYXRalRR9ldk2xi0Ec4HFWhN6-wk4I0y7t3FR-9hhu1MPccfMEuSwTvGVNuuloHwnw3yjhBX0336VJ1UtjFm6AO-k4Ly-OPxuQayuXJT_ft0LFrV9n4rm_zc2Bux8m4SoGXKo6ebtK_AToeamp2py_4RBbz1m9xy6nTjsupB595BToB-2jUuS_eTczOMhP9tPeS0YpB8Cd8cEujENqo4BdKWu7ZhZAZ4cUN4JZQeOfgv4L3dtjUB_hnMiB79Pp9TNp1nwjXT7eqp3pDyf4D6QbfWanjN95MlGlMdfwX1uRYmkKMJ7I3Xpd7gne7F3WQEiZ1K6UuY1ckGJhZwRI1VbWqH1gmBjrAofwJArwZxg_Vubbm61s6m8mWhb7ZmYRplCs0sGWz5y5Z5kwm9GA3nBPngV-_g8cmbJyDkCSzzLg3nAvCeUmoU-AGB5gagpxWws0qDJRHBiYUOprfc8lJdBWYLWUuw7Kd1UhzVrQymTucRpLsFoEHMDVuNmkyRngRPd9E_iRVkfmVtNeaoUvBMxIxfyHZA949z4q4KZDQ-nxJPlgf7dVG5hE_aX9rFRYVYbVFO9jaACpdt9FZC21BaLDGC-7QXpfOoCIoyCigYGXShnEFV6PjO0NvCO7F4OIVy3SGk7b-UPNqbnjAt7BN6n36wRAlGbZYlvuQenO4abeYO24459LrG2PreV9VGOjegAvNZTdPiJTjET58ugMY8UVflG_wYuxtLbqzxIoiNc0z3Y4StrKRvVQSnfdTvcIlOCWTbJ-m-Ocnxb_N9hm0HZfor64eRoIgVpxm9muAjfmriGRO2D6YQ7YtfoCVbJYFqi2IscxTPqV3i7J3sZ3dzhs9_FOK3f8PZxKGpMUjj0YKDH3UoDPq4BOlVt8zO2gd7FQHKbj3ibNY0jQLeM_5A2a_lLtXCy9FmhpLLZTK-x9R4FYRd70zB9Z0c6qiBy3q6HA68EcQ3RboqTS8sopWPeB5vkyMQNS6cjh3fBjIiTlhToOc7wng4ZsvovwlG2S1ELgmVih-nZk04bOrmiZYUotFYV86ca3Fa4M9pW0F1KmI3q7-YCx6wSwKxvKFnwg4h-y16CxetMHsPpfnu2Wq16UiIFRZvN_V60DcdadFXMfaLT75G4C8AQfnr4GmSI6pEzI2IfoJK3M2BR2Ze-Q2LvWE1f-nnW0PYWHxVzz8VRUd6-LIp5iiS7oMJcCrDZ2i-4-uw8KeVDMVdS-bNoYq6iQsRgIzZrA8bOxUW6XK0juPlh6o3OZR6_LzpH9dWXmEw28Bvey4JVz1qGbypmfYV2z9C3Dfh37Bn5RwvZfo7A3H15ytFoelVlxe6ILU4eCoL4_qzXS7lfEbeH8ac2AuxI_O7kb6GEI_2hRNQQCO5xKMg9LEinQeDCLF-TlOfURwwTtyqwobVkdVjNQocOcEOxj1vzO4_2haVzL6tXVoviWVEFHQ40aBZNj6mBw2pJYXCkTxFi9GjkvI-Eyp_ry6MSUsUGq_r_QzjvLxanxrgnRMQQj4oohr7fEz907AunsOjM_WG1YpcCI4HTMDD1S6wltfbL8_eTwz5KcJnvhtd25CXLySLyW_FhzpuZ6axFkvvmcjFf8Ri2NRyFcy26RKG1mHeHLebQ524LUedEc-C9ocH7nV8Zl2yAzNeVDK8_z6jW-emJr1kKwrBuqsVpZSp03XWiIGbS1sOSkmfoA-DLt23IEJNZh5G3mnjR1je-pXW2XSXd77c3piItj1W1Dr3Eh8Akp11SNMhprFOY3s2gPLCaIweu-AKl1grvCz6qtYMr16adFRZv_kN5ezeUeYP14_YBgCX8riZL5ZHmSSGxM5c4zpVOX7BuZ2q06lhqihXNRi4Nl5ScfPoFMbpxj8Gd5rfj8VYm3V5SVVBdN9x82pc__DjzoOvgrMqdjzP9w6PnJ_NzqwaUKR5mGciiJTGqVilqi9dnUchEwQXQKlbZqkzQPVHi3KYOHkT_Lpz6-w0qqeG4T5oy1OKCFYycCnz6KmYkH_ph4KYb0TGI_2LobgJPQ-5gG4PgI8rzw3WNB7CquM_zTBZsmbp0JZBMhD7IwnPKQyppY4NZl47aCjHwM8hVj2zyPo4KyHN8mBt_8HEi05bwvtiLhLaf2qiquQEGvtGSEU8t2NonS2D-fOpP009K32twwzmDHpKMDO4vt-oAiozwQz6pF1sBKgLIUJ5fGPMkxyTE48SV6vvtoyTHRJa_x-VABHOrhA5NCa4sz1ShIWQJWk1Cn6G7-v0pHutMZJR9ubI0CtF52rsOL6GsvSLmzAfEgPIPDaCQxZ0ObAqpXtDi6dalooiEtbPaUN62puxD-QTkGAw_237WrHEmg5nPJbTUwPZZSv2R_gcBrcGGlTG1ml7attk381Cn6fL1O-i-NdIBtUTRgSETqZJxFO6T6rNoltPpl247fkkjH6JuHg4UuTMENXPRLQjbJ6x4_RUhWCHOrdKMGznXokPVqiWIuXBw4DjVOv0h64uVUKIsQrS-JrpDKGGLcQiOT3oRMZzt7t3_J_8GYY-KXi30dHCckR48befD12FB0By0wS0AozbkrrTpRVlRvAFdmay0ZN7FZ8CkpFlX25xCJRpOungNVtCZcpEBsM2rvk_QKvZWoAmQJ2nNZo92Yl-1bpIS5fvQioElTauDQY0Y-FmBZR-GwZBLzmsFls_tAjIL-n-u-Famo8YA3WNVzRttbr9UIbcqjgCpmUCM0zvXsXUElw7SJPINHFaHhSSOpoJpCdeGFtWzrXmodvLDNoSMpfiKKVHrSUn2bQr1daO9Z_gC1QEnDUAC-8g0heeV5Mv7WMosU8kgUzZi3J96b9pQ_iGzZkKVfI8S-ZpzLQDFIdze6aO9ar-kFaJSXgjMeXmdO51U2lDhK8xbZZVm8RY0uaLuHohWYTRj2W4fYNlxXAtQ5Iy6v6vdEln6HfvL2tChmu5mNKPt7pTzYxLMN3wO3EqY-F55dIYRSRFt_6AreNAXmHnL-wBE8ALJLXnuX0c-pspdgMLRLkLN7RZXEsJMl0Eb55AMo5c6WiI4KWywXg_Bw2iG58ibluH5ySntExwt9pJXUqBlJv52o9MsBbBPcJ8uEkHmxb1wbx0Bxq1up73gu1roe174ZAE8lfIEVwEU2WViMQAB4sGQoS_-vcAji-y4dKtjk8PIduGeXGNXLfUJTEagebHesqHiHHMOSbjf5bXMqqIgo_sH5g-JDaX5tIiV7dVwfqgf2K5-97B94eBDOHz0fg9gtdshI9BsR4J7jiGRNXQTBroYPGeAvWDB5Ka1D_0FuFTYGBQRid90eXRfjQGQ94LCfs_LqeOGBG9yXxNIamTk1DeJaekVnuyJs0ierhrDa2qU5RcDWa4SP1MndMVNStY4zg5DnaYVim8n0ClRn9utz67Wd2zcnrfSMo8Sze2B5JWezNlnalV4yuQcSNF28L-7NHHyndnZ8WBfoci8IknmBGoRcNG7IL-4bXTdwMQx9c92wUmdmV1szlZkTdZtzb2PX91TnDe03SA76slb3AvOBNkNNk0MwG9CZNl7m9zRH8vvE-J6jK4M-f3Xzpb2uYMM4W-AIHrXliWJlWo2O4oZjZ0hZA0MMAawGh7kTNDQwyyrBeK0dBKuRyWH3hrb5QIhyMFejmxu6PFSFiN1ur2_4KUmpwHESwxRJe25fYEI5zW7vkeRGS-xdr5DBNdzen5AAAAAAAAAAAAAAAAAAAAAAcLFBohJw"
        );
        assert_eq!(agent_profile_digest(signed)?, "hcKAYP5VTDEI3kTSWRQTl8Qi0NYq9tpFo4Tpg_0ojvY");
        Ok(())
    }
}
