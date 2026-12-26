// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
#![allow(clippy::unwrap_used, clippy::too_many_lines)]
use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
fn data(v: &Value, name: &str) -> Vec<u8> {
    unhex(v[name].as_str().unwrap())
}

#[test]
fn large_manifest_matches_s0_layer4_vectors() {
    let fixtures: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/large_attachment_v1.json"))
            .unwrap();
    let public: [u8; 32] = data(&fixtures, "owner_public_key_hex").try_into().unwrap();
    for case in fixtures["cases"].as_array().unwrap() {
        let exact = data(case, "media_manifest_codec_hex");
        let inner = MediaManifest::decode(&exact).unwrap();
        assert_eq!(inner.canonical_bytes().unwrap(), exact);
        assert_eq!(inner.hash().unwrap().as_slice(), data(case, "hinner_hex"));
        let native = ContentManifest {
            object_id: data(case, "object_id_hex").try_into().unwrap(),
            owner: QualifiedOwner {
                account_anchor: "owner-anchor".into(),
                device_id: "owner-device".into(),
                device_epoch: 7,
                signing_public_key: public,
                home_node_id: "node-owner".into(),
            },
            layout: inner.layout(),
            segment_digests: inner.segment_digests.clone(),
        };
        let mc = native.canonical_bytes().unwrap();
        assert_eq!(ContentManifest::decode(&mc).unwrap(), native);
        for bad in [mc[..mc.len() - 1].to_vec(), [mc.as_slice(), &[0]].concat()] {
            assert!(ContentManifest::decode(&bad).is_err());
        }
        assert_eq!(native.canonical_bytes().unwrap(), data(case, "content_manifest_unsigned_hex"));
        assert_eq!(native.signing_bytes().unwrap(), data(case, "content_signing_bytes_hex"));
        assert_eq!(native.hash().unwrap().as_slice(), data(case, "hrelay_hex"));
        let signature: [u8; 64] = data(case, "content_signature_hex").try_into().unwrap();
        let mut bad_signature = signature;
        bad_signature[0] ^= 1;
        assert!(native.signed_bytes(&bad_signature).is_err());
        let sig = Signature::from_slice(&data(case, "content_signature_hex")).unwrap();
        VerifyingKey::from_bytes(&public)
            .unwrap()
            .verify(&native.signing_bytes().unwrap(), &sig)
            .unwrap();
        let seed: [u8; 32] = data(&fixtures, "public_fixture_owner_seed_hex").try_into().unwrap();
        assert_eq!(SigningKey::from_bytes(&seed).sign(&native.signing_bytes().unwrap()), sig);
        assert!(
            !native.canonical_bytes().unwrap().windows(32).any(|w| w == inner.plaintext_digest)
        );
        let verified =
            ContentManifest::decode_signed(&native.signed_bytes(&signature).unwrap()).unwrap();
        assert_eq!(verified.manifest(), &native);
        assert_eq!(verified.signature(), &signature);
        let mut reference = MediaRef {
            width: None,
            height: None,
            duration_ms: None,
            animated: None,
            voice_note: None,
            waveform: None,
            mime_type: "application/octet-stream".into(),
            file_name: Some("fixture.bin".into()),
            inline_thumbnail: None,
            object_id: case["object_id_base64url"].as_str().unwrap().into(),
            manifest_digest: inner.hash().unwrap(),
            size: inner.plaintext_length,
            key_slots: inner.key_slots.clone(),
            large_manifest: inner.clone(),
        };
        reference.validate_binding(&verified).unwrap();
        assert_eq!(MediaRef::decode(&reference.canonical_bytes().unwrap()).unwrap(), reference);
        for layer in 1..4 {
            assert_eq!(
                reference.for_peer(layer, "caption"),
                PeerMedia::CaptionWithUpgradeRequired { caption: "caption", required_layer: 4 }
            );
        }
        assert!(matches!(reference.for_peer(4, "caption"), PeerMedia::Large(_)));
        reference.manifest_digest[0] ^= 1;
        assert!(reference.validate_binding(&verified).is_err());
        reference.manifest_digest = inner.hash().unwrap();
        reference.large_manifest.manifest_id[0] ^= 1;
        reference.manifest_digest = reference.large_manifest.hash().unwrap();
        assert!(reference.validate_binding(&verified).is_err());
        for mutation in [vec![0x68, 1], vec![0x18, 0], exact[..exact.len() - 1].to_vec()] {
            let mut invalid = exact.clone();
            invalid.extend(mutation);
            assert!(MediaManifest::decode(&invalid).is_err());
        }
    }
    let a = &fixtures["cases"][1];
    let b = &fixtures["cases"][6];
    assert_eq!(a["plaintext_digest_hex"], b["plaintext_digest_hex"]);
    for field in ["content_manifest_unsigned_hex", "hrelay_hex", "content_signature_hex"] {
        assert_ne!(a[field], b[field]);
    }
    assert!(
        SegmentLayout { plaintext_length: u64::MAX, network_chunk_bytes: 524_288 }
            .dimensions()
            .is_err()
    );
}

#[test]
fn voice_note_media_ref_preserves_canonical_compat_and_rejects_counterexamples() {
    let fixtures: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/large_attachment_v1.json"))
            .unwrap();
    let case = &fixtures["cases"][0];
    let inner = MediaManifest::decode(&data(case, "media_manifest_codec_hex")).unwrap();
    let legacy_audio = MediaRef {
        mime_type: "audio/ogg".into(),
        file_name: Some("clip.ogg".into()),
        inline_thumbnail: None,
        width: None,
        height: None,
        duration_ms: Some(12_400),
        animated: None,
        voice_note: None,
        waveform: None,
        object_id: case["object_id_base64url"].as_str().unwrap().into(),
        manifest_digest: inner.hash().unwrap(),
        size: inner.plaintext_length,
        key_slots: inner.key_slots.clone(),
        large_manifest: inner.clone(),
    };
    let legacy_bytes = legacy_audio.canonical_bytes().unwrap();

    let samples: Vec<u8> = (0..100usize).map(|i| u8::try_from((i * 3) % 101).unwrap()).collect();
    for mime in ["audio/ogg", "audio/ogg; codecs=opus", "audio/mp4", "audio/m4a", "audio/aac"] {
        let voice = MediaRef {
            mime_type: mime.into(),
            voice_note: Some(true),
            waveform: Some(samples.clone()),
            ..legacy_audio.clone()
        };
        let encoded = voice.canonical_bytes().unwrap();
        let decoded = MediaRef::decode(&encoded).unwrap();
        assert_eq!(decoded, voice);
        assert_eq!(decoded.for_peer(5, ""), PeerMedia::Large(&decoded));
        assert_eq!(
            decoded.for_peer(4, "voice"),
            PeerMedia::CaptionWithUpgradeRequired { caption: "voice", required_layer: 5 }
        );
    }

    let voice_ogg = MediaRef {
        voice_note: Some(true),
        waveform: Some(vec![0, 25, 63, 100, 12]),
        ..legacy_audio.clone()
    };
    assert_eq!(
        voice_ogg.as_legacy_timed_audio().canonical_bytes().unwrap(),
        legacy_bytes,
        "legacy timed audio projection must stay byte-identical to pre-voice-note MediaRef"
    );

    // Negative controls: non-audio MIME spoofing voice_note=true must fail closed.
    for spoofed_mime in ["application/pdf", "image/png", "video/mp4", "text/plain"] {
        let bad = MediaRef { mime_type: spoofed_mime.into(), ..voice_ogg.clone() };
        assert!(bad.canonical_bytes().is_err(), "spoofed MIME {spoofed_mime} must be rejected");
    }

    // Negative controls: invalid voice_note flag, duration bounds, waveform bounds, or visual tags.
    for bad in [
        MediaRef { voice_note: Some(false), waveform: None, ..legacy_audio.clone() },
        MediaRef { voice_note: None, waveform: Some(vec![10, 20]), ..legacy_audio.clone() },
        MediaRef { duration_ms: None, ..voice_ogg.clone() },
        MediaRef { duration_ms: Some(0), ..voice_ogg.clone() },
        MediaRef { duration_ms: Some(86_400_001), ..voice_ogg.clone() },
        MediaRef { waveform: Some(Vec::new()), ..voice_ogg.clone() },
        MediaRef { waveform: Some(vec![50; 101]), ..voice_ogg.clone() },
        MediaRef { waveform: Some(vec![0, 50, 101]), ..voice_ogg.clone() },
        MediaRef { width: Some(64), height: Some(64), ..voice_ogg.clone() },
        MediaRef { animated: Some(true), ..voice_ogg.clone() },
    ] {
        assert!(bad.canonical_bytes().is_err(), "invalid MediaRef must fail closed: {bad:?}");
    }

    // Wire-level negative control: forged tag 13 = 0 (voice_note=false) or tag 14 > 100 amplitude.
    let mut forged_false = legacy_bytes.clone();
    forged_false.extend_from_slice(&[13 << 3, 0]);
    assert!(MediaRef::decode(&forged_false).is_err());

    let mut forged_amp = legacy_bytes;
    forged_amp.extend_from_slice(&[13 << 3, 1, (14 << 3) | 2, 2, 50, 101]);
    assert!(MediaRef::decode(&forged_amp).is_err());
}
