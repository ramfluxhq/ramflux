// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Adversarial positive and negative-control verification for the embedded `TinyASR` engine,
//! 41-pack pinned SHA-256 registry, 16 kHz `.ogg`/`.m4a`/`.wav` decoders, model downloader
//! integrity gate, read-model hydration, metadata-only journal privacy, atomic deletion scrub,
//! and real Chinese/English/silence `.m4a` & `.ogg` speech transcription.

#![allow(
    clippy::too_many_lines,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::similar_names
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use prost::Message as _;
use ramflux_protocol::large_attachment as large;
use ramflux_protocol::message as g;
use serde_json::{Value, json};

use crate::bus::daemon::dispatch_local_bus_request;
use crate::bus::protocol::LocalBusFrame;
use crate::bus::state::{LocalBusConnectionState, LocalBusDaemonState};
use crate::client::native_test_support::Fixture;
use crate::client::voice_transcript::{
    MLS_VOICE_TRANSCRIPT_LABEL, StoredVoiceTranscript, TranscribeCommitInput, TranscriptScope,
    VOICE_TRANSCRIPT_TOPIC, commit_transcribe_voice, dm_transcript_key, load_dm_transcript_record,
    load_group_post_transcript_record,
};
use crate::mls::group::GroupEngine;
use crate::mls::group::store::{
    GroupFileRef, GroupRow, HistoryRow, RosterEntry, Store as GroupStore,
};
use crate::voice_asr::VoiceAsrError;
use crate::voice_asr::audio::{
    MAX_SAMPLES_16K, TARGET_SAMPLE_RATE, decode_voice_audio_16k, resample_sinc_16k,
};
use crate::voice_asr::cache::{
    cache_dir, clear_models_json, ensure_base_bundle, models_status_json, resolve_base_url,
};
use crate::voice_asr::engine::EngineTranscript;
use crate::voice_asr::manifest::{
    ALL_LID_CANDIDATE_CODES, BASE_BUNDLE_ASSETS, LANGUAGE_PACKS, SILERO_VAD_ASSET,
    resolve_pack_for_language,
};
use crate::{LocalBusConfig, RamfluxClient, SdkError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Compact real 1,517-byte ISO-MP4 AAC-LC stereo 44.1 kHz 440 Hz tone fixture.
const TINY_SINE_M4A_B64_PARTS: &[&str] = &[
    "AAAAHGZ0eXBNNEEgAAACAE00QSBpc29taXNvMgAAAAhmcmVlAAACr21kYXTcAExhdmM2My4xLjEw",
    "MgBCSypIQTl5MziVdziSWuQBBEEQUotloPnr5d-F-rZ8ppi48ePy-U2WLjx48cuXLFx48eOXLlii",
    "RSDZeTM4lXc4klrkAAAAAAAOIUZs____zVkbZK2Stkq5_nrrj_x6_frjX_Hj-fPGv7-_8-eNBv9b",
    "R0RjFAfZNO7BYpfCQNxZRxGv5DX8vkB9KITYS7_CFWGCComTxc88X0nVxi-nOxy8Q1FFFBpocOHD",
    "nP89dcf-PX79ca_48fz541_f3_nzxoAAAAAAAAAHIXXU2V3jnv9n7-3xby4Wmqlg7n986bs2Y2f3",
    "IfHw2Pf3hHx8GGf3hHx8AZ_cDh8AO6BNjd457_Z-_t8W8uFpqpYAAAAAAAHAIRXUAUBOrPz__Z_j",
    "_1_97vWrurzj17V6-410UIwIqKKKKKKKGULoMuiwy5iWaZ-a5vzft8IAbqz8__2f4_9f_e71q7q8",
    "49e1evuAAAAAAADgIRXUCV1V8__37__X9dTWusdbrv4rx7D5TznOop555555551TznqylUJzwgL5",
    "kBnqOQAmf0QI3VXz__fv_9f11Na6x1uu_ivHsAAAAAAADiEV1AlATqz7f_3Pz_6_-93fSS-O_X1n",
    "j6Hy-USzmNFFFFFFly8eKCRFNSrfWJS_oKpkL0QI3Vn2__ufn_1_97u-kl8d-vrPH0AAAAAAADgh",
    "FdUqXS3_Ffv15-O3F1eq4qwAAAYttaMGDCMPDw8PPvAAAAAAPaHh4eHn3EAAAAGHtDw8PPu8ABSj",
    "dLf8V-_Xn47cXV6rirAAAAAAAAchFdT5Xd5jv48l_G55xxWqsH_j4-OfQXx8fHwY2f39_eGF_4-P",
    "j4zD39_f39w_8fHx8Ae_v7-4nxu7zHfx5L-NzzjitVYAAAAAAAHAAAADGm1vb3YAAABsbXZoZAAA",
    "AAAAAAAAAAAAAAAArEQAABnXAAEAAAEAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAQAAAAAA",
    "AAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAJFdHJhawAAAFx0a2hk",
    "AAAAAwAAAAAAAAAAAAAAAQAAAAAAABnXAAAAAAAAAAAAAAABAQAAAAABAAAAAAAAAAAAAAAAAAAA",
    "AQAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAJGVkdHMAAAAcZWxzdAAAAAAAAAABAAAZ1wAA",
    "BAAAAQAAAAABvW1kaWEAAAAgbWRoZAAAAAAAAAAAAAAAAAAArEQAAB3XVcQAAAAAAC1oZGxyAAAA",
    "AAAAAABzb3VuAAAAAAAAAAAAAAAAU291bmRIYW5kbGVyAAAAAWhtaW5mAAAAEHNtaGQAAAAAAAAA",
    "AAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAAASxzdGJsAAAAanN0c2QAAAAA",
    "AAAAAQAAAFptcDRhAAAAAAAAAAEAAAAAAAAAAAACABAAAAAArEQAAAAAADZlc2RzAAAAAAOAgIAl",
    "AAEABICAgBdAFQAAAAAAfQAAAHp-BYCAgAUSEFblAAaAgIABAgAAACBzdHRzAAAAAAAAAAIAAAAH",
    "AAAEAAAAAAEAAAHXAAAAHHN0c2MAAAAAAAAAAQAAAAEAAAAIAAAAAQAAADRzdHN6AAAAAAAAAAAA",
    "AAAIAAAAWAAAAH4AAABIAAAAUQAAAE8AAABPAAAATgAAAEwAAAAUc3RjbwAAAAAAAAABAAAALAAA",
    "ABpzZ3BkAQAAAHJvbGwAAAACAAAAAf__AAAAHHNiZ3AAAAAAcm9sbAAAAAEAAAAIAAAAAQAAAGF1",
    "ZHRhAAAAWW1ldGEAAAAAAAAAIWhkbHIAAAAAAAAAAG1kaXJhcHBsAAAAAAAAAAAAAAAALGlsc3QA",
    "AAAkqXRvbwAAABxkYXRhAAAAAQAAAABMYXZmNjMuMS4xMDI",
];

fn tiny_sine_m4a_bytes() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let joined: String = TINY_SINE_M4A_B64_PARTS.concat();
    Ok(ramflux_protocol::decode_base64url(&joined)?)
}

fn build_pcm16_wav(sample_rate: u32, channels: u16, samples: &[i16]) -> Vec<u8> {
    let byte_rate = sample_rate * u32::from(channels) * 2;
    let block_align = channels * 2;
    let data_bytes = u32::try_from(samples.len() * 2).unwrap_or(0);
    let riff_size = 36_u32.saturating_add(data_bytes);
    let mut out = Vec::with_capacity(44 + samples.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16_u32.to_le_bytes());
    out.extend_from_slice(&1_u16.to_le_bytes()); // PCM
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

fn build_f32_wav(sample_rate: u32, channels: u16, samples: &[f32]) -> Vec<u8> {
    let byte_rate = sample_rate * u32::from(channels) * 4;
    let block_align = channels * 4;
    let data_bytes = u32::try_from(samples.len() * 4).unwrap_or(0);
    let riff_size = 36_u32.saturating_add(data_bytes);
    let mut out = Vec::with_capacity(44 + samples.len() * 4);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16_u32.to_le_bytes());
    out.extend_from_slice(&3_u16.to_le_bytes()); // IEEE float
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&32_u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

fn ogg_crc(page: &[u8]) -> u32 {
    let mut crc = 0_u32;
    for (idx, &raw_byte) in page.iter().enumerate() {
        let byte = if (22..26).contains(&idx) { 0 } else { raw_byte };
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            crc = if (crc & 0x8000_0000) != 0 { (crc << 1) ^ 0x04C1_1DB7 } else { crc << 1 };
        }
    }
    crc
}

fn write_ogg_page(
    out: &mut Vec<u8>,
    header_type: u8,
    granule_pos: u64,
    serial: u32,
    page_seq: u32,
    packet: &[u8],
) {
    assert!(packet.len() < 255, "single-segment test packet");
    let start = out.len();
    out.extend_from_slice(b"OggS");
    out.push(0); // version
    out.push(header_type);
    out.extend_from_slice(&granule_pos.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&page_seq.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // CRC placeholder
    out.push(1); // 1 segment
    out.push(u8::try_from(packet.len()).unwrap_or(0));
    out.extend_from_slice(packet);
    let crc = ogg_crc(&out[start..]);
    out[start + 22..start + 26].copy_from_slice(&crc.to_le_bytes());
}

fn build_real_ogg_opus_sine_48k(frames_20ms: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut enc = opus::Encoder::new(48_000, opus::Channels::Mono, opus::Application::Voip)?;
    let serial = 0x5246_3233_u32;
    let mut ogg = Vec::new();

    // RFC 7845 OpusHead (19 bytes)
    let mut head = Vec::with_capacity(19);
    head.extend_from_slice(b"OpusHead");
    head.push(1); // version 1
    head.push(1); // 1 channel
    head.extend_from_slice(&312_u16.to_le_bytes()); // pre_skip = 312 @ 48k
    head.extend_from_slice(&48_000_u32.to_le_bytes());
    head.extend_from_slice(&0_i16.to_le_bytes());
    head.push(0); // mapping family 0
    write_ogg_page(&mut ogg, 0x02, 0, serial, 0, &head);

    // RFC 7845 OpusTags
    let mut tags = Vec::new();
    tags.extend_from_slice(b"OpusTags");
    tags.extend_from_slice(&7_u32.to_le_bytes());
    tags.extend_from_slice(b"ramflux");
    tags.extend_from_slice(&0_u32.to_le_bytes());
    write_ogg_page(&mut ogg, 0x00, 0, serial, 1, &tags);

    let mut packet_buf = [0_u8; 200];
    let mut granule = 0_u64;
    for frame_idx in 0..frames_20ms {
        let mut pcm = [0_i16; 960];
        for (i, slot) in pcm.iter_mut().enumerate() {
            let t = ((frame_idx * 960 + i) as f32) / 48_000.0;
            *slot = ((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 14_000.0) as i16;
        }
        let len = enc.encode(&pcm, &mut packet_buf)?;
        assert!(len < 255);
        granule += 960;
        let hdr = if frame_idx + 1 == frames_20ms { 0x04 } else { 0x00 };
        write_ogg_page(
            &mut ogg,
            hdr,
            granule,
            serial,
            u32::try_from(frame_idx + 2).unwrap_or(2),
            &packet_buf[..len],
        );
    }
    Ok(ogg)
}

fn rms(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let mean_sq: f32 = samples.iter().map(|s| s * s).sum::<f32>() / (samples.len() as f32);
    mean_sq.sqrt()
}

#[test]
fn manifest_registry_covers_all_41_pinned_assets_and_cached_pack_routing() {
    assert_eq!(BASE_BUNDLE_ASSETS.len(), 3);
    let base_bytes: u64 = BASE_BUNDLE_ASSETS.iter().map(|a| a.compressed_bytes).sum();
    assert_eq!(base_bytes, 6_529_683);
    assert_eq!(LANGUAGE_PACKS.len(), 38);
    assert_eq!(BASE_BUNDLE_ASSETS.len() + LANGUAGE_PACKS.len(), 41);
    assert_eq!(ALL_LID_CANDIDATE_CODES.len(), 73);

    let mut seen_gz = BTreeSet::new();
    let mut seen_target = BTreeSet::new();
    for asset in BASE_BUNDLE_ASSETS.iter().chain(LANGUAGE_PACKS.iter().map(|p| &p.asset)) {
        assert!(seen_gz.insert(asset.gz_file), "duplicate gz_file {}", asset.gz_file);
        assert!(
            seen_target.insert(asset.target_file),
            "duplicate target_file {}",
            asset.target_file
        );
        assert!(asset.compressed_bytes > 100_000, "unexpectedly small {}", asset.gz_file);
        assert_eq!(asset.gz_sha256_hex.len(), 64);
        assert!(
            asset.gz_sha256_hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "non-lowercase-hex sha256 on {}",
            asset.gz_file
        );
    }

    // Default routing when cache is empty.
    let empty = BTreeSet::new();
    assert_eq!(
        resolve_pack_for_language("en", &empty).map(|(p, c)| (p.pack_id, c)),
        Some(("en-ru-uk", "en".into()))
    );
    assert_eq!(
        resolve_pack_for_language("zh-CN", &empty).map(|(p, c)| (p.pack_id, c)),
        Some(("zh", "zh".into()))
    );
    assert_eq!(
        resolve_pack_for_language("zh-Hant", &empty).map(|(p, c)| (p.pack_id, c)),
        Some(("zh", "zh".into()))
    );
    assert_eq!(
        resolve_pack_for_language("yue-HK", &empty).map(|(p, c)| (p.pack_id, c)),
        Some(("yue", "yue".into()))
    );
    assert_eq!(
        resolve_pack_for_language("nb-NO", &empty).map(|(p, c)| (p.pack_id, c)),
        Some(("nl-sv-no-da-is-af", "nb".into()))
    );
    assert_eq!(
        crate::voice_asr::manifest::select_model_language_code(&["nl", "no-Bokmål"], "nb"),
        Some("no-Bokmål".to_owned())
    );
    assert_eq!(
        resolve_pack_for_language("fa-IR", &empty).map(|(p, c)| (p.pack_id, c)),
        Some(("fa", "fa".into()))
    );
    assert_eq!(
        resolve_pack_for_language("bn-BD", &empty).map(|(p, c)| (p.pack_id, c)),
        Some(("bn", "bn".into()))
    );

    // Reuse already-cached multi-language pack instead of downloading a second 33 MB pack!
    let cached_es = BTreeSet::from([
        "en-es-it-pt".to_owned(),
        "en-fa".to_owned(),
        "gu-bn-pa-si-or-as".to_owned(),
    ]);
    assert_eq!(
        resolve_pack_for_language("en-US", &cached_es).map(|(p, _)| p.pack_id),
        Some("en-es-it-pt")
    );
    assert_eq!(resolve_pack_for_language("fa", &cached_es).map(|(p, _)| p.pack_id), Some("en-fa"));
    assert_eq!(
        resolve_pack_for_language("bn", &cached_es).map(|(p, _)| p.pack_id),
        Some("gu-bn-pa-si-or-as")
    );

    // Negative control: unknown language tag fails closed.
    assert!(resolve_pack_for_language("zz-unknown", &empty).is_none());
    assert!(resolve_pack_for_language("", &empty).is_none());
}

#[test]
fn audio_decoder_decodes_ogg_opus_m4a_aac_and_wav_pcm_and_enforces_negative_controls() -> TestResult
{
    // 1. Positive control A: RFC 7845 Ogg Opus (12 x 20 ms = 240 ms @ 48 kHz -> 16 kHz mono).
    let ogg = build_real_ogg_opus_sine_48k(12)?;
    let dec_ogg = decode_voice_audio_16k(&ogg, "audio/ogg; codecs=opus")
        .map_err(|e| format!("ogg decode failed: {e:?}"))?;
    assert!(dec_ogg.samples_16k.len() > 2_500 && dec_ogg.samples_16k.len() <= 4_000);
    assert!(dec_ogg.samples_16k.iter().all(|s| s.is_finite() && (-1.0..=1.0).contains(s)));
    assert!(rms(&dec_ogg.samples_16k) > 0.08, "expected non-trivial Opus sine RMS");

    // 2. Positive control B: ISO-MP4 AAC-LC (.m4a, 44.1 kHz stereo -> 16 kHz mono).
    let m4a = tiny_sine_m4a_bytes()?;
    let dec_m4a = decode_voice_audio_16k(&m4a, "audio/mp4")
        .map_err(|e| format!("m4a decode failed: {e:?}"))?;
    assert!(dec_m4a.samples_16k.len() >= 1_800 && dec_m4a.samples_16k.len() <= 4_000);
    assert!(dec_m4a.samples_16k.iter().all(|s| s.is_finite() && (-1.0..=1.0).contains(s)));
    let m4a_rms = rms(&dec_m4a.samples_16k);
    assert!(
        (0.05..=0.10).contains(&m4a_rms),
        "expected ~0.066 (-23.6 dBFS) AAC-LC sine RMS, got {m4a_rms}"
    );

    // 3. Positive control C: 48 kHz stereo PCM16 WAV -> anti-aliased sinc resampled 16 kHz mono.
    let mut stereo_48k = Vec::with_capacity(4_800 * 2);
    for i in 0..4_800 {
        let t = (i as f32) / 48_000.0;
        let v = ((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 16_000.0) as i16;
        stereo_48k.push(v);
        stereo_48k.push(v);
    }
    let wav = build_pcm16_wav(48_000, 2, &stereo_48k);
    let dec_wav = decode_voice_audio_16k(&wav, "audio/wav")
        .map_err(|e| format!("wav decode failed: {e:?}"))?;
    assert_eq!(dec_wav.samples_16k.len(), 1_600);
    assert_eq!(dec_wav.duration_ms, 100);
    assert!(rms(&dec_wav.samples_16k) > 0.25);

    // 4. Negative controls: empty, non-audio MIME, garbage bytes, Ogg CRC-32 tamper, NaN float WAV, >30 min cap.
    assert_eq!(
        decode_voice_audio_16k(&[], "audio/ogg").map(|_| ()),
        Err(VoiceAsrError::AudioInvalid("voice audio payload is empty or oversized"))
    );
    assert_eq!(
        decode_voice_audio_16k(&m4a, "image/png").map(|_| ()),
        Err(VoiceAsrError::AudioInvalid("unsupported non-audio MIME type"))
    );
    assert!(matches!(
        decode_voice_audio_16k(b"\x89PNG\r\n\x1a\nnot-audio-at-all", "audio/mp4"),
        Err(VoiceAsrError::AudioInvalid(_))
    ));

    let mut tampered_ogg = ogg;
    let flip_idx = tampered_ogg.len() - 5;
    tampered_ogg[flip_idx] ^= 0x55;
    assert_eq!(
        decode_voice_audio_16k(&tampered_ogg, "audio/ogg").map(|_| ()),
        Err(VoiceAsrError::AudioInvalid("Ogg page CRC-32 mismatch"))
    );

    let nan_wav = build_f32_wav(TARGET_SAMPLE_RATE, 1, &[0.1, 0.2, f32::NAN, -0.1]);
    assert_eq!(
        decode_voice_audio_16k(&nan_wav, "audio/wav").map(|_| ()),
        Err(VoiceAsrError::AudioInvalid("non-finite decoded PCM sample"))
    );

    let too_long = vec![0.0_f32; (MAX_SAMPLES_16K / 2) + 100];
    assert_eq!(resample_sinc_16k(&too_long, 8_000).map(|_| ()), Err(VoiceAsrError::AudioTooLong));
    Ok(())
}

#[test]
fn downloader_rejects_one_byte_tamper_wrong_length_and_http_scheme_with_zero_residue() -> TestResult
{
    // 1. Insecure non-loopback HTTP base URL must fail closed before network I/O.
    assert!(matches!(
        resolve_base_url(Some("http://attacker.example.com/models")),
        Err(VoiceAsrError::ModelDownloadFailed(_))
    ));

    // 2. Local loopback HTTP server serving (a) truncated bytes, then (b) exact compressed_bytes
    //    (1,936,861 bytes for silero_vad.onnx.gz) with tampered digest -> MUST fail closed with
    //    ModelIntegrityFailed and leave ZERO files in <data_root>/tinyasr/v1/.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let call_num = Arc::new(AtomicUsize::new(0));
    let call_num_srv = Arc::clone(&call_num);
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else { break };
            let mut req_buf = [0_u8; 1024];
            let _ = stream.read(&mut req_buf);
            let idx = call_num_srv.fetch_add(1, Ordering::SeqCst);
            let body = if idx == 0 {
                vec![0x1f_u8; 1024] // wrong compressed_bytes
            } else {
                // Exact compressed_bytes of silero_vad.onnx.gz (1,936,861) with forged payload!
                vec![0x42_u8; usize::try_from(SILERO_VAD_ASSET.compressed_bytes).unwrap_or(0)]
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });

    let root = tempfile::tempdir()?;
    let base_url = format!("http://{addr}");
    assert_eq!(
        ensure_base_bundle(root.path(), &base_url).map(|_| ()),
        Err(VoiceAsrError::ModelIntegrityFailed)
    );
    assert_eq!(
        ensure_base_bundle(root.path(), &base_url).map(|_| ()),
        Err(VoiceAsrError::ModelIntegrityFailed)
    );
    let _ = server.join();

    let dir = cache_dir(root.path());
    let leftover: Vec<_> = std::fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        leftover.is_empty(),
        "tampered download must leave 0 residue files in tinyasr/v1, found: {leftover:?}"
    );

    let st = models_status_json(root.path());
    assert_eq!(st["base_ready"].as_bool(), Some(false));
    assert_eq!(st["total_bytes"].as_u64(), Some(0));
    let cleared = clear_models_json(root.path()).map_err(|e| format!("{e:?}"))?;
    assert_eq!(cleared["cleared_bytes"].as_u64(), Some(0));

    // Strict RFC 3986 URL negative controls: userinfo bypass, query/fragment, non-loopback HTTP,
    // and private/metadata HTTPS hosts MUST fail closed!
    for forbidden_url in [
        "http://127.0.0.1:80@attacker.example/models",
        "https://user:pass@huggingface.co/TelegramMessenger/TinyASR/resolve/main",
        "https://huggingface.co/TelegramMessenger/TinyASR/resolve/main?leak=zh",
        "https://huggingface.co/TelegramMessenger/TinyASR/resolve/main#frag",
        "http://attacker.example/models",
        "https://127.0.0.1/models",
        "https://[::ffff:127.0.0.1]/models",
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://192.168.1.10/models",
        "https://localhost/models",
        "ftp://huggingface.co/models",
    ] {
        assert!(
            crate::voice_asr::cache::resolve_base_url(Some(forbidden_url)).is_err(),
            "forbidden URL must fail closed: {forbidden_url}"
        );
    }
    assert!(crate::voice_asr::cache::resolve_base_url(None).is_ok());
    Ok(())
}

fn sample_voice_media_ref(
    mime_type: &str,
    duration_ms: u64,
) -> Result<g::MediaRef, Box<dyn std::error::Error>> {
    let slots = vec![large::MediaKeySlot {
        recipient: large::QualifiedDevice {
            account_anchor: "voice-recipient-anchor".into(),
            device_id: "voice-recipient-device".into(),
            device_epoch: 1,
        },
        encrypted_key: Vec::new(),
        format: 2,
        grant_id: vec![0x33; 32],
        read_capability: b"voice-relay-grant-capability".to_vec(),
    }];
    let manifest = large::MediaManifest {
        manifest_id: [0x41; 32],
        plaintext_digest: [0x42; 32],
        plaintext_length: 4_096,
        ciphertext_length: 4_112,
        encrypted_segment_bytes: large::SEGMENT_BYTES,
        network_chunk_bytes: 524_288,
        segment_digests: vec![[0x43; 32]],
        key_slots: slots.clone(),
        relay_origin: "https://relay.voice.test".into(),
        read_capability: vec![0x77; 32],
        expires_at: 4_000_000_000,
        retention_class: "relay_retained.v1".into(),
    };
    let native = large::MediaRef {
        mime_type: mime_type.to_owned(),
        file_name: Some("voice-note.m4a".into()),
        inline_thumbnail: None,
        width: None,
        height: None,
        duration_ms: Some(duration_ms),
        animated: None,
        voice_note: Some(true),
        waveform: Some(vec![10, 45, 90, 25]),
        object_id: ramflux_protocol::encode_base64url([0x55; 32]),
        manifest_digest: manifest.hash()?,
        size: manifest.plaintext_length,
        key_slots: slots,
        large_manifest: manifest,
    };
    let bytes = native.canonical_bytes()?;
    Ok(g::MediaRef::decode(bytes.as_slice())?)
}

fn seed_voice_dm_message(
    client: &RamfluxClient,
    conversation_id: &str,
    seq: u64,
    duration_ms: u64,
) -> Result<String, Box<dyn std::error::Error>> {
    let owned = client.owned_device_identity()?;
    let author = g::QualifiedDevice {
        account_anchor: owned.root_commitment().to_owned(),
        device_id: owned.device_id().to_owned(),
        device_epoch: 1,
    };
    let id_bytes = g::identity::derive(&author, conversation_id, seq)?;
    let message_id = ramflux_protocol::encode_base64url(id_bytes);
    let identity = g::EventIdentity {
        id: id_bytes.to_vec(),
        conversation_id: conversation_id.to_owned(),
        author: Some(author),
        device_sequence: seq,
        hlc: (1_780_000_000_000_u64.saturating_add(seq)) << 16,
    };
    let message = g::Message {
        text: String::new(),
        media: vec![sample_voice_media_ref("audio/mp4", duration_ms)?],
        erasure_nonce: vec![0x61; 32],
        ..Default::default()
    };
    let exact = RamfluxClient::encode_generated_inner(
        identity.clone(),
        &g::Content { value: Some(g::content::Value::Message(message)) },
    )?;
    let db = client.account_db()?;
    db.write_transaction(|| {
        db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
            conversation_id,
            message_id: &message_id,
            sender_id: owned.device_id(),
            encrypted_body: b"sealed-voice-ciphertext",
            metadata: &ramflux_storage::MessageMetadata::default(),
            created_at: 1_780_000_000 + i64::try_from(seq).unwrap_or(0),
        })?;
        db.store_message_content(conversation_id, &message_id, &exact)?;
        db.persist_message_actor_state(
            &message_id,
            &format!("routed/generated-identity/{message_id}"),
            &identity,
        )?;
        db.persist_message_actor_state(
            &message_id,
            &format!("routed/generated-order/{message_id}"),
            &identity.hlc,
        )?;
        db.mark_generated_message_owned(&message_id, &owned)?;
        let row = db
            .direct_message_by_id(&message_id)?
            .ok_or_else(|| SdkError::LocalBus("seeded voice row missing".into()))?;
        let update = client.generated_message_update(&row, conversation_id, 0)?;
        db.append_message_update(
            &format!("test-voice-seed/{message_id}"),
            "message.created",
            &update,
            1_780_000_000,
        )?;
        Ok::<_, SdkError>(())
    })?;
    Ok(message_id)
}

#[test]
fn transcript_read_model_hydration_journal_metadata_privacy_and_atomic_deletion_scrub() -> TestResult
{
    const CANARY: &str = "CANARY_SENSITIVE_VOICE_TRANSCRIPT_9921";

    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let fixture = Box::pin(Fixture::new("transcript-hydration")).await?;
        let account_id = fixture.client.account_db()?.local_account_id.clone();
        let own_anchor = fixture.client.own_account_anchor()?;
        let notepad_id = fixture.client.own_notepad_conversation_id()?;
        let _ = fixture.client.ensure_notepad_conversation_record()?;
        let dm_cid = "dm:voice-transcript-peer-test";
        fixture.client.account_db()?.persist_client_record(
            "conversation",
            dm_cid,
            &json!({
                "kind": "direct",
                "participants": [&account_id, "peer-voice"],
                "participant_roots": [&own_anchor, "peer-voice-anchor"],
            }),
        )?;

        let dm_mid = seed_voice_dm_message(&fixture.client, dm_cid, 1, 3_600)?;
        let dm_mid_2 = seed_voice_dm_message(&fixture.client, dm_cid, 2, 2_100)?;
        let np_mid = seed_voice_dm_message(&fixture.client, &notepad_id, 3, 4_200)?;

        let root = tempfile::tempdir()?;
        let mut state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::load(root.path(), &[])?,
            config: LocalBusConfig::new(root.path().join("bus.sock"), root.path()),
            accounts: BTreeMap::from([(account_id.clone(), fixture.into_bus())]),
            active_account_id: Some(account_id.clone()),
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut conn = LocalBusConnectionState::new(1, tx);

        // 1. Commit transcripts via Phase 3 commit_transcribe_voice for DM & Notepad.
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let out_dm = commit_transcribe_voice(
                acc,
                TranscribeCommitInput {
                    scope: TranscriptScope::Direct {
                        conversation_id: dm_cid.to_owned(),
                        message_id: dm_mid.clone(),
                    },
                    result: Ok(EngineTranscript {
                        status: "ready",
                        text: CANARY.to_owned(),
                        language: Some("en".to_owned()),
                        model_pack: Some("en-ru-uk".to_owned()),
                        duration_ms: 3_600,
                    }),
                    captured_cache: None,
                },
            )?;
            assert_eq!(out_dm["cached"].as_bool(), Some(false));
            assert_eq!(out_dm["text"].as_str(), Some(CANARY));

            let _ = commit_transcribe_voice(
                acc,
                TranscribeCommitInput {
                    scope: TranscriptScope::Direct {
                        conversation_id: dm_cid.to_owned(),
                        message_id: dm_mid_2.clone(),
                    },
                    result: Ok(EngineTranscript::no_speech(2_100)),
                    captured_cache: None,
                },
            )?;
            let _ = commit_transcribe_voice(
                acc,
                TranscribeCommitInput {
                    scope: TranscriptScope::Direct {
                        conversation_id: notepad_id.clone(),
                        message_id: np_mid.clone(),
                    },
                    result: Ok(EngineTranscript {
                        status: "ready",
                        text: "离线记事本语音转文字".to_owned(),
                        language: Some("zh".to_owned()),
                        model_pack: Some("zh".to_owned()),
                        duration_ms: 4_200,
                    }),
                    captured_cache: None,
                },
            )?;
        }

        // 2. Verify storage key privacy (zero raw conversation_id or message_id in actor_state key).
        let raw_key = dm_transcript_key(dm_cid, &dm_mid);
        assert!(!raw_key.contains(dm_cid) && !raw_key.contains(&dm_mid));

        // 3. Verify automatic MessageView read-model hydration (page + detail + changes) & cached RPC hit!
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let page = acc.client.generated_message_view_page(dm_cid, None, 20)?;
            let view_1 = page.messages.iter().find(|m| m.id == dm_mid).ok_or("missing dm_mid")?;
            let vt = view_1.voice_transcript.as_ref().ok_or("voice_transcript not hydrated")?;
            assert_eq!(vt.status, "ready");
            assert_eq!(vt.text, CANARY);
            assert_eq!(vt.language.as_deref(), Some("en"));
            assert_eq!(vt.model_pack.as_deref(), Some("en-ru-uk"));

            let detail = acc.client.generated_message_detail(dm_cid, &dm_mid)?;
            assert_eq!(
                detail.message.voice_transcript.as_ref().map(|v| v.text.as_str()),
                Some(CANARY)
            );
            let changes = acc.client.generated_message_changes(dm_cid, 0, 20)?;
            assert!(
                changes.changes.iter().any(|m| m.id == dm_mid
                    && m.voice_transcript.as_ref().is_some_and(|v| v.text == CANARY))
            );

            // Durable journal privacy check: voice.transcript.updated is present AND carries ZERO canary plaintext!
            let db = acc.client.account_db()?;
            let journal_events = db.journal_after(0, 200)?;
            let vt_events: Vec<_> =
                journal_events.iter().filter(|ev| ev.topic == VOICE_TRANSCRIPT_TOPIC).collect();
            assert!(!vt_events.is_empty(), "expected voice.transcript.updated journal event");
            for ev in &journal_events {
                let encoded = serde_json::to_string(&ev.body)?;
                assert!(
                    !encoded.contains(CANARY),
                    "durable journal event {} leaked transcript plaintext: {encoded}",
                    ev.topic
                );
                if ev.topic == VOICE_TRANSCRIPT_TOPIC {
                    assert!(ev.body.get("text").is_none(), "journal event must omit text field");
                }
            }
        }

        // Cached RPC call returns cached: true immediately without touching network or models!
        let cached_resp = dispatch_local_bus_request(
            &LocalBusFrame::request(
                "req-cached-vt",
                Some(account_id.clone()),
                "v1",
                "conversation.transcribe_voice",
                json!({
                    "conversation_id": dm_cid,
                    "message_id": dm_mid,
                }),
            ),
            &mut state,
            &mut conn,
        )
        .await?;
        assert_eq!(cached_resp.response_body["cached"].as_bool(), Some(true));
        assert_eq!(cached_resp.response_body["text"].as_str(), Some(CANARY));

        // 4. Verify MLS group.history hydration (both top-level and attachments[0]) + media::erase scrub!
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let db = acc.client.account_db()?;
            let store = GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
            let group_id = [0x73_u8; 32];
            let post_id = [0x29_u8; 16];
            let post_b64 = crate::mls::group::b64_id(&post_id);
            let owner_seed = [0x11_u8; 32];
            let our_p = crate::mls::group::display::our_p(&owner_seed);
            let group_row = GroupRow {
                group_id,
                name: "Voice ASR Group".into(),
                description: String::new(),
                host_node_id: "node-a".into(),
                approval: false,
                created_at_ms: 1_780_000_000_000,
                joined_at_ms: 1_780_000_000_000,
                owner_seed,
                owner_p: our_p,
                authority_hash: [0x12; 32],
                ban_set_hash: [0x13; 32],
                dissolved_seq: None,
                join_pk: vec![0x22; 32],
                join_sk: [0x33; 32],
                mention_key: [0x44; 32],
                epoch: 1,
                log_seq: 1,
                applied_seq: 1,
                te: 0,
                floor_seq: 0,
                leaf_count: 1,
                own_leaf: 0,
                admin: true,
                read_log_seq: 1,
                genesis: vec![0x14; 32],
                token_root_pk: [0x15; 32],
                warnings: Vec::new(),
                open_per_day: 0,
                open_spent: 0,
                member: true,
                removed: false,
                last_commit_ms: 1_780_000_000_000,
            };
            store.put_group(&group_row)?;
            store.put_roster(
                &group_id,
                &[RosterEntry {
                    p: our_p,
                    anchor: own_anchor.clone(),
                    self_name: Some("Alice".into()),
                    role: 2,
                    ai_flag: 0,
                    devices: vec!["dev-alice".into()],
                    leaf: Some(0),
                    mention_key: [0x44; 32],
                }],
            )?;
            let hist_row = HistoryRow {
                log_seq: Some(1),
                appended_at: Some(1_780_000_000_000),
                kind: "attachment".into(),
                post_id: post_b64.clone(),
                author_p: crate::mls::group::b64_id(&our_p),
                author_anchor: own_anchor.clone(),
                is_me: true,
                body: String::new(),
                mentions: Vec::new(),
                reply_to: None,
                attachments: vec![GroupFileRef {
                    attachment_id: crate::mls::group::b64_id(&[0x55; 32]),
                    state: "available".into(),
                    name: "group-voice.ogg".into(),
                    mime: "audio/ogg".into(),
                    size: 2_048,
                    expires_at: 4_000_000_000,
                    thumb: None,
                    width: None,
                    height: None,
                    duration_ms: Some(3_100),
                    animated: None,
                    voice_note: Some(true),
                    waveform: Some(vec![20, 60, 80]),
                }],
                state: "sent".into(),
                send: None,
                revision: 0,
                edited_at: None,
                reactions: BTreeMap::new(),
            };
            store.put_history(&group_id, std::slice::from_ref(&hist_row))?;
            store.write(
                MLS_VOICE_TRANSCRIPT_LABEL,
                &crate::client::voice_played::group_post_key(&group_id, &post_id),
                &StoredVoiceTranscript {
                    status: "ready".into(),
                    text: "MLS group hydrated transcript".into(),
                    language: Some("en".into()),
                    model_pack: Some("en-ru-uk".into()),
                    duration_ms: 3_100,
                    transcribed_at_ms: 1_780_000_001_000,
                },
            )?;

            let mut slot = None;
            let runtime = acc.client.mls_runtime(&mut slot)?;
            let engine = GroupEngine::new(&acc.client, runtime);
            let post_val = engine.history_row_value(&group_row, &hist_row)?;
            assert_eq!(
                post_val["voice_transcript"]["text"].as_str(),
                Some("MLS group hydrated transcript")
            );
            assert_eq!(
                post_val["attachments"][0]["voice_transcript"]["text"].as_str(),
                Some("MLS group hydrated transcript")
            );

            // Both `commit_transcribe_voice` AND playing an already-transcribed MLS group voice note
            // (`mark_group_voice_played_json` -> `mls::group::journal_events` -> `persist_event`)
            // MUST NOT leak transcript plaintext into durable `mls-group-event/*` or `event_journal`!
            let _ = commit_transcribe_voice(
                acc,
                TranscribeCommitInput {
                    scope: TranscriptScope::Group {
                        conversation_id: format!("mls:{}", crate::mls::group::b64_id(&group_id)),
                        group_id_b64: crate::mls::group::b64_id(&group_id),
                        raw_group_id: group_id,
                        post_id_b64: post_b64.clone(),
                        raw_post_id: post_id,
                    },
                    result: Ok(EngineTranscript {
                        status: "ready",
                        text: "MLS_SECRET_GROUP_SPEECH_CANARY".into(),
                        language: Some("en".into()),
                        model_pack: Some("en-ru-uk".into()),
                        duration_ms: 3_100,
                    }),
                    captured_cache: None,
                },
            )?;
            let played_res = crate::client::voice_played::mark_group_voice_played_json(
                &engine,
                &acc.client,
                &group_id,
                &post_b64,
            )?;
            assert_eq!(played_res["voice_played"].as_bool(), Some(true));
            let mls_ev_keys = db.actor_state_keys("mls-group-event/")?;
            assert!(
                !mls_ev_keys.is_empty(),
                "expected mls-group-event/* entry from mark_group_voice_played_json"
            );
            for mls_ev_key in mls_ev_keys {
                if let Some(val) = db.load_actor_state::<Value>(&mls_ev_key)? {
                    let s = serde_json::to_string(&val)?;
                    assert!(
                        !s.contains("MLS_SECRET_GROUP_SPEECH_CANARY"),
                        "mls-group-event leaked transcript plaintext: {s}"
                    );
                }
            }
            for ev in db.journal_after(0, 500)? {
                let s = serde_json::to_string(&ev.body)?;
                assert!(
                    !s.contains("MLS_SECRET_GROUP_SPEECH_CANARY"),
                    "journal event leaked MLS transcript plaintext: {s}"
                );
            }

            // Erasing the group post (called by local & remote group.message.delete, group.purge, group.leave)
            // MUST atomically scrub the stored transcript!
            crate::mls::group::media::erase(&store, &group_id, &post_id)?;
            assert!(load_group_post_transcript_record(&store, &group_id, &post_id)?.is_none());
        }

        // 4b. Disappearing-message expiry (`expire_disappearing_messages`) MUST atomically scrub
        //     `voice-transcript/dm/*` via `persist_message_actor_state` footprint tracking!
        {
            let exp_cid = "dm:voice-transcript-disappearing-test";
            let exp_mid = seed_voice_dm_message(
                &state.accounts.get(&account_id).ok_or("missing account")?.client,
                exp_cid,
                99,
                1_900,
            )?;
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let _ = commit_transcribe_voice(
                acc,
                TranscribeCommitInput {
                    scope: TranscriptScope::Direct {
                        conversation_id: exp_cid.to_owned(),
                        message_id: exp_mid.clone(),
                    },
                    result: Ok(EngineTranscript {
                        status: "ready",
                        text: "EPHEMERAL_VOICE_SECRET".into(),
                        language: Some("en".into()),
                        model_pack: Some("en-ru-uk".into()),
                        duration_ms: 1_900,
                    }),
                    captured_cache: None,
                },
            )?;
            assert!(
                load_dm_transcript_record(acc.client.account_db()?, exp_cid, &exp_mid)?.is_some()
            );
            let _ = acc.client.account_db()?.set_disappearing_policy(
                exp_cid,
                60,
                "on_send",
                "conversation",
                1_780_000_000,
            )?;
            let expired =
                acc.client.account_db()?.expire_disappearing_messages(exp_cid, 1_780_001_000)?;
            assert!(expired.iter().any(|e| e.message_id == exp_mid));
            assert!(
                load_dm_transcript_record(acc.client.account_db()?, exp_cid, &exp_mid)?.is_none(),
                "disappearing-message expiry must atomically erase voice_transcript!"
            );
        }

        // 4c. App-lock fence negative control: `voice.asr_models.status` & `voice.asr_models.clear`
        //     must NOT be open when an account's app-lock is engaged!
        {
            let fence_dir = tempfile::tempdir()?;
            let fences = crate::bus::app_lock_fence::Fences::for_root(fence_dir.path())?;
            fences.initialize(
                &account_id,
                &ramflux_storage::AppLockPolicy {
                    enabled: true,
                    timeout_ms: 60_000,
                    generation: 1,
                },
            )?;
            assert!(!fences.open_for("voice.asr_models.status", None)?);
            assert!(!fences.open_for("voice.asr_models.clear", None)?);
            assert!(!fences.open_for("voice.asr_models.status", Some(&account_id))?);
            assert!(!fences.open_for("voice.asr_models.clear", Some(&account_id))?);
        }

        // 5. Atomic deletion scrub on Notepad message.delete, DM message deletion, and conversation.purge!
        let mut del_np_req = LocalBusFrame::request(
            "req-del-np-voice",
            Some(account_id.clone()),
            "v1",
            "message.delete",
            json!({
                "conversation_id": notepad_id,
                "message_id": np_mid,
                "delete_scope": "everyone",
                "operation_id": "op-del-np-voice",
            }),
        );
        del_np_req.operation_id = Some("op-del-np-voice".into());
        let _ = dispatch_local_bus_request(&del_np_req, &mut state, &mut conn).await?;
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            assert!(
                load_dm_transcript_record(acc.client.account_db()?, &notepad_id, &np_mid)?
                    .is_none(),
                "message.delete must atomically scrub voice_transcript from AccountDb"
            );
        }

        // Delete dm_mid locally & verify both scrub AND in-flight commit-after-delete rejection!
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let tomb = ramflux_protocol::encode_base64url([0x99; 32]);
            acc.client.delete_direct_message(dm_cid, &dm_mid, "local", &tomb)?;
            assert!(
                load_dm_transcript_record(acc.client.account_db()?, dm_cid, &dm_mid)?.is_none(),
                "delete_direct_message must atomically scrub voice_transcript"
            );

            // In-flight worker finishing AFTER message deletion must fail closed and write 0 rows!
            let late_res = commit_transcribe_voice(
                acc,
                TranscribeCommitInput {
                    scope: TranscriptScope::Direct {
                        conversation_id: dm_cid.to_owned(),
                        message_id: dm_mid.clone(),
                    },
                    result: Ok(EngineTranscript {
                        status: "ready",
                        text: "STALE_POST_DELETE_TRANSCRIPT".into(),
                        language: Some("en".into()),
                        model_pack: Some("en-ru-uk".into()),
                        duration_ms: 3_600,
                    }),
                    captured_cache: None,
                },
            );
            assert!(late_res.is_err(), "commit after delete must fail closed");
            assert!(
                load_dm_transcript_record(acc.client.account_db()?, dm_cid, &dm_mid)?.is_none(),
                "commit after delete must leave 0 transcript rows"
            );
        }

        // conversation.purge scrubs remaining dm_mid_2 transcript!
        let _ = dispatch_local_bus_request(
            &LocalBusFrame::request(
                "req-purge-dm",
                Some(account_id.clone()),
                "v1",
                "conversation.purge",
                json!({ "conversation_id": dm_cid }),
            ),
            &mut state,
            &mut conn,
        )
        .await?;
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            assert!(
                load_dm_transcript_record(acc.client.account_db()?, dm_cid, &dm_mid_2)?.is_none(),
                "conversation.purge must scrub all conversation voice_transcript rows"
            );
        }

        // 6. voice.asr_models.status and voice.asr_models.clear LocalBus RPC contract + negative control.
        let status_resp = dispatch_local_bus_request(
            &LocalBusFrame::request(
                "req-asr-status",
                Some(account_id.clone()),
                "v1",
                "voice.asr_models.status",
                json!({}),
            ),
            &mut state,
            &mut conn,
        )
        .await?;
        assert_eq!(status_resp.response_body["base_ready"].as_bool(), Some(false));

        let clear_resp = dispatch_local_bus_request(
            &LocalBusFrame::request(
                "req-asr-clear",
                Some(account_id.clone()),
                "v1",
                "voice.asr_models.clear",
                json!({}),
            ),
            &mut state,
            &mut conn,
        )
        .await?;
        assert_eq!(clear_resp.response_body["cleared_bytes"].as_u64(), Some(0));

        let bad_asr_req = dispatch_local_bus_request(
            &LocalBusFrame::request(
                "req-asr-bad",
                Some(account_id),
                "v1",
                "voice.asr_models.status",
                json!({ "unexpected_field": 1 }),
            ),
            &mut state,
            &mut conn,
        )
        .await;
        assert!(bad_asr_req.is_err(), "unknown voice.asr_models field must fail closed");

        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

struct SendAndTranscribeSpec<'a> {
    account_id: &'a str,
    notepad_id: &'a str,
    tag: &'a str,
    file_name: &'a str,
    mime: &'a str,
    audio: &'a [u8],
    base_url: &'a str,
}

async fn send_and_transcribe(
    state: &mut LocalBusDaemonState,
    conn: &mut LocalBusConnectionState,
    spec: &SendAndTranscribeSpec<'_>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let op_prep = format!("op-prep-{}", spec.tag);
    let mut begin_req = LocalBusFrame::request(
        format!("req-prep-begin-{}", spec.tag),
        Some(spec.account_id.to_owned()),
        "v1",
        "attachment.prepare.begin",
        json!({
            "operation_id": op_prep,
            "kind": "dm",
            "peer": spec.notepad_id,
            "file_name": spec.file_name,
            "mime": spec.mime,
        }),
    );
    begin_req.operation_id = Some(op_prep);
    let begin = dispatch_local_bus_request(&begin_req, state, conn).await?.response_body;
    let prepare_id = begin["prepare_id"].as_str().ok_or("missing prepare_id")?.to_owned();
    let generation = begin["generation"].as_u64().ok_or("missing generation")?;
    let _ = dispatch_local_bus_request(
        &LocalBusFrame::request(
            format!("req-prep-chunk-{}", spec.tag),
            Some(spec.account_id.to_owned()),
            "v1",
            "attachment.prepare.chunk",
            json!({
                "prepare_id": prepare_id,
                "generation": generation,
                "offset": 0,
                "data_base64": ramflux_protocol::encode_base64url(spec.audio),
            }),
        ),
        state,
        conn,
    )
    .await?;
    let digest = blake3::hash(spec.audio).to_hex().to_string();
    let _ = dispatch_local_bus_request(
        &LocalBusFrame::request(
            format!("req-prep-fin-{}", spec.tag),
            Some(spec.account_id.to_owned()),
            "v1",
            "attachment.prepare.finish",
            json!({
                "prepare_id": prepare_id,
                "generation": generation,
                "plaintext_length": spec.audio.len(),
                "plaintext_digest": digest,
                "duration_ms": 2_500,
                "voice_note": true,
                "waveform": [15, 50, 85, 40],
            }),
        ),
        state,
        conn,
    )
    .await?;
    let op_send = format!("op-send-{}", spec.tag);
    let mut send_req = LocalBusFrame::request(
        format!("req-send-{}", spec.tag),
        Some(spec.account_id.to_owned()),
        "v1",
        "conversation.send",
        json!({
            "conversation_id": spec.notepad_id,
            "text": "",
            "prepares": [{ "prepare_id": prepare_id }],
        }),
    );
    send_req.operation_id = Some(op_send);
    let sent = dispatch_local_bus_request(&send_req, state, conn).await?.response_body;
    assert_eq!(sent["delivery_state"].as_str(), Some("submitted"));
    let mid = sent["message_id"].as_str().ok_or("missing message_id")?.to_owned();
    let out = dispatch_local_bus_request(
        &LocalBusFrame::request(
            format!("req-tr-{}", spec.tag),
            Some(spec.account_id.to_owned()),
            "v1",
            "conversation.transcribe_voice",
            json!({
                "conversation_id": spec.notepad_id,
                "message_id": mid,
                "language_hint": "auto",
                "model_base_url": spec.base_url,
            }),
        ),
        state,
        conn,
    )
    .await?
    .response_body;
    Ok(out)
}

/// Real-weights, real-speech Chinese + English + Silence `.m4a` (AAC-LC) and `.ogg` (Opus)
/// counterexample test through the full offline Notepad E2EE prepare + `conversation.transcribe_voice`
/// pipeline against pinned SHA-256 `HuggingFace` `.gz` archives served over loopback HTTP.
#[test]
#[ignore = "requires RAMFLUX_TINYASR_TEST_MODELS_DIR and RAMFLUX_TINYASR_TEST_FIXTURES_DIR"]
fn real_tinyasr_chinese_english_and_silence_m4a_ogg_e2e() -> TestResult {
    let models_dir = std::env::var("RAMFLUX_TINYASR_TEST_MODELS_DIR")?;
    let fixtures_dir = std::env::var("RAMFLUX_TINYASR_TEST_FIXTURES_DIR")?;
    let models_path = Path::new(&models_dir);
    let fixtures_path = Path::new(&fixtures_dir);

    // Start local HTTP server serving verified .gz archives from models_path and counting requests per file.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let served_files = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let served_srv = Arc::clone(&served_files);
    let srv_root = models_path.to_path_buf();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let http_thread = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else { break };
            if stop_srv.load(Ordering::Relaxed) {
                break;
            }
            let mut req = [0_u8; 2048];
            let Ok(n) = stream.read(&mut req) else { continue };
            let head = String::from_utf8_lossy(&req[..n]);
            let file_name = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .map_or_default(|p| p.trim_start_matches('/').to_owned());
            if file_name.is_empty() {
                continue;
            }
            served_srv
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(file_name.clone());
            let path = srv_root.join(&file_name);
            if let Ok(bytes) = std::fs::read(&path) {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&bytes);
            } else {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
            }
            let _ = stream.flush();
        }
    });

    let base_url = format!("http://{addr}");
    let res = tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let fixture = Box::pin(Fixture::new("real-tinyasr-e2e")).await?;
        let fixture_root = fixture.root.0.to_path_buf();
        let account_id = fixture.client.account_db()?.local_account_id.clone();
        let notepad_id = fixture.client.own_notepad_conversation_id()?;
        let mut account = fixture.into_bus();
        // Force offline Notepad prepare sealing (attachment_plane = None) with large_attachments enabled
        // to prove offline voice send + transcribe together!
        account.client.attachment_plane = None;
        let pin = ed25519_dalek::SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
        let mut pin_hex = String::with_capacity(64);
        for byte in pin {
            use std::fmt::Write as _;
            let _ = write!(&mut pin_hex, "{byte:02x}");
        }
        account.client.account_db()?.persist_client_record(
            crate::attachment_send::CONFIG_DIRECTORY,
            crate::attachment_send::CONFIG_ID,
            &json!({
                "enabled": true,
                "source": "fixture-node",
                "authority_generation": 1,
                "authority_public_key": pin_hex,
                "home_node_id": "fixture-node",
            }),
        )?;
        let mut state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::load(&fixture_root, &[])?,
            config: LocalBusConfig::new(fixture_root.join("bus.sock"), &fixture_root),
            accounts: BTreeMap::from([(account_id.clone(), account)]),
            active_account_id: Some(account_id.clone()),
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut conn = LocalBusConnectionState::new(1, tx);

        // STEP 1 (Negative Control FIRST, before any .tzf.gz pack is cached!):
        // Pure 2.0s digital silence (.m4a AND .ogg) MUST return status == "no_speech", text == ""
        // AND download ONLY the 3 Base Shared Bundle files (ZERO .tzf.gz pack requests!).
        let silence_m4a = std::fs::read(fixtures_path.join("silence_2s.m4a"))?;
        let silence_ogg = std::fs::read(fixtures_path.join("silence_2s.ogg"))?;
        let sil_m4a_out = send_and_transcribe(
            &mut state,
            &mut conn,
            &SendAndTranscribeSpec {
                account_id: &account_id,
                notepad_id: &notepad_id,
                tag: "sil-m4a",
                file_name: "silence.m4a",
                mime: "audio/mp4",
                audio: &silence_m4a,
                base_url: &base_url,
            },
        )
        .await?;
        assert_eq!(sil_m4a_out["status"].as_str(), Some("no_speech"), "sil_m4a: {sil_m4a_out}");
        assert_eq!(sil_m4a_out["text"].as_str(), Some(""));

        let sil_ogg_out = send_and_transcribe(
            &mut state,
            &mut conn,
            &SendAndTranscribeSpec {
                account_id: &account_id,
                notepad_id: &notepad_id,
                tag: "sil-ogg",
                file_name: "silence.ogg",
                mime: "audio/ogg",
                audio: &silence_ogg,
                base_url: &base_url,
            },
        )
        .await?;
        assert_eq!(sil_ogg_out["status"].as_str(), Some("no_speech"), "sil_ogg: {sil_ogg_out}");
        assert_eq!(sil_ogg_out["text"].as_str(), Some(""));

        {
            let fetched =
                served_files.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            assert!(
                !fetched.iter().any(|f| f.ends_with(".tzf.gz")),
                "VAD silence short-circuit must download ZERO .tzf.gz packs, fetched: {fetched:?}"
            );
            assert_eq!(fetched.len(), 3, "expected only 3 base bundle downloads, got {fetched:?}");
        }

        // STEP 2 (Positive Control A — Chinese .m4a AAC-LC & .ogg Opus with auto tinylid):
        let zh_m4a = std::fs::read(fixtures_path.join("zh_speech.m4a"))?;
        let zh_ogg = std::fs::read(fixtures_path.join("zh_speech.ogg"))?;
        let zh_m4a_out = send_and_transcribe(
            &mut state,
            &mut conn,
            &SendAndTranscribeSpec {
                account_id: &account_id,
                notepad_id: &notepad_id,
                tag: "zh-m4a",
                file_name: "zh.m4a",
                mime: "audio/mp4",
                audio: &zh_m4a,
                base_url: &base_url,
            },
        )
        .await?;
        println!("ZH M4A transcript: {zh_m4a_out}");
        assert_eq!(zh_m4a_out["status"].as_str(), Some("ready"));
        assert_eq!(zh_m4a_out["language"].as_str(), Some("zh"));
        assert_eq!(zh_m4a_out["model_pack"].as_str(), Some("zh"));
        let zh_m4a_text = zh_m4a_out["text"].as_str().unwrap_or_default();
        assert!(
            zh_m4a_text.contains("你好")
                || zh_m4a_text.contains("天气")
                || zh_m4a_text.contains("语音"),
            "unexpected Chinese M4A transcript: {zh_m4a_text}"
        );

        let zh_ogg_out = send_and_transcribe(
            &mut state,
            &mut conn,
            &SendAndTranscribeSpec {
                account_id: &account_id,
                notepad_id: &notepad_id,
                tag: "zh-ogg",
                file_name: "zh.ogg",
                mime: "audio/ogg",
                audio: &zh_ogg,
                base_url: &base_url,
            },
        )
        .await?;
        println!("ZH OGG transcript: {zh_ogg_out}");
        assert_eq!(zh_ogg_out["status"].as_str(), Some("ready"));
        assert_eq!(zh_ogg_out["language"].as_str(), Some("zh"));
        assert_eq!(zh_ogg_out["model_pack"].as_str(), Some("zh"));
        let zh_ogg_text = zh_ogg_out["text"].as_str().unwrap_or_default();
        assert!(
            zh_ogg_text.contains("你好")
                || zh_ogg_text.contains("天气")
                || zh_ogg_text.contains("语音"),
            "unexpected Chinese OGG transcript: {zh_ogg_text}"
        );

        // STEP 3 (Positive Control B — English .m4a AAC-LC & .ogg Opus with auto tinylid):
        let en_m4a = std::fs::read(fixtures_path.join("en_speech.m4a"))?;
        let en_ogg = std::fs::read(fixtures_path.join("en_speech.ogg"))?;
        let en_m4a_out = send_and_transcribe(
            &mut state,
            &mut conn,
            &SendAndTranscribeSpec {
                account_id: &account_id,
                notepad_id: &notepad_id,
                tag: "en-m4a",
                file_name: "en.m4a",
                mime: "audio/mp4",
                audio: &en_m4a,
                base_url: &base_url,
            },
        )
        .await?;
        println!("EN M4A transcript: {en_m4a_out}");
        assert_eq!(en_m4a_out["status"].as_str(), Some("ready"));
        assert_eq!(en_m4a_out["language"].as_str(), Some("en"));
        assert_eq!(en_m4a_out["model_pack"].as_str(), Some("en-ru-uk"));
        let en_m4a_lower = en_m4a_out["text"].as_str().unwrap_or_default().to_ascii_lowercase();
        assert!(
            en_m4a_lower.contains("hello") && en_m4a_lower.contains("weather"),
            "unexpected English M4A transcript: {en_m4a_lower}"
        );

        let en_ogg_out = send_and_transcribe(
            &mut state,
            &mut conn,
            &SendAndTranscribeSpec {
                account_id: &account_id,
                notepad_id: &notepad_id,
                tag: "en-ogg",
                file_name: "en.ogg",
                mime: "audio/ogg",
                audio: &en_ogg,
                base_url: &base_url,
            },
        )
        .await?;
        println!("EN OGG transcript: {en_ogg_out}");
        assert_eq!(en_ogg_out["status"].as_str(), Some("ready"));
        assert_eq!(en_ogg_out["language"].as_str(), Some("en"));
        assert_eq!(en_ogg_out["model_pack"].as_str(), Some("en-ru-uk"));
        let en_ogg_lower = en_ogg_out["text"].as_str().unwrap_or_default().to_ascii_lowercase();
        assert!(
            en_ogg_lower.contains("hello") && en_ogg_lower.contains("weather"),
            "unexpected English OGG transcript: {en_ogg_lower}"
        );

        // STEP 4 (Cache Hit + Read-Model Hydration + Delete Scrub Verification):
        let en_mid = en_ogg_out["message_id"].as_str().ok_or("en_mid")?.to_owned();
        let before_downloads =
            served_files.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len();
        let second_call = dispatch_local_bus_request(
            &LocalBusFrame::request(
                "req-tr-en-cached",
                Some(account_id.clone()),
                "v1",
                "conversation.transcribe_voice",
                json!({
                    "conversation_id": notepad_id,
                    "message_id": en_mid,
                }),
            ),
            &mut state,
            &mut conn,
        )
        .await?
        .response_body;
        assert_eq!(second_call["cached"].as_bool(), Some(true));
        assert_eq!(second_call["text"], en_ogg_out["text"]);
        assert_eq!(
            served_files.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len(),
            before_downloads
        );

        // Verify MessageView hydration and voice.asr_models.status!
        {
            let acc = state.accounts.get(&account_id).ok_or("missing account")?;
            let detail = acc.client.generated_message_detail(&notepad_id, &en_mid)?;
            assert_eq!(
                detail.message.voice_transcript.as_ref().map(|v| v.text.as_str()),
                en_ogg_out["text"].as_str()
            );
        }
        let st = models_status_json(&fixture_root);
        assert_eq!(st["base_ready"].as_bool(), Some(true));
        assert_eq!(st["installed_packs"], json!(["en-ru-uk", "zh"]));

        Ok::<_, Box<dyn std::error::Error>>(())
    });

    stop.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(addr);
    let _ = http_thread.join();
    res
}
