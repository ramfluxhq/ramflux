// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pure-Rust voice container decoding (`.ogg` Opus, `.m4a`/`.mp4` AAC-LC, `.wav` PCM) into
//! 16,000 Hz mono `f32` PCM (`[-1.0, 1.0]`) with fail-closed validation and 30-minute bounds.

use std::io::Cursor;

use symphonia::core::codecs::CodecParameters;
use symphonia::core::codecs::audio::{AudioDecoderOptions, CODEC_ID_NULL_AUDIO};
use symphonia::core::errors::Error as SymphoniaError;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatOptions, TrackType};
use symphonia::core::io::{MediaSourceStream, MediaSourceStreamOptions};
use symphonia::core::meta::MetadataOptions;
use zeroize::{Zeroize, Zeroizing};

use super::VoiceAsrError;

/// Target sample rate expected by `tinyasr`, `tinylid`, and `Silero VAD`.
pub(crate) const TARGET_SAMPLE_RATE: u32 = 16_000;
/// Hard cap on compressed voice-note byte input (`64 MiB`).
pub(crate) const MAX_VOICE_AUDIO_BYTES: usize = 64 * 1024 * 1024;
/// Maximum allowed decoded audio duration (`30 minutes` = `1,800,000 ms`).
pub(crate) const MAX_VOICE_DURATION_MS: u64 = 30 * 60 * 1_000;
/// Maximum allowed decoded 16 kHz mono samples (`28,800,000`).
pub(crate) const MAX_SAMPLES_16K: usize = 30 * 60 * 16_000;
/// Maximum reassembled Ogg Opus packet size (`2 MiB`).
const MAX_OGG_PACKET_BYTES: usize = 2 * 1024 * 1024;
/// Maximum decoded 16 kHz samples per single Opus packet (`120 ms` = `1,920` samples/channel).
const MAX_OPUS_FRAME_SAMPLES_16K: usize = 1_920;

/// Verified 16 kHz mono `f32` audio buffer and duration.
#[derive(Clone, Debug)]
pub(crate) struct DecodedAudio {
    pub samples_16k: Vec<f32>,
    pub duration_ms: u64,
}

impl Drop for DecodedAudio {
    fn drop(&mut self) {
        self.samples_16k.zeroize();
    }
}

/// Decodes an E2EE-decrypted voice note (`.ogg` Opus, `.m4a` AAC-LC, or `.wav` PCM) to
/// `16,000 Hz` mono `f32` PCM (`[-1.0, 1.0]`).
///
/// # Errors
/// Fails closed with [`VoiceAsrError::AudioInvalid`] on empty, malformed, non-audio, or
/// non-finite samples, and [`VoiceAsrError::AudioTooLong`] if decoded duration exceeds 30 minutes.
pub fn decode_voice_audio_16k(
    bytes: &[u8],
    mime_hint: &str,
) -> Result<DecodedAudio, VoiceAsrError> {
    if bytes.is_empty() || bytes.len() > MAX_VOICE_AUDIO_BYTES {
        return Err(VoiceAsrError::AudioInvalid("voice audio payload is empty or oversized"));
    }
    let normalized_mime =
        mime_hint.split(';').next().unwrap_or(mime_hint).trim().to_ascii_lowercase();
    if !normalized_mime.is_empty() && !is_supported_audio_mime(&normalized_mime) {
        return Err(VoiceAsrError::AudioInvalid("unsupported non-audio MIME type"));
    }

    let samples_16k = if bytes.starts_with(b"OggS") {
        decode_ogg_opus_16k(bytes)?
    } else if is_riff_wave(bytes) || is_iso_mp4(bytes) || is_symphonia_mime(&normalized_mime) {
        decode_symphonia_16k(bytes, &normalized_mime)?
    } else {
        return Err(VoiceAsrError::AudioInvalid("unrecognized voice audio container"));
    };

    if samples_16k.is_empty() {
        return Err(VoiceAsrError::AudioInvalid("decoded audio contains zero samples"));
    }
    if samples_16k.len() > MAX_SAMPLES_16K {
        return Err(VoiceAsrError::AudioTooLong);
    }
    let duration_ms = u64::try_from(samples_16k.len())
        .unwrap_or(0)
        .saturating_mul(1_000)
        .div_ceil(u64::from(TARGET_SAMPLE_RATE));
    if duration_ms > MAX_VOICE_DURATION_MS {
        return Err(VoiceAsrError::AudioTooLong);
    }
    Ok(DecodedAudio { samples_16k, duration_ms })
}

/// Returns whether `mime` (normalized or with parameters) is a supported voice-note audio MIME.
#[must_use]
pub fn is_supported_audio_mime(mime: &str) -> bool {
    let base = mime.split(';').next().unwrap_or(mime).trim().to_ascii_lowercase();
    matches!(
        base.as_str(),
        "audio/ogg"
            | "application/ogg"
            | "audio/opus"
            | "audio/mp4"
            | "audio/m4a"
            | "audio/x-m4a"
            | "audio/aac"
            | "audio/mp4a-latm"
            | "audio/wav"
            | "audio/x-wav"
            | "audio/wave"
            | "audio/vnd.wave"
    )
}

fn is_symphonia_mime(mime: &str) -> bool {
    matches!(
        mime,
        "audio/mp4"
            | "audio/m4a"
            | "audio/x-m4a"
            | "audio/aac"
            | "audio/mp4a-latm"
            | "audio/wav"
            | "audio/x-wav"
            | "audio/wave"
            | "audio/vnd.wave"
    )
}

fn is_riff_wave(bytes: &[u8]) -> bool {
    bytes.len() >= 12
        && bytes.get(..4) == Some(b"RIFF".as_slice())
        && bytes.get(8..12) == Some(b"WAVE".as_slice())
}

fn is_iso_mp4(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && bytes.get(4..8) == Some(b"ftyp".as_slice())
}

/// Strict RFC 3533 + RFC 7845 Ogg Opus demuxer and 16 kHz libopus decoder.
#[allow(clippy::too_many_lines)]
fn decode_ogg_opus_16k(bytes: &[u8]) -> Result<Vec<f32>, VoiceAsrError> {
    let mut pos = 0_usize;
    let mut stream_serial: Option<u32> = None;
    let mut packet_buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut packet_index = 0_u64;
    let mut decoder: Option<(opus::Decoder, usize)> = None;
    let mut pre_skip_48k = 0_u64;
    let mut pre_skip_remaining_16k = 0_usize;
    let mut final_granule_48k: Option<u64> = None;
    let mut out_16k: Vec<f32> = Vec::new();
    let mut decode_scratch: Zeroizing<Vec<f32>> = Zeroizing::new(Vec::new());

    while pos < bytes.len() {
        let header = bytes
            .get(pos..pos.saturating_add(27))
            .ok_or(VoiceAsrError::AudioInvalid("truncated Ogg page header"))?;
        if header.get(..4) != Some(b"OggS".as_slice()) || header.get(4).copied() != Some(0) {
            return Err(VoiceAsrError::AudioInvalid("invalid Ogg capture pattern or version"));
        }
        let header_type = header.get(5).copied().unwrap_or(0);
        let granule_raw = u64::from_le_bytes(
            header
                .get(6..14)
                .and_then(|s| <[u8; 8]>::try_from(s).ok())
                .ok_or(VoiceAsrError::AudioInvalid("ogg granule"))?,
        );
        let serial = u32::from_le_bytes(
            header
                .get(14..18)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .ok_or(VoiceAsrError::AudioInvalid("ogg serial"))?,
        );
        let expected_crc = u32::from_le_bytes(
            header
                .get(22..26)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .ok_or(VoiceAsrError::AudioInvalid("ogg crc"))?,
        );
        let page_segments = usize::from(header.get(26).copied().unwrap_or(0));
        let seg_table_end = pos
            .checked_add(27)
            .and_then(|v| v.checked_add(page_segments))
            .ok_or(VoiceAsrError::AudioInvalid("ogg segment overflow"))?;
        let seg_table = bytes
            .get(pos.saturating_add(27)..seg_table_end)
            .ok_or(VoiceAsrError::AudioInvalid("truncated Ogg segment table"))?;
        let body_len: usize = seg_table.iter().map(|&b| usize::from(b)).sum();
        let page_end = seg_table_end
            .checked_add(body_len)
            .ok_or(VoiceAsrError::AudioInvalid("ogg page body overflow"))?;
        let page_bytes = bytes
            .get(pos..page_end)
            .ok_or(VoiceAsrError::AudioInvalid("truncated Ogg page body"))?;
        if ogg_crc32(page_bytes) != expected_crc {
            return Err(VoiceAsrError::AudioInvalid("Ogg page CRC-32 mismatch"));
        }
        pos = page_end;

        match stream_serial {
            None => {
                if (header_type & 0x02) == 0 {
                    return Err(VoiceAsrError::AudioInvalid("Ogg BOS flag missing on first page"));
                }
                stream_serial = Some(serial);
            }
            Some(active) if active != serial => continue,
            Some(_) => {}
        }

        if (header_type & 0x01) != 0 && packet_buf.is_empty() {
            return Err(VoiceAsrError::AudioInvalid("unexpected Ogg continued packet flag"));
        }
        if (header_type & 0x04) != 0 && granule_raw != u64::MAX {
            final_granule_48k = Some(granule_raw);
        }

        let mut seg_cursor = seg_table_end;
        for &seg_len_u8 in seg_table {
            let seg_len = usize::from(seg_len_u8);
            let seg_slice = bytes
                .get(seg_cursor..seg_cursor.saturating_add(seg_len))
                .ok_or(VoiceAsrError::AudioInvalid("ogg segment slice"))?;
            seg_cursor = seg_cursor.saturating_add(seg_len);
            if packet_buf.len().saturating_add(seg_len) > MAX_OGG_PACKET_BYTES {
                return Err(VoiceAsrError::AudioInvalid("Ogg Opus packet exceeds 2 MiB"));
            }
            packet_buf.extend_from_slice(seg_slice);

            if seg_len_u8 < 255 {
                match packet_index {
                    0 => {
                        let (channels, skip_48k) = parse_opus_head(&packet_buf)?;
                        let opus_channels = if channels == 1 {
                            opus::Channels::Mono
                        } else {
                            opus::Channels::Stereo
                        };
                        let dec = opus::Decoder::new(TARGET_SAMPLE_RATE, opus_channels)
                            .map_err(|_| VoiceAsrError::AudioInvalid("opus decoder init failed"))?;
                        pre_skip_48k = u64::from(skip_48k);
                        pre_skip_remaining_16k = usize::from(skip_48k) / 3;
                        *decode_scratch = vec![0.0_f32; MAX_OPUS_FRAME_SAMPLES_16K * channels];
                        decoder = Some((dec, channels));
                    }
                    1 => {
                        if !packet_buf.starts_with(b"OpusTags") {
                            return Err(VoiceAsrError::AudioInvalid("missing OpusTags packet"));
                        }
                    }
                    _ => {
                        if !packet_buf.is_empty() {
                            let (dec, channels) = decoder
                                .as_mut()
                                .ok_or(VoiceAsrError::AudioInvalid("OpusHead missing"))?;
                            let decoded_frames =
                                dec.decode_float(&packet_buf, &mut decode_scratch, false).map_err(
                                    |_| VoiceAsrError::AudioInvalid("Opus frame decode failed"),
                                )?;
                            append_opus_pcm(
                                &decode_scratch,
                                decoded_frames,
                                *channels,
                                &mut pre_skip_remaining_16k,
                                &mut out_16k,
                            )?;
                        }
                    }
                }
                packet_buf.clear();
                packet_index = packet_index.saturating_add(1);
            }
        }
    }

    if packet_index < 2 || decoder.is_none() {
        return Err(VoiceAsrError::AudioInvalid("incomplete Ogg Opus stream"));
    }
    if let Some(granule) = final_granule_48k {
        let valid_48k = granule.saturating_sub(pre_skip_48k);
        let valid_16k = usize::try_from(valid_48k / 3).unwrap_or(out_16k.len());
        if valid_16k < out_16k.len() {
            out_16k.truncate(valid_16k);
        }
    }
    Ok(out_16k)
}

fn parse_opus_head(packet: &[u8]) -> Result<(usize, u16), VoiceAsrError> {
    if packet.len() < 19 || packet.get(..8) != Some(b"OpusHead".as_slice()) {
        return Err(VoiceAsrError::AudioInvalid("invalid OpusHead header"));
    }
    let version = packet.get(8).copied().unwrap_or(0);
    if (version & 0xf0) != 0 {
        return Err(VoiceAsrError::AudioInvalid("unsupported OpusHead major version"));
    }
    let channels = usize::from(packet.get(9).copied().unwrap_or(0));
    let mapping_family = packet.get(18).copied().unwrap_or(255);
    if !(1..=2).contains(&channels) || mapping_family != 0 {
        return Err(VoiceAsrError::AudioInvalid("unsupported Opus channel mapping"));
    }
    let pre_skip = u16::from_le_bytes(
        packet
            .get(10..12)
            .and_then(|s| <[u8; 2]>::try_from(s).ok())
            .ok_or(VoiceAsrError::AudioInvalid("OpusHead pre_skip"))?,
    );
    Ok((channels, pre_skip))
}

fn append_opus_pcm(
    interleaved: &[f32],
    frames: usize,
    channels: usize,
    pre_skip_remaining: &mut usize,
    out_16k: &mut Vec<f32>,
) -> Result<(), VoiceAsrError> {
    for frame_idx in 0..frames {
        let sample = if channels == 1 {
            *interleaved
                .get(frame_idx)
                .ok_or(VoiceAsrError::AudioInvalid("opus mono frame bounds"))?
        } else {
            let base = frame_idx.saturating_mul(2);
            let left = *interleaved
                .get(base)
                .ok_or(VoiceAsrError::AudioInvalid("opus stereo left bounds"))?;
            let right = *interleaved
                .get(base.saturating_add(1))
                .ok_or(VoiceAsrError::AudioInvalid("opus stereo right bounds"))?;
            f32::midpoint(left, right)
        };
        if !sample.is_finite() {
            return Err(VoiceAsrError::AudioInvalid("non-finite Opus PCM sample"));
        }
        if *pre_skip_remaining > 0 {
            *pre_skip_remaining -= 1;
            continue;
        }
        if out_16k.len() >= MAX_SAMPLES_16K {
            return Err(VoiceAsrError::AudioTooLong);
        }
        out_16k.push(sample.clamp(-1.0, 1.0));
    }
    Ok(())
}

/// Computes the standard Ogg framing CRC-32 (`0x04C1_1DB7` MSB-first, zeroing bytes `22..26`).
fn ogg_crc32(page: &[u8]) -> u32 {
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

/// Decodes `.m4a` (ISO-MP4 AAC-LC) or `.wav` (PCM) via `symphonia` and resamples to 16 kHz mono.
fn decode_symphonia_16k(bytes: &[u8], mime: &str) -> Result<Vec<f32>, VoiceAsrError> {
    let cursor = Cursor::new(Zeroizing::new(bytes.to_vec()));
    let mss = MediaSourceStream::new(Box::new(cursor), MediaSourceStreamOptions::default());
    let mut hint = Hint::new();
    if is_riff_wave(bytes) || mime.contains("wav") {
        hint.with_extension("wav");
    } else if is_iso_mp4(bytes)
        || mime.contains("m4a")
        || mime.contains("mp4")
        || mime.contains("aac")
    {
        hint.with_extension("m4a");
    }

    let mut format = symphonia::default::get_probe()
        .probe(&hint, mss, FormatOptions::default(), MetadataOptions::default())
        .map_err(|_| VoiceAsrError::AudioInvalid("unsupported or corrupted media container"))?;
    let (track_id, audio_params) = format
        .default_track(TrackType::Audio)
        .and_then(|t| match &t.codec_params {
            Some(CodecParameters::Audio(params)) if params.codec != CODEC_ID_NULL_AUDIO => {
                Some((t.id, params.clone()))
            }
            _ => None,
        })
        .ok_or(VoiceAsrError::AudioInvalid("no decodable audio track found"))?;
    let mut decoder = symphonia::default::get_codecs()
        .make_audio_decoder(&audio_params, &AudioDecoderOptions::default())
        .map_err(|_| VoiceAsrError::AudioInvalid("unsupported audio codec"))?;

    let mut source_rate: Option<u32> = None;
    let mut mono_src: Zeroizing<Vec<f32>> = Zeroizing::new(Vec::new());
    let mut interleaved: Zeroizing<Vec<f32>> = Zeroizing::new(Vec::new());

    loop {
        let packet = match format.next_packet() {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(SymphoniaError::IoError(err))
                if err.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break;
            }
            Err(SymphoniaError::ResetRequired) => {
                return Err(VoiceAsrError::AudioInvalid("mid-stream codec reset unsupported"));
            }
            Err(_) => return Err(VoiceAsrError::AudioInvalid("corrupted media packet stream")),
        };
        if packet.track_id != track_id {
            continue;
        }
        let pcm_buf = match decoder.decode(&packet) {
            Ok(buf) => buf,
            Err(SymphoniaError::DecodeError(_)) => continue,
            Err(_) => return Err(VoiceAsrError::AudioInvalid("audio frame decode failed")),
        };
        let spec = pcm_buf.spec();
        let rate = spec.rate();
        let channels = spec.channels().count();
        if !(4_000..=192_000).contains(&rate) || !(1..=8).contains(&channels) {
            return Err(VoiceAsrError::AudioInvalid("unsupported sample rate or channel count"));
        }
        if let Some(prev_rate) = source_rate {
            if prev_rate != rate {
                return Err(VoiceAsrError::AudioInvalid("variable sample rate unsupported"));
            }
        } else {
            source_rate = Some(rate);
        }
        let max_src_samples =
            usize::try_from(u64::from(rate).saturating_mul(MAX_VOICE_DURATION_MS / 1_000))
                .unwrap_or(MAX_SAMPLES_16K);
        interleaved.clear();
        pcm_buf.copy_to_vec_interleaved::<f32>(&mut interleaved);
        if interleaved.iter().any(|s| !s.is_finite()) {
            return Err(VoiceAsrError::AudioInvalid("non-finite decoded PCM sample"));
        }
        let ch_u8 =
            u8::try_from(channels).map_err(|_| VoiceAsrError::AudioInvalid("channel count"))?;
        let inv_ch = 1.0_f32 / f32::from(ch_u8);
        for frame in interleaved.chunks_exact(channels) {
            if mono_src.len() >= max_src_samples {
                return Err(VoiceAsrError::AudioTooLong);
            }
            let sum: f32 = frame.iter().copied().sum();
            mono_src.push((sum * inv_ch).clamp(-1.0, 1.0));
        }
    }

    let rate = source_rate.ok_or(VoiceAsrError::AudioInvalid("audio stream had no frames"))?;
    if mono_src.is_empty() {
        return Err(VoiceAsrError::AudioInvalid("audio stream yielded zero samples"));
    }
    if rate == TARGET_SAMPLE_RATE {
        return Ok(std::mem::take(&mut *mono_src));
    }
    resample_sinc_16k(&mono_src, rate)
}

/// Anti-aliased 48-crossing Blackman-Harris windowed-sinc resampler to `16,000 Hz` mono `f32`.
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn resample_sinc_16k(input: &[f32], src_rate: u32) -> Result<Vec<f32>, VoiceAsrError> {
    const HALF_TAPS: isize = 24;
    if input.is_empty() || !(4_000..=192_000).contains(&src_rate) {
        return Err(VoiceAsrError::AudioInvalid("invalid resample parameters"));
    }
    if src_rate == TARGET_SAMPLE_RATE {
        return Ok(input.to_vec());
    }
    let ratio = f64::from(TARGET_SAMPLE_RATE) / f64::from(src_rate);
    let out_len_f = (input.len() as f64) * ratio;
    if !out_len_f.is_finite() || out_len_f < 1.0 {
        return Err(VoiceAsrError::AudioInvalid("resampled clip too short"));
    }
    let out_len = (out_len_f.round() as usize).max(1);
    if out_len > MAX_SAMPLES_16K {
        return Err(VoiceAsrError::AudioTooLong);
    }
    // Normalized cutoff relative to input Nyquist (prevents aliasing when downsampling).
    let cutoff = 0.92_f64 * ratio.min(1.0);
    let half_width = (HALF_TAPS as f64) / cutoff;
    let max_radius = half_width.ceil() as isize;
    let step_in = f64::from(src_rate) / f64::from(TARGET_SAMPLE_RATE);
    let n_in = input.len().cast_signed();

    let mut out = Vec::with_capacity(out_len);
    for out_idx in 0..out_len {
        let center = (out_idx as f64) * step_in;
        let center_i = center.floor() as isize;
        let start = (center_i - max_radius).max(0);
        let end = (center_i + max_radius + 1).min(n_in - 1);
        let mut acc = 0.0_f64;
        let mut weight_sum = 0.0_f64;
        for idx in start..=end {
            let delta = (idx as f64) - center;
            let norm_x = delta / half_width;
            if norm_x.abs() >= 1.0 {
                continue;
            }
            let x = delta * cutoff;
            let sinc = if x.abs() < 1.0e-9 {
                1.0
            } else {
                let pi_x = std::f64::consts::PI * x;
                pi_x.sin() / pi_x
            };
            // 4-term Blackman-Harris window over u in [0, 1].
            let u = f64::midpoint(norm_x, 1.0);
            let two_pi = 2.0 * std::f64::consts::PI * u;
            let window = 0.35875 - 0.48829 * two_pi.cos() + 0.14128 * (2.0 * two_pi).cos()
                - 0.01168 * (3.0 * two_pi).cos();
            let w = sinc * window * cutoff;
            if let Some(&sample) = usize::try_from(idx).ok().and_then(|u_idx| input.get(u_idx)) {
                acc += f64::from(sample) * w;
                weight_sum += w;
            }
        }
        let val = if weight_sum.abs() > 1.0e-9 { acc / weight_sum } else { 0.0 };
        out.push((val as f32).clamp(-1.0, 1.0));
    }
    Ok(out)
}
