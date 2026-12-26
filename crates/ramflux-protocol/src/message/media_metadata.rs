// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared bounds for untrusted media hints and Voice Note metadata, independent of container I/O.
use super::validation::ValidationError;

/// Maximum media / Voice Note duration in milliseconds (24 hours).
pub const MAX_MEDIA_DURATION_MS: u64 = 86_400_000;
/// Maximum normalized amplitude sample buckets in a Voice Note `waveform`.
pub const MAX_WAVEFORM_SAMPLES: usize = 100;
/// Recommended default sample bucket count for newly recorded Voice Notes.
pub const DEFAULT_WAVEFORM_SAMPLES: usize = 64;
/// Maximum normalized amplitude value per `u8` bucket (`0..=100`).
pub const MAX_WAVEFORM_AMPLITUDE: u8 = 100;

/// Approved audio container MIME types for Voice Notes (`audio/ogg` Opus and mobile `mp4`/`m4a`/AAC).
pub const VOICE_NOTE_AUDIO_MIMES: &[&str] =
    &["audio/ogg", "audio/opus", "audio/mp4", "audio/m4a", "audio/x-m4a", "audio/aac"];

/// Input fields validated across wire `MediaRef`, generated `Message`, and SDK prepare/group bounds.
#[derive(Clone, Copy, Debug)]
pub struct MediaMetadataFields<'a> {
    pub mime_type: &'a str,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    pub animated: Option<bool>,
    pub voice_note: Option<bool>,
    pub waveform: Option<&'a [u8]>,
    pub has_thumbnail: bool,
}

/// Validate paired, optional media dimensions. Absence means unknown.
/// # Errors
/// Rejects partial dimensions, zero, or either dimension above 32768 pixels.
pub fn validate_dimensions(width: Option<u32>, height: Option<u32>) -> Result<(), ValidationError> {
    match (width, height) {
        (None, None) => Ok(()),
        (Some(w), Some(h)) if (1..=32768).contains(&w) && (1..=32768).contains(&h) => Ok(()),
        _ => Err(ValidationError::Content),
    }
}

/// Validate an optional media duration in milliseconds.
/// # Errors
/// Rejects zero or durations exceeding [`MAX_MEDIA_DURATION_MS`] (`1..=86_400_000`).
pub fn validate_duration_ms(duration_ms: Option<u64>) -> Result<(), ValidationError> {
    match duration_ms {
        None => Ok(()),
        Some(ms) if (1..=MAX_MEDIA_DURATION_MS).contains(&ms) => Ok(()),
        _ => Err(ValidationError::Content),
    }
}

/// Validate a Voice Note normalized amplitude waveform (`1..=100` buckets, each `0..=100`).
/// # Errors
/// Returns [`ValidationError::Content`] for empty or out-of-range (`> 100`) buckets, and
/// [`ValidationError::Limit`] when sample count exceeds [`MAX_WAVEFORM_SAMPLES`].
pub fn validate_waveform(waveform: &[u8]) -> Result<(), ValidationError> {
    if waveform.is_empty() {
        return Err(ValidationError::Content);
    }
    if waveform.len() > MAX_WAVEFORM_SAMPLES {
        return Err(ValidationError::Limit);
    }
    if waveform.iter().any(|&sample| sample > MAX_WAVEFORM_AMPLITUDE) {
        return Err(ValidationError::Content);
    }
    Ok(())
}

/// True when `mime_type` is an allowed Voice Note audio container MIME (optionally carrying
/// canonical `; codecs=opus` / `; codecs=mp4a.40.2` parameters without arbitrary tokens).
#[must_use]
pub fn is_voice_note_mime(mime_type: &str) -> bool {
    let trimmed = mime_type.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.bytes().any(|b| b.is_ascii_control() || !b.is_ascii())
    {
        return false;
    }
    let mut parts = trimmed.split(';');
    let Some(base_raw) = parts.next() else {
        return false;
    };
    let base = base_raw.trim().to_ascii_lowercase();
    if !VOICE_NOTE_AUDIO_MIMES.contains(&base.as_str()) {
        return false;
    }
    for raw_param in parts {
        let param = raw_param.trim().to_ascii_lowercase();
        let Some((key, val)) = param.split_once('=') else {
            return false;
        };
        if key.trim() != "codecs" {
            return false;
        }
        let codec = val.trim().trim_matches('"');
        let allowed = match base.as_str() {
            "audio/ogg" | "audio/opus" => codec == "opus",
            "audio/mp4" | "audio/m4a" | "audio/x-m4a" | "audio/aac" => {
                matches!(codec, "opus" | "aac" | "mp4a.40.2" | "mp4a.40.5" | "mp4a.40.29")
            }
            _ => false,
        };
        if !allowed {
            return false;
        }
    }
    true
}

/// Validate complete media + Voice Note invariants.
///
/// - Canonical wire representation omits `voice_note` (`None`) for non-voice attachments;
///   explicit `voice_note == Some(false)` is rejected as non-canonical.
/// - `waveform` is permitted only when `voice_note == Some(true)`.
/// - `voice_note == Some(true)` requires an allowlisted audio MIME, `duration_ms` in
///   `1..=86_400_000`, no visual dimensions, `animated != Some(true)`, and no image thumbnail.
///
/// # Errors
/// Returns [`ValidationError::Content`] or [`ValidationError::Limit`] on invalid metadata.
pub fn validate_media_fields(fields: MediaMetadataFields<'_>) -> Result<(), ValidationError> {
    validate_dimensions(fields.width, fields.height)?;
    validate_duration_ms(fields.duration_ms)?;
    match fields.voice_note {
        None => {
            if fields.waveform.is_some() {
                return Err(ValidationError::Content);
            }
            Ok(())
        }
        Some(false) => Err(ValidationError::Content),
        Some(true) => {
            if !is_voice_note_mime(fields.mime_type)
                || fields.duration_ms.is_none()
                || fields.width.is_some()
                || fields.height.is_some()
                || fields.animated == Some(true)
                || fields.has_thumbnail
            {
                return Err(ValidationError::Content);
            }
            if let Some(waveform) = fields.waveform {
                validate_waveform(waveform)?;
            }
            Ok(())
        }
    }
}

/// Format a positive millisecond duration as `"M:SS"` (or `"H:MM:SS"` for >= 1 hour).
/// Sub-second clips (`1..=999ms`) round up to `"0:01"` so previews never display `"0:00"`.
#[must_use]
pub fn format_voice_duration(duration_ms: u64) -> String {
    let total_secs = if duration_ms == 0 { 0 } else { (duration_ms / 1_000).max(1) };
    let hours = total_secs / 3_600;
    let minutes = (total_secs % 3_600) / 60;
    let seconds = total_secs % 60;
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

/// Canonical plain-text preview fallback for Voice Note rows (`"Voice message (0:12)"`).
/// Native GUI adapters localize using structured `kind == "voice_note"` + `duration_ms`.
#[must_use]
pub fn default_voice_note_preview_label(duration_ms: Option<u64>) -> String {
    match duration_ms.filter(|&ms| ms > 0) {
        Some(ms) => format!("Voice message ({})", format_voice_duration(ms)),
        None => "Voice message".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_note_validation_accepts_ogg_mp4_m4a_and_rejects_spoofed_mimes_or_bad_waveforms() {
        for mime in [
            "audio/ogg",
            "audio/ogg; codecs=opus",
            "audio/opus",
            "audio/mp4",
            "audio/mp4; codecs=\"mp4a.40.2\"",
            "audio/m4a",
            "audio/x-m4a",
            "audio/aac",
        ] {
            assert!(is_voice_note_mime(mime), "expected {mime} to be admitted");
            assert_eq!(
                validate_media_fields(MediaMetadataFields {
                    mime_type: mime,
                    width: None,
                    height: None,
                    duration_ms: Some(12_340),
                    animated: None,
                    voice_note: Some(true),
                    waveform: Some(&[0, 15, 64, 100]),
                    has_thumbnail: false,
                }),
                Ok(())
            );
        }

        // Negative control 1: non-audio MIME spoofing voice_note=true is rejected.
        for bad_mime in [
            "application/pdf",
            "image/png",
            "video/mp4",
            "text/plain",
            "application/octet-stream",
            "audio/ogg; codecs=vorbis",
            "",
        ] {
            assert!(!is_voice_note_mime(bad_mime), "expected {bad_mime} to be rejected");
            assert_eq!(
                validate_media_fields(MediaMetadataFields {
                    mime_type: bad_mime,
                    width: None,
                    height: None,
                    duration_ms: Some(5_000),
                    animated: None,
                    voice_note: Some(true),
                    waveform: Some(&[20, 40]),
                    has_thumbnail: false,
                }),
                Err(ValidationError::Content)
            );
        }

        // Negative control 2: empty, oversized (>100), or out-of-range (>100) waveform rejected.
        assert_eq!(validate_waveform(&[]), Err(ValidationError::Content));
        assert_eq!(validate_waveform(&[50; 100]), Ok(()));
        assert_eq!(validate_waveform(&[50; 101]), Err(ValidationError::Limit));
        assert_eq!(validate_waveform(&[0, 100, 101]), Err(ValidationError::Content));

        // Negative control 3: missing/zero/over-24h duration_ms or non-voice waveform rejected.
        for bad_duration in [None, Some(0), Some(MAX_MEDIA_DURATION_MS + 1)] {
            assert_eq!(
                validate_media_fields(MediaMetadataFields {
                    mime_type: "audio/ogg",
                    width: None,
                    height: None,
                    duration_ms: bad_duration,
                    animated: None,
                    voice_note: Some(true),
                    waveform: Some(&[10, 20]),
                    has_thumbnail: false,
                }),
                Err(ValidationError::Content)
            );
        }
        assert_eq!(
            validate_media_fields(MediaMetadataFields {
                mime_type: "audio/ogg",
                width: None,
                height: None,
                duration_ms: Some(4_000),
                animated: None,
                voice_note: None,
                waveform: Some(&[10, 20]),
                has_thumbnail: false,
            }),
            Err(ValidationError::Content)
        );
    }
}
