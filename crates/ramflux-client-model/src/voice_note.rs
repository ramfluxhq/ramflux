// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared Voice Note duration formatting and conversation-list preview presentation.

/// Summary facts for one Voice Note attachment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoiceNoteSummary {
    pub duration_ms: u64,
    pub waveform: Vec<u8>,
    pub played: bool,
}

impl VoiceNoteSummary {
    #[must_use]
    pub const fn new(duration_ms: u64) -> Self {
        Self { duration_ms, waveform: Vec::new(), played: false }
    }

    #[must_use]
    pub fn format_duration(duration_ms: u64) -> String {
        format_duration(duration_ms)
    }

    #[must_use]
    pub fn duration_text(&self) -> String {
        format_duration(self.duration_ms)
    }

    #[must_use]
    pub fn default_preview_label(&self) -> String {
        default_preview_label((self.duration_ms > 0).then_some(self.duration_ms))
    }
}

/// Format a positive millisecond duration as `"M:SS"` (or `"H:MM:SS"` for >= 1 hour).
/// Sub-second clips (`1..=999ms`) round up to `"0:01"` so previews never display `"0:00"`.
#[must_use]
pub fn format_duration(duration_ms: u64) -> String {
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
pub fn default_preview_label(duration_ms: Option<u64>) -> String {
    match duration_ms.filter(|&ms| ms > 0) {
        Some(ms) => format!("Voice message ({})", format_duration(ms)),
        None => "Voice message".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_and_preview_labels_format_subsecond_minute_and_hour_clips() {
        assert_eq!(format_duration(250), "0:01");
        assert_eq!(format_duration(12_340), "0:12");
        assert_eq!(format_duration(65_000), "1:05");
        assert_eq!(format_duration(3_661_000), "1:01:01");
        assert_eq!(default_preview_label(Some(12_340)), "Voice message (0:12)");
        assert_eq!(default_preview_label(None), "Voice message");
    }
}
