// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Embedded pure-Rust `TinyASR` offline E2EE voice-note speech-to-text subsystem.

pub(crate) mod audio;
pub(crate) mod cache;
pub(crate) mod engine;
pub(crate) mod manifest;
#[cfg(test)]
mod tests;

use serde_json::json;

use crate::SdkError;
use crate::bindings::{AdapterError, ErrorDetails, GeneratedErrorCode};

/// Typed fail-closed errors returned by audio decoding, model verification, or ASR execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum VoiceAsrError {
    AudioInvalid(&'static str),
    AudioTooLong,
    AttachmentUnavailableOffline,
    AttachmentFetchFailed(&'static str),
    UnsupportedLanguage,
    ModelIntegrityFailed,
    ModelDownloadFailed(&'static str),
    ModelLoadFailed(&'static str),
    CacheIo(&'static str),
    WorkerCancelled,
}

impl VoiceAsrError {
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::AudioInvalid(_) => "voice_audio_invalid",
            Self::AudioTooLong => "voice_audio_too_long",
            Self::AttachmentUnavailableOffline => "attachment_unavailable_offline",
            Self::AttachmentFetchFailed(code) => code,
            Self::UnsupportedLanguage => "unsupported_language",
            Self::ModelIntegrityFailed => "asr_model_integrity_failed",
            Self::ModelDownloadFailed(_) => "asr_model_download_failed",
            Self::ModelLoadFailed(_) => "asr_model_load_failed",
            Self::CacheIo(_) => "asr_model_cache_io",
            Self::WorkerCancelled => "asr_worker_cancelled",
        }
    }

    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self {
            Self::AudioInvalid(msg)
            | Self::AttachmentFetchFailed(msg)
            | Self::ModelDownloadFailed(msg)
            | Self::ModelLoadFailed(msg)
            | Self::CacheIo(msg) => msg,
            Self::AudioTooLong => "decoded voice note exceeds 30-minute limit",
            Self::AttachmentUnavailableOffline => {
                "voice attachment bytes are not cached locally while offline"
            }
            Self::UnsupportedLanguage => "requested speech transcription language is unsupported",
            Self::ModelIntegrityFailed => {
                "ASR model archive failed byte-length or SHA-256 verification"
            }
            Self::WorkerCancelled => "ASR worker was cancelled before completion",
        }
    }

    #[must_use]
    pub fn into_sdk_error(self) -> SdkError {
        match self {
            Self::AudioInvalid(_) | Self::AudioTooLong | Self::UnsupportedLanguage => {
                let mut err =
                    AdapterError::new(GeneratedErrorCode::InvalidArgument, self.message());
                err.details = ErrorDetails::Reason { reason: self.reason_code().to_owned() };
                err.into()
            }
            Self::AttachmentFetchFailed(code) => SdkError::LocalBusRefused {
                code: code.to_owned(),
                message: code.to_owned(),
                body: Box::new(json!({
                    "code": code,
                    "reason_code": code,
                    "message": code,
                })),
            },
            Self::AttachmentUnavailableOffline
            | Self::ModelIntegrityFailed
            | Self::ModelDownloadFailed(_)
            | Self::ModelLoadFailed(_)
            | Self::CacheIo(_)
            | Self::WorkerCancelled => SdkError::LocalBusRefused {
                code: self.reason_code().to_owned(),
                message: self.message().to_owned(),
                body: Box::new(json!({
                    "reason_code": self.reason_code(),
                    "message": self.message(),
                })),
            },
        }
    }
}
