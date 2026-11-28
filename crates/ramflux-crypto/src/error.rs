// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

use ramflux_protocol::ProtocolError;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("native group actor lease unavailable; refresh branch authority and retry")]
    GroupLeaseUnavailable,
    #[error("voice rebind rejected: {0}")]
    VoiceRebind(&'static str),
    #[error("identity authority rejected: {0}")]
    IdentityAuthority(&'static str),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("send cost solver stopped: {0}")]
    SendCost(&'static str),
    #[error("base64url decode failed: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("node enrolment message: {0}")]
    NodeEnrolment(&'static str),
    #[error("invalid ed25519 signature length: {0}")]
    InvalidSignatureLength(usize),
    #[error("invalid ed25519 public key length: {0}")]
    InvalidPublicKeyLength(usize),
    #[error("ed25519 verification failed")]
    VerifyFailed,
    #[error("aead operation failed")]
    AeadFailed,
    #[error("hkdf output expansion failed")]
    HkdfFailed,
    #[error("hmac initialization failed")]
    HmacFailed,
    #[error("random bytes unavailable: {0}")]
    RandomUnavailable(String),
    #[error("argon2id derivation failed: {0}")]
    Argon2(String),
    #[error("recovery secret must contain at least 128 bits of input material")]
    WeakRecoverySecret,
    #[error("committing aead key commitment mismatch")]
    KeyCommitmentMismatch,
    #[error("committing aead commitment mismatch")]
    CommitmentMismatch,
    #[error("message skip limit exceeded")]
    MaxSkipExceeded,
    #[error("unsupported dm session snapshot")]
    UnsupportedDmSessionSnapshot,
    #[error("group sender key is missing or revoked")]
    GroupSenderKeyUnavailable,
    #[error("group membership commitment mismatch")]
    MembershipCommitmentMismatch,
    #[error("recovery quorum has invalid parameters")]
    RecoveryQuorumInvalidParameters,
    #[error("recovery quorum does not contain enough unique shares")]
    RecoveryQuorumInsufficient,
    #[error("device branch is revoked")]
    DeviceRevoked,
    #[error("branch proof replay detected")]
    BranchProofReplay,
    #[error("transparency proof failed")]
    TransparencyProofFailed,
    #[error("invalid home node migration proof: {0}")]
    InvalidHomeNodeMigrationProof(&'static str),
    #[error("push token seal rejected: {0}")]
    PushToken(&'static str),
    #[error("push key set rejected: {0}")]
    PushKeyset(&'static str),
    #[error("pairing rejected: {0}")]
    Pairing(&'static str),
    #[error("report opening inner exceeds u32 length")]
    ReportInnerTooLarge,
    #[error("report opening frame too short")]
    ReportFrameTooShort,
    #[error("report opening inner length mismatch")]
    ReportInnerLengthMismatch,
    #[error("report opening padding or header encryption refused")]
    ReportPaddingOrHeaderRefused,
    #[error("report opening commitment mismatch")]
    ReportCommitmentMismatch,
    #[error("report commitment is required")]
    ReportCommitmentMissing,
    #[error("session collapse key is required")]
    MissingCollapseKey,
    #[error("report opening A0 field exceeds u32 length")]
    ReportA0TooLarge,
    #[error("node report receipt field exceeds u32 length")]
    NodeReportReceiptTooLarge,
    #[error("node report receipt mismatch")]
    NodeReportReceiptMismatch,
    #[error("group report requires per-message opening")]
    GroupReportOpeningMissing,
    #[error("group report requires native author proof")]
    GroupReportAuthorMissing,
}

impl From<ramflux_protocol::custody::pairing::WireError> for CryptoError {
    fn from(error: ramflux_protocol::custody::pairing::WireError) -> Self {
        use ramflux_protocol::custody::pairing::WireError;
        Self::Pairing(match error {
            WireError::Field(name) => name,
            WireError::Json => "json",
            WireError::Shape => "shape",
            WireError::Size => "size",
            WireError::NonCanonical => "noncanonical",
        })
    }
}
