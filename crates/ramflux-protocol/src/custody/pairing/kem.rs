// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Hybrid ML-KEM-768 shares carried by the committed SAS role contexts and the context offer.
//! The codec checks exact canonical lengths only; the FIPS 203 key check belongs to crypto.
use super::{Result, WireError, require};
use crate::{decode_base64url, encode_base64url};
use serde::{Deserialize, Serialize};

/// FIPS 203 ML-KEM-768 encapsulation key length.
pub const ML_KEM_768_ENCAPSULATION_KEY_BYTES: usize = 1184;
/// FIPS 203 ML-KEM-768 ciphertext length.
pub const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1088;

/// Required role-bound ML-KEM share: the initiator commits its encapsulation key and the
/// responder commits the ciphertext encapsulated to the key from the context offer.
/// There is no classical arm and no optional form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KemShare {
    #[serde(rename = "ml_kem_768_encapsulation_key")]
    EncapsulationKey(String),
    #[serde(rename = "ml_kem_768_ciphertext")]
    Ciphertext(String),
}

impl KemShare {
    /// The initiator's encapsulation key, if this is the initiator share.
    #[must_use]
    pub fn encapsulation_key(&self) -> Option<&str> {
        match self {
            Self::EncapsulationKey(value) => Some(value),
            Self::Ciphertext(_) => None,
        }
    }

    /// The responder's ciphertext, if this is the responder share.
    #[must_use]
    pub fn ciphertext(&self) -> Option<&str> {
        match self {
            Self::Ciphertext(value) => Some(value),
            Self::EncapsulationKey(_) => None,
        }
    }

    /// Check the share arm against the committing role and its exact canonical length.
    /// # Errors
    /// Refuses the other role's arm, a noncanonical encoding or a wrong decoded length.
    pub fn validate_for_role(&self, role: &str) -> Result<()> {
        match (role, self) {
            ("initiator", Self::EncapsulationKey(value)) => {
                encapsulation_key(value, "kem.encapsulation_key")
            }
            ("responder", Self::Ciphertext(value)) => {
                exact_base64url(value, ML_KEM_768_CIPHERTEXT_BYTES, "kem.ciphertext")
            }
            _ => Err(WireError::Field("kem")),
        }
    }
}

/// Check a canonical base64url ML-KEM-768 encapsulation key of exactly 1184 bytes.
/// # Errors
/// Refuses a noncanonical encoding or a wrong decoded length.
pub fn encapsulation_key(value: &str, field: &'static str) -> Result<()> {
    exact_base64url(value, ML_KEM_768_ENCAPSULATION_KEY_BYTES, field)
}

fn exact_base64url(value: &str, length: usize, field: &'static str) -> Result<()> {
    require(value.len() == encoded_len(length), field)?;
    let decoded = decode_base64url(value).map_err(|_| WireError::Field(field))?;
    require(decoded.len() == length && encode_base64url(&decoded) == value, field)
}

const fn encoded_len(length: usize) -> usize {
    (length * 4).div_ceil(3)
}
