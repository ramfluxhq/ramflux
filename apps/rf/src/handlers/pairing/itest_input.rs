// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Explicit integration-build input through the ordinary bound credential callback.

use ramflux_sdk::{
    SdkError,
    custody::pairing::{CredentialOutcome, LocalCredentialProvider, SecretUtf8},
};

pub(super) struct StdinProvider;

impl LocalCredentialProvider for StdinProvider {
    fn provide(
        &self,
        request: &ramflux_protocol::custody::pairing::local_dto::CredentialRequest,
    ) -> Result<CredentialOutcome, SdkError> {
        if !matches!(request.action.as_str(), "setup" | "unlock") {
            return Ok(CredentialOutcome::Refused);
        }
        // Reuse account create's bounded, zeroizing one-line PIN reader. No secret in argv/env.
        let pass = super::super::account_itest::read_pin().map_err(|error| match error {
            crate::RfError::Sdk(error) => error,
            crate::RfError::Refused { code, .. } => SdkError::PairingCode(code),
            _ => SdkError::PairingCode("credential_input_refused"),
        })?;
        let confirmation = if request.action == "setup" {
            Some(SecretUtf8::from_bytes(pass.as_bytes())?)
        } else {
            None
        };
        Ok(CredentialOutcome::Provided {
            passphrase: SecretUtf8::from_bytes(pass.as_bytes())?,
            confirmation,
        })
    }
}
