// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-code prompts for pairing and app-lock configure. The provider is not part of the
//! Unix pairing-file module: Windows compiles that module as an explicit refusal, and app-lock
//! configure still has to read the code from the controlling terminal.

use crate::RfError;

/// Secrets come exclusively from the controlling terminal, including phone-primary phrase input.
pub(super) struct TerminalProvider;

impl ramflux_sdk::custody::pairing::LocalCredentialProvider for TerminalProvider {
    fn provide(
        &self,
        request: &ramflux_protocol::custody::pairing::local_dto::CredentialRequest,
    ) -> Result<ramflux_sdk::custody::pairing::CredentialOutcome, ramflux_sdk::SdkError> {
        use ramflux_sdk::custody::pairing::{CredentialOutcome, SecretUtf8};
        let read = || -> Result<CredentialOutcome, RfError> {
            let mut terminal = super::account_ceremony::Terminal::open()?;
            let prompt = match request.action.as_str() {
                "setup" => "New account code, 6 digits (hidden): ",
                "unlock" => "Account code, 6 digits (hidden): ",
                "phrase" => "Recovery phrase for this primary transfer (hidden): ",
                _ => return Ok(CredentialOutcome::Refused),
            };
            let pass = terminal.line(prompt, true)?;
            if request.action == "setup" {
                ramflux_sdk::check_new_passphrase(&pass)
                    .map_err(|error| RfError::Sdk(error.into()))?;
            }
            let confirmation = if request.action == "setup" {
                let repeated = terminal.line("Repeat account code (hidden): ", true)?;
                Some(SecretUtf8::from_bytes(repeated.as_bytes())?)
            } else {
                None
            };
            Ok(CredentialOutcome::Provided {
                passphrase: SecretUtf8::from_bytes(pass.as_bytes())?,
                confirmation,
            })
        };
        // UI refusal/EOF/unavailable controlling terminal never falls back to stdin or env.
        // A passphrase-policy refusal is the typed rule, not a terminal refusal.
        match read() {
            Ok(outcome) => Ok(outcome),
            Err(RfError::Sdk(error @ ramflux_sdk::SdkError::PassphrasePolicy(_))) => Err(error),
            Err(_) => Ok(CredentialOutcome::Refused),
        }
    }
}
