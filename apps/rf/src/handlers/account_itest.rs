// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Integration-only unattended input for the ordinary account creation ceremony.

use crate::RfError;
use ramflux_sdk::{LocalBusClient, LocalBusCreationClient};
use std::{
    io::{BufRead, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

#[derive(serde::Serialize)]
struct Created<'a> {
    account_id: &'a str,
    device_id: &'a str,
    recovery_phrase: &'a str,
}

pub(super) async fn create(socket: &Path, display_name: &str) -> Result<(), RfError> {
    let passphrase = read_pin()?;
    let mut client = LocalBusCreationClient::connect(socket).await?;
    client.begin(display_name, ramflux_protocol::PrincipalKind::Human).await?;
    let result = confirm(&mut client, &passphrase).await;
    if result.is_err() {
        let _ = client.cancel().await;
    }
    let (account, phrase) = result?;
    drop(passphrase);
    let mut bus = LocalBusClient::connect(socket).await?;
    let status = bus
        .request(
            Some(account.account_id.clone()),
            "account",
            "account.status",
            serde_json::json!({}),
        )
        .await?;
    let device_id = status
        .get("device_id")
        .and_then(serde_json::Value::as_str)
        .ok_or(ramflux_sdk::SdkError::CustodySetupInvalid)?;
    // Keep the phrase out of untyped JSON values and erase the serialized copy on drop.
    let output = Zeroizing::new(serde_json::to_vec(&Created {
        account_id: &account.account_id,
        device_id,
        recovery_phrase: &phrase,
    })?);
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&output)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

pub(super) fn read_pin() -> Result<Zeroizing<String>, RfError> {
    // Six digits plus CRLF, with one extra byte to detect an oversized first line.
    const MAX_PIN_LINE_BYTES: u64 = 9;
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::stdin().lock().take(MAX_PIN_LINE_BYTES).read_until(b'\n', &mut bytes)?;
    if bytes.pop() != Some(b'\n') {
        return Err(RfError::Refused {
            code: "InvalidAccountCode",
            message: "stdin must contain one line with a six-digit account code".into(),
        });
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.len() != 6 || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(RfError::Refused {
            code: "InvalidAccountCode",
            message: "the account code must contain six ASCII digits".into(),
        });
    }
    let passphrase: Zeroizing<String> =
        Zeroizing::new(bytes.iter().map(|byte| char::from(*byte)).collect());
    ramflux_sdk::check_new_passphrase(&passphrase)
        .map_err(|error| RfError::Message(error.user_message()))?;
    Ok(passphrase)
}

async fn confirm(
    client: &mut LocalBusCreationClient,
    passphrase: &Zeroizing<String>,
) -> Result<(ramflux_sdk::LocalBusCreatedAccount, Zeroizing<String>), RfError> {
    let phrase = client.show_once().await?;
    let positions = client.hidden_challenge().await?;
    let mut words = std::array::from_fn(|_| Zeroizing::new(String::new()));
    for (word, position) in words.iter_mut().zip(positions) {
        let index = usize::from(position)
            .checked_sub(1)
            .ok_or(ramflux_sdk::SdkError::CustodySetupInvalid)?;
        *word = Zeroizing::new(
            phrase
                .split_whitespace()
                .nth(index)
                .ok_or(ramflux_sdk::SdkError::CustodySetupInvalid)?
                .to_owned(),
        );
    }
    let account = client.confirm(&words, passphrase).await?;
    Ok((account, phrase))
}

struct NoninteractiveDeleteProvider {
    secret_env: Option<String>,
}

impl ramflux_sdk::custody::pairing::LocalCredentialProvider for NoninteractiveDeleteProvider {
    fn provide(
        &self,
        request: &ramflux_protocol::custody::pairing::local_dto::CredentialRequest,
    ) -> Result<ramflux_sdk::custody::pairing::CredentialOutcome, ramflux_sdk::SdkError> {
        use ramflux_sdk::custody::pairing::{CredentialOutcome, SecretUtf8};
        if !matches!(request.action.as_str(), "unlock" | "phrase") {
            return Ok(CredentialOutcome::Refused);
        }
        let secret = if let Some(var_name) = &self.secret_env {
            let Ok(val) = std::env::var(var_name) else {
                return Ok(CredentialOutcome::Refused);
            };
            Zeroizing::new(val)
        } else if request.action == "unlock" {
            let Ok(pin) = read_pin() else {
                return Ok(CredentialOutcome::Refused);
            };
            pin
        } else {
            let Ok(phrase) = read_phrase_line() else {
                return Ok(CredentialOutcome::Refused);
            };
            phrase
        };
        Ok(CredentialOutcome::Provided {
            passphrase: SecretUtf8::from_bytes(secret.as_bytes())?,
            confirmation: None,
        })
    }
}

fn read_phrase_line() -> Result<Zeroizing<String>, RfError> {
    const MAX_PHRASE_LINE_BYTES: u64 = 1024;
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::stdin().lock().take(MAX_PHRASE_LINE_BYTES).read_until(b'\n', &mut bytes)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(RfError::Refused {
            code: "InvalidRecoveryPhrase",
            message: "stdin must contain one line with a 24-word recovery phrase".into(),
        });
    }
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(line) => Ok(Zeroizing::new(line)),
        Err(err) => {
            drop(Zeroizing::new(err.into_bytes()));
            Err(RfError::Refused {
                code: "InvalidRecoveryPhrase",
                message: "recovery phrase must be valid UTF-8".into(),
            })
        }
    }
}

pub(super) async fn delete_account(
    socket: &Path,
    cmd: &crate::cli::AccountDelete,
) -> Result<(), RfError> {
    let provider =
        std::sync::Arc::new(NoninteractiveDeleteProvider { secret_env: cmd.secret_env.clone() });
    let mut bus = ramflux_sdk::custody::pairing::private_credential::PairingBusClient::connect(
        socket, provider,
    )
    .await?;
    let mut frame = ramflux_sdk::LocalBusFrame::request(
        String::new(),
        Some(cmd.account.clone()),
        "account",
        "account.delete",
        serde_json::json!({
            "confirmation": cmd.account,
            "auth_mode": cmd.auth_mode.as_wire(),
            "release_username": cmd.release_username,
            "retire_owned_agents": cmd.retire_owned_agents,
        }),
    );
    frame.operation_id.clone_from(&cmd.operation_id);
    frame.deadline_ms = cmd.deadline_ms;
    let response = bus.request_frame(frame).await?;
    crate::utils::print_json(&response)
}

pub(super) async fn delete_with_recovery(
    socket: &Path,
    cmd: &crate::cli::AccountDeleteWithRecovery,
) -> Result<(), RfError> {
    let provider =
        std::sync::Arc::new(NoninteractiveDeleteProvider { secret_env: cmd.secret_env.clone() });
    let mut bus = ramflux_sdk::custody::pairing::private_credential::PairingBusClient::connect(
        socket, provider,
    )
    .await?;
    let mut frame = ramflux_sdk::LocalBusFrame::request(
        String::new(),
        None,
        "account",
        "account.delete_with_recovery",
        serde_json::json!({
            "home_node_id": cmd.home_node,
            "release_username": cmd.release_username,
            "retire_owned_agents": cmd.retire_owned_agents,
        }),
    );
    frame.operation_id.clone_from(&cmd.operation_id);
    frame.deadline_ms = cmd.deadline_ms;
    let response = bus.request_frame(frame).await?;
    crate::utils::print_json(&response)
}
