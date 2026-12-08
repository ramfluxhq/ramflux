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
