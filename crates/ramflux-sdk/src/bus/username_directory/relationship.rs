// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Mirror the account's accepted peers and BLOCK-PERSIST block decisions to its home.
use super::super::super::prelude::{LocalBusAccountState, SdkError};
use ramflux_protocol::username_directory as w;

/// # Errors
/// Returns a directory or storage error. A conflict is retried once with the home's revision.
pub(crate) async fn report(
    account: &LocalBusAccountState,
    pin: &w::NativeDirectoryPin,
) -> Result<(), SdkError> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let config = account.sealing_config()?;
    let transport = crate::username_directory::UsernameConnection::default();
    let mut expected = stored_revision(account)?;
    for _attempt in 0..2 {
        let (accepted, blocked) = projection(account)?;
        let result = crate::username_directory::exchange_username(
            &config,
            &transport,
            pin.clone(),
            w::NativeUsernameAction::RelationshipReport {
                expected_revision: expected,
                accepted,
                blocked,
            },
            deadline,
        )
        .await?;
        let w::NativeUsernameReply::Relationship { revision, conflict } = result.reply else {
            return Err(w::DirectoryCode::DirectoryUnavailable.into());
        };
        if !conflict {
            store_revision(account, revision)?;
            return Ok(());
        }
        expected = revision;
    }
    Err(w::DirectoryCode::StaleEpoch.into())
}

fn projection(account: &LocalBusAccountState) -> Result<(Vec<String>, Vec<String>), SdkError> {
    let db = account.client.account_db()?;
    let links = db.friend_links()?;
    let decisions = db.block_decision_records()?;
    let principal = account.gateway_config.principal_id.as_str();
    let root = account.principal_commitment.as_str();
    let built = crate::relationship_projection::projection(&links, &decisions, &[principal, root])
        .map_err(|reason| SdkError::LocalBus(reason.into()))?;
    Ok((built.accepted, built.blocked))
}

fn revision_key(account: &LocalBusAccountState) -> String {
    format!("relationship/revision/{}", account.principal_commitment)
}

fn stored_revision(account: &LocalBusAccountState) -> Result<u64, SdkError> {
    Ok(account.client.account_db()?.load_actor_state(&revision_key(account))?.unwrap_or(0))
}

fn store_revision(account: &LocalBusAccountState, revision: u64) -> Result<(), SdkError> {
    account.client.account_db()?.persist_actor_state(&revision_key(account), &revision)?;
    Ok(())
}
