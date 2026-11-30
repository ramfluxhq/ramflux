// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Authenticated own-home reach grants; cached snapshots include a floor for deletion.
use crate::{GatewaySessionConfig, RamfluxClient, SdkError};
use ramflux_protocol::{
    account_reach::{ReachGrants, ReplyPermission},
    username_directory as w,
};
use ramflux_storage::AccountDb;
pub(crate) fn permission(
    db: &AccountDb,
    owner: &str,
    peer: &str,
) -> Result<Option<ReplyPermission>, SdkError> {
    Ok(db.load_actor_state::<ReachGrants>(&format!("reach/grants/{owner}"))?.and_then(|snapshot| {
        snapshot.permissions.into_iter().find(|permission| permission.peer_root == peer)
    }))
}
pub(crate) fn observe(db: &AccountDb, owner: &str, snapshot: &ReachGrants) -> Result<(), SdkError> {
    if snapshot.permissions.len() > 4096 {
        return Err(w::DirectoryCode::InvalidProfile.into());
    }
    let mut peers = std::collections::BTreeSet::new();
    for row in &snapshot.permissions {
        if row.owner_root != owner
            || row.revision > snapshot.revision
            || row.revision == 0
            || !peers.insert(row.peer_root.as_str())
            || ramflux_protocol::message::dm_scope::derive(owner, &row.peer_root).ok().as_deref()
                != Some(row.conversation_id.as_str())
        {
            return Err(w::DirectoryCode::OwnershipMismatch.into());
        }
    }
    db.write_transaction(|| {
        let key = format!("reach/grants/{owner}");
        if let Some(old) = db.load_actor_state::<ReachGrants>(&key)? {
            if old.revision > snapshot.revision {
                return Ok(());
            }
            if old.revision == snapshot.revision && old != *snapshot {
                return Err(w::DirectoryCode::ProfileEquivocation.into());
            }
            for before in &old.permissions {
                if !snapshot.permissions.iter().any(|row| row.peer_root == before.peer_root) {
                    db.persist_actor_state(
                        &format!("reach/withdrawn/{}", before.conversation_id),
                        &snapshot.revision,
                    )?;
                }
            }
        }
        db.persist_actor_state(&key, snapshot)?;
        db.persist_actor_state(
            &format!("reach/grants-observed/{owner}"),
            &crate::time::now_unix_timestamp(),
        )?;
        Ok(())
    })
}
pub(crate) async fn refresh(
    client: &RamfluxClient,
    config: &GatewaySessionConfig,
    pin: &w::NativeDirectoryPin,
) -> Result<(), SdkError> {
    let result = crate::account_reach::exchange(
        config,
        &crate::username_directory::UsernameConnection::default(),
        pin.clone(),
        None,
        tokio::time::Instant::now() + std::time::Duration::from_secs(15),
    )
    .await?;
    crate::account_reach::apply(client.account_db()?, &result)?;
    Ok(())
}
pub(crate) async fn change(
    client: &RamfluxClient,
    config: &GatewaySessionConfig,
    peer: &str,
    accepted: Option<bool>,
    operation: &str,
) -> Result<Option<ReplyPermission>, SdkError> {
    let pin = client
        .account_db()?
        .load_actor_state::<w::NativeDirectoryPin>("reach/center")?
        .ok_or(w::DirectoryCode::DirectoryUnavailable)?;
    let owner = client.own_account_anchor()?;
    let conversation = ramflux_protocol::message::dm_scope::derive(&owner, peer)
        .map_err(|_| w::DirectoryCode::OwnershipMismatch)?;
    let action = match accepted {
        Some(accepted) => w::NativeUsernameAction::ReplyAuthorize {
            accepted,
            peer_root: peer.into(),
            conversation_id: conversation.clone(),
            operation_id: operation.into(),
        },
        None => w::NativeUsernameAction::ReplyDelete { peer_root: peer.into() },
    };
    let result = crate::username_directory::exchange_username(
        config,
        &crate::username_directory::UsernameConnection::default(),
        pin.clone(),
        action,
        tokio::time::Instant::now() + std::time::Duration::from_secs(15),
    )
    .await?;
    match (&result.reply, accepted) {
        (w::NativeUsernameReply::ReplyAuthorized { permission }, Some(accept))
            if permission.owner_root == owner
                && permission.peer_root == peer
                && permission.conversation_id == conversation
                && (!accept || permission.accepted) => {}
        (w::NativeUsernameReply::ReplyDeleted { peer_root }, None) if peer_root == peer => {}
        _ => return Err(w::DirectoryCode::DirectoryUnavailable.into()),
    }
    refresh(client, config, &pin).await?;
    if accepted.is_none() {
        if permission(client.account_db()?, &owner, peer)?.is_some() {
            return Err(w::DirectoryCode::DirectoryUnavailable.into());
        }
        let revision = client
            .account_db()?
            .load_actor_state::<ReachGrants>(&format!("reach/grants/{owner}"))?
            .map_or(0, |s| s.revision);
        client
            .account_db()?
            .persist_actor_state(&format!("reach/withdrawn/{conversation}"), &revision)?;
        return Ok(None);
    }
    permission(client.account_db()?, &owner, peer)?
        .map(Some)
        .ok_or(w::DirectoryCode::DirectoryUnavailable.into())
}
pub(crate) async fn refresh_before_receive(
    client: &RamfluxClient,
    config: &GatewaySessionConfig,
    peer: &str,
) -> Result<(), SdkError> {
    if client.born_v3_account.is_none() || client.friend_link_peer_is_accepted(peer)? {
        return Ok(());
    }
    if let Some(pin) =
        client.account_db()?.load_actor_state::<w::NativeDirectoryPin>("reach/center")?
    {
        refresh(client, config, &pin).await?;
    }
    Ok(())
}
