// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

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
        &client.username_connection,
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
        &client.username_connection,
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
    if let Err(error) = refresh(client, config, &pin).await {
        if accepted.is_none()
            && !has_prior_reach_state(client.account_db()?, &owner)?
            && ignorable_without_prior_reach_state(&error)
        {
            tracing::debug!(
                %error,
                "skipping post-delete reach refresh on node without matching directory center"
            );
        } else {
            return Err(error);
        }
    }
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
    if client.born_v3_account.is_none() {
        return Ok(());
    }
    let own = client.own_account_anchor()?;
    if own == peer || client.friend_link_peer_is_accepted(peer)? {
        return Ok(());
    }
    let db = client.account_db()?;
    if let Some(pin) = db.load_actor_state::<w::NativeDirectoryPin>("reach/center")?
        && let Err(error) = refresh(client, config, &pin).await
    {
        if !has_prior_reach_state(db, &own)? && ignorable_without_prior_reach_state(&error) {
            tracing::debug!(
                %error,
                "skipping pre-receive reach refresh on node without matching directory center"
            );
            return Ok(());
        }
        return Err(error);
    }
    Ok(())
}

fn has_prior_reach_state(db: &AccountDb, own: &str) -> Result<bool, SdkError> {
    Ok(crate::account_reach::sync_pending(db, own)?
        || db.actor_state_exists(&format!("reach/floor/{own}"))?
        || db.actor_state_exists(&format!("reach/grants/{own}"))?)
}

fn ignorable_without_prior_reach_state(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::CustodyNetwork(ramflux_protocol::custody::CustodyRefusal::Unsupported)
            | SdkError::UsernameDirectoryRefused(
                w::DirectoryCode::OwnershipMismatch | w::DirectoryCode::DirectoryUnavailable
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::people::native_person;
    use ramflux_protocol::account_reach::{ReachMode, ReachPolicy, ReachPolicyBody, ReachRecord};
    use ramflux_protocol::custody::CustodyRefusal;

    fn test_center_pin() -> w::NativeDirectoryPin {
        w::NativeDirectoryPin {
            url: "https://central.example.org".into(),
            id: "central.example.org".into(),
            public_key: ramflux_protocol::encode_base64url([0x5a_u8; 32]),
            generation: 1,
        }
    }

    #[test]
    fn refresh_before_receive_skips_same_account_sibling_even_with_mismatched_center_pin()
    -> Result<(), Box<dyn std::error::Error>> {
        let phone = native_person("reach-own-skip", "phone")?;
        let own = phone.client.own_account_anchor()?;
        phone.client.account_db()?.persist_actor_state("reach/center", &test_center_pin())?;

        // `phone.gateway_config` has no live username directory backend; if same-account
        // envelopes attempted `ReachGet`, this call would fail instead of short-circuiting.
        tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(
            crate::bus::credentials::contract_tests::deadline(Box::pin(async move {
                refresh_before_receive(&phone.client, &phone.gateway_config, &own).await?;
                Ok(())
            })),
        )
    }

    #[test]
    fn prior_reach_state_gate_fails_closed_when_reach_was_observed_or_restore_sync_is_pending()
    -> Result<(), Box<dyn std::error::Error>> {
        let phone = native_person("reach-prior-gate", "phone")?;
        let own = phone.client.own_account_anchor()?;
        let peer = ramflux_protocol::encode_base64url([0x33_u8; 32]);
        let conversation = ramflux_protocol::message::dm_scope::derive(&own, &peer)?;
        let db = phone.client.account_db()?;

        assert!(
            !has_prior_reach_state(db, &own)?,
            "fresh account without open-reach history must report no prior reach state"
        );
        assert!(
            !phone.client.open_direct_allowed(&peer, &conversation)?,
            "fresh account without reach floor or grant must fail closed on open_direct_allowed"
        );
        assert!(
            ignorable_without_prior_reach_state(&SdkError::CustodyNetwork(
                CustodyRefusal::Unsupported
            )) && ignorable_without_prior_reach_state(&SdkError::UsernameDirectoryRefused(
                w::DirectoryCode::OwnershipMismatch
            )) && ignorable_without_prior_reach_state(&SdkError::UsernameDirectoryRefused(
                w::DirectoryCode::DirectoryUnavailable
            )),
            "isolated or non-matching directory center refusals must be recognized when no prior reach state exists"
        );
        assert!(
            !ignorable_without_prior_reach_state(&SdkError::UsernameDirectoryRefused(
                w::DirectoryCode::ProfileEquivocation
            )),
            "equivocation must never be ignored even without prior reach state"
        );

        // Negative control 1: restore reach-sync marker forces fail-closed refresh.
        db.persist_actor_state(&format!("reach/sync/{own}"), &true)?;
        assert!(
            has_prior_reach_state(db, &own)?,
            "pending restore reach sync must forbid skipping directory refresh"
        );
        db.remove_actor_state(&format!("reach/sync/{own}"))?;

        // Negative control 2: cached reach grants force fail-closed refresh so withdrawn grants cannot slip through.
        db.persist_actor_state(
            &format!("reach/grants/{own}"),
            &ReachGrants { revision: 1, permissions: Vec::new() },
        )?;
        assert!(
            has_prior_reach_state(db, &own)?,
            "cached reach/grants snapshot must forbid skipping directory refresh"
        );
        db.remove_actor_state(&format!("reach/grants/{own}"))?;

        // Negative control 3: cached reach floor forces fail-closed refresh.
        let authority =
            phone.client.born_v3_account.as_ref().expect("test: born v3 account").record().clone();
        db.persist_actor_state(
            &format!("reach/floor/{own}"),
            &ReachRecord {
                policy: ReachPolicy {
                    body: ReachPolicyBody {
                        version: 1,
                        account_anchor: own.clone(),
                        home_head_hash: ramflux_protocol::encode_base64url([0x11_u8; 32]),
                        authority_head_hash: ramflux_protocol::encode_base64url([0x22_u8; 32]),
                        revision: 1,
                        expected_revision: 0,
                        operation_id: "op-1".into(),
                        mode: ReachMode::ContactsOnly,
                    },
                    signature: "sig".into(),
                },
                authority,
            },
        )?;
        assert!(
            has_prior_reach_state(db, &own)?,
            "cached reach/floor policy must forbid skipping directory refresh"
        );
        Ok(())
    }
}
