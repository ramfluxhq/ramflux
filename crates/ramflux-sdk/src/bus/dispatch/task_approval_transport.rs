// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private pair controls for task approvals, independent of compacted signed event histories.
use super::task_transport::Target;
#[cfg(test)]
use super::task_transport::{Preparation, await_preparation, own_targets, seal};
#[cfg(test)]
use crate::bus::task_delivery::Delivery;
use crate::client::task::invalid;
use crate::prelude::*;

#[cfg(test)]
pub(in crate::bus) async fn send_for_task(
    account: &mut LocalBusAccountState,
    conversation: &str,
    task_id: Option<&str>,
    recipient: &str,
    body: &[u8],
) -> Result<Preparation<()>, SdkError> {
    crate::client::task::check_delivery_size(body.len())?;
    {
        let thread = account
            .client
            .account_db()?
            .client_record("conversation", conversation)?
            .ok_or_else(|| invalid("task approval conversation missing"))?;
        if let Some(result) =
            super::task_transport::forced_preparation(&thread, "task approval preparation deferred")
                .await
        {
            return result;
        }
    }
    let mut engine = super::task_transport::priority_task_session_client(account).await?;
    let result = await_preparation(
        prepare(account, &mut engine, conversation, task_id, recipient, body),
        "task approval preparation deferred",
    )
    .await;
    account.apply_session_metadata(engine);
    let Preparation::Ready(deliveries) = result? else {
        return Ok(Preparation::Deferred);
    };
    crate::bus::task_delivery::submit_until(
        account,
        deliveries,
        tokio::time::Instant::now() + crate::bus::task_delivery::SUBMIT_ALLOWANCE,
    )
    .await?;
    Ok(Preparation::Ready(()))
}

#[cfg(test)]
async fn prepare(
    account: &LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    conversation: &str,
    task_id: Option<&str>,
    recipient: &str,
    body: &[u8],
) -> Result<Vec<Delivery>, SdkError> {
    let client = &account.client;
    let thread = client
        .account_db()?
        .client_record("conversation", conversation)?
        .ok_or_else(|| invalid("task approval conversation missing"))?;
    super::task_transport::require_direct(&thread)?;
    diagnostic(account, "own_targets begin");
    let own = own_targets(account, engine.config()).await?;
    diagnostic(account, "own_targets complete");
    diagnostic(account, "peer_targets begin");
    let candidates =
        super::task_transport::task_direct_targets(account, engine.config(), &thread).await?;
    diagnostic(account, "peer_targets complete");
    let mut targets = endpoint_targets(client, candidates, recipient)?;
    super::task_transport::prioritize_active_task_peers(
        client,
        conversation,
        task_id,
        &mut targets,
    );
    let local = client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    if targets.is_empty() && recipient != local.principal_id {
        return Err(invalid("task approval endpoint has no active route"));
    }
    let peer_expected = targets.len();
    targets.extend(own);
    if body.len().saturating_add(4096).saturating_mul(targets.len()).saturating_mul(32)
        > 32 * 1024 * 1024
    {
        return Err(invalid("task approval fanout byte budget exceeded"));
    }
    seal_approval_targets(account, engine, conversation, body, targets, peer_expected).await
}

#[cfg(test)]
async fn seal_approval_targets(
    account: &LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    conversation: &str,
    body: &[u8],
    targets: Vec<Target>,
    peer_expected: usize,
) -> Result<Vec<Delivery>, SdkError> {
    let route = crate::client::routed::Route {
        kind: crate::client::routed::Kind::Control,
        attachments: false,
    };
    let overall_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let total_targets = targets.len().max(1);
    let mut deliveries = Vec::new();
    let mut peer_sealed = 0usize;
    let mut first_error = None;
    let mut first_peer_error = None;
    for (idx, target) in targets.into_iter().enumerate() {
        let now = tokio::time::Instant::now();
        if idx > 0 && now >= overall_deadline {
            let err = SdkError::InboundPending("task approval seal budget exhausted".into());
            if target.own {
                first_error.get_or_insert(err);
            } else {
                first_peer_error.get_or_insert(err);
            }
            break;
        }
        let target_deadline = crate::bus::task_delivery::per_target_deadline(
            now,
            overall_deadline,
            total_targets.saturating_sub(idx).max(1),
        );
        *engine = std::mem::replace(
            engine,
            account
                .live_session_client()?
                .with_class(crate::bus::connection_manager::CallClass::Priority)
                .with_deadline(target_deadline),
        )
        .with_class(crate::bus::connection_manager::CallClass::Priority)
        .with_deadline(target_deadline);
        diagnostic(account, "seal begin");
        match seal(account, engine, &target, conversation, body, route.clone()).await {
            Ok(delivery) => {
                if !target.own {
                    peer_sealed += 1;
                }
                deliveries.push(delivery);
            }
            Err(error) => {
                tracing::debug!(
                    device = %target.device,
                    %error,
                    "task approval skipped unreachable target during synchronous test prepare"
                );
                if target.own {
                    first_error.get_or_insert(error);
                } else {
                    first_peer_error.get_or_insert(error);
                }
            }
        }
    }
    if ((peer_expected > 0 && peer_sealed == 0) || deliveries.is_empty())
        && let Some(error) = first_peer_error.or(first_error)
    {
        return Err(error);
    }
    diagnostic(account, "seal complete");
    Ok(deliveries)
}
#[cfg(test)]
fn diagnostic(account: &LocalBusAccountState, stage: &str) {
    tracing::debug!(device = %account.gateway_config.device_id, stage, "task approval preparation");
}

fn endpoint_targets(
    client: &RamfluxClient,
    targets: Vec<Target>,
    recipient: &str,
) -> Result<Vec<Target>, SdkError> {
    let mut result = Vec::new();
    for target in targets {
        let record = client.account_db()?.client_device_record(&target.identity)?;
        if record.as_ref().is_some_and(|r| r["principal_id"].as_str() == Some(recipient)) {
            result.push(target);
        }
    }
    Ok(result)
}

#[cfg(test)]
pub(crate) fn prepared_drafts(
    account: &LocalBusAccountState,
    conversation: &str,
    recipient: &str,
    body: &[u8],
) -> Result<Vec<super::task_transport::prepared::Draft>, SdkError> {
    prepared_drafts_for_task(account, conversation, None, recipient, body)
}

pub(crate) fn prepared_drafts_for_task(
    account: &LocalBusAccountState,
    conversation: &str,
    task_id: Option<&str>,
    recipient: &str,
    body: &[u8],
) -> Result<Vec<super::task_transport::prepared::Draft>, SdkError> {
    use super::task_transport::prepared::{self, Draft};
    crate::client::task::check_delivery_size(body.len())?;
    let thread = account
        .client
        .account_db()?
        .client_record("conversation", conversation)?
        .ok_or_else(|| invalid("task approval conversation missing"))?;
    let own = prepared::own_targets(account)?;
    let mut targets =
        endpoint_targets(&account.client, prepared::peers(account, &thread)?, recipient)?;
    super::task_transport::prioritize_active_task_peers(
        &account.client,
        conversation,
        task_id,
        &mut targets,
    );
    let local = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    if targets.is_empty() && recipient != local.principal_id {
        return Err(invalid("task approval endpoint has no active route"));
    }
    targets.extend(own);
    if body.len().saturating_add(4096).saturating_mul(targets.len()).saturating_mul(32)
        > 32 * 1024 * 1024
    {
        return Err(invalid("task approval fanout byte budget exceeded"));
    }
    let route = crate::client::routed::Route {
        kind: crate::client::routed::Kind::Control,
        attachments: false,
    };
    targets
        .into_iter()
        .map(|target| Draft::new(account, target, conversation, body, route.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn approval_preparation_allows_slow_verified_directory_refresh() {
        let result = await_preparation(
            async { Ok::<_, SdkError>(()) },
            "task approval preparation deferred",
        )
        .await;
        assert!(
            matches!(result, Ok(Preparation::Ready(()))),
            "a slow verified directory refresh must remain deliverable"
        );
    }

    #[test]
    fn approval_endpoint_uses_root_qualified_identity_with_ambiguous_literal_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = crate::bus::runtime_tests::root("approval-root-lookup");
        let account = crate::bus::runtime_tests::account(
            &root,
            "owner",
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )?;
        let db = account.client.account_db()?;
        let mut targets = Vec::new();
        for (principal, seed) in [("bob", 21), ("mallory", 22)] {
            let root = ramflux_crypto::create_identity_root(principal, [seed; 32]);
            let identity =
                ramflux_crypto::RootQualifiedDeviceRef::for_owned_account_device(&root, "shared")?;
            db.persist_client_record("device",identity.storage_key(),&serde_json::json!({
                "device_id":"shared","principal_id":principal,"principal_commitment":identity.root_commitment()}))?;
            targets.push(Target {
                device: "shared".into(),
                identity,
                delivery: principal.into(),
                federation: None,
                own: false,
            });
        }
        let selected = endpoint_targets(&account.client, targets, "bob")?;
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].delivery, "bob");
        drop(account);
        Ok(())
    }
}
